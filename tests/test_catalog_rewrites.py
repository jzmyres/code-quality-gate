"""Rewrite the catalog's source examples without changing their meaning and expect the same verdicts."""

from __future__ import annotations

import contextlib
import io
import unittest
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import ClassVar

from support import GATE
from support_rewrites import rewrites

from quality_gate import adapters, checks
from quality_gate.files import DiffBaseOverride, Inventory, ReadRecord, Source
from quality_gate.json_input import JsonObject, array, field, mapping
from quality_gate.runner import Scratch

__all__ = ()

_MISSED_IN_A_BLOCK = (
    "api_shape-foreign-exception-lisp-flag.toml",
    "api_shape-foreign-exception-python-flag.toml",
    "api_shape-unused-public-python-flag.toml",
    "compat_shims-compat-shim-python-flag.toml",
    "crap-score-lisp-flag.toml",
    "module_depth-bound-lisp-flag.toml",
    "module_depth-move-lisp-flag.toml",
    "module_graph-ancestor-internal-lisp-flag.toml",
    "module_graph-cycle-lisp-flag.toml",
    "module_graph-folder-cycle-lisp-flag.toml",
    "module_graph-program-dependency-lisp-flag.toml",
    "module_graph-subtree-internal-lisp-flag.toml",
    "module_graph-suite-import-lisp-flag.toml",
    "module_graph-suite-import-python-flag.toml",
    "variant_dispatch-TRIAL-bash-flag.toml",
    "variant_dispatch-TRIAL-lisp-flag.toml",
    "variant_dispatch-TRIAL-python-flag.toml",
    "variant_dispatch-VSD-lisp-flag.toml",
    "verification-file-suppression-bash-flag.toml",
    "variant_dispatch-vocabulary-literal-bash-flag.toml",
    "variant_dispatch-vocabulary-literal-lisp-flag.toml",
    "variant_dispatch-vocabulary-literal-python-flag.toml",
)


type _Examples = dict[str, checks._CatalogFixture]


def _cost(fixture: checks._CatalogFixture) -> int:
    """Estimate relative process costs to balance examples across the regression cases."""
    descriptor = adapters.ADAPTERS[fixture.rule.partition("/")[0]]
    if descriptor.needs_suite:
        return 12
    if descriptor.reports_clone_groups:
        return 10
    return len(fixture.commits) * (4 if any(
        path.endswith(".el") for _, files in fixture.commits for path in files
    ) else 1)


def _parts() -> list[_Examples]:
    catalog = checks._read_fixtures(str(GATE / "tests" / "fixtures" / "catalog"))
    fixtures = {
        name: fixture for name, fixture in catalog.items()
        if (descriptor := adapters.ADAPTERS.get(fixture.rule.partition("/")[0]))
        and (not descriptor.runs_suite or descriptor.coverage_scored_functions)
    }
    parts = [{name: fixtures.pop(name)} for name in _MISSED_IN_A_BLOCK]
    loads = [sum(map(_cost, part.values())) for part in parts]
    groups: dict[tuple[str, str], _Examples] = {}
    for name, fixture in fixtures.items():
        key = fixture.rule.partition("/")[0], repr(fixture.commits)
        groups.setdefault(key, {})[name] = fixture
    for group in sorted(groups.values(), key=lambda batch: -_cost(next(iter(batch.values())))):
        lightest = loads.index(min(loads))
        parts[lightest].update(group)
        loads[lightest] += _cost(next(iter(group.values())))
    return parts


def _measure(example: checks._CatalogFixture) -> tuple[set[str], list[JsonObject]]:
    """Run the source check and its prerequisites on the fixture under the standard policy."""
    with (
        Scratch.directory(prefix="qg-catalog-") as directory,
        contextlib.redirect_stderr(io.StringIO()),
        contextlib.redirect_stdout(io.StringIO()),
        ReadRecord().complete(),
    ):
        root = Path(directory)
        base = checks._build_fixture(root, example)
        config = adapters.load_config(root)
        if example.rule.startswith("change/"):
            config = replace(config, checks={
                name: item for name, item in config.checks.items() if name in ("change", "unused")
            })
        paths, classes, violations = Inventory(root, config).classify()
        if violations:
            raise ValueError(f"{example.rule}: {violations}")
        adapter = example.rule.partition("/")[0]
        check, = [item for item in config.checks.values() if item.adapter == adapter]
        results = checks.run_policy_checks(
            workspace=checks.CheckInventory(
                root=root, config=config, files=paths, classes=classes, inventory_code=0,
            ),
            selection=checks.CheckSelectionPlan(
                selected_ids=checks._selected_check_ids(config, [check.id]),
                base_override=DiffBaseOverride.requested(root, base),
            ),
        )
        result, = [item for item in results if item.id == check.id]
        rules = checks._reported_rules(mapping(result.to_json(), check.id), check.id)
        return rules, result.finding_documents()


def _diagnostics(examples: _Examples) -> dict[str, set[str]]:
    """Run the delegated tools once on independent modules under the same policy."""
    inputs: dict[str, str] = {}
    owners: dict[str, str] = {}
    for index, (name, fixture) in enumerate(examples.items()):
        (commits,) = rewrites(fixture.commits)
        ((message, files),) = commits
        for path, content in files.items():
            if Source.of_blob(path, content.encode()).code:
                source = Path(path)
                path = str(source.with_stem(f"case_{index}_{source.stem}"))
                owners[path] = name
            if inputs.setdefault(path, content) != content:
                raise ValueError(f"{name}: inconsistent batch input {path}")
    example = replace(fixture, commits=((message, inputs),))
    rules, rows = _measure(example)
    findings: dict[str, set[str]] = {name: set() for name in examples}
    for row in rows:
        rule = field(row["rule"], str, "diagnostic")
        if rule in rules and field(row["blocking"], bool, rule):
            locations = array(row["locations"], rule)
            if not locations:
                raise ValueError(f"Expected a diagnostic location for {rule}")
            for location in locations:
                path = field(mapping(location, rule)["path"], str, rule)
                findings[owners[path]].add(rule)
    return findings


class CatalogRewriteTests(unittest.TestCase):
    """Prove the original regressions and distribute the rest of the catalog among them."""

    parts: ClassVar[list[_Examples]]
    diagnostics: ClassVar[dict[str, set[str]]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.parts = _parts()
        cls.diagnostics = {}
        for adapter, descriptor in adapters.ADAPTERS.items():
            if any(rule.delegated for rule in descriptor.rules):
                batches: dict[tuple[tuple[str, str], ...], _Examples] = {}
                for part in cls.parts:
                    for name, fixture in part.items():
                        if fixture.rule.partition("/")[0] != adapter or len(fixture.commits) != 1:
                            continue
                        files = fixture.commits[0][1]
                        shared = tuple(
                            (path, text) for path, text in files.items()
                            if not Source.of_blob(path, text.encode()).code
                        )
                        if len(files) - len(shared) == 1:
                            batches.setdefault(shared, {})[name] = fixture
                for batch in batches.values():
                    cls.diagnostics.update(_diagnostics(batch))

    def _judge(self, part: int) -> None:
        measured: dict[tuple[str, str], set[str]] = {}
        for name, fixture in self.parts[part].items():
            for commits in rewrites(fixture.commits):
                with self.subTest(name=name):
                    key = fixture.rule.partition("/")[0], repr(commits)
                    if name in self.diagnostics:
                        measured[key] = self.diagnostics[name]
                    if key not in measured:
                        example = replace(fixture, commits=commits)
                        measured[key], _rows = _measure(example)
                    rules = measured[key]
                    if fixture.expect == "flag":
                        self.assertIn(fixture.rule, rules)
                    else:
                        self.assertFalse(rules)


def _part_test(part: int) -> Callable[[CatalogRewriteTests], None]:
    return lambda case: case._judge(part)


for _part in range(len(_MISSED_IN_A_BLOCK)):
    setattr(CatalogRewriteTests, f"test_rewritten_examples_{_part:02d}", _part_test(_part))
