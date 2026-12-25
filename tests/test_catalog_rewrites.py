"""Rewrite the catalog's source examples without changing their meaning and expect the same verdicts."""

from __future__ import annotations

import unittest
from collections.abc import Callable
from dataclasses import replace
from unittest import mock

from support import GATE
from support_rewrites import WAYS, rewrite_files

from quality_gate import adapters, checks, python_types
from quality_gate.runner import RunResult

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
    "variant_dispatch-vocabulary-literal-bash-flag.toml",
    "variant_dispatch-vocabulary-literal-lisp-flag.toml",
    "variant_dispatch-vocabulary-literal-python-flag.toml",
)


def _reads_source(identifier: str) -> bool:
    """Report whether the gate itself measures the rule in source text, not a suite or a tool."""
    name, _, rule = identifier.partition("/")
    descriptor = adapters.ADAPTERS.get(name)
    return (
        descriptor is not None
        and (descriptor.coverage_scored_functions or not descriptor.needs_suite)
        and any(candidate.id == rule and not candidate.delegated for candidate in descriptor.rules)
    )


def _cost(fixture: checks._CatalogFixture) -> int:
    """Estimate the processes one judgement starts, so that the parts take about as long."""
    if adapters.ADAPTERS[fixture.rule.partition("/")[0]].needs_suite:
        return 8
    return 3 if any(path.endswith(".el") for _, files in fixture.commits for path in files) else 1


def _parts() -> list[dict[str, checks._CatalogFixture]]:
    """Deal every source example to the parts, each led by one example the gate once missed."""
    catalog = checks._read_fixtures(str(GATE / "tests" / "fixtures" / "catalog"))
    fixtures = {name: fixture for name, fixture in catalog.items() if _reads_source(fixture.rule)}
    parts = [{name: fixtures.pop(name)} for name in _MISSED_IN_A_BLOCK]
    loads = [sum(map(_cost, part.values())) for part in parts]
    for name in sorted(fixtures, key=lambda name: (-_cost(fixtures[name]), name)):
        lightest = loads.index(min(loads))
        parts[lightest][name] = fixtures[name]
        loads[lightest] += _cost(fixtures[name])
    return parts


def _adds_what_is_measured(fixture: checks._CatalogFixture, way: str) -> bool:
    """Report a block added for a rule that compares text of any language, to which it is more equal text."""
    return way == "block" and fixture.language == "any" and fixture.expect == "pass"


class CatalogRewriteTests(unittest.TestCase):
    """Judge every source example again after each rewrite that changes it."""

    def _judge(self, part: int) -> None:
        catalog = checks._catalog_languages()
        no_diagnostics = RunResult((), "completed", 0, stdout=b"")
        self.enterContext(mock.patch.object(python_types, "run", return_value=no_diagnostics))
        for name, fixture in _parts()[part].items():
            for way in WAYS:
                commits = tuple((message, rewrite_files(files, way)) for message, files in fixture.commits)
                if commits == fixture.commits or _adds_what_is_measured(fixture, way):
                    continue
                with self.subTest(name=name, way=way):
                    rewritten = replace(fixture, commits=commits)
                    _outcome, problem = checks._judge_fixture(rewritten, catalog, checks._run_this_gate)
                    self.assertIsNone(problem)


def _part_test(part: int) -> Callable[[CatalogRewriteTests], None]:
    return lambda case: case._judge(part)


for _part in range(len(_MISSED_IN_A_BLOCK)):
    setattr(CatalogRewriteTests, f"test_rewritten_examples_{_part:02d}", _part_test(_part))
