"""Derive a repository map from the tracked files in a Git work tree."""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
from collections import defaultdict
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from . import checks, gate_result, policy
from .adapters import ADAPTERS, language_drivers, public_definition_count, survey_graph_check
from .files import (
    SOURCE_LANGUAGE_BY_SUFFIX,
    CheckScope,
    DiffBaseOverride,
    InventoryClasses,
    git,
    read_regular,
    source_language,
    split_nul,
)
from .runner import COMPLETED, scratch_run, temporary_directory

_GRAPH = "module-graph"
_OTHER = "other"
_POLICY_FILE = "quality-gate.toml"
_GLOB_LITERALS = str.maketrans({"[": "[[]", "*": "[*]", "?": "[?]"})


def _module_members(code: dict[str, str]) -> dict[str, list[str]]:
    groups: dict[str, list[str]] = defaultdict(list)
    for path in code:
        first, separator, _ = path.partition("/")
        groups[first if separator else "root"].append(path)
    return groups


def _module_patterns(paths: list[str]) -> tuple[str, ...]:
    patterns: dict[str, None] = {}
    for path in paths:
        first, separator, _ = path.partition("/")
        pattern = first.translate(_GLOB_LITERALS) + ("/*" if separator else "")
        patterns[pattern] = None
    return tuple(patterns)


def _survey_policy(root: Path, classified: dict[str, str], code: dict[str, str]) -> policy.Config:
    languages = sorted(set(code.values()))
    classes = {
        name: policy.ClassDef(name=name, code=True, description=name, checks=(_GRAPH,))
        for name in languages
    }
    classes[_OTHER] = policy.ClassDef(name=_OTHER, code=False, description="Other tracked files", checks=())
    groups = _module_members(code)
    modules = {
        name: policy.ModuleDef(
            files=_module_patterns(paths), entry_points=tuple(paths),
            allowed_dependencies=tuple(sorted(groups.keys() - {name})),
        )
        for name, paths in groups.items()
    }
    path = root / _POLICY_FILE
    check = survey_graph_check(root, path, languages)
    digest = hashlib.sha256(json.dumps([check.metric_version, classified], sort_keys=True).encode())
    return policy.Config(
        path=path, root=root, schema=policy.SUPPORTED_SCHEMA,
        code_patterns=tuple(path.translate(_GLOB_LITERALS) for path in code), code_shebangs=(),
        classes=classes, rules=tuple(
            policy.Rule(index, name.translate(_GLOB_LITERALS), language, "tracked file")
            for index, (name, language) in enumerate(classified.items())
        ),
        max_bytes=policy.DEFAULT_MAX_BYTES, checks={_GRAPH: check},
        required_tiers=(), not_applicable=(), modules=modules, modules_declared=True,
        capabilities={}, policy_sha256=digest.hexdigest(),
    )


def _file_size(root: Path, path: str) -> tuple[str, int | None]:
    try:
        raw = read_regular(root, path)
    except policy.GateError:
        return "unmeasured", None
    if raw is None:
        return "not_regular", None
    if b"\x00" in raw:
        return "binary", None
    return "text", raw.count(b"\n")


def _inventory_row(root: Path, path: str, classes: InventoryClasses) -> dict[str, str | int | None]:
    if path in classes.gitlinks:
        kind, lines = "gitlink", None
    elif path == _POLICY_FILE:
        kind, lines = "unmeasured", None
    else:
        kind, lines = _file_size(root, path)
    return {
        gate_result.PATH_FIELD: path, "class": classes[path], "lines": lines, gate_result.KIND_FIELD: kind,
    }


def _inventory_result(root: Path, classes: InventoryClasses) -> gate_result.CheckResult:
    return gate_result.CheckResult(
        id=policy.INVENTORY, kind=policy.INVENTORY, tier=None, enforcement="enforced",
        adapter=policy.INVENTORY, evidence=(), metric_version="inventory/1",
        outcome=gate_result.PASS, execution=COMPLETED, duration_seconds=0, budget_seconds=None,
        measurement=gate_result.measurement_payload({
            policy.INVENTORY: [_inventory_row(root, path, classes) for path in classes],
        }),
    )


def _tracked_paths(root: Path) -> tuple[set[str], set[str]]:
    entries = split_nul(git(root, ["ls-files", "--stage", "-z"], "survey file enumeration"))
    tracked = set()
    gitlinks = set()
    for entry in entries:
        metadata, _, path = entry.partition("\t")
        tracked.add(path)
        if metadata.startswith("160000 "):
            gitlinks.add(path)
    return tracked, gitlinks


def _source_suffixes() -> dict[str, str]:
    supported = {name for name, driver in language_drivers().items() if driver.module_edges is not None}
    return {
        suffix: language for suffix, language in SOURCE_LANGUAGE_BY_SUFFIX.items() if language in supported
    }


def _survey_inventory(root: Path) -> tuple[policy.Config, InventoryClasses]:
    tracked, gitlinks = _tracked_paths(root)
    suffixes = _source_suffixes()
    code = {
        path: suffixes[suffix] for path in sorted(tracked - gitlinks)
        if (suffix := Path(path).suffix.lower()) in suffixes
    }
    classified = {path: code.get(path, _OTHER) for path in sorted(tracked)}
    config = _survey_policy(root, classified, code)
    sources = {path: source_language(root / path, path, config) for path in code}
    return config, InventoryClasses(classified, sources, tracked, gitlinks=gitlinks)


def _external_scratch(root: Path) -> tempfile.TemporaryDirectory[str]:
    for candidate in (root.parent, Path.home()):
        parent = candidate.resolve()
        if not parent.is_relative_to(root):
            try:
                return temporary_directory(prefix="qg-survey-", dir=parent)
            except OSError:
                continue
    raise policy.UsageError(f"{root}: survey requires writable scratch outside the Git work tree")


@contextmanager
def _survey_scratch(root: Path) -> Iterator[None]:
    previous = os.environ.get("TMPDIR")
    parent = Path(previous or tempfile.gettempdir()).resolve()
    if not parent.is_relative_to(root):
        with scratch_run():
            yield
        return
    with _external_scratch(root) as scratch:
        os.environ["TMPDIR"] = scratch
        try:
            with scratch_run():
                yield
        finally:
            if previous is None:
                os.environ.pop("TMPDIR", None)
            else:
                os.environ["TMPDIR"] = previous


def _survey_document(root: Path, config: policy.Config, classes: InventoryClasses) -> gate_result.RunDocument:
    graph, = checks.run_policy_checks(
        workspace=checks.CheckInventory(
            root=root, config=config, files=list(classes), classes=classes, inventory_code=0,
        ),
        selection=checks.CheckSelectionPlan(base_override=DiffBaseOverride()),
    )
    results = [_inventory_result(root, classes), graph]
    decision = gate_result.decision(results, [])
    identity = gate_result.consumer_identity(root)
    document = gate_result.RunDocument(
        schema=3, gate_version=gate_result.gate_version(),
        revision=identity["revision"], dirty=identity["dirty"], policy_sha256=config.policy_sha256,
        decision=decision, state=decision, checks=[result.to_json() for result in results], obligations=[],
    )
    gate_result.add_scope(document, CheckScope("full"))
    return document


def command_survey(root: Path, map_path: str) -> int:
    """Measure the derived module graph and write a survey snapshot."""
    with _survey_scratch(root):
        config, classes = _survey_inventory(root)
        document = _survey_document(root, config, classes)
        definitions = {
            path: public_definition_count(root, path, classes[path]) for path in sorted(classes.code_paths)
        }
        projection = gate_result.project_repository_map(
            json.dumps(document, allow_nan=False), checks.DECISION_MESSAGES,
            adapters=ADAPTERS, survey_definitions=definitions,
        )
    gate_result.write_repository_map(map_path, projection)
    return 0
