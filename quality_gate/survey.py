"""Derive a repository map from the tracked files in a Git work tree."""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from . import checks, gate_result, policy
from .adapters import ADAPTERS, language_drivers, measure_history, public_definition_names, survey_graph_check
from .files import (
    SOURCE_LANGUAGE_BY_SUFFIX,
    CheckScope,
    DiffBaseOverride,
    InventoryClasses,
    git,
    read_regular,
    require_complete_reads,
    source_language,
    split_nul,
)
from .guidance import load_guidance, run_guidance
from .runner import COMPLETED, EXECUTION_ERROR, scratch_run, temporary_directory

_GRAPH = "module-graph"
_OTHER = "other"
_POLICY_FILE = "quality-gate.toml"
_GLOB_LITERALS = str.maketrans({"[": "[[]", "*": "[*]", "?": "[?]"})


def _survey_policy(root: Path, classified: dict[str, str], code: dict[str, str]) -> policy.Config:
    languages = sorted(set(code.values()))
    classes = {
        name: policy.ClassDef(name=name, code=True, description=name, checks=(_GRAPH,))
        for name in languages
    }
    classes[_OTHER] = policy.ClassDef(name=_OTHER, code=False, description="Other tracked files", checks=())
    path = root / _POLICY_FILE
    check = survey_graph_check(root, path, languages)
    digest = hashlib.sha256(json.dumps([check.metric_version, classified], sort_keys=True).encode())
    return policy.Config(
        path=path, root=root, schema=policy.SUPPORTED_SCHEMA,
        classes=classes, rules=tuple(
            policy.Rule(index, name.translate(_GLOB_LITERALS), language, "tracked file")
            for index, (name, language) in enumerate(classified.items())
        ),
        max_bytes=policy.DEFAULT_MAX_BYTES, checks={_GRAPH: check},
        modules={}, modules_declared=False,
        capabilities={}, policy_sha256=digest.hexdigest(), history=policy.survey_history(path),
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


def _inventory_row(root: Path, path: str, classes: InventoryClasses) -> dict[str, str | int | bool | None]:
    if path in classes.gitlinks:
        kind, lines = "gitlink", None
    elif path == _POLICY_FILE:
        kind, lines = "unmeasured", None
    else:
        kind, lines = _file_size(root, path)
    return {
        gate_result.PATH_FIELD: path, "class": classes[path], "lines": lines, gate_result.KIND_FIELD: kind,
        "code": path in classes.code_paths,
    }


def _inventory_result(root: Path, classes: InventoryClasses) -> gate_result.CheckResult:
    return gate_result.CheckResult(
        id=policy.INVENTORY, kind=policy.INVENTORY, enforcement="enforced",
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
    sources = {path: source_language(root / path, path) for path in code}
    return config, InventoryClasses(
        classified, sources, tracked, gitlinks=gitlinks,
        code_classes=frozenset(code.values()),
    )


def _external_scratch(root: Path) -> tempfile.TemporaryDirectory[str]:
    failure = None
    for candidate in (root.parent, Path.home()):
        parent = candidate.resolve()
        if not parent.is_relative_to(root):
            try:
                return temporary_directory(prefix="qg-survey-", dir=parent)
            except OSError as error:
                failure = error
    message = f"{root}: survey requires writable scratch outside the Git work tree"
    raise policy.UsageError(message) from failure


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


def _survey_document(
    root: Path, progress: checks.CheckProgress,
) -> tuple[gate_result.RunDocument, InventoryClasses]:
    progress.start(policy.INVENTORY)
    config, classes = _survey_inventory(root)
    inventory = _inventory_result(root, classes)
    progress.done(inventory)
    catalog = load_guidance(ADAPTERS)
    graph, = checks.run_policy_checks(
        workspace=checks.CheckInventory(
            root=root, config=config, files=list(classes), classes=classes, inventory_code=0,
        ),
        selection=checks.CheckSelectionPlan(base_override=DiffBaseOverride()),
        progress=progress,
    )
    results = [inventory, graph]
    decision = gate_result.decision(results)
    document = gate_result.run_document(root, config.policy_sha256)
    document.update(gate_result.RunDocument(
        decision=decision, state=decision, classes={},
        checks=[result.to_json() for result in results],
        guidance=run_guidance(catalog, (result.adapter for result in results)),
    ))
    gate_result.add_scope(document, CheckScope("full"))
    document["history"] = measure_history(root, config.history, document["revision"], results)
    return document, classes


def command_survey(root: Path, map_path: str, *, progress: bool = False) -> int:
    """Measure the derived module graph and write a survey snapshot."""
    events = checks.CheckProgress(enabled=progress)
    events.plan([policy.INVENTORY, _GRAPH])
    try:
        with _survey_scratch(root):
            document, classes = _survey_document(root, events)
            definitions = {
                path: public_definition_names(root, path, classes[path])
                for path in sorted(classes.code_paths)
            }
            projection = gate_result.project_repository_map(
                json.dumps(document, allow_nan=False), checks.DECISION_MESSAGES,
                adapters=ADAPTERS, survey_definitions=definitions,
            )
        require_complete_reads()
        gate_result.write_repository_map(map_path, projection)
    except policy.GateError:
        events.end(EXECUTION_ERROR)
        raise
    events.end(document["decision"])
    return 0
