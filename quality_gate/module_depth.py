"""Measure the names each production file gives other files."""
from __future__ import annotations

import itertools
from collections import defaultdict
from collections.abc import Callable, Iterator, Mapping
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from functools import cached_property
from operator import attrgetter
from pathlib import Path
from typing import NamedTuple

from . import languages, module_graph, policy
from .adapter_core import (
    AdapterContext, AdapterDescriptor, ProfileRule, CatalogRule, run_readers, skip_language,
)
from .files import (
    DynamicEvaluation, InventoryClasses, Repository, Source, SourceLanguage, partition_languages,
)
from .gate_result import CheckOutcome, CheckResult, CheckRun, FindingDocument, ResultField
from .graph_evidence import DependencyEvidence
from .guidance import AdapterGuidance
from .policy import Layer
from .shape import BaseSources, read_shapes

_STANDARD_BOUND = 18
_BOUND_RULE = "bound"
_MOVE_RULE = "move"


def _parse_spec(
    _raw: policy.RawTable, _root: Path, _path: Path, _key: str,
) -> policy.ParsedSpec:
    """Give the fixed bound a production file's used names may not exceed."""
    return policy.ParsedSpec(None, "module-depth/1", ("static",), threshold=_STANDARD_BOUND)


type _Binding = tuple[str, str, str]


@dataclass(frozen=True)
class _ProductionFile:
    path: str
    language: str
    definitions: set[_Binding]
    spelled: Mapping[str, list[languages.CallSite]]
    origins: AbstractSet[tuple[str, str]] | None
    unresolved_uses: tuple[DynamicEvaluation, ...]

    @cached_property
    def interface(self) -> set[_Binding]:
        """Keep the definitions at module level, the only ones that another file can name."""
        return {binding for binding in self.definitions if not binding[1]}

    @property
    def bindings(self) -> set[tuple[str, _Binding]]:
        """Identify the module-level definitions by language, to match them across revisions."""
        return {(self.language, binding) for binding in self.interface}

    def spelled_by(self, caller: _ProductionFile) -> set[_Binding]:
        """Find the module-level bindings of this file that the caller's uses spell."""
        if caller.language != self.language:
            return set()
        return {
            binding for binding in self.interface
            if any(site.reaches(binding[0]) for site in caller.spelled.get(binding[2], ()))
        }


def _production_file(
    path: str, index: languages.FileIndex[languages.FunctionShape], language: str,
) -> _ProductionFile:
    spelled: dict[str, list[languages.CallSite]] = defaultdict(list)
    for site in (*index.calls, *index.references):
        spelled[site.name].append(site)
    return _ProductionFile(
        path, language, index.bindings(SourceLanguage(language)),
        spelled, index.origins, index.unresolved_uses,
    )


def _production_paths(context: AdapterContext, classes: InventoryClasses) -> list[str]:
    return sorted(set(classes.code_paths) - context.test_paths)


def _read_languages(context: AdapterContext) -> dict[str | None, list[str]]:
    classes = context.classes
    assert isinstance(classes, InventoryClasses)
    return partition_languages({
        path: classes.languages.get(path) for path in _production_paths(context, classes)
    })


def _collect_shapes(
    context: AdapterContext, classes: InventoryClasses, refusals: dict[str, str],
    evidence: DependencyEvidence,
) -> dict[str, _ProductionFile]:
    """Read production shapes, recording refused files apart from those whose language has no reader."""
    classified = context.registered_languages(_production_paths(context, classes))
    driver_for: Callable[[str | None], languages.ShapeDriver] = languages.Languages(
        context.language_drivers,
    ).reader("shape_facts")
    edge_driver_for = module_graph.edge_driver(context.language_drivers)

    def reader_for(language: str) -> languages.ShapeDriver:
        edge_driver_for(language)
        return driver_for(language)

    def read(
        language: str, reader: languages.ShapeDriver, paths: list[str],
    ) -> Iterator[tuple[str, _ProductionFile]]:
        sources: dict[str, bytes] = {}
        for path in paths:
            if path in refusals:
                continue
            try:
                sources[path] = (context.root / path).read_bytes()
            except OSError as error:
                refusals[path] = f"{path}: {error}"
        request = languages.ShapeSources(
            context.root, sources, python_import_roots=context.config.python_import_roots,
            loads=evidence.loads,
        )
        for path, index in read_shapes(reader, request, refusals).items():
            yield path, _production_file(path, index, language)

    return dict(run_readers(partition_languages(classified), reader_for, read, missing=skip_language))


@dataclass(frozen=True)
class _NameUsers:
    files: Mapping[str, _ProductionFile]
    naming: Mapping[str, AbstractSet[str]]

    @cached_property
    def users(self) -> Mapping[str, Mapping[str, set[str]]]:
        """Map each file's names that other production files use to those files."""
        users: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
        for source, caller in self.files.items():
            for target, name in self._spelled(caller) if caller.origins is None else caller.origins:
                if target != source:
                    users[target][name].add(source)
        return users

    def _spelled(self, caller: _ProductionFile) -> Iterator[tuple[str, str]]:
        """Resolve global names by their spelling in the files that the caller depends on."""
        for target in self.naming.get(caller.path, ()):
            for _namespace, _scope, name in self.files[target].spelled_by(caller):
                yield target, name


def _measure_graph(context: AdapterContext) -> tuple[_NameUsers, list[str]]:
    classes = context.classes
    assert isinstance(classes, InventoryClasses)
    sources = context.registered_languages(sorted(classes.code_paths))
    extraction = module_graph.read_graph(context, sources, module_graph.GraphExecution(
        evidence_dir=context.evidence_dir, drivers=context.language_drivers,
    ))
    refusals = {
        row["file"]: f"{row['file']}: {row['line']}: {row['message']}"
        for row in extraction.evidence.reader_refusals
    }
    files = _collect_shapes(context, classes, refusals, extraction.evidence)
    naming: dict[str, set[str]] = defaultdict(set)
    for edge in extraction.edges:
        if edge.uses_names and files.keys() >= {edge.source, edge.target}:
            naming[edge.source].add(edge.target)
    return _NameUsers(files, naming), list(refusals.values())


def _base_blobs(context: AdapterContext, changed: AbstractSet[str], base: str) -> dict[str, bytes]:
    """Read the changed files that the base tree held, deleted files included, without its test files."""
    sources = BaseSources(context.root, base)
    blobs = {path: sources.blob(path) for path in sorted(changed & sources.regular_paths)}
    return {
        path: blob for path, blob in blobs.items()
        if not InventoryClasses.is_test(Source.of_blob(path, blob).file_class(
            path, discovery=context.config.discovery,
        ))
    }


def _base_files(context: AdapterContext, blobs: Mapping[str, bytes]) -> dict[str, _ProductionFile]:
    """Read the shapes of base sources in every language that has a reader."""
    classified = {path: Source.of_blob(path, blob).language for path, blob in blobs.items()}
    driver_for: Callable[[str | None], languages.ShapeDriver] = languages.Languages(
        context.language_drivers,
    ).reader("shape_facts")

    def read(
        language: str | None, reader: languages.ShapeDriver, paths: list[str],
    ) -> Iterator[tuple[str, _ProductionFile]]:
        assert language is not None
        indexes = reader(languages.ShapeSources(
            context.root, {path: blobs[path] for path in paths},
            python_import_roots=context.config.python_import_roots,
        ))
        for path, index in indexes.items():
            yield path, _production_file(path, index, language)

    return dict(run_readers(partition_languages(classified), driver_for, read, missing=skip_language))


def _bindings(files: Mapping[str, _ProductionFile], path: str) -> set[tuple[str, _Binding]]:
    return files[path].bindings if path in files else set()


def _moved_users(
    graph: _NameUsers, before: Mapping[str, _ProductionFile], changed: AbstractSet[str],
) -> Mapping[str, Mapping[str, set[str]]]:
    """Map each base file's names that moved into other changed files to the files that use them."""
    added = {path: _bindings(graph.files, path) - _bindings(before, path) for path in changed}
    moved: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    for source in before:
        removed = _bindings(before, source) - _bindings(graph.files, source)
        for target, new in added.items():
            for _language, (_namespace, _scope, name) in removed & new:
                if users := graph.users.get(target, {}).get(name, set()) - {source}:
                    moved[source][name] |= users
    return moved


class _Measured(NamedTuple):
    findings: list[FindingDocument]
    refusals: list[str]
    unresolved_uses: tuple[DynamicEvaluation, ...]


def _bound_finding(
    path: str, own: Mapping[str, set[str]], moved: Mapping[str, set[str]], check: policy.CheckDef,
) -> FindingDocument | None:
    """Name a file whose names used by other files, with those this change moved out, exceed the bound."""
    assert check.threshold is not None
    users = {name: own.get(name, set()) | moved.get(name, set()) for name in own.keys() | moved.keys()}
    if len(users) <= check.threshold:
        return None
    widest = sorted(users.items(), key=lambda item: (-len(item[1]), item[0]))
    listed = "; ".join(f"{name} ({', '.join(sorted(files))})" for name, files in widest)
    rule, counted = (_BOUND_RULE, "") if len(own) > check.threshold else (
        _MOVE_RULE, f", {len(users) - len(own)} of them moved out by this change",
    )
    return {
        ResultField.SUBJECT: path, "file": path, "count": len(users), "bound": check.threshold,
        "names": [{"name": name, "files": sorted(files)} for name, files in widest],
        "message": f"file {path} has {len(users)} names used by other files{counted}, "
                   f"over the bound {check.threshold:g}: {listed}",
        "rule": f"{ADAPTER.name}/{rule}",
        ResultField.BLOCKING: True,
    }


def _measure(context: AdapterContext) -> _Measured:
    graph, refusals = _measure_graph(context)
    judged = context.base_override
    if judged.error is not None:
        raise judged.error
    moved: Mapping[str, Mapping[str, set[str]]] = {}
    if judged.base is not None:
        base, repository = judged.base.commit, Repository(context.root)
        changed = {
            *repository.live_diff_paths(base, "module-depth diff"),
            *repository.untracked_files(),
        }
        moved = _moved_users(graph, _base_files(context, _base_blobs(context, changed, base)), changed)
    findings = [
        finding for path in sorted(graph.users.keys() | moved.keys())
        if (finding := _bound_finding(
            path, graph.users.get(path, {}), moved.get(path, {}), context.check,
        )) is not None
    ]
    unresolved_uses = itertools.chain.from_iterable(file.unresolved_uses for file in graph.files.values())
    return _Measured(findings, refusals, tuple(sorted(unresolved_uses, key=attrgetter("path", "line"))))


def _summary(check: policy.CheckDef, findings: list[FindingDocument]) -> str:
    return f"{len(findings)} files over the bound {check.threshold:g}"


def _run(context: AdapterContext) -> CheckResult:
    run = CheckRun(context.check, context.prefix)
    try:
        findings, refusals, unresolved_uses = _measure(context)
    except (policy.GateError, OSError, ValueError, RecursionError) as error:
        return run.failed(error)
    reason = _summary(context.check, findings)
    outcome = CheckOutcome.FAIL if findings else CheckOutcome.PASS
    result = run.result(outcome, findings=findings, reason=reason)
    result.summary = f"module-depth: {reason}"
    result.unmeasured_sites = unresolved_uses
    run.refuse_sources(result, refusals)
    return result


_COMPARISON = "names moved from a base file to another file and still used by other files"


ADAPTER = AdapterDescriptor(
    "module_depth",
    (),
    _parse_spec,
    _run,
    runs_suite=False,
    judges_tests=False,
    judges_non_code=False,
    measures="tree",
    compares=_COMPARISON,
    profile_rule=ProfileRule(
        _STANDARD_BOUND, "shape_facts", required=False,
        threshold_reason=(
            "owner 12-18: the 90th percentile, 18.5, of the resolved used module-level names of each "
            "of the 116 production files of the gate at 93aabf7 and the harness at b3058fe, rounded down"
        ),
        spread_rules={"threshold": "module_depth/move"},
    ),
    read_languages=_read_languages,
    can_skip_empty_selection=lambda _context: False,
    layer=Layer.INTERFACE,
    guidance=AdapterGuidance(
        principle="Keep the names other files must know few.",
        fixes=(
            "Restore the language reader or its required inputs when measurement is unavailable.",
            "Delete names no caller needs, and move a name with one using file into that file.",
            "Replace several names that callers use together with one that does the whole job.",
        ),
        refused=(
            "Treating unavailable source evidence as a measured interface of zero.",
            "Moving names into another file that the same callers then use.",
        ),
        limits=(
            'Dynamic access, such as getattr with a computed name, is not counted.',
            'A Python name whose bindings give no single source is not measured, and the check '
            'does not pass.',
            "A loaded module's uses are not counted when they pass through a function's return "
            'value or a container, and neither is a subscript of the namespace runpy.run_path '
            'returns.',
            'The move rule judges one change and does not catch a split landed in one change '
            'and followed by growth in a later one, nor a definition renamed while it moves.',
            'Test files contribute neither definitions nor uses.',
            'A language without a dependency graph reader leaves its files unmeasured.',
        ),
    ),
    rules=(
        *CatalogRule.catalog(("python", "lisp", "bash"), _BOUND_RULE),
        *CatalogRule.catalog(
            ("python", "lisp", "bash"), _MOVE_RULE,
            compares=_COMPARISON, comparison_only=True,
        ),
    ),
)
