"""Measure the names each production file gives other files."""
from __future__ import annotations

from collections import defaultdict
import sys
from collections.abc import Callable, Iterable, Mapping
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, replace
from functools import cached_property
from pathlib import Path

from . import languages, module_graph, policy
from .adapter_core import (
    AdapterContext, AdapterDescriptor, ProfileRule, CatalogRule, declared_reader, optional_driver,
)
from .files import (
    InventoryClasses, Repository, Source, SourceLanguage, partition_languages,
    source_languages,
)
from .gate_result import CheckOutcome, CheckResult, CheckRun, FindingDocument, ResultField
from .guidance import AdapterGuidance
from .policy import Layer
from .shape import BaseSources

_STANDARD_BOUND = 18


def standard_bound() -> int:
    """Return the standard module-depth bound the adapter enforces."""
    return _STANDARD_BOUND
_BOUND_RULE = "bound"
_MOVE_RULE = "move"


def _parse_spec(
    raw: policy.RawTable, _root: Path, path: Path, key: str,
) -> policy.ParsedSpec:
    """Read the bound a production file's used names may not exceed."""
    table = policy.PolicyTable(raw, path, key)
    threshold = table.integer("threshold", standard_bound(), minimum=0)
    return policy.ParsedSpec(None, "module-depth/1", ("static",), threshold=threshold)


type _Binding = tuple[str, str, str]


@dataclass(frozen=True)
class _ProductionFile:
    path: str
    language: str
    lines: int
    definitions: set[_Binding]
    value_count: int
    spelled: Mapping[str, list[languages.CallSite]]
    origins: AbstractSet[tuple[str, str]] | None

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

    def used_by(self, caller: _ProductionFile) -> set[_Binding]:
        """Find the bindings that the caller's uses resolve to; a global name resolves by its spelling."""
        if caller.origins is None:
            return self.spelled_by(caller)
        return {binding for binding in self.interface if (self.path, binding[2]) in caller.origins}


def _production_file(
    path: str, source: bytes, index: languages.FileIndex[languages.FunctionShape], language: str,
) -> _ProductionFile:
    spelled: dict[str, list[languages.CallSite]] = defaultdict(list)
    for site in (*index.calls, *index.references):
        spelled[site.name].append(site)
    return _ProductionFile(
        path, language, len(source.splitlines()), index.bindings(SourceLanguage(language)),
        len(set(index.values)), spelled, index.origins,
    )


def _production_paths(context: AdapterContext, classes: InventoryClasses) -> list[str]:
    return sorted(set(classes.code_paths) - context.test_paths)


def _read_languages(context: AdapterContext) -> dict[str | None, list[str]]:
    classes = context.classes
    assert isinstance(classes, InventoryClasses)
    return partition_languages({
        path: classes.languages.get(path) for path in _production_paths(context, classes)
    })


def _read_sources(root: Path, paths: Iterable[str], refusals: dict[str, str]) -> dict[str, bytes]:
    """Read files without a recorded refusal and record each filesystem error as a refusal."""
    sources: dict[str, bytes] = {}
    for path in paths:
        if path in refusals:
            continue
        try:
            sources[path] = (root / path).read_bytes()
        except OSError as error:
            refusals[path] = f"{path}: {error}"
    return sources


def _read_shapes(
    reader: languages.ShapeDriver, request: languages.ShapeSources, refusals: dict[str, str],
) -> Mapping[str, languages.FileIndex[languages.FunctionShape]]:
    """Read shapes, recording files the shape reader refuses alongside their reasons."""
    try:
        return reader(request)
    except ValueError:
        kept = dict(request.contents)
        for path, source in request.contents.items():
            try:
                reader(replace(request, contents={path: source}))
            except ValueError as refusal:
                refusals[path] = f"{path}: {refusal}"
                del kept[path]
        return reader(replace(request, contents=kept))


def _collect_shapes(
    context: AdapterContext, classes: InventoryClasses, refusals: dict[str, str],
) -> dict[str, _ProductionFile]:
    """Read production shapes, recording refused files apart from those whose language has no reader."""
    classified = source_languages(context.root, _production_paths(context, classes), classes)
    driver_for: Callable[[str | None], languages.ShapeDriver] = languages.Languages(
        context.language_drivers,
    ).reader("shape_facts")
    edge_driver_for = module_graph.edge_driver(context.language_drivers)
    files: dict[str, _ProductionFile] = {}
    for language, paths in partition_languages(classified).items():
        reader = optional_driver(driver_for, language)
        if reader is None or optional_driver(edge_driver_for, language) is None:
            continue
        assert language is not None
        sources = _read_sources(context.root, paths, refusals)
        request = languages.ShapeSources(
            context.root, sources, suites=context.test_paths,
            python_import_roots=context.config.python_import_roots,
        )
        indexes = _read_shapes(reader, request, refusals)
        files.update({
            path: _production_file(path, sources[path], index, language)
            for path, index in indexes.items() if not index.is_test
        })
    return files


@dataclass(frozen=True)
class _NameUsers:
    files: Mapping[str, _ProductionFile]
    naming: Mapping[str, AbstractSet[str]]

    @cached_property
    def users(self) -> Mapping[str, Mapping[str, set[str]]]:
        """Map each file's names that other production files use to those files."""
        users: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
        for source, targets in self.naming.items():
            for target in targets - {source}:
                for _namespace, _scope, name in self.files[target].used_by(self.files[source]):
                    users[target][name].add(source)
        return users


def _measure_graph(context: AdapterContext) -> tuple[_NameUsers, list[str]]:
    classes = context.classes
    assert isinstance(classes, InventoryClasses)
    sources = context.registered_languages(sorted(classes.code_paths))
    extraction = module_graph.read_graph(context, sources, module_graph.GraphExecution(
        evidence_dir=context.evidence_dir, driver_for=module_graph.edge_driver(context.language_drivers),
    ))
    refusals = {
        row["file"]: f"{row['file']}: {row['line']}: {row['message']}"
        for row in extraction.evidence.reader_refusals
    }
    files = _collect_shapes(context, classes, refusals)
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
    files: dict[str, _ProductionFile] = {}
    classified = {path: Source.of_blob(path, blob).language for path, blob in blobs.items()}
    for language, paths in partition_languages(classified).items():
        reader: languages.ShapeDriver | None = declared_reader(
            context.language_drivers, "shape_facts", language,
        )
        if reader is None:
            continue
        assert language is not None
        indexes = reader(languages.ShapeSources(
            context.root, {path: blobs[path] for path in paths},
            python_import_roots=context.config.python_import_roots,
        ))
        files.update({
            path: _production_file(path, blobs[path], index, language) for path, index in indexes.items()
        })
    return files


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


def _measure(context: AdapterContext) -> tuple[list[FindingDocument], list[str]]:
    graph, refusals = _measure_graph(context)
    judged = context.base_override
    if judged.error is not None:
        raise judged.error
    moved: Mapping[str, Mapping[str, set[str]]] = {}
    if judged.base is not None:
        base, repository = judged.base.commit, Repository(context.root)
        changed = {
            *repository.live_diff_paths(base, "module-depth diff", include_deleted=True),
            *repository.untracked_files(),
        }
        moved = _moved_users(graph, _base_files(context, _base_blobs(context, changed, base)), changed)
    findings = [
        finding for path in sorted(graph.users.keys() | moved.keys())
        if (finding := _bound_finding(
            path, graph.users.get(path, {}), moved.get(path, {}), context.check,
        )) is not None
    ]
    return findings, refusals


def _summary(check: policy.CheckDef, findings: list[FindingDocument]) -> str:
    return f"{len(findings)} files over the bound {check.threshold:g}"


def _run(context: AdapterContext) -> CheckResult:
    run = CheckRun(context.check, context.prefix)
    try:
        findings, refusals = _measure(context)
    except (policy.GateError, OSError, ValueError, RecursionError) as error:
        return run.failed(error)
    for finding in findings:
        print(f"{context.prefix}: {finding['rule']}: {finding['message']}", file=sys.stderr)
    reason = _summary(context.check, findings)
    outcome = CheckOutcome.FAIL if findings else CheckOutcome.PASS
    print(f"{context.prefix}: {reason}", file=sys.stderr)
    result = run.result(outcome, findings=findings, reason=reason)
    run.refuse_sources(result, refusals)
    return result


ADAPTER = AdapterDescriptor(
    "module_depth",
    ("threshold",),
    _parse_spec,
    _run,
    runs_suite=False,
    judges_tests=False,
    judges_non_code=False,
    measures="tree",
    profile_rule=ProfileRule(
        _STANDARD_BOUND, "shape_facts", required=False,
        threshold_reason=(
            "owner 12-18: the 90th percentile, 18.5, of the resolved used module-level names of each "
            "of the 116 production files of the gate at 93aabf7 and the harness at b3058fe, rounded down"
        ),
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
    ),
    rules=CatalogRule.catalog(("python", "lisp", "bash"), _BOUND_RULE, _MOVE_RULE),
)
