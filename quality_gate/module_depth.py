"""Measure the names each production file gives other files, and the size and parts of declared modules."""
from __future__ import annotations

import sys
import time
from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field, replace
from enum import StrEnum
from functools import cached_property
from pathlib import Path
from typing import NotRequired, TypedDict

from . import languages, module_graph, policy
from .graph_evidence import (
    DependencyGraph, Direction, ImportBinding, UnresolvedDiagnostic,
)
from .guidance import AdapterGuidance
from .adapter_core import AdapterContext, AdapterDescriptor, ProfileRule, catalog_rules, declared_reader
from .files import (
    InventoryClasses, MeasurementUnavailableError, blob_language, live_diff_paths, matching_rules,
    partition_languages, source_languages, untracked_files,
)
from .gate_result import (
    BLOCKING_FIELD, FAIL, PASS, SUBJECT_FIELD, CheckResult, FindingDocument, check_result,
    measurement_payload, ratchet_error, refuse_sources,
)
from .shape import BaseSources

_STANDARD_BOUND = 18
_OWN_SOURCE = f"{Path(__file__).parent.name}/{Path(__file__).name}"
_SHOWN_FILES = 5
_SPLIT_FIX = "declare each part as its own module, or connect them through a real dependency"


class _ModuleDepth(TypedDict):
    module: str
    files: int | None
    lines: int | None
    definitions: int | None
    interface: int | None
    values: int | None
    depth: float | None
    parts: int | None


class _GapRow(TypedDict):
    file: str
    line: int
    module: str | None
    kind: str
    operand: str | None
    reason: str
    message: str
    possible_targets: list[str]
    withheld: list[str]


class _DepthPayload(TypedDict):
    modules: list[_ModuleDepth]
    gaps: NotRequired[list[_GapRow]]


class _Withheld(StrEnum):
    INTERFACE = "interface"
    DEPTH = "depth"
    PARTS = "parts"
    SPLIT = "split"


@dataclass(frozen=True)
class _Part:
    """Hold one connected group of a module's production files and whether another module reaches it."""
    files: tuple[str, ...]
    used: bool

    def text(self, number: int) -> str:
        """Label the part by its number, or as unused, and list its first files with a count of the rest."""
        shown = ", ".join(self.files[:_SHOWN_FILES])
        hidden = len(self.files) - _SHOWN_FILES
        listed = f"{shown} and {hidden} more" if hidden > 0 else shown
        return f"part {number}: {listed}" if self.used else f"unused: {listed}"


@dataclass(frozen=True)
class _Dependencies:
    """Hold the files each file names, the files reached in other modules and the links within modules."""
    reach: Mapping[str, AbstractSet[str]]
    naming: Mapping[str, AbstractSet[str]]
    links: DependencyGraph

    @cached_property
    def used(self) -> AbstractSet[str]:
        """Collect the files another module's file reaches."""
        return {target for targets in self.reach.values() for target in targets}

    def parts(self, paths: list[str]) -> list[_Part]:
        """Group a module's production files into parts joined by its own dependency edges, used first."""
        unvisited = set(paths)
        parts: list[_Part] = []
        for path in sorted(paths):
            if path not in unvisited:
                continue
            part: set[str] = set()
            grown = {path}
            while grown != part:
                part = grown
                dependencies = self.links.reachable(part, Direction.FORWARD)
                grown = self.links.reachable(dependencies, Direction.REVERSE)
            unvisited.difference_update(part)
            parts.append(_Part(tuple(sorted(part)), not part.isdisjoint(self.used)))
        return sorted(parts, key=lambda part: not part.used)


@dataclass
class _ModuleSize:
    paths: list[str] = field(default_factory=list)
    lines: int = 0
    definitions: int = 0
    interface: int = 0
    measured: bool = True
    values: int = 0
    withheld: set[_Withheld] = field(default_factory=set)

    def visible[Measurement](self, measurement: _Withheld, value: Measurement) -> Measurement | None:
        """Return a measurement only when every resolution gives it the same value."""
        return None if measurement in self.withheld else value

    def report(self, name: str, parts: list[_Part]) -> _ModuleDepth:
        """Report measured production size and interface, including unresolved measurements."""
        if not self.measured:
            return _ModuleDepth(
                module=name, files=None, lines=None, definitions=None, interface=None, values=None,
                depth=None, parts=None,
            )
        return _ModuleDepth(
            module=name, files=len(self.paths), lines=self.lines,
            definitions=self.definitions, values=self.values,
            interface=self.visible(_Withheld.INTERFACE, self.interface),
            depth=self.visible(_Withheld.DEPTH, self.lines / self.interface if self.interface else None),
            parts=self.visible(_Withheld.PARTS, len(parts)),
        )


def _split_finding(name: str, parts: list[_Part]) -> FindingDocument | None:
    """Name a module whose used files fall into two or more parts with no dependency between them."""
    if sum(part.used for part in parts) < 2:
        return None
    listed = "; ".join(part.text(number) for number, part in enumerate(parts, 1))
    message = f"module {name} has {len(parts)} parts with no dependency between them: {listed}; {_SPLIT_FIX}"
    return {SUBJECT_FIELD: name, "message": message, "parts": len(parts), "rule": f"{ADAPTER.name}/split"}


def _report(graph: _MeasuredGraph) -> tuple[list[_ModuleDepth], list[FindingDocument]]:
    """Render module rows and split findings from the shared graph measurements."""
    rows: list[_ModuleDepth] = []
    findings: list[FindingDocument] = []
    for name, size in graph.sizes.items():
        parts = graph.components.get(name, [])
        rows.append(size.report(name, parts))
        if (finding := _split_finding(name, size.visible(_Withheld.SPLIT, parts) or [])) is not None:
            findings.append(finding)
    return rows, findings


@dataclass(frozen=True)
class _DepthSpec:
    """Hold whether files over the bound are reported without failing the check."""
    measuring_stage: bool


def _parse_spec(
    raw: policy.RawTable, root: Path, path: Path, key: str,
) -> policy.ParsedSpec:
    """Read the bound, and the measuring stage that only the gate's own tree may declare."""
    measuring = policy.optional_boolean(raw, "measuring_stage", default=False, path=path, full_key=key)
    if measuring and not (root / _OWN_SOURCE).is_file():
        raise policy.config_error(
            path, f"{key}.measuring_stage", f"the gate's own tree, which holds {_OWN_SOURCE}", str(root),
        )
    threshold = policy.integer(
        raw, "threshold", path, f"{key}.threshold",
        bounds=policy.IntegerBounds(default=_STANDARD_BOUND, minimum=0),
    )
    return policy.ParsedSpec(_DepthSpec(measuring), "module-depth/1", ("static",), threshold=threshold)


type _Binding = tuple[str, str, str]


@dataclass(frozen=True)
class _ProductionFile:
    path: str
    language: str
    lines: int
    definitions: set[_Binding]
    interface: set[_Binding]
    value_count: int
    uses: frozenset[tuple[str, str]]
    resolved: Mapping[str, set[tuple[str, str]]]

    @property
    def bindings(self) -> set[tuple[str, _Binding]]:
        """Identify the module-level definitions by language and binding, to match them across files."""
        return {(self.language, binding) for binding in self.interface}

    def named_by(
        self, caller: _ProductionFile, evidence: AbstractSet[tuple[str, str]],
    ) -> set[_Binding]:
        """Find the module-level bindings this file defines that the caller's evidence resolves to."""
        if caller.language != self.language:
            return set()
        return {
            binding for binding in self.interface
            if any(languages.namespace_reaches(namespace, binding[0]) and name == binding[2]
                   for namespace, name in evidence)
        }


def _index_uses(index: languages.FileIndex[languages.FunctionShape]) -> frozenset[tuple[str, str]]:
    return frozenset((site.namespace, site.name) for site in (*index.calls, *index.references))


def _python_binding_targets(
    site: languages.CallSite, bindings: Iterable[ImportBinding],
) -> set[tuple[str, str, str]]:
    """Resolve one Python use through the file's measured imports to target files and names."""
    target = site.resolution_target or site.target
    parts = tuple(target.split("."))
    found: set[tuple[str, str, str]] = set()
    for binding in bindings:
        local = binding.local
        if local == ("*",):
            found.add((binding.target, site.namespace, parts[0]))
        elif parts[:len(local)] == local:
            rest = binding.member + parts[len(local):]
            if rest:
                found.add((binding.target, site.namespace, rest[0]))
    return found


def _path_load_targets(extraction: module_graph.Extraction, path: str) -> set[str]:
    """Find the sibling files a Python caller loads by path without suppressing names."""
    return {
        edge.target for edge in extraction.edges
        if edge.source == path and edge.kind == module_graph.PATH_LOAD and edge.uses_names
    }


def _path_load_uses(
    index: languages.FileIndex[languages.FunctionShape], targets: Iterable[str],
) -> dict[str, set[tuple[str, str]]]:
    """Collect the names a caller spells against each sibling path-load target."""
    uses: dict[str, set[tuple[str, str]]] = defaultdict(set)
    for target in targets:
        for site in (*index.calls, *index.references):
            uses[target].add((site.namespace, site.name))
    return uses


def _python_uses(
    index: languages.FileIndex[languages.FunctionShape], extraction: module_graph.Extraction, path: str,
) -> dict[str, set[tuple[str, str]]]:
    """Resolve a Python caller's uses through its imports and sibling path loads."""
    bindings = [binding for binding in extraction.evidence.bindings if binding.source == path]
    uses: dict[str, set[tuple[str, str]]] = defaultdict(set)
    for site in (*index.calls, *index.references):
        for target, namespace, name in _python_binding_targets(site, bindings):
            uses[target].add((namespace, name))
    for target, values in _path_load_uses(index, _path_load_targets(extraction, path)).items():
        uses[target].update(values)
    return uses


def _resolved_uses(
    language: str, path: str, index: languages.FileIndex[languages.FunctionShape],
    extraction: module_graph.Extraction,
) -> Mapping[str, set[tuple[str, str]]]:
    """Choose resolved use evidence for a Python file or a language with global names."""
    if language == languages.PYTHON:
        return _python_uses(index, extraction, path)
    entries = _index_uses(index)
    uses: dict[str, set[tuple[str, str]]] = defaultdict(set)
    for edge in extraction.edges:
        if edge.source == path and edge.uses_names:
            uses[edge.target].update(entries)
    return uses


def _production_file(
    source: bytes, index: languages.FileIndex[languages.FunctionShape], language: str,
    path: str, resolved: Mapping[str, set[tuple[str, str]]],
) -> _ProductionFile:
    call_namespace, value_namespace = languages.language_namespaces(language)
    values = {(value_namespace, scope, name) for scope, name in index.values}
    definitions = values | {
        (call_namespace, scope, function.final_name) for function in index.functions
        if (scope := function.binding_scope) is not None
    }
    interface = {binding for binding in definitions if binding[1] == ""}
    return _ProductionFile(
        path, language, len(source.splitlines()), definitions, interface,
        len(values), _index_uses(index), resolved,
    )


def _owners(context: AdapterContext, classes: InventoryClasses) -> dict[str, str]:
    owners, _ = module_graph.resolve_ownership(
        context.config.modules, context.inventory_files, classes.code_paths,
    )
    return owners


def _production_paths(context: AdapterContext, classes: InventoryClasses) -> list[str]:
    return sorted(set(classes.code_paths) - context.test_paths)


def _read_languages(context: AdapterContext) -> dict[str | None, list[str]]:
    classes = context.classes
    assert isinstance(classes, InventoryClasses)
    return partition_languages({
        path: classes.languages.get(path) for path in _production_paths(context, classes)
        if path not in classes.deferred_links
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
    except ValueError as error:
        kept = dict(request.contents)
        for path, source in request.contents.items():
            try:
                reader(replace(request, contents={path: source}))
                continue
            except ValueError as refusal_error:
                refusals[path] = f"{path}: {refusal_error}"
                del kept[path]
        if kept == request.contents:
            raise error
    return reader(replace(request, contents=kept))


def _resolved_dependencies(
    edges: Iterable[module_graph.Edge], owners: Mapping[str, str], files: Mapping[str, _ProductionFile],
) -> _Dependencies:
    """Partition the resolved edges between readable production files, whether a module owns them or not."""
    reach: dict[str, set[str]] = defaultdict(set)
    naming: dict[str, set[str]] = defaultdict(set)
    links: list[module_graph.Edge] = []
    for edge in edges:
        if not files.keys() >= {edge.source, edge.target}:
            continue
        if edge.uses_names:
            naming[edge.source].add(edge.target)
        modules = {owners.get(edge.source), owners.get(edge.target)}
        if len(modules - {None}) == 2:
            reach[edge.source].add(edge.target)
        elif len(modules) == 1:
            links.append(edge)
    return _Dependencies(reach, naming, DependencyGraph(links))


@dataclass(frozen=True)
class _PossibleEdge:
    source: str
    target: str
    internal: bool
    named: frozenset[_Binding]


@dataclass
class _MeasuredGraph:
    files: Mapping[str, _ProductionFile]
    owners: Mapping[str, str]
    sizes: Mapping[str, _ModuleSize]
    resolved: _Dependencies

    @cached_property
    def reached(self) -> Mapping[str, set[_Binding]]:
        """Collect bindings reached by the resolved cross-module edges."""
        reached: dict[str, set[_Binding]] = defaultdict(set)
        for source, targets in self.resolved.naming.items():
            for target in targets & self.resolved.reach.get(source, set()):
                reached[target].update(
                    self.files[target].named_by(
                        self.files[source], self.files[source].resolved.get(target, frozenset()),
                    )
                )
        return reached

    @cached_property
    def users(self) -> Mapping[str, Mapping[str, set[str]]]:
        """Map each file's names that other files use to those files."""
        users: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
        for source, targets in self.resolved.naming.items():
            for target in targets - {source}:
                caller = self.files[source]
                for _namespace, _scope, name in self.files[target].named_by(
                    caller, caller.resolved.get(target, frozenset()),
                ):
                    users[target][name].add(source)
        return users

    @cached_property
    def components(self) -> dict[str, list[_Part]]:
        """Measure the connected production groups of each readable module."""
        return {
            module: self.resolved.parts(size.paths)
            for module, size in self.sizes.items() if size.measured
        }

    @cached_property
    def parts(self) -> dict[str, _Part]:
        """Index the resolved parts of measured modules by their constituent files."""
        return {
            path: part
            for parts in self.components.values()
            for part in parts
            for path in part.files
        }

    def possibilities(self, row: UnresolvedDiagnostic) -> tuple[_PossibleEdge, ...]:
        """Turn a reference's possible targets into edges over the measured production files."""
        source = row["file"]
        if source not in self.files.keys() & self.owners.keys():
            return ()
        uses_names = row.get("uses_names", True)
        caller = self.files[source]
        return tuple(
            _PossibleEdge(
                source, target, self.owners[source] == self.owners[target],
                frozenset(self.files[target].named_by(caller, caller.uses))
                if uses_names else frozenset(),
            )
            for target in row["possible_targets"] if target in self.parts and target != source
        )

    def possible_used(self, edges: Iterable[_PossibleEdge]) -> set[str]:
        """Find modules that can have at least two used parts with all outside possibilities."""
        reached = self.resolved.used | {edge.target for edge in edges if not edge.internal}
        return {
            module for module, parts in self.components.items()
            if sum(not reached.isdisjoint(part.files) for part in parts) >= 2
        }

    def edge_fields(self, edge: _PossibleEdge, *, can_split: bool) -> set[_Withheld]:
        """Find fields and findings this prospective dependency can change."""
        target_part = self.parts[edge.target]
        if edge.internal:
            joins = self.parts[edge.source] != target_part
            fields = {_Withheld.PARTS} if joins else set()
            changes_part = joins
        else:
            adds_interface = edge.named - self.reached.get(edge.target, set())
            fields = {_Withheld.INTERFACE, _Withheld.DEPTH} if adds_interface else set()
            changes_part = not target_part.used
        if can_split and changes_part:
            fields.add(_Withheld.SPLIT)
        return fields

    def withheld(self, edges: tuple[_PossibleEdge, ...], can_split: set[str]) -> set[tuple[str, _Withheld]]:
        """Find the measurements this gap can change in some resolution."""
        return {
            (module, field)
            for edge in edges
            for module in (self.owners[edge.target],)
            for field in self.edge_fields(edge, can_split=module in can_split)
        }


def _withhold(
    graph: _MeasuredGraph, gaps: list[UnresolvedDiagnostic],
) -> list[set[tuple[str, _Withheld]]]:
    """Use one set of affected measurements for both diagnostics and module rows."""
    possibilities = [graph.possibilities(row) for row in gaps]
    can_split = graph.possible_used(edge for edges in possibilities for edge in edges)
    affected = [graph.withheld(edges, can_split) for edges in possibilities]
    for module, measurement in set().union(*affected):
        graph.sizes[module].withheld.add(measurement)
    return affected


def _collect_shapes(
    context: AdapterContext, classes: InventoryClasses, refusals: dict[str, str],
    unsupported: dict[str, str], extraction: module_graph.Extraction,
) -> dict[str, _ProductionFile]:
    """Read production shapes, recording refused files apart from those whose language has no reader."""
    classified = source_languages(context.root, _production_paths(context, classes), classes)
    suites = languages.shape_test_paths(context)
    driver_for: Callable[[str | None], languages.ShapeDriver] = languages.driver_lookup(
        context.language_drivers, "shape_facts",
    )
    edge_driver_for = module_graph.edge_driver(context.language_drivers)
    files: dict[str, _ProductionFile] = {}
    for language, paths in partition_languages(classified).items():
        missing = unsupported
        try:
            reader = driver_for(language)
            missing = refusals
            edge_driver_for(language)
        except MeasurementUnavailableError as error:
            missing.update({path: f"{path}: {error}" for path in paths})
            continue
        assert language is not None
        sources = _read_sources(context.root, paths, refusals)
        request = languages.ShapeSources(
            context.root, sources, suites=suites, python_import_roots=context.config.python_import_roots,
        )
        indexes = _read_shapes(reader, request, refusals)
        files.update({
            path: _production_file(
                sources[path], index, language, path,
                _resolved_uses(language, path, index, extraction),
            )
            for path, index in indexes.items() if not index.is_test
        })
    return files


def _gap_rows(
    gaps: list[UnresolvedDiagnostic], owners: Mapping[str, str], prefix: str,
    withheld: list[set[tuple[str, _Withheld]]],
) -> list[_GapRow]:
    """Print each unresolved reference with the measurements its gap withholds."""
    report: list[_GapRow] = []
    for row, fields in zip(gaps, withheld, strict=True):
        labels = sorted(f"{module}.{field}" for module, field in fields)
        module = owners.get(row["file"])
        owner = "no module" if module is None else f"module {module}"
        detail = f"; withholds {', '.join(labels)}" if labels else ""
        print(
            f"{prefix}: {owner}: unresolved reference "
            f"{row['file']}:{row['line']}: {row['message']}{detail}",
            file=sys.stderr,
        )
        report.append(_GapRow(
            file=row["file"], line=row["line"], module=module,
            kind=row["kind"], operand=row["operand"], reason=row["reason"],
            message=row["message"],
            possible_targets=row["possible_targets"],
            withheld=labels,
        ))
    return report


def _base_blobs(context: AdapterContext, changed: AbstractSet[str], base: str) -> dict[str, bytes]:
    """Read the changed files that the base tree held, deleted files included, without its test files."""
    sources = BaseSources(context.root, base)
    suites = policy.test_class_names(context.config)
    return {
        path: sources.blob(path) for path in sorted(changed & sources.regular_paths)
        if not any(rule.class_name in suites for _, rule in matching_rules(path, context.config.rules))
    }


def _base_files(context: AdapterContext, blobs: Mapping[str, bytes]) -> dict[str, _ProductionFile]:
    """Read the shapes of base sources in every language that has a reader."""
    files: dict[str, _ProductionFile] = {}
    classified = {path: blob_language(path, blob) for path, blob in blobs.items()}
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
            path: _production_file(blobs[path], index, language, path, {})
            for path, index in indexes.items()
        })
    return files


def _bindings(files: Mapping[str, _ProductionFile], path: str) -> set[tuple[str, _Binding]]:
    return files[path].bindings if path in files else set()


def _moved_users(
    graph: _MeasuredGraph, before: Mapping[str, _ProductionFile], changed: AbstractSet[str],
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
    assert isinstance(check.spec, _DepthSpec)
    users = {name: own.get(name, set()) | moved.get(name, set()) for name in own.keys() | moved.keys()}
    if len(users) <= check.threshold:
        return None
    widest = sorted(users.items(), key=lambda item: (-len(item[1]), item[0]))
    listed = "; ".join(f"{name} ({', '.join(sorted(files))})" for name, files in widest)
    rule, counted = ("bound", "") if len(own) > check.threshold else (
        "move", f", {len(users) - len(own)} of them moved out by this change",
    )
    return {
        SUBJECT_FIELD: path, "file": path, "count": len(users), "bound": check.threshold,
        "names": [{"name": name, "files": sorted(files)} for name, files in widest],
        "message": f"file {path} has {len(users)} names used by other files{counted}, "
                   f"over the bound {check.threshold:g}: {listed}",
        "rule": f"{ADAPTER.name}/{rule}",
        BLOCKING_FIELD: not check.spec.measuring_stage,
    }


def _bound_findings(context: AdapterContext, graph: _MeasuredGraph) -> list[FindingDocument]:
    """Report every file whose used names, with those the judged change moved out, exceed the bound."""
    judged = context.base_override
    assert judged is not None
    if judged.error is not None:
        raise judged.error
    moved: Mapping[str, Mapping[str, set[str]]] = {}
    if judged.base is not None:
        base = judged.base.commit
        changed = {
            *live_diff_paths(context.root, base, "module-depth diff", include_deleted=True),
            *untracked_files(context.root),
        }
        moved = _moved_users(graph, _base_files(context, _base_blobs(context, changed, base)), changed)
    return [
        finding for path in sorted(graph.users.keys() | moved.keys())
        if (finding := _bound_finding(
            path, graph.users.get(path, {}), moved.get(path, {}), context.check,
        )) is not None
    ]


def _measure(
    context: AdapterContext, owners: Mapping[str, str],
) -> tuple[list[_ModuleDepth], list[FindingDocument], list[_GapRow], list[str]]:
    classes = context.classes
    assert isinstance(classes, InventoryClasses)
    sizes = {name: _ModuleSize() for name in context.config.modules}
    sources = languages.registered_languages(context, sorted(classes.code_paths))
    extraction = module_graph.read_graph(context, sources, module_graph.GraphExecution(
        evidence_dir=context.evidence_dir, driver_for=module_graph.edge_driver(context.language_drivers),
    ))
    refusals = {
        row["file"]: f"{row['file']}:{row['line']}: {row['message']}"
        for row in extraction.evidence.reader_refusals
    }
    unsupported: dict[str, str] = {}
    files = _collect_shapes(context, classes, refusals, unsupported, extraction)
    unread = refusals | unsupported
    for path in sorted(unread.keys() & owners.keys()):
        print(f"{context.prefix}: module {owners[path]} not measured: {unread[path]}", file=sys.stderr)
        sizes[owners[path]].measured = False
    dependencies = _resolved_dependencies(extraction.edges, owners, files)
    graph = _MeasuredGraph(files, owners, sizes, dependencies)
    for path in files.keys() & owners.keys():
        facts, size = files[path], sizes[owners[path]]
        size.paths.append(path)
        size.lines += facts.lines
        size.definitions += len(facts.definitions)
        size.interface += len(graph.reached.get(path, ()))
        size.values += facts.value_count
    references = extraction.evidence.unresolved
    gaps = _gap_rows(references, owners, context.prefix, _withhold(graph, references))
    rows, splits = _report(graph)
    findings = [*splits, *_bound_findings(context, graph)]
    return rows, findings, gaps, [reason for _, reason in sorted(refusals.items())]


def _print_rows(rows: list[_ModuleDepth]) -> None:
    for row in rows:
        depth = row["depth"]
        depth_text = "null" if depth is None else f"{depth:g}"
        interface, definitions, lines, files = (
            "null" if count is None else str(count)
            for count in (row["interface"], row["definitions"], row["lines"], row["files"])
        )
        print(
            f"{row['module']}: interface {interface} of {definitions} definitions, "
            f"{lines} lines in {files} files, depth {depth_text}",
            file=sys.stderr,
        )


def _depth_payload(rows: list[_ModuleDepth], gaps: list[_GapRow]) -> _DepthPayload:
    payload = _DepthPayload(modules=rows)
    if gaps:
        payload["gaps"] = gaps
    return payload


def _summary(check: policy.CheckDef, findings: list[FindingDocument]) -> str:
    """Count the files over the bound and the split modules, naming the measuring stage."""
    assert isinstance(check.spec, _DepthSpec)
    splits = sum("parts" in finding for finding in findings)
    stage = "measuring stage, the bound does not fail the check: " if check.spec.measuring_stage else ""
    split = f"; {splits} modules split into parts" if splits else ""
    return f"{stage}{len(findings) - splits} files over the bound {check.threshold:g}{split}"


def _run(context: AdapterContext) -> CheckResult:
    start = time.monotonic()
    classes = context.classes
    assert isinstance(classes, InventoryClasses)
    owners = _owners(context, classes)
    try:
        rows, findings, gaps, refusals = _measure(context, owners)
    except (policy.GateError, OSError, ValueError, RecursionError) as error:
        return ratchet_error(context.check, start, context.prefix, error)
    rows.sort(key=lambda row: (row["interface"] is None, -(row["interface"] or 0), row["module"]))
    _print_rows(rows)
    for finding in findings:
        print(f"{context.prefix}: {finding['rule']}: {finding['message']}", file=sys.stderr)
    reason = _summary(context.check, findings)
    outcome = FAIL if any(finding.get(BLOCKING_FIELD, True) for finding in findings) else PASS
    print(f"{context.prefix}: {reason}", file=sys.stderr)
    payload = _depth_payload(rows, gaps)
    result = check_result(
        context.check, start, outcome, findings=findings, reason=reason,
        measurement=measurement_payload(payload),
    )
    refuse_sources(result, context.prefix, refusals)
    return result


ADAPTER = AdapterDescriptor(
    "module_depth",
    ("threshold", "measuring_stage"),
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
    layer=policy.INTERFACE_LAYER,
    guidance=AdapterGuidance(
        principle="Keep the names other files must know few, and each declared module connected.",
        fixes=(
            "Restore the language reader or its required inputs when measurement is unavailable.",
            "Declare each part of a split module as its own module, or connect the parts through a "
            "real dependency.",
            "Delete names no caller needs, and move a name with one using file into that file.",
            "Replace several names that callers use together with one that does the whole job.",
        ),
        refused=(
            "Treating unavailable source evidence as a measured interface of zero.",
            "Moving names into another file that the same callers then use.",
        ),
    ),
    rules=catalog_rules(("python", "lisp", "bash"), "split", "bound", "move"),
)
