"""Measure the production size, cross-module use and connected parts of declared modules."""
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
from .graph_evidence import DependencyGraph, Direction, UnresolvedDiagnostic
from .guidance import AdapterGuidance
from .adapter_core import AdapterContext, AdapterDescriptor, ProfileRule, catalog_rules
from .files import (
    InventoryClasses, MeasurementUnavailableError, git, live_diff_paths,
    partition_languages, source_languages, split_nul,
)
from .gate_result import (
    FAIL, PASS, SUBJECT_FIELD, CheckResult, FindingDocument, check_result, measurement_payload, ratchet_error,
    refuse_sources,
)

_STANDARD_BOUND = 32
_SHOWN_FILES = 5
_SPLIT_FIX = "declare each part as its own module, or connect them through a real dependency"

type _Mark = tuple[str, str, str, str, str]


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
    module: str
    kind: str
    operand: str | None
    reason: str
    message: str
    possible_targets: list[str]
    withheld: list[str]


class _DepthPayload(TypedDict):
    modules: list[_ModuleDepth]
    gaps: NotRequired[list[_GapRow]]


class _Rule(StrEnum):
    SPLIT = "split"
    BOUND = "bound"
    MOVE = "move"


class _Withheld(StrEnum):
    INTERFACE = "interface"
    DEPTH = "depth"
    PARTS = "parts"
    SPLIT = _Rule.SPLIT.value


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
    """Split resolved edges into files reached in other modules and the graph of links within modules."""
    reach: Mapping[str, AbstractSet[str]]
    naming: Mapping[str, AbstractSet[str]]
    file_naming: Mapping[str, AbstractSet[str]]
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
    return {
        SUBJECT_FIELD: name, "message": message, "parts": len(parts),
        "rule": f"{ADAPTER.name}/{_Rule.SPLIT.value}",
    }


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
class _ModuleDepthSpec:
    """Keep the gate-owned measuring stage selected by this check."""

    measuring_stage: bool


def _parse_spec(
    raw: policy.RawTable, _root: Path, path: Path, key: str,
) -> policy.ParsedSpec:
    """Read the measuring stage and the configured bound, which may only be lowered."""
    spec = _ModuleDepthSpec(policy.optional_boolean(
        raw, "measuring_stage", default=False, path=path, full_key=key,
    ))
    threshold = policy.integer(
        raw, "threshold", path, f"{key}.threshold",
        bounds=policy.IntegerBounds(default=_STANDARD_BOUND, minimum=0),
    )
    return policy.ParsedSpec(spec, "module-depth/1", ("static",), threshold=threshold)


type _Binding = tuple[str, str, str]


@dataclass(frozen=True)
class _ProductionFile:
    language: str
    lines: int
    definitions: set[_Binding]
    value_count: int
    uses: Mapping[str, set[str]]
    marks: frozenset[_Mark]

    def named_by(self, caller: _ProductionFile) -> set[_Binding]:
        """Find the bindings of this file named in the caller's uses."""
        if caller.language != self.language:
            return set()
        return {
            binding for binding in self.definitions
            if any(languages.namespace_reaches(use, binding[0])
                   for use in caller.uses.get(binding[2], ()))
        }


def _production_file(
    source: bytes, index: languages.FileIndex[languages.FunctionShape], language: str,
) -> _ProductionFile:
    call_namespace, value_namespace = languages.language_namespaces(language)
    values: set[tuple[str, str]] = set()
    definitions: set[_Binding] = set()
    marks: set[_Mark] = set()
    uses: dict[str, set[str]] = defaultdict(set)
    for value_scope, name in index.values:
        values.add((value_scope, name))
        definitions.add((value_namespace, value_scope, name))
        marks.add((language, value_namespace, value_scope, name, ""))
    for function in index.functions:
        binding = function.binding_scope
        if binding is None:
            continue
        definitions.add((call_namespace, binding, function.final_name))
        marks.add((language, call_namespace, binding, function.final_name, function.definition))
    for site in (*index.calls, *index.references):
        uses[site.name].add(site.namespace)
    return _ProductionFile(
        language, len(source.splitlines()), definitions, len(values), uses, frozenset(marks),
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


def _refusal(reader: languages.ShapeDriver, request: languages.ShapeSources) -> str | None:
    try:
        reader(request)
    except ValueError as error:
        return str(error)
    return None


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
            reason = _refusal(reader, replace(request, contents={path: source}))
            if reason is not None:
                refusals[path] = f"{path}: {reason}"
                del kept[path]
        if kept == request.contents:
            raise error
    return reader(replace(request, contents=kept))


def _measured_edge(
    edge: module_graph.Edge, files: Mapping[str, _ProductionFile],
) -> bool:
    return edge.source in files and edge.target in files


def _file_naming(
    edges: Iterable[module_graph.Edge], files: Mapping[str, _ProductionFile],
) -> Mapping[str, AbstractSet[str]]:
    naming: dict[str, set[str]] = defaultdict(set)
    for edge in edges:
        selected = _measured_edge(edge, files) and edge.uses_names and edge.source != edge.target
        if not selected:
            continue
        naming[edge.source].add(edge.target)
    return naming


def _module_links(
    edges: Iterable[module_graph.Edge], owners: Mapping[str, str], files: Mapping[str, _ProductionFile],
) -> tuple[Mapping[str, AbstractSet[str]], Mapping[str, AbstractSet[str]], list[module_graph.Edge]]:
    reach: dict[str, set[str]] = defaultdict(set)
    naming: dict[str, set[str]] = defaultdict(set)
    links: list[module_graph.Edge] = []
    for edge in edges:
        if not _measured_edge(edge, files):
            continue
        source, target = owners.get(edge.source), owners.get(edge.target)
        if None in (source, target):
            continue
        if source == target:
            links.append(edge)
            continue
        reach[edge.source].add(edge.target)
        if edge.uses_names:
            naming[edge.source].add(edge.target)
    return reach, naming, links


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
            for target in targets:
                reached[target].update(self.files[target].named_by(self.files[source]))
        return reached

    @cached_property
    def file_names(self) -> Mapping[str, Mapping[str, frozenset[str]]]:
        """Collect each production file's names used by other files and their using files."""
        users: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
        for source, targets in self.resolved.file_naming.items():
            for target in targets:
                for binding in self.files[target].named_by(self.files[source]):
                    users[target][binding[2]].add(source)
        return {
            path: {name: frozenset(files) for name, files in by_name.items()}
            for path, by_name in users.items()
        }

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
        if source not in self.files:
            return ()
        uses_names = row.get("uses_names", True)
        return tuple(
            _PossibleEdge(
                source, target, self.owners.get(source) == self.owners.get(target),
                frozenset(self.files[target].named_by(self.files[source])) if uses_names else frozenset(),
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
    context: AdapterContext, paths: Iterable[str], refusals: dict[str, str],
    unsupported: dict[str, str],
) -> dict[str, _ProductionFile]:
    """Read production shapes, recording refused files apart from those whose language has no reader."""
    classified = source_languages(context.root, sorted(paths), context.classes)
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
            path: _production_file(sources[path], index, language)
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
        module = owners.get(row["file"], "")
        detail = f"; withholds {', '.join(labels)}" if labels else ""
        print(
            f"{prefix}: module {module}: unresolved reference "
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



def _base_marks(
    context: AdapterContext, paths: Iterable[str], base: str,
) -> Mapping[_Mark, set[str]]:
    """Match each production definition in the base tree to the files that held it."""
    classes = context.classes
    assert isinstance(classes, InventoryClasses)
    root = context.root
    entries = set(split_nul(git(
        root, ["ls-tree", "-r", "--name-only", "-z", base, "--"], "module-depth base tree",
    )))
    changed = set(live_diff_paths(root, base, "module-depth base diff", include_deleted=True))
    selected = sorted(set(paths).intersection(entries, changed))
    blobs = {
        path: git(root, ["show", f"{base}:{path}"], "module-depth base source")
        for path in selected
    }
    classified = source_languages(root, selected, classes)
    driver_for = languages.driver_lookup(context.language_drivers, "shape_facts")
    suites = languages.shape_test_paths(context)
    marks: dict[_Mark, set[str]] = defaultdict(set)
    for language, lang_paths in partition_languages(classified).items():
        assert language is not None
        reader: languages.ShapeDriver = driver_for(language)
        request = languages.ShapeSources(
            root, {path: blobs[path] for path in lang_paths}, suites=suites,
            python_import_roots=context.config.python_import_roots,
        )
        for path, index in reader(request).items():
            for mark in _production_file(blobs[path], index, language).marks:
                marks[mark].add(path)
    return marks


def _marks_by_path(files: Mapping[str, _ProductionFile]) -> Mapping[_Mark, set[str]]:
    paths: dict[_Mark, set[str]] = defaultdict(set)
    for path, fact in files.items():
        for mark in fact.marks:
            paths[mark].add(path)
    return paths


def _moved_names(
    files: Mapping[str, _ProductionFile],
    names: Mapping[str, Mapping[str, frozenset[str]]],
    base_marks: Mapping[_Mark, set[str]],
) -> dict[str, dict[str, set[str]]]:
    """Credit candidate uses of definitions removed from a base file back to that file."""
    candidate_paths = _marks_by_path(files)
    moved: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    for mark, old_paths in base_marks.items():
        present = candidate_paths.get(mark, set())
        for old_path in old_paths - present:
            for new_path in present - old_paths:
                using = names.get(new_path, {}).get(mark[3], ())
                if using:
                    moved[old_path][mark[3]].update(using)
    return moved


def _file_units(
    files: Mapping[str, _ProductionFile],
    names: Mapping[str, Mapping[str, frozenset[str]]],
    moved: Mapping[str, Mapping[str, set[str]]],
) -> Mapping[str, dict[str, set[str]]]:
    units: dict[str, dict[str, set[str]]] = {
        path: {name: set(using) for name, using in names.get(path, {}).items()}
        for path in files
    }
    for path, moved_names in moved.items():
        unit = units.setdefault(path, {})
        for name, using in moved_names.items():
            unit.setdefault(name, set()).update(using)
    return units


def _file_finding(path: str, by_name: Mapping[str, set[str]], own: int, bound: float) -> FindingDocument:
    rule = _Rule.BOUND.value if own > bound else _Rule.MOVE.value
    ordered = sorted(
        ((name, sorted(using)) for name, using in by_name.items()),
        key=lambda item: (-len(item[1]), item[0]),
    )
    listed = "; ".join(f"{name} ({', '.join(using)})" for name, using in ordered)
    return {
        SUBJECT_FIELD: path,
        "file": path,
        "message": f"file {path} has {len(by_name)} names used by other files, "
                   f"over the bound {float(bound):g}: {listed}",
        "count": len(by_name),
        "bound": bound,
        "names": [{"name": name, "files": using} for name, using in ordered],
        "rule": f"{ADAPTER.name}/{rule}",
    }


def _file_findings(
    files: Mapping[str, _ProductionFile],
    names: Mapping[str, Mapping[str, frozenset[str]]],
    moved: Mapping[str, Mapping[str, set[str]]],
    bound: float,
) -> list[FindingDocument]:
    """Report each file whose used names exceed the bound, widest names first."""
    units = _file_units(files, names, moved)
    findings: list[FindingDocument] = []
    for path, by_name in sorted(units.items()):
        if len(by_name) <= bound:
            continue
        own = len(names.get(path, {}))
        findings.append(_file_finding(path, by_name, own, bound))
    return findings


def _file_measurement(
    context: AdapterContext, production: Iterable[str],
    files: Mapping[str, _ProductionFile], names: Mapping[str, Mapping[str, frozenset[str]]],
) -> list[FindingDocument]:
    override = context.base_override
    assert override is not None
    if override.error is not None:
        raise override.error
    base_marks = (
        _base_marks(context, production, override.base.commit)
        if override.base is not None else {}
    )
    bound = context.check.threshold
    assert bound is not None
    return _file_findings(files, names, _moved_names(files, names, base_marks), bound)


def _mark_unmeasured(
    context: AdapterContext, owners: Mapping[str, str], sizes: Mapping[str, _ModuleSize],
    refusals: Mapping[str, str], unsupported: Mapping[str, str],
) -> None:
    for path, reason in sorted({**refusals, **unsupported}.items()):
        if (module := owners.get(path)) is not None:
            print(f"{context.prefix}: module {module} not measured: {reason}", file=sys.stderr)
            sizes[module].measured = False


def _measure(
    context: AdapterContext, owners: Mapping[str, str],
) -> tuple[
    list[_ModuleDepth], list[FindingDocument], list[FindingDocument], list[_GapRow], list[str], bool,
]:
    classes = context.classes
    assert isinstance(classes, InventoryClasses)
    production = _production_paths(context, classes)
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
    files = _collect_shapes(context, production, refusals, unsupported)
    _mark_unmeasured(context, owners, sizes, refusals, unsupported)
    reach, naming, links = _module_links(extraction.edges, owners, files)
    dependencies = _Dependencies(
        reach, naming, _file_naming(extraction.edges, files), DependencyGraph(links),
    )
    graph = _MeasuredGraph(files, owners, sizes, dependencies)
    for path, facts in files.items():
        if (owner := owners.get(path)) is not None:
            size = sizes[owner]
            size.paths.append(path)
            size.lines += facts.lines
            size.definitions += len(facts.definitions)
            size.interface += len(graph.reached.get(path, ()))
            size.values += facts.value_count
    references = extraction.evidence.unresolved
    gaps = _gap_rows(references, owners, context.prefix, _withhold(graph, references))
    rows, findings = _report(graph)
    file_findings = _file_measurement(context, production, files, graph.file_names)
    reasons = [reason for _, reason in sorted(refusals.items())]
    return rows, findings, file_findings, gaps, reasons, bool(unsupported)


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


def _mark_blocking(
    file_findings: list[FindingDocument], *, measuring_stage: bool, unsupported: bool,
) -> None:
    for finding in file_findings:
        finding["blocking"] = not measuring_stage and not unsupported


def _summary_reason(
    spec: _ModuleDepthSpec, module_findings: list[FindingDocument],
    file_findings: list[FindingDocument], bound: float,
) -> str:
    bounds_text = f"{float(bound):g}"
    parts: list[str] = []
    if spec.measuring_stage:
        parts.append(f"measuring stage: {len(file_findings)} files over the bound {bounds_text}")
    elif file_findings:
        parts.append(f"{len(file_findings)} files over the bound {bounds_text}")
    if module_findings:
        parts.append(f"{len(module_findings)} modules split into parts")
    return "; ".join(parts) or f"no files over the bound {bounds_text}"


def _failed(
    spec: _ModuleDepthSpec, module_findings: list[FindingDocument],
    file_findings: list[FindingDocument], *, unsupported: bool,
) -> bool:
    return bool(module_findings) or (
        not spec.measuring_stage and not unsupported and bool(file_findings)
    )


def _run(context: AdapterContext) -> CheckResult:
    start = time.monotonic()
    classes = context.classes
    assert isinstance(classes, InventoryClasses)
    spec = context.check.spec
    assert isinstance(spec, _ModuleDepthSpec)
    bound = context.check.threshold
    assert bound is not None
    owners = _owners(context, classes)
    try:
        rows, module_findings, file_findings, gaps, refusals, unsupported = _measure(context, owners)
    except (policy.GateError, OSError, ValueError, RecursionError) as error:
        return ratchet_error(context.check, start, context.prefix, error)
    rows.sort(key=lambda row: (row["interface"] is None, -(row["interface"] or 0), row["module"]))
    _print_rows(rows)
    _mark_blocking(file_findings, measuring_stage=spec.measuring_stage, unsupported=unsupported)
    findings = [*module_findings, *file_findings]
    for finding in findings:
        print(f"{context.prefix}: {finding['rule']}: {finding['message']}", file=sys.stderr)
    reason = _summary_reason(spec, module_findings, file_findings, bound)
    outcome = FAIL if _failed(
        spec, module_findings, file_findings, unsupported=unsupported,
    ) else PASS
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
            "owner 12-16: 90th percentile of used-name counts over the gate and harness files "
            "at the job base"
        ),
    ),
    read_languages=_read_languages,
    can_skip_empty_selection=lambda _context: False,
    layer=policy.INTERFACE_LAYER,
    guidance=AdapterGuidance(
        principle="Measure how much production code a module exposes to other modules.",
        fixes=(
            "Restore the language reader or its required inputs when measurement is unavailable.",
            "Declare each part of a split module as its own module, or connect the parts through a "
            "real dependency.",
            "Reduce the names callers use from a file, or split the file into smaller interfaces.",
        ),
        refused=(
            "Treating unavailable source evidence as a measured interface of zero.",
        ),
    ),
    rules=catalog_rules(("python", "lisp", "bash"), _Rule.SPLIT.value, _Rule.BOUND.value, _Rule.MOVE.value),
)
