"""Measure the production size, cross-module use and connected parts of declared modules."""
from __future__ import annotations

import sys
import time
from collections import defaultdict
from collections.abc import Iterable, Mapping
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field, replace
from enum import StrEnum
from functools import cached_property
from pathlib import Path
from typing import NotRequired, TypedDict

from . import languages, module_graph, policy
from .graph_evidence import UnresolvedDiagnostic
from .adapter_core import AdapterContext, AdapterDescriptor, ProfileRule
from .files import InventoryClasses, MeasurementUnavailableError, partition_languages, source_languages
from .gate_result import (
    ERROR, FAIL, PASS, SUBJECT_FIELD, CheckResult, FindingDocument, cannot_read, check_result,
    measurement_payload, ratchet_error, tail_diagnostics,
)

_SUMMARY = "no limits set; measurement only"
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
    module: str
    kind: str
    operand: str | None
    reason: str
    message: str
    possible_targets: list[str]
    withheld: list[str]


class _RefusalRow(TypedDict):
    """Record one refused file and whether the reader refused the whole file."""

    file: str
    message: str
    whole_file: bool


class _DepthPayload(TypedDict):
    modules: list[_ModuleDepth]
    gaps: NotRequired[list[_GapRow]]
    reader_refusals: NotRequired[list[_RefusalRow]]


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
    """Split resolved edges into files reached in other modules and symmetric links within a module."""
    reach: Mapping[str, AbstractSet[str]]
    links: Mapping[str, AbstractSet[str]]

    @cached_property
    def used(self) -> AbstractSet[str]:
        """Collect the files another module's file reaches."""
        return {target for targets in self.reach.values() for target in targets}

    def parts(self, paths: list[str]) -> list[_Part]:
        """Group a module's production files into parts joined by its own dependency edges, used first."""
        unvisited = set(paths)
        parts: list[_Part] = []
        for path in sorted(paths):
            part: set[str] = set()
            frontier = [path]
            while frontier:
                node = frontier.pop()
                if node in unvisited:
                    unvisited.remove(node)
                    part.add(node)
                    frontier.extend(self.links.get(node, ()))
            if part:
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

    def record(self, path: str, facts: _ProductionFile, interface: int) -> None:
        """Add one measured production file's size and interface reach to this module."""
        self.paths.append(path)
        self.lines += facts.lines
        self.definitions += len(facts.definitions)
        self.interface += interface
        self.values += facts.value_count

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
    return {SUBJECT_FIELD: name, "message": message, "parts": len(parts)}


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


def _parse_spec(
    _raw: policy.RawTable, _root: Path, _path: Path, _key: str,
) -> policy.ParsedSpec:
    """Declare static evidence for the measurement-only check."""
    return policy.ParsedSpec(None, "module-depth/1", ("static",))


type _Binding = tuple[str, str, str]


@dataclass(frozen=True)
class _ProductionFile:
    language: str
    lines: int
    definitions: set[_Binding]
    value_count: int
    uses: Mapping[str, set[str]]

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
    values = {(value_namespace, scope, name) for scope, name in index.values}
    definitions = values | {
        (call_namespace, scope, function.final_name) for function in index.functions
        if (scope := function.binding_scope) is not None
    }
    uses: dict[str, set[str]] = defaultdict(set)
    for site in (*index.calls, *index.references):
        uses[site.name].add(site.namespace)
    return _ProductionFile(language, len(source.splitlines()), definitions, len(values), uses)


def _owners(context: AdapterContext, classes: InventoryClasses) -> dict[str, str]:
    owners, _ = module_graph.resolve_ownership(
        context.config.modules, context.inventory_files, classes.code_paths,
    )
    return owners


def _read_languages(context: AdapterContext) -> dict[str | None, list[str]]:
    classes = context.classes
    assert isinstance(classes, InventoryClasses)
    return partition_languages({
        path: classes.languages.get(path) for path in sorted(_owners(context, classes))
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


def _resolved_dependencies(
    edges: Iterable[module_graph.Edge], owners: Mapping[str, str], files: Mapping[str, _ProductionFile],
) -> _Dependencies:
    """Partition the resolved edges between readable production files."""
    reach: dict[str, set[str]] = defaultdict(set)
    links: dict[str, set[str]] = defaultdict(set)
    for edge in edges:
        if edge.source not in files or edge.target not in files:
            continue
        if owners[edge.source] != owners[edge.target]:
            reach[edge.source].add(edge.target)
        else:
            links[edge.source].add(edge.target)
            links[edge.target].add(edge.source)
    return _Dependencies(reach, links)


@dataclass(frozen=True)
class _PossibleEdge:
    source: str
    target: str
    internal: bool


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
        for source, targets in self.resolved.reach.items():
            for target in targets:
                reached[target].update(self.files[target].named_by(self.files[source]))
        return reached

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
        return tuple(
            _PossibleEdge(source, target, self.owners[source] == self.owners[target])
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
            named = self.files[edge.target].named_by(self.files[edge.source])
            adds_interface = named - self.reached.get(edge.target, set())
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
    context: AdapterContext, owners: Mapping[str, str], refusals: dict[str, str],
) -> dict[str, _ProductionFile]:
    """Read production shapes and record the sources no reader can measure."""
    classified = source_languages(context.root, sorted(owners), context.classes)
    suites = languages.shape_test_paths(context)
    driver_for = languages.driver_lookup(
        context.language_drivers, "shape_facts", lambda record: record.shape_facts,
    )
    edge_driver_for = module_graph.edge_driver(context.language_drivers)
    files: dict[str, _ProductionFile] = {}
    for language, paths in partition_languages(classified).items():
        try:
            reader = driver_for(language)
            edge_driver_for(language)
        except MeasurementUnavailableError as error:
            refusals.update({path: f"{path}: {error}" for path in paths})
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
        module = owners[row["file"]]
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


def _measure(
    context: AdapterContext, owners: Mapping[str, str],
) -> tuple[list[_ModuleDepth], list[FindingDocument], list[_GapRow], dict[str, str], set[str]]:
    sizes = {name: _ModuleSize() for name in context.config.modules}
    sources = languages.registered_languages(context, sorted(owners))
    extraction = module_graph.read_graph(context, sources, module_graph.GraphExecution(
        evidence_dir=context.evidence_dir, driver_for=module_graph.edge_driver(context.language_drivers),
    ))
    refusals = {
        row["file"]: f"{row['file']}:{row['line']}: {row['message']}"
        for row in extraction.evidence.reader_refusals
    }
    reader_files = set(refusals)
    files = _collect_shapes(context, owners, refusals)
    whole_file = {row["file"] for row in extraction.evidence.whole_file_refusals} | (
        set(refusals) - reader_files
    )
    for path, reason in sorted(refusals.items()):
        print(f"{context.prefix}: module {owners[path]} not measured: {reason}", file=sys.stderr)
        sizes[owners[path]].measured = False
    dependencies = _resolved_dependencies(extraction.edges, owners, files)
    graph = _MeasuredGraph(files, owners, sizes, dependencies)
    for path, facts in files.items():
        sizes[owners[path]].record(path, facts, len(graph.reached.get(path, ())))
    references = extraction.evidence.unresolved
    gaps = _gap_rows(references, owners, context.prefix, _withhold(graph, references))
    rows, findings = _report(graph)
    return rows, findings, gaps, refusals, whole_file


def _print_rows(rows: list[_ModuleDepth], findings: list[FindingDocument], prefix: str) -> None:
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
    for finding in findings:
        print(f"{prefix}: {finding['message']}", file=sys.stderr)


def _depth_payload(
    rows: list[_ModuleDepth], gaps: list[_GapRow], refusals: Mapping[str, str] | None = None,
    whole_file: AbstractSet[str] = frozenset(),
) -> _DepthPayload:
    payload = _DepthPayload(modules=rows)
    if gaps:
        payload["gaps"] = gaps
    if refusals:
        payload["reader_refusals"] = [
            _RefusalRow(file=path, message=reason, whole_file=path in whole_file)
            for path, reason in sorted(refusals.items())
        ]
    return payload


def _depth_order(row: _ModuleDepth) -> tuple[bool, int, str]:
    """Order depth rows by measured interface descending, unmeasured last."""
    return (row["interface"] is None, -(row["interface"] or 0), row["module"])


def _run(context: AdapterContext) -> CheckResult:
    start = time.monotonic()
    classes = context.classes
    assert isinstance(classes, InventoryClasses)
    owners = _owners(context, classes)
    try:
        rows, findings, gaps, refusals, whole_file = _measure(context, owners)
    except (policy.GateError, OSError, ValueError, RecursionError) as error:
        return ratchet_error(context.check, start, context.prefix, error)
    rows.sort(key=_depth_order)
    _print_rows(rows, findings, context.prefix)
    payload = _depth_payload(rows, gaps, refusals, whole_file)
    if whole_file:
        reason = "; ".join(map(refusals.__getitem__, sorted(whole_file)))
        message = cannot_read(reason)
        print(f"{context.prefix}: {message}", file=sys.stderr)
        return check_result(
            context.check, start, ERROR, execution=ERROR, findings=findings,
            satisfied=False, reason=message,
            diagnostics=tail_diagnostics([message], argv=None, exit_code=1),
            measurement=measurement_payload(payload),
        )
    outcome, reason = (FAIL, f"{len(findings)} modules split into parts") if findings else (PASS, _SUMMARY)
    print(f"{context.prefix}: {reason}", file=sys.stderr)
    return check_result(
        context.check, start, outcome, findings=findings, reason=reason,
        measurement=measurement_payload(payload),
    )


ADAPTER = AdapterDescriptor(
    "module_depth",
    (),
    _parse_spec,
    _run,
    runs_suite=False,
    judges_tests=False,
    judges_non_code=False,
    measures="tree",
    profile_rule=ProfileRule(required=False, driver="shape_facts"),
    read_languages=_read_languages,
    can_skip_empty_selection=lambda _context: False,
    layer=policy.INTERFACE_LAYER,
)
