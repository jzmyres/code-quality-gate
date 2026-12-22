"""Resolve language dependencies, then evaluate module boundaries, cycles and tree structure."""
from __future__ import annotations

import ast
import json
import os.path
import symtable
import sys
from collections import defaultdict, deque
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from fnmatch import fnmatchcase
from operator import itemgetter
from pathlib import Path, PurePosixPath
from typing import Final, TypedDict

from . import languages, ratchet, static_findings
from .guidance import AdapterGuidance
from .adapter_core import (
    AdapterContext, AdapterDescriptor, LanguageRegistry, ProfileRule, optional_driver, CatalogRule,
)
from .files import (
    SourceLanguage,
    partition_languages,
    select_files,
)
from .gate_result import (
    CheckResult, CheckRun, Measurement, measurement_payload, ResultField,
)
from .graph_evidence import (
    DependencyEvidence as DependencyEvidence,
)
from .graph_evidence import (
    Edge as Edge,
)
from .graph_evidence import (
    EdgeDriver as EdgeDriver,
)
from .graph_evidence import (
    ElispGraphRows as ElispGraphRows,
)
from .graph_evidence import (
    Extraction as Extraction,
)
from .graph_evidence import (
    GRAPH_EDGES_FIELD,
    GRAPH_MODULES_FIELD,
    EdgeRow,
    FunctionEvidence,
    ReaderDiagnostic,
    SourceReadError,
    UnresolvedDiagnostic,
)
from .graph_evidence import (
    GraphCache as GraphCache,
)
from .json_input import array, mapping
from .graph_evidence import (
    GraphSource as GraphSource,
)
from .policy import (
    Config,
    ConfigError,
    GateError,
    Layer,
    ParsedSpec,
    PolicyTable,
    RATCHET_BUDGET_SECONDS,
    RawTable,
    UsageError,
)
from .python_syntax import read_python
from .runner import CheckDeadline


@dataclass(frozen=True)
class _GraphSpec:
    """Record the program files the graph check reads, beyond the classes it selects."""
    programs: tuple[str, ...] = ()


class _FileRow(TypedDict):
    path: str
    language: str | None


class _TreeRow(TypedDict):
    path: str
    directories: list[_TreeRow]
    files: list[_FileRow]


class _DirectoryEdges(TypedDict):
    source: str
    target: str
    edges: list[EdgeRow]


class _DirectoryCycle(TypedDict):
    component: list[str]
    edges: list[EdgeRow]


class _DirectoryRollup(TypedDict):
    depth: int
    directories: list[str]
    cycles: list[_DirectoryCycle]
    edges: list[_DirectoryEdges]


@dataclass(frozen=True)
class _DirectoryLayer:
    """Project file edges onto folder endpoints at one depth of the module tree."""
    depth: int
    directories: list[str]
    pairs: list[tuple[str, str, Edge]]
    components: list[list[str]]

    def cyclic_pairs(self) -> dict[tuple[str, ...], list[tuple[str, str, Edge]]]:
        """Group the original cross-folder occurrences by cyclic folder component."""
        membership = _cycle_membership(self.components)
        cycles: dict[tuple[str, ...], list[tuple[str, str, Edge]]] = {
            tuple(component): [] for component in self.components
        }
        for source, target, edge in self.pairs:
            if (
                source != target
                and source in membership and membership[source] == membership.get(target)
            ):
                component = tuple(self.components[membership[source]])
                cycles[component].append((source, target, edge))
        return cycles


PATH_LOAD = "path-load"
DEFERRED_PATH_LOAD = "deferred-path-load"
_PATH_LOAD_KINDS = frozenset((PATH_LOAD, DEFERRED_PATH_LOAD))
_SOURCER_LOAD_KINDS = _PATH_LOAD_KINDS | {"require", "deferred-require", "source"}


def measured_path(root: Path, source: str, paths: dict[str, str], operand: str) -> str | None:
    """Anchor a dependency operand inside the checkout and require a measured source target."""
    path = os.path.join(root, Path(source).parent, operand)
    if not os.path.isfile(path):
        return None
    try:
        return paths.get(os.path.realpath(path, strict=True))
    except (OSError, ValueError):
        return None


@dataclass(frozen=True, kw_only=True)
class UnresolvedReference:
    """Keep the lookup kind and original operand for a dependency the reader could not resolve."""
    kind: str
    operand: str | None
    possible_targets: tuple[str, ...]
    extraction_finding: bool = False
    uses_names: bool = True


@dataclass(frozen=True, kw_only=True)
class _DependencyInputs:
    """Supply the Python lookup roots for graph extraction."""
    python_import_roots: tuple[str, ...] = Config.python_import_roots


_DEFAULT_DEPENDENCY_INPUTS = _DependencyInputs()


@dataclass(frozen=True, kw_only=True)
class GraphExecution:
    """Supply the graph reader registry and the time and output space for extraction."""
    partial: DependencyEvidence | None = None
    evidence_dir: Path | None = None
    budget: int = RATCHET_BUDGET_SECONDS
    driver_for: Callable[[str | None], EdgeDriver]


def unresolved(
    file: str, line: int, reason: str, message: str, *, reference: UnresolvedReference,
) -> UnresolvedDiagnostic:
    """Build one diagnostic row for a source reference with a failed resolution."""
    row = UnresolvedDiagnostic(
        file=file, line=line, kind=reference.kind, operand=reference.operand, reason=reason, message=message,
        possible_targets=list(reference.possible_targets),
    )
    if reference.extraction_finding:
        row["extraction_finding"] = True
    if not reference.uses_names:
        row["uses_names"] = False
    return row


def _extraction_rows(evidence: DependencyEvidence) -> list[ReaderDiagnostic]:
    """Give the rows that carry extraction findings, whatever list holds them."""
    return [
        *evidence.reader_refusals,
        *(row for row in evidence.unresolved if row.get("extraction_finding")),
    ]


Outgoing = dict[str, dict[str, Edge]]
Incoming = dict[str, set[str]]
Cycle = tuple[list[str], tuple[Edge, ...]]
def _adjacency(modules: list[str], edges: list[Edge]) -> tuple[Outgoing, Incoming]:
    outgoing: Outgoing = {module: {} for module in modules}
    incoming: Incoming = {module: set() for module in modules}
    for edge in edges:
        outgoing[edge.source].setdefault(edge.target, edge)
        incoming[edge.target].add(edge.source)
    return outgoing, incoming


def _finish_from(module: str, outgoing: Outgoing, seen: set[str]) -> Iterator[str]:
    seen.add(module)
    stack = [(module, iter(outgoing[module]))]
    while stack:
        current, neighbors = stack[-1]
        target = next(neighbors, None)
        if target is None:
            yield current
            stack.pop()
        elif target not in seen:
            seen.add(target)
            stack.append((target, iter(outgoing[target])))


def _finish_order(outgoing: Outgoing) -> list[str]:
    seen: set[str] = set()
    finished: list[str] = []
    for module in outgoing:
        if module not in seen:
            finished.extend(_finish_from(module, outgoing, seen))
    return finished


def _components(outgoing: Outgoing, incoming: Incoming) -> list[list[str]]:
    seen: set[str] = set()
    components: list[list[str]] = []
    for module in reversed(_finish_order(outgoing)):
        if module in seen:
            continue
        seen.add(module)
        component = [module]
        for current in component:
            for source in incoming[current] - seen:
                seen.add(source)
                component.append(source)
        if len(component) > 1:
            components.append(sorted(component))
    return sorted(components)


def _cycle_path(last: Edge, parent: dict[str, Edge | None]) -> tuple[Edge, ...]:
    cycle = [last]
    while (previous := parent[cycle[-1].source]) is not None:
        cycle.append(previous)
    return tuple(reversed(cycle))


def _cycle_from(start: str, members: set[str], outgoing: Outgoing) -> tuple[Edge, ...]:
    parent: dict[str, Edge | None] = {start: None}
    queue = deque([start])
    while queue:
        source = queue.popleft()
        neighbors = outgoing[source]
        if source != start and start in neighbors:
            return _cycle_path(neighbors[start], parent)
        for target in sorted(neighbors.keys() & members - parent.keys()):
            parent[target] = neighbors[target]
            queue.append(target)
    return ()


def _shortest_cycle(component: list[str], outgoing: Outgoing) -> tuple[Edge, ...]:
    members = set(component)
    return min(
        (_cycle_from(module, members, outgoing) for module in component),
        key=lambda cycle: (len(cycle), cycle),
    )


def _matched_paths(modules: Iterable[str], patterns: tuple[str, ...]) -> set[str]:
    return {module for module in modules if any(fnmatchcase(module, pattern) for pattern in patterns)}


def _defines_python_tests(tree: ast.Module) -> bool:
    """Find a test method under unittest's name prefix, or a module-level test function."""
    scopes = [("test_", tree.body)]
    scopes.extend(("test", node.body) for node in ast.walk(tree) if isinstance(node, ast.ClassDef))
    return any(
        isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith(prefix)
        for prefix, body in scopes for node in body
    )


def _defines_tests(root: Path, path: str, language: str | None) -> bool:
    """Tell a test-flagged file that holds test cases from the support files that suites share."""
    if language == SourceLanguage.PYTHON:
        try:
            tree, _text, _encoding = read_python(path, root / path)
        except (SourceReadError, OSError):
            return True
        return _defines_python_tests(tree)
    if language == SourceLanguage.LISP:
        try:
            return "(ert-deftest" in (root / path).read_text(encoding="utf-8", errors="replace")
        except OSError:
            return True
    return False


def _suite_imports(edges: list[Edge], suites: set[str]) -> list[Edge]:
    return [
        edge for edge in edges
        if edge.source != edge.target and edge.source in suites and edge.target in suites
    ]


def _program_dependencies(edges: list[Edge], programs: set[str], test_sources: frozenset[str]) -> list[Edge]:
    exempt_sources = programs | test_sources
    return [edge for edge in edges if edge.target in programs and edge.source not in exempt_sources]


def _graph_report(
    extraction: Extraction, outgoing: Outgoing, incoming: Incoming, findings: int,
) -> static_findings.ReportFields:
    return {
        **mapping(extraction.report(), "module graph extraction"),
        _FAN_IN: {module: len(incoming[module]) for module in extraction.modules},
        _FAN_OUT: {module: len(outgoing[module]) for module in extraction.modules},
        "value": findings,
        "threshold": 0,
    }


def _dependencies(
    root: Path,
    sources: Mapping[str, str],
    *,
    selection: _DependencyInputs = _DEFAULT_DEPENDENCY_INPUTS,
    execution: GraphExecution,
) -> Extraction:
    """Extract repository dependency edges and retain evidence for every unresolved reference."""
    root = root.absolute()
    modules = sorted(sources)
    evidence = DependencyEvidence(python_import_roots=selection.python_import_roots)
    if execution.partial is not None:
        evidence.reader_refusals = execution.partial.reader_refusals
        evidence.unresolved = execution.partial.unresolved
    resolved_root = root.resolve()
    paths = {str(resolved_root / module): module for module in modules}
    graph = GraphSource(root, modules, paths, evidence, execution.evidence_dir, execution.budget)
    groups = partition_languages(sources)
    edges: list[Edge] = []
    for language in dict.fromkeys((SourceLanguage.LISP, SourceLanguage.BASH, SourceLanguage.PYTHON, *groups)):
        group_paths = groups.get(language, [])
        measure = optional_driver(execution.driver_for, language)
        if measure is None:
            continue
        CheckDeadline.mark("module graph dependencies")
        edges.extend(measure(graph, group_paths, None))
    CheckDeadline.mark("module graph dependencies")
    return Extraction(modules, edges, evidence)


def _measure_graph(
    extraction: Extraction, spec: _GraphSpec, *, test_sources: frozenset[str], suites: frozenset[str],
) -> tuple[Extraction, static_findings.ReportFields, list[Cycle], list[Edge], list[Edge]]:
    """Add each library's calls to its sourcer, then summarize relationships, cycles and their locations."""
    edges = _legacy_edges(extraction.edges)
    modules = extraction.modules
    sourcer_pairs = _sourcer_pairs(extraction)
    reverse_edges = [reverse for _, reverse in sourcer_pairs]
    outgoing, incoming = _adjacency(modules, [*edges, *reverse_edges])
    components = _components(outgoing, incoming)
    membership = _cycle_membership(components)
    sourcer_cycles: dict[int, tuple[Edge, ...]] = {}
    for pair in sorted(tuple(sorted(pair)) for pair in sourcer_pairs):
        sourcer_cycles.setdefault(membership[pair[0].source], pair)
    cycles = [
        (component, sourcer_cycles.get(index) or _shortest_cycle(component, outgoing))
        for index, component in enumerate(components)
    ]
    cycles.extend(_self_cycles(outgoing))
    cycles.sort(key=itemgetter(0))
    suite_edges = _suite_imports(edges, set(suites))
    programs = _matched_paths(modules, spec.programs)
    program_edges = _program_dependencies(edges, programs, test_sources)
    findings = len(cycles) + len(suite_edges) + len(program_edges)
    graph = Extraction(modules, [*extraction.edges, *reverse_edges], extraction.evidence)
    return graph, _graph_report(graph, outgoing, incoming, findings), cycles, suite_edges, program_edges


def _calls_to_loaders(
    functions: FunctionEvidence, loads: Mapping[tuple[str, str], Edge],
) -> Iterator[tuple[Edge, Edge]]:
    definitions: dict[str, dict[str, int]] = defaultdict(dict)
    for site in functions.definitions:
        locations = definitions[site.name]
        locations[site.path] = min(locations.get(site.path, site.line), site.line)
    for site in functions.calls:
        targets = definitions.get(site.name, {})
        if len(targets) != 1:
            continue
        (target, line), = targets.items()
        if loading := loads.get((target, site.path)):
            yield loading, Edge(site.path, target, site.line, "sourcer-call", target_line=line)


def _sourcer_pairs(extraction: Extraction) -> list[tuple[Edge, Edge]]:
    loads = {
        (edge.source, edge.target): edge for edge in reversed(sorted(extraction.edges))
        if edge.kind in _SOURCER_LOAD_KINDS and edge.source != edge.target
    }
    return [
        pair for evidence in extraction.evidence.functions.values()
        for pair in _calls_to_loaders(evidence, loads)
    ]


def _self_cycles(outgoing: Outgoing) -> Iterator[Cycle]:
    for path, neighbors in outgoing.items():
        if path in neighbors:
            yield [path], (neighbors[path],)


_ESTABLISHED_RANK = 2
_EDGE_RANKS = {Edge.LAUNCH: 0, PATH_LOAD: 1, DEFERRED_PATH_LOAD: 1}


def _edge_rank(edge: Edge) -> int:
    return _EDGE_RANKS.get(edge.kind, _ESTABLISHED_RANK)


def _legacy_edges(edges: list[Edge]) -> list[Edge]:
    """Keep the first established kind at a coordinate, ahead of any path load, and that ahead of a launch."""
    representatives: dict[tuple[str, str, int], Edge] = {}
    for edge in edges:
        coordinate = edge.source, edge.target, edge.line
        existing = representatives.get(coordinate)
        if existing is None or _edge_rank(existing) <= min(_edge_rank(edge), _ESTABLISHED_RANK - 1):
            representatives[coordinate] = edge
    return [representatives[coordinate] for coordinate in sorted(representatives)]


def _tree_directories(files: Iterable[Path]) -> dict[Path, _TreeRow]:
    parents = {parent for file in files for parent in file.parents}
    parents.add(Path("."))
    return {
        path: {ResultField.PATH: path.as_posix(), "directories": [], "files": []}
        for path in parents
    }


def _module_tree(modules: list[str], languages: Mapping[str, str | None]) -> _TreeRow:
    paths = [(file, Path(file)) for file in sorted(modules)]
    directories = _tree_directories(path for _, path in paths)
    root = Path(".")
    for path in sorted(directories.keys() - {root}):
        directories[path.parent]["directories"].append(directories[path])
    for file, path in paths:
        directories[path.parent]["files"].append({ResultField.PATH: file, "language": languages[file]})
    return directories[root]


def _cycle_membership(components: list[list[str]]) -> dict[str, int]:
    return {path: index for index, component in enumerate(components) for path in component}


def _directory_layer(depth: int, parents: dict[str, tuple[str, ...]], edges: list[Edge]) -> _DirectoryLayer:
    ancestors = {path: Path(*parts[:depth]).as_posix() for path, parts in parents.items()}
    directories = sorted(set(ancestors.values()))
    pairs = [(ancestors[edge.source], ancestors[edge.target], edge) for edge in edges]
    cross = [Edge(source, target, 0) for source, target in
             dict.fromkeys((source, target) for source, target, _edge in pairs if source != target)]
    components = _components(*_adjacency(directories, cross))
    return _DirectoryLayer(depth, directories, pairs, components)


def _directory_layers(extraction: Extraction) -> Iterator[_DirectoryLayer]:
    """Visit the folder projections used by the folder rules in increasing depth."""
    parents = {path: Path(path).parts[:-1] for path in extraction.modules}
    edges = sorted(extraction.edges)
    for depth in range(max(map(len, parents.values()), default=-1) + 1):
        yield _directory_layer(depth, parents, edges)


def _directory_rollup(layer: _DirectoryLayer) -> _DirectoryRollup:
    groups: dict[tuple[str, str], list[EdgeRow]] = defaultdict(list)
    for source, target, edge in layer.pairs:
        groups[source, target].append(edge.to_json())
    cycles: list[_DirectoryCycle] = [
        _DirectoryCycle(component=list(component), edges=[edge.to_json() for _, _, edge in pairs])
        for component, pairs in layer.cyclic_pairs().items()
    ]
    return _DirectoryRollup(
        depth=layer.depth, directories=layer.directories, cycles=cycles,
        edges=[_DirectoryEdges(source=source, target=target, edges=groups[source, target])
               for source, target in sorted(groups)],
    )


def _conventional_interfaces(
    source_initializers: Mapping[str, str | None], root_name: str,
) -> dict[str, set[str]]:
    conventional: dict[str, set[str]] = defaultdict(set)
    for path, initializer in source_initializers.items():
        file = PurePosixPath(path)
        folder_name = file.parent.name or root_name
        if folder_name in (file.name, file.stem) or file.name == initializer:
            conventional[file.parent.as_posix()].add(path)
    return conventional


_ANCESTOR_INTERNAL: Final = "ancestor-internal"
_SUBTREE_INTERNAL: Final = "subtree-internal"
_FOLDER_CYCLE: Final = "folder-cycle"
_CYCLE: Final = "cycle"
_SUITE_IMPORT: Final = "suite-import"
_PROGRAM_DEPENDENCY: Final = "program-dependency"


def _bypassed_boundary(
    edge: Edge, interfaces: Mapping[str, set[str]],
) -> tuple[str, str] | None:
    target_folder = PurePosixPath(edge.target).parent
    source_folder = PurePosixPath(edge.source).parent
    if target_folder in source_folder.parents:
        folder = target_folder.as_posix()
        return None if edge.target in interfaces.get(folder, ()) else (_ANCESTOR_INTERNAL, folder)
    for boundary in reversed((target_folder, *target_folder.parents)):
        folder = boundary.as_posix()
        if not source_folder.is_relative_to(boundary) and edge.target not in interfaces.get(folder, ()):
            return _SUBTREE_INTERNAL, folder
    return None


def _entry_points(folder: str, interfaces: Mapping[str, set[str]]) -> str:
    return ", ".join(sorted(interfaces.get(folder, ()))) or "no entry points"


def _located_edges(edges: list[Edge]) -> tuple[ratchet.Location, ...]:
    return tuple(dict.fromkeys(ratchet.Location(edge.source, edge.line, edge.line) for edge in edges))


def _subject(parts: tuple[str, ...]) -> str:
    """Keep a relationship subject distinct from the ratchet's path-qualified file subjects."""
    return json.dumps(parts, separators=(",", ":")).replace(":", r"\u003a")


def _interface_finding(
    identity: tuple[str, str, str, str, str], edges: list[Edge], interfaces: Mapping[str, set[str]],
) -> ratchet.Finding:
    rule, folder, source, target, _ = identity
    locations = _located_edges(edges)
    entry_points = sorted(interfaces.get(folder, ()))
    relation = "ancestor" if rule == _ANCESTOR_INTERNAL else "subtree"
    message = (f"{', '.join(map(str, locations))} -> {target} bypasses {relation} {folder} "
               f"interface ({_entry_points(folder, interfaces)})")
    return ratchet.Finding(
        _subject(identity), 1, message,
        dict(rule=rule, folder=folder, source=source, target=target, interface=entry_points,
             occurrences=[edge.to_json() for edge in edges]), locations, rule=_rule(rule),
    )


def _interface_findings(
    edges: list[Edge], interfaces: Mapping[str, set[str]], test_suites: frozenset[str],
) -> list[ratchet.Finding]:
    groups: dict[tuple[str, str, str, str, str], list[Edge]] = defaultdict(list)
    for edge in sorted(edges):
        if edge.source in test_suites:
            continue
        if boundary := _bypassed_boundary(edge, interfaces):
            groups[(*boundary, edge.source, edge.target, edge.kind)].append(edge)
    return [_interface_finding(identity, edges, interfaces) for identity, edges in sorted(groups.items())]


def _folder_cycle_finding(
    component: tuple[str, ...], pairs: list[tuple[str, str, Edge]], interfaces: Mapping[str, set[str]],
) -> ratchet.Finding:
    entry_points = {folder: sorted(interfaces.get(folder, ())) for folder in component}
    edges = [edge for _, _, edge in pairs]
    details = dict.fromkeys(
        f"{edge.source}:{edge.line} -> {edge.target} "
        f"({target} interface: {_entry_points(target, interfaces)})"
        for _, target, edge in pairs
    )
    message = f"Folder cycle [{', '.join(component)}] via {', '.join(details)}"
    return ratchet.Finding(
        _subject((_FOLDER_CYCLE, *component)), 1, message,
        dict(rule=_FOLDER_CYCLE, component=list(component), interfaces=entry_points,
             occurrences=[edge.to_json() for edge in edges]), _located_edges(edges),
        rule=_rule(_FOLDER_CYCLE),
    )


def _folder_cycle_findings(
    layers: list[_DirectoryLayer], interfaces: Mapping[str, set[str]],
) -> list[ratchet.Finding]:
    cycles: dict[tuple[str, ...], list[tuple[str, str, Edge]]] = {}
    for layer in layers:
        for component, pairs in layer.cyclic_pairs().items():
            cycles.setdefault(component, pairs)
    return [
        _folder_cycle_finding(component, pairs, interfaces)
        for component, pairs in sorted(cycles.items())
    ]


def _folder_findings(
    context: AdapterContext, graph: Extraction, source_kinds: dict[str, str],
    layers: list[_DirectoryLayer], test_suites: frozenset[str],
) -> list[ratchet.Finding]:
    records = languages.Languages(context.language_drivers)
    initializers = {
        path: records[language].module_initializer for path, language in source_kinds.items()
    }
    interfaces = _conventional_interfaces(initializers, context.root.name)
    return [
        *_interface_findings(graph.edges, interfaces, test_suites),
        *_folder_cycle_findings(layers, interfaces),
    ]


_GRAPH_COUNTS = {
    GRAPH_MODULES_FIELD: "module_count", GRAPH_EDGES_FIELD: "edge_count", "providers": "provider_count",
}
_FAN_IN: Final = "fan_in"
_FAN_OUT: Final = "fan_out"
_TREE: Final = "tree"
_DIRECTORY_ROLLUPS: Final = "directory_rollups"
_GRAPH_TOTALS = (_FAN_IN, _FAN_OUT)


class _BoundedRollup(TypedDict):
    depth: int
    directory_count: int
    edge_count: int
    cycles: list[_DirectoryCycle]


def _bounded_rollups(report: static_findings.ReportFields) -> list[_BoundedRollup]:
    rows = report[_DIRECTORY_ROLLUPS]
    if not isinstance(rows, list):
        raise TypeError("expected directory rollup list")
    bounded: list[_BoundedRollup] = []
    for row in rows:
        if not isinstance(row, dict):
            raise TypeError("expected a directory rollup")
        bounded.append({
            "depth": row["depth"],
            "directory_count": len(row["directories"]),
            "edge_count": len(row["edges"]),
            "cycles": row["cycles"],
        })
    return bounded


def _graph_counts(report: static_findings.ReportFields) -> dict[str, int]:
    counts: dict[str, int] = {}
    for key, count in _GRAPH_COUNTS.items():
        rows = report[key]
        if not isinstance(rows, list):
            raise TypeError(f"expected graph {key} list")
        counts[count] = len(rows)
    for name in sorted(set(_GRAPH_TOTALS).intersection(report)):
        totals = report[name]
        if not isinstance(totals, dict):
            raise TypeError(f"expected graph {name} counts")
        counts[name + "_total"] = sum(totals.values())
    return counts


def bounded_report(report: static_findings.ReportFields) -> static_findings.ReportFields:
    """Project the current graph's aggregates and diagnostic evidence."""
    if GRAPH_MODULES_FIELD not in report:
        return report
    detailed = {*_GRAPH_COUNTS, *_GRAPH_TOTALS, _TREE, _DIRECTORY_ROLLUPS}
    summary = dict(report)
    for key in detailed:
        summary.pop(key, None)
    summary.update(_graph_counts(report))
    if _DIRECTORY_ROLLUPS in report:
        summary[_DIRECTORY_ROLLUPS] = array(_bounded_rollups(report), "directory rollups")
    return summary


def _import_names(path: Path) -> Iterator[str]:
    parts = path.with_suffix("").parts
    if not all(part.isidentifier() for part in parts):
        return
    yield ".".join(parts)
    if len(parts) > 1 and path.name == "__init__.py":
        yield ".".join(parts[:-1])


@dataclass(frozen=True)
class PythonImports:
    """Repository paths and identities used by graph and mutation analysis."""

    root: Path
    roots: tuple[str, ...]

    @classmethod
    def from_repository(cls, root: Path, roots: tuple[str, ...]) -> PythonImports:
        """Validate import roots as real directories inside the checkout before resolving module names."""
        canonical_root = root.resolve()
        for relative in roots:
            directory = canonical_root / relative
            if Path(os.path.realpath(directory)) != directory or not directory.is_dir():
                raise ValueError(
                    f"python_import_roots: {relative!r}: expected an existing repository directory"
                )
        return cls(root, roots)

    def directories(self, source: Path | None = None) -> list[str]:
        """Provide configured import roots followed by the source file's own parent."""
        directories = [str(self.root / directory) for directory in self.roots]
        if source is not None:
            directories.append(str(self.root / source.parent))
        return directories

    def _relative_paths(self, source: Path) -> Iterator[Path]:
        for directory in self.roots:
            if source.is_relative_to(directory):
                yield source.relative_to(directory)

    def package(self, source: Path) -> tuple[str, ...]:
        """Infer the source's package from its most specific import root or its repository path."""
        relative = min(self._relative_paths(source), key=lambda path: len(path.parts), default=source)
        return relative.parts[:-1]

    def _names(self, source: Path) -> Iterator[str]:
        if source.suffix == SourceLanguage.PYTHON.suffix:
            for relative in self._relative_paths(source):
                yield from _import_names(relative)

    def identities(self, paths: Iterable[str]) -> dict[str, frozenset[str]]:
        """Index module names for source files, rejecting names supplied by multiple files."""
        providers: dict[str, str] = {}
        identities = {}
        for path in sorted(set(paths)):
            names = frozenset(self._names(Path(path)))
            for name in sorted(names):
                previous = providers.setdefault(name, path)
                if previous != path:
                    raise ValueError(f"ambiguous Python module {name!r}: {previous}, {path}")
            identities[path] = names
        return identities


def callee_parts(node: ast.expr) -> tuple[str, ...]:
    """Split a simple name or attribute chain into its ordered identifiers."""
    attributes = []
    while isinstance(node, ast.Attribute):
        attributes.append(node.attr)
        node = node.value
    return (node.id, *reversed(attributes)) if isinstance(node, ast.Name) else ()


def parse_source(root: Path, source: str) -> tuple[ast.Module, symtable.SymbolTable]:
    """Read a Python file and build both its syntax tree and lexical binding table."""
    try:
        tree, text, _ = read_python(source, root / source)
        table = symtable.symtable(text, source, "exec")
    except SourceReadError as error:
        reason = str(error).removeprefix(f"{source}: ")
        raise SourceReadError(
            f"{source}: expected readable, valid Python source, got {reason}",
            line=error.line, stage=error.stage,
        ) from error
    except (SyntaxError, RecursionError) as error:
        line = (error.lineno or 1) if isinstance(error, SyntaxError) else 1
        raise SourceReadError(
            f"{source}: expected readable, valid Python source, got {error}", line=line,
        ) from error
    return tree, table


def _module_graph_spec(raw: RawTable, root: Path, path: Path, key: str) -> ParsedSpec:
    programs = PolicyTable(raw, path, key).strings("programs", ())
    return ParsedSpec(_GraphSpec(programs), "module-graph/4", ("static",), threshold=0)


def _graph_finding(
    subject: str,
    edges: tuple[Edge, ...],
    rule: str,
    **measurement: str | list[str] | list[EdgeRow] | EdgeRow | None,
) -> ratchet.Finding:
    """Report measured edges under a stable graph subject."""
    locations = []
    descriptions = []
    for edge in edges:
        source = ratchet.Location(edge.source, edge.line, edge.line)
        locations.append(source)
        if edge.target_line is None:
            descriptions.append(str(source))
        else:
            target = ratchet.Location(edge.target, edge.target_line, edge.target_line)
            locations.append(target)
            descriptions.append(f"{source} -> {target}")
    return ratchet.Finding(
        subject, 1, ", ".join(descriptions), dict(measurement), tuple(locations), rule=rule,
    )


def _graph_cycle_finding(component: list[str], cycle: tuple[Edge, ...]) -> ratchet.Finding:
    route = " -> ".join([*(edge.source for edge in cycle), cycle[0].source])
    kinds = {edge.kind for edge in cycle}
    kind = cycle[0].kind if len(kinds) == 1 else "dependency"
    return _graph_finding(
        f"Cyclic {kind} ({route}), component [{', '.join(component)}]", cycle, _rule(_CYCLE),
        component=component, cycle=[edge.to_json() for edge in cycle],
    )


def _graph_findings(
    cycles: list[Cycle], suite_edges: list[Edge],
    program_edges: list[Edge],
) -> list[ratchet.Finding]:
    findings = [_graph_cycle_finding(component, cycle) for component, cycle in cycles]
    findings.extend(
        _graph_finding(
            f"Suite {edge.kind} ({edge.source} -> {edge.target}) at line {edge.line}",
            (edge,), _rule(_SUITE_IMPORT), edge=edge.to_json(),
        )
        for edge in suite_edges
    )
    findings.extend(
        _graph_finding(
            f"Dependency on program ({edge.source} -> {edge.target}) at line {edge.line}",
            (edge,), _rule(_PROGRAM_DEPENDENCY), edge=edge.to_json(),
        )
        for edge in program_edges
    )
    return findings


def _require_graph_budget() -> None:
    if CheckDeadline.remaining(RATCHET_BUDGET_SECONDS) <= 0:
        raise ValueError("module graph dependency extraction deadline exceeded")


def read_graph(
    context: AdapterContext, sources: dict[str, str],
    execution: GraphExecution,
) -> Extraction:
    """Read a dependency graph within the active check budget."""
    _require_graph_budget()
    CheckDeadline.mark("module graph dependencies")
    extraction = _dependencies(
        context.root,
        sources,
        selection=_DependencyInputs(
            python_import_roots=context.config.python_import_roots,
        ),
        execution=execution,
    )
    _require_graph_budget()
    return extraction


def _extract_graph(
    context: AdapterContext, sources: dict[str, str], partial: DependencyEvidence,
) -> Extraction:
    """Reuse a complete extraction for the same classified inputs and import roots."""
    key = tuple(sorted(sources.items())), context.config.python_import_roots
    _require_graph_budget()
    cache = context.graph_cache
    if cache is not None and key in cache.completed:
        return cache.completed[key]
    extraction = read_graph(context, sources, GraphExecution(
        partial=partial, evidence_dir=context.evidence_dir,
        budget=RATCHET_BUDGET_SECONDS, driver_for=edge_driver(context.language_drivers),
    ))
    if cache is not None and not _extraction_rows(extraction.evidence):
        cache.completed[key] = extraction
    return extraction


def _print_graph_diagnostics(context: AdapterContext, rows: Iterable[ReaderDiagnostic]) -> None:
    for row in rows:
        print(f"{context.prefix}: {row['file']}:{row[ResultField.LINE]}: {row['message']}", file=sys.stderr)


def _report_graph_diagnostics(
    context: AdapterContext, graph: Extraction, rows: Iterable[ReaderDiagnostic],
) -> None:
    """Emit reader diagnostics once for each cached complete graph."""
    cache = context.graph_cache
    if cache is None or id(graph) not in cache.diagnosed:
        _print_graph_diagnostics(context, rows)
        if cache is not None and not _extraction_rows(graph.evidence):
            cache.diagnosed.add(id(graph))


_GRAPH_RULES = (
    _ANCESTOR_INTERNAL, _CYCLE, _FOLDER_CYCLE,
    _PROGRAM_DEPENDENCY, _SUBTREE_INTERNAL, _SUITE_IMPORT,
)


def _rule(rule: str) -> str:
    return f"module_graph/{rule}"


@dataclass
class _GraphRun:
    context: AdapterContext
    run: CheckRun
    partial: DependencyEvidence
    stage: str = "module graph loading"

    def _step(self, stage: str) -> None:
        self.stage = stage
        CheckDeadline.mark(stage)

    def _read(self, candidates: list[str]) -> tuple[Extraction, dict[str, str]]:
        self._step("module graph inputs")
        source_kinds = self.context.registered_languages(candidates)
        self._step("module graph dependencies")
        return _extract_graph(self.context, source_kinds, self.partial), source_kinds

    def _finish(
        self, graph: Extraction, source_kinds: dict[str, str], findings: list[ratchet.Finding],
        measurement: Measurement,
    ) -> CheckResult:
        context = self.context
        _report_graph_diagnostics(context, graph, graph.evidence.diagnostics())
        result = self.run.judge(findings, f"{len(graph.modules)} modules measured", measurement)
        self.run.refuse_sources(result, [
            f"{row['file']}:{row['line']}: {row['message']}" for row in graph.evidence.reader_refusals
        ])
        reason = "full run"
        result.report_fields["selection"] = {
            "selected": dict.fromkeys(source_kinds, reason), "left_out": {}, "reason": reason,
        }
        return result

    def measure(self, spec: _GraphSpec) -> CheckResult:
        context = self.context
        CheckDeadline.mark(self.stage)
        candidates, _ = select_files(
            context.config, context.check, context.inventory_files, context.classes,
            context.language_drivers,
        )
        graph, source_kinds = self._read(candidates)
        test_suites = context.test_paths
        test_sources = test_suites.intersection(graph.modules)
        suites = frozenset(
            path for path in test_sources
            if _defines_tests(context.root, path, source_kinds.get(path))
        )
        measured, measurement, cycles, suite_edges, program_edges = _measure_graph(
            graph, spec, test_sources=test_sources, suites=suites,
        )
        layers = list(_directory_layers(graph))
        findings = _graph_findings(cycles, suite_edges, program_edges)
        findings.extend(_folder_findings(context, graph, source_kinds, layers, test_suites))
        measurement = {
            **measurement,
            "rules": list(_GRAPH_RULES),
            "value": len(findings),
            _TREE: mapping(_module_tree(graph.modules, source_kinds), "module tree"),
            _DIRECTORY_ROLLUPS: [mapping(_directory_rollup(layer), "directory rollup") for layer in layers],
        }
        result = self._finish(graph, source_kinds, findings, measurement_payload(measurement))
        result.graph = measured
        return result

    def failed(self, error: Exception) -> CheckResult:
        context = self.context
        result = self.run.failed(error)
        if _extraction_rows(self.partial):
            result.measurement = measurement_payload(self.partial.report())
            _print_graph_diagnostics(context, _extraction_rows(self.partial))
        return result


def _run_module_graph(context: AdapterContext) -> CheckResult:
    spec = context.check.spec
    assert isinstance(spec, _GraphSpec)
    partial = DependencyEvidence(python_import_roots=context.config.python_import_roots)
    run = CheckRun(context.check, context.prefix)
    graph = _GraphRun(context, run, partial)
    try:
        return graph.measure(spec)
    except ConfigError as error:
        return run.misconfigured(error)
    except UsageError:
        raise
    except (GateError, ValueError, TimeoutError, RecursionError) as error:
        return graph.failed(error)


def edge_driver(registry: LanguageRegistry) -> Callable[[str | None], EdgeDriver]:
    """Bind module-edge discovery to the supplied language measurements."""
    return languages.Languages(registry).reader("module_edges")


ADAPTER = AdapterDescriptor(
    "module_graph",
    ("programs",),
    _module_graph_spec,
    _run_module_graph,
    location_coverage="complete",
    runs_suite=False,
    judges_tests=True,
    judges_non_code=False,
    measures="tree",
    profile_rule=ProfileRule(0, "module_edges", required=True, coverage_priority=11),
    layer=Layer.ARCHITECTURE,
    map_fields=(
        GRAPH_MODULES_FIELD, GRAPH_EDGES_FIELD, ResultField.UNRESOLVED,
    ),
    read_only_graph=True,
    guidance=AdapterGuidance(
        principle=(
            "Keep dependencies acyclic and route access through the target folder's interface."
        ),
        fixes=(
            "Remove an unnecessary dependency.",
            "Direct callers to the module that owns the capability through its public entry point.",
            "Move related state and behavior behind one interface to break cycles or upward dependencies.",
        ),
        refused=(
            "Bypassing an interface through a private import or dynamic load.",
            "Moving every implementation file into the interface to preserve the edges.",
        ),
    ),
    rules=CatalogRule.catalog(("python", "lisp", "bash"), *_GRAPH_RULES),
)
