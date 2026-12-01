"""Resolve language dependencies, then evaluate module boundaries, cycles and tree structure."""
from __future__ import annotations

import ast
import os.path
import symtable
import tokenize
from collections import defaultdict, deque
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from fnmatch import fnmatchcase
from operator import itemgetter
from pathlib import Path
from typing import NamedTuple, TypedDict

from . import languages
from .files import MeasurementUnavailableError, partition_languages
from .graph_evidence import (
    DependencyEvidence as DependencyEvidence, Edge as Edge, EdgeDriver as EdgeDriver,
    ElispGraphRows as ElispGraphRows, Extraction as Extraction, FunctionEvidence, GraphCache as GraphCache,
    GraphSource as GraphSource,
)
from .policy import CapabilityDef, ModuleDef, RATCHET_BUDGET_SECONDS
from .runner import mark_step


@dataclass(frozen=True)
class GraphSpec:
    """Record the source, suite and program classes visible to the graph check."""
    classes: tuple[str, ...]
    suites: tuple[str, ...]
    programs: tuple[str, ...] = ()


class ImportBinding(NamedTuple):
    """Relate a Python name to its resolved module and optional member."""

    source: str
    target: str
    local: tuple[str, ...]
    member: tuple[str, ...]


class _FileRow(TypedDict):
    path: str
    language: str | None


class _TreeRow(TypedDict):
    path: str
    directories: list[_TreeRow]
    files: list[_FileRow]


class _DirectoryCycle(TypedDict):
    component: list[str]
    edges: list[dict[str, str | int]]


class _DirectoryRollup(TypedDict):
    depth: int
    directories: list[str]
    cycles: list[_DirectoryCycle]
    edges: list[dict[str, object]]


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
            if source != target and _internal_group(source, target, membership):
                component = tuple(self.components[membership[source]])
                cycles[component].append((source, target, edge))
        return cycles


def _pattern_owners(
    modules: Mapping[str, ModuleDef], code_paths: frozenset[str], findings: list[dict[str, object]],
) -> dict[str, list[str]]:
    matches: dict[str, list[str]] = {path: [] for path in sorted(code_paths)}
    for name, module in sorted(modules.items()):
        owned = set()
        for index, pattern in enumerate(module.files):
            paths = _matched_paths(matches, (pattern,))
            owned.update(paths)
            if not paths:
                key = f"modules.{name}.files[{index}]"
                findings.append({"rule": "unused-pattern", "module": name, "key": key, "pattern": pattern,
                                 "message": f"{key}: pattern {pattern!r} matches no inventoried code file"})
        for path in owned:
            matches[path].append(name)
    return matches


def _entry_point_reason(path: str, name: str, files: set[str], matches: dict[str, list[str]]) -> str | None:
    if path not in files:
        return "absent from inventory"
    if path not in matches:
        return "not an inventoried code file"
    owners = matches[path]
    if owners == [name]:
        return None
    if len(owners) == 1:
        return f"owned by {owners[0]}"
    return f"has multiple module owners: {', '.join(owners)}" if owners else "has no module owner"


def _entry_point_findings(
    key: str, owner: str, paths: tuple[str, ...], present: set[str], matches: dict[str, list[str]],
) -> Iterator[dict[str, object]]:
    for index, path in enumerate(paths):
        if reason := _entry_point_reason(path, owner, present, matches):
            item = f"{key}.entry_points[{index}]"
            yield {"rule": "invalid-entry-point", "module": owner, "key": item, "file": path,
                   "reason": reason, "message": f"{item}: {path}: {reason}"}


def _assign_residual_ownership(modules: Mapping[str, ModuleDef], matches: dict[str, list[str]]) -> None:
    for name, module in modules.items():
        if not module.residual:
            continue
        for owners in matches.values():
            if not owners:
                owners.append(name)
        return


def resolve_ownership(
    modules: Mapping[str, ModuleDef], files: Iterable[str], code_paths: frozenset[str],
    capabilities: Iterable[tuple[str, CapabilityDef]] = (),
) -> tuple[dict[str, str], list[dict[str, object]]]:
    """Resolve ownership for inventoried paths and report missing, overlapping or invalid module declarations.
    """
    findings: list[dict[str, object]] = []
    matches = _pattern_owners(modules, code_paths, findings)
    _assign_residual_ownership(modules, matches)
    ownership = {}
    for path, owners in matches.items():
        if len(owners) == 1:
            ownership[path] = owners[0]
        elif owners:
            findings.append({"rule": "ambiguous-ownership", "file": path, "owners": owners,
                             "message": f"{path}: multiple module owners: {', '.join(owners)}"})
        else:
            findings.append({"rule": "uncovered-file", "file": path,
                             "message": f"{path}: no declared module owner"})
    present = set(files)
    for name, module in sorted(modules.items()):
        findings.extend(_entry_point_findings(f"modules.{name}", name, module.entry_points, present, matches))
    for name, capability in sorted(capabilities, key=itemgetter(0)):
        findings.extend(_entry_point_findings(
            f"capabilities.{name}", capability.owner, capability.entry_points, present, matches,
        ))
    return ownership, findings


def folder_ownership(modules: Mapping[str, ModuleDef], code_paths: frozenset[str]) -> dict[str, str]:
    """Use declared ownership where unique and the containing tree folder otherwise."""
    owners, _ = resolve_ownership(modules, code_paths, code_paths)
    return {path: owners.get(path, Path(path).parent.as_posix()) for path in sorted(code_paths)}


def _failed_interface_conditions(
    modules: Mapping[str, ModuleDef], source: str, target: str, path: str,
) -> list[str]:
    failed = []
    if target not in modules[source].allowed_dependencies:
        failed.append("dependency-not-allowed")
    if path not in modules[target].entry_points:
        failed.append("target-not-entry-point")
    return failed


def _ordered_distinct_edges(edges: Iterable[Edge]) -> Iterator[Edge]:
    distinct = {(edge.source, edge.line, edge.target, edge.kind): edge for edge in edges}
    for key in sorted(distinct):
        yield distinct[key]


def interface_findings(
    modules: Mapping[str, ModuleDef], owners: dict[str, str], edges: Iterable[Edge],
) -> list[dict[str, object]]:
    """Check resolved intermodule edges against allowed dependencies and public entry files."""
    findings: list[dict[str, object]] = []
    for edge in _ordered_distinct_edges(edges):
        source, target = owners[edge.source], owners[edge.target]
        if source == target:
            continue
        failed = _failed_interface_conditions(modules, source, target, edge.target)
        if failed:
            findings.append({
                "rule": "module-interface", "edge": edge.to_json(),
                "source_module": source, "target_module": target,
                "failed_conditions": failed, "permitted_entry_points": sorted(modules[target].entry_points),
            })
    return findings


_CAPABILITY_CALL_KINDS = frozenset(("path-load", "require", "deferred-require", "source", "execute"))
_SOURCER_LOAD_KINDS = _CAPABILITY_CALL_KINDS - {"execute"}


def _capabilities_by_target(capabilities: Mapping[str, CapabilityDef]) -> dict[str, list[tuple[str, str]]]:
    by_target: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for name, capability in sorted(capabilities.items()):
        for path in capability.entry_points:
            by_target[path].append((name, capability.owner))
    return by_target


def capability_findings(
    capabilities: Mapping[str, CapabilityDef], owners: dict[str, str], edges: Iterable[Edge],
) -> Iterator[dict[str, object]]:
    """Report consumers that bypass the declared entry points of owned capabilities."""
    by_target = _capabilities_by_target(capabilities)
    calls = (edge for edge in edges if edge.kind in _CAPABILITY_CALL_KINDS)
    for edge in _ordered_distinct_edges(calls):
        source = owners[edge.source]
        for name, owner in by_target.get(edge.target, ()):
            if source != owner:
                yield {
                    "rule": "capability-owner", "file": edge.source, "line": edge.line,
                    "capability": name, "owner": owner, "source_module": source, "edge": edge.to_json(),
                    "message": f"capability {name!r} can only be invoked by its owner {owner!r}",
                }


def multi_module_findings(
    owners: dict[str, str], edges: Iterable[Edge], tracked_code_paths: frozenset[str],
) -> list[dict[str, object]]:
    """Find cycles among active modules using edges from tracked production code."""
    dependents: dict[str, set[str]] = {}
    for edge in edges:
        if edge.target in tracked_code_paths:
            dependents.setdefault(edge.target, set()).add(owners[edge.source])
    return [
        {"rule": "multi-module-file", "file": path, "modules": sorted(modules),
         "message": f"{path}: direct dependents in modules {', '.join(sorted(modules))}"}
        for path, modules in sorted(dependents.items()) if len(modules) >= 2
    ]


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


@dataclass(frozen=True, kw_only=True)
class DependencyInputs:
    """Describe the source languages, parser and Python lookup roots for graph extraction."""
    elisp: ElispGraphRows | None = None
    shell_modules: Sequence[str] = ()
    parse_shell: Callable[[bytes, str], dict[str, object]] | None = None
    python_import_roots: tuple[str, ...] = (".",)


_DEFAULT_DEPENDENCY_INPUTS = DependencyInputs()


@dataclass(frozen=True, kw_only=True)
class GraphExecution:
    """Supply the graph reader registry and the time and output space for extraction."""
    partial: DependencyEvidence | None = None
    evidence_dir: Path | None = None
    budget: int = RATCHET_BUDGET_SECONDS
    driver_for: Callable[[str | None], EdgeDriver]


def unresolved(
    file: str, line: int, reason: str, message: str, *, reference: UnresolvedReference,
) -> dict[str, object]:
    """Build one diagnostic row for a source reference with a failed resolution."""
    return {"file": file, "line": line, "kind": reference.kind, "operand": reference.operand,
            "reason": reason, "message": message}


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
) -> dict[str, object]:
    return {
        **extraction.report(),
        "fan_in": {module: len(incoming[module]) for module in extraction.modules},
        "fan_out": {module: len(outgoing[module]) for module in extraction.modules},
        "value": findings,
        "threshold": 0,
    }


def _measure_edges(
    graph: GraphSource, groups: dict[str | None, list[str]], prepared: Mapping[str, ElispGraphRows],
    driver_for: Callable[[str | None], EdgeDriver],
) -> list[Edge]:
    edges: list[Edge] = []
    for language in dict.fromkeys((languages.LISP, languages.BASH, languages.PYTHON, *groups)):
        sources = groups.get(language, [])
        try:
            _measure = driver_for(language)
        except MeasurementUnavailableError:
            if sources:
                raise
        else:
            mark_step("module graph dependencies")
            edges.extend(_measure(graph, sources, prepared.get(language) if language is not None else None))
    mark_step("module graph dependencies")
    return edges


def dependencies(
    root: Path,
    sources: Mapping[str, str | None] | list[str],
    *,
    selection: DependencyInputs = _DEFAULT_DEPENDENCY_INPUTS,
    execution: GraphExecution,
) -> Extraction:
    """Extract repository dependency edges and retain evidence for every unresolved reference."""
    elisp = selection.elisp
    if isinstance(sources, list):
        sources = (
            dict.fromkeys(sources, languages.PYTHON)
            | dict.fromkeys(elisp or {}, languages.LISP)
            | dict.fromkeys(selection.shell_modules, languages.BASH)
        )
    root = root.absolute()
    modules = sorted(sources)
    evidence = DependencyEvidence(python_import_roots=selection.python_import_roots)
    if execution.partial is not None:
        evidence.reader_refusals = execution.partial.reader_refusals
    resolved_root = root.resolve()
    paths = {str(resolved_root / module): module for module in modules}
    graph = GraphSource(
        root, modules, paths, evidence, selection.parse_shell, execution.evidence_dir, execution.budget
    )
    prepared = {} if elisp is None else {languages.LISP: elisp}
    edges = _measure_edges(graph, partition_languages(sources), prepared, execution.driver_for)
    return Extraction(modules, edges, evidence)


def measure_graph(
    extraction: Extraction, spec: GraphSpec, *, test_sources: frozenset[str] = frozenset(),
) -> tuple[dict[str, object], list[Cycle], list[Edge], list[Edge]]:
    """Summarize intermodule relationships, cycles and their source locations."""
    edges = _legacy_edges(extraction.edges)
    modules = extraction.modules
    sourcer_pairs = _sourcer_pairs(extraction)
    reverse_edges = [reverse for _, reverse in sourcer_pairs]
    outgoing, incoming = _adjacency(modules, [*edges, *reverse_edges])
    cycles = _graph_cycles(outgoing, incoming, sourcer_pairs)
    suite_edges = _suite_imports(edges, _matched_paths(modules, spec.suites))
    programs = _matched_paths(modules, spec.programs)
    program_edges = _program_dependencies(edges, programs, test_sources)
    findings = len(cycles) + len(suite_edges) + len(program_edges)
    graph = Extraction(modules, [*extraction.edges, *reverse_edges], extraction.evidence)
    return _graph_report(graph, outgoing, incoming, findings), cycles, suite_edges, program_edges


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


def _graph_cycles(
    outgoing: Outgoing, incoming: Incoming, sourcer_pairs: list[tuple[Edge, Edge]],
) -> list[Cycle]:
    components = _components(outgoing, incoming)
    membership = _cycle_membership(components)
    sourcer_cycles: dict[int, tuple[Edge, ...]] = {}
    for pair in sorted(tuple(sorted(pair)) for pair in sourcer_pairs):
        sourcer_cycles.setdefault(membership[pair[0].source], pair)
    return [
        (component, sourcer_cycles.get(index) or _shortest_cycle(component, outgoing))
        for index, component in enumerate(components)
    ]


def _legacy_edges(edges: list[Edge]) -> list[Edge]:
    """Keep the first established kind at a coordinate, ahead of any path load."""
    representatives: dict[tuple[str, str, int], Edge] = {}
    for edge in edges:
        coordinate = edge.source, edge.target, edge.line
        existing = representatives.get(coordinate)
        if existing is None or existing.kind == "path-load":
            representatives[coordinate] = edge
    return [representatives[coordinate] for coordinate in sorted(representatives)]


def _directory(path: str) -> _TreeRow:
    return {"path": path, "directories": [], "files": []}


def _module_tree(modules: list[str], languages: Mapping[str, str | None]) -> _TreeRow:
    root = _directory(".")
    directories = {".": root}
    for file in sorted(modules):
        paths = Path(file)
        for parent in reversed(paths.parents):
            path = parent.as_posix()
            if path not in directories:
                node = _directory(path)
                directories[parent.parent.as_posix()]["directories"].append(node)
                directories[path] = node
        directories[paths.parent.as_posix()]["files"].append({"path": file, "language": languages[file]})
    for node in directories.values():
        node["directories"].sort(key=lambda row: row["path"])
    return root


def _cycle_membership(components: list[list[str]]) -> dict[str, int]:
    return {path: index for index, component in enumerate(components) for path in component}


def _internal_group(source: str, target: str, membership: dict[str, int]) -> bool:
    return source in membership and membership[source] == membership.get(target)


def _directory_groups(
    pairs: list[tuple[str, str, Edge]],
) -> dict[tuple[str, str], list[dict[str, str | int]]]:
    groups = defaultdict(list)
    for source, target, edge in pairs:
        groups[source, target].append(edge.to_json())
    return groups


def _directory_layer(depth: int, parents: dict[str, tuple[str, ...]], edges: list[Edge]) -> _DirectoryLayer:
    ancestors = {path: Path(*parts[:depth]).as_posix() for path, parts in parents.items()}
    directories = sorted(set(ancestors.values()))
    pairs = [(ancestors[edge.source], ancestors[edge.target], edge) for edge in edges]
    cross = [Edge(source, target, 0) for source, target in
             dict.fromkeys((source, target) for source, target, _edge in pairs if source != target)]
    components = _components(*_adjacency(directories, cross))
    return _DirectoryLayer(depth, directories, pairs, components)


def directory_layers(extraction: Extraction) -> Iterator[_DirectoryLayer]:
    """Visit the folder projections used by the module tree in increasing depth."""
    parents = {path: Path(path).parts[:-1] for path in extraction.modules}
    edges = sorted(extraction.edges)
    for depth in range(max(map(len, parents.values()), default=-1) + 1):
        yield _directory_layer(depth, parents, edges)


def _directory_rollup(layer: _DirectoryLayer) -> _DirectoryRollup:
    groups = _directory_groups(layer.pairs)
    cycles: list[_DirectoryCycle] = [
        {"component": list(component), "edges": [edge.to_json() for _, _, edge in pairs]}
        for component, pairs in layer.cyclic_pairs().items()
    ]
    return {
        "depth": layer.depth, "directories": layer.directories,
        "cycles": cycles,
        "edges": [{"source": source, "target": target, "edges": groups[source, target]}
                  for source, target in sorted(groups)],
    }


def _file_cycles(edges: list[Edge], components: list[list[str]]) -> list[tuple[Edge, ...]]:
    membership = _cycle_membership(components)
    groups = defaultdict(list)
    for edge in edges:
        if edge.source == edge.target or _internal_group(edge.source, edge.target, membership):
            groups[edge.source, edge.target, edge.kind].append(edge)
    return [tuple(groups[key]) for key in sorted(groups)]


def measure_tree(
    extraction: Extraction, languages: Mapping[str, str | None],
) -> tuple[dict[str, object], list[tuple[Edge, ...]]]:
    """Project resolved edges into file relationships and directory rollups."""
    modules = extraction.modules
    edges = sorted(extraction.edges)
    outgoing, incoming = _adjacency(modules, edges)
    cycles = _file_cycles(edges, _components(outgoing, incoming))
    report = _graph_report(extraction, outgoing, incoming, len(cycles))
    report["tree"] = _module_tree(modules, languages)
    report["directory_rollups"] = [_directory_rollup(layer) for layer in directory_layers(extraction)]
    return report, cycles


_GRAPH_COUNTS = {"modules": "module_count", "edges": "edge_count", "providers": "provider_count"}
_GRAPH_TOTALS = ("fan_in", "fan_out")


def _bounded_rollup(row: object) -> dict[str, object]:
    if not isinstance(row, dict):
        raise TypeError("expected a directory rollup")
    return {
        "depth": row["depth"],
        "directory_count": len(row["directories"]),
        "edge_count": len(row["edges"]),
        "cycles": row["cycles"],
    }


def _bounded_rollups(rows: object) -> list[dict[str, object]]:
    if not isinstance(rows, list):
        raise TypeError("expected directory rollup list")
    return [_bounded_rollup(row) for row in rows]


def _graph_counts(report: Mapping[str, object]) -> dict[str, object]:
    counts: dict[str, object] = {}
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


def bounded_report(report: Mapping[str, object]) -> Mapping[str, object]:
    """Project the current graph's aggregates and diagnostic evidence."""
    if "modules" not in report:
        return report
    detailed = {*_GRAPH_COUNTS, *_GRAPH_TOTALS, "tree", "directory_rollups"}
    summary = dict(report)
    for key in detailed:
        summary.pop(key, None)
    summary.update(_graph_counts(report))
    if "directory_rollups" in report:
        summary["directory_rollups"] = _bounded_rollups(report["directory_rollups"])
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
        if source.suffix == ".py":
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
        with tokenize.open(root / source) as stream:
            text = stream.read()
        tree = ast.parse(text, filename=source)
        table = symtable.symtable(text, source, "exec")
    except (OSError, SyntaxError, UnicodeError) as error:
        raise ValueError(f"{source}: expected readable, valid Python source, got {error}") from error
    return tree, table
