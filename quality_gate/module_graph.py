from __future__ import annotations

import ast
import os.path
import symtable
import tokenize
from collections import defaultdict, deque
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from operator import itemgetter
from pathlib import Path
from typing import Any

from . import languages
from .files import MeasurementUnavailableError, partition_languages
from .policy import GateError, RATCHET_BUDGET_SECONDS
from .runner import mark_step


@dataclass(frozen=True)
class GraphSpec:
    classes: tuple[str, ...]
    suites: tuple[str, ...]
    programs: tuple[str, ...] = ()


@dataclass(frozen=True, order=True)
class Edge:
    source: str
    target: str
    line: int
    kind: str = "import"

    def to_json(self) -> dict[str, str | int]:
        return {"source": self.source, "target": self.target, "line": self.line, "kind": self.kind}


def _pattern_owners(
    modules: dict[str, Any], code_paths: frozenset[str], findings: list[dict],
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
) -> Iterator[dict]:
    for index, path in enumerate(paths):
        if reason := _entry_point_reason(path, owner, present, matches):
            item = f"{key}.entry_points[{index}]"
            yield {"rule": "invalid-entry-point", "module": owner, "key": item, "file": path,
                   "reason": reason, "message": f"{item}: {path}: {reason}"}


def _assign_residual_ownership(modules: dict[str, Any], matches: dict[str, list[str]]) -> None:
    for name, module in modules.items():
        if not module.residual:
            continue
        for owners in matches.values():
            if not owners:
                owners.append(name)
        return


def resolve_ownership(
    modules: dict[str, Any], files: Iterable[str], code_paths: frozenset[str],
    capabilities: Iterable[tuple[str, Any]] = (),
) -> tuple[dict[str, str], list[dict]]:
    findings: list[dict] = []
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
    for name, capability in sorted(capabilities):
        findings.extend(_entry_point_findings(
            f"capabilities.{name}", capability.owner, capability.entry_points, present, matches,
        ))
    return ownership, findings


def _failed_interface_conditions(
    modules: dict[str, Any], source: str, target: str, path: str,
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
    modules: dict[str, Any], owners: dict[str, str], edges: Iterable[Edge],
) -> list[dict]:
    findings = []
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


def _capabilities_by_target(capabilities: dict[str, Any]) -> dict[str, list[tuple[str, str]]]:
    by_target: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for name, capability in sorted(capabilities.items()):
        for path in capability.entry_points:
            by_target[path].append((name, capability.owner))
    return by_target


def capability_findings(
    capabilities: dict[str, Any], owners: dict[str, str], edges: Iterable[Edge],
) -> Iterator[dict]:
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
) -> list[dict]:
    dependents: dict[str, set[str]] = {}
    for edge in edges:
        if edge.target in tracked_code_paths:
            dependents.setdefault(edge.target, set()).add(owners[edge.source])
    return [
        {"rule": "multi-module-file", "file": path, "modules": sorted(modules),
         "message": f"{path}: direct dependents in modules {', '.join(sorted(modules))}"}
        for path, modules in sorted(dependents.items()) if len(modules) >= 2
    ]


def _measured_path(root: Path, source: str, paths: dict[str, str], operand: str) -> str | None:
    path = os.path.join(root, Path(source).parent, operand)
    if not os.path.isfile(path):
        return None
    try:
        return paths.get(os.path.realpath(path, strict=True))
    except (OSError, ValueError):
        return None


def _unresolved(
    file: str, line: int, kind: str, operand: str | None, reason: str, message: str,
) -> dict:
    return {"file": file, "line": line, "kind": kind, "operand": operand,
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


_LOCATED_ORDER = itemgetter("file", "line")


def _outside_diagnostics(rows: list[dict]) -> list[dict]:
    return [
        {key: row[key] for key in ("file", "line", "message")}
        for row in sorted(rows, key=_LOCATED_ORDER)
    ]


@dataclass
class DependencyEvidence:
    unresolved: list[dict] = field(default_factory=list)
    reader_refusals: list[dict] = field(default_factory=list)
    providers: list[dict] = field(default_factory=list)
    python_import_roots: tuple[str, ...] = (".",)

    def report(self) -> dict:
        roots = list(self.python_import_roots) if self.python_import_roots != (".",) else []
        report = {
            "unresolved": [row.copy() for row in sorted(self.unresolved, key=_LOCATED_ORDER)],
            "reader_refusals": [row.copy() for row in self.reader_refusals],
            "providers": [row.copy() for row in self.providers],
            "python_import_roots": roots,
        }
        outside = _outside_diagnostics([*self.unresolved, *self.reader_refusals])
        if outside:
            report["outside_extractor"] = outside
        return report


@dataclass(frozen=True)
class Extraction:
    """Extracted evidence in occurrence order, before report and finding projections."""

    modules: list[str]
    edges: list[Edge]
    evidence: DependencyEvidence

    def report(self) -> dict:
        return {
            "modules": self.modules.copy(),
            "edges": [edge.to_json() for edge in sorted(self.edges)],
            **self.evidence.report(),
        }


GraphKey = tuple[tuple[tuple[str, str], ...], tuple[str, ...]]


@dataclass(frozen=True)
class GraphSource:
    root: Path
    modules: list[str]
    paths: dict[str, str]
    evidence: DependencyEvidence
    parse_shell: Callable[[bytes, str], dict] | None
    evidence_dir: Path | None
    budget: int


@dataclass
class GraphCache:
    completed: dict[GraphKey, Extraction] = field(default_factory=dict)
    diagnosed: set[int] = field(default_factory=set)
    classification_errors: dict[str, GateError] = field(default_factory=dict)

    def clear(self) -> None:
        self.completed.clear()
        self.diagnosed.clear()


def _graph_report(extraction: Extraction, outgoing: Outgoing, incoming: Incoming, findings: int) -> dict:
    return {
        **extraction.report(),
        "fan_in": {module: len(incoming[module]) for module in extraction.modules},
        "fan_out": {module: len(outgoing[module]) for module in extraction.modules},
        "value": findings,
        "threshold": 0,
    }


def _measure_edges(
    graph: GraphSource, groups: dict[str | None, list[str]], prepared: Mapping[str, dict],
    driver_for: Callable[[str | None], Callable],
) -> list[Edge]:
    edges = []
    for language in dict.fromkeys((languages.LISP, languages.BASH, languages.PYTHON, *groups)):
        sources = groups.get(language, [])
        try:
            measure = driver_for(language)
        except MeasurementUnavailableError:
            if sources:
                raise
        else:
            mark_step("module graph dependencies")
            edges.extend(measure(graph, sources, prepared.get(language)))
    mark_step("module graph dependencies")
    return edges


def dependencies(
    root: Path, sources: Mapping[str, str | None] | list[str], *,
    elisp: dict[str, list[dict]] | None = None, shell_modules: Sequence[str] = (),
    parse_shell: Callable[[bytes, str], dict] | None = None,
    python_import_roots: tuple[str, ...] = (".",),
    partial: DependencyEvidence | None = None, evidence_dir: Path | None = None,
    budget: int = RATCHET_BUDGET_SECONDS, driver_for: Callable[[str | None], Callable],
) -> Extraction:
    if isinstance(sources, list):
        sources = (
            dict.fromkeys(sources, languages.PYTHON)
            | dict.fromkeys(elisp or {}, languages.LISP)
            | dict.fromkeys(shell_modules, languages.BASH)
        )
    root = root.absolute()
    modules = sorted(sources)
    evidence = DependencyEvidence(python_import_roots=python_import_roots)
    if partial is not None:
        evidence.reader_refusals = partial.reader_refusals
    resolved_root = root.resolve()
    paths = {str(resolved_root / module): module for module in modules}
    graph = GraphSource(root, modules, paths, evidence, parse_shell, evidence_dir, budget)
    prepared = {} if elisp is None else {languages.LISP: elisp}
    edges = _measure_edges(graph, partition_languages(sources), prepared, driver_for)
    return Extraction(modules, edges, evidence)


def measure(
    root: Path, python_modules: list[str], spec: GraphSpec, *,
    elisp: dict[str, list[dict]] | None = None, shell_modules: Sequence[str] = (),
    parse_shell: Callable[[bytes, str], dict] | None = None,
    test_sources: frozenset[str] = frozenset(),
    python_import_roots: tuple[str, ...] = (".",), driver_for: Callable[[str | None], Callable],
) -> tuple[dict, list[Cycle], list[Edge], list[Edge]]:
    extraction = dependencies(
        root, python_modules, elisp=elisp, shell_modules=shell_modules, parse_shell=parse_shell,
        python_import_roots=python_import_roots, driver_for=driver_for,
    )
    return measure_graph(extraction, spec, test_sources=test_sources)


def measure_graph(
    extraction: Extraction, spec: GraphSpec, *, test_sources: frozenset[str] = frozenset(),
) -> tuple[dict, list[Cycle], list[Edge], list[Edge]]:
    edges = _legacy_edges(extraction.edges)
    modules = extraction.modules
    outgoing, incoming = _adjacency(modules, edges)
    cycles = [
        (component, _shortest_cycle(component, outgoing))
        for component in _components(outgoing, incoming)
    ]
    suite_edges = _suite_imports(edges, _matched_paths(modules, spec.suites))
    programs = _matched_paths(modules, spec.programs)
    program_edges = _program_dependencies(edges, programs, test_sources)
    findings = len(cycles) + len(suite_edges) + len(program_edges)
    return _graph_report(extraction, outgoing, incoming, findings), cycles, suite_edges, program_edges


def _legacy_edges(edges: list[Edge]) -> list[Edge]:
    """Keep the first established kind at a coordinate, ahead of any path load."""
    representatives: dict[tuple[str, str, int], Edge] = {}
    for edge in edges:
        coordinate = edge.source, edge.target, edge.line
        existing = representatives.get(coordinate)
        if existing is None or existing.kind == "path-load":
            representatives[coordinate] = edge
    return [representatives[coordinate] for coordinate in sorted(representatives)]


def _directory(path: str) -> dict:
    return {"path": path, "directories": [], "files": []}


def _module_tree(modules: list[str], languages: dict[str, str | None]) -> dict:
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


def _directory_groups(pairs: list[tuple[str, str, Edge]]) -> dict[tuple[str, str], list[dict]]:
    groups = defaultdict(list)
    for source, target, edge in pairs:
        groups[source, target].append(edge.to_json())
    return groups


def _directory_cycles(components: list[list[str]], pairs: list[tuple[str, str, Edge]]) -> list[dict]:
    membership = _cycle_membership(components)
    cycles = [{"component": component, "edges": []} for component in components]
    for source, target, edge in pairs:
        if source != target and _internal_group(source, target, membership):
            cycles[membership[source]]["edges"].append(edge.to_json())
    return cycles


def _directory_rollup(depth: int, parents: dict[str, tuple[str, ...]], edges: list[Edge]) -> dict:
    ancestors = {path: Path(*parts[:depth]).as_posix() for path, parts in parents.items()}
    directories = sorted(set(ancestors.values()))
    pairs = [(ancestors[edge.source], ancestors[edge.target], edge) for edge in edges]
    groups = _directory_groups(pairs)
    cross = [Edge(source, target, 0) for source, target in groups if source != target]
    components = _components(*_adjacency(directories, cross))
    return {
        "depth": depth, "directories": directories, "cycles": _directory_cycles(components, pairs),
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
    extraction: Extraction, languages: dict[str, str | None],
) -> tuple[dict, list[tuple[Edge, ...]]]:
    modules = extraction.modules
    edges = sorted(extraction.edges)
    outgoing, incoming = _adjacency(modules, edges)
    cycles = _file_cycles(edges, _components(outgoing, incoming))
    report = _graph_report(extraction, outgoing, incoming, len(cycles))
    parents = {path: Path(path).parts[:-1] for path in modules}
    report["tree"] = _module_tree(modules, languages)
    report["directory_rollups"] = [
        _directory_rollup(depth, parents, edges)
        for depth in range(max(map(len, parents.values()), default=-1) + 1)
    ]
    return report, cycles


_GRAPH_COUNTS = {"modules": "module_count", "edges": "edge_count", "providers": "provider_count"}
_GRAPH_TOTALS = ("fan_in", "fan_out")


def _bounded_rollup(row: dict) -> dict:
    return {
        "depth": row["depth"],
        "directory_count": len(row["directories"]),
        "edge_count": len(row["edges"]),
        "cycles": row["cycles"],
    }


def _graph_counts(report: dict) -> dict:
    counts = {count: len(report[field]) for field, count in _GRAPH_COUNTS.items()}
    counts.update({name + "_total": sum(report[name].values()) for name in _GRAPH_TOTALS if name in report})
    return counts


def bounded_report(report: dict) -> dict:
    """Project the current graph's aggregates and diagnostic evidence."""
    if "modules" not in report:
        return report
    detailed = {*_GRAPH_COUNTS, *_GRAPH_TOTALS, "tree", "directory_rollups"}
    summary = {key: value for key, value in report.items() if key not in detailed}
    summary.update(_graph_counts(report))
    if "directory_rollups" in report:
        summary["directory_rollups"] = [_bounded_rollup(row) for row in report["directory_rollups"]]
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
        canonical_root = root.resolve()
        for relative in roots:
            directory = canonical_root / relative
            if Path(os.path.realpath(directory)) != directory or not directory.is_dir():
                raise ValueError(
                    f"python_import_roots: {relative!r}: expected an existing repository directory"
                )
        return cls(root, roots)

    def directories(self, source: Path | None = None) -> list[str]:
        directories = [str(self.root / directory) for directory in self.roots]
        if source is not None:
            directories.append(str(self.root / source.parent))
        return directories

    def _relative_paths(self, source: Path) -> Iterator[Path]:
        for directory in self.roots:
            if source.is_relative_to(directory):
                yield source.relative_to(directory)

    def package(self, source: Path) -> tuple[str, ...]:
        relative = min(self._relative_paths(source), key=lambda path: len(path.parts), default=None)
        return relative.parts[:-1] if relative is not None else ()

    def _names(self, source: Path) -> Iterator[str]:
        if source.suffix == ".py":
            for relative in self._relative_paths(source):
                yield from _import_names(relative)

    def identities(self, paths: Iterable[str]) -> dict[str, frozenset[str]]:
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


def _callee_parts(node: ast.expr) -> tuple[str, ...]:
    attributes = []
    while isinstance(node, ast.Attribute):
        attributes.append(node.attr)
        node = node.value
    return (node.id, *reversed(attributes)) if isinstance(node, ast.Name) else ()


def _parse_source(root: Path, source: str) -> tuple[ast.Module, symtable.SymbolTable]:
    try:
        with tokenize.open(root / source) as stream:
            text = stream.read()
        tree = ast.parse(text, filename=source)
        table = symtable.symtable(text, source, "exec")
    except (OSError, SyntaxError, UnicodeError) as error:
        raise ValueError(f"{source}: expected readable, valid Python source, got {error}") from error
    return tree, table
