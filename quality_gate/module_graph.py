"""Resolve language dependencies, then evaluate module boundaries, cycles and tree structure."""
from __future__ import annotations

import ast
import json
import os.path
import symtable
import sys
import time
import tokenize
from collections import defaultdict, deque
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, replace
from fnmatch import fnmatchcase
from operator import itemgetter
from pathlib import Path, PurePosixPath
from typing import Final, NamedTuple, NotRequired, TypedDict, TypeGuard

from . import languages, policy, ratchet, static_findings
from .adapter_core import AdapterContext, AdapterDescriptor, LanguageRegistry
from .files import (
    PYTHON_SUFFIX,
    CheckSelection,
    DiffBaseOverride,
    InventoryClasses,
    MeasurementUnavailableError,
    partition_languages,
    select_files,
)
from .files import (
    source_languages as source_languages,
)
from .gate_result import (
    ERROR,
    FAIL,
    LINE_FIELD,
    budget_detail,
    check_result,
    check_unsatisfied,
    configuration_error,
    measurement_payload,
    MAP_GRAPH_FIELDS,
    PATH_FIELD,
    CheckResult,
    RatchetRecord,
    finish_ratchet,
    load_check_baseline,
    ratchet_error,
    tail_diagnostics,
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
    FunctionEvidence,
    LocatedDiagnostic,
    UnresolvedDiagnostic,
)
from .graph_evidence import (
    GraphCache as GraphCache,
)
from .graph_evidence import (
    GraphSource as GraphSource,
)
from .module_contracts import SharedEntryPointFinding, shared_entry_point_findings
from .module_contracts import shared_changed_paths as shared_changed_paths
from .policy import (
    DEFAULT_PYTHON_IMPORT_ROOTS,
    RATCHET_BUDGET_SECONDS,
    CapabilityDef,
    Config,
    ConfigError,
    GateError,
    UsageError,
    ModuleDef,
    ParsedSpec,
    RawTable,
    baseline_path,
    config_error,
    optional_string_list,
    string,
    string_list,
)
from .runner import BUDGET_EXCEEDED, mark_step, remaining_budget
from .json_input import JsonObject
from .shell_syntax import GRAPH_SHELL_PARSER


@dataclass(frozen=True)
class _GraphSpec:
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


class _DirectoryEdges(TypedDict):
    source: str
    target: str
    edges: list[dict[str, str | int]]


class _DirectoryCycle(TypedDict):
    component: list[str]
    edges: list[dict[str, str | int]]


class _DirectoryRollup(TypedDict):
    depth: int
    directories: list[str]
    cycles: list[_DirectoryCycle]
    edges: list[_DirectoryEdges]


class _MessageFinding(static_findings.FindingRule):
    message: str


class _UnusedPattern(_MessageFinding):
    module: str
    key: str
    pattern: str


class _InvalidEntry(_MessageFinding):
    module: str
    key: str
    file: str
    reason: str


class _FileOwnership(_MessageFinding):
    file: str
    owners: NotRequired[list[str]]


class _InterfaceFinding(static_findings.FindingRule):
    """Describe why a dependency crosses a declared module interface."""
    edge: dict[str, str | int]
    source_module: str
    target_module: str
    failed_conditions: list[str]
    permitted_entry_points: list[str]


class _CapabilityFinding(_MessageFinding):
    file: str
    line: int
    capability: str
    owner: str
    source_module: str
    edge: dict[str, str | int]


class _SharedFileFinding(_MessageFinding):
    file: str
    modules: list[str]


type OwnershipFinding = _UnusedPattern | _InvalidEntry | _FileOwnership
type ContractFinding = _InterfaceFinding | _CapabilityFinding | _SharedFileFinding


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
    modules: Mapping[str, ModuleDef], code_paths: frozenset[str], findings: list[OwnershipFinding],
) -> dict[str, list[str]]:
    matches: dict[str, list[str]] = {path: [] for path in sorted(code_paths)}
    for name, module in sorted(modules.items()):
        owned = set()
        for index, pattern in enumerate(module.files):
            paths = _matched_paths(matches, (pattern,))
            owned.update(paths)
            if not paths:
                key = f"modules.{name}.files[{index}]"
                findings.append(_UnusedPattern(
                    rule=ratchet.UNUSED_PATTERN, module=name, key=key, pattern=pattern,
                    message=f"{key}: pattern {pattern!r} matches no inventoried code file",
                ))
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
) -> Iterator[_InvalidEntry]:
    for index, path in enumerate(paths):
        if reason := _entry_point_reason(path, owner, present, matches):
            item = f"{key}.entry_points[{index}]"
            yield _InvalidEntry(
                rule=ratchet.INVALID_ENTRY_POINT, module=owner, key=item, file=path,
                reason=reason, message=f"{item}: {path}: {reason}",
            )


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
) -> tuple[dict[str, str], list[OwnershipFinding]]:
    """Resolve ownership for inventoried paths and report missing, overlapping or invalid module declarations.
    """
    findings: list[OwnershipFinding] = []
    matches = _pattern_owners(modules, code_paths, findings)
    _assign_residual_ownership(modules, matches)
    ownership = {}
    for path, owners in matches.items():
        if len(owners) == 1:
            ownership[path] = owners[0]
        elif owners:
            findings.append(_FileOwnership(
                rule=ratchet.AMBIGUOUS_OWNERSHIP, file=path, owners=owners,
                message=f"{path}: multiple module owners: {', '.join(owners)}",
            ))
        else:
            findings.append(_FileOwnership(
                rule=ratchet.UNCOVERED_FILE, file=path, message=f"{path}: no declared module owner",
            ))
    present = set(files)
    for name, module in sorted(modules.items()):
        findings.extend(_entry_point_findings(f"modules.{name}", name, module.entry_points, present, matches))
    for name, capability in sorted(capabilities, key=itemgetter(0)):
        findings.extend(_entry_point_findings(
            f"capabilities.{name}", capability.owner, capability.entry_points, present, matches,
        ))
    return ownership, findings


def _ordered_distinct_edges(edges: Iterable[Edge], kinds: frozenset[str] | None) -> Iterator[Edge]:
    distinct = {
        (edge.source, edge.line, edge.target, edge.kind): edge for edge in edges
        if kinds is None or edge.kind in kinds
    }
    for key in sorted(distinct):
        yield distinct[key]


def _module_interface_findings(
    modules: Mapping[str, ModuleDef], owners: dict[str, str], edges: Iterable[Edge],
) -> list[_InterfaceFinding]:
    """Check resolved intermodule edges against allowed dependencies and public entry files."""
    findings: list[_InterfaceFinding] = []
    for edge in _ordered_distinct_edges(edges, None):
        source, target = owners[edge.source], owners[edge.target]
        if source == target:
            continue
        failed = []
        if target not in modules[source].allowed_dependencies:
            failed.append("dependency-not-allowed")
        if edge.target not in modules[target].entry_points:
            failed.append("target-not-entry-point")
        if failed:
            findings.append(_InterfaceFinding(
                rule=ratchet.MODULE_INTERFACE, edge=edge.to_json(),
                source_module=source, target_module=target,
                failed_conditions=failed, permitted_entry_points=sorted(modules[target].entry_points),
            ))
    return findings


PATH_LOAD = "path-load"
DEFERRED_PATH_LOAD = "deferred-path-load"
_PATH_LOAD_KINDS = frozenset((PATH_LOAD, DEFERRED_PATH_LOAD))
_CAPABILITY_CALL_KINDS = _PATH_LOAD_KINDS | {"require", "deferred-require", "source", "execute"}
_SOURCER_LOAD_KINDS = _CAPABILITY_CALL_KINDS - {"execute"}


def _capability_findings(
    capabilities: Mapping[str, CapabilityDef], owners: dict[str, str], edges: Iterable[Edge],
) -> Iterator[_CapabilityFinding]:
    """Report consumers that bypass the declared entry points of owned capabilities."""
    by_target: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for name, capability in sorted(capabilities.items()):
        for path in capability.entry_points:
            by_target[path].append((name, capability.owner))
    for edge in _ordered_distinct_edges(edges, _CAPABILITY_CALL_KINDS):
        source = owners[edge.source]
        for name, owner in by_target.get(edge.target, ()):
            if source != owner:
                yield _CapabilityFinding(
                    rule=ratchet.CAPABILITY_OWNER, file=edge.source, line=edge.line,
                    capability=name, owner=owner, source_module=source, edge=edge.to_json(),
                    message=f"capability {name!r} can only be invoked by its owner {owner!r}",
                )


def _multi_module_findings(
    owners: dict[str, str], edges: Iterable[Edge], tracked_code_paths: frozenset[str],
) -> list[_SharedFileFinding]:
    """Find cycles among active modules using edges from tracked production code."""
    dependents: dict[str, set[str]] = {}
    for edge in edges:
        if edge.target in tracked_code_paths:
            dependents.setdefault(edge.target, set()).add(owners[edge.source])
    return [
        _SharedFileFinding(
            rule=ratchet.MULTI_MODULE_FILE, file=path, modules=sorted(modules),
            message=f"{path}: direct dependents in modules {', '.join(sorted(modules))}",
        )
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
class _DependencyInputs:
    """Describe the source languages, parser and Python lookup roots for graph extraction."""
    parse_shell: Callable[[bytes, str], JsonObject] = GRAPH_SHELL_PARSER
    python_import_roots: tuple[str, ...] = DEFAULT_PYTHON_IMPORT_ROOTS


_CLASSES_KEY = policy.TOP_LEVEL_KEYS[4]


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
    return UnresolvedDiagnostic(
        file=file, line=line, kind=reference.kind, operand=reference.operand, reason=reason, message=message,
    )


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


_MODULE_CYCLE: Final = "module-cycle"
_OPEN_INTERFACE: Final = "open-interface"


def _cross_module_witnesses(owners: dict[str, str], edges: list[Edge]) -> dict[tuple[str, str], Edge]:
    """Pick the first resolved file edge for each directed pair of distinct owners."""
    witnesses: dict[tuple[str, str], Edge] = {}
    for edge in sorted(edges):
        source, target = owners[edge.source], owners[edge.target]
        if source != target:
            witnesses.setdefault((source, target), edge)
    return witnesses


def _module_cycle_findings(owners: dict[str, str], edges: list[Edge]) -> Iterator[ratchet.Finding]:
    """Find cyclic components of declared modules and retain a file edge for each step."""
    witnesses = _cross_module_witnesses(owners, edges)
    projected = [Edge(source, target, edge.line) for (source, target), edge in witnesses.items()]
    outgoing, incoming = _adjacency(sorted(set(owners.values())), projected)
    for component in _components(outgoing, incoming):
        cycle = [witnesses[edge.source, edge.target] for edge in _shortest_cycle(component, outgoing)]
        evidence = ", ".join(f"{edge.source}:{edge.line} -> {edge.target}" for edge in cycle)
        yield ratchet.Finding(
            _subject((_MODULE_CYCLE, *component)), 1, f"Module cycle [{', '.join(component)}] via {evidence}",
            dict(rule=_MODULE_CYCLE, component=component, cycle=[edge.to_json() for edge in cycle]),
            _located_edges(cycle),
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
) -> static_findings.ReportFields:
    return {
        **extraction.report(),
        _FAN_IN: {module: len(incoming[module]) for module in extraction.modules},
        _FAN_OUT: {module: len(outgoing[module]) for module in extraction.modules},
        "value": findings,
        "threshold": 0,
    }


def _measure_edges(
    graph: GraphSource, groups: dict[str | None, list[str]],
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
            edges.extend(_measure(graph, sources, None))
    mark_step("module graph dependencies")
    return edges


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
    resolved_root = root.resolve()
    paths = {str(resolved_root / module): module for module in modules}
    graph = GraphSource(
        root, modules, paths, evidence, selection.parse_shell, execution.evidence_dir, execution.budget
    )
    edges = _measure_edges(graph, partition_languages(sources), execution.driver_for)
    return Extraction(modules, edges, evidence)


def _measure_graph(
    extraction: Extraction, spec: _GraphSpec, *, test_sources: frozenset[str],
) -> tuple[static_findings.ReportFields, list[Cycle], list[Edge], list[Edge]]:
    """Summarize intermodule relationships, cycles and their source locations."""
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


def _self_cycles(outgoing: Outgoing) -> Iterator[Cycle]:
    for path, neighbors in outgoing.items():
        if path in neighbors:
            yield [path], (neighbors[path],)


def _legacy_edges(edges: list[Edge]) -> list[Edge]:
    """Keep the first established kind at a coordinate, ahead of any path load."""
    representatives: dict[tuple[str, str, int], Edge] = {}
    for edge in edges:
        coordinate = edge.source, edge.target, edge.line
        existing = representatives.get(coordinate)
        if existing is None or existing.kind in _PATH_LOAD_KINDS:
            representatives[coordinate] = edge
    return [representatives[coordinate] for coordinate in sorted(representatives)]


def _directory(path: str) -> _TreeRow:
    return {PATH_FIELD: path, "directories": [], "files": []}


def _tree_directories(files: Iterable[Path]) -> dict[Path, _TreeRow]:
    parents = {parent for file in files for parent in file.parents}
    parents.add(Path("."))
    return {path: _directory(path.as_posix()) for path in parents}


def _module_tree(modules: list[str], languages: Mapping[str, str | None]) -> _TreeRow:
    paths = [(file, Path(file)) for file in sorted(modules)]
    directories = _tree_directories(path for _, path in paths)
    root = Path(".")
    for path in sorted(directories.keys() - {root}):
        directories[path.parent]["directories"].append(directories[path])
    for file, path in paths:
        directories[path.parent]["files"].append({PATH_FIELD: file, "language": languages[file]})
    return directories[root]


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


def _directory_layers(extraction: Extraction) -> Iterator[_DirectoryLayer]:
    """Visit the folder projections used by the folder rules in increasing depth."""
    parents = {path: Path(path).parts[:-1] for path in extraction.modules}
    edges = sorted(extraction.edges)
    for depth in range(max(map(len, parents.values()), default=-1) + 1):
        yield _directory_layer(depth, parents, edges)


def _directory_rollup(layer: _DirectoryLayer) -> _DirectoryRollup:
    groups = _directory_groups(layer.pairs)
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


def _declared_interfaces(
    folders: set[str], modules: Mapping[str, ModuleDef],
) -> dict[str, set[str]]:
    declared: dict[str, set[str]] = defaultdict(set)
    for name, module in modules.items():
        if name in folders:
            declared[name].update(
                path for path in module.entry_points if PurePosixPath(path).is_relative_to(name)
            )
        for path in module.entry_points:
            declared[PurePosixPath(path).parent.as_posix()].add(path)
    return declared


_ANCESTOR_INTERNAL: Final = "ancestor-internal"
_SUBTREE_INTERNAL: Final = "subtree-internal"
_FOLDER_CYCLE: Final = "folder-cycle"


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


def _module_declaration_lines(path: Path, text: str, names: set[str]) -> dict[str, int]:
    """Locate the first statement declaring each requested module in a validated policy."""
    locations: dict[str, int] = {}
    header = statement = ""
    start = 1
    for line, content in enumerate(text.split("\n"), 1):
        statement += content + "\n"
        try:
            parsed = policy.decode_policy((header + statement).encode("utf-8"), str(path))
        except ConfigError:
            continue
        if statement.lstrip().startswith("["):
            header = statement
        statement = ""
        declarations = policy.optional_table(parsed.document, policy.MODULES_KEY, path, policy.MODULES_KEY)
        for name in names.intersection(declarations or ()):
            locations.setdefault(name, start)
        start = line + 1
    return locations


def _open_modules(modules: Mapping[str, ModuleDef], owners: dict[str, str]) -> set[str]:
    by_module: dict[str, set[str]] = defaultdict(set)
    for path, name in owners.items():
        by_module[name].add(path)
    return {name for name, paths in by_module.items()
            if len(paths) > 1 and paths.issubset(modules[name].entry_points)}


def _open_interface_findings(config: Config, owners: dict[str, str]) -> Iterator[ratchet.Finding]:
    """Report modules that expose every owned code file and have no private files."""
    names = _open_modules(config.modules, owners)
    if not names:
        return
    path = config.path
    try:
        lines = _module_declaration_lines(path, path.read_text(encoding="utf-8"), names)
    except (OSError, UnicodeError) as error:
        raise GateError(f"Cannot locate module declarations in {path}: {error}") from error
    if lines.keys() != names:
        missing = ", ".join(sorted(names - lines.keys()))
        raise GateError(f"Cannot locate module declarations in {path}: {missing}")
    for name in sorted(names):
        line = lines[name]
        location = ratchet.Location(path.name, line, line)
        yield ratchet.Finding(
            _subject((_OPEN_INTERFACE, name)), 1, f"{location}: module {name} exposes every owned code file",
            dict(rule=_OPEN_INTERFACE, module=name), (location,),
        )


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
             occurrences=[edge.to_json() for edge in edges]), locations,
    )


def _interface_findings(
    edges: list[Edge], interfaces: Mapping[str, set[str]], test_suites: frozenset[str],
) -> list[ratchet.Finding]:
    groups: dict[tuple[str, str, str, str, str], list[Edge]] = defaultdict(list)
    for edge in sorted(edges):
        if languages.is_native_test_path(edge.source, test_suites):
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
    layers: list[_DirectoryLayer],
) -> list[ratchet.Finding]:
    suites = frozenset(
        suite for language in set(source_kinds.values())
        for suite in languages.shape_suites(context, language)
    )
    records = languages.language_records(context.language_drivers)
    initializers = {
        path: records[language].module_initializer for path, language in source_kinds.items()
    }
    interfaces = _conventional_interfaces(initializers, context.root.name)
    folders = {parent.as_posix() for path in source_kinds for parent in PurePosixPath(path).parents}
    interfaces.update(_declared_interfaces(folders, context.config.modules))
    return [
        *_interface_findings(graph.edges, interfaces, suites),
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


def _bounded_rollup(row: _DirectoryRollup) -> _BoundedRollup:
    if not isinstance(row, dict):
        raise TypeError("expected a directory rollup")
    return {
        "depth": row["depth"],
        "directory_count": len(row["directories"]),
        "edge_count": len(row["edges"]),
        "cycles": row["cycles"],
    }


def _bounded_rollups(report: static_findings.ReportFields) -> list[_BoundedRollup]:
    rows = report[_DIRECTORY_ROLLUPS]
    if not isinstance(rows, list):
        raise TypeError("expected directory rollup list")
    return [_bounded_rollup(row) for row in rows]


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
        summary[_DIRECTORY_ROLLUPS] = _bounded_rollups(report)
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
        if source.suffix == PYTHON_SUFFIX:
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


def _shared_base(raw: RawTable, path: Path, key: str) -> str | None:
    """Read the optional revision used by the shared entry point rules."""
    if "shared_base" not in raw:
        return None
    base_key = f"{key}.shared_base"
    shared_base = string(raw, "shared_base", path, base_key)
    if "\x00" in shared_base:
        raise config_error(path, base_key, "a revision without NUL characters", repr(shared_base))
    return shared_base


def _module_graph_spec(raw: RawTable, root: Path, path: Path, key: str) -> ParsedSpec:
    classes = string_list(raw, _CLASSES_KEY, path, f"{key}.classes")
    if not classes:
        raise config_error(path, f"{key}.classes", "at least one inventory class", "an empty list")
    suites = optional_string_list(raw, "suites", path, f"{key}.suites")
    programs = optional_string_list(raw, "programs", path, f"{key}.programs")
    spec = _GraphSpec(classes, suites, programs)
    ceiling = policy.zero_ceiling_spec(raw, path, key, "module-graph/4", allow_min=True)
    return replace(
        ceiling, spec=spec, baseline=baseline_path(raw, root, path, key),
        diff_reference=_shared_base(raw, path, key),
    )


def _graph_finding(
    subject: str,
    edges: tuple[Edge, ...],
    **measurement: str | list[str] | list[dict[str, str | int]] | dict[str, str | int] | None,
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
    return ratchet.Finding(subject, 1, ", ".join(descriptions), dict(measurement), tuple(locations))


def _graph_cycle_finding(component: list[str], cycle: tuple[Edge, ...]) -> ratchet.Finding:
    route = " -> ".join([*(edge.source for edge in cycle), cycle[0].source])
    kinds = {edge.kind for edge in cycle}
    kind = cycle[0].kind if len(kinds) == 1 else "dependency"
    return _graph_finding(
        f"Cyclic {kind} ({route}), component [{', '.join(component)}]", cycle,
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
            (edge,), edge=edge.to_json(),
        )
        for edge in suite_edges
    )
    findings.extend(
        _graph_finding(
            f"Dependency on program ({edge.source} -> {edge.target}) at line {edge.line}",
            (edge,), edge=edge.to_json(),
        )
        for edge in program_edges
    )
    return findings


def _graph_candidates(context: AdapterContext, spec: _GraphSpec) -> list[str]:
    unknown = sorted(set(spec.classes) - context.config.classes.keys())
    if unknown:
        key = f"checks.{context.check.id}.classes"
        known = ", ".join(sorted(context.config.classes))
        raise GateError(f"{key}: expected inventory classes from [{known}], got unknown classes {unknown}")
    selected, _ = select_files(context.config, context.check, context.inventory_files, context.classes)
    return selected


def graph_languages(context: AdapterContext, candidates: list[str]) -> dict[str, str]:
    """Classify graph inputs, propagating cached source classification errors."""
    if context.graph_cache is not None:
        errors = context.graph_cache.classification_errors
        blocked = errors.keys() & candidates
        if blocked:
            raise errors[min(blocked)]
    classified = source_languages(context.root, candidates, context.config, context.classes)
    return {path: kind for path, kind in classified.items()
            if kind is not None and kind in context.language_drivers}


def _require_graph_budget() -> None:
    if remaining_budget(RATCHET_BUDGET_SECONDS) <= 0:
        raise ValueError("module graph dependency extraction deadline exceeded")


def read_graph(
    context: AdapterContext, sources: dict[str, str],
    execution: GraphExecution,
) -> Extraction:
    """Read a dependency graph within the active check budget."""
    _require_graph_budget()
    mark_step("module graph dependencies")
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
    if cache is not None and not extraction.evidence.reader_refusals:
        cache.completed[key] = extraction
    return extraction


def _print_graph_diagnostics(context: AdapterContext, rows: Iterable[LocatedDiagnostic]) -> None:
    for row in rows:
        print(f"{context.prefix}: {row['file']}:{row[LINE_FIELD]}: {row['message']}", file=sys.stderr)


def _report_graph_diagnostics(
    context: AdapterContext, graph: Extraction, rows: Iterable[LocatedDiagnostic],
) -> None:
    """Emit reader diagnostics once for each cached complete graph."""
    cache = context.graph_cache
    if cache is None or id(graph) not in cache.diagnosed:
        _print_graph_diagnostics(context, rows)
        if cache is not None and not graph.evidence.reader_refusals:
            cache.diagnosed.add(id(graph))


def _graph_error(
    context: AdapterContext, start: float, error: Exception, partial: DependencyEvidence,
) -> CheckResult:
    """Include the dependency evidence collected before a graph error."""
    result = ratchet_error(context.check, start, context.prefix, error)
    if partial.reader_refusals:
        result.measurement = measurement_payload(partial.report())
        _print_graph_diagnostics(context, partial.reader_refusals)
    return result


_GRAPH_RULES = (
    _ANCESTOR_INTERNAL, "cycle", _FOLDER_CYCLE, _MODULE_CYCLE, _OPEN_INTERFACE,
    "program-dependency", _SUBTREE_INTERNAL, "suite-import",
)


class _ExtractionFinding(TypedDict):
    rule: str
    message: str
    file: NotRequired[str]
    line: NotRequired[int]
    kind: NotRequired[str]
    stage: NotRequired[str]
    reason: NotRequired[str]
    operand: NotRequired[str | None]


type _ContractRow = OwnershipFinding | ContractFinding | SharedEntryPointFinding | _ExtractionFinding


def _is_interface_finding(finding: _ContractRow) -> TypeGuard[_InterfaceFinding]:
    return finding["rule"] == ratchet.MODULE_INTERFACE


def _contract_message(finding: _ContractRow) -> str:
    if _is_interface_finding(finding):
        edge = finding["edge"]
        failed = ", ".join(finding["failed_conditions"])
        permitted = json.dumps(finding["permitted_entry_points"], ensure_ascii=False)
        return (
            f"{ratchet.MODULE_INTERFACE}: {edge['source']}:{edge[LINE_FIELD]} -> "
            f"{edge['target']} ({edge['kind']}), "
            f"{finding['source_module']} -> {finding['target_module']}: {failed}; "
            f"permitted entry points: {permitted}"
        )
    row = dict(finding)
    location = f"{row['file']}:{row[LINE_FIELD]}: " if LINE_FIELD in row else ""
    return f"{row['rule']}: {location}{row['message']}"


def _record_contracts(result: CheckResult, identifier: str, findings: list[_ContractRow]) -> None:
    if not findings:
        return
    messages = [f"{identifier}: {_contract_message(finding)}" for finding in findings]
    print(*messages, sep="\n", file=sys.stderr)
    result.findings = [*map(dict, findings), *result.findings]
    result.diagnostics = tail_diagnostics(messages, argv=None, exit_code=1)
    result.reason = result.reason or result.diagnostics.output_tail
    if result.completed_with_verdict():
        result.outcome = FAIL
    result.satisfied = False


@dataclass
class _ModuleContracts:
    owners: dict[str, str]
    findings: list[_ContractRow]
    resolved_base: str | None = None
    ownership_failed: bool = False

    def record(self, result: CheckResult) -> None:
        """Attach ownership and absolute findings to the graph result."""
        measurement = dict(result.measurement or {})
        measurement.update(owners=self.owners, rules=sorted((*_GRAPH_RULES, *ratchet.MODULE_CONTRACT_RULES)))
        measurement["value"] = len(result.findings) + len(self.findings)
        result.measurement = measurement_payload(measurement)
        result.resolved_base = self.resolved_base
        _record_contracts(result, result.id, self.findings)


def _module_contracts(context: AdapterContext) -> _ModuleContracts | None:
    config = context.config
    if not config.checks_module_contracts(context.check.id):
        return None
    classes = context.classes
    assert isinstance(classes, InventoryClasses)
    validate_contract_selection(config, classes)
    owners, findings = resolve_ownership(
        config.modules, context.inventory_files, classes.code_paths, config.capabilities.items(),
    )
    changed, resolved_base = shared_changed_paths(
        context.root, config, context.base_override or DiffBaseOverride(),
    )
    return _ModuleContracts(
        owners, [*findings, *shared_entry_point_findings(config, owners, changed)], resolved_base,
        ownership_failed=bool(findings),
    )


def _blocked_module_graph(context: AdapterContext, start: float, spec: _GraphSpec) -> CheckResult:
    config = context.config
    changed, resolved_base = shared_changed_paths(
        context.root, config, context.base_override or DiffBaseOverride(),
    )
    message = f"{context.check.id}: graph checks skipped because inventory failed"
    print(message, file=sys.stderr)
    result = check_result(context.check, start, FAIL, execution=ERROR, reason=message)
    result.resolved_base = resolved_base
    if changed and isinstance(context.classes, InventoryClasses):
        owners, _ = resolve_ownership(config.modules, context.inventory_files, context.classes.code_paths)
        contracts = _ModuleContracts(
            owners, list(shared_entry_point_findings(config, owners, changed)), resolved_base,
        )
        contracts.record(result)
        missing = _owners_outside_selection(config, context.classes, spec)
        if missing:
            result.configuration_error = True
            result.reason = str(_missing_owners(config, missing))
            print(result.reason, file=sys.stderr)
    return result


def _missing_owners(config: Config, missing: set[str]) -> ConfigError:
    return ConfigError(
        f"{config.path}: checks.module-graph.classes: expected to select every file owned by [modules], "
        f"missing {', '.join(sorted(missing))}"
    )


def validate_contract_selection(config: Config, classes: dict[str, str]) -> None:
    """Refuse a module graph selection that excludes inventoried paths claimed by modules."""
    if not isinstance(classes, InventoryClasses):
        return
    check = config.checks.get("module-graph")
    if check is None or not isinstance(check.spec, _GraphSpec):
        return
    if claimed := _owners_outside_selection(config, classes, check.spec):
        raise _missing_owners(config, claimed)


def _owners_outside_selection(config: Config, classes: InventoryClasses, spec: _GraphSpec) -> set[str]:
    selected_classes = set(spec.classes)
    outside = frozenset(path for path in classes.code_paths if classes.get(path) not in selected_classes)
    if not outside:
        return set()
    matches = _pattern_owners(config.modules, outside, [])
    _assign_residual_ownership(config.modules, matches)
    return {path for path, owners in matches.items() if owners}


def _evaluate_contract_edges(
    context: AdapterContext, contracts: _ModuleContracts, graph: Extraction,
) -> list[ratchet.Finding]:
    if contracts.ownership_failed:
        return []
    config = context.config
    owners = contracts.owners
    edges = [edge for edge in graph.edges if edge.source in owners and edge.target in owners]
    edge_findings: list[_ContractRow] = list(
        _module_interface_findings(config.modules, owners, edges),
    )
    edge_findings.extend(_capability_findings(config.capabilities, owners, edges))
    if config.shared_base is not None:
        classes = context.classes
        assert isinstance(classes, InventoryClasses)
        edge_findings.extend(_multi_module_findings(owners, edges, classes.tracked_code_paths))
    contracts.findings[:0] = edge_findings
    findings = [*_module_cycle_findings(owners, edges), *_open_interface_findings(config, owners)]
    _require_graph_budget()
    return findings


def _reader_findings(evidence: DependencyEvidence) -> list[_ContractRow]:
    return [_ExtractionFinding(rule=ratchet.MODULE_EXTRACTION, **row) for row in evidence.reader_refusals]


def _contract_graph_error(
    context: AdapterContext, start: float, error: Exception, partial: DependencyEvidence, stage: str,
) -> CheckResult:
    execution = ERROR
    message = str(error)
    if remaining_budget(RATCHET_BUDGET_SECONDS) <= 0:
        execution = BUDGET_EXCEEDED
        message = budget_detail(f"{stage}: {error}", start, RATCHET_BUDGET_SECONDS)
    result = check_result(
        context.check, start, ERROR, execution=execution, budget_seconds=RATCHET_BUDGET_SECONDS,
        measurement=measurement_payload(partial.report()) if partial.reader_refusals else None,
    )
    _record_contracts(result, context.check.id, [
        *_reader_findings(partial),
        _ExtractionFinding(rule=ratchet.MODULE_EXTRACTION, stage=stage, message=message),
    ])
    return result


@dataclass
class _GraphRun:
    context: AdapterContext
    start: float
    partial: DependencyEvidence
    contracts: _ModuleContracts | None = None
    stage: str = "baseline loading"

    def _step(self, stage: str) -> None:
        self.stage = stage
        mark_step(stage)

    def _read(self, candidates: list[str]) -> tuple[Extraction, dict[str, str]]:
        self._step("module graph inputs")
        source_kinds = graph_languages(self.context, candidates)
        self._step("module graph dependencies")
        return _extract_graph(self.context, source_kinds, self.partial), source_kinds

    def _finish(
        self, graph: Extraction, source_kinds: dict[str, str], record: RatchetRecord,
    ) -> CheckResult:
        context = self.context
        contracts = self.contracts
        rows = graph.evidence.diagnostics() if contracts is None else graph.evidence.unresolved
        _report_graph_diagnostics(context, graph, rows)
        has_contract_findings = contracts is not None and contracts.findings
        message = None if has_contract_findings else f"{len(graph.modules)} modules measured"
        result = finish_ratchet(context.check, context.prefix, self.start, message, record=record)
        if contracts is not None:
            contracts.record(result)
        reason = context.selection.reason if context.selection is not None else "full run"
        selection = CheckSelection(dict.fromkeys(source_kinds, reason), {}, reason)
        result.report_fields["selection"] = selection.report()
        return result

    def measure(self, spec: _GraphSpec) -> CheckResult:
        context = self.context
        mark_step(self.stage)
        entries = load_check_baseline(context.check)
        if check_unsatisfied(context.prior.get("inventory")):
            return _blocked_module_graph(context, self.start, spec)
        candidates = _graph_candidates(context, spec)
        self.contracts = _module_contracts(context)
        graph, source_kinds = self._read(candidates)
        declared_findings = []
        if self.contracts is not None:
            self._step("module interface evaluation")
            declared_findings = _evaluate_contract_edges(context, self.contracts, graph)
            self.contracts.findings[:0] = _reader_findings(graph.evidence)
        test_sources = frozenset(filter(languages.is_test_path, graph.modules))
        measurement, cycles, suite_edges, program_edges = _measure_graph(
            graph, spec, test_sources=test_sources,
        )
        layers = list(_directory_layers(graph))
        findings = _graph_findings(cycles, suite_edges, program_edges)
        findings.extend(_folder_findings(context, graph, source_kinds, layers))
        findings.extend(declared_findings)
        measurement = {
            **measurement,
            "rules": list(_GRAPH_RULES),
            "value": len(findings),
            _TREE: _module_tree(graph.modules, source_kinds),
            _DIRECTORY_ROLLUPS: [_directory_rollup(layer) for layer in layers],
        }
        return self._finish(graph, source_kinds, RatchetRecord(
            findings=findings, entries=entries, measurement=measurement_payload(measurement),
            domain=_graph_domain(graph.evidence, findings),
        ))

    def failed(self, error: Exception) -> CheckResult:
        if self.contracts is None:
            return _graph_error(self.context, self.start, error, self.partial)
        result = _contract_graph_error(self.context, self.start, error, self.partial, self.stage)
        self.contracts.record(result)
        return result


def _run_module_graph(context: AdapterContext) -> CheckResult:
    spec = context.check.spec
    assert isinstance(spec, _GraphSpec)
    partial = DependencyEvidence(python_import_roots=context.config.python_import_roots)
    run = _GraphRun(context, time.monotonic(), partial)
    try:
        return run.measure(spec)
    except ConfigError as error:
        return configuration_error(context.check, run.start, context.prefix, error)
    except UsageError:
        raise
    except (GateError, ValueError, TimeoutError, RecursionError) as error:
        return run.failed(error)


def _graph_domain(evidence: DependencyEvidence, findings: list[ratchet.Finding]) -> ratchet.Domain:
    """Use the graph's coverage to determine which file subjects were measured."""
    if evidence.reader_refusals:
        return ratchet.Domain.of_subjects([finding.subject for finding in findings])
    return ratchet.Domain.all()


def edge_driver(registry: LanguageRegistry) -> Callable[[str | None], EdgeDriver]:
    """Bind module-edge discovery to the supplied language measurements."""
    return languages.driver_lookup(registry, "module_edges", lambda driver: driver.module_edges)


ADAPTER = AdapterDescriptor(
    policy.AdapterName.MODULE_GRAPH,
    (_CLASSES_KEY, "suites", "programs", "baseline", "shared_base"),
    _module_graph_spec,
    _run_module_graph,
    location_coverage="complete",
    default_direction="max",
    runs_suite=False,
    measures="tree",
    layer=policy.ARCHITECTURE_LAYER,
    map_fields=(*MAP_GRAPH_FIELDS, "owners"),
)
