"""Check that the module graph respects the folder tree's interfaces."""
from __future__ import annotations

import json
import time
from collections import defaultdict
from collections.abc import Mapping
from pathlib import Path, PurePosixPath

from . import module_graph, policy, ratchet
from .adapter_core import AdapterContext, AdapterDescriptor
from .files import CheckSelection
from .gate_result import (
    MAP_GRAPH_FIELDS,
    CheckResult,
    RatchetRecord,
    finish_ratchet,
    load_check_baseline,
    measurement_payload,
)
from .graph_evidence import DependencyEvidence, Edge, Extraction
from .languages import is_native_test_path, language_records
from .languages import shape_suites as _shape_suites
from .module_graph import (
    extract_graph,
    graph_error,
    graph_finding,
    graph_languages,
    report_graph_diagnostics,
    tree_domain,
)
from .policy import GateError, ModuleDef, ParsedSpec, RawTable, baseline_path, config_error
from .runner import mark_step
from .static_findings import ReportFields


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


def _bypassed_boundary(
    edge: Edge, interfaces: Mapping[str, set[str]],
) -> tuple[str, str] | None:
    target_folder = PurePosixPath(edge.target).parent
    source_folder = PurePosixPath(edge.source).parent
    if target_folder in source_folder.parents:
        folder = target_folder.as_posix()
        return None if edge.target in interfaces.get(folder, ()) else ("ancestor-internal", folder)
    for boundary in reversed((target_folder, *target_folder.parents)):
        folder = boundary.as_posix()
        if not source_folder.is_relative_to(boundary) and edge.target not in interfaces.get(folder, ()):
            return "subtree-internal", folder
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
    relation = "ancestor" if rule == "ancestor-internal" else "subtree"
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
        if is_native_test_path(edge.source, test_suites):
            continue
        if boundary := _bypassed_boundary(edge, interfaces):
            groups[(*boundary, edge.source, edge.target, edge.kind)].append(edge)
    return [_interface_finding(identity, edges, interfaces) for identity, edges in sorted(groups.items())]


def _cycle_finding(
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
        _subject(("folder-cycle", *component)), 1, message,
        dict(rule="folder-cycle", component=list(component), interfaces=entry_points,
             occurrences=[edge.to_json() for edge in edges]), _located_edges(edges),
    )


def _cycle_findings(extraction: Extraction, interfaces: Mapping[str, set[str]]) -> list[ratchet.Finding]:
    cycles: dict[tuple[str, ...], list[tuple[str, str, Edge]]] = {}
    for layer in module_graph.directory_layers(extraction):
        for component, pairs in layer.cyclic_pairs().items():
            cycles.setdefault(component, pairs)
    return [_cycle_finding(component, pairs, interfaces) for component, pairs in sorted(cycles.items())]


def _findings(
    extraction: Extraction, source_initializers: Mapping[str, str | None], modules: Mapping[str, ModuleDef],
    *, root_name: str, test_suites: frozenset[str],
) -> list[ratchet.Finding]:
    """Locate interface bypasses and folder cycles in the shared dependency graph."""
    interfaces = _conventional_interfaces(source_initializers, root_name)
    folders = {parent.as_posix() for path in source_initializers for parent in PurePosixPath(path).parents}
    interfaces.update(_declared_interfaces(folders, modules))
    return [*_interface_findings(extraction.edges, interfaces, test_suites),
            *_cycle_findings(extraction, interfaces)]


def tree_spec(
    raw: RawTable, root: Path, path: Path, key: str, *, metric_version: str,
) -> ParsedSpec:
    """Read a baseline for a tree check with a fixed zero ceiling."""
    if raw.get("direction") == "min":
        raise config_error(path, f"{key}.direction", "'max'", "'min'")
    return ParsedSpec(None, metric_version, ("static",), threshold=0,
                      baseline=baseline_path(raw, root, path, key))


def _module_tree_spec(raw: RawTable, root: Path, path: Path, key: str) -> ParsedSpec:
    return tree_spec(raw, root, path, key, metric_version="module-tree/1")


def run_module_tree(context: AdapterContext) -> CheckResult:
    """Extract a shared graph and report the configured tree findings."""
    start = time.monotonic()
    partial = DependencyEvidence(python_import_roots=context.config.python_import_roots)
    source_kinds = {}
    measurement: ReportFields
    try:
        source_kinds = graph_languages(context, sorted(context.inventory_files))
        mark_step("baseline loading")
        entries = load_check_baseline(context.check)
        graph = extract_graph(context, source_kinds, partial)
        if context.check.adapter == policy.AdapterName.TREE_EDGES:
            _findings = _tree_edge_findings(context, graph, source_kinds)
            measurement = {**graph.report(), "value": len(_findings), "threshold": 0}
        else:
            measurement, cycles = module_graph.measure_tree(graph, source_kinds)
            _findings = [_tree_cycle_finding(edges) for edges in cycles]
    except (GateError, ValueError, RecursionError) as error:
        result = graph_error(context, start, error, partial)
    else:
        report_graph_diagnostics(context, graph)
        result = finish_ratchet(
            context.check, context.prefix, start, f"{len(graph.modules)} modules measured",
            record=RatchetRecord(
                findings=_findings, entries=entries, measurement=measurement_payload(measurement),
                domain=tree_domain(graph.evidence, _findings),
            ),
        )
    reason = context.selection.reason if context.selection is not None else "full run"
    selection = CheckSelection(dict.fromkeys(source_kinds, reason), {}, reason)
    result.report_fields["selection"] = selection.report()
    return result


def _tree_cycle_finding(edges: tuple[module_graph.Edge, ...]) -> ratchet.Finding:
    edge = edges[0]
    subject = json.dumps(["file-cycle", None, edge.source, edge.target, edge.kind], separators=(",", ":"))
    return graph_finding(
        subject, edges, rule="file-cycle", boundary=None, occurrences=[edge.to_json() for edge in edges],
    )


def _tree_edge_findings(
    context: AdapterContext, graph: module_graph.Extraction, source_kinds: dict[str, str],
) -> list[ratchet.Finding]:
    suites = frozenset(
        suite for language in set(source_kinds.values()) for suite in _shape_suites(context, language)
    )
    records = language_records(context.language_drivers)
    initializers = {
        path: records[language].module_initializer for path, language in source_kinds.items()
    }
    return _findings(
        graph, initializers, context.config.modules,
        root_name=context.root.name, test_suites=suites,
    )


ADAPTER = AdapterDescriptor(
    policy.AdapterName.MODULE_TREE,
    ("baseline",),
    _module_tree_spec,
    run_module_tree,
    location_coverage="complete",
    default_direction="max",
    runs_suite=False,
    measures="tree",
    layer=policy.ARCHITECTURE_LAYER,
    advisory_context_adapters=(policy.AdapterName.ELISP_TESTS,),
    map_fields=MAP_GRAPH_FIELDS,
)
