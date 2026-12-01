"""Check that the module graph respects the folder tree's interfaces."""
from __future__ import annotations

import json
from collections import defaultdict
from collections.abc import Mapping
from pathlib import PurePosixPath

from . import module_graph, ratchet
from .graph_evidence import Edge, Extraction
from .languages import is_native_test_path
from .policy import ModuleDef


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


def findings(
    extraction: Extraction, source_initializers: Mapping[str, str | None], modules: Mapping[str, ModuleDef],
    *, root_name: str, test_suites: frozenset[str],
) -> list[ratchet.Finding]:
    """Locate interface bypasses and folder cycles in the shared dependency graph."""
    interfaces = _conventional_interfaces(source_initializers, root_name)
    folders = {parent.as_posix() for path in source_initializers for parent in PurePosixPath(path).parents}
    interfaces.update(_declared_interfaces(folders, modules))
    return [*_interface_findings(extraction.edges, interfaces, test_suites),
            *_cycle_findings(extraction, interfaces)]
