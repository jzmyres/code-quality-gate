"""Measure the production size and cross-module callable use of declared modules."""
from __future__ import annotations

import sys
import time
from collections import defaultdict
from collections.abc import Mapping
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from pathlib import Path
from typing import TypedDict

from . import languages, module_graph, policy
from .adapter_core import AdapterContext, AdapterDescriptor, ProfileRule
from .files import InventoryClasses, MeasurementUnavailableError, partition_languages, source_languages
from .gate_result import PASS, CheckResult, check_result, measurement_payload, ratchet_error

_SUMMARY = "no limits set; measurement only"


class _ModuleDepth(TypedDict):
    module: str
    files: int | None
    lines: int | None
    definitions: int | None
    interface: int | None
    depth: float | None


@dataclass
class _ModuleSize:
    files: int = 0
    lines: int = 0
    definitions: int = 0
    interface: int = 0

    def report(self, name: str, *, measured: bool) -> _ModuleDepth:
        """Represent modules with unavailable source evidence using null measurements."""
        if not measured:
            return _ModuleDepth(
                module=name, files=None, lines=None, definitions=None, interface=None, depth=None,
            )
        return _ModuleDepth(
            module=name, files=self.files, lines=self.lines, definitions=self.definitions,
            interface=self.interface, depth=self.lines / self.interface if self.interface else None,
        )


def _parse_spec(
    _raw: policy.RawTable, _root: Path, _path: Path, _key: str,
) -> policy.ParsedSpec:
    """Declare static evidence for the measurement-only check."""
    return policy.ParsedSpec(None, "module-depth/1", ("static",))


def _reached_definitions(
    production: Mapping[str, languages.FileIndex[languages.FunctionShape]],
    references: tuple[languages.CallSite, ...],
    reach: Mapping[str, AbstractSet[str]],
) -> set[tuple[str, str]]:
    """Pair each production call and value name with the other modules' files its using file depends on."""
    sites = [
        *references, *(site for index in production.values() for site in (*index.calls, *index.references)),
    ]
    return {
        (site.name, target) for site in sites if site.path in production
        for target in reach.get(site.path, ())
    }


def _count_language(
    indexes: Mapping[str, languages.FileIndex[languages.FunctionShape]], sources: Mapping[str, bytes],
    owners: Mapping[str, str], sizes: Mapping[str, _ModuleSize], reach: Mapping[str, AbstractSet[str]],
) -> None:
    """Count production source and definitions another module's file reaches through a dependency."""
    production = {path: index for path, index in indexes.items() if not index.is_test}
    references = indexes.references if isinstance(indexes, languages.ShapeIndexes) else ()
    reached = _reached_definitions(production, references, reach)
    for path, index in production.items():
        size = sizes[owners[path]]
        size.files += 1
        size.lines += len(sources[path].splitlines())
        size.definitions += len(index.functions)
        size.interface += sum((function.final_name, path) in reached for function in index.functions)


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


def _dependency_reach(context: AdapterContext, owners: Mapping[str, str]) -> dict[str, set[str]]:
    """Map each owned file to the other modules' files it reaches through a resolved dependency edge."""
    sources = languages.registered_languages(context, sorted(owners))
    extraction = module_graph.read_graph(context, sources, module_graph.GraphExecution(
        evidence_dir=context.evidence_dir, driver_for=module_graph.edge_driver(context.language_drivers),
    ))
    reach: dict[str, set[str]] = defaultdict(set)
    for edge in extraction.edges:
        if owners[edge.source] != owners[edge.target]:
            reach[edge.source].add(edge.target)
    return reach


def _measure(context: AdapterContext, owners: Mapping[str, str]) -> list[_ModuleDepth]:
    sizes: defaultdict[str, _ModuleSize] = defaultdict(_ModuleSize)
    unavailable: set[str] = set()
    classified = source_languages(context.root, sorted(owners), context.config, context.classes)
    driver_for = languages.driver_lookup(
        context.language_drivers, "shape_facts", lambda record: record.shape_facts,
    )
    edge_driver_for = module_graph.edge_driver(context.language_drivers)
    reach = _dependency_reach(context, owners)
    suites = languages.shape_test_paths(context)
    for language, paths in partition_languages(classified).items():
        try:
            reader = driver_for(language)
            edge_driver_for(language)
        except MeasurementUnavailableError:
            unavailable.update(owners[path] for path in paths)
            continue
        assert language is not None
        sources = {path: (context.root / path).read_bytes() for path in paths}
        request = languages.ShapeSources(context.root, sources, suites=suites)
        _count_language(reader(request), sources, owners, sizes, reach)
    return [sizes[name].report(name, measured=name not in unavailable) for name in context.config.modules]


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


def _run(context: AdapterContext) -> CheckResult:
    start = time.monotonic()
    classes = context.classes
    assert isinstance(classes, InventoryClasses)
    owners = _owners(context, classes)
    try:
        rows = _measure(context, owners)
    except (policy.GateError, OSError, ValueError, RecursionError) as error:
        return ratchet_error(context.check, start, context.prefix, error)
    rows.sort(key=lambda row: (row["interface"] is None, -(row["interface"] or 0), row["module"]))
    _print_rows(rows)
    print(f"{context.prefix}: {_SUMMARY}", file=sys.stderr)
    return check_result(
        context.check, start, PASS, reason=_SUMMARY,
        measurement=measurement_payload({"modules": rows}),
    )


ADAPTER = AdapterDescriptor(
    "module_depth",
    (),
    _parse_spec,
    _run,
    runs_suite=False,
    measures="tree",
    profile_rule=ProfileRule(required=False, driver="shape_facts"),
    read_languages=_read_languages,
    can_skip_empty_selection=lambda _context: False,
    layer=policy.INTERFACE_LAYER,
)
