"""Require each literal external surface to have one production owner."""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable
from pathlib import Path

from . import languages, policy, ratchet
from .guidance import AdapterGuidance
from .adapter_core import AdapterContext, AdapterDescriptor, ProfileRule, adapter_selection
from .adapter_core import CatalogRule
from .files import DynamicEvaluation, partition_languages, source_languages
from .gate_result import CheckResult, RatchetRecord, finish_ratchet, ratchet_error
from .policy import GateError, ParsedSpec, RawTable


def _parse_spec(raw: RawTable, root: Path, path: Path, key: str) -> ParsedSpec:
    return ParsedSpec(None, "surface-owner/1", ("static",), threshold=0)


def _shared_surfaces(rows: Iterable[languages.Surface]) -> Iterable[ratchet.Finding]:
    grouped: dict[tuple[languages.SurfaceRole, str], dict[str, set[int]]] = defaultdict(
        lambda: defaultdict(set),
    )
    for row in rows:
        if row.literal is not None:
            grouped[row.role, row.literal][row.path].add(row.line)
    for (role, literal), owners in sorted(grouped.items()):
        if len(owners) > 1:
            yield _shared_finding(role, literal, owners)


def _duplicate_launches(rows: Iterable[languages.Surface]) -> Iterable[ratchet.Finding]:
    grouped: dict[tuple[str, tuple[str, ...]], list[ratchet.Location]] = defaultdict(list)
    for row in rows:
        if row.literal is not None and row.vector is not None:
            grouped[row.literal, row.vector].append(ratchet.Location(row.path, row.line, row.line))
    for (program, vector), sites in sorted(grouped.items()):
        if len(sites) > 1:
            locations = tuple(sorted(sites, key=lambda site: (site.path, site.start_line)))
            yield _duplicate_finding(program, vector, locations)


def _duplicate_finding(
    program: str, vector: tuple[str, ...], locations: tuple[ratchet.Location, ...],
) -> ratchet.Finding:
    command = vector if program == vector[0] else (program, vector)
    spelling = repr(command).replace(":", r"\x3a")
    recommendation = (
        f"use one launcher for {program!r} from each site, "
        "taking what differs between the sites as its inputs"
    )
    return ratchet.Finding(
        f"{ratchet.DUPLICATE_LAUNCH} {spelling}", len(locations) - 1,
        f"{', '.join(map(str, locations))}; {recommendation}",
        {
            "role": languages.SurfaceRole.COMMAND, "literal": program, "vector": list(vector),
            "recommendation": recommendation,
        },
        locations,
        rule=f"{ADAPTER.name}/{ratchet.DUPLICATE_LAUNCH}",
    )


def _shared_finding(
    role: languages.SurfaceRole, literal: str, owners: dict[str, set[int]],
) -> ratchet.Finding:
    locations = tuple(
        ratchet.Location(path, line, line)
        for path, lines in sorted(owners.items()) for line in sorted(lines)
    )
    spelling = repr(literal).replace(":", r"\x3a")
    return ratchet.Finding(
        f"{role} {spelling}", len(owners) - 1, ", ".join(map(str, locations)),
        {"role": role, "literal": literal}, locations,
        rule=f"{ADAPTER.name}/{role}",
    )


type _DriverLookup = Callable[[str | None], languages.SurfaceDriver]


def _read_surfaces(
    context: AdapterContext, selected: list[str], driver_for: _DriverLookup,
) -> list[languages.Surface]:
    classified = source_languages(context.root, selected, context.classes)
    rows: list[languages.Surface] = []
    for language, paths in partition_languages(classified).items():
        rows.extend(driver_for(language)(context.root, paths))
    return rows


def _run(context: AdapterContext) -> CheckResult:
    """Report one finding for each surface used by multiple production files."""
    _spec, start, selected, _classes = adapter_selection(context)
    try:
        driver_for: _DriverLookup = languages.driver_lookup(context.language_drivers, "surfaces")
        rows = _read_surfaces(context, selected, driver_for)
    except (GateError, OSError, ValueError, RecursionError) as error:
        return ratchet_error(context.check, start, context.prefix, error)
    findings = [*_shared_surfaces(rows), *_duplicate_launches(rows)]
    result = finish_ratchet(
        context.check, context.prefix, start, f"{len(findings)} shared external surfaces measured",
        record=RatchetRecord(
            findings=findings,
            measurement={"not_measured": []},
        ),
    )
    result.unmeasured_sites = tuple(
        DynamicEvaluation(row.path, row.line, "process launch") for row in rows if row.literal is None
    )
    return result


ADAPTER = AdapterDescriptor(
    "surface_owner",
    (),
    _parse_spec,
    _run,
    location_coverage="complete",
    runs_suite=False,
    judges_tests=False,
    judges_non_code=False,
    measures="tree",
    profile_rule=ProfileRule(0, "surfaces", required=True, coverage_priority=21),
    layer=policy.ARCHITECTURE_LAYER,
    guidance=AdapterGuidance(
        principle="Give each externally visible surface one owner that can maintain its contract.",
        fixes=(
            "Remove duplicate or obsolete external entry points.",
            "Put the operation and its declaration under the module that owns the capability.",
            "Have other components use that public interface.",
        ),
        refused=(
            "Adding a second owner for the same surface.",
            "Using an open-ended ownership declaration to preserve a bypass.",
        ),
    ),
    rules=(
        CatalogRule('command', ('python', 'lisp', 'bash')), CatalogRule('state path', ('python', 'lisp', 'bash')), CatalogRule('data format', ('python', 'lisp', 'bash')), CatalogRule('duplicate launch', ('python', 'lisp', 'bash')),
    ),
)
