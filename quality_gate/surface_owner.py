"""Require each literal external surface to have one production owner."""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable
from pathlib import Path

from . import languages, thresholds
from .guidance import AdapterGuidance
from .adapter_core import (
    AdapterContext, AdapterDescriptor, ProfileRule, adapter_selection, CatalogRule, refuse_language,
    run_readers,
)
from .files import DynamicEvaluation, partition_languages, source_languages
from .gate_result import CheckResult
from .policy import GateError, Layer, ParsedSpec, RawTable


def _parse_spec(raw: RawTable, root: Path, path: Path, key: str) -> ParsedSpec:
    return ParsedSpec(None, "surface-owner/1", ("static",), threshold=0)


def _shared_surfaces(rows: Iterable[languages.Surface]) -> Iterable[thresholds.Finding]:
    grouped: dict[tuple[str, str], dict[str, set[int]]] = defaultdict(
        lambda: defaultdict(set),
    )
    for row in rows:
        if row.literal is not None:
            grouped[row.role, row.literal][row.path].add(row.line)
    for (role, literal), owners in sorted(grouped.items()):
        if len(owners) > 1:
            yield _shared_finding(role, literal, owners)


def _duplicate_launches(rows: Iterable[languages.Surface]) -> Iterable[thresholds.Finding]:
    grouped: dict[tuple[str, tuple[str, ...]], list[thresholds.Location]] = defaultdict(list)
    for row in rows:
        if row.literal is not None and row.vector is not None:
            grouped[row.literal, row.vector].append(thresholds.Location(row.path, row.line, row.line))
    for (program, vector), sites in sorted(grouped.items()):
        if len(sites) > 1:
            locations = tuple(sorted(sites, key=lambda site: (site.path, site.start_line)))
            yield _duplicate_finding(program, vector, locations)


def _duplicate_finding(
    program: str, vector: tuple[str, ...], locations: tuple[thresholds.Location, ...],
) -> thresholds.Finding:
    command = vector if program == vector[0] else (program, vector)
    spelling = repr(command).replace(":", r"\x3a")
    recommendation = (
        f"use one launcher for {program!r} from each site, "
        "taking what differs between the sites as its inputs"
    )
    return thresholds.Finding(
        f"{thresholds.DUPLICATE_LAUNCH} {spelling}", len(locations) - 1,
        f"{', '.join(map(str, locations))}; {recommendation}",
        {
            "role": languages.Surface.COMMAND, "literal": program, "vector": list(vector),
            "recommendation": recommendation,
        },
        locations,
        rule=f"{ADAPTER.name}/{thresholds.DUPLICATE_LAUNCH}",
    )


def _shared_finding(
    role: str, literal: str, owners: dict[str, set[int]],
) -> thresholds.Finding:
    locations = tuple(
        thresholds.Location(path, line, line)
        for path, lines in sorted(owners.items()) for line in sorted(lines)
    )
    spelling = repr(literal).replace(":", r"\x3a")
    return thresholds.Finding(
        f"{role} {spelling}", len(owners) - 1, ", ".join(map(str, locations)),
        {"role": role, "literal": literal}, locations,
        rule=f"{ADAPTER.name}/{role}",
    )


type _DriverLookup = Callable[[str | None], languages.SurfaceDriver]


def _run(context: AdapterContext) -> CheckResult:
    """Report one finding for each surface used by multiple production files."""
    _spec, run, selected, _classes = adapter_selection(context)
    try:
        driver_for: _DriverLookup = languages.Languages(context.language_drivers).reader("surfaces")
        classified = source_languages(context.root, selected, context.classes)
        rows = run_readers(
            partition_languages(classified), driver_for,
            lambda _language, driver, paths: driver(context.root, paths),
            missing=refuse_language,
        )
    except (GateError, OSError, ValueError, RecursionError) as error:
        return run.failed(error)
    findings = [*_shared_surfaces(rows), *_duplicate_launches(rows)]
    result = run.judge(
        findings, f"{len(findings)} shared external surfaces measured", {"not_measured": []},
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
    layer=Layer.ARCHITECTURE,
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
        limits=(
            'The shell reader does not read the state-path or data-format roles.',
            'Shell built-ins, measured shell functions and POSIX utilities do not count '
            'as external commands.',
            'For a joined state path only the last literal segment identifies the surface.',
            'The check does not judge which role may call an owning module; it only proves '
            'each program has one owning module.',
            'A launch whose program the source does not spell out is not measured and the '
            'check does not pass.',
            'An unknown subscript or key reads every row of its table, and a container change '
            'made through another name is not seen.',
            'Python shell text such as shell=True, getoutput and getstatusoutput is unknown.',
            'In Emacs Lisp, a variable that the file assigns, changes in place or defines '
            'twice is unknown.',
            'It reads the program that a launch names, not what that program starts in turn.',
            'Test files and strings used only as messages do not count as owners.',
        ),
    ),
    rules=CatalogRule.catalog(
        ("python", "lisp", "bash"), *languages.Surface.ROLES, thresholds.DUPLICATE_LAUNCH,
    ),
)
