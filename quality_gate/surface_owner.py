"""Require each literal external surface to have one production owner."""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable
from pathlib import Path

from . import languages, policy, ratchet
from .adapter_core import AdapterContext, AdapterDescriptor, ProfileRule, adapter_selection
from .files import MeasurementUnavailableError, partition_languages, source_languages
from .gate_result import CheckResult, RatchetRecord, finish_ratchet, load_check_baseline, ratchet_error
from .languages import shape_suites as _shape_suites
from .policy import GateError, ParsedSpec, RawTable, baseline_path


def _parse_spec(raw: RawTable, root: Path, path: Path, key: str) -> ParsedSpec:
    """Accept a baseline for the zero shared-surfaces threshold."""
    return ParsedSpec(
        None, "surface-owner/1", ("static",), threshold=0, baseline=baseline_path(raw, root, path, key),
    )


def _shared_surfaces(rows: Iterable[languages.Surface]) -> Iterable[ratchet.Finding]:
    grouped: dict[tuple[languages.SurfaceRole, str], dict[str, set[int]]] = defaultdict(
        lambda: defaultdict(set),
    )
    for row in rows:
        grouped[row.role, row.literal][row.path].add(row.line)
    for (role, literal), owners in sorted(grouped.items()):
        if len(owners) > 1:
            yield _shared_finding(role, literal, owners)


def _duplicate_launches(rows: Iterable[languages.Surface]) -> Iterable[ratchet.Finding]:
    grouped: dict[tuple[str, ...], dict[str, set[int]]] = defaultdict(lambda: defaultdict(set))
    sites: dict[tuple[str, ...], int] = defaultdict(int)
    for row in rows:
        if row.role is languages.SurfaceRole.COMMAND and row.vector is not None:
            grouped[row.vector][row.path].add(row.line)
            sites[row.vector] += 1
    for vector, owners in sorted(grouped.items()):
        if sites[vector] > 1:
            yield _duplicate_finding(vector, owners, sites[vector])


def _duplicate_finding(
    vector: tuple[str, ...], owners: dict[str, set[int]], site_count: int,
) -> ratchet.Finding:
    locations = tuple(
        ratchet.Location(path, line, line)
        for path, lines in sorted(owners.items()) for line in sorted(lines)
    )
    spelling = repr(vector).replace(":", r"\x3a")
    recommendation = (
        f"use one launcher for {vector[0]!r} from each site, "
        "taking what differs between the sites as its inputs"
    )
    return ratchet.Finding(
        f"{ratchet.DUPLICATE_LAUNCH} {spelling}", site_count - 1,
        f"{', '.join(map(str, locations))}; {recommendation}",
        {
            "role": languages.SurfaceRole.COMMAND, "literal": vector[0], "vector": list(vector),
            "recommendation": recommendation,
        },
        locations,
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
    )


type _DriverLookup = Callable[[str | None], languages.SurfaceDriver]
type _Suites = Callable[[AdapterContext, str], frozenset[str]]


def _production_paths(paths: list[str], suites: frozenset[str]) -> list[str]:
    return [path for path in paths if not languages.is_native_test_path(path, suites)]


def _read_surfaces(
    context: AdapterContext, selected: list[str], driver_for: _DriverLookup, suites_for: _Suites,
) -> list[languages.Surface]:
    classified = source_languages(context.root, selected, context.config, context.classes)
    rows: list[languages.Surface] = []
    for language, paths in partition_languages(classified).items():
        production = _production_paths(paths, suites_for(context, language or ""))
        if not production:
            continue
        try:
            reader = driver_for(language)
        except MeasurementUnavailableError:
            continue
        else:
            rows.extend(reader(context.root, production))
    return rows


def _run(context: AdapterContext) -> CheckResult:
    """Report one ratcheted finding for each surface used by multiple production files."""
    _spec, start, selected, _classes = adapter_selection(context)
    try:
        entries = load_check_baseline(context.check)
        driver_for = languages.driver_lookup(
            context.language_drivers, ADAPTER.name, lambda record: record.surfaces,
        )
        rows = _read_surfaces(context, selected, driver_for, _shape_suites)
    except (GateError, OSError, ValueError, RecursionError) as error:
        return ratchet_error(context.check, start, context.prefix, error)
    findings = [*_shared_surfaces(rows), *_duplicate_launches(rows)]
    return finish_ratchet(
        context.check, context.prefix, start, f"{len(findings)} shared external surfaces measured",
        record=RatchetRecord(
            findings=findings, entries=entries, domain=ratchet.Domain.all(),
            measurement={"not_measured": []},
        ),
    )


ADAPTER = AdapterDescriptor(
    "surface_owner",
    ("baseline",),
    _parse_spec,
    _run,
    location_coverage="complete",
    default_direction="max",
    runs_suite=False,
    judges_tests=False,
    judges_non_code=False,
    measures="tree",
    profile_rule=ProfileRule(0, "surfaces", required=True, coverage_priority=21),
    layer=policy.ARCHITECTURE_LAYER,
)
