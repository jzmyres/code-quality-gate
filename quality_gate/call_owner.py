"""Require each configured qualified callable to have one production owner."""
from __future__ import annotations

import keyword
from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Literal

from . import thresholds
from .adapter_core import (
    AdapterContext,
    AdapterDescriptor,
    CatalogRule,
    ProfileRule,
    adapter_selection,
    language_measurement,
    run_readers,
    skip_language,
)
from .files import (
    DynamicEvaluation,
    partition_languages,
    select_files,
    source_languages,
)
from .gate_result import CheckResult, measurement_payload
from .guidance import AdapterGuidance
from .policy import GateError, JsonValue, Layer, ParsedSpec, PolicyTable, RawTable

_FAMILY = "call-owner"
_RULE_ID = "multiple-owners"


@dataclass(frozen=True)
class _Policy:
    """Hold the configured qualified callable identities to check."""

    calls: tuple[str, ...]


@dataclass(frozen=True, order=True, kw_only=True)
class CallEvidence:
    """Record one resolved or ambiguous invocation site for a configured target."""

    target: str
    path: str
    line: int
    enclosing: str
    status: Literal["resolved", "ambiguous"]
    detail: str = ""


type Driver = Callable[[Path, list[str], tuple[str, ...], frozenset[str]], list[CallEvidence]]


def _validate_target(table: PolicyTable, index: int, value: str, seen: set[str]) -> str:
    field = f"calls[{index}]"
    parts = value.split(".")
    if (
        not value
        or value != value.strip()
        or len(parts) < 2
        or not all(part.isidentifier() and not keyword.iskeyword(part) for part in parts)
    ):
        raise table.error(
            field, "a qualified callable name with at least two identifier segments", repr(value),
        )
    if value in seen:
        raise table.error(field, "a unique qualified callable name", f"duplicate {value!r}")
    seen.add(value)
    return value


def _parse_spec(raw: RawTable, root: Path, path: Path, key: str) -> ParsedSpec:
    """Parse and validate the required unique list of qualified callable targets."""
    table = PolicyTable(raw, path, key)
    values = table.strings("calls")
    if not values:
        raise table.error("calls", "a non-empty list of qualified callable names", "an empty list")
    seen: set[str] = set()
    calls = tuple(
        _validate_target(table, index, value, seen)
        for index, value in enumerate(values)
    )
    return ParsedSpec(_Policy(calls), f"{_FAMILY}/1", ("static",), threshold=0)


def _read_languages(context: AdapterContext) -> dict[str | None, list[str]]:
    """Report the selected language partitions that supply a call_owner reader."""
    selected, _ = select_files(
        context.config, context.check, context.files, context.classes, context.language_drivers,
    )
    partitioned = partition_languages(source_languages(context.root, selected, context.classes))
    driver_for: Callable[[str | None], Driver] = partial(
        language_measurement, context.language_drivers, ADAPTER.name,
    )
    return dict(run_readers(
        partitioned,
        driver_for,
        lambda language, _driver, paths: [(language, paths)],
        missing=skip_language,
    ))


def _owner_finding(
    target: str, owners: dict[str, list[CallEvidence]],
) -> thresholds.Finding:
    locations = tuple(
        thresholds.Location(path, line, line)
        for path, sites in sorted(owners.items())
        for line in sorted({site.line for site in sites})
    )
    joined = ", ".join(map(str, locations))
    owner_count = len(owners)
    message = (
        f"{target} has {owner_count} production owners ({joined}); "
        f"use one production module to invoke {target} and expose the required operation "
        "through that module's interface"
    )
    site_rows: list[JsonValue] = [
        {"path": site.path, "line": site.line, "enclosing": site.enclosing}
        for path in sorted(owners)
        for site in sorted(owners[path], key=lambda item: (item.line, item.enclosing))
    ]
    return thresholds.Finding(
        target,
        owner_count - 1,
        joined,
        {"target": target, "owners": sorted(owners), "sites": site_rows},
        locations,
        rule=f"{ADAPTER.name}/{_RULE_ID}",
        message=message,
    )


def _aggregate(
    targets: tuple[str, ...], rows: Iterable[CallEvidence],
) -> tuple[
    list[thresholds.Finding],
    dict[str, list[str]],
    list[str],
    list[DynamicEvaluation],
]:
    resolved: dict[str, dict[str, list[CallEvidence]]] = {
        target: defaultdict(list) for target in targets
    }
    ambiguous: dict[str, list[CallEvidence]] = {target: [] for target in targets}
    for row in sorted(rows):
        if row.target not in resolved:
            continue
        if row.status == "resolved":
            resolved[row.target][row.path].append(row)
        else:
            ambiguous[row.target].append(row)

    findings: list[thresholds.Finding] = []
    owner_map: dict[str, list[str]] = {}
    not_measured: list[str] = []
    unmeasured_sites: list[DynamicEvaluation] = []
    for target in sorted(targets):
        owners = resolved[target]
        owner_map[target] = sorted(owners)
        if len(owners) > 1:
            findings.append(_owner_finding(target, owners))
        for site in ambiguous[target]:
            reason = site.detail or f"ambiguous call to {target}"
            not_measured.append(f"{site.path}:{site.line}: {target}: {reason}")
            unmeasured_sites.append(DynamicEvaluation(site.path, site.line, reason))
        if not owners and not ambiguous[target]:
            not_measured.append(f"{target}: no resolved production calls (unmeasured or stale target)")
    return findings, owner_map, not_measured, unmeasured_sites


def _run(context: AdapterContext) -> CheckResult:
    """Measure production ownership of each configured qualified callable."""
    spec, run, selected, _ = adapter_selection(context)
    assert isinstance(spec, _Policy)
    driver_for: Callable[[str | None], Driver] = partial(
        language_measurement, context.language_drivers, ADAPTER.name,
    )
    partitioned = partition_languages(source_languages(context.root, selected, context.classes))
    try:
        rows = run_readers(
            partitioned,
            driver_for,
            lambda _language, driver, paths: driver(
                context.root, sorted(paths), context.config.python_import_roots, frozenset(spec.calls),
            ),
            missing=skip_language,
        )
    except (GateError, OSError, SyntaxError, ValueError, RecursionError) as error:
        return run.failed(error)

    findings, owner_map, not_measured, unmeasured_sites = _aggregate(spec.calls, rows)
    payload = measurement_payload({
        "owners": owner_map,
        "findings": [
            {
                "target": item.subject,
                "owners": owner_map[item.subject],
                "value": item.value,
                "location": item.location,
            }
            for item in findings
        ],
        "not_measured": not_measured,
    })
    result = run.judge(
        findings,
        f"{len(spec.calls)} configured calls measured, {len(findings)} with multiple owners",
        payload,
    )
    result.unmeasured_sites = tuple(unmeasured_sites)
    if not_measured:
        result.record_gap(
            "unmeasured call target or ambiguous site", len(not_measured), source="not_measured",
        )
        if result.is_satisfied():
            result.outcome = "unsupported"
            result.satisfied = False
            result.reason = "\n".join(not_measured)
    return result


ADAPTER = AdapterDescriptor(
    "call_owner",
    ("calls",),
    _parse_spec,
    _run,
    location_coverage="complete",
    runs_suite=False,
    judges_tests=False,
    judges_non_code=False,
    file_local=False,
    affected_by_change=False,
    measures="tree",
    read_languages=_read_languages,
    profile_rule=ProfileRule(0, "call_owner", required=False),
    layer=Layer.ARCHITECTURE,
    guidance=AdapterGuidance(
        principle="Give each configured low-level callable one production owner.",
        fixes=(
            "Remove duplicate or obsolete direct invocations of the configured callable.",
            "Place direct invocations inside one production module and expose its operation there.",
            "Update the remaining callers to invoke that owning module's interface.",
        ),
        refused=(
            "Declaring owner modules, allowed sites or exception lists in policy.",
            "Treating ambiguous, dynamic or stale targets as a clean result.",
        ),
        limits=(
            "Only Python is measured; other languages are left out of this optional check.",
            "Ownership is matched by resolved qualified callable identity, never by attribute suffix.",
            "Uniqueness does not pin which module must own the callable.",
            "Arbitrary instance-method dispatch, general points-to analysis, monkey-patching and "
            "unrestricted higher-order callback flow are outside this check.",
            "Test files and non-code files do not count as production owners.",
            "Configured targets with zero resolved production calls and relevant ambiguous or "
            "dynamic lookups withhold a clean result.",
        ),
    ),
    rules=CatalogRule.catalog(("python",), _RULE_ID),
)
