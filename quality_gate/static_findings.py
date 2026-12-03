"""Stable source-finding identities for tree-wide, occurrence-based ratchets."""
from __future__ import annotations

import hashlib
import json
import sys
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import TypedDict

from . import ratchet
from .adapter_core import AdapterContext
from .gate_result import (
    measurement_payload,
    CheckResult,
    RatchetRecord,
    check_result,
    finish_ratchet,
    load_check_baseline,
    ratchet_error,
)
from .policy import BaselineEntry, GateError
from .ratchet import Finding, Location


type FindingIdentity = str | int | float | None | Sequence[FindingIdentity] | ReportFields


class FindingRule(TypedDict):
    """Identify the rule that generated a source finding."""

    rule: str


class UnavailableSource(TypedDict):
    """Locate a source for which the selected reader could not supply evidence."""

    path: str
    reason: str


@dataclass(frozen=True)
class Occurrence:
    """Describe one observed instance of a finding and the fields used for stable deduplication."""
    path: str
    identity: FindingIdentity
    locations: tuple[Location, ...]
    detail: ReportFields

    @classmethod
    def from_line(cls, path: str, line: int, identity: FindingIdentity, detail: ReportFields) -> Occurrence:
        """Create a point occurrence whose start and end refer to the same source line."""
        return cls(path, identity, (Location(path, line, line),), detail)

    def subject(self, family: str) -> str:
        """Hash the identity fields into a location-independent key scoped by file and rule family."""
        encoded = json.dumps(self.identity, sort_keys=True, ensure_ascii=True).encode()
        return f"{self.path}:{family}/{hashlib.sha256(encoded).hexdigest()}"


def _finding(subject: str, rows: list[Occurrence]) -> Finding:
    locations = tuple(sorted(
        {location for row in rows for location in row.locations},
        key=lambda row: (row.path, row.start_line, row.end_line),
    ))
    return Finding(subject, len(rows), str(locations[0]), dict(rows[0].detail), locations)


def aggregate(family: str, occurrences: Iterable[Occurrence]) -> list[Finding]:
    """Group repeated occurrences into stable finding subjects with all observed locations."""
    grouped: dict[str, list[Occurrence]] = defaultdict(list)
    for row in occurrences:
        grouped[row.subject(family)].append(row)
    return [_finding(subject, grouped[subject]) for subject in sorted(grouped)]


def measured_subjects(
    entries: Iterable[BaselineEntry], unavailable: Mapping[str, str], separator: str,
) -> ratchet.Domain:
    """Limit resolution to baseline subjects whose source was measured."""
    if not unavailable:
        return ratchet.Domain.all()
    return ratchet.Domain.of_subjects(tuple(
        entry.subject for entry in entries if entry.subject.rpartition(separator)[0] not in unavailable
    ))


type SourceMeasurement = dict[str, object]
type ReportFields = Mapping[str, object]


@dataclass(frozen=True, kw_only=True)
class SourceEvidence:
    """Hold occurrence rows, reader errors, and subjects the reader could not measure."""

    rows: Iterable[Occurrence]
    errors: list[str]
    unmeasured: frozenset[str] = frozenset()


def source_occurrences(
    context: AdapterContext,
    start: float,
    measurement: SourceMeasurement,
    family: str,
    *,
    evidence: SourceEvidence,
) -> CheckResult:
    """Evaluate source occurrences against the check baseline when every reader succeeds."""
    if evidence.errors:
        return ratchet_error(context.check, start, context.prefix, GateError("\n".join(evidence.errors)))
    try:
        entries = load_check_baseline(context.check)
    except GateError as error:
        return ratchet_error(context.check, start, context.prefix, error)
    findings = aggregate(family, evidence.rows)
    domain = ratchet.Domain.all()
    if evidence.unmeasured:
        subjects = {entry.subject for entry in entries} - evidence.unmeasured
        domain = ratchet.Domain.of_subjects(tuple(sorted(subjects)))
    return finish_ratchet(
        context.check,
        context.prefix,
        start,
        f"{len(findings)} distinct source findings measured",
        record=RatchetRecord(
            findings=findings, entries=entries, domain=domain, measurement=measurement_payload(measurement),
        ),
    )


def source_diagnostics(
    context: AdapterContext, start: float, measurement: SourceMeasurement, problems: list[str],
) -> CheckResult:
    """Print read errors and findings and return their combined verdict."""
    for problem in problems:
        print(f"{context.prefix}: {problem}", file=sys.stderr)
    reason = "\n".join(problems) or None
    return check_result(context.check, start, "fail" if reason else "pass", reason=reason,
                         measurement=measurement_payload(measurement))
