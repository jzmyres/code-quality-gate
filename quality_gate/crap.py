"""Score CRAP from language-specific complexity and coverage measurements."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable


@dataclass(frozen=True)
class Reporting:
    points_key: str
    hits_key: str
    zero_points_reason: str
    line_only: bool = False


@dataclass(frozen=True)
class Measurement:
    identity: str
    path: str
    start_line: int
    end_line: int
    cc: int
    points: int
    hits: int
    reporting: Reporting
    extra_fields: dict[str, Any] = field(default_factory=dict)


@dataclass
class Scores:
    findings: list[Any]
    failures: list[str]


def _location(record: Measurement) -> str:
    start = f"{record.path}:{record.start_line}"
    return start if record.reporting.line_only else f"{start}-{record.end_line}"


def score(
    records: list[Measurement], *, finding_type: Callable, location_type: Callable,
) -> Scores:
    """Convert measurements to findings and report subjects with zero points."""
    findings = []
    failures = []
    for record in records:
        location = _location(record)
        if record.points == 0:
            reason = record.reporting.zero_points_reason
            failures.append(f"{record.identity}: unmeasured ({reason} at {location})")
        else:
            findings.append(_finding(record, location, finding_type, location_type))
    return Scores(sorted(findings, key=lambda finding: finding.subject), failures)


def _finding(
    record: Measurement, location: str, finding_type: Callable, location_type: Callable,
) -> Any:
    coverage = record.hits / record.points
    value = record.cc**2 * (1 - coverage)**3 + record.cc
    measurement = {
        "cc": record.cc,
        record.reporting.points_key: record.points,
        record.reporting.hits_key: record.hits,
        **record.extra_fields,
    }
    return finding_type(record.identity, value, location, measurement,
                        (location_type(record.path, record.start_line, record.end_line),))


def display(value: float) -> str:
    return f"{value:.1f}"
