"""Score CRAP from language-specific complexity and coverage measurements."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .policy import DEFAULT_CRAP_THRESHOLD, ParsedSpec, _baseline, _number, _string
from .ratchet import Domain, Finding, Location


def _crap_spec(
    raw: dict[str, Any], root: Path, path: Path, full_key: str,
    spec_type: Any, version: str,
) -> ParsedSpec:
    requires = _string(raw, "requires", path, f"{full_key}.requires")
    baseline = _baseline(raw, root, path, full_key)
    threshold = _number(
        raw,
        "threshold",
        path,
        f"{full_key}.threshold",
        default=DEFAULT_CRAP_THRESHOLD,
        minimum=0,
    )
    return ParsedSpec(
        spec_type(requires),
        version,
        ("crap",),
        threshold=threshold,
        baseline=baseline,
        requires=requires,
    )


def _crap_domain(selected: list[str], *, by_subject: bool = False) -> Domain:
    if by_subject:
        return Domain.of_subjects(selected, "the selected files")
    return Domain.of_files(selected)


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
    findings: list[Finding]
    failures: list[str]


def report(findings: list[Finding]) -> dict[str, Any]:
    return {"functions": len(findings), "function_measurements": [_function_row(item) for item in findings]}


def partial_report(findings: list[Finding]) -> dict[str, Any] | None:
    return report(findings) if findings else None


def _function_row(finding: Finding) -> dict[str, Any]:
    assert finding.locations is not None and finding.measurement is not None
    counts = finding.measurement
    hits, points = (counts["executed"], counts["statements"]) if "executed" in counts else (
        counts["hits"], counts["points"]
    )
    return {
        "subject": finding.subject, "value": finding.value, **finding.locations[0].to_json(),
        "measurement": {**counts, "coverage": hits / points},
    }


def _location(record: Measurement) -> str:
    start = f"{record.path}:{record.start_line}"
    return start if record.reporting.line_only else f"{start}-{record.end_line}"


def measure(driver: Callable, *args: Any) -> Any:
    """Get a language's raw complexity and coverage measurements."""
    return driver(*args)


def score(records: list[Measurement]) -> Scores:
    """Convert measurements to findings and report subjects with zero points."""
    findings = []
    failures = []
    for record in records:
        location = _location(record)
        if record.points == 0:
            reason = record.reporting.zero_points_reason
            failures.append(f"{record.identity}: unmeasured ({reason} at {location})")
        else:
            findings.append(_finding(record, location))
    return Scores(sorted(findings, key=lambda finding: finding.subject), failures)


def _finding(record: Measurement, location: str) -> Finding:
    coverage = record.hits / record.points
    value = record.cc**2 * (1 - coverage)**3 + record.cc
    measurement = {
        "cc": record.cc,
        record.reporting.points_key: record.points,
        record.reporting.hits_key: record.hits,
        **record.extra_fields,
    }
    return Finding(record.identity, value, location, measurement,
                   (Location(record.path, record.start_line, record.end_line),))


def display(value: float) -> str:
    return f"{value:.1f}"
