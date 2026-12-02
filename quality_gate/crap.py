"""Score CRAP from language-specific complexity and coverage measurements."""
from __future__ import annotations

import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from .adapter_core import AdapterContext
from .gate_result import CheckResult, check_result
from .policy import (
    DEFAULT_CRAP_THRESHOLD,
    BaselineEntry,
    NumberBounds,
    ParsedSpec,
    baseline_path,
    policy_number,
    string,
)
from .ratchet import Domain as Domain
from .ratchet import Finding as Finding
from .ratchet import Location

_ERROR = "error"
STATEMENTS = "statements"
EXECUTED = "executed"


@dataclass(frozen=True, kw_only=True)
class CrapMetric[Spec]:
    """Choose the typed specification constructor and metric version used for a coverage adapter."""
    spec_type: Callable[[str], Spec]
    version: str


def crap_spec[Spec](
    raw: dict[str, object],
    root: Path,
    path: Path,
    full_key: str,
    *,
    metric: CrapMetric[Spec],
) -> ParsedSpec:
    """Read the required suite and optional baseline for a language-specific coverage metric."""
    spec_type = metric.spec_type
    version = metric.version
    requires = string(raw, "requires", path, f"{full_key}.requires")
    baseline = baseline_path(raw, root, path, full_key)
    threshold = policy_number(
        raw,
        "threshold",
        path,
        f"{full_key}.threshold",
        bounds=NumberBounds(default=DEFAULT_CRAP_THRESHOLD, minimum=0),
    )
    return ParsedSpec(
        spec_type(requires),
        version,
        ("crap",),
        threshold=threshold,
        baseline=baseline,
        requires=requires,
    )


def crap_domain(selected: list[str], *, by_subject: bool = False) -> Domain:
    """Resolve a baseline subject only when its source is inside the measured selection."""
    if by_subject:
        return Domain.of_subjects(selected, "the selected files")
    return Domain.of_files(selected)


def named_subject_domain(
    inventory: list[str], selected: list[str], entries: list[BaselineEntry],
) -> Domain:
    """Resolve baseline subjects when both a file path and a function name can contain colons."""
    subjects = []
    for entry in entries:
        candidates = [name for name in inventory if entry.subject.startswith(f"{name}:")]
        if candidates and max(candidates, key=len) in selected:
            subjects.append(entry.subject)
    return crap_domain(subjects, by_subject=True)


def instrumentation_failure(
    context: AdapterContext, start: float, selected: list[str], requires: str,
) -> CheckResult | None:
    """Reject the first selected file whose class did not request the prerequisite suite."""
    for path in selected:
        class_def = context.config.classes[context.classes[path]]
        if requires not in class_def.checks:
            message = (
                f"check {context.check.id}: {path} must also be instrumented by required check {requires}"
            )
            print(f"{context.prefix}: {message}", file=sys.stderr)
            return check_result(context.check, start, _ERROR, execution=_ERROR, reason=message,
                                configuration_error=True)
    return None


@dataclass(frozen=True)
class Reporting:
    """Choose the language-specific fields that expose coverage counts and empty measurements."""
    points_key: str
    hits_key: str
    zero_points_reason: str
    line_only: bool = False


@dataclass(frozen=True)
class Measurement:
    """Describe one source entity with its complexity and the coverage evidence used to score it."""
    identity: str
    path: str
    start_line: int
    end_line: int
    cc: int
    points: int
    hits: int
    reporting: Reporting
    extra_fields: dict[str, object] = field(default_factory=dict)
    score_coverage: float | None = None


@dataclass
class Scores:
    """Separate valid score findings from evidence failures that prevented scoring."""
    findings: list[Finding]
    failures: list[str]


def report(findings: list[Finding]) -> dict[str, object]:
    """Build the complete result payload from the findings with valid measurement details."""
    return {"functions": len(findings), "function_measurements": [_function_row(item) for item in findings]}


def partial_report(findings: list[Finding]) -> dict[str, object] | None:
    """Retain scores already measured when another part of the adapter cannot complete."""
    return report(findings) if findings else None


def _function_row(finding: Finding) -> dict[str, object]:
    assert finding.locations is not None and finding.measurement is not None
    counts = finding.measurement
    hits, points = (counts[EXECUTED], counts[STATEMENTS]) if EXECUTED in counts else (
        counts["hits"], counts["points"]
    )
    assert isinstance(hits, int) and isinstance(points, int)
    return {
        "subject": finding.subject, "value": finding.value, **finding.locations[0].to_json(),
        "measurement": {**counts, "coverage": counts.get("score_coverage", hits / points)},
    }


def _location(record: Measurement) -> str:
    start = f"{record.path}:{record.start_line}"
    return start if record.reporting.line_only else f"{start}-{record.end_line}"


def measure[Measured, *Arguments](driver: Callable[[*Arguments], Measured], *args: *Arguments) -> Measured:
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
    coverage = record.hits / record.points if record.score_coverage is None else record.score_coverage
    value = record.cc**2 * (1 - coverage)**3 + record.cc
    measurement = {
        "cc": record.cc,
        record.reporting.points_key: record.points,
        record.reporting.hits_key: record.hits,
        **record.extra_fields,
    }
    if record.score_coverage is not None:
        measurement["score_coverage"] = coverage
    return Finding(record.identity, value, location, measurement,
                   (Location(record.path, record.start_line, record.end_line),))


def display(value: float) -> str:
    """Format a complexity score using the precision expected in diagnostics and thresholds."""
    return f"{value:.1f}"
