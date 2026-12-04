"""Score CRAP from language-specific complexity and coverage measurements."""
from __future__ import annotations

import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from itertools import chain
from pathlib import Path
from typing import Final, TypedDict, TypeGuard

from . import adapter_core
from .adapter_core import AdapterContext
from .gate_result import ERROR, CheckResult, check_result
from .policy import (
    DEFAULT_CRAP_THRESHOLD,
    AdapterSpec,
    BaselineEntry,
    NumberBounds,
    ParsedSpec,
    RawTable,
    baseline_path,
    policy_number,
    string,
)
from .ratchet import Domain as Domain
from .ratchet import Finding as Finding
from .ratchet import Location

STATEMENTS = "statements"
EXECUTED = "executed"
_CC_FIELD = "cc"
EXCLUDED_LINES: Final = "excluded_lines"
POINTS = "points"
HITS = "hits"


@dataclass(frozen=True, kw_only=True)
class CrapMetric[Spec]:
    """Choose the typed specification constructor and metric version used for a coverage adapter."""
    spec_type: Callable[[str], Spec]
    version: str


def crap_spec[Spec: AdapterSpec](
    raw: RawTable,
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
            return check_result(context.check, start, ERROR, execution=ERROR, reason=message,
                                configuration_error=True)
    return None


@dataclass
class Scores:
    """Separate valid score findings from evidence failures that prevented scoring."""
    findings: list[Finding]
    failures: list[str]


class _FunctionCoverage(TypedDict, total=False):
    excluded_lines: list[int] | tuple[int, ...]
    cc: int
    statements: int
    executed: int
    points: int
    hits: int
    branches: int
    covered_branches: int
    score_coverage: float
    coverage: float


class _FunctionReport(TypedDict):
    subject: str
    value: float
    path: str
    start_line: int
    end_line: int
    measurement: _FunctionCoverage


class CoverageReport(TypedDict):
    """The function scores and their coverage evidence in a check result."""

    functions: int
    function_measurements: list[_FunctionReport]


def report(findings: list[Finding]) -> CoverageReport:
    """Build the complete result payload from the findings with valid measurement details."""
    return {"functions": len(findings), "function_measurements": [_function_row(item) for item in findings]}


def partial_report(findings: list[Finding]) -> CoverageReport | None:
    """Retain scores already measured when another part of the adapter cannot complete."""
    return report(findings) if findings else None


def _is_function_coverage[Value](counts: Mapping[str, Value]) -> TypeGuard[_FunctionCoverage]:
    excluded = counts.get(EXCLUDED_LINES, ())
    numbers = (
        counts.get(key, 0)
        for key in (_CC_FIELD, STATEMENTS, EXECUTED, POINTS, HITS, "branches", "covered_branches")
    )
    score_coverage = counts.get("score_coverage")
    return (
        isinstance(excluded, (list, tuple))
        and all(isinstance(value, int) for value in chain(excluded, numbers))
        and (score_coverage is None or isinstance(score_coverage, (int, float)))
    )


def _function_row(finding: Finding) -> _FunctionReport:
    assert finding.locations is not None and finding.measurement is not None
    counts = finding.measurement
    hits, points = (counts[EXECUTED], counts[STATEMENTS]) if EXECUTED in counts else (
        counts[HITS], counts[POINTS]
    )
    assert isinstance(hits, int) and isinstance(points, int)
    assert _is_function_coverage(counts)
    location = finding.locations[0]
    coverage = counts.copy()
    score_coverage = coverage.get("score_coverage")
    coverage["coverage"] = hits / points if score_coverage is None else float(score_coverage)
    return _FunctionReport(
        subject=finding.subject, value=finding.value,
        path=location.path, start_line=location.start_line, end_line=location.end_line,
        measurement=coverage,
    )


def _location(record: adapter_core.Measurement) -> str:
    start = f"{record.path}:{record.start_line}"
    return start if record.reporting.line_only else f"{start}-{record.end_line}"


def measure[Measured, *Arguments](driver: Callable[[*Arguments], Measured], *args: *Arguments) -> Measured:
    """Get a language's raw complexity and coverage measurements."""
    return driver(*args)


def score(records: list[adapter_core.Measurement]) -> Scores:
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


def _finding(record: adapter_core.Measurement, location: str) -> Finding:
    coverage = record.hits / record.points if record.score_coverage is None else record.score_coverage
    value = record.cc**2 * (1 - coverage)**3 + record.cc
    extra = {"score_coverage": coverage} if record.score_coverage is not None else {}
    return Finding(
        record.identity, value, location,
        {
            _CC_FIELD: record.cc,
            record.reporting.points_key: record.points,
            record.reporting.hits_key: record.hits,
            **record.extra_fields,
            **extra,
        },
        (Location(record.path, record.start_line, record.end_line),),
    )


def display(value: float) -> str:
    """Format a complexity score using the precision expected in diagnostics and thresholds."""
    return f"{value:.1f}"
