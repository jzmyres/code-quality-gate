"""Convert CRAP measurements into findings and result reports."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from itertools import chain
from typing import NotRequired, TypedDict, TypeGuard

from .adapter_core import Measurement as AdapterMeasurement
from .crap_evidence import EXCLUDED_LINES, EXECUTED, HITS, POINTS, STATEMENTS
from .gate_result import CheckResult, CheckRun, Measurement
from .json_input import mapping
from .thresholds import Finding, Location

_CC_FIELD = "cc"
_SCORE_RULE = "crap/score"


class _FunctionCoverage(TypedDict, total=False):
    excluded_lines: list[int] | tuple[int, ...]
    cc: int
    statements: int
    executed: int
    points: int
    hits: int
    coverage: float


class _FunctionReport(TypedDict):
    subject: str
    value: float
    path: str
    start_line: int
    end_line: int
    measurement: _FunctionCoverage
    public: NotRequired[bool]


class _CoverageReport(TypedDict):
    functions: int
    outside_change: NotRequired[list[str]]
    function_measurements: list[_FunctionReport]
    unmeasured: NotRequired[list[dict[str, str]]]


@dataclass
class _Scores:
    """Separate valid score findings from evidence failures that prevented scoring."""
    findings: list[Finding]
    failures: list[str]


def _scored_coverage(hits: int, points: int) -> float:
    """The fraction of measurable points executed."""
    return hits / points


def _is_function_coverage[Value](counts: Mapping[str, Value]) -> TypeGuard[_FunctionCoverage]:
    excluded = counts.get(EXCLUDED_LINES, ())
    numbers = (
        counts.get(key, 0)
        for key in (_CC_FIELD, STATEMENTS, EXECUTED, POINTS, HITS)
    )
    return (
        isinstance(excluded, (list, tuple))
        and all(isinstance(value, int) for value in chain(excluded, numbers))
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
    coverage["coverage"] = _scored_coverage(hits, points)
    return _FunctionReport(
        subject=finding.subject, value=finding.value,
        path=location.path, start_line=location.start_line, end_line=location.end_line,
        measurement=coverage,
    )


def report(
    findings: list[Finding], private_name: Callable[[str], bool] | None, *, outside: tuple[str, ...] = (),
) -> _CoverageReport:
    """Build the complete result payload from the findings with valid measurement details."""
    rows = [_function_row(item) for item in findings]
    if private_name is not None:
        for row in rows:
            name = row["subject"].removeprefix(f"{row['path']}:")
            row["public"] = not any(map(private_name, name.split(".")))
    document = _CoverageReport(functions=len(findings), function_measurements=rows)
    if outside:
        document["outside_change"] = list(outside)
    return document


def _finding(record: AdapterMeasurement, location: str, *, message: str = "") -> Finding:
    coverage = _scored_coverage(record.hits, record.points)
    value = record.cc**2 * (1 - coverage)**3 + record.cc
    own_hits = record.hits if record.own_hits is None else record.own_hits
    measurement = mapping({
        _CC_FIELD: record.cc, record.reporting.points_key: record.points,
        record.reporting.hits_key: record.hits, **record.extra_fields,
    }, "crap measurement")
    return Finding(
        record.identity, value, location, measurement,
        (Location(record.path, record.start_line, record.end_line),),
        threshold=0.0 if record.requires_execution and own_hits == 0 else None,
        rule=_SCORE_RULE,
        message=message,
    )


def score(records: list[AdapterMeasurement], *, message: str = "") -> _Scores:
    """Convert measurements to findings and report subjects with zero points."""
    findings = []
    failures = []
    for record in records:
        start = f"{record.path}:{record.start_line}"
        location = start if record.reporting.line_only else f"{start}-{record.end_line}"
        if record.points == 0:
            reason = record.reporting.zero_points_reason
            failures.append(f"{record.identity}: unmeasured ({reason} at {location})")
        else:
            note = message if record.hits < record.points else ""
            findings.append(_finding(record, location, message=note))
    return _Scores(sorted(findings, key=lambda finding: finding.subject), failures)


def judge_scores(
    run: CheckRun, scores: _Scores, nouns: tuple[str, str], measurement: Measurement | None,
) -> CheckResult:
    """Decide the scores against the threshold, or fail the check on the subjects it could not score."""
    if scores.failures:
        return run.rejected(scores.failures, measurement)
    noun = nouns[1] if len(scores.findings) == 1 else nouns[0]
    result = run.judge(scores.findings, f"{len(scores.findings)} {noun} within threshold")
    if not result.is_satisfied():
        result.summary = f"{len(scores.findings)} {noun} measured"
    result.measurement = measurement
    return result
