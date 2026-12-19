"""Score CRAP from language-specific complexity and coverage measurements."""
from __future__ import annotations

import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from functools import partial
from itertools import chain
from pathlib import Path
from typing import Final, NotRequired, TypedDict, TypeGuard

from . import adapter_core, languages
from .guidance import AdapterGuidance
from .adapter_core import AdapterContext, AdapterDescriptor, LanguageRegistry, ProfileRule, catalog_rules
from .files import selection_classes
from .gate_result import CheckResult, CheckRun, Measurement, ResultField
from .policy import Layer, ParsedSpec, PolicyTable, RawTable
from .ratchet import Finding as Finding
from .ratchet import Location
from .runner import EXECUTION_ERROR

DEFAULT_CRAP_THRESHOLD = 6.0
STATEMENTS = "statements"
EXECUTED = "executed"
_CC_FIELD = "cc"
EXCLUDED_LINES: Final = "excluded_lines"
POINTS = "points"
HITS = "hits"
BRANCHES: Final = "branches"
COVERED_BRANCHES: Final = "covered_branches"


def _parse(
    raw: RawTable, root: Path, path: Path, key: str, *,
    drivers: Mapping[str, languages.CrapDriver],
) -> ParsedSpec:
    table = PolicyTable(raw, path, key)
    language, fields = table.language(drivers, kind="CRAP language", shared_keys=ADAPTER.keys)
    driver = drivers[language]
    fields.check_keys(driver.keys)
    requires = table.string("requires")
    spec = (languages.CrapSpec(requires) if driver.parse is None
            else driver.parse(fields.fields, path, fields.key, requires))
    threshold = table.number("threshold", DEFAULT_CRAP_THRESHOLD, minimum=0)
    version = driver.metric_version
    return ParsedSpec(
        spec,
        version(None) if callable(version) else version,
        ("crap",),
        threshold=threshold,
        requires=requires,
        descriptor=_with_driver(ADAPTER, driver),
    )


def _with_driver(
    descriptor: AdapterDescriptor, driver: languages.CrapDriver,
) -> AdapterDescriptor:
    """Resolve the capabilities used to validate or run a particular CRAP check."""
    version = driver.metric_version
    return replace(
        descriptor,
        requires_suite_coverage=driver.requires_suite_coverage,
        provides_suite_coverage=driver.provides_suite_coverage,
        declaration_evidence=driver.declaration_evidence,
        metric_version=version if callable(version) else None,
        can_skip_empty_selection=driver.can_skip_empty_selection,
    )


def _with_language(
    descriptor: AdapterDescriptor, language: str, *, drivers: Mapping[str, languages.CrapDriver],
) -> AdapterDescriptor:
    return _with_driver(descriptor, drivers[language])


def _run(context: AdapterContext) -> CheckResult:
    language = context.check.crap_language
    driver: languages.CrapDriver | None = adapter_core.declared_reader(
        context.language_drivers, "crap", language,
    )
    if driver is None:
        return CheckRun(context.check, context.prefix).result(
            "unsupported", execution="not_run", satisfied=False,
        )
    return driver.measure(context)


def _read_languages(context: AdapterContext) -> dict[str | None, tuple[str, ...]]:
    return {context.check.crap_language: ()}


def instrumentation_failure(
    context: AdapterContext, run: CheckRun, selected: list[str], requires: str,
) -> CheckResult | None:
    """Reject the first selected file whose class the prerequisite suite does not select."""
    required = context.config.checks[requires]
    selected_classes = set(selection_classes(context.config, required, context.classes))
    for path in selected:
        if context.classes[path] not in selected_classes:
            message = (
                f"check {context.check.id}: {path} must also be instrumented by required check {requires}"
            )
            print(f"{context.prefix}: {message}", file=sys.stderr)
            return run.result(
                EXECUTION_ERROR, execution=EXECUTION_ERROR, reason=message,
                configuration_error=True,
            )
    return None


@dataclass
class Scores:
    """Separate valid score findings from evidence failures that prevented scoring."""
    findings: list[Finding]
    failures: list[str]


def judge_scores(
    run: CheckRun, scores: Scores, nouns: tuple[str, str], measurement: Measurement | None,
) -> CheckResult:
    """Decide the scores against the threshold, or fail the check on the subjects it could not score.

    NOUNS name several subjects and a single one.
    """
    if scores.failures:
        return run.rejected(scores.failures, measurement)
    noun = nouns[1] if len(scores.findings) == 1 else nouns[0]
    result = run.judge(scores.findings, f"{len(scores.findings)} {noun} within threshold")
    result.measurement = measurement
    return result


class _FunctionCoverage(TypedDict, total=False):
    excluded_lines: list[int] | tuple[int, ...]
    cc: int
    statements: int
    executed: int
    points: int
    hits: int
    branches: int
    covered_branches: int
    coverage: float


class _FunctionReport(TypedDict):
    subject: str
    value: float
    path: str
    start_line: int
    end_line: int
    measurement: _FunctionCoverage
    public: NotRequired[bool]


class CoverageReport(TypedDict):
    """The function scores and their coverage evidence in a check result."""

    functions: int
    function_measurements: list[_FunctionReport]


def report(
    findings: list[Finding], private_name: Callable[[str], bool] | None,
) -> CoverageReport:
    """Build the complete result payload from the findings with valid measurement details."""
    rows = [_function_row(item) for item in findings]
    if private_name is not None:
        for row in rows:
            name = row["subject"].removeprefix(f"{row['path']}:")
            row["public"] = not any(map(private_name, name.split(".")))
    return {"functions": len(findings), "function_measurements": rows}


def partial_report(
    findings: list[Finding], private_name: Callable[[str], bool] | None,
) -> CoverageReport | None:
    """Retain scores already measured when another part of the adapter cannot complete."""
    return report(findings, private_name) if findings else None


def _is_function_coverage[Value](counts: Mapping[str, Value]) -> TypeGuard[_FunctionCoverage]:
    excluded = counts.get(EXCLUDED_LINES, ())
    numbers = (
        counts.get(key, 0)
        for key in (_CC_FIELD, STATEMENTS, EXECUTED, POINTS, HITS, BRANCHES, COVERED_BRANCHES)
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
    coverage["coverage"] = _scored_coverage(hits, points, counts)
    return _FunctionReport(
        subject=finding.subject, value=finding.value,
        path=location.path, start_line=location.start_line, end_line=location.end_line,
        measurement=coverage,
    )


def _scored_coverage[Value](hits: int, points: int, counts: Mapping[str, Value]) -> float:
    """The smaller of statement coverage and, when the span has branches, branch coverage."""
    statement = hits / points
    branches = counts.get(BRANCHES, 0)
    covered = counts.get(COVERED_BRANCHES, 0)
    assert isinstance(branches, int) and isinstance(covered, int)
    return min(statement, covered / branches) if branches else statement


def _location(record: adapter_core.Measurement) -> str:
    start = f"{record.path}:{record.start_line}"
    return start if record.reporting.line_only else f"{start}-{record.end_line}"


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
    coverage = _scored_coverage(record.hits, record.points, record.extra_fields)
    value = record.cc**2 * (1 - coverage)**3 + record.cc
    own_hits = record.hits if record.own_hits is None else record.own_hits
    return Finding(
        record.identity, value, location,
        {
            _CC_FIELD: record.cc, record.reporting.points_key: record.points,
            record.reporting.hits_key: record.hits, **record.extra_fields,
        },
        (Location(record.path, record.start_line, record.end_line),),
        threshold=0.0 if record.requires_execution and own_hits == 0 else None,
        rule=f"{ADAPTER.name}/score",
    )


def _display(value: float) -> str:
    """Format a complexity score using the precision expected in diagnostics and thresholds."""
    return f"{value:.1f}"


ADAPTER = AdapterDescriptor(
    "crap",
    ("requires", "threshold"),
    None,
    _run,
    location_coverage="complete",
    display=_display,
    requires_adapter="tests",
    parser_validates_keys=True,
    runs_suite=True,
    judges_tests=False,
    judges_non_code=False,
    measures="tree",
    profile_rule=ProfileRule(
        6, "crap", required=True, coverage_priority=6,
        threshold_reason="owner 2026-11-14: CRAP at most 6, with no baselines",
    ),
    read_languages=_read_languages,
    layer=Layer.DETAIL,
    map_fields=(ResultField.FUNCTION_MEASUREMENTS,),
    reports_function_measurements=True,
    coverage_scored_functions=True,
    guidance=AdapterGuidance(
        principle="Reduce decision complexity through cohesive design and cover real behavior.",
        fixes=(
            "Delete decisions that no requirement needs.",
            "Move remaining decisions into tables, maps, pattern dispatch or configuration values.",
            "Give related state and behavior one owner with a small interface.",
            "Extract a meaningfully named helper when it is reused or independently tested.",
            "Add a test for an uncovered behavior or failure path.",
        ),
        refused=(
            "Fragmenting a function to move complexity outside its reported span.",
            "Exercising lines without asserting behavior.",
        ),
    ),
    rules=catalog_rules(("python", "lisp", "bash"), "score"),
)


def bind(registry: LanguageRegistry) -> AdapterDescriptor:
    """Bind policy parsing to the available CRAP drivers."""
    drivers = {
        name: record.crap for name, record in languages.language_records(registry).items()
        if record.crap is not None
    }
    for language, driver in drivers.items():
        if driver.requires_suite_coverage != language:
            raise ValueError(f"{language}: CRAP coverage must use the language named by the driver")
    return replace(
        ADAPTER, keys=(*ADAPTER.keys, *drivers), parse=partial(_parse, drivers=drivers),
        with_language=partial(_with_language, drivers=drivers),
    )
