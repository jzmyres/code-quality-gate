"""Judge suites and report their results from runner measurements."""
from __future__ import annotations

import json
import os
import shutil
import sys
import time
from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field, replace
from enum import StrEnum
from pathlib import Path
from typing import Literal, Protocol, TypedDict, runtime_checkable

from .adapter_core import AdapterContext, LanguageRegistry, SelectedRun
from .files import MeasurementUnavailableError
from .gate_result import (
    NAME_FIELD,
    OUTCOME_FIELD,
    PASS,
    TESTS_FIELD,
    CheckResult,
    EdebugDefinition,
    MemorySummary,
    TestEvidence,
    TestResourceReport,
    TestResultRow,
    TimedCheck,
    TimedSpec,
    check_result,
    combined_reason,
    finish_test_result,
    measurement_payload,
    merge_temporary_reason,
    tests_result,
)
from .gate_result import (
    CoverageEvidence as CoverageEvidence,
)
from .json_input import (
    JsonValue, array, field as json_field, load_json,
)
from .policy import AdapterSpec, CheckDef, RawTable, SuiteSpec, UsageError, suite_language
from .ratchet import FindingResult, Location
from .resources import Boundary, Sampler
from .run_state import Failure, FailureKind, read_result
from .runner import (
    COMPLETED,
    EXECUTION_ERROR,
    Diagnostics,
    RunResult,
    execution_outcome,
    make_directories_writable,
    new_test_directory,
)

TEMPORARY_PATH_LIMIT = 10


def temporary_test_directory() -> Path:
    """Create the fresh directory a test suite receives as TMPDIR."""
    try:
        return new_test_directory()
    except OSError as error:
        raise UsageError(
            f"cannot create the temporary directory: {error}"
        ) from error


def _temporary_paths(directory: Path) -> list[str]:
    """Every path left under DIRECTORY, relative to it and sorted."""
    paths: list[str] = []

    def fail(error: OSError) -> None:
        raise error

    for current, directories, files in os.walk(directory, onerror=fail):
        base = Path(current)
        paths.extend(
            str((base / name).relative_to(directory))
            for name in (*directories, *files)
        )
    return sorted(paths)


def _temporary_count(count: int, singular: str, plural: str) -> str:
    return f"{count} {singular if count == 1 else plural}"


def _temporary_entries(paths: list[str]) -> list[tuple[str, int]]:
    """The entries PATHS left in the suite's TMPDIR, with their path counts."""
    counts: dict[str, int] = {}
    for relative in paths:
        entry = relative.split(os.sep, 1)[0]
        counts[entry] = counts.get(entry, 0) + 1
    return sorted(counts.items())


def _temporary_entry_text(name: str, count: int) -> str:
    if count == 1:
        return name
    return f"{name} ({_temporary_count(count, 'path', 'paths')})"


def read_cleanup_errors(paths: list[str]) -> str | None:
    """Collect error text from cleanup reports left by test workers."""
    if len(paths) > 0:
        entries = _temporary_entries(paths)
        shown = ", ".join(
            _temporary_entry_text(name, count)
            for name, count in entries[:TEMPORARY_PATH_LIMIT]
        )
        more = len(entries) - TEMPORARY_PATH_LIMIT
        if more > 0:
            shown = f"{shown}, and {more} more"
        return (
            f"{_temporary_count(len(entries), 'entry', 'entries')} "
            f"({_temporary_count(len(paths), 'path', 'paths')}) "
            f"left in the suite's TMPDIR: {shown}"
        )
    return None


def remove_temporary_directory(directory: Path) -> str | None:
    """Remove test evidence files after restoring permissions needed for cleanup."""
    if not os.path.lexists(directory):
        return None
    try:
        make_directories_writable(directory)
        shutil.rmtree(directory)
    except OSError as error:
        return f"cannot remove the temporary directory {directory}: {error}"
    return None


def finish_temporary(directory: Path) -> list[str]:
    """List the paths left in DIRECTORY, then remove it."""
    paths: list[str] = []
    listing_error: str | None = None
    try:
        paths = _temporary_paths(directory)
    except OSError as error:
        listing_error = f"cannot list the temporary directory {directory}: {error}"
    removal_error = remove_temporary_directory(directory)
    if removal_error is not None:
        raise UsageError(removal_error)
    if listing_error is not None:
        raise UsageError(listing_error)
    return paths


class Outcome(StrEnum):
    """Name the portable terminal outcomes shared by native suite adapters."""
    PASSED = "passed"
    FAILED = "failed"
    SKIPPED = "skipped"
    ERRORED = "errored"
    NOT_RUN = "not run"


@dataclass(frozen=True)
class SuiteEvidence:
    """Retain test fingerprints, outcomes and classified replay failures."""
    tests: dict[str, str]
    outcomes: dict[str, Outcome]
    collection_errors: dict[str, str]
    definitions: dict[str, str]
    assertions: dict[str, str] = field(default_factory=dict)
    failures: dict[str, tuple[Failure, ...]] = field(default_factory=dict)
    collection_failures: dict[str, tuple[Failure, ...]] = field(default_factory=dict)
    input_missing: bool = False


MISSING_SUITE_INPUT = SuiteEvidence({}, {}, {}, {}, input_missing=True)


def _suite_probe_error(child: RunResult) -> str:
    return (child.error or child.diagnostics().output_tail.strip()
            or f"{child.execution}, exit {child.returncode}")


def _suite_text_fields(value: JsonValue, field: str) -> dict[str, str]:
    if not isinstance(value, dict):
        raise ValueError(f"{field}: expected an object with string values")
    result: dict[str, str] = {}
    for name, text in value.items():
        if not isinstance(text, str):
            raise ValueError(f"{field}: expected an object with string values")
        result[name] = text
    return result


def _suite_failure(row: JsonValue) -> Failure:
    match row:
        case ["missing_definition", str() as name, owners] if name:
            return Failure(FailureKind.MISSING_DEFINITION, name, _failure_owners(owners))
        case ["assertion" | "other" as kind, None, None]:
            return Failure(FailureKind(kind))
    raise ValueError("invalid suite failure")


def _failure_owners(owners: JsonValue) -> tuple[str, ...] | None:
    if owners is None:
        return None
    label = "invalid suite failure"
    return tuple(json_field(owner, str, label) for owner in array(owners, label))


def _failure_rows(rows: JsonValue, field: str, name: str) -> tuple[Failure, ...]:
    if not isinstance(rows, list) or not rows:
        raise ValueError(f"{field}: expected failures for {name}")
    return tuple(_suite_failure(row) for row in rows)


def _suite_failures(document: dict[str, JsonValue], field: str) -> dict[str, tuple[Failure, ...]]:
    failures = document[field]
    if not isinstance(failures, dict):
        raise ValueError(f"{field}: expected an object keyed by test ID or source")
    return {name: _failure_rows(rows, field, name) for name, rows in failures.items()}


def read_suite_evidence(report: Path, child: RunResult) -> SuiteEvidence:
    """Validate a persisted suite receipt against the subprocess evidence."""
    if (child.execution, child.returncode) != (COMPLETED, 0):
        raise MeasurementUnavailableError(f"suite could not start or complete: {_suite_probe_error(child)}")
    try:
        document = read_result(report, load_json)
        if not isinstance(document, dict):
            raise ValueError("expected a suite evidence object")
        outcomes = _suite_text_fields(document["outcomes"], "outcomes")
        return SuiteEvidence(
            _suite_text_fields(document[TESTS_FIELD], TESTS_FIELD),
            {name: Outcome(status) for name, status in outcomes.items()},
            _suite_text_fields(document["collection_errors"], "collection_errors"),
            _suite_text_fields(document["definitions"], "definitions"),
            _suite_text_fields(document.get("assertions", {}), "assertions"),
            _suite_failures(document, "failures"),
            _suite_failures(document, "collection_failures"),
            input_missing=json_field(document.get("input_missing", False), bool, "input_missing"),
        )
    except (KeyError, TypeError, AttributeError, OSError, ValueError) as error:
        raise MeasurementUnavailableError(f"invalid suite evidence: {error}") from error


@dataclass(frozen=True)
class TestRecord:
    """Preserve a test occurrence's native outcome, timing and resource attribution."""
    name: str
    outcome: Outcome
    duration: float | None
    failure_text: str | None
    native_outcome: str
    position: int | None = None
    expected: bool | None = field(default=None, kw_only=True)
    boundary: Boundary | None = None
    peak_rss_mib: float | None = None
    samples: int = 0
    memory_reason: str | None = "test boundary unavailable"
    worker_pid: int | None = None
    cpu_seconds: float | None = field(default=None, kw_only=True)
    source: tuple[str, int | None] | None = field(default=None, kw_only=True)
    assertions: int | None = field(default=None, kw_only=True)


class _CountFields(TypedDict, total=False):
    measurement: dict[str, int]
    tests_ran: int
    tests_skipped: int


@dataclass(frozen=True)
class _Counts:
    ran: int
    skipped: int

    @property
    def executed(self) -> int:
        return self.ran - self.skipped

    def fields(self) -> _CountFields:
        return _CountFields(
            measurement={TESTS_FIELD: self.executed}, tests_ran=self.ran, tests_skipped=self.skipped,
        )


def _count_outcomes(records: Sequence[TestRecord]) -> Counter[Outcome]:
    return Counter(record.outcome for record in records)


def ert_native_counts(records: Sequence[TestRecord]) -> dict[str, int]:
    """Count executed and skipped ERT cases using the native outcome tags."""
    outcomes = _count_outcomes(records)
    return {outcome.value: outcomes[outcome] for outcome in (Outcome.PASSED, Outcome.FAILED, Outcome.SKIPPED)}


def _executed_sources(records: Sequence[TestRecord]) -> frozenset[str] | None:
    """Name the files defining an executed test, or None when an executed record carries no source."""
    unexecuted = (Outcome.SKIPPED, Outcome.NOT_RUN)
    sources = [record.source for record in records if record.outcome not in unexecuted]
    if None in sources:
        return None
    return frozenset(source[0] for source in sources if source is not None)


def _failures(records: Sequence[TestRecord]) -> list[TestRecord]:
    return [record for record in records if record.outcome in (Outcome.FAILED, Outcome.ERRORED)]


class _TestFindingMeasurement(TypedDict, total=False):
    """The measurement fields a native test finding carries."""
    failure: str | None
    outcome: str
    assertions: int


def _test_finding(
    record: TestRecord, location: str, measurement: _TestFindingMeasurement,
) -> FindingResult:
    source = record.source
    line = None if source is None else source[1]
    locations = None if source is None or line is None else (Location(source[0], line, line),)
    return FindingResult(
        subject=record.name, value=1, bound=None, threshold=0, baseline_reason=None,
        blocking=True, location=location, locations=locations, measurement=dict(measurement),
    )


def _findings(
    failures: Sequence[TestRecord], location: str,
) -> list[FindingResult]:
    first_failures: dict[str, TestRecord] = {}
    for record in failures:
        first_failures.setdefault(record.name, record)
    return [
        _test_finding(record, location, {
            "failure": record.failure_text, OUTCOME_FIELD: record.native_outcome,
        })
        for _, record in sorted(first_failures.items())
    ]


def _assertion_findings(
    records: Sequence[TestRecord] | None, location: str,
) -> list[FindingResult]:
    """Find passed tests that executed no assertion, including through helpers."""
    first: dict[str, TestRecord] = {}
    for record in records or []:
        if record.outcome is Outcome.PASSED and record.assertions == 0:
            first.setdefault(record.name, record)
    return [
        _test_finding(record, location, {
            "failure": "test executed no assertion", OUTCOME_FIELD: record.native_outcome,
            "assertions": 0,
        })
        for _, record in sorted(first.items())
    ]


def _assertions_unmeasured(records: Sequence[TestRecord] | None, result: CheckResult) -> bool:
    """Identify unavailable assertion evidence for completed, otherwise passing cases."""
    if records is None:
        return result.outcome == "pass"
    return any(record.outcome is Outcome.PASSED and record.assertions is None for record in records)


def _no_assertion_reason(findings: Sequence[FindingResult]) -> str:
    """Name the passed tests that executed no assertion."""
    return "test executed no assertion: " + ", ".join(finding.subject for finding in findings)


def _apply_assertion_evidence(
    context: _SuiteContext, language: str,
    records: Sequence[TestRecord] | None, location: str, result: CheckResult,
) -> None:
    """Attach assertion-free findings and decide a passing result from assertion evidence."""
    findings = _assertion_findings(records, location)
    result.findings = [*result.findings, *findings]
    if _assertions_unmeasured(records, result):
        _report_assertions_unmeasured(context.prefix, context.check.id, language, result)
    if result.outcome == "pass" and findings:
        result.outcome = "fail"
        result.reason = _no_assertion_reason(findings)


def _report_assertions_unmeasured(
    prefix: str, check_id: str, language: str, result: CheckResult,
) -> None:
    """Report explicitly that per-test assertion evidence was not measured."""
    print(f"{prefix}: {check_id}: not measured (no per-test assertion evidence)", file=sys.stderr, flush=True)
    evidence = measurement_payload({
        "missing_readers": [{"language": language, "driver": "test assertions", "paths": []}],
    })
    assert evidence is not None
    result.measurement = {**(result.measurement or {}), **evidence}


type _ResourceField = Literal["duration_seconds", "peak_rss_mib"]


def _native_row(record: TestRecord, sampler: Sampler | None) -> TestResultRow:
    worker_pid, started_at, ended_at = record.boundary or (record.worker_pid, None, None)
    if sampler is not None:
        record = replace(record, **sampler.test_memory(worker_pid, started_at, ended_at))
    row: TestResultRow = {
        "position": record.position, "id": record.name,
        OUTCOME_FIELD: record.native_outcome, "duration_seconds": record.duration,
        "worker_pid": worker_pid,
        "started_at": started_at, "ended_at": ended_at,
        "peak_rss_mib": record.peak_rss_mib, "samples": record.samples,
        "memory_reason": record.memory_reason,
    }
    if record.expected is not None:
        row["expected"] = record.expected
        if not record.expected:
            row["condition"] = record.failure_text
    if record.cpu_seconds is not None:
        row["cpu_seconds"] = record.cpu_seconds
    return row


def _native_rows(records: Sequence[TestRecord], sampler: Sampler | None) -> list[TestResultRow]:
    return [_native_row(record, sampler) for record in records if record.position is not None]


def _top_tests(rows: list[TestResultRow], field: _ResourceField) -> list[TestResultRow]:
    measured = [(-amount, row["position"], row) for row in rows if (amount := row[field]) is not None]
    return [row for _, _, row in sorted(measured, key=lambda item: (item[0], item[1]))[:10]]


def _resource_line(label: str, rows: list[TestResultRow], field: _ResourceField, unit: str) -> str:
    values = ", ".join(f"{json.dumps(row['id'])} ({row[field]:.3f}{unit})" for row in rows[:3])
    return f"{label}: {values or 'not measured'}"


def _peak_memory_text(summary: TestResourceReport) -> str:
    if summary["peak_pss_mib"] is None:
        return f"peak memory not measured ({summary['memory_reason']})"
    return f"peak {summary['peak_pss_mib']:.0f} MiB PSS, {summary['processes_at_peak_pss']} processes"


def _suite_summary_text(result: CheckResult) -> str:
    count = (result.measurement or {}).get(TESTS_FIELD)
    tests = "test count unavailable" if count is None else f"{count} tests"
    tool = result.tool or {}
    version = f", Emacs {tool['version']}" if tool.get(NAME_FIELD) == "Emacs" else ""
    return f"{tests}{version}, {result.duration_seconds:.2f}s"


def _names_failing_test(result: CheckResult) -> bool:
    return any(
        isinstance(finding, FindingResult) and bool((finding.measurement or {}).get("failure"))
        for finding in result.findings
    )


def _print_output_tail(prefix: str, result: CheckResult) -> None:
    if result.outcome == "pass" or _names_failing_test(result):
        return
    diagnostics = result.diagnostics
    tail = diagnostics.output_tail.rstrip()
    if not tail:
        print(f"{prefix}: output tail: empty", file=sys.stderr, flush=True)
        return
    shown = len(tail.encode("utf-8"))
    print(
        f"{prefix}: output tail (last {shown} of {diagnostics.output_bytes} bytes):",
        file=sys.stderr, flush=True,
    )
    for line in tail.splitlines():
        print(f"{prefix}: | {line}", file=sys.stderr, flush=True)


def _print_resources(prefix: str, result: CheckResult, summary: TestResourceReport) -> None:
    stream = sys.stdout if result.outcome == "pass" else sys.stderr
    outcome = {"pass": "passed", "fail": "failed"}.get(result.outcome, result.outcome)
    print(
        f"{prefix}: {outcome} ({_suite_summary_text(result)}, {_peak_memory_text(summary)})",
        file=stream, flush=True,
    )
    slowest = _resource_line("slowest tests", summary["slowest_tests"], "duration_seconds", "s")
    largest = _resource_line(
        "highest-memory tests", summary["highest_memory_tests"], "peak_rss_mib", " MiB RSS",
    )
    for row in (slowest, largest):
        print(f"{prefix}: {row}", file=stream, flush=True)
    _print_output_tail(prefix, result)


def _run_resources(rows: list[TestResultRow], sampler: Sampler, *, sharded: bool) -> MemorySummary:
    pids = {row["worker_pid"] for row in rows if row["worker_pid"] is not None}
    if sharded:
        return sampler.summary(pids | sampler.direct_workers)
    if sampler.worker_argument is not None:
        pids.update(sampler.direct_workers)
    return sampler.summary(pids or None)


def reported_test_rows(result: CheckResult) -> list[TestResultRow]:
    """Retrieve the test rows produced by a suite adapter, if it records individual cases."""
    return result.report_fields.get("test_results", [])


def report_resources(
    context: AdapterContext, result: CheckResult, sampler: Sampler, *, sharded: bool = False,
) -> CheckResult:
    """Attach the sampler's run summary and highest-cost tests to the result."""
    rows = reported_test_rows(result)
    cpu_reason = None
    if not any(row.get("cpu_seconds") is not None for row in rows):
        runner = suite_driver(context.language_drivers, suite_language(context.check))
        cpu_reason = runner.missing_test_cpu_reason if runner is not None else None
        if cpu_reason is None:
            cpu_reason = "suite driver provided no per-test CPU evidence"
    summary: TestResourceReport = {
        **_run_resources(rows, sampler, sharded=sharded),
        "slowest_tests": _top_tests(rows, "duration_seconds"),
        "highest_memory_tests": _top_tests(rows, "peak_rss_mib"),
        "cpu_reason": cpu_reason,
    }
    result.report_fields["test_resources"] = summary
    path = context.evidence_dir / "test-resources.json"
    try:
        path.write_text(json.dumps(rows, allow_nan=False) + "\n", encoding="utf-8")
    except OSError as error:
        result = finish_test_result(result, f"cannot write {path}: {error}", context.prefix)
    _print_resources(context.prefix, result, summary)
    return result


def _zero_tests_reason(counts: _Counts) -> str | None:
    if counts.executed == 0:
        return f"no test executed: {counts.ran} ran, {counts.skipped} skipped; zero tests is not a pass"
    return None


def no_selected_test(source: TimedCheck) -> CheckResult:
    """Pass a file selection that holds no test, since no test file imports the change."""
    return tests_result(
        "no test file imports the change: no test ran", evidence=TestEvidence(outcome=PASS), source=source,
    )


def _selection_collected_no_test(
    child: RunResult, records: list[TestRecord] | None, report_files: PythonReportFiles,
) -> bool:
    clean = report_files.temporary_reason is None
    return report_files.file_selection and clean and child.returncode == 5 and records == []


def _unexpected_reason(failures: Sequence[TestRecord]) -> str:
    details = "; ".join(
        f"{record.name}: {record.failure_text or record.native_outcome}" for record in failures
    )
    return f"unexpected test results: {details}"


def _ert_reason(counts: _Counts, outcomes: Counter[Outcome], failures: list[TestRecord]) -> str | None:
    if failures:
        return _unexpected_reason(failures)
    zero_reason = _zero_tests_reason(counts)
    if zero_reason is not None:
        return zero_reason
    if outcomes[Outcome.NOT_RUN]:
        return "ERT did not complete all selected tests"
    return None


class _SuiteContext(Protocol):
    @property
    def check(self) -> CheckDef:
        ...

    @property
    def prefix(self) -> str:
        ...


@runtime_checkable
class _ElispSuite(Protocol):
    @property
    def suite(self) -> str:
        ...


@dataclass(frozen=True, kw_only=True)
class ErtEvidence:
    """Carry validated ERT cases, instrumented definitions and measurement metadata."""
    records: list[TestRecord]
    evidence: Path
    definitions: Sequence[EdebugDefinition]
    version: str
    temporary_reason: str | None
    sampler: Sampler | None = None


@dataclass(frozen=True, kw_only=True)
class _UnittestEvidence:
    records: list[TestRecord] | None
    findings: list[FindingResult]
    error: str | None
    sampler: Sampler | None


@dataclass(frozen=True, kw_only=True)
class PythonReportTools:
    """Supply the callbacks needed to translate Python test evidence and collect coverage."""
    translator: Callable[[Path | None], UnittestEvidence]
    read_summary: Callable[[], PythonSummary]
    collect_coverage: Callable[[], CoverageEvidence | CheckResult]
    sampler: Sampler | None = None


@dataclass(frozen=True, kw_only=True)
class PythonReportFiles:
    """Identify a shard receipt, its temporary tree's cleanup problem and whether it ran a file selection."""
    report: Path | None
    temporary_reason: str | None
    driver: str = "unittest"
    file_selection: bool = False


@dataclass(frozen=True, kw_only=True)
class _PythonExecutionStatus:
    check: CheckDef
    spec: TimedSpec
    prefix: str
    start: float


def finish_ert(
    context: _SuiteContext,
    start: float,
    child: RunResult,
    *,
    evidence: ErtEvidence,
) -> CheckResult:
    """Convert validated ERT evidence into the suite result and attach resource observations."""
    records = evidence.records
    evidence_path = evidence.evidence
    definitions = evidence.definitions
    version = evidence.version
    temporary_reason = evidence.temporary_reason
    sampler = evidence.sampler
    outcomes = _count_outcomes(records)
    counts = _Counts(len(records), outcomes[Outcome.SKIPPED])
    failures = _failures(records)
    reason = _ert_reason(counts, outcomes, failures)
    spec = context.check.spec
    assert isinstance(spec, _ElispSuite)
    assert isinstance(spec, TimedSpec)
    result = check_result(
        context.check, start, "fail" if reason else "pass", reason=reason,
        diagnostics=child.diagnostics(), budget_seconds=spec.budget_seconds, evidence_path=evidence_path,
        tool={NAME_FIELD: "Emacs", "version": version}, adapter_data=definitions,
        report_fields={"definitions": definitions, "test_results": _native_rows(records, sampler)},
        findings=[*_findings(failures, spec.suite)],
        test_sources=_executed_sources(records), **counts.fields(),
    )
    _apply_assertion_evidence(context, "lisp", records, spec.suite, result)
    merge_temporary_reason(result, temporary_reason)
    if result.reason is not None:
        print(f"{context.prefix}: {result.reason} (Emacs {version})", file=sys.stderr)
    return result


type PythonSummary = tuple[int | None, int | None, str | None, CheckResult | None]
type UnittestEvidence = tuple[list[TestRecord] | None, str | None]
type SuiteTranslation = Callable[..., list[TestRecord] | UnittestEvidence]


class _SuiteProbe(Protocol):
    """Discover or replay native tests in the requested tree."""

    def __call__(
        self, root: Path, spec: AdapterSpec, directory: Path, selection: dict[str, str] | None,
        *, historical: bool = False,
    ) -> SuiteEvidence:
        """Collect or replay test IDs, allowing missing suite inputs in historical trees."""
        ...


@dataclass(frozen=True, kw_only=True)
class SuiteDriver:
    """Supply policy parsing, execution and discovery for one native suite runner."""
    keys: tuple[str, ...]
    parse: Callable[[RawTable, Path | None, Path, str], SuiteSpec]
    run: Callable[[AdapterContext], CheckResult]
    run_alone: Callable[[AdapterContext, str], CheckResult] | None
    run_selection: Callable[[AdapterContext, frozenset[str]], SelectedRun | str] | None
    instrumented_languages: frozenset[str]
    missing_test_cpu_reason: str
    probe: _SuiteProbe
    definitions: Callable[[AdapterSpec, Path, list[str]], Iterable[tuple[str, str]]] | None = None
    location_coverage: str = "none"
    full_measurement_reason: str | None = None


@runtime_checkable
class _SuiteProvider(Protocol):
    @property
    def suite(self) -> SuiteDriver | None:
        ...


def suite_driver(registry: LanguageRegistry, language: str | None) -> SuiteDriver | None:
    """Look up the runner for a configured suite language."""
    record = registry.get(language) if language is not None else None
    return record.suite if isinstance(record, _SuiteProvider) else None


def _python_summary_reason(
    returncode: int | None, count_error: str | None, counts: _Counts | None,
) -> tuple[str | None, str]:
    if count_error and (returncode == 0 or "ambiguous test summary" in count_error):
        return count_error, "unsupported"
    return _python_exit_reason(returncode, counts), "fail"


def _python_exit_reason(returncode: int | None, counts: _Counts | None) -> str | None:
    reason = _zero_tests_reason(counts) if counts is not None else None
    if returncode == 0:
        return reason
    exit_reason = f"command exited {returncode}"
    return f"{exit_reason} and {reason}" if reason else exit_reason


def _python_summary_result(
    context: _SuiteContext, child: RunResult, start: float, summary: PythonSummary,
) -> CheckResult:
    ran, skipped, count_error, failure = summary
    if failure is not None:
        return failure
    counts = _Counts(ran, skipped) if ran is not None and skipped is not None else None
    reason, outcome = _python_summary_reason(child.returncode, count_error, counts)
    fields: _CountFields = counts.fields() if counts is not None else {}
    check = context.check
    spec = check.spec
    assert isinstance(spec, TimedSpec)
    if reason is not None:
        return tests_result(
            reason,
            tests_ran=fields.get("tests_ran"),
            tests_skipped=fields.get("tests_skipped"),
            evidence=TestEvidence(
                outcome=outcome,
                diagnostics=child.diagnostics(),
                measurement=fields.get("measurement"),
                report=False,
            ),
            source=TimedCheck(check=check, spec=spec, start=start, prefix=context.prefix),
        )
    return check_result(
        check, start, "pass", budget_seconds=spec.budget_seconds,
        diagnostics=child.diagnostics(), **fields,
    )


def _unittest_report_error(
    report: Path | None, child: RunResult, failures: list[FindingResult], error: str | None,
    *,
    driver: str,
) -> str | None:
    if child.returncode == 0 and failures:
        subjects = ", ".join(finding.subject for finding in failures)
        return f"{report}: command exited 0 with failing {driver} evidence: {subjects}"
    return error


def _attach_unittest_report(
    result: CheckResult,
    child: RunResult,
    report: Path | None,
    *,
    report_evidence: _UnittestEvidence,
) -> None:
    if report_evidence.records is not None:
        result.report_fields["test_results"] = _native_rows(report_evidence.records, report_evidence.sampler)
        result.test_sources = _executed_sources(report_evidence.records)
    result.findings = report_evidence.findings
    if report is not None and child.returncode and not (result.reason or "").startswith("command exited"):
        result.reason = combined_reason(f"command exited {child.returncode}", result.reason)
    merge_temporary_reason(result, report_evidence.error)


def _with_coverage(
    result: CheckResult, start: float, temporary_reason: str | None, report_error: str | None,
    collect_coverage: Callable[[], CoverageEvidence | CheckResult],
) -> CheckResult:
    if result.outcome != "pass" or temporary_reason is not None or report_error is not None:
        return result
    coverage = collect_coverage()
    if not isinstance(coverage, CoverageEvidence):
        return coverage
    result.evidence_path = coverage.path
    result.adapter_data = coverage
    result.duration_seconds = time.monotonic() - start
    return result


def translate[Native, Evidence](driver: Callable[[Native], Evidence], evidence: Native) -> Evidence:
    """Translate native suite evidence through its registered driver."""
    return driver(evidence)


def _verdict_before_summary(
    context: _SuiteContext,
    start: float,
    child: RunResult,
    *,
    translator: Callable[[Path | None], UnittestEvidence],
    report_files: PythonReportFiles,
) -> CheckResult | UnittestEvidence:
    """Decide a Python suite verdict that needs no summary, or return the translated case evidence."""
    temporary_reason = report_files.temporary_reason
    spec = context.check.spec
    assert isinstance(spec, TimedSpec)
    source = TimedCheck(check=context.check, spec=spec, start=start, prefix=context.prefix)
    failure = _python_execution_failure(
        child,
        child.diagnostics(),
        status=_PythonExecutionStatus(check=context.check, spec=spec, prefix=context.prefix, start=start),
    )
    if failure is not None:
        return finish_test_result(failure, temporary_reason, context.prefix, child.combined_text)
    try:
        records, error = translate(translator, report_files.report)
    except MeasurementUnavailableError as unavailable:
        result = tests_result(
            str(unavailable), evidence=TestEvidence(outcome="unsupported", report=False), source=source,
        )
        return finish_test_result(result, temporary_reason, context.prefix, child.combined_text)
    if _selection_collected_no_test(child, records, report_files):
        return no_selected_test(source)
    return records, error


def finish_python(
    context: _SuiteContext,
    start: float,
    child: RunResult,
    *,
    report_tools: PythonReportTools,
    report_files: PythonReportFiles,
) -> CheckResult:
    """Complete Python suite reporting from child execution, case records and coverage evidence."""
    report = report_files.report
    temporary_reason = report_files.temporary_reason
    combined = child.combined_text
    verdict = _verdict_before_summary(
        context, start, child, translator=report_tools.translator, report_files=report_files,
    )
    if isinstance(verdict, CheckResult):
        return verdict
    records, error = verdict
    failure_findings = _findings(_failures(records or []), report_files.driver)
    error = _unittest_report_error(report, child, failure_findings, error, driver=report_files.driver)
    result = _python_summary_result(context, child, start, report_tools.read_summary())
    result = _with_coverage(result, start, temporary_reason, error, report_tools.collect_coverage)
    _attach_unittest_report(
        result,
        child,
        report,
        report_evidence=_UnittestEvidence(
            records=records, findings=failure_findings,
            error=error, sampler=report_tools.sampler
        ),
    )
    _apply_assertion_evidence(context, "python", records, report_files.driver, result)
    if result.outcome != "pass" or temporary_reason is not None:
        return finish_test_result(result, temporary_reason, context.prefix, combined)
    return result


def _python_execution_failure(
    run_result: RunResult,
    diagnostics: Diagnostics,
    *,
    status: _PythonExecutionStatus,
) -> CheckResult | None:
    check = status.check
    spec = status.spec
    prefix = status.prefix
    start = status.start
    outcome = execution_outcome(run_result.execution)
    if outcome.error:
        reason = run_result.error or "cannot run command"
        return tests_result(
            reason,
            evidence=TestEvidence(
                outcome=EXECUTION_ERROR, execution=outcome.name, diagnostics=diagnostics, report=False
            ),
            source=TimedCheck(check=check, spec=spec, start=start, prefix=prefix),
        )
    if outcome.budget:
        return tests_result(
            f"command exceeded its {spec.budget_seconds} second budget",
            evidence=TestEvidence(execution=outcome.name, diagnostics=diagnostics, report=False),
            source=TimedCheck(check=check, spec=spec, start=start, prefix=prefix),
        )
    if outcome.signal:
        assert run_result.returncode is not None
        return tests_result(
            f"command terminated by signal {-run_result.returncode}",
            evidence=TestEvidence(execution=outcome.name, diagnostics=diagnostics, report=False),
            source=TimedCheck(check=check, spec=spec, start=start, prefix=prefix),
        )
    return None
