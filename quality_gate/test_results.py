"""Judge suites and report their results from runner measurements."""
from __future__ import annotations

import json
import sys
import time
from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field, replace
from enum import StrEnum
from pathlib import Path
from typing import Literal, NamedTuple, Protocol, TypedDict, runtime_checkable

from .adapter_core import AdapterContext, LanguageRegistry, SelectedRun, declared_reader
from .files import MeasurementUnavailableError
from .gate_result import (
    CheckOutcome, CheckResult, CheckRun, CoverageEvidence as CoverageEvidence, EdebugDefinition,
    ResultField, TestResultRow, measurement_payload,
)
from .json_input import (
    JsonValue, array, field as json_field, load_json, mapping,
)
from .policy import AdapterSpec, RULE_FIELD, RawTable, SuiteSpec
from .thresholds import FindingResult, Location
from .resources import Boundary, Sampler, memory_text
from .run_state import Failure, FailureKind, read_result
from .runner import ExecutionOutcome, RunLimits, RunResult, Scratch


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
    leftovers: tuple[Scratch.RunLeftover, ...] = ()

    def _inspect_replay(self, temporary: Path) -> SuiteEvidence:
        """Inspect only completed replays with at least one pass and no failure."""
        statuses = set(self.outcomes.values())
        if self.collection_errors or statuses - {Outcome.SKIPPED} != {Outcome.PASSED}:
            return self
        return replace(self, leftovers=Scratch.leftovers(temporary, "replay"))

    @classmethod
    def missing_input(cls) -> SuiteEvidence:
        """Record a historical tree without the suite inputs needed to collect tests."""
        return cls({}, {}, {}, {}, input_missing=True)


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
            if owners is None:
                failure_owners = None
            else:
                label = "invalid suite failure"
                failure_owners = tuple(json_field(owner, str, label) for owner in array(owners, label))
            return Failure(FailureKind.MISSING_DEFINITION, name, failure_owners)
        case ["assertion" | "other" as kind, None, None]:
            return Failure(FailureKind(kind))
    raise ValueError("invalid suite failure")


def _suite_failures(document: dict[str, JsonValue], field: str) -> dict[str, tuple[Failure, ...]]:
    failures = document[field]
    if not isinstance(failures, dict):
        raise ValueError(f"{field}: expected an object keyed by test ID or source")
    parsed: dict[str, tuple[Failure, ...]] = {}
    for name, rows in failures.items():
        if not isinstance(rows, list) or not rows:
            raise ValueError(f"{field}: expected failures for {name}")
        parsed[name] = tuple(_suite_failure(row) for row in rows)
    return parsed


def read_suite_evidence(
    report: Path, child: RunResult, *, temporary: Path,
) -> SuiteEvidence:
    """Validate a persisted suite receipt against the subprocess evidence."""
    if (child.execution, child.returncode) != (ExecutionOutcome.COMPLETED, 0):
        raise MeasurementUnavailableError(f"suite could not start or complete: {_suite_probe_error(child)}")
    try:
        document = read_result(report, load_json)
        if not isinstance(document, dict):
            raise ValueError("expected a suite evidence object")
        outcomes = _suite_text_fields(document["outcomes"], "outcomes")
        evidence = SuiteEvidence(
            _suite_text_fields(document[ResultField.TESTS], ResultField.TESTS),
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
    return evidence._inspect_replay(temporary)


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
    memory_exhausted: bool = field(default=False, kw_only=True)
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
            measurement={ResultField.TESTS: self.executed}, tests_ran=self.ran, tests_skipped=self.skipped,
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
    record: TestRecord, location: str, measurement: _TestFindingMeasurement, rule: str,
) -> FindingResult:
    source = record.source
    line = None if source is None else source[1]
    locations = None if source is None or line is None else (Location(source[0], line, line),)
    return FindingResult(
        subject=record.name, value=1, threshold=0,
        blocking=True, location=location, locations=locations,
        measurement=dict(mapping(measurement, "test finding measurement")),
        rule=rule,
    )


def _findings(
    failures: Sequence[TestRecord], location: str,
) -> list[FindingResult]:
    first_failures: dict[str, TestRecord] = {}
    for record in failures:
        first_failures.setdefault(record.name, record)
    return [
        _test_finding(record, location, {
            "failure": record.failure_text, "outcome": record.native_outcome,
        }, "tests/leak" if record.native_outcome == "leak" else "tests/failure")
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
            "failure": "test executed no assertion", "outcome": record.native_outcome,
            "assertions": 0,
        }, "tests/unasserted")
        for _, record in sorted(first.items())
    ]


def _assertions_unmeasured(records: Sequence[TestRecord] | None, result: CheckResult) -> bool:
    """Identify unavailable assertion evidence for completed, otherwise passing cases."""
    if records is None:
        return result.outcome == "pass"
    return any(record.outcome is Outcome.PASSED and record.assertions is None for record in records)


def _apply_assertion_evidence(
    language: str, records: Sequence[TestRecord] | None, location: str, result: CheckResult,
) -> None:
    """Attach assertion-free findings, name an assertion reader gap, and decide a passing result."""
    findings = _assertion_findings(records, location)
    result.findings = [*result.findings, *findings]
    if _assertions_unmeasured(records, result):
        result.add_reader_gap(language, "test assertions")
    if result.outcome == "pass" and findings:
        result.outcome = "fail"
        result.reason = "test executed no assertion: " + ", ".join(
            finding.subject for finding in findings
        )


def _apply_leak_evidence(language: str, result: CheckResult, *, measured: bool) -> None:
    if not measured and result.outcome == "pass":
        result.add_reader_gap(language, "test leaks")


type _ResourceField = Literal["duration_seconds", "peak_rss_mib"]


def _native_row(record: TestRecord, sampler: Sampler | None) -> TestResultRow:
    worker_pid, started_at, ended_at = record.boundary or (record.worker_pid, None, None)
    if sampler is not None:
        record = replace(record, **sampler.test_memory(worker_pid, started_at, ended_at))
    row: TestResultRow = {
        "position": record.position, "id": record.name,
        "outcome": record.native_outcome, "duration_seconds": record.duration,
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


class _CostliestTests(TypedDict):
    slowest_tests: list[TestResultRow]
    highest_memory_tests: list[TestResultRow]


def _resource_line(label: str, rows: list[TestResultRow], field: _ResourceField, unit: str) -> str:
    values = ", ".join(f"{json.dumps(row['id'])} ({row[field]:.3f}{unit})" for row in rows[:3])
    return f"{label}: {values or 'not measured'}"


def _suite_summary_text(result: CheckResult) -> str:
    count = (result.measurement or {}).get(ResultField.TESTS)
    tests = "test count unavailable" if count is None else f"{count} tests"
    tool = result.tool or {}
    version = f", Emacs {tool['version']}" if tool.get(ResultField.NAME) == "Emacs" else ""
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


def _finding_lines(result: CheckResult) -> list[str]:
    return [f"{row[RULE_FIELD]}: {row[ResultField.SUBJECT]}" for row in result.finding_documents()]


def _print_resources(prefix: str, result: CheckResult, memory: str, costliest: _CostliestTests) -> None:
    stream = sys.stdout if result.outcome == "pass" else sys.stderr
    outcome = {"pass": "passed", "fail": "failed"}.get(result.outcome, result.outcome)
    print(
        f"{prefix}: {outcome} ({_suite_summary_text(result)}, {memory})",
        file=stream, flush=True,
    )
    slowest = _resource_line("slowest tests", costliest["slowest_tests"], "duration_seconds", "s")
    largest = _resource_line(
        "highest-memory tests", costliest["highest_memory_tests"], "peak_rss_mib", " MiB RSS",
    )
    for row in (*_finding_lines(result), slowest, largest):
        print(f"{prefix}: {row}", file=stream, flush=True)
    _print_output_tail(prefix, result)


def _sampled_workers(rows: list[TestResultRow], sampler: Sampler, *, sharded: bool) -> set[int] | None:
    """Choose the workers whose samples make up the suite's summary, or every sampled one."""
    pids = {row["worker_pid"] for row in rows if row["worker_pid"] is not None}
    if sharded:
        return pids | sampler.direct_workers
    if sampler.worker_argument is not None:
        pids.update(sampler.direct_workers)
    return pids or None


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
        runner = SuiteDriver.declared(context.language_drivers, context.check.suite_language)
        cpu_reason = runner.missing_test_cpu_reason if runner is not None else None
        if cpu_reason is None:
            cpu_reason = "suite driver provided no per-test CPU evidence"
    summary = sampler.summary(_sampled_workers(rows, sampler, sharded=sharded))
    costliest: _CostliestTests = {
        "slowest_tests": _top_tests(rows, "duration_seconds"),
        "highest_memory_tests": _top_tests(rows, "peak_rss_mib"),
    }
    result.report_fields["test_resources"] = measurement_payload(
        {**summary, **costliest, "cpu_reason": cpu_reason},
    )
    path = context.evidence_dir / "test-resources.json"
    try:
        path.write_text(json.dumps(rows, allow_nan=False) + "\n", encoding="utf-8")
    except OSError as error:
        CheckRun(context.check, context.prefix).finish(result, f"cannot write {path}: {error}")
    _print_resources(context.prefix, result, memory_text(summary), costliest)
    return result


def _zero_tests_reason(counts: _Counts) -> str | None:
    if counts.executed == 0:
        return f"no test executed: {counts.ran} ran, {counts.skipped} skipped; zero tests is not a pass"
    return None


def _selection_collected_no_test(
    child: RunResult, records: list[TestRecord] | None, report_files: PythonReportFiles,
) -> bool:
    return (
        report_files.file_selection and child.returncode == 5 and records == []
        and (report_files.temporary is None or not any(report_files.temporary.iterdir()))
    )


def _apply_leftovers(
    result: CheckResult, directory: Path | None, *, reference: str, label: str,
) -> None:
    if directory is None:
        return
    leftovers = Scratch.leftovers(directory, label)
    result.leftovers += leftovers
    findings = list(result.findings)
    for leftover in leftovers:
        result.add_failure(leftover.summary)
        for entry, _count in leftover.entries:
            findings.append(FindingResult(
                subject=entry, value=1, threshold=0, blocking=True,
                location=leftover.location(reference),
                measurement={"failure": leftover.message(reference, entry), "outcome": "leak"},
                rule="tests/leak",
            ))
    result.findings = findings


def _record_memory_failures(
    result: CheckResult, records: Sequence[TestRecord] | None, bound: str,
) -> None:
    """Enforce allocation failures independently of native test expectations."""
    for record in records or ():
        message = RunLimits.memory_failure(bound, record.name)
        if record.memory_exhausted or message in (record.failure_text or "").splitlines():
            result.add_failure(message)
            result.outcome = CheckOutcome.FAIL


def _ert_reason(counts: _Counts, outcomes: Counter[Outcome], failures: list[TestRecord]) -> str | None:
    if failures:
        details = "; ".join(
            f"{record.name}: {record.failure_text or record.native_outcome}" for record in failures
        )
        return f"unexpected test results: {details}"
    zero_reason = _zero_tests_reason(counts)
    if zero_reason is not None:
        return zero_reason
    if outcomes[Outcome.NOT_RUN]:
        return "ERT did not complete all selected tests"
    return None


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
    children: tuple[tuple[str, Path], ...] = ()
    sampler: Sampler | None = None
    selection_empty: bool = False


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
    collect_coverage: Callable[[], CoverageEvidence | CheckResult] | None
    sampler: Sampler | None = None


@dataclass(frozen=True, kw_only=True)
class PythonReportFiles:
    """Identify a shard receipt, any leftovers from its temporary tree and whether it ran a file selection."""
    report: Path | None
    temporary: Path | None = None
    driver: str = "unittest"
    file_selection: bool = False


def finish_ert(
    run: CheckRun,
    child: RunResult,
    *,
    evidence: ErtEvidence,
) -> CheckResult:
    """Convert validated ERT evidence into the suite result and attach resource observations."""
    if evidence.selection_empty:
        result = run.no_selected_test()
        result.evidence_path = evidence.evidence
        result.adapter_data = evidence.definitions
        return result
    records = evidence.records
    evidence_path = evidence.evidence
    definitions = evidence.definitions
    version = evidence.version
    sampler = evidence.sampler
    outcomes = _count_outcomes(records)
    counts = _Counts(len(records), outcomes[Outcome.SKIPPED])
    failures = _failures(records)
    reason = _ert_reason(counts, outcomes, failures)
    spec = run.check.spec
    assert isinstance(spec, _ElispSuite)
    result = run.result(
        "fail" if reason else "pass", reason=reason,
        diagnostics=child.diagnostics(), budget_seconds=run.budget_seconds, evidence_path=evidence_path,
        tool={ResultField.NAME: "Emacs", "version": version}, adapter_data=definitions,
        report_fields={"definitions": definitions, "test_results": _native_rows(records, sampler)},
        findings=[*_findings(failures, spec.suite)],
        test_sources=_executed_sources(records), test_records=True, **counts.fields(),
    )
    _apply_assertion_evidence("lisp", records, spec.suite, result)
    _apply_leak_evidence("lisp", result, measured=False)
    _record_memory_failures(result, records, child.memory_bound_text)
    if result.outcome == "pass":
        for label, directory in evidence.children:
            _apply_leftovers(result, directory, reference=f"{run.check.id}: {spec.suite}", label=label)
    if result.reason is not None:
        print(f"{run.prefix}: {result.reason} (Emacs {version})", file=sys.stderr)
    return result


type PythonSummary = tuple[int | None, int | None, str | None, CheckResult | None]
type UnittestEvidence = tuple[list[TestRecord] | None, str | None]


class _SuiteProbe(Protocol):
    """Discover or replay native tests in the requested tree."""

    def __call__(
        self, root: Path, spec: AdapterSpec, directory: Path, selection: dict[str, str] | None,
        *, historical: bool = False,
    ) -> SuiteEvidence:
        """Collect or replay test IDs, allowing missing suite inputs in historical trees."""
        ...


class Definition(NamedTuple):
    """Name a source definition, its owner, and the stub that stands in for it where it is new."""

    name: str
    owner: str
    path: str
    stub: str | None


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
    definitions: Callable[[AdapterSpec, Path, list[str]], Iterable[Definition]] | None = None
    location_coverage: str = "none"
    full_measurement_reason: str | None = None
    run_selected: Callable[[AdapterContext, tuple[str, ...]], CheckResult] | None = None
    selection_refusal: Callable[[AdapterContext, tuple[str, ...]], str | None] = (
        lambda _context, _chosen: None
    )
    empty_selection: Callable[[AdapterContext, frozenset[str]], CheckResult] | None = None

    @staticmethod
    def declared(registry: LanguageRegistry, language: str | None) -> SuiteDriver | None:
        """Look up the native suite runner declared for a configured suite language."""
        driver: SuiteDriver | None = declared_reader(registry, "suite", language)
        return driver


def run_selection(context: AdapterContext, reached: frozenset[str]) -> SelectedRun | str:
    """Run a suite on the reached test files of its language, or name why its command cannot select."""
    language = context.check.suite_language
    assert language is not None
    driver = SuiteDriver.declared(context.language_drivers, language)
    assert driver is not None
    assert driver.run_selected is not None
    chosen = [] if not reached else sorted(reached.intersection(context.test_files(language)))
    reason = driver.selection_refusal(context, tuple(chosen))
    if reason is not None:
        return reason
    if not chosen:
        result = (
            driver.empty_selection(context, reached)
            if driver.empty_selection is not None
            else CheckRun(context.check, context.prefix).no_selected_test()
        )
        return SelectedRun(result, chosen)
    return SelectedRun(driver.run_selected(context, tuple(chosen)), chosen)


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


def _python_summary_result(run: CheckRun, child: RunResult, summary: PythonSummary) -> CheckResult:
    ran, skipped, count_error, failure = summary
    if failure is not None:
        return failure
    counts = _Counts(ran, skipped) if ran is not None and skipped is not None else None
    reason, outcome = _python_summary_reason(child.returncode, count_error, counts)
    fields: _CountFields = counts.fields() if counts is not None else {}
    if reason is not None:
        return run.stopped(
            reason, outcome=outcome, report=False, diagnostics=child.diagnostics(), **fields,
        )
    return run.result(
        "pass", budget_seconds=run.budget_seconds, diagnostics=child.diagnostics(), **fields,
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
        result.test_records = True
    result.findings = report_evidence.findings
    reason = result.reason or ""
    if report is not None and child.returncode and not reason.startswith("command exited"):
        result.reason = f"command exited {child.returncode}; {reason}"
    result.add_failure(report_evidence.error)


def _with_coverage(
    result: CheckResult, run: CheckRun, report_error: str | None,
    collect_coverage: Callable[[], CoverageEvidence | CheckResult] | None,
) -> CheckResult:
    if collect_coverage is None or result.outcome != "pass" or report_error is not None:
        return result
    coverage = collect_coverage()
    if not isinstance(coverage, CoverageEvidence):
        return coverage
    result.evidence_path = coverage.path
    result.adapter_data = coverage
    result.duration_seconds = time.monotonic() - run.start
    return result


def _verdict_before_summary(
    run: CheckRun,
    child: RunResult,
    *,
    translator: Callable[[Path | None], UnittestEvidence],
    report_files: PythonReportFiles,
) -> CheckResult | UnittestEvidence:
    """Decide a Python suite verdict that needs no summary, or return the translated case evidence."""
    failure = _python_execution_failure(run, child)
    if failure is not None:
        return run.finish(failure, None, child.combined_text)
    records, error = translator(report_files.report)
    if _selection_collected_no_test(child, records, report_files):
        return run.no_selected_test()
    return records, error


def finish_python(
    run: CheckRun,
    child: RunResult,
    *,
    report_tools: PythonReportTools,
    report_files: PythonReportFiles,
) -> CheckResult:
    """Complete Python suite reporting from child execution, case records and coverage evidence."""
    report = report_files.report
    combined = child.combined_text
    verdict = _verdict_before_summary(
        run, child, translator=report_tools.translator, report_files=report_files,
    )
    if isinstance(verdict, CheckResult):
        return _with_coverage(verdict, run, None, report_tools.collect_coverage)
    records, error = verdict
    failure_findings = _findings(_failures(records or []), report_files.driver)
    error = _unittest_report_error(report, child, failure_findings, error, driver=report_files.driver)
    result = _python_summary_result(run, child, report_tools.read_summary())
    result = _with_coverage(result, run, error, report_tools.collect_coverage)
    _attach_unittest_report(
        result,
        child,
        report,
        report_evidence=_UnittestEvidence(
            records=records, findings=failure_findings,
            error=error, sampler=report_tools.sampler
        ),
    )
    _record_memory_failures(result, records, child.memory_bound_text)
    _apply_assertion_evidence("python", records, report_files.driver, result)
    _apply_leak_evidence(
        "python", result, measured=records is not None and report_files.driver == "unittest",
    )
    if result.outcome == "pass":
        _apply_leftovers(
            result, report_files.temporary, reference=f"{run.check.id}: {report_files.driver}", label="",
        )
    if result.outcome != "pass":
        return run.finish(result, None, combined)
    return result


def _python_execution_failure(run: CheckRun, child: RunResult) -> CheckResult | None:
    execution = ExecutionOutcome.from_execution(child.execution)
    outcome = "fail"
    if execution.error:
        reason, outcome = child.error or "cannot run command", ExecutionOutcome.RUN_ERROR
    elif execution.budget:
        reason = f"command exceeded its {run.budget_seconds} second budget"
    elif execution.signal:
        assert child.returncode is not None
        reason = (
            f"command terminated by signal {-child.returncode} "
            f"(process memory bound {child.memory_bound_text})"
        )
    else:
        return None
    return run.stopped(
        reason, outcome=outcome, execution=execution.name, diagnostics=child.diagnostics(), report=False,
    )
