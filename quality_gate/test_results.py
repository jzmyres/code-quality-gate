"""Judge suites and report their results from runner measurements."""
from __future__ import annotations

import json
import sys
import time
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from enum import StrEnum
from pathlib import Path
from typing import Literal, NamedTuple, Protocol, TypedDict

from .adapter_core import AdapterContext, LanguageRegistry, SelectedRun, declared_reader
from .files import MeasurementUnavailableError
from .gate_result import (
    CheckOutcome, CheckResult, CheckRun, CoverageEvidence as CoverageEvidence, EdebugDefinition,
    ResultField, TestResultRow, measurement_payload,
)
from .json_input import (
    JsonValue, array, field as json_field, load_json, mapping,
)
from .policy import AdapterSpec, GateError, RULE_FIELD, RawTable, SuiteSpec
from .thresholds import FindingResult, Location
from .resources import Boundary, Sampler, memory_text
from .run_state import Failure, FailureKind, read_result
from .runner import (
    CheckDeadline, Diagnostics, ExecutionOutcome, RunLimits, RunResult, Scratch,
    bind_environment, explicit_environment,
)
from .runner import run as run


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
        return result.outcome == CheckOutcome.PASS
    return any(record.outcome is Outcome.PASSED and record.assertions is None for record in records)


def _apply_assertion_evidence(
    language: str, records: Sequence[TestRecord] | None, location: str, result: CheckResult,
) -> None:
    """Attach assertion-free findings, name an assertion reader gap, and decide a passing result."""
    findings = _assertion_findings(records, location)
    result.findings = [*result.findings, *findings]
    if _assertions_unmeasured(records, result):
        result.add_reader_gap(language, "test assertions")
    if result.outcome == CheckOutcome.PASS and findings:
        result.outcome = CheckOutcome.FAIL
        result.reason = "test executed no assertion: " + ", ".join(
            finding.subject for finding in findings
        )


def _apply_leak_evidence(language: str, result: CheckResult, *, measured: bool) -> None:
    if not measured and result.outcome == CheckOutcome.PASS:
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
    if result.outcome == CheckOutcome.PASS or _names_failing_test(result):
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
    stream = sys.stdout if result.outcome == CheckOutcome.PASS else sys.stderr
    labels: dict[str, str] = {CheckOutcome.PASS: "passed", CheckOutcome.FAIL: "failed"}
    outcome = labels.get(result.outcome, result.outcome)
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


def _report_resources(
    context: AdapterContext, result: CheckResult, sampler: Sampler, *, sharded: bool = False,
) -> CheckResult:
    """Attach the sampler's run summary and highest-cost tests to the result."""
    rows = reported_test_rows(result)
    cpu_reason = None
    if not any(row.get("cpu_seconds") is not None for row in rows):
        runner = SuiteDriver.declared(context.language_drivers, context.check.suite_language)
        reason = runner.missing_test_cpu_reason if runner is not None else None
        cpu_reason = reason or "suite driver provided no per-test CPU evidence"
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


@dataclass(frozen=True, kw_only=True)
class SuiteRequest:
    """Describe one request to a language suite command."""
    temporary: Path
    files: tuple[str, ...] | None = None
    only: str | None = None
    no_test: bool = False
    reached: frozenset[str] = frozenset()


class SuiteExecutionError(GateError):
    """Report a suite execution or evidence failure without choosing the check verdict."""

    def __init__(
        self, reason: str, *, execution: str = ExecutionOutcome.COMPLETED,
        diagnostics: Diagnostics | None = None,
    ) -> None:
        super().__init__(reason)
        self.reason = reason
        self.execution = execution
        self.diagnostics = diagnostics or Diagnostics()


class SuiteUnavailableError(GateError):
    """Name why a suite language cannot supply its measurement."""

    def __init__(
        self, reason: str, *, execution: str = ExecutionOutcome.COMPLETED,
        diagnostics: Diagnostics | None = None,
    ) -> None:
        GateError.__init__(self, reason)
        self.reason = reason
        self.execution = execution
        self.diagnostics = diagnostics


class SuiteConfigurationError(GateError):
    """Name a misconfigured suite command or evidence setup."""

    def __init__(self, reason: str, *, diagnostics: Diagnostics | None = None) -> None:
        super().__init__(reason)
        self.diagnostics = diagnostics


@dataclass(frozen=True, kw_only=True)
class SuiteRead:
    """Carry the records and measurement facts a language reader found in one run."""
    records: list[TestRecord] | None
    location: str
    summary: tuple[int | None, int | None] | None = None
    count_error: str | None = None
    summary_failure: SuiteExecutionError | None = None
    report_error: str | None = None
    report: Path | None = None
    require_failure_exit: bool = False
    coverage: Callable[[], CoverageEvidence] | None = None
    evidence_path: Path | None = None
    adapter_data: CoverageEvidence | Sequence[EdebugDefinition] | None = None
    tool: dict[str, str] | None = None
    definitions: Sequence[EdebugDefinition] | None = None
    leaks_measured: bool = False
    selection_empty: bool = False
    leftovers: tuple[tuple[str, Path], ...] = ()


@dataclass(frozen=True, kw_only=True)
class SuiteLaunch:
    """Bind one language command to the reader of its report."""
    command: tuple[str, ...] | None
    read: Callable[[RunResult, float], SuiteRead | SuiteExecutionError] | SuiteRead
    stdin: bytes | None = None
    environment: Mapping[str, str] = field(default_factory=dict)
    worker_argument: bytes | None = None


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
    """Supply policy parsing, command preparation and discovery for one native suite runner."""
    keys: tuple[str, ...]
    parse: Callable[[RawTable, Path | None, Path, str], SuiteSpec]
    command: Callable[[AdapterContext, SuiteRequest], SuiteLaunch]
    run: Callable[[AdapterContext], CheckResult]
    run_alone: Callable[[AdapterContext, str], CheckResult] | None
    instrumented_languages: frozenset[str]
    missing_test_cpu_reason: str
    probe: _SuiteProbe
    definitions: Callable[[AdapterSpec, Path, list[str]], Iterable[Definition]] | None = None
    location_coverage: str = "none"
    full_measurement_reason: str | None = None
    selection_refusal: Callable[[AdapterContext, tuple[str, ...]], str | None] = (
        lambda _context, _chosen: None
    )
    sharded_sampling: bool = False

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
    chosen = [] if not reached else sorted(reached.intersection(context.test_files(language)))
    reason = driver.selection_refusal(context, tuple(chosen))
    if reason is not None:
        return reason
    if not chosen:
        request = SuiteRequest(
            temporary=context.evidence_dir, no_test=True, reached=reached,
        )
        return SelectedRun(_run_suite(context, request, always_report=False), chosen)
    request = SuiteRequest(temporary=context.evidence_dir, files=tuple(chosen))
    return SelectedRun(_run_suite(context, request, always_report=True), chosen)


def _execution_outcome(execution: str) -> str:
    if ExecutionOutcome.from_execution(execution).error:
        return ExecutionOutcome.RUN_ERROR
    return CheckOutcome.FAIL


def _failure_result(run: CheckRun, failure: SuiteExecutionError) -> CheckResult:
    result = run.stopped(
        failure.reason, outcome=_execution_outcome(failure.execution),
        execution=failure.execution, diagnostics=failure.diagnostics, report=False,
    )
    return run.finish(result, None, None)


def _unavailable_result(run: CheckRun, error: SuiteUnavailableError) -> CheckResult:
    outcome = CheckOutcome.FAIL if ExecutionOutcome.from_execution(error.execution).budget else "unsupported"
    result = run.stopped(
        str(error), outcome=outcome, execution=error.execution,
        diagnostics=error.diagnostics or Diagnostics(error=str(error)), report=False,
    )
    return run.finish(result, None, None)


def _configuration_result(run: CheckRun, error: SuiteConfigurationError) -> CheckResult:
    result = run.stopped(
        str(error), configuration_error=True, outcome=ExecutionOutcome.RUN_ERROR,
        execution=ExecutionOutcome.RUN_ERROR,
        diagnostics=error.diagnostics or Diagnostics(error=str(error)), report=False,
    )
    return run.finish(result, None, None)


def _execution_failure(run: CheckRun, child: RunResult) -> CheckResult | None:
    execution = ExecutionOutcome.from_execution(child.execution)
    outcome: str = CheckOutcome.FAIL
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
    result = run.stopped(
        reason, outcome=outcome, execution=execution.name,
        diagnostics=child.diagnostics(), report=False,
    )
    return run.finish(result, None, child.combined_text)


def _counts_from(
    records: list[TestRecord] | None, summary: tuple[int | None, int | None] | None,
) -> _Counts | None:
    if records is not None:
        outcomes = _count_outcomes(records)
        return _Counts(len(records), outcomes[Outcome.SKIPPED])
    if summary is not None:
        ran, skipped = summary
        if ran is not None and skipped is not None:
            return _Counts(ran, skipped)
    return None


def _with_exit(reason: str, returncode: int | None) -> str:
    if not returncode:
        return reason
    return f"command exited {returncode} and {reason}"


def _exit_reason(returncode: int | None, counts: _Counts | None) -> str | None:
    zero = _zero_tests_reason(counts) if counts is not None else None
    if returncode == 0:
        return zero
    exit_reason = f"command exited {returncode}"
    return f"{exit_reason} and {zero}" if zero else exit_reason


def _unfinished(records: list[TestRecord] | None) -> bool:
    return records is not None and any(record.outcome is Outcome.NOT_RUN for record in records)


def _failure_verdict(
    child: RunResult, failures: Sequence[TestRecord], error: str | None,
) -> tuple[str, str]:
    if child.returncode:
        return _exit_reason(child.returncode, None) or "", CheckOutcome.FAIL
    if error is not None:
        return error, CheckOutcome.FAIL
    details = "; ".join(
        f"{record.name}: {record.failure_text or record.native_outcome}" for record in failures
    )
    return f"unexpected test results: {details}", CheckOutcome.FAIL


def _exit_verdict(
    child: RunResult, count_error: str | None, counts: _Counts | None,
) -> tuple[str | None, str]:
    if count_error is not None:
        return _exit_reason(child.returncode, counts), CheckOutcome.FAIL
    if child.returncode:
        return _exit_reason(child.returncode, None), CheckOutcome.FAIL
    return None, CheckOutcome.PASS


def _nonfailure_verdict(
    child: RunResult, read: SuiteRead, counts: _Counts | None,
) -> tuple[str | None, str]:
    if counts is not None and counts.executed == 0:
        return _with_exit(_zero_tests_reason(counts) or "", child.returncode), CheckOutcome.FAIL
    if _unfinished(read.records):
        return _with_exit("did not complete all selected tests", child.returncode), CheckOutcome.FAIL
    return _exit_verdict(child, read.count_error, counts)


def _suite_verdict(
    child: RunResult, read: SuiteRead, counts: _Counts | None,
    failures: Sequence[TestRecord], error: str | None,
) -> tuple[str | None, str]:
    if read.count_error is not None:
        if child.returncode == 0 or "ambiguous test summary" in read.count_error:
            return read.count_error, "unsupported"
    if failures:
        return _failure_verdict(child, failures, error)
    return _nonfailure_verdict(child, read, counts)


def _report_error(
    child: RunResult, read: SuiteRead, failures: Sequence[TestRecord],
    findings: Sequence[FindingResult],
) -> str | None:
    if read.require_failure_exit and child.returncode == 0 and failures and read.report is not None:
        subjects = ", ".join(finding.subject for finding in findings)
        return (
            f"{read.report}: command exited 0 with failing {read.location} evidence: {subjects}"
        )
    return read.report_error


def _apply_coverage_error(
    result: CheckResult, error: SuiteUnavailableError | SuiteConfigurationError | SuiteExecutionError,
) -> None:
    if isinstance(error, SuiteConfigurationError):
        result.outcome = CheckOutcome.ERROR
        result.execution = ExecutionOutcome.RUN_ERROR
        result.configuration_error = True
    elif isinstance(error, SuiteUnavailableError):
        result.outcome = (
            CheckOutcome.FAIL
            if ExecutionOutcome.from_execution(error.execution).budget
            else "unsupported"
        )
        result.execution = error.execution
    else:
        result.outcome = _execution_outcome(error.execution)
        result.execution = error.execution
    result.reason = str(error)
    result.diagnostics = error.diagnostics or Diagnostics(error=str(error))
    result.adapter_data = None
    result.evidence_path = None


def _base_suite_result(
    run: CheckRun, child: RunResult, read: SuiteRead, sampler: Sampler | None,
) -> tuple[CheckResult, list[TestRecord], str | None]:
    records = read.records
    counts = _counts_from(records, read.summary)
    failures = _failures(records or [])
    findings = _findings(failures, read.location)
    error = _report_error(child, read, failures, findings)
    if read.summary_failure is not None:
        failure = read.summary_failure
        result = run.stopped(
            failure.reason, outcome=_execution_outcome(failure.execution),
            execution=failure.execution, diagnostics=failure.diagnostics, report=False,
        )
        result.findings = findings
    else:
        reason, outcome = _suite_verdict(child, read, counts, failures, error)
        fields = counts.fields() if counts is not None else {}
        result = run.result(
            outcome, reason=reason, budget_seconds=run.budget_seconds,
            diagnostics=child.diagnostics(), findings=findings, **fields,
        )
    result.evidence_path = read.evidence_path
    result.adapter_data = read.adapter_data
    result.tool = read.tool
    if read.definitions is not None:
        result.report_fields["definitions"] = list(read.definitions)
    if records is not None:
        result.report_fields["test_results"] = _native_rows(records, sampler)
        result.test_sources = _executed_sources(records)
        result.test_records = True
    return result, failures, error


def _prefix_exit_reason(
    result: CheckResult, child: RunResult, read: SuiteRead, failures: Sequence[TestRecord],
) -> None:
    if failures or read.report is None or not child.returncode or result.reason is None:
        return
    if result.reason.startswith("command exited"):
        return
    result.reason = f"command exited {child.returncode}; {result.reason}"


def _apply_suite_error(
    result: CheckResult, child: RunResult, read: SuiteRead,
    failures: Sequence[TestRecord], error: str | None,
) -> None:
    if error is not None and result.reason != error:
        result.add_failure(error)
        if result.reason is None:
            result.reason = error
        if result.outcome not in (CheckOutcome.ERROR, CheckOutcome.FAIL):
            result.outcome = CheckOutcome.FAIL
    _prefix_exit_reason(result, child, read, failures)


def _with_suite_coverage(
    run: CheckRun, result: CheckResult, read: SuiteRead, error: str | None,
) -> None:
    if result.outcome != CheckOutcome.PASS or error is not None or read.coverage is None:
        return
    reader = read.coverage
    try:
        coverage = reader()
    except (SuiteUnavailableError, SuiteConfigurationError, SuiteExecutionError) as failure:
        _apply_coverage_error(result, failure)
        return
    assert coverage is not None
    result.evidence_path = coverage.path
    result.adapter_data = coverage
    result.duration_seconds = time.monotonic() - run.start


def _finish_suite(
    run: CheckRun, child: RunResult, read: SuiteRead | SuiteExecutionError,
    *, sampler: Sampler | None = None,
) -> CheckResult:
    """Judge one suite's translated facts with the common verdict and evidence order."""
    if isinstance(read, SuiteExecutionError):
        return _failure_result(run, read)
    if read.selection_empty:
        result = run.no_selected_test()
        result.evidence_path = read.evidence_path
        result.adapter_data = read.adapter_data if read.adapter_data is not None else read.definitions
        return result
    result, failures, error = _base_suite_result(run, child, read, sampler)
    _apply_suite_error(result, child, read, failures, error)
    _with_suite_coverage(run, result, read, error)
    _record_memory_failures(result, read.records, child.memory_bound_text)
    language = run.check.suite_language
    assert language is not None
    _apply_assertion_evidence(language, read.records, read.location, result)
    _apply_leak_evidence(language, result, measured=read.leaks_measured)
    if result.outcome != CheckOutcome.PASS:
        return run.finish(result, None, child.combined_text)
    _apply_suite_leftovers(run, read, result)
    if result.outcome != CheckOutcome.PASS:
        return run.finish(result, None, child.combined_text)
    return result


def _apply_suite_leftovers(run: CheckRun, read: SuiteRead, result: CheckResult) -> None:
    for label, directory in read.leftovers:
        _apply_leftovers(
            result, directory, reference=f"{run.check.id}: {read.location}", label=label,
        )


def _read_launch(launch: SuiteLaunch, child: RunResult, deadline: float) -> SuiteRead | SuiteExecutionError:
    read = launch.read
    return read if isinstance(read, SuiteRead) else read(child, deadline)


def _execute_suite(
    context: AdapterContext, driver: SuiteDriver, sampler: Sampler, request: SuiteRequest,
) -> tuple[CheckResult, bool]:
    check_run = CheckRun(context.check, context.prefix)
    deadline = check_run.start + check_run.budget_seconds
    with Scratch.suite_directory() as temporary:
        request = replace(request, temporary=temporary)
        try:
            launch = driver.command(context, request)
        except SuiteConfigurationError as error:
            return _configuration_result(check_run, error), False
        except SuiteUnavailableError as error:
            return _unavailable_result(check_run, error), False
        except SuiteExecutionError as error:
            return _failure_result(check_run, error), False
        if launch.command is None:
            child = RunResult(argv=(), execution=ExecutionOutcome.COMPLETED, returncode=0)
            read = _read_launch(launch, child, deadline)
            return _finish_suite(check_run, child, read, sampler=sampler), False
        environment = explicit_environment() | dict(launch.environment) | {
            "TMPDIR": str(temporary),
        }
        sampler.worker_argument = launch.worker_argument
        CheckDeadline.mark("suite command")
        with sampler:
            child = run(
                bind_environment(launch.command, environment),
                cwd=context.root,
                env=environment,
                stdin=launch.stdin,
                limits=RunLimits(budget_seconds=max(0.0, deadline - time.monotonic())),
            )
        failure = _execution_failure(check_run, child)
        if failure is not None:
            return failure, True
        read = _read_launch(launch, child, deadline)
        return _finish_suite(check_run, child, read, sampler=sampler), True


def _run_suite(
    context: AdapterContext, request: SuiteRequest, *, always_report: bool,
) -> CheckResult:
    language = context.check.suite_language
    driver = SuiteDriver.declared(context.language_drivers, language) if language is not None else None
    if driver is None:
        raise GateError(f"check {context.check.id}: no suite driver for {language}")
    sampler = Sampler()
    result, launched = _execute_suite(context, driver, sampler, request)
    if launched or always_report:
        result = _report_resources(context, result, sampler, sharded=driver.sharded_sampling)
    return result


def run_tests(context: AdapterContext) -> CheckResult:
    """Run the configured suite of the check's language and return its judged evidence."""
    return _run_suite(
        context, SuiteRequest(temporary=context.evidence_dir), always_report=True,
    )


def run_alone(context: AdapterContext, name: str) -> CheckResult:
    """Measure one named test alone with the configured suite of the check's language."""
    return _run_suite(
        context, SuiteRequest(temporary=context.evidence_dir, only=name), always_report=True,
    )
