"""Judge suites and report their results from runner measurements."""
from __future__ import annotations

import json
import time
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from enum import StrEnum
from functools import partial
from pathlib import Path
from typing import Literal, NamedTuple, Protocol, TypedDict

from .adapter_core import AdapterContext, LanguageRegistry, SelectedRun, declared_reader
from .files import MeasurementUnavailableError
from .gate_result import (
    CheckOutcome, CheckResult, CheckRun, ResultField, TestResultRow, measurement_payload,
)
from .suite_evidence import CoverageEvidence as CoverageEvidence, EdebugDefinition, SuiteCoverage
from .suite_journal import read as read_journal
from .json_input import (
    JsonValue, array, field as json_field, load_json, mapping,
)
from .policy import AdapterSpec, GateError, RawTable, SuiteSpec
from .thresholds import FindingResult, Location
from .resources import Boundary, Sampler, memory_text
from .run_state import Failure, FailureKind, read_result
from .runner import (
    CheckDeadline, Diagnostics, ExecutionOutcome, RunLimits, RunResult, Scratch, Workers,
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

    @classmethod
    def failed(cls, outcome: Outcome | None) -> bool:
        """Include errors in the failures of a completed replay or suite."""
        return outcome in (cls.FAILED, cls.ERRORED)

    @classmethod
    def unexecuted(cls, outcome: str) -> bool:
        """Identify records with neither an executed source nor a measurable cost."""
        return outcome in (cls.SKIPPED, cls.NOT_RUN)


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


def run_probe(command: list[str], root: Path, report: Path, budget_seconds: int) -> SuiteEvidence:
    """Run discovery or replay and inspect its evidence before removing the temporary directory."""
    with Scratch.suite_directory() as temporary:
        environment = explicit_environment() | {"TMPDIR": str(temporary)}
        with Scratch.changing_state():
            child = run(
                bind_environment(command, environment),
                cwd=root, env=environment, limits=RunLimits(budget_seconds=budget_seconds),
            )
        if (child.execution, child.returncode) != (ExecutionOutcome.COMPLETED, 0):
            raise MeasurementUnavailableError(
                f"suite could not start or complete: {_suite_probe_error(child)}"
            )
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


@dataclass(frozen=True)
class _Counts:
    ran: int
    skipped: int
    unfinished: int = 0

    @property
    def executed(self) -> int:
        return self.ran - self.skipped

    def describe(self, result: CheckResult, tool: dict[str, str] | None) -> None:
        """Report actual case outcomes independently of the configured command's count pattern."""
        version = f", {tool[ResultField.NAME]} {tool['version']}" if tool else ""
        result.summary = f"{self.executed} tests{version}"
        if self.skipped:
            result.record_gap("skipped tests", self.skipped)
        if self.unfinished:
            result.record_gap("tests not run", self.unfinished)


def count_outcomes(records: Sequence[TestRecord]) -> Counter[Outcome]:
    """Count occurrences, including repeated IDs and cases that did not run."""
    return Counter(record.outcome for record in records)


def _executed_sources(records: Sequence[TestRecord]) -> frozenset[str] | None:
    """Name the files defining an executed test, or None when an executed record carries no source."""
    sources = [record.source for record in records if not Outcome.unexecuted(record.outcome)]
    if None in sources:
        return None
    return frozenset(source[0] for source in sources if source is not None)


def _failures(records: Sequence[TestRecord]) -> list[TestRecord]:
    return [record for record in records if Outcome.failed(record.outcome)]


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
        assert runner is not None
        cpu_reason = runner.missing_test_cpu_reason
    summary = sampler.summary(_sampled_workers(rows, sampler, sharded=sharded))
    costliest: _CostliestTests = {
        "slowest_tests": _top_tests(rows, "duration_seconds"),
        "highest_memory_tests": _top_tests(rows, "peak_rss_mib"),
    }
    result.report_fields["test_resources"] = measurement_payload(
        {**summary, **costliest, "cpu_reason": cpu_reason},
    )
    if result.summary is None:
        result.summary = "test count unavailable"
    result.memory = memory_text(summary)
    result.resource_lines = (
        _resource_line("slowest tests", costliest["slowest_tests"], "duration_seconds", "s"),
        _resource_line("highest-memory tests", costliest["highest_memory_tests"], "peak_rss_mib", " MiB RSS"),
    )
    path = context.evidence_dir / "test-resources.json"
    try:
        path.write_text(json.dumps(rows, allow_nan=False) + "\n", encoding="utf-8")
    except OSError as error:
        CheckRun(context.check, context.prefix).finish(result, f"cannot write {path}: {error}")
    return result


def _zero_tests_reason(counts: _Counts) -> str | None:
    if counts.executed == 0:
        return f"no test executed: {counts.ran} ran, {counts.skipped} skipped; zero tests is not a pass"
    return None


def _apply_leftovers(
    result: CheckResult, directory: Path, *, reference: str, label: str,
) -> None:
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
class CaseSelection:
    """Choose one named case, the cases of some files, or every case outside the excluded files."""
    files: tuple[str, ...] | None = None
    only: str | None = None
    reached: frozenset[str] = frozenset()
    excluded: tuple[str, ...] = ()

    @property
    def by_file(self) -> bool:
        """Report whether the selection may leave the suite no case to run."""
        return self.files is not None or bool(self.excluded)


@dataclass(frozen=True, kw_only=True)
class SuiteRequest:
    """Describe one request to a language suite command."""
    temporary: Path
    cases: CaseSelection

    def worker_limit(self) -> int:
        """Reserve one worker for an isolated test and the configured pool for a suite."""
        try:
            return Workers.default() if self.cases.only is None else 1
        except OSError as error:
            raise SuiteConfigurationError(str(error)) from error


@dataclass
class SuiteExecutionError(GateError):
    """Report a suite execution or evidence failure without choosing the check verdict."""

    reason: str
    execution: str = ExecutionOutcome.COMPLETED
    diagnostics: Diagnostics | None = None
    names_test: bool = False

    @property
    def failed_before_test(self) -> bool:
        """Distinguish an early command failure from a rejected report or a named case."""
        if self.names_test or self.diagnostics is None:
            return False
        return (self.execution, self.diagnostics.exit_code) != (ExecutionOutcome.COMPLETED, 0)

    @classmethod
    def invalid_report(cls, child: RunResult, detail: str) -> SuiteExecutionError:
        """Retain a failing command's exit status alongside its evidence problem."""
        reason = f"command exited {child.returncode}; {detail}" if child.returncode else detail
        return cls(reason, diagnostics=child.diagnostics())

    @classmethod
    def require_completed(cls, child: RunResult, budget_seconds: int) -> None:
        """Reject an interrupted process, retaining the signal or launch diagnostics."""
        execution = ExecutionOutcome.from_execution(child.execution)
        if execution.completed:
            return
        if execution.budget:
            reason = f"command exceeded its {budget_seconds} second budget"
        elif execution.signal:
            assert child.returncode is not None
            reason = (
                f"command terminated by signal {-child.returncode} "
                f"(process memory bound {child.memory_bound_text})"
            )
        else:
            reason = child.error or f"cannot run command: execution {child.execution}"
        raise cls(reason, execution=child.execution, diagnostics=child.diagnostics())


class SuiteUnavailableError(SuiteExecutionError):
    """Identify missing measurement capabilities of a runner that could be invoked."""


class SuiteConfigurationError(SuiteExecutionError):
    """Name a misconfigured suite command or evidence setup."""


@dataclass(frozen=True)
class SuiteSummary:
    """Keep aggregate measurements separate from the native test records."""
    ran: int | None
    skipped: int | None
    error: str | None = None
    ambiguous: bool = False
    failure: SuiteExecutionError | None = None

    def counts(self, child: RunResult) -> _Counts | None:
        """Require a reliable summary unless the failed command supplied none."""
        if self.failure is not None:
            raise self.failure
        if self.error is None:
            assert self.ran is not None
            assert self.skipped is not None
            return _Counts(self.ran, self.skipped)
        if child.returncode and not self.ambiguous:
            return None
        raise SuiteUnavailableError.invalid_report(child, self.error)


@dataclass(frozen=True, kw_only=True)
class SuiteRead:
    """Carry the records and measurement facts a language reader found in one run."""
    records: list[TestRecord] | None
    location: str
    summary: SuiteSummary | None = None
    report: Path | None = None
    coverage: Callable[[], CoverageEvidence] | None = None
    evidence_path: Path | None = None
    adapter_data: SuiteCoverage = None
    tool: dict[str, str] | None = None
    definitions: Sequence[EdebugDefinition] | None = None
    leaks_measured: bool = False
    selection_empty: bool = False
    leftovers: tuple[tuple[str, Path], ...] = ()


@dataclass(frozen=True, kw_only=True)
class SuiteLaunch:
    """Bind one language command to the reader of its report."""
    command: tuple[str, ...]
    read: Callable[[RunResult, float], SuiteRead]
    stdin: bytes | None = None
    environment: Mapping[str, str] = field(default_factory=dict)
    worker_argument: bytes | None = None
    journal: Path | None = None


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
    command: Callable[[AdapterContext, SuiteRequest], SuiteLaunch | SuiteRead]
    run_alone: Callable[[AdapterContext, str], CheckResult] | None
    instrumented_languages: frozenset[str]
    missing_test_cpu_reason: str
    probe: _SuiteProbe
    statements: Callable[[str], set[str]]
    definitions: Callable[[AdapterSpec, Path, list[str]], Iterable[Definition]] | None = None
    location_coverage: str = "none"
    full_measurement_reason: str | None = None
    selection_refusal: Callable[[AdapterContext, tuple[str, ...]], str | None] = (
        lambda _context, _chosen: None
    )
    merge_evidence: Callable[[SuiteCoverage, SuiteCoverage, Path], None]
    sharded_sampling: bool = False

    def run(self, context: AdapterContext, cases: CaseSelection) -> CheckResult:
        """Run the selected cases of the configured suite."""
        sampler = Sampler()
        check_run = CheckRun(context.check, context.prefix)
        with Scratch.suite_directory() as temporary:
            request = SuiteRequest(temporary=temporary, cases=cases)
            deadline = check_run.start + check_run.budget_seconds
            output = None
            child: RunResult | None = None
            launch: SuiteLaunch | SuiteRead | None = None
            ended_at: float | None = None
            try:
                launch = self.command(context, request)
                if isinstance(launch, SuiteRead):
                    result = check_run.no_selected_test()
                    _attach_evidence(result, launch, sampler)
                    return result
                assert isinstance(launch, SuiteLaunch)
                environment = explicit_environment() | dict(launch.environment) | {"TMPDIR": str(temporary)}
                sampler.worker_argument = launch.worker_argument
                CheckDeadline.mark("suite command")
                with sampler, Scratch.changing_state():
                    child = run(
                        bind_environment(launch.command, environment), cwd=context.root,
                        env=environment, stdin=launch.stdin,
                        limits=RunLimits(budget_seconds=max(0.0, deadline - time.monotonic())),
                    )
                ended_at = time.time()
                output = child.combined_text
                SuiteExecutionError.require_completed(child, check_run.budget_seconds)
                read = launch.read(child, deadline)
            except SuiteExecutionError as error:
                result = _failure_result(check_run, error)
                failed_before_test = error.failed_before_test
            else:
                result = _finish_suite(check_run, child, read, sampler=sampler)
                failed_before_test = bool(child.returncode) and not reported_test_rows(result)
            if result.outcome != CheckOutcome.PASS:
                if failed_before_test:
                    _annotate_command_failure(result, child)
                _attach_running_tests(result, launch, ended_at)
                check_run.finish(result, None, output)
        return _report_resources(context, result, sampler, sharded=self.sharded_sampling)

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
    files = context.test_files(language) if reached else []
    reason = driver.selection_refusal(context, tuple(files))
    if reason is not None:
        return reason
    chosen = sorted(reached.intersection(files))
    result = driver.run(context, CaseSelection(files=tuple(chosen), reached=reached))
    context.continuations[context.check.id] = partial(
        _remaining_tests, first=result, driver=driver,
        excluded=tuple(chosen) if result.tests_ran else (),
    )
    return SelectedRun(result, chosen)


def _remaining_tests(
    context: AdapterContext, *, first: CheckResult, driver: SuiteDriver, excluded: tuple[str, ...],
) -> CheckResult:
    """Complete one suite, preserving the original budget and requiring a nonempty full run."""
    directory = context.evidence_dir / "remaining"
    directory.mkdir()
    second = driver.run(replace(context, evidence_dir=directory), CaseSelection(excluded=excluded))
    if second.tests_ran == 0 and second.is_satisfied():
        return replace(first, test_selection=None, ledger=())
    if second.is_satisfied():
        driver.merge_evidence(first.adapter_data, second.adapter_data, directory)
    if first.tests_ran:
        _join_records(first, second)
    return second


def _join_records(first: CheckResult, second: CheckResult) -> None:
    """Preserve native case evidence, including occurrences with identical names."""
    rows = reported_test_rows(first) + reported_test_rows(second)
    for position, row in enumerate(rows):
        row["position"] = position
    second.report_fields["test_results"] = rows
    second.test_records = first.test_records or second.test_records
    second.test_sources = _combined_sources(first.test_sources, second.test_sources)
    second.findings = [*first.findings, *second.findings]
    if second.tests_ran is None:
        return
    assert first.tests_ran is not None and first.tests_skipped is not None
    assert second.tests_skipped is not None
    second.tests_ran += first.tests_ran
    second.tests_skipped += first.tests_skipped
    counts = _Counts(second.tests_ran, second.tests_skipped)
    second.measurement = {ResultField.TESTS: counts.executed}
    counts.describe(second, second.tool)


def _combined_sources(first: frozenset[str] | None, second: frozenset[str] | None) -> frozenset[str] | None:
    if first is None or second is None:
        return None
    return first | second


def _failure_result(check_run: CheckRun, error: SuiteExecutionError) -> CheckResult:
    configuration = isinstance(error, SuiteConfigurationError)
    execution = ExecutionOutcome.RUN_ERROR if configuration else error.execution
    if isinstance(error, SuiteUnavailableError):
        outcome = "unsupported"
    elif execution == ExecutionOutcome.RUN_ERROR:
        outcome = CheckOutcome.ERROR
    else:
        outcome = CheckOutcome.FAIL
    return check_run.stopped(
        error.reason, outcome=outcome, execution=execution, configuration_error=configuration,
        diagnostics=error.diagnostics or Diagnostics(error=error.reason),
    )


def _attach_running_tests(
    result: CheckResult, launch: SuiteLaunch | SuiteRead | None, ended_at: float | None,
) -> None:
    """Name every test still running when a budget or signal ended the suite, or say none was named."""
    if not isinstance(launch, SuiteLaunch) or ended_at is None:
        return
    execution = ExecutionOutcome.from_execution(result.execution)
    if not (execution.budget or execution.signal):
        return
    view = read_journal(launch.journal, ended_at)
    result.report_fields["running_tests"] = view.rows()
    result.add_failure(view.reason())


def _annotate_command_failure(result: CheckResult, child: RunResult | None) -> None:
    """Keep the effective bound and the last stderr even when stdout filled the combined tail."""
    if child is None:
        return
    assert result.reason is not None
    bound = f"process memory bound {child.memory_bound_text}"
    if bound not in result.reason:
        result.add_failure(bound)
    tail = child.stderr_tail.strip() or result.diagnostics.output_tail.strip()
    if tail:
        result.add_failure(tail)


def _counts_from(read: SuiteRead, child: RunResult) -> tuple[_Counts | None, _Counts | None]:
    """Return the counts used for the verdict and the observed cases for the log."""
    summary = read.summary.counts(child) if read.summary else None
    if read.records is None:
        return summary, summary
    outcomes = count_outcomes(read.records)
    unfinished = outcomes[Outcome.NOT_RUN]
    native = _Counts(len(read.records) - unfinished, outcomes[Outcome.SKIPPED], unfinished)
    if unfinished or native.executed == 0:
        return native, native
    return summary or native, native


def _case_problem(counts: _Counts | None, failures: Sequence[TestRecord]) -> str | None:
    if failures:
        details = "; ".join(
            f"{record.name}: {record.failure_text or record.native_outcome}" for record in failures
        )
        return f"unexpected test results: {details}"
    if counts is None:
        return None
    if counts.unfinished:
        return "did not complete all selected tests"
    return _zero_tests_reason(counts)


def _command_problem(child: RunResult, read: SuiteRead, findings: Sequence[FindingResult]) -> str | None:
    if child.returncode:
        return f"command exited {child.returncode}"
    if findings and read.report is not None:
        subjects = ", ".join(finding.subject for finding in findings)
        return f"{read.report}: command exited 0 with failing {read.location} evidence: {subjects}"
    return None


def _suite_verdict(
    check_run: CheckRun, child: RunResult, read: SuiteRead, findings: Sequence[FindingResult],
    failures: Sequence[TestRecord],
) -> CheckResult:
    if read.selection_empty:
        return check_run.no_selected_test()
    counts, observed = _counts_from(read, child)
    result = check_run.result(
        CheckOutcome.PASS, diagnostics=child.diagnostics(), budget_seconds=check_run.budget_seconds,
    )
    if counts is not None:
        assert observed is not None
        result.measurement = {ResultField.TESTS: counts.executed}
        result.tests_ran = counts.ran
        result.tests_skipped = counts.skipped
        observed.describe(result, read.tool)
    command = _command_problem(child, read, findings)
    problem = _case_problem(counts, failures)
    if command is None:
        result.add_failure(problem)
    elif findings or problem is None:
        result.add_failure(command)
    else:
        result.add_failure(f"{command} and {problem}")
    return result


def _attach_evidence(
    result: CheckResult, read: SuiteRead, sampler: Sampler | None,
) -> None:
    if read.evidence_path is not None:
        result.evidence_path = read.evidence_path
        result.adapter_data = read.adapter_data
    if read.selection_empty:
        return
    result.tool = read.tool
    if read.definitions is not None:
        result.report_fields["definitions"] = read.definitions
    if read.records is not None:
        result.report_fields["test_results"] = _native_rows(read.records, sampler)
        result.test_sources = _executed_sources(read.records)
        result.test_records = True


def _with_coverage(check_run: CheckRun, result: CheckResult, read: SuiteRead) -> CheckResult:
    if result.outcome != CheckOutcome.PASS or read.coverage is None:
        return result
    coverage = read.coverage()
    result.evidence_path = coverage.path
    result.adapter_data = coverage
    result.duration_seconds = time.monotonic() - check_run.start
    return result


def _finish_suite(
    check_run: CheckRun, child: RunResult, read: SuiteRead, *, sampler: Sampler | None = None,
) -> CheckResult:
    """Judge the records before collecting coverage and checking the run's private directories."""
    failures = _failures(read.records or [])
    findings = _findings(failures, read.location)
    try:
        result = _suite_verdict(check_run, child, read, findings, failures)
        result = _with_coverage(check_run, result, read)
    except SuiteExecutionError as error:
        result = _failure_result(check_run, error)
    result.findings = findings
    _attach_evidence(result, read, sampler)
    if not read.selection_empty:
        _record_memory_failures(result, read.records, child.memory_bound_text)
        language = check_run.check.suite_language
        assert language is not None
        _apply_assertion_evidence(language, read.records, read.location, result)
        _apply_leak_evidence(language, result, measured=read.leaks_measured)
    if result.outcome == CheckOutcome.PASS:
        for label, directory in read.leftovers:
            _apply_leftovers(
                result, directory, reference=f"{check_run.check.id}: {read.location}", label=label,
            )
    return result
