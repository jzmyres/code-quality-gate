"""Judge suites and report their results from runner measurements."""
from __future__ import annotations

import json
import time
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from enum import StrEnum
from functools import partial
from pathlib import Path
from typing import Literal, NamedTuple, Protocol, TypedDict

from .adapter_core import AdapterContext, SelectedRun, declared_reader
from .files import MeasurementUnavailableError
from .gate_result import (
    CheckOutcome, CheckResult, CheckRun, ResultField, TestResultRow, measurement_payload, reported_test_rows,
)
from .suite_evidence import CoverageEvidence as CoverageEvidence, EdebugDefinition, SuiteCoverage
from .suite_journal import read as read_journal
from .json_input import (
    JsonValue, array, field as json_field, load_json, mapping,
)
from .policy import AdapterSpec, GateError, LanguageRegistry, RawTable, SuiteSpec
from .thresholds import FindingResult, Location
from .resources import Boundary, Sampler, memory_text
from .run_state import (
    CollectedTest, Failure, FailureKind, Occurrence, Phase, Receipt, read_result, select_occurrences,
)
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
    EXPECTED_FAILURE = "expected failure"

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
    """Retain test fingerprints, outcomes, classified replay failures and the tests without a result."""
    tests: list[Occurrence]
    outcomes: dict[Occurrence, Outcome]
    collection_errors: dict[str, str]
    definitions: dict[Occurrence, str]
    assertions: dict[Occurrence, str] = field(default_factory=dict)
    failures: dict[Occurrence, tuple[Failure, ...]] = field(default_factory=dict)
    collection_failures: dict[str, tuple[Failure, ...]] = field(default_factory=dict)
    executed_assertions: dict[Occurrence, int] = field(default_factory=dict)
    gaps: dict[Occurrence, str] = field(default_factory=dict)
    input_missing: bool = False
    leftovers: tuple[Scratch.RunLeftover, ...] = ()

    def _inspect_replay(self, temporary: Path) -> SuiteEvidence:
        """Inspect only completed replays with at least one completed test and no failure."""
        statuses = set(self.outcomes.values()) - {Outcome.SKIPPED}
        if self.collection_errors or not statuses or statuses - {Outcome.PASSED, Outcome.EXPECTED_FAILURE}:
            return self
        return replace(self, leftovers=Scratch.leftovers(temporary, "replay"))

    @classmethod
    def missing_input(cls) -> SuiteEvidence:
        """Record a historical tree without the suite inputs needed to collect tests."""
        return cls([], {}, {}, {}, input_missing=True)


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
        case [str() as kind, identifier, owners, str() as phase, str() as message, list() as places]:
            failure = _failure_kind([kind, identifier, owners])
            shown = tuple(json_field(place, str, _INVALID_FAILURE) for place in places)
            return failure._replace(phase=Phase(phase), message=message, places=shown)
    raise ValueError(_INVALID_FAILURE)


_INVALID_FAILURE = "invalid suite failure"


def _failure_kind(row: list[JsonValue]) -> Failure:
    match row:
        case ["missing_definition", str() as name, None] if name:
            return Failure(FailureKind.MISSING_DEFINITION, name)
        case ["missing_definition", str() as name, list() as owners] if name:
            shown = tuple(json_field(owner, str, _INVALID_FAILURE) for owner in owners)
            return Failure(FailureKind.MISSING_DEFINITION, name, shown)
        case ["assertion" | "other" as kind, None, None]:
            return Failure(FailureKind(kind))
    raise ValueError(_INVALID_FAILURE)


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


def _collected_test(row: JsonValue) -> CollectedTest:
    match row:
        case [test, (str() | None) as definition, (str() | None) as assertions]:
            return CollectedTest(Occurrence.parse(test), definition, assertions)
    raise ValueError(f"{ResultField.TESTS}: expected a test key, definition and digest, got {row!r}")


def _receipt_row(row: JsonValue) -> Receipt:
    match row:
        case [test, str() as outcome, (int() | None) as executed, list() as failures]:
            return Receipt(Occurrence.parse(test), outcome, executed, list(map(_suite_failure, failures)))
    raise ValueError(f"receipts: expected a test key, outcome, count and failures, got {row!r}")


def _rows[Row: (CollectedTest, Receipt)](
    document: dict[str, JsonValue], field: str, parse: Callable[[JsonValue], Row],
) -> dict[Occurrence, Row]:
    """Key each parsed row of FIELD by its test and refuse a second row for one test."""
    rows: dict[Occurrence, Row] = {}
    for item in array(document[field], field):
        row = parse(item)
        if row.test in rows:
            raise ValueError(f"{field}: more than one row for {row.test.label}")
        rows[row.test] = row
    return rows


def _column[Row, Value](
    rows: Mapping[Occurrence, Row], read: Callable[[Row], Value | None],
) -> dict[Occurrence, Value]:
    return {test: value for test, row in rows.items() if (value := read(row)) is not None}


def _collection_gaps(
    selection: Sequence[Occurrence], collected: Collection[Occurrence], receipts: Collection[Occurrence],
) -> dict[Occurrence, str]:
    """Reject unsolicited receipts and locate requested tests missing from the collection."""
    selected = set(select_occurrences(dict(enumerate(collected)), selection).values())
    for test in receipts:
        if test not in selected:
            raise ValueError(f"unexpected receipt for {test.label}")
    return {test: _collection_gap(test, collected) for test in selection if test not in selected}


def _collection_gap(test: Occurrence, collected: Iterable[Occurrence]) -> str:
    if test.state is None:
        return f"cannot identify collected state: {test.origin}"
    found = "; ".join(
        f"{item.origin} with different state" if item[:5] == test[:5] else item.origin
        for item in collected if item.name == test.name
    )
    return f"collection changed: expected {test.origin}, got {found or 'no test with this ID'}"


def run_probe(
    command: list[str], root: Path, report: Path, budget_seconds: int,
    selection: Sequence[Occurrence] | None,
) -> SuiteEvidence:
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
            document = mapping(read_result(report, load_json), "suite evidence")
            collected = _rows(document, ResultField.TESTS, _collected_test)
            receipts = _rows(document, "receipts", _receipt_row)
            evidence = SuiteEvidence(
                list(collected),
                _column(receipts, lambda row: Outcome(row.outcome)),
                _suite_text_fields(document["collection_errors"], "collection_errors"),
                _column(collected, lambda row: row.definition),
                _column(collected, lambda row: row.assertions),
                _column(receipts, lambda row: tuple(row.failures) or None),
                _suite_failures(document, "collection_failures"),
                _column(receipts, lambda row: row.executed_assertions),
                _collection_gaps(selection or (), collected.keys(), receipts.keys()),
                input_missing=json_field(document["input_missing"], bool, "input_missing"),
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
        """Report the outcomes counted from the suite's test records."""
        result.measurement = {ResultField.TESTS: self.executed}
        result.tests_ran = self.ran
        result.tests_skipped = self.skipped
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
    records: Sequence[TestRecord], location: str,
) -> list[FindingResult]:
    """Find passed tests that executed no assertion, including through helpers."""
    first: dict[str, TestRecord] = {}
    for record in records:
        if record.outcome is Outcome.PASSED and record.assertions == 0:
            first.setdefault(record.name, record)
    return [
        _test_finding(record, location, {
            "failure": "test executed no assertion", "outcome": record.native_outcome,
            "assertions": 0,
        }, "tests/unasserted")
        for _, record in sorted(first.items())
    ]


def _assertions_unmeasured(records: Sequence[TestRecord]) -> bool:
    """Identify unavailable assertion evidence for completed, otherwise passing cases."""
    return any(record.outcome is Outcome.PASSED and record.assertions is None for record in records)


def _apply_assertion_evidence(
    language: str, records: Sequence[TestRecord], location: str, result: CheckResult,
) -> None:
    """Attach assertion-free findings, name an assertion reader gap, and decide a passing result."""
    findings = _assertion_findings(records, location)
    result.findings = [*result.findings, *findings]
    if _assertions_unmeasured(records):
        result.add_reader_gap(language, "test assertions")
    if result.outcome == CheckOutcome.PASS and findings:
        result.reason = "test executed no assertion: " + ", ".join(
            finding.subject for finding in findings
        )
        result.outcome = CheckOutcome.FAIL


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
    result: CheckResult, records: Sequence[TestRecord], bound: str,
) -> None:
    """Enforce allocation failures independently of native test expectations."""
    for record in records:
        message = RunLimits.memory_failure(bound, record.name)
        if record.memory_exhausted or message in (record.failure_text or "").splitlines():
            result.add_failure(message)
            result.outcome = CheckOutcome.FAIL


@dataclass(frozen=True, kw_only=True)
class CaseSelection:
    """Choose the cases of some files, or every case outside the excluded files."""
    files: tuple[str, ...] | None = None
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


@dataclass(frozen=True, kw_only=True)
class SuiteRead:
    """Carry the records and measurement facts a language reader found in one run."""
    records: list[TestRecord] | None
    location: str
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
    read: Callable[[RunResult], SuiteRead]
    stdin: bytes | None = None
    environment: Mapping[str, str] = field(default_factory=dict)
    worker_argument: bytes | None = None
    journal: Path | None = None


class _SuiteProbe(Protocol):
    """Discover or replay native tests in the requested tree."""

    def __call__(
        self, root: Path, spec: AdapterSpec, directory: Path, selection: Sequence[Occurrence] | None,
        *, historical: bool = False,
    ) -> SuiteEvidence:
        """Collect every test or replay a selection, allowing missing suite inputs in historical trees."""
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
    instrumented_languages: frozenset[str]
    missing_test_cpu_reason: str
    probe: _SuiteProbe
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
                read = launch.read(child)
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
        counted = first.measurement and {ResultField.TESTS: first.measurement[ResultField.TESTS]}
        return replace(first, test_selection=None, ledger=(), measurement=counted)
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
    if first.test_sources is None or second.test_sources is None:
        second.test_sources = None
    else:
        second.test_sources |= first.test_sources
    second.findings = [*first.findings, *second.findings]
    if second.tests_ran is None:
        return
    assert first.tests_ran is not None
    assert first.tests_skipped is not None
    assert second.tests_skipped is not None
    counts = _Counts(first.tests_ran + second.tests_ran, first.tests_skipped + second.tests_skipped)
    counts.describe(second, second.tool)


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


def _counts_from(read: SuiteRead, child: RunResult) -> _Counts:
    """Count the case outcomes the suite reported, never a count printed by its command."""
    records = read.records
    if records is None:
        raise SuiteExecutionError.invalid_report(child, "suite gave no result for each test")
    for position, record in enumerate(records, 1):
        if not record.name.strip():
            raise SuiteExecutionError.invalid_report(child, f"unnamed test at result {position}")
    outcomes = count_outcomes(records)
    unfinished = outcomes[Outcome.NOT_RUN]
    return _Counts(len(records) - unfinished, outcomes[Outcome.SKIPPED], unfinished)


def _case_problem(counts: _Counts, failures: Sequence[TestRecord]) -> str | None:
    if failures:
        details = "; ".join(
            f"{record.name}: {record.failure_text or record.native_outcome}" for record in failures
        )
        return f"unexpected test results: {details}"
    if counts.unfinished:
        return "did not complete all selected tests"
    if counts.executed == 0:
        return f"no test executed: {counts.ran} ran, {counts.skipped} skipped; zero tests is not a pass"
    return None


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
    counts = _counts_from(read, child)
    result = check_run.result(
        CheckOutcome.PASS, diagnostics=child.diagnostics(), budget_seconds=check_run.budget_seconds,
    )
    counts.describe(result, read.tool)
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
    records = read.records or []
    failures = _failures(records)
    findings = _findings(failures, read.location)
    try:
        result = _suite_verdict(check_run, child, read, findings, failures)
        result = _with_coverage(check_run, result, read)
    except SuiteExecutionError as error:
        result = _failure_result(check_run, error)
    result.findings = findings
    _attach_evidence(result, read, sampler)
    if not read.selection_empty:
        _record_memory_failures(result, records, child.memory_bound_text)
        language = check_run.check.suite_language
        assert language is not None
        _apply_assertion_evidence(language, records, read.location, result)
        _apply_leak_evidence(language, result, measured=read.leaks_measured)
    if result.outcome == CheckOutcome.PASS:
        for label, directory in read.leftovers:
            _apply_leftovers(
                result, directory, reference=f"{check_run.check.id}: {read.location}", label=label,
            )
    return result
