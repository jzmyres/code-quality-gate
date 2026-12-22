"""Check results, gate identity, consumer revision, and the decision rule."""
from __future__ import annotations

import json
import os
import sys
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from types import NoneType
from typing import (
    Final,
    Iterable,
    Mapping,
    NamedTuple,
    NotRequired,
    Protocol,
    Sequence,
    TextIO,
    TypedDict,
    TypeGuard,
    Unpack,
    overload,
    runtime_checkable,
)

from . import guidance, runner
from .files import CheckScope, DynamicEvaluation, Repository
from .graph_evidence import GRAPH_EDGES_FIELD, GRAPH_MODULES_FIELD, Extraction, SourceReadError
from .guidance import Guidance
from .json_input import field as json_field
from .json_input import JsonObject, JsonValue, array, load_json, mapping, optional_field
from .map_derived import LocationRange as _LocationRange
from .map_derived import MapFinding as _MapFinding
from .map_derived import MapFunction as _FunctionNode
from .map_derived import (
    CheckOmission, MapChecks, MapEdges, MapFile, MapModule, MapRelationInput, ModuleGraphEdges,
    PlanCheck, PlanLayer, PlanReason, RankedMapRow, derive_map,
    finding_counts, located_row, locations_by, node_finding_counts,
)
from .map_rows import board_column_definitions, build_map_rows
from .policy import (
    Builtin,
    CheckDef,
    Config,
    GateError,
    Layer,
    PolicyAdapter,
    RATCHET_BUDGET_SECONDS,
    RULE_FIELD,
    UnsupportedError,
    UsageError,
)
from .ratchet import (
    Finding,
    FindingResult,
    RatchetCriteria,
    RatchetResult,
)
from .ratchet import (
    evaluate as evaluate,
)
from .runner import (
    CheckDeadline,
    DiagnosticReport,
    Diagnostics,
    ExecutionOutcome,
)


class CheckOutcome(StrEnum):
    """Name the verdicts a check can reach and the error of one that could not judge."""
    PASS = "pass"
    FAIL = "fail"
    ERROR = ExecutionOutcome.RUN_ERROR
    NOT_APPLICABLE = "not_applicable"


class ResultField:
    """Name the result fields that checks write and the repository map reads."""

    ADDED: Final = "added"
    BLOCKING: Final = "blocking"
    CHECKS: Final = "checks"
    FUNCTION_MEASUREMENTS: Final = "function_measurements"
    KIND: Final = "kind"
    LINE: Final = "line"
    MODULE_INTERFACES: Final = "module_interfaces"
    NAME: Final = "name"
    OWNERS: Final = "owners"
    PATH: Final = "path"
    SUBJECT: Final = "subject"
    TESTS: Final = "tests"
    UNRESOLVED: Final = "unresolved"


_NOT_MEASURED = "not measured"
_SEVERITY = (CheckOutcome.ERROR, _NOT_MEASURED, CheckOutcome.FAIL)
_SCHEMA_FIELD = "schema"
_REASON_FIELD = "reason"
_GUIDANCE_FIELD = "guidance"
_GRAPH_SOURCE_FIELD = "source"
_MODULE_GRAPH_SOURCE = "module_graph"
_COMPLEXITY_FIELD = "cc"
_MODULE_INTERFACE_FIELD: Final = "interface"


type MeasurementValue = (
    str | int | float | bool | None | Mapping[str, MeasurementValue] | Sequence[MeasurementValue]
)
type Measurement = Mapping[str, MeasurementValue]


def _measurement_value[Value](value: Value) -> MeasurementValue:
    if isinstance(value, dict):
        return measurement_payload(value)
    if isinstance(value, (list, tuple)):
        return type(value)(map(_measurement_value, value))
    if isinstance(value, (str, int, float, NoneType)):
        return value
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


@overload
def measurement_payload[Value](report: Mapping[str, Value]) -> Measurement:
    ...


@overload
def measurement_payload[Value](report: Mapping[str, Value] | None) -> Measurement | None:
    ...


def measurement_payload[Value](report: Mapping[str, Value] | None) -> Measurement | None:
    """Normalize an adapter's JSON measurement at the result boundary."""
    if report is None:
        return None
    return {key: _measurement_value(value) for key, value in report.items()}


type FindingDocument = dict[str, JsonValue]
type ResultFinding = FindingResult | FindingDocument


@dataclass(frozen=True)
class CoverageEvidence:
    """Carry the combined dataset path and the exact settings used to interpret it."""
    path: Path
    configuration: Path
    settings: str


class EdebugDefinition(TypedDict):
    """Describe one definition instrumented by the ERT child."""
    symbol: str
    file: str
    position: int
    stop_points: int
    reached: int
    visits: NotRequired[list[int]]
    entered: bool


class TestResultRow(TypedDict):
    """Carry one test's native outcome and resource measurements in the suite report."""
    position: int | None
    id: str
    outcome: str
    duration_seconds: float | None
    cpu_seconds: NotRequired[float | None]
    worker_pid: int | None
    started_at: float | None
    ended_at: float | None
    expected: NotRequired[bool]
    condition: NotRequired[str | None]
    peak_rss_mib: float | None
    samples: int
    memory_reason: str | None


class _SuiteReportFields(TypedDict, total=False):
    test_results: list[TestResultRow]
    test_resources: Measurement


class _CheckSelection(TypedDict):
    selected: dict[str, str]
    left_out: dict[str, str]
    reason: str
    selected_count: NotRequired[int]


class _CheckReportFields(_SuiteReportFields, total=False):
    selection: _CheckSelection
    definitions: Sequence[EdebugDefinition]


class _CheckReport(_SuiteReportFields):
    id: str
    kind: str
    adapter: str
    evidence: list[str]
    metric_version: str
    execution: str
    outcome: str
    satisfied: bool
    caused_by: list[str] | None
    duration_seconds: float
    budget_seconds: int | None
    diagnostics: DiagnosticReport
    findings: list[FindingDocument]
    reason: str | None
    location_coverage: str
    tool: NotRequired[dict[str, str]]
    measurement: NotRequired[Measurement]
    selection: NotRequired[_CheckSelection]
    definitions: NotRequired[Sequence[EdebugDefinition]]


class _ReaderGap(NamedTuple):
    """Name a language whose evidence an adapter found unreadable while measuring."""
    language: str
    driver: str


class LedgerEntry(TypedDict):
    """Record whether one check measured one detected language, and why not when it did not."""

    check: str
    rule: str
    language: str | None
    status: str
    reason: str
    paths: list[str]
    id: NotRequired[str]
    kind: NotRequired[str]
    key: NotRequired[str]
    subject: NotRequired[str]


@dataclass
class CheckResult:
    """Retain an adapter's execution, raw outcome and evidence for later decision assembly."""
    id: str
    kind: str
    adapter: str
    evidence: tuple[str, ...]
    metric_version: str
    outcome: str
    execution: str
    duration_seconds: float
    budget_seconds: int | None
    findings: Sequence[ResultFinding] = field(default_factory=list)
    threshold: float | None = None
    ratchet: RatchetResult | None = None
    measurement: Measurement | None = None
    tests_ran: int | None = None
    tests_skipped: int | None = None
    satisfied: bool | None = None
    caused_by: list[str] | None = None
    reason: str | None = None
    diagnostics: Diagnostics = field(default_factory=Diagnostics)
    evidence_path: Path | None = None
    adapter_data: CoverageEvidence | Sequence[EdebugDefinition] | None = None
    configuration_error: bool = False
    tool: dict[str, str] | None = None
    report_fields: _CheckReportFields = field(default_factory=_CheckReportFields)
    excluded_lines: dict[str, tuple[int, ...]] | None = None
    test_sources: frozenset[str] | None = None
    test_selection: frozenset[str] | None = None
    resolved_base: str | None = None
    declared_location_coverage: str = "none"
    reports_function_measurements: bool = False
    coverage_scored_functions: bool = False
    reader_gaps: tuple[_ReaderGap, ...] = ()
    partial_evidence: Mapping[str, str] = field(default_factory=dict)
    unmeasured_sites: tuple[DynamicEvaluation, ...] = ()
    ledger: tuple[LedgerEntry, ...] = ()
    graph: Extraction | None = None

    def is_satisfied(self) -> bool:
        """Resolve policy satisfaction from the explicit verdict or the recorded outcome."""
        if self.satisfied is not None:
            return self.satisfied
        return self.outcome in (CheckOutcome.PASS, CheckOutcome.NOT_APPLICABLE)

    def completed_with_verdict(self) -> bool:
        """Indicate whether execution produced a usable pass or fail measurement."""
        return (
            self.execution == ExecutionOutcome.COMPLETED
            and self.outcome in (CheckOutcome.PASS, CheckOutcome.FAIL)
        )

    def cause(self) -> str:
        """Name why the check reached its outcome, or the bare outcome when nothing else is recorded."""
        return (
            self.reason or self.diagnostics.error or f"execution {self.execution}, outcome {self.outcome}"
        )

    def _standing(self) -> str:
        """Tell a judge that could not run apart from one without evidence and one with a finding."""
        if (
            self.outcome == CheckOutcome.ERROR
            or self.execution not in (ExecutionOutcome.COMPLETED, "not_run")
        ):
            return CheckOutcome.ERROR
        return CheckOutcome.FAIL if self.outcome == CheckOutcome.FAIL else _NOT_MEASURED

    def severity(self) -> tuple[bool, int]:
        """Order failures: roots before consequences, then errors, unmeasured checks and findings."""
        return self.caused_by is not None, _SEVERITY.index(self._standing())

    def _remedy(self) -> str:
        """Return the command the cause names, or the one that repeats the check once the cause is gone."""
        if remedy := UnsupportedError.remedy(self.cause()):
            return remedy
        scope = f"--only {self.id}" if self.kind == "check" else "--full"
        return f"python3 -I qg.py check {scope}"

    def gap_lines(self) -> list[str]:
        """Give a check without a verdict its cause and the one command to resolve it."""
        standing = self._standing()
        if standing == CheckOutcome.FAIL:
            return []
        return [f"{self.id}: {standing}: {self.cause()}", f"  Command: {self._remedy()}"]

    def is_measured(self) -> bool:
        """Indicate whether the check judged its inputs or had none to judge."""
        return self.completed_with_verdict() or self.outcome == CheckOutcome.NOT_APPLICABLE

    def finding_documents(self) -> list[FindingDocument]:
        """Serialize the findings, whichever form the check recorded them in."""
        return [item if isinstance(item, dict) else item.to_json() for item in self.findings]

    def remaining_findings(self) -> list[FindingDocument]:
        """Count measured debt without treating failed execution as a pass."""
        remaining = [
            finding for finding in self.finding_documents()
            if _finding_kind(finding, self.outcome) == ResultField.BLOCKING
        ]
        if not remaining and (
            (self.execution, self.outcome) == (ExecutionOutcome.COMPLETED, CheckOutcome.FAIL)
        ):
            return [{ResultField.SUBJECT: "check", "message": self.reason}]
        return remaining

    def add_failure(self, reason: str | None) -> None:
        """Fold a problem found after the verdict into the result, keeping the earlier reason first."""
        if reason is None:
            return
        self.reason = f"{self.reason}; {reason}" if self.reason else reason
        if self.outcome == CheckOutcome.PASS:
            self.outcome = CheckOutcome.FAIL

    def add_reader_gap(self, language: str, driver: str) -> None:
        """Record a language whose evidence the adapter found unreadable while measuring."""
        self.reader_gaps = (*self.reader_gaps, _ReaderGap(language, driver))

    def to_json(self) -> _CheckReport:
        """Serialize one check with its diagnostics, policy status and applicable evidence."""
        document = _CheckReport(
            id=self.id,
            kind=self.kind,
            adapter=self.adapter,
            evidence=list(self.evidence),
            metric_version=self.metric_version,
            execution=self.execution,
            outcome=self.outcome,
            satisfied=self.is_satisfied(),
            caused_by=self.caused_by,
            duration_seconds=round(self.duration_seconds, 6),
            budget_seconds=self.budget_seconds,
            diagnostics=self.diagnostics.to_json(),
            findings=self.finding_documents(),
            reason=self.reason,
            location_coverage=self._location_coverage(),
        )
        if self.tool is not None:
            document["tool"] = self.tool
        document = {**document, **self.report_fields}
        measurement = self.measurement
        if self.reports_function_measurements:
            measurement = {ResultField.FUNCTION_MEASUREMENTS: [], **(measurement or {})}
        if measurement is not None:
            document["measurement"] = measurement
        return document

    def _location_coverage(self) -> str:
        coverage = self.declared_location_coverage
        if coverage == "complete" and self.ratchet is not None and any(
            item.locations is None for item in self.ratchet.findings
        ):
            return "partial"
        return coverage


def _configured_layers(config: Config) -> dict[str, str]:
    """Index effective layer assignments for configured checks."""
    return {check.id: check.layer for check in config.checks.values() if check.layer is not None}


def _accepted_count(result: CheckResult) -> int:
    return sum(isinstance(item, FindingResult) and item.accepted for item in result.findings)


class _LayerDebtReport(TypedDict):
    """Serialize one layer's stored and measured debt."""
    name: str
    checks: list[str]
    debt: int
    findings: dict[str, int]
    accepted: dict[str, int]
    unmeasured: list[str]
    failing: list[str]


@dataclass(frozen=True)
class _LayerDebt:
    """Keep finding and failure counts for one ordered policy layer."""
    name: str
    checks: tuple[str, ...]
    findings: dict[str, int]
    accepted: dict[str, int]
    unmeasured: tuple[str, ...]
    failing: tuple[str, ...]

    @property
    def debt(self) -> int:
        """Sum observed debt that contributes to the layer's priority."""
        return sum(self.findings.values())

    def to_json(self) -> _LayerDebtReport:
        """Expose layer totals, assigned checks and unmeasured IDs."""
        return _LayerDebtReport(
            name=self.name, checks=list(self.checks), debt=self.debt,
            findings=self.findings, accepted=self.accepted,
            unmeasured=list(self.unmeasured), failing=list(self.failing),
        )


def _layer_counts(checks: tuple[str, ...], counts: dict[str, int]) -> dict[str, int]:
    return {identifier: counts[identifier] for identifier in checks if identifier in counts}


def _layer_members(checks: tuple[str, ...], members: set[str]) -> tuple[str, ...]:
    return tuple(identifier for identifier in checks if identifier in members)


@dataclass(frozen=True, kw_only=True)
class _LayerCounts:
    assigned: dict[str, str]
    findings: dict[str, int]
    accepted: dict[str, int]
    unmeasured: set[str]
    failing: set[str]


def _layer_row(
    name: str,
    *,
    counts: _LayerCounts,
) -> _LayerDebt:
    checks = tuple(identifier for identifier, layer in counts.assigned.items() if layer == name)
    return _LayerDebt(
        name, checks,
        _layer_counts(checks, counts.findings),
        _layer_counts(checks, counts.accepted),
        _layer_members(checks, counts.unmeasured),
        _layer_members(checks, counts.failing),
    )


def _failed_with_findings(results: list[CheckResult]) -> set[str]:
    return {result.id for result in results if result.findings and not result.is_satisfied()}


@dataclass(frozen=True)
class LayerLedger:
    """Hold the measured debt of every policy layer, in policy order."""
    rows: tuple[_LayerDebt, ...]

    @classmethod
    def measure(cls, config: Config, results: list[CheckResult]) -> LayerLedger:
        """Count the debt that the results leave in each layer."""
        assigned = _configured_layers(config)
        measured = [result for result in results if result.is_measured()]
        found = {result.id: len(result.remaining_findings()) for result in measured}
        counts = _LayerCounts(
            assigned=assigned, findings=found,
            accepted={result.id: _accepted_count(result) for result in measured},
            unmeasured=assigned.keys() - found.keys(), failing=_failed_with_findings(results),
        )
        return cls(tuple(_layer_row(name, counts=counts) for name in Layer))

    def active(self) -> str | None:
        """Name the earliest layer with debt."""
        return next((row.name for row in self.rows if row.debt), None)

    def report(self) -> RunDocument:
        """Serialize the layers and the active one."""
        return {"active_layer": self.active(), "layers": [row.to_json() for row in self.rows]}


class _CheckFields(TypedDict, total=False):
    findings: Sequence[ResultFinding]
    ratchet: RatchetResult | None
    measurement: Measurement | None
    tests_ran: int | None
    tests_skipped: int | None
    satisfied: bool | None
    caused_by: list[str] | None
    reason: str | None
    diagnostics: Diagnostics
    evidence_path: Path | None
    adapter_data: CoverageEvidence | Sequence[EdebugDefinition] | None
    configuration_error: bool
    tool: dict[str, str] | None
    report_fields: _CheckReportFields
    excluded_lines: dict[str, tuple[int, ...]] | None
    test_sources: frozenset[str] | None
    test_selection: frozenset[str] | None
    resolved_base: str | None


def tail_diagnostics(
    messages: list[str],
    *,
    argv: list[str] | None,
    exit_code: int,
) -> Diagnostics:
    """Encode a bounded diagnostic tail and retain the original output byte count."""
    encoded = "\n".join(messages).encode("utf-8", errors="backslashreplace")
    tail = encoded[-4096:].decode("utf-8", "replace")
    size = len(encoded)
    truncated = len(encoded) > 4096
    return Diagnostics(
        argv=argv,
        exit_code=exit_code,
        output_bytes=size,
        output_tail=tail,
        output_truncated=truncated,
    )


class _RatchetFields(TypedDict, total=False):
    execution: str
    ratchet: RatchetResult | None
    measurement: Measurement | None
    diagnostics: Diagnostics | None
    reason: str | None


class _StopFields(TypedDict, total=False):
    findings: Sequence[ResultFinding]
    measurement: Measurement | None
    diagnostics: Diagnostics
    tests_ran: int | None
    tests_skipped: int | None
    test_sources: frozenset[str] | None
    configuration_error: bool


@runtime_checkable
class _TimedSpec(Protocol):
    @property
    def budget_seconds(self) -> int:
        ...


@dataclass(frozen=True)
class CheckRun:
    """Turn what one run of a check observes into its result, timed from when the run began.

    The run prints each failure that it records under its prefix.
    """
    check: CheckDef
    prefix: str
    start: float = field(default_factory=lambda: time.monotonic())

    @property
    def budget_seconds(self) -> int:
        """Give the time the policy allows the check's child processes."""
        spec = self.check.spec
        assert isinstance(spec, _TimedSpec)
        return spec.budget_seconds

    def _print(self, message: str | Exception) -> None:
        print(f"{self.prefix}: {message}", file=sys.stderr)

    def result(
        self, outcome: str, *, execution: str = ExecutionOutcome.COMPLETED, budget_seconds: int | None = None,
        **fields: Unpack[_CheckFields],
    ) -> CheckResult:
        """Record an outcome with the check's policy metadata and the evidence behind it."""
        check = self.check
        descriptor = check.descriptor
        return CheckResult(
            id=check.id,
            kind="check",
            adapter=check.adapter,
            evidence=check.evidence,
            metric_version=check.metric_version,
            outcome=outcome,
            execution=execution,
            duration_seconds=time.monotonic() - self.start,
            budget_seconds=budget_seconds,
            threshold=check.threshold,
            declared_location_coverage=descriptor.location_coverage if descriptor is not None else "none",
            reports_function_measurements=descriptor is not None and descriptor.reports_function_measurements,
            coverage_scored_functions=descriptor is not None and descriptor.coverage_scored_functions,
            **fields,
        )

    def evaluate(self, findings: list[Finding]) -> tuple[RatchetResult | None, str | None]:
        """Compare findings with the check's threshold, or name the outcome that prevented it."""
        check = self.check
        assert check.threshold is not None
        CheckDeadline.mark("ratchet evaluation")
        criteria = RatchetCriteria(
            threshold=check.threshold, prefix=self.prefix, adapter=check.adapter, descriptor=check.descriptor,
        )
        try:
            return evaluate(findings, criteria=criteria), None
        except UnsupportedError as error:
            self._print(error)
            return None, "unsupported"
        except GateError as error:
            self._print(error)
            return None, CheckOutcome.ERROR

    def measured(self, outcome: str, **evidence: Unpack[_RatchetFields]) -> CheckResult:
        """Record a threshold decision, or why in-process measurement reached none."""
        execution = evidence.get("execution", ExecutionOutcome.COMPLETED)
        reason = evidence.get("reason")
        if reason is not None and ExecutionOutcome.from_execution(execution).budget:
            reason = self.overran(reason, RATCHET_BUDGET_SECONDS)
        result = self.result(
            outcome, execution=execution, budget_seconds=RATCHET_BUDGET_SECONDS,
            measurement=evidence.get("measurement"),
            diagnostics=evidence.get("diagnostics") or Diagnostics(), reason=reason,
        )
        ratchet = evidence.get("ratchet")
        if ratchet is not None:
            result.ratchet, result.findings, result.satisfied = ratchet, ratchet.findings, ratchet.satisfied
            if ratchet.outcome != CheckOutcome.PASS:
                result.reason = "ratchet findings did not satisfy the threshold"
        return result

    def judge(
        self, findings: list[Finding], summary: str | None, measurement: Measurement | None = None,
    ) -> CheckResult:
        """Decide complete findings against the threshold and print the summary when they satisfy it."""
        ratchet, failure = self.evaluate(findings)
        if ratchet is None:
            return self.measured(failure or CheckOutcome.ERROR, reason=failure)
        result = self.measured(ratchet.outcome, ratchet=ratchet, measurement=measurement)
        if summary is not None and ratchet.satisfied:
            print(f"{self.prefix}: {summary}", flush=True)
        return result

    def rejected(self, messages: list[str], measurement: Measurement | None = None) -> CheckResult:
        """Fail a check on problems in its evidence, keeping what it measured beside them."""
        for message in messages:
            self._print(message)
        diagnostics = tail_diagnostics(messages, argv=None, exit_code=1)
        return self.measured(
            CheckOutcome.FAIL, measurement=measurement, diagnostics=diagnostics,
            reason=diagnostics.output_tail,
        )

    def failed(self, error: Exception) -> CheckResult:
        """Record a measurement that an error ended."""
        message = f"cannot read {error}" if isinstance(error, SourceReadError) else str(error)
        self._print(message)
        return self.measured(
            CheckOutcome.ERROR, execution=ExecutionOutcome.RUN_ERROR, diagnostics=Diagnostics(error=message),
            reason=message,
        )

    def misconfigured(self, error: Exception) -> CheckResult:
        """Record a check whose configuration or input is unusable."""
        result = self.failed(error)
        result.configuration_error = not isinstance(error, SourceReadError)
        return result

    def not_measured(self, reason: str) -> CheckResult:
        """Record why the available evidence allows no verdict."""
        self._print(f"not measured ({reason})")
        return self.result("unsupported", execution="not_run", satisfied=False, reason=reason)

    def overran(self, reason: str, budget: float) -> str:
        """Add the deadline and the elapsed time to the reason of a run that its budget ended."""
        elapsed = time.monotonic() - self.start
        return f"{reason} (timeout; deadline: {budget:g} seconds; elapsed: {elapsed:.3f} seconds)"

    def stopped(
        self, reason: str, *, outcome: str = CheckOutcome.FAIL, execution: str = ExecutionOutcome.COMPLETED,
        report: bool = True,
        **fields: Unpack[_StopFields],
    ) -> CheckResult:
        """Record why the check's child process, or the work around it, gave no passing result."""
        if ExecutionOutcome.from_execution(execution).budget:
            reason = self.overran(reason, self.budget_seconds)
        if report:
            self._print(reason)
        return self.result(
            outcome, execution=execution, budget_seconds=self.budget_seconds, reason=reason, **fields,
        )

    def no_selected_test(self) -> CheckResult:
        """Pass a file selection that holds no test, since no test file imports the change."""
        return self.stopped(
            "no test file imports the change: no test ran", outcome=CheckOutcome.PASS,
            measurement={ResultField.TESTS: 0},
            tests_ran=0, tests_skipped=0, test_sources=frozenset(),
        )

    def refuse_sources(self, result: CheckResult, refusals: Sequence[str]) -> None:
        """Make a check whose reader refused a source file an error, keeping what it did measure."""
        if not refusals:
            return
        message = f"cannot read {'; '.join(refusals)}"
        self._print(message)
        result.outcome = result.execution = CheckOutcome.ERROR
        result.satisfied = False
        result.reason = message
        result.diagnostics = tail_diagnostics([message], argv=None, exit_code=1)

    def finish(self, result: CheckResult, leftover: str | None, combined: str | None = None) -> CheckResult:
        """Report a suite result with its child's output, after adding any temporary-path problem."""
        result.add_failure(leftover)
        if result.reason is not None:
            self._print(result.reason)
        if combined is not None and combined.strip():
            print(combined.rstrip(), file=sys.stderr)
        return result


def _gate_version() -> str:
    """Report the gate checkout's identity, including an indication of local changes."""
    root = Path(__file__).resolve().parent.parent
    if not os.path.lexists(root / ".git"):
        return "unknown: gate installed without a Git checkout"
    return _consumer_head(root) or "unknown: git returned no revision"


def _consumer_head(root: Path) -> str | None:
    command = ["rev-parse", "--verify", "--quiet", "HEAD"]
    head = Repository(root).run(command, "git rev-parse", expected=(0, 1))
    return head.stdout_text.strip() or None


def run_document(root: Path, policy_sha256: str | None) -> RunDocument:
    """Initialize a check or survey report with one sample of the consumer checkout."""
    revision = _consumer_head(root)
    status = Repository(root).run(["status", "--porcelain"], "git status")
    return RunDocument(
        schema=RESULT_SCHEMA,
        gate_version=_gate_version(),
        repository=root.name,
        revision=revision,
        dirty=bool(status.stdout_text.strip()),
        policy_sha256=policy_sha256,
    )


def _builtins_pass(results: list[CheckResult]) -> bool:
    return all(
        result.is_satisfied()
        for result in results
        if result.kind in Builtin
    )


def _checks_pass(results: list[CheckResult]) -> bool:
    return all(
        result.is_satisfied()
        for result in results
        if result.kind == "check"
    )


def decision(
    results: Iterable[CheckResult],
    *,
    unevaluated: str | None = None,
) -> str:
    """Derive the publication decision from the available check outcomes."""
    results = list(results)
    if not (_builtins_pass(results) and _checks_pass(results)):
        return runner.REJECTED
    if unevaluated is not None:
        return unevaluated
    return "accepted"


RESULT_SCHEMA = 3


class _WorklistChurn(TypedDict):
    """Record per-path churn counts and failures from rename-following Git history."""
    files: dict[str, int | None]
    errors: dict[str, str]


class _ClassReport(TypedDict):
    code: bool
    checks: list[str]
    description: str


class RunDocument(CheckScope.Report, total=False):
    """Represent the versioned JSON payload emitted after checks or policy errors."""
    schema: int
    gate_version: str
    repository: str
    revision: str | None
    dirty: bool | None
    policy_sha256: str | None
    decision: str
    state: str
    classes: dict[str, _ClassReport]
    checks: list[_CheckReport]
    guidance: Guidance
    history: Measurement
    active_layer: str | None
    layers: list[_LayerDebtReport]
    worklist_churn: _WorklistChurn
    error: str | None
    selected: list[str]
    preflight: Measurement
    change_cost: dict[str, int | dict[str, str]]
    ledger: list[LedgerEntry]
    rules: Measurement


_FILE_FIELD = "file"
_FUNCTION_FIELD = "function"


def _range(path: str, start: int | None, end: int | None) -> _LocationRange:
    return {ResultField.PATH: path, "start_line": start, "end_line": end}


def _location_line[Value](value: Value, key: str) -> int | None:
    if value is None or type(value) is int:
        return value
    raise ValueError(f"invalid or missing findings.locations.{key}")


def _finding_locations[Value, EdgeValue](
    finding: Mapping[str, Value], edge: Mapping[str, EdgeValue],
) -> list[_LocationRange] | None:
    locations = finding.get("locations")
    if locations is not None:
        return [
            _range(_map_text(loc, ResultField.PATH), _location_line(loc.get("start_line"), "start_line"),
                   _location_line(loc.get("end_line"), "end_line"))
            for loc in _map_list(locations, dict, "findings.locations")
        ]
    path = finding.get(_FILE_FIELD) or finding.get(ResultField.PATH) or edge.get(_GRAPH_SOURCE_FIELD)
    if path is None:
        return None
    _require(condition=isinstance(path, str), field="findings.path")
    assert isinstance(path, str)
    line = _location_line(finding.get(ResultField.LINE, edge.get(ResultField.LINE)), ResultField.LINE)
    return [_range(path, line, line)]




def _require(*, condition: bool, field: str) -> None:
    if not condition:
        raise ValueError(f"invalid or missing {field}")


def _map_list[Input, Item](value: Input, item_type: type[Item], field: str) -> list[Item]:
    if not isinstance(value, list):
        raise ValueError(f"invalid or missing {field}")
    result: list[Item] = []
    for item in value:
        if not isinstance(item, item_type):
            raise ValueError(f"invalid or missing {field}")
        result.append(item)
    return result


def _map_text[Value](record: Mapping[str, Value], key: str) -> str:
    value = record[key]
    if not isinstance(value, str):
        raise ValueError(f"invalid or missing {key}")
    return value


def _map_integer[Value](record: Mapping[str, Value], key: str) -> int:
    value = record[key]
    if type(value) is not int:
        raise ValueError(f"invalid or missing {key}")
    return value


def _map_number[Value](record: Mapping[str, Value], key: str) -> int | float:
    value = record[key]
    if type(value) not in (int, float) or not isinstance(value, (int, float)):
        raise ValueError(f"invalid or missing {key}")
    return value


class _MapCheck(TypedDict):
    id: str
    adapter: str
    execution: str
    outcome: str
    satisfied: bool
    findings: list[JsonObject]
    reason: str | None
    measurement: JsonObject
    selection: NotRequired[JsonValue]
    map_adapter: NotRequired[PolicyAdapter | None]


def _map_check_shape(row: JsonObject) -> TypeGuard[_MapCheck]:
    for key in ("id", "adapter", "execution", "outcome"):
        _require(condition=isinstance(row.get(key), str), field=f"checks.{key}")
    _require(condition=type(row.get("satisfied")) is bool, field="checks.satisfied")
    execution = row["execution"]
    _require(
        condition=isinstance(execution, str)
        and (execution == "not_run" or ExecutionOutcome.known(execution)),
        field="checks.execution",
    )
    _require(
        condition=row["outcome"] in (
            CheckOutcome.PASS, CheckOutcome.FAIL, CheckOutcome.NOT_APPLICABLE, "unsupported",
            runner.ExecutionOutcome.RUN_ERROR,
        ),
        field="checks.outcome",
    )
    _map_list(row.get("findings"), dict, "checks.findings")
    _require(condition=isinstance(row.get("measurement", {}), dict), field="checks.measurement")
    reason = row.get(_REASON_FIELD)
    _require(condition=reason is None or isinstance(reason, str), field="checks.reason")
    return True


def _map_validate_header(document: JsonObject) -> None:
    _require(condition=document.get(_SCHEMA_FIELD) == RESULT_SCHEMA, field="check result schema")
    scope = document.get("scope")
    _require(condition=isinstance(scope, str) and scope in CheckScope.MAP_NAMES, field="scope")
    _require(condition=isinstance(document.get("decision"), str), field="decision")
    for key in ("revision", "policy_sha256"):
        value = document[key]
        _require(condition=value is None or isinstance(value, str), field=key)
    guidance.validate_field(document)


def _map_classes(document: JsonObject) -> dict[str, _ClassReport] | None:
    if "classes" not in document:
        return None
    classes: dict[str, _ClassReport] = {}
    for name, value in mapping(document["classes"], "classes").items():
        field = f"classes.{name}"
        row = mapping(value, field)
        _require(condition=row.keys() == {"code", "checks", "description"}, field=f"{field} fields")
        classes[name] = {
            "code": json_field(row["code"], bool, f"{field}.code"),
            "checks": _map_list(row.get("checks"), str, f"{field}.checks"),
            "description": json_field(row["description"], str, f"{field}.description"),
        }
    return classes


def _with_map_adapter(check: _MapCheck, adapters: Mapping[str, PolicyAdapter]) -> _MapCheck:
    name = check["adapter"]
    row = check.copy()
    adapter = adapters.get(name)
    row["map_adapter"] = adapter
    fields = adapter.map_fields if adapter else ()
    if check["id"] == Builtin.INVENTORY:
        fields = (Builtin.INVENTORY,)
    measurement = check.get("measurement", {})
    row["measurement"] = {key: measurement[key] for key in fields if key in measurement}
    return row


def _map_validate(
    document: JsonObject, adapters: Mapping[str, PolicyAdapter], *, survey: bool,
) -> list[_MapCheck]:
    _map_validate_header(document)
    rows = _map_list(document.get(ResultField.CHECKS), dict, ResultField.CHECKS)
    checks = [_with_map_adapter(row, adapters) for row in rows if _map_check_shape(row)]
    identifiers = {row["id"] for row in checks}
    _require(condition=len(identifiers) == len(checks), field="unique check IDs")
    if document["decision"] != runner.ExecutionOutcome.RUN_ERROR:
        builtins = {Builtin.INVENTORY} if survey else {Builtin.INVENTORY, Builtin.HYGIENE}
        _require(condition=builtins <= identifiers, field="built-in checks")
    return checks


def _declares_measurement(check: _MapCheck, field: str) -> bool:
    adapter = check.get("map_adapter")
    return adapter is not None and field in adapter.map_fields


def _map_missing(reason: str) -> JsonObject:
    return {"status": "not measured", _REASON_FIELD: reason}


def _check_reason(check: _MapCheck) -> str:
    return check["reason"] or f"check execution: {check['execution']}; outcome: {check['outcome']}"


def _measurement_failed(check: _MapCheck) -> bool:
    if not ExecutionOutcome.from_execution(check["execution"]).completed or check["outcome"] not in (
        CheckOutcome.PASS, CheckOutcome.FAIL,
    ):
        return True
    return (
        check["outcome"] == CheckOutcome.FAIL
        and _declares_measurement(check, ResultField.FUNCTION_MEASUREMENTS)
        and not check["findings"]
    )


def _not_selected(checks: list[_MapCheck], layers: list[JsonObject]) -> list[CheckOmission]:
    seen = {check["id"] for check in checks}
    configured = dict.fromkeys(
        name for row in layers for name in _map_list(row["checks"], str, "layers.checks")
    )
    return [{"check": name, "reason": "not selected"} for name in configured if name not in seen]


def _graph_edges_missing(check: _MapCheck) -> bool:
    return _declares_measurement(check, GRAPH_EDGES_FIELD) and GRAPH_EDGES_FIELD not in check["measurement"]


def _graph_omission_reason(check: _MapCheck) -> str:
    reason = f"no edges measurement (execution {check['execution']}, outcome {check['outcome']})"
    return f"{reason}. {check['reason']}" if check["reason"] else reason


def _missing_measurement_reason(check: _MapCheck) -> str | None:
    if check["outcome"] == CheckOutcome.NOT_APPLICABLE:
        return None
    if _graph_edges_missing(check):
        return _graph_omission_reason(check)
    return _check_reason(check) if _measurement_failed(check) else None


class _CheckOmissions(TypedDict):
    not_run: list[CheckOmission]
    not_measured: list[CheckOmission]


def _omissions(checks: list[_MapCheck], layers: list[JsonObject]) -> _CheckOmissions:
    return {
        "not_run": [
            CheckOmission(check=check["id"], reason=_check_reason(check))
            for check in checks if check["execution"] == "not_run"
        ] + _not_selected(checks, layers),
        "not_measured": [
            {"check": check["id"], "reason": reason}
            for check in checks if (reason := _missing_measurement_reason(check)) is not None
        ],
    }


def _map_locations[Value](finding: Mapping[str, Value]) -> list[_LocationRange]:
    edge = mapping(finding.get("edge") or {}, "findings.edge")
    return _finding_locations(finding, edge) or []


_MEASUREMENT = "measurement"


class _WorklistRowReport(TypedDict):
    """Expose the priority inputs alongside the calculated worklist score."""
    check: str
    subject: str
    churn: int
    value: float
    churn_x_value: float
    location: str


@dataclass(frozen=True)
class _WorklistRow:
    """One measured item and the inputs to its cleanup priority."""
    check: str
    subject: str
    churn: int
    value: float
    location: str

    def product(self) -> float:
        """Weight the current value by the number of revisions to the file."""
        return self.churn * self.value

    def to_json(self) -> _WorklistRowReport:
        """Serialize the ranked item in worklist format."""
        return _WorklistRowReport(
            check=self.check, subject=self.subject, churn=self.churn,
            value=self.value, churn_x_value=self.product(),
            location=self.location,
        )


def _rank_worklist_rows(rows: list[_WorklistRow]) -> list[_WorklistRow]:
    """Rank by churn times current value, with a stable check and subject tie-break."""
    return sorted(rows, key=lambda row: (-row.product(), row.check, row.subject))


def _finding_kind[Value](finding: Mapping[str, Value], outcome: str) -> str:
    if finding.get(ResultField.BLOCKING) is True:
        return ResultField.BLOCKING
    if ResultField.BLOCKING not in finding and outcome == CheckOutcome.FAIL:
        return ResultField.BLOCKING
    return _MEASUREMENT


def _file_functions(file: MapFile) -> dict[tuple[int, int, str], _FunctionNode]:
    functions = file["functions"]
    assert isinstance(functions, dict)
    return functions


def _file_node(files: dict[str, MapFile], path: str) -> MapFile:
    _require(condition=isinstance(path, str), field="evidence path")
    return files.setdefault(path, {ResultField.PATH: path, "functions": {}, "crap": {}, "findings": {}})


def _rankable_finding[Value](finding: Mapping[str, Value], kind: str) -> bool:
    if (
        not isinstance(finding.get(ResultField.SUBJECT), str)
        or type(finding.get("value")) not in (int, float)
    ):
        return False
    if kind == ResultField.BLOCKING:
        return runner.ExecutionOutcome.RUN_ERROR not in finding
    return False


def _ranked_path[Value](finding: Mapping[str, Value], locations: list[_LocationRange]) -> str | None:
    if locations:
        return locations[0]["path"]
    display = finding.get("location")
    if not isinstance(display, str) or not display:
        return None
    first = display.split(";", 1)[0].strip()
    path, separator, _line = first.rpartition(":")
    return path if separator else first


def _worklist_paths(checks: Iterable[CheckResult]) -> set[str]:
    paths = set()
    for check in checks:
        for finding in check.finding_documents():
            kind = _finding_kind(finding, check.outcome)
            if _rankable_finding(finding, kind):
                path = _ranked_path(finding, _map_locations(finding))
                if path:
                    paths.add(path)
    return paths


_WORKLIST_HISTORY_BUDGET_SECONDS = 60.0


def _file_churn(repository: Repository, file: str, revision: str | None) -> int | None:
    """Count complete rename-following Git history for one literal path."""
    command = f"git --literal-pathspecs log --follow --format=%H -- {file}"
    result = repository.run(
        ["--literal-pathspecs", "log", "--follow", "--format=%H",
         *([revision] if revision else []), "--", file], command,
    )
    if result.output_truncated:
        raise GateError(f"{command}: expected complete output, got truncated output")
    return len(result.stdout_text.splitlines()) or None


def measure_worklist_churn(root: Path, revision: str | None, checks: Iterable[CheckResult]) -> _WorklistChurn:
    """Save the same file churn used by worklist for later standalone map projection."""
    repository = Repository(root, limits=runner.RunLimits(
        budget_seconds=_WORKLIST_HISTORY_BUDGET_SECONDS, capture_limit=None,
    ))
    files: dict[str, int | None] = {}
    errors: dict[str, str] = {}
    for path in sorted(_worklist_paths(checks)):
        try:
            files[path] = _file_churn(repository, path, revision)
        except GateError as error:
            errors[path] = str(error)
    return {"files": files, "errors": errors}


def _attach_findings(files: dict[str, MapFile], check: str, findings: list[_MapFinding]) -> None:
    for row in findings:
        for path, locations in locations_by(row, lambda path: path).items():
            _finding_rows(_file_node(files, path), check).append(located_row(row, locations))


def _finding_rows(node: MapFile | _FunctionNode, check: str) -> list[_MapFinding]:
    return node["findings"].setdefault(check, {"status": "measured", "items": []})["items"]


def _function_node[Value](file: MapFile, row: Mapping[str, Value]) -> _FunctionNode:
    subject = _map_text(row, ResultField.SUBJECT)
    start, end = _map_integer(row, "start_line"), _map_integer(row, "end_line")
    _require(condition=0 < start <= end, field="function location")
    return _file_functions(file).setdefault((start, end, subject), _FunctionNode(
        subject=subject, start_line=start, end_line=end, crap={}, findings={},
    ))


def _unresolved(checks: list[_MapCheck]) -> list[JsonObject]:
    return [
        {"check": check["id"], "edge": edge}
        for check in checks
        for edge in _map_list(
            check["measurement"].get(ResultField.UNRESOLVED, []), dict, "measurement.unresolved",
        )
    ]


def _map_graph_paths(check: _MapCheck) -> list[str]:
    paths = check["measurement"].get(GRAPH_MODULES_FIELD, [])
    return _map_list(paths, str, "measurement.modules")


def _unknown_crap(checks: list[_MapCheck]) -> dict[str, JsonObject]:
    missing: dict[str, JsonObject] = {}
    for check in checks:
        if not _declares_measurement(check, ResultField.FUNCTION_MEASUREMENTS):
            continue
        reason = check["reason"] if _measurement_failed(check) else None
        missing[check["id"]] = _map_missing(reason or "no function measurement in result for this node")
    return missing


def _node_overlays(node: MapFile | _FunctionNode, adapters: dict[str, PolicyAdapter | None]) -> None:
    clones: list[JsonObject] = [
        {"check": check, **mapping(item, "map finding")}
        for check, overlay in node["findings"].items()
        if (adapter := adapters[check]) is not None and adapter.reports_clone_groups
        for item in overlay["items"]
    ]
    node["clone_groups"] = (
        _map_missing("no located evidence in result for this node")
        if not clones else {"status": "measured", "items": clones}
    )


def _overlaps(location: _LocationRange, function: _FunctionNode) -> bool:
    start, end = location.get("start_line"), location.get("end_line")
    if start is None or end is None:
        return False
    return start <= function["end_line"] and end >= function["start_line"]


def _function_findings(file: MapFile, function: _FunctionNode) -> None:
    for check, overlay in file["findings"].items():
        for row in overlay["items"]:
            locations = [location for location in row["locations"] if _overlaps(location, function)]
            if locations:
                _finding_rows(function, check).append(located_row(row, locations))


def _inapplicable_crap(
    name: str | None, classes: Mapping[str, _ClassReport], checks: Iterable[str],
) -> dict[str, JsonObject]:
    if name is None or name not in classes:
        return {}
    return {
        check: {"status": "not applicable", _REASON_FIELD: f"class {name} does not take check {check}"}
        for check in checks if check not in classes[name]["checks"]
    }


def _finish_files(files: dict[str, MapFile], source: _MapInput) -> None:
    missing = _unknown_crap(source.checks)
    adapters = {check["id"]: check.get("map_adapter") for check in source.checks}
    classes = source.classes or {}
    for file in files.values():
        inapplicable = _inapplicable_crap(file.get("class"), classes, missing)
        file["crap"] = {**missing, **file["crap"], **inapplicable}
        file["finding_counts"] = node_finding_counts(file)
        _node_overlays(file, adapters)
        by_span = _file_functions(file)
        functions = [by_span[span] for span in sorted(by_span)]
        file["functions"] = functions
        for function in functions:
            function["crap"] = {**missing, **function["crap"], **inapplicable}
            _function_findings(file, function)
            _node_overlays(function, adapters)
        _finish_history(file, functions, source.history)


HOTSPOT_FORMULA = {
    _FILE_FIELD: "revisions * sum(function complexity)",
    _FUNCTION_FIELD: "revisions * complexity",
}
_REVISIONS_FIELD = "revisions"
CHURN_FIELDS = (_REVISIONS_FIELD, ResultField.ADDED, "deleted")
_HISTORY_SOURCE = "history"


def _churn_overlay[Value](row: Mapping[str, Value]) -> JsonObject:
    counts = {key: _map_integer(row, key) for key in CHURN_FIELDS}
    _require(
        condition=all(type(value) is int and value >= 0 for value in counts.values()),
        field="history churn counts",
    )
    return {"status": "measured", **counts}


def _history_measurement(document: JsonObject) -> JsonObject:
    if "history" not in document:
        return {"status": "not measured", _REASON_FIELD: "no history measurement in result"}
    report = mapping(document["history"], "history report")
    _require(condition=report.get("status") in ("measured", "not measured"), field="history status")
    if report["status"] == "not measured":
        _require(condition=isinstance(report.get(_REASON_FIELD), str), field="history reason")
    return report


def _attach_history(files: dict[str, MapFile], measurement: JsonObject) -> None:
    if measurement["status"] == "not measured":
        return
    churn = mapping(measurement["files"], "history files")
    for path, row in churn.items():
        if path in files:
            files[path]["churn"] = _churn_overlay(mapping(row, "history file"))
    for row in _map_list(measurement["functions"], dict, "history functions"):
        path = _map_text(row, ResultField.PATH)
        if path not in files:
            continue
        node = _function_node(files[path], row)
        node["churn"] = {**_churn_overlay(row), "stopped": row["stopped"]}


def _function_complexity(node: _FunctionNode) -> int | None:
    for row in node["crap"].values():
        if row["status"] == "measured":
            return _map_integer(mapping(row["measurement"], "function measurement"), _COMPLEXITY_FIELD)
    return None


def _hotspot(churn: JsonObject, complexity: int | None) -> JsonObject:
    if churn["status"] == "not measured":
        return dict(churn)
    if complexity is None:
        return _map_missing("no function complexity in result for this node")
    return {"status": "measured", "score": _map_integer(churn, _REVISIONS_FIELD) * complexity}


def _finish_history(file: MapFile, functions: list[_FunctionNode], history: JsonObject) -> None:
    if history["status"] == "measured":
        file.setdefault("churn", _churn_overlay(dict.fromkeys(CHURN_FIELDS, 0)))
        missing = _map_missing("no function history in result for this node")
    else:
        missing = _map_missing(_map_text(history, _REASON_FIELD))
        file["churn"] = missing
    complexities = []
    for node in functions:
        node.setdefault("churn", missing)
        complexity = _function_complexity(node)
        node["hotspot"] = _hotspot(node["churn"], complexity)
        if complexity is not None:
            complexities.append(complexity)
    file["hotspot"] = _hotspot(file["churn"], sum(complexities) if complexities else None)


def _graph_edges(checks: list[_MapCheck]) -> list[JsonObject]:
    """Use the greatest count per occurrence across overlapping graph reports."""
    occurrences: Counter[tuple[str, str, int, str]] = Counter()
    for check in checks:
        rows = _map_list(check["measurement"][GRAPH_EDGES_FIELD], dict, "measurement.edges")
        edge_counts: Counter[tuple[str, str, int, str]] = Counter()
        for row in rows:
            source, target, kind = (_map_text(row, key) for key in ("source", "target", "kind"))
            edge_counts[source, target, _map_integer(row, ResultField.LINE), kind] += 1
        occurrences |= edge_counts
    pair_counts: Counter[tuple[str, str]] = Counter()
    for (left, right, _, _), count in occurrences.items():
        pair_counts[left, right] += count
    return [{_GRAPH_SOURCE_FIELD: _MODULE_GRAPH_SOURCE, "from": left, "to": right, "count": count}
            for (left, right), count in sorted(pair_counts.items())]


def _map_edges(checks: list[_MapCheck], history: JsonObject) -> MapEdges:
    measured = []
    missing = []
    for check in checks:
        if not _declares_measurement(check, "edges"):
            continue
        if _graph_edges_missing(check):
            missing.append(f"{check['id']}: {_graph_omission_reason(check)}")
        else:
            measured.append(check)
    graph_edges = _graph_edges(measured)
    reason = ", ".join(missing) or "no graph checks in the saved result"
    return {
        "edges": [*_history_edges(history), *graph_edges],
        "module_graph_edges": graph_edges if measured else _map_missing(reason),
    }


def _history_edges(measurement: JsonObject) -> list[JsonObject]:
    if measurement["status"] == "not measured":
        return []
    edges = []
    for row in _map_list(measurement["coupling"], dict, "history coupling"):
        _require(
            condition=all(isinstance(row[key], str) for key in ("left", "right")), field="history edge paths"
        )
        degree = _map_integer(row, "degree")
        _require(condition=0 <= degree <= 100, field="history degree")
        shared = row["shared_revisions"]
        _require(condition=type(shared) is int and shared > 0, field="history shared revisions")
        edges.append({**row, _GRAPH_SOURCE_FIELD: "history"})
    return edges


_DERIVED_OWNERSHIP: Final[JsonObject] = {"status": "derived", RULE_FIELD: "top-level folder"}


def _map_owners(checks: list[_MapCheck]) -> dict[str, str] | None:
    for check in checks:
        value = check["measurement"].get(ResultField.OWNERS)
        if value is not None:
            owners = mapping(value, "measurement.owners")
            return {path: _map_text(owners, path) for path in owners}
    return None


def _derive_module_owners(paths: Iterable[str]) -> dict[str, str]:
    """Assign paths to top-level folders, using root for top-level files."""
    owners = {}
    for path in paths:
        folder, separator, _ = path.partition("/")
        owners[path] = folder if separator else "root"
    return owners


def _inventory_code_paths(inventory: list[JsonObject]) -> set[str]:
    paths: set[str] = set()
    for row in inventory:
        path = _map_text(row, ResultField.PATH)
        code = row.get("code")
        if not isinstance(code, bool):
            raise ValueError(f"invalid or missing inventory.code for {path!r}")
        if code and row.get(ResultField.KIND) != "gitlink":
            paths.add(path)
    return paths


def _module_findings(
    owners: dict[str, str], findings: dict[str, list[_MapFinding]],
) -> dict[str | None, list[_MapFinding]]:
    by_module: dict[str | None, list[_MapFinding]] = defaultdict(list)
    for rows in findings.values():
        for row in rows:
            for owner in {owners.get(location["path"]) for location in row["locations"]}:
                by_module[owner].append(row)
    return by_module


def _module_files(
    files: dict[str, MapFile], source: _MapInput,
) -> dict[str | None, list[MapFile]]:
    by_module: dict[str | None, list[MapFile]] = defaultdict(list)
    for path in sorted(files):
        by_module[source.owners.get(path)].append(files[path])
    if not by_module and source.ownership == _DERIVED_OWNERSHIP:
        by_module[None] = []
    return by_module


def _module_size(files: list[MapFile]) -> JsonObject:
    text_lines = [_map_integer(file, "lines") for file in files if file.get(ResultField.KIND) == "text"]
    return {
        "status": "measured", "files": len(files), "text_files": len(text_lines), "lines": sum(text_lines),
    }


def _graph_module_interfaces(
    check: _MapCheck, undeclared: JsonObject,
) -> tuple[dict[str, JsonObject], JsonObject]:
    measurement = check["measurement"]
    if check["execution"] != "not_run" and ResultField.MODULE_INTERFACES in measurement:
        rows = mapping(
            measurement[ResultField.MODULE_INTERFACES], f"measurement.{ResultField.MODULE_INTERFACES}",
        )
        return {
            name: {"status": "measured", **mapping(row, f"module interface for {name!r}")}
            for name, row in rows.items()
        }, undeclared
    if _measurement_failed(check):
        return {}, _map_missing(_check_reason(check))
    if ResultField.OWNERS in measurement:
        return {}, _map_missing("no interface width in the saved result")
    return {}, undeclared


def _map_module_interfaces(source: _MapInput) -> tuple[dict[str, JsonObject], JsonObject]:
    undeclared = _map_missing("no declared entry points")
    if source.survey:
        return {}, undeclared
    graph_id = "module-graph"
    for check in source.checks:
        if check["id"] == graph_id:
            return _graph_module_interfaces(check, undeclared)
    if any(row["check"] == graph_id for row in _not_selected(source.checks, source.layers)):
        return {}, _map_missing("not selected")
    return {}, undeclared


def _map_modules(
    files: dict[str, MapFile],
    findings: dict[str, list[_MapFinding]],
    source: _MapInput,
    edges: ModuleGraphEdges,
    definitions: Mapping[str | None, JsonObject],
) -> list[MapModule]:
    by_module = _module_findings(source.owners, findings)
    incoming = _incoming_modules(edges, source.owners) if isinstance(edges, list) else {}
    by_name = _module_files(files, source)
    names = sorted(by_name, key=lambda name: (name is None, name or ""))
    interfaces, missing_interface = _map_module_interfaces(source)
    return [
        MapModule(
            name=name if name is not None else "unassigned",
            assigned=name is not None,
            ownership=source.ownership.copy(),
            size=_module_size(by_name[name]),
            interface=interfaces.get(name or "", missing_interface).copy(),
            fan_in=_module_fan_in(name, edges, incoming, definitions, survey=source.survey),
            public_definitions=definitions.get(name, _public_definitions(())),
            finding_counts=finding_counts(by_module[name]),
            files=by_name[name],
        )
        for name in names
    ]


def _incoming_modules(edges: list[JsonObject], owners: dict[str, str]) -> dict[str, set[str]]:
    incoming: dict[str, set[str]] = defaultdict(set)
    for edge in edges:
        source = owners.get(_map_text(edge, "from"))
        target = owners.get(_map_text(edge, "to"))
        if source is not None and target is not None and source != target:
            incoming[target].add(source)
    return incoming


def _module_fan_in(
    name: str | None, edges: ModuleGraphEdges, incoming: dict[str, set[str]],
    definitions: Mapping[str | None, JsonObject], *, survey: bool,
) -> JsonObject:
    if isinstance(edges, dict) and (not survey or name in definitions):
        return edges.copy()
    modules = sorted(incoming.get(name, ())) if name is not None else []
    return {"status": "measured", "modules": modules}


def _module_public_definitions(rows: list[tuple[str, JsonObject]]) -> JsonObject:
    missing = sorted({check for check, row in rows if "public" not in row})
    if missing:
        return _map_missing(f"no public-name rule for {', '.join(missing)}")
    names = []
    for _, row in rows:
        if row.get("public") is True:
            path = _map_text(row, ResultField.PATH)
            names.append(_map_text(row, ResultField.SUBJECT).removeprefix(f"{path}:"))
    return _public_definitions(names)


def _public_definitions(names: Iterable[str]) -> JsonObject:
    ordered = sorted(set(names))
    return {"status": "measured", "names": ordered, "count": len(ordered)}


def _inventory_lines(row: JsonObject, path: str, kind: str) -> int | None:
    lines = row.get("lines")
    field = f"inventory.lines for {path!r}"
    valid = type(lines) is int and lines >= 0 if kind == "text" else "lines" in row and lines is None
    _require(condition=valid, field=field)
    return optional_field(lines, int, field)


def _attach_inventory(
    files: dict[str, MapFile], inventory: list[JsonObject], *, survey: bool,
) -> None:
    kinds = {"text", "binary", "gitlink", "not_regular"}
    if survey:
        kinds.add("unmeasured")
    for row in inventory:
        path = _map_text(row, ResultField.PATH)
        kind = row.get(ResultField.KIND)
        if not isinstance(kind, str) or kind not in kinds:
            raise ValueError(f"invalid or missing inventory.kind for {path!r}")
        file = _file_node(files, path)
        class_field = f"inventory.class for {path!r}"
        _require(condition="class" in row, field=class_field)
        file["class"] = optional_field(row["class"], str, class_field)
        file["lines"] = _inventory_lines(row, path, kind)
        file[ResultField.KIND] = kind


def _map_tree(
    source: _MapInput, findings: dict[str, list[_MapFinding]], edges: ModuleGraphEdges,
    survey_definitions: Mapping[str, list[str] | None] | None,
) -> list[MapModule]:
    files: dict[str, MapFile] = {}
    function_rows: dict[str | None, list[tuple[str, JsonObject]]] = defaultdict(list)
    owners = source.owners
    for path in [*source.changed_paths, *owners]:
        _file_node(files, path)
    _attach_inventory(files, source.inventory, survey=source.survey)
    for check in source.checks:
        _attach_findings(files, check["id"], findings[check["id"]])
        for path in _map_graph_paths(check):
            _finding_rows(_file_node(files, path), check["id"])
        selection = mapping(check.get("selection", {}), "selection")
        selected = selection.get("selected", {})
        for path in mapping(selected, "selection.selected"):
            _file_node(files, path)
        if _declares_measurement(check, ResultField.FUNCTION_MEASUREMENTS):
            _attach_function_measurements(files, check, owners, function_rows)
    _attach_history(files, source.history)
    _finish_files(files, source)
    definitions = _map_public_definitions(owners, function_rows, survey_definitions)
    return _map_modules(files, findings, source, edges, definitions)


def _attach_function_measurements(
    files: dict[str, MapFile], check: _MapCheck, owners: Mapping[str, str],
    function_rows: dict[str | None, list[tuple[str, JsonObject]]],
) -> None:
    key = check["id"]
    rows = _map_list(
        check["measurement"].get(ResultField.FUNCTION_MEASUREMENTS), dict, "measurement.function_measurements"
    )
    for row in rows:
        counts = mapping(row["measurement"], "function CRAP measurement")
        _require(condition=type(row["value"]) in (int, float), field="function CRAP value")
        _require(condition=type(counts["cc"]) is int, field="function complexity")
        coverage = _map_number(counts, "coverage")
        _require(condition=0 <= coverage <= 1, field="function coverage")
        _require(condition=type(row.get("public", False)) is bool, field="function public flag")
        path = _map_text(row, ResultField.PATH)
        file = _file_node(files, path)
        node = _function_node(file, row)
        node["crap"][key] = {"status": "measured", **row}
        file["crap"][key] = {"status": "measured"}
        function_rows[owners.get(path)].append((key, row))


def _map_public_definitions(
    owners: Mapping[str, str], function_rows: Mapping[str | None, list[tuple[str, JsonObject]]],
    survey_definitions: Mapping[str, list[str] | None] | None,
) -> dict[str | None, JsonObject]:
    if survey_definitions is None:
        return {name: _module_public_definitions(rows) for name, rows in function_rows.items()}
    return _survey_public_definitions(owners, survey_definitions)


def _survey_public_definitions(
    owners: Mapping[str, str], observations: Mapping[str, list[str] | None],
) -> dict[str | None, JsonObject]:
    by_module: dict[str | None, list[list[str] | None]] = defaultdict(list)
    for path, names in observations.items():
        by_module[owners.get(path)].append(names)
    result: dict[str | None, JsonObject] = {}
    for name, sources in by_module.items():
        names = []
        for source in sources:
            if source is None:
                result[name] = _map_missing("public definitions unavailable for some sources")
                break
            names.extend(source)
        else:
            result[name] = _public_definitions(names)
    return result


def _clone_groups(checks: list[_MapCheck]) -> list[JsonObject]:
    return [
        dict(check=check["id"], finding=row, kind=_finding_kind(row, check["outcome"]))
        for check in checks
        if (adapter := check.get("map_adapter")) is not None and adapter.reports_clone_groups
        for row in check["findings"]
    ]


def _map_run_fields(document: JsonObject) -> JsonObject:
    scope = _map_text(document, "scope")
    fields = ("repository", "revision", "dirty", "policy_sha256", "decision", "state", "base",
              "resolved_base", "diff_base", "policy_diff_bases", "widening_reasons")
    run: JsonObject = {
        **{field: document.get(field) for field in fields},
        "result_scope": scope,
        "scope": CheckScope.MAP_NAMES[scope],
    }
    if _GUIDANCE_FIELD in document:
        run[_GUIDANCE_FIELD] = document[_GUIDANCE_FIELD]
    return run


@dataclass(frozen=True)
class _MapInput:
    survey: bool
    run: JsonObject
    classes: dict[str, _ClassReport] | None
    checks: list[_MapCheck]
    owners: dict[str, str]
    ownership: JsonObject
    inventory: list[JsonObject]
    layers: list[JsonObject]
    history: JsonObject
    changed_paths: list[str]
    active_layer: str | None
    worklist_churn: JsonObject | None


def _map_inventory(checks: list[_MapCheck]) -> list[JsonObject]:
    for check in checks:
        if check["id"] == Builtin.INVENTORY:
            return _map_list(check["measurement"].get(Builtin.INVENTORY), dict, "measurement.inventory")
    return []


def _map_ownership(
    document: JsonObject, inventory: list[JsonObject], checks: list[_MapCheck], *, survey: bool,
) -> tuple[dict[str, str], JsonObject]:
    if survey:
        surveyed = (_map_text(row, ResultField.PATH) for row in inventory)
        return _derive_module_owners(surveyed), _DERIVED_OWNERSHIP
    owners = _map_owners(checks)
    if owners is not None:
        return owners, {"status": "measured"}
    paths = {path for check in checks for path in _map_graph_paths(check)}
    return _derive_module_owners(paths | _inventory_code_paths(inventory)), _DERIVED_OWNERSHIP


def _read_map_input(
    document: JsonObject, adapters: Mapping[str, PolicyAdapter],
    survey_definitions: Mapping[str, list[str] | None] | None,
) -> _MapInput:
    active = document.get("active_layer")
    if active is not None and not isinstance(active, str):
        raise ValueError("invalid active_layer")
    survey = survey_definitions is not None
    checks = _map_validate(document, adapters, survey=survey)
    inventory = _map_inventory(checks)
    owners, ownership = _map_ownership(document, inventory, checks, survey=survey)
    return _MapInput(
        survey=survey,
        classes=_map_classes(document),
        checks=checks,
        owners=owners,
        ownership=ownership,
        inventory=inventory,
        layers=_map_list(document.get("layers", []), dict, "layers"),
        history=_history_measurement(document),
        run=_map_run_fields(document),
        changed_paths=_map_list(document.get("changed_paths") or [], str, "changed_paths"),
        active_layer=active,
        worklist_churn=(mapping(document["worklist_churn"], "worklist_churn")
                        if "worklist_churn" in document else None),
    )


def _plan_churn(source: _MapInput) -> tuple[dict[str, int], JsonObject]:
    if source.worklist_churn is not None:
        evidence = source.worklist_churn
        files = mapping(evidence["files"], "worklist_churn.files")
        return {path: _map_integer(files, path) for path in files if files[path] is not None}, dict(
            source="worklist", errors=mapping(evidence["errors"], "worklist_churn.errors"),
        )
    history = source.history
    if history["status"] == "measured":
        files = mapping(history["files"], "history files")
        return {path: _map_integer(mapping(row, "history file"), _REVISIONS_FIELD)
                for path, row in files.items()}, dict(source=_HISTORY_SOURCE, range=history.get("range"))
    return {}, dict(source=None, reason=history["reason"])


def _plan_ranked_item(
    check: _MapCheck, row: _MapFinding, churn: dict[str, int],
) -> _WorklistRow | None:
    finding = row["finding"]
    subject = finding.get(ResultField.SUBJECT)
    if not isinstance(subject, str) or not _rankable_finding(finding, row["kind"]):
        return None
    path = _ranked_path(finding, row["locations"])
    if path is None or (count := churn.get(path)) is None:
        return None
    location = finding.get("location")
    return _WorklistRow(
        check["id"], subject, count,
        _map_number(finding, "value"), location if isinstance(location, str) else path,
    )


def _plan_rankings(
    check: _MapCheck, rows: list[_MapFinding], churn: dict[str, int],
) -> list[_WorklistRow]:
    return _rank_worklist_rows([
        item for row in rows if (item := _plan_ranked_item(check, row, churn)) is not None
    ])


def _plan_failed_check(identifier: str, check: _MapCheck | None, layer: JsonObject) -> bool:
    failing = _map_list(layer.get("failing", []), str, "layers.failing")
    return identifier in failing or (check is not None and not check["satisfied"])


def _plan_debt(identifier: str, counts: dict[str, int], layer: JsonObject) -> int:
    """Read a check's debt from the layer ledger, or from its findings when the ledger has no count."""
    ledger = mapping(layer.get("findings", {}), "layers.findings")
    return _map_integer(ledger, identifier) if identifier in ledger else counts[ResultField.BLOCKING]


def _plan_status_reason(
    identifier: str, check: _MapCheck | None, *,
    required: bool, unexplained_failure: bool, debt: int,
) -> PlanReason | None:
    if not required:
        return None
    if check is None:
        return PlanReason(kind="not measured", count=0,
                          reason=f"not selected. Run check --only {identifier} or check --full.")
    if _measurement_failed(check):
        return PlanReason(kind="not measured", count=0, reason=_check_reason(check))
    if unexplained_failure:
        return PlanReason(kind="check failure", count=debt, reason=_check_reason(check))
    return None


def _plan_reasons(
    identifier: str, check: _MapCheck | None, counts: dict[str, int], layer: JsonObject,
) -> list[PlanReason]:
    blocking = counts[ResultField.BLOCKING]
    debt = _plan_debt(identifier, counts, layer)
    reasons = []
    if blocking:
        reasons.append(PlanReason(kind=ResultField.BLOCKING, count=debt, reason="blocking findings"))
    failed = _plan_failed_check(identifier, check, layer)
    unmeasured = _map_list(layer.get("unmeasured", []), str, "layers.unmeasured")
    status = _plan_status_reason(
        identifier, check, required=bool(reasons) or failed or identifier in unmeasured,
        unexplained_failure=failed and not blocking, debt=debt,
    )
    if status is not None:
        reasons.append(status)
    return reasons


_PLAN_TOP_ITEMS = 5


@dataclass(frozen=True)
class _PlanEvidence:
    checks: dict[str, _MapCheck]
    counts: dict[str, dict[str, int]]
    ranked: dict[str, list[_WorklistRow]]


def _plan_entries(identifiers: Iterable[str], layer: JsonObject, evidence: _PlanEvidence) -> list[PlanCheck]:
    entries: list[PlanCheck] = []
    empty_counts = finding_counts(())
    for identifier in identifiers:
        counts = evidence.counts.get(identifier, empty_counts)
        reasons = _plan_reasons(identifier, evidence.checks.get(identifier), counts, layer)
        if reasons:
            entries.append({
                "check": identifier,
                "count": sum(reason["count"] for reason in reasons),
                "reasons": reasons,
                "top_items": [{**mapping(row.to_json(), "plan.layers.checks.top_items")}
                              for row in evidence.ranked.get(identifier, [])[:_PLAN_TOP_ITEMS]],
            })
    return entries


def _layer_worklist(identifiers: Iterable[str], evidence: _PlanEvidence) -> list[RankedMapRow]:
    rows = [row for identifier in identifiers for row in evidence.ranked.get(identifier, [])]
    return [{**mapping(row.to_json(), "plan.layers.worklist")} for row in _rank_worklist_rows(rows)]


class _MapPlan(TypedDict):
    active_layer: str | None
    layers: list[PlanLayer]
    churn: JsonObject
    unlayered_checks: list[PlanCheck]


def _plan_layer(
    layer: JsonObject, identifiers: list[str], evidence: _PlanEvidence, *,
    active: str | None, after_active: bool,
) -> PlanLayer:
    name = _map_text(layer, ResultField.NAME)
    issues = _plan_entries(identifiers, layer, evidence)
    if name == active:
        return PlanLayer(
            name=name, status="active", checks=issues,
            worklist=_layer_worklist(set(identifiers), evidence),
        )
    status = "waiting" if issues or after_active else "done"
    return PlanLayer(name=name, status=status, checks=issues)


def _plan_layers(source: _MapInput, evidence: _PlanEvidence) -> tuple[list[PlanLayer], set[str]]:
    layers: list[PlanLayer] = []
    assigned: set[str] = set()
    after_active = False
    for layer in source.layers:
        identifiers = _map_list(layer["checks"], str, "layers.checks")
        assigned.update(identifiers)
        row = _plan_layer(layer, identifiers, evidence, active=source.active_layer, after_active=after_active)
        layers.append(row)
        after_active |= row["status"] == "active"
    return layers, assigned


def _map_plan(source: _MapInput, findings: dict[str, list[_MapFinding]]) -> _MapPlan:
    churn, churn_report = _plan_churn(source)
    checks = {row["id"]: row for row in source.checks}
    evidence = _PlanEvidence(
        checks=checks,
        counts={identifier: finding_counts(rows) for identifier, rows in findings.items()},
        ranked={identifier: _plan_rankings(check, findings[identifier], churn)
                for identifier, check in checks.items()},
    )
    layers, assigned = _plan_layers(source, evidence)
    unlayered = (identifier for identifier in checks if identifier not in assigned)
    return {
        "active_layer": source.active_layer, "layers": layers, "churn": churn_report,
        "unlayered_checks": _plan_entries(unlayered, {}, evidence),
    }


def _map_finding_summary(findings: dict[str, list[_MapFinding]]) -> JsonObject:
    totals: dict[str, dict[str, int]] = {}
    unlocated: list[JsonObject] = []
    for check, rows in findings.items():
        totals[check] = {"total": len(rows), **finding_counts(rows)}
        unlocated.extend(
            {"check": check, **mapping(row, "map finding")} for row in rows if not row["locations"]
        )
    return {"finding_totals": totals, "unlocated_findings": unlocated}


def _map_check_reports(checks: list[_MapCheck], layers: list[JsonObject]) -> MapChecks:
    omissions = _omissions(checks, layers)
    return {
        "not_run": omissions["not_run"],
        "not_measured": omissions["not_measured"],
        "failed_checks": [check["id"] for check in checks if not check["satisfied"]],
        "checks": [
            dict(id=check["id"], adapter=check["adapter"], execution=check["execution"],
                 outcome=check["outcome"], satisfied=check["satisfied"], reason=check["reason"])
            for check in checks
        ],
    }


def _change_check_bases(source: _MapInput) -> dict[str, str]:
    match source.run["diff_base"]:
        case {"commit": str() as commit}:
            return {
                check["id"]: commit for check in source.checks
                if (adapter := check.get("map_adapter")) is not None and adapter.change_check
            }
    return {}


def _require_verdicts(document: JsonObject, success_decisions: Mapping[str, str]) -> None:
    """Refuse a run document whose decision or state is not a known verdict."""
    verdicts = {*success_decisions, runner.ExecutionOutcome.RUN_ERROR, runner.REJECTED}
    if _map_text(document, "decision") not in verdicts:
        raise ValueError("invalid decision")
    state = document.get("state")
    _require(condition=isinstance(state, str) and state in verdicts, field="state")


class _RepositoryMapError(UsageError, ValueError):
    """A map validation failure that the CLI reports as a command error."""


def _map_class_overlay(source: _MapInput) -> JsonObject:
    if source.survey:
        return _map_missing("survey has no policy")
    if source.classes is None:
        return _map_missing("no class table in result")
    return {"status": "measured", "items": mapping(source.classes, "map classes")}


def project_repository_map(
    result: str, success_decisions: Mapping[str, str], *, adapters: Mapping[str, PolicyAdapter],
    survey_definitions: Mapping[str, list[str] | None] | None = None,
) -> JsonObject:
    """Validate a run document and project its recorded evidence."""
    try:
        document = mapping(load_json(result), "check result")
        _require_verdicts(document, success_decisions)
        parsed = _read_map_input(document, adapters, survey_definitions)
        checks, layers, history = parsed.checks, parsed.layers, parsed.history
        findings = {
            check["id"]: [
                _MapFinding(finding=finding, kind=_finding_kind(finding, check["outcome"]),
                            locations=_map_locations(finding))
                for finding in check["findings"]
            ]
            for check in checks
        }
        edges = _map_edges(checks, history)
        if survey_definitions is not None and not survey_definitions:
            edges["module_graph_edges"] = []
        reports = _map_check_reports(checks, layers)
        plan = _map_plan(parsed, findings)
        snapshot: JsonObject = {
            _SCHEMA_FIELD: "repo-map/3",
            "board_columns": board_column_definitions(),
            "survey": survey_definitions is not None,
            **parsed.run,
            "classes": _map_class_overlay(parsed),
            **mapping(reports, "map checks"),
            **_map_finding_summary(findings),
            "unresolved_edges": _unresolved(checks),
            "active_layer": parsed.active_layer,
            "layers": layers,
            "plan": mapping(plan, "map plan"),
            "clone_groups": _clone_groups(checks),
            Builtin.INVENTORY: parsed.inventory,
            "unreported_findings": _map_missing("check result does not establish measurement for this node"),
            **mapping(edges, "map edges"),
            "hotspot_formula": dict(HOTSPOT_FORMULA),
        }
        modules = _map_tree(parsed, findings, edges["module_graph_edges"], survey_definitions)
        snapshot["modules"] = array(modules, "map modules")
        relations = MapRelationInput(modules, edges, history)
        snapshot.update(mapping(derive_map(
            {**reports, "judged_from": _change_check_bases(parsed)},
            layers, plan["layers"], findings, relations,
        ), "derived map"))
        return snapshot
    except (KeyError, ValueError) as error:
        raise _RepositoryMapError(f"map: cannot project check result: {error}") from error


def _repository_map_with_rows[Value](snapshot: Mapping[str, Value]) -> JsonObject:
    """Validate the snapshot and add its rendered rows."""
    for module in _map_list(snapshot.get("modules"), dict, "modules"):
        ownership = mapping(module.get("ownership"), "module ownership")
        _require(
            condition=ownership in ({"status": "measured"}, _DERIVED_OWNERSHIP), field="module ownership",
        )
        size = mapping(module.get("size"), "module size")
        count_fields = ("files", "text_files", "lines")
        _require(condition=size.keys() == {"status", *count_fields}, field="module size fields")
        _require(condition=size["status"] == "measured", field="module size status")
        for key in count_fields:
            _require(condition=_map_integer(size, key) >= 0, field=f"module size {key}")
        interface = mapping(module.get(_MODULE_INTERFACE_FIELD), "module interface")
        if interface.get("status") == "not measured":
            _require(condition=interface.keys() == {"status", _REASON_FIELD}, field="module interface fields")
            _map_text(interface, _REASON_FIELD)
        else:
            _require(
                condition=interface.keys() == {"status", "entry_files", "files"},
                field="module interface fields",
            )
            _require(condition=interface["status"] == "measured", field="module interface status")
            entry_files, files = _map_integer(interface, "entry_files"), _map_integer(interface, "files")
            _require(condition=0 <= entry_files <= files, field="module interface counts")
        fan_in = mapping(module.get("fan_in"), "module fan_in")
        if fan_in.get("status") == "not measured":
            _require(condition=fan_in.keys() == {"status", _REASON_FIELD}, field="module fan_in fields")
            _map_text(fan_in, _REASON_FIELD)
        else:
            _require(condition=fan_in.keys() == {"status", "modules"}, field="module fan_in fields")
            _require(condition=fan_in["status"] == "measured", field="module fan_in status")
            modules = _map_list(fan_in["modules"], str, "module fan_in modules")
            _require(condition=modules == sorted(set(modules)), field="module fan_in module order")
        public_definitions = mapping(module.get("public_definitions"), "module public_definitions")
        if public_definitions.get("status") == "not measured":
            _require(condition=public_definitions.keys() == {"status", _REASON_FIELD},
                     field="module public_definitions fields")
            _map_text(public_definitions, _REASON_FIELD)
        else:
            _require(condition=public_definitions.keys() == {"status", "names", "count"},
                     field="module public_definitions fields")
            _require(condition=public_definitions["status"] == "measured",
                     field="module public_definitions status")
            names = _map_list(public_definitions["names"], str, "module public_definitions names")
            _require(condition=names == sorted(set(names)),
                     field="module public_definitions names")
            _require(condition=_map_integer(public_definitions, "count") == len(names),
                     field="module public_definitions count")
    validated = mapping(snapshot, "snapshot")
    rows = build_map_rows(validated)
    return {**validated, "rows": rows}


def _write_repository_map_document[Value](document: Mapping[str, Value], stream: TextIO) -> None:
    json.dump(document, stream, separators=(",", ":"), allow_nan=False)
    stream.write("\n")


def write_repository_map[Value](path: str, snapshot: Mapping[str, Value]) -> None:
    """Write a repository map to the requested path."""
    try:
        document = _repository_map_with_rows(snapshot)
        with Path(path).open("w", encoding="utf-8") as stream:
            _write_repository_map_document(document, stream)
    except OSError as error:
        raise UsageError(f"map: cannot write {path}: {error}") from error
    except ValueError as error:
        raise _RepositoryMapError(f"map: cannot write {path}: {error}") from error
