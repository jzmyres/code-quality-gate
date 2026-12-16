"""Check results, gate identity, consumer revision, and the decision rule."""
from __future__ import annotations

import json
import os
import sys
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from types import NoneType
from typing import (
    Final,
    Iterable,
    Literal,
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
from .files import (
    BUILTIN_RESULT_KINDS,
    CheckScope,
    CheckSelectionReport,
    FULL_SCOPE,
    PARTIAL_SCOPE,
    PREFLIGHT_SCOPE,
    ScopeReport,
    TARGETED_SCOPE,
    run_git,
    worklist_file_churn as worklist_file_churn,
)
from .graph_evidence import GRAPH_EDGES_FIELD, GRAPH_MODULES_FIELD, Extraction, SourceReadError
from .guidance import Guidance
from .json_input import field as json_field
from .json_input import JsonObject, JsonValue, load_json, mapping, optional_field
from .map_derived import LocationRange as _LocationRange
from .map_derived import MapFinding as _MapFinding
from .map_derived import MapFunction as _FunctionNode
from .map_derived import MapNode as _Node
from .map_derived import (
    CheckOmission, MapChecks, MapEdges, MapFile, MapModule, MapRelationInput, ModuleGraphEdges,
    PlanCheck, PlanLayer, PlanReason, RankedMapRow, derive_map,
    finding_counts, located_row, locations_by, node_finding_counts,
)
from .map_rows import board_column_definitions, build_map_rows
from .policy import (
    CHECKS_KEY,
    HYGIENE,
    INVENTORY,
    SCHEMA_KEY,
    LAYER_ORDER,
    REASON_FIELD,
    RATCHET_BUDGET_SECONDS,
    RULE_FIELD,
    TOOLS_FETCH,
    CheckDef,
    Config,
    GateError,
    PolicyAdapter,
    PolicyRecord,
    UnsupportedError,
    UsageError,
    policy_order,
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
    COMPLETED,
    EXECUTION_ERROR,
    EXECUTION_OUTCOMES,
    DiagnosticReport,
    Diagnostics,
    execution_outcome,
    mark_step,
)

PASS = "pass"
FAIL = "fail"
ERROR = EXECUTION_ERROR
_NOT_MEASURED = "not measured"
_SEVERITY = (ERROR, _NOT_MEASURED, FAIL)
NOT_APPLICABLE = "not_applicable"
SCHEMA_FIELD = SCHEMA_KEY
CHECKS_FIELD = CHECKS_KEY
_GUIDANCE_FIELD = "guidance"
OUTCOME_FIELD: Final = "outcome"
TESTS_FIELD = "tests"
_GRAPH_SOURCE_FIELD = "source"
_MODULE_GRAPH_SOURCE = "module_graph"
_COMPLEXITY_FIELD = "cc"
OWNERS_FIELD = "owners"
MODULE_INTERFACES_FIELD = "module_interfaces"
_MODULE_INTERFACE_FIELD: Final = "interface"


def change_cost_base(scope: CheckScope) -> str | None:
    """Serialize the reference used by change-cost measurements from a resolved check scope."""
    if scope.judged.base is not None:
        return scope.judged.base.commit
    policy_commits = {commit for commit, _ in scope.judged.policy_bases.values() if commit}
    if len(policy_commits) == 1 and scope.judged.error is None:
        return next(iter(policy_commits))
    return scope.commit


def change_cost_line(cost: dict[str, int | dict[str, str]]) -> str:
    """Render the measured nonzero counts on a single check output line."""
    fields = ", ".join(f"{name}={value}" for name, value in cost.items() if isinstance(value, int) and value)
    return f"check: change cost: {fields}".rstrip()


def budget_detail(
    reason: str,
    start: float,
    budget: float,
    *,
    already_detailed: bool = False,
) -> str:
    """Annotate an elapsed deadline failure with its configured and observed time."""
    if already_detailed and "deadline:" in reason:
        return reason
    elapsed = time.monotonic() - start
    return f"{reason} (timeout; deadline: {budget:g} seconds; elapsed: {elapsed:.3f} seconds)"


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


type FindingDocument = dict[str, object]
type ResultFinding = FindingResult | FindingDocument


def _finding_json(finding: ResultFinding) -> FindingDocument:
    return finding if isinstance(finding, dict) else finding.to_json()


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


class TestMemory(TypedDict):
    """Record the process-memory observation for one test case."""
    peak_rss_mib: float | None
    samples: int
    memory_reason: str | None


class WorkerMemory(TypedDict):
    """Record the memory observation for a single test worker."""
    worker_pid: int
    peak_rss_mib: float | None
    memory_reason: str | None


class MemorySummary(TypedDict):
    """Record a suite's peak measurements and participating processes."""
    peak_pss_mib: float | None
    peak_rss_mib: float | None
    processes_at_peak_pss: int | None
    processes_at_peak_rss: int | None
    memory_reason: str | None
    workers: list[WorkerMemory]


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


class TestResourceReport(TypedDict):
    """Report suite resources with the highest-cost test cases."""
    peak_pss_mib: float | None
    peak_rss_mib: float | None
    processes_at_peak_pss: int | None
    processes_at_peak_rss: int | None
    memory_reason: str | None
    workers: list[WorkerMemory]
    slowest_tests: list[TestResultRow]
    highest_memory_tests: list[TestResultRow]
    cpu_reason: str | None


class _SuiteReportFields(TypedDict, total=False):
    test_results: list[TestResultRow]
    test_resources: TestResourceReport


class _CheckReportFields(_SuiteReportFields, total=False):
    selection: CheckSelectionReport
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
    selection: NotRequired[CheckSelectionReport]
    definitions: NotRequired[Sequence[EdebugDefinition]]


class ReaderGap(NamedTuple):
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
    resolved_base: str | None = None
    declared_location_coverage: str = "none"
    reports_function_measurements: bool = False
    coverage_scored_functions: bool = False
    reader_gaps: tuple[ReaderGap, ...] = ()
    partial_evidence: Mapping[str, str] = field(default_factory=dict)
    ledger: tuple[LedgerEntry, ...] = ()
    graph: Extraction | None = None

    def is_satisfied(self) -> bool:
        """Resolve policy satisfaction from the explicit verdict or the recorded outcome."""
        if self.satisfied is not None:
            return self.satisfied
        return self.outcome in (PASS, NOT_APPLICABLE)

    def completed_with_verdict(self) -> bool:
        """Indicate whether execution produced a usable pass or fail measurement."""
        return self.execution == COMPLETED and self.outcome in (PASS, FAIL)

    def cause(self) -> str:
        """Name why the check reached its outcome, or the bare outcome when nothing else is recorded."""
        return (
            self.reason or self.diagnostics.error or f"execution {self.execution}, outcome {self.outcome}"
        )

    def _standing(self) -> str:
        """Tell a judge that could not run apart from one without evidence and one with a finding."""
        if self.outcome == ERROR or self.execution not in (COMPLETED, "not_run"):
            return ERROR
        return FAIL if self.outcome == FAIL else _NOT_MEASURED

    def severity(self) -> tuple[bool, int]:
        """Order failures: roots before consequences, then errors, unmeasured checks and findings."""
        return self.caused_by is not None, _SEVERITY.index(self._standing())

    def _remedy(self) -> str:
        """Return the command the cause names, or the one that repeats the check once the cause is gone."""
        if TOOLS_FETCH in self.cause():
            return TOOLS_FETCH
        scope = f"--only {self.id}" if self.kind == "check" else "--full"
        return f"python3 -I qg.py check {scope}"

    def gap_lines(self) -> list[str]:
        """Give a check without a verdict its cause and the one command to resolve it."""
        standing = self._standing()
        if standing == FAIL:
            return []
        return [f"{self.id}: {standing}: {self.cause()}", f"  Command: {self._remedy()}"]

    def is_measured(self) -> bool:
        """Indicate whether the check judged its inputs or had none to judge."""
        return self.completed_with_verdict() or self.outcome == NOT_APPLICABLE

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
            findings=[_finding_json(item) for item in self.findings],
            reason=self.reason,
            location_coverage=self._location_coverage(),
        )
        if self.tool is not None:
            document["tool"] = self.tool
        document = {**document, **self.report_fields}
        measurement = self.measurement
        if self.reports_function_measurements:
            measurement = {"function_measurements": [], **(measurement or {})}
        if measurement is not None:
            document["measurement"] = measurement
        return document

    def _location_coverage(self) -> str:
        coverage = self.declared_location_coverage
        if coverage == "complete" and _incomplete_locations(self):
            return "partial"
        return coverage


def _incomplete_locations(result: CheckResult) -> bool:
    return result.ratchet is not None and any(
        item.locations is None for item in result.ratchet.findings
    )


def _configured_layers(config: Config) -> dict[str, str]:
    """Index effective layer assignments for configured checks."""
    return {check.id: check.layer for check in config.checks.values() if check.layer is not None}


def _finding_accepted[Value](finding: Mapping[str, Value]) -> bool:
    return finding.get("accepted") is True and finding.get("expired") is not True


def _debt_mapping[Value](finding: Mapping[str, Value], outcome: str) -> bool:
    if _finding_accepted(finding):
        return False
    if finding.get(runner.EXECUTION_ERROR) is not None:
        return True
    blocking = finding.get(_BLOCKING)
    if isinstance(blocking, bool):
        return blocking
    return outcome == FAIL


def _debt_finding(finding: ResultFinding, outcome: str) -> bool:
    if not isinstance(finding, FindingResult):
        return _debt_mapping(finding, outcome)
    if finding.accepted and not finding.expired:
        return False
    return finding.error is not None or finding.blocking


def _accepted_finding(finding: ResultFinding, result: CheckResult) -> bool:
    if _debt_finding(finding, result.outcome):
        return False
    if isinstance(finding, FindingResult):
        if finding.expired:
            return False
        if finding.accepted:
            return True
        value: object = finding.value
    else:
        if finding.get("expired") is True:
            return False
        if _finding_accepted(finding):
            return True
        value = finding.get("value")
    threshold = result.threshold
    return (
        not isinstance(value, bool) and isinstance(value, (int, float))
        and not isinstance(threshold, bool) and isinstance(threshold, (int, float))
        and value > threshold
    )


def remaining_findings(result: CheckResult) -> list[FindingDocument]:
    """Count measured debt in a result without treating failed execution as a pass."""
    remaining = [item for item in result.findings if _debt_finding(item, result.outcome)]
    if not remaining and (result.execution, result.outcome) == (COMPLETED, FAIL):
        return [{SUBJECT_FIELD: "check", "message": result.reason}]
    return [_finding_json(item) for item in remaining]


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


@dataclass(frozen=True, kw_only=True)
class RatchetEvidence:
    """Carry completion metadata and source evidence alongside a ratchet decision."""
    execution: str = "completed"
    ratchet: RatchetResult | None = None
    measurement: Measurement | None = None
    diagnostics: Diagnostics | None = None
    reason: str | None = None


_DEFAULT_RATCHET_EVIDENCE = RatchetEvidence()


@dataclass(frozen=True, kw_only=True)
class RatchetRecord:
    """Bundle measured findings for threshold evaluation."""
    findings: list[Finding]
    measurement: Measurement | None = None


@dataclass(frozen=True, kw_only=True)
class CrapRecord:
    """Provide coverage findings for reporting and threshold evaluation."""
    findings: list[Finding]
    nouns: tuple[str, str]
    measurement: Measurement


@dataclass(frozen=True, kw_only=True)
class TestEvidence:
    """Hold the output, diagnostics and optional measurement used to explain a failed test command."""
    outcome: str = "fail"
    execution: str = "completed"
    diagnostics: Diagnostics | None = None
    measurement: Measurement | None = None
    combined: str | None = None
    report: bool = True


_DEFAULT_TEST_EVIDENCE = TestEvidence()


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


def layer_ledger(config: Config, results: list[CheckResult]) -> tuple[_LayerDebt, ...]:
    """Report current measured debt by policy layer."""
    assigned = _configured_layers(config)
    found: dict[str, int] = {}
    accepted: dict[str, int] = {}
    for result in results:
        if not result.is_measured():
            continue
        found[result.id] = len(remaining_findings(result))
        accepted[result.id] = sum(
            1 for finding in result.findings if _accepted_finding(finding, result)
        )
    counts = _LayerCounts(
        assigned=assigned, findings=found, accepted=accepted,
        unmeasured=assigned.keys() - found.keys(), failing=_failed_with_findings(results),
    )
    return tuple(_layer_row(name, counts=counts) for name in LAYER_ORDER)


def _failed_with_findings(results: list[CheckResult]) -> set[str]:
    return {result.id for result in results if result.findings and not result.is_satisfied()}


def active_layer(rows: tuple[_LayerDebt, ...]) -> _LayerDebt | None:
    """Choose the earliest ordered layer with debt."""
    return next((row for row in rows if row.debt), None)


LayerReport = TypedDict("LayerReport", {
    "active_layer": str | None,
    "layers": list[_LayerDebtReport],
}, total=False)


def layer_report(rows: tuple[_LayerDebt, ...]) -> LayerReport:
    """Serialize the ordered layer ledger and its active layer."""
    active = active_layer(rows)
    return {"active_layer": active.name if active is not None else None,
            "layers": [row.to_json() for row in rows]}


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
    resolved_base: str | None


def check_result(
    check: CheckDef,
    start: float | None,
    outcome: str,
    *,
    execution: str = COMPLETED,
    budget_seconds: int | None = None,
    **fields: Unpack[_CheckFields],
) -> CheckResult:
    """Initialize a standard adapter result from policy metadata and its execution fields."""
    descriptor = check.descriptor
    return CheckResult(
        id=check.id,
        kind="check",
        adapter=check.adapter,
        evidence=check.evidence,
        metric_version=check.metric_version,
        outcome=outcome,
        execution=execution,
        duration_seconds=time.monotonic() - start if start is not None else 0.0,
        budget_seconds=budget_seconds,
        threshold=check.threshold,
        declared_location_coverage=descriptor.location_coverage if descriptor is not None else "none",
        reports_function_measurements=descriptor is not None and descriptor.reports_function_measurements,
        coverage_scored_functions=descriptor is not None and descriptor.coverage_scored_functions,
        **fields,
    )


def evaluate_ratchet(
    findings: list[Finding],
    check: CheckDef,
    prefix: str,
) -> tuple[RatchetResult | None, str | None]:
    """Compare a check's findings with its effective numeric threshold."""
    assert check.threshold is not None
    mark_step("ratchet evaluation")
    try:
        return (
            evaluate(
                findings,
                criteria=RatchetCriteria(
                    threshold=check.threshold,
                    prefix=prefix,
                    adapter=check.adapter,
                    descriptor=check.descriptor,
                ),
            ),
            None,
        )
    except UnsupportedError as error:
        print(f"{prefix}: {error}", file=sys.stderr)
        return None, "unsupported"
    except GateError as error:
        print(f"{prefix}: {error}", file=sys.stderr)
        return None, "error"


def _ratchet_reason(
    ratchet: RatchetResult | None,
    reason: str | None,
    execution: str,
    start: float,
) -> str | None:
    if reason is None:
        outcome = ratchet.outcome if ratchet is not None else None
        if outcome not in (None, "pass"):
            return "ratchet findings did not satisfy the threshold"
        return reason
    if execution_outcome(execution).budget:
        return budget_detail(
            reason,
            start,
            RATCHET_BUDGET_SECONDS,
            already_detailed=True,
        )
    return reason


def ratchet_result(
    check: CheckDef,
    start: float,
    outcome: str,
    *,
    evidence: RatchetEvidence = _DEFAULT_RATCHET_EVIDENCE,
) -> CheckResult:
    """Publish measured findings together with the adapter's execution state."""
    ratchet = evidence.ratchet
    return check_result(
        check,
        start,
        outcome,
        execution=evidence.execution,
        budget_seconds=RATCHET_BUDGET_SECONDS,
        findings=ratchet.findings if ratchet is not None else [],
        satisfied=ratchet.satisfied if ratchet is not None else None,
        ratchet=ratchet,
        measurement=evidence.measurement,
        diagnostics=evidence.diagnostics or Diagnostics(),
        reason=_ratchet_reason(ratchet, evidence.reason, evidence.execution, start),
    )


def finish_ratchet(
    check: CheckDef,
    prefix: str,
    start: float,
    message: str | None,
    *,
    record: RatchetRecord,
) -> CheckResult:
    """Evaluate complete occurrence evidence and emit the pass summary when policy is satisfied."""
    ratchet, failure = evaluate_ratchet(record.findings, check, prefix)
    if ratchet is None:
        return ratchet_result(
            check, start, failure or runner.EXECUTION_ERROR, evidence=RatchetEvidence(reason=failure),
        )
    result = ratchet_result(
        check,
        start,
        ratchet.outcome,
        evidence=RatchetEvidence(ratchet=ratchet, measurement=record.measurement, reason=failure),
    )
    if message is not None and ratchet.satisfied:
        print(f"{prefix}: {message}", flush=True)
    return result


def finish_crap_ratchet(
    check: CheckDef,
    prefix: str,
    start: float,
    *,
    record: CrapRecord,
) -> CheckResult:
    """Check coverage scores against their threshold."""
    findings = record.findings
    noun = record.nouns[1] if len(findings) == 1 else record.nouns[0]
    result = finish_ratchet(
        check,
        prefix,
        start,
        f"{len(findings)} {noun} within threshold",
        record=RatchetRecord(findings=findings),
    )
    result.measurement = record.measurement
    return result


def refuse_sources(result: CheckResult, prefix: str, refusals: Sequence[str]) -> None:
    """Make a check whose reader refused a source file an error, keeping what it did measure."""
    if not refusals:
        return
    message = f"cannot read {'; '.join(refusals)}"
    print(f"{prefix}: {message}", file=sys.stderr)
    result.outcome = result.execution = ERROR
    result.satisfied = False
    result.reason = message
    result.diagnostics = tail_diagnostics([message], argv=None, exit_code=1)


def ratchet_error(
    check: CheckDef,
    start: float,
    prefix: str,
    error: Exception,
) -> CheckResult:
    """Publish a failed measurement with the underlying error as its reason."""
    message = f"cannot read {error}" if isinstance(error, SourceReadError) else str(error)
    print(f"{prefix}: {message}", file=sys.stderr)
    return ratchet_result(
        check,
        start,
        runner.EXECUTION_ERROR,
        evidence=RatchetEvidence(
            execution=runner.EXECUTION_ERROR, diagnostics=Diagnostics(error=message), reason=message,
        ),
    )


def configuration_error(
    check: CheckDef, start: float, prefix: str, error: Exception
) -> CheckResult:
    """The check could not measure because its configuration or input is unusable."""
    result = ratchet_error(check, start, prefix, error)
    result.configuration_error = not isinstance(error, SourceReadError)
    return result


def not_measured(check: CheckDef, start: float, prefix: str, reason: str) -> CheckResult:
    """Record why a check could not form a verdict from the available evidence."""
    print(f"{prefix}: not measured ({reason})", file=sys.stderr)
    return check_result(
        check, start, "unsupported", execution="not_run", satisfied=False, reason=reason,
    )


def _print_output(combined: str) -> None:
    if combined.strip():
        print(combined.rstrip(), file=sys.stderr)


@runtime_checkable
class TimedSpec(Protocol):
    """Define the budget interface shared by adapters that execute child processes."""
    @property
    def budget_seconds(self) -> int:
        """Expose the child time allowance in seconds for timeout diagnostics."""
        ...


class _TestFailureFields(TypedDict, total=False):
    findings: Sequence[ResultFinding]
    tests_ran: int | None
    tests_skipped: int | None
    configuration_error: bool
    evidence_path: Path | None


@dataclass(frozen=True, kw_only=True)
class TimedCheck:
    """Carry the check definition, start time and prefix needed to report a subprocess failure."""
    check: CheckDef
    spec: TimedSpec
    start: float
    prefix: str


def tests_result(
    reason: str,
    *,
    evidence: TestEvidence = _DEFAULT_TEST_EVIDENCE,
    source: TimedCheck,
    **fields: Unpack[_TestFailureFields],
) -> CheckResult:
    """Convert execution trouble or test failure into a standard result with retained evidence."""
    if execution_outcome(evidence.execution).budget:
        reason = budget_detail(reason, source.start, source.spec.budget_seconds)
    if evidence.report:
        print(f"{source.prefix}: {reason}", file=sys.stderr)
        if evidence.combined is not None:
            _print_output(evidence.combined)
    return check_result(
        source.check,
        source.start,
        evidence.outcome,
        execution=evidence.execution,
        budget_seconds=source.spec.budget_seconds,
        diagnostics=evidence.diagnostics or Diagnostics(),
        measurement=evidence.measurement,
        reason=reason,
        **fields,
    )


def _tail_text(messages: list[str]) -> tuple[str, int, bool]:
    encoded = "\n".join(messages).encode("utf-8", errors="backslashreplace")
    return (
        encoded[-4096:].decode("utf-8", "replace"),
        len(encoded),
        len(encoded) > 4096,
    )


def tail_diagnostics(
    messages: list[str],
    *,
    argv: list[str] | None,
    exit_code: int,
) -> Diagnostics:
    """Encode a bounded diagnostic tail and retain the original output byte count."""
    tail, size, truncated = _tail_text(messages)
    return Diagnostics(
        argv=argv,
        exit_code=exit_code,
        output_bytes=size,
        output_tail=tail,
        output_truncated=truncated,
    )


def combined_reason(first: str | None, second: str | None) -> str | None:
    """Preserve both the primary failure and any subsequent cleanup failure in order."""
    if second is None:
        return first
    if first is None:
        return second
    return f"{first}; {second}"


def merge_temporary_reason(
    result: CheckResult, temporary_reason: str | None
) -> CheckResult:
    """Fold a leftover-path reason into a finished check result."""
    if temporary_reason is None:
        return result
    result.reason = combined_reason(result.reason or None, temporary_reason)
    if result.outcome == "pass":
        result.outcome = "fail"
    return result


def finish_test_result(
    result: CheckResult,
    temporary_reason: str | None,
    prefix: str,
    combined: str | None = None,
) -> CheckResult:
    """Report a finished test result, including any temporary-path reason."""
    result = merge_temporary_reason(result, temporary_reason)
    if result.reason is not None:
        print(f"{prefix}: {result.reason}", file=sys.stderr)
    if combined is not None:
        _print_output(combined)
    return result


def _gate_version() -> str:
    """Report the gate checkout's identity, including an indication of local changes."""
    root = Path(__file__).resolve().parent.parent
    if not os.path.lexists(root / ".git"):
        return "unknown: gate installed without a Git checkout"
    return _consumer_head(root) or "unknown: git returned no revision"


def _consumer_head(root: Path) -> str | None:
    head = run_git(root, ["rev-parse", "--verify", "--quiet", "HEAD"], "git rev-parse", expected=(0, 1))
    return head.stdout_text.strip() or None


def run_document(root: Path, policy_sha256: str | None) -> RunDocument:
    """Initialize a check or survey report with one sample of the consumer checkout."""
    revision = _consumer_head(root)
    status = run_git(root, ["status", "--porcelain"], "git status")
    return RunDocument(
        schema=RESULT_SCHEMA,
        gate_version=_gate_version(),
        repository=root.name,
        revision=revision,
        dirty=bool(status.stdout_text.strip()),
        policy_sha256=policy_sha256,
    )


def check_unsatisfied(result: CheckResult | None) -> bool:
    """Identify a prior check that ran and did not satisfy policy."""
    return result is not None and not result.is_satisfied()


def _root_causes(
    config: Config, identifier: str, by_id: dict[str, CheckResult]
) -> list[str]:
    """The root check ids an unsatisfied check's failure comes from."""
    roots: set[str] = set()
    for required in config.checks[identifier].required:
        if check_unsatisfied(by_id.get(required)):
            roots.update(_root_causes(config, required, by_id))
    if not roots:
        return [identifier]
    return policy_order(config, roots)


def _check_causes(
    config: Config, identifier: str, by_id: dict[str, CheckResult]
) -> list[str] | None:
    """A check's root causes: ids for a consequence, null for a root."""
    if identifier not in config.checks:
        return None
    if check_unsatisfied(by_id.get("inventory")):
        return ["inventory"]
    roots = _root_causes(config, identifier, by_id)
    return None if roots == [identifier] else roots


def check_causes(
    config: Config, results: Iterable[CheckResult]
) -> dict[str, list[str] | None]:
    """Every check's caused_by value, null for a root or a satisfied entry."""
    by_id = {result.id: result for result in results}
    return {
        identifier: (
            _check_causes(config, identifier, by_id)
            if not result.is_satisfied()
            else None
        )
        for identifier, result in by_id.items()
    }


def _builtins_pass(results: list[CheckResult]) -> bool:
    return all(
        result.is_satisfied()
        for result in results
        if result.kind in BUILTIN_RESULT_KINDS
    )


def _checks_pass(results: list[CheckResult]) -> bool:
    return all(
        result.is_satisfied()
        for result in results
        if result.kind == "check"
    )


def _run_passes(results: list[CheckResult]) -> bool:
    return _builtins_pass(results) and _checks_pass(results)


def decision(
    results: Iterable[CheckResult],
    *,
    unevaluated: str | None = None,
) -> str:
    """Derive the publication decision from the available check outcomes."""
    results = list(results)
    if not _run_passes(results):
        return runner.REJECTED
    if unevaluated is not None:
        return unevaluated
    return "accepted"


RESULT_SCHEMA = 3


class _WorklistChurn(TypedDict):
    """Record per-path churn counts and failures from rename-following Git history."""
    files: dict[str, int | None]
    errors: dict[str, str]


class HistoryUnavailable(TypedDict):
    """Explain why churn could not be measured."""
    status: Literal["not measured"]
    reason: str
    command: NotRequired[list[str]]


class FileChurn(TypedDict):
    """Count file revisions and changed lines."""
    revisions: int
    added: int
    deleted: int


class HistoryStop(TypedDict):
    """Record where function history could no longer follow a line range."""
    commit: str | None
    reason: str


class FunctionChurn(TypedDict):
    """Locate a function and report its churn and tracing limit."""
    path: str
    subject: str
    start_line: int
    end_line: int
    revisions: int
    added: int
    deleted: int
    stopped: HistoryStop | None


class HistoryRange(TypedDict):
    """Locate the endpoints of the measured first-parent history."""
    newest: str
    oldest: str
    commits: int


class HistoryCoupling(TypedDict):
    """Record two paths and how often their revisions coincide."""
    left: str
    right: str
    shared_revisions: int
    degree: int


class HistoryMeasurement(TypedDict):
    """Report churn and coupling for the measured Git history."""
    status: Literal["measured"]
    range: HistoryRange
    follow_renames: bool
    files: dict[str, FileChurn]
    functions: list[FunctionChurn]
    coupling: list[HistoryCoupling]
    skipped_large_changesets: int


class _ClassReport(TypedDict):
    code: bool
    checks: list[str]
    description: str


class PreflightUncovered(TypedDict):
    """Name one configured check a preflight run did not run and why."""
    id: str
    reason: str


class PreflightWidened(TypedDict):
    """Name one file-local or suite check a preflight run measured whole and why."""
    id: str
    reason: str


class PreflightSelected(TypedDict):
    """Name the selected files one suite check's runner received in a preflight."""
    id: str
    files: list[str]


class PreflightReport(TypedDict):
    """List in policy order the checks a preflight left out, narrowed, widened or ran on selected tests."""
    not_covered: list[PreflightUncovered]
    changed_only: list[str]
    widened: list[PreflightWidened]
    selected: list[PreflightSelected]


class RunDocument(ScopeReport, LayerReport, total=False):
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
    history: HistoryMeasurement | HistoryUnavailable
    worklist_churn: _WorklistChurn
    error: str | None
    selected: list[str]
    preflight: PreflightReport
    change_cost: dict[str, int | dict[str, str]]
    ledger: list[LedgerEntry]


def add_scope(document: RunDocument, scope: CheckScope) -> None:
    """Attach the effective scope fields and graph evidence mode to the public run document."""
    report = scope.report()
    document["scope"] = report["scope"]
    document["base"] = report["base"]
    document["resolved_base"] = report["resolved_base"]
    document["diff_base"] = report["diff_base"]
    document["policy_diff_bases"] = report["policy_diff_bases"]
    document["changed_paths"] = report["changed_paths"]
    document["widening_reasons"] = report["widening_reasons"]


def error_document(message: str, policy: PolicyRecord) -> RunDocument:
    """Construct a standard report for failures that prevent check evaluation."""
    return RunDocument(
        schema=RESULT_SCHEMA,
        gate_version="unknown: verification did not complete",
        revision=None,
        dirty=None,
        policy_sha256=policy.sha256,
        decision=runner.EXECUTION_ERROR,
        state=runner.EXECUTION_ERROR,
        checks=[],
        history=HistoryUnavailable(status="not measured", reason=message),
        error=message,
    )


PATH_FIELD: Final = "path"
LINE_FIELD: Final = "line"
TARGET_FIELD: Final = "target"
SUBJECT_FIELD: Final = "subject"
NAME_FIELD: Final = "name"
KIND_FIELD: Final = "kind"
ACCESS_FIELD: Final = "access"
ADDED_FIELD: Final = "added"


_FILE_FIELD = "file"
_FUNCTION_FIELD = "function"


def _fields[Value](record: Mapping[str, Value], names: Iterable[str]) -> dict[str, Value]:
    return {key: record[key] for key in names if key in record}


def _range(path: str, start: int | None, end: int | None) -> _LocationRange:
    return {PATH_FIELD: path, "start_line": start, "end_line": end}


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
            _range(_map_text(loc, PATH_FIELD), _location_line(loc.get("start_line"), "start_line"),
                   _location_line(loc.get("end_line"), "end_line"))
            for loc in _map_list(locations, dict, "findings.locations")
        ]
    path = finding.get(_FILE_FIELD) or finding.get(PATH_FIELD) or edge.get(_GRAPH_SOURCE_FIELD)
    if path is None:
        return None
    _require(condition=isinstance(path, str), field="findings.path")
    assert isinstance(path, str)
    line = _location_line(finding.get(LINE_FIELD, edge.get(LINE_FIELD)), LINE_FIELD)
    return [_range(path, line, line)]


_GRAPH_UNRESOLVED = "unresolved"
MAP_GRAPH_FIELDS = (GRAPH_MODULES_FIELD, GRAPH_EDGES_FIELD, _GRAPH_UNRESOLVED)
MAP_CRAP_FIELDS = ("function_measurements",)
MAP_SCOPES = {
    FULL_SCOPE: "full",
    PARTIAL_SCOPE: "targeted", TARGETED_SCOPE: "targeted", PREFLIGHT_SCOPE: "targeted",
}


def _require(*, condition: bool, field: str) -> None:
    if not condition:
        raise ValueError(f"invalid or missing {field}")


type _Record = dict[str, object]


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
    _map_validate_check(row)
    return True


def _map_validate_check(row: JsonObject) -> None:
    for key in ("id", "adapter", "execution", "outcome"):
        _require(condition=isinstance(row.get(key), str), field=f"checks.{key}")
    _require(condition=type(row.get("satisfied")) is bool, field="checks.satisfied")
    _require(
        condition=row["execution"] == "not_run" or row["execution"] in EXECUTION_OUTCOMES,
        field="checks.execution",
    )
    _require(
        condition=row["outcome"] in (PASS, FAIL, NOT_APPLICABLE, "unsupported", runner.EXECUTION_ERROR),
        field="checks.outcome",
    )
    _map_list(row.get("findings"), dict, "checks.findings")
    _require(condition=isinstance(row.get("measurement", {}), dict), field="checks.measurement")
    reason = row.get(REASON_FIELD)
    _require(condition=reason is None or isinstance(reason, str), field="checks.reason")


def _map_validate_header(document: JsonObject) -> None:
    _require(condition=document.get(SCHEMA_FIELD) == RESULT_SCHEMA, field="check result schema")
    scope = document.get("scope")
    _require(condition=isinstance(scope, str) and scope in MAP_SCOPES, field="scope")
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
    if check["id"] == INVENTORY:
        fields = (INVENTORY,)
    row["measurement"] = _fields(check.get("measurement", {}), fields)
    return row


def _map_validate(
    document: JsonObject, adapters: Mapping[str, PolicyAdapter], *, survey: bool,
) -> list[_MapCheck]:
    _map_validate_header(document)
    rows = _map_list(document.get(CHECKS_FIELD), dict, CHECKS_FIELD)
    checks = [_with_map_adapter(row, adapters) for row in rows if _map_check_shape(row)]
    identifiers = {row["id"] for row in checks}
    _require(condition=len(identifiers) == len(checks), field="unique check IDs")
    if document["decision"] != runner.EXECUTION_ERROR:
        builtins = {INVENTORY} if survey else {INVENTORY, HYGIENE}
        _require(condition=builtins <= identifiers, field="built-in checks")
    return checks


def _declares_measurement(check: _MapCheck, field: str) -> bool:
    adapter = check.get("map_adapter")
    return adapter is not None and field in adapter.map_fields


def _map_missing(reason: str) -> _Record:
    return {"status": "not measured", REASON_FIELD: reason}


def _check_reason(check: _MapCheck) -> str:
    return check["reason"] or f"check execution: {check['execution']}; outcome: {check['outcome']}"


def _measurement_failed(check: _MapCheck) -> bool:
    if not execution_outcome(check["execution"]).completed or check["outcome"] not in (PASS, FAIL):
        return True
    return (
        check["outcome"] == FAIL and _declares_measurement(check, "function_measurements")
        and not check["findings"]
    )


def _not_selected(checks: list[_MapCheck], layers: list[JsonObject]) -> list[CheckOmission]:
    seen = {check["id"] for check in checks}
    configured = dict.fromkeys(
        name for row in layers for name in _map_list(row["checks"], str, "layers.checks")
    )
    return [{"check": name, "reason": "not selected"} for name in configured if name not in seen]


def _check_omission(check: _MapCheck) -> CheckOmission:
    return {"check": check["id"], "reason": _check_reason(check)}


def _graph_edges_missing(check: _MapCheck) -> bool:
    return _declares_measurement(check, GRAPH_EDGES_FIELD) and GRAPH_EDGES_FIELD not in check["measurement"]


def _graph_omission_reason(check: _MapCheck) -> str:
    reason = f"no edges measurement (execution {check['execution']}, outcome {check['outcome']})"
    return f"{reason}. {check['reason']}" if check["reason"] else reason


def _missing_measurement_reason(check: _MapCheck) -> str | None:
    if check["outcome"] == NOT_APPLICABLE:
        return None
    if _graph_edges_missing(check):
        return _graph_omission_reason(check)
    return _check_reason(check) if _measurement_failed(check) else None


class _CheckOmissions(TypedDict):
    not_run: list[CheckOmission]
    not_measured: list[CheckOmission]


def _omissions(checks: list[_MapCheck], layers: list[JsonObject]) -> _CheckOmissions:
    return {
        "not_run": [_check_omission(check) for check in checks if check["execution"] == "not_run"]
        + _not_selected(checks, layers),
        "not_measured": [
            {"check": check["id"], "reason": reason}
            for check in checks if (reason := _missing_measurement_reason(check)) is not None
        ],
    }


def _map_locations[Value](finding: Mapping[str, Value]) -> list[_LocationRange]:
    edge = mapping(finding.get("edge") or {}, "findings.edge")
    return _finding_locations(finding, edge) or []


_BLOCKING = "blocking"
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


def _worklist_location_file(location: str) -> str:
    """Recover the first path from the legacy worklist display location."""
    first = location.split(";", 1)[0].strip()
    path, separator, _line = first.rpartition(":")
    return path if separator else first


def _finding_kind[Value](finding: Mapping[str, Value], outcome: str) -> str:
    return _BLOCKING if _debt_mapping(finding, outcome) else _MEASUREMENT


def _file_functions(file: MapFile) -> dict[tuple[int, int, str], _FunctionNode]:
    functions = file["functions"]
    assert isinstance(functions, dict)
    return functions


def _file_node(files: dict[str, MapFile], path: str) -> MapFile:
    _require(condition=isinstance(path, str), field="evidence path")
    return files.setdefault(path, {PATH_FIELD: path, "functions": {}, "crap": {}, "findings": {}})


def _map_findings(check: _MapCheck) -> list[_MapFinding]:
    return [
        _MapFinding(finding=finding, kind=_finding_kind(finding, check["outcome"]),
                    locations=_map_locations(finding))
        for finding in check["findings"]
    ]


def _rankable_finding[Value](finding: Mapping[str, Value], kind: str) -> bool:
    if kind != _BLOCKING or finding.get("direction", "max") != "max":
        return False
    subject = finding.get(SUBJECT_FIELD)
    value = finding.get("value")
    if not isinstance(subject, str) or isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    if finding.get(runner.EXECUTION_ERROR) is not None:
        return False
    threshold = finding.get("threshold")
    if isinstance(threshold, bool) or not isinstance(threshold, (int, float)):
        return True
    bound = finding.get("bound")
    if not isinstance(bound, bool) and isinstance(bound, (int, float)):
        return bound > threshold
    return value > threshold


def _ranked_path[Value](finding: Mapping[str, Value], locations: list[_LocationRange]) -> str | None:
    if locations:
        return locations[0]["path"]
    display = finding.get("location")
    return _worklist_location_file(display) if isinstance(display, str) and display else None


def _worklist_paths(checks: Iterable[CheckResult]) -> set[str]:
    paths = set()
    for check in checks:
        for raw in check.findings:
            finding = _finding_json(raw)
            kind = _finding_kind(finding, check.outcome)
            if _rankable_finding(finding, kind):
                path = _ranked_path(finding, _map_locations(finding))
                if path:
                    paths.add(path)
    return paths


def measure_worklist_churn(root: Path, revision: str | None, checks: Iterable[CheckResult]) -> _WorklistChurn:
    """Save the same file churn used by worklist for later standalone map projection."""
    files: dict[str, int | None] = {}
    errors: dict[str, str] = {}
    for path in sorted(_worklist_paths(checks)):
        try:
            files[path] = worklist_file_churn(root, path, revision)
        except GateError as error:
            errors[path] = str(error)
    return {"files": files, "errors": errors}


def _attach_findings(files: dict[str, MapFile], check: str, findings: list[_MapFinding]) -> None:
    for row in findings:
        for path, locations in locations_by(row, lambda path: path).items():
            _finding_rows(_file_node(files, path), check).append(located_row(row, locations))


def _finding_rows(node: _Node, check: str) -> list[_MapFinding]:
    return node["findings"].setdefault(check, {"status": "measured", "items": []})["items"]


def _crap_rows(check: _MapCheck) -> list[_Record]:
    rows = check["measurement"].get("function_measurements")
    return _map_list(rows, dict, "measurement.function_measurements")


def _validate_crap_row(row: _Record) -> None:
    counts = mapping(row["measurement"], "function CRAP measurement")
    _require(condition=type(row["value"]) in (int, float), field="function CRAP value")
    _require(condition=type(counts["cc"]) is int, field="function complexity")
    coverage = _map_number(counts, "coverage")
    _require(condition=0 <= coverage <= 1, field="function coverage")
    _require(condition=type(row.get("public", False)) is bool, field="function public flag")


def _function_node[Value](file: MapFile, row: Mapping[str, Value]) -> _FunctionNode:
    subject = _map_text(row, SUBJECT_FIELD)
    start, end = _map_integer(row, "start_line"), _map_integer(row, "end_line")
    _require(condition=0 < start <= end, field="function location")
    return _file_functions(file).setdefault((start, end, subject), _FunctionNode(
        subject=subject, start_line=start, end_line=end, crap={}, findings={},
    ))


def _unresolved(checks: list[_MapCheck]) -> list[_Record]:
    return [
        {"check": check["id"], "edge": edge}
        for check in checks
        for edge in _map_list(check["measurement"].get(_GRAPH_UNRESOLVED, []), dict, "measurement.unresolved")
    ]


def _map_graph_paths(check: _MapCheck) -> list[str]:
    paths = check["measurement"].get(GRAPH_MODULES_FIELD, [])
    return _map_list(paths, str, "measurement.modules")


def _add_measured_paths(files: dict[str, MapFile], check: _MapCheck) -> None:
    for path in _map_graph_paths(check):
        _finding_rows(_file_node(files, path), check["id"])
    selection = mapping(check.get("selection", {}), "selection")
    selected = selection.get("selected", {})
    for path in mapping(selected, "selection.selected"):
        _file_node(files, path)


def _unknown_crap(checks: list[_MapCheck]) -> dict[str, _Record]:
    missing: dict[str, _Record] = {}
    for check in checks:
        if not _declares_measurement(check, "function_measurements"):
            continue
        reason = check["reason"] if _measurement_failed(check) else None
        missing[check["id"]] = _map_missing(reason or "no function measurement in result for this node")
    return missing


def _node_overlays(node: _Node, adapters: dict[str, PolicyAdapter | None]) -> None:
    clones: list[_Record] = [
        {"check": check, **item}
        for check, overlay in node["findings"].items()
        if (adapter := adapters[check]) is not None and adapter.reports_clone_groups
        for item in overlay["items"]
    ]
    node["clone_groups"] = _located_overlay(clones)


def _located_overlay(rows: list[_Record]) -> _Record:
    if not rows:
        return _map_missing("no located evidence in result for this node")
    return {"status": "measured", "items": rows}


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
) -> dict[str, _Record]:
    if name is None or name not in classes:
        return {}
    return {
        check: {"status": "not applicable", REASON_FIELD: f"class {name} does not take check {check}"}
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
CHURN_FIELDS = (_REVISIONS_FIELD, ADDED_FIELD, "deleted")
_HISTORY_SOURCE = "history"


def _churn_overlay[Value](row: Mapping[str, Value]) -> _Record:
    counts = {key: _map_integer(row, key) for key in CHURN_FIELDS}
    _require(
        condition=all(type(value) is int and value >= 0 for value in counts.values()),
        field="history churn counts",
    )
    return {"status": "measured", **counts}


def _history_measurement(document: JsonObject) -> JsonObject:
    if "history" not in document:
        return {"status": "not measured", REASON_FIELD: "no history measurement in result"}
    report = mapping(document["history"], "history report")
    _require(condition=report.get("status") in ("measured", "not measured"), field="history status")
    if report["status"] == "not measured":
        _require(condition=isinstance(report.get(REASON_FIELD), str), field="history reason")
    return report


def _attach_history(files: dict[str, MapFile], measurement: JsonObject) -> None:
    if measurement["status"] == "not measured":
        return
    churn = mapping(measurement["files"], "history files")
    for path, row in churn.items():
        if path in files:
            files[path]["churn"] = _churn_overlay(mapping(row, "history file"))
    for row in _map_list(measurement["functions"], dict, "history functions"):
        path = _map_text(row, PATH_FIELD)
        if path not in files:
            continue
        node = _function_node(files[path], row)
        node["churn"] = {**_churn_overlay(row), "stopped": row["stopped"]}


def _function_complexity(node: _FunctionNode) -> int | None:
    for row in node["crap"].values():
        if row["status"] == "measured":
            return _map_integer(mapping(row["measurement"], "function measurement"), _COMPLEXITY_FIELD)
    return None


def _hotspot(churn: _Record, complexity: int | None) -> _Record:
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
        missing = _map_missing(_map_text(history, REASON_FIELD))
        file["churn"] = missing
    complexities = []
    for node in functions:
        node.setdefault("churn", missing)
        complexity = _function_complexity(node)
        node["hotspot"] = _hotspot(node["churn"], complexity)
        if complexity is not None:
            complexities.append(complexity)
    file["hotspot"] = _hotspot(file["churn"], sum(complexities) if complexities else None)


def _graph_occurrence(edge: _Record) -> tuple[str, str, int, str]:
    source, target, kind = (_map_text(edge, key) for key in ("source", "target", "kind"))
    return source, target, _map_integer(edge, LINE_FIELD), kind


def _graph_edges(checks: list[_MapCheck]) -> list[_Record]:
    """Use the greatest count per occurrence across overlapping graph reports."""
    occurrences: Counter[tuple[str, str, int, str]] = Counter()
    for check in checks:
        rows = _map_list(check["measurement"][GRAPH_EDGES_FIELD], dict, "measurement.edges")
        occurrences |= Counter(_graph_occurrence(row) for row in rows)
    counts: Counter[tuple[str, str]] = Counter()
    for (left, right, _, _), count in occurrences.items():
        counts[left, right] += count
    return [{_GRAPH_SOURCE_FIELD: _MODULE_GRAPH_SOURCE, "from": left, "to": right, "count": count}
            for (left, right), count in sorted(counts.items())]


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


def _history_edges(measurement: JsonObject) -> list[_Record]:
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


_DERIVED_OWNERSHIP: Final[_Record] = {"status": "derived", RULE_FIELD: "top-level folder"}


def _map_owners(checks: list[_MapCheck]) -> dict[str, str] | None:
    for check in checks:
        value = check["measurement"].get(OWNERS_FIELD)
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
        path = _map_text(row, PATH_FIELD)
        code = row.get("code")
        if not isinstance(code, bool):
            raise ValueError(f"invalid or missing inventory.code for {path!r}")
        if code and row.get(KIND_FIELD) != "gitlink":
            paths.add(path)
    return paths


def _map_code_paths(
    inventory: list[JsonObject], checks: list[_MapCheck],
) -> set[str]:
    paths = {path for check in checks for path in _map_graph_paths(check)}
    return paths | _inventory_code_paths(inventory)


def _map_layer_checks(layer: JsonObject) -> list[str]:
    return _map_list(layer["checks"], str, "layers.checks")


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


def _module_size(files: list[MapFile]) -> _Record:
    text_lines = [_map_integer(file, "lines") for file in files if file.get(KIND_FIELD) == "text"]
    return {
        "status": "measured", "files": len(files), "text_files": len(text_lines), "lines": sum(text_lines),
    }


def _graph_module_interfaces(
    check: _MapCheck, undeclared: _Record,
) -> tuple[dict[str, _Record], _Record]:
    measurement = check["measurement"]
    if check["execution"] != "not_run" and MODULE_INTERFACES_FIELD in measurement:
        rows = mapping(measurement[MODULE_INTERFACES_FIELD], f"measurement.{MODULE_INTERFACES_FIELD}")
        return {
            name: {"status": "measured", **mapping(row, f"module interface for {name!r}")}
            for name, row in rows.items()
        }, undeclared
    if _measurement_failed(check):
        return {}, _map_missing(_check_reason(check))
    if OWNERS_FIELD in measurement:
        return {}, _map_missing("no interface width in the saved result")
    return {}, undeclared


def _map_module_interfaces(source: _MapInput) -> tuple[dict[str, _Record], _Record]:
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
    definitions: Mapping[str | None, _Record],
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


def _incoming_modules(edges: list[_Record], owners: dict[str, str]) -> dict[str, set[str]]:
    incoming: dict[str, set[str]] = defaultdict(set)
    for edge in edges:
        source = owners.get(_map_text(edge, "from"))
        target = owners.get(_map_text(edge, "to"))
        if source is not None and target is not None and source != target:
            incoming[target].add(source)
    return incoming


def _module_fan_in(
    name: str | None, edges: ModuleGraphEdges, incoming: dict[str, set[str]],
    definitions: Mapping[str | None, _Record], *, survey: bool,
) -> _Record:
    if isinstance(edges, dict) and (not survey or name in definitions):
        return edges.copy()
    modules = sorted(incoming.get(name, ())) if name is not None else []
    return {"status": "measured", "modules": modules}


def _module_public_definitions(rows: list[tuple[str, _Record]]) -> _Record:
    missing = sorted({check for check, row in rows if "public" not in row})
    if missing:
        return _map_missing(f"no public-name rule for {', '.join(missing)}")
    return _public_definitions(_function_name(row) for _, row in rows if row.get("public") is True)


def _function_name(row: _Record) -> str:
    """Name a function row's definition within its file, which is its subject without the path prefix."""
    path = _map_text(row, PATH_FIELD)
    return _map_text(row, SUBJECT_FIELD).removeprefix(f"{path}:")


def _public_definitions(names: Iterable[str]) -> _Record:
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
        path = _map_text(row, PATH_FIELD)
        kind = row.get(KIND_FIELD)
        if not isinstance(kind, str) or kind not in kinds:
            raise ValueError(f"invalid or missing inventory.kind for {path!r}")
        file = _file_node(files, path)
        class_field = f"inventory.class for {path!r}"
        _require(condition="class" in row, field=class_field)
        file["class"] = optional_field(row["class"], str, class_field)
        file["lines"] = _inventory_lines(row, path, kind)
        file[KIND_FIELD] = kind


def _map_tree(
    source: _MapInput, findings: dict[str, list[_MapFinding]], edges: ModuleGraphEdges,
    survey_definitions: Mapping[str, list[str] | None] | None,
) -> list[MapModule]:
    files: dict[str, MapFile] = {}
    function_rows: dict[str | None, list[tuple[str, _Record]]] = defaultdict(list)
    owners = source.owners
    for path in [*source.changed_paths, *owners]:
        _file_node(files, path)
    _attach_inventory(files, source.inventory, survey=source.survey)
    for check in source.checks:
        _attach_findings(files, check["id"], findings[check["id"]])
        _add_measured_paths(files, check)
        if _declares_measurement(check, "function_measurements"):
            _attach_function_measurements(files, check, owners, function_rows)
    _attach_history(files, source.history)
    _finish_files(files, source)
    definitions = _map_public_definitions(owners, function_rows, survey_definitions)
    return _map_modules(files, findings, source, edges, definitions)


def _attach_function_measurements(
    files: dict[str, MapFile], check: _MapCheck, owners: Mapping[str, str],
    function_rows: dict[str | None, list[tuple[str, _Record]]],
) -> None:
    key = check["id"]
    for row in _crap_rows(check):
        _validate_crap_row(row)
        path = _map_text(row, PATH_FIELD)
        file = _file_node(files, path)
        node = _function_node(file, row)
        node["crap"][key] = {"status": "measured", **row}
        file["crap"][key] = {"status": "measured"}
        function_rows[owners.get(path)].append((key, row))


def _map_public_definitions(
    owners: Mapping[str, str], function_rows: Mapping[str | None, list[tuple[str, _Record]]],
    survey_definitions: Mapping[str, list[str] | None] | None,
) -> dict[str | None, _Record]:
    if survey_definitions is None:
        return {name: _module_public_definitions(rows) for name, rows in function_rows.items()}
    return _survey_public_definitions(owners, survey_definitions)


def _survey_public_definitions(
    owners: Mapping[str, str], observations: Mapping[str, list[str] | None],
) -> dict[str | None, _Record]:
    by_module: dict[str | None, list[list[str] | None]] = defaultdict(list)
    for path, names in observations.items():
        by_module[owners.get(path)].append(names)
    return {name: _survey_module_definitions(sources) for name, sources in by_module.items()}


def _survey_module_definitions(sources: list[list[str] | None]) -> _Record:
    names: list[str] = []
    for source in sources:
        if source is None:
            return _map_missing("public definitions unavailable for some sources")
        names.extend(source)
    return _public_definitions(names)


def _clone_groups(checks: list[_MapCheck]) -> list[_Record]:
    return [
        dict(check=check["id"], finding=row, kind=_finding_kind(row, check["outcome"]))
        for check in checks
        if (adapter := check.get("map_adapter")) is not None and adapter.reports_clone_groups
        for row in check["findings"]
    ]


def _map_run_fields(document: JsonObject) -> _Record:
    scope = _map_text(document, "scope")
    fields = ("repository", "revision", "dirty", "policy_sha256", "decision", "state", "base",
              "resolved_base", "diff_base", "policy_diff_bases", "widening_reasons")
    run: _Record = {
        **{field: document.get(field) for field in fields},
        "result_scope": scope,
        "scope": MAP_SCOPES[scope],
    }
    if _GUIDANCE_FIELD in document:
        run[_GUIDANCE_FIELD] = document[_GUIDANCE_FIELD]
    return run


@dataclass(frozen=True)
class _MapInput:
    survey: bool
    run: _Record
    classes: dict[str, _ClassReport] | None
    checks: list[_MapCheck]
    owners: dict[str, str]
    ownership: _Record
    inventory: list[JsonObject]
    layers: list[JsonObject]
    history: JsonObject
    changed_paths: list[str]
    active_layer: str | None
    worklist_churn: JsonObject | None


def _map_inventory(checks: list[_MapCheck]) -> list[JsonObject]:
    for check in checks:
        if check["id"] == INVENTORY:
            return _map_list(check["measurement"].get(INVENTORY), dict, "measurement.inventory")
    return []


def _map_ownership(
    document: JsonObject, inventory: list[JsonObject], checks: list[_MapCheck], *, survey: bool,
) -> tuple[dict[str, str], _Record]:
    if survey:
        return _derive_module_owners(_map_text(row, PATH_FIELD) for row in inventory), _DERIVED_OWNERSHIP
    owners = _map_owners(checks)
    if owners is not None:
        return owners, {"status": "measured"}
    paths = _map_code_paths(inventory, checks)
    return _derive_module_owners(paths), _DERIVED_OWNERSHIP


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


def _plan_churn(source: _MapInput) -> tuple[dict[str, int], _Record]:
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


def _ranked_item(check: str, subject: str, finding: JsonObject, path: str, count: int) -> _WorklistRow:
    location = finding.get("location")
    return _WorklistRow(
        check, subject, count,
        _map_number(finding, "value"), location if isinstance(location, str) else path,
    )


def _plan_ranked_item(
    check: _MapCheck, row: _MapFinding, churn: dict[str, int],
) -> _WorklistRow | None:
    finding = row["finding"]
    subject = finding.get(SUBJECT_FIELD)
    if not isinstance(subject, str) or not _rankable_finding(finding, row["kind"]):
        return None
    path = _ranked_path(finding, row["locations"])
    if path is None or (count := churn.get(path)) is None:
        return None
    return _ranked_item(check["id"], subject, finding, path, count)


def _plan_rankings(
    check: _MapCheck, rows: list[_MapFinding], churn: dict[str, int],
) -> list[_WorklistRow]:
    return _rank_worklist_rows([
        item for row in rows if (item := _plan_ranked_item(check, row, churn)) is not None
    ])


def _plan_failed_check(identifier: str, check: _MapCheck | None, layer: JsonObject) -> bool:
    failing = _map_list(layer.get("failing", []), str, "layers.failing")
    return identifier in failing or (check is not None and not check["satisfied"])


def _plan_status_reason(
    identifier: str, check: _MapCheck | None, *, required: bool, unexplained_failure: bool,
) -> PlanReason | None:
    if not required:
        return None
    if check is None:
        return PlanReason(kind="not measured", count=0,
                          reason=f"not selected. Run check --only {identifier} or check --full.")
    if _measurement_failed(check):
        return PlanReason(kind="not measured", count=0, reason=_check_reason(check))
    if unexplained_failure:
        return PlanReason(kind="check failure", count=0, reason=_check_reason(check))
    return None


def _plan_blocking_count(
    identifier: str, counts: dict[str, int], layer: JsonObject,
) -> int:
    ledger = layer.get("findings")
    if isinstance(ledger, dict):
        count = ledger.get(identifier, 0)
        if type(count) is int and count >= 0:
            return count
    return counts[_BLOCKING]


def _plan_reasons(
    identifier: str, check: _MapCheck | None, counts: dict[str, int], layer: JsonObject,
) -> list[PlanReason]:
    blocking = _plan_blocking_count(identifier, counts, layer)
    reasons = [PlanReason(kind=_BLOCKING, count=blocking, reason="blocking findings")] if blocking else []
    failed = _plan_failed_check(identifier, check, layer)
    unmeasured = _map_list(layer.get("unmeasured", []), str, "layers.unmeasured")
    status = _plan_status_reason(
        identifier, check, required=bool(reasons) or failed or identifier in unmeasured,
        unexplained_failure=failed and not blocking,
    )
    if status is not None:
        reasons.append(status)
    return reasons


_PLAN_TOP_ITEMS = 5


def _plan_check(
    identifier: str, reasons: list[PlanReason], ranked: list[_WorklistRow],
) -> PlanCheck:
    return {
        "check": identifier,
        "count": sum(reason["count"] for reason in reasons),
        "reasons": reasons,
        "top_items": [{**mapping(row.to_json(), "plan.layers.checks.top_items")}
                      for row in ranked[:_PLAN_TOP_ITEMS]],
    }


@dataclass(frozen=True)
class _PlanEvidence:
    checks: dict[str, _MapCheck]
    counts: dict[str, dict[str, int]]
    ranked: dict[str, list[_WorklistRow]]


def _plan_entries(identifiers: Iterable[str], layer: JsonObject, evidence: _PlanEvidence) -> list[PlanCheck]:
    entries = []
    empty_counts = finding_counts(())
    for identifier in identifiers:
        counts = evidence.counts.get(identifier, empty_counts)
        reasons = _plan_reasons(identifier, evidence.checks.get(identifier), counts, layer)
        if reasons:
            entries.append(_plan_check(identifier, reasons, evidence.ranked.get(identifier, [])))
    return entries


def _layer_worklist(identifiers: Iterable[str], evidence: _PlanEvidence) -> list[RankedMapRow]:
    rows = [row for identifier in identifiers for row in evidence.ranked.get(identifier, [])]
    return [{**mapping(row.to_json(), "plan.layers.worklist")} for row in _rank_worklist_rows(rows)]


class _MapPlan(TypedDict):
    active_layer: str | None
    layers: list[PlanLayer]
    churn: _Record
    unlayered_checks: list[PlanCheck]


def _plan_layer(
    layer: JsonObject, identifiers: list[str], evidence: _PlanEvidence, *,
    active: str | None, after_active: bool,
) -> PlanLayer:
    name = _map_text(layer, NAME_FIELD)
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
        identifiers = _map_layer_checks(layer)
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


def _map_finding_summary(findings: dict[str, list[_MapFinding]]) -> _Record:
    totals: dict[str, dict[str, int]] = {}
    unlocated: list[_Record] = []
    for check, rows in findings.items():
        totals[check] = {"total": len(rows), **finding_counts(rows)}
        unlocated.extend({"check": check, **row} for row in rows if not row["locations"])
    return {"finding_totals": totals, "unlocated_findings": unlocated}


def _map_check_reports(checks: list[_MapCheck], layers: list[JsonObject]) -> MapChecks:
    omissions = _omissions(checks, layers)
    return {
        "not_run": omissions["not_run"],
        "not_measured": omissions["not_measured"],
        "failed_checks": [check["id"] for check in checks if not check["satisfied"]],
        "checks": [_check_summary(check) for check in checks],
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
    verdicts = {*success_decisions, runner.EXECUTION_ERROR, runner.REJECTED}
    if _map_text(document, "decision") not in verdicts:
        raise ValueError("invalid decision")
    state = document.get("state")
    _require(condition=isinstance(state, str) and state in verdicts, field="state")


class _RepositoryMapError(UsageError, ValueError):
    """A map validation failure that the CLI reports as a command error."""


def _project_map(
    parsed: _MapInput, survey_definitions: Mapping[str, list[str] | None] | None,
) -> _Record:
    checks, layers, history = parsed.checks, parsed.layers, parsed.history
    findings = {check["id"]: _map_findings(check) for check in checks}
    edges = _map_edges(checks, history)
    if survey_definitions is not None and not survey_definitions:
        edges["module_graph_edges"] = []
    reports = _map_check_reports(checks, layers)
    plan = _map_plan(parsed, findings)
    snapshot: _Record = {
        SCHEMA_FIELD: "repo-map/3",
        "board_columns": board_column_definitions(),
        "survey": survey_definitions is not None,
        **parsed.run,
        "classes": _map_class_overlay(parsed),
        **reports,
        **_map_finding_summary(findings),
        "unresolved_edges": _unresolved(checks),
        "active_layer": parsed.active_layer,
        "layers": layers,
        "plan": plan,
        "clone_groups": _clone_groups(checks),
        INVENTORY: parsed.inventory,
        "unreported_findings": _map_missing("check result does not establish measurement for this node"),
        **edges,
        "hotspot_formula": dict(HOTSPOT_FORMULA),
    }
    modules = _map_tree(parsed, findings, edges["module_graph_edges"], survey_definitions)
    snapshot["modules"] = modules
    relations = MapRelationInput(modules, edges, history)
    snapshot.update(derive_map(
        {**reports, "judged_from": _change_check_bases(parsed)}, layers, plan["layers"], findings, relations,
    ))
    return snapshot


def _map_class_overlay(source: _MapInput) -> _Record:
    if source.survey:
        return _map_missing("survey has no policy")
    if source.classes is None:
        return _map_missing("no class table in result")
    return {"status": "measured", "items": source.classes}


def project_repository_map(
    result: str, success_decisions: Mapping[str, str], *, adapters: Mapping[str, PolicyAdapter],
    survey_definitions: Mapping[str, list[str] | None] | None = None,
) -> _Record:
    """Validate a run document and project its recorded evidence."""
    try:
        document = mapping(load_json(result), "check result")
        _require_verdicts(document, success_decisions)
        parsed = _read_map_input(document, adapters, survey_definitions)
        return _project_map(parsed, survey_definitions)
    except (KeyError, ValueError) as error:
        raise _RepositoryMapError(f"map: cannot project check result: {error}") from error


def _validate_module_size(size: JsonObject) -> None:
    count_fields = ("files", "text_files", "lines")
    _require(condition=size.keys() == {"status", *count_fields}, field="module size fields")
    _require(condition=size["status"] == "measured", field="module size status")
    for key in count_fields:
        _require(condition=_map_integer(size, key) >= 0, field=f"module size {key}")


def _validate_module_interface(interface: JsonObject) -> None:
    if interface.get("status") == "not measured":
        _require(condition=interface.keys() == {"status", REASON_FIELD}, field="module interface fields")
        _map_text(interface, REASON_FIELD)
        return
    _require(
        condition=interface.keys() == {"status", "entry_files", "files"}, field="module interface fields",
    )
    _require(condition=interface["status"] == "measured", field="module interface status")
    entry_files, files = _map_integer(interface, "entry_files"), _map_integer(interface, "files")
    _require(condition=0 <= entry_files <= files, field="module interface counts")


def _validate_module_fan_in(fan_in: JsonObject) -> None:
    if fan_in.get("status") == "not measured":
        _require(condition=fan_in.keys() == {"status", REASON_FIELD}, field="module fan_in fields")
        _map_text(fan_in, REASON_FIELD)
        return
    _require(condition=fan_in.keys() == {"status", "modules"}, field="module fan_in fields")
    _require(condition=fan_in["status"] == "measured", field="module fan_in status")
    modules = _map_list(fan_in["modules"], str, "module fan_in modules")
    _require(condition=modules == sorted(set(modules)), field="module fan_in module order")


def _validate_public_definitions(public_definitions: JsonObject) -> None:
    if public_definitions.get("status") == "not measured":
        _require(condition=public_definitions.keys() == {"status", REASON_FIELD},
                 field="module public_definitions fields")
        _map_text(public_definitions, REASON_FIELD)
        return
    _require(condition=public_definitions.keys() == {"status", "names", "count"},
             field="module public_definitions fields")
    _require(condition=public_definitions["status"] == "measured", field="module public_definitions status")
    names = _map_list(public_definitions["names"], str, "module public_definitions names")
    _require(condition=names == sorted(set(names)), field="module public_definitions names")
    _require(condition=_map_integer(public_definitions, "count") == len(names),
             field="module public_definitions count")


def _repository_map_with_rows(snapshot: _Record) -> _Record:
    """Validate the snapshot and add its rendered rows."""
    for module in _map_list(snapshot.get("modules"), dict, "modules"):
        ownership = mapping(module.get("ownership"), "module ownership")
        _require(
            condition=ownership in ({"status": "measured"}, _DERIVED_OWNERSHIP), field="module ownership",
        )
        _validate_module_size(mapping(module.get("size"), "module size"))
        _validate_module_interface(mapping(module.get(_MODULE_INTERFACE_FIELD), "module interface"))
        _validate_module_fan_in(mapping(module.get("fan_in"), "module fan_in"))
        _validate_public_definitions(mapping(module.get("public_definitions"), "module public_definitions"))
    rows = build_map_rows(mapping(snapshot, "snapshot"))
    return {**snapshot, "rows": rows}


def _write_repository_map_document(document: _Record, stream: TextIO) -> None:
    json.dump(document, stream, separators=(",", ":"), allow_nan=False)
    stream.write("\n")


def write_repository_map(path: str, snapshot: _Record) -> None:
    """Write a repository map to the requested path."""
    try:
        document = _repository_map_with_rows(snapshot)
        with Path(path).open("w", encoding="utf-8") as stream:
            _write_repository_map_document(document, stream)
    except OSError as error:
        raise UsageError(f"map: cannot write {path}: {error}") from error
    except ValueError as error:
        raise _RepositoryMapError(f"map: cannot write {path}: {error}") from error


def _check_summary(check: _MapCheck) -> JsonObject:
    return dict(id=check["id"], adapter=check["adapter"], execution=check["execution"],
                outcome=check["outcome"], satisfied=check["satisfied"], reason=check["reason"])
