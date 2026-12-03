"""Check results, gate identity, consumer revision, and the decision rule."""
from __future__ import annotations

import errno
import fcntl
import hashlib
import json
import os
import stat
import sys
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field, replace
from pathlib import Path
from types import NoneType
from typing import (
    Callable,
    Final,
    Iterable,
    Literal,
    Mapping,
    NotRequired,
    Protocol,
    Sequence,
    TypedDict,
    TypeGuard,
    Unpack,
    overload,
    runtime_checkable,
)

from .files import (
    BUILTIN_RESULT_KINDS,
    CheckScope,
    CheckSelectionReport,
    GitExecution,
    ScopeReport,
    run_git,
    verified_commit,
)
from .graph_evidence import GRAPH_EDGES_FIELD, GRAPH_MODULES_FIELD
from .json_input import JsonObject, JsonValue, load_json, mapping, optional_field
from .policy import (
    HYGIENE,
    INVENTORY,
    TOP_LEVEL_KEYS,
    LAYER_ORDER,
    OBLIGATION_CLASS_FIELD,
    REASON_FIELD,
    RATCHET_BUDGET_SECONDS,
    RULE_FIELD,
    TIER_FIELD,
    AdapterName,
    BaselineEntry,
    CheckDef,
    ClassDef,
    Config,
    GateError,
    PolicyAdapter,
    RawTable,
    UnsupportedError,
    UsageError,
    policy_order,
    required_text,
)
from .ratchet import (
    STALE_BASELINE_ENTRY,
    BaselineMetric,
    Domain,
    Finding,
    FindingResult,
    RatchetCriteria,
    RatchetResult,
    load_baseline,
    tighter_bound,
)
from .ratchet import (
    evaluate as evaluate,
)
from .runner import (
    COMPLETED,
    EXECUTION_OUTCOMES,
    DiagnosticReport,
    Diagnostics,
    RunLimits,
    execution_outcome,
    mark_step,
    publication_file,
)

PASS = "pass"
FAIL = "fail"
NOT_APPLICABLE = "not_applicable"
REJECTED = "rejected"
ERROR = "error"
SCHEMA_FIELD = TOP_LEVEL_KEYS[0]
CHECKS_FIELD = TOP_LEVEL_KEYS[7]
OUTCOME_FIELD: Final = "outcome"
TESTS_FIELD = "tests"
EXECUTED_FIELD = "executed"
_GRAPH_SOURCE_FIELD = "source"
_COMPLEXITY_FIELD = "cc"
OWNERS_FIELD = "owners"
_OCCURRENCES_FIELD = "occurrences"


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
    tier: int | None
    enforcement: str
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
    resolved_baseline_entries: list[str]
    unmeasured_baseline_entries: list[str]
    reason: str | None
    location_coverage: str
    tool: NotRequired[dict[str, str]]
    measurement: NotRequired[Measurement]
    selection: NotRequired[CheckSelectionReport]
    definitions: NotRequired[Sequence[EdebugDefinition]]


@dataclass
class CheckResult:
    """Retain an adapter's execution, raw outcome and evidence for later decision assembly."""
    id: str
    kind: str
    tier: int | None
    enforcement: str
    adapter: str
    evidence: tuple[str, ...]
    metric_version: str
    outcome: str
    execution: str
    duration_seconds: float
    budget_seconds: int | None
    findings: Sequence[ResultFinding] = field(default_factory=list)
    resolved_baseline_entries: list[str] = field(default_factory=list)
    unmeasured_baseline_entries: list[str] = field(default_factory=list)
    threshold: float | None = None
    baseline_path: Path | None = None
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
    resolved_base: str | None = None
    declared_location_coverage: str = "none"

    def is_satisfied(self) -> bool:
        """Resolve policy satisfaction from the explicit verdict or the recorded outcome."""
        if self.satisfied is not None:
            return self.satisfied
        if self.outcome in (PASS, NOT_APPLICABLE):
            return True
        return self.kind == "check" and self.enforcement == "advisory"

    def completed_with_verdict(self) -> bool:
        """Indicate whether execution produced a usable pass or fail measurement."""
        return self.execution == COMPLETED and self.outcome in (PASS, FAIL)

    def stale_baseline_subjects(self) -> list[str]:
        """List the subjects of missing-file baseline findings."""
        return [
            row.subject for row in self.findings
            if isinstance(row, FindingResult) and row.kind == STALE_BASELINE_ENTRY
        ]

    def has_stale_baseline(self) -> bool:
        """Identify a file-bound baseline finding that must block publication."""
        return bool(self.stale_baseline_subjects())

    def enforces_policy(self) -> bool:
        """Determine whether this check's verdict is binding on the gate."""
        return self.enforcement == "enforced" or self.has_stale_baseline()

    def to_json(self) -> _CheckReport:
        """Serialize one check with its diagnostics, policy status and applicable evidence."""
        document = _CheckReport(
            id=self.id,
            kind=self.kind,
            tier=self.tier,
            enforcement=self.enforcement,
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
            resolved_baseline_entries=list(self.resolved_baseline_entries),
            unmeasured_baseline_entries=list(self.unmeasured_baseline_entries),
            reason=self.reason,
            location_coverage=self._location_coverage(),
        )
        if self.tool is not None:
            document["tool"] = self.tool
        document = {**document, **self.report_fields}
        measurement = self.measurement
        if self.adapter in (*CRAP_ADAPTERS, AdapterName.SHELL_CRAP):
            measurement = {"function_measurements": [], **(measurement or {})}
        if measurement is not None:
            document["measurement"] = measurement
        return document

    def _location_coverage(self) -> str:
        coverage = self.declared_location_coverage
        if coverage == "complete" and _incomplete_locations(self):
            return "partial"
        return coverage


def _location_coverage(descriptor: PolicyAdapter | None) -> str:
    return descriptor.location_coverage if descriptor is not None else "none"


def _incomplete_locations(result: CheckResult) -> bool:
    return result.ratchet is not None and any(
        item.locations is None for item in result.ratchet.findings
    )


def load_check_baseline(check: CheckDef) -> list[BaselineEntry]:
    """Return the effective entries or validate the on-disk baseline for a configured check."""
    if check.effective_baseline is not None:
        return list(check.effective_baseline)
    if check.baseline is None:
        return []
    descriptor = check.descriptor
    extras = descriptor.extras if descriptor is not None else ()
    return load_baseline(
        check.baseline,
        metric=BaselineMetric(
            check_id=check.id,
            metric_version=check.metric_version,
            allowed_extras=extras,
            descriptor=descriptor,
            direction=check.direction,
        ),
    )


Baselines = dict[str, list[BaselineEntry]]


def configured_layers(config: Config) -> dict[str, str]:
    """Index effective layer assignments for configured checks."""
    return {check.id: check.layer for check in config.checks.values() if check.layer is not None}


def baseline_entries(config: Config) -> Baselines:
    """Load every configured baseline so a later debt comparison uses one policy snapshot."""
    return {check.id: load_check_baseline(check)
            for check in config.checks.values() if check.baseline is not None}


def _is_advisory_finding(finding: ResultFinding) -> bool:
    if not isinstance(finding, FindingResult) or finding.error is not None:
        return True
    if finding.direction == "min":
        floor = finding.bound if finding.bound is not None else finding.threshold
        return finding.value < floor
    return finding.value > finding.threshold


def advisory_findings(result: CheckResult) -> list[FindingDocument]:
    """Count measured debt in an advisory result without treating failed execution as a pass."""
    findings = [item for item in result.findings if _is_advisory_finding(item)]
    if not findings and (result.execution, result.outcome) == (COMPLETED, FAIL):
        return [{SUBJECT_FIELD: "check", "message": result.reason}]
    return _advisory_documents(findings, result.ratchet)


def _covered_by_accepted(finding: ResultFinding, subjects: set[str]) -> bool:
    return isinstance(finding, FindingResult) and finding.covered_by_baseline and finding.subject in subjects


def _advisory_documents(
    findings: list[ResultFinding], ratchet: RatchetResult | None,
) -> list[FindingDocument]:
    accepted = {
        entry.subject for entry in ratchet.entries if entry.accepted
    } if ratchet is not None else set()
    return [_finding_json(item) for item in findings if not _covered_by_accepted(item, accepted)]


class _LayerDebtReport(TypedDict):
    """Serialize one layer's stored and measured debt."""
    name: str
    checks: list[str]
    debt: int
    baseline_entries: dict[str, int]
    accepted: dict[str, int]
    advisory_findings: dict[str, int]
    unmeasured_advisory: list[str]
    failing: list[str]


@dataclass(frozen=True)
class LayerDebt:
    """Keep baseline, advisory and failure counts for one ordered policy layer."""
    name: str
    checks: tuple[str, ...]
    baseline_entries: dict[str, int]
    accepted: dict[str, int]
    advisory_findings: dict[str, int]
    unmeasured_advisory: tuple[str, ...]
    failing: tuple[str, ...]

    @property
    def debt(self) -> int:
        """Sum stored and observed debt that contributes to the layer's priority."""
        return sum(self.baseline_entries.values()) + sum(self.advisory_findings.values())

    def to_json(self) -> _LayerDebtReport:
        """Expose layer totals, assigned checks and unmeasured advisory IDs."""
        return _LayerDebtReport(
            name=self.name, checks=list(self.checks), debt=self.debt,
            baseline_entries=self.baseline_entries, accepted=self.accepted,
            advisory_findings=self.advisory_findings,
            unmeasured_advisory=list(self.unmeasured_advisory), failing=list(self.failing),
        )


def _advisory_counts(results: list[CheckResult]) -> dict[str, int]:
    return {
        result.id: len(advisory_findings(result)) for result in results
        if result.enforcement == "advisory"
        and (result.completed_with_verdict() or result.outcome == NOT_APPLICABLE)
    }


def _layer_counts(checks: tuple[str, ...], counts: dict[str, int]) -> dict[str, int]:
    return {identifier: counts[identifier] for identifier in checks if identifier in counts}


def _layer_members(checks: tuple[str, ...], members: set[str]) -> tuple[str, ...]:
    return tuple(identifier for identifier in checks if identifier in members)


@dataclass(frozen=True, kw_only=True)
class _LayerCounts:
    assigned: dict[str, str]
    baselines: dict[str, int]
    accepted: dict[str, int]
    advisory: dict[str, int]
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
    """Bundle measured findings, accepted entries and the domain used to judge them."""
    findings: list[Finding]
    entries: list[BaselineEntry]
    domain: Domain
    measurement: Measurement | None = None


@dataclass(frozen=True, kw_only=True)
class CrapRecord:
    """Provide coverage findings and their domain resolver for reporting and baseline evaluation."""
    findings: list[Finding]
    domain_for: Callable[[list[BaselineEntry]], Domain]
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


@dataclass(frozen=True, kw_only=True)
class _ObligationChecks:
    by_id: dict[str, CheckResult]
    reasons: dict[tuple[str, int], str]


@dataclass(frozen=True, kw_only=True)
class LedgerIdentity:
    """Identify a ledger run using its beginning, end, gate version and policy digest."""
    run_id: str
    start: ConsumerIdentity
    end: ConsumerIdentity
    version: str
    digest: str


@dataclass(frozen=True, kw_only=True)
class LedgerSelection:
    """Carry check selection, scope and executed results for the terminal ledger row."""
    selected: list[str] | None
    scope: CheckScope
    results: list[CheckResult]


class InterruptedCheck(TypedDict):
    """Record the check that halted before producing its result."""

    id: str
    adapter: str
    metric_version: str
    execution: str
    outcome: None
    satisfied: None
    duration_seconds: float
    termination: str


@dataclass(frozen=True, kw_only=True)
class LedgerTerminal:
    """Describe whether and how an evidence run ended before publication."""
    interrupted: InterruptedCheck | None
    status: int | None
    termination: str | None


def _layer_row(
    name: str,
    *,
    counts: _LayerCounts,
) -> LayerDebt:
    checks = tuple(identifier for identifier, layer in counts.assigned.items() if layer == name)
    return LayerDebt(
        name, checks,
        _layer_counts(checks, counts.baselines),
        _layer_counts(checks, counts.accepted),
        _layer_counts(checks, counts.advisory),
        _layer_members(checks, counts.unmeasured),
        _layer_members(checks, counts.failing),
    )


def _unmeasured_advisories(config: Config, advisory: dict[str, int]) -> set[str]:
    return {check.id for check in config.checks.values() if check.enforcement == "advisory"} - advisory.keys()


def layer_ledger(config: Config, baselines: Baselines, results: list[CheckResult]) -> tuple[LayerDebt, ...]:
    """Merge stored baseline debt with current measured advisory debt by policy layer."""
    assigned = configured_layers(config)
    accepted = {
        identifier: sum(entry.accepted for entry in entries)
        for identifier, entries in baselines.items()
    }
    stored = {identifier: len(entries) - accepted[identifier] for identifier, entries in baselines.items()}
    advisory = _advisory_counts(results)
    counts = _LayerCounts(
        assigned=assigned, baselines=stored, accepted=accepted, advisory=advisory,
        unmeasured=_unmeasured_advisories(config, advisory), failing=_failed_with_findings(results),
    )
    return tuple(_layer_row(name, counts=counts) for name in LAYER_ORDER)


def _failed_with_findings(results: list[CheckResult]) -> set[str]:
    return {result.id for result in results if result.findings and not result.is_satisfied()}


def active_layer(rows: tuple[LayerDebt, ...]) -> LayerDebt | None:
    """Choose the earliest ordered layer with debt."""
    return next((row for row in rows if row.debt), None)


LayerReport = TypedDict("LayerReport", {
    "active_layer": str | None,
    "layers": list[_LayerDebtReport],
}, total=False)


def layer_report(rows: tuple[LayerDebt, ...]) -> LayerReport:
    """Serialize the ordered layer ledger and its active layer."""
    active = active_layer(rows)
    return {"active_layer": active.name if active is not None else None,
            "layers": [row.to_json() for row in rows]}


class _MetricChange(TypedDict):
    """Identify a check whose base and head baselines use different metrics."""
    id: str
    base_version: str
    head_version: str


@dataclass(frozen=True)
class BoundChanges:
    """Collect baseline growth and the metric changes that skipped comparison."""
    growth: list[str]
    metric_changes: list[_MetricChange]


def _baseline_growth(
    check: str, layer: str, entry: BaselineEntry, new: BaselineEntry | None,
) -> str | None:
    if new is None:
        return None
    label = f"{check}: {entry.subject} ({layer})"
    if new.direction != entry.direction:
        return f"{label}: baseline direction changed"
    if tighter_bound(entry.bound, new.bound, entry.direction) == new.bound:
        return None
    return f"{label}: baseline bound {entry.bound:g} to {new.bound:g}; a baseline bound cannot grow"


_RELOCATABLE_FAMILIES = {
    AdapterName.UNTYPED_INTERIOR: "untyped-interior",
    AdapterName.VARIANT_DISPATCH: "variant",
}


def _new_fingerprints(
    entries: dict[str, BaselineEntry], other: dict[str, BaselineEntry], family: str,
) -> dict[str, list[BaselineEntry]]:
    fingerprints: dict[str, list[BaselineEntry]] = defaultdict(list)
    for subject in entries.keys() - other.keys():
        path, _, identity = subject.rpartition(":")
        if path and identity.startswith(f"{family}/"):
            fingerprints[identity].append(entries[subject])
    return fingerprints


def _relocated_bounds(
    adapter: str, before: dict[str, BaselineEntry], after: dict[str, BaselineEntry],
) -> dict[str, BaselineEntry]:
    family = _RELOCATABLE_FAMILIES.get(adapter)
    if family is None:
        return {}
    removed = _new_fingerprints(before, after, family)
    added = _new_fingerprints(after, before, family)
    return {
        old[0].subject: new[0]
        for identity, old in removed.items()
        if len(old) == 1 and len(new := added.get(identity, [])) == 1
        and replace(new[0], subject=old[0].subject, bound=old[0].bound, direction=old[0].direction) == old[0]
    }


def _candidate_bounds_by_subject(
    prior: CheckDef, check: CheckDef,
    previous: list[BaselineEntry], candidate: list[BaselineEntry],
) -> dict[str, BaselineEntry]:
    after = {entry.subject: entry for entry in candidate}
    if prior.adapter == check.adapter:
        before = {entry.subject: entry for entry in previous}
        after.update(_relocated_bounds(prior.adapter, before, after))
    return after


def _check_baseline_growth(
    prior: CheckDef, previous: list[BaselineEntry], candidate: dict[str, BaselineEntry],
) -> list[str]:
    layer = prior.layer
    assert layer is not None
    return [
        message for entry in previous
        if (message := _baseline_growth(prior.id, layer, entry, candidate.get(entry.subject))) is not None
    ]


def _metric_change(prior: CheckDef, current: CheckDef) -> _MetricChange | None:
    if prior.baseline is None or current.baseline is None or prior.metric_version == current.metric_version:
        return None
    return {"id": prior.id, "base_version": prior.metric_version, "head_version": current.metric_version}


def compare_layer_bounds(
    base: Config, previous: Baselines, config: Config, current: Baselines,
) -> BoundChanges:
    """Find growth in comparable baselines and report checks whose metric changed."""
    changes = BoundChanges(growth=[], metric_changes=[])
    for prior in base.checks.values():
        if prior.layer is None or (check := config.checks.get(prior.id)) is None:
            continue
        if (metric_change := _metric_change(prior, check)) is not None:
            changes.metric_changes.append(metric_change)
            continue
        before = previous.get(prior.id, [])
        candidate = _candidate_bounds_by_subject(prior, check, before, current.get(prior.id, []))
        changes.growth.extend(_check_baseline_growth(prior, before, candidate))
    return changes


class _CheckFields(TypedDict, total=False):
    findings: Sequence[ResultFinding]
    resolved_baseline_entries: list[str]
    unmeasured_baseline_entries: list[str]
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
    return CheckResult(
        id=check.id,
        kind="check",
        tier=check.tier,
        enforcement=check.enforcement,
        adapter=check.adapter,
        evidence=check.evidence,
        metric_version=check.metric_version,
        outcome=outcome,
        execution=execution,
        duration_seconds=time.monotonic() - start if start is not None else 0.0,
        budget_seconds=budget_seconds,
        threshold=check.threshold,
        baseline_path=check.baseline,
        declared_location_coverage=_location_coverage(check.descriptor),
        **fields,
    )


def evaluate_ratchet(
    findings: list[Finding],
    entries: list[BaselineEntry],
    check: CheckDef,
    prefix: str,
    domain: Domain,
) -> tuple[RatchetResult | None, str | None]:
    """Compare a check's findings with its effective numeric threshold and baseline."""
    assert check.threshold is not None
    mark_step("ratchet evaluation")
    try:
        return (
            evaluate(
                findings,
                entries,
                domain=domain,
                criteria=RatchetCriteria(
                    threshold=check.threshold,
                    enforcement=check.enforcement,
                    prefix=prefix,
                    adapter=check.adapter,
                    direction=check.direction,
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
            return "ratchet findings did not satisfy the threshold or baseline"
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
    """Publish measured findings and exceptions together with the adapter's execution state."""
    ratchet = evidence.ratchet
    return check_result(
        check,
        start,
        outcome,
        execution=evidence.execution,
        budget_seconds=RATCHET_BUDGET_SECONDS,
        findings=ratchet.findings if ratchet is not None else [],
        resolved_baseline_entries=ratchet.resolved if ratchet is not None else [],
        unmeasured_baseline_entries=(
            ratchet.unmeasured if ratchet is not None else []
        ),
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
    ratchet, failure = evaluate_ratchet(
        record.findings, record.entries, check, prefix, record.domain
    )
    if ratchet is None:
        return ratchet_result(check, start, failure or ERROR, evidence=RatchetEvidence(reason=failure))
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
    """Resolve the measured coverage domain before checking scores against their baseline."""
    findings = record.findings
    try:
        mark_step("baseline loading")
        entries = load_check_baseline(check)
    except GateError as error:
        result = ratchet_error(check, start, prefix, error)
        result.measurement = record.measurement
        return result
    noun = record.nouns[1] if len(findings) == 1 else record.nouns[0]
    result = finish_ratchet(
        check,
        prefix,
        start,
        f"{len(findings)} {noun} within threshold",
        record=RatchetRecord(findings=findings, entries=entries, domain=record.domain_for(entries)),
    )
    result.measurement = record.measurement
    return result


def ratchet_error(
    check: CheckDef,
    start: float,
    prefix: str,
    error: Exception,
) -> CheckResult:
    """Publish a failed measurement with the underlying error as its reason."""
    message = str(error)
    print(f"{prefix}: {message}", file=sys.stderr)
    return ratchet_result(
        check,
        start,
        ERROR,
        evidence=RatchetEvidence(execution=ERROR, diagnostics=Diagnostics(error=message), reason=message),
    )


def configuration_error(
    check: CheckDef, start: float, prefix: str, error: Exception
) -> CheckResult:
    """The check could not measure because its configuration or input is unusable."""
    result = ratchet_error(check, start, prefix, error)
    result.configuration_error = True
    return result


def not_measured(check: CheckDef, start: float, prefix: str, reason: str) -> CheckResult:
    """Record why a check could not form a verdict from the available evidence."""
    print(f"{prefix}: not measured ({reason})", file=sys.stderr)
    return check_result(
        check, start, "unsupported", execution="not_run", satisfied=False, reason=reason,
    )


def _print_output(prefix: str, combined: str) -> None:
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


@dataclass(frozen=True, kw_only=True)
class _ClassObligation:
    class_name: str
    tier: int
    class_def: ClassDef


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
            _print_output(source.prefix, evidence.combined)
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
        _print_output(prefix, combined)
    return result


def gate_version() -> str:
    """Report the gate checkout's identity, including an indication of local changes."""
    root = Path(__file__).resolve().parent.parent
    if not os.path.lexists(root / ".git"):
        return "unknown: gate installed without a Git checkout"
    return _consumer_head(root) or "unknown: git returned no revision"


def _consumer_head(root: Path) -> str | None:
    head = run_git(root, ["rev-parse", "--verify", "--quiet", "HEAD"], "git rev-parse", expected=(0, 1))
    return head.stdout_text.strip() or None


def _index_supports_clean_status(root: Path) -> bool:
    index = run_git(root, ["ls-files", "-v", "-z"], "git ls-files")
    flags = (entry[:1] for entry in index.stdout.split(b"\0"))
    return not any(flag == b"S" or flag.islower() for flag in flags)


def _consumer_dirty(root: Path, options: list[str]) -> bool | None:
    status = run_git(root, ["status", "--porcelain", *options], "git status")
    if status.stdout_text.strip():
        return True
    if options and not _index_supports_clean_status(root):
        return None
    return False


class ConsumerIdentity(TypedDict):
    """Represent the candidate revision and dirty state included in run reports."""
    revision: str | None
    dirty: bool | None


def consumer_identity(root: Path, *, strict: bool = False) -> ConsumerIdentity:
    """Inspect Git to capture the candidate revision and working-tree status."""
    if strict:
        revision, _ = verified_commit(root, "HEAD")
        options = ["--untracked-files=all", "--ignore-submodules=none"]
    else:
        revision = _consumer_head(root)
        options = []
    return {"revision": revision, "dirty": _consumer_dirty(root, options)}


def unknown_identity() -> ConsumerIdentity:
    """Provide an explicit unknown revision and dirty state for failed identity collection."""
    return {"revision": None, "dirty": None}


def _policy_sha256(path: Path) -> str | None:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


TIER_EVIDENCE: dict[int, tuple[str, ...]] = {
    1: ("tests",),
    2: ("properties", "fuzzing"),
    3: ("bounded",),
    4: ("proof",),
}


def _counts_for(result: CheckResult, required: tuple[str, ...]) -> bool:
    disposition = result.kind, result.enforcement, result.outcome == NOT_APPLICABLE
    if disposition != ("check", "enforced", False) or not result.is_satisfied():
        return False
    matching = set(result.evidence).intersection(required)
    if TESTS_FIELD not in matching:
        return bool(matching)
    executed = (result.measurement or {}).get(TESTS_FIELD)
    return isinstance(executed, int) and executed >= 1


def _candidate_checks(
    class_def: ClassDef,
    by_id: dict[str, CheckResult],
    required: tuple[str, ...],
) -> list[str]:
    """The class's checks that declare the tier's required evidence."""
    return [
        check_id
        for check_id in class_def.checks
        if (result := by_id.get(check_id)) is not None
        and any(name in required for name in result.evidence)
    ]


def check_unsatisfied(result: CheckResult | None) -> bool:
    """Identify a prior check that ran and did not satisfy policy."""
    return result is not None and not result.is_satisfied()


def _root_causes(
    config: Config, identifier: str, by_id: dict[str, CheckResult]
) -> list[str]:
    """The root check ids an unsatisfied check's failure comes from."""
    roots: set[str] = set()
    for required in required_text(config, config.checks[identifier]):
        if check_unsatisfied(by_id.get(required)):
            roots.update(_root_causes(config, required, by_id))
    if not roots:
        return [identifier]
    return policy_order(config, roots)


def _check_causes(
    config: Config, identifier: str, by_id: dict[str, CheckResult]
) -> list[str] | None:
    """A check's root causes: ids for a consequence, null for a root."""
    if config.checks_module_contracts(identifier) and check_unsatisfied(by_id.get("inventory")):
        return ["inventory"]
    if identifier not in config.checks:
        return None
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


def _obligation_causes(
    config: Config,
    class_def: ClassDef,
    by_id: dict[str, CheckResult],
    required: tuple[str, ...],
) -> list[str] | None:
    """An unsatisfied obligation's root causes, or null when it is a policy gap."""
    roots: set[str] = set()
    for candidate in _candidate_checks(class_def, by_id, required):
        if by_id[candidate].is_satisfied():
            return None
        roots.update(_root_causes(config, candidate, by_id))
    return policy_order(config, roots) or None


type ObligationReport = dict[str, str | int | list[str] | None]


@dataclass
class Obligation:
    """The selected evidence and disposition for one required tier."""
    class_name: str
    tier: int
    required: list[str]
    checks: list[str] = field(default_factory=list)
    caused_by: list[str] | None = None
    reason: str | None = None
    status: str = "unsatisfied"

    def to_json(self) -> ObligationReport:
        """Serialize the class, tier and outcome using the result schema."""
        return {
            OBLIGATION_CLASS_FIELD: self.class_name,
            TIER_FIELD: self.tier,
            "status": self.status,
            "required": self.required,
            CHECKS_FIELD: self.checks,
            "caused_by": self.caused_by,
            REASON_FIELD: self.reason,
        }


def _obligation_entry(
    config: Config,
    *,
    partial: bool,
    checks: _ObligationChecks,
    requirement: _ClassObligation,
) -> Obligation:
    class_name = requirement.class_name
    tier = requirement.tier
    required = TIER_EVIDENCE[tier]
    entry = Obligation(class_name, tier, list(required))
    if partial:
        entry.status = "not_evaluated"
        entry.reason = "partial run"
        return entry
    if (class_name, tier) in checks.reasons:
        entry.status = "exempted"
        entry.reason = checks.reasons[(class_name, tier)]
        return entry
    candidates = _candidate_checks(requirement.class_def, checks.by_id, required)
    counted = [check_id for check_id in candidates if _counts_for(checks.by_id[check_id], required)]
    entry.checks = counted
    if counted:
        entry.status = "satisfied"
        return entry
    entry.caused_by = _obligation_causes(
        config, requirement.class_def, checks.by_id, required
    )
    return entry


def _obligation_inputs(
    config: Config, results: Iterable[CheckResult], *, partial: bool,
) -> tuple[dict[str, CheckResult], dict[tuple[str, int], str]]:
    if partial:
        return {}, {}
    by_id = {result.id: result for result in results}
    reasons = {
        (entry.class_name, entry.tier): entry.reason
        for entry in config.not_applicable
    }
    return by_id, reasons


def obligations(
    config: Config, results: Iterable[CheckResult], *, partial: bool = False,
) -> list[Obligation]:
    """One assurance obligation per code class and required tier."""
    by_id, reasons = _obligation_inputs(config, results, partial=partial)
    tiers = sorted(set(config.required_tiers))
    return [
        _obligation_entry(
            config,
            partial=partial,
            checks=_ObligationChecks(by_id=by_id, reasons=reasons),
            requirement=_ClassObligation(class_name=class_name, tier=tier, class_def=class_def),
        )
        for class_name, class_def in config.classes.items()
        if class_def.code
        for tier in tiers
    ]


def _builtins_pass(results: list[CheckResult]) -> bool:
    return all(
        result.is_satisfied()
        for result in results
        if result.kind in BUILTIN_RESULT_KINDS
    )


def _enforced_checks_pass(results: list[CheckResult]) -> bool:
    return all(
        result.is_satisfied()
        for result in results
        if result.kind == "check" and result.enforces_policy()
    )


def _advisory_failed(result: CheckResult) -> bool:
    return (
        result.kind == "check"
        and result.enforcement == "advisory"
        and result.outcome not in (PASS, NOT_APPLICABLE)
    )


def _baseline_exception(result: CheckResult) -> bool:
    return result.ratchet is not None and result.ratchet.exceptions


def _has_exceptions(results: list[CheckResult]) -> bool:
    return any(
        _advisory_failed(result) or _baseline_exception(result)
        for result in results
    )


def _run_passes(results: list[CheckResult], obligations: Iterable[Obligation]) -> bool:
    return (
        _builtins_pass(results)
        and _enforced_checks_pass(results)
        and all(item.status != "unsatisfied" for item in obligations)
    )


def decision(
    results: Iterable[CheckResult],
    obligations: Iterable[Obligation],
    *,
    partial: bool = False,
) -> str:
    """Derive the publication decision from available check outcomes and required obligations."""
    results = list(results)
    if not _run_passes(results, [] if partial else obligations):
        return REJECTED
    if partial:
        return "partial"
    return "accepted_with_exceptions" if _has_exceptions(results) else "accepted"


class PruneReport(TypedDict):
    """Expose requested baseline operations and whether their updates were written."""
    requested: list[str]
    performed: bool
    reason: str | None


class RecordReport(TypedDict):
    """Report new debt entries written for a layer or the reason recording was refused."""
    layer: str
    entries: dict[str, int]
    reason: str | None


class LayerOrderReport(TypedDict):
    """Describe baseline growth and metric changes against the judged revision."""
    status: Literal["pass", "fail", "not_measured"]
    base: dict[str, str] | None
    reason: str | None
    growth: list[str]
    removed_checks: list[str]
    metric_changes: list[_MetricChange]


class _WorklistChurn(TypedDict):
    """Record per-path churn counts and failures from rename-following Git history."""
    files: dict[str, int | None]
    errors: dict[str, str]


class HistoryUnavailable(TypedDict):
    """Explain why churn could not be measured."""
    status: str
    reason: str
    command: NotRequired[list[str]]


class ChurnCounts(TypedDict):
    """Count revisions and the lines they add or delete."""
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
    status: str
    range: HistoryRange
    follow_renames: bool
    files: dict[str, ChurnCounts]
    functions: list[FunctionChurn]
    coupling: list[HistoryCoupling]
    skipped_large_changesets: int


class GateFileIdentity(TypedDict, total=False):
    """Identify the gate files that were used to evaluate the checkout."""
    digest: str
    files: dict[str, str]


class TrustToolIdentity(TypedDict, total=False):
    """Identify the configured tool and the payload observed on disk."""
    version: str
    payload_sha256: str | None


class TrustIdentity(TypedDict, total=False):
    """Collect the revisions and digests used to detect changes during evaluation."""
    revision: str
    protected: dict[str, dict[str, str | None]]
    effective_inputs: dict[str, str | None]
    tools: dict[str, TrustToolIdentity]
    gate: GateFileIdentity


class ProtectedInputReport(TypedDict):
    """Report the observed content digests and authorization for a protected path."""
    path: str
    rev_sha256: str | None
    candidate_sha256: str | None
    status: str
    ignored_entries: NotRequired[list[str]]


class TrustReport(TypedDict):
    """Expose the trusted inputs and the observed identities before and after evaluation."""
    path: str
    digest: str
    protected: list[ProtectedInputReport]
    identity_before: TrustIdentity | None
    identity_after: TrustIdentity | None


class RunDocument(ScopeReport, LayerReport, total=False):
    """Represent the versioned JSON payload emitted after checks or policy errors."""
    schema: int
    gate_version: str
    revision: str | None
    dirty: bool | None
    policy_sha256: str | None
    decision: str
    state: str
    checks: list[_CheckReport]
    obligations: list[ObligationReport]
    history: HistoryMeasurement | HistoryUnavailable
    worklist_churn: _WorklistChurn
    prune: PruneReport
    record: RecordReport
    error: str | None
    selected: list[str]
    change_cost: dict[str, int | dict[str, str]]
    layer_order: LayerOrderReport
    trust: TrustReport


def add_scope(document: RunDocument, scope: CheckScope) -> None:
    """Attach the effective scope fields and graph evidence mode to the public run document."""
    report = scope.report()
    document["scope"] = report["scope"]
    document["evaluation_date"] = report["evaluation_date"]
    document["base"] = report["base"]
    document["resolved_base"] = report["resolved_base"]
    document["diff_base"] = report["diff_base"]
    document["policy_diff_bases"] = report["policy_diff_bases"]
    document["changed_paths"] = report["changed_paths"]
    document["widening_reasons"] = report["widening_reasons"]


def add_layer_report(document: RunDocument, rows: tuple[LayerDebt, ...]) -> None:
    """Add the ordered debt ledger and active layer to the run document."""
    report = layer_report(rows)
    document["active_layer"] = report["active_layer"]
    document["layers"] = report["layers"]


def error_document(
    policy: Path | None,
    message: str,
    *,
    prune: PruneReport | None = None,
    loaded_digest: str | None = None,
) -> RunDocument:
    """Construct a standard report for failures that prevent check evaluation."""
    return RunDocument(
        schema=3,
        gate_version="unknown: verification did not complete",
        revision=None,
        dirty=None,
        policy_sha256=loaded_digest if loaded_digest is not None else (
            _policy_sha256(policy) if policy is not None else None
        ),
        decision=ERROR,
        state=ERROR,
        checks=[],
        obligations=[],
        history=HistoryUnavailable(status="not measured", reason=message),
        prune=prune or PruneReport(requested=[], performed=False, reason=None),
        error=message,
    )


def _write_record(fd: int, line: bytes) -> None:
    if os.write(fd, line) != len(line):
        raise OSError(errno.EIO, "short ledger write")


def _open_ledger(path: Path) -> int:
    return os.open(path, os.O_RDWR | os.O_APPEND | os.O_NONBLOCK)


def _lock_ledger(fd: int) -> None:
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        raise OSError(errno.EINVAL, "ledger destination must be a regular file")
    fcntl.flock(fd, fcntl.LOCK_EX)
    size = os.fstat(fd).st_size
    if size and os.pread(fd, 1, size - 1) != b"\n":
        raise OSError(errno.EINVAL, "ledger ends with an incomplete record")


def _append_record(fd: int, line: bytes) -> None:
    try:
        _lock_ledger(fd)
        _write_record(fd, line)
    finally:
        os.close(fd)


def _publish_first_record(path: Path, line: bytes) -> None:
    with publication_file(dir=path.parent) as (fd, publish):
        _write_record(fd, line)
        try:
            publish(path)
        except FileExistsError:
            _append_record(_open_ledger(path), line)


def _publish_record(path: Path, line: bytes) -> None:
    try:
        fd = _open_ledger(path)
    except FileNotFoundError:
        _publish_first_record(path, line)
    else:
        _append_record(fd, line)


def _prepare_ledger(path: Path) -> None:
    try:
        fd = _open_ledger(path)
    except FileNotFoundError:
        if path.is_symlink():
            raise
        with publication_file(dir=path.parent):
            return
    try:
        _lock_ledger(fd)
    finally:
        os.close(fd)


def prepare_ledger(path: Path, supplied: str) -> None:
    """Validate the destination before any terminal evidence row is written."""
    try:
        _prepare_ledger(path)
    except OSError as error:
        raise UsageError(f"check: cannot write the gate ledger to {supplied}: {error}") from error


def append_ledger[Value](path: Path, supplied: str, record: Mapping[str, Value]) -> None:
    """Append one terminal record to the validated ledger without discarding earlier records."""
    line = (json.dumps(record, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
    try:
        _publish_record(path, line)
    except OSError as error:
        raise UsageError(f"check: cannot write the gate ledger to {supplied}: {error}") from error


PATH_FIELD: Final = "path"
LINE_FIELD: Final = "line"
TARGET_FIELD: Final = "target"
SUBJECT_FIELD: Final = "subject"
NAME_FIELD: Final = "name"
KIND_FIELD: Final = "kind"
ACCESS_FIELD: Final = "access"
KEY_FIELD: Final = "key"
OWNER_FIELD: Final = "owner"
ADDED_FIELD: Final = "added"
CALL_SITES_FIELD: Final = "call_sites"
DIRECT_TEST_FIELD: Final = "direct_test"
CALLER_FIELD: Final = "caller"
HELPER_FIELD: Final = "helper"
HELPER_FILE_FIELD: Final = "helper_file"
HELPER_NAME_FIELD: Final = "helper_name"
CC_BEFORE_FIELD: Final = "cc_before"
CC_AFTER_FIELD: Final = "cc_after"
LITERALS_FIELD: Final = "literals"
FIRST_FIELD: Final = "first"
SECOND_FIELD: Final = "second"
SIMILARITY_FIELD: Final = "similarity"
MIN_TOKENS_FIELD: Final = "min_tokens"
MAX_TOKENS_FIELD: Final = "max_tokens"
CALLEE_FIELD: Final = "callee"
FORWARDED_FIELD: Final = "forwarded"
CONSTANTS_FIELD: Final = "constants"
CHAIN_DEPTH_FIELD: Final = "chain_depth"
CHAIN_FIELD: Final = "chain"
LONGEST_FIELD: Final = "longest"
RATIO_FIELD: Final = "ratio"
TOKENS_FIELD: Final = "tokens"


_FINDING_IDENTITY_FIELDS = (RULE_FIELD, NAME_FIELD)
_FINDING_FIELDS = (
    SUBJECT_FIELD, *_FINDING_IDENTITY_FIELDS, "module", "key", "pattern", OWNERS_FIELD, "source_module",
    "target_module", "failed_conditions", "permitted_entry_points", "capability", OWNER_FIELD, "modules",
    "protected_path", "stage", "kind", "access",
)
_EDGE_FIELDS = ("source", "target", "line", "kind")
_FILE_FIELD = "file"
_FUNCTION_FIELD = "function"
_MEASUREMENT_FIELDS = (
    "path", _FILE_FIELD, "line", "column", "codepoint", "byte_offset", "cc", "statements", "executed",
    "excluded_lines", "points", "hits", *_FINDING_IDENTITY_FIELDS, "component", CALL_SITES_FIELD,
    DIRECT_TEST_FIELD, CALLER_FIELD, HELPER_FIELD, HELPER_FILE_FIELD, HELPER_NAME_FIELD, CC_BEFORE_FIELD,
    CC_AFTER_FIELD, _FUNCTION_FIELD, "operator", "outcome", TESTS_FIELD, LITERALS_FIELD, FIRST_FIELD,
    SECOND_FIELD, SIMILARITY_FIELD, MIN_TOKENS_FIELD, MAX_TOKENS_FIELD, CALLEE_FIELD, FORWARDED_FIELD,
    CONSTANTS_FIELD, CHAIN_DEPTH_FIELD, CHAIN_FIELD, LONGEST_FIELD, RATIO_FIELD, TOKENS_FIELD,
)


def _fields[Value](record: Mapping[str, Value], names: Iterable[str]) -> dict[str, Value]:
    return {key: record[key] for key in names if key in record}


_MEASUREMENT_SEQUENCES = {
    "cycle": _EDGE_FIELDS,
    "occurrences": ("path", "line", "column", "codepoint"),
    OWNERS_FIELD: ("path", "line", "name", "kind", LITERALS_FIELD),
}


def _measurement_sequences[Value](record: Mapping[str, Value]) -> dict[str, list[RawTable]]:
    sequences = _MEASUREMENT_SEQUENCES
    if record.get(RULE_FIELD) == "file-cycle":
        sequences = {**sequences, _OCCURRENCES_FIELD: _EDGE_FIELDS}
    return {
        key: [_fields(row, fields) for row in _map_list(record[key], dict, key)]
        for key, fields in sequences.items() if key in record
    }


def _measurement_values[Value](record: Mapping[str, Value]) -> RawTable:
    fields: tuple[str, ...] = _MEASUREMENT_FIELDS
    if record.get(RULE_FIELD) == "file-cycle":
        fields = (*fields, "boundary")
    projected: RawTable = _fields(record, fields)
    if "edge" in record:
        projected["edge"] = _fields(mapping(record["edge"], "edge"), _EDGE_FIELDS)
    if "limit" in record:
        limit = record["limit"]
        projected["limit"] = (
            _fields(limit, ("min_tokens", "max_tokens", "similarity")) if isinstance(limit, dict) else limit
        )
    return projected


class _LocationRange(TypedDict):
    path: str
    start_line: int | None
    end_line: int | None


def _range(path: str, start: int | None, end: int | None) -> _LocationRange:
    return {PATH_FIELD: path, "start_line": start, "end_line": end}


class _LedgerMetricFinding(TypedDict):
    subject: str
    value: float
    bound: float | None
    threshold: float
    covered_by_baseline: bool
    blocking: bool
    expired: bool
    baseline_expires: str | None
    locations: list[_LocationRange] | None
    location: NotRequired[str]
    measurement: NotRequired[RawTable]


def _ratchet_finding(finding: FindingResult) -> _LedgerMetricFinding:
    expiry = finding.baseline_expires
    row: _LedgerMetricFinding = {
        SUBJECT_FIELD: finding.subject,
        "value": finding.value,
        "bound": finding.bound,
        "threshold": finding.threshold,
        "covered_by_baseline": finding.covered_by_baseline,
        "blocking": finding.blocking,
        "expired": finding.expired,
        "baseline_expires": expiry.isoformat() if expiry else None,
        "locations": None,
    }
    if finding.locations is None:
        row["location"] = finding.location
    else:
        row["locations"] = [_range(item.path, item.start_line, item.end_line) for item in finding.locations]
    if finding.measurement is not None:
        row["measurement"] = {
            **_measurement_values(finding.measurement),
            **_measurement_sequences(finding.measurement),
        }
    return row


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


def _ledger_finding(finding: ResultFinding) -> _LedgerMetricFinding | FindingDocument:
    if isinstance(finding, FindingResult):
        return _ratchet_finding(finding)
    row = _fields(finding, _FINDING_FIELDS)
    edge = mapping(finding.get("edge") or {}, "edge")
    if edge:
        row["edge"] = _fields(edge, _EDGE_FIELDS)
    row["locations"] = _finding_locations(finding, edge)
    if row["locations"] is None:
        row.update(_fields(finding, ("location",)))
    return row


def _reported_findings(result: CheckResult) -> Sequence[ResultFinding]:
    if result.adapter in (AdapterName.COMMENTS, AdapterName.ENV_SURFACE) and result.measurement is not None:
        rows = _map_list(result.measurement.get("findings", []), dict, "measurement.findings")
        return [*result.findings, *rows]
    return result.findings


def _check_base(result: CheckResult) -> str | None:
    if result.resolved_base is not None:
        return result.resolved_base
    reported = (result.measurement or {}).get("base")
    commit = reported.get("commit") if isinstance(reported, dict) else None
    return commit if isinstance(commit, str) else None


class _LedgerCheckReport(_SuiteReportFields):
    id: str
    adapter: str
    metric_version: str
    execution: str
    outcome: str
    duration_seconds: float
    satisfied: bool
    enforcement: str
    location_coverage: str
    resolved_baseline_entries: list[str]
    unmeasured_baseline_entries: list[str]
    resolved_base: str | None
    selection: dict[str, list[str]] | None
    findings: list[_LedgerMetricFinding | FindingDocument]
    measurement: NotRequired[Measurement | None]


def _ledger_check(result: CheckResult) -> _LedgerCheckReport:
    fields = result.report_fields.copy()
    selection = fields.pop("selection", None)
    fields.pop("definitions", None)
    suite: _SuiteReportFields = fields
    row = _LedgerCheckReport(
        id=result.id,
        adapter=result.adapter,
        metric_version=result.metric_version,
        execution=result.execution,
        outcome=result.outcome,
        duration_seconds=round(result.duration_seconds, 6),
        satisfied=result.is_satisfied(),
        enforcement=result.enforcement,
        location_coverage=result._location_coverage(),
        resolved_baseline_entries=result.resolved_baseline_entries,
        unmeasured_baseline_entries=result.unmeasured_baseline_entries,
        resolved_base=_check_base(result),
        selection=None if selection is None else {
            "selected": list(selection["selected"]),
            "left_out": list(selection["left_out"]),
        },
        findings=[_ledger_finding(item) for item in _reported_findings(result)],
    )
    row = {**row, **suite}
    if result.adapter == AdapterName.TEST_COST:
        row["measurement"] = result.measurement
    return row


def _exemptions(document: RunDocument) -> list[ObligationReport]:
    return [
        _fields(item, (OBLIGATION_CLASS_FIELD, TIER_FIELD))
        for item in document.get("obligations", [])
        if item["status"] == "exempted"
    ]


class _LedgerReport(ScopeReport):
    """Expose the observed outcome, attribution and supporting check evidence of a run."""
    schema: int
    run_id: str
    gate_version: str
    policy_sha256: str | None
    start: ConsumerIdentity
    end: ConsumerIdentity
    attribution_revision: str | None
    selected: list[str] | None
    decision: str
    exit_status: int | None
    complete: bool
    termination: str | None
    checks: list[_LedgerCheckReport | InterruptedCheck]
    exemptions: list[ObligationReport]


def ledger_record(
    *,
    document: RunDocument,
    identity: LedgerIdentity,
    selection: LedgerSelection,
    terminal: LedgerTerminal,
) -> _LedgerReport:
    """Build the durable terminal row from the report, selected checks and run fingerprints."""
    start = identity.start
    termination = terminal.termination
    attributable = start == identity.end and start["dirty"] is False
    rows: list[_LedgerCheckReport | InterruptedCheck] = [
        _ledger_check(result) for result in selection.results
    ]
    if terminal.interrupted is not None:
        rows.append(terminal.interrupted)
    return _LedgerReport(
        schema=1, run_id=identity.run_id, gate_version=identity.version, policy_sha256=identity.digest,
        start=start, end=identity.end, attribution_revision=start["revision"] if attributable else None,
        **selection.scope.report(),
        selected=selection.selected, decision=document["decision"] if termination is None else ERROR,
        exit_status=terminal.status, complete=termination is None, termination=termination,
        checks=rows, exemptions=_exemptions(document),
    )


CRAP_ADAPTERS = {AdapterName.PYTHON_CRAP, AdapterName.ELISP_CRAP}
_GRAPH_UNRESOLVED = "unresolved"
MAP_GRAPH_FIELDS = (GRAPH_MODULES_FIELD, GRAPH_EDGES_FIELD, _GRAPH_UNRESOLVED)
MAP_CRAP_FIELDS = ("function_measurements",)
MAP_RECORD_SCOPE: Final = "record"
MAP_SCOPES = {
    "full": "full", "prune": "full", MAP_RECORD_SCOPE: "full",
    "partial": "targeted", "targeted": "targeted",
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
    resolved_baseline_entries: NotRequired[JsonValue]
    unmeasured_baseline_entries: NotRequired[JsonValue]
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
        condition=row["outcome"] in (PASS, FAIL, NOT_APPLICABLE, "unsupported", ERROR),
        field="checks.outcome",
    )
    _map_list(row.get("findings"), dict, "checks.findings")
    _require(condition=isinstance(row.get("measurement", {}), dict), field="checks.measurement")
    reason = row.get(REASON_FIELD)
    _require(condition=reason is None or isinstance(reason, str), field="checks.reason")


def _map_validate_header(document: JsonObject) -> None:
    _require(condition=document.get(SCHEMA_FIELD) in (3, 4), field="check result schema")
    scope = document.get("scope")
    _require(condition=isinstance(scope, str) and scope in MAP_SCOPES, field="scope")
    _require(condition=isinstance(document.get("decision"), str), field="decision")
    for key in ("revision", "policy_sha256"):
        value = document[key]
        _require(condition=value is None or isinstance(value, str), field=key)
    _map_list(document.get("obligations"), dict, "obligations")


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
    if document["decision"] != ERROR:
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


def _not_selected(checks: list[_MapCheck], layers: list[JsonObject]) -> list[_Record]:
    seen = {check["id"] for check in checks}
    configured = dict.fromkeys(
        name for row in layers for name in _map_list(row["checks"], str, "layers.checks")
    )
    return [{"check": name, REASON_FIELD: "not selected"} for name in configured if name not in seen]


def _check_omission(check: _MapCheck) -> _Record:
    return {"check": check["id"], REASON_FIELD: _check_reason(check)}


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


def _omissions(checks: list[_MapCheck], layers: list[JsonObject]) -> _Record:
    return {
        "not_run": [_check_omission(check) for check in checks if check["execution"] == "not_run"]
        + _not_selected(checks, layers),
        "not_measured": [
            {"check": check["id"], REASON_FIELD: reason}
            for check in checks if (reason := _missing_measurement_reason(check)) is not None
        ],
    }


def _map_locations[Value](finding: Mapping[str, Value]) -> list[_LocationRange]:
    edge = mapping(finding.get("edge") or {}, "findings.edge")
    return _finding_locations(finding, edge) or []


_BLOCKING = "blocking"
_BASELINED = "baselined"
_MEASUREMENT = "measurement"
_FINDING_KINDS = (_BLOCKING, _BASELINED, _MEASUREMENT)


class WorklistRowReport(TypedDict):
    """Expose the priority inputs alongside the calculated worklist score."""
    check: str
    subject: str
    churn: int
    bound: float | None
    value: float
    churn_x_value: float
    location: str


@dataclass(frozen=True)
class WorklistRow:
    """One measured item and the inputs to its cleanup priority."""
    check: str
    subject: str
    churn: int
    bound: float | None
    value: float
    location: str

    def product(self) -> float:
        """Weight the current value by the number of revisions to the file."""
        return self.churn * self.value

    def to_json(self) -> WorklistRowReport:
        """Serialize the ranked item in worklist format."""
        return WorklistRowReport(
            check=self.check, subject=self.subject, churn=self.churn,
            bound=self.bound, value=self.value, churn_x_value=self.product(),
            location=self.location,
        )


def rank_worklist_rows(rows: list[WorklistRow]) -> list[WorklistRow]:
    """Rank by churn times current value, with a stable check and subject tie-break."""
    return sorted(rows, key=lambda row: (-row.product(), row.check, row.subject))


def worklist_max_bound(direction: str, bound: float, threshold: float | None) -> bool:
    """Decide whether a ceiling is above the threshold and belongs in the worklist."""
    return direction == "max" and (threshold is None or bound > threshold)


def worklist_location_file(location: str) -> str:
    """Recover the first path from the legacy worklist display location."""
    first = location.split(";", 1)[0].strip()
    path, separator, _line = first.rpartition(":")
    return path if separator else first


def worklist_file_churn(root: Path, file: str, revision: str | None = None) -> int | None:
    """Count complete rename-following Git history for one literal path."""
    command = f"git --literal-pathspecs log --follow --format=%H -- {file}"
    result = run_git(
        root, ["--literal-pathspecs", "log", "--follow", "--format=%H",
               *([revision] if revision else []), "--", file], command,
        execution=GitExecution(limits=RunLimits(budget_seconds=60.0, capture_limit=None)),
    )
    if result.output_truncated:
        raise GateError(f"{command}: expected complete output, got truncated output")
    return len(result.stdout_text.splitlines()) or None


def _finding_kind[Value](finding: Mapping[str, Value], outcome: str) -> str:
    if finding.get(_BLOCKING) is True:
        return _BLOCKING
    if finding.get("covered_by_baseline") is True:
        return _BASELINED
    if _BLOCKING not in finding and outcome == FAIL:
        return _BLOCKING
    return _MEASUREMENT


class _MapFinding(TypedDict):
    finding: JsonObject
    kind: str
    locations: list[_LocationRange]
    location: NotRequired[_LocationRange]


def _located_row(row: _MapFinding, locations: list[_LocationRange]) -> _MapFinding:
    return _MapFinding(finding=row["finding"], kind=row["kind"],
                       location=locations[0], locations=locations)


def _finding_counts(rows: Iterable[_MapFinding]) -> dict[str, int]:
    counts = dict.fromkeys(_FINDING_KINDS, 0)
    for row in rows:
        counts[row["kind"]] += 1
    return counts


class _FindingOverlay(TypedDict):
    status: str
    items: list[_MapFinding]


class _Node(TypedDict):
    crap: dict[str, _Record]
    findings: dict[str, _FindingOverlay]
    clone_groups: NotRequired[_Record]
    baseline_entries: NotRequired[_Record]
    churn: NotRequired[_Record]
    hotspot: NotRequired[_Record]


class _FunctionNode(_Node):
    subject: str
    start_line: int
    end_line: int


_InventoryFields = TypedDict(
    "_InventoryFields", {"class": str | None, "lines": int | None}, total=False,
)


class _FileNode(_Node, _InventoryFields):
    path: str
    kind: NotRequired[str]
    functions: dict[tuple[int, int, str], _FunctionNode] | list[_FunctionNode]
    finding_counts: NotRequired[dict[str, int]]


def _file_functions(file: _FileNode) -> dict[tuple[int, int, str], _FunctionNode]:
    functions = file["functions"]
    assert isinstance(functions, dict)
    return functions


def _file_node(files: dict[str, _FileNode], path: str) -> _FileNode:
    _require(condition=isinstance(path, str), field="evidence path")
    return files.setdefault(path, {PATH_FIELD: path, "functions": {}, "crap": {}, "findings": {}})


def _map_findings(check: _MapCheck) -> list[_MapFinding]:
    return [
        _MapFinding(finding=finding, kind=_finding_kind(finding, check["outcome"]),
                    locations=_map_locations(finding))
        for finding in check["findings"]
    ]


def _rankable_baseline[Value](finding: Mapping[str, Value], direction: str) -> bool:
    bound, threshold = finding.get("bound"), finding.get("threshold")
    return (
        isinstance(bound, (int, float)) and isinstance(threshold, (int, float))
        and worklist_max_bound(direction, bound, threshold)
    )


def _rankable_finding[Value](finding: Mapping[str, Value], kind: str, direction: str) -> bool:
    if not isinstance(finding.get(SUBJECT_FIELD), str) or type(finding.get("value")) not in (int, float):
        return False
    if kind == _BLOCKING:
        return ERROR not in finding
    return kind == _BASELINED and _rankable_baseline(finding, direction)


def _ranked_path[Value](finding: Mapping[str, Value], locations: list[_LocationRange]) -> str | None:
    if locations:
        return locations[0]["path"]
    display = finding.get("location")
    return worklist_location_file(display) if isinstance(display, str) and display else None


def _worklist_paths(checks: Iterable[CheckResult]) -> set[str]:
    paths = set()
    for check in checks:
        for raw in check.findings:
            finding = _finding_json(raw)
            kind = _finding_kind(finding, check.outcome)
            direction = raw.direction if isinstance(raw, FindingResult) else "max"
            if _rankable_finding(finding, kind, direction):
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


def _attach_findings(files: dict[str, _FileNode], check: str, findings: list[_MapFinding]) -> None:
    for row in findings:
        by_path: dict[str, list[_LocationRange]] = defaultdict(list)
        for location in row["locations"]:
            by_path[location["path"]].append(location)
        for path, locations in by_path.items():
            _finding_rows(_file_node(files, path), check).append(_located_row(row, locations))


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


def _function_node[Value](file: _FileNode, row: Mapping[str, Value]) -> _FunctionNode:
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


def _add_measured_paths(files: dict[str, _FileNode], check: _MapCheck) -> None:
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


def _node_overlays(node: _Node, adapters: dict[str, str]) -> None:
    clones: list[_Record] = [
        {"check": check, **item}
        for check, overlay in node["findings"].items() if adapters[check] == "clones"
        for item in overlay["items"]
    ]
    node["clone_groups"] = _located_overlay(clones)
    node["baseline_entries"] = _located_overlay(_located_baselines(node))


def _located_overlay(rows: list[_Record]) -> _Record:
    if not rows:
        return _map_missing("no located evidence in result for this node")
    return {"status": "measured", "items": rows}


def _located_baselines(node: _Node) -> list[_Record]:
    return [
        {"check": check, **item}
        for check, overlay in node["findings"].items()
        for item in overlay["items"] if item["finding"].get("baseline_reason") is not None
    ]


def _overlaps(location: _LocationRange, function: _FunctionNode) -> bool:
    start, end = location.get("start_line"), location.get("end_line")
    if start is None or end is None:
        return False
    return start <= function["end_line"] and end >= function["start_line"]


def _function_findings(file: _FileNode, function: _FunctionNode) -> None:
    for check, overlay in file["findings"].items():
        for row in overlay["items"]:
            locations = [location for location in row["locations"] if _overlaps(location, function)]
            if locations:
                _finding_rows(function, check).append(_located_row(row, locations))


def _file_finding_counts(file: _FileNode) -> dict[str, int]:
    return _finding_counts(row for overlay in file["findings"].values() for row in overlay["items"])


def _finish_files(files: dict[str, _FileNode], checks: list[_MapCheck], history: JsonObject) -> None:
    missing = _unknown_crap(checks)
    adapters = {check["id"]: check["adapter"] for check in checks}
    for file in files.values():
        file["crap"] = {**missing, **file["crap"]}
        file["finding_counts"] = _file_finding_counts(file)
        _node_overlays(file, adapters)
        by_span = _file_functions(file)
        functions = [by_span[span] for span in sorted(by_span)]
        file["functions"] = functions
        for function in functions:
            function["crap"] = {**missing, **function["crap"]}
            _function_findings(file, function)
            _node_overlays(function, adapters)
        _finish_history(file, functions, history)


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


def _attach_history(files: dict[str, _FileNode], measurement: JsonObject) -> None:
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


def _finish_history(file: _FileNode, functions: list[_FunctionNode], history: JsonObject) -> None:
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
    return [{_GRAPH_SOURCE_FIELD: AdapterName.MODULE_GRAPH, "from": left, "to": right, "count": count}
            for (left, right), count in sorted(counts.items())]


type _ModuleGraphEdges = list[_Record] | _Record


class _MapEdges(TypedDict):
    edges: list[_Record]
    module_graph_edges: _ModuleGraphEdges


def _map_edges(checks: list[_MapCheck], history: JsonObject) -> _MapEdges:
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


def _derive_map_owners(paths: Iterable[str]) -> dict[str, str]:
    owners = {}
    for path in paths:
        folder, separator, _ = path.partition("/")
        owners[path] = folder if separator else "root"
    return owners


def _inventory_code_paths(inventory: list[JsonObject], code_classes: set[str]) -> set[str]:
    return {
        _map_text(row, PATH_FIELD)
        for row in inventory
        if isinstance(name := row.get(OBLIGATION_CLASS_FIELD), str)
        and name in code_classes and row.get(KIND_FIELD) != "gitlink"
    }


def _map_code_paths(
    document: JsonObject, inventory: list[JsonObject], checks: list[_MapCheck],
) -> set[str]:
    obligations = _map_list(document["obligations"], dict, "obligations")
    code_classes = {name for row in obligations if isinstance(name := row.get(OBLIGATION_CLASS_FIELD), str)}
    paths = {path for check in checks for path in _map_graph_paths(check)}
    return paths | _inventory_code_paths(inventory, code_classes)


def _map_layer_checks(layer: JsonObject) -> list[str]:
    return _map_list(layer["checks"], str, "layers.checks")


def _finding_layers(layers: list[JsonObject]) -> dict[str, str]:
    return {check: _map_text(layer, NAME_FIELD) for layer in layers for check in _map_layer_checks(layer)}


def _count_layer_debt(debt: dict[str | None, Counter[str]], owner: str | None, layer: str | None) -> None:
    if owner is not None and layer is not None:
        debt[owner][layer] += 1


def _module_findings(
    owners: dict[str, str], findings: dict[str, list[_MapFinding]], layers: list[JsonObject],
) -> tuple[dict[str | None, list[_MapFinding]], dict[str | None, Counter[str]]]:
    by_check = _finding_layers(layers)
    by_module: dict[str | None, list[_MapFinding]] = defaultdict(list)
    debt: dict[str | None, Counter[str]] = defaultdict(Counter)
    for check, rows in findings.items():
        layer = by_check.get(check)
        for row in rows:
            for owner in {owners.get(location["path"]) for location in row["locations"]}:
                by_module[owner].append(row)
                _count_layer_debt(debt, owner, layer)
    return by_module, debt


def _module_files(
    files: dict[str, _FileNode], source: _MapInput,
) -> dict[str | None, list[_FileNode]]:
    by_module: dict[str | None, list[_FileNode]] = defaultdict(list)
    for path in sorted(files):
        by_module[source.owners.get(path)].append(files[path])
    if not by_module and source.ownership == _DERIVED_OWNERSHIP:
        by_module[None] = []
    return by_module


def _module_size(files: list[_FileNode]) -> _Record:
    text_lines = [_map_integer(file, "lines") for file in files if file.get(KIND_FIELD) == "text"]
    return {
        "status": "measured", "files": len(files), "text_files": len(text_lines), "lines": sum(text_lines),
    }


def _map_modules(
    files: dict[str, _FileNode],
    findings: dict[str, list[_MapFinding]],
    source: _MapInput,
    edges: _ModuleGraphEdges,
    definitions: Mapping[str | None, _Record],
) -> list[_Record]:
    by_module, debt = _module_findings(source.owners, findings, source.layers)
    incoming = _incoming_modules(edges, source.owners) if isinstance(edges, list) else {}
    by_name = _module_files(files, source)
    names = sorted(by_name, key=lambda name: (name is None, name or ""))
    return [
        {
            NAME_FIELD: name if name is not None else "unassigned",
            "ownership": source.ownership.copy(),
            "layer_debt": {"status": "measured", "counts": dict(debt[name])},
            "size": _module_size(by_name[name]),
            "fan_in": _module_fan_in(name, edges, incoming),
            "public_definitions": definitions.get(name, {"status": "measured", "count": 0}),
            "finding_counts": _finding_counts(by_module[name]),
            "files": by_name[name],
        }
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
    name: str | None, edges: _ModuleGraphEdges, incoming: dict[str, set[str]],
) -> _Record:
    if isinstance(edges, dict):
        return edges.copy()
    modules = sorted(incoming.get(name, ())) if name is not None else []
    return {"status": "measured", "modules": modules}


def _module_public_definitions(rows: list[tuple[str, _Record]]) -> _Record:
    missing = sorted({check for check, row in rows if "public" not in row})
    if missing:
        return _map_missing(f"no public-name rule for {', '.join(missing)}")
    return {"status": "measured", "count": sum(row.get("public") is True for _, row in rows)}


def _inventory_lines(row: JsonObject, path: str, kind: str) -> int | None:
    lines = row.get("lines")
    field = f"inventory.lines for {path!r}"
    valid = type(lines) is int and lines >= 0 if kind == "text" else "lines" in row and lines is None
    _require(condition=valid, field=field)
    return optional_field(lines, int, field)


def _attach_inventory(
    files: dict[str, _FileNode], inventory: list[JsonObject], *, survey: bool,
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
    source: _MapInput, findings: dict[str, list[_MapFinding]], edges: _ModuleGraphEdges,
    survey_definitions: Mapping[str, int | None] | None,
) -> list[_Record]:
    files: dict[str, _FileNode] = {}
    function_rows: dict[str | None, list[tuple[str, _Record]]] = defaultdict(list)
    owners = source.owners
    for path in [*source.changed_paths, *owners]:
        _file_node(files, path)
    _attach_inventory(files, source.inventory, survey=survey_definitions is not None)
    for check in source.checks:
        _attach_findings(files, check["id"], findings[check["id"]])
        _add_measured_paths(files, check)
        if _declares_measurement(check, "function_measurements"):
            _attach_function_measurements(files, check, owners, function_rows)
    _attach_history(files, source.history)
    _finish_files(files, source.checks, source.history)
    definitions = _map_public_definitions(owners, function_rows, survey_definitions)
    return _map_modules(files, findings, source, edges, definitions)


def _attach_function_measurements(
    files: dict[str, _FileNode], check: _MapCheck, owners: Mapping[str, str],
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
    survey_definitions: Mapping[str, int | None] | None,
) -> dict[str | None, _Record]:
    if survey_definitions is None:
        return {name: _module_public_definitions(rows) for name, rows in function_rows.items()}
    return _survey_public_definitions(owners, survey_definitions)


def _survey_public_definitions(
    owners: Mapping[str, str], observations: Mapping[str, int | None],
) -> dict[str | None, _Record]:
    by_module: dict[str | None, list[int | None]] = defaultdict(list)
    for path, count in observations.items():
        by_module[owners.get(path)].append(count)
    return {
        name: _map_missing("public definitions unavailable for some sources") if None in counts
        else {"status": "measured", "count": sum(count for count in counts if count is not None)}
        for name, counts in by_module.items()
    }


def _map_baselines(check: _MapCheck) -> list[_Record]:
    rows: list[_Record] = [
        dict(check=check["id"], status="reported", finding=finding,
             kind=_finding_kind(finding, check["outcome"]))
        for finding in check["findings"] if finding.get("baseline_reason") is not None
    ]
    statuses = (("resolved_baseline_entries", "resolved"), ("unmeasured_baseline_entries", "not measured"))
    for key, status in statuses:
        rows.extend({"check": check["id"], "status": status, SUBJECT_FIELD: subject}
                    for subject in _map_list(check.get(key, []), str, key))
    return rows


def _clone_groups(checks: list[_MapCheck]) -> list[_Record]:
    return [
        dict(check=check["id"], finding=row, kind=_finding_kind(row, check["outcome"]))
        for check in checks if check["adapter"] == "clones" for row in check["findings"]
    ]


def _map_run_fields(document: JsonObject) -> _Record:
    scope = _map_text(document, "scope")
    fields = ("revision", "dirty", "policy_sha256", "decision", "state", "base", "resolved_base",
              "diff_base", "policy_diff_bases", "widening_reasons")
    return {
        **{field: document.get(field) for field in fields},
        "result_scope": scope,
        "scope": MAP_SCOPES[scope],
    }


@dataclass(frozen=True)
class _MapInput:
    run: _Record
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
    document: JsonObject, inventory: list[JsonObject], checks: list[_MapCheck],
    survey_definitions: Mapping[str, int | None] | None,
) -> tuple[dict[str, str], _Record]:
    owners = _map_owners(checks)
    if owners is not None:
        return owners, {"status": "measured"}
    paths = (
        survey_definitions if survey_definitions is not None else _map_code_paths(document, inventory, checks)
    )
    return _derive_map_owners(paths), _DERIVED_OWNERSHIP


def _read_map_input(
    document: JsonObject, adapters: Mapping[str, PolicyAdapter],
    survey_definitions: Mapping[str, int | None] | None,
) -> _MapInput:
    active = document.get("active_layer")
    if active is not None and not isinstance(active, str):
        raise ValueError("invalid active_layer")
    checks = _map_validate(document, adapters, survey=survey_definitions is not None)
    inventory = _map_inventory(checks)
    owners, ownership = _map_ownership(document, inventory, checks, survey_definitions)
    return _MapInput(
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


def _rank_direction(check: _MapCheck, finding: JsonObject, subject: str) -> str:
    if isinstance(direction := finding.get("direction"), str):
        return direction
    descriptor = check.get("map_adapter")
    return descriptor.direction_for_subject(subject, "max") if descriptor is not None else "max"


def _ranked_item(check: str, subject: str, finding: JsonObject, path: str, count: int) -> WorklistRow:
    bound, location = finding.get("bound"), finding.get("location")
    return WorklistRow(
        check, subject, count, bound if isinstance(bound, (int, float)) else None,
        _map_number(finding, "value"), location if isinstance(location, str) else path,
    )


def _plan_ranked_item(
    check: _MapCheck, row: _MapFinding, churn: dict[str, int],
) -> WorklistRow | None:
    finding = row["finding"]
    subject = finding.get(SUBJECT_FIELD)
    if not isinstance(subject, str) or not _rankable_finding(
        finding, row["kind"], _rank_direction(check, finding, subject)
    ):
        return None
    path = _ranked_path(finding, row["locations"])
    if path is None or (count := churn.get(path)) is None:
        return None
    return _ranked_item(check["id"], subject, finding, path, count)


def _plan_rankings(
    check: _MapCheck, rows: list[_MapFinding], churn: dict[str, int],
) -> list[WorklistRow]:
    return rank_worklist_rows([
        item for row in rows if (item := _plan_ranked_item(check, row, churn)) is not None
    ])


def _plan_count(layer: JsonObject, field: str, check: str) -> int:
    counts = mapping(layer.get(field, {}), f"layers.{field}")
    return _map_integer(counts, check) if check in counts else 0


class _PlanReason(TypedDict):
    kind: str
    count: int
    reason: str


def _plan_counted_reasons(identifier: str, counts: dict[str, int], layer: JsonObject) -> list[_PlanReason]:
    blocking = counts[_BLOCKING]
    baselined = max(counts[_BASELINED], _plan_count(layer, "baseline_entries", identifier))
    advisory = _plan_count(layer, "advisory_findings", identifier) - blocking
    return [
        _PlanReason(kind=kind, count=count, reason=reason)
        for kind, count, reason in (
            (_BLOCKING, blocking, "blocking findings"),
            ("baseline", baselined, "baseline entries"),
            ("advisory", advisory, "advisory findings"),
        ) if count > 0
    ]


def _plan_failed_check(identifier: str, check: _MapCheck | None, layer: JsonObject) -> bool:
    failing = _map_list(layer.get("failing", []), str, "layers.failing")
    return identifier in failing or (check is not None and not check["satisfied"])


def _plan_status_reason(
    identifier: str, check: _MapCheck | None, *, required: bool, unexplained_failure: bool,
) -> _PlanReason | None:
    if not required:
        return None
    if check is None:
        return _PlanReason(kind="not measured", count=0,
                           reason=f"not selected. Run check --only {identifier} or check --full.")
    if _measurement_failed(check):
        return _PlanReason(kind="not measured", count=0, reason=_check_reason(check))
    if unexplained_failure:
        return _PlanReason(kind="check failure", count=0, reason=_check_reason(check))
    return None


def _plan_reasons(
    identifier: str, check: _MapCheck | None, counts: dict[str, int], layer: JsonObject,
) -> list[_PlanReason]:
    reasons = _plan_counted_reasons(identifier, counts, layer)
    failed = _plan_failed_check(identifier, check, layer)
    unmeasured = _map_list(layer.get("unmeasured_advisory", []), str, "layers.unmeasured_advisory")
    status = _plan_status_reason(
        identifier, check, required=bool(reasons) or failed or identifier in unmeasured,
        unexplained_failure=failed and not counts[_BLOCKING],
    )
    if status is not None:
        reasons.append(status)
    return reasons


_PLAN_TOP_ITEMS = 5


def _plan_check(
    identifier: str, reasons: list[_PlanReason], ranked: list[WorklistRow],
) -> _Record:
    return {
        "check": identifier,
        "count": sum(reason["count"] for reason in reasons),
        "reasons": reasons,
        "top_items": [row.to_json() for row in ranked[:_PLAN_TOP_ITEMS]],
    }


@dataclass(frozen=True)
class _PlanEvidence:
    checks: dict[str, _MapCheck]
    counts: dict[str, dict[str, int]]
    ranked: dict[str, list[WorklistRow]]


def _plan_entries(identifiers: Iterable[str], layer: JsonObject, evidence: _PlanEvidence) -> list[_Record]:
    entries = []
    empty_counts = dict.fromkeys(_FINDING_KINDS, 0)
    for identifier in identifiers:
        counts = evidence.counts.get(identifier, empty_counts)
        reasons = _plan_reasons(identifier, evidence.checks.get(identifier), counts, layer)
        if reasons:
            entries.append(_plan_check(identifier, reasons, evidence.ranked.get(identifier, [])))
    return entries


def _layer_worklist(identifiers: Iterable[str], evidence: _PlanEvidence) -> list[WorklistRowReport]:
    rows = [row for identifier in identifiers for row in evidence.ranked.get(identifier, [])]
    return [row.to_json() for row in rank_worklist_rows(rows)]


def _plan_layer(
    layer: JsonObject, identifiers: list[str], evidence: _PlanEvidence, *,
    active: str | None, after_active: bool,
) -> _Record:
    name = _map_text(layer, NAME_FIELD)
    issues = _plan_entries(identifiers, layer, evidence)
    if name == active:
        return dict(name=name, status="active", checks=issues,
                    worklist=_layer_worklist(set(identifiers), evidence))
    status = "waiting" if issues or after_active else "done"
    return dict(name=name, status=status, checks=issues)


def _plan_layers(source: _MapInput, evidence: _PlanEvidence) -> tuple[list[_Record], set[str]]:
    layers: list[_Record] = []
    assigned: set[str] = set()
    after_active = False
    for layer in source.layers:
        identifiers = _map_layer_checks(layer)
        assigned.update(identifiers)
        row = _plan_layer(layer, identifiers, evidence, active=source.active_layer, after_active=after_active)
        layers.append(row)
        after_active |= row["status"] == "active"
    return layers, assigned


def _map_plan(source: _MapInput, findings: dict[str, list[_MapFinding]]) -> _Record:
    churn, churn_report = _plan_churn(source)
    checks = {row["id"]: row for row in source.checks}
    evidence = _PlanEvidence(
        checks=checks,
        counts={identifier: _finding_counts(rows) for identifier, rows in findings.items()},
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
        totals[check] = {"total": len(rows), **_finding_counts(rows)}
        unlocated.extend({"check": check, **row} for row in rows if not row["locations"])
    return {"finding_totals": totals, "unlocated_findings": unlocated}


def _map_check_reports(checks: list[_MapCheck]) -> _Record:
    return dict(
        failed_checks=[check["id"] for check in checks if not check["satisfied"]],
        checks=[_check_summary(check) for check in checks],
    )


def _require_verdicts(document: JsonObject, success_decisions: Mapping[str, str]) -> None:
    """Refuse a run document whose decision or state is not a known verdict."""
    verdicts = {*success_decisions, ERROR, REJECTED}
    if _map_text(document, "decision") not in {*verdicts, "blocked"}:
        raise ValueError("invalid decision")
    state = document.get("state")
    _require(condition=isinstance(state, str) and state in verdicts, field="state")


def read_repository_map(
    source: Path, success_decisions: Mapping[str, str], *, adapters: Mapping[str, PolicyAdapter],
) -> _Record:
    """Read a saved run document and project the repository map."""
    return project_repository_map(source.read_text(encoding="utf-8"), success_decisions, adapters=adapters)


def project_repository_map(
    result: str, success_decisions: Mapping[str, str], *, adapters: Mapping[str, PolicyAdapter],
    survey_definitions: Mapping[str, int | None] | None = None,
) -> _Record:
    """Validate a run document and project its recorded evidence."""
    document = mapping(load_json(result), "check result")
    _require_verdicts(document, success_decisions)
    survey = survey_definitions is not None
    parsed = _read_map_input(document, adapters, survey_definitions)
    checks, layers, history = parsed.checks, parsed.layers, parsed.history
    findings = {check["id"]: _map_findings(check) for check in checks}
    edges = _map_edges(checks, history)
    if survey_definitions is not None and not survey_definitions:
        edges["module_graph_edges"] = []
    return {
        SCHEMA_FIELD: "repo-map/1",
        "survey": survey,
        **parsed.run,
        **_omissions(checks, layers),
        **_map_check_reports(checks),
        **_map_finding_summary(findings),
        "unresolved_edges": _unresolved(checks),
        "active_layer": parsed.active_layer,
        "layers": layers,
        "plan": _map_plan(parsed, findings),
        "clone_groups": _clone_groups(checks),
        "baseline_entries": [row for check in checks for row in _map_baselines(check)],
        INVENTORY: parsed.inventory,
        "unreported_findings": _map_missing("check result does not establish measurement for this node"),
        **edges,
        "hotspot_formula": dict(HOTSPOT_FORMULA),
        "modules": _map_tree(parsed, findings, edges["module_graph_edges"], survey_definitions),
    }


def _validate_module_size(size: JsonObject) -> None:
    count_fields = ("files", "text_files", "lines")
    _require(condition=size.keys() == {"status", *count_fields}, field="module size fields")
    _require(condition=size["status"] == "measured", field="module size status")
    for key in count_fields:
        _require(condition=_map_integer(size, key) >= 0, field=f"module size {key}")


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
    _require(condition=public_definitions.keys() == {"status", "count"},
             field="module public_definitions fields")
    _require(condition=public_definitions["status"] == "measured", field="module public_definitions status")
    _require(condition=_map_integer(public_definitions, "count") >= 0,
             field="module public_definitions count")


def format_repository_map(snapshot: _Record) -> str:
    """Serialize a repository map for stdout or a file."""
    for module in _map_list(snapshot.get("modules"), dict, "modules"):
        ownership = mapping(module.get("ownership"), "module ownership")
        _require(
            condition=ownership in ({"status": "measured"}, _DERIVED_OWNERSHIP), field="module ownership",
        )
        _validate_module_size(mapping(module.get("size"), "module size"))
        _validate_module_fan_in(mapping(module.get("fan_in"), "module fan_in"))
        _validate_public_definitions(mapping(module.get("public_definitions"), "module public_definitions"))
    return json.dumps(snapshot, indent=2, allow_nan=False) + "\n"


def write_repository_map(path: str, snapshot: _Record) -> None:
    """Write a repository map to the requested path."""
    try:
        Path(path).write_text(format_repository_map(snapshot), encoding="utf-8")
    except OSError as error:
        raise UsageError(f"map: cannot write {path}: {error}") from error


def _check_summary(check: _MapCheck) -> _Record:
    return dict(id=check["id"], adapter=check["adapter"], execution=check["execution"],
                outcome=check["outcome"], satisfied=check["satisfied"], reason=check["reason"])
