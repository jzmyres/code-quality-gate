"""Check results, gate identity, consumer revision, and the decision rule."""
from __future__ import annotations

import errno
import fcntl
import hashlib
import json
import os
import stat
import sys
import tempfile
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import (
    Callable,
    Iterable,
    Mapping,
    NotRequired,
    Protocol,
    Sequence,
    TypeGuard,
    TypedDict,
    Unpack,
    runtime_checkable,
)

from .files import (
    BUILTIN_RESULT_KINDS,
    CheckScope,
    ScopeReport,
    CheckSelection,
    DiffBaseOverride,
    _select_files,
    _verified_commit,
    run_git,
)
from .graph_evidence import GraphCache
from .json_input import load_json, mapping
from .policy import (
    LAYER_ORDER,
    MODULE_CONTRACTS_ID,
    RATCHET_BUDGET_SECONDS,
    AdapterName,
    BaselineEntry,
    CheckDef,
    ClassDef,
    Config,
    GateError,
    PolicyAdapter,
    UnsupportedError,
    UsageError,
    _policy_order,
    _required,
)
from .ratchet import (
    Domain, Finding, FindingResult, RatchetResult, evaluate as evaluate, load_baseline, tighter_bound,
)
from .runner import EXECUTION_OUTCOMES, Diagnostics, execution_outcome, mark_step


PASS = "pass"
FAIL = "fail"
NOT_APPLICABLE = "not_applicable"
REJECTED = "rejected"
ERROR = "error"


def change_cost_base(scope: CheckScope) -> str | None:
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


@dataclass(frozen=True)
class AdapterContext:
    """One check's inputs, passed unchanged to its descriptor's runner."""

    root: Path
    config: Config
    check: CheckDef
    files: list[str]
    classes: dict[str, str]
    prefix: str
    prior: dict[str, CheckResult]
    evidence_dir: Path
    base_override: DiffBaseOverride | None = None
    selection: CheckSelection | None = None
    inventory_files: list[str] = field(kw_only=True)
    graph_cache: GraphCache | None = field(default=None, kw_only=True)


def _adapter_selection(
    context: AdapterContext,
) -> tuple[object, float, list[str], list[str]]:
    check = context.check
    spec = check.spec
    start = time.monotonic()
    mark_step("file selection")
    selected, names = _select_files(
        context.config, check, context.files, context.classes
    )
    return spec, start, selected, names


def _budget_detail(
    reason: str,
    start: float,
    budget: float,
    *,
    already_detailed: bool = False,
) -> str:
    if already_detailed and "deadline:" in reason:
        return reason
    elapsed = time.monotonic() - start
    return f"{reason} (timeout; deadline: {budget:g} seconds; elapsed: {elapsed:.3f} seconds)"


type ResultFinding = FindingResult | dict[str, object]


def _finding_json(finding: ResultFinding) -> dict[str, object]:
    return finding if isinstance(finding, dict) else finding.to_json()


@dataclass(frozen=True)
class CoverageEvidence:
    path: Path
    configuration: Path
    settings: str


@dataclass
class CheckResult:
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
    measurement: Mapping[str, object] | None = None
    tests_ran: int | None = None
    tests_skipped: int | None = None
    satisfied: bool | None = None
    caused_by: list[str] | None = None
    reason: str | None = None
    diagnostics: Diagnostics = field(default_factory=Diagnostics)
    evidence_path: Path | None = None
    adapter_data: CoverageEvidence | Sequence[Mapping[str, object]] | None = None
    configuration_error: bool = False
    tool: dict[str, str] | None = None
    report_fields: dict[str, object] = field(default_factory=dict)
    excluded_lines: dict[str, tuple[int, ...]] | None = None
    resolved_base: str | None = None
    declared_location_coverage: str = "none"

    def is_satisfied(self) -> bool:
        if self.satisfied is not None:
            return self.satisfied
        if self.outcome in (PASS, NOT_APPLICABLE):
            return True
        return self.kind == "check" and self.enforcement == "advisory"

    def completed_with_verdict(self) -> bool:
        return self.execution == "completed" and self.outcome in (PASS, FAIL)

    def to_json(self) -> dict[str, object]:
        document: dict[str, object] = {
            "id": self.id,
            "kind": self.kind,
            "tier": self.tier,
            "enforcement": self.enforcement,
            "adapter": self.adapter,
            "evidence": list(self.evidence),
            "metric_version": self.metric_version,
            "execution": self.execution,
            "outcome": self.outcome,
            "satisfied": self.is_satisfied(),
            "caused_by": self.caused_by,
            "duration_seconds": round(self.duration_seconds, 6),
            "budget_seconds": self.budget_seconds,
            "diagnostics": self.diagnostics.to_json(),
            "findings": [_finding_json(item) for item in self.findings],
            "resolved_baseline_entries": list(self.resolved_baseline_entries),
            "unmeasured_baseline_entries": list(self.unmeasured_baseline_entries),
            "reason": self.reason,
            "location_coverage": self._location_coverage(),
        }
        if self.tool is not None:
            document["tool"] = self.tool
        document.update(self.report_fields)
        if self.measurement is not None:
            document["measurement"] = self.measurement
        return document

    def _location_coverage(self) -> str:
        coverage = self.declared_location_coverage
        if coverage == "complete" and _incomplete_locations(self):
            return "partial"
        return coverage


def location_coverage(descriptor: PolicyAdapter | None) -> str:
    return descriptor.location_coverage if descriptor is not None else "none"


def _incomplete_locations(result: CheckResult) -> bool:
    return result.ratchet is not None and any(
        item.locations is None for item in result.ratchet.findings
    )


def _baseline_entries(check: CheckDef) -> list[BaselineEntry]:
    if check.effective_baseline is not None:
        return list(check.effective_baseline)
    if check.baseline is None:
        return []
    descriptor = check.descriptor
    extras = descriptor.extras if descriptor is not None else ()
    return load_baseline(
        check.baseline,
        check_id=check.id,
        metric_version=check.metric_version,
        allowed_extras=extras,
        descriptor=descriptor,
        direction=check.direction,
    )


Baselines = dict[str, list[BaselineEntry]]


def _configured_layers(config: Config) -> dict[str, str]:
    by_check = {check.id: check.layer for check in config.checks.values() if check.layer is not None}
    if config.module_contracts_layer is not None:
        by_check[MODULE_CONTRACTS_ID] = config.module_contracts_layer
    return by_check


def baseline_entries(config: Config) -> Baselines:
    return {check.id: _baseline_entries(check)
            for check in config.checks.values() if check.baseline is not None}


def _is_advisory_finding(finding: object) -> bool:
    if not isinstance(finding, FindingResult) or finding.error is not None:
        return True
    if finding.direction == "min":
        floor = finding.bound if finding.bound is not None else finding.threshold
        return finding.value < floor
    return finding.value > finding.threshold


def advisory_findings(result: CheckResult) -> list[dict[str, object]]:
    findings = [_finding_json(item) for item in result.findings if _is_advisory_finding(item)]
    if not findings and (result.execution, result.outcome) == ("completed", FAIL):
        return [{"subject": "check", "message": result.reason}]
    return findings


@dataclass(frozen=True)
class LayerDebt:
    name: str
    checks: tuple[str, ...]
    baseline_entries: dict[str, int]
    advisory_findings: dict[str, int]
    unmeasured_advisory: tuple[str, ...]
    failing: tuple[str, ...]

    @property
    def debt(self) -> int:
        return sum(self.baseline_entries.values()) + sum(self.advisory_findings.values())

    def to_json(self) -> dict[str, object]:
        return {
            "name": self.name, "checks": list(self.checks), "debt": self.debt,
            "baseline_entries": self.baseline_entries, "advisory_findings": self.advisory_findings,
            "unmeasured_advisory": list(self.unmeasured_advisory), "failing": list(self.failing),
        }

    def description(self) -> str:
        counts = {name: self.baseline_entries.get(name, 0) + self.advisory_findings.get(name, 0)
                  for name in self.checks}
        return f"{self.name} ({', '.join(f'{name}: {count}' for name, count in counts.items())})"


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


def _layer_row(
    name: str, assigned: dict[str, str], baselines: dict[str, int], advisory: dict[str, int],
    unmeasured: set[str], failing: set[str],
) -> LayerDebt:
    checks = tuple(identifier for identifier, layer in assigned.items() if layer == name)
    return LayerDebt(
        name, checks, _layer_counts(checks, baselines), _layer_counts(checks, advisory),
        _layer_members(checks, unmeasured), _layer_members(checks, failing),
    )


def _unmeasured_advisories(config: Config, advisory: dict[str, int]) -> set[str]:
    return {check.id for check in config.checks.values() if check.enforcement == "advisory"} - advisory.keys()


def layer_ledger(config: Config, baselines: Baselines, results: list[CheckResult]) -> tuple[LayerDebt, ...]:
    assigned = _configured_layers(config)
    stored = {identifier: len(entries) for identifier, entries in baselines.items()}
    advisory = _advisory_counts(results)
    missing = _unmeasured_advisories(config, advisory)
    failing = _failed_with_findings(results)
    return tuple(_layer_row(name, assigned, stored, advisory, missing, failing) for name in LAYER_ORDER)


def _failed_with_findings(results: list[CheckResult]) -> set[str]:
    return {result.id for result in results if result.findings and not result.is_satisfied()}


def active_layer(rows: tuple[LayerDebt, ...]) -> LayerDebt | None:
    return next((row for row in rows if row.debt), None)


LayerReport = TypedDict("LayerReport", {
    "active_layer": str | None,
    "layers": list[dict[str, object]],
}, total=False)


def layer_report(rows: tuple[LayerDebt, ...]) -> LayerReport:
    active = active_layer(rows)
    return {"active_layer": active.name if active is not None else None,
            "layers": [row.to_json() for row in rows]}


@dataclass(frozen=True)
class Reduction:
    check: str
    subject: str
    layer: str
    description: str

    def label(self) -> str:
        return f"{self.check}: {self.subject} ({self.layer}): {self.description}"


def _bound_change(
    check: str, layer: str, entry: BaselineEntry, new: BaselineEntry | None,
) -> Reduction | str | None:
    if new is None:
        return Reduction(check, entry.subject, layer, "baseline bound removed")
    if new.direction != entry.direction:
        return f"{check}: {entry.subject} ({layer}): baseline direction changed"
    if new.bound == entry.bound:
        return None
    label = f"baseline bound {entry.bound:g} to {new.bound:g}"
    change = Reduction(check, entry.subject, layer, label)
    if tighter_bound(entry.bound, new.bound, entry.direction) == new.bound:
        return change
    return f"{change.label()}; a baseline bound cannot grow"


def _bound_changes(
    prior: CheckDef, candidate: list[BaselineEntry], previous: list[BaselineEntry],
) -> tuple[list[Reduction], list[str]]:
    current = {entry.subject: entry for entry in candidate}
    reductions, growth = [], []
    assert prior.layer is not None
    for entry in previous:
        change = _bound_change(prior.id, prior.layer, entry, current.get(entry.subject))
        if isinstance(change, Reduction):
            reductions.append(change)
        elif change is not None:
            growth.append(change)
    return reductions, growth


def compare_layer_bounds(
    base: Config, previous: Baselines, config: Config, current: Baselines,
) -> tuple[list[Reduction], list[str]]:
    reductions, growth = [], []
    for prior in base.checks.values():
        if prior.layer is None:
            continue
        check = config.checks.get(prior.id)
        if check is not None and (prior.enforcement, check.enforcement) == ("advisory", "enforced"):
            reductions.append(Reduction(prior.id, "enforcement", prior.layer, "advisory check made enforced"))
        tightened, widened = _bound_changes(prior, current.get(prior.id, []), previous.get(prior.id, []))
        reductions.extend(tightened)
        growth.extend(widened)
    return reductions, growth


def layer_refusals(reductions: list[Reduction], rows: tuple[LayerDebt, ...]) -> list[str]:
    active = active_layer(rows)
    if active is None:
        return []
    return [f"{change.label()}; waits for base layer {active.description()}"
            for change in reductions if LAYER_ORDER.index(change.layer) > LAYER_ORDER.index(active.name)]


def unmeasured_before(
    rows: tuple[LayerDebt, ...], reductions: list[Reduction], *, include_active: bool,
) -> list[str]:
    active = active_layer(rows)
    end = len(rows) if active is None else LAYER_ORDER.index(active.name) + int(include_active)
    if not include_active:
        end = min(end, max((LAYER_ORDER.index(change.layer) for change in reductions), default=0))
    return [check for row in rows[:end] for check in row.unmeasured_advisory]


class _CheckFields(TypedDict, total=False):
    findings: Sequence[ResultFinding]
    resolved_baseline_entries: list[str]
    unmeasured_baseline_entries: list[str]
    ratchet: RatchetResult | None
    measurement: Mapping[str, object] | None
    tests_ran: int | None
    tests_skipped: int | None
    satisfied: bool | None
    caused_by: list[str] | None
    reason: str | None
    diagnostics: Diagnostics
    evidence_path: Path | None
    adapter_data: CoverageEvidence | Sequence[Mapping[str, object]] | None
    configuration_error: bool
    tool: dict[str, str] | None
    report_fields: dict[str, object]
    excluded_lines: dict[str, tuple[int, ...]] | None
    resolved_base: str | None


def _check_result(
    check: CheckDef,
    start: float | None,
    outcome: str,
    *,
    execution: str = "completed",
    budget_seconds: int | None = None,
    **fields: Unpack[_CheckFields],
) -> CheckResult:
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
        declared_location_coverage=location_coverage(check.descriptor),
        **fields,
    )


def _evaluate_ratchet(
    findings: list[Finding],
    entries: list[BaselineEntry],
    check: CheckDef,
    prefix: str,
    domain: Domain,
) -> tuple[RatchetResult | None, str | None]:
    assert check.threshold is not None
    mark_step("ratchet evaluation")
    try:
        return (
            evaluate(
                findings,
                entries,
                threshold=check.threshold,
                enforcement=check.enforcement,
                prefix=prefix,
                adapter=check.adapter,
                descriptor=check.descriptor,
                domain=domain,
                direction=check.direction,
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
    if execution == "budget":
        return _budget_detail(
            reason,
            start,
            RATCHET_BUDGET_SECONDS,
            already_detailed=True,
        )
    return reason


def _ratchet_result(
    check: CheckDef,
    start: float,
    outcome: str,
    *,
    execution: str = "completed",
    ratchet: RatchetResult | None = None,
    measurement: Mapping[str, object] | None = None,
    diagnostics: Diagnostics | None = None,
    reason: str | None = None,
) -> CheckResult:
    return _check_result(
        check,
        start,
        outcome,
        execution=execution,
        budget_seconds=RATCHET_BUDGET_SECONDS,
        findings=ratchet.findings if ratchet is not None else [],
        resolved_baseline_entries=ratchet.resolved if ratchet is not None else [],
        unmeasured_baseline_entries=(
            ratchet.unmeasured if ratchet is not None else []
        ),
        satisfied=ratchet.satisfied if ratchet is not None else None,
        ratchet=ratchet,
        measurement=measurement,
        diagnostics=diagnostics or Diagnostics(),
        reason=_ratchet_reason(ratchet, reason, execution, start),
    )


def _finish_ratchet(
    check: CheckDef,
    findings: list[Finding],
    entries: list[BaselineEntry],
    prefix: str,
    start: float,
    domain: Domain,
    message: str,
    measurement: Mapping[str, object] | None = None,
) -> CheckResult:
    ratchet, failure = _evaluate_ratchet(
        findings, entries, check, prefix, domain
    )
    if ratchet is None:
        outcome = failure or "error"
        measurement = None
    else:
        outcome = ratchet.outcome
    result = _ratchet_result(
        check,
        start,
        outcome,
        ratchet=ratchet,
        measurement=measurement,
        reason=failure,
    )
    if ratchet is not None and ratchet.satisfied:
        print(f"{prefix}: {message}", flush=True)
    return result


def _finish_crap_ratchet(
    check: CheckDef,
    findings: list[Finding],
    prefix: str,
    start: float,
    domain_for: Callable[[list[BaselineEntry]], Domain],
    nouns: tuple[str, str],
    measurement: Mapping[str, object],
) -> CheckResult:
    try:
        mark_step("baseline loading")
        entries = _baseline_entries(check)
    except GateError as error:
        result = _ratchet_error(check, start, prefix, error)
        result.measurement = measurement
        return result
    noun = nouns[1] if len(findings) == 1 else nouns[0]
    result = _finish_ratchet(
        check,
        findings,
        entries,
        prefix,
        start,
        domain_for(entries),
        f"{len(findings)} {noun} within threshold",
    )
    result.measurement = measurement
    return result


def _ratchet_error(
    check: CheckDef,
    start: float,
    prefix: str,
    error: Exception,
) -> CheckResult:
    message = str(error)
    print(f"{prefix}: {message}", file=sys.stderr)
    return _ratchet_result(
        check,
        start,
        "error",
        execution="error",
        diagnostics=Diagnostics(error=message),
        reason=message,
    )


def _configuration_error(
    check: CheckDef, start: float, prefix: str, error: Exception
) -> CheckResult:
    """The check could not measure because its configuration or input is unusable."""
    result = _ratchet_error(check, start, prefix, error)
    result.configuration_error = True
    return result


def _not_measured(check: CheckDef, start: float, prefix: str, reason: str) -> CheckResult:
    print(f"{prefix}: not measured ({reason})", file=sys.stderr)
    return _check_result(
        check, start, "unsupported", execution="not_run", satisfied=False, reason=reason,
    )


def _print_output(prefix: str, combined: str) -> None:
    if combined.strip():
        print(combined.rstrip(), file=sys.stderr)


@runtime_checkable
class _TimedSpec(Protocol):
    @property
    def budget_seconds(self) -> int:
        ...


class _TestFailureFields(TypedDict, total=False):
    findings: Sequence[ResultFinding]
    tests_ran: int | None
    tests_skipped: int | None
    configuration_error: bool
    evidence_path: Path | None


def _tests_result(
    check: CheckDef,
    spec: _TimedSpec,
    start: float,
    prefix: str,
    reason: str,
    *,
    outcome: str = "fail",
    execution: str = "completed",
    diagnostics: Diagnostics | None = None,
    measurement: Mapping[str, object] | None = None,
    combined: str | None = None,
    report: bool = True,
    **fields: Unpack[_TestFailureFields],
) -> CheckResult:
    if execution == "budget":
        reason = _budget_detail(reason, start, spec.budget_seconds)
    if report:
        print(f"{prefix}: {reason}", file=sys.stderr)
        if combined is not None:
            _print_output(prefix, combined)
    return _check_result(
        check,
        start,
        outcome,
        execution=execution,
        budget_seconds=spec.budget_seconds,
        diagnostics=diagnostics or Diagnostics(),
        measurement=measurement,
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


def _tail_diagnostics(
    messages: list[str],
    *,
    argv: list[str] | None,
    exit_code: int,
) -> Diagnostics:
    tail, size, truncated = _tail_text(messages)
    return Diagnostics(
        argv=argv,
        exit_code=exit_code,
        output_bytes=size,
        output_tail=tail,
        output_truncated=truncated,
    )


def _combined_reason(first: str | None, second: str | None) -> str | None:
    if second is None:
        return first
    if first is None:
        return second
    return f"{first}; {second}"


def _merge_temporary_reason(
    result: CheckResult, temporary_reason: str | None
) -> CheckResult:
    """Fold a leftover-path reason into a finished check result."""
    if temporary_reason is None:
        return result
    result.reason = _combined_reason(result.reason or None, temporary_reason)
    if result.outcome == "pass":
        result.outcome = "fail"
    return result


def _finish_test_result(
    result: CheckResult,
    temporary_reason: str | None,
    prefix: str,
    combined: str | None = None,
) -> CheckResult:
    """Report a finished test result, including any temporary-path reason."""
    result = _merge_temporary_reason(result, temporary_reason)
    if result.reason is not None:
        print(f"{prefix}: {result.reason}", file=sys.stderr)
    if combined is not None:
        _print_output(prefix, combined)
    return result


def gate_version() -> str:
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
    revision: str | None
    dirty: bool | None


def consumer_identity(root: Path, *, strict: bool = False) -> ConsumerIdentity:
    if strict:
        revision, _ = _verified_commit(root, "HEAD")
        options = ["--untracked-files=all", "--ignore-submodules=none"]
    else:
        revision = _consumer_head(root)
        options = []
    return {"revision": revision, "dirty": _consumer_dirty(root, options)}


def unknown_identity() -> ConsumerIdentity:
    return {"revision": None, "dirty": None}


def policy_sha256(path: Path) -> str | None:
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


def _tests_counted(result: CheckResult) -> bool:
    executed = (result.measurement or {}).get("tests")
    return isinstance(executed, int) and executed >= 1


def _evidence_matches(result: CheckResult, required: tuple[str, ...]) -> bool:
    matching = [item for item in result.evidence if item in required]
    return bool(matching) and (
        "tests" not in matching or _tests_counted(result)
    )


def _counts_for(result: CheckResult, required: tuple[str, ...]) -> bool:
    if result.kind != "check" or result.enforcement != "enforced":
        return False
    if result.outcome == NOT_APPLICABLE or not result.is_satisfied():
        return False
    return _evidence_matches(result, required)


def _counted_checks(
    class_def: ClassDef,
    by_id: dict[str, CheckResult],
    required: tuple[str, ...],
) -> list[str]:
    return [
        check_id
        for check_id in class_def.checks
        if (result := by_id.get(check_id)) is not None
        and _counts_for(result, required)
    ]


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


def _unsatisfied(result: CheckResult | None) -> bool:
    return result is not None and not result.is_satisfied()


def _root_causes(
    config: Config, identifier: str, by_id: dict[str, CheckResult]
) -> list[str]:
    """The root check ids an unsatisfied check's failure comes from."""
    roots: set[str] = set()
    for required in _required(config, config.checks[identifier]):
        if _unsatisfied(by_id.get(required)):
            roots.update(_root_causes(config, required, by_id))
    if not roots:
        return [identifier]
    return _policy_order(config, roots)


def _check_causes(
    config: Config, identifier: str, by_id: dict[str, CheckResult]
) -> list[str] | None:
    """A check's root causes: ids for a consequence, null for a root."""
    if identifier == "module-contracts" and _unsatisfied(by_id.get("inventory")):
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
    return _policy_order(config, roots) or None


Obligation = TypedDict("Obligation", {
    "class": str,
    "tier": int,
    "status": str,
    "required": list[str],
    "checks": list[str],
    "caused_by": list[str] | None,
    "reason": str | None,
})


def _obligation_entry(
    config: Config,
    class_name: str,
    tier: int,
    class_def: ClassDef,
    by_id: dict[str, CheckResult],
    reasons: dict[tuple[str, int], str],
    *, partial: bool,
) -> Obligation:
    required = TIER_EVIDENCE[tier]
    entry: Obligation = {
        "class": class_name,
        "tier": tier,
        "status": "unsatisfied",
        "required": list(required),
        "checks": [],
        "caused_by": None,
        "reason": None,
    }
    if partial:
        entry["status"] = "not_evaluated"
        entry["reason"] = "partial run"
        return entry
    if (class_name, tier) in reasons:
        entry["status"] = "exempted"
        entry["reason"] = reasons[(class_name, tier)]
        return entry
    counted = _counted_checks(class_def, by_id, required)
    entry["checks"] = counted
    if counted:
        entry["status"] = "satisfied"
        return entry
    entry["caused_by"] = _obligation_causes(
        config, class_def, by_id, required
    )
    return entry


def _obligation_inputs(
    config: Config, results: Iterable[CheckResult], partial: bool,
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
    by_id, reasons = _obligation_inputs(config, results, partial)
    tiers = sorted(set(config.required_tiers))
    return [
        _obligation_entry(
            config, class_name, tier, class_def, by_id, reasons, partial=partial,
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
        if result.kind == "check"
        and result.enforcement == "enforced"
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


def _run_passes(results: list[CheckResult], obligations: Iterable[Mapping[str, object]]) -> bool:
    return (
        _builtins_pass(results)
        and _enforced_checks_pass(results)
        and all(item["status"] != "unsatisfied" for item in obligations)
    )


def decision(
    results: Iterable[CheckResult],
    obligations: Iterable[Mapping[str, object]],
    *,
    partial: bool = False,
) -> str:
    results = list(results)
    if not _run_passes(results, [] if partial else obligations):
        return REJECTED
    if partial:
        return "partial"
    return "accepted_with_exceptions" if _has_exceptions(results) else "accepted"


class PruneReport(TypedDict):
    requested: list[str]
    performed: bool
    reason: str | None


class RecordReport(TypedDict):
    layer: str
    entries: dict[str, int]
    reason: str | None


class LayerOrderReport(TypedDict):
    status: str
    base: dict[str, str] | None
    active_layer: str | None
    reason: str | None
    refusals: list[str]
    removed_checks: list[str]
    base_layers: NotRequired[dict[str, str]]


class RunDocument(ScopeReport, LayerReport, total=False):
    schema: int
    gate_version: str
    revision: str | None
    dirty: bool | None
    policy_sha256: str | None
    decision: str
    checks: list[dict[str, object]]
    obligations: list[Obligation]
    history: dict[str, object]
    prune: PruneReport
    record: RecordReport
    error: str | None
    selected: list[str]
    change_cost: dict[str, int | dict[str, str]]
    layer_order: LayerOrderReport
    trust: dict[str, object]


def add_scope(document: RunDocument, scope: CheckScope) -> None:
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
    return {
        "schema": 3,
        "gate_version": "unknown: verification did not complete",
        "revision": None,
        "dirty": None,
        "policy_sha256": loaded_digest if loaded_digest is not None else (
            policy_sha256(policy) if policy is not None else None
        ),
        "decision": ERROR,
        "checks": [],
        "obligations": [],
        "history": _map_missing(message),
        "prune": prune
        or {"requested": [], "performed": False, "reason": None},
        "error": message,
    }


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
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".qg-ledger-") as temporary:
        _write_record(temporary.fileno(), line)
        try:
            os.link(temporary.name, path)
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
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".qg-ledger-"):
            return
    try:
        _lock_ledger(fd)
    finally:
        os.close(fd)


def prepare_ledger(path: Path, supplied: str) -> None:
    try:
        _prepare_ledger(path)
    except OSError as error:
        raise UsageError(f"check: cannot write the gate ledger to {supplied}: {error}") from error


def append_ledger(path: Path, supplied: str, record: Mapping[str, object]) -> None:
    line = (json.dumps(record, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
    try:
        _publish_record(path, line)
    except OSError as error:
        raise UsageError(f"check: cannot write the gate ledger to {supplied}: {error}") from error


_FINDING_IDENTITY_FIELDS = ("rule", "name")
_FINDING_FIELDS = (
    "subject", *_FINDING_IDENTITY_FIELDS, "module", "key", "pattern", "owners", "source_module",
    "target_module", "failed_conditions", "permitted_entry_points", "capability", "owner", "modules",
    "protected_path", "stage", "kind", "access",
)
_EDGE_FIELDS = ("source", "target", "line", "kind")
_FILE_FIELD = "file"
_FUNCTION_FIELD = "function"
_MEASUREMENT_FIELDS = (
    "path", _FILE_FIELD, "line", "column", "codepoint", "byte_offset", "cc", "statements", "executed",
    "excluded_lines", "points", "hits", *_FINDING_IDENTITY_FIELDS, "component", "call_sites", "direct_test",
    "caller", "helper", "helper_file", "helper_name", "cc_before", "cc_after", _FUNCTION_FIELD, "operator",
    "outcome", "tests", "literals", "first", "second", "similarity", "min_tokens", "max_tokens",
    "callee", "forwarded", "constants", "chain_depth", "chain", "longest", "ratio", "tokens",
)


def _fields(record: Mapping[str, object], names: Iterable[str]) -> dict[str, object]:
    return {key: record[key] for key in names if key in record}


_MEASUREMENT_SEQUENCES = {
    "cycle": _EDGE_FIELDS,
    "occurrences": ("path", "line", "column", "codepoint"),
    "owners": ("path", "line", "name", "kind", "literals"),
}


def _measurement_sequences(record: Mapping[str, object]) -> dict[str, object]:
    sequences = _MEASUREMENT_SEQUENCES
    if record.get("rule") == "file-cycle":
        sequences = {**sequences, "occurrences": _EDGE_FIELDS}
    return {
        key: [_fields(row, fields) for row in _map_list(record[key], dict, key)]
        for key, fields in sequences.items() if key in record
    }


def _measurement_values(record: Mapping[str, object]) -> dict[str, object]:
    fields: tuple[str, ...] = _MEASUREMENT_FIELDS
    if record.get("rule") == "file-cycle":
        fields = (*fields, "boundary")
    projected = _fields(record, fields)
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
    return {"path": path, "start_line": start, "end_line": end}


def _ratchet_finding(finding: FindingResult) -> dict[str, object]:
    expiry = finding.baseline_expires
    row: dict[str, object] = {
        "subject": finding.subject,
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


def _location_line(value: object, key: str) -> int | None:
    if value is None or type(value) is int:
        return value
    raise ValueError(f"invalid or missing findings.locations.{key}")


def _finding_locations(
    finding: Mapping[str, object], edge: Mapping[str, object],
) -> list[_LocationRange] | None:
    locations = finding.get("locations")
    if locations is not None:
        return [
            _range(_map_text(loc, "path"), _location_line(loc.get("start_line"), "start_line"),
                   _location_line(loc.get("end_line"), "end_line"))
            for loc in _map_list(locations, dict, "findings.locations")
        ]
    path = finding.get(_FILE_FIELD) or finding.get("path") or edge.get("source")
    if path is None:
        return None
    _require(isinstance(path, str), "findings.path")
    assert isinstance(path, str)
    line = _location_line(finding.get("line", edge.get("line")), "line")
    return [_range(path, line, line)]


def _ledger_finding(finding: ResultFinding) -> dict[str, object]:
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
    commit: object = reported.get("commit") if isinstance(reported, dict) else None
    return commit if isinstance(commit, str) else None


def _ledger_check(result: CheckResult) -> dict[str, object]:
    selection = result.report_fields.get("selection")
    row: dict[str, object] = {
        "id": result.id,
        "adapter": result.adapter,
        "metric_version": result.metric_version,
        "execution": result.execution,
        "outcome": result.outcome,
        "duration_seconds": round(result.duration_seconds, 6),
        "satisfied": result.is_satisfied(),
        "enforcement": result.enforcement,
        "location_coverage": result._location_coverage(),
        "resolved_baseline_entries": result.resolved_baseline_entries,
        "unmeasured_baseline_entries": result.unmeasured_baseline_entries,
        "resolved_base": _check_base(result),
        "selection": None if selection is None else {
            key: list(mapping(mapping(selection, "selection")[key], key)) for key in ("selected", "left_out")
        },
        "findings": [_ledger_finding(item) for item in _reported_findings(result)],
    }

    row.update(_fields(result.report_fields, ("test_results", "test_resources")))
    return row


def _exemptions(document: Mapping[str, object]) -> list[dict[str, object]]:
    return [
        _fields(item, ("class", "tier"))
        for item in _map_list(document.get("obligations", []), dict, "obligations")
        if item["status"] == "exempted"
    ]


def ledger_record(
    *, run_id: str, start: ConsumerIdentity, end: ConsumerIdentity, version: str, digest: str,
    selected: list[str] | None, scope: CheckScope, results: list[CheckResult],
    interrupted: dict[str, object] | None, document: Mapping[str, object], status: int | None,
    termination: str | None,
) -> dict[str, object]:
    attributable = start == end and start["dirty"] is False
    rows = [_ledger_check(result) for result in results]
    if interrupted is not None:
        rows.append(interrupted)
    return {
        "schema": 1,
        "run_id": run_id,
        "gate_version": version,
        "policy_sha256": digest,
        "start": start,
        "end": end,
        "attribution_revision": start["revision"] if attributable else None,
        **scope.report(),
        "selected": selected,
        "decision": document["decision"] if termination is None else "error",
        "exit_status": status,
        "complete": termination is None,
        "termination": termination,
        "checks": rows,
        "exemptions": _exemptions(document),
    }


CRAP_ADAPTERS = {AdapterName.PYTHON_CRAP, AdapterName.ELISP_CRAP}
MAP_SCOPES = {
    "full": "full", "prune": "full", "record": "full",
    "partial": "targeted", "targeted": "targeted",
}


def _require(condition: bool, field: str) -> None:
    if not condition:
        raise ValueError(f"invalid or missing {field}")


type _Record = dict[str, object]


def _map_list[Item](value: object, item_type: type[Item], field: str) -> list[Item]:
    if not isinstance(value, list):
        raise ValueError(f"invalid or missing {field}")
    result: list[Item] = []
    for item in value:
        if not isinstance(item, item_type):
            raise ValueError(f"invalid or missing {field}")
        result.append(item)
    return result


def _map_text(record: Mapping[str, object], key: str) -> str:
    value = record[key]
    if not isinstance(value, str):
        raise ValueError(f"invalid or missing {key}")
    return value


def _map_integer(record: Mapping[str, object], key: str) -> int:
    value = record[key]
    if type(value) is not int:
        raise ValueError(f"invalid or missing {key}")
    return value


def _map_number(record: Mapping[str, object], key: str) -> int | float:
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
    findings: list[_Record]
    reason: str | None
    measurement: NotRequired[_Record]
    selection: NotRequired[object]
    resolved_baseline_entries: NotRequired[object]
    unmeasured_baseline_entries: NotRequired[object]


def _map_check_shape(row: _Record) -> TypeGuard[_MapCheck]:
    _map_validate_check(row)
    return True


def _map_validate_check(row: _Record) -> None:
    for key in ("id", "adapter", "execution", "outcome"):
        _require(isinstance(row.get(key), str), f"checks.{key}")
    _require(type(row.get("satisfied")) is bool, "checks.satisfied")
    _require(row["execution"] == "not_run" or row["execution"] in EXECUTION_OUTCOMES, "checks.execution")
    _require(row["outcome"] in (PASS, FAIL, NOT_APPLICABLE, "unsupported", "error"), "checks.outcome")
    _map_list(row.get("findings"), dict, "checks.findings")
    _require(isinstance(row.get("measurement", {}), dict), "checks.measurement")
    _require(row.get("reason") is None or isinstance(row["reason"], str), "checks.reason")


def _map_validate_header(document: _Record) -> None:
    _require(document.get("schema") in (3, 4), "check result schema")
    scope = document.get("scope")
    _require(isinstance(scope, str) and scope in MAP_SCOPES, "scope")
    _require(isinstance(document.get("decision"), str), "decision")
    for key in ("revision", "policy_sha256"):
        value = document[key]
        _require(value is None or isinstance(value, str), key)
    _map_list(document.get("obligations"), dict, "obligations")


def _map_validate(document: _Record) -> list[_MapCheck]:
    _map_validate_header(document)
    rows = _map_list(document.get("checks"), dict, "checks")
    checks = [row for row in rows if _map_check_shape(row)]
    _require(len({row["id"] for row in checks}) == len(checks), "unique check IDs")
    if document["decision"] != ERROR:
        _require({"inventory", "hygiene"} <= {row["id"] for row in checks}, "built-in checks")
    return checks


def _map_missing(reason: str) -> _Record:
    return {"status": "not measured", "reason": reason}


def _check_reason(check: _MapCheck) -> str:
    return check["reason"] or f"check execution: {check['execution']}; outcome: {check['outcome']}"


def _measurement_failed(check: _MapCheck) -> bool:
    if not execution_outcome(check["execution"]).completed or check["outcome"] not in (PASS, FAIL):
        return True
    return check["outcome"] == FAIL and check["adapter"] in CRAP_ADAPTERS and not check["findings"]

def _not_selected(checks: list[_MapCheck], layers: list[_Record]) -> list[_Record]:
    seen = {check["id"] for check in checks}
    configured = dict.fromkeys(
        name for row in layers for name in _map_list(row["checks"], str, "layers.checks")
    )
    return [{"check": name, "reason": "not selected"} for name in configured if name not in seen]


def _check_omission(check: _MapCheck) -> _Record:
    return {"check": check["id"], "reason": _check_reason(check)}


def _graph_edges_missing(check: _MapCheck) -> bool:
    return check["adapter"] in GRAPH_ADAPTERS and "edges" not in check.get("measurement", {})


def _graph_omission_reason(check: _MapCheck) -> str:
    reason = f"no edges measurement (execution {check['execution']}, outcome {check['outcome']})"
    return f"{reason}. {check['reason']}" if check["reason"] else reason


def _missing_measurement_reason(check: _MapCheck) -> str | None:
    if _graph_edges_missing(check):
        return _graph_omission_reason(check)
    return _check_reason(check) if _measurement_failed(check) else None


def _omissions(checks: list[_MapCheck], layers: list[_Record]) -> _Record:
    return {
        "not_run": [_check_omission(check) for check in checks if check["execution"] == "not_run"]
        + _not_selected(checks, layers),
        "not_measured": [
            {"check": check["id"], "reason": reason}
            for check in checks if (reason := _missing_measurement_reason(check)) is not None
        ],
    }


def _map_locations(finding: _Record) -> list[_LocationRange]:
    edge = finding.get("edge") or {}
    return _finding_locations(finding, mapping(edge, "findings.edge")) or []


def _located_row(location: _LocationRange, finding: _Record) -> _LocatedRow:
    return {"location": location, "finding": finding}


class _LocatedRow(TypedDict):
    location: _LocationRange
    finding: _Record


class _FindingOverlay(TypedDict):
    status: str
    items: list[_LocatedRow]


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


class _FileNode(_Node):
    path: str
    functions: dict[tuple[int, int, str], _FunctionNode] | list[_FunctionNode]


def _file_functions(file: _FileNode) -> dict[tuple[int, int, str], _FunctionNode]:
    functions = file["functions"]
    assert isinstance(functions, dict)
    return functions


def _file_node(files: dict[str, _FileNode], path: str) -> _FileNode:
    _require(isinstance(path, str), "evidence path")
    return files.setdefault(path, {"path": path, "functions": {}, "crap": {}, "findings": {}})


def _map_findings(check: _MapCheck) -> list[_Record]:
    measured = check.get("measurement", {}).get("findings", [])
    return [*check["findings"], *_map_list(measured, dict, "measurement.findings")]


def _attach_findings(files: dict[str, _FileNode], check: _MapCheck) -> None:
    key = check["id"]
    for finding in _map_findings(check):
        for location in _map_locations(finding):
            file = _file_node(files, location["path"])
            _finding_rows(file, key).append(_located_row(location, finding))


def _finding_rows(node: _Node, check: str) -> list[_LocatedRow]:
    return node["findings"].setdefault(check, {"status": "measured", "items": []})["items"]


def _legacy_crap_row(finding: _Record) -> _Record:
    counts = mapping(finding["measurement"], "CRAP measurement")
    hit_key, points_key = ("executed", "statements") if "executed" in counts else ("hits", "points")
    hits, points = _map_number(counts, hit_key), _map_number(counts, points_key)
    _require(points > 0, "CRAP coverage points")
    location, = _map_locations(finding)
    return {"subject": finding["subject"], "value": finding["value"], **location,
            "measurement": {**counts, "coverage": hits / points}}


def _crap_rows(check: _MapCheck) -> list[_Record]:
    measurement = check.get("measurement", {})
    if "function_measurements" in measurement:
        return _map_list(measurement["function_measurements"], dict, "measurement.function_measurements")
    return [_legacy_crap_row(row) for row in check["findings"] if "measurement" in row]


def _validate_crap_row(row: _Record) -> None:
    counts = mapping(row["measurement"], "function CRAP measurement")
    _require(type(row["value"]) in (int, float), "function CRAP value")
    _require(type(counts["cc"]) is int, "function complexity")
    coverage = _map_number(counts, "coverage")
    _require(0 <= coverage <= 1, "function coverage")


def _attach_crap(files: dict[str, _FileNode], check: _MapCheck) -> None:
    if check["adapter"] not in CRAP_ADAPTERS:
        return
    for row in _crap_rows(check):
        _validate_crap_row(row)
        file = _file_node(files, _map_text(row, "path"))
        node = _function_node(file, row)
        key = check["id"]
        node["crap"][key] = {"status": "measured", **row}
        file["crap"][key] = {"status": "measured"}


def _function_node(file: _FileNode, row: _Record) -> _FunctionNode:
    subject = _map_text(row, "subject")
    start, end = _map_integer(row, "start_line"), _map_integer(row, "end_line")
    _require(0 < start <= end, "function location")
    return _file_functions(file).setdefault((start, end, subject), {
        "subject": subject, "start_line": start, "end_line": end, "crap": {}, "findings": {},
    })


def _unresolved(checks: list[_MapCheck]) -> list[_Record]:
    return [
        {"check": check["id"], "edge": edge}
        for check in checks
        for edge in _map_list(
            check.get("measurement", {}).get("unresolved", []), dict, "measurement.unresolved"
        )
    ]


def _add_measured_paths(files: dict[str, _FileNode], check: _MapCheck) -> None:
    paths = check.get("measurement", {}).get("modules", [])
    for path in _map_list(paths, str, "measurement.modules"):
        _finding_rows(_file_node(files, path), check["id"])
    selection = mapping(check.get("selection", {}), "selection")
    selected = selection.get("selected", {})
    for path in mapping(selected, "selection.selected"):
        _file_node(files, path)


def _unknown_crap(checks: list[_MapCheck]) -> dict[str, _Record]:
    missing: dict[str, _Record] = {}
    for check in checks:
        if check["adapter"] not in CRAP_ADAPTERS:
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
            if _overlaps(row["location"], function):
                _finding_rows(function, check).append(row)


def _finish_files(files: dict[str, _FileNode], checks: list[_MapCheck], history: _Record) -> None:
    missing = _unknown_crap(checks)
    adapters = {check["id"]: check["adapter"] for check in checks}
    for file in files.values():
        file["crap"] = {**missing, **file["crap"]}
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
CHURN_FIELDS = ("revisions", "added", "deleted")


def _churn_overlay(row: _Record) -> _Record:
    counts = {key: _map_integer(row, key) for key in CHURN_FIELDS}
    _require(all(type(value) is int and value >= 0 for value in counts.values()), "history churn counts")
    return {"status": "measured", **counts}


def _history_measurement(document: _Record) -> _Record:
    if "history" not in document:
        return _map_missing("no history measurement in result")
    report = mapping(document["history"], "history report")
    _require(report.get("status") in ("measured", "not measured"), "history status")
    if report["status"] == "not measured":
        _require(isinstance(report.get("reason"), str), "history reason")
    return report


def _attach_history(files: dict[str, _FileNode], measurement: _Record) -> None:
    if measurement["status"] == "not measured":
        return
    churn = mapping(measurement["files"], "history files")
    for path, row in churn.items():
        if path in files:
            files[path]["churn"] = _churn_overlay(mapping(row, "history file"))
    for row in _map_list(measurement["functions"], dict, "history functions"):
        path = _map_text(row, "path")
        if path not in files:
            continue
        node = _function_node(files[path], row)
        node["churn"] = {**_churn_overlay(row), "stopped": row["stopped"]}


def _function_complexity(node: _FunctionNode) -> int | None:
    for row in node["crap"].values():
        if row["status"] == "measured":
            return _map_integer(mapping(row["measurement"], "function measurement"), "cc")
    return None


def _hotspot(churn: _Record, complexity: int | None) -> _Record:
    if churn["status"] == "not measured":
        return dict(churn)
    if complexity is None:
        return _map_missing("no function complexity in result for this node")
    return {"status": "measured", "score": _map_integer(churn, "revisions") * complexity}


def _finish_history(file: _FileNode, functions: list[_FunctionNode], history: _Record) -> None:
    if history["status"] == "measured":
        file.setdefault("churn", _churn_overlay(dict.fromkeys(CHURN_FIELDS, 0)))
        missing = _map_missing("no function history in result for this node")
    else:
        missing = _map_missing(_map_text(history, "reason"))
        file["churn"] = missing
    complexities = []
    for node in functions:
        node.setdefault("churn", missing)
        complexity = _function_complexity(node)
        node["hotspot"] = _hotspot(node["churn"], complexity)
        if complexity is not None:
            complexities.append(complexity)
    file["hotspot"] = _hotspot(file["churn"], sum(complexities) if complexities else None)


GRAPH_ADAPTERS = {AdapterName.MODULE_GRAPH, AdapterName.MODULE_TREE, MODULE_CONTRACTS_ID}


def _graph_occurrence(edge: _Record) -> tuple[str, str, int, str]:
    source, target, kind = (_map_text(edge, key) for key in ("source", "target", "kind"))
    return source, target, _map_integer(edge, "line"), kind


def _graph_edges(checks: list[_MapCheck]) -> list[_Record]:
    """Use the greatest count per occurrence across overlapping graph reports."""
    occurrences: Counter[tuple[str, str, int, str]] = Counter()
    for check in checks:
        rows = _map_list(check["measurement"]["edges"], dict, "measurement.edges")
        occurrences |= Counter(_graph_occurrence(row) for row in rows)
    counts: Counter[tuple[str, str]] = Counter()
    for (left, right, _, _), count in occurrences.items():
        counts[left, right] += count
    return [{"source": AdapterName.MODULE_GRAPH, "from": left, "to": right, "count": count}
            for (left, right), count in sorted(counts.items())]


def _map_edges(checks: list[_MapCheck], history: _Record) -> _Record:
    measured = []
    missing = []
    for check in checks:
        if check["adapter"] not in GRAPH_ADAPTERS:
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


def _history_edges(measurement: _Record) -> list[_Record]:
    if measurement["status"] == "not measured":
        return []
    edges = []
    for row in _map_list(measurement["coupling"], dict, "history coupling"):
        _require(all(isinstance(row[key], str) for key in ("left", "right")), "history edge paths")
        degree = _map_integer(row, "degree")
        _require(0 <= degree <= 100, "history degree")
        shared = row["shared_revisions"]
        _require(type(shared) is int and shared > 0, "history shared revisions")
        edges.append({**row, "source": "history"})
    return edges


def _map_owners(checks: list[_MapCheck]) -> dict[str, str] | None:
    for check in checks:
        measurement = check.get("measurement", {})
        if check["id"] == MODULE_CONTRACTS_ID and "owners" in measurement:
            owners = mapping(measurement["owners"], "measurement.owners")
            return {path: _map_text(owners, path) for path in owners}
    return None


def _finding_owners(check: _MapCheck, owners: dict[str, str]) -> Iterable[str]:
    for finding in _map_findings(check):
        paths = (location["path"] for location in _map_locations(finding))
        yield from {owners[path] for path in paths if path in owners}


def _module_layer_debt(
    owners: dict[str, str], checks: list[_MapCheck], layers: list[_Record],
) -> dict[str, dict[str, int]]:
    by_check = {check: _map_text(layer, "name") for layer in layers
                for check in _map_list(layer["checks"], str, "layers.checks")}
    debt: dict[str, dict[str, int]] = {}
    for check in checks:
        layer = by_check.get(check["id"])
        if layer is None:
            continue
        _require(isinstance(layer, str), "layers.name")
        for owner in _finding_owners(check, owners):
            counts = debt.setdefault(owner, {})
            counts[layer] = counts.get(layer, 0) + 1
    return debt


def _map_modules(
    files: dict[str, _FileNode],
    owners: dict[str, str] | None,
    checks: list[_MapCheck],
    layers: list[_Record],
) -> list[_Record]:
    if owners is None:
        missing = _map_missing("module-contracts did not record ownership")
        return [{"name": "unassigned", "ownership": missing, "layer_debt": missing,
                 "files": [files[path] for path in sorted(files)]}]
    by_module: dict[tuple[bool, str], list[_FileNode]] = defaultdict(list)
    for path in sorted(files):
        key = (path not in owners, owners.get(path, "unassigned"))
        by_module[key].append(files[path])
    debt = _module_layer_debt(owners, checks, layers)
    return [
        _module_node(name, by_module[unassigned, name], {} if unassigned else debt.get(name, {}))
        for unassigned, name in sorted(by_module)
    ]


def _module_node(name: str, files: list[_FileNode], counts: dict[str, int]) -> _Record:
    return {"name": name, "ownership": {"status": "measured"},
            "layer_debt": {"status": "measured", "counts": counts}, "files": files}


def _map_tree(
    changed: list[str], checks: list[_MapCheck], layers: list[_Record], history: _Record,
) -> list[_Record]:
    files: dict[str, _FileNode] = {}
    owners = _map_owners(checks)
    for path in [*changed, *(owners or {})]:
        _file_node(files, path)
    for check in checks:
        _attach_findings(files, check)
        _add_measured_paths(files, check)
        _attach_crap(files, check)
    _attach_history(files, history)
    _finish_files(files, checks, history)
    return _map_modules(files, owners, checks, layers)


def _map_baselines(check: _MapCheck) -> list[_Record]:
    rows: list[_Record] = [
        {"check": check["id"], "status": "reported", "finding": finding}
        for finding in check["findings"] if finding.get("baseline_reason") is not None
    ]
    statuses = (("resolved_baseline_entries", "resolved"), ("unmeasured_baseline_entries", "not measured"))
    for key, status in statuses:
        rows.extend({"check": check["id"], "status": status, "subject": subject}
                    for subject in _map_list(check.get(key, []), str, key))
    return rows


def _clone_groups(checks: list[_MapCheck]) -> list[_Record]:
    return [
        {"check": check["id"], "finding": row}
        for check in checks if check["adapter"] == "clones" for row in check["findings"]
    ]


def _map_run_fields(document: _Record) -> _Record:
    scope = _map_text(document, "scope")
    fields = ("revision", "dirty", "policy_sha256", "decision", "base", "resolved_base",
              "diff_base", "policy_diff_bases", "widening_reasons")
    return {
        **{field: document.get(field) for field in fields},
        "result_scope": scope,
        "scope": MAP_SCOPES[scope],
    }


def read_repository_map(source: Path, success_decisions: Mapping[str, str]) -> _Record:
    document = mapping(load_json(source.read_text(encoding="utf-8")), "check result")
    decision = _map_text(document, "decision")
    if decision not in {*success_decisions, "blocked", ERROR, REJECTED}:
        raise ValueError("invalid decision")
    return _project_map(_read_map_input(document))


@dataclass(frozen=True)
class _MapInput:
    run: _Record
    checks: list[_MapCheck]
    layers: list[_Record]
    history: _Record
    changed_paths: list[str]
    active_layer: object


def _read_map_input(document: _Record) -> _MapInput:
    return _MapInput(
        checks=_map_validate(document),
        layers=_map_list(document.get("layers", []), dict, "layers"),
        history=_history_measurement(document),
        run=_map_run_fields(document),
        changed_paths=_map_list(document.get("changed_paths") or [], str, "changed_paths"),
        active_layer=document.get("active_layer"),
    )


def _project_map(source: _MapInput) -> _Record:
    checks, layers, history = source.checks, source.layers, source.history
    return {
        "schema": "repo-map/1",
        **source.run,
        **_omissions(checks, layers),
        "failed_checks": [check["id"] for check in checks if not check["satisfied"]],
        "checks": [_check_summary(check) for check in checks],
        "unresolved_edges": _unresolved(checks),
        "active_layer": source.active_layer,
        "layers": layers,
        "clone_groups": _clone_groups(checks),
        "baseline_entries": [row for check in checks for row in _map_baselines(check)],
        "inventory": _map_missing("check result does not record the complete file inventory"),
        "unreported_findings": _map_missing("check result does not establish measurement for this node"),
        **_map_edges(checks, history),
        "hotspot_formula": dict(HOTSPOT_FORMULA),
        "modules": _map_tree(source.changed_paths, checks, layers, history),
    }


def repository_map(document: object) -> _Record:
    """Project a decoded check result into the repository map schema."""
    return _project_map(_read_map_input(mapping(document, "result object")))


def _check_summary(check: _MapCheck) -> _Record:
    return {"id": check["id"], "adapter": check["adapter"], "execution": check["execution"],
            "outcome": check["outcome"], "satisfied": check["satisfied"], "reason": check["reason"]}
