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
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from .files import (
    BUILTIN_RESULT_KINDS,
    CheckScope,
    CheckSelection,
    DiffBaseOverride,
    _select_files,
    _verified_commit,
    run_git,
)
from .policy import (
    LAYER_ORDER,
    MODULE_CONTRACTS_ID,
    RATCHET_BUDGET_SECONDS,
    AdapterName,
    BaselineEntry,
    CheckDef,
    Config,
    GateError,
    UnsupportedError,
    UsageError,
    _policy_order,
    _required,
)
from .ratchet import Domain, FindingResult, RatchetResult, evaluate, load_baseline, tighter_bound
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
    graph_cache: Any = field(default=None, kw_only=True)


def _adapter_selection(
    context: AdapterContext,
) -> tuple[Any, float, list[str], list[str]]:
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


def _finding_json(finding: Any) -> dict[str, Any]:
    return finding.to_json() if hasattr(finding, "to_json") else finding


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
    findings: list[Any] = field(default_factory=list)
    resolved_baseline_entries: list[str] = field(default_factory=list)
    unmeasured_baseline_entries: list[str] = field(default_factory=list)
    threshold: float | None = None
    baseline_path: Path | None = None
    ratchet: RatchetResult | None = None
    measurement: dict[str, Any] | None = None
    tests_ran: int | None = None
    tests_skipped: int | None = None
    satisfied: bool | None = None
    caused_by: list[str] | None = None
    reason: str | None = None
    diagnostics: Diagnostics = field(default_factory=Diagnostics)
    evidence_path: Path | None = None
    adapter_data: Any = None
    configuration_error: bool = False
    tool: dict[str, str] | None = None
    report_fields: dict[str, Any] = field(default_factory=dict)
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

    def to_json(self) -> dict[str, Any]:
        document: dict[str, Any] = {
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


def location_coverage(descriptor: Any) -> str:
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


def _is_advisory_finding(finding: Any) -> bool:
    if not isinstance(finding, FindingResult) or finding.error is not None:
        return True
    if finding.direction == "min":
        floor = finding.bound if finding.bound is not None else finding.threshold
        return finding.value < floor
    return finding.value > finding.threshold


def advisory_findings(result: CheckResult) -> list[dict[str, Any]]:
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

    def to_json(self) -> dict[str, Any]:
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


def layer_report(rows: tuple[LayerDebt, ...]) -> dict[str, Any]:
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


def _check_result(
    check: CheckDef,
    start: float | None,
    outcome: str,
    *,
    execution: str = "completed",
    budget_seconds: int | None = None,
    **fields: Any,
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
    findings: list[Any],
    entries: list[Any],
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
    measurement: dict[str, Any] | None = None,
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
    findings: list[Any],
    entries: list[Any],
    prefix: str,
    start: float,
    domain: Domain,
    message: str,
    measurement: dict[str, Any] | None = None,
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
    findings: list[Any],
    prefix: str,
    start: float,
    domain_for: Any,
    nouns: tuple[str, str],
    measurement: dict[str, Any],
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


def _tests_result(
    check: CheckDef,
    spec: Any,
    start: float,
    prefix: str,
    reason: str,
    *,
    outcome: str = "fail",
    execution: str = "completed",
    diagnostics: Diagnostics | None = None,
    measurement: dict[str, Any] | None = None,
    combined: str | None = None,
    report: bool = True,
    **fields: Any,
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


def consumer_identity(root: Path, *, strict: bool = False) -> dict[str, Any]:
    if strict:
        revision, _ = _verified_commit(root, "HEAD")
        options = ["--untracked-files=all", "--ignore-submodules=none"]
    else:
        revision = _consumer_head(root)
        options = []
    return {"revision": revision, "dirty": _consumer_dirty(root, options)}


def unknown_identity() -> dict[str, Any]:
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


def _tests_counted(result: Any) -> bool:
    executed = (result.measurement or {}).get("tests")
    return isinstance(executed, int) and executed >= 1


def _evidence_matches(result: Any, required: tuple[str, ...]) -> bool:
    matching = [item for item in result.evidence if item in required]
    return bool(matching) and (
        "tests" not in matching or _tests_counted(result)
    )


def _counts_for(result: Any, required: tuple[str, ...]) -> bool:
    if result.kind != "check" or result.enforcement != "enforced":
        return False
    if result.outcome == NOT_APPLICABLE or not result.is_satisfied():
        return False
    return _evidence_matches(result, required)


def _counted_checks(
    class_def: Any,
    by_id: dict[str, Any],
    required: tuple[str, ...],
) -> list[str]:
    return [
        check_id
        for check_id in class_def.checks
        if (result := by_id.get(check_id)) is not None
        and _counts_for(result, required)
    ]


def _candidate_checks(
    class_def: Any,
    by_id: dict[str, Any],
    required: tuple[str, ...],
) -> list[str]:
    """The class's checks that declare the tier's required evidence."""
    return [
        check_id
        for check_id in class_def.checks
        if (result := by_id.get(check_id)) is not None
        and any(name in required for name in result.evidence)
    ]


def _unsatisfied(result: Any | None) -> bool:
    return result is not None and not result.is_satisfied()


def _root_causes(
    config: Any, identifier: str, by_id: dict[str, Any]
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
    config: Any, identifier: str, by_id: dict[str, Any]
) -> list[str] | None:
    """A check's root causes: ids for a consequence, null for a root."""
    if identifier == "module-contracts" and _unsatisfied(by_id.get("inventory")):
        return ["inventory"]
    if identifier not in config.checks:
        return None
    roots = _root_causes(config, identifier, by_id)
    return None if roots == [identifier] else roots


def check_causes(
    config: Any, results: Iterable[Any]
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
    config: Any,
    class_def: Any,
    by_id: dict[str, Any],
    required: tuple[str, ...],
) -> list[str] | None:
    """An unsatisfied obligation's root causes, or null when it is a policy gap."""
    roots: set[str] = set()
    for candidate in _candidate_checks(class_def, by_id, required):
        if by_id[candidate].is_satisfied():
            return None
        roots.update(_root_causes(config, candidate, by_id))
    return _policy_order(config, roots) or None


def _obligation_entry(
    config: Any,
    class_name: str,
    tier: int,
    class_def: Any,
    by_id: dict[str, Any],
    reasons: dict[tuple[str, int], str],
    *, partial: bool,
) -> dict[str, Any]:
    required = TIER_EVIDENCE[tier]
    entry: dict[str, Any] = {
        "class": class_name,
        "tier": tier,
        "status": "unsatisfied",
        "required": list(required),
        "checks": [],
        "caused_by": None,
        "reason": None,
    }
    if partial:
        entry.update(status="not_evaluated", reason="partial run")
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
    config: Any, results: Iterable[Any], partial: bool,
) -> tuple[dict[str, Any], dict[tuple[str, int], str]]:
    if partial:
        return {}, {}
    by_id = {result.id: result for result in results}
    reasons = {
        (entry.class_name, entry.tier): entry.reason
        for entry in config.not_applicable
    }
    return by_id, reasons


def obligations(config: Any, results: Iterable[Any], *, partial: bool = False) -> list[dict[str, Any]]:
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


def _builtins_pass(results: list[Any]) -> bool:
    return all(
        result.is_satisfied()
        for result in results
        if result.kind in BUILTIN_RESULT_KINDS
    )


def _enforced_checks_pass(results: list[Any]) -> bool:
    return all(
        result.is_satisfied()
        for result in results
        if result.kind == "check"
        and result.enforcement == "enforced"
    )


def _advisory_failed(result: Any) -> bool:
    return (
        result.kind == "check"
        and result.enforcement == "advisory"
        and result.outcome not in (PASS, NOT_APPLICABLE)
    )


def _baseline_exception(result: Any) -> bool:
    return result.ratchet is not None and result.ratchet.exceptions


def _has_exceptions(results: list[Any]) -> bool:
    return any(
        _advisory_failed(result) or _baseline_exception(result)
        for result in results
    )


def _run_passes(results: list[Any], obligations: Iterable[Any]) -> bool:
    return (
        _builtins_pass(results)
        and _enforced_checks_pass(results)
        and all(item["status"] != "unsatisfied" for item in obligations)
    )


def decision(
    results: Iterable[Any],
    obligations: Iterable[Any],
    *,
    partial: bool = False,
) -> str:
    results = list(results)
    if not _run_passes(results, [] if partial else obligations):
        return REJECTED
    if partial:
        return "partial"
    return "accepted_with_exceptions" if _has_exceptions(results) else "accepted"


def error_document(
    policy: Path | None,
    message: str,
    *,
    prune: dict[str, Any] | None = None,
    loaded_digest: str | None = None,
) -> dict[str, Any]:
    return {
        "schema": 3,
        "gate_version": "unknown: verification did not complete",
        **unknown_identity(),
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


def append_ledger(path: Path, supplied: str, record: dict[str, Any]) -> None:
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


def _fields(record: dict[str, Any], names: Iterable[str]) -> dict[str, Any]:
    return {key: record[key] for key in names if key in record}


_MEASUREMENT_SEQUENCES = {
    "cycle": _EDGE_FIELDS,
    "occurrences": ("path", "line", "column", "codepoint"),
    "owners": ("path", "line", "name", "kind", "literals"),
}


def _measurement_sequences(record: dict[str, Any]) -> dict[str, Any]:
    sequences = _MEASUREMENT_SEQUENCES
    if record.get("rule") == "file-cycle":
        sequences = {**sequences, "occurrences": _EDGE_FIELDS}
    return {
        key: [_fields(row, fields) for row in record[key]]
        for key, fields in sequences.items() if key in record
    }


def _measurement_values(record: dict[str, Any]) -> dict[str, Any]:
    fields = _MEASUREMENT_FIELDS
    if record.get("rule") == "file-cycle":
        fields = (*fields, "boundary")
    projected = _fields(record, fields)
    if "edge" in record:
        projected["edge"] = _fields(record["edge"], _EDGE_FIELDS)
    if "limit" in record:
        limit = record["limit"]
        projected["limit"] = (
            _fields(limit, ("min_tokens", "max_tokens", "similarity")) if isinstance(limit, dict) else limit
        )
    return projected


def _range(path: str, start: int | None, end: int | None) -> dict[str, Any]:
    return {"path": path, "start_line": start, "end_line": end}


def _ratchet_finding(finding: FindingResult) -> dict[str, Any]:
    expiry = finding.baseline_expires
    row = {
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


def _finding_locations(
    finding: dict[str, Any], edge: dict[str, Any],
) -> list[dict[str, Any]] | None:
    locations = finding.get("locations")
    if locations is not None:
        return [_range(loc["path"], loc.get("start_line"), loc.get("end_line")) for loc in locations]
    path = finding.get(_FILE_FIELD) or finding.get("path") or edge.get("source")
    if path is None:
        return None
    line = finding.get("line", edge.get("line"))
    return [_range(path, line, line)]


def _ledger_finding(finding: FindingResult | dict[str, Any]) -> dict[str, Any]:
    if isinstance(finding, FindingResult):
        return _ratchet_finding(finding)
    row = _fields(finding, _FINDING_FIELDS)
    edge = finding.get("edge") or {}
    if edge:
        row["edge"] = _fields(edge, _EDGE_FIELDS)
    row["locations"] = _finding_locations(finding, edge)
    if row["locations"] is None:
        row.update(_fields(finding, ("location",)))
    return row


def _reported_findings(result: CheckResult) -> list[Any]:
    if result.adapter in (AdapterName.COMMENTS, AdapterName.ENV_SURFACE) and result.measurement is not None:
        return [*result.findings, *result.measurement.get("findings", [])]
    return result.findings


def _check_base(result: CheckResult) -> str | None:
    if result.resolved_base is not None:
        return result.resolved_base
    reported = (result.measurement or {}).get("base")
    return reported.get("commit") if isinstance(reported, dict) else None


def _ledger_check(result: CheckResult) -> dict[str, Any]:
    selection = result.report_fields.get("selection")
    row = {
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
            key: list(selection[key]) for key in ("selected", "left_out")
        },
        "findings": [_ledger_finding(item) for item in _reported_findings(result)],
    }

    row.update(_fields(result.report_fields, ("test_results", "test_resources")))
    return row


def _exemptions(document: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        _fields(item, ("class", "tier")) for item in document.get("obligations", ())
        if item["status"] == "exempted"
    ]


def ledger_record(
    *, run_id: str, start: dict[str, Any], end: dict[str, Any], version: str, digest: str,
    selected: list[str] | None, scope: CheckScope, results: list[CheckResult],
    interrupted: dict[str, Any] | None, document: dict[str, Any], status: int | None,
    termination: str | None,
) -> dict[str, Any]:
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


def _map_list(value: Any, item_type: type, field: str) -> list:
    _require(isinstance(value, list), field)
    _require(all(isinstance(item, item_type) for item in value), field)
    return value


def _map_validate_check(row: dict) -> None:
    for key in ("id", "adapter", "execution", "outcome"):
        _require(isinstance(row.get(key), str), f"checks.{key}")
    _require(type(row.get("satisfied")) is bool, "checks.satisfied")
    _require(row["execution"] == "not_run" or row["execution"] in EXECUTION_OUTCOMES, "checks.execution")
    _require(row["outcome"] in (PASS, FAIL, NOT_APPLICABLE, "unsupported", "error"), "checks.outcome")
    _map_list(row.get("findings"), dict, "checks.findings")
    _require(isinstance(row.get("measurement", {}), dict), "checks.measurement")
    _require(row.get("reason") is None or isinstance(row["reason"], str), "checks.reason")


def _map_validate_header(document: Any) -> None:
    _require(isinstance(document, dict), "result object")
    _require(document.get("schema") in (3, 4), "check result schema")
    _require(document.get("scope") in MAP_SCOPES, "scope")
    _require(isinstance(document.get("decision"), str), "decision")
    for key in ("revision", "policy_sha256"):
        value = document[key]
        _require(value is None or isinstance(value, str), key)
    _map_list(document.get("obligations"), dict, "obligations")


def _map_validate(document: Any) -> list[dict]:
    _map_validate_header(document)
    checks = _map_list(document.get("checks"), dict, "checks")
    for row in checks:
        _map_validate_check(row)
    _require(len({row["id"] for row in checks}) == len(checks), "unique check IDs")
    if document["decision"] != ERROR:
        _require({"inventory", "hygiene"} <= {row["id"] for row in checks}, "built-in checks")
    return checks


def _map_missing(reason: str) -> dict[str, str]:
    return {"status": "not measured", "reason": reason}


def _check_reason(check: dict) -> str:
    return check["reason"] or f"check execution: {check['execution']}; outcome: {check['outcome']}"


def _measurement_failed(check: dict) -> bool:
    if not execution_outcome(check["execution"]).completed or check["outcome"] not in (PASS, FAIL):
        return True
    return check["outcome"] == FAIL and check["adapter"] in CRAP_ADAPTERS and not check["findings"]

def _not_selected(checks: list[dict], layers: list[dict]) -> list[dict]:
    seen = {check["id"] for check in checks}
    configured = dict.fromkeys(
        name for row in layers for name in _map_list(row["checks"], str, "layers.checks")
    )
    return [{"check": name, "reason": "not selected"} for name in configured if name not in seen]


def _check_omission(check: dict) -> dict:
    return {"check": check["id"], "reason": _check_reason(check)}


def _graph_edges_missing(check: dict) -> bool:
    return check["adapter"] in GRAPH_ADAPTERS and "edges" not in check.get("measurement", {})


def _graph_omission_reason(check: dict) -> str:
    reason = f"no edges measurement (execution {check['execution']}, outcome {check['outcome']})"
    return f"{reason}. {check['reason']}" if check["reason"] else reason


def _missing_measurement_reason(check: dict) -> str | None:
    if _graph_edges_missing(check):
        return _graph_omission_reason(check)
    return _check_reason(check) if _measurement_failed(check) else None


def _omissions(checks: list[dict], layers: list[dict]) -> dict:
    return {
        "not_run": [_check_omission(check) for check in checks if check["execution"] == "not_run"]
        + _not_selected(checks, layers),
        "not_measured": [
            {"check": check["id"], "reason": reason}
            for check in checks if (reason := _missing_measurement_reason(check)) is not None
        ],
    }


def _map_locations(finding: dict) -> list[dict]:
    return _finding_locations(finding, finding.get("edge") or {}) or []


def _located_row(location: dict, finding: dict) -> dict:
    for key in ("start_line", "end_line"):
        line = location.get(key)
        _require(line is None or type(line) is int, f"findings.locations.{key}")
    return {"location": location, "finding": finding}


def _file_node(files: dict, path: str) -> dict:
    _require(isinstance(path, str), "evidence path")
    return files.setdefault(path, {"path": path, "functions": {}, "crap": {}, "findings": {}})


def _map_findings(check: dict) -> list[dict]:
    measured = check.get("measurement", {}).get("findings", [])
    return [*check["findings"], *_map_list(measured, dict, "measurement.findings")]


def _attach_findings(files: dict, check: dict) -> None:
    key = check["id"]
    for finding in _map_findings(check):
        for location in _map_locations(finding):
            file = _file_node(files, location["path"])
            _finding_rows(file, key).append(_located_row(location, finding))


def _finding_rows(node: dict, check: str) -> list[dict]:
    return node["findings"].setdefault(check, {"status": "measured", "items": []})["items"]


def _legacy_crap_row(finding: dict) -> dict:
    counts = finding["measurement"]
    hits, points = (counts["executed"], counts["statements"]) if "executed" in counts else (
        counts["hits"], counts["points"]
    )
    _require(points > 0, "CRAP coverage points")
    location, = _map_locations(finding)
    return {"subject": finding["subject"], "value": finding["value"], **location,
            "measurement": {**counts, "coverage": hits / points}}


def _crap_rows(check: dict) -> list[dict]:
    measurement = check.get("measurement", {})
    if "function_measurements" in measurement:
        return _map_list(measurement["function_measurements"], dict, "measurement.function_measurements")
    return [_legacy_crap_row(row) for row in check["findings"] if "measurement" in row]


def _validate_crap_row(row: dict) -> None:
    counts = row["measurement"]
    _require(type(row["value"]) in (int, float), "function CRAP value")
    _require(type(counts["cc"]) is int, "function complexity")
    coverage = counts["coverage"]
    _require(type(coverage) in (float, int) and 0 <= coverage <= 1, "function coverage")


def _attach_crap(files: dict, check: dict) -> None:
    if check["adapter"] not in CRAP_ADAPTERS:
        return
    for row in _crap_rows(check):
        _validate_crap_row(row)
        file = _file_node(files, row["path"])
        node = _function_node(file, row)
        key = check["id"]
        node["crap"][key] = {"status": "measured", **row}
        file["crap"][key] = {"status": "measured"}


def _function_node(file: dict, row: dict) -> dict:
    subject, start, end = row["subject"], row["start_line"], row["end_line"]
    _require(isinstance(subject, str), "function subject")
    _require(type(start) is int and type(end) is int and 0 < start <= end, "function location")
    span = {"subject": subject, "start_line": start, "end_line": end}
    return file["functions"].setdefault((start, end, subject), {**span, "crap": {}, "findings": {}})


def _unresolved(checks: list[dict]) -> list[dict]:
    return [
        {"check": check["id"], "edge": edge}
        for check in checks
        for edge in _map_list(
            check.get("measurement", {}).get("unresolved", []), dict, "measurement.unresolved"
        )
    ]


def _add_measured_paths(files: dict, check: dict) -> None:
    paths = check.get("measurement", {}).get("modules", [])
    for path in _map_list(paths, str, "measurement.modules"):
        _finding_rows(_file_node(files, path), check["id"])
    selected = check.get("selection", {}).get("selected", {})
    _require(isinstance(selected, dict), "selection.selected")
    for path in selected:
        _file_node(files, path)


def _unknown_crap(checks: list[dict]) -> dict:
    missing = {}
    for check in checks:
        if check["adapter"] not in CRAP_ADAPTERS:
            continue
        reason = check["reason"] if _measurement_failed(check) else None
        missing[check["id"]] = _map_missing(reason or "no function measurement in result for this node")
    return missing


def _node_overlays(node: dict, adapters: dict[str, str]) -> None:
    clones = [
        {"check": check, **item}
        for check, overlay in node["findings"].items() if adapters[check] == "clones"
        for item in overlay["items"]
    ]
    node["clone_groups"] = _located_overlay(clones)
    node["baseline_entries"] = _located_overlay(_located_baselines(node))


def _located_overlay(rows: list[dict]) -> dict:
    if not rows:
        return _map_missing("no located evidence in result for this node")
    return {"status": "measured", "items": rows}


def _located_baselines(node: dict) -> list[dict]:
    return [
        {"check": check, **item}
        for check, overlay in node["findings"].items()
        for item in overlay["items"] if item["finding"].get("baseline_reason") is not None
    ]


def _overlaps(location: dict, function: dict) -> bool:
    start, end = location.get("start_line"), location.get("end_line")
    if start is None or end is None:
        return False
    return start <= function["end_line"] and end >= function["start_line"]


def _function_findings(file: dict, function: dict) -> None:
    for check, overlay in file["findings"].items():
        for row in overlay["items"]:
            if _overlaps(row["location"], function):
                _finding_rows(function, check).append(row)


def _finish_files(files: dict, checks: list[dict], history: dict) -> None:
    missing = _unknown_crap(checks)
    adapters = {check["id"]: check["adapter"] for check in checks}
    for file in files.values():
        file["crap"] = {**missing, **file["crap"]}
        _node_overlays(file, adapters)
        functions = file["functions"]
        file["functions"] = [functions[span] for span in sorted(functions)]
        for function in file["functions"]:
            function["crap"] = {**missing, **function["crap"]}
            _function_findings(file, function)
            _node_overlays(function, adapters)
        _finish_history(file, history)


HOTSPOT_FORMULA = {
    _FILE_FIELD: "revisions * sum(function complexity)",
    _FUNCTION_FIELD: "revisions * complexity",
}
CHURN_FIELDS = ("revisions", "added", "deleted")


def _churn_overlay(row: dict) -> dict:
    counts = {key: row[key] for key in CHURN_FIELDS}
    _require(all(type(value) is int and value >= 0 for value in counts.values()), "history churn counts")
    return {"status": "measured", **counts}


def _history_measurement(document: dict) -> dict:
    if "history" not in document:
        return _map_missing("no history measurement in result")
    report = document["history"]
    _require(isinstance(report, dict), "history report")
    _require(report.get("status") in ("measured", "not measured"), "history status")
    if report["status"] == "not measured":
        _require(isinstance(report.get("reason"), str), "history reason")
    return report


def _attach_history(files: dict, measurement: dict) -> None:
    if measurement["status"] == "not measured":
        return
    churn = measurement["files"]
    _require(isinstance(churn, dict), "history files")
    for path, row in churn.items():
        if path in files:
            files[path]["churn"] = _churn_overlay(row)
    for row in _map_list(measurement["functions"], dict, "history functions"):
        path = row["path"]
        if path not in files:
            continue
        node = _function_node(files[path], row)
        node["churn"] = {**_churn_overlay(row), "stopped": row["stopped"]}


def _function_complexity(node: dict) -> int | None:
    return next((row["measurement"]["cc"] for row in node["crap"].values()
                 if row["status"] == "measured"), None)


def _hotspot(churn: dict, complexity: int | None) -> dict:
    if churn["status"] == "not measured":
        return dict(churn)
    if complexity is None:
        return _map_missing("no function complexity in result for this node")
    return {"status": "measured", "score": churn["revisions"] * complexity}


def _finish_history(file: dict, history: dict) -> None:
    if history["status"] == "measured":
        file.setdefault("churn", _churn_overlay(dict.fromkeys(CHURN_FIELDS, 0)))
        missing = _map_missing("no function history in result for this node")
    else:
        missing = _map_missing(history["reason"])
        file["churn"] = missing
    complexities = []
    for node in file["functions"]:
        node.setdefault("churn", missing)
        complexity = _function_complexity(node)
        node["hotspot"] = _hotspot(node["churn"], complexity)
        if complexity is not None:
            complexities.append(complexity)
    file["hotspot"] = _hotspot(file["churn"], sum(complexities) if complexities else None)


GRAPH_ADAPTERS = {AdapterName.MODULE_GRAPH, AdapterName.MODULE_TREE, MODULE_CONTRACTS_ID}


def _graph_occurrence(edge: dict) -> tuple[str, str, int, str]:
    source, target, line, kind = (edge[key] for key in ("source", "target", "line", "kind"))
    _require(all(isinstance(value, str) for value in (source, target, kind)), "module graph edge")
    _require(type(line) is int, "module graph edge line")
    return source, target, line, kind


def _graph_edges(checks: list[dict]) -> list[dict]:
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


def _map_edges(checks: list[dict], history: dict) -> dict:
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


def _history_edges(measurement: dict) -> list[dict]:
    if measurement["status"] == "not measured":
        return []
    edges = []
    for row in _map_list(measurement["coupling"], dict, "history coupling"):
        _require(all(isinstance(row[key], str) for key in ("left", "right")), "history edge paths")
        _require(type(row["degree"]) is int and 0 <= row["degree"] <= 100, "history degree")
        shared = row["shared_revisions"]
        _require(type(shared) is int and shared > 0, "history shared revisions")
        edges.append({**row, "source": "history"})
    return edges


def _map_owners(checks: list[dict]) -> dict[str, str] | None:
    for check in checks:
        measurement = check.get("measurement", {})
        if check["id"] == MODULE_CONTRACTS_ID and "owners" in measurement:
            owners = measurement["owners"]
            _require(isinstance(owners, dict), "measurement.owners")
            _require(all(isinstance(owner, str) for owner in owners.values()), "measurement.owners")
            return owners
    return None


def _finding_owners(check: dict, owners: dict[str, str]) -> Iterable[str]:
    for finding in _map_findings(check):
        paths = (location["path"] for location in _map_locations(finding))
        yield from {owners[path] for path in paths if path in owners}


def _module_layer_debt(
    owners: dict[str, str], checks: list[dict], layers: list[dict],
) -> dict[str, dict[str, int]]:
    by_check = {check: layer["name"] for layer in layers for check in layer["checks"]}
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
    files: dict, owners: dict[str, str] | None, checks: list[dict], layers: list[dict],
) -> list[dict]:
    if owners is None:
        missing = _map_missing("module-contracts did not record ownership")
        return [{"name": "unassigned", "ownership": missing, "layer_debt": missing,
                 "files": [files[path] for path in sorted(files)]}]
    by_module: dict[str | None, list[dict]] = {}
    for path in sorted(files):
        by_module.setdefault(owners.get(path), []).append(files[path])
    unassigned = by_module.pop(None, [])
    debt = _module_layer_debt(owners, checks, layers)
    nodes = [_module_node(name, by_module[name], debt.get(name, {})) for name in sorted(by_module)]
    if unassigned:
        nodes.append(_module_node("unassigned", unassigned, {}))
    return nodes


def _module_node(name: str, files: list[dict], counts: dict[str, int]) -> dict:
    return {"name": name, "ownership": {"status": "measured"},
            "layer_debt": {"status": "measured", "counts": counts}, "files": files}


def _map_tree(
    document: dict, checks: list[dict], layers: list[dict], history: dict,
) -> list[dict]:
    files: dict[str, dict] = {}
    owners = _map_owners(checks)
    changed = _map_list(document.get("changed_paths") or [], str, "changed_paths")
    for path in [*changed, *(owners or {})]:
        _file_node(files, path)
    for check in checks:
        _attach_findings(files, check)
        _add_measured_paths(files, check)
        _attach_crap(files, check)
    _attach_history(files, history)
    _finish_files(files, checks, history)
    return _map_modules(files, owners, checks, layers)


def _map_baselines(check: dict) -> list[dict]:
    rows = [
        {"check": check["id"], "status": "reported", "finding": finding}
        for finding in check["findings"] if finding.get("baseline_reason") is not None
    ]
    statuses = (("resolved_baseline_entries", "resolved"), ("unmeasured_baseline_entries", "not measured"))
    for key, status in statuses:
        rows.extend({"check": check["id"], "status": status, "subject": subject}
                    for subject in _map_list(check.get(key, []), str, key))
    return rows


def _clone_groups(checks: list[dict]) -> list[dict]:
    return [
        {"check": check["id"], "finding": row}
        for check in checks if check["adapter"] == "clones" for row in check["findings"]
    ]


def _map_run_fields(document: dict) -> dict:
    scope = document["scope"]
    fields = ("revision", "dirty", "policy_sha256", "decision", "base", "resolved_base",
              "diff_base", "policy_diff_bases", "widening_reasons")
    return {
        **{field: document.get(field) for field in fields},
        "result_scope": scope,
        "scope": MAP_SCOPES[scope],
    }


def repository_map(document: Any) -> dict:
    """Project a decoded check result into the repository map schema."""
    checks = _map_validate(document)
    layers = _map_list(document.get("layers", []), dict, "layers")
    history = _history_measurement(document)
    return {
        "schema": "repo-map/1",
        **_map_run_fields(document),
        **_omissions(checks, layers),
        "failed_checks": [check["id"] for check in checks if not check["satisfied"]],
        "checks": [_check_summary(check) for check in checks],
        "unresolved_edges": _unresolved(checks),
        "active_layer": document.get("active_layer"),
        "layers": layers,
        "clone_groups": _clone_groups(checks),
        "baseline_entries": [row for check in checks for row in _map_baselines(check)],
        "inventory": _map_missing("check result does not record the complete file inventory"),
        "unreported_findings": _map_missing("check result does not establish measurement for this node"),
        **_map_edges(checks, history),
        "hotspot_formula": dict(HOTSPOT_FORMULA),
        "modules": _map_tree(document, checks, layers, history),
    }


def _check_summary(check: dict) -> dict:
    fields = ("id", "adapter", "execution", "outcome", "satisfied", "reason")
    return {key: check[key] for key in fields}
