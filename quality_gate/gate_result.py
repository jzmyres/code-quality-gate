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
    RATCHET_BUDGET_SECONDS,
    BaselineEntry,
    CheckDef,
    Config,
    GateError,
    UnsupportedError,
    UsageError,
    _policy_order,
    _required,
)
from .ratchet import Domain, FindingResult, RatchetResult, evaluate, load_baseline
from .runner import Diagnostics, mark_step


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
    stage_enforced: bool = False
    resolved_base: str | None = None
    declared_location_coverage: str = "none"

    def is_satisfied(self) -> bool:
        if self.satisfied is not None:
            return self.satisfied
        if self.outcome == "pass":
            return True
        return self.kind == "check" and self.enforcement == "advisory" and not self.stage_enforced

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
            "findings": [
                item.to_json() if hasattr(item, "to_json") else item
                for item in self.findings
            ],
            "resolved_baseline_entries": list(self.resolved_baseline_entries),
            "unmeasured_baseline_entries": list(self.unmeasured_baseline_entries),
            "reason": self.reason,
            "location_coverage": self._location_coverage(),
        }
        if self.tool is not None:
            document["tool"] = self.tool
        if self.stage_enforced:
            document["stage_enforced"] = True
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
) -> CheckResult:
    try:
        mark_step("baseline loading")
        entries = _baseline_entries(check)
    except GateError as error:
        return _ratchet_error(check, start, prefix, error)
    noun = nouns[1] if len(findings) == 1 else nouns[0]
    return _finish_ratchet(
        check,
        findings,
        entries,
        prefix,
        start,
        domain_for(entries),
        f"{len(findings)} {noun} within threshold",
        measurement={"functions": len(findings)},
    )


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
    if not result.is_satisfied():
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
        and (result.enforcement == "enforced" or getattr(result, "stage_enforced", False))
    )


def _advisory_failed(result: Any) -> bool:
    return (
        result.kind == "check"
        and result.enforcement == "advisory"
        and result.outcome != "pass"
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
        return "rejected"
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
        "decision": "error",
        "checks": [],
        "obligations": [],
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
_MEASUREMENT_FIELDS = (
    "path", "file", "line", "column", "codepoint", "byte_offset", "cc", "statements", "executed",
    "excluded_lines", "points", "hits", *_FINDING_IDENTITY_FIELDS, "component", "call_sites", "direct_test",
    "caller", "helper", "helper_file", "helper_name", "cc_before", "cc_after", "function", "operator",
    "outcome", "tests", "literals", "first", "second", "similarity", "min_tokens", "max_tokens",
    "callee", "forwarded", "constants", "chain_depth", "chain", "longest", "ratio", "tokens",
)


def _fields(data: dict[str, Any], names: Iterable[str]) -> dict[str, Any]:
    return {key: data[key] for key in names if key in data}


_MEASUREMENT_SEQUENCES = {
    "cycle": _EDGE_FIELDS,
    "occurrences": ("path", "line", "column", "codepoint"),
    "owners": ("path", "line", "name", "kind", "literals"),
}


def _measurement_sequences(data: dict[str, Any]) -> dict[str, Any]:
    sequences = _MEASUREMENT_SEQUENCES
    if data.get("rule") == "file-cycle":
        sequences = {**sequences, "occurrences": _EDGE_FIELDS}
    return {
        key: [_fields(row, fields) for row in data[key]]
        for key, fields in sequences.items() if key in data
    }


def _measurement_values(data: dict[str, Any]) -> dict[str, Any]:
    fields = _MEASUREMENT_FIELDS
    if data.get("rule") == "file-cycle":
        fields = (*fields, "boundary")
    projected = _fields(data, fields)
    if "edge" in data:
        projected["edge"] = _fields(data["edge"], _EDGE_FIELDS)
    if "limit" in data:
        limit = data["limit"]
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
    path = finding.get("file") or finding.get("path") or edge.get("source")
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
    if result.adapter in ("comments", "env_surface") and result.measurement is not None:
        return [*result.findings, *result.measurement["findings"]]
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
