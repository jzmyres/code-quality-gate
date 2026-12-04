"""Shared check machinery, the check runner and the combined check command.

DECISION_MESSAGES supplies the accepted decisions for both reporting
and exit-status selection.
"""
from __future__ import annotations

import contextlib
import datetime
import json
import os
import signal
import sys
import tempfile
import time
import uuid
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from fnmatch import fnmatchcase
from pathlib import Path
from types import FrameType
from typing import Final, NotRequired, TextIO, TypedDict, TypeGuard

from . import coverage_export, impact_anchor, preflight_history
from . import gate_result as gate_result
from .adapter_core import AdapterContext, DeclaredInputsSpec, RequestedScopeSpec
from .adapters import (
    AdapterDescriptor,
    ContractEvidence,
    ContractInventory,
    ContractFinding,
    DependencyEvidence,
    GraphCache,
    InterfaceFinding,
    OwnershipFinding,
    adapter_for,
    bounded_graph_report,
    empty_class_selection,
    extract_contract_graph,
    language_drivers,
    measure_change_cost,
    measure_history,
    module_contract_findings,
    module_ownership,
    replay_pytest_failures,
)
from .files import (
    BUILTIN_RESULT_KINDS,
    CheckScope,
    CheckSelection,
    DiffBase,
    DiffBaseOverride,
    GitInspectionError,
    InventoryClasses,
    changed_paths,
    format_class_names,
    git,
    read_regular,
    resolve_diff_base,
    select_files,
    source_languages,
    split_nul,
    untracked_files,
    validate_inventory,
)
from .files import (
    hygiene_result as hygiene_result,
)
from .files import (
    requested_scope as requested_scope,
)
from .files import (
    resolve_scope as resolve_scope,
)
from .gate_result import (
    CHECKS_FIELD,
    KIND_FIELD,
    PREFLIGHT_SCOPE,
    REASON_FIELD,
    FAIL,
    NOT_APPLICABLE,
    budget_detail,
    check_result,
    load_check_baseline,
    measurement_payload,
    tail_diagnostics,
)
from .gate_result import (
    CheckResult as CheckResult,
)
from .graph_evidence import Extraction
from .json_input import array, mapping, optional_field
from .policy import (
    HYGIENE,
    LAYER_ORDER,
    MODULE_CONTRACTS_ID,
    RATCHET_BUDGET_SECONDS,
    AdapterName,
    CheckDef,
    Config,
    ConfigError,
    UsageError,
    policy_order,
    required_text,
)
from .policy import (
    GateError as GateError,
)
from .ratchet import (
    RUN_DATE,
    UNSELECTED_SUBJECTS,
    BaselineEntry,
    BaselineScope,
    RatchetResult,
    baseline_scope,
    has_missing_file,
    pruned_entries,
    recorded_entries,
    resolve_stale,
    stale_findings,
)
from .ratchet import (
    write_baseline as write_baseline,
)
from .runner import (
    BUDGET_EXCEEDED,
    COMPLETED,
    EXECUTION_ERROR,
    CheckDeadline,
    RunTimeoutError,
    check_deadline,
    execution_outcome,
    mark_step,
    publication_directory,
    remaining_budget,
    temporary_directory,
)
from .trust import (
    RevisionPolicyError,
    RevisionPolicyView,
    Trust,
    first_parent,
    layer_diff_base,
    read_revision_config,
    revision_has_policy,
    revision_staging_area,
    revision_tree,
)

RUN_ALLOWANCE_SECONDS = 300
_FILES_MEASURED = "files"
_RUN_ERROR_FIELD: Final = "error"


class _RunCleanupError(UsageError):
    """The run directory could not be removed after the checks ran."""


def require_distinct(command: str, identifiers: list[str]) -> None:
    """Reject duplicate CLI selections before executing any checks."""
    seen: set[str] = set()
    for identifier in identifiers:
        if identifier in seen:
            raise UsageError(f"qg.py {command}: duplicate check id {identifier!r}")
        seen.add(identifier)


def needed_order(config: Config, selected: list[CheckDef]) -> list[str]:
    """Insert each selected check's prerequisites ahead of the check that consumes their evidence."""
    needed = {check.id for check in selected}
    for check in reversed(list(config.checks.values())):
        if check.id in needed:
            needed.update(required_text(config, check))
    return policy_order(config, needed)


def _check_descriptor(check: CheckDef) -> AdapterDescriptor:
    descriptor = adapter_for(check.adapter)
    if descriptor is None or descriptor.run is None:
        raise GateError(f"unsupported adapter {check.adapter!r}")
    return descriptor


def _empty_class_result(context: AdapterContext, budget: int) -> CheckResult | None:
    check = context.check
    empty = empty_class_selection(context)
    if empty is None:
        return None
    names, detail = empty
    reason = f"0 files (no files selected, classes: {format_class_names(names)})"
    if detail:
        reason = f"{reason}. {detail}"
        if check.adapter in gate_result.CRAP_ADAPTERS:
            reason = f"{reason}; zero inputs is not a pass"
    outcome = gate_result.FAIL if detail else NOT_APPLICABLE
    print(f"{context.prefix}: {outcome}: {reason}", file=sys.stderr)
    return check_result(
        check, None, outcome, budget_seconds=budget, reason=reason, measurement={_FILES_MEASURED: 0},
    )


@dataclass(frozen=True, kw_only=True)
class _CheckWorkspace:
    root: Path
    config: Config
    files: list[str]
    classes: dict[str, str]
    inventory: list[str] | None = None


@dataclass(frozen=True, kw_only=True)
class _CheckDestination:
    prefix: str
    evidence_dir: Path


@dataclass(frozen=True, kw_only=True)
class _CheckExecution:
    prior: dict[str, CheckResult] | None = None
    base_override: DiffBaseOverride | None = None
    graph_cache: GraphCache | None = None


_DEFAULT_CHECK_EXECUTION = _CheckExecution()


@dataclass(frozen=True, kw_only=True)
class _BuiltinCompletion:
    ok: bool
    duration_seconds: float
    execution: str


@dataclass(frozen=True, kw_only=True)
class _ContractInventory:
    classes: InventoryClasses
    inventory_files: list[str]
    graph_cache: GraphCache | None


@dataclass(frozen=True, kw_only=True)
class CheckInventory:
    """Keep the repository, policy and classified files together with the inventory verdict."""
    root: Path
    config: Config
    files: list[str]
    classes: dict[str, str]
    inventory_code: int


@dataclass(frozen=True, kw_only=True)
class _DispatchDependencies:
    diff: DiffBaseOverride
    graph_cache: GraphCache


@dataclass(frozen=True, kw_only=True)
class _InventoryCodes:
    classes: dict[str, str]
    inventory_code: int


@dataclass(frozen=True, kw_only=True)
class _DispatchResults:
    results: list[CheckResult]
    ledger: _LedgerRun | None


@dataclass(frozen=True, kw_only=True)
class _PolicySelection:
    selected_checks: list[CheckDef]
    base_override: DiffBaseOverride | None
    module_contracts: bool


@dataclass(frozen=True, kw_only=True)
class _PolicyRecords:
    results: list[CheckResult] | None = None
    ledger: _LedgerRun | None = None
    export: coverage_export.CoverageExport | None = None


_DEFAULT_POLICY_RECORDS = _PolicyRecords()


@dataclass(frozen=True, kw_only=True)
class CheckSelectionPlan:
    """Choose the check IDs, comparison base and whether to extract module contracts."""
    selected_ids: list[str] | None = None
    base_override: DiffBaseOverride | None = None
    module_contracts: bool = False


_DEFAULT_CHECK_SELECTION_PLAN = CheckSelectionPlan()


@dataclass(frozen=True, kw_only=True)
class _PruneSelection:
    requested: list[str]
    targets: list[str]
    stale_only: list[str]
    waiting: list[gate_result.DeferredPrune]
    active: str | None


@dataclass(frozen=True, kw_only=True)
class _PruneLayer:
    active: str | None
    previous_layers: dict[str, str]


@dataclass(frozen=True, kw_only=True)
class _ResultEvidence:
    decision: str
    results: list[CheckResult]
    obligations: list[gate_result.Obligation]


@dataclass(frozen=True, kw_only=True)
class _ResultSelection:
    prune: gate_result.PruneReport
    selected: list[str] | None = None


@dataclass(frozen=True, kw_only=True)
class _FinalizeSelection:
    prune_ids: list[str]
    selected: list[str] | None
    scope: CheckScope
    baselines: gate_result.Baselines | None
    layer_order: gate_result.LayerOrderReport
    export: coverage_export.CoverageExport | None = None


@dataclass(frozen=True, kw_only=True)
class _JudgementBaseline:
    stored: gate_result.Baselines
    bounds: gate_result.BoundChanges


@dataclass(frozen=True, kw_only=True)
class _RunSelection:
    requested: list[str]
    only_ids: list[str] | None
    scope: CheckScope
    json_output: bool


@dataclass(frozen=True, kw_only=True)
class _RunRecords:
    results: list[CheckResult]
    ledger: _LedgerRun | None
    export: coverage_export.CoverageExport | None = None


@dataclass(frozen=True, kw_only=True)
class _CheckTerminal:
    end: gate_result.ConsumerIdentity
    status: int | None
    termination: str | None = None


@dataclass(frozen=True, kw_only=True)
class _InterruptedRun:
    results: list[CheckResult]
    document: gate_result.RunDocument
    error: BaseException


@dataclass(frozen=True, kw_only=True)
class _PruneCompletion:
    code: int
    json_output: bool
    ledger: _LedgerRun | None
    writes: list[bool]
    trust: Trust | None


@dataclass(frozen=True, kw_only=True)
class _PrunePublication:
    writes: list[bool]
    trust: Trust | None
    entries: gate_result.Baselines


@dataclass(frozen=True, kw_only=True)
class _RecordedCompletion:
    code: int
    ledger: _LedgerRun | None
    writes: list[bool]


@dataclass(frozen=True, kw_only=True)
class _LedgerCompletion:
    end: gate_result.ConsumerIdentity | None
    code: int
    writes: list[bool]


@dataclass(frozen=True, kw_only=True)
class CheckOptions:
    """Represent parsed command controls for output, selection, mutation and the ledger."""
    json_output: bool = False
    prune_ids: list[str] | None = None
    only_ids: list[str] | None = None
    scope: CheckScope | None = None
    ledger_path: str | None = None
    coverage_export: str | None = None
    test_impact: str | None = None
    preflight_report: str | None = None
    preflight_nodes: list[str] = field(default_factory=list)
    fail_fast: bool = False
    record: tuple[str, str] | None = None


_DEFAULT_CHECK_OPTIONS = CheckOptions()


_PREFLIGHT_FAIL_FAST: ContextVar[bool] = ContextVar("qg_preflight_fail_fast", default=False)
_PREFLIGHT_ORDER: ContextVar[tuple[str, ...]] = ContextVar("qg_preflight_order", default=())


_FULL_SCOPES = frozenset({"full", "prune", gate_result.MAP_RECORD_SCOPE})
_WHOLE_TREE: ContextVar[bool] = ContextVar("qg_whole_tree", default=False)


_PRUNE_TARGETS: ContextVar[frozenset[str]] = ContextVar("qg_prune_targets", default=frozenset())


def _resolve_stale_baseline(context: AdapterContext, result: CheckResult, scope: BaselineScope) -> bool:
    if context.check.id not in _PRUNE_TARGETS.get():
        return False
    if result.outcome == NOT_APPLICABLE:
        result.ratchet = RatchetResult(
            [], [], result.unmeasured_baseline_entries, scope.entries, {}, "pass",
            satisfied=True, exceptions=False,
        )
    if result.ratchet is None:
        return False
    resolve_stale(result.ratchet, scope.stale, context.prefix)
    result.resolved_baseline_entries = result.ratchet.resolved
    return True


def _apply_stale_baseline(context: AdapterContext, result: CheckResult, scope: BaselineScope) -> None:
    if not scope.stale or _resolve_stale_baseline(context, result, scope):
        return
    findings = stale_findings(context.check, context.prefix, scope.stale)
    if result.ratchet is not None:
        result.ratchet.findings.extend(findings)
        result.ratchet.satisfied = False
        result.ratchet.outcome = FAIL
        result.findings = result.ratchet.findings
    else:
        result.findings = [*result.findings, *findings]
    if result.outcome in (gate_result.PASS, NOT_APPLICABLE):
        result.outcome = FAIL
    result.satisfied = False


def _measure_adapter(context: AdapterContext, descriptor: AdapterDescriptor) -> CheckResult:
    assert descriptor.run is not None
    result = _empty_class_result(context, descriptor.budget_seconds(context.check.spec))
    return descriptor.run(context) if result is None else result


def _measure_baseline(context: AdapterContext, descriptor: AdapterDescriptor) -> CheckResult:
    check = context.check
    try:
        entries = load_check_baseline(check)
    except GateError:
        return _measure_adapter(context, descriptor)
    selected = context.files
    if check.adapter != AdapterName.MODULE_TREE:
        selected, _ = select_files(context.config, check, context.files, context.classes)
    scope = baseline_scope(context.root, check.adapter, entries, set(selected))
    effective = replace(check, effective_baseline=tuple(scope.entries))
    token = UNSELECTED_SUBJECTS.set(scope.unselected)
    try:
        result = _measure_adapter(replace(context, check=effective), descriptor)
    finally:
        UNSELECTED_SUBJECTS.reset(token)
    if result.outcome == NOT_APPLICABLE:
        result.unmeasured_baseline_entries = [entry.subject for entry in scope.entries]
    _apply_stale_baseline(context, result, scope)
    return result


def _adapter_runner(
    check: CheckDef,
    *,
    workspace: _CheckWorkspace,
    execution: _CheckExecution,
    destination: _CheckDestination,
) -> CheckResult:
    descriptor = _check_descriptor(check)
    effective = check if check.descriptor is descriptor else replace(check, descriptor=descriptor)
    context = AdapterContext(
        workspace.root,
        workspace.config,
        effective,
        workspace.files,
        workspace.classes,
        destination.prefix,
        execution.prior or {},
        destination.evidence_dir,
        execution.base_override,
        inventory_files=workspace.files if workspace.inventory is None else workspace.inventory,
        file_subset=workspace.inventory is not None,
        whole_tree=_WHOLE_TREE.get(),
        language_drivers=language_drivers(),
        graph_cache=execution.graph_cache,
    )
    measure = _measure_adapter if check.baseline is None else _measure_baseline
    result = measure(context, descriptor)
    result.enforcement = check.enforcement
    result.declared_location_coverage = descriptor.location_coverage
    return result


def _run_check(
    check: CheckDef,
    *,
    workspace: _CheckWorkspace,
    execution: _CheckExecution = _DEFAULT_CHECK_EXECUTION,
    destination: _CheckDestination,
) -> CheckResult:
    _check_descriptor(check)
    start = time.monotonic()
    with check_deadline(check.id, start, _check_budget(check)):
        result = _adapter_runner(
            check,
            workspace=workspace,
            execution=execution,
            destination=destination,
        )
    result.duration_seconds = time.monotonic() - start
    return result


def _check_budget(check: CheckDef) -> int:
    return _check_descriptor(check).budget_seconds(check.spec)


def _skipped(check: CheckDef) -> CheckResult:
    budget = _check_budget(check)
    return check_result(
        check, None, "unsupported", execution=gate_result.ERROR, budget_seconds=budget,
        reason="skipped because inventory failed",
    )


def _builtin_result(
    identifier: str,
    *,
    messages: list[str],
    argv: list[str] | None,
    completion: _BuiltinCompletion,
) -> CheckResult:
    ok = completion.ok
    diagnostics = tail_diagnostics(
        messages, argv=argv, exit_code=0 if ok else 1
    )
    return CheckResult(
        id=identifier,
        kind=identifier,
        tier=None,
        enforcement="enforced",
        adapter=identifier,
        evidence=(),
        metric_version=f"{identifier}/1",
        outcome="pass" if ok else "fail",
        execution=completion.execution,
        duration_seconds=completion.duration_seconds,
        budget_seconds=None,
        satisfied=ok,
        reason=None if ok else diagnostics.output_tail,
        diagnostics=diagnostics,
    )


def _run_inventory(
    root: Path, config: Config
) -> tuple[int, list[str], dict[str, str], list[str], str, float, list[str] | None]:
    start = time.monotonic()
    try:
        files, classes, violations = validate_inventory(root, config)
    except GateError as error:
        message = f"inventory: {error}"
        print(message, file=sys.stderr)
        argv = error.argv if isinstance(error, GitInspectionError) else None
        return 1, [], {}, [message], "error", time.monotonic() - start, argv
    if violations:
        messages = [f"inventory: {violation}" for violation in violations]
        for message in messages:
            print(message, file=sys.stderr)
        return 1, files, classes, messages, "completed", time.monotonic() - start, None
    print(f"inventory: {len(files)} files match {len(config.rules)} rules")
    return 0, files, classes, [], "completed", time.monotonic() - start, None


def _prune_option_error(
    config: Config, requested: list[str], message: str
) -> tuple[int, gate_result.RunDocument]:
    print(message, file=sys.stderr)
    return 2, gate_result.error_document(
        config.path,
        message,
        loaded_digest=config.policy_sha256,
        prune=gate_result.PruneReport(requested=requested, performed=False, reason=message),
    )


def _run_limit(selected_checks: Iterable[CheckDef], *, contract_extraction: bool = False) -> float:
    """In-process analysis takes time even over bounded inputs, so the run
    allowance lets a subprocess exhaust its own budget and end the check.
    The run timer starts before any subprocess, so a limit of exactly the
    check budgets would always fire first for a hanging last check.
    """
    return (
        sum(_check_budget(check) for check in selected_checks)
        + RATCHET_BUDGET_SECONDS * contract_extraction
        + RUN_ALLOWANCE_SECONDS
    )


_SignalHandler = Callable[[int, FrameType | None], object] | int | None


def _arm_run_limit(limit: float) -> _SignalHandler:
    def handler(_signum: int, _frame: FrameType | None) -> None:
        raise RunTimeoutError(limit, RUN_ALLOWANCE_SECONDS)

    previous = signal.signal(signal.SIGALRM, handler)
    signal.setitimer(signal.ITIMER_REAL, limit)
    return previous


def _disarm_run_limit(previous: _SignalHandler) -> None:
    signal.setitimer(signal.ITIMER_REAL, 0.0)
    signal.signal(signal.SIGALRM, previous)


def _run_cleanup_message(directory: tempfile.TemporaryDirectory[str], error: OSError) -> str:
    return f"check: cannot remove the run directory {directory.name}: {error}"


def _remove_run_directory(directory: tempfile.TemporaryDirectory[str], *, report: bool = False) -> None:
    try:
        directory.cleanup()
    except OSError as error:
        message = _run_cleanup_message(directory, error)
        if report:
            print(message, file=sys.stderr)
        else:
            raise _RunCleanupError(message) from error


class _ExtractionFinding(TypedDict):
    rule: str
    message: str
    file: NotRequired[str]
    line: NotRequired[int]
    kind: NotRequired[str]
    stage: NotRequired[str]
    reason: NotRequired[str]
    operand: NotRequired[str | None]


class _SharedEntryPointFinding(TypedDict):
    rule: str
    file: str
    module: str
    protected_path: str
    message: str


type _ContractFinding = (
    OwnershipFinding
    | ContractFinding
    | _ExtractionFinding
    | _SharedEntryPointFinding
)
type _ContractGraph = Extraction | DependencyEvidence


def _is_interface_finding(finding: _ContractFinding) -> TypeGuard[InterfaceFinding]:
    return finding["rule"] == "module-interface"


def _contract_message(finding: _ContractFinding) -> str:
    if _is_interface_finding(finding):
        edge = finding["edge"]
        failed = ", ".join(finding["failed_conditions"])
        permitted = json.dumps(finding["permitted_entry_points"], ensure_ascii=False)
        return (
            f"module-interface: {edge['source']}:{edge['line']} -> {edge['target']} ({edge['kind']}), "
            f"{finding['source_module']} -> {finding['target_module']}: {failed}; "
            f"permitted entry points: {permitted}"
        )
    row = dict(finding)
    location = f"{row['file']}:{row['line']}: " if gate_result.LINE_FIELD in row else ""
    return f"{row['rule']}: {location}{row['message']}"


def _require_contract_budget() -> None:
    if remaining_budget(RATCHET_BUDGET_SECONDS) <= 0:
        raise TimeoutError("module contract budget exceeded")


def _contract_extraction_error(
    error: Exception, deadline: CheckDeadline, partial: DependencyEvidence, findings: list[_ContractFinding],
) -> tuple[_ContractGraph | None, str]:
    message = str(error)
    execution = EXECUTION_ERROR
    if remaining_budget(deadline.seconds) <= 0:
        message = budget_detail(f"{deadline.step}: {message}", deadline.started, deadline.seconds)
        execution = BUDGET_EXCEEDED
    findings.append(_ExtractionFinding(rule="module-extraction", stage=deadline.step, message=message))
    return (partial if partial.reader_refusals else None), execution


@dataclass(frozen=True, kw_only=True)
class _ContractDestination:
    evidence_dir: Path
    findings: list[_ContractFinding]


@dataclass(frozen=True, kw_only=True)
class _CheckAuthorization:
    test_impact: str | None = None
    trust: Trust | None
    notices: list[str]


def _extract_module_contracts(
    root: Path,
    config: Config,
    owners: dict[str, str],
    *,
    inventory: _ContractInventory,
    destination: _ContractDestination,
) -> tuple[_ContractGraph | None, str]:
    findings = destination.findings
    start = time.monotonic()
    budget = RATCHET_BUDGET_SECONDS
    partial = DependencyEvidence(python_import_roots=config.python_import_roots)
    with check_deadline("module-contracts", start, budget) as deadline:
        try:
            mark_step("module graph inputs")
            _require_contract_budget()
            graph = extract_contract_graph(
                root,
                config,
                owners,
                inventory=ContractInventory(
                    classes=inventory.classes,
                    inventory_files=inventory.inventory_files,
                    graph_cache=inventory.graph_cache,
                    language_drivers=language_drivers(),
                ),
                evidence=ContractEvidence(evidence_dir=destination.evidence_dir, partial=partial),
            )
            _require_contract_budget()
            mark_step("module interface evaluation")
            findings.extend(
                module_contract_findings(config, owners, graph, inventory.classes.tracked_code_paths)
            )
            _require_contract_budget()
        except RunTimeoutError:
            raise
        except (GateError, ValueError, TimeoutError, RecursionError) as error:
            return _contract_extraction_error(error, deadline, partial, findings)
        finally:
            findings[:0] = [
                _ExtractionFinding(rule="module-extraction", **row) for row in partial.reader_refusals
            ]
    return graph, COMPLETED


def _tree_entry_modes(root: Path, commit: str, paths: Iterable[str]) -> dict[str, str]:
    raw = git(
        root, ["--literal-pathspecs", "ls-tree", "-t", "-z", "--full-tree", commit, "--", *paths],
        "base tree inspection",
    )
    entries = {}
    for record in split_nul(raw):
        metadata, _, path = record.partition("\t")
        entries[path] = metadata.split()[0]
    return entries


def _validate_protected_tree(root: Path, config: Config, base: DiffBase) -> None:
    declarations = {
        path: f"modules.{name}.protected_paths[{index}]"
        for name, module in config.modules.items()
        for index, path in enumerate(module.protected_paths)
    }
    if not declarations:
        return
    modes = _tree_entry_modes(root, base.commit, declarations)
    entry_kinds = {None: "no entry for", "040000": "directory", "120000": "symlink", "160000": "gitlink"}
    for path, item in declarations.items():
        mode = modes.get(path)
        if mode not in ("100644", "100755"):
            kind = entry_kinds[mode]
            raise ConfigError(
                f"{config.path}: {item}: expected a regular file in diff base {base.commit}, "
                f"got {kind} {path!r}"
            )


def _shared_changed_paths(
    root: Path, config: Config, diff: DiffBaseOverride,
) -> tuple[set[str] | frozenset[str], str | None]:
    if config.shared_base is None:
        return frozenset(), None
    try:
        base = diff.for_scope(root, config.shared_base)
        _validate_protected_tree(root, config, base)
        paths = changed_paths(root, base.commit, "changed-file selection")
        paths.update(untracked_files(root))
        return paths, base.commit
    except UsageError:
        raise
    except GateError as error:
        raise UsageError(f"module-contracts: {error}") from error


def _shared_entry_point_findings(
    config: Config, owners: dict[str, str], changed: set[str] | frozenset[str],
) -> list[_SharedEntryPointFinding]:
    protected = {path for module in config.modules.values() for path in module.protected_paths}
    edited_protected = sorted(protected.intersection(changed))
    features = sorted((changed - protected).intersection(owners))
    return [
        _SharedEntryPointFinding(
            rule="shared-entry-point", file=feature, module=owners[feature], protected_path=path,
            message=f"{feature} changes with protected path {path}. Put the registration or "
                    f"documentation beside {feature} in module {owners[feature]}.",
        )
        for feature in features for path in edited_protected
    ]


def _inventory_blocked_contracts(
    config: Config, files: list[str], classes: dict[str, str], changed: set[str] | frozenset[str],
) -> tuple[str, dict[str, str] | None]:
    skipped = "skipped" if config.shared_base is None else "graph checks skipped"
    message = f"module-contracts: {skipped} because inventory failed"
    owners = None
    if changed and isinstance(classes, InventoryClasses):
        owners, _ = module_ownership(config, files, classes)
    return message, owners


def _record_contract_ownership(
    config: Config, owners: dict[str, str] | None, changed: set[str] | frozenset[str],
    graph: _ContractGraph | None, findings: list[_ContractFinding],
) -> gate_result.Measurement | None:
    report = graph.report() if graph is not None else None
    if owners is None:
        return measurement_payload(report)
    findings.extend(_shared_entry_point_findings(config, owners, changed))
    return measurement_payload(dict(report or {}, owners=owners))


def _run_module_contracts(
    evidence_dir: Path,
    diff: DiffBaseOverride,
    graph_cache: GraphCache | None = None,
    *,
    workspace: CheckInventory,
) -> CheckResult:
    config = workspace.config
    files = workspace.files
    classes = workspace.classes
    print("check: module-contracts", flush=True)
    start = time.monotonic()
    findings: list[_ContractFinding] = []
    execution = COMPLETED
    graph = None
    budget = None
    messages = []
    changed, resolved_base = _shared_changed_paths(workspace.root, config, diff)
    if workspace.inventory_code != 0:
        execution = EXECUTION_ERROR
        message, owners = _inventory_blocked_contracts(config, files, classes, changed)
        messages.append(message)
    else:
        assert isinstance(classes, InventoryClasses)
        owners, ownership_findings = module_ownership(config, files, classes)
        findings.extend(ownership_findings)
        if not findings and len(config.modules) >= 2:
            budget = RATCHET_BUDGET_SECONDS
            graph, execution = _extract_module_contracts(
                workspace.root,
                config,
                owners,
                inventory=_ContractInventory(classes=classes, inventory_files=files, graph_cache=graph_cache),
                destination=_ContractDestination(evidence_dir=evidence_dir, findings=findings),
            )
    measurement = _record_contract_ownership(config, owners, changed, graph, findings)
    finding_rows: list[gate_result.FindingDocument] = []
    for finding in findings:
        messages.append(f"module-contracts: {_contract_message(finding)}")
        finding_rows.append(dict(finding))
    for message in messages:
        print(message, file=sys.stderr)
    result = _builtin_result(
        "module-contracts",
        messages=messages,
        argv=None,
        completion=_BuiltinCompletion(
            ok=not messages, duration_seconds=time.monotonic() - start, execution=execution
        ),
    )
    result.findings = finding_rows
    result.budget_seconds = budget
    result.resolved_base = resolved_base
    result.measurement = measurement
    return result


@dataclass
class _LedgerRun:
    destination: Path
    supplied: str
    run_id: str | None = None
    selected: list[str] | None = None
    scope: CheckScope = field(default_factory=requested_scope)
    start: gate_result.ConsumerIdentity = field(default_factory=gate_result.unknown_identity)
    interrupted: gate_result.InterruptedCheck | None = None

    @contextlib.contextmanager
    def dispatch(self, identifier: str, check: CheckDef | None) -> Iterator[None]:
        started = time.monotonic()
        try:
            yield
        except BaseException as error:
            self.interrupted = gate_result.InterruptedCheck(
                id=identifier, adapter=check.adapter if check else identifier,
                metric_version=check.metric_version if check else f"{identifier}/1",
                execution="interrupted", outcome=None, satisfied=None,
                duration_seconds=round(time.monotonic() - started, 6),
                termination=type(error).__name__,
            )
            raise


def _begin_ledger(
    ledger: _LedgerRun, root: Path, selected: list[str] | None, scope: CheckScope,
) -> None:
    ledger.selected = selected
    ledger.scope = scope
    ledger.run_id = str(uuid.uuid4())
    ledger.start = gate_result.consumer_identity(root, strict=True)


def _dispatch_attempt(
    ledger: _LedgerRun | None, identifier: str, check: CheckDef | None = None,
) -> contextlib.AbstractContextManager[None]:
    return ledger.dispatch(identifier, check) if ledger is not None else contextlib.nullcontext()


@dataclass(frozen=True)
class _FileMeasurement:
    files: list[str]
    anchor: impact_anchor.ImpactAnchor
    previous: Mapping[str, object]


def _verified_check_anchor(
    identifier: str, root: Path,
) -> tuple[impact_anchor.ImpactAnchor, Mapping[str, object]] | None:
    state = impact_anchor.CURRENT_IMPACT.get()
    anchor = state.anchor if state is not None else None
    if anchor is None or anchor.authority.root != root or _WHOLE_TREE.get() or not anchor.still_current():
        return None
    previous = anchor.full_check(identifier)
    return (anchor, previous) if previous is not None else None


def _file_language_scope(
    check: CheckDef, workspace: CheckInventory, anchor: impact_anchor.ImpactAnchor,
    supported: frozenset[str],
) -> bool:
    if any(status != "M" for status in anchor.changes.values()):
        return False
    selected, _ = select_files(workspace.config, check, workspace.files, workspace.classes)
    try:
        sources = source_languages(workspace.root, selected, workspace.config, workspace.classes)
    except GateError:
        return False
    return set(sources.values()).issubset(supported)


def _changed_file_inputs(check: CheckDef, workspace: CheckInventory) -> _FileMeasurement | None:
    """Bound file-local work to an authenticated full ancestor and the shared Git diff."""
    descriptor = _check_descriptor(check)
    if descriptor.dependency != "file":
        return None
    if descriptor.file_scope_refusal is not None and descriptor.file_scope_refusal(check.spec):
        return None
    evidence = _verified_check_anchor(check.id, workspace.root)
    if evidence is None:
        return None
    anchor, previous = evidence
    if descriptor.file_scope_languages and not _file_language_scope(
        check, workspace, anchor, descriptor.file_scope_languages,
    ):
        return None
    paths = [path for path in workspace.files if path in anchor.changes]
    selected = paths if descriptor.inventory_wide else select_files(
        workspace.config, check, paths, workspace.classes,
    )[0]
    return _FileMeasurement(paths, anchor, previous) if selected else None


def _restore_unmeasured_exceptions(result: CheckResult, previous: Mapping[str, object]) -> None:
    if result.ratchet is None or not result.unmeasured_baseline_entries:
        return
    unmeasured = set(result.unmeasured_baseline_entries)
    result.ratchet.exceptions |= any(
        isinstance(finding, dict)
        and finding.get("covered_by_baseline") is True
        and finding.get("subject") in unmeasured
        for finding in array(previous.get("findings"), "impact findings")
    )


def _report_file_scope(result: CheckResult, scope: _FileMeasurement) -> None:
    if not scope.anchor.still_current():
        raise GateError(f"{result.id}: candidate identity changed during file measurement")
    _restore_unmeasured_exceptions(result, scope.previous)
    result.report_fields["measurement_scope"] = _measurement_scope(
        result, "file", "changed", scope.anchor.revision, None,
    )


@dataclass(frozen=True)
class _CommandMeasurement:
    anchor: impact_anchor.ImpactAnchor
    affected: bool


def _command_scope(check: CheckDef, config: Config) -> _CommandMeasurement | None:
    if _check_descriptor(check).dependency != "declared-inputs":
        return None
    spec = check.spec
    if not isinstance(spec, DeclaredInputsSpec) or not spec.inputs:
        return None
    if check.baseline is not None or "tests" in check.evidence:
        return None
    if "{files}" in spec.run or any(
        check.id in other.required for other in config.checks.values()
    ):
        return None
    evidence = _verified_check_anchor(check.id, config.root)
    if evidence is None:
        return None
    anchor, previous = evidence
    if previous.get("outcome") != "pass":
        return None
    affected = any(fnmatchcase(path, pattern) for path in anchor.changes for pattern in spec.inputs)
    return _CommandMeasurement(anchor, affected)


def _skipped_command(check: CheckDef, scope: _CommandMeasurement) -> CheckResult:
    reason = "declared inputs unchanged since the authenticated full check"
    result = check_result(check, None, gate_result.PASS, reason=reason)
    result.report_fields["measurement_scope"] = _measurement_scope(
        result, "declared-inputs", "skipped", scope.anchor.revision, reason,
    )
    return result
def _run_selected_check(
    check: CheckDef,
    directory: Path,
    prior: dict[str, CheckResult],
    *,
    workspace: CheckInventory,
    dependencies: _DispatchDependencies,
) -> CheckResult:
    if workspace.inventory_code != 0:
        result = _skipped(check)
        print(f"check: {check.id}: {result.reason}", file=sys.stderr)
        if check.adapter == "module_tree":
            result.report_fields["selection"] = CheckSelection({}, {}, "inventory failed").report()
        return result
    command_scope = _command_scope(check, workspace.config)
    if command_scope is not None and not command_scope.affected:
        return _skipped_command(check, command_scope)
    evidence_dir = directory / check.id
    evidence_dir.mkdir()
    prefix = f"check: {check.id}"
    print(f"{prefix} ({check.adapter})", flush=True)
    changed = _changed_file_inputs(check, workspace)
    files = workspace.files if changed is None else changed.files
    result = _run_check(
        check,
        workspace=_CheckWorkspace(
            root=workspace.root, config=workspace.config, files=files, classes=workspace.classes,
            inventory=None if changed is None else workspace.files,
        ),
        execution=_CheckExecution(
            prior=prior, base_override=dependencies.diff, graph_cache=dependencies.graph_cache
        ),
        destination=_CheckDestination(prefix=prefix, evidence_dir=evidence_dir),
    )
    if changed is not None:
        _report_file_scope(result, changed)
    if command_scope is not None:
        if not command_scope.anchor.still_current():
            raise GateError(f"{result.id}: candidate identity changed during command measurement")
        result.report_fields["measurement_scope"] = _measurement_scope(
            result, "declared-inputs", "changed", command_scope.anchor.revision,
            "a declared input changed",
        )
    return result


def _read_only_graph_check(adapter: str) -> bool:
    return adapter in {AdapterName.MODULE_GRAPH, AdapterName.MODULE_TREE}


def _snapshot_graph_languages(root: Path, config: Config, classes: dict[str, str], cache: GraphCache) -> None:
    """Resolve deferred inventory languages before a check can change the checkout."""
    if not isinstance(classes, InventoryClasses):
        return
    for path in sorted(classes.deferred_links):
        try:
            source_languages(root, [path], config, classes)
        except GateError as error:
            cache.classification_errors[path] = error


def _policy_graph_cache(
    root: Path,
    config: Config,
    checks: list[CheckDef],
    *,
    module_contracts: bool,
    inventory: _InventoryCodes,
) -> GraphCache:
    cache = GraphCache()
    if inventory.inventory_code != 0:
        return cache
    if module_contracts or any(_read_only_graph_check(check.adapter) for check in checks):
        _snapshot_graph_languages(root, config, inventory.classes, cache)
    return cache


def _dispatch_configured_checks(
    checks: list[CheckDef],
    directory: Path,
    *,
    workspace: CheckInventory,
    dependencies: _DispatchDependencies,
    recording: _DispatchResults,
) -> None:
    prior: dict[str, CheckResult] = {}
    for check in checks:
        with _dispatch_attempt(recording.ledger, check.id, check):
            outcome = _run_selected_check(
                check,
                directory,
                prior,
                workspace=workspace,
                dependencies=dependencies,
            )
            recording.results.append(outcome)
        if not _read_only_graph_check(check.adapter):
            dependencies.graph_cache.clear()
        prior[check.id] = outcome
        if _PREFLIGHT_FAIL_FAST.get() and _preflight_failed(outcome):
            break


def _policy_results(
    directory: Path,
    *,
    workspace: CheckInventory,
    selection: _PolicySelection,
    recording: _PolicyRecords = _DEFAULT_POLICY_RECORDS,
) -> list[CheckResult]:
    base_override = selection.base_override
    results = recording.results
    if results is None:
        results = []
    if base_override is None:
        base_override = resolve_diff_base(workspace.root)
    graph_cache = _policy_graph_cache(
        workspace.root,
        workspace.config,
        selection.selected_checks,
        module_contracts=selection.module_contracts,
        inventory=_InventoryCodes(classes=workspace.classes, inventory_code=workspace.inventory_code),
    )
    if selection.module_contracts:
        with _dispatch_attempt(recording.ledger, "module-contracts"):
            evidence_dir = directory / "module-contracts"
            evidence_dir.mkdir()
            result = _run_module_contracts(evidence_dir, base_override, graph_cache, workspace=workspace)
            results.append(result)
    if _PREFLIGHT_FAIL_FAST.get() and any(_preflight_failed(result) for result in results):
        return results
    _dispatch_configured_checks(
        selection.selected_checks,
        directory,
        workspace=workspace,
        dependencies=_DispatchDependencies(diff=base_override, graph_cache=graph_cache),
        recording=_DispatchResults(results=results, ledger=recording.ledger),
    )
    return results


def run_policy_checks(
    *,
    workspace: CheckInventory,
    selection: CheckSelectionPlan = _DEFAULT_CHECK_SELECTION_PLAN,
    recording: _PolicyRecords = _DEFAULT_POLICY_RECORDS,
) -> list[CheckResult]:
    """Execute selected adapters in policy order inside a temporary evidence directory."""
    config = workspace.config
    results = recording.results
    selected = list(config.checks) if selection.selected_ids is None else selection.selected_ids
    if priority := _PREFLIGHT_ORDER.get():
        selected = _ordered_preflight_checks(config, selected, priority)
    selected_checks = [config.checks[identifier] for identifier in selected]
    run_directory = temporary_directory(prefix="qg-run-")
    contract_extraction = (
        selection.module_contracts and workspace.inventory_code == 0 and len(config.modules) >= 2
    )
    previous = _arm_run_limit(_run_limit(selected_checks, contract_extraction=contract_extraction))
    try:
        try:
            results = _policy_results(
                Path(run_directory.name),
                workspace=workspace,
                selection=_PolicySelection(
                    selected_checks=selected_checks,
                    base_override=selection.base_override,
                    module_contracts=selection.module_contracts,
                ),
                recording=_PolicyRecords(results=results, ledger=recording.ledger),
            )
            if recording.export is not None:
                recording.export.capture(results)
        except BaseException:
            _remove_run_directory(run_directory, report=True)
            raise
        else:
            _remove_run_directory(run_directory)
    finally:
        _disarm_run_limit(previous)
    return results


def _report_pruned(
    check: CheckDef,
    destination: Path,
    entries: list[BaselineEntry],
    publication: _PrunePublication,
    *,
    changed: bool,
) -> None:
    publication.writes.append(changed)
    publication.entries[check.id] = entries
    if not changed:
        print(f"check: {check.id}: baseline unchanged at {destination}")
    elif entries:
        print(f"check: {check.id}: baseline updated at {destination}")
    else:
        print(f"check: {check.id}: baseline is now empty at {destination}")


def _prune_refusal(prune_id: str, requested: list[str]) -> gate_result.PruneReport:
    reason = "the check did not pass; nothing written"
    print(
        f"check: {prune_id}: prune refused because the check did not "
        "pass; nothing written",
        file=sys.stderr,
    )
    return gate_result.PruneReport(requested=requested, performed=False, reason=reason)


def _prune_check_result(
    results: list[CheckResult], prune_id: str
) -> CheckResult:
    return next(item for item in results if item.id == prune_id)


def _prune_allowed(results: list[CheckResult], target: CheckResult) -> bool:
    return (
        not any(result.configuration_error for result in results)
        and target.is_satisfied()
        and target.ratchet is not None
    )


def _prune_active_layer(document: gate_result.RunDocument) -> str | None:
    active = {document["active_layer"], document["layer_order"]["active_layer"]}
    return next((name for name in LAYER_ORDER if name in active), None)


def _later_layer(layer: str | None, active: str | None) -> bool:
    if layer is None or active is None:
        return False
    return LAYER_ORDER.index(layer) > LAYER_ORDER.index(active)


def _prune_would_tighten(result: CheckResult) -> bool:
    ratchet = result.ratchet
    return ratchet is not None and ratchet.satisfied and pruned_entries(ratchet) != ratchet.entries


def _has_stale_entries(result: CheckResult) -> bool:
    return result.has_stale_baseline() or (result.ratchet is not None and bool(result.ratchet.stale))


def _stale_prune_targets(results: list[CheckResult], ids: set[str]) -> list[str]:
    return [
        result.id for result in results
        if result.id in ids and _has_stale_entries(result)
    ]


def _prune_layer(config: Config, identifier: str, previous_layers: dict[str, str]) -> str | None:
    current = config.checks[identifier].layer
    previous = previous_layers.get(identifier)
    return previous if _later_layer(previous, current) else current


def _waiting_prunes(
    results: list[CheckResult], assigned: dict[str, str | None], active: str | None,
) -> list[gate_result.DeferredPrune]:
    return [
        gate_result.DeferredPrune(check=identifier, layer=layer)
        for identifier, layer in assigned.items() if layer is not None and _later_layer(layer, active)
        and _prune_would_tighten(_prune_check_result(results, identifier))
    ]


def _write_active_prunes(
    config: Config,
    results: list[CheckResult],
    publication: _PrunePublication,
    *,
    selection: _PruneSelection,
) -> gate_result.PruneReport:
    requested = selection.requested
    if selection.waiting:
        names = ", ".join(f"{item['check']} ({item['layer']})" for item in selection.waiting)
        message = f"{names} wait for active layer {selection.active}"
        print(f"check: prune: {message}")
        if not (selection.targets or selection.stale_only) and "all" not in requested:
            return gate_result.PruneReport(
                requested=requested, performed=False, reason=message, deferred=selection.waiting,
            )
    plan = _prune_plan(config, results, selection.targets)
    plan.extend(_prune_plan(config, results, selection.stale_only, stale_only=True))
    report = _write_prune_set(requested, plan, publication)
    report["deferred"] = selection.waiting
    return report


def _select_prunes(
    config: Config,
    requested: list[str],
    results: list[CheckResult],
    *,
    layer: _PruneLayer,
) -> _PruneSelection | gate_result.PruneReport:
    active = layer.active
    failure = _first_measurement_failure(results)
    if failure is not None:
        return _prune_refusal(failure.id, requested)
    assigned = {identifier: _prune_layer(config, identifier, layer.previous_layers)
                for identifier in _expand_prune_ids(config, requested)}
    targets = [identifier for identifier, assigned_layer in assigned.items() if assigned_layer == active]
    stale_only = _stale_prune_targets(results, set(assigned).difference(targets))
    refusal = _prune_targets_refusal(results, targets + stale_only, requested)
    if refusal is not None:
        return refusal
    waiting = _waiting_prunes(results, assigned, active)
    return _PruneSelection(
        requested=requested, targets=targets, stale_only=stale_only, waiting=waiting, active=active,
    )


def _write_prune_set(
    requested: list[str], plan: list[tuple[CheckDef, Path, list[BaselineEntry]]],
    publication: _PrunePublication,
) -> gate_result.PruneReport:
    for check, destination, entries in plan:
        try:
            if publication.trust is None:
                before = None
                with contextlib.suppress(GateError):
                    before = read_regular(destination.parent, destination.name)
                written = write_baseline(
                    destination, entries, check_id=check.id, metric_version=check.metric_version,
                )
                updated = before != written
            else:
                updated = publication.trust.publish_prune(check.id, entries)
        except GateError as error:
            print(f"check: {check.id}: {error}", file=sys.stderr)
            changed = any(publication.writes)
            reason = str(error)
            return gate_result.PruneReport(
                requested=requested, performed=changed, reason=f"{check.id}: {reason}" if changed else reason,
            )
        _report_pruned(check, destination, entries, publication, changed=updated)
    return gate_result.PruneReport(requested=requested, performed=True, reason=None)


def _prune_targets_refusal(
    results: list[CheckResult], ids: list[str], requested: list[str]
) -> gate_result.PruneReport | None:
    if "all" in requested:
        failure = _first_unsatisfied(results)
        if failure is not None:
            return _prune_refusal(failure.id, requested)
    for identifier in ids:
        result = _prune_check_result(results, identifier)
        match result.report_fields.get("measurement_scope"):
            case {"mode": "changed" | "skipped"}:
                reason = f"{identifier}: prune requires whole-tree measurement"
                print(f"check: {reason}", file=sys.stderr)
                return {"requested": requested, "performed": False, "reason": reason}
        if not _prune_allowed(results, result):
            return _prune_refusal(identifier, requested)
    return None


def _first_measurement_failure(results: list[CheckResult]) -> CheckResult | None:
    for result in results:
        outcome = execution_outcome(result.execution)
        if any((outcome.error, outcome.budget, outcome.signal)):
            return result
    return None


def _first_unsatisfied(results: list[CheckResult]) -> CheckResult | None:
    for result in results:
        if not result.is_satisfied():
            return result
    return None


def _prune_plan(
    config: Config, results: list[CheckResult], ids: list[str], *, stale_only: bool = False,
) -> list[tuple[CheckDef, Path, list[BaselineEntry]]]:
    plan = []
    for identifier in ids:
        check = config.checks[identifier]
        ratchet = _prune_check_result(results, identifier).ratchet
        assert check.baseline is not None and ratchet is not None
        entries = ratchet.entries if stale_only else pruned_entries(ratchet)
        plan.append((check, check.baseline, entries))
    return plan


def _builtin_failures(results: list[CheckResult]) -> list[str]:
    return [
        result.id
        for result in results
        if result.kind in BUILTIN_RESULT_KINDS
        and not result.is_satisfied()
    ]


def _enforced_failures(results: list[CheckResult]) -> list[str]:
    return [
        result.id
        for result in results
        if result.kind == "check"
        and (result.enforces_policy() or result.execution == "not_run")
        and not result.is_satisfied()
    ]


def _failure_entries(
    results: list[CheckResult], obligations: list[gate_result.ObligationReport]
) -> list[tuple[str, list[str] | None]]:
    """Every reported failure, with its root checks or null when it is a root."""
    by_id = {result.id: result for result in results}
    entries = [
        (identifier, by_id[identifier].caused_by)
        for identifier in _builtin_failures(results) + _enforced_failures(results)
    ]
    entries.extend(
        (
            f"obligation {item['class']} tier {item['tier']}",
            optional_field(item["caused_by"], list, "caused_by"),
        )
        for item in obligations
        if item["status"] == "unsatisfied"
    )
    return entries


def _rejection_lines(
    results: list[CheckResult], obligations: list[gate_result.ObligationReport], *,
    layer_failed: bool = False,
) -> list[str]:
    """A consequences line when there is one, then the rejection summary."""
    entries = _failure_entries(results, obligations)
    roots: list[str] = []
    consequences: list[str] = []
    for name, caused_by in entries:
        if caused_by is None:
            roots.append(name)
        else:
            consequences.append(f"{name} because {', '.join(caused_by)}")
    lines = []
    if layer_failed:
        roots.append("layer order")
    if consequences:
        lines.append(f"check: consequences ({'; '.join(consequences)})")
    lines.append(f"check: failed ({', '.join(roots)})")
    return lines


def _assign_causes(config: Config, results: list[CheckResult]) -> None:
    causes = gate_result.check_causes(config, results)
    for result in results:
        result.caused_by = causes[result.id]


def _result_document(
    root: Path,
    config: Config,
    *,
    evidence: _ResultEvidence,
    selection: _ResultSelection,
) -> gate_result.RunDocument:
    identity = gate_result.consumer_identity(root)
    document = gate_result.RunDocument(
        schema=3,
        gate_version=gate_result.gate_version(),
        revision=identity["revision"],
        dirty=identity["dirty"],
        policy_sha256=config.policy_sha256,
        decision=evidence.decision,
        checks=[result.to_json() for result in evidence.results],
        obligations=[item.to_json() for item in evidence.obligations],
        prune=selection.prune,
    )
    if selection.selected is not None:
        document["selected"] = list(selection.selected)
    return document


def _prune_id_problem(config: Config, prune_id: str) -> str | None:
    if prune_id == "all":
        return None
    if prune_id not in config.checks:
        return (
            f"check: unknown check {prune_id!r}; known checks: "
            f"{', '.join(config.checks) or 'none'}"
        )
    if config.checks[prune_id].baseline is None:
        return f"check: {prune_id}: no baseline to prune"
    return None


def _prune_request_problem(config: Config, requested: list[str]) -> str | None:
    for identifier in requested:
        problem = _prune_id_problem(config, identifier)
        if problem is not None:
            return problem
    return None


def _expand_prune_ids(config: Config, requested: list[str]) -> list[str]:
    return list(dict.fromkeys(
        choice for identifier in requested for choice in _prune_choices(config, identifier)
    ))


def _prune_choices(config: Config, identifier: str) -> list[str]:
    if identifier == "all":
        return [check.id for check in config.checks.values() if check.baseline is not None]
    return [identifier]


def inventory_check(root: Path, config: Config) -> tuple[CheckResult, list[str], dict[str, str], int]:
    """Classify the candidate files and convert inventory failures into a built-in check result."""
    print("check: inventory", flush=True)
    (
        inventory_code,
        files,
        classes,
        inventory_messages,
        inventory_execution,
        inventory_duration,
        argv,
    ) = _run_inventory(root, config)
    result = _builtin_result(
        "inventory",
        messages=inventory_messages,
        argv=argv,
        completion=_BuiltinCompletion(
            ok=inventory_code == 0, duration_seconds=inventory_duration, execution=inventory_execution
        ),
    )

    return result, files, classes, inventory_code


def _hygiene_check(root: Path, config: Config) -> CheckResult:
    print("check: hygiene", flush=True)
    hygiene_start = time.monotonic()
    evidence = _verified_check_anchor("hygiene", root)
    anchor = evidence[0] if evidence is not None else None
    changed = frozenset(anchor.changes) if anchor is not None else None
    hygiene = hygiene_result(root, config, changed=changed)
    if anchor is not None and not anchor.still_current():
        raise GateError("hygiene: candidate identity changed during file measurement")
    for message in hygiene.messages:
        print(message, file=sys.stderr)
    if hygiene.ok:
        print(hygiene.summary)
    result = _builtin_result(
        HYGIENE,
        messages=hygiene.messages,
        argv=hygiene.argv,
        completion=_BuiltinCompletion(
            ok=hygiene.ok, duration_seconds=time.monotonic() - hygiene_start, execution=hygiene.execution
        ),
    )
    state = impact_anchor.CURRENT_IMPACT.get()
    result.report_fields["measurement_scope"] = {
        **_measurement_scope(
            result, "file", "full" if anchor is None else "changed",
            anchor.revision if anchor is not None else None,
            state.reason if state is not None else None,
        ),
        "measured_subjects": hygiene.measured_files,
    }
    return result


DECISION_MESSAGES = {
    gate_result.ACCEPTED: "check: passed",
    gate_result.ACCEPTED_WITH_EXCEPTIONS: "check: passed with exceptions",
    "partial": "check: partial run passed",
}


def _print_unevaluated_obligations(obligations: list[gate_result.ObligationReport]) -> None:
    unevaluated = [
        f"{json.dumps(item['class'])} tier {item['tier']}"
        for item in obligations
        if item["status"] == "not_evaluated"
    ]
    if unevaluated:
        print(f"check: obligations not evaluated ({', '.join(unevaluated)})", flush=True)


def _print_layer_order(document: gate_result.RunDocument) -> bool:
    order = document["layer_order"]
    for removed in order["removed_checks"]:
        print(f"check: layer order removed check: {removed}", file=sys.stderr)
    for refusal in order["refusals"]:
        print(f"check: layer order refused: {refusal}", file=sys.stderr)
    if order["status"] == "not_measured":
        print(f"check: layer order not measured ({order['reason']})", file=sys.stderr)
    return _order_refused(order)


def _print_failing_layers(document: gate_result.RunDocument) -> None:
    failing = [str(row["name"]) for row in document["layers"] if row["failing"]]
    if len(failing) > 1:
        first, *later = failing
        print(f"check: first failing layer {first}; findings in {', '.join(later)} wait for {first}",
              file=sys.stderr)


def _print_pass_summary(decision: str, results: list[CheckResult]) -> None:
    omitted = sum(result.outcome == NOT_APPLICABLE for result in results)
    verdict = DECISION_MESSAGES[decision]
    if omitted:
        joiner = " and" if decision == gate_result.ACCEPTED_WITH_EXCEPTIONS else " with"
        verdict = f"{verdict}{joiner} {omitted} not applicable"
    print(f"{verdict} ({len(results) - omitted} checks)", flush=True)


def _print_check_report(
    document: gate_result.RunDocument, results: list[CheckResult], notices: list[str],
) -> None:
    decision = document["decision"]
    obligations = document["obligations"]
    _print_unevaluated_obligations(obligations)
    layer_failed = _print_layer_order(document)
    if decision == "rejected":
        _print_failing_layers(document)
    if notices:
        print(*notices, sep="\n", file=sys.stderr)
    elif decision == gate_result.ERROR:
        print(f"check: error: {document.get(gate_result.ERROR)}", file=sys.stderr)
    elif decision == "rejected":
        print(*_rejection_lines(results, obligations, layer_failed=layer_failed), sep="\n", file=sys.stderr)
    else:
        _print_pass_summary(decision, results)


def _decision_exit_code(decision: str, prune_ids: list[str], prune: gate_result.PruneReport) -> int:
    if decision == gate_result.ERROR:
        return 2
    if decision not in DECISION_MESSAGES:
        return 1
    return 1 if prune_ids and not prune["performed"] else 0


def _check_decision(
    results: list[CheckResult],
    obligations: list[gate_result.Obligation],
    *, partial: bool,
) -> tuple[str, str | None]:
    for result in results:
        if result.configuration_error:
            return "error", result.reason
    if any(result.execution == "not_run" for result in results):
        return "rejected", None
    return gate_result.decision(results, obligations, partial=partial), None


_FULL_MEASUREMENT_REASONS = {
    AdapterName.API_SHAPE: "interface dependencies require the full source corpus",
    AdapterName.COMMAND: "command runtime dependencies have no measurement contract",
    AdapterName.PYTHON_TESTS: "Python suite runtime dependencies have no measurement contract",
    AdapterName.ELISP_TESTS: "ERT suite runtime dependencies have no measurement contract",
    AdapterName.LINT: "lint configuration and Emacs load inputs require the full batch",
    AdapterName.PARALLEL_VARIANTS: "function families require the complete selected source corpus",
    AdapterName.TYPES: "mypy requires the full Python batch and its imports",
    AdapterName.CLONES: "the pinned detector requires the complete clone corpus",
}


def _full_measurement_reason(result: CheckResult) -> str | None:
    if result.execution == "not_run" or result.outcome == NOT_APPLICABLE:
        return None
    if result.adapter == AdapterName.PYTHON_TESTS:
        match result.report_fields.get("test_impact"):
            case {"mode": "delta"}:
                return None
            case {"mode": "full", "widening_reason": str(reason)}:
                return reason
    return _FULL_MEASUREMENT_REASONS.get(result.adapter)


def _bounded_graph_result(result: CheckResult, scope: CheckScope) -> None:
    measurement = result.measurement
    if measurement is not None:
        if measurement.get("unresolved") or measurement.get("reader_refusals"):
            scope.reasons.append(f"{result.id}: unresolved dependencies require full graph work")
        result.measurement = measurement_payload(bounded_graph_report(measurement))
    selection = result.report_fields.get("selection")
    if selection:
        selection["selected_count"] = len(selection["selected"])
        selection["selected"] = {}


def _bounded_results(results: list[CheckResult], scope: CheckScope) -> None:
    for result in results:
        reason = _full_measurement_reason(result)
        if reason:
            scope.reasons.append(f"{result.id}: {reason}")
        if result.adapter == "module-contracts" or _read_only_graph_check(result.adapter):
            _bounded_graph_result(result, scope)


def _measured_subject_count(result: CheckResult) -> int | None:
    """Count recorded subjects when the adapter exposes its measurement domain."""
    if result.tests_ran is not None:
        return result.tests_ran
    if result.ratchet is not None:
        return len(result.ratchet.measured.keys() | set(result.ratchet.resolved))
    return None


def _measurement_scope(
    result: CheckResult, dependency: str, mode: str, base: object, reason: str | None,
) -> dict[str, object]:
    return {
        "dependency": dependency, "mode": mode, "base": base, "reason": reason,
        "measured_subjects": _measured_subject_count(result),
        "unmeasured_baseline_subjects": len(result.unmeasured_baseline_entries),
    }


def _report_measurement_scopes(
    config: Config, results: list[CheckResult], scope: CheckScope,
) -> None:
    for result in results:
        if "measurement_scope" in result.report_fields:
            continue
        check = config.checks.get(result.id)
        spec = check.spec if check is not None else None
        descriptor = adapter_for(result.adapter)
        dependency = descriptor.dependency if descriptor is not None else "graph"
        mode = "full"
        state = impact_anchor.CURRENT_IMPACT.get()
        file_widening = state.reason if dependency == "file" and state is not None else None
        if file_widening is None and descriptor is not None and descriptor.file_scope_refusal and check:
            file_widening = descriptor.file_scope_refusal(check.spec)
        reason = file_widening or _full_measurement_reason(result) or scope.reason
        base = scope.commit
        impact = result.report_fields.get("test_impact")
        if not result.completed_with_verdict():
            mode, reason = "not_measured", result.reason
        elif isinstance(impact, dict) and impact.get("mode") in ("delta", "preflight"):
            mode, base = "changed", impact.get("anchor", base)
        elif result.report_fields.get("definition_scope") == "changed":
            mode, base = "changed", result.resolved_base
            if state is not None and state.anchor is not None:
                previous = state.anchor.full_check(result.id)
                if previous is not None:
                    _restore_unmeasured_exceptions(result, previous)
        elif (
            check is not None
            and isinstance(spec, RequestedScopeSpec)
            and spec.scope == "changed"
            and (scope.name not in _FULL_SCOPES or check.adapter == AdapterName.MUTATION)
        ):
            mode = "changed"
            measured_base = (result.measurement or {}).get("base")
            if isinstance(measured_base, dict):
                base = measured_base.get("commit", base)
        result.report_fields["measurement_scope"] = _measurement_scope(
            result, dependency, mode, base, reason,
        )


def _finalize_check(
    root: Path,
    config: Config,
    *,
    selection: _FinalizeSelection,
    evidence: _ResultEvidence,
    configuration_error: str | None,
) -> tuple[int, gate_result.RunDocument]:
    scope = selection.scope
    prune_document = gate_result.PruneReport(requested=selection.prune_ids, performed=False, reason=None)
    exit_code = _decision_exit_code(evidence.decision, [], prune_document)
    document = _result_document(
        root,
        config,
        evidence=evidence,
        selection=_ResultSelection(prune=prune_document, selected=selection.selected),
    )
    if configuration_error is not None:
        document["error"] = configuration_error
    gate_result.add_scope(document, scope)
    return exit_code, document


def _reject_unknown_checks(config: Config, identifiers: list[str]) -> None:
    known = list(config.checks)
    if config.module_contracts:
        known.insert(0, MODULE_CONTRACTS_ID)
    for identifier in identifiers:
        if identifier not in known:
            raise UsageError(
                f"qg.py check: unknown check {identifier!r}; known checks: {', '.join(known) or 'none'}"
            )


def selected_check_ids(config: Config, only_ids: list[str] | None) -> list[str] | None:
    """Validate requested names and include the prerequisites needed for their execution."""
    if only_ids is None:
        return None
    require_distinct("check", only_ids)
    _reject_unknown_checks(config, only_ids)
    selected = needed_order(config, [config.checks[name] for name in only_ids if name in config.checks])
    if MODULE_CONTRACTS_ID in only_ids:
        selected.insert(0, MODULE_CONTRACTS_ID)
    return selected


def _run_builtins(
    root: Path, config: Config, results: list[CheckResult], ledger: _LedgerRun | None,
) -> tuple[list[str], dict[str, str], int]:
    with _dispatch_attempt(ledger, "inventory"):
        inventory, files, classes, code = inventory_check(root, config)
        results.append(inventory)
    with _dispatch_attempt(ledger, HYGIENE):
        results.append(_hygiene_check(root, config))
    return files, classes, code


def _check_command(
    root: Path,
    config: Config,
    results: list[CheckResult],
    ledger: _LedgerRun | None,
    *,
    selection: _FinalizeSelection,
) -> None:
    configured = (
        None if selection.selected is None else [name for name in selection.selected if name in config.checks]
    )
    token = _PRUNE_TARGETS.set(frozenset(_expand_prune_ids(config, selection.prune_ids)))
    whole_tree_token = _WHOLE_TREE.set(selection.scope.name in _FULL_SCOPES)
    try:
        files, classes, code = _run_builtins(root, config, results, ledger)
        run_policy_checks(
            workspace=CheckInventory(
                root=root, config=config, files=files, classes=classes, inventory_code=code,
            ),
            selection=CheckSelectionPlan(
                selected_ids=configured,
                base_override=selection.scope.judged,
                module_contracts=config.module_contracts and (
                    selection.scope.name != PREFLIGHT_SCOPE
                    or MODULE_CONTRACTS_ID in (selection.selected or [])
                ),
            ),
            recording=_PolicyRecords(results=results, ledger=ledger, export=selection.export),
        )
    finally:
        _WHOLE_TREE.reset(whole_tree_token)
        _PRUNE_TARGETS.reset(token)


@contextlib.contextmanager
def _check_trust(trust: Trust | None) -> Iterator[contextlib.AbstractContextManager[None]]:
    if trust is None:
        yield contextlib.nullcontext()
        return
    try:
        yield trust.activate()
    except BaseException as error:
        try:
            trust.close()
        except Exception as cleanup_error:
            error.add_note(str(cleanup_error))
        raise
    else:
        trust.close()


def _check_output(*, json_output: bool) -> contextlib.AbstractContextManager[TextIO | None]:
    return contextlib.redirect_stdout(sys.stderr) if json_output else contextlib.nullcontext()


def _check_diff_reference(check: CheckDef | None) -> str | None:
    return check.diff_reference if check is not None else None


def _policy_diff_references(config: Config, selected: list[str] | None) -> Iterable[str]:
    if config.shared_base is not None:
        yield config.shared_base
    identifiers = config.checks if selected is None else selected
    for identifier in identifiers:
        if base := _check_diff_reference(config.checks.get(identifier)):
            yield base


def _advisory_selection(config: Config, layer: str | None) -> list[CheckDef]:
    return [check for check in config.checks.values() if check.enforcement == "advisory"
            and (layer is None or check.layer == layer)]


def advisory_results(
    root: Path, config: Config, *, base_override: DiffBaseOverride | None = None, layer: str | None = None,
) -> list[CheckResult]:
    """Measure the advisory checks used to compare debt across a layer boundary."""
    selected = _advisory_selection(config, layer)
    if not selected:
        return []
    order = needed_order(config, selected)
    if base_override is None:
        base_override = resolve_diff_base(root)
    base_override.pin(root, _policy_diff_references(config, order))
    _, files, classes, code = inventory_check(root, config)
    if code:
        raise GateError(f"advisory debt: cannot measure {root}: inventory failed")
    return run_policy_checks(
        workspace=CheckInventory(root=root, config=config, files=files, classes=classes, inventory_code=code),
        selection=CheckSelectionPlan(selected_ids=order, base_override=base_override),
    )


def revision_advisories(root: Path, sha: str, config: Config) -> list[CheckResult]:
    """Measure advisory evidence against the policy and files at the specified commit."""
    if not any(check.enforcement == "advisory" for check in config.checks.values()):
        return []
    with revision_tree(root, sha) as checkout, revision_staging_area() as temporary:
        _, historical, _, _ = read_revision_config(
            root,
            sha,
            temporary,
            view=RevisionPolicyView(sha=sha, candidate_root=checkout, mode="advisories"),
        )
        return _measure_revision_advisories(checkout, sha, historical)


def _measure_revision_advisories(checkout: Path, sha: str, config: Config) -> list[CheckResult]:
    if not _advisory_selection(config, None):
        return []
    parent = first_parent(checkout, sha)
    choice = DiffBaseOverride(base=DiffBase(parent, "parent") if parent is not None else None)
    return advisory_results(checkout, replace(config, root=checkout), base_override=choice)


def _order_result(
    status: str, *, base: DiffBase | None = None, active: gate_result.LayerDebt | None = None,
    reason: str | None = None, refusals: list[str] | None = None,
) -> gate_result.LayerOrderReport:
    return gate_result.LayerOrderReport(
        status=status, base=base.measurement() if base is not None else None,
        active_layer=active.name if active is not None else None,
        reason=reason, refusals=refusals or [], removed_checks=[], metric_changes=[],
    )


def _order_refused(order: gate_result.LayerOrderReport) -> bool:
    return order["status"] == "fail" or (order["status"] == "not_measured" and order["base"] is not None)


def _live_removals(
    root: Path, previous: Config, stored: gate_result.Baselines, current: gate_result.Baselines,
) -> gate_result.Baselines:
    compared = {}
    for identifier, entries in stored.items():
        remaining = {entry.subject for entry in current.get(identifier, [])}
        adapter = previous.checks[identifier].adapter
        compared[identifier] = [
            entry for entry in entries
            if entry.subject in remaining or not has_missing_file(root, adapter, entry)
        ]
    return compared


def _compare_layer_order(
    root: Path, base: DiffBase, config: Config, baselines: gate_result.Baselines, *, prune: bool,
) -> gate_result.LayerOrderReport:
    if not revision_has_policy(root, base.commit):
        return _order_result("pass", base=base)
    removed: dict[str, str] = {}
    metric_changes: list[gate_result.MetricChange] = []
    try:
        with revision_tree(root, base.commit) as checkout, revision_staging_area() as temporary:
            _, previous, _, removed = read_revision_config(
                root, base.commit, temporary,
                view=RevisionPolicyView(sha=base.commit, candidate_root=checkout, mode="layer_order"),
            )
            stored = gate_result.baseline_entries(previous)
            compared = _live_removals(root, previous, stored, baselines)
            bounds = gate_result.compare_layer_bounds(previous, compared, config, baselines)
            metric_changes = bounds.metric_changes
            order = _judge_base_bounds(
                checkout, base, previous, prune=prune,
                baseline=_JudgementBaseline(stored=stored, bounds=bounds),
            )
            if prune:
                order["base_layers"] = _base_baseline_layers(previous, stored)
    except GateError as error:
        if isinstance(error, RevisionPolicyError):
            removed = error.removed_checks
        order = _order_result("not_measured", base=base, reason=str(error))
    order["removed_checks"] = [
        f"{name} ({reason})" for name, reason in removed.items()
    ]
    order["metric_changes"] = metric_changes
    return order


def _judge_base_bounds(
    checkout: Path,
    base: DiffBase,
    previous: Config,
    *,
    prune: bool,
    baseline: _JudgementBaseline,
) -> gate_result.LayerOrderReport:
    reductions, growth = baseline.bounds.reductions, baseline.bounds.growth
    rows: tuple[gate_result.LayerDebt, ...] = ()
    if reductions or prune:
        checks = dict(previous.checks)
        for change in baseline.bounds.metric_changes:
            identifier = change["id"]
            checks[identifier] = replace(checks[identifier], effective_baseline=())
        findings = _measure_revision_advisories(checkout, base.commit, replace(previous, checks=checks))
        rows = gate_result.layer_ledger(previous, baseline.stored, findings)
    active = gate_result.active_layer(rows)
    blocked = growth + gate_result.layer_refusals(reductions, rows)
    if blocked:
        return _order_result("fail", base=base, active=active, refusals=blocked)
    missing = gate_result.unmeasured_before(rows, reductions, include_active=prune)
    if missing:
        reason = f"advisory findings at {base.commit} unavailable for {', '.join(missing)}"
        return _order_result("not_measured", base=base, active=active, reason=reason)
    return _order_result("pass", base=base, active=active)


def _base_baseline_layers(config: Config, baselines: gate_result.Baselines) -> dict[str, str]:
    return {identifier: layer for identifier, layer in gate_result.configured_layers(config).items()
            if baselines.get(identifier)}


def _has_debt_checks(config: Config) -> bool:
    return any(check.baseline is not None or check.enforcement == "advisory"
               for check in config.checks.values())


def _layer_comparison_base(
    root: Path, config: Config, baselines: gate_result.Baselines | None, choice: DiffBaseOverride,
) -> DiffBase | gate_result.LayerOrderReport:
    base, unavailable = layer_diff_base(root, choice)
    if base is None:
        if _has_debt_checks(config):
            return _order_result("not_measured", reason=unavailable)
        return _order_result("pass")
    if baselines is None:
        return _order_result("not_measured", base=base, reason="candidate baselines are invalid")
    return base


def _run_check_engine(
    root: Path,
    config: Config,
    *,
    selection: _RunSelection,
    recording: _RunRecords,
) -> tuple[int, gate_result.RunDocument]:
    requested = selection.requested
    scope = selection.scope
    problem = _prune_request_problem(config, requested)
    if problem is not None:
        code, document = _prune_option_error(config, requested, problem)
        gate_result.add_scope(document, scope)
        return code, document
    selected = selected_check_ids(config, selection.only_ids)
    scope.judged.pin(root, _policy_diff_references(config, selected))
    day = datetime.date.today()
    scope.evaluation_date = day.isoformat()
    if recording.ledger is not None:
        _begin_ledger(recording.ledger, root, selected, scope)
    token = RUN_DATE.set(day)
    try:
        with _check_output(json_output=selection.json_output):
            baselines = None
            with contextlib.suppress(GateError):
                baselines = gate_result.baseline_entries(config)
            comparison = _layer_comparison_base(root, config, baselines, scope.judged)
            if isinstance(comparison, DiffBase):
                assert baselines is not None
                order = _compare_layer_order(root, comparison, config, baselines, prune=bool(requested))
            else:
                order = comparison
            finalize_selection = _FinalizeSelection(
                prune_ids=requested, selected=selected, scope=scope,
                baselines=baselines, layer_order=order, export=recording.export,
            )
            results = recording.results
            _check_command(root, config, results, recording.ledger, selection=finalize_selection)
            _assign_causes(config, results)
            if scope.name == "targeted":
                _bounded_results(results, scope)
            _report_measurement_scopes(config, results, scope)
            partial = selected is not None
            obligations = gate_result.obligations(config, results, partial=partial)
            decision, configuration_error = _check_decision(results, obligations, partial=partial)
            code, document = _finalize_check(
                root,
                config,
                selection=finalize_selection,
                evidence=_ResultEvidence(decision=decision, results=results, obligations=obligations),
                configuration_error=configuration_error,
            )
            code = _finish_check_layers(
                config, results, document, code=code, selection=finalize_selection,
            )
            base = gate_result.change_cost_base(scope)
            if base is not None:
                document["change_cost"] = measure_change_cost(root, base, document["revision"])
            if scope.name != PREFLIGHT_SCOPE:
                document["history"] = measure_history(
                    root, config.history, document["revision"], recording.results
                )
                if selection.json_output:
                    document["worklist_churn"] = gate_result.measure_worklist_churn(
                        root, document["revision"], recording.results
                    )
            return code, document
    finally:
        RUN_DATE.reset(token)


def _finish_check_layers(
    config: Config,
    results: list[CheckResult],
    document: gate_result.RunDocument,
    *,
    code: int,
    selection: _FinalizeSelection,
) -> int:
    order = selection.layer_order
    rows = gate_result.layer_ledger(config, selection.baselines or {}, results)
    gate_result.add_layer_report(document, rows)
    document["layer_order"] = order
    if code == 2:
        return code
    if selection.scope.judged.error is not None and order["status"] == "not_measured":
        document["decision"] = "error"
        document["error"] = order["reason"]
        return 2
    if _order_refused(order):
        document["decision"] = "rejected"
        return 1
    return code


def _append_check_evidence(
    config: Config,
    ledger: _LedgerRun,
    results: list[CheckResult],
    document: gate_result.RunDocument,
    *,
    terminal: _CheckTerminal,
) -> None:
    assert ledger.run_id is not None
    version = document["gate_version"] if "gate_version" in document else gate_result.gate_version()
    record = gate_result.ledger_record(
        document=document,
        identity=gate_result.LedgerIdentity(
            run_id=ledger.run_id,
            start=ledger.start,
            end=terminal.end,
            version=version,
            digest=config.policy_sha256,
        ),
        selection=gate_result.LedgerSelection(selected=ledger.selected, scope=ledger.scope, results=results),
        terminal=gate_result.LedgerTerminal(
            interrupted=ledger.interrupted,
            status=terminal.status, termination=terminal.termination,
        ),
    )
    gate_result.append_ledger(ledger.destination, ledger.supplied, record)


def _unwind_identity(root: Path, error: BaseException) -> gate_result.ConsumerIdentity:
    if not isinstance(error, GitInspectionError):
        try:
            return gate_result.consumer_identity(root, strict=True)
        except GitInspectionError as sample_error:
            error.add_note(str(sample_error))
    return gate_result.unknown_identity()


def _unwind_terminal(root: Path, error: BaseException) -> _CheckTerminal:
    end = _unwind_identity(root, error)
    status = error.exit_code if isinstance(error, GateError) else None
    termination = "RunCleanupError" if isinstance(error, _RunCleanupError) else type(error).__name__
    return _CheckTerminal(end=end, status=status, termination=termination)


def _append_during_unwind(
    root: Path,
    config: Config,
    ledger: _LedgerRun | None,
    *,
    interrupted: _InterruptedRun,
) -> None:
    document = interrupted.document
    error = interrupted.error
    if ledger is None or ledger.run_id is None:
        return
    if isinstance(error, GitInspectionError):
        document = {"gate_version": "unknown: verification did not complete", **document}
    try:
        _append_check_evidence(
            config,
            ledger,
            interrupted.results,
            document,
            terminal=_unwind_terminal(root, error),
        )
    except Exception as append_error:
        error.add_note(str(append_error))


def _publish_check(
    document: gate_result.RunDocument, results: list[CheckResult], notices: list[str], *, json_output: bool,
) -> None:
    sys.stdout.flush()
    sys.stderr.flush()
    if json_output:
        print(json.dumps(document, indent=2, allow_nan=False), flush=True)
    if results:
        with _check_output(json_output=json_output):
            if cost := document.get("change_cost"):
                print(gate_result.change_cost_line(cost), flush=True)
            if document["scope"] == "targeted" and document["widening_reasons"]:
                reasons = ", ".join(document["widening_reasons"])
                print(f"check: targeted widening ({reasons})", flush=True)
            _print_check_report(document, results, notices)
            _print_record_report(document.get(gate_result.MAP_RECORD_SCOPE))


def _print_record_report(record: gate_result.RecordReport | None) -> None:
    if record is None:
        return
    for identifier, count in record["entries"].items():
        noun = "entry" if count == 1 else "entries"
        print(f"check: {identifier}: recorded {count} {noun}", flush=True)


def _check_scope(
    root: Path, scope: CheckScope | None, only: list[str] | None, prune: list[str], *, recording: bool,
) -> CheckScope:
    if scope is None:
        scope = requested_scope(only=only, prune=bool(prune), full=recording)
        resolve_scope(root, scope, None, None)
    if recording:
        return replace(scope, name=gate_result.MAP_RECORD_SCOPE)
    return replace(scope, name="prune") if prune else scope


def _execute_check_run(
    root: Path,
    config: Config,
    *,
    selection: _RunSelection,
    recording: _RunRecords,
    authorization: _CheckAuthorization,
) -> tuple[int, gate_result.RunDocument]:
    trust = authorization.trust
    document: gate_result.RunDocument = {}
    try:
        with _check_trust(trust) as activation:
            trusted = trust.identity_before if trust is not None else None
            impact = (
                impact_anchor.use_impact(root, authorization.test_impact, trusted)
                if selection.scope.name == "targeted" else contextlib.nullcontext()
            )
            with activation, impact:
                code, document = _run_check_engine(
                    root,
                    config,
                    selection=selection,
                    recording=recording,
                )
            if trust is not None:
                code, document = trust.finish(code, document, notices=authorization.notices)
    except BaseException as error:
        _append_during_unwind(
            root,
            config,
            recording.ledger,
            interrupted=_InterruptedRun(results=recording.results, document=document, error=error))
        raise
    return code, document
def _sample_ledger_end(
    root: Path, config: Config, ledger: _LedgerRun | None,
    results: list[CheckResult], document: gate_result.RunDocument,
) -> gate_result.ConsumerIdentity | None:
    if ledger is None or ledger.run_id is None:
        return None
    try:
        return gate_result.consumer_identity(root, strict=True)
    except GitInspectionError as error:
        _append_during_unwind(
            root,
            config,
            ledger,
            interrupted=_InterruptedRun(results=results, document=document, error=error))
        raise


def _finish_prune(
    config: Config,
    requested: list[str],
    results: list[CheckResult],
    document: gate_result.RunDocument,
    *,
    completion: _PruneCompletion,
) -> int:
    code = completion.code
    if not requested:
        return code
    document["prune"]["deferred"] = []
    if code == 2:
        document["prune"]["reason"] = document.get(_RUN_ERROR_FIELD, "check failed")
        return code
    if document["decision"] == "blocked":
        document["prune"]["reason"] = "protected inputs were not authorized"
        return code
    _prepare_baseline_ledger(completion.ledger)
    order = document["layer_order"]
    publication = _PrunePublication(writes=completion.writes, trust=completion.trust, entries={})
    with _check_output(json_output=completion.json_output):
        if _order_refused(order):
            document["prune"]["reason"] = "layer order unavailable or refused"
            return code
        active = _prune_active_layer(document)
        previous_layers = order.get("base_layers", {})
        selected = _select_prunes(
            config, requested, results, layer=_PruneLayer(active=active, previous_layers=previous_layers),
        )
        if isinstance(selected, _PruneSelection):
            prune = _write_active_prunes(config, results, publication, selection=selected)
        else:
            prune = selected
    prune.setdefault("deferred", [])
    document["prune"] = prune
    return _pruned_result(
               config,
               requested,
               results,
               document,
               publication=publication)


def _pruned_result(
    config: Config,
    requested: list[str],
    results: list[CheckResult],
    document: gate_result.RunDocument,
    *,
    publication: _PrunePublication,
) -> int:
    prune = document["prune"]
    if any(publication.writes):
        baselines = gate_result.baseline_entries(config) | publication.entries
        rows = gate_result.layer_ledger(config, baselines, results)
        gate_result.add_layer_report(document, rows)
    if prune["performed"] and prune["reason"] is not None:
        return 2
    return _decision_exit_code(document["decision"], requested, prune)


def _prepare_baseline_ledger(ledger: _LedgerRun | None) -> None:
    if ledger is not None:
        gate_result.prepare_ledger(ledger.destination, ledger.supplied)


def _record_ratchet(check: CheckDef, result: CheckResult, reason: str) -> list[BaselineEntry]:
    if result.ratchet is None:
        raise GateError(f"{check.id}: missing ratchet measurement")
    descriptor = check.descriptor
    assert descriptor is not None
    try:
        return recorded_entries(result.ratchet, reason, extras=descriptor.extras)
    except GateError as error:
        raise GateError(f"{check.id}: {error}") from error


def _recordable_check(check: CheckDef | None, result: CheckResult) -> CheckDef | None:
    if not result.completed_with_verdict():
        raise GateError(f"{result.id}: incomplete measurement ({result.outcome})")
    if check is not None and check.baseline is not None:
        return check
    if gate_result.advisory_findings(result):
        raise GateError(f"{result.id}: has findings but no baseline key in the policy")
    return None


def _record_candidates(
    config: Config, layer: str, reason: str, results: list[CheckResult],
) -> gate_result.Baselines:
    by_id = {result.id: result for result in results}
    candidates = {}
    for identifier, assigned in gate_result.configured_layers(config).items():
        if assigned == layer:
            result = by_id[identifier]
            check = _recordable_check(config.checks.get(identifier), result)
            if check is None:
                continue
            additions = _record_ratchet(check, result, reason)
            if additions:
                candidates[identifier] = additions
    return candidates


def _stage_record(
    check: CheckDef, measured: list[BaselineEntry], additions: list[BaselineEntry],
    staging: contextlib.ExitStack,
) -> tuple[Path, Path, Path, bytes]:
    destination = check.baseline
    assert destination is not None
    original = read_regular(destination.parent, destination.name)
    if original is None:
        raise GateError(f"{check.id}: expected an existing regular baseline at {destination}")
    directory = Path(staging.enter_context(publication_directory(
        prefix=f".{destination.name}.", dir=destination.parent,
    )))
    backup, replacement = directory / "original", directory / "recorded"
    os.link(destination, backup, follow_symlinks=False)
    if gate_result.load_check_baseline(check) != measured:
        raise GateError(f"{check.id}: baseline changed after measurement")
    write_baseline(
        replacement, [*measured, *additions], check_id=check.id, metric_version=check.metric_version,
    )
    return destination, backup, replacement, original


def _write_recorded(
    config: Config, results: list[CheckResult], candidates: gate_result.Baselines,
) -> None:
    stale_baselines = []
    for result in results:
        subjects = result.stale_baseline_subjects()
        if subjects:
            stale_baselines.append(
                f"{result.id} ({result.baseline_path}): expected zero stale entries, "
                f"found {len(subjects)}: {', '.join(subjects)}"
            )
    if stale_baselines:
        raise GateError("prune stale baseline entries before recording: " + "\n".join(stale_baselines))
    with contextlib.ExitStack() as staging:
        plan = []
        for result in results:
            if result.id in candidates:
                assert result.ratchet is not None
                plan.append(_stage_record(config.checks[result.id], result.ratchet.entries,
                                          candidates[result.id], staging))
        _publish_recorded(plan)


def _publish_recorded(plan: list[tuple[Path, Path, Path, bytes]]) -> None:
    with contextlib.ExitStack() as rollback:
        for destination, backup, replacement, original in plan:
            if (not os.path.samestat(destination.lstat(), backup.lstat())
                    or read_regular(destination.parent, destination.name) != original):
                raise GateError(f"{destination}: baseline changed before publication")
            os.replace(replacement, destination)
            rollback.callback(os.replace, backup, destination)
        rollback.pop_all()


def _finish_record(
    config: Config,
    request: tuple[str, str],
    results: list[CheckResult],
    document: gate_result.RunDocument,
    *,
    completion: _RecordedCompletion,
) -> int:
    layer, reason = request
    record = gate_result.RecordReport(layer=layer, entries={}, reason=None)
    document["record"] = record
    _prepare_baseline_ledger(completion.ledger)
    if completion.code == 2:
        record["reason"] = document["error"]
        return completion.code
    try:
        candidates = _record_candidates(config, layer, reason, results)
        _write_recorded(config, results, candidates)
    except (GateError, OSError, UnicodeError) as error:
        record["reason"] = str(error)
        print(f"check: record {layer}: {error}", file=sys.stderr)
        return 1
    record["entries"] = {identifier: len(entries) for identifier, entries in candidates.items()}
    if candidates:
        completion.writes.append(True)
    return 0


def _finish_ledger(
    config: Config,
    ledger: _LedgerRun | None,
    results: list[CheckResult],
    document: gate_result.RunDocument,
    *,
    completion: _LedgerCompletion,
) -> int:
    if completion.end is None:
        return completion.code
    assert ledger is not None
    if any(completion.writes):
        completion.end["dirty"] = True
    try:
        _append_check_evidence(
            config,
            ledger,
            results,
            document,
            terminal=_CheckTerminal(end=completion.end, status=completion.code))
    except UsageError as error:
        if not completion.writes:
            raise
        if gate_result.MAP_RECORD_SCOPE not in document:
            document["prune"]["performed"] = True
        document["decision"] = "error"
        document["error"] = str(error)
        return error.exit_code
    return completion.code


_FAILURE_HISTORY_DAYS = preflight_history.HISTORY_DAYS
_PREFLIGHT_IMPACT_BUDGET = 600


def _preflight_failed(result: CheckResult) -> bool:
    return result.enforces_policy() and not result.is_satisfied()


@dataclass(frozen=True, kw_only=True)
class _PreflightPlan:
    checks: list[str]
    counts: dict[str, int]
    kinds: list[str]
    unavailable: list[str]
    recorded: bool
    past_failures: dict[str, dict[str, str]] | None = None
    impact_suites: frozenset[str] = frozenset()
    crap_ids: list[str] = field(default_factory=list)
    configured_crap_ids: list[str] = field(default_factory=list)
    explicit_nodes: dict[str, dict[str, str]] = field(default_factory=dict)
    membership: dict[preflight_history.Item, preflight_history.ItemHistory] = field(default_factory=dict)


def _static_preflight_check(config: Config, identifier: str) -> bool:
    for name in selected_check_ids(config, [identifier]) or []:
        check = config.checks.get(name)
        if check is not None:
            descriptor = adapter_for(check.adapter)
            if descriptor is None or descriptor.runs_suite or check.adapter == AdapterName.COMMAND:
                return False
    return True


def _ordered_preflight_checks(config: Config, selected: list[str], priority: tuple[str, ...]) -> list[str]:
    remaining = set(selected)
    ordered: dict[str, None] = {}
    for name in dict.fromkeys((*priority, *selected)):
        if name in remaining:
            for prerequisite in needed_order(config, [config.checks[name]]):
                if prerequisite in remaining:
                    ordered[prerequisite] = None
                    remaining.remove(prerequisite)
    return list(ordered)


def _preflight_static_selection(config: Config, kinds: list[str]) -> list[str]:
    rank = {kind: index for index, kind in enumerate(kinds)}
    checks = [check for check in config.checks.values()
              if check.adapter in rank and _static_preflight_check(config, check.id)]
    return [check.id for check in sorted(checks, key=lambda check: rank[check.adapter])]


def _preflight_nodes(root: Path, config: Config, requests: list[str]) -> dict[str, dict[str, str]]:
    suites: dict[str, dict[str, str]] = {}
    if not requests:
        return suites
    tracked = split_nul(git(root, ["ls-files", "--cached", "-z"], "preflight pytest inventory"))
    for request in requests:
        name, delimiter, node = request.partition("=")
        check = config.checks.get(name)
        if not delimiter or check is None or check.adapter != AdapterName.PYTHON_TESTS:
            raise UsageError(f"preflight: expected a trusted Python suite and a pytest node, got {request!r}")
        try:
            path = preflight_history.pytest_node_path(node)
        except ValueError as error:
            raise UsageError(str(error)) from error
        if path not in tracked:
            raise UsageError(f"preflight: requested pytest node is not in a tracked file: {node!r}")
        suites.setdefault(name, {})[node] = path
    return suites


def _preflight_demoted(
    key: preflight_history.Item,
    membership: dict[preflight_history.Item, preflight_history.ItemHistory],
    today: datetime.date,
) -> bool:
    item = membership.get(key)
    return item is not None and item.demoted(today)


def _preflight_membership_tests(
    recent: dict[str, dict[str, str]] | None,
    membership: dict[preflight_history.Item, preflight_history.ItemHistory],
    today: datetime.date,
) -> dict[str, dict[str, str]] | None:
    selected = {
        suite: {node: path for node, path in nodes.items()
                if not _preflight_demoted(("test", suite, node), membership, today)}
        for suite, nodes in (recent or {}).items()
    }
    for key, item in sorted(membership.items(), key=lambda pair: (-pair[1].rate(), pair[0])):
        if len(key) == 3 and key[0] == "test" and item.last_failure is not None and not item.demoted(today):
            _, suite, node = key
            try:
                selected.setdefault(suite, {})[node] = preflight_history.pytest_node_path(node)
            except ValueError as error:
                raise UsageError(f"preflight: cannot reuse a recorded node: {error}") from error
    return selected or recent


def _preflight_plan(root: Path, config: Config, options: CheckOptions) -> _PreflightPlan:
    path = Path(options.ledger_path) if options.ledger_path is not None else None
    today = datetime.date.today()
    history = preflight_history.read_ledger_history(path, today)
    counts, kinds = history.selection()
    membership = history.items
    past_failures = _preflight_membership_tests(history.failures, membership, today)
    selected_kinds = [kind for kind in kinds if not _preflight_demoted((KIND_FIELD, kind), membership, today)]
    kind_rates = {
        key[1]: item.rate() for key, item in membership.items() if len(key) == 2 and key[0] == KIND_FIELD
    }
    selected_kinds.sort(key=lambda kind: -kind_rates.get(kind, 0))
    static = _preflight_static_selection(config, selected_kinds)
    ids = list(dict.fromkeys([*(options.only_ids or []), *static]))
    if config.module_contracts and MODULE_CONTRACTS_ID in kinds and MODULE_CONTRACTS_ID not in ids:
        ids.append(MODULE_CONTRACTS_ID)
    explicit = _preflight_nodes(root, config, options.preflight_nodes)
    configured_crap_ids = [
        check.id for check in config.checks.values() if check.adapter == AdapterName.PYTHON_CRAP
    ]
    crap_ids = [
        name for name in configured_crap_ids
        if options.test_impact is not None or set(config.checks[name].required) & explicit.keys()
    ]
    measured = {config.checks[name].adapter for name in ids if name in config.checks}
    measured.update(("protected_input", "inventory", "hygiene"))
    if MODULE_CONTRACTS_ID in ids:
        measured.add(MODULE_CONTRACTS_ID)
    if crap_ids:
        measured.add(AdapterName.PYTHON_CRAP)
    if past_failures is not None or crap_ids or explicit:
        measured.add(AdapterName.PYTHON_TESTS)
    suite_ids = set(explicit)
    for identifier in crap_ids:
        suite_ids.update(config.checks[identifier].required)
    history_first = [suite for suite, nodes in (past_failures or {}).items() if nodes and suite in suite_ids]
    return _PreflightPlan(
        checks=list(dict.fromkeys([*history_first, *ids, *explicit, *crap_ids])), counts=counts, kinds=kinds,
        unavailable=[kind for kind in kinds if kind not in measured], recorded=history.recorded,
        past_failures=past_failures, impact_suites=frozenset(suite_ids), crap_ids=crap_ids,
        configured_crap_ids=configured_crap_ids, explicit_nodes=explicit, membership=membership,
    )


def _finalize_preflight_results(
    root: Path,
    config: Config,
    results: list[CheckResult],
    *,
    selected: list[str] | None,
    scope: CheckScope,
) -> tuple[int, gate_result.RunDocument]:
    _assign_causes(config, results)
    if scope.name == "targeted":
        _bounded_results(results, scope)
    _report_measurement_scopes(config, results, scope)
    partial = selected is not None
    obligations = gate_result.obligations(config, results, partial=partial)
    decision, configuration_error = _check_decision(results, obligations, partial=partial)
    return _finalize_check(
        root,
        config,
        selection=_FinalizeSelection(
            prune_ids=[], selected=selected, scope=scope,
            baselines=None, layer_order=_order_result("not_measured"),
        ),
        evidence=_ResultEvidence(decision=decision, results=results, obligations=obligations),
        configuration_error=configuration_error,
    )


def _preflight_evidence(
    root: Path, trust: Trust, options: CheckOptions, results: list[CheckResult], *, plan: _PreflightPlan,
) -> tuple[int, gate_result.RunDocument]:
    config, scope = trust.config, options.scope
    assert scope is not None
    if trust.blocked_notices():
        return _finalize_preflight_results(
            root, config, results, selected=plan.checks, scope=scope,
        )
    base = scope.judged.base if scope.judged.base is not None else resolve_diff_base(root, "HEAD^").base
    if plan.crap_ids and scope.judged.error is not None:
        raise scope.judged.error
    if plan.crap_ids and base is None:
        raise UsageError("preflight: diff CRAP requires an existing comparison base")
    bounded = bool(plan.crap_ids or plan.explicit_nodes)
    bound = impact_anchor.ImpactState(
        deadline=time.monotonic() + _PREFLIGHT_IMPACT_BUDGET,
        diff_base=base.commit if base else None, previous_failures=plan.past_failures,
        explicit_nodes=plan.explicit_nodes, fail_fast=options.fail_fast,
        test_rates=preflight_history.test_rates(plan.membership),
    ) if bounded else None
    impact = (
        impact_anchor.use_impact(root, options.test_impact, trust.identity_before, bounded=bound)
        if bounded or options.test_impact is not None
        else contextlib.nullcontext()
    )
    identity = gate_result.consumer_identity(root, strict=True) if bounded else None
    if identity is not None and (not identity["revision"] or identity["dirty"] is not False):
        raise UsageError("preflight coverage requires a clean candidate revision")
    token = _PREFLIGHT_FAIL_FAST.set(options.fail_fast)
    ordering = _PREFLIGHT_ORDER.set(tuple(plan.checks))
    try:
        with impact:
            code, document = _run_check_engine(
                root, config, selection=_RunSelection(
                    requested=[], only_ids=plan.checks, scope=scope, json_output=options.json_output,
                ),
                recording=_RunRecords(results=results, ledger=None),
            )
        if identity is not None and gate_result.consumer_identity(root, strict=True) != identity:
            raise UsageError("preflight candidate identity changed during coverage measurement")
        return code, document
    finally:
        _PREFLIGHT_ORDER.reset(ordering)
        _PREFLIGHT_FAIL_FAST.reset(token)


def _preflight_report(
    document: gate_result.RunDocument, plan: _PreflightPlan, *,
    history: dict[str, object], times: tuple[float, float], fail_fast: bool,
) -> None:
    order = [row["id"] for row in document.get(CHECKS_FIELD, [])]
    document[PREFLIGHT_SCOPE] = {
        "acceptance": False,
        "fail_fast": fail_fast,
        "check_order": order,
        "deferred_checks": [name for name in plan.checks if name not in order],
        "history_stage_seconds": times[0],
        "checks_stage_seconds": times[1],
        "history_window_days": _FAILURE_HISTORY_DAYS,
        "history_budget_seconds": preflight_history.HISTORY_BUDGET_SECONDS,
        "impact_budget_seconds": _PREFLIGHT_IMPACT_BUDGET,
        "failure_history": history,
        "rejection_history": {
            "status": "measured" if plan.recorded else "not measured",
            "counts": plan.counts,
            "coverage_target": 0.9,
            "selected_kinds": plan.kinds,
            "unavailable_kinds": plan.unavailable,
        },
        "diff_crap": _preflight_crap_report(document, plan.configured_crap_ids),
        "membership": preflight_history.changes(plan.membership, datetime.date.today()),
    }


def _preflight_crap_report(document: gate_result.RunDocument, requested: list[str]) -> dict[str, object]:
    measured = []
    for row in document.get(CHECKS_FIELD, []):
        evidence = row.get("measurement")
        name = row["id"]
        if isinstance(name, str) and name in requested and isinstance(evidence, dict):
            if "function_measurements" in evidence:
                measured.append(name)
    complete = bool(requested) and set(measured) == set(requested)
    return {
        "status": "measured" if complete else "not measured",
        CHECKS_FIELD: measured,
        "unmeasured": sorted(set(requested) - set(measured)),
        REASON_FIELD: None if complete else "no usable bounded pytest coverage for the changed definitions",
    }


def command_preflight(root: Path, trust: Trust, *, options: CheckOptions) -> int:
    """Run the read-only candidate preflight and never issue an acceptance verdict."""
    results: list[CheckResult] = []
    notices: list[str] = []
    with _check_trust(trust) as activation, activation:
        start = time.monotonic()
        blocked = bool(trust.blocked_notices())
        plan = (_PreflightPlan(checks=[], counts={}, kinds=[], unavailable=[], recorded=False)
                if blocked else _preflight_plan(root, trust.config, options))
        early = ({name: nodes for name, nodes in plan.past_failures.items() if name not in plan.impact_suites}
                 if plan.past_failures is not None else None)
        history_passed, history = preflight_history.run_failure_history(
            root, trust.config, early, fail_fast=options.fail_fast,
            replay=replay_pytest_failures,
        )
        checks_started = time.monotonic()
        history_seconds = checks_started - start
        if not history_passed and options.fail_fast:
            assert options.scope is not None
            code, document = _finalize_preflight_results(
                root, trust.config, results, selected=plan.checks, scope=options.scope,
            )
        else:
            code, document = _preflight_evidence(root, trust, options, results, plan=plan)
            late = {
                name: nodes for name, nodes in (plan.past_failures or {}).items()
                if name in plan.impact_suites
            }
            if late:
                late_outcomes = preflight_history.impact_history_outcomes(document, late)
                early_outcomes = mapping(history.get("outcomes", {}), "preflight history outcomes")
                history_passed = history_passed and all(
                    value == "passed"
                    for group in late_outcomes.values() for value in group.values()
                )
                reached = any(
                    row["id"] in late and row.get("execution") != "not_run"
                    for row in document.get(CHECKS_FIELD, [])
                )
                status = "passed" if history_passed else ("failed" if reached else "deferred")
                history.update(status=status, outcomes={**early_outcomes, **late_outcomes})
        if not history_passed and code != 2:
            document["decision"] = gate_result.REJECTED
            code = 1
        _preflight_report(
            document, plan, history=history, times=(history_seconds, time.monotonic() - checks_started),
            fail_fast=options.fail_fast,
        )
        code, document = trust.finish(code, document, notices=notices)
    print("preflight: limited verification only; no acceptance verdict", file=sys.stderr)
    if notices and not results:
        print(*notices, sep="\n", file=sys.stderr)
    _publish_check(document, results, notices, json_output=options.json_output)
    return code


def command_check(
    root: Path,
    config: Config,
    *,
    trust: Trust | None = None,
    options: CheckOptions = _DEFAULT_CHECK_OPTIONS,
) -> int:
    """Run policy checks and publish the chosen report, returning the corresponding process status."""
    if options.coverage_export is None:
        return _command_check(root, config, trust=trust, options=options)
    try:
        if trust is None or options.scope is None or options.scope.name != "full" or options.record:
            raise UsageError("--coverage-export requires an explicit trusted --full check")
        parent = Path(options.coverage_export).absolute().parent
        with publication_directory(prefix=".qg-coverage-", dir=parent) as scratch:
            export = coverage_export.prepare_export(root, options.coverage_export, Path(scratch))
            return _command_check(root, config, trust=trust, options=options, export=export)
    except OSError as error:
        raise UsageError(f"coverage export: {error}") from error
    finally:
        if trust is not None:
            trust.close()


def _command_check(
    root: Path,
    config: Config,
    *,
    trust: Trust | None,
    options: CheckOptions,
    export: coverage_export.CoverageExport | None = None,
) -> int:
    json_output = options.json_output
    scope = options.scope
    ledger_path = options.ledger_path
    record = options.record
    requested = options.prune_ids or []
    scope = _check_scope(root, scope, options.only_ids, requested, recording=record is not None)
    ledger = _LedgerRun(Path.cwd() / ledger_path, ledger_path) if ledger_path is not None else None
    results: list[CheckResult] = []
    notices: list[str] = []
    code, document = _execute_check_run(
        root,
        config,
        selection=_RunSelection(
            requested=requested, only_ids=options.only_ids, scope=scope, json_output=json_output,
        ),
        recording=_RunRecords(results=results, ledger=ledger, export=export),
        authorization=_CheckAuthorization(trust=trust, notices=notices, test_impact=options.test_impact),
    )
    if options.preflight_report is not None:
        document["preflight_comparison"] = preflight_history.compare_preflight(
            Path(options.preflight_report), document, results,
        )
    end = _sample_ledger_end(root, config, ledger, results, document)
    writes: list[bool] = []
    if record is None:
        code = _finish_prune(
            config,
            requested,
            results,
            document,
            completion=_PruneCompletion(
                code=code, json_output=json_output, ledger=ledger, writes=writes, trust=trust,
            ),
        )
    else:
        code = _finish_record(
                   config,
                   record,
                   results,
                   document,
                   completion=_RecordedCompletion(code=code, ledger=ledger, writes=writes))
    code = _finish_ledger(
        config, ledger, results, document,
        completion=_LedgerCompletion(end=end, code=code, writes=writes),
    )
    if code == 0 and export is not None:
        try:
            export.publish(document)
        except (GateError, OSError, ValueError) as error:
            code = 2
            document["decision"] = "error"
            message = f"coverage export: {error}"
            document["error"] = message
            notices.append(message)
    _publish_check(document, results, notices, json_output=json_output)
    return code
