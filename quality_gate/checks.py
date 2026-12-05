"""Shared check machinery, the check runner and the combined check command.

DECISION_MESSAGES supplies the accepted decisions for both reporting
and exit-status selection.
"""
from __future__ import annotations

import contextlib
import datetime
import io
import json
import os
import shutil
import signal
import sys
import tempfile
import time
from collections.abc import Buffer, Callable, Iterable, Iterator
from contextvars import ContextVar
from dataclasses import dataclass, replace
from functools import partial
from itertools import groupby
from pathlib import Path
from types import FrameType
from typing import Final, Literal, TextIO

from . import gate_result as gate_result
from . import runner
from .adapter_core import AdapterContext, PreflightPart
from .adapters import (
    ADAPTERS,
    AdapterDescriptor,
    GraphCache,
    PlanInputs,
    adapter_for,
    bounded_graph_report,
    empty_class_selection,
    history_owners,
    language_drivers,
    measure_change_cost,
    measure_history,
    collect_preflight_tests,
    plan_preflight,
    preflight_suite_omission_reason,
    preflight_suite_plugins,
    validate_contract_selection,
)
from .files import (
    BUILTIN_RESULT_KINDS,
    CheckScope,
    DiffBase,
    DiffBaseOverride,
    GitInspectionError,
    InventoryClasses,
    format_class_names,
    read_regular,
    resolve_diff_base,
    select_files,
    source_languages,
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
    FAIL,
    KIND_FIELD,
    NOT_APPLICABLE,
    PATH_FIELD,
    check_result,
    check_unsatisfied,
    load_check_baseline,
    measurement_payload,
    tail_diagnostics,
)
from .gate_result import (
    CheckResult as CheckResult,
)
from .graph_evidence import AffectedScope
from .guidance import Guidance, fix_lines, load_guidance, run_guidance
from .json_input import optional_field
from .policy import (
    HYGIENE,
    AdapterName,
    CheckDef,
    Config,
    INVENTORY,
    UsageError,
    policy_order,
)
from .policy import (
    GateError as GateError,
)
from .ratchet import (
    MODULE_CONTRACT_RULES,
    RUN_DATE,
    UNSELECTED_SUBJECTS,
    BaselineEntry,
    BaselineScope,
    RatchetResult,
    baseline_scope,
    pruned_entries,
    recorded_entries,
    resolve_stale,
    stale_findings,
)
from .ratchet import (
    write_baseline as write_baseline,
)
from .runner import (
    COMPLETED,
    EXECUTION_ERROR,
    CheckDeadline,
    RunTimeoutError,
    check_deadline,
    execution_outcome,
    make_directories_writable,
    publication_directory,
    temporary_directory,
)
from .test_map import (
    map_revision,
    merge_suite_inputs,
    merge_test_functions,
    merge_test_inputs,
    read_test_map,
    write_test_map,
)
from .tools import TOOL_RESOLUTIONS, ResolvedTool, default_lock_path
from .trust import (
    RevisionPolicyError,
    RevisionPolicyView,
    Trust,
    changed_protected_inputs,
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


def _requirement_closures(config: Config) -> dict[str, set[str]]:
    closures: dict[str, set[str]] = {}
    for check in config.checks.values():
        required = set(check.required)
        for identifier in check.required:
            required.update(closures[identifier])
        closures[check.id] = required
    return closures


def needed_order(config: Config, selected: list[CheckDef]) -> list[str]:
    """Insert each selected check's prerequisites ahead of the check that consumes their evidence."""
    closures = _requirement_closures(config)
    needed = {check.id for check in selected}
    for check in selected:
        needed.update(closures.get(check.id, ()))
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
    record_test_map: bool = False


@dataclass(frozen=True, kw_only=True)
class _CheckDestination:
    prefix: str
    evidence_dir: Path


@dataclass(frozen=True, kw_only=True)
class _CheckExecution:
    prior: dict[str, CheckResult] | None = None
    base_override: DiffBaseOverride | None = None
    graph_cache: GraphCache | None = None
    affected: AffectedScope | None = None


_DEFAULT_CHECK_EXECUTION = _CheckExecution()


@dataclass(frozen=True, kw_only=True)
class _BuiltinCompletion:
    ok: bool
    duration_seconds: float
    execution: str


@dataclass(frozen=True, kw_only=True)
class CheckInventory:
    """Keep the repository, policy and classified files together with the inventory verdict."""
    root: Path
    config: Config
    files: list[str]
    classes: dict[str, str]
    inventory_code: int
    record_test_map: bool = False


@dataclass(frozen=True, kw_only=True)
class _DispatchDependencies:
    diff: DiffBaseOverride
    graph_cache: GraphCache
    affected: AffectedScope | None = None


@dataclass(frozen=True, kw_only=True)
class _InventoryCodes:
    classes: dict[str, str]
    inventory_code: int


@dataclass(frozen=True, kw_only=True)
class _PolicySelection:
    selected_checks: list[CheckDef]
    base_override: DiffBaseOverride | None
    affected: AffectedScope | None = None
    graph_cache: GraphCache | None = None


@dataclass(frozen=True, kw_only=True)
class CheckSelectionPlan:
    """Choose the check IDs, comparison base and optional preflight affected scope."""
    selected_ids: list[str] | None = None
    base_override: DiffBaseOverride | None = None
    affected: AffectedScope | None = None
    graph_cache: GraphCache | None = None


_DEFAULT_CHECK_SELECTION_PLAN = CheckSelectionPlan()


@dataclass(frozen=True, kw_only=True)
class _ResultEvidence:
    decision: str
    results: list[CheckResult]
    obligations: list[gate_result.Obligation]


@dataclass(frozen=True, kw_only=True)
class _ResultSelection:
    prune: gate_result.PruneReport
    selected: list[str] | None = None
    preflight: gate_result.PreflightReport | None = None


@dataclass(frozen=True, kw_only=True)
class _FinalizeSelection:
    prune_ids: list[str]
    selected: list[str] | None
    scope: CheckScope
    baselines: gate_result.Baselines | None
    layer_order: gate_result.LayerOrderReport
    only_selected: list[str] | None = None
    test_map_path: Path | None = None
    preflight: gate_result.PreflightReport | None = None
    record_test_map: bool = False


@dataclass(frozen=True, kw_only=True)
class _RunSelection:
    requested: list[str]
    only_ids: list[str] | None
    scope: CheckScope
    json_output: bool
    map_requested: bool = False
    record_test_map: bool = False
    test_map_path: Path | None = None


@dataclass(frozen=True, kw_only=True)
class _PruneCompletion:
    code: int
    json_output: bool
    trust: Trust | None


@dataclass(frozen=True, kw_only=True)
class _PrunePublication:
    writes: list[bool]
    trust: Trust | None
    entries: gate_result.Baselines


@dataclass(frozen=True, kw_only=True)
class CheckOptions:
    """Represent parsed command controls for output, selection and mutation."""
    json_output: bool = False
    prune_ids: list[str] | None = None
    only_ids: list[str] | None = None
    scope: CheckScope | None = None
    map_path: str | None = None
    test_map_path: Path | None = None
    record: tuple[str, str] | None = None


_DEFAULT_CHECK_OPTIONS = CheckOptions()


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
    result.findings = [*result.findings, *findings]
    if result.ratchet is not None:
        result.ratchet.findings.extend(findings)
        result.ratchet.satisfied = False
        result.ratchet.outcome = FAIL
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
    selected, _ = select_files(context.config, check, context.files, context.classes)
    affected = context.affected
    scope = baseline_scope(
        context.root, check.adapter, entries, set(selected),
        affected=(
            frozenset(affected.affected_files())
            if affected is not None and not affected.widened and descriptor.preflight == PreflightPart.SCOPED
            else None
        ),
    )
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
    affected = execution.affected
    scoped = affected is not None and not affected.widened and descriptor.preflight == PreflightPart.SCOPED
    if scoped:
        assert affected is not None
        allowed = set(affected.affected_files())
        measured_files = [path for path in workspace.files if path in allowed]
    else:
        measured_files = workspace.files
    context = AdapterContext(
        workspace.root,
        workspace.config,
        effective,
        measured_files,
        workspace.classes,
        destination.prefix,
        execution.prior or {},
        destination.evidence_dir,
        execution.base_override,
        inventory_files=workspace.files,
        language_drivers=language_drivers(),
        graph_cache=execution.graph_cache,
        affected=affected,
        record_test_map=workspace.record_test_map,
    )
    use_tree_baseline = check.baseline is not None and descriptor.measures == "tree"
    measure = _measure_baseline if use_tree_baseline else _measure_adapter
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
    deadline: CheckDeadline
    with check_deadline(check.id, time.monotonic(), _check_budget(check)) as deadline:
        start = deadline.started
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


_INVENTORY_SKIP_REASON = "skipped because inventory failed"


def _skipped(check: CheckDef) -> CheckResult:
    budget = _check_budget(check)
    return check_result(
        check, None, "unsupported", execution=gate_result.ERROR, budget_seconds=budget,
        reason=_INVENTORY_SKIP_REASON,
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


def _run_limit(selected_checks: Iterable[CheckDef]) -> float:
    """In-process analysis takes time even over bounded inputs, so the run
    allowance lets a subprocess exhaust its own budget and end the check.
    The run timer starts before any subprocess, so a limit of exactly the
    check budgets would always fire first for a hanging last check.
    """
    return (
        sum(_check_budget(check) for check in selected_checks)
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


def _run_selected_check(
    check: CheckDef,
    directory: Path,
    prior: dict[str, CheckResult],
    *,
    workspace: CheckInventory,
    dependencies: _DispatchDependencies,
) -> CheckResult:
    if workspace.inventory_code != 0:
        if check.id == "module-graph":
            validate_contract_selection(workspace.config, workspace.classes)
        result = _skipped(check)
        print(f"check: {check.id}: {result.reason}", file=sys.stderr)
        return result
    evidence_dir = directory / check.id
    evidence_dir.mkdir()
    prefix = f"check: {check.id}"
    print(f"{prefix} ({check.adapter})", flush=True)
    return _run_check(
        check,
        workspace=_CheckWorkspace(
            root=workspace.root, config=workspace.config, files=workspace.files, classes=workspace.classes,
            record_test_map=workspace.record_test_map,
        ),
        execution=_CheckExecution(
            prior=prior,
            base_override=dependencies.diff,
            graph_cache=dependencies.graph_cache,
            affected=dependencies.affected,
        ),
        destination=_CheckDestination(prefix=prefix, evidence_dir=evidence_dir),
    )


def _read_only_graph_check(adapter: str) -> bool:
    return adapter == AdapterName.MODULE_GRAPH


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
    *,
    inventory: _InventoryCodes,
) -> GraphCache:
    cache = GraphCache()
    if inventory.inventory_code != 0:
        return cache
    _snapshot_graph_languages(root, config, inventory.classes, cache)
    return cache


_Unit = tuple[CheckDef, ...]
_StreamName = Literal["stdout", "stderr"]
_OutputCall = tuple[_StreamName, bool, str | bytes | None]


class _RecordedBuffer(io.BytesIO):
    def __init__(self, log: list[_OutputCall], name: _StreamName) -> None:
        super().__init__()
        self.log = log
        self.name = name

    def write(self, chunk: Buffer, /) -> int:
        payload = bytes(chunk)
        self.log.append((self.name, True, payload))
        return len(payload)

    def flush(self) -> None:
        self.log.append((self.name, True, None))


class _RecordedStream(io.StringIO):
    def __init__(self, log: list[_OutputCall], name: _StreamName) -> None:
        super().__init__()
        self.log = log
        self.name = name
        self._recorded_buffer = _RecordedBuffer(log, name)

    @property
    def buffer(self) -> _RecordedBuffer:
        return self._recorded_buffer

    def write(self, chunk: str, /) -> int:
        self.log.append((self.name, False, chunk))
        return len(chunk)

    def flush(self) -> None:
        self.log.append((self.name, False, None))


@dataclass(frozen=True)
class _UnitDelivery:
    results: list[CheckResult] | None
    output: list[_OutputCall]
    resolutions: dict[str, ResolvedTool] | None

    def replay(self) -> None:
        for name, binary, chunk in self.output:
            stream = sys.stdout if name == "stdout" else sys.stderr
            if isinstance(chunk, bytes):
                stream.buffer.write(chunk)
            elif isinstance(chunk, str):
                stream.write(chunk)
            elif binary:
                stream.buffer.flush()
            else:
                stream.flush()


def _merge_tool_resolutions(resolutions: dict[str, ResolvedTool] | None) -> None:
    parent = TOOL_RESOLUTIONS.get()
    if parent is not None and resolutions is not None:
        for tool_name, resolution in resolutions.items():
            parent.setdefault(tool_name, resolution)


def _measure_unit_in_worker(
    unit: _Unit, *, dispatch: _ConfiguredDispatch, stdout_name: _StreamName,
) -> _UnitDelivery:
    output: list[_OutputCall] = []
    streams = {"stdout": _RecordedStream(output, "stdout"), "stderr": _RecordedStream(output, "stderr")}
    try:
        with contextlib.redirect_stdout(streams[stdout_name]), contextlib.redirect_stderr(streams["stderr"]):
            results = list(dispatch.measure(unit))
    except BaseException:
        return _UnitDelivery(None, [], None)
    return _UnitDelivery(results, output, TOOL_RESOLUTIONS.get())


@dataclass(frozen=True)
class _ConfiguredDispatch:
    directory: Path
    workspace: CheckInventory
    dependencies: _DispatchDependencies
    completed: dict[str, CheckResult]
    closures: dict[str, set[str]]

    def measure(self, unit: _Unit) -> Iterator[CheckResult]:
        for check in unit:
            visible = (self.closures[check.id] | {INVENTORY}).intersection(self.completed)
            prior = {identifier: self.completed[identifier] for identifier in visible}
            outcome = _run_selected_check(
                check,
                self.directory,
                prior,
                workspace=self.workspace,
                dependencies=self.dependencies,
            )
            self.completed[check.id] = outcome
            descriptor = _check_descriptor(check)
            if descriptor.runs_suite or check.adapter == AdapterName.COMMAND:
                self.dependencies.graph_cache.clear()
            yield outcome

    def discard(self, unit: _Unit) -> None:
        for check in unit:
            path = self.directory / check.id
            if path.exists():
                make_directories_writable(path)
                shutil.rmtree(path)


def _unit_runs_alone(unit: _Unit) -> bool:
    return any(_check_descriptor(check).runs_suite for check in unit)


def _independent_batches(units: Iterator[_Unit], closures: dict[str, set[str]]) -> Iterator[list[_Unit]]:
    batch: list[_Unit] = []
    included: set[str] = set()
    for unit in units:
        if any(closures[check.id] & included for check in unit):
            yield batch
            batch, included = [], set()
        batch.append(unit)
        included.update(check.id for check in unit)
    if batch:
        yield batch


def _policy_batches(checks: list[CheckDef], closures: dict[str, set[str]]) -> Iterator[list[_Unit]]:
    groups = groupby(checks, lambda check: True if _read_only_graph_check(check.adapter) else check.id)
    units = (tuple(group) for _, group in groups)
    for alone, group in groupby(units, _unit_runs_alone):
        if alone:
            yield from ([unit] for unit in group)
        else:
            yield from _independent_batches(group, closures)


def _dispatch_workers(dispatch: _ConfiguredDispatch, batch: list[_Unit], results: list[CheckResult]) -> int:
    stdout_name: _StreamName = "stderr" if sys.stdout is sys.stderr else "stdout"
    execute = partial(_measure_unit_in_worker, dispatch=dispatch, stdout_name=stdout_name)
    jobs = ((unit[0].id, unit) for unit in batch)
    with check_deadline(batch[0][0].id, time.monotonic(), 0.0) as deadline:
        deadline.step = "concurrent batch"
        with runner.concurrent_workers(jobs, execute) as deliveries:
            for index, delivery in enumerate(deliveries):
                if delivery.results is None:
                    return index
                deadline.check = batch[min(index + 1, len(batch) - 1)][0].id
                delivery.replay()
                _merge_tool_resolutions(delivery.resolutions)
                results.extend(delivery.results)
                dispatch.completed.update({result.id: result for result in delivery.results})
    return len(batch)


def _dispatch_batch(dispatch: _ConfiguredDispatch, batch: list[_Unit], results: list[CheckResult]) -> None:
    while runner.CHECK_POOL > 1 and len(batch) > 1:
        delivered = _dispatch_workers(dispatch, batch, results)
        if delivered == len(batch):
            return
        failed, *batch = batch[delivered:]
        dispatch.discard(failed)
        results.extend(dispatch.measure(failed))
        for unit in batch:
            dispatch.discard(unit)
    for unit in batch:
        results.extend(dispatch.measure(unit))


def _prepare_dispatch(
    directory: Path,
    *,
    workspace: CheckInventory,
    selection: _PolicySelection,
    results: list[CheckResult],
) -> _ConfiguredDispatch:
    base_override = selection.base_override
    if base_override is None:
        base_override = resolve_diff_base(workspace.root)
    _prepare_change_evidence(workspace.root, selection.selected_checks, base_override)
    graph_cache = selection.graph_cache or _policy_graph_cache(
        workspace.root,
        workspace.config,
        inventory=_InventoryCodes(classes=workspace.classes, inventory_code=workspace.inventory_code),
    )
    return _ConfiguredDispatch(
        directory, workspace,
        _DispatchDependencies(
            diff=base_override, graph_cache=graph_cache, affected=selection.affected,
        ),
        {result.id: result for result in results if result.id == INVENTORY},
        _requirement_closures(workspace.config),
    )


def _prepare_change_evidence(root: Path, checks: list[CheckDef], resolved: DiffBaseOverride) -> None:
    """Measure each diff view up front, leaving cached errors for the consuming check."""
    line_adapters = {AdapterName.SHAPE, AdapterName.MUTATION, AdapterName.PATH_SCOPE,
                     AdapterName.VARIANT_DISPATCH}
    for check in checks:
        with contextlib.suppress(GateError):
            base = resolved.for_scope(root, check.diff_reference) if check.diff_reference else resolved.base
            if base is None:
                continue
            if check.adapter == AdapterName.SOURCE_CHARS and check.diff_reference:
                resolved.changes.live_paths(root, base.commit, include_untracked=True)
            elif check.adapter == "fails_first":
                resolved.changes.paths(root, base.commit, "fails-first changed files")
            elif check.adapter in line_adapters:
                if check.diff_reference or check.adapter == AdapterName.PATH_SCOPE:
                    resolved.changes.line_changes(
                        root, base.commit, include_base_paths=check.adapter == AdapterName.SHAPE,
                    )


@contextlib.contextmanager
def _policy_run_directory(selected_checks: list[CheckDef]) -> Iterator[Path]:
    run_directory = temporary_directory(prefix="qg-run-")
    previous = _arm_run_limit(_run_limit(selected_checks))
    try:
        try:
            yield Path(run_directory.name)
        except BaseException:
            _remove_run_directory(run_directory, report=True)
            raise
        else:
            _remove_run_directory(run_directory)
    finally:
        _disarm_run_limit(previous)


def run_policy_checks(
    *,
    workspace: CheckInventory,
    selection: CheckSelectionPlan = _DEFAULT_CHECK_SELECTION_PLAN,
    results: list[CheckResult] | None = None,
) -> list[CheckResult]:
    """Execute selected adapters in policy order inside a temporary evidence directory."""
    config = workspace.config
    selected = list(config.checks) if selection.selected_ids is None else selection.selected_ids
    selected_checks = [config.checks[identifier] for identifier in selected]
    if results is None:
        results = []
    with _policy_run_directory(selected_checks) as directory:
        dispatch = _prepare_dispatch(
            directory,
            workspace=workspace,
            selection=_PolicySelection(
                selected_checks=selected_checks,
                base_override=selection.base_override,
                affected=selection.affected,
                graph_cache=selection.graph_cache,
            ),
            results=results,
        )
        for batch in _policy_batches(selected_checks, dispatch.closures):
            _dispatch_batch(dispatch, batch, results)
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
    if _check_descriptor(check).sampled:
        print(f"check: {check.id}: bounds kept because the measurement varies between runs")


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


def _write_requested_prunes(
    config: Config,
    requested: list[str],
    results: list[CheckResult],
    *,
    publication: _PrunePublication,
) -> gate_result.PruneReport:
    failure = _first_measurement_failure(results)
    if failure is not None:
        return _prune_refusal(failure.id, requested)
    targets = _expand_prune_ids(config, requested)
    refusal = _prune_targets_refusal(results, targets, requested)
    if refusal is not None:
        return refusal
    return _write_prune_set(requested, _prune_plan(config, results, targets), publication)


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
        if not _prune_allowed(results, _prune_check_result(results, identifier)):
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
    config: Config, results: list[CheckResult], ids: list[str],
) -> list[tuple[CheckDef, Path, list[BaselineEntry]]]:
    plan = []
    for identifier in ids:
        check = config.checks[identifier]
        ratchet = _prune_check_result(results, identifier).ratchet
        assert check.baseline is not None and ratchet is not None
        entries = pruned_entries(ratchet, sampled=_check_descriptor(check).sampled)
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
    results: list[CheckResult], obligations: list[gate_result.ObligationReport], guidance: Guidance, *,
    layer_failed: bool = False,
) -> list[str]:
    """Report consequences and fix guidance before the rejection verdict."""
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
    lines.extend(fix_lines(guidance, results))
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
        gate_version=(selection.preflight["gate_commit"]
                      if selection.preflight is not None else gate_result.gate_version()),
        revision=identity["revision"],
        dirty=identity["dirty"],
        policy_sha256=config.policy_sha256,
        decision=evidence.decision,
        state=_state_decision(
            config,
            evidence.results,
            partial=selection.selected is not None,
            preflight=selection.preflight is not None,
        ),
        classes={
            name: {"code": item.code, "checks": list(item.checks), "description": item.description}
            for name, item in config.classes.items()
        },
        checks=[result.to_json() for result in evidence.results],
        obligations=[item.to_json() for item in evidence.obligations],
        prune=selection.prune,
    )
    if selection.selected is not None:
        document["selected"] = list(selection.selected)
    if selection.preflight is not None:
        document["preflight"] = selection.preflight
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


def _inventory_row(
    root: Path, path: str, classes: InventoryClasses, violations: list[str],
) -> dict[str, str | int | None]:
    row: dict[str, str | int | None] = {
        PATH_FIELD: path, "class": classes.get(path), "lines": None, KIND_FIELD: "not_regular",
    }
    if path in classes.gitlinks:
        row[KIND_FIELD] = "gitlink"
        return row
    try:
        raw = read_regular(root, path)
    except GateError as error:
        violations.append(str(error))
        return row
    if raw is not None:
        if b"\x00" in raw:
            row[KIND_FIELD] = "binary"
        else:
            row[KIND_FIELD] = "text"
            row["lines"] = raw.count(b"\n")
    return row


def _inventory_rows(
    root: Path, files: list[str], classes: InventoryClasses, violations: list[str],
) -> list[dict[str, str | int | None]]:
    return [_inventory_row(root, path, classes, violations) for path in files]


def inventory_check(root: Path, config: Config) -> tuple[CheckResult, list[str], dict[str, str], int]:
    """Record the candidate inventory and report any classification or read failures."""
    print("check: inventory", flush=True)
    start = time.monotonic()
    argv = None
    execution = COMPLETED
    files: list[str] = []
    classes: dict[str, str] = {}
    rows = []
    try:
        files, classified, violations = validate_inventory(root, config)
        classes = classified
        rows = _inventory_rows(root, files, classified, violations)
    except GateError as error:
        violations = [str(error)]
        argv = error.argv if isinstance(error, GitInspectionError) else None
        execution = EXECUTION_ERROR
    messages = [f"inventory: {violation}" for violation in violations]
    for message in messages:
        print(message, file=sys.stderr)
    if not messages:
        print(f"inventory: {len(files)} files match {len(config.rules)} rules")
    result = _builtin_result(
        INVENTORY, messages=messages, argv=argv,
        completion=_BuiltinCompletion(
            ok=not messages, duration_seconds=time.monotonic() - start, execution=execution,
        ),
    )
    result.measurement = measurement_payload({INVENTORY: rows})
    return result, files, classes, int(check_unsatisfied(result))


def _hygiene_check(root: Path, config: Config) -> CheckResult:
    print("check: hygiene", flush=True)
    hygiene_start = time.monotonic()
    hygiene = hygiene_result(root, config)
    for message in hygiene.messages:
        print(message, file=sys.stderr)
    if hygiene.ok:
        print(hygiene.summary)
    return _builtin_result(
        HYGIENE,
        messages=hygiene.messages,
        argv=hygiene.argv,
        completion=_BuiltinCompletion(
            ok=hygiene.ok, duration_seconds=time.monotonic() - hygiene_start, execution=hygiene.execution
        ),
    )

_ACCEPTED_WITH_EXCEPTIONS = "accepted_with_exceptions"
DECISION_MESSAGES = {
    "accepted": "check: passed",
    _ACCEPTED_WITH_EXCEPTIONS: "check: passed with exceptions",
    "partial": "check: partial run passed",
    "preflight": "check: preflight passed",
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
    for growth in order["growth"]:
        print(f"check: layer order refused: {growth}", file=sys.stderr)
    if order["reason"] is not None:
        print(f"check: layer order comparison skipped ({order['reason']})", file=sys.stderr)
    return _layer_comparison_failed(order)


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
        joiner = " and" if decision == _ACCEPTED_WITH_EXCEPTIONS else " with"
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
        print(
            *_rejection_lines(results, obligations, document["guidance"], layer_failed=layer_failed),
            sep="\n", file=sys.stderr,
        )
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
    *,
    partial: bool,
    preflight: bool = False,
) -> tuple[str, str | None]:
    for result in results:
        if result.configuration_error:
            return "error", result.reason
    if any(result.execution == "not_run" for result in results):
        return "rejected", None
    return gate_result.decision(results, obligations, partial=partial, preflight=preflight), None


def _state_decision(
    config: Config,
    results: list[CheckResult],
    *,
    partial: bool,
    preflight: bool = False,
) -> str:
    state_results = [
        result for result in results
        if result.kind != "check" or not _check_descriptor(config.checks[result.id]).change_check
    ]
    obligations = gate_result.obligations(config, state_results, partial=partial, preflight=preflight)
    state, _ = _check_decision(state_results, obligations, partial=partial, preflight=preflight)
    return state


_FULL_MEASUREMENT_REASONS = {
    AdapterName.API_SHAPE: "interface dependencies require the full source corpus",
    AdapterName.COMMAND: "command runtime dependencies have no measurement contract",
    AdapterName.PYTHON_TESTS: "Python suite runtime dependencies have no measurement contract",
    AdapterName.ELISP_TESTS: "ERT suite runtime dependencies have no measurement contract",
    AdapterName.LINT: "lint configuration and Emacs load inputs require the full batch",
    AdapterName.TYPES: "mypy requires the full Python batch and its imports",
    AdapterName.CLONES: "the pinned detector requires the complete clone corpus",
}


def _full_measurement_reason(result: CheckResult) -> str | None:
    if result.execution == "not_run" or result.outcome == NOT_APPLICABLE:
        return None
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
        if _read_only_graph_check(result.adapter):
            _bounded_graph_result(result, scope)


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
    if scope.name == "targeted":
        _bounded_results(evidence.results, scope)
    document = _result_document(
        root,
        config,
        evidence=evidence,
        selection=_ResultSelection(
            prune=prune_document,
            selected=selection.only_selected,
            preflight=selection.preflight,
        ),
    )
    if configuration_error is not None:
        document["error"] = configuration_error
    gate_result.add_scope(document, scope)
    return exit_code, document


def _reject_unknown_checks(config: Config, identifiers: list[str]) -> None:
    known = list(config.checks)
    for identifier in identifiers:
        if identifier not in known:
            raise UsageError(
                f"qg.py check: unknown check {identifier!r}; known checks: {', '.join(known) or 'none'}"
            )


def _selected_check_ids(config: Config, only_ids: list[str] | None) -> list[str] | None:
    """Validate requested names and include the prerequisites needed for their execution."""
    if only_ids is None:
        return None
    require_distinct("check", only_ids)
    _reject_unknown_checks(config, only_ids)
    return needed_order(config, [config.checks[name] for name in only_ids])


def _preflight_selection(
    root: Path, config: Config,
) -> tuple[list[str], list[gate_result.PreflightUncovered]]:
    closures = _requirement_closures(config)
    uncovered: dict[str, str] = {}
    for check_id, check in config.checks.items():
        descriptor = _check_descriptor(check)
        if check.adapter == AdapterName.PYTHON_TESTS:
            omission = preflight_suite_omission_reason(root, check)
            if omission is not None:
                uncovered[check_id] = omission
                continue
        if descriptor.preflight == PreflightPart.NOT_COVERED:
            if descriptor.requires_tests or descriptor.requires_adapter is not None:
                uncovered[check_id] = "requires suite evidence"
            elif check.adapter == AdapterName.COMMAND:
                uncovered[check_id] = "runs an external command"
            else:
                uncovered[check_id] = "runs a test suite"
    for check_id in config.checks:
        if check_id in uncovered:
            continue
        missing = [dep for dep in config.checks if dep in closures[check_id] and dep in uncovered]
        if missing:
            uncovered[check_id] = f"requires uncovered check {', '.join(missing)}"
    covered = [check_id for check_id in config.checks if check_id not in uncovered]
    not_covered = [
        gate_result.PreflightUncovered(id=check_id, reason=uncovered[check_id])
        for check_id in config.checks
        if check_id in uncovered
    ]
    return covered, not_covered


def _preflight_report(
    config: Config,
    covered: list[str],
    not_covered: list[gate_result.PreflightUncovered],
    affected: AffectedScope,
    identity: tuple[str, str],
) -> gate_result.PreflightReport:
    uncovered = {entry["id"]: entry["reason"] for entry in not_covered}
    if affected.suite_not_covered_reason is not None:
        for check_id in covered:
            if config.checks[check_id].adapter == AdapterName.PYTHON_TESTS:
                uncovered[check_id] = affected.suite_not_covered_reason
        closures = _requirement_closures(config)
        for check_id in covered:
            if check_id in uncovered:
                continue
            missing = [dep for dep in config.checks if dep in closures[check_id] and dep in uncovered]
            if missing:
                uncovered[check_id] = f"requires uncovered check {', '.join(missing)}"
    measurements = {}
    for check_id in covered:
        if check_id in uncovered:
            continue
        check = config.checks[check_id]
        part = _check_descriptor(check).preflight
        reason = affected.suite_widened_reason if check.adapter == AdapterName.PYTHON_TESTS else None
        measured = "affected" if part == PreflightPart.SCOPED and not affected.widened and reason is None else "tree"
        measurement = gate_result.PreflightCheckMeasurement(
            part=part,
            measured=measured,
        )
        if reason is not None:
            measurement["reason"] = reason
        measurements[check_id] = measurement
    final_not_covered = [
        gate_result.PreflightUncovered(id=check_id, reason=uncovered[check_id])
        for check_id in config.checks
        if check_id in uncovered
    ]
    gate_commit, tools_lock_sha256 = identity
    return gate_result.PreflightReport(
        gate_commit=gate_commit,
        tools_lock_sha256=tools_lock_sha256,
        affected=affected.to_json(),
        affected_files=list(affected.affected_files()),
        checks=measurements,
        not_covered=final_not_covered,
        test_ownership="static_and_map" if affected.map_used else "static",
        widened=affected.widened,
        widened_reason=affected.widened_reason,
    )


def _reconcile_preflight_not_covered(
    config: Config,
    results: list[CheckResult],
    preflight_report: gate_result.PreflightReport | None,
) -> None:
    if preflight_report is None:
        return
    uncovered = {entry["id"]: entry["reason"] for entry in preflight_report["not_covered"]}
    by_id = {result.id: result for result in results}
    for check_id in config.checks:
        if check_id in uncovered:
            continue
        result = by_id.get(check_id)
        if result is None:
            uncovered[check_id] = "not dispatched"
        elif result.outcome == "unsupported" and result.reason == _INVENTORY_SKIP_REASON:
            uncovered[check_id] = _INVENTORY_SKIP_REASON
    preflight_report["not_covered"] = [
        gate_result.PreflightUncovered(id=check_id, reason=uncovered[check_id])
        for check_id in config.checks
        if check_id in uncovered
    ]
    for check_id in uncovered:
        preflight_report["checks"].pop(check_id, None)


def _run_builtins(
    root: Path, config: Config, results: list[CheckResult],
) -> tuple[list[str], dict[str, str], int]:
    inventory, files, classes, code = inventory_check(root, config)
    results.append(inventory)
    results.append(_hygiene_check(root, config))
    return files, classes, code


def _check_command(
    root: Path,
    config: Config,
    results: list[CheckResult],
    *,
    selection: _FinalizeSelection,
) -> tuple[dict[str, str], AffectedScope | None]:
    files, classes, code = _run_builtins(root, config, results)
    if selection.selected is not None and "module-graph" not in selection.selected:
        validate_contract_selection(config, classes)
    affected: AffectedScope | None = None
    graph_cache: GraphCache | None = None
    if selection.scope.name == "preflight":
        graph_cache = _policy_graph_cache(
            root, config, inventory=_InventoryCodes(classes=classes, inventory_code=code),
        )
        changed_paths = selection.scope.changed or ()
        test_map = None
        if selection.test_map_path is not None:
            judged = selection.scope.judged.base
            assert judged is not None
            test_map = read_test_map(
                selection.test_map_path.expanduser(), commit=judged.commit,
                policy_sha256=config.policy_sha256,
            )
        if code == 0:
            suites = [
                config.checks[name] for name in selection.selected or ()
                if config.checks[name].adapter == AdapterName.PYTHON_TESTS
            ]
            affected = plan_preflight(
                PlanInputs(
                    root=root,
                    config=config,
                    inventory_files=files,
                    classes=classes,
                    drivers=language_drivers(),
                    graph_cache=graph_cache,
                    protected_changes=changed_protected_inputs,
                    test_map=test_map,
                    collect_tests=lambda: collect_preflight_tests(root, suites),
                    suite_plugins=preflight_suite_plugins(root, suites),
                    baselines=selection.baselines,
                ),
                changed_paths,
            )
        else:
            affected = AffectedScope(
                changed=tuple(sorted(changed_paths)), dependent=(), owning_tests=(),
            )
    owners = history_owners(config, files, classes) if config.history is not None and code == 0 else {}
    selected_ids = selection.selected
    if affected is not None and affected.suite_not_covered_reason is not None and selected_ids is not None:
        omitted_suites = {
            check_id for check_id in selected_ids
            if config.checks[check_id].adapter == AdapterName.PYTHON_TESTS
        }
        closures = _requirement_closures(config)
        selected_ids = [
            check_id for check_id in selected_ids
            if check_id not in omitted_suites and closures[check_id].isdisjoint(omitted_suites)
        ]
    token = _PRUNE_TARGETS.set(frozenset(_expand_prune_ids(config, selection.prune_ids)))
    try:
        run_policy_checks(
            workspace=CheckInventory(
                root=root, config=config, files=files, classes=classes, inventory_code=code,
                record_test_map=selection.record_test_map,
            ),
            selection=CheckSelectionPlan(
                selected_ids=selected_ids,
                base_override=selection.scope.judged,
                affected=affected,
                graph_cache=graph_cache,
            ),
            results=results,
        )
    finally:
        _PRUNE_TARGETS.reset(token)
    return owners, affected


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
    """Measure advisory findings for the debt and worklist reports."""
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
        if not _advisory_selection(historical, None):
            return []
        parent = first_parent(checkout, sha)
        choice = DiffBaseOverride(base=DiffBase(parent, "parent") if parent is not None else None)
        return advisory_results(checkout, replace(historical, root=checkout), base_override=choice)


def _order_result(
    *, base: DiffBase | None = None, reason: str | None = None,
    bounds: gate_result.BoundChanges | None = None, removed: dict[str, str] | None = None,
    status: Literal["pass", "not_measured"] = "pass",
) -> gate_result.LayerOrderReport:
    bounds = bounds or gate_result.BoundChanges(growth=[], metric_changes=[])
    return gate_result.LayerOrderReport(
        status="fail" if bounds.growth else status, base=base.measurement() if base is not None else None,
        reason=reason, growth=bounds.growth,
        removed_checks=[f"{name} ({detail})" for name, detail in (removed or {}).items()],
        metric_changes=bounds.metric_changes,
    )


def _layer_comparison_failed(order: gate_result.LayerOrderReport) -> bool:
    return order["status"] == "fail" or (order["reason"] is not None and order["base"] is not None)


def _compare_layer_order(
    root: Path, base: DiffBase, config: Config, baselines: gate_result.Baselines,
) -> gate_result.LayerOrderReport:
    if not revision_has_policy(root, base.commit):
        return _order_result(base=base)
    removed: dict[str, str] = {}
    try:
        with revision_staging_area() as temporary:
            _, previous, _, removed = read_revision_config(
                root, base.commit, temporary,
                view=RevisionPolicyView(sha=base.commit, mode="layer_order"),
            )
            stored = gate_result.baseline_entries(previous)
            bounds = gate_result.compare_layer_bounds(previous, stored, config, baselines)
    except GateError as error:
        if isinstance(error, RevisionPolicyError):
            removed = error.removed_checks
        return _order_result(base=base, reason=str(error), removed=removed, status="not_measured")
    return _order_result(base=base, bounds=bounds, removed=removed)


def _has_debt_checks(config: Config) -> bool:
    return any(check.baseline is not None or check.enforcement == "advisory"
               for check in config.checks.values())


def _layer_comparison_base(
    root: Path, config: Config, baselines: gate_result.Baselines | None, choice: DiffBaseOverride,
) -> DiffBase | gate_result.LayerOrderReport:
    base, unavailable = layer_diff_base(root, choice)
    if base is None:
        return _order_result(reason=unavailable if _has_debt_checks(config) else None)
    if baselines is None:
        return _order_result(base=base, reason="candidate baselines are invalid")
    return base


def _attach_run_measurements(
    root: Path,
    document: gate_result.RunDocument,
    results: list[CheckResult],
    *,
    selection: _RunSelection,
) -> None:
    revision = document["revision"]
    base = gate_result.change_cost_base(selection.scope)
    if base is not None:
        document["change_cost"] = measure_change_cost(root, base, revision)
    if selection.json_output or selection.map_requested:
        document["worklist_churn"] = gate_result.measure_worklist_churn(root, revision, results)


def _run_check_engine(
    root: Path,
    config: Config,
    *,
    selection: _RunSelection,
    results: list[CheckResult],
) -> tuple[int, gate_result.RunDocument]:
    requested = selection.requested
    scope = selection.scope
    problem = _prune_request_problem(config, requested)
    if problem is not None:
        code, document = _prune_option_error(config, requested, problem)
        gate_result.add_scope(document, scope)
        return code, document
    preflight = scope.name == "preflight"
    identity = gate_result.preflight_identity(default_lock_path()) if preflight else None
    selected: list[str] | None
    only_selected: list[str] | None
    not_covered: list[gate_result.PreflightUncovered] = []
    if preflight:
        selected, not_covered = _preflight_selection(root, config)
        only_selected = None
    else:
        selected = _selected_check_ids(config, selection.only_ids)
        only_selected = selected
    scope.judged.pin(root, _policy_diff_references(config, selected))
    day = datetime.date.today()
    scope.evaluation_date = day.isoformat()
    token = RUN_DATE.set(day)
    try:
        with _check_output(json_output=selection.json_output):
            baselines = None
            with contextlib.suppress(GateError):
                baselines = gate_result.baseline_entries(config)
            comparison = _layer_comparison_base(root, config, baselines, scope.judged)
            if isinstance(comparison, DiffBase):
                assert baselines is not None
                order = _compare_layer_order(root, comparison, config, baselines)
            else:
                order = comparison
            finalize_selection = _FinalizeSelection(
                prune_ids=requested,
                selected=selected,
                only_selected=only_selected,
                scope=scope,
                baselines=baselines,
                layer_order=order,
                record_test_map=selection.record_test_map,
                test_map_path=selection.test_map_path,
            )
            owners, affected = _check_command(root, config, results, selection=finalize_selection)
            if preflight:
                assert selected is not None and affected is not None and identity is not None
                preflight_report = _preflight_report(config, selected, not_covered, affected, identity)
                _reconcile_preflight_not_covered(config, results, preflight_report)
                finalize_selection = replace(
                    finalize_selection,
                    preflight=preflight_report,
                )
            _assign_causes(config, results)
            partial = only_selected is not None
            obligations = gate_result.obligations(config, results, partial=partial, preflight=preflight)
            decision, configuration_error = _check_decision(
                results, obligations, partial=partial, preflight=preflight,
            )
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
            document["history"] = measure_history(
                root, config.history, document["revision"], results, owners=owners,
            )
            _attach_run_measurements(root, document, results, selection=selection)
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
    if selection.scope.judged.error is not None and order["reason"] is not None:
        document["decision"] = "error"
        document["error"] = order["reason"]
        return 2
    if _layer_comparison_failed(order):
        document["decision"] = "rejected"
        return 1
    return code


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


def _check_selection(root: Path, options: CheckOptions) -> _RunSelection:
    requested = options.prune_ids or []
    scope = _check_scope(
        root, options.scope, options.only_ids, requested, recording=options.record is not None,
    )
    is_preflight = scope.name == "preflight"
    return _RunSelection(
        requested=requested, only_ids=options.only_ids, scope=scope,
        json_output=options.json_output, map_requested=options.map_path is not None,
        record_test_map=options.test_map_path is not None and not is_preflight,
        test_map_path=options.test_map_path if is_preflight else None,
    )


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
    if code == 2:
        document["prune"]["reason"] = document.get(_RUN_ERROR_FIELD, "check failed")
        return code
    if document["decision"] == "blocked":
        document["prune"]["reason"] = "protected inputs were not authorized"
        return code
    order = document["layer_order"]
    publication = _PrunePublication(writes=[], trust=completion.trust, entries={})
    with _check_output(json_output=completion.json_output):
        if _layer_comparison_failed(order):
            document["prune"]["reason"] = "layer order unavailable or refused"
            return code
        document["prune"] = _write_requested_prunes(config, requested, results, publication=publication)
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


def _record_ratchet(check: CheckDef, result: CheckResult, reason: str) -> list[BaselineEntry]:
    if result.ratchet is None:
        raise GateError(f"{check.id}: missing ratchet measurement")
    descriptor = check.descriptor
    assert descriptor is not None
    try:
        return recorded_entries(result.ratchet, reason, extras=descriptor.extras)
    except GateError as error:
        raise GateError(f"{check.id}: {error}") from error


def _require_recordable_result(result: CheckResult) -> None:
    if not result.completed_with_verdict():
        raise GateError(f"{result.id}: incomplete measurement ({result.outcome})")
    for finding in result.findings:
        if isinstance(finding, dict) and (rule := finding.get("rule")) in MODULE_CONTRACT_RULES:
            raise GateError(f"{result.id}: module contract rule {rule!r} cannot be recorded in a baseline")


def _recordable_check(check: CheckDef | None, result: CheckResult) -> CheckDef | None:
    _require_recordable_result(result)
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
    code: int,
) -> int:
    layer, reason = request
    record = gate_result.RecordReport(layer=layer, entries={}, reason=None)
    document["record"] = record
    if code == 2:
        record["reason"] = document["error"]
        return code
    try:
        candidates = _record_candidates(config, layer, reason, results)
        _write_recorded(config, results, candidates)
    except (GateError, OSError, UnicodeError) as error:
        record["reason"] = str(error)
        print(f"check: record {layer}: {error}", file=sys.stderr)
        return 1
    record["entries"] = {identifier: len(entries) for identifier, entries in candidates.items()}
    return 0


def _publish_check_map(document: gate_result.RunDocument, path: str | None) -> None:
    if path is not None:
        snapshot = gate_result.project_repository_map(
            json.dumps(document, allow_nan=False), DECISION_MESSAGES, adapters=ADAPTERS,
        )
        gate_result.write_repository_map(path, snapshot)


def _publish_test_map(
    root: Path, config: Config, path: Path, commit: str, results: list[CheckResult],
) -> None:
    actual = map_revision(root, path)
    if commit != actual:
        raise UsageError(f"--test-map {path}: commit: expected {commit!r}, got {actual!r}")
    recorded = [row for row in results if row.recorded_test_functions]
    if not recorded:
        raise UsageError(f"--test-map {path}: expected a completed pytest suite, got no function records")
    missing = [row for row in recorded if row.test_functions is None or row.test_inputs is None]
    if missing:
        details = ", ".join(f"{row.id} ({row.outcome})" for row in missing)
        raise UsageError(
            f"--test-map {path}: expected function records from every recorded pytest suite, "
            f"missing {details}"
        )
    function_parts = [row.test_functions for row in recorded if row.test_functions is not None]
    input_parts = [row.test_inputs for row in recorded if row.test_inputs is not None]
    suite_input_parts = [row.suite_inputs for row in recorded]
    try:
        tests = merge_test_functions(function_parts)
        inputs = merge_test_inputs(input_parts)
        suite_inputs = merge_suite_inputs(suite_input_parts)
    except ValueError as error:
        raise UsageError(f"--test-map {path}: {error}") from error
    if config.policy_sha256 is None:
        raise UsageError(f"--test-map {path}: expected the loaded policy SHA-256, got no digest")
    write_test_map(
        path,
        commit=commit,
        policy_sha256=config.policy_sha256,
        tests=tests,
        inputs=inputs,
        suite_inputs=suite_inputs,
    )


def command_check(
    root: Path,
    config: Config,
    *,
    trust: Trust | None = None,
    options: CheckOptions = _DEFAULT_CHECK_OPTIONS,
) -> int:
    """Run policy checks and publish the chosen report, returning the corresponding process status."""
    selection = _check_selection(root, options)
    test_map = options.test_map_path if selection.record_test_map else None
    map_commit = map_revision(root, test_map) if test_map is not None else None
    json_output = selection.json_output
    record = options.record
    results: list[CheckResult] = []
    notices: list[str] = []
    with _check_trust(trust) as activation:
        with activation:
            catalog = load_guidance(ADAPTERS)
            code, document = _run_check_engine(root, config, selection=selection, results=results)
        if trust is not None:
            code, document = trust.finish(code, document, notices=notices)
    document["guidance"] = run_guidance(catalog, (row["adapter"] for row in document["checks"]))
    if record is None:
        code = _finish_prune(
            config,
            selection.requested,
            results,
            document,
            completion=_PruneCompletion(
                code=code, json_output=json_output, trust=trust,
            ),
        )
    else:
        code = _finish_record(config, record, results, document, code=code)
    if code == 0 and test_map is not None:
        assert map_commit is not None
        _publish_test_map(root, config, test_map, map_commit, results)
    _publish_check_map(document, options.map_path)
    _publish_check(document, results, notices, json_output=json_output)
    return code
