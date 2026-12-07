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
from dataclasses import dataclass, field, replace
from functools import partial
from itertools import groupby
from pathlib import Path, PurePosixPath
from types import FrameType
from typing import Final, Literal, TextIO, TypedDict

from . import gate_result as gate_result
from . import runner
from .adapter_core import AdapterContext
from .adapters import (
    ADAPTERS,
    AdapterDescriptor,
    GraphCache,
    adapter_for,
    bounded_graph_report,
    check_descriptor,
    empty_class_selection,
    language_drivers,
    measure_change_cost,
    measure_history,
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
    partition_languages,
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
from .graph_evidence import GRAPH_EDGES_FIELD, GRAPH_MODULES_FIELD
from .guidance import Guidance, fix_lines, load_guidance, run_guidance
from .json_input import array, mapping, optional_field
from .json_input import field as json_field
from .policy import (
    HYGIENE,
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
    BLOCKED,
    COMPLETED,
    EXECUTION_ERROR,
    REJECTED,
    CheckDeadline,
    RunTimeoutError,
    check_deadline,
    execution_outcome,
    make_directories_writable,
    publication_directory,
    temporary_directory,
)
from .tools import TOOL_RESOLUTIONS, ResolvedTool, default_lock_path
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
_PARTIAL: Final = "partial"
_PREFLIGHT: Final = "preflight"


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


def _empty_class_result(context: AdapterContext, descriptor: AdapterDescriptor) -> CheckResult | None:
    check = context.check
    budget = descriptor.budget_seconds(check.spec)
    empty = empty_class_selection(context)
    if empty is None:
        return None
    names, detail = empty
    reason = f"0 files (no files selected, classes: {format_class_names(names)})"
    if detail:
        reason = f"{reason}. {detail}"
        if descriptor.coverage_scored_functions:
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


@dataclass(frozen=True, kw_only=True)
class _CheckDestination:
    prefix: str
    evidence_dir: Path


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


_GATE_SOURCE: Final = Path(__file__).parent
_GATE_CHECKOUT: Final = Path(__file__).parents[1]


@dataclass(frozen=True, kw_only=True)
class _ChangedOnly:
    """Narrow a preflight to the changed paths: file-local checks measure only them, and suite checks
    run only the tests that reach them through the module graph."""
    checks: tuple[str, ...]
    paths: frozenset[str]
    root: Path = Path()
    suites: dict[str, tuple[str, ...]] = field(default_factory=dict)
    graph: str = ""
    order: tuple[str, ...] = ()
    report: gate_result.PreflightReport | None = None
    runs: dict[str, Callable[[AdapterContext], CheckResult]] = field(default_factory=dict)

    def files(self, check: CheckDef, files: list[str]) -> list[str]:
        """Return the inventory files the check measures."""
        if check.id not in self.checks:
            return files
        return [path for path in files if path in self.paths]

    def descriptor(self, check_id: str, descriptor: AdapterDescriptor) -> AdapterDescriptor:
        """Return the descriptor whose run measures the check, on selected tests when the plan chose them."""
        run = self.runs.get(check_id)
        return descriptor if run is None else replace(descriptor, run=run)

    def widen(self, check_id: str, reason: str) -> None:
        """Record in policy order that the check measures its whole scope, and why."""
        assert self.report is not None
        widened = self.report["widened"]
        widened.append(gate_result.PreflightWidened(id=check_id, reason=reason))
        widened.sort(key=lambda row: self.order.index(row["id"]))

    def select(self, check_id: str, completed: dict[str, CheckResult]) -> None:
        """Choose the tests a suite check runs from the graph measured before it, or widen it with reasons."""
        if check_id not in self.suites:
            return
        reach = _GraphReach(self.graph, completed)
        reasons = self.suites[check_id] or reach.gaps(self.root, self.paths)
        if reasons:
            self.widen(check_id, "; ".join(reasons))
            return
        self.runs[check_id] = partial(self._run_selection, reached=reach.reached(self.paths))

    def _run_selection(self, context: AdapterContext, *, reached: frozenset[str]) -> CheckResult:
        descriptor = check_descriptor(context.check)
        assert descriptor.run_selection is not None and descriptor.run is not None and self.report is not None
        outcome = descriptor.run_selection(context, reached)
        if isinstance(outcome, str):
            self.widen(context.check.id, outcome)
            return descriptor.run(context)
        selected = gate_result.PreflightSelected(id=context.check.id, files=outcome.files)
        self.report["selected"].append(selected)
        return outcome.result


_NO_NARROWING: Final = _ChangedOnly(checks=(), paths=frozenset())


@dataclass(frozen=True, kw_only=True)
class _CheckExecution:
    prior: dict[str, CheckResult] = field(default_factory=dict)
    base_override: DiffBaseOverride | None = None
    graph_cache: GraphCache | None = None
    changed_only: _ChangedOnly = _NO_NARROWING


_DEFAULT_CHECK_EXECUTION = _CheckExecution()


@dataclass(frozen=True, kw_only=True)
class _DispatchDependencies:
    diff: DiffBaseOverride
    graph_cache: GraphCache
    changed_only: _ChangedOnly


@dataclass(frozen=True)
class _GraphReach:
    """Read a module graph check's result among a run's results to find what reaches the changed paths."""
    check_id: str
    completed: dict[str, CheckResult]

    def gaps(self, root: Path, changed: frozenset[str]) -> list[str]:
        """Name why the graph cannot select tests: no extraction, unresolved imports, reader refusals or a
        changed path that is not a module."""
        result = self.completed[self.check_id]
        measurement = result.measurement or {}
        if GRAPH_MODULES_FIELD not in measurement:
            return [f"the module graph check {self.check_id} did not extract the graph: {result.reason}"]
        if measurement.get("unresolved") or measurement.get("reader_refusals"):
            return [f"the module graph check {self.check_id} has unresolved imports or reader refusals"]
        return self.missing(root, changed)

    def missing(self, root: Path, changed: frozenset[str]) -> list[str]:
        """Name each changed path that is not a module in the complete graph, and whether it was deleted."""
        measurement = self.completed[self.check_id].measurement
        assert measurement is not None
        rows = array(measurement[GRAPH_MODULES_FIELD], GRAPH_MODULES_FIELD)
        modules = {json_field(row, str, GRAPH_MODULES_FIELD) for row in rows}
        return [
            f"changed path {path} no longer exists" if not os.path.lexists(root / path)
            else f"changed path {path} is not a module in the graph"
            for path in sorted(changed - modules)
        ]

    def reached(self, changed: frozenset[str]) -> frozenset[str]:
        """Return the changed paths and every module that transitively imports one through the edges."""
        measurement = self.completed[self.check_id].measurement
        assert measurement is not None
        importers: dict[str, set[str]] = {}
        for row in array(measurement[GRAPH_EDGES_FIELD], GRAPH_EDGES_FIELD):
            edge = mapping(row, GRAPH_EDGES_FIELD)
            target = json_field(edge["target"], str, "target")
            importers.setdefault(target, set()).add(json_field(edge["source"], str, "source"))
        reached = set(changed)
        pending = list(changed)
        while pending:
            for source in importers.get(pending.pop(), set()) - reached:
                reached.add(source)
                pending.append(source)
        return frozenset(reached)


@dataclass(frozen=True, kw_only=True)
class _InventoryCodes:
    classes: dict[str, str]
    inventory_code: int


@dataclass(frozen=True, kw_only=True)
class _PolicySelection:
    selected_checks: list[CheckDef]
    base_override: DiffBaseOverride | None
    changed_only: _ChangedOnly | None = None


@dataclass(frozen=True, kw_only=True)
class CheckSelectionPlan:
    """Choose the check IDs, comparison base and any checks measured on changed paths only."""
    selected_ids: list[str] | None = None
    base_override: DiffBaseOverride | None = None
    changed_only: _ChangedOnly | None = None


_DEFAULT_CHECK_SELECTION_PLAN = CheckSelectionPlan()


@dataclass(frozen=True, kw_only=True)
class _ResultEvidence:
    decision: str
    results: list[CheckResult]
    obligations: list[gate_result.Obligation]


@dataclass(frozen=True, kw_only=True)
class _FinalizeSelection:
    prune_ids: list[str]
    selected: list[str] | None
    scope: CheckScope
    baselines: gate_result.Baselines | None
    layer_order: gate_result.LayerOrderReport
    preflight: gate_result.PreflightReport | None = None
    changed_only: _ChangedOnly | None = None

    @property
    def unevaluated(self) -> str | None:
        """Name the run kind whose obligations stay unevaluated, or None for a complete run."""
        if self.preflight is not None:
            return _PREFLIGHT
        return _PARTIAL if self.selected is not None else None


@dataclass(frozen=True, kw_only=True)
class _RunSelection:
    requested: list[str]
    only_ids: list[str] | None
    scope: CheckScope
    json_output: bool
    map_requested: bool = False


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
    progress: bool = False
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
    result = _empty_class_result(context, descriptor)
    return descriptor.run(context) if result is None else result


def _measure_baseline(context: AdapterContext, descriptor: AdapterDescriptor) -> CheckResult:
    check = context.check
    try:
        entries = load_check_baseline(check)
    except GateError:
        return _measure_adapter(context, descriptor)
    selected, _ = select_files(context.config, check, context.files, context.classes)
    scope = baseline_scope(context.root, descriptor, entries, set(selected))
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


def _selected_languages(context: AdapterContext) -> dict[str | None, list[str]]:
    selected, _ = select_files(context.config, context.check, context.files, context.classes)
    classes = context.classes
    if isinstance(classes, InventoryClasses):
        return partition_languages({
            path: classes.languages.get(path) for path in selected if path not in classes.deferred_links
        })
    sources = source_languages(context.root, selected, context.config, classes)
    return partition_languages(sources)


class _MissingReader(TypedDict):
    language: str | None
    driver: str
    paths: list[str]


def _unknown_language_reason(paths: list[str]) -> str:
    limit = 10
    preview = ", ".join(paths[:limit])
    if len(paths) > limit:
        preview += f" and {len(paths) - limit} more"
    return f"{len(paths)} files: {preview}"


def _report_missing_readers(context: AdapterContext, descriptor: AdapterDescriptor) -> list[_MissingReader]:
    rule = descriptor.profile_rule
    driver = rule.driver
    if driver is None:
        return []
    read_languages = descriptor.read_languages or _selected_languages
    paths_by_language = read_languages(context)
    missing: list[_MissingReader] = []
    for name in sorted(paths_by_language, key=lambda name: (name is None, str(name))):
        paths = list(paths_by_language[name])
        if name is None:
            label, reason = "unknown language", _unknown_language_reason(paths)
        elif not rule.supports(name, context.language_drivers):
            label, reason = name, f"no {driver} reader"
        else:
            continue
        print(f"{context.prefix}: {label}: not measured ({reason})", file=sys.stderr)
        missing.append(_MissingReader(language=name, driver=driver, paths=paths))
    return missing


def _report_source_gaps(context: AdapterContext, descriptor: AdapterDescriptor) -> list[_MissingReader]:
    gaps = descriptor.source_gaps(context) if descriptor.source_gaps is not None else ()
    for gap in gaps:
        print(f"{context.prefix}: {gap.suite}: not measured (no {gap.driver})", file=sys.stderr)
    return [
        _MissingReader(language=gap.language, driver=gap.driver, paths=list(gap.paths)) for gap in gaps
    ]


def _adapter_runner(
    check: CheckDef,
    descriptor: AdapterDescriptor,
    *,
    workspace: _CheckWorkspace,
    execution: _CheckExecution,
    destination: _CheckDestination,
) -> CheckResult:
    effective = replace(check, descriptor=descriptor)
    narrowing = execution.changed_only
    files = narrowing.files(check, workspace.files)
    context = AdapterContext(
        workspace.root,
        workspace.config,
        effective,
        files,
        workspace.classes,
        destination.prefix,
        execution.prior,
        destination.evidence_dir,
        execution.base_override,
        inventory_files=workspace.files,
        language_drivers=language_drivers(),
        graph_cache=execution.graph_cache,
    )
    use_tree_baseline = check.baseline is not None and descriptor.measures == "tree"
    measure = _measure_baseline if use_tree_baseline else _measure_adapter
    result = measure(context, narrowing.descriptor(check.id, descriptor))
    missing_readers = [
        *_report_missing_readers(context, descriptor), *_report_source_gaps(context, descriptor),
    ]
    if missing_readers:
        evidence = measurement_payload({"missing_readers": missing_readers})
        result.measurement = {**(result.measurement or {}), **evidence}
    result.enforcement = check.enforcement
    result.reports_function_measurements = descriptor.reports_function_measurements
    result.coverage_scored_functions = descriptor.coverage_scored_functions
    return result


def _run_check(
    check: CheckDef,
    *,
    workspace: _CheckWorkspace,
    execution: _CheckExecution = _DEFAULT_CHECK_EXECUTION,
    destination: _CheckDestination,
) -> CheckResult:
    descriptor = check_descriptor(check)
    deadline: CheckDeadline
    with check_deadline(check.id, time.monotonic(), descriptor.budget_seconds(check.spec)) as deadline:
        start = deadline.started
        result = _adapter_runner(
            check,
            descriptor,
            workspace=workspace,
            execution=execution,
            destination=destination,
        )
    result.duration_seconds = time.monotonic() - start
    return result


def _check_budget(check: CheckDef) -> int:
    return check_descriptor(check).budget_seconds(check.spec)


def _skipped(check: CheckDef) -> CheckResult:
    descriptor = check_descriptor(check)
    return check_result(
        replace(check, descriptor=descriptor), None, "unsupported",
        execution=EXECUTION_ERROR, budget_seconds=descriptor.budget_seconds(check.spec),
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
            root=workspace.root, config=workspace.config, files=workspace.files, classes=workspace.classes
        ),
        execution=_CheckExecution(
            prior=prior, base_override=dependencies.diff, graph_cache=dependencies.graph_cache,
            changed_only=dependencies.changed_only,
        ),
        destination=_CheckDestination(prefix=prefix, evidence_dir=evidence_dir),
    )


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


class CheckProgress:
    """Write and time progress events from the parent process."""

    def __init__(self, *, enabled: bool) -> None:
        self._enabled = enabled
        self._pending: dict[str, float | None] | None = None

    def _write(self, event: str, **fields: str | int | float | list[str]) -> None:
        sys.stderr.write(f"qg-progress {json.dumps({'event': event, **fields})}\n")
        sys.stderr.flush()

    def plan(self, identifiers: list[str]) -> None:
        """Announce the planned check IDs and initialize their timing."""
        if self._enabled:
            self._pending = dict.fromkeys(identifiers)
            self._write("plan", total=len(identifiers), checks=identifiers)

    def start(self, *identifiers: str) -> None:
        """Announce the first start of each given check."""
        if self._pending is not None:
            for identifier in identifiers:
                if self._pending[identifier] is None:
                    self._pending[identifier] = time.monotonic()
                    self._write("start", check=identifier)

    def _complete(self, identifier: str, state: str) -> None:
        assert self._pending is not None
        started = self._pending.pop(identifier)
        assert started is not None
        self._write("done", check=identifier, state=state, seconds=time.monotonic() - started)

    def done(self, result: CheckResult) -> None:
        """Report the completed check's state and elapsed time."""
        if self._pending is not None:
            state = "not measured"
            if result.completed_with_verdict() or result.outcome == NOT_APPLICABLE:
                state = result.outcome.replace("_", " ")
            self._complete(result.id, state)

    def end(self, decision: str) -> None:
        """Close pending checks as unmeasured and report the run decision."""
        if self._pending is not None:
            for identifier in tuple(self._pending):
                self.start(identifier)
                self._complete(identifier, "not measured")
            self._write("end", decision=decision)


_NO_PROGRESS = CheckProgress(enabled=False)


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
        self.dependencies.graph_cache.clear()
        for check in unit:
            visible = (self.closures[check.id] | {INVENTORY}).intersection(self.completed)
            prior = {identifier: self.completed[identifier] for identifier in visible}
            self.dependencies.changed_only.select(check.id, self.completed)
            outcome = _run_selected_check(
                check,
                self.directory,
                prior,
                workspace=self.workspace,
                dependencies=self.dependencies,
            )
            self.completed[check.id] = outcome
            yield outcome

    def discard(self, unit: _Unit) -> None:
        for check in unit:
            path = self.directory / check.id
            if path.exists():
                make_directories_writable(path)
                shutil.rmtree(path)


def _unit_runs_alone(unit: _Unit) -> bool:
    return any(check_descriptor(check).runs_suite for check in unit)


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
    groups = groupby(checks, lambda check: True if check_descriptor(check).read_only_graph else check.id)
    units = (tuple(group) for _, group in groups)
    for alone, group in groupby(units, _unit_runs_alone):
        if alone:
            yield from ([unit] for unit in group)
        else:
            yield from _independent_batches(group, closures)


def _worker_jobs(batch: list[_Unit], progress: CheckProgress) -> Iterator[tuple[str, _Unit]]:
    for unit in batch:
        progress.start(*(check.id for check in unit))
        yield unit[0].id, unit


def _dispatch_workers(
    dispatch: _ConfiguredDispatch, batch: list[_Unit], results: list[CheckResult], progress: CheckProgress,
) -> int:
    stdout_name: _StreamName = "stderr" if sys.stdout is sys.stderr else "stdout"
    execute = partial(_measure_unit_in_worker, dispatch=dispatch, stdout_name=stdout_name)
    with check_deadline(batch[0][0].id, time.monotonic(), 0.0) as deadline:
        deadline.step = "concurrent batch"
        with runner.concurrent_workers(_worker_jobs(batch, progress), execute) as deliveries:
            for index, delivery in enumerate(deliveries):
                if delivery.results is None:
                    return index
                deadline.check = batch[min(index + 1, len(batch) - 1)][0].id
                for result in delivery.results:
                    progress.done(result)
                delivery.replay()
                _merge_tool_resolutions(delivery.resolutions)
                results.extend(delivery.results)
                dispatch.completed.update({result.id: result for result in delivery.results})
    return len(batch)


def _dispatch_in_process(
    dispatch: _ConfiguredDispatch, unit: _Unit, results: list[CheckResult], progress: CheckProgress,
) -> None:
    progress.start(*(check.id for check in unit))
    for result in dispatch.measure(unit):
        progress.done(result)
        results.append(result)


def _dispatch_batch(
    dispatch: _ConfiguredDispatch, batch: list[_Unit], results: list[CheckResult], progress: CheckProgress,
) -> None:
    while runner.CHECK_POOL > 1 and len(batch) > 1:
        delivered = _dispatch_workers(dispatch, batch, results, progress)
        if delivered == len(batch):
            return
        failed, *batch = batch[delivered:]
        dispatch.discard(failed)
        _dispatch_in_process(dispatch, failed, results, progress)
        for unit in batch:
            dispatch.discard(unit)
    for unit in batch:
        _dispatch_in_process(dispatch, unit, results, progress)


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
    graph_cache = _policy_graph_cache(
        workspace.root,
        workspace.config,
        inventory=_InventoryCodes(classes=workspace.classes, inventory_code=workspace.inventory_code),
    )
    return _ConfiguredDispatch(
        directory, workspace,
        _DispatchDependencies(
            diff=base_override, graph_cache=graph_cache, changed_only=selection.changed_only or _NO_NARROWING,
        ),
        {result.id: result for result in results if result.id == INVENTORY},
        _requirement_closures(workspace.config),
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
    progress: CheckProgress = _NO_PROGRESS,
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
                selected_checks=selected_checks, base_override=selection.base_override,
                changed_only=selection.changed_only,
            ),
            results=results,
        )
        for batch in _policy_batches(selected_checks, dispatch.closures):
            _dispatch_batch(dispatch, batch, results, progress)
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
    if check_descriptor(check).sampled:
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
        entries = pruned_entries(ratchet, sampled=check_descriptor(check).sampled)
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
    selection: _FinalizeSelection,
    prune: gate_result.PruneReport,
) -> gate_result.RunDocument:
    document = gate_result.run_document(root, config.policy_sha256)
    document.update(gate_result.RunDocument(
        decision=evidence.decision,
        state=_state_decision(config, evidence.results, unevaluated=selection.unevaluated),
        classes={
            name: {"code": item.code, "checks": list(item.checks), "description": item.description}
            for name, item in config.classes.items()
        },
        checks=[result.to_json() for result in evidence.results],
        obligations=[item.to_json() for item in evidence.obligations],
        prune=prune,
    ))
    if selection.preflight is not None:
        document[_PREFLIGHT] = selection.preflight
    elif selection.selected is not None:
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
    _PARTIAL: "check: partial run passed",
    _PREFLIGHT: "check: preflight passed",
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
    if decision == REJECTED:
        _print_failing_layers(document)
    if notices:
        print(*notices, sep="\n", file=sys.stderr)
    elif decision == EXECUTION_ERROR:
        print(f"check: error: {document.get(EXECUTION_ERROR)}", file=sys.stderr)
    elif decision == REJECTED:
        print(
            *_rejection_lines(results, obligations, document["guidance"], layer_failed=layer_failed),
            sep="\n", file=sys.stderr,
        )
    else:
        _print_pass_summary(decision, results)


def _decision_exit_code(decision: str, prune_ids: list[str], prune: gate_result.PruneReport) -> int:
    if decision == EXECUTION_ERROR:
        return 2
    if decision not in DECISION_MESSAGES:
        return 1
    return 1 if prune_ids and not prune["performed"] else 0


def _check_decision(
    results: list[CheckResult],
    obligations: list[gate_result.Obligation],
    *, unevaluated: str | None,
) -> tuple[str, str | None]:
    for result in results:
        if result.configuration_error:
            return EXECUTION_ERROR, result.reason
    if any(result.execution == "not_run" for result in results):
        return REJECTED, None
    return gate_result.decision(results, obligations, unevaluated=unevaluated), None


def _state_decision(config: Config, results: list[CheckResult], *, unevaluated: str | None) -> str:
    state_results = [
        result for result in results
        if result.kind != "check" or not check_descriptor(config.checks[result.id]).change_check
    ]
    obligations = gate_result.obligations(config, state_results, unevaluated=unevaluated)
    state, _ = _check_decision(state_results, obligations, unevaluated=unevaluated)
    return state


def _full_measurement_reason(result: CheckResult, config: Config) -> str | None:
    if result.execution == "not_run" or result.outcome == NOT_APPLICABLE:
        return None
    check = config.checks.get(result.id)
    descriptor = check_descriptor(check) if check is not None else adapter_for(result.adapter)
    return descriptor.full_measurement_reason if descriptor is not None else None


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


def _bounded_results(results: list[CheckResult], scope: CheckScope, config: Config) -> None:
    for result in results:
        reason = _full_measurement_reason(result, config)
        if reason:
            scope.reasons.append(f"{result.id}: {reason}")
        descriptor = adapter_for(result.adapter)
        if descriptor is not None and descriptor.read_only_graph:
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
        _bounded_results(evidence.results, scope, config)
    document = _result_document(
        root,
        config,
        evidence=evidence,
        selection=selection,
        prune=prune_document,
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


def _preflight_gap(descriptor: AdapterDescriptor, uncovered: list[str]) -> str | None:
    if descriptor.needs_suite_evidence:
        return "requires suite evidence"
    if descriptor.runs_suite and descriptor.run_selection is None:
        return "runs a test suite"
    if uncovered:
        return f"requires uncovered check {', '.join(uncovered)}"
    return None


def _relative_path(root: Path, path: Path) -> str | None:
    if not path.is_relative_to(root) or path == root:
        return None
    return path.relative_to(root).as_posix()


def _changed_input_reasons(
    root: Path, inputs: Iterable[tuple[str, Path]], changed: frozenset[str],
) -> list[str]:
    """Name each changed path that is, or lies under, a labelled absolute input below the repository root."""
    root = root.resolve()
    watched = dict.fromkeys((label, _relative_path(root, path)) for label, path in inputs)
    return [
        f"{label} {path} changed"
        for label, prefix in watched if prefix is not None
        for path in sorted(changed) if PurePosixPath(path).is_relative_to(prefix)
    ]


def _baseline_inputs(check: CheckDef) -> list[tuple[str, Path]]:
    """Watch a declared baseline both as its own path and as the target it resolves to."""
    if check.baseline is None:
        return []
    declared = check.baseline.parent.resolve() / check.baseline.name
    return [("its baseline", declared), ("its baseline", check.baseline.resolve())]


def _expired_entry_reasons(check: CheckDef, day: datetime.date) -> list[str]:
    """Name the check's baseline entries whose expiry date is before DAY, or why they cannot be read."""
    try:
        entries = load_check_baseline(check)
    except GateError as error:
        return [f"its baseline could not be read: {error}"]
    return [
        f"its baseline entry {entry.subject} expired on {entry.expires.isoformat()}"
        for entry in entries if entry.expires is not None and entry.expires < day
    ]


def _shared_inputs(config: Config) -> list[tuple[str, Path]]:
    """Label the inputs every preflight narrowing depends on: the policy, tool lock and gate itself."""
    return [
        ("the policy file", config.path.resolve()),
        ("the tool lock", default_lock_path().resolve()),
        ("the gate source", _GATE_SOURCE.resolve()),
        ("the gate checkout", _GATE_CHECKOUT.resolve()),
    ]


def _graph_order_gap(graph: str, suite: str, order: list[str]) -> list[str]:
    """Name why the policy's order leaves no module graph result to select the suite's tests from."""
    if not graph:
        return ["the policy has no module graph check that a preflight runs"]
    if order.index(graph) > order.index(suite):
        return [f"the policy orders the module graph check {graph} after {suite}"]
    return []


def _suite_plan(root: Path, config: Config, covered: list[str], narrowed: _ChangedOnly) -> _ChangedOnly:
    """Name the covered suite checks with the static reasons each runs whole, and the graph check that
    selects their tests."""
    checks = config.checks
    graph = next(
        (check_id for check_id in covered if check_descriptor(checks[check_id]).read_only_graph), "",
    )
    inputs = _changed_input_reasons(root, _shared_inputs(config), narrowed.paths)
    suites = {
        check_id: (*inputs, *_graph_order_gap(graph, check_id, list(checks)))
        for check_id in covered if check_descriptor(checks[check_id]).runs_suite
    }
    return replace(narrowed, root=root, suites=suites, graph=graph)


def _changed_only_plan(
    root: Path, config: Config, covered: list[str], scope: CheckScope, day: datetime.date,
) -> tuple[_ChangedOnly, list[gate_result.PreflightWidened]]:
    """Choose the covered file-local checks a preflight measures on the changed paths only."""
    changed = scope.changed
    assert changed is not None
    shared = _shared_inputs(config)
    narrowed: list[str] = []
    widened: list[gate_result.PreflightWidened] = []
    for check_id in covered:
        check = config.checks[check_id]
        if not check_descriptor(check).file_local:
            continue
        reasons = [
            *_changed_input_reasons(root, [*shared, *_baseline_inputs(check)], changed),
            *_expired_entry_reasons(check, day),
        ]
        if reasons:
            widened.append(gate_result.PreflightWidened(id=check_id, reason="; ".join(reasons)))
        else:
            narrowed.append(check_id)
    return _ChangedOnly(checks=tuple(narrowed), paths=changed), widened


def _preflight_plan(
    root: Path, config: Config, scope: CheckScope, day: datetime.date,
) -> tuple[list[str], gate_result.PreflightReport, _ChangedOnly]:
    """Split the policy's checks into those a preflight runs and those it names as not covered."""
    closures = _requirement_closures(config)
    covered: list[str] = []
    not_covered: list[gate_result.PreflightUncovered] = []
    for check_id, check in config.checks.items():
        uncovered = [row["id"] for row in not_covered if row["id"] in closures[check_id]]
        reason = _preflight_gap(check_descriptor(check), uncovered)
        if reason is None:
            covered.append(check_id)
        else:
            not_covered.append(gate_result.PreflightUncovered(id=check_id, reason=reason))
    changed_only, widened = _changed_only_plan(root, config, covered, scope, day)
    report = gate_result.PreflightReport(
        not_covered=not_covered,
        changed_only=list(changed_only.checks),
        widened=widened,
        selected=[],
    )
    changed_only = replace(changed_only, order=tuple(config.checks), report=report)
    return covered, report, _suite_plan(root, config, covered, changed_only)


def _run_builtins(
    root: Path, config: Config, results: list[CheckResult], progress: CheckProgress,
) -> tuple[list[str], dict[str, str], int]:
    progress.start(INVENTORY)
    inventory, files, classes, code = inventory_check(root, config)
    progress.done(inventory)
    results.append(inventory)
    progress.start(HYGIENE)
    hygiene = _hygiene_check(root, config)
    progress.done(hygiene)
    results.append(hygiene)
    return files, classes, code


def _check_command(
    root: Path,
    config: Config,
    results: list[CheckResult],
    *,
    selection: _FinalizeSelection,
    progress: CheckProgress,
) -> None:
    selected = list(config.checks) if selection.selected is None else selection.selected
    progress.plan([INVENTORY, HYGIENE, *selected])
    files, classes, code = _run_builtins(root, config, results, progress)
    if selection.selected is not None and "module-graph" not in selection.selected:
        validate_contract_selection(config, classes)
    token = _PRUNE_TARGETS.set(frozenset(_expand_prune_ids(config, selection.prune_ids)))
    try:
        run_policy_checks(
            workspace=CheckInventory(
                root=root, config=config, files=files, classes=classes, inventory_code=code,
            ),
            selection=CheckSelectionPlan(
                selected_ids=selected,
                base_override=selection.scope.judged,
                changed_only=selection.changed_only,
            ),
            results=results,
            progress=progress,
        )
    finally:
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
    progress: CheckProgress = _NO_PROGRESS,
) -> tuple[int, gate_result.RunDocument]:
    requested = selection.requested
    scope = selection.scope
    problem = _prune_request_problem(config, requested)
    if problem is not None:
        progress.plan([])
        code, document = _prune_option_error(config, requested, problem)
        gate_result.add_scope(document, scope)
        return code, document
    selected: list[str] | None
    preflight: gate_result.PreflightReport | None = None
    changed_only: _ChangedOnly | None = None
    day = datetime.date.today()
    if scope.name == _PREFLIGHT:
        selected, preflight, changed_only = _preflight_plan(root, config, scope, day)
    else:
        selected = _selected_check_ids(config, selection.only_ids)
    scope.judged.pin(root, _policy_diff_references(config, selected))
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
                prune_ids=requested, selected=selected, scope=scope, baselines=baselines, layer_order=order,
                preflight=preflight, changed_only=changed_only,
            )
            _check_command(root, config, results, selection=finalize_selection, progress=progress)
            _assign_causes(config, results)
            unevaluated = finalize_selection.unevaluated
            obligations = gate_result.obligations(config, results, unevaluated=unevaluated)
            decision, configuration_error = _check_decision(results, obligations, unevaluated=unevaluated)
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
            document["history"] = measure_history(root, config.history, document["revision"], results)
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
        document["decision"] = EXECUTION_ERROR
        document["error"] = order["reason"]
        return 2
    if _layer_comparison_failed(order):
        document["decision"] = REJECTED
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
    return _RunSelection(
        requested=requested, only_ids=options.only_ids, scope=scope,
        json_output=options.json_output, map_requested=options.map_path is not None,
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
    if document["decision"] == BLOCKED:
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


def command_check(
    root: Path,
    config: Config,
    *,
    trust: Trust | None = None,
    options: CheckOptions = _DEFAULT_CHECK_OPTIONS,
) -> int:
    """Run policy checks and publish the chosen report, returning the corresponding process status."""
    selection = _check_selection(root, options)
    json_output = selection.json_output
    record = options.record
    results: list[CheckResult] = []
    notices: list[str] = []
    progress = CheckProgress(enabled=options.progress)
    try:
        with _check_trust(trust) as activation:
            with activation:
                catalog = load_guidance(ADAPTERS)
                code, document = _run_check_engine(
                    root, config, selection=selection, results=results, progress=progress,
                )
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
        _publish_check_map(document, options.map_path)
    except GateError:
        progress.end(EXECUTION_ERROR)
        raise
    progress.end(document["decision"])
    _publish_check(document, results, notices, json_output=json_output)
    return code
