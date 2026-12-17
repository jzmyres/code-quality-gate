"""Shared check machinery, the check runner and the combined check command.

DECISION_MESSAGES supplies the accepted decision for both reporting
and exit-status selection.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import signal
import sys
import tempfile
import time
from collections import defaultdict
from collections.abc import (
    Buffer, Callable, Collection, Generator, Iterable, Iterator, Mapping, Sequence,
)
from dataclasses import dataclass, field, replace
from functools import partial
from itertools import chain, groupby
from pathlib import Path, PurePosixPath
from types import FrameType
from typing import Final, Literal, TextIO

from . import gate_result as gate_result
from . import ledger, runner
from .adapter_core import AdapterContext, BUILTIN_RULES, CatalogRule
from .adapters import (
    ADAPTERS,
    AdapterDescriptor,
    GraphCache,
    adapter_for,
    bounded_graph_report,
    check_descriptor,
    empty_class_selection,
    judging_files,
    language_drivers,
    load_config,
    measure_change_cost,
    measure_history,
    validate_contract_selection,
)
from .files import (
    BUILTIN_RESULT_KINDS,
    UNREADABLE_FILE,
    CheckScope,
    DiffBaseOverride,
    GitInspectionError,
    InventoryClasses,
    Violation,
    complete_reads,
    failed_reads,
    format_class_names,
    git,
    interpreter_language,
    inventory_violation,
    read_regular,
    require_complete_reads,
    resolve_diff_base,
    selection_classes,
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
    BLOCKING_FIELD,
    KIND_FIELD,
    NOT_APPLICABLE,
    PATH_FIELD,
    SUBJECT_FIELD,
    check_result,
    check_unsatisfied,
    measurement_payload,
    tail_diagnostics,
)
from .gate_result import (
    CheckResult as CheckResult,
)
from .graph_evidence import DependencyGraph, Direction
from .guidance import fix_lines, load_guidance, run_guidance
from .identity import RunIdentity
from .json_input import (
    JsonObject,
    JsonValue,
    array,
    field as json_field,
    load_json,
    mapping,
)
from .policy import (
    ADAPTER_FIELD,
    HYGIENE,
    INVENTORY,
    POLICY_NAME,
    RATCHET_BUDGET_SECONDS,
    RULE_FIELD,
    CheckDef,
    Config,
    PolicyRecord,
    UsageError,
    decode_policy,
    policy_order,
    validate_exact_path,
)
from .policy import (
    GateError as GateError,
)
from .runner import (
    COMPLETED,
    EXECUTION_ERROR,
    REJECTED,
    CheckDeadline,
    RunLimits,
    RunTimeoutError,
    check_deadline,
    make_directories_writable,
    temporary_directory,
)
from .tools import (
    ResolvedTool,
    RunTools,
    default_lock_path,
    pinned_tools,
    resolved_tools,
    tool_cache_dir,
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
    """Hold what a built-in check found, or the error that stopped it."""
    duration_seconds: float
    violations: list[Violation]
    error: GateError | None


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
    """Narrow a preflight to the changed paths: file-local and suite-evidence checks measure only
    them, and suite checks run only the tests that reach them through the module graph."""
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
        outcome.result.test_selection = frozenset(outcome.files)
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
    """Read a module graph check's measured evidence to find what reaches the changed paths."""
    check_id: str
    completed: dict[str, CheckResult]

    def gaps(self, root: Path, changed: frozenset[str]) -> list[str]:
        """Name why the graph cannot select tests: no extraction, unresolved imports, reader refusals or a
        changed path that is not a module."""
        result = self.completed[self.check_id]
        graph = result.graph
        if graph is None:
            return [f"the module graph check {self.check_id} did not extract the graph: {result.reason}"]
        if graph.evidence.unresolved or graph.evidence.reader_refusals:
            return [f"the module graph check {self.check_id} has unresolved imports or reader refusals"]
        return self.missing(root, changed)

    def missing(self, root: Path, changed: frozenset[str]) -> list[str]:
        """Name each changed path that is not a module in the complete graph, and whether it was deleted."""
        graph = self.completed[self.check_id].graph
        assert graph is not None
        modules = set(graph.modules)
        return [
            f"changed path {path} no longer exists" if not os.path.lexists(root / path)
            else f"changed path {path} is not a module in the graph"
            for path in sorted(changed - modules)
        ]

    def reached(self, changed: frozenset[str]) -> frozenset[str]:
        """Return the changed paths and every module that transitively imports one through the edges."""
        graph = self.completed[self.check_id].graph
        assert graph is not None
        return frozenset(DependencyGraph(graph.edges).reachable(changed, Direction.REVERSE))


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


@dataclass(frozen=True, kw_only=True)
class _FinalizeSelection:
    selected: list[str] | None
    scope: CheckScope
    preflight: gate_result.PreflightReport | None = None
    changed_only: _ChangedOnly | None = None

    @property
    def unevaluated(self) -> str | None:
        """Name the partial or preflight run kind, or None for a complete run."""
        if self.preflight is not None:
            return _PREFLIGHT
        return _PARTIAL if self.selected is not None else None


@dataclass(frozen=True, kw_only=True)
class _RunSelection:
    only_ids: list[str] | None
    scope: CheckScope
    json_output: bool
    map_requested: bool = False


@dataclass(frozen=True, kw_only=True)
class CheckOptions:
    """Represent parsed command controls for output, selection and mutation."""
    json_output: bool = False
    only_ids: list[str] | None = None
    scope: CheckScope | None = None
    map_path: str | None = None
    progress: bool = False


_DEFAULT_CHECK_OPTIONS = CheckOptions()


def _measure_adapter(context: AdapterContext, descriptor: AdapterDescriptor) -> CheckResult:
    assert descriptor.run is not None
    result = _empty_class_result(context, descriptor)
    return descriptor.run(context) if result is None else result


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
        changed_only=check.id in narrowing.checks,
    )
    with runner.missing_tools(interpreter_language) as missing:
        result = _measure_adapter(context, narrowing.descriptor(check.id, descriptor))
    ledger.record(context, descriptor, result, missing)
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
    completion: _BuiltinCompletion,
) -> CheckResult:
    ok = not messages
    error = completion.error
    diagnostics = tail_diagnostics(
        messages, argv=error.argv if isinstance(error, GitInspectionError) else None, exit_code=int(not ok),
    )
    return CheckResult(
        id=identifier,
        kind=identifier,
        adapter=identifier,
        evidence=(),
        metric_version=f"{identifier}/1",
        outcome="pass" if ok else "fail",
        execution=COMPLETED if error is None else EXECUTION_ERROR,
        duration_seconds=completion.duration_seconds,
        budget_seconds=None,
        findings=[
            {SUBJECT_FIELD: row.subject, RULE_FIELD: row.rule, "message": row.message, BLOCKING_FIELD: True}
            for row in completion.violations
        ],
        satisfied=ok,
        reason=None if ok else diagnostics.output_tail,
        diagnostics=diagnostics,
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


def _snapshot_graph_languages(root: Path, classes: dict[str, str], cache: GraphCache) -> None:
    """Resolve deferred inventory languages before a check can change the checkout."""
    if not isinstance(classes, InventoryClasses):
        return
    for path in sorted(classes.deferred_links):
        try:
            source_languages(root, [path], classes)
        except GateError as error:
            cache.classification_errors[path] = error


def _policy_graph_cache(root: Path, *, inventory: _InventoryCodes) -> GraphCache:
    cache = GraphCache()
    if inventory.inventory_code != 0:
        return cache
    _snapshot_graph_languages(root, inventory.classes, cache)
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
            if result.is_measured():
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
class _FailureLink:
    """One link of a worker failure's chain, as it must survive the pipe."""

    kind: str
    message: str
    notes: tuple[str, ...]


@dataclass(frozen=True)
class _UnitDelivery:
    results: list[CheckResult] | None
    output: list[_OutputCall]
    resolutions: dict[str, ResolvedTool] | None
    failed_reads: list[str]
    failure: tuple[_FailureLink, ...] = ()
    check_id: str | None = None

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


@dataclass(frozen=True)
class _BatchDelivery:
    units: Sequence[_UnitDelivery | None]
    emitted: int = 0
    failures: tuple[_UnitDelivery, ...] = ()


def _merge_tool_resolutions(resolutions: dict[str, ResolvedTool] | None) -> None:
    parent = resolved_tools()
    if parent is not None and resolutions is not None:
        for tool_name, resolution in resolutions.items():
            parent.setdefault(tool_name, resolution)


def _failing_check(unit: _Unit, completed_ids: Collection[str]) -> str:
    """The first check of UNIT that did not complete, or its last check."""
    for check in unit:
        if check.id not in completed_ids:
            return check.id
    return unit[-1].id


def _measure_unit_in_worker(
    unit: _Unit, *, dispatch: _ConfiguredDispatch, stdout_name: _StreamName,
) -> _UnitDelivery:
    output: list[_OutputCall] = []
    streams = {"stdout": _RecordedStream(output, "stdout"), "stderr": _RecordedStream(output, "stderr")}
    try:
        with contextlib.redirect_stdout(streams[stdout_name]), contextlib.redirect_stderr(streams["stderr"]):
            results = list(dispatch.measure(unit))
    except BaseException as error:
        failing = _failing_check(unit, set(dispatch.completed))
        return _UnitDelivery(None, [], None, failed_reads(), _failure_chain(error), failing)
    return _UnitDelivery(results, output, resolved_tools(), failed_reads())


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


def _worker_jobs(batch: list[_Unit], progress: CheckProgress) -> Generator[tuple[str, _Unit]]:
    for unit in batch:
        progress.start(*(check.id for check in unit))
        yield unit[0].id, unit


def _exception_chain(error: BaseException) -> list[BaseException]:
    """The visible cause/context chain of ERROR, without repeating a link."""
    chain: list[BaseException] = []
    seen: set[int] = set()
    current: BaseException | None = error
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        chain.append(current)
        if current.__cause__ is not None:
            current = current.__cause__
        elif current.__suppress_context__:
            current = None
        else:
            current = current.__context__
    return chain


def _failure_chain(error: BaseException) -> tuple[_FailureLink, ...]:
    """Record the visible diagnostic without serializing exception instances."""
    return tuple(
        _FailureLink(
            f"{type(link).__module__}.{type(link).__qualname__}",
            str(link),
            tuple(str(note) for note in vars(link).get("__notes__", ())),
        )
        for link in _exception_chain(error)
    )


def _chain_description(failure: tuple[_FailureLink, ...]) -> str:
    return " <- ".join(
        "\n".join((f"{link.kind.rsplit('.', 1)[-1]}: {link.message}", *link.notes))
        for link in failure
    )


def _failure_note(delivery: _UnitDelivery) -> str:
    detail = _chain_description(delivery.failure)
    return f"concurrent worker for check {delivery.check_id} also failed: {detail}"


def _dispatch_workers(
    dispatch: _ConfiguredDispatch, batch: list[_Unit],
    results: list[CheckResult], progress: CheckProgress,
) -> _BatchDelivery:
    """Collect every delivery, emitting the successful prefix as it arrives."""
    stdout_name: _StreamName = "stderr" if sys.stdout is sys.stderr else "stdout"
    execute = partial(_measure_unit_in_worker, dispatch=dispatch, stdout_name=stdout_name)
    with check_deadline(batch[0][0].id, time.monotonic(), 0.0) as deadline:
        deadline.step = "concurrent batch"
        jobs = _worker_jobs(batch, progress)
        with runner.concurrent_workers(jobs, execute) as deliveries:
            collected: list[_UnitDelivery] = []
            failures: list[_UnitDelivery] = []
            emitted = 0
            for index, delivery in enumerate(deliveries):
                deadline.check = batch[min(index + 1, len(batch) - 1)][0].id
                collected.append(delivery)
                failed_reads().extend(delivery.failed_reads)
                if delivery.failure:
                    failures.append(delivery)
                    jobs.close()
                elif index == emitted:
                    _emit_delivery(delivery, dispatch, results, progress)
                    emitted += 1
    return _BatchDelivery(collected, emitted, tuple(failures))


def _emit_delivery(
    delivery: _UnitDelivery, dispatch: _ConfiguredDispatch,
    results: list[CheckResult], progress: CheckProgress,
) -> None:
    assert delivery.results is not None
    for result in delivery.results:
        progress.done(result)
    delivery.replay()
    _merge_tool_resolutions(delivery.resolutions)
    results.extend(delivery.results)
    dispatch.completed.update({result.id: result for result in delivery.results})


def _dispatch_in_process(
    dispatch: _ConfiguredDispatch, unit: _Unit, results: list[CheckResult], progress: CheckProgress,
) -> None:
    progress.start(*(check.id for check in unit))
    for result in dispatch.measure(unit):
        progress.done(result)
        results.append(result)


def _add_worker_notes(error: BaseException, failures: Iterable[_UnitDelivery]) -> None:
    for failure in failures:
        error.add_note(_failure_note(failure))


def _replay_attribution(
    error: BaseException, check_id: str | None, diagnostic: tuple[_FailureLink, ...],
) -> str:
    attribution = f"sequential replay for check {check_id} failed differently"
    if isinstance(error, GateError) and len(diagnostic) > 1:
        return f"{attribution}; cause: {_chain_description(diagnostic[1:])}"
    return attribution


def _note_replay_failure(
    delivery: _UnitDelivery, replay_error: BaseException, replay_check: str | None,
    failures: Sequence[_UnitDelivery],
) -> None:
    """Attribute each distinct failure to the worker or sequential replay."""
    replay_chain = _failure_chain(replay_error)
    if (delivery.check_id, delivery.failure) == (replay_check, replay_chain):
        failures = [failure for failure in failures if failure is not delivery]
    else:
        replay_error.add_note(_replay_attribution(replay_error, replay_check, replay_chain))
    _add_worker_notes(replay_error, failures)


def _raise_worker_failures(failures: Sequence[_UnitDelivery]) -> None:
    if not failures:
        return
    first, *rest = failures
    detail = _chain_description(first.failure)
    error = GateError(f"concurrent worker for check {first.check_id} failed: {detail}")
    _add_worker_notes(error, rest)
    raise error


@contextlib.contextmanager
def _replay_diagnostics(
    dispatch: _ConfiguredDispatch, unit: _Unit, delivery: _UnitDelivery | None,
    failures: Sequence[_UnitDelivery], results: list[CheckResult],
) -> Iterator[None]:
    """Discard the failed unit's artifacts and attribute errors if replay stops."""
    before = len(results)
    try:
        if delivery is not None:
            dispatch.discard(unit)
        yield
    except BaseException as error:
        if delivery is not None:
            check_id = _failing_check(unit, {result.id for result in results[before:]})
            _note_replay_failure(delivery, error, check_id, failures)
        raise


def _apply_deliveries(
    dispatch: _ConfiguredDispatch, batch: list[_Unit], collected: _BatchDelivery,
    results: list[CheckResult], progress: CheckProgress,
) -> None:
    """Emit completed work and run sequential and replay checks on the same path."""
    measured = batch[collected.emitted:len(collected.units)]
    for unit, delivery in zip(measured, collected.units[collected.emitted:], strict=True):
        if delivery is not None and not delivery.failure:
            _emit_delivery(delivery, dispatch, results, progress)
            continue
        with _replay_diagnostics(dispatch, unit, delivery, collected.failures, results):
            _dispatch_in_process(dispatch, unit, results, progress)
    _raise_worker_failures(collected.failures)


def _dispatch_batch(
    dispatch: _ConfiguredDispatch, batch: list[_Unit], results: list[CheckResult], progress: CheckProgress,
) -> None:
    if runner.CHECK_POOL > 1 and len(batch) > 1:
        collected = _dispatch_workers(dispatch, batch, results, progress)
    else:
        collected = _BatchDelivery([None] * len(batch))
    _apply_deliveries(dispatch, batch, collected, results, progress)


def _pinned_diff_base(root: Path, selection: _PolicySelection) -> DiffBaseOverride:
    """Resolve what the selected checks compare with, before any of them can move a reference."""
    judged = selection.base_override or resolve_diff_base(root)
    judged.pin(root, (check.diff_reference for check in selection.selected_checks if check.diff_reference))
    return judged


def _prepare_dispatch(
    directory: Path,
    *,
    workspace: CheckInventory,
    selection: _PolicySelection,
    results: list[CheckResult],
) -> _ConfiguredDispatch:
    graph_cache = _policy_graph_cache(
        workspace.root,
        inventory=_InventoryCodes(classes=workspace.classes, inventory_code=workspace.inventory_code),
    )
    return _ConfiguredDispatch(
        directory, workspace,
        _DispatchDependencies(
            diff=_pinned_diff_base(workspace.root, selection), graph_cache=graph_cache,
            changed_only=selection.changed_only or _NO_NARROWING,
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


def _builtin_failures(results: list[CheckResult]) -> list[str]:
    return [
        result.id
        for result in results
        if result.kind in BUILTIN_RESULT_KINDS
        and not result.is_satisfied()
    ]


def _check_failures(results: list[CheckResult]) -> list[str]:
    return [
        result.id
        for result in results
        if result.kind == "check" and not result.is_satisfied()
    ]


def _rejection_lines(results: list[CheckResult], fixes: list[str]) -> list[str]:
    """Report consequences and the fix guidance before the rejection verdict."""
    by_id = {result.id: result for result in results}
    roots: list[str] = []
    consequences: list[str] = []
    for name in _builtin_failures(results) + _check_failures(results):
        caused_by = by_id[name].caused_by
        if caused_by is None:
            roots.append(name)
        else:
            consequences.append(f"{name} because {', '.join(caused_by)}")
    roots.sort(key=lambda name: by_id[name].severity())
    lines = []
    if consequences:
        lines.append(f"check: consequences ({'; '.join(consequences)})")
    lines.extend(fixes)
    lines.append(f"check: failed ({', '.join(roots)})")
    return lines


def _class_checks(config: Config, name: str) -> list[str]:
    """List the checks whose adapters judge files of one inventory class."""
    return [
        check.id for check in config.checks.values()
        if name in selection_classes(config, check)
    ]


def _result_document(
    root: Path,
    config: Config,
    *,
    evidence: _ResultEvidence,
    selection: _FinalizeSelection,
) -> gate_result.RunDocument:
    document = gate_result.run_document(root, config.policy_sha256)
    document.update(gate_result.RunDocument(
        decision=evidence.decision,
        state=_state_decision(config, evidence.results, unevaluated=selection.unevaluated),
        classes={
            name: {"code": item.code, "checks": _class_checks(config, name), "description": item.description}
            for name, item in config.classes.items()
        },
        checks=[result.to_json() for result in evidence.results],
        ledger=list(chain.from_iterable(result.ledger for result in evidence.results)),
        rules=rule_report(evidence.results),
    ))
    if selection.preflight is not None:
        document[_PREFLIGHT] = selection.preflight
    elif selection.selected is not None:
        document["selected"] = list(selection.selected)
    return document


def _inventory_row(
    root: Path, path: str, classes: InventoryClasses, violations: list[Violation],
) -> dict[str, str | int | bool | None]:
    row: dict[str, str | int | bool | None] = {
        PATH_FIELD: path, "class": classes.get(path), "lines": None, KIND_FIELD: "not_regular",
        "code": path in classes.code_paths,
    }
    if path in classes.gitlinks:
        row[KIND_FIELD] = "gitlink"
        return row
    try:
        raw = read_regular(root, path)
    except GateError as error:
        violations.append(inventory_violation(UNREADABLE_FILE, path, str(error)))
        return row
    if raw is not None:
        if b"\x00" in raw:
            row[KIND_FIELD] = "binary"
        else:
            row[KIND_FIELD] = "text"
            row["lines"] = raw.count(b"\n")
    return row


def _inventory_rows(
    root: Path, files: list[str], classes: InventoryClasses, violations: list[Violation],
) -> list[dict[str, str | int | bool | None]]:
    return [_inventory_row(root, path, classes, violations) for path in files]


def inventory_check(root: Path, config: Config) -> tuple[CheckResult, list[str], dict[str, str], int]:
    """Record the candidate inventory and report any classification or read failures."""
    print("check: inventory", flush=True)
    start = time.monotonic()
    failure: GateError | None = None
    files: list[str] = []
    classes: dict[str, str] = {}
    violations: list[Violation] = []
    reported: Sequence[Violation | GateError] = violations
    rows = []
    try:
        files, classified, violations = validate_inventory(root, config)
        reported = violations
        classes = classified
        rows = _inventory_rows(root, files, classified, violations)
    except GateError as error:
        failure = error
        reported = [error]
    messages = [f"inventory: {row}" for row in reported]
    for message in messages:
        print(message, file=sys.stderr)
    if not messages:
        print(f"inventory: {len(files)} files match {len(config.rules)} rules")
    result = _builtin_result(
        INVENTORY, messages=messages,
        completion=_BuiltinCompletion(
            duration_seconds=time.monotonic() - start, violations=violations, error=failure,
        ),
    )
    result.measurement = measurement_payload({INVENTORY: rows})
    return result, files, classes, int(check_unsatisfied(result))


def _hygiene_check(root: Path, config: Config) -> CheckResult:
    print("check: hygiene", flush=True)
    hygiene_start = time.monotonic()
    hygiene = hygiene_result(root, config)
    messages = hygiene.messages
    for message in messages:
        print(message, file=sys.stderr)
    if not messages:
        print(hygiene.summary)
    result = _builtin_result(
        HYGIENE,
        messages=messages,
        completion=_BuiltinCompletion(
            duration_seconds=time.monotonic() - hygiene_start,
            violations=hygiene.violations, error=hygiene.error,
        ),
    )
    result.ledger = ledger.allowance_rows(HYGIENE, HYGIENE, config.owner_allowances(HYGIENE))
    ledger.unmeasured(f"check: {HYGIENE}", result.ledger)
    return result

DECISION_MESSAGES = {
    "accepted": "check: passed",
    _PARTIAL: "check: partial run passed",
    _PREFLIGHT: "check: preflight passed",
}


def _print_failing_layers(document: gate_result.RunDocument) -> None:
    failing = [str(row["name"]) for row in document["layers"] if row["failing"]]
    if len(failing) > 1:
        first, *later = failing
        print(f"check: first failing layer {first}; findings in {', '.join(later)} wait for {first}",
              file=sys.stderr)


def _rule_ran(rule: CatalogRule, results: Sequence[CheckResult]) -> bool:
    """Report whether a check of the rule's adapter measured the repository or a language the rule reads."""
    if not rule.languages:
        return any(result.completed_with_verdict() for result in results)
    return any(
        entry["status"] == ledger.MEASURED and entry["language"] in rule.languages
        for result in results for entry in result.ledger
    )


def _require_catalog_rules(result: CheckResult, catalog: Sequence[CatalogRule]) -> None:
    rules = [f"{result.adapter}/{rule.id}" for rule in catalog]
    for finding in map(gate_result.finding_json, result.findings):
        rule = finding.get(RULE_FIELD)
        if rule not in rules:
            raise GateError(
                f"{result.id}: finding {finding.get(SUBJECT_FIELD)!r} names rule {rule!r}, "
                f"expected one of {', '.join(rules)}",
            )


def rule_report(results: list[CheckResult]) -> gate_result.RuleReport:
    """List the catalog rules that ran and those that did not, refusing a finding outside the catalog."""
    catalog = {**BUILTIN_RULES, **{name: descriptor.rules for name, descriptor in ADAPTERS.items()}}
    own: dict[str, list[CheckResult]] = defaultdict(list)
    for result in results:
        _require_catalog_rules(result, catalog[result.adapter])
        own[result.adapter].append(result)
    report = gate_result.RuleReport(ran=[], not_run=[])
    for adapter, rules in catalog.items():
        for rule in rules:
            report["ran" if _rule_ran(rule, own[adapter]) else "not_run"].append(f"{adapter}/{rule.id}")
    return report


def _print_pass_summary(decision: str, results: list[CheckResult]) -> None:
    omitted = sum(result.outcome == NOT_APPLICABLE for result in results)
    verdict = DECISION_MESSAGES[decision]
    if omitted:
        verdict = f"{verdict} with {omitted} not applicable"
    report = rule_report(results)
    ran = ", ".join(report["ran"]) or "none"
    not_run = ", ".join(report["not_run"]) or "none"
    print(
        f"{verdict} ({len(results) - omitted} checks); {len(report['ran'])} rules ran: {ran}; "
        f"{len(report['not_run'])} rules not run: {not_run}",
        flush=True,
    )


def _error_lines(document: gate_result.RunDocument, results: list[CheckResult]) -> list[str]:
    """Name the run's error, then each check its configuration stopped with the command to repeat it."""
    stopped = [result.gap_lines() for result in results if result.configuration_error]
    return [f"check: error: {document.get(EXECUTION_ERROR)}", *chain.from_iterable(stopped)]


def _print_check_report(
    document: gate_result.RunDocument, results: list[CheckResult], notices: list[str],
) -> None:
    decision = document["decision"]
    if decision == REJECTED:
        _print_failing_layers(document)
    if notices:
        print(*notices, sep="\n", file=sys.stderr)
    elif decision == EXECUTION_ERROR:
        print(*_error_lines(document, results), sep="\n", file=sys.stderr)
    elif decision == REJECTED:
        print(
            *_rejection_lines(results, fix_lines(document["guidance"], results)),
            sep="\n", file=sys.stderr,
        )
    else:
        _print_pass_summary(decision, results)


def _decision_exit_code(decision: str) -> int:
    if decision == EXECUTION_ERROR:
        return 2
    if decision not in DECISION_MESSAGES:
        return 1
    return 0


def _check_decision(
    results: list[CheckResult], *, unevaluated: str | None,
) -> tuple[str, str | None]:
    for result in results:
        if result.configuration_error:
            return EXECUTION_ERROR, result.reason
    if any(result.execution == "not_run" for result in results):
        return REJECTED, None
    return gate_result.decision(results, unevaluated=unevaluated), None


def _state_decision(config: Config, results: list[CheckResult], *, unevaluated: str | None) -> str:
    state_results = [
        result for result in results
        if result.kind != "check" or not check_descriptor(config.checks[result.id]).change_check
    ]
    state, _ = _check_decision(state_results, unevaluated=unevaluated)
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
    exit_code = _decision_exit_code(evidence.decision)
    if scope.name == "targeted":
        _bounded_results(evidence.results, scope, config)
    document = _result_document(
        root,
        config,
        evidence=evidence,
        selection=selection,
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


def _suite_plan(root: Path, config: Config, narrowed: _ChangedOnly) -> _ChangedOnly:
    """Name the suite checks with the static reasons each runs whole, and the graph check that
    selects their tests."""
    checks = config.checks
    graph = ""
    for check_id, check in checks.items():
        if check_descriptor(check).read_only_graph:
            graph = check_id
            break
    inputs = _changed_input_reasons(root, _shared_inputs(config), narrowed.paths)
    suites: dict[str, tuple[str, ...]] = {}
    for check_id, check in checks.items():
        if "tests" not in check.evidence:
            continue
        reasons = [*inputs, *_graph_order_gap(graph, check_id, list(checks))]
        if check_descriptor(check).run_selection is None:
            reasons.append("the suite runner has no file selection")
        suites[check_id] = tuple(reasons)
    return replace(narrowed, root=root, suites=suites, graph=graph)


def _changed_only_plan(
    root: Path, config: Config, scope: CheckScope,
) -> tuple[_ChangedOnly, list[gate_result.PreflightWidened]]:
    """Choose the file-local and suite-evidence checks a preflight measures on the changed paths only."""
    changed = scope.changed
    assert changed is not None
    shared = _changed_input_reasons(root, _shared_inputs(config), changed)
    narrowed: list[str] = []
    widened: list[gate_result.PreflightWidened] = []
    for check_id, check in config.checks.items():
        descriptor = check_descriptor(check)
        if descriptor.file_local:
            if shared:
                widened.append(gate_result.PreflightWidened(id=check_id, reason="; ".join(shared)))
            else:
                narrowed.append(check_id)
        elif descriptor.needs_suite_evidence:
            narrowed.append(check_id)
    return _ChangedOnly(checks=tuple(narrowed), paths=changed), widened


def _preflight_plan(
    root: Path, config: Config, scope: CheckScope,
) -> tuple[list[str], gate_result.PreflightReport, _ChangedOnly]:
    """Run every configured check, narrowing file-local and suite-evidence checks to changed paths
    and each suite to the tests that reach them."""
    selected = list(config.checks)
    changed_only, widened = _changed_only_plan(root, config, scope)
    report = gate_result.PreflightReport(
        changed_only=list(changed_only.checks),
        widened=widened,
        selected=[],
    )
    changed_only = replace(changed_only, order=tuple(config.checks), report=report)
    return selected, report, _suite_plan(root, config, changed_only)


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


def _check_output(*, json_output: bool) -> contextlib.AbstractContextManager[TextIO | None]:
    return contextlib.redirect_stdout(sys.stderr) if json_output else contextlib.nullcontext()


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
    scope = selection.scope
    selected: list[str] | None
    preflight: gate_result.PreflightReport | None = None
    changed_only: _ChangedOnly | None = None
    if scope.name == _PREFLIGHT:
        selected, preflight, changed_only = _preflight_plan(root, config, scope)
    else:
        selected = _selected_check_ids(config, selection.only_ids)
    with _check_output(json_output=selection.json_output):
        finalize_selection = _FinalizeSelection(
            selected=selected, scope=scope,
            preflight=preflight, changed_only=changed_only,
        )
        _check_command(root, config, results, selection=finalize_selection, progress=progress)
        causes = gate_result.check_causes(config, results)
        for result in results:
            result.caused_by = causes[result.id]
        unevaluated = finalize_selection.unevaluated
        decision, configuration_error = _check_decision(results, unevaluated=unevaluated)
        code, document = _finalize_check(
            root,
            config,
            selection=finalize_selection,
            evidence=_ResultEvidence(decision=decision, results=results),
            configuration_error=configuration_error,
        )
        layers = gate_result.layer_report(gate_result.layer_ledger(config, results))
        document["active_layer"] = layers["active_layer"]
        document["layers"] = layers["layers"]
        document["history"] = measure_history(root, config.history, document["revision"], results)
        _attach_run_measurements(root, document, results, selection=selection)
        return code, document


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


def _check_scope(
    root: Path, scope: CheckScope | None, only: list[str] | None,
) -> CheckScope:
    if scope is None:
        scope = requested_scope(only=only)
        resolve_scope(root, scope, None, None)
    return scope


def _check_selection(root: Path, options: CheckOptions) -> _RunSelection:
    scope = _check_scope(root, options.scope, options.only_ids)
    return _RunSelection(
        only_ids=options.only_ids, scope=scope,
        json_output=options.json_output, map_requested=options.map_path is not None,
    )


def _publish_check_map(document: gate_result.RunDocument, path: str | None) -> None:
    if path is not None:
        snapshot = gate_result.project_repository_map(
            json.dumps(document, allow_nan=False), DECISION_MESSAGES, adapters=ADAPTERS,
        )
        gate_result.write_repository_map(path, snapshot)


_CATALOG_COMMAND = "catalog"
_CATALOG_CHECK_COMMAND = "check"
_CATALOG_FLAG = "flag"
_CATALOG_NOT_MEASURED = "not measured"
_CATALOG_VERDICTS = (_CATALOG_FLAG, gate_result.PASS)
_CATALOG_REQUIRED_KEYS = ("rule", "language", "expect", "files")
_CATALOG_FIXTURE_KEYS = (*_CATALOG_REQUIRED_KEYS, "commits")
_CATALOG_COMMIT_KEYS = ("message", "files")
_CATALOG_MEASURED_OUTCOMES = (gate_result.PASS, gate_result.FAIL)


@dataclass(frozen=True, kw_only=True)
class _CatalogCommit:
    """Name one follow-up fixture commit and the files it changes."""

    message: str
    files: dict[str, str]


@dataclass(frozen=True, kw_only=True)
class _CatalogFixture:
    """Keep one parsed catalog fixture and its expected verdict."""

    name: str
    rule: str
    language: str | None
    expect: str
    files: dict[str, str]
    commits: tuple[_CatalogCommit, ...]


@dataclass(frozen=True, kw_only=True)
class _CatalogResultRow:
    """Keep the stable result JSON fields that a fixture judges."""

    identifier: str
    adapter: str
    execution: str
    outcome: str
    rules: tuple[str, ...]


def _catalog_text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label}: expected a non-empty string, got {value!r}")
    return value


def _catalog_file_entry(relative: object, content: object, label: str) -> tuple[str, str]:
    if not isinstance(relative, str) or not isinstance(content, str):
        raise ValueError(f"{label}: expected string paths and contents")
    validate_exact_path(Path(label), label, relative)
    return relative, content


def _catalog_files(value: object, label: str) -> dict[str, str]:
    if not isinstance(value, dict) or not value:
        raise ValueError(f"{label}: expected a non-empty table of paths to contents")
    return dict(
        _catalog_file_entry(relative, content, label)
        for relative, content in value.items()
    )


def _catalog_commit(value: object, label: str) -> _CatalogCommit:
    if not isinstance(value, dict):
        raise ValueError(f"{label}: expected a table")
    if set(value) != set(_CATALOG_COMMIT_KEYS):
        raise ValueError(
            f"{label}: expected keys {', '.join(_CATALOG_COMMIT_KEYS)}, "
            f"got {', '.join(sorted(map(str, value)))}"
        )
    return _CatalogCommit(
        message=_catalog_text(value.get("message"), f"{label}.message"),
        files=_catalog_files(value.get("files"), f"{label}.files"),
    )


def _catalog_commits(value: object | None, label: str) -> tuple[_CatalogCommit, ...]:
    if value is None:
        return ()
    if not isinstance(value, list):
        raise ValueError(f"{label}.commits: expected an array of tables")
    return tuple(
        _catalog_commit(row, f"{label}.commits[{index}]")
        for index, row in enumerate(value)
    )


def _catalog_missing_keys(document: Mapping[str, object]) -> list[str]:
    missing: list[str] = []
    for key in _CATALOG_REQUIRED_KEYS:
        if key not in document:
            missing.append(key)
    return missing


def _catalog_keys(document: Mapping[str, object], label: str) -> None:
    unknown = sorted(set(document) - set(_CATALOG_FIXTURE_KEYS))
    missing = _catalog_missing_keys(document)
    if unknown or missing:
        unknown_text = ", ".join(unknown) if unknown else "none"
        missing_text = ", ".join(missing) if missing else "none"
        raise ValueError(
            f"{label}: expected required keys {', '.join(_CATALOG_REQUIRED_KEYS)} "
            f"and only keys {', '.join(_CATALOG_FIXTURE_KEYS)}; "
            f"missing {missing_text}, unknown {unknown_text}"
        )


def _parse_catalog_fixture(path: Path, raw: bytes) -> _CatalogFixture:
    label = str(path)
    document = decode_policy(raw, label).document
    _catalog_keys(document, label)
    expect = _catalog_text(document.get("expect"), f"{label}.expect")
    if expect not in _CATALOG_VERDICTS:
        raise ValueError(
            f"{label}.expect: expected one of {', '.join(_CATALOG_VERDICTS)}, got {expect!r}"
        )
    return _CatalogFixture(
        name=path.name,
        rule=_catalog_text(document.get("rule"), f"{label}.rule"),
        language=_catalog_text(document.get("language"), f"{label}.language"),
        expect=expect,
        files=_catalog_files(document.get("files"), f"{label}.files"),
        commits=_catalog_commits(document.get("commits"), label),
    )


def _catalog_rule_table() -> dict[str, CatalogRule]:
    table: dict[str, CatalogRule] = {}
    for adapter, rules in BUILTIN_RULES.items():
        for rule in rules:
            table[f"{adapter}/{rule.id}"] = rule
    for adapter, descriptor in ADAPTERS.items():
        for rule in descriptor.rules:
            table[f"{adapter}/{rule.id}"] = rule
    return table


def _catalog_git(root: Path, arguments: list[str]) -> None:
    git(root, arguments, "catalog fixture Git command")


def _catalog_write_files(root: Path, files: dict[str, str]) -> None:
    for relative, content in files.items():
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


def _catalog_commit_tree(root: Path, message: str) -> None:
    _catalog_git(root, ["add", "-A"])
    _catalog_git(root, ["commit", "-q", "-m", message])


def _build_catalog_tree(root: Path, fixture: _CatalogFixture) -> None:
    _catalog_write_files(root, fixture.files)
    _catalog_git(root, ["init", "-q", "-b", "main"])
    _catalog_git(root, ["config", "user.name", "qg-catalog"])
    _catalog_git(root, ["config", "user.email", "qg-catalog@example.invalid"])
    _catalog_git(root, ["config", "commit.gpgsign", "false"])
    _catalog_commit_tree(root, "fixture base")
    for commit in fixture.commits:
        _catalog_write_files(root, commit.files)
        _catalog_commit_tree(root, commit.message)


def _catalog_policy_checks(root: Path) -> dict[str, dict[str, object]]:
    raw = read_regular(root, POLICY_NAME)
    if raw is None:
        raise ValueError(f"{POLICY_NAME}: expected a policy file, got missing")
    document = decode_policy(raw, POLICY_NAME).document
    checks = document.get("checks")
    if not isinstance(checks, dict):
        raise ValueError(f"{POLICY_NAME}: expected a [checks] table")
    result: dict[str, dict[str, object]] = {}
    for name, table in checks.items():
        if isinstance(name, str) and isinstance(table, dict):
            result[name] = table
    return result


def _fixture_check_id(root: Path, fixture: _CatalogFixture) -> tuple[str | None, str | None]:
    adapter = fixture.rule.partition("/")[0]
    matches = [
        identifier for identifier, table in _catalog_policy_checks(root).items()
        if table.get(ADAPTER_FIELD) == adapter
    ]
    if not matches:
        return None, f"{POLICY_NAME}: expected one check for adapter {adapter!r}, got none"
    if len(matches) > 1:
        return None, (
            f"{POLICY_NAME}: expected one check for adapter {adapter!r}, "
            f"got {', '.join(sorted(matches))}"
        )
    return matches[0], None


def _catalog_external_command(root: Path, check_id: str, gate: Path) -> list[str]:
    return [
        sys.executable, "-I", str(gate / "qg.py"), "--repo", str(root),
        "--tools-dir", str(tool_cache_dir().resolve()),
        _CATALOG_CHECK_COMMAND, "--json", "--only", check_id,
    ]


def _run_external_catalog_check(
    root: Path, check_id: str, gate: Path,
) -> tuple[str | None, str | None]:
    result = runner.run(
        _catalog_external_command(root, check_id, gate),
        cwd=root,
        limits=RunLimits(budget_seconds=RATCHET_BUDGET_SECONDS, capture_limit=None),
    )
    if result.execution != COMPLETED:
        detail = result.error or result.stderr_text.strip() or result.execution
        return None, f"{gate / 'qg.py'}: {detail}"
    return result.stdout_text, None


def _run_own_catalog_check(
    root: Path, check_id: str, tools: RunTools,
) -> tuple[str | None, str | None]:
    output = io.StringIO()
    try:
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()), complete_reads():
            config = load_config(root, PolicyRecord())
            command_check(
                root, config, tools,
                options=CheckOptions(json_output=True, only_ids=[check_id]),
            )
    except (GateError, OSError, ValueError, RecursionError) as error:
        return None, str(error)
    return output.getvalue(), None


def _run_catalog_check(
    root: Path, check_id: str, *, tools: RunTools | None, gate: Path | None,
) -> tuple[str | None, str | None]:
    if gate is not None:
        return _run_external_catalog_check(root, check_id, gate)
    assert tools is not None
    return _run_own_catalog_check(root, check_id, tools)


def _catalog_result_document(text: str) -> JsonObject:
    document = mapping(load_json(text), "catalog result")
    schema = document.get("schema")
    if type(schema) is not int or schema != gate_result.RESULT_SCHEMA:
        raise ValueError(
            f"catalog result: expected schema {gate_result.RESULT_SCHEMA}, got {schema!r}"
        )
    return document


def _catalog_finding_rule(label: str, value: JsonValue) -> str:
    finding = mapping(value, label)
    rule: str = json_field(finding.get(RULE_FIELD), str, f"{label}.{RULE_FIELD}")
    return rule


def _catalog_result_row(label: str, value: JsonValue) -> _CatalogResultRow:
    record = mapping(value, label)
    identifier: str = json_field(record.get("id"), str, f"{label}.id")
    adapter: str = json_field(record.get("adapter"), str, f"{label}.adapter")
    execution: str = json_field(record.get("execution"), str, f"{label}.execution")
    outcome: str = json_field(record.get("outcome"), str, f"{label}.outcome")
    findings = array(record.get("findings"), f"{label}.findings")
    rules = tuple(
        _catalog_finding_rule(f"{label}.findings[{index}]", finding)
        for index, finding in enumerate(findings)
    )
    return _CatalogResultRow(
        identifier=identifier, adapter=adapter, execution=execution, outcome=outcome, rules=rules,
    )


def _catalog_result_rows(text: str) -> list[_CatalogResultRow]:
    document = _catalog_result_document(text)
    checks = array(document.get("checks"), "catalog result checks")
    return [
        _catalog_result_row(f"catalog result checks[{index}]", item)
        for index, item in enumerate(checks)
    ]


def _catalog_check_row(
    rows: list[_CatalogResultRow], check_id: str,
) -> tuple[_CatalogResultRow | None, str | None]:
    matching = [row for row in rows if row.identifier == check_id]
    if len(matching) == 1:
        return matching[0], None
    return None, f"result JSON has {len(matching)} rows for check {check_id!r}"


def _catalog_measurement_problem(row: _CatalogResultRow, adapter: str) -> str | None:
    if row.adapter != adapter:
        return f"check {row.identifier!r} reported adapter {row.adapter!r}"
    if row.execution != COMPLETED:
        return f"check {row.identifier!r} execution is {row.execution!r}"
    if row.outcome not in _CATALOG_MEASURED_OUTCOMES:
        return f"check {row.identifier!r} outcome is {row.outcome!r}"
    return None


def _judge_flag_fixture(
    check: _CatalogResultRow, fixture: _CatalogFixture,
) -> tuple[str, str | None]:
    if fixture.rule in check.rules:
        return _CATALOG_FLAG, None
    outcome = _CATALOG_FLAG if check.rules else gate_result.PASS
    return outcome, f"flag fixture reported no finding of rule {fixture.rule}"


def _judge_pass_fixture(
    check: _CatalogResultRow, fixture: _CatalogFixture,
) -> tuple[str, str | None]:
    if check.rules:
        rules = ", ".join(sorted(set(check.rules)))
        return _CATALOG_FLAG, f"pass fixture reported findings: {rules}"
    if check.outcome != gate_result.PASS:
        return _CATALOG_NOT_MEASURED, f"pass fixture check outcome is {check.outcome!r}"
    return gate_result.PASS, None


def _catalog_rows_or_error(text: str) -> tuple[list[_CatalogResultRow] | None, str | None]:
    try:
        return _catalog_result_rows(text), None
    except (ValueError, TypeError) as problem:
        return None, f"cannot read result JSON: {problem}"


def _catalog_missing_text(error: str | None) -> str:
    if error is None:
        return "catalog check produced no JSON"
    return error


def _judge_catalog_result(
    text: str | None, error: str | None, fixture: _CatalogFixture, check_id: str,
) -> tuple[str, str | None]:
    if text is None:
        return _CATALOG_NOT_MEASURED, _catalog_missing_text(error)
    rows, parse_error = _catalog_rows_or_error(text)
    if rows is None:
        return _CATALOG_NOT_MEASURED, parse_error
    check, row_error = _catalog_check_row(rows, check_id)
    if check is None:
        return _CATALOG_NOT_MEASURED, row_error
    adapter = fixture.rule.partition("/")[0]
    problem = _catalog_measurement_problem(check, adapter)
    if problem is not None:
        return _CATALOG_NOT_MEASURED, problem
    if fixture.expect == _CATALOG_FLAG:
        return _judge_flag_fixture(check, fixture)
    return _judge_pass_fixture(check, fixture)


def _catalog_rows_for_language(
    rows: list[_CatalogFixture], language: str,
) -> list[_CatalogFixture]:
    matching: list[_CatalogFixture] = []
    for row in rows:
        if row.language == language:
            matching.append(row)
    return matching


def _catalog_language_label(language: str | None) -> str:
    if language is None:
        return ""
    return f" language {language}"


def _catalog_has_verdict(rows: list[_CatalogFixture], verdict: str) -> bool:
    for row in rows:
        if row.expect == verdict:
            return True
    return False


def _completeness_language_failures(
    identifier: str, language: str | None, rows: list[_CatalogFixture],
) -> list[str]:
    label = _catalog_language_label(language)
    if not rows:
        return [f"rule {identifier}{label} has no fixture"]
    failures: list[str] = []
    for verdict in _CATALOG_VERDICTS:
        if not _catalog_has_verdict(rows, verdict):
            failures.append(f"rule {identifier}{label} has no {verdict} fixture")
    return failures


def _completeness_rule_failures(
    identifier: str, rule: CatalogRule, rows: list[_CatalogFixture],
) -> list[str]:
    if not rows:
        return [f"rule {identifier} has no fixture"]
    if not rule.languages:
        return _completeness_language_failures(identifier, None, rows)
    failures: list[str] = []
    for language in rule.languages:
        matching = _catalog_rows_for_language(rows, language)
        failures.extend(_completeness_language_failures(identifier, language, matching))
    return failures


def _completeness_failures(
    rules: dict[str, CatalogRule], fixtures: list[_CatalogFixture],
) -> list[str]:
    failures: list[str] = []
    for identifier, rule in rules.items():
        rows = [fixture for fixture in fixtures if fixture.rule == identifier]
        failures.extend(_completeness_rule_failures(identifier, rule, rows))
    return failures


def _catalog_fixture_problem(
    fixture: _CatalogFixture, rules: dict[str, CatalogRule],
) -> str | None:
    rule = rules.get(fixture.rule)
    if rule is None:
        return f"rule {fixture.rule!r} is not in the catalog"
    if rule.languages and fixture.language not in rule.languages:
        return f"rule {fixture.rule!r} does not read language {fixture.language!r}"
    return None


def _partition_catalog_fixtures(
    parsed: list[_CatalogFixture], rules: dict[str, CatalogRule],
) -> tuple[list[_CatalogFixture], list[tuple[_CatalogFixture, str, str | None]], list[str]]:
    rows: list[_CatalogFixture] = []
    rejected: list[tuple[_CatalogFixture, str, str | None]] = []
    failures: list[str] = []
    for fixture in parsed:
        problem = _catalog_fixture_problem(fixture, rules)
        if problem is None:
            rows.append(fixture)
            continue
        rejected.append((fixture, _CATALOG_NOT_MEASURED, None))
        failures.append(f"{fixture.name}: {fixture.rule}: {problem}")
    return rows, rejected, failures


def _parse_catalog_directory(directory: Path) -> tuple[list[_CatalogFixture], list[str]]:
    parsed: list[_CatalogFixture] = []
    failures: list[str] = []
    for path in sorted(directory.glob("*.toml")):
        try:
            parsed.append(_parse_catalog_fixture(path, path.read_bytes()))
        except (GateError, OSError, ValueError, TypeError) as problem:
            failures.append(f"{path.name}: {problem}")
    return parsed, failures


def _catalog_directory(fixtures: str | None) -> Path:
    directory = (
        Path(fixtures).resolve() if fixtures is not None
        else _GATE_CHECKOUT / "tests" / "fixtures" / _CATALOG_COMMAND
    )
    if not directory.is_dir():
        raise UsageError(
            f"qg.py {_CATALOG_COMMAND}: {directory}: expected a fixtures directory"
        )
    return directory


def _catalog_gate_path(gate: str | None) -> Path | None:
    if gate is None:
        return None
    gate_path = Path(gate).resolve()
    if not (gate_path / "qg.py").is_file():
        raise UsageError(
            f"qg.py {_CATALOG_COMMAND}: {gate_path}: expected a gate checkout with qg.py"
        )
    return gate_path


def _run_catalog_fixture(
    fixture: _CatalogFixture, *, tools: RunTools | None, gate: Path | None,
) -> tuple[str, str | None]:
    with temporary_directory(prefix="qg-catalog-") as directory:
        root = Path(directory)
        try:
            _build_catalog_tree(root, fixture)
            check_id, check_error = _fixture_check_id(root, fixture)
            if check_id is None:
                return _CATALOG_NOT_MEASURED, check_error
            text, error = _run_catalog_check(root, check_id, tools=tools, gate=gate)
        except (GateError, OSError, ValueError) as problem:
            return _CATALOG_NOT_MEASURED, str(problem)
    return _judge_catalog_result(text, error, fixture, check_id)


def _run_catalog_rows(
    rows: list[_CatalogFixture], *, tools: RunTools | None, gate: Path | None,
) -> list[tuple[_CatalogFixture, str, str | None]]:
    results: list[tuple[_CatalogFixture, str, str | None]] = []
    for fixture in rows:
        outcome, failure = _run_catalog_fixture(fixture, tools=tools, gate=gate)
        results.append((fixture, outcome, failure))
    return results


def _catalog_failure_detail(outcome: str, failure: str) -> str:
    if outcome == _CATALOG_NOT_MEASURED and not failure.startswith(_CATALOG_NOT_MEASURED):
        return f"{_CATALOG_NOT_MEASURED}: {failure}"
    return failure


def _catalog_result_failures(
    results: list[tuple[_CatalogFixture, str, str | None]],
) -> list[str]:
    failures: list[str] = []
    for fixture, outcome, failure in results:
        if failure is not None:
            detail = _catalog_failure_detail(outcome, failure)
            failures.append(f"{fixture.name}: {fixture.rule}: {detail}")
    return failures


def _print_catalog_rows(rows: list[tuple[_CatalogFixture, str, str | None]]) -> None:
    for fixture, outcome, _failure in rows:
        print(f"{fixture.rule} {fixture.language} {fixture.expect} {outcome}")


def _print_catalog_failures(failures: list[str]) -> None:
    for failure in failures:
        print(f"{_CATALOG_COMMAND}: {failure}", file=sys.stderr)


def command_catalog(
    fixtures: str | None, *, complete: bool, gate: str | None,
) -> int:
    """Prove catalog rules by running this gate or another checkout over TOML fixtures."""
    directory = _catalog_directory(fixtures)
    gate_path = _catalog_gate_path(gate)
    rules = _catalog_rule_table()
    parsed, failures = _parse_catalog_directory(directory)
    rows, rejected, partition_failures = _partition_catalog_fixtures(parsed, rules)
    failures.extend(partition_failures)
    tools_context = (
        pinned_tools(default_lock_path()) if gate_path is None else contextlib.nullcontext(None)
    )
    with tools_context as tools:
        results = _run_catalog_rows(rows, tools=tools, gate=gate_path)
    _print_catalog_rows([*rejected, *results])
    failures.extend(_catalog_result_failures(results))
    if complete:
        failures.extend(_completeness_failures(rules, rows))
    if failures:
        _print_catalog_failures(failures)
        return 1
    return 0


def command_check(
    root: Path,
    config: Config,
    tools: RunTools,
    *,
    options: CheckOptions = _DEFAULT_CHECK_OPTIONS,
) -> int:
    """Run policy checks and publish the chosen report, returning the corresponding process status."""
    selection = _check_selection(root, options)
    json_output = selection.json_output
    results: list[CheckResult] = []
    notices: list[str] = []
    progress = CheckProgress(enabled=options.progress)
    try:
        identity = RunIdentity.start(root, config, tools, judging_files(config))
        catalog = load_guidance(ADAPTERS)
        code, document = _run_check_engine(
            root, config, selection=selection, results=results, progress=progress,
        )
        code, document = identity.finish(code, document, notices)
        require_complete_reads()
        document["guidance"] = run_guidance(catalog, (row["adapter"] for row in document["checks"]))
        _publish_check_map(document, options.map_path)
    except GateError:
        progress.end(EXECUTION_ERROR)
        raise
    progress.end(document["decision"])
    _publish_check(document, results, notices, json_output=json_output)
    return code
