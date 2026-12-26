"""Shared check machinery, the check runner and the combined check command.

DECISION_MESSAGES supplies the accepted decision for both reporting
and exit-status selection.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import re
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
from types import FrameType, MappingProxyType
from typing import Final, Literal, TextIO, TypedDict

from . import gate_result as gate_result
from . import guidance, ledger, runner, thresholds
from .adapter_core import AdapterContext, CatalogRule, ProfileRule
from .adapters import (
    ADAPTERS,
    AdapterDescriptor,
    GraphCache,
    bounded_graph_report,
    check_descriptor,
    empty_class_selection,
    language_drivers,
    load_config,
    measure_change_cost,
    measure_history,
)
from .files import (
    CheckScope,
    DiffBaseOverride,
    GitInspectionError,
    Inventory,
    InventoryClasses,
    ReadRecord,
    Repository,
    SourceLanguage,
    Violation,
    selection_classes,
)
from .gate_result import (
    CheckOutcome, CheckResult as CheckResult, CheckRun, LedgerEntry, measurement_payload,
    ResultField, tail_diagnostics,
)
from .graph_evidence import DependencyGraph, Direction
from .guidance import (
    BUILTIN_CHECKS, advice_lines, general_lines, load_guidance, run_guidance, validate_advice,
)
from .identity import RunIdentity
from .json_input import JsonObject, JsonValue, array, field as json_field, load_json, mapping
from .policy import (
    Builtin,
    CheckDef,
    Config,
    ConfigDocument,
    ConfigError,
    SuiteSpec,
    GateError as GateError,
    PolicyTable,
    CHECK_BUDGET_SECONDS,
    RULE_FIELD,
    UsageError,
)
from .runner import (
    REJECTED,
    CheckDeadline,
    ExecutionOutcome,
    RunLimits,
    Scratch,
)
from .tools import (
    ResolvedTool,
    RunTools,
    default_lock_path,
    resolved_tools,
    tool_cache_dir,
)

RUN_ALLOWANCE_SECONDS = 300
_FILES_MEASURED = "files"
_RUN_ERROR_FIELD: Final = "error"
_PARTIAL: Final = "partial"
_PREFLIGHT: Final = "preflight"
BUILTIN_RULES: Mapping[str, tuple[CatalogRule, ...]] = {
    **{check.name: CatalogRule.catalog((), *check.rules) for check in BUILTIN_CHECKS},
    "profile": CatalogRule.catalog((), "ruff-floor", kind=CatalogRule.REFUSAL),
}


class _RunCleanupError(UsageError):
    """The run directory could not be removed after the checks ran."""


def _require_distinct(command: str, identifiers: list[str]) -> None:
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


def _needed_order(config: Config, selected: list[CheckDef]) -> list[str]:
    """Insert each selected check's prerequisites ahead of the check that consumes their evidence."""
    closures = _requirement_closures(config)
    needed = {check.id for check in selected}
    for check in selected:
        needed.update(closures.get(check.id, ()))
    return config.ordered_checks(needed)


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


class _PreflightWidened(TypedDict):
    """Name one file-local or suite check a preflight run measured whole and why."""
    id: str
    reason: str


class _PreflightSelected(TypedDict):
    """Name the selected files one suite check's runner received in a preflight."""
    id: str
    files: list[str]


class _PreflightGraph(TypedDict):
    """State whether the module graph is incomplete and how many unresolved rows it holds."""
    incomplete: bool
    unresolved: int


class _PreflightReport(TypedDict):
    """List in policy order the checks a preflight narrowed, widened or ran on selected tests."""
    changed_only: list[str]
    widened: list[_PreflightWidened]
    selected: list[_PreflightSelected]
    graph: _PreflightGraph


class _RuleReport(TypedDict):
    """List the catalog rules that ran and the ones that did not."""
    ran: list[str]
    not_run: list[str]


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
    report: _PreflightReport | None = None
    runs: dict[str, Callable[[AdapterContext], CheckResult]] = field(default_factory=dict)
    selected_unresolved: dict[str, int] = field(default_factory=dict)

    def files(self, check: CheckDef, files: list[str]) -> list[str]:
        """Return the inventory files the check measures."""
        if check.id not in self.checks or check_descriptor(check).affected_by_change:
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
        widened.append(_PreflightWidened(id=check_id, reason=reason))
        widened.sort(key=lambda row: self.order.index(row["id"]))

    def graph_status(self, completed: Mapping[str, CheckResult]) -> _PreflightGraph:
        """Report whether the configured graph is incomplete and how many unresolved rows it holds."""
        if not self.graph:
            return _PreflightGraph(incomplete=False, unresolved=0)
        result = completed[self.graph]
        graph = result.graph
        if graph is None:
            return _PreflightGraph(incomplete=True, unresolved=0)
        evidence = graph.evidence
        return _PreflightGraph(
            incomplete=bool(evidence.unresolved or evidence.reader_refusals),
            unresolved=len(evidence.unresolved),
        )

    def select(self, check_id: str, completed: dict[str, CheckResult], classes: Mapping[str, str]) -> None:
        """Choose the tests a suite check runs from the graph measured before it, or widen it with reasons."""
        if check_id not in self.suites:
            return
        reach = _GraphReach(self.graph, completed)
        if self.graph in completed:
            assert self.report is not None
            self.report["graph"] = self.graph_status(completed)
        reasons = self.suites[check_id] or [
            *reach.gaps(self.root, self.paths), *reach.unreached(self.paths, classes),
        ]
        if reasons:
            self.widen(check_id, "; ".join(reasons))
            return
        self.runs[check_id] = partial(self._run_selection, reached=reach.reached(self.paths))

    def selection_note(self, check: CheckDef) -> str:
        """Name the incomplete selection a coverage check judges when its graph has unresolved rows."""
        if check.id not in self.checks:
            return ""
        rows = max((self.selected_unresolved.get(name, 0) for name in check.required), default=0)
        if not rows:
            return ""
        return (
            f"the module graph is incomplete with {rows} unresolved row{'' if rows == 1 else 's'}; "
            "a test outside the selection may cover the code"
        )

    def _run_selection(self, context: AdapterContext, *, reached: frozenset[str]) -> CheckResult:
        descriptor = check_descriptor(context.check)
        assert descriptor.run_selection is not None and descriptor.run is not None and self.report is not None
        outcome = descriptor.run_selection(context, reached)
        if isinstance(outcome, str):
            self.widen(context.check.id, outcome)
            return descriptor.run(context)
        selected = _PreflightSelected(id=context.check.id, files=outcome.files)
        self.report["selected"].append(selected)
        self.selected_unresolved[context.check.id] = self.report["graph"]["unresolved"]
        outcome.result.test_selection = frozenset(outcome.files)
        return outcome.result


_NO_NARROWING: Final = _ChangedOnly(checks=(), paths=frozenset())


@dataclass(frozen=True, kw_only=True)
class _CheckExecution:
    prior: dict[str, CheckResult] = field(default_factory=dict)
    base_override: DiffBaseOverride = field(default_factory=DiffBaseOverride)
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
        """Name why the graph cannot select tests: no extraction, reader refusals, no changed path or
        one that is not a module."""
        result = self.completed[self.check_id]
        graph = result.graph
        if graph is None:
            return [f"the module graph check {self.check_id} did not extract the graph: {result.reason}"]
        if graph.evidence.reader_refusals:
            return [f"the module graph check {self.check_id} has reader refusals"]
        if not changed:
            return ["no path changed since the diff base"]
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

    @staticmethod
    def test_files(classes: Mapping[str, str]) -> frozenset[str]:
        """List the inventory paths of test-flagged classes."""
        return frozenset(path for path, name in classes.items() if InventoryClasses.is_test(name))

    def unreached(self, changed: frozenset[str], classes: Mapping[str, str]) -> list[str]:
        """Name each changed code module that no test file reaches through the graph edges."""
        graph = self.completed[self.check_id].graph
        if graph is None:
            return []
        modules = set(graph.modules)
        graph_index = DependencyGraph(graph.edges)
        test_files = self.test_files(classes)
        return [
            f"changed code path {path} is not reached by any test file"
            for path in sorted(changed & modules)
            if InventoryClasses.is_code(classes.get(path))
            and graph_index.reachable((path,), Direction.REVERSE).isdisjoint(test_files)
        ]

    def reached(self, changed: frozenset[str]) -> frozenset[str]:
        """Return the changed paths and every module that transitively imports one through the edges."""
        graph = self.completed[self.check_id].graph
        assert graph is not None
        return frozenset(DependencyGraph(graph.edges).reachable(changed, Direction.REVERSE))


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
    preflight: _PreflightReport | None = None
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


class _CapturedText(io.StringIO):
    def __init__(self) -> None:
        super().__init__()
        self._bytes = io.BytesIO()

    @property
    def buffer(self) -> io.BytesIO:
        return self._bytes

    def raw(self) -> bytes:
        return self._bytes.getvalue()


def _replay_capture(stream: TextIO, capture: _CapturedText) -> None:
    stream.write(capture.getvalue())
    raw = capture.raw()
    if raw:
        stream.write(raw.decode("utf-8", "replace"))
    stream.flush()


def _run_check(
    check: CheckDef,
    *,
    workspace: _CheckWorkspace,
    execution: _CheckExecution = _DEFAULT_CHECK_EXECUTION,
    destination: _CheckDestination,
) -> CheckResult:
    descriptor = check_descriptor(check)
    deadline: CheckDeadline
    with CheckDeadline.scope(check.id, time.monotonic(), descriptor.budget_seconds(check.spec)) as deadline:
        start = deadline.started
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
            selection_note=narrowing.selection_note(check),
        )
        selected_descriptor = narrowing.descriptor(check.id, descriptor)
        with runner.missing_tools(SourceLanguage.of_interpreter) as missing:
            assert selected_descriptor.run is not None
            empty = empty_class_selection(context)
            if empty is None:
                result = selected_descriptor.run(context)
            else:
                names, detail = empty
                reason = f"0 files (no files selected, classes: {', '.join(names) or 'none'})"
                if detail:
                    reason = f"{reason}. {detail}"
                    if selected_descriptor.coverage_scored_functions:
                        reason = f"{reason}; zero inputs is not a pass"
                outcome = gate_result.CheckOutcome.FAIL if detail else CheckOutcome.NOT_APPLICABLE
                print(f"{context.prefix}: {outcome}: {reason}", file=sys.stderr)
                result = CheckRun(effective, context.prefix).result(
                    outcome, budget_seconds=selected_descriptor.budget_seconds(check.spec),
                    reason=reason, measurement={_FILES_MEASURED: 0},
                )
                result.duration_seconds = 0.0
        ledger.record(context, descriptor, result, missing)
        result.reports_function_measurements = descriptor.reports_function_measurements
        result.coverage_scored_functions = descriptor.coverage_scored_functions
    result.duration_seconds = time.monotonic() - start
    return result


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
        execution=ExecutionOutcome.COMPLETED if error is None else ExecutionOutcome.RUN_ERROR,
        duration_seconds=completion.duration_seconds,
        budget_seconds=None,
        findings=[
            {
                ResultField.SUBJECT: row.subject, RULE_FIELD: row.rule, "message": row.message,
                ResultField.BLOCKING: True,
            }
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
        sum(check_descriptor(check).budget_seconds(check.spec) for check in selected_checks)
        + RUN_ALLOWANCE_SECONDS
    )


_SignalHandler = Callable[[int, FrameType | None], None] | int | None


def _remove_run_directory(directory: tempfile.TemporaryDirectory[str], *, report: bool = False) -> None:
    try:
        directory.cleanup()
    except OSError as error:
        message = f"check: cannot remove the run directory {directory.name}: {error}"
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
        descriptor = check_descriptor(check)
        result = CheckRun(replace(check, descriptor=descriptor), f"check: {check.id}").result(
            "unsupported", execution=ExecutionOutcome.RUN_ERROR,
            budget_seconds=descriptor.budget_seconds(check.spec),
            reason="skipped because inventory failed",
        )
        result.duration_seconds = 0.0
        return result
    evidence_dir = directory / check.id
    evidence_dir.mkdir()
    prefix = f"check: {check.id}"
    output, diagnostics = _CapturedText(), _CapturedText()
    try:
        try:
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(diagnostics):
                result = _run_check(
                    check,
                    workspace=_CheckWorkspace(
                        root=workspace.root, config=workspace.config,
                        files=workspace.files, classes=workspace.classes,
                    ),
                    execution=_CheckExecution(
                        prior=prior, base_override=dependencies.diff,
                        graph_cache=dependencies.graph_cache, changed_only=dependencies.changed_only,
                    ),
                    destination=_CheckDestination(prefix=prefix, evidence_dir=evidence_dir),
                )
        except BaseException:
            _replay_capture(sys.stdout, output)
            _replay_capture(sys.stderr, diagnostics)
            raise
    except MemoryError:
        reason = f"process memory bound {runner.RunLimits.memory_bound()} exceeded"
        return CheckRun(check, prefix).result(CheckOutcome.FAIL, reason=reason)
    return result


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
        for name, _binary, chunk in self.output:
            stream = sys.stdout if name == "stdout" else sys.stderr
            if isinstance(chunk, bytes):
                stream.buffer.write(chunk)
            elif isinstance(chunk, str):
                stream.write(chunk)
            else:
                stream.flush()


@dataclass(frozen=True)
class _BatchDelivery:
    units: Sequence[_UnitDelivery | None]
    emitted: int = 0
    failures: tuple[_UnitDelivery, ...] = ()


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
        return _UnitDelivery(None, [], None, ReadRecord.current().failures, _failure_chain(error), failing)
    return _UnitDelivery(results, output, resolved_tools(), ReadRecord.current().failures)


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
            visible = (self.closures[check.id] | {Builtin.INVENTORY}).intersection(self.completed)
            prior = {identifier: self.completed[identifier] for identifier in visible}
            self.dependencies.changed_only.select(check.id, self.completed, self.workspace.classes)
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
                Scratch.make_writable(path)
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


def _dispatch_workers(
    dispatch: _ConfiguredDispatch, batch: list[_Unit],
    results: list[CheckResult], progress: CheckProgress,
) -> _BatchDelivery:
    """Collect every delivery, emitting the successful prefix as it arrives."""
    stdout_name: _StreamName = "stderr" if sys.stdout is sys.stderr else "stdout"
    execute = partial(_measure_unit_in_worker, dispatch=dispatch, stdout_name=stdout_name)
    with CheckDeadline.scope(batch[0][0].id, time.monotonic(), 0.0) as deadline:
        deadline.step = "concurrent batch"
        jobs = _worker_jobs(batch, progress)
        with runner.Workers.concurrent(jobs, execute) as deliveries:
            collected: list[_UnitDelivery] = []
            failures: list[_UnitDelivery] = []
            emitted = 0
            for index, delivery in enumerate(deliveries):
                deadline.check = batch[min(index + 1, len(batch) - 1)][0].id
                collected.append(delivery)
                ReadRecord.current().failures.extend(delivery.failed_reads)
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
    parent = resolved_tools()
    if parent is not None and delivery.resolutions is not None:
        for tool_name, resolution in delivery.resolutions.items():
            parent.setdefault(tool_name, resolution)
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
        detail = _chain_description(failure.failure)
        error.add_note(f"concurrent worker for check {failure.check_id} also failed: {detail}")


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
    if collected.failures:
        first, *rest = collected.failures
        detail = _chain_description(first.failure)
        error = GateError(f"concurrent worker for check {first.check_id} failed: {detail}")
        _add_worker_notes(error, rest)
        raise error


def _dispatch_batch(
    dispatch: _ConfiguredDispatch, batch: list[_Unit], results: list[CheckResult], progress: CheckProgress,
) -> None:
    if runner.Workers.pool() > 1 and len(batch) > 1:
        collected = _dispatch_workers(dispatch, batch, results, progress)
    else:
        collected = _BatchDelivery([None] * len(batch))
    _apply_deliveries(dispatch, batch, collected, results, progress)


def _pinned_diff_base(root: Path, selection: _PolicySelection) -> DiffBaseOverride:
    """Resolve what the selected checks compare with, before any of them can move a reference."""
    judged = selection.base_override or DiffBaseOverride()
    judged.pin(root, (check.diff_reference for check in selection.selected_checks if check.diff_reference))
    return judged


def _prepare_dispatch(
    directory: Path,
    *,
    workspace: CheckInventory,
    selection: _PolicySelection,
    results: list[CheckResult],
) -> _ConfiguredDispatch:
    return _ConfiguredDispatch(
        directory, workspace,
        _DispatchDependencies(
            diff=_pinned_diff_base(workspace.root, selection), graph_cache=GraphCache(),
            changed_only=selection.changed_only or _NO_NARROWING,
        ),
        {result.id: result for result in results if result.id == Builtin.INVENTORY},
        _requirement_closures(workspace.config),
    )


def run_policy_checks(
    *,
    workspace: CheckInventory,
    selection: CheckSelectionPlan = _DEFAULT_CHECK_SELECTION_PLAN,
    results: list[CheckResult] | None = None,
    progress: CheckProgress = _NO_PROGRESS,
) -> list[CheckResult]:
    """Execute selected adapters in the selection's order inside a temporary evidence directory."""
    config = workspace.config
    selected = list(config.checks) if selection.selected_ids is None else selection.selected_ids
    selected_checks = [config.checks[identifier] for identifier in selected]
    if results is None:
        results = []
    run_directory = Scratch.directory(prefix="qg-run-")
    limit = _run_limit(selected_checks)

    def handler(_signum: int, _frame: FrameType | None) -> None:
        raise CheckDeadline.TimeoutError(limit, RUN_ALLOWANCE_SECONDS)

    previous = signal.signal(signal.SIGALRM, handler)
    signal.setitimer(signal.ITIMER_REAL, limit)
    try:
        try:
            directory = Path(run_directory.name)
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
        except BaseException:
            _remove_run_directory(run_directory, report=True)
            raise
        else:
            _remove_run_directory(run_directory)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0.0)
        signal.signal(signal.SIGALRM, previous)
    return results


def _builtin_failures(results: list[CheckResult]) -> list[str]:
    return [
        result.id
        for result in results
        if result.kind in Builtin and not result.is_satisfied()
    ]


def _check_failures(results: list[CheckResult]) -> list[str]:
    return [
        result.id
        for result in results
        if result.kind == "check" and not result.is_satisfied()
    ]


def _nonempty_text(value: JsonValue | None) -> str | None:
    if isinstance(value, str) and value:
        return value
    return None


def _first_text(record: JsonObject, keys: tuple[str, ...], default: str) -> str:
    for key in keys:
        value = _nonempty_text(record.get(key))
        if value is not None:
            return value
    return default


def _item_lines(rank: int, item: JsonObject) -> list[str]:
    name = _first_text(item, ("check",), "")
    if item.get("kind") == "check":
        standing = _first_text(item, ("standing",), ExecutionOutcome.RUN_ERROR)
        reason = _first_text(item, ("reason",), "")
        command = _first_text(item, ("command",), "")
        return [f"  {rank}. {name}: {standing}: {reason}", f"  Command: {command}"]
    place = f"{name} {_first_text(item, ('location',), '')}".rstrip()
    count = item.get("count")
    count_text = f" ({count} findings)" if type(count) is int and count > 1 else ""
    problem = [text for key in ("rule", "message", "detail") if (text := _nonempty_text(item.get(key)))]
    return [f"  {rank}. {place}{count_text}: {': '.join(problem)}"]


def _item_advice_lines(document: gate_result.RunDocument, items: list[JsonObject]) -> list[str]:
    adapters = {row["id"]: row["adapter"] for row in document["checks"]}
    guidance = document["guidance"]["adapters"]
    lines: list[str] = []
    seen: set[str] = set()
    for item in items:
        check = _nonempty_text(item.get("check"))
        if check is None or check in seen:
            continue
        seen.add(check)
        lines.extend(advice_lines(check, guidance[adapters[check]]))
    return lines


def _remaining_part(raw: JsonValue) -> str | None:
    row = mapping(raw, "remaining findings")
    layer = _nonempty_text(row.get("layer"))
    count = row.get("findings")
    if layer is None or type(count) is not int:
        return None
    noun = "finding" if count == 1 else "findings"
    return f"{layer} {count} {noun}"


def _later_line(model: JsonObject) -> str | None:
    remaining = model.get(guidance.REMAINING)
    if not isinstance(remaining, list):
        return None
    parts = [part for raw in remaining if (part := _remaining_part(raw)) is not None]
    if not parts:
        return None
    return (
        f"check: later work waits: {', '.join(parts)}; "
        "run the check again before working on it"
    )


def _failure_summary(results: list[CheckResult]) -> tuple[list[str], list[str]]:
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
    return roots, consequences


def _header_lines(
    model: JsonObject, later: str | None, consequences: list[str],
) -> list[str]:
    lines: list[str] = []
    if consequences:
        lines.append(f"check: consequences ({'; '.join(consequences)})")
    lines.append("check: standard: python3 -I qg.py standard")
    if ordered := array(model.get(guidance.VALUE_ONLY, []), "value_only"):
        lines.append(f"check: churn not measured; {', '.join(map(str, ordered))} ordered by value alone")
    if later is not None:
        lines.append(later)
    return lines


def _rejection_lines(
    document: gate_result.RunDocument, model: JsonObject, roots: list[str], headers: list[str],
) -> list[str]:
    """Report the first fix items and their advice before the rejection verdict."""
    raw_items = model.get(guidance.ITEMS)
    items = [mapping(raw, "next item") for raw in array(raw_items or [], "next_items")]
    lines = list(headers)
    if items:
        lines.append("check: fix first:")
        for rank, item in enumerate(items, 1):
            lines.extend(_item_lines(rank, item))
        lines.extend(_item_advice_lines(document, items))
    lines.append(f"check: failed ({', '.join(roots)})")
    return lines


def _class_checks(config: Config, name: str) -> list[str]:
    """List the checks whose adapters judge files of one inventory class."""
    return [
        check.id for check in config.checks.values()
        if name in selection_classes(check, {name: name})
    ]


def _result_document(
    root: Path,
    config: Config,
    *,
    evidence: _ResultEvidence,
    selection: _FinalizeSelection,
    inventoried: Iterable[str],
) -> gate_result.RunDocument:
    document = gate_result.run_document(root, config.policy_sha256)
    document.update(gate_result.RunDocument(
        decision=evidence.decision,
        state=_state_decision(config, evidence.results, unevaluated=selection.unevaluated),
        classes={
            name: {
                "code": InventoryClasses.TABLE[name].code, "checks": _class_checks(config, name),
                "description": InventoryClasses.TABLE[name].description,
            }
            for name in sorted(set(inventoried))
        },
        checks=[result.to_json() for result in evidence.results],
        ledger=list(chain.from_iterable(result.ledger for result in evidence.results)),
        rules=measurement_payload(rule_report(evidence.results)),
    ))
    if selection.preflight is not None:
        document[_PREFLIGHT] = measurement_payload(selection.preflight)
    elif selection.selected is not None:
        document["selected"] = list(selection.selected)
    return document


def _inventory_row(
    root: Path, path: str, classes: InventoryClasses, violations: list[Violation],
) -> dict[str, str | int | bool | None]:
    row: dict[str, str | int | bool | None] = {
        ResultField.PATH: path, "class": classes.get(path), "lines": None, ResultField.KIND: "not_regular",
        "code": path in classes.code_paths,
    }
    if path in classes.gitlinks:
        row[ResultField.KIND] = "gitlink"
        return row
    try:
        raw = Repository(root).read(path)
    except GateError as error:
        violations.append(Violation.unreadable(path, str(error)))
        return row
    if raw is not None:
        if b"\x00" in raw:
            row[ResultField.KIND] = "binary"
        else:
            row[ResultField.KIND] = "text"
            row["lines"] = raw.count(b"\n")
    return row


DECISION_MESSAGES = {
    "accepted": "check: passed",
    _PARTIAL: "check: partial run passed",
    _PREFLIGHT: "check: preflight passed",
}


def _languages_measured(languages: tuple[str, ...], results: Sequence[CheckResult]) -> bool:
    return any(
        entry["status"] == ledger.MEASURED and entry["language"] in languages
        for result in results for entry in result.ledger
    )


def _rule_ran(rule: CatalogRule, results: Sequence[CheckResult]) -> bool:
    """Report whether a check of the rule's adapter measured the repository or a language the rule reads."""
    if rule.kind != CatalogRule.FINDING:
        return False
    if rule.languages:
        return _languages_measured(rule.languages, results)
    return any(result.completed_with_verdict() for result in results)


def _require_catalog_rules(result: CheckResult, catalog: Sequence[CatalogRule]) -> None:
    rules = [f"{result.adapter}/{rule.id}" for rule in catalog]
    for finding in result.finding_documents():
        rule = finding.get(RULE_FIELD)
        if rule not in rules:
            raise GateError(
                f"{result.id}: finding {finding.get(ResultField.SUBJECT)!r} names rule {rule!r}, "
                f"expected one of {', '.join(rules)}",
            )


def rule_report(results: list[CheckResult]) -> _RuleReport:
    """List the catalog rules that ran and those that did not, refusing a finding outside the catalog."""
    catalog = {**BUILTIN_RULES, **{name: descriptor.rules for name, descriptor in ADAPTERS.items()}}
    own: dict[str, list[CheckResult]] = defaultdict(list)
    for result in results:
        _require_catalog_rules(result, catalog[result.adapter])
        own[result.adapter].append(result)
    report = _RuleReport(ran=[], not_run=[])
    for adapter, rules in catalog.items():
        for rule in rules:
            report["ran" if _rule_ran(rule, own[adapter]) else "not_run"].append(f"{adapter}/{rule.id}")
    return report


_DETAIL_LINE = "check: --json holds every detail this log leaves out"
_TIME_PATTERN = re.compile(r"(?<![\d.])\d+(?:\d*\.\d+)?s\b")
_RESOURCE_FIELDS = (
    ("slowest_tests", "slowest tests", "duration_seconds", "s"),
    ("highest_memory_tests", "highest-memory tests", "peak_rss_mib", " MiB RSS"),
)
_PLACE_GAPS = MappingProxyType({
    "unresolved": "unresolved dependencies",
    "unresolved_launches": "unresolved launches",
    "unresolved_calls": "unresolved calls",
    "reader_refusals": "reader refusals",
})
_GENERIC_THRESHOLD_REASON = "findings did not satisfy the threshold"


def _json_number(value: JsonValue | None) -> int | float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return value


def _one_line(text: str) -> str:
    return " ".join(text.splitlines())


def _text_or(value: JsonValue | None, fallback: str) -> str:
    return _nonempty_text(value) or fallback


def _not_measured_items(result: CheckResult) -> list[JsonValue]:
    measurement = result.measurement
    if not isinstance(measurement, Mapping):
        return []
    value = measurement.get("not_measured")
    return value if isinstance(value, list) else []


def _add_gap(counts: dict[str, int], reason: str, count: int) -> None:
    if count > 0 and reason:
        counts[reason] = counts.get(reason, 0) + count


def _measurement_rows(value: JsonValue | None, label: str) -> list[JsonObject]:
    if not isinstance(value, list):
        return []
    return [mapping(row, label) for row in value if isinstance(row, dict)]


def _entry_reason(entry: LedgerEntry) -> str:
    reason = entry["reason"]
    subject = entry.get("subject")
    if (
        entry.get("kind") == "dynamic-evaluation"
        and subject
        and reason.startswith(f"{subject}: ")
    ):
        return reason.removeprefix(f"{subject}: ")
    return reason


def _ledger_gaps(result: CheckResult, counts: dict[str, int]) -> None:
    for entry in result.ledger:
        if entry["status"] == ledger.NOT_MEASURED:
            _add_gap(counts, _entry_reason(entry), len(entry["paths"]) or 1)
        elif entry["status"] == ledger.EXCLUDED:
            _add_gap(counts, _entry_reason(entry), len(entry["paths"]))


def _expressed_languages(result: CheckResult) -> set[str | None]:
    return {
        entry["language"]
        for entry in result.ledger
        if entry["status"] == ledger.NOT_MEASURED
    }


def _tool_gaps(result: CheckResult, counts: dict[str, int]) -> None:
    measurement = result.measurement
    if not isinstance(measurement, Mapping):
        return
    expressed = _expressed_languages(result)
    for row in _measurement_rows(measurement.get("missing_tools"), "missing tools"):
        tool = _nonempty_text(row.get("tool"))
        if tool is not None and row.get("language") not in expressed:
            _add_gap(counts, f"missing {tool}", 1)


def _reader_gaps(result: CheckResult, counts: dict[str, int]) -> None:
    measurement = result.measurement
    if not isinstance(measurement, Mapping):
        return
    expressed = _expressed_languages(result)
    for row in _measurement_rows(measurement.get("missing_readers"), "missing readers"):
        driver = _nonempty_text(row.get("driver"))
        if driver is None or row.get("language") in expressed:
            continue
        paths = row.get("paths")
        count = len(paths) if isinstance(paths, list) else 0
        _add_gap(counts, f"no {driver} reader", max(count, 1))


def _place_gaps(result: CheckResult, counts: dict[str, int]) -> None:
    measurement = result.measurement
    if not isinstance(measurement, Mapping):
        return
    for key, reason in _PLACE_GAPS.items():
        rows = _measurement_rows(measurement.get(key), key)
        if rows:
            _add_gap(counts, reason, len(rows))


def _left_out_gaps(result: CheckResult, counts: dict[str, int]) -> None:
    measurement = result.measurement
    if not isinstance(measurement, Mapping):
        return
    left_out = measurement.get("left_out")
    if isinstance(left_out, Mapping):
        for reason, paths in left_out.items():
            if isinstance(reason, str):
                _add_gap(counts, reason, len(paths) if isinstance(paths, list) else 1)


def _reason_field_gaps(result: CheckResult, counts: dict[str, int]) -> None:
    measurement = result.measurement
    if not isinstance(measurement, Mapping):
        return
    for key in ("unmeasured", "refactor_unmeasured"):
        for row in _measurement_rows(measurement.get(key), key):
            reason = _nonempty_text(row.get("reason")) or "not measured"
            _add_gap(counts, reason, 1)


def _not_measured_row_gaps(result: CheckResult, counts: dict[str, int]) -> None:
    for item in _not_measured_items(result):
        if isinstance(item, Mapping):
            row = mapping(item, "not measured row")
            _add_gap(counts, _text_or(row.get("reason"), "not measured"), 1)


def _not_measured_text_gaps(result: CheckResult, counts: dict[str, int]) -> None:
    for item in _not_measured_items(result):
        if isinstance(item, str):
            reason = "unresolved target" if "unresolved" in item else item
            _add_gap(counts, reason, 1)


def _suite_gaps(result: CheckResult, counts: dict[str, int]) -> None:
    measurement = result.measurement
    if not isinstance(measurement, Mapping):
        return
    for row in _measurement_rows(measurement.get("suites"), "suite measurements"):
        if row.get("status") == "not measured":
            reason = (
                _nonempty_text(row.get("reason"))
                or _nonempty_text(row.get("suite"))
                or "suite not measured"
            )
            _add_gap(counts, reason, 1)


def _scope_gaps(result: CheckResult, counts: dict[str, int]) -> None:
    measurement = result.measurement
    if not isinstance(measurement, Mapping):
        return
    scope = measurement.get("changed_test_scope")
    if isinstance(scope, Mapping) and scope.get("status") == "not measured":
        reason = _nonempty_text(scope.get("reason")) or "changed test scope not measured"
        _add_gap(counts, reason, 1)


def _unmeasured_suite_gaps(result: CheckResult, counts: dict[str, int]) -> None:
    measurement = result.measurement
    if not isinstance(measurement, Mapping):
        return
    suites = measurement.get("unmeasured_suites")
    if isinstance(suites, list):
        _add_gap(counts, "no native suite driver", len(suites))


_GAP_COLLECTORS = (
    _ledger_gaps,
    _tool_gaps,
    _reader_gaps,
    _place_gaps,
    _left_out_gaps,
    _reason_field_gaps,
    _not_measured_row_gaps,
    _not_measured_text_gaps,
    _suite_gaps,
    _scope_gaps,
    _unmeasured_suite_gaps,
)


def _summary_override(result: CheckResult) -> str | None:
    if result.summary:
        return result.summary
    if result.outcome == CheckOutcome.NOT_APPLICABLE and result.reason:
        return _one_line(result.reason)
    return None


def _measured_quantity(result: CheckResult) -> str | None:
    measurement = result.measurement
    if isinstance(measurement, Mapping):
        tests = _json_number(measurement.get(ResultField.TESTS))
        if tests is not None:
            return f"{thresholds.format_number(tests)} tests"
    measured = sum(
        len(entry["paths"]) for entry in result.ledger if entry["status"] == ledger.MEASURED
    )
    return f"{measured} files measured" if measured else None


def _line_prefix(result: CheckResult) -> str:
    if result.outcome == CheckOutcome.FAIL:
        return f"check: {result.id}: failed"
    if result.outcome == CheckOutcome.PASS:
        return f"check: {result.id} ({result.adapter}): passed"
    label = result.outcome.replace("_", " ")
    return f"check: {result.id} ({result.adapter}): {label}"


def _gap_suffix(gaps: Mapping[str, int]) -> str:
    if not gaps:
        return ""
    listed = ", ".join(f"{count} ({reason})" for reason, count in sorted(gaps.items()))
    return f"; not measured: {listed}"


def _other_rule_suffix(result: CheckResult) -> str:
    if result.is_satisfied():
        return ""
    blocking: set[str] = set()
    other: set[str] = set()
    for doc in result.finding_documents():
        rule = _text_or(doc.get("rule"), result.adapter)
        target = blocking if _is_blocking(doc, result.outcome) else other
        target.add(rule)
    missing = sorted(other - blocking)
    return f"; other rules: {', '.join(missing)}" if missing else ""


def _summary_line(result: CheckResult) -> str:
    summary = _summary_override(result) or _measured_quantity(result)
    parts: list[str] = []
    if summary is not None:
        parts.append(summary)
    if summary is None or _TIME_PATTERN.search(summary) is None:
        parts.append(f"{result.duration_seconds:.3f}s")
    gaps: dict[str, int] = {}
    for collect in _GAP_COLLECTORS:
        collect(result, gaps)
    prefix = _line_prefix(result)
    return (
        f"{prefix} ({', '.join(parts)}){_gap_suffix(gaps)}{_other_rule_suffix(result)}"
    )


def _location_text(doc: JsonObject) -> str:
    return (
        _nonempty_text(doc.get("location"))
        or _nonempty_text(doc.get("file"))
        or _nonempty_text(doc.get(ResultField.SUBJECT))
        or ""
    )


def _finding_message(doc: JsonObject) -> str | None:
    message = _nonempty_text(doc.get("message"))
    if message is not None:
        return _one_line(message)
    measurement = doc.get("measurement")
    if isinstance(measurement, Mapping):
        for key in ("message", "failure"):
            text = _nonempty_text(measurement.get(key))
            if text is not None:
                return _one_line(text)
    return None


def _finding_parts(
    result: CheckResult, doc: JsonObject,
) -> tuple[
    str, str, str, str, str | None, Callable[[float], str], str, bool,
]:
    subject = _text_or(doc.get(ResultField.SUBJECT), result.id)
    location = _location_text(doc)
    rule = _text_or(doc.get("rule"), result.adapter)
    kind = _text_or(doc.get("kind"), "metric")
    message = _finding_message(doc)
    descriptor = ADAPTERS.get(result.adapter)
    noun = descriptor.subject_noun if descriptor is not None else ""
    display = descriptor.display if descriptor is not None else thresholds.format_number
    occurrence = (
        descriptor is not None
        and descriptor.failure_wording == AdapterDescriptor.OCCURRENCE_FAILURE_WORDING
    )
    return subject, location, rule, kind, message, display, noun, occurrence


def _with_finding_message(line: str, message: str | None) -> str:
    return line if message is None else f"{line}: {message}"


def _numeric_finding_line(
    result: CheckResult, doc: JsonObject, value: int | float, bound: int | float,
) -> str:
    subject, location, rule, kind, message, display, noun, occurrence = _finding_parts(
        result, doc,
    )
    label = f"new {noun} {subject}" if noun else subject
    shown = display(value)
    limit = display(bound)
    if shown == limit:
        shown = repr(float(value))
    if occurrence:
        times = "time" if value == 1 else "times"
        detail = f"occurs {shown} {times}, exceeding threshold {limit} (bound {limit})"
    else:
        detail = f"value {shown} exceeds threshold {limit} (bound {limit})"
    line = f"check: {result.id}: {rule}: {kind}: {label}: {detail} at {location}"
    return _with_finding_message(line, message)


def _text_finding_line(result: CheckResult, doc: JsonObject) -> str:
    subject, location, rule, _kind, message, _display, _noun, _occurrence = _finding_parts(
        result, doc,
    )
    code = _nonempty_text(doc.get("code"))
    column = _json_number(doc.get("column"))
    if code is not None and column is not None:
        line_number = doc.get(ResultField.LINE)
        return (
            f"check: {result.id}: {rule}: {_one_line(subject)}: "
            f"Line: {line_number}, Column: {thresholds.format_number(column)}, RuleID: {code}"
        )
    if message is None:
        return f"check: {result.id}: {rule}: {subject} at {location}"
    return _with_finding_message(f"check: {result.id}: {rule}", message)


def _is_blocking(doc: JsonObject, outcome: str) -> bool:
    flag = doc.get(ResultField.BLOCKING)
    return flag is True or (flag is None and outcome == CheckOutcome.FAIL)


def _finding_lines(result: CheckResult) -> list[str]:
    lines: list[str] = []
    seen: set[str] = set()
    for doc in result.finding_documents():
        if not _is_blocking(doc, result.outcome):
            continue
        value = _json_number(doc.get("value"))
        bound = _json_number(doc.get("threshold")) or 0
        line = (
            _numeric_finding_line(result, doc, value, bound)
            if value is not None else _text_finding_line(result, doc)
        )
        if line not in seen:
            seen.add(line)
            lines.append(line)
    return lines


def _reason_needed(result: CheckResult, blocking: Sequence[str]) -> str | None:
    reason = result.reason
    if reason is None:
        return None
    if reason == _GENERIC_THRESHOLD_REASON:
        return None
    flat = _one_line(reason)
    searchable = "\n".join((_summary_override(result) or "", *blocking))
    if flat in searchable:
        return None
    return f"check: {result.id}: {flat}"


def _error_line(result: CheckResult) -> str | None:
    error = result.diagnostics.error
    if error is None or error == result.reason or error in (result.reason or ""):
        return None
    return f"check: {result.id}: error: {_one_line(error)}"


def _memory_line(result: CheckResult) -> str | None:
    if result.diagnostics.argv is None:
        return None
    if any(
        "process memory bound" in text
        for text in (result.reason or "", result.diagnostics.output_tail)
    ):
        return None
    return f"check: {result.id}: process memory bound {runner.RunLimits.memory_bound()}"


def _reader_refusal_lines(result: CheckResult) -> list[str]:
    measurement = result.measurement
    if not isinstance(measurement, Mapping):
        return []
    lines: list[str] = []
    for row in _measurement_rows(measurement.get("reader_refusals"), "reader refusals"):
        file = _nonempty_text(row.get("file"))
        line = _json_number(row.get("line"))
        message = _nonempty_text(row.get("message"))
        if file is not None and line is not None and message is not None:
            lines.append(
                f"check: {result.id}: {file}:{thresholds.format_number(line)}: {message}"
            )
    return lines


def _output_lines(result: CheckResult) -> list[str]:
    diagnostics = result.diagnostics
    if diagnostics.argv is None or not diagnostics.output_tail:
        return []
    shown = len(diagnostics.output_tail.encode("utf-8"))
    header = (
        f"check: {result.id}: output tail "
        f"(last {shown} of {diagnostics.output_bytes} bytes):"
    )
    return [header, *(
        f"check: {result.id}: | {line}"
        for line in diagnostics.output_tail.rstrip().splitlines()
    )]


def _failure_notes(result: CheckResult, blocking: Sequence[str]) -> list[str]:
    lines: list[str] = []
    reason = None if result.kind in Builtin and blocking else _reason_needed(result, blocking)
    for text in (reason, _error_line(result), _memory_line(result)):
        if text is not None:
            lines.append(text)
    lines.extend(_reader_refusal_lines(result))
    lines.extend(_output_lines(result))
    return lines


def _needs_test_resources(results: Sequence[CheckResult]) -> bool:
    for result in results:
        if result.is_satisfied():
            continue
        descriptor = AdapterDescriptor.adapter_for(result.adapter)
        if descriptor is not None and descriptor.needs_suite:
            return True
    return False


def _resource_values(
    resources: Mapping[str, JsonValue], key: str, label: str, measurement_field: str, unit: str,
) -> str:
    values = [
        f"{json.dumps(identifier)} ({amount:.3f}{unit})"
        for item in _measurement_rows(resources.get(key), label)[:3]
        if (identifier := _nonempty_text(item.get("id"))) is not None
        and (amount := _json_number(item.get(measurement_field))) is not None
    ]
    return ", ".join(values) or "not measured"


def _test_resource_lines(results: Sequence[CheckResult]) -> list[str]:
    if not _needs_test_resources(results):
        return []
    lines: list[str] = []
    for result in results:
        resources = result.report_fields.get("test_resources")
        if not isinstance(resources, Mapping):
            continue
        slowest = _resource_values(resources, *_RESOURCE_FIELDS[0])
        highest = _resource_values(resources, *_RESOURCE_FIELDS[1])
        lines.append(f"check: {result.id}: {_RESOURCE_FIELDS[0][1]}: {slowest}")
        lines.append(f"check: {result.id}: {_RESOURCE_FIELDS[1][1]}: {highest}")
    return lines


def _print_pass_summary(decision: str, results: list[CheckResult]) -> None:
    omitted = sum(result.outcome == CheckOutcome.NOT_APPLICABLE for result in results)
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
    stopped = [result.gap_lines() for result in results if result.configuration_error]
    return [f"check: error: {document.get(ExecutionOutcome.RUN_ERROR)}", *chain.from_iterable(stopped)]


def _publish_lines(lines: Sequence[str], *, error: bool = False) -> None:
    if lines:
        print(*lines, sep="\n", file=sys.stderr if error else sys.stdout, flush=True)


def _print_check_report(
    document: gate_result.RunDocument, results: list[CheckResult], notices: list[str],
) -> None:
    decision = document["decision"]
    passed: list[str] = []
    failed: list[str] = []
    for result in results:
        line = _summary_line(result)
        if result.is_satisfied():
            passed.append(line)
            continue
        failed.append(line)
        blocking = _finding_lines(result)
        failed.extend(blocking)
        failed.extend(_failure_notes(result, blocking))
    failed.extend(_test_resource_lines(results))
    _publish_lines(passed)
    _publish_lines(failed, error=True)
    if notices:
        print(*notices, sep="\n", file=sys.stderr)
        return
    if decision == ExecutionOutcome.RUN_ERROR:
        print(*_error_lines(document, results), sep="\n", file=sys.stderr)
        return
    if decision == REJECTED:
        model = guidance.ranked_items(mapping(document, "check result"))
        roots, consequences = _failure_summary(results)
        headers = _header_lines(model, _later_line(model), consequences)
        print(*_rejection_lines(document, model, roots, headers), sep="\n", file=sys.stderr)
        print(_DETAIL_LINE, file=sys.stderr, flush=True)
    else:
        _print_pass_summary(decision, results)
        print(_DETAIL_LINE, flush=True)


def _decision_exit_code(decision: str) -> int:
    if decision == ExecutionOutcome.RUN_ERROR:
        return 2
    if decision not in DECISION_MESSAGES:
        return 1
    return 0


def _check_decision(
    results: list[CheckResult], *, unevaluated: str | None,
) -> tuple[str, str | None]:
    for result in results:
        if result.configuration_error:
            return ExecutionOutcome.RUN_ERROR, result.reason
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
    if result.execution == "not_run" or result.outcome == CheckOutcome.NOT_APPLICABLE:
        return None
    check = config.checks.get(result.id)
    descriptor = (
        check_descriptor(check) if check is not None else AdapterDescriptor.adapter_for(result.adapter)
    )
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
        descriptor = AdapterDescriptor.adapter_for(result.adapter)
        if descriptor is not None and descriptor.read_only_graph:
            _bounded_graph_result(result, scope)


def _selected_check_ids(config: Config, only_ids: list[str] | None) -> list[str] | None:
    """Validate requested names and include the prerequisites needed for their execution."""
    if only_ids is None:
        return None
    _require_distinct("check", only_ids)
    known = list(config.checks)
    for identifier in only_ids:
        if identifier not in known:
            raise UsageError(
                f"qg.py check: unknown check {identifier!r}; known checks: {', '.join(known) or 'none'}"
            )
    return _needed_order(config, [config.checks[name] for name in only_ids])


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


def _policy_inputs(config: Config) -> list[tuple[str, Path]]:
    """Label the inputs that decide how every check runs: the policy and the tool lock."""
    return [
        ("the policy file", config.path.resolve()),
        ("the tool lock", default_lock_path().resolve()),
    ]


def _graph_checks(config: Config) -> list[str]:
    """List the module graph checks, which a preflight measures before any suite selects tests from them."""
    return [check.id for check in config.checks.values() if check_descriptor(check).read_only_graph]


def _suite_plan(root: Path, config: Config, narrowed: _ChangedOnly) -> _ChangedOnly:
    """Name the suite checks with the static reasons each runs whole, and the graph check that
    selects their tests."""
    graphs = _graph_checks(config)
    inputs = _changed_input_reasons(root, _policy_inputs(config), narrowed.paths)
    if not graphs:
        inputs.append("the policy has no module graph check that a preflight runs")
    suites: dict[str, tuple[str, ...]] = {}
    for check_id, check in config.checks.items():
        if isinstance(check.spec, SuiteSpec):
            suites[check_id] = (*inputs, *(
                f"the suite's entry point {path} changed"
                for path in sorted(narrowed.paths.intersection(check.spec.entry_points))
            ))
    return replace(narrowed, root=root, suites=suites, graph=next(iter(graphs), ""))


def _changed_only_plan(
    root: Path, config: Config, scope: CheckScope,
) -> tuple[_ChangedOnly, list[_PreflightWidened]]:
    """Choose the file-local and suite-evidence checks a preflight measures on the changed paths only."""
    changed = scope.changed
    assert changed is not None
    shared = _changed_input_reasons(root, [
        *_policy_inputs(config),
        ("the gate source", _GATE_SOURCE.resolve()),
        ("the gate checkout", _GATE_CHECKOUT.resolve()),
    ], changed)
    narrowed: list[str] = []
    widened: list[_PreflightWidened] = []
    for check_id, check in config.checks.items():
        descriptor = check_descriptor(check)
        if descriptor.file_local or descriptor.affected_by_change:
            if shared:
                widened.append(_PreflightWidened(id=check_id, reason="; ".join(shared)))
            else:
                narrowed.append(check_id)
        elif descriptor.needs_suite_evidence:
            narrowed.append(check_id)
    return _ChangedOnly(checks=tuple(narrowed), paths=changed), widened


def _run_builtins(
    root: Path, config: Config, results: list[CheckResult], progress: CheckProgress,
) -> tuple[list[str], dict[str, str], int]:
    progress.start(Builtin.INVENTORY)
    start = time.monotonic()
    failure: GateError | None = None
    files: list[str] = []
    classes: dict[str, str] = InventoryClasses({}, {}, set(), gitlinks=set())
    violations: list[Violation] = []
    reported: Sequence[Violation | GateError] = violations
    rows = []
    try:
        files, classified, violations = Inventory(root, config).classify()
        reported = violations
        classes = classified
        rows = [_inventory_row(root, path, classified, violations) for path in files]
    except GateError as error:
        failure = error
        reported = [error]
    messages = [f"inventory: {row}" for row in reported]
    inventory = _builtin_result(
        Builtin.INVENTORY, messages=messages,
        completion=_BuiltinCompletion(
            duration_seconds=time.monotonic() - start, violations=violations, error=failure,
        ),
    )
    inventory.measurement = measurement_payload({Builtin.INVENTORY: rows})
    inventory.summary = f"inventory: {len(files)} files classified"
    code = int(failure is not None)
    progress.done(inventory)
    results.append(inventory)
    progress.start(Builtin.HYGIENE)
    hygiene_start = time.monotonic()
    hygiene = Inventory(root, config).hygiene()
    result = _builtin_result(
        Builtin.HYGIENE,
        messages=hygiene.messages,
        completion=_BuiltinCompletion(
            duration_seconds=time.monotonic() - hygiene_start,
            violations=hygiene.violations, error=hygiene.error,
        ),
    )
    if hygiene.summary:
        result.summary = hygiene.summary
    progress.done(result)
    results.append(result)
    return files, classes, code


def _check_command(
    root: Path,
    config: Config,
    results: list[CheckResult],
    *,
    selection: _FinalizeSelection,
    progress: CheckProgress,
) -> dict[str, str]:
    selected = list(config.checks) if selection.selected is None else selection.selected
    progress.plan([Builtin.INVENTORY, Builtin.HYGIENE, *selected])
    files, classes, code = _run_builtins(root, config, results, progress)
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
    if selection.preflight is not None:
        assert selection.changed_only is not None
        selection.preflight["graph"] = selection.changed_only.graph_status(
            {result.id: result for result in results},
        )
    return classes


def _root_causes(
    config: Config, identifier: str, by_id: dict[str, CheckResult]
) -> list[str]:
    """The root check ids an unsatisfied check's failure comes from."""
    roots: set[str] = set()
    for required in config.checks[identifier].required:
        result = by_id.get(required)
        if result is not None and not result.is_satisfied():
            roots.update(_root_causes(config, required, by_id))
    if not roots:
        return [identifier]
    return config.ordered_checks(roots)


def _causes(
    config: Config, identifier: str, by_id: dict[str, CheckResult]
) -> list[str] | None:
    """A check's root causes: ids for a consequence, null for a root."""
    if identifier not in config.checks:
        return None
    inventory = by_id.get(Builtin.INVENTORY)
    if inventory is not None and inventory.execution == ExecutionOutcome.RUN_ERROR:
        return [Builtin.INVENTORY]
    roots = _root_causes(config, identifier, by_id)
    return None if roots == [identifier] else roots


def _check_causes(
    config: Config, results: Iterable[CheckResult]
) -> dict[str, list[str] | None]:
    """Every check's caused_by value, null for a root or a satisfied entry."""
    by_id = {result.id: result for result in results}
    return {
        identifier: (
            _causes(config, identifier, by_id)
            if not result.is_satisfied()
            else None
        )
        for identifier, result in by_id.items()
    }


def _check_output(*, json_output: bool) -> contextlib.AbstractContextManager[TextIO | None]:
    return contextlib.redirect_stdout(sys.stderr) if json_output else contextlib.nullcontext()


def _change_cost_base(scope: CheckScope) -> str | None:
    """Serialize the reference used by change-cost measurements from a resolved check scope."""
    if scope.judged.base is not None:
        return scope.judged.base.commit
    policy_commits = {commit for commit, _ in scope.judged.policy_bases.values() if commit}
    if len(policy_commits) == 1 and scope.judged.error is None:
        return next(iter(policy_commits))
    return scope.commit


def _change_cost_line(cost: dict[str, int | dict[str, str]]) -> str:
    """Render the measured nonzero counts on a single check output line."""
    fields = ", ".join(f"{name}={value}" for name, value in cost.items() if isinstance(value, int) and value)
    return f"check: change cost: {fields}".rstrip()


def _attach_run_measurements(
    root: Path,
    document: gate_result.RunDocument,
    results: list[CheckResult],
    *,
    selection: _RunSelection,
) -> None:
    revision = document["revision"]
    base = _change_cost_base(selection.scope)
    if base is not None:
        document["change_cost"] = measure_change_cost(root, base, revision)
    if selection.json_output or selection.map_requested or document["decision"] == REJECTED:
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
    preflight: _PreflightReport | None = None
    changed_only: _ChangedOnly | None = None
    if scope.name == _PREFLIGHT:
        selected = list(dict.fromkeys([*_graph_checks(config), *config.checks]))
        narrowed, widened = _changed_only_plan(root, config, scope)
        preflight = _PreflightReport(
            changed_only=list(narrowed.checks),
            widened=widened,
            selected=[],
            graph=_PreflightGraph(incomplete=False, unresolved=0),
        )
        narrowed = replace(narrowed, order=tuple(config.checks), report=preflight)
        changed_only = _suite_plan(root, config, narrowed)
    else:
        selected = _selected_check_ids(config, selection.only_ids)
    with _check_output(json_output=selection.json_output):
        finalize_selection = _FinalizeSelection(
            selected=selected, scope=scope,
            preflight=preflight, changed_only=changed_only,
        )
        classes = _check_command(root, config, results, selection=finalize_selection, progress=progress)
        causes = _check_causes(config, results)
        for result in results:
            result.caused_by = causes[result.id]
        unevaluated = finalize_selection.unevaluated
        decision, configuration_error = _check_decision(results, unevaluated=unevaluated)
        code = _decision_exit_code(decision)
        if scope.name == "targeted":
            _bounded_results(results, scope, config)
        document = _result_document(
            root,
            config,
            evidence=_ResultEvidence(decision=decision, results=results),
            selection=finalize_selection,
            inventoried=classes.values(),
        )
        if configuration_error is not None:
            document["error"] = configuration_error
        document = {
            **document, **scope.report(), **gate_result.LayerLedger.measure(config, results).report(),
        }
        document["history"] = measure_history(config, document["revision"], results)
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
                print(_change_cost_line(cost), flush=True)
            if document["scope"] == "targeted" and document["widening_reasons"]:
                reasons = ", ".join(document["widening_reasons"])
                print(f"check: targeted widening ({reasons})", flush=True)
            _print_check_report(document, results, notices)


def _check_selection(root: Path, options: CheckOptions) -> _RunSelection:
    scope = options.scope
    if scope is None:
        scope = CheckScope.requested(only=options.only_ids)
        scope.resolve(root, None)
    return _RunSelection(
        only_ids=options.only_ids, scope=scope,
        json_output=options.json_output, map_requested=options.map_path is not None,
    )


def _configuration_inputs(config: Config) -> set[str]:
    ruff_configs: set[str] = set()
    for check in config.checks.values():
        inputs = check_descriptor(check).configuration_inputs
        if inputs is not None:
            ruff_configs.update(inputs(check))
    return ruff_configs


def _record_next_items(document: gate_result.RunDocument) -> None:
    if document["decision"] == REJECTED:
        model = guidance.ranked_items(mapping(document, "check result"))
        document["next_items"] = [
            mapping(row, "next item") for row in array(model[guidance.ITEMS], "next_items")
        ]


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
        ruff_configs = _configuration_inputs(config)
        identity = RunIdentity.start(
            root, config, tools, [config.path.name, *sorted(ruff_configs)],
        )
        catalog = load_guidance(ADAPTERS)
        code, document = _run_check_engine(
            root, config, selection=selection, results=results, progress=progress,
        )
        _attach_run_measurements(root, document, results, selection=selection)
        code, document = identity.finish(code, document, notices)
        ReadRecord.current().require_complete()
        document["guidance"] = run_guidance(catalog, (row["adapter"] for row in document["checks"]))
        _record_next_items(document)
        if options.map_path is not None:
            snapshot = gate_result.project_repository_map(
                json.dumps(document, allow_nan=False), DECISION_MESSAGES, adapters=ADAPTERS,
            )
            gate_result.write_repository_map(options.map_path, snapshot)
    except GateError:
        progress.end(ExecutionOutcome.RUN_ERROR)
        raise
    progress.end(document["decision"])
    _publish_check(document, results, notices, json_output=json_output)
    return code


_FLAG: Final = "flag"
_VERDICTS = (_FLAG, gate_result.CheckOutcome.PASS)
_UNPROVEN: Final = "not measured"
_ANY_LANGUAGE = ("any",)
_NON_BLOCKING_ONLY: Final = (
    "the rule reports only a non-blocking finding, and the catalog flags blocking findings"
)
_ONLY_PYTHON_CRAP: Final = "only the Python CRAP check supplies excluded-line evidence"
_NEEDS_EMACS: Final = "the gate does not pin Emacs"
_NEEDS_PATH_TYPE: Final = "fixture data holds regular files only"
_NEEDS_PERMISSION: Final = "fixture data holds readable files only"
_NO_FIXTURE: Final = MappingProxyType({
    ("lint/shellcheck", "bash"): "the gate does not pin ShellCheck",
    ("lint/byte-compile", "lisp"): _NEEDS_EMACS,
    ("lint/checkdoc", "lisp"): _NEEDS_EMACS,
    ("inventory/unsupported-file", "any"): _NEEDS_PATH_TYPE,
    ("inventory/unreadable-file", "any"): _NEEDS_PERMISSION,
    ("hygiene/unsupported-file", "any"): _NEEDS_PATH_TYPE,
    ("hygiene/unreadable-file", "any"): _NEEDS_PERMISSION,
    ("hygiene/oversized-file", "any"):
        "a fixture over the standard bound is over this repository's own bound",
    ("tests/leak", "lisp"):
        "the Emacs Lisp suite has no interpreter state leak measurement",
})
_NO_FLAG_FIXTURE: Final = MappingProxyType({
    ("source_chars/decode", "any"):
        "fixture files are UTF-8 text and cannot contain invalid UTF-8 bytes",
    ("source_chars/not-scanned", "any"):
        "fixture files are regular files and cannot create a tracked symlink or special file",
    ("surface_owner/state path", "bash"):
        "the shell surface reader does not read state path",
    ("surface_owner/data format", "bash"):
        "the shell surface reader does not read data format",
    ("surface_owner/duplicate launch", "bash"):
        "the shell surface reader supplies no command vector for duplicate launch",
    ("module_graph/suite-import", "bash"):
        "Bash has no test definition, so a Bash file is never a suite",
    ("fails_first/not_runnable_on_base", "python"): _NON_BLOCKING_ONLY,
    ("fails_first/not_runnable_on_base", "lisp"): _NON_BLOCKING_ONLY,
    ("fails_first/setup_changed", "python"): _NON_BLOCKING_ONLY,
    ("fails_first/setup_changed", "lisp"): _NON_BLOCKING_ONLY,
    ("fails_first/exempted", "python"): _NON_BLOCKING_ONLY,
    ("fails_first/exempted", "lisp"): _NON_BLOCKING_ONLY,
    ("verification/no-cover", "lisp"): _ONLY_PYTHON_CRAP,
    ("verification/no-cover", "bash"): _ONLY_PYTHON_CRAP,
    ("verification/not-run", "bash"):
        "Bash has no native test definition, so verification reads no Bash test source",
})


@dataclass(frozen=True, kw_only=True)
class _CatalogFixture:
    """Keep a rule's consumer tree, as the files each of its commits writes, and the expected verdict."""

    rule: str
    language: str
    expect: str
    commits: tuple[tuple[str, dict[str, str]], ...]


def _fixture_files(table: PolicyTable) -> dict[str, str]:
    files = table.optional_table(_FILES_MEASURED)
    if files is None or not files.fields:
        raise table.error(_FILES_MEASURED, "a table of paths and contents", "none")
    return {
        table.exact_path(_FILES_MEASURED, relative): files.text(relative)
        for relative in files.fields
    }


def _catalog_entries() -> dict[str, CatalogRule]:
    adapters = {**BUILTIN_RULES, **{name: descriptor.rules for name, descriptor in ADAPTERS.items()}}
    return {
        f"{adapter}/{rule.id}": rule
        for adapter, rules in adapters.items() for rule in rules
    }


def _catalog_languages() -> dict[str, tuple[str, ...]]:
    """Name every catalog rule with the languages it reads."""
    return {
        identifier: rule.languages or _ANY_LANGUAGE
        for identifier, rule in _catalog_entries().items()
    }


def _build_fixture(root: Path, fixture: _CatalogFixture) -> str | None:
    repository = Repository(root)
    repository.run(["init", "-q", "--template="], "catalog fixture repository")
    settings = ("user.name=catalog", "user.email=catalog@example.invalid", "commit.gpgsign=false")
    identity = [argument for setting in settings for argument in ("-c", setting)]
    for message, files in fixture.commits:
        for relative, content in files.items():
            target = root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        repository.run(["add", "--all"], "catalog fixture files")
        repository.run([*identity, "commit", "-q", "-m", message], "catalog fixture commit")
    if len(fixture.commits) > 1:
        base = repository.run(["rev-list", "--max-parents=0", "HEAD"], "catalog fixture base commit")
        return base.stdout_text.strip()
    return None


def _fixture_check(root: Path, adapter: str) -> tuple[str, list[str] | None]:
    """Name the adapter's one check and its selection, which is none for a check that every run includes."""
    if adapter in BUILTIN_RULES:
        return adapter, None
    config = load_config(root)
    matches = [name for name, check in config.checks.items() if check.adapter == adapter]
    if len(matches) != 1:
        raise ConfigError(
            f"{root / ConfigDocument.POLICY_NAME}: checks: expected one check of adapter "
            f"{adapter!r}, got {matches!r}"
        )
    return matches[0], matches


def _run_this_gate(root: Path, only: list[str] | None, base: str | None) -> str:
    """Return the result document without run identity, run measurements and guidance, which prove no rule."""
    with contextlib.redirect_stderr(io.StringIO()), ReadRecord().complete():
        selection = _check_selection(root, CheckOptions(json_output=True, only_ids=only))
        selection.scope.judged = DiffBaseOverride.requested(root, base)
        _code, document = _run_check_engine(
            root, load_config(root), results=[], selection=selection,
        )
    return json.dumps(document, allow_nan=False)


def _run_gate_at(root: Path, only: list[str] | None, base: str | None, *, gate: Path) -> str:
    selection = [] if only is None else ["--only", *only]
    diff = [] if base is None else ["--diff-base", base]
    result = runner.run(
        [sys.executable, "-I", str(gate / "qg.py"), "--repo", str(root),
         "--tools-dir", str(tool_cache_dir()), "check", "--json", *diff, *selection],
        cwd=root, limits=RunLimits(budget_seconds=CHECK_BUDGET_SECONDS, capture_limit=None),
    )
    if result.execution != ExecutionOutcome.COMPLETED:
        raise GateError(f"{gate}: {result.error or result.execution}")
    return result.stdout_text


def _result_row(text: str, identifier: str) -> JsonObject:
    document = mapping(load_json(text), "result JSON")
    rows = [
        mapping(row, ResultField.CHECKS)
        for row in array(document.get(ResultField.CHECKS), ResultField.CHECKS)
    ]
    matching = [row for row in rows if row.get("id") == identifier]
    if document.get("schema") != gate_result.RESULT_SCHEMA or len(matching) != 1:
        raise ValueError(
            f"result JSON: expected schema {gate_result.RESULT_SCHEMA} with one check {identifier!r}, "
            f"got schema {document.get('schema')!r} with {len(matching)}: {document.get(_RUN_ERROR_FIELD)}"
        )
    return matching[0]


def _reported_rules(row: JsonObject, identifier: str) -> set[str]:
    """Read the blocking rules that the check's findings name, refusing a check with no verdict."""
    failed = row.get("outcome") == gate_result.CheckOutcome.FAIL
    findings = array(row.get("findings"), f"{identifier}: findings")
    rules = {
        json_field(mapping(finding, identifier).get(RULE_FIELD), str, f"{identifier}: finding rule")
        for finding in findings
        if json_field(
            mapping(finding, identifier).get(ResultField.BLOCKING, failed), bool,
            f"{identifier}: finding blocking",
        )
    }
    measured = (
        ExecutionOutcome.COMPLETED,
        gate_result.CheckOutcome.FAIL if rules else gate_result.CheckOutcome.PASS,
    )
    if (row.get("execution"), row.get("outcome")) != measured:
        raise ValueError(
            f"check {identifier!r}: expected a measured verdict, "
            f"got execution {row.get('execution')!r} and outcome {row.get('outcome')!r}"
        )
    return rules


type _CatalogGate = Callable[[Path, list[str] | None, str | None], str]


def _measure_fixture(
    fixture: _CatalogFixture, catalog: dict[str, tuple[str, ...]], gate: _CatalogGate,
) -> set[str]:
    languages = catalog.get(fixture.rule)
    if languages is None:
        raise ValueError("expected a rule of this catalog")
    if fixture.language not in languages:
        raise ValueError(f"expected language {' or '.join(languages)}, got {fixture.language!r}")
    rule = _catalog_entries()[fixture.rule]
    with Scratch.directory(prefix="qg-catalog-") as directory:
        root = Path(directory)
        base = _build_fixture(root, fixture)
        if rule.kind == CatalogRule.REFUSAL:
            try:
                load_config(root)
            except ConfigError as error:
                if not error.rule:
                    raise
                return {error.rule}
            return set()
        identifier, only = _fixture_check(root, fixture.rule.partition("/")[0])
        return _reported_rules(_result_row(gate(root, only, base), identifier), identifier)


def _judge_fixture(
    fixture: _CatalogFixture, catalog: dict[str, tuple[str, ...]], gate: _CatalogGate,
) -> tuple[str, str | None]:
    """Return what the gate made of the fixture and, when that does not prove it, the reason."""
    try:
        rules = _measure_fixture(fixture, catalog, gate)
    except (GateError, OSError, ValueError) as problem:
        return _UNPROVEN, f"{_UNPROVEN}: {problem}"
    outcome = _FLAG if rules else gate_result.CheckOutcome.PASS
    proven = fixture.rule in rules if fixture.expect == _FLAG else not rules
    if proven:
        return outcome, None
    return outcome, f"expected {fixture.expect}, got {', '.join(sorted(rules)) or 'no finding'}"


def _unbuilt_reason(rule: str, language: str, expect: str) -> str:
    """Say why no fixture tree can prove the verdict, or nothing for a fixture that is only absent."""
    reason = _NO_FIXTURE.get((rule, language))
    if reason is None and expect == _FLAG:
        reason = _NO_FLAG_FIXTURE.get((rule, language))
    return f": {reason}" if reason else ""


def _catalog_gaps(catalog: dict[str, tuple[str, ...]], fixtures: Iterable[_CatalogFixture]) -> list[str]:
    present = {(fixture.rule, fixture.language, fixture.expect) for fixture in fixtures}
    return [
        f"{rule} {language}: no {expect} fixture{_unbuilt_reason(rule, language, expect)}"
        for rule, languages in catalog.items() for language in languages for expect in _VERDICTS
        if (rule, language, expect) not in present
    ]


def _read_fixtures(directory: str | None) -> dict[str, _CatalogFixture]:
    source = Path(directory) if directory is not None else _GATE_CHECKOUT / "tests" / "fixtures" / "catalog"
    fixtures: dict[str, _CatalogFixture] = {}
    for path in sorted(source.glob("*.toml")):
        document = ConfigDocument.read(path).table
        document.check_keys((RULE_FIELD, "language", "expect", _FILES_MEASURED, "commits"))
        expect = document.string("expect")
        if expect not in _VERDICTS:
            raise document.error("expect", " or ".join(_VERDICTS), repr(expect))
        rule = document.string(RULE_FIELD)
        language = document.string("language")
        commits: list[tuple[str, dict[str, str]]] = [("fixture base", _fixture_files(document))]
        for commit in document.tables("commits"):
            commit.check_keys(("message", _FILES_MEASURED))
            commits.append((commit.string("message"), _fixture_files(commit)))
        fixtures[path.name] = _CatalogFixture(
            rule=rule, language=language, expect=expect, commits=tuple(commits),
        )
    if not fixtures:
        raise UsageError(f"qg.py catalog: {source}: expected TOML fixtures, got none")
    return fixtures


def _measures_text(descriptor: AdapterDescriptor) -> str:
    """Name the quantities DESCRIPTOR measures, one catalog rule per quantity."""
    return ", ".join(f"{descriptor.name}/{rule.id}" for rule in descriptor.rules)


def _policy_bound(check: CheckDef, descriptor: AdapterDescriptor) -> str:
    """Name the bound CHECK's policy sets, from its threshold and its adapter's standard limits."""
    parts: list[str] = []
    if check.threshold is not None:
        parts.append(f"at most {descriptor.display(check.threshold)}")
    for key, standard in descriptor.profile_rule.limits:
        value = getattr(check.spec, key, standard)
        parts.append(f"{key} at most {descriptor.display(value)}")
    return "; ".join(parts) if parts else "no threshold"


def command_standard(root: Path) -> int:
    """Print the general principles, then each policy-enabled check's measures, bound and guidance."""
    config = load_config(root)
    guidance = load_guidance(ADAPTERS)
    lines = general_lines(guidance)
    for check in config.checks.values():
        descriptor = ADAPTERS[check.adapter]
        bound = _policy_bound(check, descriptor)
        lines.append(f"{check.id}: measures {_measures_text(descriptor)}; bound: {bound}")
        lines.extend(advice_lines(check.id, guidance["adapters"][check.adapter]))
    print("\n".join(lines))
    return 0


def _guidance_gap(descriptor: AdapterDescriptor) -> str | None:
    """Name the guidance gap in DESCRIPTOR, or nothing when its guidance is complete."""
    try:
        validate_advice(descriptor.guidance, f"adapter {descriptor.name!r}")
    except (ConfigError, ValueError, TypeError, AttributeError, KeyError) as error:
        return f"adapter {descriptor.name!r}: no guidance: {error}"
    return None


def _measured_gap(descriptor: AdapterDescriptor) -> str | None:
    """Name the missing measured quantity in DESCRIPTOR, or nothing when it names its rules."""
    if not vars(descriptor).get("rules"):
        return f"adapter {descriptor.name!r}: no measured quantity"
    return None


def _threshold_gap(descriptor: AdapterDescriptor) -> str | None:
    """Name the missing bound text for DESCRIPTOR's standard threshold, or nothing."""
    profile = vars(descriptor).get("profile_rule")
    if not isinstance(profile, ProfileRule):
        return f"adapter {descriptor.name!r}: no bound text"
    if profile.threshold and not (profile.threshold_reason or "").strip():
        return f"adapter {descriptor.name!r}: no bound text for threshold {profile.threshold}"
    return None


def _limits_gap(descriptor: AdapterDescriptor) -> str | None:
    """Name the first limit bound without reason text in DESCRIPTOR, or nothing."""
    profile = vars(descriptor).get("profile_rule")
    if not isinstance(profile, ProfileRule):
        return None
    for key, limit in profile.limits:
        if limit and not profile.limit_reasons.get(key, "").strip():
            return f"adapter {descriptor.name!r}: no bound text for {key}"
    return None


def _spread_gap(descriptor: AdapterDescriptor) -> str | None:
    """Name the first positive limit in DESCRIPTOR whose spread rule the catalog lacks, or nothing."""
    profile = vars(descriptor).get("profile_rule")
    if not isinstance(profile, ProfileRule):
        return None
    gaps = profile.spread_gaps(_catalog_entries())
    return f"adapter {descriptor.name!r}: {gaps[0]}" if gaps else None


def _adapter_standard_gaps(descriptor: AdapterDescriptor) -> list[str]:
    """Name every missing standard text in DESCRIPTOR."""
    gaps = (
        _guidance_gap(descriptor), _measured_gap(descriptor),
        _threshold_gap(descriptor), _limits_gap(descriptor), _spread_gap(descriptor),
    )
    return [gap for gap in gaps if gap is not None]


def _standard_gaps(registry: Mapping[str, AdapterDescriptor]) -> list[str]:
    """Name every adapter in REGISTRY that lacks guidance, a measured quantity or bound text."""
    return [gap for descriptor in registry.values() for gap in _adapter_standard_gaps(descriptor)]


def command_catalog(directory: str | None, gate: str | None, *, complete: bool) -> int:
    """Prove catalog rules by judging what this gate, or the one checked out at GATE, reports on fixtures."""
    fixtures = _read_fixtures(directory)
    catalog = _catalog_languages()
    failures = _standard_gaps(ADAPTERS)
    if complete:
        failures.extend(_catalog_gaps(catalog, fixtures.values()))
    run = _run_this_gate if gate is None else partial(_run_gate_at, gate=Path(gate).resolve())
    with RunTools.pinned(default_lock_path()):
        for name, fixture in fixtures.items():
            outcome, problem = _judge_fixture(fixture, catalog, run)
            print(f"{fixture.rule} {fixture.language} {fixture.expect} {outcome}")
            if problem is not None:
                failures.append(f"{name}: {fixture.rule}: {problem}")
    for failure in failures:
        print(f"catalog: {failure}", file=sys.stderr)
    return int(bool(failures))
