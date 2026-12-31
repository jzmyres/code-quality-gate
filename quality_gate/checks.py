"""Shared check machinery, the check runner and the combined check command.

DECISION_MESSAGES names the valid non-failure decisions for reporting and maps.
"""
from __future__ import annotations

import contextlib
import io
import json
import shutil
import signal
import sys
import tempfile
import time
from collections import defaultdict
from collections.abc import (
    Callable, Collection, Iterable, Iterator, Mapping, Sequence,
)
from dataclasses import dataclass, field, replace
from functools import partial
from itertools import groupby
from pathlib import Path, PurePosixPath
from types import FrameType, MappingProxyType
from typing import Final, NotRequired, TypedDict

from . import gate_result as gate_result
from . import guidance, ledger, report, runner
from .adapter_core import AdapterContext, CatalogRule, ProfileRule
from .adapters import (
    ADAPTERS,
    AdapterDescriptor,
    GraphCache,
    ReadEvidence,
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
    partition_languages,
    select_files,
    selection_classes,
    source_languages,
)
from .gate_result import (
    CheckOutcome, CheckResult as CheckResult, CheckRun, LedgerEntry,
    measurement_payload, PendingSubject, ResultField, tail_diagnostics,
)
from .graph_evidence import DependencyGraph, Direction, Extraction
from .guidance import (
    BUILTIN_CHECKS, advice_lines, general_lines, load_guidance, run_guidance, validate_advice,
)
from .identity import RunIdentity
from .json_input import JsonObject, array, field as json_field, load_json, mapping
from .report import DECISION_MESSAGES as DECISION_MESSAGES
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
_ACCEPTED: Final = "accepted"
_PARTIAL: Final = "partial"
_PREFLIGHT: Final = "preflight"
_DECISION_EXIT_CODES: Final = MappingProxyType({
    _ACCEPTED: 0,
    _PREFLIGHT: 0,
    REJECTED: 1,
    ExecutionOutcome.RUN_ERROR: 2,
    _PARTIAL: 3,
})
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


class _PreflightReads(TypedDict):
    """Describe missing read evidence separately from unresolved module references."""
    unresolved: int
    unsupported: list[str]
    unreached: list[str]


class _PreflightReport(TypedDict):
    """List in policy order the checks a preflight narrowed, widened or ran on selected tests."""
    changed_only: list[str]
    widened: list[_PreflightWidened]
    selected: list[_PreflightSelected]
    graph: _PreflightGraph
    reads: NotRequired[_PreflightReads]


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
    suite_targets: dict[str, frozenset[str]] = field(default_factory=dict)
    uncertain: set[str] = field(default_factory=set)
    standalone: bool = False
    deferred: set[str] = field(default_factory=set)
    pending: set[str] = field(default_factory=set)
    elapsed: dict[str, float] = field(default_factory=dict)
    continuations: dict[str, Callable[[AdapterContext], CheckResult]] = field(default_factory=dict)

    @property
    def unfinished(self) -> set[str]:
        """Name the suites with remaining cases and the checks wholly deferred to stage two."""
        return self.pending | self.deferred

    def partial_evidence(self, check: CheckDef) -> bool:
        remaining = self.uncertain | self.deferred if self.standalone else self.unfinished
        return not remaining.isdisjoint(check.required)

    def limited(self, check: CheckDef) -> bool:
        """Select changed paths for a partial consumer until its last suite has finished."""
        return check.id in self.checks or not self.unfinished.isdisjoint(check.required)

    def files(self, check: CheckDef, files: list[str]) -> list[str]:
        """Return the inventory files the check measures."""
        if not self.limited(check) or check_descriptor(check).affected_by_change:
            return files
        return [path for path in files if path in self.paths]

    def prepare(
        self, check: CheckDef, descriptor: AdapterDescriptor,
    ) -> tuple[CheckDef, Callable[[AdapterContext], CheckResult]]:
        """Bind the check to the available evidence and the work left for this stage."""
        required = tuple(name for name in check.required if name not in self.deferred)
        assert descriptor.run is not None
        effective = replace(check, descriptor=descriptor, required=required)
        return effective, self.runs.get(check.id, descriptor.run)

    def defer(self, config: Config, identifier: str) -> None:
        """Postpone checks for which no prerequisite can deliver first-stage evidence."""
        self.deferred.add(identifier)
        for check in config.checks.values():
            if check.required and self.deferred.issuperset(check.required):
                self.deferred.add(check.id)

    def widen(self, check_id: str, reason: str) -> None:
        """Record in policy order that the check measures its whole scope, and why."""
        assert self.report is not None
        widened = self.report["widened"]
        widened.append(_PreflightWidened(id=check_id, reason=reason))
        widened.sort(key=lambda row: self.order.index(row["id"]))

    def graph_status(self, completed: Mapping[str, CheckResult]) -> _PreflightGraph:
        """Report whether the configured graph is incomplete and how many unresolved rows it holds."""
        if self.graph not in completed:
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

    def select(self, check_id: str, completed: dict[str, CheckResult], classes: dict[str, str]) -> None:
        """Choose the tests a suite check runs from the graph measured before it, or widen it with reasons."""
        if check_id not in self.suites:
            return
        reach = _GraphReach(self.graph, completed)
        assert self.report is not None
        self.report["graph"] = self.graph_status(completed)
        targets = self.read_targets(reach, classes)
        gaps = list(self.suites[check_id])
        if not gaps:
            gaps = reach.gaps(targets, *self.paths)
        if gaps:
            self.uncertain.add(check_id)
        reached = reach.reached(targets)
        if reasons := gaps or reach.unreached(targets, classes):
            self.widen(check_id, "; ".join(reasons))
        self.runs[check_id] = partial(self._run_selection, reached=reached)

    def read_targets(self, reach: _GraphReach, classes: dict[str, str]) -> frozenset[str]:
        """Seed reverse imports with readers of changed repository inputs."""
        assert self.report is not None
        if self.graph in self.suite_targets:
            return self.suite_targets[self.graph]
        graph = reach.extraction
        if graph is None:
            return self.paths
        evidence = ReadEvidence(self.paths, set(self.paths.intersection(graph.modules)))
        refused = {row["file"] for row in graph.evidence.reader_refusals}
        languages = source_languages(self.root, sorted(set(graph.modules) - refused), classes)
        for language, sources in partition_languages(languages).items():
            evidence.include(language, self.root, sources)
        inputs = self.paths.difference(graph.modules)
        self.report["reads"] = {
            "unresolved": evidence.unknown, "unsupported": evidence.unsupported,
            "unreached": sorted(inputs - evidence.matched),
        }
        self.suite_targets[self.graph] = frozenset(evidence.targets)
        return self.suite_targets[self.graph]

    def selection_note(self, check: CheckDef) -> str:
        """Name the incomplete selection a coverage check judges when its graph has unresolved rows."""
        if not self.limited(check):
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
        assert descriptor.run_selection is not None and self.report is not None
        identifier = context.check.id
        outcome = descriptor.run_selection(context, reached)
        if isinstance(outcome, str):
            reason = f"{outcome}; the suite runs whole in the second stage"
            self.widen(identifier, reason)
            self.defer(context.config, identifier)
            return _not_run(context.check, reason)
        self.report["selected"].append(_PreflightSelected(id=identifier, files=outcome.files))
        self.selected_unresolved[identifier] = self.report["graph"]["unresolved"]
        outcome.result.test_selection = frozenset(outcome.files)
        self.pending.add(identifier)
        if self.selected_unresolved[identifier]:
            self.uncertain.add(identifier)
        return outcome.result


_NO_NARROWING: Final = _ChangedOnly(checks=(), paths=frozenset())

_Unit = tuple[CheckDef, ...]


class CheckProgress:
    """Write and time progress events from the parent process."""

    def __init__(self, *, enabled: bool) -> None:
        self._enabled = enabled
        self._pending: dict[str, float | None] | None = None

    def _write(self, event: str, **fields: str | int | float | list[str]) -> None:
        sys.stderr.write(f"qg-progress {json.dumps({'event': event, **fields})}\n")
        sys.stderr.flush()

    def report(self, check: str, fields: Mapping[str, str | int | float]) -> None:
        """Emit intermediate progress for CHECK when enabled."""
        if self._pending is not None and self._pending.get(check) is not None:
            self._write("progress", check=check, **fields)

    def plan(self, identifiers: list[str]) -> None:
        """Announce the planned check IDs and initialize their timing."""
        if self._enabled:
            self._pending = dict.fromkeys(identifiers)
            self._write("plan", total=len(identifiers), checks=identifiers)

    def start(self, *identifiers: str) -> None:
        """Announce the first start of each given check."""
        if self._pending is not None:
            for identifier in identifiers:
                if identifier in self._pending and self._pending[identifier] is None:
                    self._pending[identifier] = time.monotonic()
                    self._write("start", check=identifier)

    @contextlib.contextmanager
    def phase(self, name: str) -> Iterator[None]:
        """Time work after the planned checks on the same progress stream."""
        if self._pending is not None:
            self._pending[name] = None
            self.start(name)
        with Scratch.owner(phase=name):
            yield
        if self._pending is not None:
            self._complete(name, "completed", self._since_start(name))

    def start_unit(self, unit: _Unit) -> str:
        """Announce each check at dispatch and identify the unit by its first check."""
        self.start(*(check.id for check in unit))
        return unit[0].id

    def _since_start(self, identifier: str) -> float:
        assert self._pending is not None
        started = self._pending[identifier]
        assert started is not None
        return time.monotonic() - started

    def _complete(self, identifier: str, state: str, seconds: float) -> None:
        assert self._pending is not None
        del self._pending[identifier]
        self._write("done", check=identifier, state=state, seconds=seconds)

    def done(self, result: CheckResult, dispatch: _ConfiguredDispatch | None = None) -> None:
        """Report the completed check's state and its own measured time."""
        if self._pending is not None and result.id in self._pending:
            if dispatch is not None and dispatch.awaiting(result.id):
                return
            state = "not measured"
            if result.is_measured():
                state = result.outcome.replace("_", " ")
            self._complete(result.id, state, result.duration_seconds)

    def end(self, decision: str) -> None:
        """Close pending checks as unmeasured and report the run decision."""
        if self._pending is not None:
            for identifier in tuple(self._pending):
                self.start(identifier)
                self._complete(identifier, "not measured", self._since_start(identifier))
            self._write("end", decision=decision)


_NO_PROGRESS = CheckProgress(enabled=False)


@dataclass(frozen=True, kw_only=True)
class _CheckExecution:
    prior: dict[str, CheckResult] = field(default_factory=dict)
    base_override: DiffBaseOverride = field(default_factory=DiffBaseOverride)
    graph_cache: GraphCache | None = None
    changed_only: _ChangedOnly = _NO_NARROWING
    progress: CheckProgress = _NO_PROGRESS


_DEFAULT_CHECK_EXECUTION = _CheckExecution()


@dataclass(frozen=True, kw_only=True)
class _DispatchDependencies:
    diff: DiffBaseOverride
    graph_cache: GraphCache
    changed_only: _ChangedOnly
    progress: CheckProgress = _NO_PROGRESS


@dataclass(frozen=True)
class _GraphReach:
    """Read a module graph check's measured evidence to find what reaches the changed paths."""
    check_id: str
    completed: dict[str, CheckResult]

    @property
    def extraction(self) -> Extraction | None:
        """Distinguish a graph with no modules from missing evidence."""
        result = self.completed.get(self.check_id)
        return result.graph if result is not None else None

    def gaps(self, changed: frozenset[str], *inputs: str) -> list[str]:
        """Name why the graph cannot select tests: no extraction, reader refusals or no reached change."""
        result = self.completed[self.check_id]
        graph = result.graph
        if graph is None:
            return [f"the module graph check {self.check_id} did not extract the graph: {result.reason}"]
        if graph.evidence.reader_refusals:
            return [f"the module graph check {self.check_id} has reader refusals"]
        if not changed:
            missing = [f"no known read reaches {path}" for path in sorted(inputs)]
            return missing or ["no path changed since the diff base"]
        return []

    @staticmethod
    def test_files(classes: Mapping[str, str]) -> frozenset[str]:
        """List the inventory paths of test-flagged classes."""
        return frozenset(path for path, name in classes.items() if InventoryClasses.is_test(name))

    def unreached(self, changed: frozenset[str], classes: Mapping[str, str]) -> list[str]:
        """Name each changed code module that no test file reaches through the graph edges."""
        graph = self.extraction
        if graph is None:
            return []
        modules = set(graph.modules)
        tested = DependencyGraph(graph.edges).reachable(self.test_files(classes), Direction.FORWARD)
        return [
            f"changed code path {path} is not reached by any test file"
            for path in sorted(changed & modules)
            if InventoryClasses.is_code(classes.get(path))
            and path not in tested
        ]

    def reached(self, changed: frozenset[str]) -> frozenset[str]:
        """Return the changed paths and every module that transitively imports one through the edges."""
        graph = self.extraction
        if graph is None:
            return changed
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
    changed_only: _ChangedOnly | None = None

    @property
    def unevaluated(self) -> str | None:
        """Name the partial or preflight run kind, or None for a complete run."""
        if self.selected is not None:
            return _PARTIAL
        return _PREFLIGHT if self.scope.name == _PREFLIGHT else None


@dataclass(frozen=True, kw_only=True)
class _RunSelection:
    only_ids: list[str] | None
    scope: CheckScope
    json_output: bool

    def plan(self, root: Path, config: Config) -> _FinalizeSelection:
        """Include graph prerequisites before restricting the stage report to scheduled checks."""
        selected = _selected_check_ids(config, self.only_ids)
        if selected is not None and self.scope.name != _PREFLIGHT:
            return _FinalizeSelection(selected=selected, scope=self.scope)
        stages = _stage_plan(root, config, self.scope)
        if self.scope.name == _PREFLIGHT:
            if selected is not None:
                inputs = [*selected, *_graph_checks(config)]
                selected = _needed_order(config, [config.checks[name] for name in inputs])
            stages = _changed_only_plan(root, config, stages, selected)
        return _FinalizeSelection(selected=selected, scope=self.scope, changed_only=stages)


@dataclass(frozen=True, kw_only=True)
class CheckOptions:
    """Represent parsed command controls for output, selection and mutation."""
    json_output: bool = False
    only_ids: list[str] | None = None
    scope: CheckScope | None = None
    map_path: str | None = None
    progress: bool = False


_DEFAULT_CHECK_OPTIONS = CheckOptions()


def _selection_digest(context: AdapterContext, descriptor: AdapterDescriptor) -> str | None:
    if descriptor.needs_suite or descriptor.compares or descriptor.affected_by_change:
        return None
    if not isinstance(context.classes, InventoryClasses):
        return None
    paths, _ = select_files(
        context.config, context.check, context.files, context.classes, context.language_drivers,
    )
    return context.classes.selection_digest(paths)


def _run_check(
    check: CheckDef,
    *,
    workspace: _CheckWorkspace,
    execution: _CheckExecution = _DEFAULT_CHECK_EXECUTION,
    destination: _CheckDestination,
) -> CheckResult:
    descriptor = check_descriptor(check)
    deadline: CheckDeadline
    started = time.monotonic() - execution.changed_only.elapsed.get(check.id, 0.0)
    with CheckDeadline.scope(check.id, started, descriptor.budget_seconds(check.spec)) as deadline:
        start = deadline.started
        narrowing = execution.changed_only
        effective, run = narrowing.prepare(check, descriptor)
        narrowed = narrowing.limited(check)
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
            changed_only=narrowed,
            preflight=narrowing.standalone,
            changed_paths=narrowing.paths,
            pending=not narrowing.unfinished.isdisjoint(check.required),
            partial_coverage=narrowing.partial_evidence(check),
            continuations=narrowing.continuations,
            selection_note=narrowing.selection_note(check),
            progress=partial(execution.progress.report, check.id),
        )
        try:
            digest = _selection_digest(context, descriptor)
            with runner.missing_tools(SourceLanguage.of_interpreter) as missing:
                empty = empty_class_selection(context)
                if empty is None:
                    result = run(context)
                else:
                    names, detail = empty
                    reason = f"0 files (no files selected, classes: {', '.join(names) or 'none'})"
                    outcome = CheckOutcome.NOT_APPLICABLE
                    if detail:
                        outcome = CheckOutcome.FAIL
                        reason = f"{reason}. {detail}; zero inputs is not a pass"
                    result = CheckRun(effective, context.prefix).result(
                        outcome, budget_seconds=descriptor.budget_seconds(check.spec),
                        reason=reason, measurement={_FILES_MEASURED: 0},
                    )
                    result.duration_seconds = 0.0
            result.selection_digest = digest
            ledger.record(context, descriptor, result, missing)
            result.reports_function_measurements = descriptor.reports_function_measurements
            result.coverage_scored_functions = descriptor.coverage_scored_functions
        except BaseException as error:
            error.add_note(report.unexpected_note(deadline))
            raise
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
    evidence_dir.mkdir(exist_ok=True)
    prefix = f"check: {check.id}"
    try:
        return _run_check(
            check,
            workspace=_CheckWorkspace(
                root=workspace.root, config=workspace.config,
                files=workspace.files, classes=workspace.classes,
            ),
            execution=_CheckExecution(
                prior=prior, base_override=dependencies.diff,
                graph_cache=dependencies.graph_cache, changed_only=dependencies.changed_only,
                progress=dependencies.progress,
            ),
            destination=_CheckDestination(prefix=prefix, evidence_dir=evidence_dir),
        )
    except MemoryError:
        reason = f"process memory bound {runner.RunLimits.memory_bound()} exceeded"
        return CheckRun(check, prefix).result(CheckOutcome.FAIL, reason=reason)


@dataclass(frozen=True)
class _FailureLink:
    """One link of a worker failure's chain, as it must survive the pipe."""

    kind: str
    message: str
    notes: tuple[str, ...]


@dataclass(frozen=True)
class _UnitDelivery:
    results: list[CheckResult] | None
    resolutions: dict[str, ResolvedTool] | None
    failed_reads: list[str]
    failure: tuple[_FailureLink, ...] = ()
    check_id: str | None = None
    continuations: dict[str, Callable[[AdapterContext], CheckResult]] = field(default_factory=dict)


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
    unit: _Unit, *, dispatch: _ConfiguredDispatch,
) -> _UnitDelivery:
    inherited = len(ReadRecord.current().failures)
    try:
        results = list(dispatch.measure(unit))
    except BaseException as error:
        failing = _failing_check(unit, set(dispatch.completed))
        failed_reads = ReadRecord.current().failures[inherited:]
        return _UnitDelivery(None, None, failed_reads, _failure_chain(error), failing)
    resume = dispatch.dependencies.changed_only.continuations
    return _UnitDelivery(
        results, resolved_tools(), ReadRecord.current().failures[inherited:],
        continuations={row.id: resume[row.id] for row in results if row.id in resume},
    )


@dataclass(frozen=True)
class _ConfiguredDispatch:
    directory: Path
    workspace: CheckInventory
    dependencies: _DispatchDependencies
    completed: dict[str, CheckResult]
    closures: dict[str, set[str]]

    def awaiting(self, identifier: str) -> bool:
        """Keep one progress interval open until the check has all of its suite evidence."""
        plan = self.dependencies.changed_only
        needed = self.closures[identifier] | {identifier}
        return not plan.standalone and not needed.isdisjoint(plan.unfinished)

    def measure(self, unit: _Unit, progress: CheckProgress = _NO_PROGRESS) -> Iterator[CheckResult]:
        self.dependencies.graph_cache.clear()
        dependencies = replace(self.dependencies, progress=progress)
        for check in unit:
            plan = dependencies.changed_only
            plan.select(check.id, self.completed, self.workspace.classes)
            visible = (self.closures[check.id] | {Builtin.INVENTORY}) - plan.deferred
            prior = {name: self.completed[name] for name in visible.intersection(self.completed)}
            if check.id in plan.deferred:
                continue
            outcome = _run_selected_check(
                check,
                self.directory,
                prior,
                workspace=self.workspace,
                dependencies=dependencies,
            )
            outcome.dependencies = self.closures[check.id]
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


def _in_batch_order(arrived: Mapping[int, _UnitDelivery]) -> list[_UnitDelivery]:
    return [arrived[place] for place in sorted(arrived)]


def _worker_failures(arrived: Mapping[int, _UnitDelivery]) -> tuple[_UnitDelivery, ...]:
    return tuple(delivery for delivery in _in_batch_order(arrived) if delivery.failure)


@contextlib.contextmanager
def _retained_diagnostics(arrived: Mapping[int, _UnitDelivery]) -> Iterator[None]:
    """Keep the failed reads and, if the batch aborts, the failures of the ARRIVED units in batch order."""
    try:
        yield
    except BaseException as error:
        _add_worker_notes(error, _worker_failures(arrived))
        raise
    finally:
        for delivery in _in_batch_order(arrived):
            ReadRecord.current().failures.extend(delivery.failed_reads)


def _dispatch_workers(
    dispatch: _ConfiguredDispatch, batch: list[_Unit],
    results: list[CheckResult], progress: CheckProgress,
) -> _BatchDelivery:
    """Collect deliveries as workers finish, emitting the successful prefix in batch order."""
    def execute(job: tuple[int, _Unit]) -> tuple[int, _UnitDelivery]:
        place, unit = job
        return place, _measure_unit_in_worker(unit, dispatch=dispatch)

    places = range(len(batch))
    arrived: dict[int, _UnitDelivery] = {}
    emitted = 0
    with (
        _retained_diagnostics(arrived),
        CheckDeadline.scope(batch[0][0].id, time.monotonic(), 0.0) as deadline,
    ):
        deadline.step = "concurrent batch"
        jobs = ((progress.start_unit(batch[place]), (place, batch[place])) for place in places)
        with runner.Workers.concurrent(jobs, execute, ordered=False) as deliveries:
            for place, delivery in deliveries:
                arrived[place] = delivery
                deadline.check = batch[min(set(places) - arrived.keys(), default=-1)][0].id
                if delivery.failure:
                    jobs.close()
                while (ready := arrived.get(emitted)) is not None and not ready.failure:
                    _emit_delivery(ready, dispatch, results, progress)
                    emitted += 1
    return _BatchDelivery(_in_batch_order(arrived), emitted, _worker_failures(arrived))


def _emit_delivery(
    delivery: _UnitDelivery, dispatch: _ConfiguredDispatch,
    results: list[CheckResult], progress: CheckProgress,
) -> None:
    assert delivery.results is not None
    for result in delivery.results:
        progress.done(result, dispatch)
    parent = resolved_tools()
    if parent is not None and delivery.resolutions is not None:
        for tool_name, resolution in delivery.resolutions.items():
            parent.setdefault(tool_name, resolution)
    dispatch.dependencies.changed_only.continuations.update(delivery.continuations)
    results.extend(delivery.results)
    dispatch.completed.update({result.id: result for result in delivery.results})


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
            progress.start_unit(unit)
            for result in dispatch.measure(unit, progress):
                progress.done(result, dispatch)
                results.append(result)
    if collected.failures:
        first, *rest = collected.failures
        detail = _chain_description(first.failure)
        error = GateError(f"concurrent worker for check {first.check_id} failed: {detail}")
        _add_worker_notes(error, rest)
        raise error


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


def _not_run(check: CheckDef, reason: str, blockers: list[str] | None = None) -> CheckResult:
    descriptor = check_descriptor(check)
    result = CheckRun(check, f"check: {check.id}").result(
        "unsupported", execution="not_run", reason=reason, satisfied=False, caused_by=blockers,
        budget_seconds=descriptor.budget_seconds(check.spec),
    )
    result.duration_seconds = 0.0
    return result


def _first_stage_parts(
    dispatch: _ConfiguredDispatch, checks: list[CheckDef], *, whole_policy: bool,
) -> list[list[CheckDef]]:
    """Put the checks that need no suite, directly or through a prerequisite, ahead of the others."""
    plan = dispatch.dependencies.changed_only
    suites = {check.id for check in checks if whole_policy and check_descriptor(check).needs_suite}
    parts: list[list[CheckDef]] = [[], []]
    for check in sorted(checks, key=lambda check: not check_descriptor(check).read_only_graph):
        if check.id not in plan.deferred:
            parts[not suites.isdisjoint(dispatch.closures[check.id] | {check.id})].append(check)
    return parts


def _stage_blockers(results: list[CheckResult], plan: _ChangedOnly) -> list[str]:
    return [
        result.id for result in results if result.id not in plan.deferred and not result.is_satisfied()
    ]


def _stopped_checks(
    dispatch: _ConfiguredDispatch, checks: list[CheckDef], blockers: list[str], progress: CheckProgress,
) -> None:
    plan = dispatch.dependencies.changed_only
    completed = dispatch.completed
    reason = f"not started because the first stage failed ({', '.join(blockers)})"
    for check in checks:
        if check.id in plan.deferred or check.id not in completed:
            completed[check.id] = _not_run(check, reason, blockers)
            continue
        result = completed[check.id]
        if check.id in plan.pending:
            result.summary = f"{result.summary}; remaining tests not run: {reason}"
        if dispatch.awaiting(check.id):
            progress.done(result)


def _open_suites(completed: Mapping[str, CheckResult], plan: _ChangedOnly) -> set[str]:
    """Name the paused suites whose remaining tests could settle a verdict still open."""
    paused = plan.pending & plan.uncertain
    return {
        suite for result in completed.values()
        if any(entry.get("kind") == "pending" for entry in result.ledger)
        for suite in paused & result.dependencies
    }


def _deferred_pending_entries(config: Config, plan: _ChangedOnly | None) -> list[LedgerEntry]:
    if plan is None or not plan.standalone:
        return []
    assert plan.report is not None
    widened = {row["id"]: row["reason"] for row in plan.report["widened"]}
    entries: list[LedgerEntry] = []
    for name in config.ordered_checks(plan.deferred):
        check = config.checks[name]
        reason = f"required check {', '.join(check.required)} did not run in stage one"
        entries.append(PendingSubject(name, name, widened.get(name, reason)).entry(name, check.adapter))
    return entries


def _run_stages(
    dispatch: _ConfiguredDispatch, checks: list[CheckDef],
    results: list[CheckResult], progress: CheckProgress, *, whole_policy: bool,
) -> None:
    plan = dispatch.dependencies.changed_only
    offset = len(results)
    for part in _first_stage_parts(dispatch, checks, whole_policy=whole_policy):
        _run_batches(dispatch, part, results, progress)
        if blockers := _stage_blockers(results, plan):
            _stopped_checks(dispatch, checks, blockers, progress)
            break
    else:
        _finish_suites(dispatch, checks, results, progress)
        if plan.standalone:
            for identifier in plan.deferred:
                dispatch.completed.pop(identifier, None)
    ordered = dispatch.workspace.config.ordered_checks(set(dispatch.completed))
    results[offset:] = [dispatch.completed[name] for name in ordered]


def _finish_suites(
    dispatch: _ConfiguredDispatch, checks: list[CheckDef],
    results: list[CheckResult], progress: CheckProgress,
) -> None:
    """Resume every unfinished suite, or in a preflight those an open verdict needs, and what reads them."""
    plan = dispatch.dependencies.changed_only
    rest = _ChangedOnly(checks=(), paths=frozenset())
    if plan.standalone:
        finishing = _open_suites(dispatch.completed, plan)
        rest = replace(
            plan, suites={}, pending=plan.pending - finishing, uncertain=plan.uncertain - finishing,
            continuations={},
        )
    finished = plan.unfinished - rest.unfinished
    remaining = [
        check for check in checks if finished & (dispatch.closures[check.id] | {check.id})
    ]
    dependencies = replace(dispatch.dependencies, changed_only=replace(
        rest, runs=plan.continuations,
        elapsed={result.id: result.duration_seconds for result in results},
    ))
    _run_batches(replace(dispatch, dependencies=dependencies), remaining, results, progress)


def _run_batches(
    dispatch: _ConfiguredDispatch, checks: list[CheckDef],
    results: list[CheckResult], progress: CheckProgress,
) -> None:
    for batch in _policy_batches(checks, dispatch.closures):
        if runner.Workers.pool() > 1 and len(batch) > 1:
            collected = _dispatch_workers(dispatch, batch, results, progress)
        else:
            collected = _BatchDelivery([None] * len(batch))
        _apply_deliveries(dispatch, batch, collected, results, progress)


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
            if selection.changed_only is None:
                _run_batches(dispatch, selected_checks, results, progress)
            else:
                _run_stages(
                    dispatch, selected_checks, results, progress,
                    whole_policy=selection.selected_ids is None,
                )
        except BaseException:
            _remove_run_directory(run_directory, report=True)
            raise
        else:
            _remove_run_directory(run_directory)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0.0)
        signal.signal(signal.SIGALRM, previous)
    return results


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
        ledger=(
            ledger.public_rows(evidence.results)
            + _deferred_pending_entries(config, selection.changed_only)
        ),
        rules=measurement_payload(rule_report(evidence.results)),
    ))
    if selection.changed_only is not None:
        assert selection.changed_only.report is not None
        document[_PREFLIGHT] = measurement_payload(selection.changed_only.report)
    if selection.selected is not None:
        document["selected"] = list(selection.selected)
        if selection.changed_only is not None:
            document["omitted"] = sorted(config.checks.keys() - set(selection.selected))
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
        classes.identify(path, raw)
        if b"\x00" in raw:
            row[ResultField.KIND] = "binary"
        else:
            row[ResultField.KIND] = "text"
            row["lines"] = raw.count(b"\n")
    return row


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


def _stage_plan(root: Path, config: Config, scope: CheckScope) -> _ChangedOnly:
    report = _PreflightReport(
        changed_only=[], widened=[], selected=[],
        graph=_PreflightGraph(incomplete=False, unresolved=0),
    )
    plan = _ChangedOnly(
        checks=(), paths=frozenset(), order=tuple(config.checks), report=report,
        graph=next(iter(_graph_checks(config)), ""),
    )
    if scope.judged.base is None:
        for check in config.checks.values():
            descriptor = check_descriptor(check)
            if descriptor.needs_suite:
                plan.defer(config, check.id)
            if descriptor.run_selection is not None:
                plan.widen(check.id, "no diff base: the suite runs whole in the second stage")
        return plan
    assert scope.changed is not None
    plan = replace(plan, paths=scope.changed)
    return _suite_plan(root, config, plan)


def _changed_only_plan(
    root: Path, config: Config, plan: _ChangedOnly, selected: list[str] | None,
) -> _ChangedOnly:
    changed = plan.paths
    assert plan.report is not None
    shared = _changed_input_reasons(root, [
        *_policy_inputs(config),
        ("the gate source", _GATE_SOURCE.resolve()),
        ("the gate checkout", _GATE_CHECKOUT.resolve()),
    ], changed)
    narrowed = plan.report["changed_only"]
    scheduled = plan.order if selected is None else tuple(selected)
    for name in scheduled:
        descriptor = check_descriptor(config.checks[name])
        if descriptor.suite_evidence:
            narrowed.append(name)
        elif reason := descriptor.preflight_scope(shared):
            plan.widen(name, reason)
        elif reason is not None:
            narrowed.append(name)
    narrowed.sort(key=plan.order.index)
    return replace(plan, checks=tuple(narrowed), standalone=True)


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
        with Scratch.owner(check=Builtin.INVENTORY):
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
    with Scratch.owner(check=Builtin.HYGIENE):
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
            selected_ids=selection.selected,
            base_override=selection.scope.judged,
            changed_only=selection.changed_only,
        ),
        results=results,
        progress=progress,
    )
    if selection.changed_only is not None:
        assert selection.changed_only.report is not None
        selection.changed_only.report["graph"] = selection.changed_only.graph_status(
            {result.id: result for result in results},
        )
    return classes


def _failure_inputs(
    config: Config, result: CheckResult, inventory: CheckResult | None,
) -> Sequence[str]:
    if result.caused_by is not None:
        return result.caused_by
    if result.id not in config.checks:
        return ()
    if inventory is not None and inventory.execution == ExecutionOutcome.RUN_ERROR:
        return (Builtin.INVENTORY,)
    return config.checks[result.id].required


def _root_causes(
    inputs: Sequence[str], failures: dict[str, list[str] | None],
) -> list[str] | None:
    """Resolve prerequisites and stage blockers to the failures that caused them."""
    roots: set[str] = set()
    for name in failures.keys() & inputs:
        roots.update(failures[name] or (name,))
    return [name for name in failures if name in roots] or None


def _check_causes(
    config: Config, results: Iterable[CheckResult]
) -> dict[str, list[str] | None]:
    """Visit failures in prerequisite order, then the checks they prevented from starting."""
    by_id = {result.id: result for result in results}
    inventory = by_id.get(Builtin.INVENTORY)
    failures: dict[str, list[str] | None] = {}
    for result in sorted(by_id.values(), key=lambda entry: entry.caused_by is not None):
        if not result.is_satisfied():
            inputs = _failure_inputs(config, result, inventory)
            failures[result.id] = _root_causes(inputs, failures)
    return {name: failures.get(name) for name in by_id}


def _change_cost_base(scope: CheckScope) -> str | None:
    """Serialize the reference used by change-cost measurements from a resolved check scope."""
    if scope.judged.base is not None:
        return scope.judged.base.commit
    policy_commits = {commit for commit, _ in scope.judged.policy_bases.values() if commit}
    if len(policy_commits) == 1 and scope.judged.error is None:
        return next(iter(policy_commits))
    return scope.commit


def _attach_run_measurements(
    root: Path,
    document: gate_result.RunDocument,
    *,
    selection: _RunSelection,
) -> None:
    revision = document["revision"]
    base = _change_cost_base(selection.scope)
    if base is not None:
        document["change_cost"] = measure_change_cost(root, base, revision)


def _run_check_engine(
    root: Path,
    config: Config,
    *,
    selection: _RunSelection,
    results: list[CheckResult],
    progress: CheckProgress = _NO_PROGRESS,
) -> tuple[int, gate_result.RunDocument]:
    catalog = load_guidance(ADAPTERS)
    scope = selection.scope
    finalize_selection = selection.plan(root, config)
    with report.output_stream(json_output=selection.json_output):
        classes = _check_command(root, config, results, selection=finalize_selection, progress=progress)
        with progress.phase("document"):
            causes = _check_causes(config, results)
            for result in results:
                result.caused_by = causes[result.id]
            unevaluated = finalize_selection.unevaluated
            decision, configuration_error = _check_decision(results, unevaluated=unevaluated)
            code = _DECISION_EXIT_CODES[decision]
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
        with progress.phase("history"):
            document["history"] = measure_history(config, document["revision"], results)
        with progress.phase("guidance"):
            document["guidance"] = run_guidance(catalog, (result.adapter for result in results))
        return code, document


def _check_selection(root: Path, options: CheckOptions) -> _RunSelection:
    scope = options.scope
    if scope is None:
        scope = CheckScope.requested(only=options.only_ids)
        scope.resolve(root, None)
    return _RunSelection(
        only_ids=options.only_ids, scope=scope,
        json_output=options.json_output,
    )


def _configuration_inputs(config: Config) -> set[str]:
    return set[str]().union(*(
        check_descriptor(check).configuration_inputs(check) for check in config.checks.values()
    ))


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
    progress = CheckProgress(enabled=options.progress)
    try:
        inputs = _configuration_inputs(config)
        identity = RunIdentity.start(root, config, tools, [config.path.name, *sorted(inputs)])
        _code, document = _run_check_engine(
            root, config, selection=selection, results=results, progress=progress,
        )
        with progress.phase("measurements"):
            _attach_run_measurements(root, document, selection=selection)
        with progress.phase("identity"):
            identity.finish(document)
            ReadRecord.current().require_complete()
        with progress.phase("ranking"):
            _record_next_items(document)
        if options.map_path is not None:
            with progress.phase("map"):
                snapshot = gate_result.project_repository_map(
                    json.dumps(document, allow_nan=False), DECISION_MESSAGES, adapters=ADAPTERS,
                )
            with progress.phase("write-map"):
                gate_result.write_repository_map(options.map_path, snapshot)
    except GateError:
        progress.end(ExecutionOutcome.RUN_ERROR)
        raise
    with progress.phase("result"):
        document["commands"] = Scratch.command_report((row.id, row.selection_digest) for row in results)
        ran = {result.id for result in results if result.execution != "not_run"}
        not_run = config.ordered_checks(config.checks.keys() - ran)
        report.publish_check(document, results, json_output=json_output, not_run=not_run)
    progress.end(document["decision"])
    return _DECISION_EXIT_CODES[document["decision"]]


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
    with Scratch.changing_state():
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
        selection.scope.resolve(root, base)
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
    """Read the rules whose findings block, refusing a check with no verdict."""
    failed = row.get("outcome") == gate_result.CheckOutcome.FAIL
    rules: set[str] = set()
    for finding in array(row.get("findings"), f"{identifier}: findings"):
        item = mapping(finding, identifier)
        if json_field(
            item.get(ResultField.BLOCKING, failed), bool, f"{identifier}: finding blocking",
        ):
            rules.add(json_field(item.get(RULE_FIELD), str, f"{identifier}: finding rule"))
    expected_outcome = gate_result.CheckOutcome.FAIL if rules else gate_result.CheckOutcome.PASS
    if (row.get("execution"), row.get("outcome")) != (ExecutionOutcome.COMPLETED, expected_outcome):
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


def _measures_text(descriptor: AdapterDescriptor | Builtin) -> str:
    """Name the quantities DESCRIPTOR measures, one catalog rule per quantity."""
    name: str
    if isinstance(descriptor, Builtin):
        name, rules = descriptor, BUILTIN_RULES[descriptor]
    else:
        name, rules = descriptor.name, descriptor.rules
    return ", ".join(f"{name}/{rule.id}" for rule in rules)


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
    """Print the general principles, then each check's measures, bound and guidance."""
    config = load_config(root)
    guidance = load_guidance(ADAPTERS)
    lines = general_lines(guidance)
    entries: list[tuple[str, str, str, str]] = [
        (name, name, _measures_text(name), "no threshold") for name in Builtin
    ]
    for check in config.checks.values():
        descriptor = ADAPTERS[check.adapter]
        bound = _policy_bound(check, descriptor)
        entries.append((check.id, check.adapter, _measures_text(descriptor), bound))
    for identifier, adapter, measures, bound in entries:
        lines.append(f"{identifier}: measures {measures}; bound: {bound}")
        lines.extend(advice_lines(identifier, guidance["adapters"][adapter]))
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
