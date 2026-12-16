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
from collections.abc import (
    Buffer, Callable, Collection, Generator, Iterable, Iterator, Mapping, Sequence,
)
from dataclasses import dataclass, field, replace
from functools import partial
from itertools import groupby
from pathlib import Path, PurePosixPath
from types import FrameType
from typing import Final, Literal, NamedTuple, TextIO, TypedDict

from . import gate_result as gate_result
from . import runner
from .adapter_core import AdapterContext, ProfileRule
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
    measure_change_cost,
    measure_history,
    validate_contract_selection,
)
from .files import (
    BUILTIN_RESULT_KINDS,
    CheckScope,
    DiffBaseOverride,
    GitInspectionError,
    InventoryClasses,
    failed_reads,
    format_class_names,
    interpreter_language,
    inventoried_source_languages,
    partition_languages,
    read_regular,
    require_complete_reads,
    resolve_diff_base,
    select_files,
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
    KIND_FIELD,
    LedgerEntry,
    NOT_APPLICABLE,
    PATH_FIELD,
    cannot_read,
    check_result,
    check_unsatisfied,
    measurement_payload,
    tail_diagnostics,
)
from .gate_result import (
    CheckResult as CheckResult,
)
from .graph_evidence import GRAPH_EDGES_FIELD, GRAPH_MODULES_FIELD
from .guidance import Guidance, fix_lines, load_guidance, run_guidance, severity
from .identity import RunIdentity
from .json_input import array, mapping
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
from .runner import (
    COMPLETED,
    EXECUTION_ERROR,
    REJECTED,
    CheckDeadline,
    RunTimeoutError,
    check_deadline,
    make_directories_writable,
    temporary_directory,
)
from .tools import ResolvedTool, RunTools, default_lock_path, resolved_tools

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

    @property
    def ledger(self) -> list[LedgerEntry]:
        """Collect every check's ledger rows in result order."""
        return [entry for result in self.results for entry in result.ledger]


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


def _selected_languages(context: AdapterContext) -> dict[str | None, list[str]]:
    selected, _ = select_files(context.config, context.check, context.files, context.classes)
    sources = inventoried_source_languages(context.root, selected, context.classes)
    return partition_languages(sources)


class _MissingReader(TypedDict):
    language: str | None
    driver: str
    paths: list[str]


class _ReaderEvidence(NamedTuple):
    """Carry the selected paths and reader gaps one check measured into its ledger."""

    paths_by_language: Mapping[str | None, Sequence[str]]
    missing_readers: Sequence[_MissingReader]
    missing_tools: Mapping[str, str]


def _unknown_language_reason(paths: list[str]) -> str:
    limit = 10
    preview = ", ".join(paths[:limit])
    if len(paths) > limit:
        preview += f" and {len(paths) - limit} more"
    return f"{len(paths)} files: {preview}"


def _report_missing_readers(
    context: AdapterContext, descriptor: AdapterDescriptor,
    paths_by_language: Mapping[str | None, Sequence[str]],
) -> list[_MissingReader]:
    rule = descriptor.profile_rule
    driver = rule.driver
    if driver is None:
        return []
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


def _report_reader_gaps(context: AdapterContext, result: CheckResult) -> list[_MissingReader]:
    for gap in result.reader_gaps:
        print(f"{context.prefix}: {gap.language}: not measured (no {gap.driver} reader)", file=sys.stderr)
    return [_MissingReader(language=gap.language, driver=gap.driver, paths=[]) for gap in result.reader_gaps]


def _report_source_gaps(context: AdapterContext, descriptor: AdapterDescriptor) -> list[_MissingReader]:
    gaps = descriptor.source_gaps(context) if descriptor.source_gaps is not None else ()
    for gap in gaps:
        print(f"{context.prefix}: {gap.suite}: not measured (no {gap.driver})", file=sys.stderr)
    return [
        _MissingReader(language=gap.language, driver=gap.driver, paths=list(gap.paths)) for gap in gaps
    ]


def _result_cause(result: CheckResult) -> str:
    """Name why a result carries no verdict, for ledger and guidance text."""
    return (
        result.reason or result.diagnostics.error
        or f"execution {result.execution}, outcome {result.outcome}"
    )


def _has_refusals(result: CheckResult) -> bool:
    """Report whether a graph measurement recorded any reader refusal."""
    rows = (result.measurement or {}).get("reader_refusals")
    return isinstance(rows, list) and bool(rows)


def _refusal_reasons(result: CheckResult, paths: list[str], *, whole_file_only: bool = True) -> list[str]:
    """Collect reader refusal messages for the given paths from a graph measurement."""
    rows = array((result.measurement or {}).get("reader_refusals", []), "reader_refusals")
    wanted = set(paths)
    return [
        cannot_read(str(mapping(row, "reader_refusals").get("message")))
        for row in rows
        if mapping(row, "reader_refusals").get("file") in wanted
        and (mapping(row, "reader_refusals").get("whole_file") or not whole_file_only)
    ]


class _LedgerVerdict(NamedTuple):
    """Carry one language's ledger status and its reason."""

    status: str
    reason: str


def _ledger_entry(
    context: AdapterContext, descriptor: AdapterDescriptor, *, language: str | None,
    verdict: _LedgerVerdict, paths: list[str],
) -> LedgerEntry:
    """Build one ledger row naming the check, its driver rule and the language it judged."""
    driver = descriptor.profile_rule.driver or descriptor.name
    return LedgerEntry(
        check=context.check.id, adapter=descriptor.name, rule=driver, driver=driver,
        language=language, status=verdict.status, reason=verdict.reason, paths=list(paths),
    )


def _policy_class(
    context: AdapterContext, rule: ProfileRule, paths: list[str],
) -> str | None:
    """Name the supported classes every path was classified into, when policy covers them all."""
    names: set[str] = set()
    for path in paths:
        name = context.classes.get(path)
        if (
            name is None or name not in context.language_drivers
            or not rule.supports(name, context.language_drivers)
        ):
            return None
        names.add(name)
    return ", ".join(sorted(names)) if names else None


def _is_unregistered_language(
    context: AdapterContext, descriptor: AdapterDescriptor, language: str | None,
) -> bool:
    """Report whether this language has no registered reader and the rule judges code only."""
    rule = descriptor.profile_rule
    return (
        rule.driver is not None and not descriptor.judges_non_code
        and (language is None or language not in context.language_drivers)
    )


def _unregistered_detail(driver: str, language: str | None, paths: list[str]) -> str:
    """Name the missing reader for an unregistered language and its files."""
    return (
        f"no {driver} reader for unknown language files ({_unknown_language_reason(paths)})"
        if language is None else f"no {driver} reader for {language}"
    )


type _LedgerDraft = tuple[_LedgerVerdict, list[str]]


@dataclass(frozen=True, kw_only=True)
class _LedgerFacts:
    """Hold one result's reader evidence while its ledger verdicts are decided."""

    context: AdapterContext
    descriptor: AdapterDescriptor
    result: CheckResult
    evidence: _ReaderEvidence

    @property
    def driver(self) -> str:
        """Name the driver rule this ledger records."""
        return self.descriptor.profile_rule.driver or self.descriptor.name

    @property
    def languages(self) -> Mapping[str | None, Sequence[str]]:
        """Name the languages the rule read, or the single unknown row a driverless rule records."""
        if self.descriptor.profile_rule.driver:
            return self.evidence.paths_by_language
        return {None: []}

    @property
    def gaps(self) -> dict[str | None, _MissingReader]:
        """Index the first missing-reader gap reported for each language."""
        gaps: dict[str | None, _MissingReader] = {}
        for gap in self.evidence.missing_readers:
            gaps.setdefault(gap["language"], gap)
        return gaps

    @property
    def tool_by_language(self) -> dict[str, str]:
        """Index each missing tool by the language it could not judge."""
        return {language: tool for tool, language in self.evidence.missing_tools.items()}

    def entry(self, language: str | None, paths: list[str]) -> LedgerEntry:
        """Build the ledger row for one language."""
        verdict, entry_paths = self.verdict(language, paths)
        return _ledger_entry(
            self.context, self.descriptor, language=language, verdict=verdict, paths=entry_paths,
        )

    def verdict(self, language: str | None, paths: list[str]) -> _LedgerDraft:
        """Decide one language's status by the first tier that names missing evidence."""
        tiers = (
            self._tool_verdict, self._known_verdict, self._unregistered_verdict,
            self._refusal_verdict, self._gap_verdict, self._partial_refusals_verdict,
            self._not_applicable_verdict, self._failed_verdict, self._repository_verdict,
        )
        for tier in tiers:
            if (draft := tier(language, paths)) is not None:
                return draft
        return _LedgerVerdict("measured", f"{self.driver} reader measured {len(paths)} selected files"), paths

    def uncovered(self, entries: list[LedgerEntry]) -> list[LedgerEntry]:
        """Append not-measured rows for reader gaps no selected language covered."""
        covered = {entry["language"] for entry in entries}
        return [
            _ledger_entry(
                self.context, self.descriptor, language=language,
                verdict=_LedgerVerdict(
                    "not measured",
                    f"no {gap['driver']} reader or evidence for {language or 'unknown'}",
                ),
                paths=list(gap["paths"]),
            )
            for language, gap in self.gaps.items() if language not in covered
        ]

    def fallback(self) -> LedgerEntry:
        """Record the single unknown row for a rule that selected no language."""
        status = "excluded" if self.result.outcome == NOT_APPLICABLE else "measured"
        if self.result.execution != COMPLETED or self.result.outcome in (EXECUTION_ERROR, "unsupported"):
            status = "not measured"
        return _ledger_entry(
            self.context, self.descriptor, language=None,
            verdict=_LedgerVerdict(status, _result_cause(self.result)), paths=[],
        )

    def _tool_verdict(self, language: str | None, paths: list[str]) -> _LedgerDraft | None:
        """Name a missing tool for this language, when one was reported."""
        if language is None or language not in self.tool_by_language:
            return None
        tool = self.tool_by_language[language]
        reason = (
            f"missing {tool} tool for {language}: install the tool, "
            f"then rerun check {self.context.check.id}"
        )
        return _LedgerVerdict("not measured", reason), paths

    def _known_verdict(self, language: str | None, paths: list[str]) -> _LedgerDraft | None:
        """Exclude a registered language this rule has no driver for."""
        known = (
            language is not None and language in self.context.language_drivers
            and not self.descriptor.profile_rule.supports(language, self.context.language_drivers)
        )
        if not known:
            return None
        reason = (
            f"no {self.driver} reader for {language}; excluded: known language without "
            f"a {self.descriptor.name} {self.driver} driver"
        )
        return _LedgerVerdict("excluded", reason), paths

    def _unregistered_verdict(self, language: str | None, paths: list[str]) -> _LedgerDraft | None:
        """Decide an unregistered language from refusals, policy class, or the missing reader."""
        if not _is_unregistered_language(self.context, self.descriptor, language):
            return None
        if refusals := _refusal_reasons(self.result, paths, whole_file_only=False):
            return _LedgerVerdict("not measured", refusals[0]), paths
        classified = _policy_class(self.context, self.descriptor.profile_rule, paths)
        detail = _unregistered_detail(self.driver, language, paths)
        if classified is not None:
            reason = f"{detail}; excluded: classified as {classified} by policy"
            return _LedgerVerdict("excluded", reason), paths
        return _LedgerVerdict("not measured", detail), paths

    def _refusal_verdict(self, language: str | None, paths: list[str]) -> _LedgerDraft | None:
        """Name a whole-file refusal for this language, when the measurement recorded one."""
        refusals = _refusal_reasons(self.result, paths)
        return (_LedgerVerdict("not measured", refusals[0]), paths) if refusals else None

    def _gap_verdict(self, language: str | None, paths: list[str]) -> _LedgerDraft | None:
        """Name a reported reader gap for this language, when code evidence is missing."""
        if language not in self.gaps or self.descriptor.judges_non_code:
            return None
        gap = self.gaps[language]
        reason = f"no {gap['driver']} reader or evidence for {language or 'unknown'}"
        return _LedgerVerdict("not measured", reason), list(gap["paths"])

    def _partial_refusals_verdict(self, language: str | None, paths: list[str]) -> _LedgerDraft | None:
        """Measure a language whose refusals withheld only part of its files."""
        if not _has_refusals(self.result):
            return None
        return _LedgerVerdict("measured", f"{self.driver} reader measured {len(paths)} selected files"), paths

    def _not_applicable_verdict(self, language: str | None, paths: list[str]) -> _LedgerDraft | None:
        """Exclude a language the check itself declared not applicable."""
        if self.result.outcome != NOT_APPLICABLE:
            return None
        label = language or "unknown"
        reason = self.result.reason or f"{self.context.check.id} not applicable to {label} files"
        return _LedgerVerdict("excluded", reason), paths

    def _failed_verdict(self, language: str | None, paths: list[str]) -> _LedgerDraft | None:
        """Name why an errored or unsupported result measured nothing."""
        if self.result.execution == COMPLETED and self.result.outcome not in (EXECUTION_ERROR, "unsupported"):
            return None
        return _LedgerVerdict("not measured", _result_cause(self.result)), paths

    def _repository_verdict(self, language: str | None, paths: list[str]) -> _LedgerDraft | None:
        """Measure a repository-wide rule that completed without a language reader."""
        if not self.descriptor.profile_rule.repository_wide:
            return None
        reason = f"repository-wide {self.descriptor.name} measurement completed"
        return _LedgerVerdict("measured", reason), paths


def _ledger_entries(
    context: AdapterContext, descriptor: AdapterDescriptor, result: CheckResult,
    evidence: _ReaderEvidence,
) -> list[LedgerEntry]:
    """Record measured, excluded and not measured for every language a required rule read."""
    facts = _LedgerFacts(context=context, descriptor=descriptor, result=result, evidence=evidence)
    languages = facts.languages
    entries = [
        facts.entry(language, list(languages[language]))
        for language in sorted(languages, key=lambda name: (name is None, str(name)))
    ]
    entries.extend(facts.uncovered(entries))
    if not entries:
        entries.append(facts.fallback())
    return entries

def _record_ledger(
    context: AdapterContext, descriptor: AdapterDescriptor, result: CheckResult,
    entries: list[LedgerEntry],
) -> None:
    """Print the ledger rows and turn a passing verdict with unmeasured evidence unsupported."""
    result.ledger = tuple(entries)
    reasons: dict[str, None] = {}
    for entry in entries:
        label = entry["language"] or "unknown"
        print(
            f"{context.prefix}: ledger {entry['rule']}/{label}: {entry['status']} ({entry['reason']})",
            file=sys.stderr,
        )
        if (entry["status"], bool(entry["paths"])) == ("not measured", True):
            reasons[entry["reason"]] = None
    if reasons and result.outcome in ("pass", NOT_APPLICABLE):
        result.outcome = "unsupported"
        result.satisfied = False
        result.reason = "; ".join(reasons)


class _MissingTool(TypedDict):
    language: str
    tool: str


def _apply_missing_tools(context: AdapterContext, result: CheckResult, missing: Mapping[str, str]) -> None:
    if not missing:
        return
    gaps: list[_MissingTool] = []
    for tool, language in missing.items():
        print(f"{context.prefix}: {language}: not measured (missing {tool})", file=sys.stderr)
        gaps.append(_MissingTool(language=language, tool=tool))
    evidence = measurement_payload({"missing_tools": gaps})
    result.measurement = {**(result.measurement or {}), **evidence}
    result.outcome = "unsupported"
    result.satisfied = False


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
    with runner.missing_tools(interpreter_language) as missing:
        result = _measure_adapter(context, narrowing.descriptor(check.id, descriptor))
    _apply_missing_tools(context, result, missing)
    paths_by_language: Mapping[str | None, Sequence[str]] = {}
    if descriptor.profile_rule.driver is not None:
        read_languages = descriptor.read_languages or _selected_languages
        paths_by_language = read_languages(context)
    missing_readers = [
        *_report_missing_readers(context, descriptor, paths_by_language),
        *_report_source_gaps(context, descriptor), *_report_reader_gaps(context, result),
    ]
    if missing_readers:
        evidence = measurement_payload({"missing_readers": missing_readers})
        result.measurement = {**(result.measurement or {}), **evidence}
    _record_ledger(
        context, descriptor, result,
        _ledger_entries(context, descriptor, result, _ReaderEvidence(
            paths_by_language=paths_by_language, missing_readers=missing_readers,
            missing_tools=missing,
        )),
    )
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


def _rejection_lines(
    results: list[CheckResult], guidance: Guidance,
) -> list[str]:
    """Report consequences and fix guidance before the rejection verdict."""
    by_id = {result.id: result for result in results}
    roots: list[str] = []
    consequences: list[str] = []
    for name in _builtin_failures(results) + _check_failures(results):
        caused_by = by_id[name].caused_by
        if caused_by is None:
            roots.append(name)
        else:
            consequences.append(f"{name} because {', '.join(caused_by)}")
    roots.sort(key=lambda name: severity(by_id[name]))
    lines = []
    if consequences:
        lines.append(f"check: consequences ({'; '.join(consequences)})")
    lines.extend(fix_lines(guidance, results))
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
        ledger=evidence.ledger,
    ))
    if selection.preflight is not None:
        document[_PREFLIGHT] = selection.preflight
    elif selection.selected is not None:
        document["selected"] = list(selection.selected)
    return document


def _inventory_row(
    root: Path, path: str, classes: InventoryClasses, violations: list[str],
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
) -> list[dict[str, str | int | bool | None]]:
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


def _print_pass_summary(decision: str, results: list[CheckResult]) -> None:
    omitted = sum(result.outcome == NOT_APPLICABLE for result in results)
    verdict = DECISION_MESSAGES[decision]
    if omitted:
        verdict = f"{verdict} with {omitted} not applicable"
    print(f"{verdict} ({len(results) - omitted} checks)", flush=True)


def _print_check_report(
    document: gate_result.RunDocument, results: list[CheckResult], notices: list[str],
) -> None:
    decision = document["decision"]
    if decision == REJECTED:
        _print_failing_layers(document)
    if notices:
        print(*notices, sep="\n", file=sys.stderr)
    elif decision == EXECUTION_ERROR:
        print(f"check: error: {document.get(EXECUTION_ERROR)}", file=sys.stderr)
    elif decision == REJECTED:
        print(
            *_rejection_lines(results, document["guidance"]),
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
    root: Path, config: Config, covered: list[str], scope: CheckScope,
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
        reasons = _changed_input_reasons(root, shared, changed)
        if reasons:
            widened.append(gate_result.PreflightWidened(id=check_id, reason="; ".join(reasons)))
        else:
            narrowed.append(check_id)
    return _ChangedOnly(checks=tuple(narrowed), paths=changed), widened


def _preflight_plan(
    root: Path, config: Config, scope: CheckScope,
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
    changed_only, widened = _changed_only_plan(root, config, covered, scope)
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
