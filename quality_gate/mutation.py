"""Schedule changed-function mutation tests and report the results."""
from __future__ import annotations

import shutil
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from functools import partial
from pathlib import Path
from typing import TypedDict

from . import policy, shape
from .guidance import AdapterGuidance
from .adapter_core import (
    CatalogRule,
    AdapterContext, AdapterDescriptor, LanguageRegistry, ProfileRule, language_measurement,
)
from .files import (
    DiffBase,
    MeasurementUnavailableError,
    diff_base,
    partition_languages,
    select_files,
    source_languages,
)
from .gate_result import (
    CheckResult,
    RatchetEvidence,
    configuration_error,
    evaluate_ratchet,
    not_measured,
    ratchet_result,
    measurement_payload,
)
from .languages import (
    CohortEvidence,
    CohortResult,
    FileIndex,
    FunctionShape,
    Language,
    MutantDriver,
    Mutation,
    MutationAttempt,
    MutationRunner,
    MutationSuite,
    ShapeDriver,
    ShapeSources,
    language_records,
    mutation_modes,
    test_files,
)
from .policy import (
    DEFAULT_PYTHON_IMPORT_ROOTS,
    CheckDef,
    ConfigError,
    IntegerBounds,
    ParsedSpec,
    RawTable,
    integer,
    optional_string,
    string,
)
from .policy import (
    GateError as GateError,
)
from .ratchet import Finding, Location
from .runner import (
    RunLimits,
    RunResult,
    copy_environment,
    execution_outcome,
    mark_step,
    temporary_directory,
)
from .runner import (
    run as run,
)
from .tools import tool_cache_dir

METRIC_VERSION = "mutation/1"
DEFAULT_MUTANT_SECONDS = 10
DEFAULT_FUNCTION_MUTANTS = 20
DEFAULT_RUN_SECONDS = 300
SCOPES = ("changed",)


@dataclass(frozen=True)
class _MutationSpec:
    """Set the comparison scope and budgets for generating and exercising mutants."""
    scope: str
    base: str
    mutant_seconds: int
    function_mutants: int
    run_seconds: int
    test_runner: str = ""
    import_roots: tuple[str, ...] = DEFAULT_PYTHON_IMPORT_ROOTS


def _budget(spec: _MutationSpec) -> int:
    """Bound the adapter's total execution allowance from its configured mutation budget."""
    return spec.run_seconds


def _runner_refusal(value: str, modes: tuple[str, ...]) -> str | None:
    """Explain an unknown discovery mode using the registered choices."""
    if value in modes:
        return None
    return f"test_runner: expected one of {', '.join(modes)}; got {value!r}"


def _parse_runner(
    raw: RawTable, path: Path, key: str, modes: tuple[str, ...],
) -> tuple[str, str | None]:
    runner_key, suite_key = "test_runner", "requires"
    if {runner_key, suite_key} <= raw.keys():
        raise ConfigError(
            f"{path}: {key}.{suite_key} and {key}.{runner_key} must not both be set; "
            f"got {suite_key}={raw[suite_key]!r}, {runner_key}={raw[runner_key]!r}"
        )
    runner = optional_string(raw, runner_key, modes[0] if modes else "", path, key)
    if runner_key in raw and (reason := _runner_refusal(runner, modes)) is not None:
        raise ConfigError(f"{path}: {key}.{reason}")
    suite = string(raw, suite_key, path, f"{key}.{suite_key}") if suite_key in raw else None
    return runner, suite


def _parse_spec(
    raw: RawTable, root: Path, path: Path, full_key: str, *,
    modes: tuple[str, ...] = (),
) -> ParsedSpec:
    """Parse the changed-scope base and the three mutation budgets."""
    scope = optional_string(raw, "scope", "changed", path, full_key)
    if scope not in SCOPES:
        raise ConfigError(
            f"{path}: {full_key}.scope: expected changed; got {scope!r}"
        )
    test_runner, requires = _parse_runner(raw, path, full_key, modes)
    spec = _MutationSpec(
        scope,
        string(raw, "base", path, f"{full_key}.base"),
        integer(
            raw,
            "mutant_seconds",
            path,
            f"{full_key}.mutant_seconds",
            bounds=IntegerBounds(default=DEFAULT_MUTANT_SECONDS, minimum=1),
        ),
        integer(
            raw,
            "function_mutants",
            path,
            f"{full_key}.function_mutants",
            bounds=IntegerBounds(default=DEFAULT_FUNCTION_MUTANTS, minimum=1),
        ),
        integer(
            raw,
            "run_seconds",
            path,
            f"{full_key}.run_seconds",
            bounds=IntegerBounds(default=DEFAULT_RUN_SECONDS, minimum=1),
        ),
        test_runner,
    )
    return ParsedSpec(spec, METRIC_VERSION, ("static",), threshold=0,
                      requires=requires, diff_reference=spec.base)


@dataclass(frozen=True, kw_only=True)
class _MutationSelection:
    tests: dict[str, tuple[str, ...]]
    selected: dict[str, bytes]
    freeze: bool


@dataclass(frozen=True, kw_only=True)
class _BaselineSession:
    root: Path
    spec: _MutationSpec
    start: float
    tools_dir: Path
    suite: MutationSuite | None = None
    runner: MutationRunner | None = None


@dataclass(frozen=True, kw_only=True)
class _MutationSession:
    spec: _MutationSpec
    start: float
    root: Path
    copies: _Copies
    numbers: list[int]
    tools_dir: Path
    suite: MutationSuite | None = None
    runner: MutationRunner | None = None
    source: bytes | None = None


@dataclass(frozen=True, kw_only=True)
class _MutationInputs:
    functions: list[FunctionShape]
    tests: dict[str, tuple[str, ...]]
    preferred: dict[str, tuple[str, ...]]
    selected: dict[str, bytes]
    drivers: Mapping[str, MutantDriver]
    suites: Mapping[str, MutationSuite] = field(default_factory=dict)
    runners: Mapping[str, MutationRunner] = field(default_factory=dict)
    languages: Mapping[str, str] = field(default_factory=dict)
    mode: str = ""
    referenced: frozenset[str] = frozenset()


@dataclass(frozen=True, kw_only=True)
class _MutationSummary:
    functions: list[FunctionShape]
    records: list[_MutationRecord]
    test_files: list[str]
    base: DiffBase
    findings: list[Finding]


def _required_checks(context: AdapterContext) -> tuple[CheckDef, ...]:
    return tuple(context.config.checks[name] for name in context.check.required)


def _source_groups(
    context: AdapterContext, spec: _MutationSpec, diff: shape.Diff,
) -> dict[str | None, list[str]]:
    selected, _classes = select_files(
        context.config, context.check, context.files, context.classes, context.language_drivers,
    )
    paths = shape.scoped_paths(selected, spec, diff)
    return partition_languages(source_languages(context.root, paths, context.classes))


def _changed_functions(
    context: AdapterContext, spec: _MutationSpec, base: DiffBase, *,
    drivers: Mapping[str, Language], selected: _SelectedSources,
) -> _ChangedFunctions:
    diff = shape.diff_lines(context.root, base.commit)
    historical = shape.BaseSources(context.root, base.commit)
    changed = _ChangedFunctions([], {}, {}, set())
    for language, paths in _source_groups(context, spec, diff).items():
        if language is not None:
            sources = _LanguageSources(context, language, frozenset(test_files(context, language)))
            _collect_changed(sources, paths, historical, drivers=drivers, selection=(selected, changed))
    changed.functions.sort(key=lambda function: (function.path, function.start_line))
    return changed


@dataclass(frozen=True)
class _LanguageSources:
    context: AdapterContext
    language: str
    suites: frozenset[str]


def _collect_changed(
    sources: _LanguageSources,
    paths: list[str],
    historical: shape.BaseSources,
    *,
    drivers: Mapping[str, Language],
    selection: tuple[_SelectedSources, _ChangedFunctions],
) -> None:
    selected, changed = selection
    generate: MutantDriver = language_measurement(drivers, "mutants", sources.language)
    read: ShapeDriver = language_measurement(drivers, "shape_facts", sources.language)
    definitions = _read_changed(sources, paths, historical, read=read, selected=selected)
    changed.functions.extend(definitions)
    changed.drivers.update(dict.fromkeys(paths, generate))
    changed.languages.update(dict.fromkeys(paths, sources.language))
    test_names = _read_test_names(sources, read, selected)
    changed.referenced.update(
        function.identity for function in definitions if function.final_name in test_names
    )


def _read_changed(
    sources: _LanguageSources, paths: list[str], historical: shape.BaseSources,
    *, read: ShapeDriver, selected: _SelectedSources,
) -> tuple[FunctionShape, ...]:
    root = sources.context.root
    live = {path: selected.read_bytes(root, path) for path in paths}
    before = {path: historical.blob(path) for path in paths if path in historical.paths}
    indexes = read(ShapeSources(root, live, suites=sources.suites))
    previous = read(ShapeSources(root, before)) if before else {}
    return shape.changed_functions(_production_indexes(indexes), shape.index_definitions(previous, paths))


def _production_indexes(
    indexes: Mapping[str, FileIndex[FunctionShape]],
) -> dict[str, FileIndex[FunctionShape]]:
    return {path: index for path, index in indexes.items() if not index.is_test}


def _read_test_names(
    sources: _LanguageSources, read: ShapeDriver, selected: _SelectedSources,
) -> frozenset[str]:
    if not sources.suites:
        return frozenset()
    root = sources.context.root
    test_sources = {path: selected.read_bytes(root, path) for path in sorted(sources.suites)}
    files = read(ShapeSources(root, test_sources, suites=sources.suites))
    return frozenset(name for index in files.values() for name in index.tests)


@dataclass(frozen=True)
class _ChangedFunctions:
    functions: list[FunctionShape]
    drivers: dict[str, MutantDriver]
    languages: dict[str, str]
    referenced: set[str]


class _SelectedSources:
    """Retain the exact bytes used to plan the measured functions and pytest cohorts."""

    def __init__(self) -> None:
        self.contents: dict[str, bytes] = {}

    def read_bytes(self, root: Path, relative: str) -> bytes:
        if relative not in self.contents:
            self.contents[relative] = (root / relative).read_bytes()
        return self.contents[relative]

    def read(self, root: Path, relative: str) -> str:
        try:
            return self.read_bytes(root, relative).decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
        except (OSError, UnicodeDecodeError) as error:
            raise GateError(f"cannot read {relative}: {error}") from error


@dataclass(frozen=True)
class _Copies:
    directory: Path
    source: Path
    originals: dict[tuple[str, tuple[str, ...]], bool | CohortEvidence] = field(
        default_factory=dict
    )


def _copy_tree(source: Path, destination: Path) -> Path:
    shutil.copytree(
        source, destination,
        ignore=shutil.ignore_patterns(
            ".git", "__pycache__", "*.pyc", ".ruff_cache", ".pytest_cache"
        ),
    )
    return destination


def _fresh_copy(source: Path, work: Path, number: int) -> Path:
    return _copy_tree(source, work / f"copy-{number:04d}")


def _measurement_copies(
    root: Path,
    work: Path,
    spec: _MutationSpec,
    start: float,
    *,
    selection: _MutationSelection,
) -> _Copies:
    if not selection.freeze or not any(selection.tests.values()) or _remaining(start, spec) <= 0:
        return _Copies(work, root)
    source = _copy_tree(root, work / "original-source")
    _verify_snapshot(source, selection.selected)
    return _Copies(work, source)


def _verify_snapshot(source: Path, selected: dict[str, bytes]) -> None:
    for relative, original in selected.items():
        if (source / relative).read_bytes() != original:
            raise GateError(f"mutation: selected source differs from snapshot: {relative}")


def _passed(result: RunResult) -> bool:
    return (
        execution_outcome(result.execution).completed
        and result.returncode == 0
    )


def _signal_number(result: RunResult) -> int | str:
    return -result.returncode if result.returncode is not None and result.returncode < 0 else result.execution


def _baseline_refusal(function: FunctionShape, result: RunResult) -> None:
    """Refuse a baseline run that was terminated or could not execute."""
    execution = execution_outcome(result.execution)
    if execution.signal:
        raise GateError(
            f"mutation: the original tests for {function.identity} "
            f"terminated by signal {_signal_number(result)}"
        )
    if execution.error:
        raise GateError(
            f"mutation: the original tests for {function.identity} "
            f"could not run in the allowlisted mutation environment: "
            f"{result.error}"
        )


def _baseline_passed(
    function: FunctionShape, result: RunResult,
    allowance: float, mutant_seconds: int,
) -> bool:
    """Whether the baseline passed, was cut by the budget, or was an error."""
    if _passed(result):
        return True
    _baseline_refusal(function, result)
    execution = execution_outcome(result.execution)
    if execution.budget and allowance < mutant_seconds:
        return False
    detail = result.stderr_text.strip() or result.stdout_text.strip()
    raise GateError(
        f"mutation: the original tests do not pass for "
        f"{function.identity} in the allowlisted mutation environment "
        f"within {allowance:g} s: {detail[-2000:]}"
    )


def _run_required(
    suite: MutationSuite, copy_root: Path, allowance: float, *, session: _BaselineSession | _MutationSession,
) -> RunResult:
    return run(
        list(suite.command), cwd=copy_root,
        env=copy_environment(session.root, copy_root),
        limits=RunLimits(budget_seconds=allowance),
    )


def _suite_reason(suite: MutationSuite, result: RunResult, remaining: float) -> str | None:
    if suite.failure_exit is not None and result.returncode not in (0, suite.failure_exit):
        return (
            f"exit status {result.returncode} disagrees with expected "
            f"0 or {suite.failure_exit}"
        )
    if suite.verify is not None:
        return suite.verify(result, remaining)
    return None


def _required_outcome(
    suite: MutationSuite, function: FunctionShape, result: RunResult, time_left: Callable[[], float],
) -> str:
    outcome = _outcome(result, function)
    if outcome == "timed out":
        return outcome
    remaining = time_left()
    if remaining <= 0:
        return "timed out"
    reason = _suite_reason(suite, result, remaining)
    if time_left() <= 0:
        return "timed out"
    if reason is not None:
        refusal = MeasurementUnavailableError if outcome == "survived" else GateError
        detail = result.combined_text.strip()[-2000:]
        raise refusal(f"mutation: mutant run for {function.identity}: {reason}: {detail}")
    return outcome


def _attempt(
    function: FunctionShape, tests: tuple[str, ...], copy_root: Path,
    *, stage: str, session: _BaselineSession | _MutationSession,
) -> MutationAttempt:
    spec = session.spec
    seconds = min(spec.mutant_seconds, _remaining(session.start, spec))
    return MutationAttempt(
        function=function, tests=tests, stage=stage, mode=spec.test_runner,
        copy_root=copy_root, source_root=session.root, seconds=seconds,
        budget_cut=seconds < spec.mutant_seconds, tools_dir=session.tools_dir,
        import_roots=spec.import_roots,
        environment=copy_environment(session.root, copy_root),
        remaining=lambda: _remaining(session.start, spec),
    )


def _over_budget_baseline(
    function: FunctionShape, result: CohortResult, allowance: float, mutant_seconds: int,
) -> bool:
    """Report an original cohort cut by the aggregate budget inside a mutant allowance."""
    if allowance < mutant_seconds:
        return False
    raise GateError(
        f"mutation: the original tests do not pass for {function.identity} "
        f"in the allowlisted mutation environment within {allowance:g} s: "
        f"{result.error or 'over budget'}"
    )


def _unrun_error(
    function: FunctionShape, result: CohortResult, subject: str, refusal: str,
) -> None:
    """Refuse a run that could not execute at all, naming what was attempted."""
    if result.error is not None and not result.completed and not result.failed:
        raise GateError(
            f"mutation: {subject} for {function.identity} {refusal}: {result.error}"
        )


def _baseline_failure(
    function: FunctionShape, result: CohortResult, allowance: float,
) -> None:
    """Refuse an original cohort that errored or failed instead of completing."""
    _unrun_error(
        function, result, "the original tests",
        "could not run in the allowlisted mutation environment",
    )
    if result.failed:
        detail = "\n".join(item for item in (result.reason, (result.error or "")[-2000:]) if item)
        raise GateError(
            f"mutation: the original tests do not pass for {function.identity} "
            f"in the allowlisted mutation environment within {allowance:g} s: "
            f"{detail}"
        )


def _baseline_cohort(
    function: FunctionShape, result: CohortResult, allowance: float, mutant_seconds: int,
) -> bool | CohortEvidence:
    if result.over_budget:
        return _over_budget_baseline(function, result, allowance, mutant_seconds)
    _baseline_failure(function, result, allowance)
    if not result.completed:
        raise MeasurementUnavailableError(
            f"mutation: no completed tests in the original suite for "
            f"{function.identity}: {result.reason}"
        )
    return result.evidence if result.evidence is not None else True


def _baseline(
    function: FunctionShape,
    tests: tuple[str, ...],
    copies: _Copies,
    number: int,
    *,
    session: _BaselineSession | _MutationSession,
) -> bool | CohortEvidence:
    spec = session.spec
    if _remaining(session.start, spec) <= 0:
        return False
    copy_root = _fresh_copy(copies.source, copies.directory, number)
    remaining = _remaining(session.start, spec)
    if remaining <= 0:
        return False
    allowance = min(spec.mutant_seconds, remaining)
    if session.suite is not None:
        return _baseline_required(function, copy_root, allowance, session=session)
    assert session.runner is not None and session.runner.run_cohort is not None
    attempt = _attempt(function, tests, copy_root, stage="original tests", session=session)
    result = session.runner.run_cohort(attempt)
    if _remaining(session.start, spec) <= 0:
        return False
    return _baseline_cohort(function, result, allowance, spec.mutant_seconds)


def _baseline_required(
    function: FunctionShape,
    copy_root: Path,
    allowance: float,
    *,
    session: _BaselineSession | _MutationSession,
) -> bool:
    assert session.suite is not None
    result = _run_required(session.suite, copy_root, allowance, session=session)
    _baseline_refusal(function, result)
    remaining = _remaining(session.start, session.spec)
    if remaining <= 0:
        return False
    if not _baseline_passed(function, result, allowance, session.spec.mutant_seconds):
        return False
    reason = _suite_reason(session.suite, result, remaining)
    if _remaining(session.start, session.spec) <= 0:
        return False
    if reason is not None:
        raise MeasurementUnavailableError(
            f"mutation: no completed tests in the original suite for "
            f"{function.identity}: {reason}"
        )
    return True


def _original_baseline(
    function: FunctionShape,
    tests: tuple[str, ...],
    copies: _Copies,
    numbers: list[int],
    *,
    session: _BaselineSession | _MutationSession,
) -> bool | CohortEvidence:
    if _remaining(session.start, session.spec) <= 0:
        return False
    key = (function.path, tests)
    if key in copies.originals:
        return copies.originals[key]
    baseline = _baseline(
                   function,
                   tests,
                   copies,
                   numbers[0],
                   session=session)
    numbers[0] += 1
    if not isinstance(baseline, bool) or (session.suite is not None and baseline):
        copies.originals[key] = baseline
    return baseline


def _outcome(result: RunResult, function: FunctionShape) -> str:
    execution = execution_outcome(result.execution)
    if execution.budget:
        return "timed out"
    if execution.signal:
        raise GateError(
            f"mutation: mutant run for {function.identity} "
            f"terminated by signal {_signal_number(result)}"
        )
    if execution.error:
        raise GateError(
            f"mutation: the mutant run for {function.identity} failed: "
            f"{result.error}"
        )
    return "survived" if result.returncode == 0 else "killed"


def _cohort_outcome(function: FunctionShape, result: CohortResult) -> str:
    if result.over_budget:
        return "timed out"
    _unrun_error(function, result, "the mutant run", "failed")
    if not result.completed:
        refusal = GateError if result.failed else MeasurementUnavailableError
        raise refusal(f"mutation: mutant run for {function.identity}: {result.reason or result.error}")
    return "killed" if result.failed else "survived"


class _MutationRecord(TypedDict):
    subject: str
    file: str
    function: str
    operator: str
    line: int
    mutated: str
    outcome: str
    rule: str | None
    tests: list[str]


def _record(
    function: FunctionShape, mutation: Mutation,
    tests: tuple[str, ...], outcome: str, *, rule: str | None = None,
) -> _MutationRecord:
    return _MutationRecord(
        subject=function.identity,
        file=function.path,
        function=function.name,
        operator=mutation.operator,
        line=mutation.line,
        mutated=mutation.mutated_line,
        outcome=outcome,
        rule=rule or mutation.rule,
        tests=list(tests),
    )


def _survived_finding(
    function: FunctionShape, mutation: Mutation,
    tests: tuple[str, ...],
) -> Finding:
    subject = (
        f"mutation: {function.path}:{mutation.line} {function.name} "
        f"survives {mutation.operator} ({mutation.mutated_line}); tests run: "
        f"{', '.join(tests)}. Add a test that fails on this change, or fix the "
        "generation rule if the mutant cannot change behaviour."
    )
    measurement = _record(function, mutation, tests, "survived", rule="SURVIVED")
    return Finding(
        subject, 1, function.identity, dict(measurement),
        (Location(function.path, function.start_line, function.end_line),),
        rule=f"{ADAPTER.name}/SURVIVED",
    )


def _no_test_finding(function: FunctionShape, tests: tuple[str, ...] = ()) -> Finding:
    subject = (
        f"mutation: {function.path}:{function.start_line} "
        f"{function.name}: no test names it; tests run: none. Add a test that "
        "names the function or imports its module."
    )
    if tests:
        subject = (
            f"mutation: {function.path}:{function.start_line} {function.name}: no test reaches it; "
            f"tests run: {', '.join(tests)}. Add a test that calls the function."
        )
    measurement = dict(
        rule="NO-TEST", file=function.path, function=function.name,
        line=function.start_line, outcome="not generated", tests=list(tests),
    )
    return Finding(
        subject, 1, function.identity, dict(measurement),
        (Location(function.path, function.start_line, function.end_line),),
        rule=f"{ADAPTER.name}/NO-TEST",
    )


def _over_budget_finding(
    function: FunctionShape, spec: _MutationSpec,
) -> Finding:
    subject = (
        f"mutation: {function.path}:{function.start_line} "
        f"{function.name} over budget (run_seconds {spec.run_seconds:g}); the "
        "check stopped before its mutants finished"
    )
    measurement = dict(
        rule="OVER-BUDGET", file=function.path, function=function.name,
        line=function.start_line, outcome="not finished", tests=[],
    )
    return Finding(
        subject, 1, function.identity, dict(measurement),
        (Location(function.path, function.start_line, function.end_line),),
        rule=f"{ADAPTER.name}/OVER-BUDGET",
    )


def _remaining(start: float, spec: _MutationSpec) -> float:
    return spec.run_seconds - (time.monotonic() - start)


def _suppressed_records(
    function: FunctionShape, mutations: list[Mutation],
    tests: tuple[str, ...],
) -> list[_MutationRecord]:
    return [
        _record(function, mutation, tests, "not generated")
        for mutation in mutations if mutation.rule is not None
    ]


def _generated_mutations(mutations: list[Mutation]) -> list[Mutation]:
    return [mutation for mutation in mutations if mutation.rule is None]


def _not_run_records(
    function: FunctionShape, mutations: list[Mutation],
    tests: tuple[str, ...],
) -> list[_MutationRecord]:
    return [
        _record(function, mutation, tests, "not run (over budget)")
        for mutation in mutations
    ]


def _apply_edit(copy_root: Path, relative: str, mutation: Mutation, expected: bytes | None) -> None:
    path = copy_root / relative
    source = path.read_bytes()
    if expected is not None and source != expected:
        raise GateError(f"mutation: selected source changed while copying {relative}")
    path.write_bytes(mutation.apply(source))


def _reached(
    function: FunctionShape, probe: Callable[[Path], Mutation], *, session: _MutationSession,
) -> bool | None:
    assert session.suite is not None
    copy_root = _fresh_copy(session.copies.source, session.copies.directory, session.numbers[0])
    session.numbers[0] += 1
    with temporary_directory(prefix="qg-reach-", dir=copy_root) as directory:
        marker = Path(directory) / "reached"
        _apply_edit(copy_root, function.path, probe(marker), session.source)
        remaining = _remaining(session.start, session.spec)
        if remaining <= 0:
            return None
        allowance = min(session.spec.mutant_seconds, remaining)
        result = _run_required(session.suite, copy_root, allowance, session=session)
        if execution_outcome(result.execution).signal:
            raise GateError(
                f"mutation: reference probe for {function.identity} "
                f"terminated by signal {_signal_number(result)}"
            )
        if _remaining(session.start, session.spec) <= 0:
            return None
        return _reach_evidence(function, result, marker)


def _reach_evidence(function: FunctionShape, result: RunResult, marker: Path) -> bool:
    if not execution_outcome(result.execution).completed:
        detail = result.error or result.execution
        raise GateError(f"mutation: could not check test references for {function.identity}: {detail}")
    return marker.is_file()


def _run_mutant(
    function: FunctionShape,
    mutation: Mutation,
    tests: tuple[str, ...],
    *,
    baseline: bool | CohortEvidence = True,
    session: _MutationSession,
) -> tuple[str, bool]:
    spec = session.spec
    start = session.start
    if _remaining(start, spec) <= 0:
        return "not run (over budget)", True
    copy_root = _fresh_copy(session.copies.source, session.copies.directory, session.numbers[0])
    session.numbers[0] += 1
    _apply_edit(copy_root, function.path, mutation, session.source)
    remaining = _remaining(start, spec)
    if remaining <= 0:
        return "not run (over budget)", True
    allowance = min(spec.mutant_seconds, remaining)
    outcome = _mutant_outcome(function, tests, copy_root, baseline=baseline, session=session)
    if _remaining(start, spec) <= 0:
        return "timed out", True
    return outcome, outcome == "timed out" and allowance < spec.mutant_seconds


def _mutant_outcome(
    function: FunctionShape,
    tests: tuple[str, ...],
    copy_root: Path,
    *,
    baseline: bool | CohortEvidence,
    session: _MutationSession,
) -> str:
    if session.suite is not None:
        allowance = min(
            session.spec.mutant_seconds, _remaining(session.start, session.spec),
        )
        if allowance <= 0:
            return "timed out"
        result = _run_required(session.suite, copy_root, allowance, session=session)
        return _required_outcome(
            session.suite, function, result, lambda: _remaining(session.start, session.spec),
        )
    assert session.runner is not None and session.runner.run_cohort is not None
    attempt = _attempt(
        function, tests, copy_root, stage="mutant run", session=session,
    )
    if attempt.seconds <= 0:
        return "timed out"
    return _cohort_outcome(
        function, session.runner.run_cohort(replace(attempt, baseline=baseline)),
    )


@dataclass(frozen=True, kw_only=True)
class _FallbackCohorts:
    baseline: bool | CohortEvidence
    fallback: tuple[str, ...]


@dataclass(frozen=True, kw_only=True)
class _GeneratedMutations:
    mutations: list[Mutation]
    records: list[_MutationRecord]


def _run_with_fallback(
    function: FunctionShape,
    mutation: Mutation,
    tests: tuple[str, ...],
    *,
    session: _MutationSession,
    cohorts: _FallbackCohorts,
) -> tuple[tuple[str, ...], str, bool]:
    fallback = cohorts.fallback
    outcome, over_budget = _run_mutant(
        function,
        mutation,
        tests,
        baseline=cohorts.baseline,
        session=session,
    )
    if over_budget or outcome != "survived" or not fallback:
        return tests, outcome, over_budget
    original = _original_baseline(
        function,
        fallback,
        session.copies,
        session.numbers,
        session=session,
    )
    if not original:
        return tests, outcome, True
    outcome, over_budget = _run_mutant(
        function,
        mutation,
        fallback,
        baseline=original,
        session=session,
    )
    return fallback, outcome, over_budget


@dataclass(frozen=True, kw_only=True)
class _MutantCohorts:
    baseline: bool | CohortEvidence = True
    fallback: tuple[str, ...] = ()


_DEFAULT_MUTANT_COHORTS = _MutantCohorts()


@dataclass(frozen=True, kw_only=True)
class _SelectionCohort:
    tests: tuple[str, ...]
    preferred: tuple[str, ...] = ()
    referenced: bool = False


    @property
    def fallback(self) -> tuple[str, ...]:
        return self.tests if self.preferred else ()


def _run_generated(
    function: FunctionShape,
    tests: tuple[str, ...],
    *,
    session: _MutationSession,
    cohorts: _MutantCohorts = _DEFAULT_MUTANT_COHORTS,
    output: _GeneratedMutations,
) -> tuple[list[_MutationRecord], list[Finding], bool]:
    mutations = output.mutations
    records = output.records
    findings: list[Finding] = []
    for position, mutation in enumerate(mutations):
        if _remaining(session.start, session.spec) <= 0:
            records.extend(
                _not_run_records(function, mutations[position:], tests)
            )
            return records, findings, False
        tested, outcome, over_budget = _run_with_fallback(
            function,
            mutation,
            tests,
            session=session,
            cohorts=_FallbackCohorts(baseline=cohorts.baseline, fallback=cohorts.fallback),
        )
        records.append(_record(function, mutation, tested, outcome))
        if over_budget:
            records.extend(
                _not_run_records(function, mutations[position + 1:], tests)
            )
            return records, findings, False
        if outcome == "survived":
            findings.append(_survived_finding(function, mutation, tested))
    return records, findings, True


def _run_function(
    function: FunctionShape,
    source: bytes,
    *,
    generate: MutantDriver,
    session: _MutationSession,
    cohort: _SelectionCohort,
) -> tuple[list[_MutationRecord], list[Finding], bool]:
    spec = session.spec
    start = session.start
    if _remaining(start, spec) <= 0:
        return [], [], False
    batch = generate(function, source, spec.function_mutants)
    mutations = batch.changes
    initial = cohort.preferred or cohort.tests
    records = _suppressed_records(function, mutations, initial)
    generated = _generated_mutations(mutations)
    if _remaining(start, spec) <= 0:
        return records + _not_run_records(function, generated, initial), [], False
    return _test_generated(
        function, batch.reach, session=session, cohort=cohort,
        output=_GeneratedMutations(mutations=generated, records=records),
    )


def _test_generated(
    function: FunctionShape,
    probe: Callable[[Path], Mutation] | None,
    *,
    session: _MutationSession,
    cohort: _SelectionCohort,
    output: _GeneratedMutations,
) -> tuple[list[_MutationRecord], list[Finding], bool]:
    initial = cohort.preferred or cohort.tests
    baseline = _original_baseline(
        function,
        initial,
        session.copies,
        session.numbers,
        session=session,
    )
    if not baseline:
        return output.records + _not_run_records(function, output.mutations, initial), [], False
    reached = _reference_reached(function, probe, session=session, cohort=cohort)
    if reached is None:
        return output.records + _not_run_records(function, output.mutations, initial), [], False
    if not reached:
        return output.records, [_no_test_finding(function, initial)], True
    return _run_generated(
        function,
        initial,
        session=session,
        cohorts=_MutantCohorts(baseline=baseline, fallback=cohort.fallback),
        output=output,
    )


def _reference_reached(
    function: FunctionShape, probe: Callable[[Path], Mutation] | None, *,
    session: _MutationSession, cohort: _SelectionCohort,
) -> bool | None:
    if probe is None or cohort.referenced:
        return True
    return _reached(function, probe, session=session)


def _source_for(
    root: Path, relative: str, sources: dict[str, bytes], *, snapshot: Path,
) -> bytes:
    source = sources.get(relative)
    if source is None:
        if snapshot != root and (snapshot / relative).read_bytes() != (root / relative).read_bytes():
            raise GateError(f"mutation: measured source changed while copying {relative}")
        source = (snapshot / relative).read_bytes()
        sources[relative] = source
    return source


def _unfinished_after_cleanup(
    functions: list[FunctionShape],
    unfinished: list[FunctionShape],
    start: float, spec: _MutationSpec,
) -> list[FunctionShape]:
    """The unfinished functions, adding the last when the final cleanup overran."""
    if unfinished:
        return unfinished
    if not functions:
        return unfinished
    if _remaining(start, spec) > 0:
        return unfinished
    return [*unfinished, functions[-1]]


def _measure(
    context: AdapterContext,
    spec: _MutationSpec,
    start: float,
    *,
    selection: _MutationInputs,
) -> tuple[list[_MutationRecord], list[Finding], list[FunctionShape]]:
    tools_dir = tool_cache_dir().resolve()
    with temporary_directory(prefix="qg-mutation-") as temporary:
        copies = _measurement_copies(
            context.root,
            Path(temporary),
            spec,
            start,
            selection=_MutationSelection(
                tests=selection.tests, selected=selection.selected,
                freeze=_freeze(selection),
            ),
        )
        records, findings, unfinished = _measure_functions(
            selection, session=_MutationSession(
                spec=spec, start=start, root=context.root, copies=copies, numbers=[0], tools_dir=tools_dir,
            ),
        )
    return records, findings, _unfinished_after_cleanup(selection.functions, unfinished, start, spec)


def _freeze(selection: _MutationInputs) -> bool:
    if selection.suites:
        return True
    return any(
        runner.freeze is not None and runner.freeze(selection.mode)
        for runner in selection.runners.values()
    )


def _measure_functions(
    selection: _MutationInputs, *, session: _MutationSession,
) -> tuple[list[_MutationRecord], list[Finding], list[FunctionShape]]:
    records: list[_MutationRecord] = []
    findings: list[Finding] = []
    sources: dict[str, bytes] = {}
    for index, function in enumerate(selection.functions):
        if _remaining(session.start, session.spec) <= 0:
            return records, findings, selection.functions[index:]
        related, survived, finished = _measure_one(function, selection, sources, session=session)
        records.extend(related)
        findings.extend(survived)
        if not finished:
            return records, findings, selection.functions[index:]
    return records, findings, []


def _measure_one(
    function: FunctionShape,
    selection: _MutationInputs,
    sources: dict[str, bytes],
    *,
    session: _MutationSession,
) -> tuple[list[_MutationRecord], list[Finding], bool]:
    function_tests = selection.tests[function.identity]
    if not function_tests:
        return [], [_no_test_finding(function)], True
    source = _source_for(session.root, function.path, sources, snapshot=session.copies.source)
    if selection.selected.get(function.path, source) != source:
        raise GateError(f"mutation: selected source changed: {function.path}")
    language = selection.languages[function.path]
    return _run_function(
        function,
        source,
        generate=selection.drivers[function.path],
        session=replace(
            session, source=source,
            suite=selection.suites.get(language),
            runner=selection.runners.get(language),
        ),
        cohort=_SelectionCohort(
            tests=function_tests, preferred=selection.preferred.get(function.identity, ()),
            referenced=function.identity in selection.referenced,
        ),
    )


def _mutation_result(
    context: AdapterContext,
    check: CheckDef,
    start: float,
    *,
    measurement: _MutationSummary,
) -> CheckResult:
    ratchet, failure = evaluate_ratchet(measurement.findings, check, context.prefix)
    if ratchet is None:
        assert failure is not None
        result = ratchet_result(check, start, failure, evidence=RatchetEvidence(reason=failure))
    else:
        if ratchet.satisfied:
            print(
                f"{context.prefix}: {len(measurement.functions)} functions measured, "
                f"{len(measurement.records)} mutants",
                flush=True,
            )
        result = ratchet_result(
            check,
            start,
            ratchet.outcome,
            evidence=RatchetEvidence(ratchet=ratchet, measurement=measurement_payload({
                "functions": len(measurement.functions),
                "mutants": measurement.records,
                "test_files": measurement.test_files,
                "base": measurement.base.measurement(),
            })),
        )
    spec = check.spec
    assert isinstance(spec, _MutationSpec)
    result.budget_seconds = spec.run_seconds
    return result


def _validate_mode(
    context: AdapterContext, spec: _MutationSpec, required: tuple[CheckDef, ...],
    *, drivers: Mapping[str, Language],
) -> None:
    modes = mutation_modes(drivers)
    if required or (not modes and not spec.test_runner):
        return
    if (reason := _runner_refusal(spec.test_runner, modes)) is not None:
        raise GateError(f"check {context.check.id}: {reason}")


@dataclass(frozen=True, kw_only=True)
class _SuiteDrivers:
    suites: dict[str, MutationSuite]
    runners: Mapping[str, MutationRunner]


def _suite_for_language(
    context: AdapterContext, language: str, required: tuple[CheckDef, ...],
    drivers: _SuiteDrivers,
) -> MutationSuite | None:
    runner = drivers.runners.get(language, MutationRunner())
    suite = None
    if required:
        build = runner.required_suite
        suite = build(context, required[0]) if build is not None else None
    elif runner.run_cohort is not None:
        return None
    if suite is not None:
        return suite
    if runner.required_message:
        raise GateError(f"check {context.check.id}: {runner.required_message}")
    raise MeasurementUnavailableError(f"{language}: no supported test runner for mutation")


def _discovery_runners(drivers: _SuiteDrivers) -> dict[str, MutationRunner]:
    """List the language runners that discover cohorts for languages without a suite."""
    return {
        language: runner
        for language, runner in drivers.runners.items()
        if language not in drivers.suites
        and runner.test_files is not None
        and runner.cohorts is not None
    }


def _language_functions(
    changed: _ChangedFunctions, language: str,
) -> list[FunctionShape]:
    return [
        function for function in changed.functions
        if changed.languages[function.path] == language
    ]


def _discovery_cohorts(
    context: AdapterContext, spec: _MutationSpec, changed: _ChangedFunctions,
    drivers: _SuiteDrivers, selected: _SelectedSources,
) -> tuple[dict[str, tuple[str, ...]], dict[str, tuple[str, ...]], list[str]]:
    tests: dict[str, tuple[str, ...]] = {}
    preferred: dict[str, tuple[str, ...]] = {}
    test_files: list[str] = []
    for language, runner in _discovery_runners(drivers).items():
        functions = _language_functions(changed, language)
        if not functions:
            continue
        if spec.test_runner not in runner.modes:
            raise MeasurementUnavailableError(
                f"{language}: test_runner {spec.test_runner!r} has no mutation discovery capability "
                f"(expected one of {', '.join(runner.modes)})"
            )
        assert runner.test_files is not None and runner.cohorts is not None
        files = runner.test_files(context, spec.test_runner)
        found, ranked = runner.cohorts(context, functions, files, spec.test_runner, selected.read)
        tests.update(found)
        preferred.update(ranked)
        test_files.extend(files)
    return tests, preferred, test_files


def _fill_suites(
    context: AdapterContext, required: tuple[CheckDef, ...], changed: _ChangedFunctions,
    drivers: _SuiteDrivers,
) -> None:
    """Select the required suite for every changed language that declares one."""
    for language in dict.fromkeys(changed.languages[function.path] for function in changed.functions):
        suite = _suite_for_language(context, language, required, drivers)
        if suite is not None:
            drivers.suites[language] = suite


def _required_suite_tests(
    changed: _ChangedFunctions, suites: Mapping[str, MutationSuite],
    tests: dict[str, tuple[str, ...]],
) -> None:
    """Assign each changed function's cohort to its language's required suite files."""
    for function in changed.functions:
        language = changed.languages[function.path]
        if language in suites:
            tests[function.identity] = suites[language].files


def _select_mutations(
    context: AdapterContext, spec: _MutationSpec, base: DiffBase, *, drivers: Mapping[str, Language],
) -> tuple[_MutationInputs, list[str]]:
    mark_step("mutation selection")
    required = _required_checks(context)
    _validate_mode(context, spec, required, drivers=drivers)
    selected = _SelectedSources()
    changed = _changed_functions(context, spec, base, drivers=drivers, selected=selected)
    runners = {
        name: record.mutation_runner
        for name, record in drivers.items()
        if record.mutation_runner is not None
    }
    suites: dict[str, MutationSuite] = {}
    suite_drivers = _SuiteDrivers(suites=suites, runners=runners)
    _fill_suites(context, required, changed, suite_drivers)
    tests, preferred, test_files = _discovery_cohorts(
        context, spec, changed, suite_drivers, selected,
    )
    _required_suite_tests(changed, suites, tests)
    inputs = _MutationInputs(
        functions=changed.functions, tests=tests, preferred=preferred, selected=selected.contents,
        drivers=changed.drivers, suites=suites, runners=runners,
        languages=changed.languages, mode=spec.test_runner,
        referenced=frozenset(changed.referenced),
    )
    suite_files = [name for suite in suites.values() for name in suite.files]
    return inputs, sorted(set(test_files).union(suite_files))


def _run_mutation(context: AdapterContext) -> CheckResult:
    """Generate mutants for changed functions and measure whether matching tests kill them."""
    check = context.check
    original_spec = check.spec
    assert isinstance(original_spec, _MutationSpec)
    start = time.monotonic()
    try:
        base = diff_base(
            context.root, original_spec.base, resolved=context.base_override
        )
        selection, test_files = _select_mutations(
            context, original_spec, base, drivers=language_records(context.language_drivers),
        )
        mark_step("mutation execution")
        spec = replace(original_spec, import_roots=context.config.python_import_roots)
        records, findings, unfinished = _measure(context, spec, start, selection=selection)
        findings.extend(
            _over_budget_finding(function, original_spec)
            for function in unfinished
        )
    except MeasurementUnavailableError as error:
        result = not_measured(check, start, context.prefix, str(error))
        result.budget_seconds = original_spec.run_seconds
        return result
    except (GateError, OSError, ValueError, SyntaxError) as error:
        result = configuration_error(check, start, context.prefix, error)
        result.budget_seconds = original_spec.run_seconds
        return result
    mark_step("mutation rules")
    return _mutation_result(
        context,
        check,
        start,
        measurement=_MutationSummary(
            functions=selection.functions,
            records=records,
            test_files=test_files,
            base=base,
            findings=findings,
        ),
    )


def _mutation_budget(spec: policy.AdapterSpec) -> int:
    assert isinstance(spec, _MutationSpec)
    return _budget(spec)


ADAPTER = AdapterDescriptor(
    "mutation",
    ("scope", "base", "mutant_seconds", "function_mutants", "run_seconds", "test_runner", "requires"),
    _parse_spec,
    _run_mutation,
    location_coverage="complete",
    budget=_mutation_budget,
    requires_tests=True,
    explicit_suite_only=True,
    runs_suite=True,
    judges_tests=False,
    judges_non_code=False,
    measures="tree",
    profile_rule=ProfileRule(0, "mutants", required=False),
    layer=policy.DETAIL_LAYER,
    guidance=AdapterGuidance(
        principle="A behavioral test should detect a meaningful change to the behavior it claims to protect.",
        fixes=(
            "Delete redundant behavior that the surviving mutation shows has no consumer.",
            "Add the smallest input and assertion that distinguishes the original behavior from the "
            "mutation.",
            "Check the observable result, including boundaries and failure paths.",
        ),
        refused=(
            "Asserting implementation spellings or reproducing the mutated expression in the test.",
            "Treating a runner failure or timeout as evidence that the test caught a mutation.",
        ),
    ),
    rules=(
        CatalogRule('SURVIVED', ('python', 'lisp', 'bash')), CatalogRule('NO-TEST', ('python', 'lisp', 'bash')), CatalogRule('OVER-BUDGET', ('python', 'lisp', 'bash')),
    ),
)


def bind(registry: LanguageRegistry) -> AdapterDescriptor:
    """Bind policy parsing to the discovery modes declared by the supplied runners."""
    modes = mutation_modes(language_records(registry))
    return replace(ADAPTER, parse=partial(_parse_spec, modes=modes))
