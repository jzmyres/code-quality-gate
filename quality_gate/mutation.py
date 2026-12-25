"""Judge production functions with mutation tests on demand."""
from __future__ import annotations

import hashlib
import json
import math
import os
import shutil
import sys
import time
from collections import Counter
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from functools import partial
from pathlib import Path
from typing import ClassVar, Literal, Protocol, runtime_checkable

from .adapter_core import AdapterContext, LanguageRegistry, language_measurement
from .files import (
    Inventory,
    InventoryClasses,
    MeasurementUnavailableError,
    Repository,
    SourceLanguage,
)
from .json_input import JsonObject, JsonValue, array, array_of, field as json_field, load_json, mapping
from .languages import (
    CohortResult,
    FileIndex,
    FunctionShape,
    Language,
    Languages,
    MutantDriver,
    Mutation,
    MutationAttempt,
    MutationRunner,
    MutationSuite,
    ShapeDriver,
    ShapeSources,
)
from .policy import CheckDef, Config, GateError, UsageError
from .runner import (
    ExecutionOutcome,
    RunLimits,
    RunResult,
    Scratch,
    Workers,
    bind_environment,
    copy_environment,
    run,
)
from .tools import tool_cache_dir

DEFAULT_SECONDS = 600.0
DEFAULT_FUNCTION_MUTANTS = 20
MUTANT_TIME_FACTOR = 4.0
MINIMUM_MUTANT_SECONDS = 1.0
KILLED = "killed"
SURVIVED = "survived"
UNTESTED = "untested"
NOT_REACHED = "not reached"
_OUTCOMES = (KILLED, SURVIVED, UNTESTED, NOT_REACHED)


@runtime_checkable
class _SuiteRun(Protocol):
    @property
    def run(self) -> tuple[str, ...]: ...


@dataclass(frozen=True, kw_only=True)
class _Record:
    subject: str
    file: str
    function: str
    line: int
    operator: str
    mutated: str
    outcome: str
    tests: tuple[str, ...]


@dataclass(frozen=True, kw_only=True)
class _Job:
    number: int
    function: FunctionShape
    mutation: Mutation
    tests: tuple[str, ...]
    baseline: CohortResult | None
    seconds: float


@dataclass(frozen=True, kw_only=True)
class _JobResult:
    outcome: str
    tests: tuple[str, ...]
    error: str | None
    leftovers: tuple[Scratch.RunLeftover, ...] = ()


@dataclass(frozen=True, kw_only=True)
class _Baseline:
    seconds: float
    cohort: CohortResult | None


@dataclass(frozen=True, kw_only=True)
class _Harness:
    kind: Literal["discovery", "suite"]
    mode: str
    runner: MutationRunner
    suite: MutationSuite | None
    context: AdapterContext


@dataclass(frozen=True, kw_only=True)
class _Inputs:
    functions: tuple[FunctionShape, ...]
    languages: dict[str, str]
    harnesses: dict[str, _Harness]
    tests: dict[str, tuple[str, ...]]
    preferred: dict[str, tuple[str, ...]]
    sources: dict[str, bytes]
    drivers: dict[str, MutantDriver]
    files: list[str]
    classes: InventoryClasses


@dataclass(frozen=True, kw_only=True)
class _FunctionResult:
    records: list[_Record]
    done: bool
    cutoff: bool = False
    error: str | None = None


@dataclass(frozen=True, kw_only=True)
class _MutationResult:
    revision: str
    elapsed_seconds: float
    records: tuple[_Record, ...]
    errors: tuple[str, ...]


@dataclass
class _CachedFunction:
    complete: bool = False
    records: list[_Record] = field(default_factory=list)
    outcomes: dict[str, _Record] = field(default_factory=dict)


@dataclass(frozen=True, kw_only=True)
class MutationOptions:
    """Select the mutation command's time limit, paths and output format."""

    DEFAULT_SECONDS: ClassVar[float] = DEFAULT_SECONDS

    seconds: float
    paths: Sequence[str]
    json_output: bool

    def execute(self, root: Path, config: Config, drivers: LanguageRegistry) -> int:
        """Run the mutation command and return its process status."""
        if not math.isfinite(self.seconds) or self.seconds <= 0:
            raise UsageError(
                "mutate: --budget-seconds: expected a positive finite number, "
                f"got {self.seconds!r}"
            )
        started = time.monotonic()
        with Scratch.directory(prefix="qg-mutate-") as temporary:
            result = _execute(root, config, drivers, Path(temporary), self)
        result = replace(result, elapsed_seconds=time.monotonic() - started)
        _publish(result, json_output=self.json_output)
        if result.errors:
            return 2
        return int(any(record.outcome != KILLED for record in result.records))


@dataclass(frozen=True, kw_only=True)
class _PlanState:
    root: Path
    config: Config
    drivers: LanguageRegistry
    work: Path
    files: list[str]
    classes: InventoryClasses


@dataclass(frozen=True, kw_only=True)
class _Attempt:
    function: FunctionShape
    tests: tuple[str, ...]
    stage: str
    copy_root: Path
    harness: _Harness
    session: _Session
    seconds: float
    baseline: CohortResult | None = None


@dataclass(frozen=True, kw_only=True)
class _PendingRun:
    function: FunctionShape
    pending: list[tuple[str, Mutation]]
    cached: _CachedFunction
    harness: _Harness
    session: _Session
    baseline: _Baseline
    preferred: tuple[str, ...]
    tests: tuple[str, ...]
    store: _Store


@dataclass(frozen=True, kw_only=True)
class _FunctionWork:
    function: FunctionShape
    inputs: _Inputs
    harness: _Harness
    tests: tuple[str, ...]
    preferred: tuple[str, ...]
    cached: _CachedFunction
    session: _Session
    store: _Store
    baseline: _Baseline | None = None


@dataclass(frozen=True, kw_only=True)
class _PendingOutcome:
    outcomes: dict[str, _Record]
    complete: bool
    cutoff: bool
    failure: str | None


@dataclass(frozen=True, kw_only=True)
class _PendingParts:
    entries: list[tuple[str, Mutation]]
    pending: _PendingRun | None
    cached_records: list[_Record]


@dataclass
class _PendingState:
    run: _PendingRun
    fallback: tuple[str, ...]
    initial: tuple[str, ...]
    pending_map: dict[str, Mutation]
    scheduled: list[str] = field(default_factory=list)
    delivered: int = 0
    aborted: list[bool] = field(default_factory=lambda: [False])
    outcomes: dict[str, _Record] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)


@dataclass
class _Session:
    root: Path
    snapshot: Path
    work: Path
    config: Config
    start: float
    seconds: float
    number: int = 0
    leftovers: list[Scratch.RunLeftover] = field(default_factory=list)
    baselines: dict[tuple[str, str, tuple[str, ...]], _Baseline | None] = field(default_factory=dict)
    tools_dir: Path = field(init=False)

    def __post_init__(self) -> None:
        self.tools_dir = tool_cache_dir().resolve()

    def allocate(self) -> int:
        number = self.number
        self.number += 1
        return number

    def remaining(self) -> float:
        return max(0.0, self.seconds - (time.monotonic() - self.start))


class _Store:
    def __init__(self, path: Path, revision: str, digest: str) -> None:
        self.path = path
        self.revision = revision
        self.digest = digest
        self.functions: dict[str, _CachedFunction] = {}

    def function(self, identity: str) -> _CachedFunction:
        if identity not in self.functions:
            self.functions[identity] = _CachedFunction()
        return self.functions[identity]

    def load(self) -> None:
        if not self.path.is_file():
            return
        try:
            document = mapping(load_json(self.path.read_text(encoding="utf-8")), "mutation cache")
            revision = json_field(document.get("revision"), str, "mutation cache revision")
            digest = json_field(document.get("digest"), str, "mutation cache digest")
            rows = mapping(document.get("functions"), "mutation cache functions")
        except (OSError, ValueError) as error:
            raise GateError(f"mutate: cached result {self.path}: {error}") from error
        if (revision, digest) != (self.revision, self.digest):
            raise GateError(
                f"mutate: cached result {self.path}: expected revision {self.revision} and "
                f"digest {self.digest}, got {revision} and {digest}"
            )
        for identity, raw in rows.items():
            self.functions[identity] = _read_cached(raw, identity)

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        document = {
            "revision": self.revision,
            "digest": self.digest,
            "functions": {
                identity: {
                    "complete": entry.complete,
                    "records": [_record_document(item) for item in entry.records],
                    "outcomes": {
                        key: _record_document(item) for key, item in entry.outcomes.items()
                    },
                }
                for identity, entry in self.functions.items()
            },
        }
        staged = self.path.with_name(f"{self.path.name}.tmp")
        staged.write_text(json.dumps(document, allow_nan=False), encoding="utf-8")
        os.replace(staged, self.path)


def _record_document(record: _Record) -> JsonObject:
    return {
        "subject": record.subject,
        "file": record.file,
        "function": record.function,
        "line": record.line,
        "operator": record.operator,
        "mutated": record.mutated,
        "outcome": record.outcome,
        "tests": list(record.tests),
    }


def _read_record(value: JsonValue, label: str) -> _Record:
    row = mapping(value, label)
    return _Record(
        subject=json_field(row.get("subject"), str, f"{label} subject"),
        file=json_field(row.get("file"), str, f"{label} file"),
        function=json_field(row.get("function"), str, f"{label} function"),
        line=json_field(row.get("line"), int, f"{label} line"),
        operator=json_field(row.get("operator"), str, f"{label} operator"),
        mutated=json_field(row.get("mutated"), str, f"{label} mutated"),
        outcome=json_field(row.get("outcome"), str, f"{label} outcome"),
        tests=tuple(array_of(row.get("tests"), str, f"{label} tests")),
    )


def _read_cached[Value](value: Value, identity: str) -> _CachedFunction:
    row = mapping(value, f"mutation cache function {identity}")
    label = f"mutation cache function {identity}"
    return _CachedFunction(
        complete=json_field(row.get("complete"), bool, f"{label} complete"),
        records=[
            _read_record(item, f"{label} record")
            for item in array(row.get("records"), f"{label} records")
        ],
        outcomes={
            key: _read_record(item, f"{label} outcome {key}")
            for key, item in mapping(row.get("outcomes"), f"{label} outcomes").items()
        },
    )


def _record(
    function: FunctionShape, mutation: Mutation, tests: tuple[str, ...], outcome: str,
) -> _Record:
    return _Record(
        subject=function.identity,
        file=function.path,
        function=function.name,
        line=mutation.line,
        operator=mutation.operator,
        mutated=mutation.mutated_line,
        outcome=outcome,
        tests=tests,
    )


def _function_record(function: FunctionShape, outcome: str) -> _Record:
    return _Record(
        subject=function.identity,
        file=function.path,
        function=function.name,
        line=function.start_line,
        operator="",
        mutated="",
        outcome=outcome,
        tests=(),
    )


def _mutant_limit(baseline_seconds: float) -> float:
    return max(MINIMUM_MUTANT_SECONDS, baseline_seconds * MUTANT_TIME_FACTOR)


def _copy_tree(source: Path, destination: Path) -> Path:
    shutil.copytree(
        source, destination,
        ignore=shutil.ignore_patterns(
            ".git", "__pycache__", "*.pyc", ".ruff_cache", ".pytest_cache", ".qg-mutate",
        ),
    )
    return destination


def _remove_tree(path: Path) -> None:
    if not os.path.lexists(path):
        return
    Scratch.make_writable(path)
    shutil.rmtree(path)


def _fresh_copy(session: _Session, number: int) -> Path:
    return _copy_tree(session.snapshot, session.work / f"copy-{number:04d}")


def _apply_edit(copy_root: Path, relative: str, mutation: Mutation, expected: bytes) -> None:
    path = copy_root / relative
    source = path.read_bytes()
    if source != expected:
        raise GateError(f"mutate: selected source changed while copying {relative}")
    path.write_bytes(mutation.apply(source))


def _read_source(root: Path, relative: str) -> str:
    return Repository(root).read_text(relative).replace("\r\n", "\n").replace("\r", "\n")


def _select_paths(
    root: Path, production: list[str], requested: Sequence[str],
) -> list[str]:
    if not requested:
        return production
    selected: set[str] = set()
    for raw in requested:
        relative = _relative_path(root, raw)
        matches = _matching_paths(production, relative)
        if not matches and not (root / relative).exists():
            raise UsageError(
                f"mutate: {raw!r}: expected an existing path in the repository, got missing"
            )
        selected.update(matches)
    return sorted(selected)


def _matching_paths(production: list[str], relative: str) -> list[str]:
    suffix = f"{relative.rstrip('/')}/"
    return [
        path for path in production
        if relative == "." or path == relative or path.startswith(suffix)
    ]


def _relative_path(root: Path, raw: str) -> str:
    candidate = Path(raw)
    if candidate.is_absolute():
        try:
            candidate = candidate.resolve().relative_to(root.resolve())
        except ValueError as error:
            raise UsageError(
                f"mutate: {raw!r}: expected a path inside {root}, got outside"
            ) from error
    normalized = Path(os.path.normpath(candidate.as_posix()))
    if normalized.is_absolute() or ".." in normalized.parts:
        raise UsageError(
            f"mutate: {raw!r}: expected a repository-relative path, got escaping path"
        )
    return normalized.as_posix().removeprefix("./")


def _context(state: _PlanState, check: CheckDef) -> AdapterContext:
    return AdapterContext(
        state.root, state.config, check, state.files, state.classes, "mutate", {}, state.work,
        inventory_files=state.files, language_drivers=state.drivers,
    )


def _tests_checks(config: Config) -> list[CheckDef]:
    return [check for check in config.checks.values() if check.adapter == "tests"]


def _python_mode(checks: list[CheckDef]) -> str:
    for check in checks:
        spec = check.spec
        words: tuple[str, ...] = tuple(spec.run) if isinstance(spec, _SuiteRun) else ()
        if any("pytest" in word for word in words):
            return "pytest"
    return "unittest"


def _suite_check(language: str, checks: list[CheckDef]) -> CheckDef | None:
    preferences = (
        (SourceLanguage.PYTHON, SourceLanguage.LISP)
        if language == SourceLanguage.BASH else (language,)
    )
    for preferred in preferences:
        for check in checks:
            if check.suite_language == preferred:
                return check
    return None


def _mutation_runner(record: Language | None) -> MutationRunner | None:
    if record is None:
        return None
    return record.mutation_runner


def _discovery_harness(
    state: _PlanState, runner: MutationRunner | None, checks: list[CheckDef], fallback: CheckDef,
) -> _Harness | None:
    if runner is None:
        return None
    matching = [check for check in checks if check.suite_language == SourceLanguage.PYTHON]
    check = matching[0] if matching else fallback
    return _Harness(
        kind="discovery", mode=_python_mode(matching), runner=runner, suite=None,
        context=_context(state, check),
    )


def _suite_harness(
    state: _PlanState, runner: MutationRunner | None, check: CheckDef | None,
) -> _Harness | None:
    if runner is None or check is None:
        return None
    builder = runner.required_suite
    if builder is None:
        return None
    context = _context(state, check)
    suite = builder(context, check)
    if suite is None:
        return None
    return _Harness(kind="suite", mode="", runner=runner, suite=suite, context=context)


def _harness_contexts(
    state: _PlanState, checks: list[CheckDef],
) -> dict[str, _Harness]:
    fallback = checks[0] if checks else CheckDef(
        id="mutate", adapter="tests", metric_version="test-count/1",
        evidence=("tests",), spec=None, threshold=None,
    )
    records = Languages(state.drivers)
    candidates = (
        (
            SourceLanguage.PYTHON,
            _discovery_harness(
                state, _mutation_runner(records.get(SourceLanguage.PYTHON)), checks, fallback,
            ),
        ),
        (
            SourceLanguage.BASH,
            _suite_harness(
                state, _mutation_runner(records.get(SourceLanguage.BASH)),
                _suite_check(SourceLanguage.BASH, checks),
            ),
        ),
        (
            SourceLanguage.LISP,
            _suite_harness(
                state, _mutation_runner(records.get(SourceLanguage.LISP)),
                _suite_check(SourceLanguage.LISP, checks),
            ),
        ),
    )
    return {
        language: harness for language, harness in candidates if harness is not None
    }


def _shape_record(drivers: LanguageRegistry, language: str) -> Language:
    record = Languages(drivers).get(language)
    if record is None:
        raise MeasurementUnavailableError(f"mutate: {language}: language is not registered")
    if record.shape_facts is None or record.mutants is None:
        raise MeasurementUnavailableError(
            f"mutate: {language}: mutants or shape facts not measured"
        )
    return record


def _language_tests(
    files: list[str], classes: InventoryClasses, language: str,
) -> list[str]:
    return sorted(
        path for path in files
        if InventoryClasses.is_test(classes.get(path))
        and classes.languages.get(path) == language
    )


def _index_functions(
    indexes: Mapping[str, FileIndex[FunctionShape]], paths: list[str],
) -> list[FunctionShape]:
    found: list[FunctionShape] = []
    for path in paths:
        index = indexes.get(path)
        if index is None:
            raise GateError(f"mutate: {path}: shape reader returned no index")
        if not index.is_test:
            found.extend(index.functions)
    return found


def _shape_language(
    state: _PlanState, language: str, languages: Mapping[str, str],
    selected: list[str], sources: dict[str, bytes],
) -> list[FunctionShape]:
    record = _shape_record(state.drivers, language)
    language_paths = [path for path in selected if languages[path] == language]
    test_paths = _language_tests(state.files, state.classes, language)
    contents: dict[str, bytes] = {}
    for path in sorted(set(language_paths).union(test_paths)):
        content = Repository(state.root).read(path)
        if content is None:
            raise GateError(f"mutate: cannot read {path}: expected a regular file")
        sources[path] = content
        contents[path] = content
    assert record.shape_facts is not None
    shape: ShapeDriver = record.shape_facts
    indexes = shape(ShapeSources(
        state.root, contents, suites=frozenset(test_paths),
        python_import_roots=state.config.python_import_roots,
    ))
    return _index_functions(indexes, language_paths)


def _shape_functions(
    state: _PlanState, selected: list[str], sources: dict[str, bytes],
) -> tuple[list[FunctionShape], dict[str, str]]:
    languages: dict[str, str] = {}
    for path in selected:
        language = state.classes.languages.get(path)
        if language is not None:
            languages[path] = language
    found: list[FunctionShape] = []
    for language in sorted(set(languages.values())):
        found.extend(_shape_language(state, language, languages, selected, sources))
    found.sort(key=lambda function: (function.path, function.start_line))
    return found, languages


def _production_paths(files: list[str], classes: InventoryClasses) -> list[str]:
    return sorted(
        path for path in files
        if path in classes.code_paths
        and not InventoryClasses.is_test(classes.get(path))
        and classes.languages.get(path) is not None
    )


def _validate_discovery(language: str, harness: _Harness) -> None:
    runner = harness.runner
    capabilities = (runner.test_files, runner.cohorts, runner.run_cohort)
    for capability in capabilities:
        if capability is None:
            raise MeasurementUnavailableError(
                f"mutate: {language}: no test discovery for mutation"
            )
    if harness.mode not in runner.modes:
        raise MeasurementUnavailableError(
            f"mutate: {language}: test runner {harness.mode!r} is not one of "
            f"{', '.join(runner.modes)}"
        )


def _validate_languages(
    languages: Mapping[str, str], harnesses: Mapping[str, _Harness],
) -> None:
    for language in sorted(set(languages.values())):
        harness = harnesses.get(language)
        if harness is None:
            raise MeasurementUnavailableError(
                f"mutate: {language}: no supported test runner for mutation"
            )
        if harness.kind == "discovery":
            _validate_discovery(language, harness)


def _language_cohort(
    language_functions: list[FunctionShape], harness: _Harness,
) -> tuple[dict[str, tuple[str, ...]], dict[str, tuple[str, ...]]]:
    if harness.kind == "suite":
        assert harness.suite is not None
        return dict.fromkeys(
            (function.identity for function in language_functions), harness.suite.files,
        ), {}
    assert harness.runner.test_files is not None
    assert harness.runner.cohorts is not None
    test_files = harness.runner.test_files(harness.context, harness.mode)
    return harness.runner.cohorts(
        harness.context, language_functions, test_files, harness.mode, _read_source,
    )


def _language_cohorts(
    functions: list[FunctionShape], languages: Mapping[str, str],
    harnesses: Mapping[str, _Harness],
) -> tuple[dict[str, tuple[str, ...]], dict[str, tuple[str, ...]]]:
    tests: dict[str, tuple[str, ...]] = {}
    preferred: dict[str, tuple[str, ...]] = {}
    for language in sorted(harnesses):
        language_functions = [
            function for function in functions if languages[function.path] == language
        ]
        found, ranked = _language_cohort(language_functions, harnesses[language])
        tests.update(found)
        preferred.update(ranked)
    for function in functions:
        tests.setdefault(function.identity, ())
        preferred.setdefault(function.identity, ())
    return tests, preferred


def _plan(
    root: Path, config: Config, drivers: LanguageRegistry, work: Path,
    requested: Sequence[str],
) -> tuple[str, _Inputs]:
    revision_result = Repository(root).run(["rev-parse", "HEAD"], "mutation revision")
    revision = revision_result.stdout_text.strip()
    if not revision:
        raise GateError("mutate: expected a commit at HEAD, got none")
    files, classes, violations = Inventory(root, config).classify()
    if violations:
        raise GateError("mutate: inventory: " + "; ".join(str(row) for row in violations))
    production = _production_paths(files, classes)
    selected = _select_paths(root, production, requested)
    state = _PlanState(
        root=root, config=config, drivers=drivers, work=work, files=files, classes=classes,
    )
    sources: dict[str, bytes] = {}
    functions, languages = _shape_functions(state, selected, sources)
    harnesses = _harness_contexts(state, _tests_checks(config))
    _validate_languages(languages, harnesses)
    tests, preferred = _language_cohorts(functions, languages, harnesses)
    mutant_drivers: dict[str, MutantDriver] = {
        language: language_measurement(drivers, "mutants", language)
        for language in sorted(set(languages.values()))
    }
    return revision, _Inputs(
        functions=tuple(functions), languages=languages, harnesses=harnesses, tests=tests,
        preferred=preferred, sources=sources, drivers=mutant_drivers, files=files, classes=classes,
    )


def _run_suite(
    session: _Session, suite: MutationSuite, copy_root: Path, allowance: float, label: str,
) -> tuple[RunResult, tuple[Scratch.RunLeftover, ...]]:
    environment = copy_environment(session.root, copy_root)
    with Scratch.suite_environment(environment) as child_environment:
        result = run(
            bind_environment(suite.command, child_environment), cwd=copy_root, env=child_environment,
            limits=RunLimits(budget_seconds=max(0.0, allowance)),
        )
        leftovers = result.leftovers(child_environment, f"{label} ({copy_root.name})")
    return result, leftovers


def _suite_reason(suite: MutationSuite, result: RunResult, remaining: float) -> str | None:
    if suite.failure_exit is not None and result.returncode not in (0, suite.failure_exit):
        return (
            f"exit status {result.returncode} disagrees with expected "
            f"0 or {suite.failure_exit}"
        )
    if suite.verify is not None:
        return suite.verify(result, remaining)
    return None


def _signal_number(result: RunResult) -> int | str:
    if result.returncode is not None and result.returncode < 0:
        return -result.returncode
    return result.execution


def _detail(result: RunResult) -> str:
    text = (
        result.stderr_text.strip() or result.stdout_text.strip() or result.error
    )
    if text:
        return text[-2000:]
    return f"exit status {result.returncode}"


def _budget_cut(result: RunResult) -> bool:
    return ExecutionOutcome.from_execution(result.execution).budget


def _stage_failure(function: FunctionShape, stage: str, result: RunResult) -> str | None:
    execution = ExecutionOutcome.from_execution(result.execution)
    if execution.signal:
        return (
            f"mutate: {stage} for {function.identity} terminated by signal "
            f"{_signal_number(result)}"
        )
    if not execution.completed:
        detail = result.error or result.execution
        return f"mutate: {stage} for {function.identity} failed: {detail}"
    return None


def _not_passed(function: FunctionShape, detail: str) -> str:
    return (
        f"mutate: baseline tests for {function.identity} "
        f"did not pass unchanged: {detail}"
    )


def _cohort_detail(result: CohortResult, fallback: str) -> str:
    return result.error or result.reason or fallback


def _discard_copy(
    copy_root: Path, leftovers: list[Scratch.RunLeftover], label: str,
) -> None:
    try:
        _remove_tree(copy_root)
        _remove_tree(copy_root.with_name(f"{copy_root.name}-environment"))
    except OSError as error:
        leftovers.append(Scratch.RunLeftover(
            f"mutant cleanup for {label}", (("copy", 1),),
        ))
        print(f"mutate: cannot remove {copy_root}: {error}", file=sys.stderr)


def _run_cohort(attempt: _Attempt) -> CohortResult:
    runner = attempt.harness.runner
    session = attempt.session
    assert runner.run_cohort is not None
    try:
        deadline = time.monotonic() + max(0.0, attempt.seconds)
        invocation = MutationAttempt(
            function=attempt.function, tests=attempt.tests, stage=attempt.stage,
            mode=attempt.harness.mode, copy_root=attempt.copy_root, source_root=session.root,
            seconds=max(0.0, attempt.seconds), budget_cut=True, tools_dir=session.tools_dir,
            import_roots=session.config.python_import_roots,
            environment=copy_environment(session.root, attempt.copy_root),
            remaining=lambda: max(
                0.0, min(deadline - time.monotonic(), session.remaining()),
            ),
            baseline=attempt.baseline,
        )
        return runner.run_cohort(invocation)
    except GateError as error:
        return CohortResult(completed=False, failed=False, error=str(error))


def _suite_baseline(attempt: _Attempt) -> tuple[_Baseline | None, str | None]:
    harness = attempt.harness
    session = attempt.session
    assert harness.suite is not None
    started = time.monotonic()
    result, leftovers = _run_suite(
        session, harness.suite, attempt.copy_root, attempt.seconds,
        f"original tests for {attempt.function.identity}",
    )
    session.leftovers.extend(leftovers)
    seconds = max(0.0, time.monotonic() - started)
    if _budget_cut(result):
        return None, None
    failure = _stage_failure(attempt.function, "baseline tests", result)
    if failure is not None:
        return None, _not_passed(attempt.function, failure)
    reason = _suite_reason(harness.suite, result, max(0.0, session.remaining()))
    if reason is not None:
        return None, _not_passed(attempt.function, reason)
    if result.returncode != 0:
        return None, _not_passed(attempt.function, _detail(result))
    return _Baseline(seconds=seconds, cohort=None), None


def _discovery_baseline(attempt: _Attempt) -> tuple[_Baseline | None, str | None]:
    started = time.monotonic()
    result = _run_cohort(attempt)
    seconds = max(0.0, time.monotonic() - started)
    if result.over_budget:
        return None, None
    if not result.completed:
        return None, _not_passed(
            attempt.function, _cohort_detail(result, "original tests did not complete"),
        )
    if result.failed:
        return None, _not_passed(
            attempt.function, _cohort_detail(result, "original tests failed"),
        )
    return _Baseline(seconds=seconds, cohort=result), None


def _run_baseline(
    function: FunctionShape, tests: tuple[str, ...], harness: _Harness, session: _Session,
) -> tuple[_Baseline | None, str | None]:
    if session.remaining() <= 0:
        return None, None
    key = (function.path, harness.kind, tests)
    cached = session.baselines.get(key)
    if cached is not None:
        return cached, None
    copy_root = _fresh_copy(session, session.allocate())
    try:
        attempt = _Attempt(
            function=function, tests=tests, stage="original tests", copy_root=copy_root,
            harness=harness, session=session, seconds=max(0.0, session.remaining()),
        )
        if harness.kind == "suite":
            baseline, error = _suite_baseline(attempt)
        else:
            baseline, error = _discovery_baseline(attempt)
    finally:
        _discard_copy(copy_root, session.leftovers, function.identity)
    if baseline is not None:
        session.baselines[key] = baseline
    return baseline, error


def _reach(
    function: FunctionShape, probe: Callable[[Path], Mutation], harness: _Harness,
    session: _Session, baseline_seconds: float,
) -> tuple[bool | None, str | None]:
    if session.remaining() <= 0:
        return None, None
    copy_root = _fresh_copy(session, session.allocate())
    marker_dir = copy_root / ".qg-reach"
    marker_dir.mkdir()
    marker = marker_dir / "reached"
    try:
        try:
            probe_mutation = probe(marker)
            _apply_edit(
                copy_root, function.path, probe_mutation,
                _session_source(session, function.path),
            )
        except GateError as error:
            return None, str(error)
        seconds = min(_mutant_limit(baseline_seconds), max(0.0, session.remaining()))
        assert harness.suite is not None
        result, leftovers = _run_suite(
            session, harness.suite, copy_root, seconds,
            f"reference probe for {function.identity}",
        )
        session.leftovers.extend(leftovers)
        if _budget_cut(result):
            return None, None
        failure = _stage_failure(function, "reference probe", result)
        if failure is not None:
            return None, failure
        return marker.is_file(), None
    finally:
        _discard_copy(copy_root, session.leftovers, function.identity)


def _session_source(session: _Session, relative: str) -> bytes:
    path = session.snapshot / relative
    return path.read_bytes()


def _job_result(
    job: _Job, outcome: str, error: str | None,
    leftovers: list[Scratch.RunLeftover],
) -> _JobResult:
    return _JobResult(
        outcome=outcome, tests=job.tests, error=error, leftovers=tuple(leftovers),
    )


def _suite_job_outcome(
    job: _Job, harness: _Harness, session: _Session, copy_root: Path,
    leftovers: list[Scratch.RunLeftover],
) -> _JobResult:
    assert harness.suite is not None
    suite_result, found = _run_suite(
        session, harness.suite, copy_root, job.seconds,
        f"mutant run for {job.function.identity}",
    )
    leftovers.extend(found)
    if _budget_cut(suite_result):
        return _job_result(job, NOT_REACHED, None, leftovers)
    failure = _stage_failure(job.function, "mutant run", suite_result)
    if failure is not None:
        return _job_result(job, NOT_REACHED, failure, leftovers)
    reason = _suite_reason(harness.suite, suite_result, max(0.0, session.remaining()))
    if reason is not None:
        detail = suite_result.combined_text.strip()[-2000:]
        error = (
            f"mutate: mutant run for {job.function.identity}: {reason}: {detail}"
        )
        return _job_result(job, NOT_REACHED, error, leftovers)
    outcome = KILLED if suite_result.returncode != 0 else SURVIVED
    return _job_result(job, outcome, None, leftovers)


def _discovery_job_outcome(
    job: _Job, harness: _Harness, session: _Session, copy_root: Path,
    leftovers: list[Scratch.RunLeftover],
) -> _JobResult:
    cohort = _run_cohort(_Attempt(
        function=job.function, tests=job.tests, stage="mutant run",
        copy_root=copy_root, harness=harness, session=session,
        seconds=job.seconds, baseline=job.baseline,
    ))
    if cohort.over_budget:
        return _job_result(job, NOT_REACHED, None, leftovers)
    if not cohort.completed:
        detail = _cohort_detail(cohort, "mutant run did not complete")
        error = f"mutate: mutant run for {job.function.identity}: {detail}"
        return _job_result(job, NOT_REACHED, error, leftovers)
    outcome = KILLED if cohort.failed else SURVIVED
    return _job_result(job, outcome, None, leftovers)


def _job_outcome(job: _Job, harness: _Harness, session: _Session) -> _JobResult:
    copy_root = _fresh_copy(session, job.number)
    leftovers: list[Scratch.RunLeftover] = []
    try:
        try:
            _apply_edit(
                copy_root, job.function.path, job.mutation,
                _session_source(session, job.function.path),
            )
        except GateError as error:
            return _job_result(job, NOT_REACHED, str(error), leftovers)
        if harness.kind == "suite":
            return _suite_job_outcome(job, harness, session, copy_root, leftovers)
        if harness.kind == "discovery":
            return _discovery_job_outcome(job, harness, session, copy_root, leftovers)
        raise GateError(f"mutate: {job.function.identity}: unknown harness {harness.kind!r}")
    finally:
        _discard_copy(copy_root, leftovers, job.function.identity)


def _mutant_seconds(session: _Session, baseline_seconds: float) -> float:
    return min(_mutant_limit(baseline_seconds), max(0.0, session.remaining()))


def _pending_jobs(state: _PendingState) -> Iterator[tuple[str, _Job]]:
    run = state.run
    session = run.session
    baseline = run.baseline
    for key, mutation in run.pending:
        if state.aborted[0] or session.remaining() <= 0:
            return
        seconds = _mutant_seconds(session, baseline.seconds)
        if seconds <= 0:
            return
        state.scheduled.append(key)
        yield key, _Job(
            number=session.allocate(), function=run.function, mutation=mutation,
            tests=state.initial, baseline=baseline.cohort, seconds=seconds,
        )


def _normal_record(
    state: _PendingState, key: str, result: _JobResult,
) -> _Record:
    mutation = state.pending_map[key]
    return _record(state.run.function, mutation, result.tests, result.outcome)


def _settle_error(state: _PendingState, error: str | None) -> None:
    if error is not None:
        state.errors.append(error)
        state.aborted[0] = True


def _fallback_record(
    state: _PendingState, key: str, _result: _JobResult,
) -> _Record:
    run = state.run
    function = run.function
    mutation = state.pending_map[key]
    baseline, failure = _run_baseline(
        function, state.fallback, run.harness, run.session,
    )
    if failure is not None:
        _settle_error(state, failure)
        return _record(function, mutation, state.initial, NOT_REACHED)
    if baseline is None:
        return _record(function, mutation, state.initial, NOT_REACHED)
    seconds = _mutant_seconds(run.session, baseline.seconds)
    if seconds <= 0:
        return _record(function, mutation, state.initial, NOT_REACHED)
    job = _Job(
        number=run.session.allocate(), function=function, mutation=mutation,
        tests=state.fallback, baseline=baseline.cohort, seconds=seconds,
    )
    result = _job_outcome(job, run.harness, run.session)
    run.session.leftovers.extend(result.leftovers)
    _settle_error(state, result.error)
    return _record(function, mutation, result.tests, result.outcome)


_DELIVERY_RECORDERS: Mapping[bool, Callable[[_PendingState, str, _JobResult], _Record]] = {
    False: _normal_record,
    True: _fallback_record,
}


def _accept_delivery(state: _PendingState, result: _JobResult) -> None:
    key = state.scheduled[state.delivered]
    state.delivered += 1
    state.run.session.leftovers.extend(result.leftovers)
    if result.error is not None:
        state.errors.append(result.error)
        state.aborted[0] = True
        return
    recorder = _DELIVERY_RECORDERS[result.outcome == SURVIVED and bool(state.fallback)]
    record = recorder(state, key, result)
    state.outcomes[key] = record
    if record.outcome != NOT_REACHED:
        state.run.cached.outcomes[key] = record
    state.run.cached.records = list(state.run.cached.outcomes.values())
    state.run.store.save()


def _pending_complete(state: _PendingState) -> bool:
    return (
        not state.errors and not state.aborted[0]
        and len(state.outcomes) == len(state.run.pending)
        and all(record.outcome != NOT_REACHED for record in state.outcomes.values())
    )


def _pending_cutoff(state: _PendingState) -> bool:
    unfinished = len(state.outcomes) != len(state.run.pending)
    not_reached = any(
        record.outcome == NOT_REACHED for record in state.outcomes.values()
    )
    return unfinished or (
        state.run.session.remaining() <= 0 and not_reached
    )


def _deliver_sequential(state: _PendingState, run: _PendingRun) -> None:
    for _key, job in _pending_jobs(state):
        _accept_delivery(state, _job_outcome(job, run.harness, run.session))
        if state.aborted[0]:
            break


def _deliver_concurrent(state: _PendingState, run: _PendingRun) -> None:
    execute = partial(_job_outcome, harness=run.harness, session=run.session)
    with Workers.concurrent(
        _pending_jobs(state), execute, limit=Workers.default(),
    ) as deliveries:
        for result in deliveries:
            _accept_delivery(state, result)
            if state.aborted[0]:
                break


_DELIVERY_RUNNERS: Mapping[bool, Callable[[_PendingState, _PendingRun], None]] = {
    True: _deliver_sequential,
    False: _deliver_concurrent,
}


def _measure_pending(run: _PendingRun) -> tuple[dict[str, _Record], bool, bool, str | None]:
    initial = run.preferred or run.tests
    fallback = run.tests if run.preferred and run.preferred != run.tests else ()
    state = _PendingState(
        run=run, fallback=fallback, initial=initial,
        pending_map=dict(run.pending),
    )
    _DELIVERY_RUNNERS[Workers.default() <= 1](state, run)
    complete = _pending_complete(state)
    cutoff = _pending_cutoff(state)
    failure = state.errors[0] if state.errors else None
    return state.outcomes, complete, cutoff, failure


def _untested_function(
    function: FunctionShape, cached: _CachedFunction, store: _Store,
) -> _FunctionResult:
    record = _function_record(function, UNTESTED)
    return _complete_function(cached, [record], store)


def _complete_function(
    cached: _CachedFunction, records: list[_Record], store: _Store,
) -> _FunctionResult:
    cached.records = records
    cached.complete = True
    store.save()
    return _FunctionResult(records=records, done=True)


def _function_error(cached: _CachedFunction, error: str) -> _FunctionResult:
    return _FunctionResult(
        records=list(cached.outcomes.values()), done=False, error=error,
    )


def _function_cutoff(cached: _CachedFunction) -> _FunctionResult:
    return _FunctionResult(
        records=list(cached.outcomes.values()), done=False, cutoff=True,
    )


def _baseline_stage(
    work: _FunctionWork,
) -> tuple[_FunctionResult | None, _Baseline | None]:
    baseline, failure = _run_baseline(
        work.function, work.preferred or work.tests, work.harness, work.session,
    )
    if failure is not None:
        return _function_error(work.cached, failure), None
    if baseline is None:
        return _function_cutoff(work.cached), None
    if work.session.remaining() <= 0:
        return _function_cutoff(work.cached), None
    return None, baseline


def _generate_mutations(
    work: _FunctionWork,
) -> tuple[list[Mutation], Callable[[Path], Mutation] | None, str | None]:
    language = work.inputs.languages[work.function.path]
    try:
        batch = work.inputs.drivers[language](
            work.function, _session_source(work.session, work.function.path),
            DEFAULT_FUNCTION_MUTANTS,
        )
    except (GateError, ValueError, OSError, SyntaxError) as failure:
        error = f"mutate: cannot generate mutants for {work.function.identity}: {failure}"
        return [], None, error
    mutations = [mutation for mutation in batch.changes if mutation.rule is None]
    return mutations, batch.reach, None


def _probe_stage(
    work: _FunctionWork, probe: Callable[[Path], Mutation] | None, baseline: _Baseline,
) -> _FunctionResult | None:
    if probe is None:
        return None
    reached, probe_error = _reach(
        work.function, probe, work.harness, work.session, baseline.seconds,
    )
    if probe_error is not None:
        return _function_error(work.cached, probe_error)
    if reached is None:
        return _function_cutoff(work.cached)
    if not reached:
        return _untested_function(work.function, work.cached, work.store)
    return None


def _ordered_records(
    entries: list[tuple[str, Mutation]], cached: _CachedFunction,
    outcomes: Mapping[str, _Record],
) -> list[_Record]:
    records: list[_Record] = []
    for key, _mutation in entries:
        record = outcomes.get(key) or cached.outcomes.get(key)
        if record is not None:
            records.append(record)
    return records


def _finish_mutations(
    work: _FunctionWork, entries: list[tuple[str, Mutation]], outcome: _PendingOutcome,
) -> _FunctionResult:
    ordered = _ordered_records(entries, work.cached, outcome.outcomes)
    if outcome.complete and outcome.failure is None:
        return _complete_function(work.cached, ordered, work.store)
    work.cached.records = ordered
    work.store.save()
    if outcome.failure is not None:
        return _FunctionResult(records=ordered, done=False, error=outcome.failure)
    return _FunctionResult(records=ordered, done=False, cutoff=outcome.cutoff)


def _mutation_parts(
    work: _FunctionWork, mutations: list[Mutation], baseline: _Baseline,
) -> _PendingParts:
    entries: list[tuple[str, Mutation]] = []
    for mutation in mutations:
        key = json.dumps(
            [mutation.operator, mutation.line, mutation.start, mutation.end,
             mutation.replacement, mutation.rule],
            ensure_ascii=False,
        )
        entries.append((key, mutation))
    pending: list[tuple[str, Mutation]] = []
    cached_records: list[_Record] = []
    for key, mutation in entries:
        record = work.cached.outcomes.get(key)
        if record is None:
            pending.append((key, mutation))
        else:
            cached_records.append(record)
    if not pending:
        return _PendingParts(entries=entries, pending=None, cached_records=cached_records)
    run = _PendingRun(
        function=work.function, pending=pending, cached=work.cached, harness=work.harness,
        session=work.session, baseline=baseline, preferred=work.preferred,
        tests=work.tests, store=work.store,
    )
    return _PendingParts(entries=entries, pending=run, cached_records=cached_records)


def _mutation_stage(work: _FunctionWork, baseline: _Baseline) -> _FunctionResult:
    mutations, probe, failure = _generate_mutations(work)
    if failure is not None:
        return _function_error(work.cached, failure)
    suite_probe = probe if work.harness.kind == "suite" else None
    early = _probe_stage(work, suite_probe, baseline)
    if early is not None:
        return early
    parts = _mutation_parts(work, mutations, baseline)
    if parts.pending is None:
        return _complete_function(work.cached, parts.cached_records, work.store)
    outcomes, complete, cutoff, failure = _measure_pending(parts.pending)
    return _finish_mutations(
        work, parts.entries, _PendingOutcome(
            outcomes=outcomes, complete=complete, cutoff=cutoff, failure=failure,
        ),
    )


def _measure_function(
    function: FunctionShape, inputs: _Inputs, session: _Session, store: _Store,
) -> _FunctionResult:
    identity = function.identity
    cached = store.function(identity)
    if cached.complete:
        return _FunctionResult(records=list(cached.records), done=True)
    language = inputs.languages[function.path]
    harness = inputs.harnesses[language]
    tests = inputs.tests.get(identity, ())
    preferred = inputs.preferred.get(identity, ())
    if not tests:
        return _untested_function(function, cached, store)
    work = _FunctionWork(
        function=function, inputs=inputs, harness=harness, tests=tests,
        preferred=preferred, cached=cached, session=session, store=store,
    )
    early, baseline = _baseline_stage(work)
    if early is not None:
        return early
    assert baseline is not None
    return _mutation_stage(work, baseline)


def _not_reached(functions: list[FunctionShape]) -> list[_Record]:
    return [_function_record(function, NOT_REACHED) for function in functions]


def _run_functions(
    inputs: _Inputs, session: _Session, store: _Store,
) -> tuple[list[_Record], list[str]]:
    records: list[_Record] = []
    errors: list[str] = []
    functions = list(inputs.functions)
    for index, function in enumerate(functions):
        if session.remaining() <= 0:
            records.extend(_not_reached(functions[index:]))
            break
        outcome = _measure_function(function, inputs, session, store)
        records.extend(outcome.records)
        if outcome.error is not None:
            errors.append(outcome.error)
            records.extend(_not_reached(functions[index + 1:]))
            break
        if outcome.cutoff:
            records.extend(_not_reached(functions[index:]))
            break
    return records, errors


def _snapshot(root: Path, destination: Path, sources: Mapping[str, bytes]) -> None:
    _copy_tree(root, destination)
    for relative, expected in sources.items():
        path = destination / relative
        try:
            actual = path.read_bytes()
        except OSError as error:
            raise GateError(f"mutate: cannot read snapshot file {relative}: {error}") from error
        if actual != expected:
            raise GateError(f"mutate: selected source differs from snapshot: {relative}")


def _execute(
    root: Path, config: Config, drivers: LanguageRegistry, work: Path,
    options: MutationOptions,
) -> _MutationResult:
    started = time.monotonic()
    revision, inputs = _plan(root, config, drivers, work, options.paths)
    digest = hashlib.sha256()
    digest.update(revision.encode("utf-8"))
    digest.update(b"\0")
    digest.update(config.policy_sha256.encode("utf-8"))
    digest.update(b"\0")
    repository = Repository(root)
    for path in sorted(inputs.files):
        digest.update(path.encode("utf-8", "surrogateescape"))
        digest.update(b"\0")
        stamp = repository.stamp(path)
        if stamp is not None:
            _kind, content = repository.blob(path, stamp[2])
            if content is not None:
                digest.update(content)
        digest.update(b"\0")
    digest_text = digest.hexdigest()
    git_directory = Path(repository.run(
        ["rev-parse", "--absolute-git-dir"], "mutation cache directory",
    ).stdout_text.strip())
    cache_path = git_directory / "qg-mutation" / f"{revision}-{digest_text[:24]}.json"
    store = _Store(cache_path, revision, digest_text)
    store.load()
    if options.seconds - (time.monotonic() - started) <= 0:
        return _MutationResult(
            revision=revision, elapsed_seconds=time.monotonic() - started,
            records=tuple(_not_reached(list(inputs.functions))), errors=(),
        )
    snapshot = work / "source"
    _snapshot(root, snapshot, inputs.sources)
    session = _Session(
        root=root, snapshot=snapshot, work=work, config=config,
        start=started, seconds=options.seconds,
    )
    records, errors = _run_functions(inputs, session, store)
    store.save()
    elapsed = time.monotonic() - started
    return _MutationResult(
        revision=revision, elapsed_seconds=elapsed, records=tuple(records),
        errors=tuple(errors),
    )


def _counts(records: Sequence[_Record]) -> dict[str, int]:
    counted = Counter(record.outcome for record in records)
    return {
        "killed": counted[KILLED],
        "survived": counted[SURVIVED],
        "untested": counted[UNTESTED],
        "not_reached": counted[NOT_REACHED],
    }


def _documents_for(records: Sequence[_Record], outcome: str) -> list[JsonObject]:
    return [
        _record_document(record) for record in records if record.outcome == outcome
    ]


def _result_document(result: _MutationResult) -> JsonObject:
    return {
        "command": "mutate",
        "revision": result.revision,
        "elapsed_seconds": result.elapsed_seconds,
        "counts": _counts(result.records),
        "survivors": [
            {
                "file": record.file,
                "line": record.line,
                "function": record.function,
                "subject": record.subject,
                "operator": record.operator,
                "mutated": record.mutated,
                "tests": list(record.tests),
            }
            for record in result.records if record.outcome == SURVIVED
        ],
        "mutants": [_record_document(record) for record in result.records],
        "untested_functions": _documents_for(result.records, UNTESTED),
        "not_reached_functions": _documents_for(result.records, NOT_REACHED),
        "errors": list(result.errors),
    }


def _human_lines(result: _MutationResult) -> tuple[list[str], list[str]]:
    counted = _counts(result.records)
    lines = [
        f"mutate: {counted['killed']} killed, {counted['survived']} survived, "
        f"{counted['untested']} untested, {counted['not_reached']} not reached; "
        f"elapsed {result.elapsed_seconds:.3f} s"
    ]
    for record in result.records:
        if record.outcome == SURVIVED:
            lines.append(
                f"mutate: survivor {record.file}:{record.line} {record.function} "
                f"{record.operator} ({record.mutated}); tests run: {', '.join(record.tests)}"
            )
        elif record.outcome == UNTESTED:
            lines.append(f"mutate: untested {record.file}:{record.line} {record.function}")
        elif record.outcome == NOT_REACHED:
            lines.append(f"mutate: not reached {record.file}:{record.line} {record.function}")
    return lines, list(result.errors)


def _publish(result: _MutationResult, *, json_output: bool) -> None:
    lines, errors = _human_lines(result)
    if json_output:
        print(json.dumps(_result_document(result), indent=2, allow_nan=False), flush=True)
        for line in (*lines, *errors):
            print(line, file=sys.stderr)
        return
    if lines:
        print("\n".join(lines), flush=True)
    for error in errors:
        print(error, file=sys.stderr)



