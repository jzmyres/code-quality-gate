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
from typing import ClassVar, Literal

from .adapter_core import (
    AdapterContext, LanguageRegistry, language_measurement, refuse_language, run_readers,
)
from .files import (
    Inventory,
    InventoryClasses,
    MeasurementUnavailableError,
    Repository,
    partition_languages,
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
from .policy import CheckDef, Config, GateError, UnsupportedError, UsageError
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
MUTANT_TIME_FACTOR = 4.0
MINIMUM_MUTANT_SECONDS = 1.0
KILLED = "killed"
SURVIVED = "survived"
UNTESTED = "untested"
NOT_REACHED = "not reached"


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
    harness: _Harness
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
    systemic: bool = False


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
class _FileAnswer:
    passed: bool
    seconds: float
    detail: str
    baseline: JsonValue


@dataclass(frozen=True, kw_only=True)
class _FileResult:
    answer: _FileAnswer | None
    completed: bool
    systemic: bool
    leftovers: tuple[Scratch.RunLeftover, ...]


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
class _FunctionWork:
    function: FunctionShape
    definitions: tuple[FunctionShape, ...]
    inputs: _Inputs
    harness: _Harness
    tests: tuple[str, ...]
    preferred: tuple[str, ...]
    cached: _CachedFunction
    session: _Session
    store: _Store


@dataclass(eq=False)
class _FunctionState:
    work: _FunctionWork
    entries: list[tuple[str, Mutation]] = field(default_factory=list)
    pending: dict[str, Mutation] = field(default_factory=dict)
    widened: set[str] = field(default_factory=set)
    records: dict[str, _Record] = field(default_factory=dict)
    output: list[_Record] | None = None
    units: dict[str, _TestUnit] = field(default_factory=dict)
    waiting: set[str] = field(default_factory=set)
    prepared: bool = False
    started: bool = False
    refused: bool = False


@dataclass(eq=False, kw_only=True)
class _TestUnit:
    key: str
    label: str
    harness: _Harness
    tests: tuple[str, ...]
    states: list[_FunctionState] = field(default_factory=list)
    started: bool = False


@dataclass(frozen=True, kw_only=True)
class _FileTask:
    number: int
    unit: _TestUnit


@dataclass(frozen=True, kw_only=True)
class _PrepareTask:
    number: int
    state: _FunctionState
    seconds: float


@dataclass(frozen=True, kw_only=True)
class _MutantTask:
    number: int
    state: _FunctionState
    key: str
    job: _Job


type _Task = _FileTask | _PrepareTask | _MutantTask


@dataclass(frozen=True, kw_only=True)
class _Prepared:
    mutations: tuple[Mutation, ...] = ()
    reached: bool | None = None
    error: str | None = None
    systemic: bool = False
    leftovers: tuple[Scratch.RunLeftover, ...] = ()


@dataclass(frozen=True, kw_only=True)
class _StageFailure:
    message: str
    systemic: bool = False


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
        self.tests: dict[str, _FileAnswer] = {}
        self.dirty = False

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
            tests = mapping(document.get("tests"), "mutation cache tests")
        except (OSError, ValueError) as error:
            raise GateError(f"mutate: cached result {self.path}: {error}") from error
        if (revision, digest) != (self.revision, self.digest):
            raise GateError(
                f"mutate: cached result {self.path}: expected revision {self.revision} and "
                f"digest {self.digest}, got {revision} and {digest}"
            )
        _load_cache_entries(self.functions, rows, _read_cached, "mutation cache function")
        _load_cache_entries(self.tests, tests, _read_file_answer, "mutation cache test")

    def flush(self) -> None:
        if self.dirty:
            self.save()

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
            "tests": {
                key: {
                    "passed": answer.passed,
                    "seconds": answer.seconds,
                    "detail": answer.detail,
                    "baseline": answer.baseline,
                }
                for key, answer in sorted(self.tests.items())
            },
        }
        staged = self.path.with_name(f"{self.path.name}.tmp")
        staged.write_text(json.dumps(document, allow_nan=False), encoding="utf-8")
        os.replace(staged, self.path)
        self.dirty = False


def _read_file_answer(value: JsonValue, label: str) -> _FileAnswer:
    row = mapping(value, label)
    seconds = json_field(row.get("seconds"), float, f"{label} seconds")
    if not math.isfinite(seconds) or seconds < 0:
        raise ValueError(f"{label} seconds: expected a non-negative finite number, got {seconds!r}")
    if "baseline" not in row:
        raise ValueError(f"{label} baseline: expected a field")
    return _FileAnswer(
        passed=json_field(row.get("passed"), bool, f"{label} passed"),
        seconds=seconds,
        detail=json_field(row.get("detail"), str, f"{label} detail"),
        baseline=row["baseline"],
    )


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


def _load_cache_entries[Item](
    target: dict[str, Item], rows: JsonObject,
    reader: Callable[[JsonValue, str], Item], kind: str,
) -> None:
    for key, raw in rows.items():
        target[key] = reader(raw, f"{kind} {key}")


def _read_cached(value: JsonValue, label: str) -> _CachedFunction:
    row = mapping(value, label)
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


def _apply_edits(
    copy_root: Path, relative: str, mutations: Sequence[Mutation], expected: bytes,
) -> None:
    path = copy_root / relative
    source = path.read_bytes()
    if source != expected:
        raise GateError(f"mutate: selected source changed while copying {relative}")
    for mutation in sorted(mutations, key=lambda edit: edit.start, reverse=True):
        source = mutation.apply(source)
    path.write_bytes(source)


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


def _suite_check(
    language: str, checks: list[CheckDef], record: Language,
) -> CheckDef | None:
    preferences = record.suite_languages or (language,)
    for preferred in preferences:
        for check in checks:
            if check.suite_language == preferred:
                return check
    return None


def _discovery_harness(
    state: _PlanState, language: str, runner: MutationRunner, checks: list[CheckDef],
) -> _Harness:
    assert runner.discovery_mode is not None
    matching = [check for check in checks if check.suite_language == language]
    fallback = checks[0] if checks else CheckDef(
        id="mutate", adapter="tests", metric_version="test-count/1",
        evidence=("tests",), spec=None, threshold=None,
    )
    check = matching[0] if matching else fallback
    return _Harness(
        kind="discovery", mode=runner.discovery_mode(matching), runner=runner, suite=None,
        context=_context(state, check),
    )


def _suite_harness(
    state: _PlanState, runner: MutationRunner, check: CheckDef | None,
) -> _Harness | None:
    if check is None:
        return None
    builder: Callable[[AdapterContext, CheckDef], MutationSuite | None] = language_measurement(
        state.drivers, "required_mutation_suite", check.suite_language,
    )
    context = _context(state, check)
    suite = builder(context, check)
    if suite is None:
        return None
    return _Harness(kind="suite", mode="", runner=runner, suite=suite, context=context)


def _harness_contexts(
    state: _PlanState, checks: list[CheckDef],
) -> dict[str, _Harness]:
    harnesses: dict[str, _Harness] = {}
    for language, record in Languages(state.drivers).items():
        runner = record.mutation_runner
        if runner is None:
            continue
        if runner.discovery_mode is not None:
            harnesses[language] = _discovery_harness(
                state, language, runner, checks,
            )
        else:
            harness = _suite_harness(
                state, runner, _suite_check(language, checks, record),
            )
            if harness is not None:
                harnesses[language] = harness
    return harnesses


def _shape_record(drivers: LanguageRegistry, language: str) -> Language:
    record = Languages(drivers).get(language)
    if record is None:
        raise MeasurementUnavailableError(f"mutate: {language}: language is not registered")
    if record.shape_facts is None or record.mutants is None:
        raise MeasurementUnavailableError(
            f"mutate: {language}: mutants or shape facts not measured"
        )
    return record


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
    state: _PlanState, sources: dict[str, bytes],
    language: str, record: Language, language_paths: list[str],
) -> list[FunctionShape]:
    test_paths = [
        path for path in state.classes.detected_languages()[language]
        if InventoryClasses.is_test(state.classes.get(path))
    ]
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
    found = run_readers(
        dict(sorted(partition_languages(languages).items())), partial(_shape_record, state.drivers),
        partial(_shape_language, state, sources), missing=refuse_language,
    )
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
    capabilities = (
        runner.test_files, runner.cohorts, runner.run_cohort, runner.run_file,
        runner.combine_baseline, runner.encode_baseline,
    )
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


def _stage_failure(subject: str, stage: str, result: RunResult) -> _StageFailure | None:
    execution = ExecutionOutcome.from_execution(result.execution)
    if execution.signal:
        return _StageFailure(
            message=(
                f"mutate: {stage} for {subject} terminated by signal "
                f"{_signal_number(result)}"
            )
        )
    if not execution.completed:
        detail = result.error or result.execution
        return _StageFailure(
            message=f"mutate: {stage} for {subject} failed: {detail}",
            systemic=execution.error,
        )
    return None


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


def _cohort_detail(result: CohortResult, fallback: str) -> str:
    detail = result.error
    if detail is None:
        detail = result.reason
    return detail if detail is not None else fallback


def _suite_cohort(
    unit: _TestUnit, session: _Session, copy_root: Path, leftovers: list[Scratch.RunLeftover],
) -> CohortResult:
    suite = unit.harness.suite
    assert suite is not None
    result, found = _run_suite(
        session, suite, copy_root, session.remaining(), f"unchanged tests {unit.label}",
    )
    leftovers.extend(found)
    if _budget_cut(result) or session.remaining() <= 0:
        return CohortResult(completed=False, over_budget=True)
    failure = _stage_failure(unit.label, "unchanged run", result)
    if failure is not None:
        return CohortResult(
            completed=False, unavailable=failure.systemic, error=failure.message,
        )
    reason = _suite_reason(suite, result, session.remaining())
    return CohortResult(
        completed=reason is None, failed=result.returncode != 0, reason=reason,
        error=_detail(result) if reason is None else None,
    )


def _file_cohort(
    unit: _TestUnit, session: _Session, copy_root: Path, leftovers: list[Scratch.RunLeftover],
) -> CohortResult:
    runner = unit.harness.runner
    assert runner.run_file is not None
    try:
        return runner.run_file(MutationAttempt(
            function=None, tests=unit.tests, stage="unchanged tests", mode=unit.harness.mode,
            copy_root=copy_root, source_root=session.root,
            seconds=session.remaining(), budget_cut=True,
            tools_dir=session.tools_dir, import_roots=session.config.python_import_roots,
            environment=copy_environment(session.root, copy_root),
            remaining=session.remaining, leftovers=leftovers,
        ))
    except GateError as error:
        return CohortResult(
            completed=False, unavailable=isinstance(error, UnsupportedError), error=str(error),
        )


def _unit_baseline(unit: _TestUnit, cohort: CohortResult) -> JsonValue:
    encode = unit.harness.runner.encode_baseline
    if encode is None or not cohort.completed or cohort.failed:
        return None
    return encode(cohort)


def _unit_outcome(task: _FileTask, session: _Session) -> _FileResult:
    unit = task.unit
    copy_root = _fresh_copy(session, task.number)
    leftovers: list[Scratch.RunLeftover] = []
    measure = _file_cohort if unit.harness.suite is None else _suite_cohort
    try:
        started = time.monotonic()
        cohort = measure(unit, session, copy_root, leftovers)
        seconds = max(0.0, time.monotonic() - started)
    finally:
        _discard_copy(copy_root, leftovers, unit.label)
    answer = None if cohort.over_budget else _FileAnswer(
        passed=cohort.completed and not cohort.failed, seconds=seconds,
        detail=_cohort_detail(cohort, "unchanged tests did not pass"),
        baseline=_unit_baseline(unit, cohort),
    )
    return _FileResult(
        answer=answer, completed=cohort.completed, systemic=cohort.unavailable,
        leftovers=tuple(leftovers),
    )


def _reach(
    task: _PrepareTask, session: _Session, probes: list[Callable[[Path], Mutation]],
) -> _Prepared:
    function, harness = task.state.work.function, task.state.work.harness
    copy_root = _fresh_copy(session, task.number)
    marker_dir = copy_root / ".qg-reach"
    marker_dir.mkdir()
    marker = marker_dir / "reached"
    leftovers: list[Scratch.RunLeftover] = []
    try:
        try:
            _apply_edits(
                copy_root, function.path, [probe(marker) for probe in probes],
                _session_source(session, function.path),
            )
        except GateError as error:
            return _Prepared(error=str(error))
        assert harness.suite is not None
        result, found = _run_suite(
            session, harness.suite, copy_root, task.seconds,
            f"reference probe for {function.identity}",
        )
        leftovers.extend(found)
        if _budget_cut(result):
            return _Prepared(leftovers=found)
        failure = _stage_failure(function.identity, "reference probe", result)
        if failure is not None:
            return _Prepared(
                error=failure.message, systemic=failure.systemic, leftovers=found,
            )
        return _Prepared(reached=marker.is_file(), leftovers=found)
    finally:
        _discard_copy(copy_root, leftovers, function.identity)


def _prepare(task: _PrepareTask, session: _Session) -> _Prepared:
    work = task.state.work
    drive = work.inputs.drivers[work.inputs.languages[work.function.path]]
    mutations: list[Mutation] = []
    probes: list[Callable[[Path], Mutation]] = []
    try:
        source = _session_source(session, work.function.path)
        for definition in work.definitions:
            batch = drive(definition, source)
            mutations.extend(batch.changes)
            if batch.reach is not None:
                probes.append(batch.reach)
    except (GateError, ValueError, OSError, SyntaxError) as failure:
        return _Prepared(
            error=f"mutate: cannot generate mutants for {work.function.identity}: {failure}",
            systemic=isinstance(failure, (OSError, UnsupportedError)),
        )
    outcome = _reach(task, session, probes) if probes else _Prepared(reached=True)
    return replace(outcome, mutations=tuple(mutations))


def _session_source(session: _Session, relative: str) -> bytes:
    path = session.snapshot / relative
    return path.read_bytes()


def _job_result(
    job: _Job, outcome: str, error: str | None,
    leftovers: list[Scratch.RunLeftover], *, systemic: bool = False,
) -> _JobResult:
    return _JobResult(
        outcome=outcome, tests=job.tests, error=error, leftovers=tuple(leftovers),
        systemic=systemic,
    )


def _suite_job_outcome(
    job: _Job, session: _Session, copy_root: Path,
    leftovers: list[Scratch.RunLeftover],
) -> _JobResult:
    suite = job.harness.suite
    assert suite is not None
    suite_result, found = _run_suite(
        session, suite, copy_root, job.seconds,
        f"mutant run for {job.function.identity}",
    )
    leftovers.extend(found)
    if _budget_cut(suite_result):
        return _job_result(job, NOT_REACHED, None, leftovers)
    failure = _stage_failure(job.function.identity, "mutant run", suite_result)
    if failure is not None:
        return _job_result(
            job, NOT_REACHED, failure.message, leftovers, systemic=failure.systemic,
        )
    reason = _suite_reason(suite, suite_result, max(0.0, session.remaining()))
    if reason is not None:
        detail = suite_result.combined_text.strip()[-2000:]
        error = (
            f"mutate: mutant run for {job.function.identity}: {reason}: {detail}"
        )
        return _job_result(job, NOT_REACHED, error, leftovers)
    outcome = KILLED if suite_result.returncode != 0 else SURVIVED
    return _job_result(job, outcome, None, leftovers)


def _discovery_job_outcome(
    job: _Job, session: _Session, copy_root: Path,
    leftovers: list[Scratch.RunLeftover],
) -> _JobResult:
    runner = job.harness.runner
    assert runner.run_cohort is not None
    try:
        deadline = time.monotonic() + max(0.0, job.seconds)
        invocation = MutationAttempt(
            function=job.function, tests=job.tests, stage="mutant run",
            mode=job.harness.mode, copy_root=copy_root, source_root=session.root,
            seconds=max(0.0, job.seconds), budget_cut=True, tools_dir=session.tools_dir,
            import_roots=session.config.python_import_roots,
            environment=copy_environment(session.root, copy_root),
            remaining=lambda: max(0.0, min(deadline - time.monotonic(), session.remaining())),
            baseline=job.baseline,
        )
        cohort = runner.run_cohort(invocation)
    except GateError as failure:
        cohort = CohortResult(
            completed=False, failed=False, unavailable=isinstance(failure, UnsupportedError),
            error=str(failure),
        )
    if cohort.over_budget:
        return _job_result(job, NOT_REACHED, None, leftovers)
    if not cohort.completed:
        detail = _cohort_detail(cohort, "mutant run did not complete")
        message = f"mutate: mutant run for {job.function.identity}: {detail}"
        return _job_result(
            job, NOT_REACHED, message, leftovers, systemic=cohort.unavailable,
        )
    outcome = KILLED if cohort.failed else SURVIVED
    return _job_result(job, outcome, None, leftovers)


def _job_outcome(job: _Job, session: _Session) -> _JobResult:
    copy_root = _fresh_copy(session, job.number)
    leftovers: list[Scratch.RunLeftover] = []
    try:
        try:
            _apply_edits(
                copy_root, job.function.path, (job.mutation,),
                _session_source(session, job.function.path),
            )
        except GateError as error:
            return _job_result(job, NOT_REACHED, str(error), leftovers)
        if job.harness.kind == "suite":
            return _suite_job_outcome(job, session, copy_root, leftovers)
        if job.harness.kind == "discovery":
            return _discovery_job_outcome(job, session, copy_root, leftovers)
        raise GateError(f"mutate: {job.function.identity}: unknown harness {job.harness.kind!r}")
    finally:
        _discard_copy(copy_root, leftovers, job.function.identity)


def _mutant_seconds(session: _Session, answers: Mapping[str, _FileAnswer]) -> float:
    baseline = sum(answer.seconds for answer in answers.values())
    return min(max(MINIMUM_MUTANT_SECONDS, baseline * MUTANT_TIME_FACTOR), session.remaining())


def _untested_function(function: FunctionShape, cached: _CachedFunction) -> list[_Record]:
    record = _function_record(function, UNTESTED)
    cached.records = [record]
    cached.complete = True
    return [record]


def _settle(state: _FunctionState) -> None:
    cached = state.work.cached
    if any(key not in cached.outcomes for key, _mutation in state.entries):
        return
    cached.records = [state.records[key] for key, _mutation in state.entries]
    cached.complete = True
    state.work.store.dirty = True
    state.output = cached.records


def _load_mutations(state: _FunctionState, mutations: Sequence[Mutation]) -> None:
    cached = state.work.cached
    for mutation in mutations:
        if mutation.rule is not None:
            continue
        key = json.dumps(
            [mutation.operator, mutation.line, mutation.start, mutation.end,
             mutation.replacement, mutation.rule],
            ensure_ascii=False,
        )
        state.entries.append((key, mutation))
        record = cached.outcomes.get(key)
        if record is None:
            state.pending[key] = mutation
        else:
            state.records[key] = record


def _finish_states(states: list[_FunctionState]) -> list[_Record]:
    records: list[_Record] = []
    for state in states:
        work = state.work
        if state.output is not None:
            records.extend(state.output)
        elif state.entries:
            records.extend(
                state.records.get(key) or _record(work.function, mutation, work.tests, NOT_REACHED)
                for key, mutation in state.entries
            )
        else:
            records.extend(work.cached.outcomes.values())
            records.append(_function_record(work.function, NOT_REACHED))
    return records


def _definitions(functions: Sequence[FunctionShape]) -> dict[str, tuple[FunctionShape, ...]]:
    definitions: dict[str, tuple[FunctionShape, ...]] = {}
    for function in functions:
        definitions[function.identity] = (*definitions.get(function.identity, ()), function)
    return definitions


def _initial_states(
    inputs: _Inputs, session: _Session, store: _Store,
) -> list[_FunctionState]:
    states: list[_FunctionState] = []
    for identity, definitions in _definitions(inputs.functions).items():
        function = definitions[-1]
        language = inputs.languages[function.path]
        cached = store.function(identity)
        work = _FunctionWork(
            function=function, definitions=definitions, inputs=inputs,
            harness=inputs.harnesses[language], tests=inputs.tests.get(identity, ()),
            preferred=inputs.preferred.get(identity, ()),
            cached=cached, session=session, store=store,
        )
        state = _FunctionState(work=work)
        if cached.complete:
            state.output = list(cached.records)
        elif not work.tests:
            state.output = _untested_function(function, cached)
        states.append(state)
    return states


@dataclass(kw_only=True)
class _Schedule:
    states: list[_FunctionState]
    session: _Session
    store: _Store
    errors: list[str] = field(default_factory=list)
    units: dict[str, _TestUnit] = field(default_factory=dict)
    tasks: dict[int, _Task] = field(default_factory=dict)
    file_cursor: int = 0
    function_cursor: int = 0
    files_next: bool = True
    stopped: bool = False


def _register(schedule: _Schedule, state: _FunctionState) -> None:
    work = state.work
    harness = work.harness
    language = work.inputs.languages[work.function.path]
    command = [harness.mode] if harness.suite is None else list(harness.suite.command)
    groups: list[tuple[str, ...]] = [work.tests]
    if harness.suite is None:
        groups = [(test,) for test in work.tests]
    for tests in groups:
        key = json.dumps([harness.kind, language, command, *tests], ensure_ascii=False)
        unit = schedule.units.setdefault(key, _TestUnit(
            key=key, label=", ".join(tests), harness=harness, tests=tests,
        ))
        unit.states.append(state)
        state.waiting.add(key)
        state.units[tests[0]] = unit


def _open_schedule(
    states: list[_FunctionState], session: _Session, store: _Store,
) -> _Schedule:
    schedule = _Schedule(states=states, session=session, store=store)
    for state in states:
        if state.output is None:
            _register(schedule, state)
    for unit in schedule.units.values():
        answer = store.tests.get(unit.key)
        if answer is not None:
            unit.started = True
            _accept_answer(schedule, unit, answer)
    return schedule


def _refuse(schedule: _Schedule, state: _FunctionState, error: str, *, systemic: bool) -> None:
    if not state.refused:
        schedule.errors.append(error)
    state.refused = True
    schedule.stopped = schedule.stopped or systemic


def _accept_answer(schedule: _Schedule, unit: _TestUnit, answer: _FileAnswer) -> None:
    if not answer.passed:
        functions = ", ".join(state.work.function.identity for state in unit.states)
        schedule.errors.append(
            f"mutate: unchanged tests {unit.label} did not pass for {functions}: {answer.detail}"
        )
    for state in unit.states:
        state.waiting.discard(unit.key)
        state.refused = state.refused or not answer.passed


def _accept_file(schedule: _Schedule, unit: _TestUnit, result: _FileResult) -> None:
    if result.answer is None:
        schedule.stopped = True
        return
    if result.completed:
        schedule.store.tests[unit.key] = result.answer
        schedule.store.dirty = True
    schedule.stopped = schedule.stopped or result.systemic
    _accept_answer(schedule, unit, result.answer)


def _accept_prepared(schedule: _Schedule, state: _FunctionState, result: _Prepared) -> None:
    state.waiting.clear()
    _load_mutations(state, result.mutations)
    if result.error is not None:
        _refuse(schedule, state, result.error, systemic=result.systemic)
    elif result.reached is None:
        state.refused = True
    elif result.reached:
        schedule.function_cursor = schedule.states.index(state)
        _settle(state)
    else:
        state.output = _untested_function(state.work.function, state.work.cached)
        schedule.store.dirty = True


def _accept_mutant(schedule: _Schedule, task: _MutantTask, result: _JobResult) -> None:
    state, job = task.state, task.job
    if result.error is not None:
        _refuse(schedule, state, result.error, systemic=result.systemic)
        return
    if result.outcome == SURVIVED and job.tests != state.work.tests:
        state.widened.add(task.key)
        state.pending[task.key] = job.mutation
        return
    record = _record(job.function, job.mutation, result.tests, result.outcome)
    state.records[task.key] = record
    if result.outcome != NOT_REACHED:
        state.work.cached.outcomes[task.key] = record
        schedule.store.dirty = True
        _settle(state)


def _deliver(
    schedule: _Schedule, number: int, result: _FileResult | _Prepared | _JobResult,
) -> None:
    schedule.session.leftovers.extend(result.leftovers)
    match schedule.tasks.pop(number), result:
        case _FileTask() as task, _FileResult():
            _accept_file(schedule, task.unit, result)
        case _PrepareTask() as task, _Prepared():
            _accept_prepared(schedule, task.state, result)
        case _MutantTask() as task, _JobResult():
            _accept_mutant(schedule, task, result)
    schedule.store.flush()
    schedule.stopped = schedule.stopped or schedule.session.remaining() <= 0


def _rotation(states: list[_FunctionState], start: int) -> Iterator[tuple[int, _FunctionState]]:
    for index in (*range(start, len(states)), *range(start)):
        state = states[index]
        if state.output is None and not state.refused:
            yield (index + 1) % len(states), state


def _file_task(schedule: _Schedule) -> _FileTask | None:
    for cursor, state in _rotation(schedule.states, schedule.file_cursor):
        for unit in state.units.values():
            if not unit.started:
                unit.started = True
                schedule.file_cursor = cursor
                return _FileTask(number=schedule.session.allocate(), unit=unit)
    return None


def _cohort_answers(state: _FunctionState, tests: tuple[str, ...]) -> dict[str, _FileAnswer]:
    files = {test.partition("::")[0] for test in tests}
    return {
        file: state.work.store.tests[unit.key]
        for file, unit in state.units.items() if file in files
    }


def _mutant_task(schedule: _Schedule, state: _FunctionState) -> _MutantTask:
    work = state.work
    key = next(iter(state.pending))
    mutation = state.pending.pop(key)
    state.started = True
    tests = work.tests if key in state.widened or not work.preferred else work.preferred
    answers = _cohort_answers(state, tests)
    combine = work.harness.runner.combine_baseline
    number = schedule.session.allocate()
    return _MutantTask(number=number, state=state, key=key, job=_Job(
        number=number, harness=work.harness, function=work.function, mutation=mutation,
        tests=tests, seconds=_mutant_seconds(schedule.session, answers),
        baseline=None if combine is None else combine(
            {file: answer.baseline for file, answer in answers.items()}, tests,
        ),
    ))


def _ready_task(schedule: _Schedule, state: _FunctionState) -> _PrepareTask | _MutantTask | None:
    if not state.prepared:
        state.prepared = True
        number = schedule.session.allocate()
        state.waiting.add(f"prepare {number}")
        return _PrepareTask(number=number, state=state, seconds=_mutant_seconds(
            schedule.session, _cohort_answers(state, state.work.tests),
        ))
    return _mutant_task(schedule, state) if state.pending else None


def _function_task(schedule: _Schedule) -> _PrepareTask | _MutantTask | None:
    for started in (False, True):
        for cursor, state in _rotation(schedule.states, schedule.function_cursor):
            if state.waiting or state.started != started:
                continue
            if (task := _ready_task(schedule, state)) is not None:
                schedule.function_cursor = cursor
                return task
    return None


def _next_job(schedule: _Schedule) -> tuple[str, _Task] | None:
    if schedule.stopped or schedule.session.remaining() <= 0:
        return None
    turns = (_file_task, _function_task) if schedule.files_next else (_function_task, _file_task)
    task = turns[0](schedule) or turns[1](schedule)
    if task is None:
        return None
    schedule.files_next = not isinstance(task, _FileTask)
    schedule.tasks[task.number] = task
    return str(task.number), task


def _execute_task(
    task: _Task, session: _Session,
) -> tuple[int, _FileResult | _Prepared | _JobResult]:
    match task:
        case _FileTask():
            return task.number, _unit_outcome(task, session)
        case _PrepareTask():
            return task.number, _prepare(task, session)
        case _MutantTask():
            return task.number, _job_outcome(task.job, session)


def _run_functions(
    inputs: _Inputs, session: _Session, store: _Store,
) -> tuple[list[_Record], list[str]]:
    schedule = _open_schedule(_initial_states(inputs, session, store), session, store)
    workers = max(1, Workers.default())
    execute = partial(_execute_task, session=session)
    supply = partial(_next_job, schedule)
    if workers == 1:
        while (job := supply()) is not None:
            _deliver(schedule, *execute(job[1]))
    else:
        with Workers.concurrent(supply, execute, limit=workers, ordered=False) as deliveries:
            for number, result in deliveries:
                _deliver(schedule, number, result)
                if schedule.stopped:
                    break
    return _finish_states(schedule.states), schedule.errors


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
            records=tuple(
                _function_record(definitions[-1], NOT_REACHED)
                for definitions in _definitions(inputs.functions).values()
            ), errors=(),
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



