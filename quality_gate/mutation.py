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
from collections.abc import Callable, Mapping, Sequence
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
from .json_input import (
    JsonObject, JsonValue, array, array_of, field as json_field, load_json, mapping,
    optional_field,
)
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
class _FileAnswer:
    passed: bool
    seconds: float
    detail: str | None
    systemic: bool
    baseline: JsonValue


@dataclass(frozen=True, kw_only=True)
class _FileResult:
    answer: _FileAnswer | None = None
    cutoff: bool = False
    leftovers: tuple[Scratch.RunLeftover, ...] = ()


@dataclass(frozen=True, kw_only=True)
class _TestUnitSpec:
    key: str
    label: str
    language: str
    harness: _Harness
    tests: tuple[str, ...]


@dataclass(frozen=True, kw_only=True)
class _BaselineTask:
    kind: ClassVar[str] = "file"
    number: int
    spec: _TestUnitSpec


@dataclass(frozen=True, kw_only=True)
class _MutantTask:
    kind: ClassVar[str] = "mutant"
    number: int
    job: _Job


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
    inputs: _Inputs
    harness: _Harness
    tests: tuple[str, ...]
    preferred: tuple[str, ...]
    cached: _CachedFunction
    session: _Session
    store: _Store


@dataclass
class _FunctionState:
    work: _FunctionWork
    baseline: _Baseline | None = None
    entries: list[tuple[str, Mutation]] = field(default_factory=list)
    pending: dict[str, Mutation] = field(default_factory=dict)
    records: dict[str, _Record] = field(default_factory=dict)
    output: list[_Record] = field(default_factory=list)
    prepared: bool = False
    done: bool = False
    error: str | None = None
    systemic: bool = False
    cutoff: bool = False
    failed: bool = False
    urgent: bool = False
    unit_keys: tuple[str, ...] = ()
    file_units: dict[str, str] = field(default_factory=dict)
    pending_units: set[str] = field(default_factory=set)


@dataclass
class _TestUnit:
    spec: _TestUnitSpec
    states: list[_FunctionState] = field(default_factory=list)
    started: bool = False
    answered: bool = False


@dataclass(frozen=True, kw_only=True)
class _TaskBinding:
    task: _BaselineTask | _MutantTask
    state: _FunctionState | None = None
    key: str = ""
    unit: _TestUnit | None = None


@dataclass(frozen=True, kw_only=True)
class _BaselineOutcome:
    value: _Baseline | None = None
    failure: str | None = None
    systemic: bool = False


@dataclass(frozen=True, kw_only=True)
class _ReachOutcome:
    reached: bool | None = None
    error: str | None = None
    systemic: bool = False


@dataclass(frozen=True, kw_only=True)
class _Generated:
    mutations: tuple[Mutation, ...] = ()
    probe: Callable[[Path], Mutation] | None = None
    error: str | None = None
    systemic: bool = False


@dataclass(frozen=True, kw_only=True)
class _StageFailure:
    message: str
    systemic: bool = False


@dataclass(frozen=True, kw_only=True)
class _Dispatch:
    record: _Record | None = None
    error: str | None = None
    systemic: bool = False
    cutoff: bool = False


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
    answers: dict[str, _FileAnswer] = field(default_factory=dict)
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
                    "systemic": answer.systemic,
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
        detail=optional_field(row.get("detail"), str, f"{label} detail"),
        systemic=json_field(row.get("systemic"), bool, f"{label} systemic"),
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
    unique = {function.identity: function for function in found}
    functions = sorted(unique.values(), key=lambda function: (function.path, function.start_line))
    return functions, languages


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
        runner.combine_baseline, runner.encode_baseline, runner.decode_baseline,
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


def _stage_failure(function: FunctionShape, stage: str, result: RunResult) -> _StageFailure | None:
    execution = ExecutionOutcome.from_execution(result.execution)
    if execution.signal:
        return _StageFailure(
            message=(
                f"mutate: {stage} for {function.identity} terminated by signal "
                f"{_signal_number(result)}"
            )
        )
    if not execution.completed:
        detail = result.error or result.execution
        return _StageFailure(
            message=f"mutate: {stage} for {function.identity} failed: {detail}",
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


def _unit_key(language: str, harness: _Harness, tests: tuple[str, ...]) -> str:
    if harness.kind == "suite":
        assert harness.suite is not None
        return json.dumps(
            ["suite", language, list(harness.suite.command), list(harness.suite.files)],
            ensure_ascii=False,
        )
    return json.dumps(["file", language, harness.mode, *tests], ensure_ascii=False)


def _unit_spec(
    language: str, harness: _Harness, tests: tuple[str, ...],
) -> _TestUnitSpec:
    key = _unit_key(language, harness, tests)
    label = tests[0] if len(tests) == 1 else ", ".join(tests)
    return _TestUnitSpec(
        key=key, label=label, language=language, harness=harness, tests=tests,
    )


def _cohort_detail(result: CohortResult, fallback: str) -> str:
    detail = result.error
    if detail is None:
        detail = result.reason
    return detail if detail is not None else fallback


def _file_answer(
    cohort: CohortResult, seconds: float, encode: Callable[[CohortResult], JsonValue],
) -> tuple[_FileAnswer | None, bool]:
    if cohort.over_budget:
        return None, True
    if not cohort.completed:
        return _FileAnswer(
            passed=False, seconds=seconds,
            detail=_cohort_detail(cohort, "unchanged tests did not complete"),
            systemic=cohort.unavailable, baseline=None,
        ), False
    if cohort.failed:
        return _FileAnswer(
            passed=False, seconds=seconds,
            detail=_cohort_detail(cohort, "unchanged tests failed"),
            systemic=False, baseline=None,
        ), False
    return _FileAnswer(
        passed=True, seconds=seconds, detail=None, systemic=False,
        baseline=encode(cohort),
    ), False


def _suite_execution_answer(
    result: RunResult, execution: ExecutionOutcome, seconds: float,
) -> _FileAnswer:
    if execution.signal:
        return _FileAnswer(
            passed=False, seconds=seconds,
            detail=f"terminated by signal {_signal_number(result)}",
            systemic=False, baseline=None,
        )
    detail = result.error or result.execution
    return _FileAnswer(
        passed=False, seconds=seconds, detail=detail,
        systemic=bool(execution.error), baseline=None,
    )


def _suite_answer(
    result: RunResult, seconds: float, suite: MutationSuite, session: _Session,
) -> _FileAnswer:
    execution = ExecutionOutcome.from_execution(result.execution)
    if execution.signal or not execution.completed:
        return _suite_execution_answer(result, execution, seconds)
    reason = _suite_reason(suite, result, max(0.0, session.remaining()))
    if reason is not None:
        return _FileAnswer(
            passed=False, seconds=seconds, detail=reason, systemic=False, baseline=None,
        )
    if result.returncode != 0:
        return _FileAnswer(
            passed=False, seconds=seconds, detail=_detail(result), systemic=False, baseline=None,
        )
    return _FileAnswer(
        passed=True, seconds=seconds, detail=None, systemic=False, baseline=None,
    )


def _reach(
    function: FunctionShape, probe: Callable[[Path], Mutation], harness: _Harness,
    session: _Session, baseline_seconds: float,
) -> _ReachOutcome:
    if session.remaining() <= 0:
        return _ReachOutcome()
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
            return _ReachOutcome(error=str(error))
        seconds = min(_mutant_limit(baseline_seconds), max(0.0, session.remaining()))
        assert harness.suite is not None
        result, leftovers = _run_suite(
            session, harness.suite, copy_root, seconds,
            f"reference probe for {function.identity}",
        )
        session.leftovers.extend(leftovers)
        if _budget_cut(result):
            return _ReachOutcome()
        failure = _stage_failure(function, "reference probe", result)
        if failure is not None:
            return _ReachOutcome(error=failure.message, systemic=failure.systemic)
        return _ReachOutcome(reached=marker.is_file())
    finally:
        _discard_copy(copy_root, session.leftovers, function.identity)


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
    failure = _stage_failure(job.function, "mutant run", suite_result)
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
            _apply_edit(
                copy_root, job.function.path, job.mutation,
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


def _mutant_seconds(session: _Session, baseline_seconds: float) -> float:
    return min(_mutant_limit(baseline_seconds), max(0.0, session.remaining()))


def _untested_function(function: FunctionShape, cached: _CachedFunction) -> list[_Record]:
    record = _function_record(function, UNTESTED)
    cached.records = [record]
    cached.complete = True
    return [record]


def _finish_complete(state: _FunctionState) -> None:
    records = [state.records[key] for key, _ in state.entries]
    cached = state.work.cached
    cached.records = records
    cached.complete = True
    state.output = records
    state.pending.clear()
    state.done = True


def _finish_unfinished(state: _FunctionState) -> None:
    work = state.work
    cached = work.cached
    if state.entries:
        records: list[_Record] = []
        positive: list[_Record] = []
        for key, mutation in state.entries:
            record = state.records.get(key)
            if record is None:
                record = _record(work.function, mutation, work.tests, NOT_REACHED)
            elif record.outcome != NOT_REACHED:
                positive.append(record)
            records.append(record)
        state.output = records
        cached.records = positive
    else:
        state.output = [
            *cached.outcomes.values(), _function_record(work.function, NOT_REACHED),
        ]
        cached.records = list(cached.outcomes.values())
    state.pending.clear()
    state.done = True


def _all_outcomes_cached(state: _FunctionState) -> bool:
    outcomes = state.work.cached.outcomes
    for key, _ in state.entries:
        if key not in outcomes:
            return False
    return True


def _check_state_done(state: _FunctionState) -> None:
    if state.done or state.error is not None or not state.prepared or state.pending:
        return
    if _all_outcomes_cached(state):
        _finish_complete(state)
    else:
        _finish_unfinished(state)


def _generate_mutations(work: _FunctionWork) -> _Generated:
    language = work.inputs.languages[work.function.path]
    try:
        batch = work.inputs.drivers[language](
            work.function, _session_source(work.session, work.function.path),
        )
    except (GateError, ValueError, OSError, SyntaxError) as failure:
        error = f"mutate: cannot generate mutants for {work.function.identity}: {failure}"
        return _Generated(
            error=error,
            systemic=isinstance(failure, (OSError, UnsupportedError)),
        )
    mutations = tuple(mutation for mutation in batch.changes if mutation.rule is None)
    return _Generated(mutations=mutations, probe=batch.reach)


def _load_mutations(state: _FunctionState, mutations: tuple[Mutation, ...]) -> None:
    cached = state.work.cached
    for mutation in mutations:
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


def _initial_tests(work: _FunctionWork) -> tuple[str, ...]:
    return work.preferred or work.tests


def _probe_ready(state: _FunctionState, outcome: _ReachOutcome) -> bool:
    if outcome.error is not None:
        state.error = outcome.error
        state.systemic = outcome.systemic
        return False
    if outcome.reached is None:
        state.cutoff = True
        return False
    if not outcome.reached:
        state.output = _untested_function(state.work.function, state.work.cached)
        state.pending.clear()
        state.done = True
        return False
    return True


def _mutation_ready(state: _FunctionState) -> bool:
    work = state.work
    generated = _generate_mutations(work)
    if generated.error is not None:
        state.error = generated.error
        state.systemic = generated.systemic
        return False
    _load_mutations(state, generated.mutations)
    if work.session.remaining() <= 0:
        state.cutoff = True
        return False
    if work.harness.kind != "suite" or generated.probe is None:
        return True
    assert state.baseline is not None
    outcome = _reach(
        work.function, generated.probe, work.harness, work.session,
        state.baseline.seconds,
    )
    return _probe_ready(state, outcome)


def _baseline_cohort(state: _FunctionState, tests: tuple[str, ...]) -> CohortResult | None:
    work = state.work
    if work.harness.kind == "suite":
        return None
    combine = work.harness.runner.combine_baseline
    decode = work.harness.runner.decode_baseline
    assert combine is not None
    assert decode is not None
    answers: dict[str, CohortResult] = {}
    for token in tests:
        relative = token.partition("::")[0]
        key = state.file_units.get(relative)
        if key is None:
            raise GateError(
                f"mutate: {work.function.identity}: no unchanged answer for test {token}"
            )
        answer = work.session.answers[key]
        if answer.baseline is None:
            raise GateError(
                f"mutate: {work.function.identity}: missing baseline evidence for {relative}"
            )
        answers[relative] = decode(answer.baseline)
    return combine(answers, tests)


def _fallback_dispatch(
    state: _FunctionState, job: _Job, result: _JobResult,
) -> _Dispatch:
    work = state.work
    session = work.session
    fallback = () if work.preferred in ((), work.tests) else work.tests
    if not fallback:
        return _Dispatch(
            record=_record(job.function, job.mutation, result.tests, result.outcome),
        )
    assert state.baseline is not None
    seconds = _mutant_seconds(session, state.baseline.seconds)
    if seconds <= 0:
        return _Dispatch(cutoff=True)
    fallback_job = _Job(
        number=session.allocate(), harness=work.harness, function=job.function,
        mutation=job.mutation, tests=fallback,
        baseline=_baseline_cohort(state, fallback), seconds=seconds,
    )
    fallback_result = _job_outcome(fallback_job, session)
    session.leftovers.extend(fallback_result.leftovers)
    return _settle_job(state, fallback_job, fallback_result, fallback=False)


def _settle_job(
    state: _FunctionState, job: _Job, result: _JobResult, *, fallback: bool,
) -> _Dispatch:
    session = state.work.session
    if result.error is not None:
        return _Dispatch(error=result.error, systemic=result.systemic)
    if result.outcome == NOT_REACHED:
        return _Dispatch(
            record=_record(job.function, job.mutation, result.tests, NOT_REACHED),
            cutoff=session.remaining() <= 0,
        )
    if fallback and result.outcome == SURVIVED:
        return _fallback_dispatch(state, job, result)
    return _Dispatch(record=_record(job.function, job.mutation, result.tests, result.outcome))


def _accept_result(
    state: _FunctionState, key: str, job: _Job, result: _JobResult,
    errors: list[str],
) -> bool:
    session = state.work.session
    session.leftovers.extend(result.leftovers)
    if state.error is not None:
        return False
    dispatch = _settle_job(state, job, result, fallback=True)
    if dispatch.error is not None:
        state.error = dispatch.error
        state.systemic = dispatch.systemic
        errors.append(dispatch.error)
        return dispatch.systemic
    if dispatch.cutoff:
        return True
    assert dispatch.record is not None
    state.records[key] = dispatch.record
    if dispatch.record.outcome != NOT_REACHED:
        cached = state.work.cached
        cached.outcomes[key] = dispatch.record
        cached.records = list(cached.outcomes.values())
        state.work.store.dirty = True
    return session.remaining() <= 0


def _finish_states(states: list[_FunctionState]) -> list[_Record]:
    records: list[_Record] = []
    for state in states:
        if not state.done:
            _finish_unfinished(state)
        records.extend(state.output)
    return records


def _initial_states(
    inputs: _Inputs, session: _Session, store: _Store,
) -> list[_FunctionState]:
    states: list[_FunctionState] = []
    for function in inputs.functions:
        language = inputs.languages[function.path]
        cached = store.function(function.identity)
        work = _FunctionWork(
            function=function, inputs=inputs, harness=inputs.harnesses[language],
            tests=inputs.tests.get(function.identity, ()),
            preferred=inputs.preferred.get(function.identity, ()),
            cached=cached, session=session, store=store,
        )
        state = _FunctionState(work=work)
        if cached.complete:
            state.output = list(cached.records)
            state.done = True
        elif not work.tests:
            state.output = _untested_function(function, cached)
            state.done = True
        states.append(state)
    return states


def _state_finished(state: _FunctionState) -> bool:
    return state.done or state.failed or state.cutoff or state.error is not None


def _register_state_units(schedule: _Schedule, state: _FunctionState) -> None:
    work = state.work
    language = work.inputs.languages[work.function.path]
    if work.harness.kind == "suite":
        assert work.harness.suite is not None
        tests = work.harness.suite.files
        entries = [(_unit_key(language, work.harness, tests), tests)]
    else:
        entries = [
            (_unit_key(language, work.harness, (test,)), (test,))
            for test in work.tests
        ]
    keys = tuple(dict.fromkeys(key for key, _tests in entries))
    state.unit_keys = keys
    state.pending_units = set(keys)
    state.file_units = {}
    for key, tests in entries:
        state.file_units.update(dict.fromkeys(tests, key))
        unit = schedule.units.get(key)
        if unit is None:
            unit = _TestUnit(_unit_spec(language, work.harness, tests))
            schedule.units[key] = unit
        unit.states.append(state)


def _block_unit(schedule: _Schedule, unit: _TestUnit, answer: _FileAnswer) -> None:
    functions = ", ".join(state.work.function.identity for state in unit.states)
    assert answer.detail is not None
    schedule.errors.append(
        f"mutate: unchanged test {unit.spec.label} failed for {functions}: {answer.detail}"
    )
    if answer.systemic:
        schedule.stopped = True
    for state in unit.states:
        if _state_finished(state):
            continue
        state.failed = True
        _finish_unfinished(state)


def _settle_activation(schedule: _Schedule, state: _FunctionState) -> None:
    schedule.errors.extend((state.error,) if state.error is not None else ())
    schedule.stopped = schedule.stopped or state.cutoff or state.systemic
    _finish_delivered_state(state)


def _activate_state(schedule: _Schedule, state: _FunctionState) -> None:
    if _state_finished(state):
        return
    seconds = 0.0
    for key in state.unit_keys:
        seconds += schedule.session.answers[key].seconds
    state.baseline = _Baseline(
        seconds=seconds, cohort=_baseline_cohort(state, _initial_tests(state.work)),
    )
    if not _mutation_ready(state):
        _settle_activation(schedule, state)
        return
    state.prepared = True
    _check_state_done(state)
    if state.pending:
        state.urgent = True


def _accept_unit(schedule: _Schedule, unit: _TestUnit, answer: _FileAnswer) -> None:
    assert not unit.answered
    unit.answered = True
    if not answer.passed:
        _block_unit(schedule, unit, answer)
        return
    for state in unit.states:
        if _state_finished(state):
            continue
        state.pending_units.discard(unit.spec.key)
        if not state.pending_units:
            _activate_state(schedule, state)


def _next_pending_unit(schedule: _Schedule, state: _FunctionState) -> str | None:
    for key in state.unit_keys:
        unit = schedule.units[key]
        if key in state.pending_units and not unit.started and not unit.answered:
            return key
    return None


def _baseline_task(schedule: _Schedule) -> _BaselineTask | None:
    for offset in range(len(schedule.states)):
        index = (schedule.baseline_cursor + offset) % len(schedule.states)
        state = schedule.states[index]
        if _state_finished(state):
            continue
        key = _next_pending_unit(schedule, state)
        if key is None:
            continue
        unit = schedule.units[key]
        schedule.baseline_cursor = (index + 1) % len(schedule.states)
        unit.started = True
        number = schedule.session.allocate()
        task = _BaselineTask(number=number, spec=unit.spec)
        schedule.tasks[number] = _TaskBinding(task=task, unit=unit)
        return task
    return None


def _ready_for_mutant(state: _FunctionState, *, urgent: bool) -> bool:
    if _state_finished(state):
        return False
    if not state.prepared or not state.pending:
        return False
    return not urgent or state.urgent


def _mutant_task(schedule: _Schedule, *, urgent: bool = False) -> _MutantTask | None:
    for offset in range(len(schedule.states)):
        index = (schedule.cursor + offset) % len(schedule.states)
        state = schedule.states[index]
        if not _ready_for_mutant(state, urgent=urgent):
            continue
        if schedule.session.remaining() <= 0:
            schedule.stopped = True
            return None
        assert state.baseline is not None
        seconds = _mutant_seconds(schedule.session, state.baseline.seconds)
        key = next(iter(state.pending))
        mutation = state.pending.pop(key)
        job = _Job(
            number=schedule.session.allocate(), harness=state.work.harness,
            function=state.work.function, mutation=mutation,
            tests=_initial_tests(state.work), baseline=state.baseline.cohort,
            seconds=seconds,
        )
        schedule.cursor = (index + 1) % len(schedule.states)
        state.urgent = False
        task = _MutantTask(number=job.number, job=job)
        schedule.tasks[job.number] = _TaskBinding(task=task, state=state, key=key)
        return task
    return None


def _select_task(schedule: _Schedule) -> _BaselineTask | _MutantTask | None:
    if schedule.last_kind == "mutant":
        return _baseline_task(schedule) or _mutant_task(schedule)
    return _mutant_task(schedule) or _baseline_task(schedule)


def _finish_delivered_state(state: _FunctionState) -> None:
    if state.error is not None and not state.done:
        _finish_unfinished(state)
    else:
        _check_state_done(state)


class _Schedule:
    states: list[_FunctionState]
    session: _Session
    store: _Store
    errors: list[str]
    units: dict[str, _TestUnit]
    tasks: dict[int, _TaskBinding]
    cursor: int
    baseline_cursor: int
    last_kind: str
    stopped: bool

    def __init__(
        self, states: list[_FunctionState], session: _Session,
        store: _Store, errors: list[str],
    ) -> None:
        self.states, self.session, self.store, self.errors = states, session, store, errors
        self.units = {}
        self.tasks = {}
        self.cursor = 0
        self.baseline_cursor = 0
        self.last_kind = ""
        self.stopped = False
        for state in states:
            if state.done:
                continue
            _register_state_units(self, state)
        for unit in self.units.values():
            answer = self.store.tests.get(unit.spec.key)
            if answer is not None:
                _accept_unit(self, unit, answer)

    def next_task(self) -> _BaselineTask | _MutantTask | None:
        if self.stopped or self.session.remaining() <= 0:
            self.stopped = True
            return None
        task = _mutant_task(self, urgent=True) or _select_task(self)
        if task is not None:
            self.last_kind = task.kind
        return task

    def worker_job(
        self,
    ) -> tuple[str, _BaselineTask | _MutantTask] | None:
        task = self.next_task()
        if task is None:
            return None
        return str(task.number), task

    def deliver(
        self, number: int, result: _FileResult | _JobResult,
    ) -> bool:
        binding = self.tasks.pop(number)
        try:
            if isinstance(binding.task, _BaselineTask):
                assert isinstance(result, _FileResult)
                assert binding.unit is not None
                self.session.leftovers.extend(result.leftovers)
                if result.cutoff:
                    self.stopped = True
                    return True
                assert result.answer is not None
                key = binding.unit.spec.key
                answer = result.answer
                self.session.answers[key] = answer
                self.store.tests[key] = answer
                self.store.dirty = True
                _accept_unit(self, binding.unit, answer)
                stop = self.stopped or self.session.remaining() <= 0
            else:
                assert isinstance(binding.task, _MutantTask)
                assert isinstance(result, _JobResult)
                assert binding.state is not None
                stop = _accept_result(
                    binding.state, binding.key, binding.task.job, result, self.errors,
                )
                _finish_delivered_state(binding.state)
            if stop:
                self.stopped = True
            return stop
        finally:
            self.store.flush()


def _execute_task(
    task: _BaselineTask | _MutantTask, session: _Session,
) -> tuple[int, _FileResult | _JobResult]:
    if isinstance(task, _MutantTask):
        return task.number, _job_outcome(task.job, session)
    copy_root = _fresh_copy(session, task.number)
    leftovers: list[Scratch.RunLeftover] = []
    try:
        if task.spec.harness.kind == "suite":
            suite = task.spec.harness.suite
            assert suite is not None
            started = time.monotonic()
            result, found = _run_suite(
                session, suite, copy_root, max(0.0, session.remaining()),
                f"unchanged test {task.spec.label}",
            )
            leftovers.extend(found)
            seconds = max(0.0, time.monotonic() - started)
            if _budget_cut(result):
                answer, cutoff = None, True
            else:
                answer, cutoff = _suite_answer(result, seconds, suite, session), False
        else:
            harness = task.spec.harness
            runner = harness.runner
            assert runner.run_file is not None
            assert runner.encode_baseline is not None
            attempt = MutationAttempt(
                function=None, tests=task.spec.tests, stage="unchanged test", mode=harness.mode,
                copy_root=copy_root, source_root=session.root,
                seconds=max(0.0, session.remaining()), budget_cut=True,
                tools_dir=session.tools_dir, import_roots=session.config.python_import_roots,
                environment=copy_environment(session.root, copy_root),
                remaining=session.remaining, leftovers=leftovers,
            )
            started = time.monotonic()
            try:
                cohort = runner.run_file(attempt)
            except GateError as error:
                cohort = CohortResult(
                    completed=False, unavailable=isinstance(error, UnsupportedError),
                    error=str(error),
                )
            seconds = max(0.0, time.monotonic() - started)
            answer, cutoff = _file_answer(cohort, seconds, runner.encode_baseline)
    finally:
        _discard_copy(copy_root, leftovers, f"unchanged test {task.spec.label}")
    return task.number, _FileResult(
        answer=answer, cutoff=cutoff, leftovers=tuple(leftovers),
    )


def _run_pool(schedule: _Schedule, session: _Session, workers: int) -> None:
    execute = partial(_execute_task, session=session)
    with Workers.concurrent(
        schedule.worker_job, execute, limit=workers, ordered=False,
    ) as deliveries:
        for number, result in deliveries:
            if schedule.deliver(number, result):
                break


def _run_functions(
    inputs: _Inputs, session: _Session, store: _Store,
) -> tuple[list[_Record], list[str]]:
    errors: list[str] = []
    states = _initial_states(inputs, session, store)
    schedule = _Schedule(states, session, store, errors)
    workers = max(1, Workers.default())
    try:
        if workers <= 1:
            while not schedule.stopped:
                task = schedule.next_task()
                if task is None:
                    break
                number, result = _execute_task(task, session)
                if schedule.deliver(number, result):
                    break
        else:
            _run_pool(schedule, session, workers)
    finally:
        store.flush()
    records = _finish_states(states)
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
            records=tuple(
                _function_record(function, NOT_REACHED) for function in inputs.functions
            ), errors=(),
        )
    snapshot = work / "source"
    _snapshot(root, snapshot, inputs.sources)
    session = _Session(
        root=root, snapshot=snapshot, work=work, config=config,
        start=started, seconds=options.seconds, answers=store.tests,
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



