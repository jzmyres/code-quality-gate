"""Schedule changed-function mutation tests and report the results."""
from __future__ import annotations

import itertools
import json
import os
import re
import shutil
import sys
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from fnmatch import fnmatchcase
from functools import partial
from pathlib import Path, PurePosixPath
from typing import Protocol, TypedDict, runtime_checkable

from . import command, elisp_tests, languages, policy, python_lang, shape
from .adapter_core import AdapterContext, AdapterDescriptor, LanguageRegistry, ProfileRule
from .elisp_tests import BATCH_PREFIX
from .files import (
    SOURCE_LANGUAGE_BY_SUFFIX,
    DiffBase,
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
    ratchet_result,
    measurement_payload,
)
from .json_input import load_json
from .languages import (
    SHAPE_SUITE_PATHS,
    LISP,
    PYTHON,
    FileIndex,
    FunctionShape,
    Language,
    MutantDriver,
    Mutation,
    ShapeDriver,
    ShapeSources,
    driver,
    is_native_test_path,
    language_records,
    is_test_path,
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
from .ratchet import Domain as Domain
from .ratchet import Finding, Location
from .runner import (
    EXECUTION_OUTCOMES,
    RunLimits,
    RunResult,
    default_workers,
    execution_outcome,
    mark_step,
    temporary_directory,
)
from .runner import (
    run as run,
)
from .test_results import SuiteDriver, suite_driver
from .tools import python_tool_args, tool_binary, tool_cache_dir

METRIC_VERSION = "mutation/1"
DEFAULT_MUTANT_SECONDS = 10
DEFAULT_FUNCTION_MUTANTS = 20
DEFAULT_RUN_SECONDS = 300
SCOPES = ("changed",)
_DEFAULT_TEST_PATTERN = "test*.py"
_BUDGET_EXECUTION = next(outcome.name for outcome in EXECUTION_OUTCOMES.values() if outcome.budget)


@dataclass(frozen=True)
class _MutationSpec:
    """Set the comparison scope and budgets for generating and exercising mutants."""
    scope: str
    base: str
    mutant_seconds: int
    function_mutants: int
    run_seconds: int
    test_runner: str = "unittest"
    import_roots: tuple[str, ...] = DEFAULT_PYTHON_IMPORT_ROOTS


def _budget(spec: _MutationSpec) -> int:
    """Bound the adapter's total execution allowance from its configured mutation budget."""
    return spec.run_seconds


def _parse_spec(
    raw: RawTable, root: Path, path: Path, full_key: str
) -> ParsedSpec:
    """Parse the changed-scope base and the three mutation budgets."""
    scope = optional_string(raw, "scope", "changed", path, full_key)
    if scope not in SCOPES:
        raise ConfigError(
            f"{path}: {full_key}.scope: expected changed; got {scope!r}"
        )
    test_runner = optional_string(raw, "test_runner", "unittest", path, full_key)
    if test_runner not in ("unittest", "pytest"):
        raise ConfigError(
            f"{path}: {full_key}.test_runner: expected unittest or pytest; got {test_runner!r}"
        )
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
    requires = string(raw, "requires", path, f"{full_key}.requires") if "requires" in raw else None
    return ParsedSpec(spec, METRIC_VERSION, ("static",), threshold=0,
                      requires=requires, diff_reference=spec.base)


@dataclass(frozen=True, kw_only=True)
class _PytestSession:
    source_root: Path
    copy_root: Path
    seconds: float
    tools_dir: Path
    total_budget_cut: bool
    import_roots: tuple[str, ...]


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
    suite: _Suite | None = None


@dataclass(frozen=True, kw_only=True)
class _MutationSession:
    spec: _MutationSpec
    start: float
    root: Path
    copies: _Copies
    numbers: list[int]
    tools_dir: Path
    suite: _Suite | None = None
    source: bytes | None = None


@dataclass(frozen=True, kw_only=True)
class _MutationInputs:
    functions: list[FunctionShape]
    tests: dict[str, tuple[str, ...]]
    preferred: dict[str, tuple[str, ...]]
    selected: dict[str, bytes]
    drivers: Mapping[str, MutantDriver]
    suite: _Suite | None = None
    native_paths: frozenset[str] = frozenset()
    referenced: frozenset[str] = frozenset()


@dataclass(frozen=True, kw_only=True)
class _MutationSummary:
    functions: list[FunctionShape]
    records: list[_MutationRecord]
    test_files: list[str]
    base: DiffBase
    measured: Domain
    findings: list[Finding]


@dataclass(frozen=True)
class _Suite:
    """Run the required test check inside a mutation copy."""

    command: tuple[str, ...]
    files: tuple[str, ...]
    failure_exit: int | None = None
    verified: Callable[[RunResult], bool] | None = None


@dataclass(frozen=True)
class _MutationDrivers:
    """Supply registered readers, native test references and a required test launcher."""

    languages: Mapping[str, Language]
    suites_for: Callable[[AdapterContext, str, tuple[CheckDef, ...]], frozenset[str]]
    suite_for: Callable[[AdapterContext, CheckDef], _Suite]
    python_cohorts: Callable[
        [AdapterContext, list[FunctionShape], list[str], str, Callable[[Path, str], str]],
        tuple[dict[str, tuple[str, ...]], dict[str, tuple[str, ...]]],
    ]


def _required_checks(context: AdapterContext) -> tuple[CheckDef, ...]:
    return tuple(context.config.checks[name] for name in context.check.required)


def _source_groups(
    context: AdapterContext, spec: _MutationSpec, diff: shape.Diff,
) -> dict[str | None, list[str]]:
    selected, _classes = select_files(context.config, context.check, context.files, context.classes)
    paths = shape.scoped_paths([path for path in selected if not is_test_path(path)], spec, diff)
    return partition_languages(source_languages(context.root, paths, context.config, context.classes))


def _changed_functions(
    context: AdapterContext, spec: _MutationSpec, base: DiffBase, *,
    drivers: _MutationDrivers, selected: _SelectedSources,
) -> _ChangedFunctions:
    diff = shape.diff_lines(context.root, base.commit)
    historical = shape.BaseSources(context.root, base.commit)
    changed = _ChangedFunctions([], {}, {}, set())
    suites = _required_checks(context)
    for language, paths in _source_groups(context, spec, diff).items():
        if language is not None:
            sources = _LanguageSources(context, language, drivers.suites_for(context, language, suites))
            production = _production_paths(paths, sources.suites)
            if production:
                _collect_changed(
                    sources, production, historical, drivers=drivers, selection=(selected, changed),
                )
    changed.functions.sort(key=lambda function: (function.path, function.start_line))
    return changed


@dataclass(frozen=True)
class _LanguageSources:
    context: AdapterContext
    language: str
    suites: frozenset[str]


def _production_paths(paths: list[str], suites: frozenset[str]) -> list[str]:
    return [path for path in paths if not is_native_test_path(path, suites)]


def _collect_changed(
    sources: _LanguageSources,
    paths: list[str],
    historical: shape.BaseSources,
    *,
    drivers: _MutationDrivers,
    selection: tuple[_SelectedSources, _ChangedFunctions],
) -> None:
    selected, changed = selection
    read = driver(drivers.languages, "shape_facts", sources.language, lambda entry: entry.shape_facts)
    generate = driver(drivers.languages, "mutants", sources.language, lambda entry: entry.mutants)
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


def _python_checks(context: AdapterContext) -> tuple[CheckDef, ...]:
    configured = _required_checks(context) or tuple(context.config.checks.values())
    return tuple(check for check in configured if policy.suite_language(check) == PYTHON)


def _selected_test_files(context: AdapterContext) -> list[str]:
    selected: list[str] = []
    for check in _python_checks(context):
        files, _names = select_files(
            context.config, check, context.inventory_files, context.classes
        )
        selected.extend(files)
    return selected


def _discover_directory(run: tuple[str, ...]) -> str:
    for index, argument in enumerate(run[:-1]):
        if argument == "-s":
            return run[index + 1].removeprefix("./").strip("/")
    return ""


def _discover_pattern(run: tuple[str, ...]) -> str:
    for index, argument in enumerate(run[:-1]):
        if argument == "-p":
            return run[index + 1]
    return _DEFAULT_TEST_PATTERN


@runtime_checkable
class _SuiteCommand(Protocol):
    @property
    def run(self) -> tuple[str, ...]:
        ...


def _test_discovery(context: AdapterContext) -> list[tuple[str, str]]:
    discovery = []
    for check in _python_checks(context):
        spec = check.spec
        run = spec.run if isinstance(spec, _SuiteCommand) else ()
        discovery.append((_discover_directory(run), _discover_pattern(run)))
    return discovery


def _in_test_directory(relative: str, directory: str) -> bool:
    if directory in ("", "."):
        return is_test_path(relative)
    return relative == directory or relative.startswith(directory + "/")


def _matches_discovery(relative: str, discovery: list[tuple[str, str]]) -> bool:
    name = PurePosixPath(relative).name
    return any(
        fnmatchcase(name, pattern)
        and (not directory or _in_test_directory(relative, directory))
        for directory, pattern in discovery
    )


def _fallback_test_paths(context: AdapterContext) -> list[str]:
    selected = _selected_test_files(context) or context.inventory_files
    return [
        relative for relative in selected
        if is_test_path(relative)
    ]


def _matching_test_paths(
    paths: Iterable[str], discovery: list[tuple[str, str]],
) -> list[str]:
    return sorted(
        relative for relative in paths
        if SOURCE_LANGUAGE_BY_SUFFIX.get(PurePosixPath(relative).suffix) == PYTHON
        and _matches_discovery(relative, discovery)
    )


def _pytest_test_file_paths(context: AdapterContext) -> list[str]:
    return _matching_test_paths(
        _fallback_test_paths(context), [("", "test_*.py"), ("", "*_test.py")],
    )


def _test_file_paths(context: AdapterContext) -> list[str]:
    discovery = _test_discovery(context)
    directory_rules = [
        (directory, pattern) for directory, pattern in discovery if directory
    ]
    if directory_rules:
        return _matching_test_paths(context.inventory_files, directory_rules)
    return _matching_test_paths(
        _fallback_test_paths(context), discovery or [("", _DEFAULT_TEST_PATTERN)],
    )


def _copy_directory(copy_root: Path, name: str) -> Path:
    path = copy_root / name
    path.mkdir(parents=True, exist_ok=True)
    return path


def _inherited_path(source_root: Path, copy_root: Path) -> str:
    """PATH, absolute, with each entry inside SOURCE_ROOT moved into COPY_ROOT."""
    source = Path(os.path.realpath(source_root))
    copy = Path(os.path.realpath(copy_root))
    entries = []
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        resolved = Path(os.path.realpath(entry))
        if resolved.is_relative_to(source):
            entries.append(str(copy / resolved.relative_to(source)))
        else:
            entries.append(str(resolved))
    return os.pathsep.join(entries)


def _environment(source_root: Path, copy_root: Path) -> dict[str, str]:
    """The allowlisted environment for a test running inside the copy."""
    environment = {
        name: value for name, value in (
            ("LANG", os.getenv("LANG")), ("LC_ALL", os.getenv("LC_ALL")),
        ) if value is not None
    }
    if "PATH" in os.environ:
        environment["PATH"] = _inherited_path(source_root, copy_root)
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    environment["PWD"] = str(copy_root)
    workspace = copy_root.with_name(f"{copy_root.name}-environment")
    environment["HOME"] = str(_copy_directory(workspace, "home"))
    environment["TMPDIR"] = str(_copy_directory(workspace, "tmp"))
    return environment


_UNITTEST_DISCOVERY = """import os
import sys
import unittest

sys.path.insert(0, os.getcwd())
unittest.main(module=None)
"""


def _discover_argv(relative: str, tools_dir: Path) -> list[str]:
    path = PurePosixPath(relative)
    start = path.parent.as_posix() or "."
    return [
        sys.executable, "-I", "-B", *python_tool_args(tools_dir), "-c", _UNITTEST_DISCOVERY, "discover",
        "-s", start, "-p", path.name,
    ]


def _budget_result(argv: list[str]) -> RunResult:
    return RunResult(
        argv=tuple(argv), execution=_BUDGET_EXECUTION, returncode=None, timed_out=True
    )


def _run_one_test(
    source_root: Path, copy_root: Path, relative: str, deadline: float,
    tools_dir: Path,
) -> RunResult:
    argv = _discover_argv(relative, tools_dir)
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return _budget_result(argv)
    return run(
        argv, cwd=copy_root, env=_environment(source_root, copy_root),
        limits=RunLimits(budget_seconds=remaining),
    )


def _first_failure(
    failure: RunResult | None, result: RunResult
) -> RunResult | None:
    if failure is not None:
        return failure
    return result if result.returncode != 0 else None


def _result_or_failure(
    result: RunResult, failure: RunResult | None
) -> RunResult:
    return failure if failure is not None else result


def _run_unittest(
    source_root: Path, copy_root: Path, tests: tuple[str, ...], seconds: float,
    tools_dir: Path,
) -> RunResult:
    assert tests
    deadline = time.monotonic() + seconds
    failure: RunResult | None = None
    for relative in tests:
        result = _run_one_test(source_root, copy_root, relative, deadline, tools_dir)
        if not execution_outcome(result.execution).completed:
            return result
        failure = _first_failure(failure, result)
    return _result_or_failure(result, failure)


@dataclass(frozen=True)
class _PytestEvidence:
    collected: tuple[str, ...]
    executed: tuple[str, ...]
    assertions: tuple[str, ...]


def _pytest_names(receipt: RawTable, key: str) -> tuple[str, ...]:
    values = receipt.get(key)
    if not isinstance(values, list) or not all(isinstance(value, str) for value in values):
        raise ValueError(f"invalid {key} in pytest evidence")
    if len(set(values)) != len(values):
        raise ValueError(f"duplicate {key} in pytest evidence")
    return tuple(sorted(values))


def _read_pytest_evidence(report: Path, returncode: int | None) -> _PytestEvidence:
    receipt = load_json(report.read_text(encoding="utf-8"))
    if not isinstance(receipt, dict):
        raise ValueError("invalid pytest evidence")
    errors = _pytest_names(dict(receipt), "errors")
    if errors:
        raise ValueError("; ".join(errors[:3]))
    cohorts = {key: _pytest_names(dict(receipt), key) for key in _PytestEvidence.__annotations__}
    evidence = _PytestEvidence(**cohorts)
    _validate_pytest_evidence(evidence, returncode)
    return evidence


def _validate_pytest_evidence(evidence: _PytestEvidence, returncode: int | None) -> None:
    if not evidence.executed:
        raise ValueError("pytest executed zero selected tests")
    if not set(evidence.assertions) <= set(evidence.executed) <= set(evidence.collected):
        raise ValueError("inconsistent collection and execution in pytest evidence")
    if returncode != int(bool(evidence.assertions)):
        raise ValueError(f"pytest exited {returncode} without a verified test outcome")


def _run_pytest(
    tests: tuple[str, ...],
    target: str,
    *,
    stage: str,
    session: _PytestSession,
) -> _PytestEvidence | None:
    copy_root = session.copy_root
    script = Path(__file__).resolve().with_name("pytest_mutation_run.py")
    report = copy_root.with_suffix(".pytest.json")
    result = run(
        [
            sys.executable, "-I", "-B", *python_tool_args(session.tools_dir),
            str(script), str(session.source_root),
            str(report), target, json.dumps(session.import_roots), *tests,
        ],
        cwd=copy_root, env=_environment(session.source_root, copy_root),
        limits=RunLimits(budget_seconds=session.seconds),
    )
    subject = f"mutation: pytest {stage} for {target}"
    return _pytest_result(result, report, subject, session.seconds, total_budget_cut=session.total_budget_cut)


def _pytest_result(
    result: RunResult, report: Path, subject: str, seconds: float, *, total_budget_cut: bool,
) -> _PytestEvidence | None:
    execution = execution_outcome(result.execution)
    if execution.budget:
        if total_budget_cut:
            return None
        raise GateError(f"{subject} timed out after {seconds:g} s")
    if not execution.completed:
        raise GateError(f"{subject} could not complete: {result.error or result.execution}")
    return _verify_pytest_report(result, report, subject)


def _verify_pytest_report(result: RunResult, report: Path, subject: str) -> _PytestEvidence:
    try:
        return _read_pytest_evidence(report, result.returncode)
    except (OSError, ValueError) as error:
        detail = result.stderr_text.strip() or result.stdout_text.strip()
        raise GateError(f"{subject} could not be verified: {error}\n{detail[-2000:]}") from error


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
    originals: dict[tuple[str, tuple[str, ...]], bool | _PytestEvidence] = field(default_factory=dict)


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


def _baseline_passed(
    function: FunctionShape, result: RunResult,
    allowance: float, mutant_seconds: int,
) -> bool:
    """Whether the baseline passed, was cut by the budget, or was an error."""
    if _passed(result):
        return True
    execution = execution_outcome(result.execution)
    if execution.error:
        raise GateError(
            f"mutation: the original tests for {function.identity} "
            f"could not run in the allowlisted mutation environment: "
            f"{result.error}"
        )
    if execution.budget and allowance < mutant_seconds:
        return False
    detail = result.stderr_text.strip() or result.stdout_text.strip()
    raise GateError(
        f"mutation: the original tests do not pass for "
        f"{function.identity} in the allowlisted mutation environment "
        f"within {allowance:g} s: {detail[-2000:]}"
    )


def _run_required(
    suite: _Suite, copy_root: Path, allowance: float, *, session: _BaselineSession | _MutationSession,
) -> RunResult:
    return run(
        list(suite.command), cwd=copy_root,
        env=_environment(session.root, copy_root),
        limits=RunLimits(budget_seconds=allowance),
    )


def _required_outcome(suite: _Suite, function: FunctionShape, result: RunResult) -> str:
    outcome = _outcome(result, function)
    if outcome != "timed out" and not _suite_verified(suite, result):
        detail = result.stderr_text.strip() or result.stdout_text.strip()
        raise GateError(f"mutation: tests could not run for {function.identity}: {detail[-2000:]}")
    return outcome


def _suite_verified(suite: _Suite, result: RunResult) -> bool:
    exit_ok = suite.failure_exit is None or result.returncode in (0, suite.failure_exit)
    return exit_ok and (suite.verified is None or suite.verified(result))


def _baseline(
    function: FunctionShape,
    tests: tuple[str, ...],
    copies: _Copies,
    number: int,
    *,
    session: _BaselineSession,
) -> bool | _PytestEvidence:
    spec = session.spec
    if _remaining(session.start, spec) <= 0:
        return False
    copy_root = _fresh_copy(copies.source, copies.directory, number)
    remaining = _remaining(session.start, spec)
    if remaining <= 0:
        return False
    allowance = min(spec.mutant_seconds, remaining)
    if session.suite is None and spec.test_runner == "pytest":
        return _pytest_baseline(function, tests, copy_root, allowance, session=session)
    return _baseline_suite(function, tests, copy_root, allowance, session=session)


def _baseline_suite(
    function: FunctionShape,
    tests: tuple[str, ...],
    copy_root: Path,
    allowance: float,
    *,
    session: _BaselineSession,
) -> bool:
    suite = session.suite
    result = (
        _run_required(suite, copy_root, allowance, session=session) if suite is not None
        else _run_unittest(session.root, copy_root, tests, allowance, session.tools_dir)
    )
    if not _baseline_passed(function, result, allowance, session.spec.mutant_seconds):
        return False
    if suite is not None and not _suite_verified(suite, result):
        raise GateError(f"mutation: no completed tests in the original suite for {function.identity}")
    return _remaining(session.start, session.spec) > 0


def _pytest_baseline(
    function: FunctionShape,
    tests: tuple[str, ...],
    copy_root: Path,
    allowance: float,
    *,
    session: _BaselineSession,
) -> bool | _PytestEvidence:
    spec = session.spec
    evidence = _run_pytest(
        tests,
        function.path,
        stage="original tests",
        session=_PytestSession(
            source_root=session.root,
            copy_root=copy_root,
            seconds=allowance,
            tools_dir=session.tools_dir,
            total_budget_cut=allowance < spec.mutant_seconds,
            import_roots=spec.import_roots,
        ),
    )
    if evidence is None:
        return False
    if evidence.assertions:
        raise GateError(
            f"mutation: pytest original tests for {function.identity} failed: "
            + ", ".join(evidence.assertions[:3])
        )
    return evidence if _remaining(session.start, spec) > 0 else False


def _original_baseline(
    function: FunctionShape,
    tests: tuple[str, ...],
    copies: _Copies,
    numbers: list[int],
    *,
    session: _BaselineSession,
) -> bool | _PytestEvidence:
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
    if isinstance(baseline, _PytestEvidence) or (session.suite is not None and baseline):
        copies.originals[key] = baseline
    return baseline


def _outcome(result: RunResult, function: FunctionShape) -> str:
    execution = execution_outcome(result.execution)
    if execution.budget:
        return "timed out"
    if execution.error:
        raise GateError(
            f"mutation: the mutant run for {function.identity} failed: "
            f"{result.error}"
        )
    return "survived" if result.returncode == 0 else "killed"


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
        if _remaining(session.start, session.spec) <= 0:
            return None
        return _reach_evidence(function, result, marker)


def _reach_evidence(function: FunctionShape, result: RunResult, marker: Path) -> bool:
    reached = marker.is_file()
    execution = execution_outcome(result.execution)
    if execution.error or (execution.budget and not reached):
        detail = result.error or result.execution
        raise GateError(f"mutation: could not check test references for {function.identity}: {detail}")
    return reached


def _run_mutant(
    function: FunctionShape,
    mutation: Mutation,
    tests: tuple[str, ...],
    *,
    baseline: bool | _PytestEvidence = True,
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
    outcome = _mutant_outcome(function, tests, allowance, baseline=baseline, run=(session, copy_root))
    over_budget = outcome == "timed out" and allowance < spec.mutant_seconds
    return outcome, over_budget or _remaining(start, spec) <= 0


def _mutant_outcome(
    function: FunctionShape,
    tests: tuple[str, ...],
    allowance: float,
    *,
    baseline: bool | _PytestEvidence,
    run: tuple[_MutationSession, Path],
) -> str:
    session, copy_root = run
    if session.suite is not None:
        result = _run_required(session.suite, copy_root, allowance, session=session)
        return _required_outcome(session.suite, function, result)
    spec = session.spec
    if spec.test_runner != "pytest":
        result = _run_unittest(session.root, copy_root, tests, allowance, session.tools_dir)
        return _outcome(result, function)
    evidence = _run_pytest(
        tests,
        function.path,
        stage="mutant run",
        session=_PytestSession(
            source_root=session.root,
            copy_root=copy_root,
            seconds=allowance,
            tools_dir=session.tools_dir,
            total_budget_cut=allowance < spec.mutant_seconds,
            import_roots=spec.import_roots,
        ),
    )
    return _pytest_outcome(function, baseline=baseline, evidence=evidence)


def _pytest_outcome(
    function: FunctionShape, *, baseline: bool | _PytestEvidence,
    evidence: _PytestEvidence | None,
) -> str:
    assert isinstance(baseline, _PytestEvidence)
    if evidence is None:
        return "timed out"
    if (evidence.collected, evidence.executed) != (baseline.collected, baseline.executed):
        raise GateError(
            f"mutation: pytest mutant run for {function.identity} "
            "collected or executed different tests from the original"
        )
    return "killed" if evidence.assertions else "survived"


@dataclass(frozen=True, kw_only=True)
class _FallbackCohorts:
    baseline: bool | _PytestEvidence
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
        session=_BaselineSession(
            root=session.root, spec=session.spec, start=session.start, tools_dir=session.tools_dir
        ),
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
    baseline: bool | _PytestEvidence = True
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
        session=_BaselineSession(
            root=session.root, spec=session.spec, start=session.start, tools_dir=session.tools_dir,
            suite=session.suite,
        ),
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
                freeze=selection.suite is not None or spec.test_runner == "pytest",
            ),
        )
        records, findings, unfinished = _measure_functions(
            selection, session=_MutationSession(
                spec=spec, start=start, root=context.root, copies=copies, numbers=[0], tools_dir=tools_dir,
            ),
        )
    return records, findings, _unfinished_after_cleanup(selection.functions, unfinished, start, spec)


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
    return _run_function(
        function,
        source,
        generate=selection.drivers[function.path],
        session=replace(
            session, source=source,
            suite=selection.suite if function.path in selection.native_paths else None,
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
    ratchet, failure = evaluate_ratchet(
        measurement.findings, [], check, context.prefix, measurement.measured
    )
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


def _python_cohorts(
    context: AdapterContext, functions: list[FunctionShape], selected: _SelectedSources,
    *, drivers: _MutationDrivers, spec: _MutationSpec,
) -> tuple[dict[str, tuple[str, ...]], dict[str, tuple[str, ...]], list[str]]:
    if not functions:
        return {}, {}, []
    test_files = (
        _pytest_test_file_paths(context) if spec.test_runner == "pytest" else _test_file_paths(context)
    )
    tests, preferred = drivers.python_cohorts(context, functions, test_files, spec.test_runner, selected.read)
    return tests, preferred, test_files


def _native_suite(
    context: AdapterContext, functions: list[FunctionShape], source_kinds: Mapping[str, str],
    required: tuple[CheckDef, ...], *, drivers: _MutationDrivers,
) -> _Suite | None:
    if any(source_kinds[function.path] == LISP for function in functions):
        _require_ert(context, required, drivers.languages[LISP].suite)
    return drivers.suite_for(context, required[0]) if functions and required else None


def _require_ert(context: AdapterContext, required: tuple[CheckDef, ...], ert: SuiteDriver | None) -> None:
    if ert is None or not required or policy.suite_language(required[0]) != LISP:
        raise GateError(
            f"check {context.check.id}: Emacs Lisp mutation requires a tests check with a lisp runner",
        )


def _select_mutations(
    context: AdapterContext, spec: _MutationSpec, base: DiffBase, *, drivers: _MutationDrivers,
) -> tuple[_MutationInputs, list[str]]:
    mark_step("mutation selection")
    selected = _SelectedSources()
    changed = _changed_functions(context, spec, base, drivers=drivers, selected=selected)
    python, native = _suite_functions(changed)
    tests, preferred, test_files = _python_cohorts(context, python, selected, drivers=drivers, spec=spec)
    suite = _native_suite(context, native, changed.languages, _required_checks(context), drivers=drivers)
    native_files = suite.files if suite else ()
    tests.update(dict.fromkeys((function.identity for function in native), native_files))
    inputs = _MutationInputs(
        functions=changed.functions, tests=tests, preferred=preferred, selected=selected.contents,
        drivers=changed.drivers, suite=suite, native_paths=frozenset(function.path for function in native),
        referenced=frozenset(changed.referenced),
    )
    return inputs, sorted(set(test_files).union(native_files))


def _suite_functions(changed: _ChangedFunctions) -> tuple[list[FunctionShape], list[FunctionShape]]:
    python: list[FunctionShape] = []
    native: list[FunctionShape] = []
    for function in changed.functions:
        target = python if changed.languages[function.path] == PYTHON else native
        target.append(function)
    return python, native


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
            context, original_spec, base, drivers=_mutation_drivers(context.language_drivers),
        )
        mark_step("mutation execution")
        spec = replace(original_spec, import_roots=context.config.python_import_roots)
        records, findings, unfinished = _measure(context, spec, start, selection=selection)
        findings.extend(
            _over_budget_finding(function, original_spec)
            for function in unfinished
        )
    except (GateError, OSError, ValueError, SyntaxError) as error:
        result = configuration_error(check, start, context.prefix, error)
        result.budget_seconds = original_spec.run_seconds
        return result
    mark_step("mutation rules")
    measured = Domain.of_files(
        sorted({function.path for function in selection.functions}),
        "the measured production files",
    )
    return _mutation_result(
        context,
        check,
        start,
        measurement=_MutationSummary(
            functions=selection.functions,
            records=records,
            test_files=test_files,
            base=base,
            measured=measured,
            findings=findings,
        ),
    )


def _mutation_suite_paths(
    context: AdapterContext, language: str, required: tuple[CheckDef, ...],
) -> frozenset[str]:
    select = SHAPE_SUITE_PATHS.get(language)
    if select is None or suite_driver(context.language_drivers, language) is None:
        return frozenset()
    return frozenset(
        path for check in required if policy.suite_language(check) == language
        for path in select(context, check)
    )


def _ert_mutation_verified(result: RunResult) -> bool:
    summaries = re.findall(
        r"^Ran ([0-9]+) tests?, [0-9]+ results? as expected, ([0-9]+) unexpected",
        result.combined_text, flags=re.MULTILINE,
    )
    if not summaries:
        return False
    total, unexpected = map(int, summaries[-1])
    return total > 0 and int(unexpected > 0) == result.returncode


def _ert_mutation_suite(spec: elisp_tests.ElispTestsSpec) -> _Suite:
    load_path = tuple(argument for path in spec.load_path for argument in ("-L", path))
    return _Suite(
        (*BATCH_PREFIX, *load_path, "-l", spec.suite, "-f", "ert-run-tests-batch-and-exit"),
        (spec.suite,), failure_exit=1, verified=_ert_mutation_verified,
    )


@runtime_checkable
class _PythonSuite(Protocol):
    @property
    def run(self) -> tuple[str, ...]:
        ...


def _mutation_command_argument(argument: str, files: list[str]) -> Iterable[str]:
    if command.is_files_argument(argument):
        return (f"./{name}" if name.startswith("-") else name for name in files)
    if match := re.fullmatch(r"\{tool:([^{}]+)\}", argument):
        return (str(tool_binary(match[1])),)
    return (argument,)


def _python_mutation_argv(root: Path, run: tuple[str, ...]) -> tuple[str, ...]:
    prefix = (sys.executable, "-I", "-B", *python_tool_args(tool_cache_dir().resolve()))
    parts = {"{python}": prefix, "{python-prefix}": (json.dumps(prefix),)}
    argv = tuple(arg for token in run for arg in parts.get(token, (token,)))
    if _uses_unittest_shards(root, run):
        return (*argv, "--workers", str(default_workers()), "--python-prefix", json.dumps(prefix))
    return argv


def _uses_unittest_shards(root: Path, run: tuple[str, ...]) -> bool:
    if len(run) < 2 or run[0] != "{python}":
        return False
    shard_runner = Path(__file__).with_name("test_shards.py")
    try:
        return (root / run[1]).samefile(shard_runner)
    except OSError:
        return False


def _required_mutation_command(context: AdapterContext, check: CheckDef, files: list[str]) -> tuple[str, ...]:
    spec = check.spec
    if isinstance(spec, command.CommandSpec):
        expand = partial(_mutation_command_argument, files=files)
        return tuple(itertools.chain.from_iterable(map(expand, spec.run)))
    language = policy.suite_language(check)
    if language == PYTHON and isinstance(spec, _PythonSuite):
        return _python_mutation_argv(context.root, spec.run)
    runner = f" with runner {language}" if language is not None else ""
    raise GateError(f"check {check.id}: test adapter {check.adapter!r}{runner} has no mutation runner")


def _required_mutation_suite(context: AdapterContext, check: CheckDef) -> _Suite:
    if policy.suite_language(check) == LISP:
        assert isinstance(check.spec, elisp_tests.ElispTestsSpec)
        return _ert_mutation_suite(check.spec)
    selected, _names = select_files(context.config, check, context.inventory_files, context.classes)
    tests = tuple(path for path in selected if languages.is_test_path(path))
    return _Suite(_required_mutation_command(context, check, selected), tests or (check.id,))


def _mutation_drivers(registry: LanguageRegistry) -> _MutationDrivers:
    return _MutationDrivers(
        language_records(registry), _mutation_suite_paths, _required_mutation_suite,
        python_lang.mutation_test_cohorts,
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
)
