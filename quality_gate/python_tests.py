"""Run Python tests under coverage and translate unittest evidence."""
from __future__ import annotations

import json
import os
import re
import shutil
import sys
import time
import unittest
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import TypedDict, TypeGuard

from . import output_patterns, policy, resources, test_results, test_shards as test_shards
from .coverage_tool import (
    combine_coverage,
    coverage_config_path,
    coverage_config_text,
    registry_dir,
    write_coverage_config,
)
from .files import MeasurementUnavailableError
from .gate_result import (
    AdapterContext, CheckResult, _tests_result,
)
from .json_input import load_json
from .policy import (
    DEFAULT_TESTS_BUDGET_SECONDS,
    CheckDef,
    GateError as GateError,
    UnsupportedError,
    UsageError,
    _config_error,
    _integer,
)
from .runner import Diagnostics, RunResult, default_workers, mark_step, run as run
from .test_results import _finish_temporary, _temporary_reason, _temporary_test_directory
from .tools import installed_tool


type SuiteEvidence = test_results.SuiteEvidence
type UnittestEvidence = test_results.UnittestEvidence


@dataclass(frozen=True)
class PythonTestsSpec:
    run: tuple[str, ...]
    tests_pattern: str
    tests_pattern_re: re.Pattern[str]
    skipped_pattern: str | None
    skipped_pattern_re: re.Pattern[str] | None
    budget_seconds: int


def _parse_python_tests(
    raw: dict[str, object], path: Path, full_key: str
) -> PythonTestsSpec:
    run = policy._argv_list(raw, "run", path, f"{full_key}.run")
    if not run:
        raise _config_error(
            path, f"{full_key}.run", "a non-empty argument list", "an empty list"
        )
    pattern_text, pattern, skipped_pattern_text, skipped_pattern = output_patterns._test_patterns(
        raw, path, full_key
    )
    if pattern_text is None or pattern is None:
        raise _config_error(
            path,
            f"{full_key}.tests_pattern",
            "a regular expression with one capture group",
            "missing",
        )
    budget = _integer(
        raw,
        "budget_seconds",
        path,
        f"{full_key}.budget_seconds",
        default=DEFAULT_TESTS_BUDGET_SECONDS,
        minimum=1,
    )
    return PythonTestsSpec(
        tuple(run),
        pattern_text,
        pattern,
        skipped_pattern_text,
        skipped_pattern,
        budget,
    )


def coverage_prefix_values(root: Path, data_dir: Path) -> list[str]:
    """The coverage command and QG_PYTHON value before creating its files."""
    tool, installation = installed_tool("coverage")
    runner = Path(__file__).with_name("covrun.py")
    return [
        sys.executable,
        "-I",
        str(runner),
        str(data_dir),
        str(root),
        str(installation),
        tool.version,
        tool.payload_sha256,
        str(coverage_config_path(data_dir)),
        str(registry_dir(data_dir)),
    ]


def coverage_prefix(root: Path, data_dir: Path) -> list[str]:
    """The in-place expansion of {python} and the value exported as QG_PYTHON."""
    write_coverage_config(data_dir, root)
    return coverage_prefix_values(root, data_dir)


def expand_run(run: tuple[str, ...], prefix: list[str]) -> list[str]:
    expanded: list[str] = []
    for argument in run:
        if argument == "{python}":
            expanded.extend(prefix)
        else:
            expanded.append(argument)
    return expanded


def _uses_shard_runner(root: Path, command: tuple[str, ...]) -> bool:
    if len(command) < 2 or command[0] != "{python}":
        return False
    try:
        return (root / command[1]).samefile(Path(__file__).with_name("test_shards.py"))
    except OSError:
        return False


def _refuse_worker_options(arguments: tuple[str, ...]) -> None:
    for argument, following in zip(arguments, (*arguments[1:], None), strict=False):
        option, equals, inline = argument.partition("=")
        if option in ("-j", "--workers"):
            value = inline if equals else following
        elif argument.startswith("-j"):
            option, value = "-j", argument[2:]
        else:
            continue
        detail = "without a value" if value is None else repr(value)
        raise UsageError(f"{option} {detail}: the adapter supplies the worker count")


def _test_command(
    root: Path, argv: tuple[str, ...], data_dir: Path, *, trusted: bool = False,
) -> tuple[tuple[str, ...], Path | None]:
    if trusted and argv[:2] == ("{python}", "quality_gate/test_shards.py"):
        bundled_runner = Path(__file__).with_name("test_shards.py")
        argv = (argv[0], str(bundled_runner), *argv[2:])
    elif not _uses_shard_runner(root, argv):
        return argv, None
    _refuse_worker_options(argv[2:])
    report = data_dir / "test-results.json"
    return (*argv, "--result-report", str(report), "--workers", str(default_workers())), report


class _UnittestReport(TypedDict):
    ids: list[str]
    records: list[list[object]]
    fixtures: list[Sequence[str]]


def _read_result_report(path: Path) -> _UnittestReport:
    try:
        document = load_json(path.read_text(encoding="utf-8"))
        if not _validate_result_document(document):
            raise ValueError("expected only the ids, records and fixtures keys")
    except FileNotFoundError as error:
        raise ValueError(f"{path}: test result report is missing") from error
    except (OSError, ValueError, RecursionError, test_shards.ShardError) as error:
        raise ValueError(f"{path}: invalid test result report: {error}") from error
    return document


def _validate_result_document(document: object) -> TypeGuard[_UnittestReport]:
    if not isinstance(document, dict) or set(document) != {"ids", "records", "fixtures"}:
        return False
    ids = document["ids"]
    if not test_shards._valid_ids(ids):
        raise ValueError("expected a discovery ID list of strings")
    test_shards._validate_records(ids, range(len(ids)), document["records"], document["fixtures"])
    return True


def _unittest_outcome(native: str) -> str:
    if native == "blocked":
        return "not run"
    if native == "error":
        return "errored"
    if native in test_shards.FAILED_OUTCOMES:
        return "failed"
    if test_shards.FIXTURE_OUTCOMES.get(native, native) == "skipped":
        return "skipped"
    return "passed"


def _unittest_record(
    name: str, native: str, duration: float | None, text: str | None, position: int | None = None,
    boundary: resources.Boundary | None = None, *, worker_pid: int | None = None,
) -> test_results.TestRecord:
    outcome = test_results.Outcome(_unittest_outcome(native))
    return test_results.TestRecord(name, outcome, duration, text, native,
                                   position, boundary=boundary, worker_pid=worker_pid)


def _fixture_worker(worker_pid: object, started_at: object, ended_at: object) -> int:
    resources.validate_worker_pid(worker_pid)
    for field, value in (("started_at", started_at), ("ended_at", ended_at)):
        if value is not None:
            raise ValueError(f"{field}: expected null for a fixture-prevented test, got {value!r}")
    assert isinstance(worker_pid, int)
    return worker_pid


def _unittest_terminal_record(native: list[object]) -> test_results.TestRecord:
    position = test_shards._record_position(native)
    _, name, outcome, events, duration, fixture, worker_pid, started_at, ended_at = native
    assert isinstance(name, str) and isinstance(outcome, str)
    try:
        if fixture is not None:
            pid = _fixture_worker(worker_pid, started_at, ended_at)
            return _unittest_record(name, outcome, None, "", position, worker_pid=pid)
        interval = resources.boundary(worker_pid, started_at, ended_at)
    except ValueError as error:
        raise ValueError(f"position {position + 1} ({name!r}): {error}") from error
    assert test_shards._valid_events(events, test_shards.EVENT_OUTCOMES)
    assert type(duration) is int or type(duration) is float
    return _unittest_record(name, outcome, duration, "\n".join(event[2] for event in events),
                            position, interval)


def _unittest_records(document: _UnittestReport) -> list[test_results.TestRecord]:
    records = [_unittest_terminal_record(native) for native in document["records"]]
    records.extend(_unittest_record(name, native, None, text) for name, native, text in document["fixtures"])
    return records


def _result_report(path: Path | None) -> test_results.UnittestEvidence:
    if path is None:
        return None, None
    try:
        report = _read_result_report(path)
    except ValueError as error:
        return None, str(error)
    try:
        return _unittest_records(report), None
    except ValueError as error:
        return None, f"{path}: invalid test result report: {error}"


def _tests_summary(
    check: CheckDef,
    spec: PythonTestsSpec,
    start: float,
    prefix: str,
    combined: str,
    diagnostics: Diagnostics,
    deadline: float,
) -> test_results.PythonSummary:
    matches, evaluation = output_patterns._pattern_matches(
        output_patterns._command_patterns(spec),
        combined,
        max(0.0, deadline - time.monotonic()),
    )
    if matches is None:
        if evaluation is not None and evaluation.execution == "budget":
            reason = "test summary matching exceeded the remaining budget"
            return (
                None,
                None,
                reason,
                _tests_result(
                    check,
                    spec,
                    start,
                    prefix,
                    reason,
                    execution="budget",
                    diagnostics=diagnostics,
                    report=False,
                ),
            )
        reason = "test summary matching failed"
        return (
            None,
            None,
            reason,
            _tests_result(
                check,
                spec,
                start,
                prefix,
                reason,
                outcome="error",
                execution="error",
                diagnostics=diagnostics,
                report=False,
            ),
        )
    mark_step("test count analysis")
    ran, skipped, error = output_patterns.summarize_matches(
        spec, matches.get("tests", []), matches.get("skipped", []),
    )
    return ran, skipped, error, None


def _test_environment(python_prefix: list[str]) -> dict[str, str]:
    environment = os.environ.copy()
    for name in list(environment):
        if name.startswith("COVERAGE_") and name != "COVERAGE_CORE":
            del environment[name]
    environment["QG_PYTHON"] = json.dumps(python_prefix)
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    return environment


def _combine_tests_evidence(
    check: CheckDef,
    spec: PythonTestsSpec,
    start: float,
    prefix: str,
    settings: str,
    data_dir: Path,
    combined_file: Path,
    diagnostics: Diagnostics,
) -> CheckResult | None:
    try:
        mark_step("coverage combination")
        combine_coverage(data_dir, combined_file, settings)
    except (UnsupportedError, GateError) as error:
        return _tests_result(
            check,
            spec,
            start,
            prefix,
            f"coverage combination failed: {error}",
            outcome="unsupported",
            diagnostics=diagnostics,
            report=False,
        )
    return None


def _tests_setup(
    root: Path,
    check: CheckDef,
    spec: PythonTestsSpec,
    start: float,
    prefix: str,
    evidence_dir: Path,
) -> tuple[Path, list[str]] | CheckResult:
    data_dir = evidence_dir / "data"
    try:
        data_dir.mkdir()
        mark_step("coverage setup")
        python_prefix = coverage_prefix(root, data_dir)
    except UnsupportedError as error:
        return _tests_result(
            check,
            spec,
            start,
            prefix,
            str(error),
            outcome="unsupported",
            execution="error",
            diagnostics=Diagnostics(error=str(error)),
        )
    except UsageError as error:
        return _tests_result(
            check, spec, start, prefix, str(error),
            outcome="error", execution="error",
            diagnostics=Diagnostics(error=str(error)),
            configuration_error=True,
        )
    except OSError as error:
        message = f"cannot create coverage data directory: {error}"
        return _tests_result(
            check,
            spec,
            start,
            prefix,
            message,
            outcome="error",
            execution="error",
            diagnostics=Diagnostics(error=message),
        )
    return data_dir, python_prefix


def _tests_evidence(
    check: CheckDef,
    spec: PythonTestsSpec,
    start: float,
    prefix: str,
    evidence_dir: Path,
    root: Path,
    data_dir: Path,
    diagnostics: Diagnostics,
) -> test_results.CoverageEvidence | CheckResult:
    from .coverage_tool import _coverage_config_problem

    settings = coverage_config_text(root)
    mark_step("coverage configuration validation")
    problem = _coverage_config_problem(data_dir, settings)
    if problem is not None:
        return _tests_result(
            check,
            spec,
            start,
            prefix,
            problem,
            outcome="error",
            execution="error",
            diagnostics=Diagnostics(error=problem),
            configuration_error=True,
            report=False,
        )
    combined_file = evidence_dir / "combined" / ".coverage"
    config_file = coverage_config_path(data_dir)
    failure = _combine_tests_evidence(
        check,
        spec,
        start,
        prefix,
        settings,
        data_dir,
        combined_file,
        diagnostics,
    )
    if failure is not None:
        return failure
    return test_results.CoverageEvidence(combined_file, config_file, settings)


type _Translator = Callable[[Path | None], test_results.UnittestEvidence]


def _run_python_tests(context: AdapterContext, *, translate: _Translator) -> CheckResult:
    sampler = resources.Sampler()
    result = _run_suite(context, sampler, translate)
    return test_results.report_resources(context, result, sampler)


def _run_suite(context: AdapterContext, sampler: resources.Sampler, translate: _Translator) -> CheckResult:
    root, check, prefix = context.root, context.check, context.prefix
    spec = check.spec
    assert isinstance(spec, PythonTestsSpec)
    start = time.monotonic()
    deadline = start + spec.budget_seconds
    evidence_dir = context.evidence_dir
    try:
        argv, result_report = _test_command(
            root, spec.run, evidence_dir / "data", trusted=context.config.trusted_policy,
        )
    except (OSError, UsageError) as error:
        reason = f"checks.{check.id}.run: {error}"
        return _tests_result(
            check, spec, start, prefix, reason, outcome="error", execution="error",
            diagnostics=Diagnostics(error=reason), configuration_error=True,
        )
    if result_report is not None:
        sampler.worker_argument = b"--worker"
    setup = _tests_setup(root, check, spec, start, prefix, evidence_dir)
    if isinstance(setup, CheckResult):
        return setup
    data_dir, python_prefix = setup
    command = expand_run(argv, python_prefix)
    environment = _test_environment(python_prefix)
    temporary = _temporary_test_directory()
    environment["TMPDIR"] = str(temporary)
    mark_step("test command")
    try:
        with sampler:
            run_result = run(
                command,
                cwd=root,
                env=environment,
                budget_seconds=max(0.0, deadline - time.monotonic()),
            )
    finally:
        temporary_paths = _finish_temporary(temporary)
    temporary_reason = _temporary_reason(temporary_paths)

    return _finish_python_tests(
        context, run_result, start, deadline, data_dir, result_report, temporary_reason, sampler,
        translate=translate,
    )


def _finish_python_tests(context: AdapterContext, child: RunResult, start: float, deadline: float,
                         data_dir: Path, report: Path | None, temporary_reason: str | None,
                         sampler: resources.Sampler | None = None, *,
                         translate: _Translator = _result_report) -> CheckResult:
    check, prefix = context.check, context.prefix
    spec = check.spec
    assert isinstance(spec, PythonTestsSpec)
    diagnostics = child.diagnostics()
    return test_results.finish_python(
        context, start, child, report, temporary_reason,
        sampler=sampler,
        translator=translate,
        read_summary=partial(
            _tests_summary, check, spec, start, prefix, child.combined_text, diagnostics, deadline,
        ),
        collect_coverage=lambda: _tests_evidence(
            check, spec, start, prefix, context.evidence_dir,
            context.root, data_dir, diagnostics,
        ),
    )


def _python_executable(launcher: str) -> str:
    if launcher == "{python}":
        return sys.executable
    if re.fullmatch(r"python(?:3(?:\.\d+)?)?", Path(launcher).name):
        return launcher
    raise MeasurementUnavailableError(f"unsupported Python suite launcher: {launcher!r}")


def _pytest_executable(root: Path, launcher: str) -> str:
    command = root / launcher if "/" in launcher else launcher
    selected = shutil.which(command)
    if selected is None:
        raise MeasurementUnavailableError(f"pytest command is missing: {launcher!r}")
    executable = Path(selected).with_name("python")
    return str(executable) if executable.is_file() else sys.executable


def _known_sharder(root: Path, script: str) -> bool:
    return (script == "quality_gate/test_shards.py"
            or (root / script).resolve() == Path(test_shards.__file__).resolve())


def _probe_command(root: Path, argv: tuple[str, ...]) -> tuple[str, str, tuple[str, ...]]:
    launcher, *arguments = argv
    if Path(launcher).name in {"pytest", "py.test"}:
        return _pytest_executable(root, launcher), "pytest", tuple(arguments)
    executable = _python_executable(launcher)
    while arguments[:1] in (["-I"], ["-B"], ["-u"]):
        arguments.pop(0)
    if arguments[:2] in (["-m", unittest.__name__], ["-m", "pytest"]):
        return executable, arguments[1], tuple(arguments[2:])
    if arguments and _known_sharder(root, arguments[0]):
        return executable, "shards", tuple(arguments[1:])
    raise MeasurementUnavailableError(f"expected unittest, test_shards.py or pytest: {argv!r}")


def probe_suite(
    root: Path, spec: object, directory: Path, selection: dict[str, str] | None,
) -> test_results.SuiteEvidence:
    assert isinstance(spec, PythonTestsSpec)
    executable, kind, arguments = _probe_command(root, spec.run)
    script = Path(__file__).resolve().with_name("suite_probe.py")
    report = directory / "result.json"
    request = directory / "request.json"
    request.write_text(json.dumps(selection), encoding="utf-8")
    python = [executable, "-I", "-B"]
    environment = _test_environment(python)
    temporary = _temporary_test_directory()
    environment["TMPDIR"] = str(temporary)
    try:
        child = run(
            [*python, str(script), kind, str(request), str(report), *arguments],
            cwd=root, env=environment, budget_seconds=spec.budget_seconds,
        )
    finally:
        _finish_temporary(temporary)
    return test_results.read_suite_evidence(report, child)
