"""Run Python tests under coverage and translate unittest evidence."""
from __future__ import annotations

import json
import os
import re
import shutil
import sys
import time
import unittest
from collections.abc import Callable, Collection, Iterable, Sequence
from dataclasses import dataclass, replace
from functools import partial
from pathlib import Path
from typing import TypedDict, TypeGuard

from . import languages, output_patterns, policy, resources, shell_syntax, suite_probe, test_results
from . import test_shards as test_shards
from .adapter_core import AdapterContext, AdapterDescriptor, PreflightPart, deferred_measurement, spec_budget, suite_spec
from .coverage_tool import (
    combine_coverage,
    coverage_config_path,
    coverage_config_text,
    read_worker_refusals,
    registry_dir,
    reported_coverage_cores,
    write_coverage_config,
)
from .files import MeasurementUnavailableError
from .gate_result import (
    ERROR, PASS, TESTS_FIELD, CheckResult, MeasurementValue, TestEvidence, TimedCheck,
    combined_reason, tests_result,
)
from .json_input import JsonObject, array, field, load_json, mapping, optional_field
from .policy import (
    DEFAULT_TESTS_BUDGET_SECONDS,
    AdapterSpec,
    CheckDef,
    IntegerBounds,
    ParsedSpec,
    RawTable,
    UnsupportedError,
    UsageError,
    config_error,
    integer,
)
from .policy import (
    GateError as GateError,
)
from .run_state import RunState
from .runner import (
    Diagnostics, RunLimits, RunResult, default_workers, execution_outcome, mark_step, temporary_directory,
)
from .runner import run as run
from .test_map import load_test_map_parts
from .test_results import finish_temporary, read_cleanup_errors, temporary_test_directory
from .tools import installed_tool, python_tool_args, tool_cache_dir


@dataclass(frozen=True)
class _PythonTestsSpec:
    run: tuple[str, ...]
    tests_pattern: str
    tests_pattern_re: re.Pattern[str]
    skipped_pattern: str | None
    skipped_pattern_re: re.Pattern[str] | None
    budget_seconds: int
    branch: bool = False


def _parse_spec(
    raw: RawTable, path: Path, full_key: str
) -> _PythonTestsSpec:
    """Validate the suite command, count patterns and time budget for Python coverage."""
    run = policy.command_argv(raw, path, full_key)
    if not run:
        raise config_error(
            path, f"{full_key}.run", "a non-empty argument list", "an empty list"
        )
    pattern_text, pattern, skipped_pattern_text, skipped_pattern = output_patterns.test_patterns(
        raw, path, full_key
    )
    if pattern_text is None or pattern is None:
        raise config_error(
            path,
            f"{full_key}.tests_pattern",
            "a regular expression with one capture group",
            "missing",
        )
    budget = integer(
        raw,
        "budget_seconds",
        path,
        f"{full_key}.budget_seconds",
        bounds=IntegerBounds(default=DEFAULT_TESTS_BUDGET_SECONDS, minimum=1),
    )
    mode = raw.get("coverage", "line")
    if mode not in ("line", "branch"):
        raise config_error(path, f"{full_key}.coverage", "'line' or 'branch'", repr(mode))
    return _PythonTestsSpec(
        tuple(run),
        pattern_text,
        pattern,
        skipped_pattern_text,
        skipped_pattern,
        budget,
        branch=mode == "branch",
    )


def _coverage_prefix_values(root: Path, data_dir: Path) -> list[str]:
    """Build the coverage command before creating its support files."""
    tool, installation = installed_tool("coverage")
    runner = Path(__file__).with_name("covrun.py")
    return [
        sys.executable,
        "-I",
        *python_tool_args(tool_cache_dir().resolve()),
        str(runner),
        str(data_dir),
        str(root),
        str(installation),
        tool.version,
        tool.payload_sha256,
        str(coverage_config_path(data_dir)),
        str(registry_dir(data_dir)),
    ]


def _coverage_prefix(root: Path, data_dir: Path, *, branch: bool = False) -> list[str]:
    """Write the coverage configuration and return the coverage command prefix."""
    write_coverage_config(data_dir, root, branch=branch)
    return _coverage_prefix_values(root, data_dir)


def _expand_run(run: tuple[str, ...], prefix: list[str], *, shards: bool) -> list[str]:
    expanded: list[str] = []
    for argument in run:
        if argument == "{python}":
            expanded.extend(prefix)
        else:
            expanded.append(json.dumps(prefix) if argument == "{python-prefix}" else argument)
    if shards:
        expanded.extend(("--python-prefix", json.dumps(prefix)))
    return expanded


def _uses_shard_runner(root: Path, command: tuple[str, ...]) -> bool:
    if len(command) < 2 or command[0] != "{python}":
        return False
    try:
        return (root / command[1]).samefile(Path(__file__).with_name("test_shards.py"))
    except OSError:
        return False


def _refuse_selection(arguments: tuple[str, ...], *, shards: bool) -> None:
    spellings = ("--o", "--on", "--onl", "--only") if shards else ("--only",)
    for argument, following in zip(arguments, (*arguments[1:], None), strict=False):
        option, equals, inline = argument.partition("=")
        if option in spellings:
            value = inline if equals else following
            detail = "without a value" if value is None else repr(value)
            raise UsageError(f"--only {detail}: the adapter supplies the selection")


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


def _selection_args(only: str | None, affected: Path | None) -> tuple[str, ...]:
    if affected is not None:
        return (suite_probe.AFFECTED_TESTS_OPTION, str(affected))
    return ("--only", only) if only is not None else ()


def _test_command(
    root: Path, argv: tuple[str, ...], data_dir: Path, *,
    trusted: bool = False, selection: tuple[str, ...] = (),
) -> tuple[tuple[str, ...], Path | None]:
    if trusted and argv[:2] == ("{python}", "quality_gate/test_shards.py"):
        bundled_runner = Path(__file__).with_name("test_shards.py")
        argv = (argv[0], str(bundled_runner), *argv[2:])
        shards = True
    else:
        shards = _uses_shard_runner(root, argv)
    _refuse_selection(argv, shards=shards)
    if any(argument.split("=", 1)[0] == suite_probe.AFFECTED_TESTS_OPTION for argument in argv):
        raise UsageError(f"{suite_probe.AFFECTED_TESTS_OPTION}: the adapter supplies the selection")
    if not shards:
        return _instrumented_command(root, argv, data_dir, selection=selection)
    _refuse_worker_options(argv[2:])
    report = data_dir / "test-results.json"
    return (*argv, "--result-report", str(report), "--workers", str(default_workers()), *selection), report


def _instrumented_command(
    root: Path, argv: tuple[str, ...], data_dir: Path, *,
    selection: tuple[str, ...] = (),
) -> tuple[tuple[str, ...], Path | None]:
    try:
        executable, kind, arguments = _probe_command(root, argv)
    except MeasurementUnavailableError:
        return argv, None
    if kind == "unittest":
        report = data_dir / "unittest-results.json"
        script = str(Path(test_shards.__file__).resolve())
        mode = "--_qg-unittest-run"
    elif kind == suite_probe.PYTEST:
        report = data_dir / "pytest-results.json"
        script = str(Path(suite_probe.__file__).resolve())
        mode = "--_qg-pytest-run"
    else:
        return argv, None
    python = _instrumented_python(argv, executable)
    return (*python, script, mode, str(report), *selection, *arguments), report


def _instrumented_python(argv: tuple[str, ...], executable: str) -> tuple[str, ...]:
    if argv[0] == "{python}":
        return argv[:1]
    if argv[0] == executable:
        return argv[:argv.index("-m")]
    return (executable,)


class _UnittestReport(TypedDict):
    ids: list[str]
    records: list[test_shards.ReportRecord]
    fixtures: list[Sequence[str]]


def _read_result_report(path: Path, *, only: str | None = None) -> _UnittestReport:
    try:
        document = load_json(path.read_text(encoding="utf-8"))
        if not isinstance(document, dict) or not _validate_result_document(document, only=only):
            raise ValueError("expected only the ids, records and fixtures keys")
    except FileNotFoundError as error:
        raise ValueError(f"{path}: test result report is missing") from error
    except (OSError, ValueError, RecursionError) as error:
        raise ValueError(f"{path}: invalid test result report: {error}") from error
    return document


def _report_positions(ids: list[str], only: str | None) -> Sequence[int]:
    if only is None:
        return range(len(ids))
    positions = tuple(position for position, name in enumerate(ids) if name == only)
    if positions:
        return positions
    raise ValueError(f"--only {only!r}: expected a discovery ID among {len(ids)} tests")


def _validate_result_document(document: JsonObject, *, only: str | None = None) -> TypeGuard[_UnittestReport]:
    if set(document) != {"ids", "records", "fixtures"}:
        return False
    ids = document["ids"]
    if not test_shards.valid_ids(ids):
        raise ValueError("expected a discovery ID list of strings")
    test_shards.validate_records(
        document["records"], document["fixtures"],
        selection=test_shards.ExpectedOccurrences(ids=ids, expected=_report_positions(ids, only)),
    )
    return True


def _unittest_outcome(native: str) -> test_results.Outcome:
    if native == ERROR:
        return test_results.Outcome.ERRORED
    if native in test_shards.FAILED_OUTCOMES:
        return test_results.Outcome.FAILED
    fixture = test_shards.FIXTURE_OUTCOMES.get(native, native)
    if fixture == ERROR:
        return test_results.Outcome.NOT_RUN
    if fixture == test_results.Outcome.SKIPPED.value:
        return test_results.Outcome.SKIPPED
    return test_results.Outcome.PASSED


@dataclass(frozen=True, kw_only=True)
class _TestOccurrence:
    position: int | None = None
    boundary: resources.Boundary | None = None
    worker_pid: int | None = None
    cpu_seconds: float | None = None


_DEFAULT_TEST_OCCURRENCE = _TestOccurrence()


@dataclass(frozen=True, kw_only=True)
class _PythonTestStatus:
    check: CheckDef
    spec: _PythonTestsSpec
    start: float
    prefix: str


@dataclass(frozen=True, kw_only=True)
class _CollectedTestEvidence:
    deadline: float
    data_dir: Path
    report: Path | None
    temporary_reason: str | None
    sampler: resources.Sampler | None = None
    required_workers: set[str] | None = None
    affected: Path | None = None


def _unittest_record(
    name: str,
    native: str,
    duration: float | None,
    text: str | None,
    *,
    boundary_details: _TestOccurrence = _DEFAULT_TEST_OCCURRENCE,
) -> test_results.TestRecord:
    outcome = _unittest_outcome(native)
    return test_results.TestRecord(
        name,
        outcome,
        duration,
        text,
        native,
        boundary_details.position,
        boundary=boundary_details.boundary,
        worker_pid=boundary_details.worker_pid,
        cpu_seconds=boundary_details.cpu_seconds,
    )


def _fixture_worker(native: test_shards.ReportRecord) -> int:
    pid, started_at, ended_at = native[6:9]
    worker_pid = resources.worker_pid(pid)
    for label, value in (("started_at", started_at), ("ended_at", ended_at)):
        if value is not None:
            raise ValueError(f"{label}: expected null for a fixture-prevented test, got {value!r}")
    return worker_pid


def _unittest_terminal_record(native: test_shards.ReportRecord) -> test_results.TestRecord:
    position = test_shards.record_position(native)
    _, name, outcome, events, duration, fixture, worker_pid, started_at, ended_at = native[:9]
    assert isinstance(name, str) and isinstance(outcome, str)
    try:
        if fixture is not None:
            pid = _fixture_worker(native)
            return _unittest_record(
                       name,
                       outcome,
                       None,
                       "",
                       boundary_details=_TestOccurrence(position=position, worker_pid=pid))
        interval = resources.boundary(worker_pid, started_at, ended_at)
    except ValueError as error:
        raise ValueError(f"position {position + 1} ({name!r}): {error}") from error
    assert test_shards.valid_events(events, test_shards.EVENT_OUTCOMES)
    assert type(duration) is int or type(duration) is float
    return _unittest_record(
               name,
               outcome,
               duration,
               "\n".join(event[2] for event in events),
               boundary_details=_TestOccurrence(
                   position=position, boundary=interval, cpu_seconds=test_shards.record_cpu(native),
               ))


def _unittest_records(document: _UnittestReport) -> list[test_results.TestRecord]:
    records = [_unittest_terminal_record(native) for native in document["records"]]
    records.extend(_unittest_record(name, native, None, text) for name, native, text in document["fixtures"])
    return records


def result_report(path: Path | None, *, only: str | None = None) -> test_results.UnittestEvidence:
    """Validate a shard runner's JSON report before using its case evidence."""
    if path is None:
        return None, None
    try:
        report = _read_result_report(path, only=only)
    except ValueError as error:
        return None, str(error)
    try:
        return _unittest_records(report), None
    except ValueError as error:
        return None, f"{path}: invalid test result report: {error}"


def _pytest_record(
    row: JsonObject, position: int, *, workers: set[str] | None = None,
) -> test_results.TestRecord:
    label = f"pytest result {position}"
    name = field(row["id"], str, label)
    path = row.get("path")
    if not isinstance(path, str) or "\x00" in path or {"", ".", ".."}.intersection(path.split("/")):
        raise ValueError(f"{label} ({name!r}).path: expected a repository-relative test file, got {path!r}")
    line = row.get("line")
    if type(line) is not int or line < 1:
        raise ValueError(f"{label} ({name!r}).line: expected a positive integer, got {line!r}")
    source = (path, line)
    outcome = test_results.Outcome(field(row["outcome"], str, label))
    condition = optional_field(row["condition"], str, label)
    worker = optional_field(row.get("xdist_worker"), str, label)
    cpu, duration = row["cpu_seconds"], row["duration_seconds"]
    if (cpu, duration, outcome) == (None, None, test_results.Outcome.NOT_RUN):
        return test_results.TestRecord(name, outcome, None, condition, outcome.value, position, source=source)
    if not test_shards.valid_duration(cpu) or not test_shards.valid_duration(duration):
        raise ValueError(f"{label} ({name!r}): expected finite nonnegative CPU and wall seconds")
    if workers is not None and worker is not None:
        workers.add(worker)
    interval = resources.boundary(row["worker_pid"], row["started_at"], row["ended_at"])
    return test_results.TestRecord(
        name, outcome, duration, condition, outcome.value, position, interval, cpu_seconds=cpu, source=source,
    )


def _pytest_result_report(
    path: Path | None, *, only: str | None = None, workers: set[str] | None = None,
) -> test_results.UnittestEvidence:
    assert path is not None
    try:
        rows = array(load_json(path.read_text(encoding="utf-8")), "pytest results")
        records = [
            _pytest_record(mapping(row, f"pytest result {index}"), index, workers=workers)
            for index, row in enumerate(rows)
        ]
        if only is not None:
            names = [record.name for record in records]
            if names != [only]:
                raise ValueError(
                    f"--only {only!r}: expected one row for the selected pytest node ID, got {names!r}"
                )
        return records, None
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as error:
        return None, f"{path}: invalid pytest result report: {error}"


def _read_unittest_run(
    path: Path | None, child: RunResult, driver: _Translator,
) -> test_results.UnittestEvidence:
    if child.returncode and path is not None and not path.exists():
        return None, None
    return driver(path)


def _tests_summary(
    combined: str,
    diagnostics: Diagnostics,
    deadline: float,
    *,
    status: _PythonTestStatus,
) -> test_results.PythonSummary:
    spec = status.spec
    matches, evaluation = output_patterns.pattern_matches(
        output_patterns.command_patterns(spec),
        combined,
        max(0.0, deadline - time.monotonic()),
    )
    if matches is None:
        if evaluation is not None and execution_outcome(evaluation.execution).budget:
            reason = "test summary matching exceeded the remaining budget"
            return (
                None,
                None,
                reason,
                tests_result(
                    reason,
                    evidence=TestEvidence(
                        execution=evaluation.execution, diagnostics=diagnostics, report=False,
                    ),
                    source=TimedCheck(
                        check=status.check, spec=spec, start=status.start, prefix=status.prefix
                    ),
                ),
            )
        reason = "test summary matching failed"
        return (
            None,
            None,
            reason,
            tests_result(
                reason,
                evidence=TestEvidence(
                    outcome=ERROR, execution=ERROR, diagnostics=diagnostics, report=False
                ),
                source=TimedCheck(check=status.check, spec=spec, start=status.start, prefix=status.prefix),
            ),
        )
    mark_step("test count analysis")
    ran, skipped, error = output_patterns.summarize_matches(
        spec, matches.get(TESTS_FIELD, []), matches.get(test_results.Outcome.SKIPPED.value, []),
    )
    return ran, skipped, error, None


def _test_environment() -> dict[str, str]:
    """Inherit the caller's environment with gate-owned coverage settings."""
    environment = os.environ.copy()
    for name in list(environment):
        if name.startswith("COVERAGE_") and name != "COVERAGE_CORE":
            del environment[name]
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    return environment


def _tests_setup(
    root: Path,
    evidence_dir: Path,
    *,
    status: _PythonTestStatus,
    trace_shell: bool = False,
) -> tuple[Path, list[str]] | CheckResult:
    check = status.check
    spec = status.spec
    start = status.start
    prefix = status.prefix
    data_dir = evidence_dir / "data"
    operation = "create coverage data directory"
    try:
        data_dir.mkdir()
        mark_step("coverage setup")
        python_prefix = _coverage_prefix(root, data_dir, branch=spec.branch)
        if trace_shell:
            mark_step("Bash trace setup")
            operation = "set up Bash trace evidence"
            startup = Path(__file__).with_name(shell_syntax.TRACE_STARTUP)
            shutil.copyfile(startup, evidence_dir / startup.name)
            (evidence_dir / shell_syntax.TRACE_LOG).touch()
    except UnsupportedError as error:
        return tests_result(
            str(error),
            evidence=TestEvidence(
                outcome="unsupported", execution=ERROR, diagnostics=Diagnostics(error=str(error))
            ),
            source=TimedCheck(check=check, spec=spec, start=start, prefix=prefix),
        )
    except UsageError as error:
        return tests_result(
            str(error),
            configuration_error=True,
            evidence=TestEvidence(
                outcome=ERROR, execution=ERROR, diagnostics=Diagnostics(error=str(error))
            ),
            source=TimedCheck(check=check, spec=spec, start=start, prefix=prefix),
        )
    except OSError as error:
        message = f"cannot {operation}: {error}"
        return tests_result(
            message,
            evidence=TestEvidence(outcome=ERROR, execution=ERROR, diagnostics=Diagnostics(error=message)),
            source=TimedCheck(check=check, spec=spec, start=start, prefix=prefix),
        )
    return data_dir, python_prefix


def _tests_evidence(
    evidence_dir: Path,
    root: Path,
    data_dir: Path,
    diagnostics: Diagnostics,
    *,
    status: _PythonTestStatus,
    required_workers: Collection[str] = (),
) -> test_results.CoverageEvidence | CheckResult:
    from .coverage_tool import coverage_config_problem

    branch = status.spec.branch
    settings = coverage_config_text(root, branch=branch)
    mark_step("coverage configuration validation")
    problem = coverage_config_problem(data_dir, settings)
    if problem is not None:
        return tests_result(
            problem,
            configuration_error=True,
            evidence=TestEvidence(
                outcome=ERROR, execution=ERROR, diagnostics=Diagnostics(error=problem), report=False
            ),
            source=TimedCheck(check=status.check, spec=status.spec, start=status.start, prefix=status.prefix),
        )
    combined_file = evidence_dir / "combined" / ".coverage"
    config_file = coverage_config_path(data_dir)
    try:
        mark_step("coverage combination")
        cores = combine_coverage(
            data_dir, combined_file, settings, branch=branch, required_workers=required_workers,
        )
    except (UnsupportedError, GateError) as error:
        return tests_result(
            f"coverage combination failed: {error}",
            evidence=TestEvidence(outcome="unsupported", diagnostics=diagnostics, report=False),
            source=TimedCheck(check=status.check, spec=status.spec, start=status.start, prefix=status.prefix),
        )
    return test_results.CoverageEvidence(combined_file, config_file, settings, cores)


type _Translator = Callable[[Path | None], test_results.UnittestEvidence]


def _run_python_tests(context: AdapterContext, *, only: str | None = None) -> CheckResult:
    """Execute the configured test suite and assemble verified coverage and case totals."""
    sampler = resources.Sampler()
    result = _run_suite(context, sampler, only=only)
    spec = context.check.spec
    assert isinstance(spec, _PythonTestsSpec)
    measurement: dict[str, MeasurementValue] = {
        **(result.measurement or {}),
        "coverage_mode": "branch" if spec.branch else "line",
        "coverage_cores": None,
    }
    coverage = result.adapter_data
    try:
        cores = (
            coverage.cores if isinstance(coverage, test_results.CoverageEvidence)
            else reported_coverage_cores(context.evidence_dir / "data")
        )
    except UnsupportedError as error:
        measurement["coverage_cores_reason"] = str(error)
    else:
        measurement["coverage_cores"] = list(cores)
    result.measurement = measurement
    return test_results.report_resources(context, result, sampler)


def _supports_selection(kind: str) -> bool:
    return kind in ("shards", "unittest", suite_probe.PYTEST)


def _run_alone(context: AdapterContext, name: str) -> CheckResult:
    spec = context.check.spec
    assert isinstance(spec, _PythonTestsSpec)
    _, kind, _ = _probe_command(context.root, spec.run)
    if _supports_selection(kind):
        return _run_python_tests(context, only=name)
    raise MeasurementUnavailableError(
        f"expected a suite that can run one test alone, got adapter {context.check.adapter} ({kind})"
    )


def _needs_shell_trace(context: AdapterContext) -> bool:
    return any(
        isinstance(check.spec, languages.ShellCrapSpec) and check.spec.requires == context.check.id
        for check in context.config.checks.values()
    )


def _run_suite(
    context: AdapterContext, sampler: resources.Sampler, *, only: str | None = None,
) -> CheckResult:
    root, check, prefix = context.root, context.check, context.prefix
    spec = check.spec
    assert isinstance(spec, _PythonTestsSpec)
    start = time.monotonic()
    deadline = start + spec.budget_seconds
    evidence_dir = context.evidence_dir
    data_dir = evidence_dir / "data"
    scope = context.affected
    scoped = scope is not None and not scope.widened and scope.suite_widened_reason is None
    affected = evidence_dir / "affected-tests.json" if scoped else None
    try:
        if affected is not None:
            assert scope is not None
            affected.write_text(json.dumps([scope.affected_files(), scope.mapped_tests]), encoding="utf-8")
        argv, result_report = _test_command(
            root, spec.run, data_dir, trusted=context.config.trusted_policy,
            selection=_selection_args(only, affected),
        )
        if affected is not None and result_report is None:
            raise UsageError("expected a native suite command for affected-test selection")
    except (OSError, UsageError) as error:
        reason = f"checks.{check.id}.run: {error}"
        return tests_result(
            reason,
            configuration_error=True,
            evidence=TestEvidence(outcome=ERROR, execution=ERROR, diagnostics=Diagnostics(error=reason)),
            source=TimedCheck(check=check, spec=spec, start=start, prefix=prefix),
        )
    function_report = None
    if context.record_test_map and only is None and _is_pytest_report(result_report):
        function_report = data_dir / "pytest-functions.json"
        option_end = argv.index("--") if "--" in argv else len(argv)
        plugin = ("-p", "quality_gate.pytest_map", "--qg-function-map", str(function_report))
        argv = (*argv[:option_end], *plugin, *argv[option_end:])
    shards = result_report == data_dir / "test-results.json"
    if shards:
        sampler.worker_argument = b"--worker"
    trace_shell = affected is None and _needs_shell_trace(context)
    setup = _tests_setup(
                root,
                evidence_dir,
                status=_PythonTestStatus(check=check, spec=spec, start=start, prefix=prefix),
                trace_shell=trace_shell)
    if isinstance(setup, CheckResult):
        return setup
    data_dir, python_prefix = setup
    command = _expand_run(argv, python_prefix, shards=shards)
    environment = _test_environment()
    if trace_shell:
        environment["BASH_ENV"] = str(evidence_dir / shell_syntax.TRACE_STARTUP)
    temporary = temporary_test_directory()
    environment["TMPDIR"] = str(temporary)
    mark_step("test command")
    try:
        with sampler:
            run_result = run(
                command,
                cwd=root,
                env=environment,
                limits=RunLimits(budget_seconds=max(0.0, deadline - time.monotonic())),
            )
    finally:
        temporary_paths = finish_temporary(temporary)
    temporary_reason = read_cleanup_errors(temporary_paths)

    required_workers: set[str] = set()
    result = _finish_python_tests(
        context,
        run_result,
        start,
        translate=_suite_translator(context, result_report, only=only, workers=required_workers),
        evidence=_CollectedTestEvidence(
            deadline=deadline,
            data_dir=data_dir,
            report=result_report,
            temporary_reason=temporary_reason,
            sampler=sampler,
            required_workers=required_workers,
            affected=affected,
        ),
    )

    if function_report is not None:
        result.recorded_test_functions = True
        _attach_function_report(result, function_report)
    return result


def _attach_function_report(result: CheckResult, path: Path) -> None:
    if result.outcome != PASS:
        return
    try:
        loaded = load_test_map_parts(path)
        result.test_functions = loaded.tests
        result.test_inputs = loaded.inputs
        result.suite_inputs = loaded.suite_inputs
    except (OSError, ValueError, RecursionError) as error:
        reason = f"{path}: expected a valid pytest function report: {error}"
        result.outcome = ERROR
        result.execution = ERROR
        result.reason = reason


def _is_pytest_report(report: Path | None) -> bool:
    return report is not None and report.name == "pytest-results.json"


def _suite_translator(
    context: AdapterContext,
    report: Path | None,
    *,
    only: str | None = None,
    workers: set[str] | None = None,
) -> _Translator:
    if _is_pytest_report(report):
        return partial(_pytest_result_report, only=only, workers=workers)
    if only is not None:
        return partial(result_report, only=only)
    return deferred_measurement(context.language_drivers, "suite_translation", "python")


def _finish_python_tests(
    context: AdapterContext,
    child: RunResult,
    start: float,
    *,
    translate: _Translator = result_report,
    evidence: _CollectedTestEvidence,
) -> CheckResult:
    check, prefix = context.check, context.prefix
    spec = check.spec
    assert isinstance(spec, _PythonTestsSpec)
    diagnostics = child.diagnostics()
    result = test_results.finish_python(
        context,
        start,
        child,
        report_tools=test_results.PythonReportTools(
            translator=(
                partial(_read_unittest_run, child=child, driver=translate)
                if evidence.report is not None and evidence.report.name == "unittest-results.json"
                else translate
            ),
            read_summary=partial(
                _tests_summary,
                child.combined_text,
                diagnostics,
                evidence.deadline,
                status=_PythonTestStatus(check=check, spec=spec, start=start, prefix=prefix),
            ),
            collect_coverage=lambda: _tests_evidence(
                context.evidence_dir,
                context.root,
                evidence.data_dir,
                diagnostics,
                status=_PythonTestStatus(check=check, spec=spec, start=start, prefix=prefix),
                required_workers=evidence.required_workers or (),
            ),
            sampler=evidence.sampler,
        ),
        report_files=test_results.PythonReportFiles(
            report=evidence.report, temporary_reason=evidence.temporary_reason,
            driver="pytest" if _is_pytest_report(evidence.report) else "unittest",
            omission_report=(
                suite_probe.AffectedTests.report(evidence.affected)
                if evidence.affected is not None else None
            ),
        ),
    )
    refusals = read_worker_refusals(evidence.data_dir)
    if refusals:
        result.reason = combined_reason("; ".join(refusals), result.reason)
        if result.outcome == "pass":
            result.outcome = "fail"
            result.satisfied = False
    return result


def _python_executable(argv: tuple[str, ...]) -> str:
    launcher = argv[0]
    if launcher == "{python}":
        return sys.executable
    if re.fullmatch(r"python(?:3(?:\.\d+)?)?", Path(launcher).name):
        return launcher
    raise _unsupported_probe(argv)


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


def _unsupported_probe(argv: tuple[str, ...]) -> MeasurementUnavailableError:
    return MeasurementUnavailableError(f"expected unittest, test_shards.py, pytest or doctest: {argv!r}")


_MODULE_PROBE_PREFIXES = {("-m", name) for name in (unittest.__name__, *suite_probe.PROBES)}


def _probe_command(root: Path, argv: tuple[str, ...]) -> tuple[str, str, tuple[str, ...]]:
    launcher, *arguments = argv
    if Path(launcher).name in {suite_probe.PYTEST, "py.test"}:
        return _pytest_executable(root, launcher), suite_probe.PYTEST, tuple(arguments)
    executable = _python_executable(argv)
    while arguments[:1] in (["-I"], ["-B"], ["-u"]):
        arguments.pop(0)
    if tuple(arguments[:2]) in _MODULE_PROBE_PREFIXES:
        return executable, arguments[1], tuple(arguments[2:])
    if arguments and _known_sharder(root, arguments[0]):
        return executable, "shards", tuple(arguments[1:])
    raise _unsupported_probe(argv)


_STANDARD_TESTS_PATTERNS = {
    "shards": {None, r"^Ran (\d+) tests? in", r"^Ran ([0-9]+) tests? in"},
    unittest.__name__: {None, r"^Ran (\d+) tests? in", r"^Ran ([0-9]+) tests? in"},
    suite_probe.PYTEST: {None, r"(\d+) passed", r"([0-9]+) passed"},
}
_STANDARD_SKIPPED_PATTERNS = {
    "shards": {None, r"skipped=(\d+)", r"skipped=([0-9]+)"},
    unittest.__name__: {None, r"skipped=(\d+)", r"skipped=([0-9]+)"},
    suite_probe.PYTEST: {None, r"(\d+) skipped", r"([0-9]+) skipped"},
}


def preflight_omission_reason(root: Path, check: CheckDef) -> str | None:
    """Return why a Python test suite cannot be claimed covered by scoped preflight, or None."""
    spec = check.spec
    assert isinstance(spec, _PythonTestsSpec)
    try:
        _, kind, _ = _probe_command(root, spec.run)
    except MeasurementUnavailableError:
        return "suite command has no affected-test selection"
    if not _supports_selection(kind):
        return "suite command has no affected-test selection"
    if (
        spec.tests_pattern not in _STANDARD_TESTS_PATTERNS.get(kind, {None})
        or spec.skipped_pattern not in _STANDARD_SKIPPED_PATTERNS.get(kind, {None})
    ):
        return "suite output pattern cannot be verified by scoped native counts"
    return None


def preflight_suite_plugins(root: Path, checks: Iterable[CheckDef]) -> tuple[str, ...]:
    """Return explicit pytest -p plugin module names configured on covered Python suites."""
    plugins: list[str] = []
    for check in checks:
        spec = check.spec
        if not isinstance(spec, _PythonTestsSpec):
            continue
        try:
            _, kind, arguments = _probe_command(root, spec.run)
        except MeasurementUnavailableError:
            continue
        if kind != suite_probe.PYTEST:
            continue
        index = 0
        while index < len(arguments):
            token = arguments[index]
            plugin = None
            if token == "-p" and index + 1 < len(arguments):
                plugin = arguments[index + 1]
                index += 2
            elif token.startswith("-p") and len(token) > 2:
                plugin = token[2:].removeprefix("=")
                index += 1
            else:
                index += 1
            if plugin and not plugin.startswith("no:") and plugin not in plugins:
                plugins.append(plugin)
    return tuple(plugins)


def collect_preflight_tests(root: Path, checks: Iterable[CheckDef]) -> tuple[dict[str, str], str | None]:
    """Read discovered test IDs and defining paths through each suite's own discovery rules."""
    tests: dict[str, str] = {}
    for check in checks:
        with temporary_directory(prefix="qg-preflight-discovery-") as directory:
            evidence = probe_suite(root, check.spec, Path(directory), None)
        if evidence.collection_errors:
            errors = sorted(evidence.collection_errors.items())
            details = "; ".join(f"{item}: {reason}" for item, reason in errors)
            return tests, f"{check.id}: static ownership could not collect tests: {details}"
        tests.update(evidence.tests)
    return tests, None


def probe_suite(
    root: Path, spec: AdapterSpec, directory: Path, selection: dict[str, str] | None,
) -> test_results.SuiteEvidence:
    """Discover Python test IDs or replay selected cases for a base-versus-candidate comparison."""
    assert isinstance(spec, _PythonTestsSpec)
    executable, kind, arguments = _probe_command(root, spec.run)
    state = RunState(directory)
    report = state.result
    request = state.write_request(selection)
    python = [executable, "-I", "-B", *python_tool_args(tool_cache_dir().resolve())]
    if kind in suite_probe.PROBES:
        probe = [str(Path(__file__).resolve().with_name("suite_probe.py")), kind]
    else:
        probe = [str(Path(test_shards.__file__).resolve()), "--_qg-unittest-probe", kind]
    environment = _test_environment()
    temporary = temporary_test_directory()
    environment["TMPDIR"] = str(temporary)
    try:
        child = run(
            [*python, *probe, str(request), str(report), *arguments],
            cwd=root, env=environment, limits=RunLimits(budget_seconds=spec.budget_seconds),
        )
    finally:
        finish_temporary(temporary)
    evidence = test_results.read_suite_evidence(report, child)
    if kind not in suite_probe.PROBES:
        return replace(evidence, assertions=suite_probe.assertion_digests(evidence.definitions))
    return evidence



def _python_tests_spec(raw: RawTable, _root: Path, path: Path, key: str) -> ParsedSpec:
    return suite_spec(_parse_spec(raw, path, key))



ADAPTER = AdapterDescriptor(
    policy.AdapterName.PYTHON_TESTS,
    ("run", "tests_pattern", "skipped_pattern", "budget_seconds", "coverage"),
    _python_tests_spec,
    _run_python_tests,
    budget=spec_budget,
    run_alone=_run_alone,
    runs_suite=True,
    measures="tree",
    preflight=PreflightPart.SCOPED,
    location_coverage="partial",
    layer="no_debt",
)
