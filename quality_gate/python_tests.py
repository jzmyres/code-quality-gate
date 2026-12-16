"""Run Python tests under coverage and translate unittest evidence."""
from __future__ import annotations

import doctest
import json
import os
import re
import shutil
import sys
import time
import unittest
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from functools import partial
from pathlib import Path
from typing import ClassVar, TypedDict, TypeGuard

from . import languages, output_patterns, policy, resources, shell_syntax, suite_probe, test_results
from . import test_shards as test_shards
from .adapter_core import (
    AdapterContext,
    SelectedRun,
)
from .coverage_tool import (
    CoverageMode,
    combine_coverage,
    coverage_config_path,
    coverage_config_text,
    coverage_tool_name,
    registry_dir,
    write_coverage_config,
    write_unexecuted_coverage,
)
from .files import MeasurementUnavailableError, inventoried_source_languages, select_files
from .gate_result import TESTS_FIELD, CheckResult, TestEvidence, TimedCheck, tests_result
from .json_input import JsonObject, JsonValue, array, field, load_json, mapping, optional_field
from .policy import (
    DEFAULT_TESTS_BUDGET_SECONDS,
    AdapterSpec,
    CheckDef,
    IntegerBounds,
    RawTable,
    SuiteSpec,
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
    EXECUTION_ERROR, Diagnostics, RunLimits, RunResult, default_workers, execution_outcome, mark_step,
)
from .runner import run as run
from .test_results import finish_temporary, read_cleanup_errors, temporary_test_directory
from .tools import installed_tool, python_argument_start, python_tool_args, tool_cache_dir


@dataclass(frozen=True)
class _PythonTestsSpec(SuiteSpec):
    runner_language: ClassVar[str] = languages.PYTHON
    run: tuple[str, ...]
    tests_pattern: str
    tests_pattern_re: re.Pattern[str]
    skipped_pattern: str | None
    skipped_pattern_re: re.Pattern[str] | None
    budget_seconds: int
    coverage: CoverageMode

    @property
    def declared_paths(self) -> tuple[str, ...]:
        """Name the suite command's arguments, among them the runner file it starts."""
        return self.run


def _coverage_mode(raw: RawTable, path: Path, full_key: str) -> CoverageMode:
    mode = raw.get("coverage", CoverageMode.LINE)
    if mode not in CoverageMode:
        raise config_error(
            path, f"{full_key}.coverage", " or ".join(repr(name.value) for name in CoverageMode), repr(mode),
        )
    assert isinstance(mode, str)
    return CoverageMode(mode)


def parse_spec(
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
    return _PythonTestsSpec(
        tuple(run),
        pattern_text,
        pattern,
        skipped_pattern_text,
        skipped_pattern,
        budget,
        _coverage_mode(raw, path, full_key),
    )


def _python_prefix() -> list[str]:
    return [sys.executable, "-I", "-B", *python_tool_args(tool_cache_dir().resolve())]


def _coverage_prefix_values(root: Path, data_dir: Path) -> list[str]:
    """Build the coverage command before creating its support files."""
    tool, installation = installed_tool(coverage_tool_name())
    runner = Path(__file__).with_name("covrun.py")
    return [
        *_python_prefix(),
        str(runner),
        str(data_dir),
        str(root),
        str(installation),
        tool.version,
        tool.payload_sha256,
        str(coverage_config_path(data_dir)),
        str(registry_dir(data_dir)),
    ]


def _coverage_prefix(root: Path, data_dir: Path, mode: CoverageMode) -> list[str]:
    """Write the coverage configuration for MODE and return the coverage command prefix."""
    write_coverage_config(data_dir, root, mode)
    return _coverage_prefix_values(root, data_dir)


def _expand_workers(arguments: tuple[str, ...]) -> tuple[str, ...]:
    if policy.WORKERS_TOKEN not in arguments:
        return arguments
    count = str(default_workers())
    return tuple(count if argument == policy.WORKERS_TOKEN else argument for argument in arguments)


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
    plugin = suite_probe.plugin_spelling("--files")
    spellings = {**suite_probe.selection_spellings(abbreviated=shards), plugin: plugin}
    for argument, following in zip(arguments, (*arguments[1:], None), strict=False):
        option, equals, inline = argument.partition("=")
        if option in spellings:
            value = inline if equals else following
            detail = "without a value" if value is None else repr(value)
            raise UsageError(f"{spellings[option]} {detail}: the adapter supplies the selection")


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
    root: Path, argv: tuple[str, ...], data_dir: Path, *,
    selection: tuple[str, ...] = (),
) -> tuple[tuple[str, ...], Path | None]:
    shards = _uses_shard_runner(root, argv)
    if "/" in argv[0] and not (root / argv[0]).exists():
        raise UsageError(f"suite launcher {argv[0]!r} does not exist")
    _refuse_selection(argv, shards=shards)
    if not shards:
        return _instrumented_command(root, argv, data_dir, selection=selection)
    _refuse_worker_options(argv[2:])
    report = data_dir / "test-results.json"
    return (*argv, "--result-report", str(report), "--workers", str(default_workers()), *selection), report


def _instrumented_command(
    root: Path, argv: tuple[str, ...], data_dir: Path, *, selection: tuple[str, ...] = (),
) -> tuple[tuple[str, ...], Path | None]:
    try:
        executable, kind, arguments = _probe_command(root, argv)
    except MeasurementUnavailableError:
        return argv, None
    if kind == test_shards.UNITTEST_KIND:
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
    return (*python, script, mode, str(report), *arguments, *selection), report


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
    if native == EXECUTION_ERROR:
        return test_results.Outcome.ERRORED
    if native in test_shards.FAILED_OUTCOMES:
        return test_results.Outcome.FAILED
    fixture = test_shards.FIXTURE_OUTCOMES.get(native, native)
    if fixture == EXECUTION_ERROR:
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
    source: str | None = None
    assertions: int | None = None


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
    file_selection: bool = False
    coverage: bool = True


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
        source=None if boundary_details.source is None else (boundary_details.source, None),
        assertions=boundary_details.assertions,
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
                   source=test_shards.record_source(native),
                   assertions=test_shards.record_assertions(native),
               ))


def _unittest_records(document: _UnittestReport) -> list[test_results.TestRecord]:
    records = [_unittest_terminal_record(native) for native in document["records"]]
    records.extend(_unittest_record(name, native, None, text) for name, native, text in document["fixtures"])
    return records


def _result_report(path: Path | None, *, only: str | None = None) -> test_results.UnittestEvidence:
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


def _pytest_source(row: JsonObject, label: str, name: str) -> tuple[str, int]:
    """Read the repository-relative test file and one-based line of a row that ran."""
    path = row.get("path")
    if not isinstance(path, str) or "\x00" in path or {"", ".", ".."}.intersection(path.split("/")):
        raise ValueError(f"{label} ({name!r}).path: expected a repository-relative test file, got {path!r}")
    line = row.get("line")
    if type(line) is not int or line < 1:
        raise ValueError(f"{label} ({name!r}).line: expected a positive integer, got {line!r}")
    return path, line


def _pytest_assertions(row: JsonObject, label: str, name: str) -> int | None:
    """Read the pytest worker's executed assertion count or explicit unavailability."""
    assertions = row["assertions"]
    if assertions is None or test_shards.valid_assertion_count(assertions):
        return assertions
    raise ValueError(f"{label} ({name!r}).assertions: expected a nonnegative integer, got {assertions!r}")


def _pytest_record(row: JsonObject, position: int) -> test_results.TestRecord:
    label = f"pytest result {position}"
    name = field(row["id"], str, label)
    outcome = test_results.Outcome(field(row["outcome"], str, label))
    condition = optional_field(row["condition"], str, label)
    cpu, duration = row["cpu_seconds"], row["duration_seconds"]
    optional_field(row["xdist_worker"], str, label)
    assertions = _pytest_assertions(row, label, name)
    if (cpu, duration, outcome) == (None, None, test_results.Outcome.NOT_RUN):
        return test_results.TestRecord(name, outcome, None, condition, outcome.value, position)
    source = _pytest_source(row, label, name)
    if not test_shards.valid_duration(cpu) or not test_shards.valid_duration(duration):
        raise ValueError(f"{label} ({name!r}): expected finite nonnegative CPU and wall seconds")
    interval = resources.boundary(row["worker_pid"], row["started_at"], row["ended_at"])
    return test_results.TestRecord(
        name, outcome, duration, condition, outcome.value, position, interval, cpu_seconds=cpu,
        source=source, assertions=assertions,
    )


def _pytest_selection_error(path: Path, only: str, rows: str) -> str:
    return (
        f"{path}: invalid pytest result report: expected one executed pytest row for {only!r} "
        f"and only 'not run' siblings, got {rows}"
    )


def _pytest_selected_result(
    path: Path, only: str, records: list[test_results.TestRecord],
) -> test_results.UnittestEvidence:
    ran = [
        record for record in records
        if (record.outcome, record.cpu_seconds) != (test_results.Outcome.NOT_RUN, None)
    ]
    seen = [(record.name, record.outcome is test_results.Outcome.NOT_RUN) for record in ran]
    if seen == [(only, False)]:
        return ran, None
    rows = [(record.name, record.outcome.value) for record in records]
    return None, _pytest_selection_error(path, only, repr(rows))


def _workers_without_coverage(
    rows: list[JsonValue], data_dir: Path, *, coverage: bool = True,
) -> list[str]:
    if not coverage:
        return []
    workers = {mapping(row, "pytest result").get("xdist_worker") for row in rows}
    return sorted(
        worker for worker in workers
        if isinstance(worker, str) and not (data_dir / f".coverage.{worker}").is_file()
    )


def _pytest_result_report(
    path: Path | None, *, only: str | None = None, coverage: bool = True
) -> test_results.UnittestEvidence:
    assert path is not None
    document: JsonValue = None
    try:
        document = load_json(path.read_text(encoding="utf-8"))
        rows = array(document, "pytest results")
        records = [
            _pytest_record(mapping(row, f"pytest result {index}"), index)
            for index, row in enumerate(rows)
        ]
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as error:
        if only is not None:
            return None, f"{_pytest_selection_error(path, only, repr(document))}: {error}"
        return None, f"{path}: invalid pytest result report: {error}"
    if unsaved := _workers_without_coverage(rows, path.parent, coverage=coverage):
        return None, f"pytest-xdist worker {', '.join(unsaved)} saved no coverage dataset in {path.parent}"
    if only is not None:
        return _pytest_selected_result(path, only, records)
    return records, None


def _read_unittest_run(
    path: Path | None, child: RunResult, driver: _Translator,
) -> test_results.UnittestEvidence:
    if child.returncode and path is not None and not path.exists():
        return None, None
    return driver(path)


def _tests_summary(
    child: RunResult,
    deadline: float,
    *,
    status: _PythonTestStatus,
) -> test_results.PythonSummary:
    spec = status.spec
    diagnostics = child.diagnostics()
    matches, evaluation = output_patterns.pattern_matches(
        output_patterns.command_patterns(spec),
        output_patterns.retained_output(child),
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
                    outcome=EXECUTION_ERROR, execution=EXECUTION_ERROR, diagnostics=diagnostics, report=False
                ),
                source=TimedCheck(check=status.check, spec=spec, start=status.start, prefix=status.prefix),
            ),
        )
    mark_step("test count analysis")
    ran, skipped, error = output_patterns.summarize_matches(
        spec, matches.get(TESTS_FIELD, []), matches.get(test_results.Outcome.SKIPPED.value, []),
    )
    return ran, skipped, output_patterns.capture_reason(child, error), None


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
    coverage: bool = True,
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
        python_prefix = _coverage_prefix(root, data_dir, spec.coverage) if coverage else _python_prefix()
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
                outcome="unsupported", execution=EXECUTION_ERROR, diagnostics=Diagnostics(error=str(error))
            ),
            source=TimedCheck(check=check, spec=spec, start=start, prefix=prefix),
        )
    except UsageError as error:
        return tests_result(
            str(error),
            configuration_error=True,
            evidence=TestEvidence(
                outcome=EXECUTION_ERROR, execution=EXECUTION_ERROR, diagnostics=Diagnostics(error=str(error))
            ),
            source=TimedCheck(check=check, spec=spec, start=start, prefix=prefix),
        )
    except OSError as error:
        message = f"cannot {operation}: {error}"
        return tests_result(
            message,
            evidence=TestEvidence(
                outcome=EXECUTION_ERROR, execution=EXECUTION_ERROR, diagnostics=Diagnostics(error=message),
            ),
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
) -> test_results.CoverageEvidence | CheckResult:
    from .coverage_tool import coverage_config_problem

    settings = coverage_config_text(root, status.spec.coverage)
    mark_step("coverage configuration validation")
    problem = coverage_config_problem(data_dir, settings)
    if problem is not None:
        return tests_result(
            problem,
            configuration_error=True,
            evidence=TestEvidence(
                outcome=EXECUTION_ERROR, execution=EXECUTION_ERROR,
                diagnostics=Diagnostics(error=problem), report=False,
            ),
            source=TimedCheck(check=status.check, spec=status.spec, start=status.start, prefix=status.prefix),
        )
    combined_file = evidence_dir / "combined" / ".coverage"
    config_file = coverage_config_path(data_dir)
    try:
        mark_step("coverage combination")
        combine_coverage(data_dir, combined_file, settings)
    except (UnsupportedError, GateError) as error:
        return tests_result(
            f"coverage combination failed: {error}",
            evidence=TestEvidence(outcome="unsupported", diagnostics=diagnostics, report=False),
            source=TimedCheck(check=status.check, spec=status.spec, start=status.start, prefix=status.prefix),
        )
    return test_results.CoverageEvidence(combined_file, config_file, settings)


type _Translator = Callable[[Path | None], test_results.UnittestEvidence]


def run_python_tests(context: AdapterContext, *, selection: tuple[str, ...] = ()) -> CheckResult:
    """Execute the configured suite, or the runner arguments' selection, with coverage and case totals."""
    sampler = resources.Sampler()
    result = _run_suite(context, sampler, selection=selection)
    spec = context.check.spec
    assert isinstance(spec, _PythonTestsSpec)
    if result.measurement is not None:
        result.measurement = {**result.measurement, "coverage_mode": spec.coverage}
    return test_results.report_resources(context, result, sampler)


def _selection_runner(context: AdapterContext) -> tuple[str, tuple[str, ...]] | str:
    """Name the runner kind and its arguments, or the command and kind when it cannot carry a selection."""
    spec = context.check.spec
    assert isinstance(spec, _PythonTestsSpec)
    if _uses_shard_runner(context.root, spec.run):
        return "shards", spec.run[2:]
    _, kind, arguments = _probe_command(context.root, spec.run)
    if kind in (test_shards.UNITTEST_KIND, suite_probe.PYTEST):
        return kind, arguments
    return f"{' '.join(spec.run)!r} ({kind})"


def run_alone(context: AdapterContext, name: str) -> CheckResult:
    """Measure one native Python test with the configured suite runner."""
    runner = _selection_runner(context)
    if not isinstance(runner, str):
        return run_python_tests(context, selection=("--only", name))
    raise MeasurementUnavailableError(
        f"expected a suite that can run one test alone, got tests with python runner using {runner}"
    )


def _run_no_test(context: AdapterContext, reached: frozenset[str]) -> CheckResult:
    """Pass a selection without test files, recording evidence that no line of REACHED was executed."""
    check, spec = context.check, context.check.spec
    assert isinstance(spec, _PythonTestsSpec)
    status = _PythonTestStatus(check=check, spec=spec, start=time.monotonic(), prefix=context.prefix)
    scored = policy.scored_languages(context.config, check)
    coverage = languages.PYTHON in scored
    setup = _tests_setup(
        context.root, context.evidence_dir, status=status,
        trace_shell=languages.BASH in scored, coverage=coverage,
    )
    if isinstance(setup, CheckResult):
        return setup
    source = TimedCheck(check=check, spec=spec, start=status.start, prefix=context.prefix)
    result = test_results.no_selected_test(source)
    if coverage:
        configuration = coverage_config_path(setup[0])
        settings = coverage_config_text(context.root, spec.coverage)
        combined = context.evidence_dir / "combined" / ".coverage"
        unexecuted = [str(context.root / path) for path in sorted(reached)]
        write_unexecuted_coverage(combined, settings, unexecuted)
        result.evidence_path = combined
        result.adapter_data = test_results.CoverageEvidence(combined, configuration, settings)
    return result


def run_selection(context: AdapterContext, reached: frozenset[str]) -> SelectedRun | str:
    """Run the suite on the check's files among REACHED, or name why its command cannot select files."""
    spec = context.check.spec
    assert isinstance(spec, _PythonTestsSpec)
    try:
        runner = _selection_runner(context)
    except MeasurementUnavailableError as error:
        return f"the suite command cannot select files: {error}"
    if isinstance(runner, str):
        return f"the suite command {runner} cannot select files"
    kind, arguments = runner
    chosen = sorted(reached.intersection(languages.test_files(context, languages.PYTHON)))
    reason = (
        None if kind == suite_probe.PYTEST
        else test_shards.selection_widening(context.root, kind, arguments, chosen)
    )
    if reason is not None:
        return f"the suite command {' '.join(spec.run)!r} {reason}"
    if not chosen:
        return SelectedRun(result=_run_no_test(context, reached), files=chosen)
    return SelectedRun(result=run_python_tests(context, selection=("--files", *chosen)), files=chosen)


def _needs_coverage(context: AdapterContext) -> bool:
    if languages.PYTHON in policy.scored_languages(context.config, context.check):
        return True
    selected, _names = select_files(
        context.config, context.check, context.inventory_files, context.classes,
        context.language_drivers,
    )
    kinds = inventoried_source_languages(context.root, selected, context.classes)
    return languages.PYTHON in kinds.values()


def _run_suite(
    context: AdapterContext, sampler: resources.Sampler, *, selection: tuple[str, ...] = (),
) -> CheckResult:
    root, check, prefix = context.root, context.check, context.prefix
    spec = check.spec
    assert isinstance(spec, _PythonTestsSpec)
    start = time.monotonic()
    deadline = start + spec.budget_seconds
    evidence_dir = context.evidence_dir
    try:
        argv, result_report = _test_command(root, spec.run, evidence_dir / "data", selection=selection)
        argv = _expand_workers(argv)
    except (OSError, UsageError) as error:
        reason = f"checks.{check.id}.{spec.runner_language}.run: {error}"
        return tests_result(
            reason,
            configuration_error=True,
            evidence=TestEvidence(
                outcome=EXECUTION_ERROR, execution=EXECUTION_ERROR, diagnostics=Diagnostics(error=reason),
            ),
            source=TimedCheck(check=check, spec=spec, start=start, prefix=prefix),
        )
    shards = result_report == evidence_dir / "data" / "test-results.json"
    if shards:
        sampler.worker_argument = b"--worker"
    coverage = _needs_coverage(context)
    trace_shell = languages.BASH in policy.scored_languages(context.config, check)
    setup = _tests_setup(
                root,
                evidence_dir,
                status=_PythonTestStatus(check=check, spec=spec, start=start, prefix=prefix),
                trace_shell=trace_shell, coverage=coverage)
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

    return _finish_python_tests(
        context,
        run_result,
        start,
        translate=_suite_translator(result_report, selection=selection, coverage=coverage),
        evidence=_CollectedTestEvidence(
            deadline=deadline,
            data_dir=data_dir,
            report=result_report,
            temporary_reason=temporary_reason,
            sampler=sampler,
            file_selection=selection[:1] == ("--files",),
            coverage=coverage,
        ),
    )


def _is_pytest_report(report: Path | None) -> bool:
    return report is not None and report.name == "pytest-results.json"


def _suite_translator(
    report: Path | None, *, selection: tuple[str, ...] = (), coverage: bool = True,
) -> _Translator:
    only = selection[1] if selection[:1] == ("--only",) else None
    if _is_pytest_report(report):
        return partial(_pytest_result_report, only=only, coverage=coverage)
    return partial(_result_report, only=only)


def _finish_python_tests(
    context: AdapterContext,
    child: RunResult,
    start: float,
    *,
    translate: _Translator = _result_report,
    evidence: _CollectedTestEvidence,
) -> CheckResult:
    check, prefix = context.check, context.prefix
    spec = check.spec
    assert isinstance(spec, _PythonTestsSpec)
    diagnostics = child.diagnostics()
    return test_results.finish_python(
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
                child,
                evidence.deadline,
                status=_PythonTestStatus(check=check, spec=spec, start=start, prefix=prefix),
            ),
            collect_coverage=(
                lambda: _tests_evidence(
                    context.evidence_dir,
                    context.root,
                    evidence.data_dir,
                    diagnostics,
                    status=_PythonTestStatus(check=check, spec=spec, start=start, prefix=prefix),
                )
            ) if evidence.coverage else None,
            sampler=evidence.sampler,
        ),
        report_files=test_results.PythonReportFiles(
            report=evidence.report, temporary_reason=evidence.temporary_reason,
            driver="pytest" if _is_pytest_report(evidence.report) else "unittest",
            file_selection=evidence.file_selection,
        ),
    )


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
_PROBE_KINDS = {
    **{(kind, historical): kind for kind in suite_probe.PROBES for historical in (False, True)},
    (suite_probe.PYTEST, True): suite_probe.HISTORICAL_PYTEST,
}


def _probe_command(root: Path, argv: tuple[str, ...]) -> tuple[str, str, tuple[str, ...]]:
    launcher = argv[0]
    if Path(launcher).name in {suite_probe.PYTEST, "py.test"}:
        return _pytest_executable(root, launcher), suite_probe.PYTEST, argv[1:]
    executable = _python_executable(argv)
    arguments = argv[python_argument_start(argv, 1):]
    if arguments[:2] in _MODULE_PROBE_PREFIXES:
        return executable, arguments[1], arguments[2:]
    if arguments and _known_sharder(root, arguments[0]):
        return executable, "shards", arguments[1:]
    raise _unsupported_probe(argv)


def _missing_suite_input(root: Path, kind: str, arguments: tuple[str, ...]) -> bool:
    if kind == doctest.__name__:
        files, _ = suite_probe.doctest_arguments(list(arguments))
        return any(not (root / file).exists() for file in files)
    if kind == suite_probe.PYTEST:
        return False
    start = test_shards.discovery_start(kind, arguments)
    return start is not None and not (root / start).exists()


def probe_suite(
    root: Path, spec: AdapterSpec, directory: Path, selection: dict[str, str] | None,
    *, historical: bool = False,
) -> test_results.SuiteEvidence:
    """Discover Python test IDs or replay selected cases for a base-versus-candidate comparison."""
    assert isinstance(spec, _PythonTestsSpec)
    executable, kind, arguments = _probe_command(root, spec.run)
    arguments = _expand_workers(arguments)
    if historical and _missing_suite_input(root, kind, arguments):
        return test_results.MISSING_SUITE_INPUT
    state = RunState(directory)
    report = state.result
    request = state.write_request(selection)
    python = [executable, "-I", "-B", *python_tool_args(tool_cache_dir().resolve())]
    if kind in suite_probe.PROBES:
        probe_kind = _PROBE_KINDS[kind, historical]
        probe = [str(Path(__file__).resolve().with_name("suite_probe.py")), probe_kind]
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
