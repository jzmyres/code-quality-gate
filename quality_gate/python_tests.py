"""Run Python tests under coverage and translate unittest evidence."""
from __future__ import annotations

import doctest
import json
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

from . import output_patterns, resources, shell_syntax, suite_probe, test_results
from . import test_shards as test_shards
from .adapter_core import AdapterContext
from .coverage_tool import (
    combine_coverage,
    coverage_config_path,
    coverage_config_text,
    coverage_tool_name,
    registry_dir,
    write_coverage_config,
    write_unexecuted_coverage,
)
from .files import MeasurementUnavailableError, SourceLanguage, select_files, source_languages
from .json_input import JsonObject, JsonValue, array, field, load_json, mapping, optional_field
from .policy import (
    AdapterSpec,
    GateError as GateError,
    PolicyTable,
    RawTable,
    SuiteSpec,
    UnsupportedError,
    UsageError,
)
from .run_state import RunState
from .runner import ExecutionOutcome, Diagnostics, ProcessSupervisor, RunLimits, RunResult, Workers, Scratch
from .runner import CheckDeadline
from .suite_evidence import PhaseTiming
from .runner import bind_environment, environment_option, explicit_environment
from .runner import run as run
from .tools import installed_tool, python_argument_start, python_tool_args, tool_cache_dir


@dataclass(frozen=True)
class _PythonTestsSpec(SuiteSpec):
    runner_language: ClassVar[str] = SourceLanguage.PYTHON
    run: tuple[str, ...]
    tests_pattern: str
    tests_pattern_re: re.Pattern[str]
    skipped_pattern: str | None
    skipped_pattern_re: re.Pattern[str] | None
    budget_seconds: int

    @property
    def declared_paths(self) -> tuple[str, ...]:
        """Name the suite command's arguments, among them the runner file it starts."""
        return self.run


def _one_group_pattern(table: PolicyTable, key: str) -> tuple[str | None, re.Pattern[str] | None]:
    if key not in table.fields:
        return None, None
    text = table.string(key)
    try:
        compiled = re.compile(text, re.MULTILINE)
    except re.error as error:
        raise table.error(key, "a valid regular expression", str(error)) from error
    if compiled.groups != 1:
        raise table.error(
            key, "a regular expression with one capture group", f"{compiled.groups} capture groups",
        )
    return text, compiled


def parse_spec(
    raw: RawTable, path: Path, full_key: str
) -> _PythonTestsSpec:
    """Validate the suite command, count patterns and time budget for Python coverage."""
    table = PolicyTable(raw, path, full_key)
    run = table.argv()
    if "skipped_pattern" in table.fields and "tests_pattern" not in table.fields:
        raise table.error(
            "skipped_pattern", "tests_pattern in the same check", "skipped_pattern without tests_pattern",
        )

    pattern_text, pattern = _one_group_pattern(table, "tests_pattern")
    skipped_pattern_text, skipped_pattern = _one_group_pattern(table, "skipped_pattern")
    if pattern is None:
        raise table.mismatch("tests_pattern", "a regular expression with one capture group")
    assert pattern_text is not None
    budget = table.budget_seconds()
    runner = _python_runner(path.parent, run)
    return _PythonTestsSpec(
        run,
        pattern_text,
        pattern,
        skipped_pattern_text,
        skipped_pattern,
        budget,
        discovery=test_shards.discovery_start(*runner) if runner else None,
    )


def _python_runner(root: Path, run: tuple[str, ...]) -> tuple[str, tuple[str, ...]] | None:
    """Identify the module or bundled sharder and the arguments its discovery parser receives."""
    arguments = run[python_argument_start(run, 1):]
    if arguments[:2] in _MODULE_PROBE_PREFIXES:
        return arguments[1], arguments[2:]
    if arguments and (
        arguments[0] == "quality_gate/test_shards.py"
        or (root / arguments[0]).resolve() == Path(test_shards.__file__).resolve()
    ):
        return "shards", arguments[1:]
    return None


def _python_prefix() -> list[str]:
    return [sys.executable, "-I", "-B", *python_tool_args(tool_cache_dir().resolve())]


def _coverage_prefix(root: Path, data_dir: Path) -> list[str]:
    """Write the line-coverage configuration and return the coverage command prefix."""
    write_coverage_config(data_dir, root)
    tool, installation = installed_tool(coverage_tool_name())
    return ProcessSupervisor.script_command(
        Path(__file__).with_name("covrun.py"),
        [
            str(data_dir), str(root), str(installation), tool.version, tool.payload_sha256,
            str(coverage_config_path(data_dir)), str(registry_dir(data_dir)),
        ],
        prefix=_python_prefix(),
    )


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
    return (
        *argv, "--result-report", str(report), "--workers", str(Workers.default()),
        *environment_option(), *selection,
    ), report


def _instrumented_command(
    root: Path, argv: tuple[str, ...], data_dir: Path, *, selection: tuple[str, ...] = (),
) -> tuple[tuple[str, ...], Path | None]:
    try:
        executable, kind, arguments = _probe_command(root, argv)
    except MeasurementUnavailableError:
        return argv, None
    if argv[0] == "{python}":
        python = argv[:1]
    elif argv[0] == executable:
        python = argv[:python_argument_start(argv, 1)]
    else:
        python = (executable,)
    if kind == test_shards.UNITTEST_KIND:
        report = data_dir / "unittest-results.json"
        command = ProcessSupervisor.script_command(
            Path(__file__).with_name("test_shards.py"),
            ["--_qg-unittest-run", str(report), *environment_option(), *arguments, *selection],
            prefix=python,
        )
    elif kind == suite_probe.PYTEST:
        report = data_dir / "pytest-results.json"
        command = ProcessSupervisor.script_command(
            Path(__file__).with_name("suite_probe.py"),
            ["--_qg-pytest-run", str(report), *arguments, *selection],
            prefix=python,
        )
    else:
        return argv, None
    return tuple(command), report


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


@dataclass(frozen=True, kw_only=True)
class _TestOccurrence:
    position: int | None = None
    boundary: resources.Boundary | None = None
    worker_pid: int | None = None
    cpu_seconds: float | None = None
    source: str | None = None
    assertions: int | None = None


_DEFAULT_TEST_OCCURRENCE = _TestOccurrence()


def _unittest_record(
    name: str,
    native: str,
    duration: float | None,
    text: str | None,
    *,
    boundary_details: _TestOccurrence = _DEFAULT_TEST_OCCURRENCE,
) -> test_results.TestRecord:
    outcome = test_results.Outcome(test_shards.PORTABLE_OUTCOMES[native])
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


type _Report = tuple[list[test_results.TestRecord] | None, str | None]


def _result_report(path: Path | None, *, only: str | None = None) -> _Report:
    """Validate a shard runner's JSON report before using its case evidence."""
    if path is None:
        return None, None
    try:
        report = _read_result_report(path, only=only)
    except ValueError as error:
        return None, str(error)
    try:
        records = [_unittest_terminal_record(native) for native in report["records"]]
        records.extend(
            _unittest_record(name, native, None, text)
            for name, native, text in report["fixtures"]
        )
        return records, None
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


def _pytest_fixture_cpu(row: JsonObject, label: str) -> dict[str, float] | None:
    if "fixture_cpu_seconds" not in row:
        return None
    fixture_cpu: dict[str, float] = {}
    for name, seconds in mapping(row["fixture_cpu_seconds"], f"{label}.fixture_cpu_seconds").items():
        if not name or not test_shards.valid_duration(seconds):
            raise ValueError(f"{label}.fixture_cpu_seconds: expected a named finite nonnegative timing")
        fixture_cpu[name] = float(seconds)
    return fixture_cpu


def _pytest_seconds(value: JsonValue, label: str) -> float:
    if not test_shards.valid_duration(value):
        raise ValueError(f"{label}: expected finite nonnegative seconds, got {value!r}")
    return float(value)


def _pytest_phases(row: JsonObject, label: str) -> dict[str, PhaseTiming] | None:
    if "phases" not in row:
        return None
    timings: dict[str, PhaseTiming] = {}
    for phase, value in mapping(row["phases"], f"{label}.phases").items():
        if phase not in ("setup", "call", "teardown"):
            raise ValueError(f"{label}.phases: unknown phase {phase!r}")
        fields = mapping(value, f"{label}.phases.{phase}")
        timings[phase] = {
            "cpu_seconds": _pytest_seconds(fields["cpu_seconds"], f"{label}.{phase}.cpu_seconds"),
            "wall_seconds": _pytest_seconds(fields["wall_seconds"], f"{label}.{phase}.wall_seconds"),
            "waited_child_cpu_seconds": _pytest_seconds(
                fields["waited_child_cpu_seconds"], f"{label}.{phase}.waited_child_cpu_seconds",
            ),
        }
    return timings


def _pytest_record(row: JsonObject, position: int) -> test_results.TestRecord:
    label = f"pytest result {position}"
    name = field(row["id"], str, label)
    outcome = test_results.Outcome(field(row["outcome"], str, label))
    condition = optional_field(row["condition"], str, label)
    cpu, duration = row["cpu_seconds"], row["duration_seconds"]
    optional_field(row["xdist_worker"], str, label)
    memory_exhausted = (
        optional_field(row.get("memory_exhausted"), bool, f"{label} ({name!r}).memory_exhausted")
        is True
    )
    assertions = row["assertions"]
    if assertions is not None and not test_shards.valid_assertion_count(assertions):
        raise ValueError(f"{label} ({name!r}).assertions: expected a nonnegative integer, got {assertions!r}")
    if (cpu, duration, outcome) == (None, None, test_results.Outcome.NOT_RUN):
        return test_results.TestRecord(
            name, outcome, None, condition, outcome.value, position,
            memory_exhausted=memory_exhausted,
        )
    source = _pytest_source(row, label, name)
    if not test_shards.valid_duration(cpu) or not test_shards.valid_duration(duration):
        raise ValueError(f"{label} ({name!r}): expected finite nonnegative CPU and wall seconds")
    child_field = "waited_child_cpu_seconds"
    child_cpu = _pytest_seconds(row[child_field], f"{label}.{child_field}") if child_field in row else None
    interval = resources.boundary(row["worker_pid"], row["started_at"], row["ended_at"])
    return test_results.TestRecord(
        name, outcome, duration, condition, outcome.value, position, interval,
        memory_exhausted=memory_exhausted, cpu_seconds=cpu,
        source=source, assertions=assertions, fixture_cpu_seconds=_pytest_fixture_cpu(row, label),
        phases=_pytest_phases(row, label), waited_child_cpu_seconds=child_cpu,
    )


def _pytest_selection_error(path: Path, only: str, rows: str) -> str:
    return (
        f"{path}: invalid pytest result report: expected one executed pytest row for {only!r} "
        f"and only 'not run' siblings, got {rows}"
    )


def _pytest_selected_result(
    path: Path, only: str, records: list[test_results.TestRecord],
) -> _Report:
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
) -> _Report:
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


def _tests_summary(
    child: RunResult, deadline: float, spec: _PythonTestsSpec,
) -> test_results.SuiteSummary:
    diagnostics = child.diagnostics()
    matches, evaluation = output_patterns.pattern_matches(
        output_patterns.command_patterns(spec),
        output_patterns.retained_output(child),
        max(0.0, deadline - time.monotonic()),
    )
    if matches is None:
        if evaluation is not None and ExecutionOutcome.from_execution(evaluation.execution).budget:
            reason = "test summary matching exceeded the remaining budget"
            execution = evaluation.execution
        else:
            reason = "test summary matching failed"
            execution = ExecutionOutcome.RUN_ERROR
        return test_results.SuiteSummary(None, None, failure=test_results.SuiteExecutionError(
            reason, execution=execution, diagnostics=diagnostics,
        ))
    CheckDeadline.mark("test count analysis")
    totals = matches.get("tests", [])
    ran, skipped, error = output_patterns.summarize_matches(
        spec, totals, matches.get(output_patterns.SKIPPED, []),
    )
    return test_results.SuiteSummary(
        ran, skipped, error=output_patterns.capture_reason(child, error), ambiguous=len(totals) > 1,
    )


def _tests_setup(
    root: Path, evidence_dir: Path, *, trace_shell: bool = False, coverage: bool = True,
) -> tuple[Path, list[str]]:
    data_dir = evidence_dir / "data"
    operation = "create coverage data directory"
    try:
        data_dir.mkdir()
        CheckDeadline.mark("coverage setup")
        python_prefix = _coverage_prefix(root, data_dir) if coverage else _python_prefix()
        if trace_shell:
            CheckDeadline.mark("Bash trace setup")
            operation = "set up Bash trace evidence"
            startup = Path(__file__).with_name(shell_syntax.TRACE_STARTUP)
            shutil.copyfile(startup, evidence_dir / startup.name)
            (evidence_dir / shell_syntax.TRACE_LOG).touch()
    except UnsupportedError as error:
        raise test_results.SuiteUnavailableError(
            str(error), execution=ExecutionOutcome.RUN_ERROR,
        ) from error
    except UsageError as error:
        raise test_results.SuiteConfigurationError(str(error)) from error
    except OSError as error:
        message = f"cannot {operation}: {error}"
        raise test_results.SuiteExecutionError(
            message, execution=ExecutionOutcome.RUN_ERROR,
        ) from error
    return data_dir, python_prefix


def _tests_evidence(
    evidence_dir: Path, root: Path, data_dir: Path, diagnostics: Diagnostics,
) -> test_results.CoverageEvidence:
    from .coverage_tool import coverage_config_problem

    settings = coverage_config_text(root)
    CheckDeadline.mark("coverage configuration validation")
    problem = coverage_config_problem(data_dir, settings)
    if problem is not None:
        raise test_results.SuiteConfigurationError(problem)
    combined_file = evidence_dir / "combined" / ".coverage"
    config_file = coverage_config_path(data_dir)
    try:
        CheckDeadline.mark("coverage combination")
        combine_coverage(data_dir, combined_file, settings)
    except (UnsupportedError, GateError) as error:
        raise test_results.SuiteUnavailableError(
            f"coverage combination failed: {error}", diagnostics=diagnostics,
        ) from error
    return test_results.CoverageEvidence(combined_file, config_file, settings)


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


def selection_refusal(context: AdapterContext, chosen: tuple[str, ...]) -> str | None:
    """Name why the suite command cannot select CHOSEN files, or None when it can."""
    spec = context.check.spec
    assert isinstance(spec, _PythonTestsSpec)
    try:
        runner = _selection_runner(context)
    except MeasurementUnavailableError as error:
        return f"the suite command cannot select files: {error}"
    if isinstance(runner, str):
        return f"the suite command {runner} cannot select files"
    kind, arguments = runner
    reason = (
        None if kind == suite_probe.PYTEST
        else test_shards.selection_widening(context.root, kind, arguments, chosen)
    )
    return None if reason is None else f"the suite command {' '.join(spec.run)!r} {reason}"


def _selection_arguments(
    context: AdapterContext, request: test_results.SuiteRequest,
) -> tuple[str, ...]:
    if request.only is not None:
        runner = _selection_runner(context)
        if isinstance(runner, str):
            raise MeasurementUnavailableError(
                f"expected a suite that can run one test alone, got tests with python runner using {runner}"
            )
        return "--only", request.only
    if request.files is not None:
        return "--files", *request.files
    return ()


def _scored_language_roles(scored: frozenset[str]) -> tuple[bool, bool]:
    """Report whether SCORED covers Python and traces shell commands."""
    return _PythonTestsSpec.runner_language in scored, SourceLanguage.BASH in scored


def _no_test_launch(
    context: AdapterContext, request: test_results.SuiteRequest,
) -> test_results.SuiteRead:
    coverage, trace_shell = _scored_language_roles(
        context.config.scored_languages(context.check)
    )
    data_dir, _prefix = _tests_setup(
        context.root, context.evidence_dir,
        trace_shell=trace_shell, coverage=coverage,
    )
    evidence_path: Path | None = None
    adapter_data: test_results.CoverageEvidence | None = None
    if coverage:
        settings = coverage_config_text(context.root)
        combined = context.evidence_dir / "combined" / ".coverage"
        unexecuted = [str(context.root / path) for path in sorted(request.reached)]
        write_unexecuted_coverage(combined, unexecuted)
        evidence_path = combined
        adapter_data = test_results.CoverageEvidence(
            combined, coverage_config_path(data_dir), settings,
        )
    return test_results.SuiteRead(
        records=None, location="unittest", selection_empty=True,
        evidence_path=evidence_path, adapter_data=adapter_data,
    )


@dataclass(frozen=True, kw_only=True)
class _PythonReadState:
    report: Path | None
    request: test_results.SuiteRequest
    spec: _PythonTestsSpec
    coverage: bool
    root: Path
    data_dir: Path

    @property
    def location(self) -> str:
        if self.report is not None and self.report.name == "pytest-results.json":
            return "pytest"
        return "unittest"

    def records(self, child: RunResult) -> _Report:
        if self.location == "pytest":
            return _pytest_result_report(self.report, only=self.request.only, coverage=self.coverage)
        report = self.report
        if report is not None and report.name == "unittest-results.json":
            if child.returncode and not report.exists():
                return None, None
        return _result_report(report, only=self.request.only)


def _read_python_suite(
    state: _PythonReadState, child: RunResult, deadline: float,
) -> test_results.SuiteRead:
    records, error = state.records(child)
    if error is not None:
        raise test_results.SuiteExecutionError.invalid_report(child, error)
    coverage: Callable[[], test_results.CoverageEvidence] | None = None
    if state.coverage:
        coverage = partial(
            _tests_evidence, state.data_dir.parent, state.root, state.data_dir, child.diagnostics(),
        )
    if state.request.files is not None and (child.returncode, records) == (5, []):
        summary = None
    else:
        summary = _tests_summary(child, deadline, state.spec)
    return test_results.SuiteRead(
        records=records,
        location=state.location,
        summary=summary,
        selection_empty=summary is None,
        report=state.report,
        coverage=coverage,
        leaks_measured=state.location == "unittest" and records is not None,
        leftovers=(("", state.request.temporary),),
    )


def prepare_suite(
    context: AdapterContext, request: test_results.SuiteRequest,
) -> test_results.SuiteLaunch | test_results.SuiteRead:
    """Prepare the configured Python suite command and the reader of its evidence."""
    if request.files == ():
        return _no_test_launch(context, request)
    root, check = context.root, context.check
    spec = check.spec
    assert isinstance(spec, _PythonTestsSpec)
    data_dir = context.evidence_dir / "data"
    selection = _selection_arguments(context, request)
    try:
        command, result_report = _test_command(root, spec.run, data_dir, selection=selection)
        argv = tuple(PolicyTable.expand_workers(command, Workers.default))
    except (OSError, UsageError) as error:
        reason = f"checks.{check.id}.{spec.runner_language}.run: {error}"
        raise test_results.SuiteConfigurationError(reason) from error
    shards = result_report == data_dir / "test-results.json"
    scored = context.config.scored_languages(check)
    coverage, trace_shell = _scored_language_roles(scored)
    if not coverage:
        selected, _names = select_files(
            context.config, check, context.inventory_files, context.classes, context.language_drivers,
        )
        coverage = spec.runner_language in source_languages(root, selected, context.classes).values()
    data_dir, python_prefix = _tests_setup(
        root, context.evidence_dir, trace_shell=trace_shell, coverage=coverage,
    )
    state = _PythonReadState(
        report=result_report, request=request, spec=spec, coverage=coverage, root=root, data_dir=data_dir,
    )
    environment = (
        {"BASH_ENV": str(context.evidence_dir / shell_syntax.TRACE_STARTUP)}
        if trace_shell
        else {}
    )
    return test_results.SuiteLaunch(
        command=tuple(_expand_run(argv, python_prefix, shards=shards)),
        read=partial(_read_python_suite, state),
        environment=environment,
        worker_argument=b"--worker" if shards else None,
    )


def _pytest_executable(root: Path, launcher: str) -> str:
    command = root / launcher if "/" in launcher else launcher
    selected = shutil.which(command)
    if selected is None:
        raise MeasurementUnavailableError(f"pytest command is missing: {launcher!r}")
    executable = Path(selected).with_name("python")
    return str(executable) if executable.is_file() else sys.executable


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
    if launcher == "{python}":
        executable = sys.executable
    elif re.fullmatch(r"python(?:3(?:\.\d+)?)?", Path(launcher).name):
        executable = launcher
    else:
        raise _unsupported_probe(argv)
    runner = _python_runner(root, argv)
    if runner:
        return executable, *runner
    raise _unsupported_probe(argv)


def _missing_suite_input(root: Path, kind: str, arguments: tuple[str, ...]) -> bool:
    if kind == doctest.__name__:
        files, _ = suite_probe.doctest_arguments(list(arguments))
        return any(not (root / file).exists() for file in files)
    if kind == suite_probe.PYTEST:
        return False
    start = test_shards.discovery_start(kind, arguments)
    return start is not None and not (root / start[0]).exists()


def probe_suite(
    root: Path, spec: AdapterSpec, directory: Path, selection: dict[str, str] | None,
    *, historical: bool = False,
) -> test_results.SuiteEvidence:
    """Discover Python test IDs or replay selected cases for a base-versus-candidate comparison."""
    assert isinstance(spec, _PythonTestsSpec)
    executable, kind, arguments = _probe_command(root, spec.run)
    arguments = PolicyTable.expand_workers(arguments, Workers.default)
    if historical and _missing_suite_input(root, kind, arguments):
        return test_results.SuiteEvidence.missing_input()
    state = RunState(directory)
    report = state.result
    request = state.write_request(selection)
    python = [executable, "-I", "-B", *python_tool_args(tool_cache_dir().resolve())]
    if kind in suite_probe.PROBES:
        probe_kind = _PROBE_KINDS[kind, historical]
        command = ProcessSupervisor.script_command(
            Path(__file__).with_name("suite_probe.py"),
            [probe_kind, str(request), str(report), *arguments],
            prefix=python,
        )
    else:
        command = ProcessSupervisor.script_command(
            Path(__file__).with_name("test_shards.py"),
            ["--_qg-unittest-probe", *environment_option(), kind, str(request), str(report), *arguments],
            prefix=python,
        )
    with Scratch.suite_directory() as temporary:
        environment = explicit_environment() | {"TMPDIR": str(temporary)}
        child = run(
            bind_environment(command, environment),
            cwd=root, env=environment, limits=RunLimits(budget_seconds=spec.budget_seconds),
        )
        evidence = test_results.read_suite_evidence(report, child, temporary=temporary)
    if kind not in suite_probe.PROBES:
        return replace(evidence, assertions=suite_probe.assertion_digests(evidence.definitions))
    return evidence
