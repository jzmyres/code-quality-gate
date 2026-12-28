"""Run Python tests under coverage and translate unittest evidence."""
from __future__ import annotations

import re
import shutil
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from functools import partial
from pathlib import Path
from typing import ClassVar, TypedDict, TypeGuard

from . import resources, shell_syntax, suite_probe, test_results
from .suite_journal import journal_for
from . import test_shards as test_shards
from .adapter_core import AdapterContext
from .suite_evidence import SuiteCoverage
from .coverage_tool import (
    combine_coverage,
    combine_datasets,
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
from .runner import ExecutionOutcome, Diagnostics, ProcessSupervisor, RunResult, Workers
from .runner import CheckDeadline
from .runner import environment_option
from .tools import installed_tool, python_argument_start, python_tool_args, tool_cache_dir


type _Runner = tuple[str, str, tuple[str, ...]]


@dataclass(frozen=True)
class _PythonTestsSpec(SuiteSpec):
    runner_language: ClassVar[str] = SourceLanguage.PYTHON
    run: tuple[str, ...]
    budget_seconds: int
    runner: _Runner

    @property
    def declared_paths(self) -> tuple[str, ...]:
        """Name the suite command's arguments, among them the runner file it starts."""
        return self.run


def parse_spec(
    raw: RawTable, path: Path, full_key: str
) -> _PythonTestsSpec:
    """Validate the suite command and time budget for Python coverage."""
    table = PolicyTable(raw, path, full_key)
    run = table.argv()
    budget = table.budget_seconds()
    runner = _probe_runner(path.parent, run)
    if runner is None:
        command = " ".join(run)
        raise table.error(
            "run",
            "a runner that reports a result for each test (unittest, test_shards.py or pytest)",
            f"{command!r}, which cannot report a result for each test",
        )
    _executable, kind, arguments = runner
    return _PythonTestsSpec(run, budget, runner, discovery=test_shards.discovery_start(kind, arguments))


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


def uses_shard_runner(root: Path, command: tuple[str, ...]) -> bool:
    """Identify commands that accept the bundled sharder's worker options."""
    if len(command) < 2 or command[0] != "{python}":
        return False
    script = root / command[1]
    return script.is_file() and script.samefile(test_shards.__file__)


def _refuse_selection(arguments: tuple[str, ...], *, shards: bool) -> None:
    repository = "--repository-files"
    plugins = [suite_probe.plugin_spelling(name) for name in ("--files", "--not-files", repository)]
    spellings = {
        **suite_probe.selection_spellings(abbreviated=shards), repository: repository,
        **dict(zip(plugins, plugins, strict=True)),
    }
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
) -> tuple[tuple[str, ...], Path]:
    shards = uses_shard_runner(root, argv)
    if "/" in argv[0] and not (root / argv[0]).exists():
        raise UsageError(f"suite launcher {argv[0]!r} does not exist")
    _refuse_selection(argv, shards=shards)
    if not shards:
        return _instrumented_command(root, argv, data_dir, selection=selection)
    _refuse_worker_options(argv[2:])
    report = data_dir / "test-results.json"
    return (
        *argv, "--result-report", str(report), "--workers", str(Workers.default()),
        "--repository-files", str(RunState(data_dir).repository_files),
        *environment_option(), *selection,
    ), report


def _instrumented_command(
    root: Path, argv: tuple[str, ...], data_dir: Path, *, selection: tuple[str, ...] = (),
) -> tuple[tuple[str, ...], Path]:
    executable, kind, arguments = _probe_command(root, argv)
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
    else:
        assert kind == suite_probe.PYTEST
        report = data_dir / "pytest-results.json"
        command = ProcessSupervisor.script_command(
            Path(__file__).with_name("suite_probe.py"),
            ["--_qg-pytest-run", str(report), *arguments, *selection],
            prefix=python,
        )
    return tuple(command), report


class _UnittestReport(TypedDict):
    ids: list[str]
    records: list[test_shards.ReportRecord]
    fixtures: list[Sequence[str]]


def _read_result_report(path: Path) -> _UnittestReport:
    try:
        document = load_json(path.read_text(encoding="utf-8"))
        if not isinstance(document, dict) or not _validate_result_document(document):
            raise ValueError("expected only the ids, records and fixtures keys")
    except FileNotFoundError as error:
        raise ValueError(f"{path}: test result report is missing") from error
    except (OSError, ValueError, RecursionError) as error:
        raise ValueError(f"{path}: invalid test result report: {error}") from error
    return document


def _validate_result_document(document: JsonObject) -> TypeGuard[_UnittestReport]:
    if set(document) != {"ids", "records", "fixtures"}:
        return False
    ids = document["ids"]
    if not test_shards.valid_ids(ids):
        raise ValueError("expected a discovery ID list of strings")
    test_shards.validate_records(ids, document["records"], document["fixtures"])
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


def _result_report(path: Path) -> _Report:
    """Validate a shard runner's JSON report before using its case evidence."""
    try:
        report = _read_result_report(path)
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
    interval = resources.boundary(row["worker_pid"], row["started_at"], row["ended_at"])
    return test_results.TestRecord(
        name, outcome, duration, condition, outcome.value, position, interval,
        memory_exhausted=memory_exhausted, cpu_seconds=cpu,
        source=source, assertions=assertions,
    )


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


def _pytest_result_report(path: Path, *, coverage: bool = True) -> _Report:
    document: JsonValue = None
    try:
        document = load_json(path.read_text(encoding="utf-8"))
        rows = array(document, "pytest results")
        records = [
            _pytest_record(mapping(row, f"pytest result {index}"), index)
            for index, row in enumerate(rows)
        ]
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as error:
        return None, f"{path}: invalid pytest result report: {error}"
    if unsaved := _workers_without_coverage(rows, path.parent, coverage=coverage):
        return None, f"pytest-xdist worker {', '.join(unsaved)} saved no coverage dataset in {path.parent}"
    return records, None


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


def selection_refusal(context: AdapterContext, chosen: tuple[str, ...]) -> str | None:
    """Name why the suite command cannot select CHOSEN files, or None when it can."""
    spec = context.check.spec
    assert isinstance(spec, _PythonTestsSpec)
    try:
        _, kind, arguments = _resolve_runner(context.root, spec.runner)
    except MeasurementUnavailableError as error:
        return f"the suite command cannot select files: {error}"
    reason = (
        None if kind == suite_probe.PYTEST
        else test_shards.selection_widening(context.root, kind, arguments, chosen)
    )
    return None if reason is None else f"the suite command {' '.join(spec.run)!r} {reason}"


def _selection_arguments(cases: test_results.CaseSelection) -> tuple[str, ...]:
    if cases.files is not None:
        return "--files", *cases.files
    return ("--not-files", *cases.excluded) if cases.excluded else ()


def _suite_coverage(
    context: AdapterContext, *, select_files_for_coverage: bool,
) -> tuple[bool, bool]:
    """Report whether the suite language is scored and whether Bash is traced."""
    check = context.check
    spec = check.spec
    assert isinstance(spec, _PythonTestsSpec)
    scored = context.config.scored_languages(check)
    coverage = spec.runner_language in scored
    trace_shell = SourceLanguage.BASH in scored
    if select_files_for_coverage and not coverage:
        selected, _names = select_files(
            context.config, check, context.inventory_files, context.classes, context.language_drivers,
        )
        coverage = spec.runner_language in source_languages(
            context.root, selected, context.classes,
        ).values()
    return coverage, trace_shell


def _no_test_launch(
    context: AdapterContext, request: test_results.SuiteRequest,
) -> test_results.SuiteRead:
    coverage, trace_shell = _suite_coverage(context, select_files_for_coverage=False)
    data_dir, _prefix = _tests_setup(
        context.root, context.evidence_dir,
        trace_shell=trace_shell, coverage=coverage,
    )
    evidence_path: Path | None = None
    adapter_data: test_results.CoverageEvidence | None = None
    if coverage:
        settings = coverage_config_text(context.root)
        combined = context.evidence_dir / "combined" / ".coverage"
        unexecuted = [str(context.root / path) for path in sorted(request.cases.reached)]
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
    report: Path
    request: test_results.SuiteRequest
    coverage: bool
    root: Path
    data_dir: Path

    @property
    def location(self) -> str:
        if self.report.name == "pytest-results.json":
            return "pytest"
        return "unittest"

    def records(self) -> _Report:
        if self.location == "pytest":
            return _pytest_result_report(self.report, coverage=self.coverage)
        return _result_report(self.report)


def _read_python_suite(
    state: _PythonReadState, child: RunResult,
) -> test_results.SuiteRead:
    records, error = state.records()
    if error is not None:
        raise test_results.SuiteExecutionError.invalid_report(child, error)
    coverage: Callable[[], test_results.CoverageEvidence] | None = None
    if state.coverage:
        coverage = partial(
            _tests_evidence, state.data_dir.parent, state.root, state.data_dir, child.diagnostics(),
        )
    selection_empty = state.request.cases.by_file and (child.returncode, records) == (5, [])
    return test_results.SuiteRead(
        records=records,
        location=state.location,
        selection_empty=selection_empty,
        report=state.report,
        coverage=coverage,
        leaks_measured=state.location == "unittest" and records is not None,
        leftovers=(("", state.request.temporary),),
    )


def prepare_suite(
    context: AdapterContext, request: test_results.SuiteRequest,
) -> test_results.SuiteLaunch | test_results.SuiteRead:
    """Prepare the configured Python suite command and the reader of its evidence."""
    if request.cases.files == ():
        return _no_test_launch(context, request)
    root, check = context.root, context.check
    spec = check.spec
    assert isinstance(spec, _PythonTestsSpec)
    data_dir = context.evidence_dir / "data"
    selection = _selection_arguments(request.cases)
    try:
        command, result_report = _test_command(root, spec.run, data_dir, selection=selection)
        argv = PolicyTable.expand_workers(command, Workers.default)
    except MeasurementUnavailableError as error:
        raise test_results.SuiteUnavailableError(
            str(error), execution=ExecutionOutcome.RUN_ERROR,
        ) from error
    except (OSError, UsageError) as error:
        reason = f"checks.{check.id}.{spec.runner_language}.run: {error}"
        raise test_results.SuiteConfigurationError(reason) from error
    worker_argument = None
    if result_report == data_dir / "test-results.json":
        argv += ("--python-prefix", "{python-prefix}")
        worker_argument = b"--worker"
    coverage, trace_shell = _suite_coverage(context, select_files_for_coverage=True)
    data_dir, python_prefix = _tests_setup(
        root, context.evidence_dir, trace_shell=trace_shell, coverage=coverage,
    )
    RunState(data_dir).write_repository_files(context.inventory_files)
    state = _PythonReadState(
        report=result_report, request=request, coverage=coverage, root=root, data_dir=data_dir,
    )
    environment = (
        {"BASH_ENV": str(context.evidence_dir / shell_syntax.TRACE_STARTUP)}
        if trace_shell
        else {}
    )
    return test_results.SuiteLaunch(
        command=PolicyTable.expand_python(argv, python_prefix),
        read=partial(_read_python_suite, state),
        environment=environment,
        worker_argument=worker_argument,
        journal=journal_for(result_report),
    )


_PYTEST_LAUNCHERS = {suite_probe.PYTEST, "py.test"}
_MODULE_PROBE_PREFIXES = {
    ("-m", test_shards.UNITTEST_KIND), ("-m", suite_probe.PYTEST),
}


def _probe_runner(
    root: Path, argv: tuple[str, ...],
) -> _Runner | None:
    launcher = argv[0]
    if Path(launcher).name in _PYTEST_LAUNCHERS:
        return launcher, suite_probe.PYTEST, argv[1:]
    if uses_shard_runner(root, argv):
        return sys.executable, test_shards.SHARDS_KIND, argv[2:]
    if launcher == "{python}":
        launcher = sys.executable
    elif not re.fullmatch(r"python(?:3(?:\.\d+)?)?", Path(launcher).name):
        return None
    arguments = argv[python_argument_start(argv, 1):]
    if arguments[:2] in _MODULE_PROBE_PREFIXES:
        return launcher, arguments[1], arguments[2:]
    return None


def _probe_command(root: Path, argv: tuple[str, ...]) -> _Runner:
    runner = _probe_runner(root, argv)
    if runner is None:
        raise MeasurementUnavailableError(f"expected unittest, test_shards.py or pytest: {argv!r}")
    return _resolve_runner(root, runner)


def _resolve_runner(root: Path, runner: _Runner) -> _Runner:
    """Resolve a pytest launcher in the checkout where the suite will run."""
    launcher, kind, arguments = runner
    if Path(launcher).name not in _PYTEST_LAUNCHERS:
        return runner
    command = root / launcher if "/" in launcher else launcher
    selected = shutil.which(command)
    if selected is None:
        raise MeasurementUnavailableError(f"pytest command is missing: {launcher!r}")
    python = Path(selected).with_name("python")
    executable = str(python) if python.is_file() else sys.executable
    return executable, kind, arguments


def _missing_suite_input(root: Path, kind: str, arguments: tuple[str, ...]) -> bool:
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
    executable, kind, arguments = _resolve_runner(root, spec.runner)
    arguments = PolicyTable.expand_workers(arguments, Workers.default)
    if historical and _missing_suite_input(root, kind, arguments):
        return test_results.SuiteEvidence.missing_input()
    state = RunState(directory)
    report = state.result
    request = state.write_request(selection)
    python = [executable, "-I", "-B", *python_tool_args(tool_cache_dir().resolve())]
    if kind == suite_probe.PYTEST:
        probe_kind = suite_probe.HISTORICAL_PYTEST if historical else suite_probe.PYTEST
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
    evidence = test_results.run_probe(command, root, report, spec.budget_seconds)
    if kind != suite_probe.PYTEST:
        return replace(evidence, assertions=suite_probe.assertion_digests(evidence.definitions))
    return evidence


def merge_coverage_evidence(
    left: SuiteCoverage, right: SuiteCoverage, directory: Path,
) -> None:
    """Combine Python line coverage and append the remaining tests' shell traces."""
    trace = directory / shell_syntax.TRACE_LOG
    if trace.exists():
        with (directory.parent / trace.name).open("ab") as combined, trace.open("rb") as source:
            shutil.copyfileobj(source, combined)
    if left is None or right is None:
        return
    assert isinstance(left, test_results.CoverageEvidence)
    assert isinstance(right, test_results.CoverageEvidence)
    destination = directory / "joined" / ".coverage"
    combine_datasets([left.path, right.path], destination)
    destination.replace(right.path)
