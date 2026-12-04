"""Run Python tests under coverage and translate unittest evidence."""
from __future__ import annotations

import json
import os
import re
import shutil
import sys
import time
import unittest
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from functools import partial
from pathlib import Path
from typing import TypedDict, TypeGuard

from . import impact_anchor, languages, output_patterns, policy, pytest_evidence, python_impact
from . import resources, shell_syntax
from . import suite_probe, test_results
from . import test_shards as test_shards
from .adapter_core import AdapterContext, AdapterDescriptor, deferred_measurement, spec_budget, suite_spec
from .coverage_tool import (
    CoverageMode,
    combine_coverage,
    coverage_config_path,
    coverage_config_text,
    registry_dir,
    write_coverage_config,
)
from .files import MeasurementUnavailableError
from .gate_result import ERROR, TESTS_FIELD, CheckResult, TestEvidence, TimedCheck, tests_result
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
    Diagnostics,
    RunLimits,
    RunResult,
    default_workers,
    execution_outcome,
    mark_step,
    temporary_directory,
)
from .runner import run as run
from .test_results import finish_temporary, read_cleanup_errors, temporary_test_directory
from .tools import installed_tool, python_tool_args, tool_cache_dir


@dataclass(frozen=True)
class _PythonTestsSpec:
    run: tuple[str, ...]
    tests_pattern: str | None
    tests_pattern_re: re.Pattern[str] | None
    skipped_pattern: str | None
    skipped_pattern_re: re.Pattern[str] | None
    budget_seconds: int
    coverage: CoverageMode = CoverageMode.STATEMENT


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
    coverage = _coverage_mode(raw, path, full_key)
    if coverage != CoverageMode.PYTEST and (pattern_text is None or pattern is None):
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
    if coverage == CoverageMode.PYTEST and run[0] != "{python}":
        raise config_error(path, f"{full_key}.run", "a command starting with {python}", repr(run[0]))
    return _PythonTestsSpec(
        tuple(run),
        pattern_text,
        pattern,
        skipped_pattern_text,
        skipped_pattern,
        budget,
        coverage,
    )


def _coverage_mode(raw: RawTable, path: Path, key: str) -> CoverageMode:
    if "coverage" not in raw:
        return CoverageMode.STATEMENT
    mode = policy.string(raw, "coverage", path, f"{key}.coverage")
    try:
        return CoverageMode(mode)
    except ValueError as error:
        problem = config_error(path, f"{key}.coverage", "'statement', 'branch' or 'pytest'", repr(mode))
        raise problem from error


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
    prefix = _coverage_prefix_values(root, data_dir)
    return [*prefix, "--branch"] if branch else prefix


def _expand_run(
    run: tuple[str, ...],
    prefix: list[str],
    *,
    shards: bool,
    child_prefix: list[str] | None = None,
) -> list[str]:
    exported = prefix if child_prefix is None else child_prefix
    expanded: list[str] = []
    for argument in run:
        if argument == "{python}":
            expanded.extend(prefix)
        else:
            expanded.append(json.dumps(exported) if argument == "{python-prefix}" else argument)
    if shards:
        expanded.extend(("--python-prefix", json.dumps(exported)))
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
        return _instrumented_command(root, argv, data_dir)
    _refuse_worker_options(argv[2:])
    report = data_dir / "test-results.json"
    return (*argv, "--result-report", str(report), "--workers", str(default_workers())), report


def _instrumented_command(
    root: Path, argv: tuple[str, ...], data_dir: Path,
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
    return (*python, script, mode, str(report), *arguments), report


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
    test_shards.validate_records(
        document["records"],
        document["fixtures"],
        selection=test_shards.ExpectedOccurrences(ids=ids, expected=range(len(ids))))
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


def result_report(path: Path | None) -> test_results.UnittestEvidence:
    """Validate a shard runner's JSON report before using its case evidence."""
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


def _pytest_record(row: JsonObject, position: int) -> test_results.TestRecord:
    label = f"pytest result {position}"
    name = field(row["id"], str, label)
    outcome = test_results.Outcome(field(row["outcome"], str, label))
    condition = optional_field(row["condition"], str, label)
    cpu, duration = row["cpu_seconds"], row["duration_seconds"]
    if (cpu, duration, outcome) == (None, None, test_results.Outcome.NOT_RUN):
        return test_results.TestRecord(name, outcome, None, condition, outcome.value, position)
    if not test_shards.valid_duration(cpu) or not test_shards.valid_duration(duration):
        raise ValueError(f"{label} ({name!r}): expected finite nonnegative CPU and wall seconds")
    interval = resources.boundary(row["worker_pid"], row["started_at"], row["ended_at"])
    return test_results.TestRecord(
        name, outcome, duration, condition, outcome.value, position, interval, cpu_seconds=cpu,
    )


def _pytest_result_report(path: Path | None) -> test_results.UnittestEvidence:
    assert path is not None
    try:
        rows = array(load_json(path.read_text(encoding="utf-8")), "pytest results")
        return [
            _pytest_record(mapping(row, f"pytest result {index}"), index)
            for index, row in enumerate(rows)
        ], None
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


def _combine_tests_evidence(
    settings: str,
    data_dir: Path,
    combined_file: Path,
    diagnostics: Diagnostics,
    *,
    status: _PythonTestStatus,
) -> CheckResult | None:
    try:
        mark_step("coverage combination")
        datasets = combine_coverage(data_dir, combined_file, settings)
        if status.spec.coverage == CoverageMode.PYTEST:
            pytest_evidence.merge_child_reads(data_dir / pytest_evidence.REPORT_NAME, datasets)
    except (UnsupportedError, GateError, OSError, KeyError, ValueError) as error:
        return tests_result(
            f"coverage combination failed: {error}",
            evidence=TestEvidence(outcome="unsupported", diagnostics=diagnostics, report=False),
            source=TimedCheck(check=status.check, spec=status.spec, start=status.start, prefix=status.prefix),
        )
    return None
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
        python_prefix = _coverage_prefix(root, data_dir, branch=spec.coverage != CoverageMode.STATEMENT)
        if spec.coverage == CoverageMode.PYTEST:
            operation = "stage the gate's pytest plugin"
            plugin = Path(__file__).with_name("qg_pytest_coverage.py")
            shutil.copyfile(plugin, data_dir / plugin.name)
            (data_dir / "pytest-prefix.json").write_text(json.dumps(python_prefix), encoding="utf-8")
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
) -> test_results.CoverageEvidence | CheckResult:
    from .coverage_tool import coverage_config_problem

    settings = coverage_config_text(root, branch=status.spec.coverage != CoverageMode.STATEMENT)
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
    failure = _combine_tests_evidence(
        settings,
        data_dir,
        combined_file,
        diagnostics,
        status=status,
    )
    if failure is not None:
        return failure
    evidence = test_results.CoverageEvidence(combined_file, config_file, settings)
    if status.spec.coverage == CoverageMode.PYTEST:
        report = data_dir / pytest_evidence.REPORT_NAME
        return replace(evidence, export=partial(pytest_evidence.export_members, evidence, root, report))
    return evidence


type _Translator = Callable[[Path | None], test_results.UnittestEvidence]


def _run_python_tests(context: AdapterContext) -> CheckResult:
    """Execute a complete suite or a targeted suite backed by a verified full run."""
    impact = impact_anchor.CURRENT_IMPACT.get()
    spec = context.check.spec
    assert isinstance(spec, _PythonTestsSpec)
    reason = None
    if impact is not None and spec.coverage == CoverageMode.PYTEST:
        reason = impact.reason
        if impact.anchor is not None:
            try:
                return _run_delta(context, impact.anchor)
            except (GateError, OSError, KeyError, ValueError, SyntaxError) as error:
                if not impact.anchor.still_current():
                    reason = "candidate changed during targeted test measurement"
                    source = TimedCheck(
                        check=context.check, spec=spec, start=time.monotonic(), prefix=context.prefix,
                    )
                    return tests_result(
                        reason, configuration_error=True,
                        evidence=TestEvidence(outcome=ERROR, execution=ERROR), source=source,
                    )
                reason = str(error)
        explicit = context.check.id in (impact.explicit_nodes or {})
        if explicit and not (context.evidence_dir / "delta").exists():
            return _run_explicit_preflight(context, impact)
    if impact is not None and impact.deadline is not None:
        return tests_result(
            reason or "bounded preflight requires native pytest impact evidence",
            evidence=TestEvidence(outcome="unsupported", execution=ERROR),
            source=TimedCheck(check=context.check, spec=spec, start=time.monotonic(), prefix=context.prefix),
        )
    sampler = resources.Sampler()
    result = _run_suite(context, sampler)
    if reason is not None:
        result.report_fields["test_impact"] = dict(mode="full", widening_reason=reason)
    return test_results.report_resources(context, result, sampler)


def _preflight_check_budget(check: CheckDef, deadline: float | None) -> CheckDef:
    if deadline is None:
        return check
    spec = check.spec
    assert isinstance(spec, _PythonTestsSpec)
    remaining = int(deadline - time.monotonic())
    if remaining < 1:
        raise MeasurementUnavailableError("preflight targeted test budget exhausted")
    return replace(check, spec=replace(spec, budget_seconds=min(spec.budget_seconds, remaining)))


def _preflight_test_order(
    suite: str, planned: Mapping[str, object], state: impact_anchor.ImpactState,
) -> list[str]:
    previous = (state.previous_failures or {}).get(suite, {})
    rates = (state.test_rates or {}).get(suite, {})
    return sorted(planned, key=lambda node: (node not in previous, -rates.get(node, 0), node))


def _fresh_preflight(
    context: AdapterContext, state: impact_anchor.ImpactState, *,
    selected: list[str], deferred: list[str],
) -> CheckResult:
    request = context.evidence_dir / "preflight-selection.json"
    request.write_text(json.dumps({
        "selected": selected, "priority": selected, "fail_fast": state.fail_fast,
    }), encoding="utf-8")
    sampler = resources.Sampler()
    attempt = replace(context, check=_preflight_check_budget(context.check, state.deadline))
    result = _run_suite(attempt, sampler, selection=request)
    result.report_fields["test_impact"] = {
        "mode": "preflight_explicit", "selected": selected, "deferred": deferred,
    }
    return test_results.report_resources(context, result, sampler)


def _run_explicit_preflight(context: AdapterContext, state: impact_anchor.ImpactState) -> CheckResult:
    assert state.explicit_nodes is not None
    name = context.check.id
    previous = (state.previous_failures or {}).get(name, {})
    selected = _preflight_test_order(name, dict.fromkeys([*previous, *state.explicit_nodes[name]]), state)
    return _fresh_preflight(context, state, selected=selected, deferred=[])


def _budgeted_anchor_nodes(
    suite: str, planned: Mapping[str, object], durations: Mapping[str, float],
    state: impact_anchor.ImpactState,
) -> tuple[list[str], list[str]]:
    assert state.deadline is not None
    ordered = _preflight_test_order(suite, planned, state)
    previous = (state.previous_failures or {}).get(suite, {})
    retained = []
    deferred = []
    # Leave part of the wall allowance for import, collection and coverage.
    remaining = max(0.0, (state.deadline - time.monotonic()) * 0.8)
    for node in ordered:
        duration = durations.get(node)
        cost = max(0.1, duration) if duration is not None else 30.0
        if cost <= remaining or node in previous:
            retained.append(node)
            remaining -= cost
        else:
            deferred.append(node)
    return retained, deferred


def _run_delta(context: AdapterContext, anchor: impact_anchor.ImpactAnchor) -> CheckResult:
    impact = impact_anchor.CURRENT_IMPACT.get()
    if (impact is None or impact.deadline is None) and _needs_complete_suite(context):
        raise MeasurementUnavailableError("another check requires complete suite execution evidence")
    plan = python_impact.plan_suite(anchor, context.check.id, context.evidence_dir / "anchor")
    previous = (impact.previous_failures or {}).get(context.check.id, {}) if impact else {}
    for node in previous:
        if node not in plan.suite.paths:
            raise MeasurementUnavailableError(
                f"recently failing test is absent from the impact collection: {node}"
            )
        plan.reasons.setdefault(node, set()).add("recent gate failure")
    explicit = (impact.explicit_nodes or {}).get(context.check.id, {}) if impact else {}
    for node in explicit:
        if node not in plan.suite.paths:
            raise MeasurementUnavailableError(
                f"named preflight test is absent from the impact collection: {node}"
            )
        plan.reasons.setdefault(node, set()).add("explicit diff witness")
    directory = context.evidence_dir / "delta"
    directory.mkdir()
    request = directory / "selection.json"
    priority = list(previous)
    if impact is not None and impact.deadline is not None:
        durations = {record.name: record.duration for record in plan.suite.records}
        priority, deferred = _budgeted_anchor_nodes(context.check.id, plan.reasons, durations, impact)
        if deferred:
            if not priority:
                raise MeasurementUnavailableError("preflight found no impacted test within the budget")
            return _fresh_preflight(context, impact, selected=priority, deferred=deferred)
    plan.write_request(request, priority=priority, fail_fast=bool(impact and impact.fail_fast))
    sampler = resources.Sampler()
    check = _preflight_check_budget(context.check, impact.deadline if impact else None)
    attempt = replace(context, evidence_dir=directory, check=check)
    result = _run_suite(attempt, sampler, selection=request)
    report = directory / "data" / pytest_evidence.REPORT_NAME
    observed = pytest_evidence.read_pytest_evidence(report, complete=result.outcome == "pass")
    if any(record.outcome in (test_results.Outcome.FAILED, test_results.Outcome.ERRORED)
           for record in observed.records):
        if not anchor.still_current():
            raise MeasurementUnavailableError("candidate identity changed during the targeted suite")
        result.report_fields["test_impact"] = plan.report(observed)
        return test_results.report_resources(context, result, sampler)
    evidence = result.adapter_data
    if not isinstance(evidence, test_results.CoverageEvidence) or result.outcome != "pass":
        raise MeasurementUnavailableError(result.reason or "targeted suite did not produce usable evidence")
    python_impact.merge_impact(plan, observed, evidence.path)
    total = len(observed.paths)
    result.tests_ran, result.tests_skipped = total, 0
    result.measurement = dict(tests=total)
    result.report_fields["test_impact"] = plan.report(observed)
    return test_results.report_resources(context, result, sampler)


def _needs_complete_suite(context: AdapterContext) -> bool:
    return any(
        context.check.id in check.required and check.adapter not in (
            policy.AdapterName.PYTHON_CRAP, policy.AdapterName.VERIFICATION,
        )
        for check in context.config.checks.values()
    )


def _needs_shell_trace(context: AdapterContext) -> bool:
    return any(
        isinstance(check.spec, languages.ShellCrapSpec) and check.spec.requires == context.check.id
        for check in context.config.checks.values()
    )


def _run_suite(
    context: AdapterContext, sampler: resources.Sampler, *, selection: Path | None = None,
) -> CheckResult:
    root, check, prefix = context.root, context.check, context.prefix
    spec = check.spec
    assert isinstance(spec, _PythonTestsSpec)
    start = time.monotonic()
    deadline = start + spec.budget_seconds
    evidence_dir = context.evidence_dir
    try:
        argv, result_report = _test_command(
            root, spec.run, evidence_dir / "data", trusted=context.config.trusted_policy,
        )
    except (OSError, UsageError) as error:
        reason = f"checks.{check.id}.run: {error}"
        return tests_result(
            reason,
            configuration_error=True,
            evidence=TestEvidence(outcome=ERROR, execution=ERROR, diagnostics=Diagnostics(error=reason)),
            source=TimedCheck(check=check, spec=spec, start=start, prefix=prefix),
        )
    shards = False
    if spec.coverage == CoverageMode.PYTEST:
        result_report = evidence_dir / "data" / pytest_evidence.REPORT_NAME
    else:
        shards = result_report == evidence_dir / "data" / "test-results.json"
        if shards:
            sampler.worker_argument = b"--worker"
    trace_shell = _needs_shell_trace(context)
    setup = _tests_setup(
                root,
                evidence_dir,
                status=_PythonTestStatus(check=check, spec=spec, start=start, prefix=prefix),
                trace_shell=trace_shell)
    if isinstance(setup, CheckResult):
        return setup
    data_dir, python_prefix = setup
    mode_prefix = [*python_prefix, "--pytest"] if spec.coverage == CoverageMode.PYTEST else python_prefix
    command = _expand_run(argv, mode_prefix, shards=shards, child_prefix=python_prefix)
    environment = _test_environment()
    if selection is not None:
        shutil.copyfile(selection, data_dir / "pytest-selection.json")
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
        translate=_suite_translator(context, result_report),
        evidence=_CollectedTestEvidence(
            deadline=deadline,
            data_dir=data_dir,
            report=result_report,
            temporary_reason=temporary_reason,
            sampler=sampler,
        ),
    )


def _suite_translator(context: AdapterContext, report: Path | None) -> _Translator:
    if report is not None and report.name == "pytest-results.json":
        return _pytest_result_report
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
    status = _PythonTestStatus(check=check, spec=spec, start=start, prefix=prefix)
    read_summary: Callable[[], test_results.PythonSummary] = partial(
        _tests_summary, child.combined_text, diagnostics, evidence.deadline, status=status,
    )
    translator: _Translator = (
        partial(_read_unittest_run, child=child, driver=translate)
        if evidence.report is not None and evidence.report.name == "unittest-results.json"
        else translate
    )
    driver = "pytest" if translate is _pytest_result_report else "unittest"
    native = None
    if spec.coverage == CoverageMode.PYTEST:
        assert evidence.report is not None
        native, error = _pytest_report(evidence.report, child)
        translator = partial(_translate_pytest, native, error)
        summary = read_summary if spec.tests_pattern is not None else None
        read_summary = partial(_pytest_summary, native, error, recorded=summary)
        driver = "pytest"
    result = test_results.finish_python(
        context,
        start,
        child,
        report_tools=test_results.PythonReportTools(
            translator=translator,
            read_summary=read_summary,
            collect_coverage=lambda: _tests_evidence(
                context.evidence_dir, context.root, evidence.data_dir, diagnostics, status=status,
            ),
            sampler=evidence.sampler,
        ),
        report_files=test_results.PythonReportFiles(
            report=evidence.report, temporary_reason=evidence.temporary_reason, driver=driver,
        ),
    )
    if native is not None:
        result.report_fields["test_collection"] = {
            "selected": native.selected, "deselected": native.deselected,
        }
    return result


def _pytest_report(
    path: Path, child: RunResult,
) -> tuple[pytest_evidence.PytestEvidence | None, str | None]:
    try:
        native = pytest_evidence.read_pytest_evidence(path, complete=child.returncode == 0)
    except (GateError, OSError, KeyError, ValueError, RecursionError) as error:
        return None, f"invalid gate pytest evidence: {error}"
    return native, None


def _translate_pytest(
    native: pytest_evidence.PytestEvidence | None, error: str | None, _path: Path | None,
) -> test_results.UnittestEvidence:
    return (None if native is None else native.records), error


def _pytest_summary(
    native: pytest_evidence.PytestEvidence | None,
    error: str | None,
    *,
    recorded: Callable[[], test_results.PythonSummary] | None,
) -> test_results.PythonSummary:
    if native is None:
        return None, None, error, None
    ran = len(native.records)
    skipped = sum(record.outcome == test_results.Outcome.SKIPPED for record in native.records)
    if recorded is not None:
        counts = recorded()
        if counts[2] is not None or counts[3] is not None:
            return counts
        if counts[:2] != (ran, skipped):
            return ran, skipped, "test summary differs from native pytest evidence", None
    return ran, skipped, None, None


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


def replay_pytest_failures(
    root: Path, spec: object, selection: dict[str, str], *, budget: int,
) -> test_results.SuiteEvidence:
    """Run only previously failing pytest nodes under the trusted suite definition."""
    assert isinstance(spec, _PythonTestsSpec)
    if spec.coverage != CoverageMode.PYTEST or _probe_command(root, spec.run)[1] != suite_probe.PYTEST:
        raise MeasurementUnavailableError("failure history requires a native pytest command")
    with temporary_directory(prefix="qg-failure-history-") as directory:
        return probe_suite(
            root, replace(spec, budget_seconds=min(spec.budget_seconds, budget)),
            Path(directory), selection,
        )


def _python_tests_spec(raw: RawTable, _root: Path, path: Path, key: str) -> ParsedSpec:
    return suite_spec(_parse_spec(raw, path, key))



ADAPTER = AdapterDescriptor(
    policy.AdapterName.PYTHON_TESTS,
    ("run", "tests_pattern", "skipped_pattern", "budget_seconds", "coverage"),
    _python_tests_spec,
    _run_python_tests,
    budget=spec_budget,
    runs_suite=True,
    measures="tree",
    layer="no_debt",
)
