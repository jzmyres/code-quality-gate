"""Judge suites and report their results from runner measurements."""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import time
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from enum import StrEnum
from pathlib import Path
from typing import Any

from .files import MeasurementUnavailableError
from .gate_result import (
    _check_result,
    _combined_reason,
    _finish_test_result,
    _merge_temporary_reason,
    _tests_result,
)
from .json_input import load_json
from .policy import UsageError
from .ratchet import FindingResult
from .resources import Boundary, Sampler
from .runner import RunResult, execution_outcome
from .tools import _make_directories_writable

TEMPORARY_PATH_LIMIT = 10


def _temporary_test_directory() -> Path:
    """Create the fresh directory a test suite receives as TMPDIR."""
    try:
        return Path(tempfile.mkdtemp(prefix="qg-t-"))
    except OSError as error:
        raise UsageError(
            f"cannot create the temporary directory: {error}"
        ) from error


def _temporary_paths(directory: Path) -> list[str]:
    """Every path left under DIRECTORY, relative to it and sorted."""
    paths: list[str] = []

    def fail(error: OSError) -> None:
        raise error

    for current, directories, files in os.walk(directory, onerror=fail):
        base = Path(current)
        paths.extend(
            str((base / name).relative_to(directory))
            for name in (*directories, *files)
        )
    return sorted(paths)


def _temporary_count(count: int, singular: str, plural: str) -> str:
    return f"{count} {singular if count == 1 else plural}"


def _temporary_entries(paths: list[str]) -> list[tuple[str, int]]:
    """The entries PATHS left in the suite's TMPDIR, with their path counts."""
    counts: dict[str, int] = {}
    for relative in paths:
        entry = relative.split(os.sep, 1)[0]
        counts[entry] = counts.get(entry, 0) + 1
    return sorted(counts.items())


def _temporary_entry_text(name: str, count: int) -> str:
    if count == 1:
        return name
    return f"{name} ({_temporary_count(count, 'path', 'paths')})"


def _temporary_reason(paths: list[str]) -> str | None:
    if len(paths) > 0:
        entries = _temporary_entries(paths)
        shown = ", ".join(
            _temporary_entry_text(name, count)
            for name, count in entries[:TEMPORARY_PATH_LIMIT]
        )
        more = len(entries) - TEMPORARY_PATH_LIMIT
        if more > 0:
            shown = f"{shown}, and {more} more"
        return (
            f"{_temporary_count(len(entries), 'entry', 'entries')} "
            f"({_temporary_count(len(paths), 'path', 'paths')}) "
            f"left in the suite's TMPDIR: {shown}"
        )
    return None


def _remove_temporary_directory(directory: Path) -> str | None:
    if not os.path.lexists(directory):
        return None
    try:
        _make_directories_writable(directory)
        shutil.rmtree(directory)
    except OSError as error:
        return f"cannot remove the temporary directory {directory}: {error}"
    return None


def _finish_temporary(directory: Path) -> list[str]:
    """List the paths left in DIRECTORY, then remove it."""
    paths: list[str] = []
    listing_error: str | None = None
    try:
        paths = _temporary_paths(directory)
    except OSError as error:
        listing_error = f"cannot list the temporary directory {directory}: {error}"
    removal_error = _remove_temporary_directory(directory)
    if removal_error is not None:
        raise UsageError(removal_error)
    if listing_error is not None:
        raise UsageError(listing_error)
    return paths


class Outcome(StrEnum):
    PASSED = "passed"
    FAILED = "failed"
    SKIPPED = "skipped"
    ERRORED = "errored"
    NOT_RUN = "not run"


@dataclass(frozen=True)
class SuiteEvidence:
    tests: dict[str, str]
    outcomes: dict[str, Outcome]
    collection_errors: dict[str, str]


def _suite_probe_error(child: RunResult) -> str:
    return (child.error or child.diagnostics().output_tail.strip()
            or f"{child.execution}, exit {child.returncode}")


def read_suite_evidence(report: Path, child: RunResult) -> SuiteEvidence:
    if (child.execution, child.returncode) != ("completed", 0):
        raise MeasurementUnavailableError(f"suite could not start or complete: {_suite_probe_error(child)}")
    try:
        document = load_json(report.read_text(encoding="utf-8"))
        return SuiteEvidence(
            document["tests"], {name: Outcome(status) for name, status in document["outcomes"].items()},
            document["collection_errors"],
        )
    except (KeyError, TypeError, AttributeError, OSError, ValueError) as error:
        raise MeasurementUnavailableError(f"invalid suite evidence: {error}") from error


@dataclass(frozen=True)
class TestRecord:
    name: str
    outcome: Outcome
    duration: float | None
    failure_text: str | None
    native_outcome: str
    position: int | None = None
    expected: bool | None = None
    boundary: Boundary | None = None
    peak_rss_mib: float | None = None
    samples: int = 0
    memory_reason: str | None = "test boundary unavailable"
    worker_pid: int | None = None


@dataclass(frozen=True)
class Counts:
    ran: int
    skipped: int

    @property
    def executed(self) -> int:
        return self.ran - self.skipped

    def fields(self) -> dict[str, Any]:
        return dict(measurement={"tests": self.executed}, tests_ran=self.ran, tests_skipped=self.skipped)


def count_outcomes(records: Sequence[TestRecord]) -> Counter[Outcome]:
    return Counter(record.outcome for record in records)


def ert_native_counts(records: Sequence[TestRecord]) -> dict[str, int]:
    outcomes = count_outcomes(records)
    return {outcome.value: outcomes[outcome] for outcome in (Outcome.PASSED, Outcome.FAILED, Outcome.SKIPPED)}


def _failures(records: Sequence[TestRecord]) -> list[TestRecord]:
    return [record for record in records if record.outcome in (Outcome.FAILED, Outcome.ERRORED)]


def _findings(
    failures: Sequence[TestRecord], location: str,
) -> list[FindingResult]:
    return [
        FindingResult(
            subject=name, value=1, bound=None, threshold=0, baseline_reason=None,
            blocking=True, location=location,
        )
        for name in sorted({record.name for record in failures})
    ]


def _native_row(record: TestRecord, sampler: Sampler | None) -> dict[str, Any]:
    worker_pid, started_at, ended_at = record.boundary or (record.worker_pid, None, None)
    if sampler is not None:
        record = replace(record, **sampler.test_memory(worker_pid, started_at, ended_at))
    row = {
        "position": record.position, "id": record.name,
        "outcome": record.native_outcome, "duration_seconds": record.duration,
        "worker_pid": worker_pid,
        "started_at": started_at, "ended_at": ended_at,
        "peak_rss_mib": record.peak_rss_mib, "samples": record.samples,
        "memory_reason": record.memory_reason,
    }
    if record.expected is not None:
        row["expected"] = record.expected
        if not record.expected:
            row["condition"] = record.failure_text
    return row


def _native_rows(records: Sequence[TestRecord], sampler: Sampler | None) -> list[dict[str, Any]]:
    return [_native_row(record, sampler) for record in records if record.position is not None]


def _top_tests(rows: list[dict], field: str) -> list[dict]:
    measured = (row for row in rows if row[field] is not None)
    return sorted(measured, key=lambda row: (-row[field], row["position"]))[:10]


def _resource_line(label: str, rows: list[dict], field: str, unit: str) -> str:
    values = ", ".join(f"{json.dumps(row['id'])} ({row[field]:.3f}{unit})" for row in rows[:3])
    return f"{label}: {values or 'not measured'}"


def _peak_memory_text(summary: dict) -> str:
    if summary["peak_pss_mib"] is None:
        return f"peak memory not measured ({summary['memory_reason']})"
    return f"peak {summary['peak_pss_mib']:.0f} MiB PSS, {summary['processes_at_peak_pss']} processes"


def _suite_summary_text(result: Any) -> str:
    count = (result.measurement or {}).get("tests")
    tests = "test count unavailable" if count is None else f"{count} tests"
    tool = result.tool or {}
    version = f", Emacs {tool['version']}" if tool.get("name") == "Emacs" else ""
    return f"{tests}{version}, {result.duration_seconds:.2f}s"


def _print_resources(prefix: str, result: Any, summary: dict) -> None:
    stream = sys.stdout if result.outcome == "pass" else sys.stderr
    outcome = {"pass": "passed", "fail": "failed"}.get(result.outcome, result.outcome)
    print(
        f"{prefix}: {outcome} ({_suite_summary_text(result)}, {_peak_memory_text(summary)})",
        file=stream, flush=True,
    )
    for label, key, field, unit in (
        ("slowest tests", "slowest_tests", "duration_seconds", "s"),
        ("highest-memory tests", "highest_memory_tests", "peak_rss_mib", " MiB RSS"),
    ):
        print(f"{prefix}: {_resource_line(label, summary[key], field, unit)}", file=stream, flush=True)


def _run_resources(rows: list[dict], sampler: Sampler, sharded: bool) -> dict:
    pids = {row["worker_pid"] for row in rows if row["worker_pid"] is not None}
    if sharded:
        return sampler.summary(pids | sampler.direct_workers)
    if sampler.worker_argument is not None:
        pids.update(sampler.direct_workers)
    return sampler.summary(pids or None)


def report_resources(
    context: Any, result: Any, sampler: Sampler, *, sharded: bool = False,
) -> Any:
    rows = result.report_fields.get("test_results", [])
    summary = _run_resources(rows, sampler, sharded)
    summary["slowest_tests"] = _top_tests(rows, "duration_seconds")
    summary["highest_memory_tests"] = _top_tests(rows, "peak_rss_mib")
    result.report_fields["test_resources"] = summary
    path = context.evidence_dir / "test-resources.json"
    try:
        path.write_text(json.dumps(rows, allow_nan=False) + "\n", encoding="utf-8")
    except OSError as error:
        result = _finish_test_result(result, f"cannot write {path}: {error}", context.prefix)
    _print_resources(context.prefix, result, summary)
    return result


def _zero_tests_reason(counts: Counts) -> str | None:
    if counts.executed == 0:
        return f"no test executed: {counts.ran} ran, {counts.skipped} skipped; zero tests is not a pass"
    return None


def _unexpected_reason(failures: Sequence[TestRecord]) -> str:
    details = "; ".join(
        f"{record.name}: {record.failure_text or record.native_outcome}" for record in failures
    )
    return f"unexpected test results: {details}"


def _ert_reason(counts: Counts, outcomes: Counter[Outcome], failures: list[TestRecord]) -> str | None:
    if failures:
        return _unexpected_reason(failures)
    zero_reason = _zero_tests_reason(counts)
    if zero_reason is not None:
        return zero_reason
    if outcomes[Outcome.NOT_RUN]:
        return "ERT did not complete all selected tests"
    return None


def finish_ert(
    context: Any, start: float, child: Any, records: list[TestRecord],
    evidence: Path, definitions: list, version: str, temporary_reason: str | None,
    *, sampler: Sampler | None = None,
) -> Any:
    outcomes = count_outcomes(records)
    counts = Counts(len(records), outcomes[Outcome.SKIPPED])
    failures = _failures(records)
    reason = _ert_reason(counts, outcomes, failures)
    spec = context.check.spec
    result = _check_result(
        context.check, start, "fail" if reason else "pass", reason=reason,
        diagnostics=child.diagnostics(), budget_seconds=spec.budget_seconds, evidence_path=evidence,
        tool={"name": "Emacs", "version": version}, adapter_data=definitions,
        report_fields={"definitions": definitions, "test_results": _native_rows(records, sampler)},
        findings=_findings(failures, spec.suite), **counts.fields(),
    )
    _merge_temporary_reason(result, temporary_reason)
    if result.reason is not None:
        print(f"{context.prefix}: {result.reason} (Emacs {version})", file=sys.stderr)
    return result


@dataclass(frozen=True)
class CoverageEvidence:
    path: Path
    configuration: Path
    settings: str


def _python_summary_reason(
    returncode: int | None, count_error: str | None, counts: Counts | None,
) -> tuple[str | None, str]:
    if count_error and (returncode == 0 or "ambiguous test summary" in count_error):
        return count_error, "unsupported"
    return _python_exit_reason(returncode, counts), "fail"


def _python_exit_reason(returncode: int | None, counts: Counts | None) -> str | None:
    reason = _zero_tests_reason(counts) if counts is not None else None
    if returncode == 0:
        return reason
    exit_reason = f"command exited {returncode}"
    return f"{exit_reason} and {reason}" if reason else exit_reason


def _python_summary_result(
    context: Any, child: Any, start: float, summary: tuple,
) -> Any:
    ran, skipped, count_error, failure = summary
    if failure is not None:
        return failure
    counts = None if None in (ran, skipped) else Counts(ran, skipped)
    reason, outcome = _python_summary_reason(child.returncode, count_error, counts)
    fields = counts.fields() if counts is not None else {}
    check = context.check
    if reason is not None:
        return _tests_result(
            check, check.spec, start, context.prefix, reason, outcome=outcome,
            diagnostics=child.diagnostics(), report=False, **fields,
        )
    return _check_result(
        check, start, "pass", budget_seconds=check.spec.budget_seconds,
        diagnostics=child.diagnostics(), **fields,
    )


def _unittest_report_error(
    report: Path | None, child: Any, failures: list[Any], error: str | None,
) -> str | None:
    if child.returncode == 0 and failures:
        subjects = ", ".join(finding.subject for finding in failures)
        return f"{report}: command exited 0 with failing unittest evidence: {subjects}"
    return error


def _attach_unittest_report(
    result: Any, child: Any, report: Path | None,
    records: list[TestRecord] | None, findings: list[Any], error: str | None,
    sampler: Sampler | None,
) -> None:
    if records is not None:
        result.report_fields["test_results"] = _native_rows(records, sampler)
    result.findings = findings
    if report is not None and child.returncode and not (result.reason or "").startswith("command exited"):
        result.reason = _combined_reason(f"command exited {child.returncode}", result.reason)
    _merge_temporary_reason(result, error)


def _with_coverage(
    result: Any, start: float, temporary_reason: str | None, report_error: str | None,
    collect_coverage: Callable,
) -> Any:
    if result.outcome != "pass" or temporary_reason is not None or report_error is not None:
        return result
    coverage = collect_coverage()
    if not isinstance(coverage, CoverageEvidence):
        return coverage
    result.evidence_path = coverage.path
    result.adapter_data = {"coverage_config": coverage.configuration, "coverage_settings": coverage.settings}
    result.duration_seconds = time.monotonic() - start
    return result


def translate(driver: Callable, evidence: Any) -> Any:
    """Translate native suite evidence through its registered driver."""
    return driver(evidence)


def finish_python(
    context: Any, start: float, child: Any, report: Path | None, temporary_reason: str | None,
    *, translator: Callable, read_summary: Callable, collect_coverage: Callable,
    sampler: Sampler | None = None,
) -> Any:
    combined = child.combined_text
    failure = python_execution_failure(
        context.check, context.check.spec, child, child.diagnostics(), context.prefix, start,
    )
    if failure is not None:
        return _finish_test_result(failure, temporary_reason, context.prefix, combined)
    try:
        records, error = translate(translator, report)
    except MeasurementUnavailableError as unavailable:
        result = _tests_result(
            context.check, context.check.spec, start, context.prefix, str(unavailable),
            outcome="unsupported", report=False,
        )
        return _finish_test_result(result, temporary_reason, context.prefix, combined)
    findings = _findings(_failures(records or []), "unittest")
    error = _unittest_report_error(report, child, findings, error)
    result = _python_summary_result(context, child, start, read_summary())
    result = _with_coverage(result, start, temporary_reason, error, collect_coverage)
    _attach_unittest_report(result, child, report, records, findings, error, sampler)
    if result.outcome != "pass" or temporary_reason is not None:
        return _finish_test_result(result, temporary_reason, context.prefix, combined)
    return result


def python_execution_failure(
    check: Any,
    spec: Any,
    run_result: Any,
    diagnostics: Any,
    prefix: str,
    start: float,
) -> Any:
    outcome = execution_outcome(run_result.execution)
    if outcome.error:
        reason = run_result.error or "cannot run command"
        return _tests_result(
            check,
            spec,
            start,
            prefix,
            reason,
            outcome="error",
            execution=outcome.name,
            diagnostics=diagnostics,
            report=False,
        )
    if outcome.budget:
        return _tests_result(
            check,
            spec,
            start,
            prefix,
            f"command exceeded its {spec.budget_seconds} second budget",
            execution=outcome.name,
            diagnostics=diagnostics,
            report=False,
        )
    if outcome.signal:
        return _tests_result(
            check,
            spec,
            start,
            prefix,
            f"command terminated by signal {-run_result.returncode}",
            execution=outcome.name,
            diagnostics=diagnostics,
            report=False,
        )
    return None
