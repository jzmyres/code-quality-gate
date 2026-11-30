"""Judge suites and report their results from runner measurements."""
from __future__ import annotations

import json
import sys
import time
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from enum import StrEnum
from pathlib import Path
from typing import Any

from .resources import Boundary, Sampler


@dataclass(frozen=True)
class ResultServices:
    """Gate operations supplied by the adapter registry."""

    check_result: Callable
    tests_result: Callable
    finding_type: Callable
    execution_outcome: Callable
    combined_reason: Callable
    merge_temporary_reason: Callable
    finish_test_result: Callable


class Outcome(StrEnum):
    PASSED = "passed"
    FAILED = "failed"
    SKIPPED = "skipped"
    ERRORED = "errored"
    NOT_RUN = "not run"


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
    failures: Sequence[TestRecord], location: str, finding_type: Callable,
) -> list[Any]:
    return [
        finding_type(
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
    context: Any, result: Any, sampler: Sampler, *, services: ResultServices, sharded: bool = False,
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
        result = services.finish_test_result(result, f"cannot write {path}: {error}", context.prefix)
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
    *, services: ResultServices, sampler: Sampler | None = None,
) -> Any:
    outcomes = count_outcomes(records)
    counts = Counts(len(records), outcomes[Outcome.SKIPPED])
    failures = _failures(records)
    reason = _ert_reason(counts, outcomes, failures)
    spec = context.check.spec
    result = services.check_result(
        context.check, start, "fail" if reason else "pass", reason=reason,
        diagnostics=child.diagnostics(), budget_seconds=spec.budget_seconds, evidence_path=evidence,
        tool={"name": "Emacs", "version": version}, adapter_data=definitions,
        report_fields={"definitions": definitions, "test_results": _native_rows(records, sampler)},
        findings=_findings(failures, spec.suite, services.finding_type), **counts.fields(),
    )
    services.merge_temporary_reason(result, temporary_reason)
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
    context: Any, child: Any, start: float, summary: tuple, services: ResultServices,
) -> Any:
    ran, skipped, count_error, failure = summary
    if failure is not None:
        return failure
    counts = None if None in (ran, skipped) else Counts(ran, skipped)
    reason, outcome = _python_summary_reason(child.returncode, count_error, counts)
    fields = counts.fields() if counts is not None else {}
    check = context.check
    if reason is not None:
        return services.tests_result(check, check.spec, start, context.prefix, reason, outcome=outcome,
                             diagnostics=child.diagnostics(), report=False, **fields)
    return services.check_result(check, start, "pass", budget_seconds=check.spec.budget_seconds,
                         diagnostics=child.diagnostics(), **fields)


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
    services: ResultServices, sampler: Sampler | None,
) -> None:
    if records is not None:
        result.report_fields["test_results"] = _native_rows(records, sampler)
    result.findings = findings
    if report is not None and child.returncode and not (result.reason or "").startswith("command exited"):
        result.reason = services.combined_reason(f"command exited {child.returncode}", result.reason)
    services.merge_temporary_reason(result, error)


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


def finish_python(
    context: Any, start: float, child: Any, report: Path | None, temporary_reason: str | None,
    *, services: ResultServices, read_report: Callable, read_summary: Callable, collect_coverage: Callable,
    sampler: Sampler | None = None,
) -> Any:
    combined = child.combined_text
    failure = python_execution_failure(
        context.check, context.check.spec, child, child.diagnostics(), context.prefix, start,
        services=services,
    )
    if failure is not None:
        return services.finish_test_result(failure, temporary_reason, context.prefix, combined)
    records, error = read_report(report)
    findings = _findings(_failures(records or []), "unittest", services.finding_type)
    error = _unittest_report_error(report, child, findings, error)
    result = _python_summary_result(context, child, start, read_summary(), services)
    result = _with_coverage(result, start, temporary_reason, error, collect_coverage)
    _attach_unittest_report(result, child, report, records, findings, error, services, sampler)
    if result.outcome != "pass" or temporary_reason is not None:
        return services.finish_test_result(result, temporary_reason, context.prefix, combined)
    return result


def python_execution_failure(
    check: Any,
    spec: Any,
    run_result: Any,
    diagnostics: Any,
    prefix: str,
    start: float,
    *, services: ResultServices,
) -> Any:
    outcome = services.execution_outcome(run_result.execution)
    if outcome.error:
        reason = run_result.error or "cannot run command"
        return services.tests_result(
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
        return services.tests_result(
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
        return services.tests_result(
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
