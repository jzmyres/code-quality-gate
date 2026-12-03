"""Ratchet per-test CPU cost in multiples of the measured check median."""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from statistics import median
from typing import TypedDict

from .adapter_core import AdapterContext, AdapterDescriptor
from .fails_first import discover_base_ids
from .gate_result import (
    measurement_payload,
    CheckResult,
    RatchetRecord,
    TestResultRow,
    evaluate_ratchet,
    finish_ratchet,
    load_check_baseline,
    not_measured,
)
from .policy import (
    AdapterName,
    BaselineEntry,
    CheckDef,
    DETAIL_LAYER,
    GateError,
    NumberBounds,
    ParsedSpec,
    RawTable,
    baseline_path,
    config_error,
    policy_number,
    string,
)
from .ratchet import Domain, Finding
from .test_results import Outcome, reported_test_rows


@dataclass(frozen=True)
class _TestCostSpec:
    new_ceiling: float | None


def _parse_spec(raw: RawTable, root: Path, path: Path, key: str) -> ParsedSpec:
    ceiling = policy_number(
        raw, "max_test_cost_medians", path, f"{key}.max_test_cost_medians",
        bounds=NumberBounds(minimum=0),
    )
    new_ceiling = None
    if "max_new_test_cost_medians" in raw:
        new_ceiling = policy_number(
            raw, "max_new_test_cost_medians", path, f"{key}.max_new_test_cost_medians",
            bounds=NumberBounds(minimum=0),
        )
        if new_ceiling > ceiling:
            raise config_error(
                path, f"{key}.max_new_test_cost_medians", f"a number at most {ceiling}", repr(new_ceiling)
            )
    if raw.get("direction", "max") != "max":
        raise config_error(path, f"{key}.direction", "max", repr(raw["direction"]))
    requires = string(raw, "requires", path, f"{key}.requires") if "requires" in raw else None
    return ParsedSpec(
        _TestCostSpec(new_ceiling), "test-cost/3", ("static",),
        threshold=ceiling, baseline=baseline_path(raw, root, path, key), requires=requires,
    )


@dataclass(frozen=True)
class _Timing:
    cpu_seconds: float
    wall_seconds: float


class _Cost(TypedDict):
    suite: str
    id: str
    subject: str
    cpu_seconds: float
    wall_seconds: float
    cost_medians: float


class _SuiteReport(TypedDict):
    suite: str
    status: str
    reason: str | None
    measured_tests: int
    unmeasured_tests: list[str]


_UNMEASURED_OUTCOMES = {Outcome.SKIPPED, Outcome.NOT_RUN, "ert-test-skipped"}


@dataclass
class _SuiteCosts:
    name: str
    adapter: str
    measured: dict[str, _Timing] = field(default_factory=dict)
    unmeasured: set[str] = field(default_factory=set)
    reason: str | None = None
    complete: bool = False

    def report(self) -> _SuiteReport:
        return {
            "suite": self.name, "status": "measured" if self.reason is None else "not measured",
            "reason": self.reason, "measured_tests": len(self.measured),
            "unmeasured_tests": sorted(self.unmeasured),
        }

    def costs(self, median_cpu: float) -> list[_Cost]:
        return [
            {
                "suite": self.name, "id": name, "subject": f"{self.name}:{name}",
                "cpu_seconds": timing.cpu_seconds, "wall_seconds": timing.wall_seconds,
                "cost_medians": timing.cpu_seconds / median_cpu,
            }
            for name, timing in self.measured.items()
        ]

    def collect(self, prior: CheckResult) -> None:
        for row in reported_test_rows(prior):
            self._observe(row["id"], _case_timing(row))
        if not self.measured:
            self.reason = f"{self.name}: {_cpu_reason(prior)}"
            return
        self.complete = prior.outcome == "pass"

    def _observe(self, name: str, cost: _Timing | None) -> None:
        if cost is None:
            self.unmeasured.add(name)
            return
        previous = self.measured.get(name)
        if previous is None or cost.cpu_seconds > previous.cpu_seconds:
            self.measured[name] = cost


def _case_timing(row: TestResultRow) -> _Timing | None:
    cpu, wall = row.get("cpu_seconds"), row["duration_seconds"]
    if cpu is None or wall is None or row["outcome"] in _UNMEASURED_OUTCOMES:
        return None
    return _Timing(cpu, wall)


def _cpu_reason(result: CheckResult) -> str:
    resources = result.report_fields.get("test_resources")
    reason = resources.get("cpu_reason") if isinstance(resources, dict) else None
    if isinstance(reason, str) and reason:
        return reason
    return "suite driver provided no per-test CPU evidence for an executed test"


def _suite_costs(context: AdapterContext, name: str) -> _SuiteCosts:
    suite = _SuiteCosts(name, context.config.checks[name].adapter)
    prior = context.prior.get(name)
    if prior is None or not prior.completed_with_verdict():
        suite.reason = f"{name}: suite did not finish with test evidence"
        return suite
    suite.collect(prior)
    return suite


def _findings(
    costs: list[_Cost], known: dict[str, set[str]], new_ceiling: float | None,
) -> list[Finding]:
    findings = []
    for row in costs:
        suite = row["suite"]
        new = suite in known and row["id"] not in known[suite]
        findings.append(Finding(
            row["subject"], row["cost_medians"], f"suite {suite}",
            {"cost_medians": row["cost_medians"], "cpu_seconds": row["cpu_seconds"],
             "wall_seconds": row["wall_seconds"], "new": new},
            threshold=new_ceiling if new else None,
        ))
    return findings


@dataclass(frozen=True, kw_only=True)
class _NewTests:
    known: dict[str, set[str]] | None = None
    commit: str | None = None
    reason: str | None = None

    def known_by_suite(self, suites: list[_SuiteCosts]) -> dict[str, set[str]]:
        if self.known is None:
            return {}
        return {suite.name: self.known.get(suite.adapter, set()) for suite in suites}

    def report(self) -> dict[str, str] | None:
        if self.reason is not None:
            return {"status": "not measured", "reason": self.reason}
        if self.commit is not None:
            return {"status": "measured", "base": self.commit}
        return None


def _historic_ids(context: AdapterContext, suites: list[_SuiteCosts]) -> _NewTests:
    base = context.base_override.base if context.base_override is not None else None
    if base is None:
        return _NewTests(reason="no judged diff base for the new-test ceiling")
    try:
        known = discover_base_ids(context, base.commit, {suite.adapter for suite in suites})
    except (OSError, GateError, ValueError, KeyError, TypeError) as error:
        return _NewTests(commit=base.commit, reason=str(error))
    return _NewTests(commit=base.commit, known=known)


def _check_median(check: CheckDef, suites: list[_SuiteCosts]) -> tuple[float | None, str | None]:
    cpu_seconds = [timing.cpu_seconds for suite in suites for timing in suite.measured.values()]
    if not cpu_seconds:
        return None, None if suites else "requires an earlier check producing test evidence"
    median_cpu = median(cpu_seconds)
    if median_cpu == 0:
        return median_cpu, f"{check.id}: check median CPU time is zero"
    return median_cpu, None


def _missing_evidence(suites: list[_SuiteCosts], historic: _NewTests) -> str | None:
    reasons = [suite.reason for suite in suites if suite.reason]
    match historic:
        case _NewTests(commit=str(), reason=str() as reason):
            reasons.append(f"new-test ceiling: {reason}")
    return ". ".join(reasons) or None


class _Measurement(TypedDict):
    suites: list[_SuiteReport]
    slowest_tests: list[_Cost]
    measured_tests: int
    median_cpu_seconds: float | None
    max_new_test_cost_medians: float | None
    new_test_scope: dict[str, str] | None


def _measurement(
    suites: list[_SuiteCosts], costs: list[_Cost], historic: _NewTests, new_ceiling: float | None,
    median_cpu: float | None,
) -> _Measurement:
    ranked = sorted(costs, key=lambda row: (-row["cost_medians"], row["subject"]))
    return {
        "suites": [suite.report() for suite in suites],
        "slowest_tests": ranked[:10],
        "measured_tests": sum(len(suite.measured) for suite in suites),
        "median_cpu_seconds": median_cpu,
        "max_new_test_cost_medians": new_ceiling,
        "new_test_scope": historic.report(),
    }


def _baseline_domain(suites: list[_SuiteCosts], entries: list[BaselineEntry]) -> Domain:
    complete = {suite.name: suite.unmeasured for suite in suites if suite.complete}
    covered = []
    for entry in entries:
        suite, _, name = entry.subject.partition(":")
        if suite in complete and name not in complete[suite]:
            covered.append(entry.subject)
    return Domain.of_subjects(covered, "measured test identities")


def _report_unmeasured(
    context: AdapterContext, start: float, reason: str, record: RatchetRecord,
) -> CheckResult:
    check, prefix = context.check, context.prefix
    result = not_measured(check, start, prefix, reason)
    result.measurement = record.measurement
    result.unmeasured_baseline_entries = [entry.subject for entry in record.entries]
    if record.findings:
        ratchet, _ = evaluate_ratchet(record.findings, record.entries, check, prefix, record.domain)
        if ratchet is not None:
            result.findings = ratchet.findings
    return result


def _ratchet_record(
    check: CheckDef, suites: list[_SuiteCosts], historic: _NewTests, new_ceiling: float | None,
    median_cpu: float | None,
) -> RatchetRecord:
    costs = [row for suite in suites for row in suite.costs(median_cpu)] if median_cpu else []
    entries = load_check_baseline(check)
    return RatchetRecord(
        findings=_findings(costs, historic.known_by_suite(suites), new_ceiling), entries=entries,
        domain=_baseline_domain(suites, entries),
        measurement=measurement_payload(_measurement(suites, costs, historic, new_ceiling, median_cpu)),
    )


def _run(context: AdapterContext) -> CheckResult:
    start = time.monotonic()
    check = context.check
    spec = check.spec
    assert isinstance(spec, _TestCostSpec)
    suites = [_suite_costs(context, name) for name in check.required]
    median_cpu, median_reason = _check_median(check, suites)
    historic = _NewTests() if spec.new_ceiling is None else _historic_ids(context, suites)
    record = _ratchet_record(check, suites, historic, spec.new_ceiling, median_cpu)
    reason = ". ".join(filter(None, (median_reason, _missing_evidence(suites, historic))))
    if reason:
        return _report_unmeasured(context, start, reason, record)
    return finish_ratchet(
        check, context.prefix, start, f"measured CPU cost in check medians for {len(record.findings)} tests",
        record=record,
    )


ADAPTER = AdapterDescriptor(
    AdapterName.TEST_COST,
    ("max_test_cost_medians", "max_new_test_cost_medians", "baseline", "requires"),
    _parse_spec,
    _run,
    default_direction="max",
    subject_noun="test",
    requires_tests=True,
    runs_suite=False,
    measures="tree",
    layer=DETAIL_LAYER,
    sampled=True,
)
