"""Ratchet per-test CPU cost in multiples of the measured check median."""
from __future__ import annotations

import sys
import time
from dataclasses import dataclass, field, replace
from pathlib import Path
from statistics import median
from typing import NotRequired, TypedDict

from .adapter_core import AdapterContext, AdapterDescriptor, ProfileRule
from .fails_first import discover_changed_tests
from .files import MeasurementUnavailableError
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
    BaselineEntry,
    CheckDef,
    DETAIL_LAYER,
    GateError,
    NumberBounds,
    ParsedSpec,
    RawTable,
    SubjectPathRule,
    baseline_path,
    config_error,
    policy_number,
    string,
    suite_language,
)
from .ratchet import Domain, Finding, RatchetCriteria, evaluate
from .runner import temporary_directory
from .test_results import Outcome, reported_test_rows, suite_driver


@dataclass(frozen=True)
class _TestCostSpec:
    changed_ceiling: float | None


def _parse_spec(raw: RawTable, root: Path, path: Path, key: str) -> ParsedSpec:
    ceiling = policy_number(
        raw, "max_test_cost_medians", path, f"{key}.max_test_cost_medians",
        bounds=NumberBounds(minimum=0),
    )
    changed_ceiling = None
    if "max_changed_test_cost_medians" in raw:
        changed_ceiling = policy_number(
            raw, "max_changed_test_cost_medians", path, f"{key}.max_changed_test_cost_medians",
            bounds=NumberBounds(minimum=0),
        )
        if changed_ceiling > ceiling:
            raise config_error(
                path, f"{key}.max_changed_test_cost_medians",
                f"a number at most {ceiling}", repr(changed_ceiling),
            )
    if raw.get("direction", "max") != "max":
        raise config_error(path, f"{key}.direction", "max", repr(raw["direction"]))
    requires = string(raw, "requires", path, f"{key}.requires") if "requires" in raw else None
    return ParsedSpec(
        _TestCostSpec(changed_ceiling), "test-cost/4", ("static",),
        threshold=ceiling, baseline=baseline_path(raw, root, path, key), requires=requires,
    )


@dataclass(frozen=True)
class _Timing:
    cpu_seconds: float
    wall_seconds: float


class _Cost(TypedDict):
    suite: str
    language: str | None
    id: str
    subject: str
    cpu_seconds: float
    wall_seconds: float
    cost_medians: float
    reading: str
    new: bool
    in_run_cpu_seconds: NotRequired[float]
    in_run_cost_medians: NotRequired[float]
    alone_cost_medians: NotRequired[float]
    confirmed: NotRequired[bool]
    alone: NotRequired[dict[str, str]]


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
    language: str | None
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
                "suite": self.name, "language": self.language, "id": name, "subject": f"{self.name}:{name}",
                "cpu_seconds": timing.cpu_seconds, "wall_seconds": timing.wall_seconds,
                "cost_medians": timing.cpu_seconds / median_cpu, "reading": "in-run", "new": False,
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
    suite = _SuiteCosts(name, suite_language(context.config.checks[name]))
    prior = context.prior.get(name)
    if prior is None or not prior.completed_with_verdict():
        suite.reason = f"{name}: suite did not finish with test evidence"
        return suite
    suite.collect(prior)
    return suite


def _finding(row: _Cost, changed_ceiling: float | None) -> Finding:
    changed = "in_run_cost_medians" in row
    return Finding(
        row["subject"], row["cost_medians"], f"suite {row['suite']}", dict(row),
        threshold=changed_ceiling if changed else None,
    )


@dataclass(frozen=True, kw_only=True)
class _ChangedScope:
    ids: dict[tuple[str, str], set[str]] = field(default_factory=dict)
    new_ids: dict[tuple[str, str], set[str]] = field(default_factory=dict)
    commit: str | None = None
    reason: str | None = None

    def report(self) -> dict[str, str] | None:
        if self.reason is not None:
            return {"status": "not measured", "reason": self.reason}
        if self.commit is not None:
            return {"status": "measured", "base": self.commit}
        return None


def _changed_scope(context: AdapterContext, changed_ceiling: float | None) -> _ChangedScope:
    base = context.base_override.base if context.base_override is not None else None
    if base is None:
        reason = "no judged diff base for the changed-test ceiling" if changed_ceiling is not None else None
        return _ChangedScope(reason=reason)
    try:
        changes = discover_changed_tests(context, base.commit, names=context.check.required)
    except (OSError, GateError, ValueError, KeyError, TypeError) as error:
        return _ChangedScope(commit=base.commit, reason=str(error))
    return _ChangedScope(commit=base.commit, ids=changes.ids, new_ids=changes.new_ids())


def _check_median(check: CheckDef, suites: list[_SuiteCosts]) -> tuple[float | None, str | None]:
    cpu_seconds = [timing.cpu_seconds for suite in suites for timing in suite.measured.values()]
    if not cpu_seconds:
        return None, None if suites else "requires an earlier check producing test evidence"
    median_cpu = median(cpu_seconds)
    if median_cpu == 0:
        return median_cpu, f"{check.id}: check median CPU time is zero"
    return median_cpu, None


def _missing_evidence(suites: list[_SuiteCosts], scope: _ChangedScope) -> str | None:
    reasons = [suite.reason for suite in suites if suite.reason]
    match scope:
        case _ChangedScope(commit=str(), reason=str() as reason):
            reasons.append(f"changed-test ceiling: {reason}")
    return ". ".join(reasons) or None


class _Confirmation(TypedDict):
    candidates: int
    rerun: int
    confirmed: int
    not_measured: int


@dataclass
class _ConfirmedCosts:
    counts: _Confirmation = field(default_factory=lambda: _Confirmation(
        candidates=0, rerun=0, confirmed=0, not_measured=0,
    ))
    reasons: list[str] = field(default_factory=list)
    unmeasured: set[str] = field(default_factory=set)

    def unavailable(self, row: _Cost, reason: str) -> None:
        row["alone"] = {"status": "not measured", "reason": reason}
        self.counts["not_measured"] += 1
        self.reasons.append(reason)
        self.unmeasured.add(row["subject"])

    def entries_with_evidence(self, entries: list[BaselineEntry]) -> list[BaselineEntry]:
        return [entry for entry in entries if entry.subject not in self.unmeasured]

    def report(self, prefix: str) -> None:
        counts = self.counts
        print(
            f"{prefix}: {counts['candidates']} confirmation candidates, {counts['rerun']} re-run, "
            f"{counts['confirmed']} confirmed, {counts['not_measured']} not measured",
            file=sys.stderr,
        )


def _alone_timing(result: CheckResult, name: str, language: str | None) -> tuple[_Timing | None, str]:
    if result.outcome != "pass":
        return None, result.reason or result.outcome
    for row in reported_test_rows(result):
        if row["id"] != name:
            return None, f"unexpected test {row['id']}"
    measured = _SuiteCosts(result.id, language)
    measured.collect(result)
    return measured.measured.get(name), "no CPU seconds for the selected test"


def _alone(context: AdapterContext, row: _Cost) -> tuple[_Timing | None, str | None]:
    suite = context.config.checks[row["suite"]]
    driver = suite_driver(context.language_drivers, row["language"])
    run_alone = driver.run_alone if driver is not None else None
    if run_alone is None:
        raise MeasurementUnavailableError(
            f"expected a suite that can run one test alone, "
            f"got {suite.adapter} with runner {row['language']}"
        )
    with temporary_directory(prefix="qg-test-cost-alone-") as directory:
        isolated = replace(context, check=suite, evidence_dir=Path(directory), prior={},
                           prefix=f"check: {suite.id} (alone)")
        timing, outcome = _alone_timing(run_alone(isolated, row["id"]), row["id"], row["language"])
    reason = f"expected outcome passed with CPU seconds, got {outcome}" if timing is None else None
    return timing, reason


@dataclass(frozen=True)
class _CostLimits:
    median_cpu: float | None
    changed_ceiling: float | None
    entries: list[BaselineEntry]

    def violations(self, context: AdapterContext, rows: list[_Cost]) -> set[str]:
        findings = [_finding(row, self.changed_ceiling) for row in rows]
        check = context.check
        assert check.threshold is not None
        preview = evaluate(
            findings, self.entries, domain=Domain.all(),
            criteria=RatchetCriteria(
                threshold=check.threshold, enforcement="enforced", prefix=context.prefix,
                adapter=check.adapter, direction=check.direction, descriptor=check.descriptor, report=False,
            ),
        )
        return {finding.subject for finding in preview.findings if finding.blocking}


def _rerun_candidates(
    context: AdapterContext, candidates: list[_Cost], median_cpu: float, deadline: float,
) -> _ConfirmedCosts:
    confirmation = _ConfirmedCosts()
    confirmation.counts["candidates"] = len(candidates)
    for row in candidates:
        if time.monotonic() >= deadline:
            reason = f"alone run of {row['subject']}: {context.check.id} budget exhausted"
            confirmation.unavailable(row, reason)
            continue
        try:
            timing, alone_reason = _alone(context, row)
        except (MeasurementUnavailableError, OSError) as error:
            confirmation.unavailable(row, f"alone run of {row['subject']}: {error}")
            continue
        confirmation.counts["rerun"] += 1
        if timing is None:
            confirmation.unavailable(row, f"alone run of {row['subject']}: {alone_reason}")
            continue
        calculated = timing.cpu_seconds / median_cpu
        row["cpu_seconds"] = timing.cpu_seconds
        row["wall_seconds"] = timing.wall_seconds
        row["cost_medians"] = calculated
        row["alone_cost_medians"] = calculated
        row["reading"] = "alone"
    return confirmation


def _confirm(
    context: AdapterContext, changed: list[_Cost], limits: _CostLimits, deadline: float,
) -> _ConfirmedCosts:
    assert limits.median_cpu is not None
    candidate_ids = limits.violations(context, changed)
    candidates = [row for row in changed if row["subject"] in candidate_ids]
    confirmation = _rerun_candidates(context, candidates, limits.median_cpu, deadline)
    rerun = [row for row in candidates if "alone_cost_medians" in row]
    failures = limits.violations(context, rerun)
    for row in rerun:
        row["confirmed"] = row["subject"] in failures
    confirmation.counts["confirmed"] = len(failures)
    return confirmation


class _Measurement(TypedDict):
    suites: list[_SuiteReport]
    slowest_tests: list[_Cost]
    changed_tests: list[_Cost]
    measured_tests: int
    median_cpu_seconds: float | None
    max_changed_test_cost_medians: float | None
    changed_test_scope: dict[str, str] | None
    confirmation: _Confirmation


@dataclass(frozen=True)
class _CostEvidence:
    suites: list[_SuiteCosts]
    scope: _ChangedScope
    median_cpu: float | None
    changed_ceiling: float | None

    def costs(self) -> list[_Cost]:
        if not self.median_cpu:
            return []
        return _cost_rows(self.suites, self.scope, self.median_cpu)

    def measurement(self, costs: list[_Cost], changed: list[_Cost], counts: _Confirmation) -> _Measurement:
        ranked = sorted(costs, key=lambda row: (-row["cost_medians"], row["subject"]))
        return {
            "suites": [suite.report() for suite in self.suites],
            "slowest_tests": ranked[:10],
            "changed_tests": changed,
            "measured_tests": sum(len(suite.measured) for suite in self.suites),
            "median_cpu_seconds": self.median_cpu,
            "max_changed_test_cost_medians": self.changed_ceiling,
            "changed_test_scope": self.scope.report(),
            "confirmation": counts,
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


def _cost_rows(suites: list[_SuiteCosts], scope: _ChangedScope, median_cpu: float) -> list[_Cost]:
    rows = []
    for suite in suites:
        changed, new = set(), set()
        if suite.language is not None:
            key = (suite.name, suite.language)
            changed = scope.ids.get(key, set())
            new = scope.new_ids.get(key, set())
        for row in suite.costs(median_cpu):
            if row["id"] in changed:
                row["in_run_cost_medians"] = row["cost_medians"]
                row["in_run_cpu_seconds"] = row["cpu_seconds"]
                row["confirmed"] = False
                row["new"] = row["id"] in new
            rows.append(row)
    return rows


def _confirmed_record(
    context: AdapterContext, evidence: _CostEvidence, deadline: float,
) -> tuple[RatchetRecord, list[str]]:
    costs = evidence.costs()
    changed = sorted((row for row in costs if "in_run_cost_medians" in row), key=lambda row: row["subject"])
    entries = load_check_baseline(context.check)
    limits = _CostLimits(evidence.median_cpu, evidence.changed_ceiling, entries)
    confirmation = _confirm(context, changed, limits, deadline) if changed else _ConfirmedCosts()
    confirmation.report(context.prefix)
    record = RatchetRecord(
        findings=[_finding(row, limits.changed_ceiling) for row in costs if "alone" not in row],
        entries=entries,
        domain=_baseline_domain(evidence.suites, confirmation.entries_with_evidence(entries)),
        measurement=measurement_payload(evidence.measurement(costs, changed, confirmation.counts)),
    )
    return record, confirmation.reasons


def _run(context: AdapterContext) -> CheckResult:
    start = time.monotonic()
    check = context.check
    spec = check.spec
    assert isinstance(spec, _TestCostSpec)
    suites = [_suite_costs(context, name) for name in check.required]
    median_cpu, median_reason = _check_median(check, suites)
    scope = _changed_scope(context, spec.changed_ceiling)
    evidence = _CostEvidence(suites, scope, median_cpu, spec.changed_ceiling)
    record, confirmation_reasons = _confirmed_record(context, evidence, start + ADAPTER.budget_seconds(spec))
    reason = ". ".join(filter(None, (median_reason, _missing_evidence(suites, scope), *confirmation_reasons)))
    if reason:
        return _report_unmeasured(context, start, reason, record)
    return finish_ratchet(
        check, context.prefix, start, f"measured CPU cost in check medians for {len(record.findings)} tests",
        record=record,
    )


ADAPTER = AdapterDescriptor(
    "test_cost",
    ("max_test_cost_medians", "max_changed_test_cost_medians", "baseline", "requires"),
    _parse_spec,
    _run,
    default_direction="max",
    subject_noun="test",
    requires_tests=True,
    depends_on_prior_suite_coverage=False,
    runs_suite=True,
    judges_tests=True,
    judges_non_code=False,
    measures="tree",
    profile_rule=ProfileRule(required=False, repository_wide=True),
    can_skip_empty_selection=lambda _context: True,
    layer=DETAIL_LAYER,
    sampled=True,
    subject_path_rule=SubjectPathRule.NONE,
)
