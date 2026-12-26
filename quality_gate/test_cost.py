"""Measure per-test CPU cost in multiples of the measured check median."""
from __future__ import annotations

import time
from dataclasses import dataclass, field, replace
from pathlib import Path
from statistics import median
from typing import NotRequired, TypedDict

from .guidance import AdapterGuidance
from .adapter_core import AdapterContext, AdapterDescriptor, ProfileRule, CatalogRule
from .fails_first import discover_changed_tests
from .files import MeasurementUnavailableError
from .gate_result import CheckResult, CheckRun, Measurement, measurement_payload, TestResultRow
from .json_input import mapping
from .policy import CheckDef, GateError, Layer, ParsedSpec, PolicyTable, RawTable
from .thresholds import Finding, ThresholdCriteria, evaluate
from .runner import Scratch
from .test_results import Outcome, SuiteDriver, reported_test_rows


_CEILING_FIELD = "max_test_cost_medians"
_CHANGED_CEILING_FIELD = "max_changed_test_cost_medians"
STANDARD_CEILING = 153
STANDARD_CHANGED_CEILING = 38
_SPLIT_RULE = "split"


@dataclass(frozen=True)
class _TestCostSpec:
    changed_ceiling: float | None


def _parse_spec(raw: RawTable, root: Path, path: Path, key: str) -> ParsedSpec:
    table = PolicyTable(raw, path, key)
    ceiling = table.number(_CEILING_FIELD, STANDARD_CEILING, minimum=0)
    changed_ceiling = None
    if _CHANGED_CEILING_FIELD in raw or _CEILING_FIELD not in raw:
        changed_ceiling = table.number(_CHANGED_CEILING_FIELD, STANDARD_CHANGED_CEILING, minimum=0)
        if changed_ceiling > ceiling:
            raise table.error(_CHANGED_CEILING_FIELD, f"a number at most {ceiling}", repr(changed_ceiling))
    requires = table.string("requires") if "requires" in raw else None
    return ParsedSpec(
        _TestCostSpec(changed_ceiling), "test-cost/4", ("static",),
        threshold=ceiling, requires=requires,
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


@dataclass
class _SuiteCosts:
    name: str
    language: str | None
    measured: dict[str, _Timing] = field(default_factory=dict)
    unmeasured: set[str] = field(default_factory=set)
    reason: str | None = None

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
        if not self.measured and (self.unmeasured or prior.test_selection is None):
            self.reason = f"{self.name}: {_cpu_reason(prior)}"

    def _observe(self, name: str, cost: _Timing | None) -> None:
        if cost is None:
            self.unmeasured.add(name)
            return
        previous = self.measured.get(name)
        if previous is None or cost.cpu_seconds > previous.cpu_seconds:
            self.measured[name] = cost


def _case_timing(row: TestResultRow) -> _Timing | None:
    cpu, wall = row.get("cpu_seconds"), row["duration_seconds"]
    outcome = row["outcome"]
    if cpu is None or wall is None or Outcome.unexecuted(outcome) or outcome == "ert-test-skipped":
        return None
    return _Timing(cpu, wall)


def _cpu_reason(result: CheckResult) -> str:
    resources = result.report_fields.get("test_resources")
    reason = resources.get("cpu_reason") if isinstance(resources, dict) else None
    if isinstance(reason, str) and reason:
        return reason
    return "suite driver provided no per-test CPU evidence for an executed test"


def _suite_costs(context: AdapterContext, name: str) -> _SuiteCosts:
    suite = _SuiteCosts(name, context.config.checks[name].suite_language)
    prior = context.prior.get(name)
    if prior is None or not prior.completed_with_verdict():
        suite.reason = f"{name}: suite did not finish with test evidence"
        return suite
    suite.collect(prior)
    return suite


def _finding(row: _Cost, limits: _CostLimits) -> Finding:
    changed = row["subject"] in limits.changed_subjects
    return Finding(
        row["subject"], row["cost_medians"], f"suite {row['suite']}", dict(mapping(row, "test cost")),
        threshold=limits.changed_ceiling if changed else None,
        rule=f"{ADAPTER.name}/test-cost",
    )


@dataclass(frozen=True, kw_only=True)
class _ChangedScope:
    ids: dict[tuple[str, str], set[str]] = field(default_factory=dict)
    new_ids: dict[tuple[str, str], set[str]] = field(default_factory=dict)
    splits: dict[tuple[str, str], dict[str, set[str]]] = field(default_factory=dict)
    commit: str | None = None
    reason: str | None = None

    def report(self) -> dict[str, str] | None:
        if self.reason is not None:
            return {"status": "not measured", "reason": self.reason}
        if self.commit is not None:
            return {"status": "measured", "base": self.commit}
        return None


def _changed_scope(context: AdapterContext, changed_ceiling: float | None) -> _ChangedScope:
    base = context.base_override.base
    if base is None:
        reason = "no judged diff base for the changed-test ceiling" if changed_ceiling is not None else None
        return _ChangedScope(reason=reason)
    try:
        changes = discover_changed_tests(context, base.commit, names=context.check.required)
    except (OSError, GateError, ValueError, KeyError, TypeError) as error:
        return _ChangedScope(commit=base.commit, reason=str(error))
    return _ChangedScope(
        commit=base.commit, ids=changes.ids, new_ids=changes.new_ids(), splits=changes.splits,
    )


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
    leftovers: list[Scratch.RunLeftover] = field(default_factory=list)

    def unavailable(self, row: _Cost, reason: str) -> None:
        row["alone"] = {"status": "not measured", "reason": reason}
        self.counts["not_measured"] += 1
        self.reasons.append(reason)

def _alone_timing(result: CheckResult, name: str, language: str | None) -> tuple[_Timing | None, str]:
    if result.outcome != "pass":
        return None, result.reason or result.outcome
    for row in reported_test_rows(result):
        if row["id"] != name:
            return None, f"unexpected test {row['id']}"
    measured = _SuiteCosts(result.id, language)
    measured.collect(result)
    return measured.measured.get(name), "no CPU seconds for the selected test"


def _alone(
    context: AdapterContext, row: _Cost, confirmation: _ConfirmedCosts,
) -> tuple[_Timing | None, str | None]:
    suite = context.config.checks[row["suite"]]
    driver = SuiteDriver.declared(context.language_drivers, row["language"])
    run_alone = driver.run_alone if driver is not None else None
    if run_alone is None:
        raise MeasurementUnavailableError(
            f"expected a suite that can run one test alone, "
            f"got {suite.adapter} with runner {row['language']}"
        )
    with Scratch.directory(prefix="qg-test-cost-alone-") as directory:
        isolated = replace(context, check=suite, evidence_dir=Path(directory), prior={},
                           prefix=f"check: {suite.id} (alone)")
        result = run_alone(isolated, row["id"])
        confirmation.leftovers.extend(
            replace(item, label=f"alone run of {row['subject']} {item.label}".rstrip())
            for item in result.leftovers
        )
        timing, outcome = _alone_timing(result, row["id"], row["language"])
    reason = f"expected outcome passed with CPU seconds, got {outcome}" if timing is None else None
    return timing, reason


@dataclass(frozen=True)
class _Split:
    """Hold the readings of the tests that carry one base test's source."""

    suite: str
    origin: str
    parts: list[_Cost]

    @property
    def total(self) -> float:
        return sum(row["cost_medians"] for row in self.parts)

    def finding(self, ceiling: float) -> Finding:
        names = [row["id"] for row in self.parts]
        return Finding(
            f"{self.suite}:{self.origin} split into {', '.join(names)}", self.total, f"suite {self.suite}",
            {"origin": self.origin, "parts": [*names], "cost_medians": self.total},
            threshold=ceiling, rule=f"{ADAPTER.name}/{_SPLIT_RULE}",
        )


@dataclass(frozen=True)
class _CostLimits:
    median_cpu: float | None
    changed_ceiling: float | None
    changed_subjects: frozenset[str]
    splits: list[_Split]

    def split_ceiling(self, context: AdapterContext) -> float:
        """Judge the parts of a split under the ceiling that each part answers to."""
        ceiling = context.check.threshold if self.changed_ceiling is None else self.changed_ceiling
        assert ceiling is not None
        return ceiling

    def candidates(self, context: AdapterContext, rows: list[_Cost]) -> set[str]:
        """Name the tests to confirm alone: each over its ceiling and each part of a split over it."""
        ceiling = self.split_ceiling(context)
        return self.violations(context, rows) | {
            row["subject"] for split in self.splits if split.total > ceiling for row in split.parts
        }

    def judged(self, context: AdapterContext, rows: list[_Cost]) -> list[Finding]:
        """Report each test and each split test, except those with a cost that could not be confirmed."""
        ceiling = self.split_ceiling(context)
        return [
            *(_finding(row, self) for row in rows if "alone" not in row),
            *(split.finding(ceiling) for split in self.splits
              if all("alone_cost_medians" in row for row in split.parts)),
        ]

    def violations(self, context: AdapterContext, rows: list[_Cost]) -> set[str]:
        findings = [_finding(row, self) for row in rows]
        check = context.check
        assert check.threshold is not None
        preview = evaluate(
            findings,
            criteria=ThresholdCriteria(
                threshold=check.threshold, prefix=context.prefix,
                adapter=check.adapter, descriptor=check.descriptor,
            ),
        )
        return {finding.subject for finding in preview.findings if finding.blocking}


def _rerun_candidates(
    context: AdapterContext, candidates: list[_Cost], median_cpu: float, deadline: float,
) -> _ConfirmedCosts:
    confirmation = _ConfirmedCosts()
    confirmation.counts["candidates"] = len(candidates)
    for row in candidates:
        row["in_run_cost_medians"] = row["cost_medians"]
        row["in_run_cpu_seconds"] = row["cpu_seconds"]
        row["confirmed"] = False
        if time.monotonic() >= deadline:
            reason = f"alone run of {row['subject']}: {context.check.id} budget exhausted"
            confirmation.unavailable(row, reason)
            continue
        try:
            timing, alone_reason = _alone(context, row, confirmation)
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
    context: AdapterContext, costs: list[_Cost], limits: _CostLimits, deadline: float,
) -> _ConfirmedCosts:
    assert limits.median_cpu is not None
    candidate_ids = limits.candidates(context, costs)
    candidates = sorted(
        (row for row in costs if row["subject"] in candidate_ids),
        key=lambda row: row["subject"],
    )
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
    leftovers: list[Scratch.RunLeftover] = field(default_factory=list)

    def costs(self) -> tuple[list[_Cost], frozenset[str]]:
        if not self.median_cpu:
            return [], frozenset()
        rows: list[_Cost] = []
        changed_subjects: set[str] = set()
        for suite in self.suites:
            changed, new = set(), set()
            if suite.language is not None:
                key = (suite.name, suite.language)
                changed = self.scope.ids.get(key, set())
                new = self.scope.new_ids.get(key, set())
            for row in suite.costs(self.median_cpu):
                if row["id"] in changed:
                    changed_subjects.add(row["subject"])
                    row["in_run_cost_medians"] = row["cost_medians"]
                    row["in_run_cpu_seconds"] = row["cpu_seconds"]
                    row["confirmed"] = False
                    row["new"] = row["id"] in new
                rows.append(row)
        return rows, frozenset(changed_subjects)

    def splits(self, rows: list[_Cost]) -> tuple[list[_Split], list[str]]:
        """Keep complete groups and identify any split whose cost cannot be measured."""
        by_subject = {row["subject"]: row for row in rows}
        groups = []
        reasons = []
        for (suite, _language), origins in sorted(self.scope.splits.items()):
            for origin, parts in sorted(origins.items()):
                try:
                    readings = [by_subject[f"{suite}:{part}"] for part in sorted(parts)]
                except KeyError as missing:
                    reasons.append(f"split of {suite}:{origin}: no CPU reading for {missing}")
                else:
                    groups.append(_Split(suite, origin, readings))
        return groups, reasons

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


def _report_unmeasured(
    run: CheckRun, reason: str, findings: list[Finding], measurement: Measurement,
    leftovers: list[Scratch.RunLeftover],
) -> CheckResult:
    result = run.result("fail", reason=reason) if leftovers else run.not_measured(reason)
    result.measurement = measurement
    if findings:
        evaluation, _ = run.evaluate(findings)
        if evaluation is not None:
            result.findings = evaluation.findings
    return run.report_leftovers(result, leftovers)


def _record_gaps(result: CheckResult, suites: list[_SuiteCosts], scope: _ChangedScope) -> None:
    for suite in suites:
        if suite.reason:
            result.record_gap(
                suite.reason, max(len(suite.unmeasured), 1), paths=sorted(suite.unmeasured),
            )
        elif suite.unmeasured:
            result.record_gap("no test timing", len(suite.unmeasured), paths=sorted(suite.unmeasured))
    if scope.reason:
        result.record_gap(scope.reason, 1)


def _confirmed_costs(
    context: AdapterContext, evidence: _CostEvidence, deadline: float,
) -> tuple[list[Finding], Measurement, list[str]]:
    costs, changed_subjects = evidence.costs()
    changed = sorted(
        (row for row in costs if row["subject"] in changed_subjects), key=lambda row: row["subject"],
    )
    splits, missing = evidence.splits(costs) if costs else ([], [])
    limits = _CostLimits(evidence.median_cpu, evidence.changed_ceiling, changed_subjects, splits)
    confirmation = _confirm(context, costs, limits, deadline) if costs else _ConfirmedCosts()
    evidence.leftovers.extend(confirmation.leftovers)
    return (
        limits.judged(context, costs),
        measurement_payload(evidence.measurement(costs, changed, confirmation.counts)),
        [*missing, *confirmation.reasons],
    )


def _run(context: AdapterContext) -> CheckResult:
    run = CheckRun(context.check, context.prefix)
    check = context.check
    spec = check.spec
    assert isinstance(spec, _TestCostSpec)
    suites = [_suite_costs(context, name) for name in check.required]
    median_cpu, median_reason = _check_median(check, suites)
    scope = _changed_scope(context, spec.changed_ceiling)
    evidence = _CostEvidence(suites, scope, median_cpu, spec.changed_ceiling)
    findings, measurement, confirmation_reasons = _confirmed_costs(
        context, evidence, run.start + ADAPTER.budget_seconds(spec),
    )
    reason = ". ".join(filter(None, (median_reason, _missing_evidence(suites, scope), *confirmation_reasons)))
    if reason:
        result = _report_unmeasured(run, reason, findings, measurement, evidence.leftovers)
    else:
        result = run.judge(
            findings,
            f"measured CPU cost in check medians for {sum(len(suite.measured) for suite in suites)} tests",
            measurement,
        )
    _record_gaps(result, suites, scope)
    return result


_COMPARISON = "test definitions against the base to select the changed-test ceiling for costs and reruns"
_SPLIT_COMPARISON = "statements that moved from a base test to new tests, whose costs are added up"


ADAPTER = AdapterDescriptor(
    "test_cost",
    (_CEILING_FIELD, _CHANGED_CEILING_FIELD, "requires"),
    _parse_spec,
    _run,
    subject_noun="test",
    requires_tests=True,
    depends_on_prior_suite_coverage=False,
    runs_suite=True,
    judges_tests=True,
    judges_non_code=False,
    measures="tree",
    compares=_COMPARISON,
    profile_rule=ProfileRule(
        STANDARD_CEILING, required=False, repository_wide=True,
        limits=((_CHANGED_CEILING_FIELD, STANDARD_CHANGED_CEILING),),
        threshold_reason=(
            "GCOSTBOUND 12-19: twice the 99.9th percentile of per-test cost, rounded up to a whole "
            "check median, so a test as heavy as the heaviest in a thousand passes at double its cost. "
            "Six runs of one gate tree (idle, loaded, full, three CPUs; 18,792 readings): p50 1.00, "
            "p90 10.48, p99 44.36, p99.9 76.19, max 105.34 check medians; 2 x 76.19 = 152.37. The "
            "highest reading plus its test's spread over the runs is 132.85. Editor: highest reading in "
            "its gate logs 113.01; its main suite reports no per-test CPU, so it has no percentile"
        ),
        limit_reasons={
            _CHANGED_CEILING_FIELD: (
                "99th percentile of per-test cost, 38 check medians over 2,567 gate tests at milestone "
                "1320096 (owner 12-03 via Fable review); new, assertion-altered and setup-changed tests "
                "are confirmed alone against this ceiling"
            ),
        },
        spread_rules={
            "threshold": f"test_cost/{_SPLIT_RULE}",
            _CHANGED_CEILING_FIELD: f"test_cost/{_SPLIT_RULE}",
        },
    ),
    can_skip_empty_selection=lambda _context: True,
    layer=Layer.DETAIL,
    sampled=True,
    guidance=AdapterGuidance(
        principle="Reduce the work required to prove the same test guarantee.",
        fixes=(
            "Delete expensive redundant tests whose guarantee is already proven elsewhere.",
            "Use a smaller input that still reproduces the behavior.",
            "Share suitable setup or reduce the production work the test needs.",
        ),
        refused=(
            "Splitting the test to move work between measurements without reducing it.",
            "Skipping assertions or raising the budget to accommodate the same work.",
        ),
    ),
    rules=(
        *CatalogRule.catalog((), "test-cost", Scratch.LEFTOVER, compares=_COMPARISON),
        *CatalogRule.catalog((), _SPLIT_RULE, compares=_SPLIT_COMPARISON, comparison_only=True),
    ),
)
