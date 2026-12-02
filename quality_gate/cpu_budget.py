"""Judge CPU time from the required native pytest run."""
from __future__ import annotations

import math
import sys
import time
from dataclasses import dataclass, replace
from pathlib import Path
from typing import NotRequired, TypedDict

from . import fails_first, policy, pytest_evidence, ratchet
from .adapter_core import AdapterContext, AdapterDescriptor
from .files import DiffBaseOverride, MeasurementUnavailableError
from .gate_result import (
    CheckResult, CoverageEvidence, RatchetEvidence, evaluate_ratchet, load_check_baseline, ratchet_result,
)
from .policy import BaselineEntry, GateError, NumberBounds, ParsedSpec, RawTable
from .test_results import Outcome

_TOTAL = "@total"
_METRIC = "test-cpu-seconds/1"


@dataclass(frozen=True)
class _Budget:
    requires: str
    ceiling: float
    new_ceiling: float | None
    tolerance: float
    base: str


def _parse(raw: RawTable, root: Path, path: Path, key: str) -> ParsedSpec:
    requires = policy.string(raw, "requires", path, f"{key}.requires")
    ceiling = policy.policy_number(raw, "max_test_cpu_seconds", path, f"{key}.max_test_cpu_seconds",
                                   bounds=NumberBounds(minimum=0))
    new_ceiling = _new_ceiling(raw, path, key, ceiling)
    tolerance = policy.policy_number(raw, "tolerance_seconds", path, f"{key}.tolerance_seconds",
                                     bounds=NumberBounds(default=0.05, minimum=0))
    base = policy.string(raw, "base", path, f"{key}.base") if "base" in raw else "HEAD^"
    spec = _Budget(requires, ceiling, new_ceiling, tolerance, base)
    return ParsedSpec(
        spec, _METRIC, ("static",), threshold=ceiling, requires=requires,
        baseline=policy.baseline_path(raw, root, path, key),
        diff_reference=base if new_ceiling is not None else None,
    )


def _new_ceiling(raw: RawTable, path: Path, key: str, ceiling: float) -> float | None:
    name = "max_new_test_cpu_seconds"
    if name not in raw:
        return None
    limit = policy.policy_number(raw, name, path, f"{key}.{name}", bounds=NumberBounds(minimum=0))
    if limit > ceiling:
        raise policy.config_error(path, f"{key}.{name}", "at most max_test_cpu_seconds", str(limit))
    return limit


def _suite(context: AdapterContext, name: str) -> pytest_evidence.PytestEvidence:
    prior = context.prior.get(name)
    if prior is None or prior.outcome != "pass":
        raise MeasurementUnavailableError(f"pytest evidence unavailable: {name} did not pass")
    evidence = prior.adapter_data
    if not isinstance(evidence, CoverageEvidence):
        raise MeasurementUnavailableError(f"pytest evidence unavailable: {name}")
    return pytest_evidence.read_pytest_evidence(
        evidence.configuration.parent / pytest_evidence.REPORT_NAME, complete=True,
    )


class _Contributor(TypedDict):
    id: str
    cpu_seconds: float
    wall_seconds: NotRequired[float | None]


type _EvidenceValue = str | float | None | list[str] | dict[str, str] | list[_Contributor]


@dataclass(frozen=True)
class _Observed:
    measured: dict[str, float]
    wall: dict[str, float]
    unmeasured: dict[str, str]

    @classmethod
    def from_suite(cls, suite: pytest_evidence.PytestEvidence) -> _Observed:
        measured = {}
        wall = {}
        unmeasured = dict.fromkeys(suite.deselected, "deselected")
        for record in suite.records:
            if record.duration is not None:
                wall[record.name] = record.duration
            if record.outcome != Outcome.PASSED or record.cpu_seconds is None:
                reason = str(record.outcome) if record.cpu_seconds is not None else "missing CPU"
                unmeasured[record.name] = reason
            else:
                measured[record.name] = record.cpu_seconds
        return cls(measured, wall, unmeasured)

    def summary(self, suite: pytest_evidence.PytestEvidence, total: float) -> dict[str, _EvidenceValue]:
        by_file: dict[str, list[float]] = {}
        for node, seconds in self.measured.items():
            by_file.setdefault(suite.paths[node], []).append(seconds)
        top = _top(self.measured)
        for row in top:
            row["wall_seconds"] = self.wall.get(row["id"])
        return {
            "total_cpu_seconds": None if self.unmeasured else total,
            "measured_cpu_seconds": total,
            "unmeasured_tests": self.unmeasured,
            "top_tests": top,
            "top_modules": _top({name: math.fsum(values) for name, values in by_file.items()}),
        }


def _top(values: dict[str, float]) -> list[_Contributor]:
    ordered = sorted(values, key=lambda name: (-values[name], name))
    return [{"id": name, "cpu_seconds": values[name]} for name in ordered[:10]]


def _partition(context: AdapterContext, spec: _Budget, selected: list[str]) -> tuple[set[str], str | None]:
    if spec.new_ceiling is None:
        return set(), None
    override = context.base_override or DiffBaseOverride()
    base = override.for_scope(context.root, spec.base).commit
    historic = fails_first.base_suite_ids(context, base, spec.requires)
    return set(selected) - historic, base


@dataclass(frozen=True)
class _Bounds:
    ceiling: float
    entries: list[BaselineEntry]
    tolerance: float


def _evaluate(
    context: AdapterContext, values: dict[str, float], *, bounds: _Bounds,
) -> ratchet.RatchetResult:
    check = replace(context.check, threshold=bounds.ceiling)
    buffered = [
        replace(entry, bound=entry.bound + bounds.tolerance)
        for entry in bounds.entries
    ]
    limits = {entry.subject: entry.bound for entry in bounds.entries}
    findings = [
        ratchet.Finding(
            node, seconds, node,
            measurement={
                "cpu_seconds": seconds, "recorded_bound_seconds": limits.get(node),
                "tolerance_seconds": bounds.tolerance if node in limits else 0,
            },
        )
        for node, seconds in sorted(values.items())
    ]
    result, error = evaluate_ratchet(findings, buffered, check, context.prefix, ratchet.Domain.all())
    if result is None:
        raise MeasurementUnavailableError(error or "cannot compare the CPU budget")
    result.entries = bounds.entries
    return result


def _merge(parts: list[ratchet.RatchetResult], entries: list[BaselineEntry]) -> ratchet.RatchetResult:
    return ratchet.RatchetResult(
        [finding for part in parts for finding in part.findings],
        [node for part in parts for node in part.resolved if node != _TOTAL],
        [node for part in parts for node in part.unmeasured],
        entries,
        {node: value for part in parts for node, value in part.measured.items()},
        "fail" if any(part.outcome == "fail" for part in parts) else "pass",
        satisfied=all(part.satisfied for part in parts),
        exceptions=any(part.exceptions for part in parts),
        adapter=parts[0].adapter,
    )


def _judge(
    context: AdapterContext, spec: _Budget, entries: list[BaselineEntry],
    observed: _Observed, newly_collected: set[str],
) -> ratchet.RatchetResult:
    existing = {node: seconds for node, seconds in observed.measured.items() if node not in newly_collected}
    old_entries = [
        entry for entry in entries if entry.subject != _TOTAL and entry.subject not in newly_collected
    ]
    parts = [_evaluate(context, existing, bounds=_Bounds(spec.ceiling, old_entries, spec.tolerance))]
    if newly_collected:
        assert spec.new_ceiling is not None
        new = {node: observed.measured[node] for node in newly_collected}
        parts.append(_evaluate(context, new, bounds=_Bounds(spec.new_ceiling, [], 0)))
    total_entries = [entry for entry in entries if entry.subject == _TOTAL]
    if total_entries:
        totals = {_TOTAL: math.fsum(observed.measured.values())}
        parts.append(_evaluate(context, totals, bounds=_Bounds(0, total_entries, spec.tolerance)))
    return _merge(parts, entries)


def _reason(context: AdapterContext, observed: _Observed, entries: list[BaselineEntry]) -> str | None:
    if observed.unmeasured:
        return f"CPU total is incomplete: {len(observed.unmeasured)} tests have no complete execution"
    if context.check.enforcement == "enforced" and not any(entry.subject == _TOTAL for entry in entries):
        return "an enforced CPU check requires a recorded @total bound"
    return None


def _measurement(
    suite: pytest_evidence.PytestEvidence, observed: _Observed, spec: _Budget, entries: list[BaselineEntry],
) -> dict[str, _EvidenceValue]:
    return {
        **observed.summary(suite, math.fsum(observed.measured.values())),
        "max_test_cpu_seconds": spec.ceiling,
        "max_new_test_cpu_seconds": spec.new_ceiling,
        "tolerance_seconds": spec.tolerance,
        "total_bound_seconds": next((entry.bound for entry in entries if entry.subject == _TOTAL), None),
    }


def _run_budget(context: AdapterContext, spec: _Budget, start: float) -> CheckResult:
    suite = _suite(context, spec.requires)
    entries = load_check_baseline(context.check)
    observed = _Observed.from_suite(suite)
    measurement = _measurement(suite, observed, spec, entries)
    if reason := _reason(context, observed, entries):
        print(f"{context.prefix}: {reason}", file=sys.stderr)
        return ratchet_result(
            context.check, start, "unsupported",
            evidence=RatchetEvidence(measurement=measurement, reason=reason),
        )
    new, base = _partition(context, spec, suite.selected)
    verdict = _judge(context, spec, entries, observed, new)
    measurement.update(new_tests=sorted(new), comparison_base=base)
    result = ratchet_result(
        context.check, start, verdict.outcome,
        evidence=RatchetEvidence(ratchet=verdict, measurement=measurement),
    )
    result.resolved_base = base
    return result


def _run(context: AdapterContext) -> CheckResult:
    start = time.monotonic()
    spec = context.check.spec
    assert isinstance(spec, _Budget)
    try:
        return _run_budget(context, spec, start)
    except (GateError, OSError, ValueError, KeyError, OverflowError) as error:
        reason = f"cannot measure test CPU budget: {error}"
        print(f"{context.prefix}: {reason}", file=sys.stderr)
        return ratchet_result(context.check, start, "unsupported", evidence=RatchetEvidence(reason=reason))


ADAPTER = AdapterDescriptor(
    policy.AdapterName.TEST_CPU_BUDGET,
    ("requires", "baseline", "max_test_cpu_seconds", "max_new_test_cpu_seconds", "tolerance_seconds", "base"),
    _parse,
    _run,
    layer=policy.SHRINK_ONLY_LAYER,
    requires_adapter=policy.AdapterName.PYTHON_TESTS,
    default_direction="max",
    runs_suite=True,
    measures="tree",
)
