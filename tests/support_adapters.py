"""Adapter descriptors shared by check and worklist fixtures."""
from __future__ import annotations

import dataclasses
import time
from pathlib import Path

from support import stub_check_result

from quality_gate import adapter_core, adapters, gate_result, policy
from quality_gate.adapter_core import AdapterContext
from quality_gate.gate_result import CheckResult
from quality_gate.policy import ParsedSpec

__all__ = ()


@dataclasses.dataclass(frozen=True)
class StubSpec:
    count: int


def parse_stub(
    raw: dict[str, object], root: Path, path: Path, full_key: str
) -> adapters.ParsedSpec:
    count = policy.integer(raw, "count", path, f"{full_key}.count")
    return adapters.ParsedSpec(StubSpec(count), "stub/1", ("tests",), threshold=0)


def run_stub(context: adapters.AdapterContext) -> gate_result.CheckResult:
    check = context.check
    spec = check.spec
    assert isinstance(spec, StubSpec)
    return stub_check_result(
        check, 600, tests_ran=spec.count, tests_skipped=0
    )




STUB_PROFILE_RULE = adapter_core.ProfileRule(required=False, repository_wide=True)


@dataclasses.dataclass(frozen=True)
class _SleepSpec:
    sleep_seconds: int
    budget_seconds: int


def _parse_sleep(raw: dict[str, object], root: Path, path: Path, full_key: str) -> ParsedSpec:
    threshold = None
    if "threshold" in raw:
        threshold = policy.policy_number(
            raw, "threshold", path, f"{full_key}.threshold"
        )
    return ParsedSpec(
        _SleepSpec(
            policy.integer(raw, "sleep_seconds", path, f"{full_key}.sleep_seconds"),
            policy.integer(raw, "budget_seconds", path, f"{full_key}.budget_seconds"),
        ),
        "sleep/1",
        ("tests",),
        threshold=threshold,
    )


def _run_sleep(context: AdapterContext) -> CheckResult:
    check = context.check
    spec = check.spec
    assert isinstance(spec, _SleepSpec)
    time.sleep(spec.sleep_seconds)
    return stub_check_result(
        check,
        spec.budget_seconds,
        measurement={"tests": 1},
        tests_ran=1,
        tests_skipped=0,
    )


SLEEP_STUB = adapters.AdapterDescriptor(
    "sleep-stub",
    ("sleep_seconds", "budget_seconds", "threshold"),
    _parse_sleep,
    _run_sleep,
    runs_suite=False,
    judges_tests=True,
    judges_non_code=True,
    measures="tree",
    budget=adapter_core.spec_budget,
    profile_rule=STUB_PROFILE_RULE,
    rules=(adapters.CatalogRule("stub", ()),),
    guidance=adapters.ADAPTERS["command"].guidance,
)
