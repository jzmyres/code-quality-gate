"""Adapter descriptors shared by check, trust and worklist fixtures."""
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
    baseline = (
        policy.baseline_path(raw, root, path, full_key)
        if "baseline" in raw
        else None
    )
    return adapters.ParsedSpec(
        StubSpec(count), "stub/1", ("tests",), threshold=0, baseline=baseline
    )


def run_stub(context: adapters.AdapterContext) -> gate_result.CheckResult:
    check = context.check
    spec = check.spec
    assert isinstance(spec, StubSpec)
    return stub_check_result(
        check, 600, tests_ran=spec.count, tests_skipped=0
    )


def floor_entry_direction(subject: str, configured: str) -> str:
    return "min" if subject == "floor-subject" else configured


STUB_PROFILE_RULE = adapter_core.ProfileRule(required=False, repository_wide=True)


FLOOR_STUB = adapters.AdapterDescriptor(
    "floor-stub",
    ("count", "baseline"),
    parse_stub,
    run_stub,
    runs_suite=False,
    judges_tests=True,
    judges_non_code=True,
    measures="tree",
    default_direction="max",
    budget=lambda spec: 3,
    entry_direction=floor_entry_direction,
    profile_rule=STUB_PROFILE_RULE,
)


FLOOR_CONFIG = """\
schema = 2

[code]
patterns = ["*.py"]
shebangs = []

[classes.python]
code = true
description = "Python source"
checks = ["floor"]

[checks.floor]
adapter = "floor-stub"
tier = 1
enforcement = "enforced"
count = 4
reasons.count = "report four tests from the floor fixture"
baseline = "floor.toml"
"""


@dataclasses.dataclass(frozen=True)
class _SleepSpec:
    sleep_seconds: int
    budget_seconds: int


def _parse_sleep(raw: dict[str, object], root: Path, path: Path, full_key: str) -> ParsedSpec:
    baseline = None
    if "baseline" in raw:
        baseline = root / policy.string(
            raw, "baseline", path, f"{full_key}.baseline"
        )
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
        baseline=baseline,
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
    ("sleep_seconds", "budget_seconds", "baseline", "threshold"),
    _parse_sleep,
    _run_sleep,
    runs_suite=False,
    judges_tests=True,
    judges_non_code=True,
    measures="tree",
    budget=adapter_core.spec_budget,
    profile_rule=STUB_PROFILE_RULE,
)
