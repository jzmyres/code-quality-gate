"""Adapter descriptors shared by check and worklist fixtures."""
from __future__ import annotations

import dataclasses
import signal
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
STUB_ADAPTER = dataclasses.replace(
    adapters.ADAPTERS["command"], name="stub", keys=(), parse=parse_stub, run=run_stub,
    profile_rule=STUB_PROFILE_RULE, runs_suite=False, budget=None, layer=None, no_tests_hint="",
    full_measurement_reason=None, can_skip_empty_selection=None,
)


_BUILTIN_RULES = vars(adapter_core).get("BUILTIN_RULES")
CATALOG = {
    **(_BUILTIN_RULES if isinstance(_BUILTIN_RULES, dict) else {"inventory": (), "hygiene": ()}),
    **{name: vars(descriptor).get("rules", ()) for name, descriptor in adapters.ADAPTERS.items()},
}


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
    if spec.sleep_seconds:
        signal.raise_signal(signal.SIGALRM)
    return stub_check_result(
        check,
        spec.budget_seconds,
        measurement={"tests": 1},
        tests_ran=1,
        tests_skipped=0,
    )


SLEEP_STUB = dataclasses.replace(
    STUB_ADAPTER, name="sleep-stub", keys=("sleep_seconds", "budget_seconds", "threshold"),
    parse=_parse_sleep, run=_run_sleep, budget=adapter_core.spec_budget,
)
