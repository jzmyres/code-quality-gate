"""Adapter descriptors shared by check and worklist fixtures."""
from __future__ import annotations

import contextlib
import dataclasses
import signal
from collections.abc import Iterator
from pathlib import Path
from unittest import mock

from support import stub_check_result

from quality_gate import adapter_core, adapters, gate_result
from quality_gate.adapter_core import AdapterContext
from quality_gate.gate_result import CheckResult
from quality_gate.policy import ParsedSpec, Reader

__all__ = ()


@dataclasses.dataclass(frozen=True)
class StubSpec:
    count: int


def parse_stub(
    raw: dict[str, object], root: Path, path: Path, full_key: str
) -> adapters.ParsedSpec:
    count = Reader.integer(raw, "count", path, f"{full_key}.count")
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
        threshold = Reader.policy_number(
            raw, "threshold", path, f"{full_key}.threshold"
        )
    return ParsedSpec(
        _SleepSpec(
            Reader.integer(raw, "sleep_seconds", path, f"{full_key}.sleep_seconds"),
            Reader.integer(raw, "budget_seconds", path, f"{full_key}.budget_seconds"),
        ),
        "sleep/1",
        ("tests",),
        threshold=threshold,
    )


def _run_sleep(context: AdapterContext) -> CheckResult:
    check = context.check
    spec = check.spec
    assert isinstance(spec, _SleepSpec)
    limit, _interval = signal.getitimer(signal.ITIMER_REAL)
    if 0 < limit <= spec.sleep_seconds:
        signal.raise_signal(signal.SIGALRM)
    return stub_check_result(
        check,
        spec.budget_seconds,
        measurement={"tests": 1},
        tests_ran=1,
        tests_skipped=0,
    )


@contextlib.contextmanager
def still_alarm() -> Iterator[None]:
    """Let the run timer expire only inside a check that sleeps past it, never while a slow host sets up."""
    armed = 0.0

    def arm(_which: int, seconds: float, _interval: float = 0.0) -> None:
        nonlocal armed
        armed = seconds

    with (
        mock.patch.object(signal, "setitimer", arm),
        mock.patch.object(signal, "getitimer", lambda _which: (armed, 0.0)),
    ):
        yield


SLEEP_STUB = dataclasses.replace(
    STUB_ADAPTER, name="sleep-stub", keys=("sleep_seconds", "budget_seconds", "threshold"),
    parse=_parse_sleep, run=_run_sleep, budget=adapter_core.spec_budget,
)
