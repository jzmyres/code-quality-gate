"""Report strict Python type diagnostics through the language registry."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from functools import partial
from pathlib import Path

from . import policy, ratchet, static_findings
from .adapter_core import (
    AdapterContext,
    AdapterDescriptor,
    ProfileRule,
    adapter_selection,
    language_measurement,
    spec_budget,
)
from .files import source_languages
from .gate_result import (
    CheckResult,
    RatchetRecord,
    TimedCheck,
    finish_ratchet,
    tests_result,
    measurement_payload,
)
from .lint import DiagnosticDriver, collect, occurrence, report
from .policy import AdapterName, GateError, ParsedSpec, RawTable


@dataclass(frozen=True)
class TypesSpec:
    """Set the time allowance for the pinned type checker process."""
    budget_seconds: int


def _run(context: AdapterContext) -> CheckResult:
    """Gather Python type diagnostics from the registered language driver."""
    driver_for: Callable[[str | None], DiagnosticDriver[TypesSpec]] = partial(
        language_measurement, context.language_drivers, AdapterName.TYPES,
    )
    spec, start, selected, _ = adapter_selection(context)
    if not isinstance(spec, TypesSpec):
        raise GateError(f"{context.check.id}: expected a types specification")
    try:
        sources = source_languages(context.root, selected, context.config, context.classes)
        diagnostics, unavailable = collect(context.root, spec, sources, driver_for)
    except GateError as error:
        return tests_result(
                   str(error),
                   source=TimedCheck(check=context.check, spec=spec, start=start, prefix=context.prefix))
    findings = static_findings.aggregate(AdapterName.TYPES, (occurrence(row) for row in diagnostics))
    return finish_ratchet(
        context.check,
        context.prefix,
        start,
        f"{len(diagnostics)} type diagnostics measured",
        record=RatchetRecord(
            findings=findings,
            entries=[],
            domain=ratchet.Domain.all(),
            measurement=measurement_payload(report(context.prefix, diagnostics, unavailable)),
        ),
    )



def _types_spec(raw: RawTable, _root: Path, path: Path, key: str) -> ParsedSpec:
    return ParsedSpec(
        TypesSpec(policy.integer(
            raw,
            "budget_seconds",
            path,
            f"{key}.budget_seconds",
            bounds=policy.IntegerBounds(default=policy.DEFAULT_TESTS_BUDGET_SECONDS, minimum=1),
        )),
        "types/1", ("static",), threshold=0,
    )



ADAPTER = AdapterDescriptor(
    policy.AdapterName.TYPES,
    ("budget_seconds",),
    _types_spec,
    _run,
    location_coverage="complete",
    default_direction="max",
    budget=spec_budget,
    runs_suite=False,
    measures="tree",
    profile_rule=ProfileRule(0, "types", "python", required=True, coverage_priority=25),
    layer=policy.INTERFACE_LAYER,
    full_measurement_reason="mypy requires the full Python batch and its imports",
)
