"""Report strict Python type diagnostics through the language registry."""
from __future__ import annotations

from .gate_result import TimedCheck
from .gate_result import RatchetRecord
from collections.abc import Callable
from dataclasses import dataclass

from . import ratchet, static_findings
from .files import source_languages
from .gate_result import AdapterContext, CheckResult, adapter_selection, finish_ratchet, tests_result
from .lint import DiagnosticDriver, collect, occurrence, report
from .policy import AdapterName, GateError


@dataclass(frozen=True)
class TypesSpec:
    """Set the time allowance for the pinned type checker process."""
    budget_seconds: int


def run(
    context: AdapterContext, *, driver_for: Callable[[str | None], DiagnosticDriver[TypesSpec]],
) -> CheckResult:
    """Gather Python type diagnostics from the registered language driver."""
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
            measurement=report(context.prefix, diagnostics, unavailable),
        ),
    )
