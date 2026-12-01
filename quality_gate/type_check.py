"""Report strict Python type diagnostics through the language registry."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from . import ratchet, static_findings
from .files import source_languages
from .gate_result import AdapterContext, CheckResult, _adapter_selection, _finish_ratchet, _tests_result
from .lint import DiagnosticDriver, _collect, _occurrence, _report
from .policy import AdapterName, GateError


@dataclass(frozen=True)
class TypesSpec:
    budget_seconds: int


def run(
    context: AdapterContext, *, driver_for: Callable[[str | None], DiagnosticDriver[TypesSpec]],
) -> CheckResult:
    spec, start, selected, _ = _adapter_selection(context)
    if not isinstance(spec, TypesSpec):
        raise GateError(f"{context.check.id}: expected a types specification")
    try:
        sources = source_languages(context.root, selected, context.config, context.classes)
        diagnostics, unavailable = _collect(context.root, spec, sources, driver_for)
    except GateError as error:
        return _tests_result(context.check, spec, start, context.prefix, str(error))
    findings = static_findings.aggregate(AdapterName.TYPES, (_occurrence(row) for row in diagnostics))
    return _finish_ratchet(
        context.check, findings, [], context.prefix, start, ratchet.Domain.all(),
        f"{len(diagnostics)} type diagnostics measured",
        measurement=_report(context.prefix, diagnostics, unavailable),
    )
