"""Report strict Python type diagnostics through the language registry."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace
from functools import partial
from pathlib import Path

from . import policy
from .adapter_core import (
    AdapterContext,
    AdapterDescriptor,
    ProfileRule,
    adapter_selection,
    language_measurement,
    spec_budget,
)
from .files import source_languages
from .gate_result import CheckResult, TimedCheck, ratchet_error, tests_result
from .graph_evidence import SourceReadError
from .lint import DiagnosticDriver, collect, finish_diagnostics
from .policy import GateError, ParsedSpec, RawTable


@dataclass(frozen=True)
class TypesSpec:
    """Set the time allowance and import roots for the pinned type checker process."""
    budget_seconds: int
    python_import_roots: tuple[str, ...] = policy.DEFAULT_PYTHON_IMPORT_ROOTS


def _run(context: AdapterContext) -> CheckResult:
    """Gather Python type diagnostics from the registered language driver."""
    driver_for: Callable[[str | None], DiagnosticDriver[TypesSpec]] = partial(
        language_measurement, context.language_drivers, ADAPTER.name,
    )
    spec, start, selected, _ = adapter_selection(context)
    if not isinstance(spec, TypesSpec):
        raise GateError(f"{context.check.id}: expected a types specification")
    spec = replace(spec, python_import_roots=context.config.python_import_roots)
    source = TimedCheck(check=context.check, spec=spec, start=start, prefix=context.prefix)
    try:
        sources = source_languages(context.root, selected, context.classes)
        batch = collect(context.root, spec, sources, driver_for)
    except SourceReadError as error:
        return ratchet_error(context.check, start, context.prefix, error)
    except GateError as error:
        return tests_result(str(error), source=source)
    return finish_diagnostics(
        source, batch,
        summary=f"{len(batch.diagnostics)} type diagnostics measured",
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
    "types",
    ("budget_seconds",),
    _types_spec,
    _run,
    location_coverage="complete",
    budget=spec_budget,
    runs_suite=False,
    judges_tests=True,
    judges_non_code=False,
    measures="tree",
    profile_rule=ProfileRule(0, "types", required=True, coverage_priority=25),
    layer=policy.INTERFACE_LAYER,
    full_measurement_reason="mypy requires the full Python batch and its imports",
)
