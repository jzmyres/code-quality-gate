"""Report strict Python type diagnostics through the language registry."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace
from functools import partial
from pathlib import Path

from . import policy
from .guidance import AdapterGuidance
from .adapter_core import (
    AdapterContext,
    AdapterDescriptor,
    ProfileRule,
    adapter_selection,
    language_measurement,
    spec_budget,
    CatalogRule,
    catalog_rules,
)
from .gate_result import CheckResult, TimedCheck
from .lint import DiagnosticDriver, collect, measure_diagnostics
from .policy import GateError, ParsedSpec, RawTable


MYPY = "mypy"


@dataclass(frozen=True)
class TypesSpec:
    """Set the time allowance and import roots for the pinned type checker process."""
    budget_seconds: int
    python_import_roots: tuple[str, ...] = policy.Model.DEFAULT_PYTHON_IMPORT_ROOTS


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
    return measure_diagnostics(source, "type", partial(collect, context, spec, selected, driver_for))


def _types_spec(raw: RawTable, _root: Path, path: Path, key: str) -> ParsedSpec:
    return ParsedSpec(
        TypesSpec(policy.Reader.integer(
            raw,
            "budget_seconds",
            path,
            f"{key}.budget_seconds",
            bounds=policy.Model.IntegerBounds(
                default=policy.Model.DEFAULT_TESTS_BUDGET_SECONDS, minimum=1,
            ),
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
    layer=policy.Model.INTERFACE_LAYER,
    full_measurement_reason="mypy requires the full Python batch and its imports",
    guidance=AdapterGuidance(
        principle="Use precise types to make the actual contract and possible failures visible.",
        fixes=(
            "Remove unnecessary variants or type conversions.",
            "Align declarations, returned values and callers with the real contract.",
            "Narrow external values with validation before passing them to typed code.",
        ),
        refused=(
            "Using an unchecked cast to silence a mismatch.",
            "Widening a type or ignoring diagnostics to hide invalid cases.",
        ),
    ),
    rules=(
        CatalogRule(MYPY, ("python",), delegated=True),
        *catalog_rules(("python",), "cast", "dynamic-attribute"),
    ),
)
