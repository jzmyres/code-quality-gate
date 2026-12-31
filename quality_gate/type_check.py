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
    spec_budget,
    language_measurement,
    CatalogRule,
)
from .gate_result import CheckResult
from .lint import DiagnosticDriver, collect, measure_diagnostics
from .policy import Config, GateError, Layer, ParsedSpec, RawTable


MYPY = "mypy"


@dataclass(frozen=True)
class TypesSpec:
    """Set the time allowance and import roots for the pinned type checker process."""
    budget_seconds: int
    python_import_roots: tuple[str, ...] = Config.python_import_roots


def _run(context: AdapterContext) -> CheckResult:
    """Gather Python type diagnostics from the registered language driver."""
    driver_for: Callable[[str | None], DiagnosticDriver[TypesSpec]] = partial(
        language_measurement, context.language_drivers, ADAPTER.name,
    )
    spec, run, selected, _ = adapter_selection(context)
    if not isinstance(spec, TypesSpec):
        raise GateError(f"{context.check.id}: expected a types specification")
    spec = replace(spec, python_import_roots=context.config.python_import_roots)
    return measure_diagnostics(run, "type", partial(collect, context, spec, selected, driver_for))


def _types_spec(raw: RawTable, _root: Path, path: Path, key: str) -> ParsedSpec:
    return ParsedSpec(
        TypesSpec(policy.PolicyTable(raw, path, key).budget_seconds()),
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
    layer=Layer.INTERFACE,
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
        limits=(
            'Only Python is measured; Bash and Emacs Lisp have no types reader.',
            'The dynamic-attribute rule only sees literal attribute names in getattr and hasattr.',
            'Mypy notes are omitted. Errors without a usable location or rule appear as '
            'blockers on the first line.',
            'Imports need every package base declared in python_import_roots; an undeclared '
            'base surfaces as an import error or duplicate-module blocker.',
            'A Python interpreter other than the pinned 3.12 or 3.13 leaves the check unsatisfied, '
            'naming the running version and pinned builds.',
        ),
    ),
    rules=(
        CatalogRule(MYPY, ("python",), delegated=True),
        *CatalogRule.catalog(("python",), "cast", "dynamic-attribute"),
    ),
)
