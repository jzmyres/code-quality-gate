"""Report definitions with test consumers and no production consumer."""
from __future__ import annotations

import time
from collections.abc import Iterator
from pathlib import Path

from . import policy, shape
from .guidance import AdapterGuidance
from .adapter_core import AdapterContext, AdapterDescriptor, ProfileRule
from .adapter_core import CatalogRule
from .files import MeasurementUnavailableError
from .gate_result import NAME_FIELD, CheckResult, RatchetRecord, configuration_error, finish_ratchet
from .languages import FunctionShape, ShapeIndexes
from .ratchet import Finding, Location
from .runner import mark_step


def _parse_spec(raw: policy.RawTable, _root: Path, path: Path, key: str) -> policy.ParsedSpec:
    return policy.zero_ceiling_spec(raw, path, key, "test-only/1")


def _findings(
    subjects: set[str], indexes: ShapeIndexes[FunctionShape],
) -> Iterator[Finding]:
    for function, test in shape.test_only_definitions(subjects, indexes):
        path, line = function.path, function.signature_line
        yield Finding(
            f"TEST-ONLY {function.identity} (used by {test})",
            1, f"{path}:{line}", {NAME_FIELD: function.name, "test": test},
            (Location(path, line, line),), rule=f"{ADAPTER.name}/test-only",
        )


def _run(context: AdapterContext) -> CheckResult:
    start = time.monotonic()
    findings: list[Finding] = []
    try:
        mark_step("test-only analysis")
        for subjects, indexes in shape.current_shape_indexes(context):
            findings.extend(_findings(subjects, indexes))
    except (policy.GateError, MeasurementUnavailableError, OSError, ValueError) as error:
        return configuration_error(context.check, start, context.prefix, error)
    return finish_ratchet(
        context.check, context.prefix, start, f"{len(findings)} test-only definitions",
        record=RatchetRecord(
            findings=findings,
            measurement={"test_only": len(findings)},
        ),
    )


ADAPTER = AdapterDescriptor(
    "test_only",
    (),
    _parse_spec,
    _run,
    location_coverage="complete",
    runs_suite=False,
    judges_tests=False,
    judges_non_code=False,
    measures="tree",
    profile_rule=ProfileRule(0, "shape_facts", required=True, coverage_priority=17),
    layer=policy.ELIMINATION_LAYER,
    guidance=AdapterGuidance(
        principle="Keep a definition when it has a production consumer.",
        fixes=(
            "Remove the unused definition and tests that exist only to exercise it.",
        ),
        refused=(
            "Adding a production call solely to silence the finding.",
        ),
    ),
    rules=(
        CatalogRule('test-only', ('python', 'lisp', 'bash')),
    ),
)
