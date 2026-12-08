"""Report definitions with test consumers and no production consumer."""
from __future__ import annotations

import time
from collections.abc import Iterator
from pathlib import Path

from . import policy, shape
from .adapter_core import AdapterContext, AdapterDescriptor, ProfileRule
from .files import MeasurementUnavailableError
from .gate_result import NAME_FIELD, CheckResult, RatchetRecord, configuration_error, finish_ratchet
from .languages import FunctionShape, ShapeIndexes
from .ratchet import Domain, Finding, Location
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
            (Location(path, line, line),),
        )


def _run(context: AdapterContext) -> CheckResult:
    start = time.monotonic()
    measured: set[str] = set()
    findings: list[Finding] = []
    try:
        mark_step("test-only analysis")
        for subjects, indexes in shape.current_shape_indexes(context):
            measured.update(path for path in subjects if not indexes[path].is_test)
            findings.extend(_findings(subjects, indexes))
    except (policy.GateError, MeasurementUnavailableError, OSError, ValueError) as error:
        return configuration_error(context.check, start, context.prefix, error)
    return finish_ratchet(
        context.check, context.prefix, start, f"{len(findings)} test-only definitions",
        record=RatchetRecord(
            findings=findings,
            entries=[],
            domain=Domain.of_files(sorted(measured), "the measured production files"),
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
    default_direction="max",
    profile_rule=ProfileRule(0, "shape_facts", required=False, detector=True),
    layer="elimination",
)
