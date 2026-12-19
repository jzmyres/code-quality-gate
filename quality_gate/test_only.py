"""Report definitions with test consumers and no production consumer."""
from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

from . import policy, shape
from .policy import Layer
from .guidance import AdapterGuidance
from .adapter_core import AdapterContext, AdapterDescriptor, ProfileRule, CatalogRule
from .files import MeasurementUnavailableError
from .gate_result import CheckResult, CheckRun, ResultField
from .ratchet import Finding, Location
from .runner import CheckDeadline


def _parse_spec(raw: policy.RawTable, _root: Path, path: Path, key: str) -> policy.ParsedSpec:
    return policy.ParsedSpec(None, "test-only/1", ("static",), threshold=0)


def _findings(context: AdapterContext) -> Iterator[Finding]:
    for function, test in shape.test_only_definitions(context):
        path, line = function.path, function.signature_line
        yield Finding(
            f"TEST-ONLY {function.identity} (used by {test})",
            1, f"{path}:{line}", {ResultField.NAME: function.name, "test": test},
            (Location(path, line, line),), rule=f"{ADAPTER.name}/test-only",
        )


def _run(context: AdapterContext) -> CheckResult:
    run = CheckRun(context.check, context.prefix)
    findings: list[Finding] = []
    try:
        CheckDeadline.mark("test-only analysis")
        findings.extend(_findings(context))
    except (policy.GateError, MeasurementUnavailableError, OSError, ValueError) as error:
        return run.misconfigured(error)
    return run.judge(
        findings, f"{len(findings)} test-only definitions", {"test_only": len(findings)},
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
    layer=Layer.ELIMINATION,
    guidance=AdapterGuidance(
        principle="Keep a definition when it has a production consumer.",
        fixes=(
            "Remove the unused definition and tests that exist only to exercise it.",
        ),
        refused=(
            "Adding a production call solely to silence the finding.",
        ),
    ),
    rules=CatalogRule.catalog(("python", "lisp", "bash"), "test-only"),
)
