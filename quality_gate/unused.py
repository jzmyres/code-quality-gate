"""Report production definitions no live production code reaches."""
from __future__ import annotations

from pathlib import Path

from . import policy, shape
from .adapter_core import AdapterContext, AdapterDescriptor, CatalogRule, ProfileRule
from .files import MeasurementUnavailableError
from .gate_result import CheckResult, CheckRun, ResultField
from .guidance import AdapterGuidance
from .policy import Layer
from .thresholds import Finding, Location
from .runner import CheckDeadline


def _parse_spec(raw: policy.RawTable, _root: Path, path: Path, key: str) -> policy.ParsedSpec:
    return policy.ParsedSpec(None, "unused/1", ("static",), threshold=0)


def _run(context: AdapterContext) -> CheckResult:
    run = CheckRun(context.check, context.prefix)
    try:
        CheckDeadline.mark("unused definition analysis")
        findings: list[Finding] = []
        for function, test in shape.unused_definitions(context):
            location = Location(function.path, function.start_line, function.end_line)
            missing = "nothing uses it" if test is None else f"only {test} reaches it"
            subject = (
                f"UNUSED {function.identity} ({missing}; expected live production code to use it, "
                "or delete the definition and the tests that exist only for it)"
            )
            findings.append(Finding(
                subject, 1, str(location),
                {
                    "rule": "definition",
                    "file": function.path,
                    ResultField.NAME: function.name,
                    "test": test,
                },
                (location,), rule=f"{ADAPTER.name}/definition",
            ))
        count = len(findings)
        for location in shape.unreachable_statements(context):
            findings.append(Finding(
                f"UNREACHABLE {location} after an unconditional exit; delete the dead code",
                1, str(location), {"rule": "unreachable", "file": location.path},
                (location,), rule="unused/unreachable",
            ))
    except (policy.GateError, MeasurementUnavailableError, OSError, ValueError) as error:
        return run.misconfigured(error)
    return run.judge(
        findings, f"{count} unused definitions, {len(findings) - count} unreachable blocks",
        {"definitions": count, "unreachable": len(findings) - count},
    )


ADAPTER = AdapterDescriptor(
    "unused",
    (),
    _parse_spec,
    _run,
    location_coverage="complete",
    read_only_shapes=True,
    runs_suite=False,
    judges_tests=False,
    judges_non_code=False,
    measures="tree",
    profile_rule=ProfileRule(0, "shape_facts", required=True, coverage_priority=17),
    layer=Layer.ELIMINATION,
    guidance=AdapterGuidance(
        principle="Keep a definition when live production code uses it.",
        fixes=(
            "Delete the definition and the tests that exist only for it.",
        ),
        refused=(
            "Adding a test or production call solely to silence the finding.",
        ),
    ),
    rules=(
        CatalogRule("definition", ("python", "lisp", "bash"), delegated=True, unit=CatalogRule.OCCURRENCES),
        CatalogRule("unreachable", ("python",), delegated=True, unit=CatalogRule.OCCURRENCES),
    ),
)
