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
        evidence = shape.UnusedEvidence()
        for function, test in shape.unused_definitions(context, evidence=evidence):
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
    except (policy.GateError, MeasurementUnavailableError, OSError, ValueError) as error:
        return run.misconfigured(error)
    definitions = len(findings)
    for location in evidence.unreachable:
        findings.append(Finding(
            f"UNUSED {location} (unreachable after unconditional exit, delete the statement)",
            1, str(location), {"rule": "unreachable", "file": location.path},
            (location,), rule=f"{ADAPTER.name}/definition",
        ))
    measurement = shape.call_measurement({"definitions": definitions}, evidence.unresolved)
    result = run.judge(findings, f"{len(findings)} unused findings", measurement)
    evidence.record_gaps(result)
    return result


ADAPTER = AdapterDescriptor(
    "unused",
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
    schedule_priority=2,
    guidance=AdapterGuidance(
        principle="Keep a definition when live production code uses it.",
        fixes=(
            "Delete the definition and the tests that exist only for it.",
        ),
        refused=(
            "Adding a test or production call solely to silence the finding.",
        ),
        limits=(
            'Tests do not make a definition live; a test only explains a reported definition.',
            'Static analysis can miss names built at runtime.',
            'A production string naming a definition can keep it live even across languages.',
            'Protocol methods and declared external interfaces need no visible caller.',
        ),
    ),
    rules=CatalogRule.catalog(("python", "lisp", "bash"), "definition"),
)
