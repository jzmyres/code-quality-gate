"""Derive check and worklist evidence from a projected repository map."""
from __future__ import annotations

from itertools import chain
from typing import NotRequired, TypedDict

from .json_input import JsonObject, JsonValue, array, field


class LocationRange(TypedDict):
    """A path and inclusive source span, with null lines for file-wide evidence."""

    path: str
    start_line: int | None
    end_line: int | None


class MapFinding(TypedDict):
    """A finding with its kind and structured locations."""

    finding: JsonObject
    kind: str
    locations: list[LocationRange]
    location: NotRequired[LocationRange]


class CheckReports(TypedDict):
    """Projected check reports and the IDs whose verdicts were unsatisfied."""

    checks: list[JsonObject]
    failed_checks: list[str]


class CheckOmission(TypedDict):
    """A check whose execution or measurement is absent, with the gate's reason."""

    check: str
    reason: str


class CheckOmissions(TypedDict):
    """The separate execution and measurement omission ledgers."""

    not_run: list[CheckOmission]
    not_measured: list[CheckOmission]


type RankedMapRow = dict[str, JsonValue | list[MapFinding]]


class PlanLayer[Entry](TypedDict):
    """A plan layer with its check explanations and optional ranked worklist."""

    name: str
    status: str
    checks: list[Entry]
    worklist: NotRequired[list[RankedMapRow]]


class _CheckState(TypedDict):
    state: str
    reason: NotRequired[str]


class _Unavailable(TypedDict):
    status: str
    reason: str


class _CheckGroup(TypedDict):
    layer: str | None
    checks: list[str]
    clean: bool | _Unavailable
    status: NotRequired[str]
    debt: NotRequired[int | _Unavailable]


class _DerivedMap(TypedDict):
    check_states: dict[str, _CheckState]
    check_groups: list[_CheckGroup]
    check_findings: dict[str, list[MapFinding]]


def _report_state(report: JsonObject, passing_state: str) -> _CheckState:
    outcome = field(report["outcome"], str, "checks.outcome")
    state = _CheckState(state=passing_state if outcome == "pass" else outcome.replace("_", " "))
    if reason := report["reason"]:
        state["reason"] = field(reason, str, "checks.reason")
    return state


def _check_states(
    reports: CheckReports, omissions: CheckOmissions, members: dict[str, list[str]],
) -> dict[str, _CheckState]:
    failures = dict.fromkeys(reports["failed_checks"], "fail")
    states = {
        (check := field(row["id"], str, "checks.id")): _report_state(row, failures.get(check, "pass"))
        for row in reports["checks"]
    }
    for rows, state in ((omissions["not_run"], "not run"), (omissions["not_measured"], "not measured")):
        states.update({row["check"]: _CheckState(state=state, reason=row["reason"]) for row in rows})
    for check in chain.from_iterable(members.values()):
        states.setdefault(check, {"state": "not measured", "reason": "no check report in result"})
    return states


def _passes(checks: list[str], states: dict[str, _CheckState]) -> bool:
    return all(states[check]["state"] == "pass" for check in checks)


def _layer_group[Entry](
    layer: PlanLayer[Entry], ledger: JsonObject, checks: list[str], states: dict[str, _CheckState],
) -> _CheckGroup:
    debt = ledger.get("debt")
    if type(debt) is not int:
        unavailable: _Unavailable = {"status": "not measured", "reason": "no layer debt in result"}
        return _CheckGroup(layer=layer["name"], status=layer["status"], checks=checks,
                           debt=unavailable, clean=unavailable)
    return _CheckGroup(layer=layer["name"], status=layer["status"], checks=checks,
                       debt=debt, clean=debt == 0 and _passes(checks, states))


def _check_groups[Entry](
    plan: list[PlanLayer[Entry]], ledger: dict[str, JsonObject], members: dict[str, list[str]],
    states: dict[str, _CheckState],
) -> list[_CheckGroup]:
    groups = [_layer_group(layer, ledger[layer["name"]], members[layer["name"]], states) for layer in plan]
    assigned = set(chain.from_iterable(members.values()))
    unlayered = [check for check in states if check not in assigned]
    if unlayered:
        groups.append({"layer": None, "checks": unlayered, "clean": _passes(unlayered, states)})
    return groups


def _matches(row: RankedMapRow, item: MapFinding) -> bool:
    finding = item["finding"]
    return (
        finding.get("subject") == row["subject"] and finding.get("value") == row["value"]
        and row["location"] in (finding.get("location"), *(span["path"] for span in item["locations"]))
    )


def _match_worklists[Entry](
    plan: list[PlanLayer[Entry]], findings: dict[str, list[MapFinding]],
) -> None:
    for layer in plan:
        for row in layer.get("worklist", []):
            check = field(row["check"], str, "plan.layers.worklist.check")
            row["findings"] = [item for item in findings[check] if _matches(row, item)]


def _located_findings(findings: dict[str, list[MapFinding]]) -> dict[str, list[MapFinding]]:
    return {check: [item for item in items if item["locations"]] for check, items in findings.items()}


def _layer_members(row: JsonObject) -> list[str]:
    return [field(check, str, "layers.checks") for check in array(row["checks"], "layers.checks")]


def derive_map[Entry](
    reports: CheckReports, omissions: CheckOmissions, layers: list[JsonObject],
    plan: list[PlanLayer[Entry]], findings: dict[str, list[MapFinding]],
) -> _DerivedMap:
    """Attach ranked finding matches and return the check states, groups and located findings."""
    ledger = {field(row["name"], str, "layers.name"): row for row in layers}
    members = {name: _layer_members(row) for name, row in ledger.items()}
    states = _check_states(reports, omissions, members)
    located = _located_findings(findings)
    _match_worklists(plan, located)
    return {
        "check_states": states,
        "check_groups": _check_groups(plan, ledger, members, states),
        "check_findings": located,
    }
