"""The advisory worklist."""
from __future__ import annotations

import contextlib
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import TypedDict

from . import gate_result
from .checks import (
    CheckInventory,
    CheckSelectionPlan,
    advisory_results,
    inventory_check,
    needed_order,
    require_distinct,
    run_policy_checks,
)
from .files import require_complete_reads
from .gate_result import SUBJECT_FIELD, CheckResult
from .policy import CheckDef, Config, GateError, LAYER_ORDER, UsageError
from .runner import COMPLETED


def _worklist_check_problem(check: CheckDef) -> str | None:
    if check.enforcement == "advisory":
        return None
    return f"expected advisory enforcement, got {check.enforcement}"


def _requested_check(config: Config, identifier: str) -> CheckDef:
    check = config.checks.get(identifier)
    if check is None:
        known = ", ".join(config.checks) or "none"
        raise UsageError(
            f"qg.py worklist: unknown check {identifier!r}; known checks: {known}"
        )
    problem = _worklist_check_problem(check)
    if problem is not None:
        raise UsageError(f"qg.py worklist: check {identifier!r}: {problem}")
    return check


def _run_selected(
    root: Path, config: Config, selected: list[CheckDef]
) -> tuple[CheckResult, dict[str, CheckResult], list[str]]:
    order = needed_order(config, selected)
    inventory, files, classes, code = inventory_check(root, config)
    if code != 0:
        return inventory, {}, order
    results = run_policy_checks(
        workspace=CheckInventory(root=root, config=config, files=files, classes=classes, inventory_code=code),
        selection=CheckSelectionPlan(selected_ids=order),
    )
    return inventory, {result.id: result for result in results}, order


def _passes(result: CheckResult) -> bool:
    return result.execution == COMPLETED and result.is_satisfied()


def _failure_message(result: CheckResult) -> str:
    reason = f": {result.reason}" if result.reason else ""
    return (
        f"{result.id}: expected a passing check, "
        f"got {result.outcome}{reason}"
    )


def _first_failure(
    results: dict[str, CheckResult], order: list[str]
) -> CheckResult | None:
    for identifier in order:
        if not _passes(results[identifier]):
            return results[identifier]
    return None


@dataclass(frozen=True)
class _Advisory:
    check: str
    subject: str
    message: str
    report: gate_result.FindingDocument


class _WorklistReport(TypedDict):
    schema: int
    advisory_findings: list[gate_result.FindingDocument]


@dataclass
class _Worklist:
    advisory: list[_Advisory]

    def to_json(self) -> _WorklistReport:
        return _WorklistReport(
            schema=1,
            advisory_findings=[item.report for item in self.advisory],
        )


def _worklist_measurement(
    root: Path, config: Config, selected: list[CheckDef], measured: list[CheckResult],
) -> dict[str, CheckResult]:
    results = {result.id: result for result in measured}
    order = needed_order(config, selected)
    if not set(order).issubset(results):
        inventory, results, order = _run_selected(root, config, selected)
        if not _passes(inventory):
            raise GateError(_failure_message(inventory))
    failure = _first_failure(results, order)
    if failure is not None:
        raise GateError(_failure_message(failure))
    return results


def _worklist_report(
    selected: list[CheckDef], results: dict[str, CheckResult],
) -> _Worklist:
    return _Worklist(_worklist_advisories(selected, results))


def _worklist_advisories(
    selected: list[CheckDef], measured: dict[str, CheckResult],
) -> list[_Advisory]:
    rows = []
    for check in selected:
        for finding in gate_result.advisory_findings(measured[check.id]):
            report = {"check": check.id, **finding}
            rows.append(_Advisory(str(report["check"]), str(report.get(SUBJECT_FIELD, "finding")),
                                  str(report.get("message") or ""), report))
    return rows


def _print_report(
    report: _Worklist, status: gate_result.LayerReport, *, json_output: bool,
) -> None:
    if json_output:
        print(json.dumps({**report.to_json(), **status}, indent=2, allow_nan=False))
        return
    if status:
        print(f"active layer: {status['active_layer'] or 'none'}")
    print("worklist: advisory findings")
    for finding in report.advisory:
        print(f"{finding.check}: {finding.subject}: {finding.message}")


def _default_worklist(
    root: Path, config: Config,
) -> tuple[list[CheckDef], list[CheckResult], gate_result.LayerReport]:
    measured: dict[str, CheckResult] = {}
    rows = gate_result.layer_ledger(config, [])
    for index, layer in enumerate(LAYER_ORDER):
        measured.update((result.id, result) for result in advisory_results(root, config, layer=layer))
        rows = gate_result.layer_ledger(config, list(measured.values()))
        row = rows[index]
        if row.unmeasured_advisory:
            missing = ", ".join(row.unmeasured_advisory)
            raise GateError(f"advisory findings unavailable for {missing}")
        if row.debt:
            break
    active = gate_result.active_layer(rows)
    return _active_worklist_checks(config, active), list(measured.values()), gate_result.layer_report(rows)


def _active_worklist_checks(config: Config, active: gate_result.LayerDebt | None) -> list[CheckDef]:
    if active is None:
        return []
    return [
        check for check in config.checks.values()
        if check.layer == active.name and _worklist_check_problem(check) is None
    ]


def _requested_selection(
    config: Config, check_ids: list[str],
) -> tuple[list[CheckDef], list[CheckResult], gate_result.LayerReport]:
    """Resolve named checks without measuring them or computing a layer status."""
    selected = [_requested_check(config, name) for name in check_ids]
    status: gate_result.LayerReport = {}
    return selected, [], status


def command_worklist(
    root: Path, config: Config, check_ids: list[str], *, json_output: bool
) -> int:
    """Print advisory findings from selected checks, with optional structured output."""
    output = contextlib.redirect_stdout(sys.stderr) if json_output else contextlib.nullcontext()
    try:
        with output:
            require_distinct("worklist", check_ids)
            if check_ids:
                selected, measured, status = _requested_selection(config, check_ids)
            else:
                selected, measured, status = _default_worklist(root, config)
            results = _worklist_measurement(root, config, selected, measured)
            report = _worklist_report(selected, results)
    except UsageError:
        raise
    except (GateError, OSError) as error:
        print(f"worklist: {error}", file=sys.stderr)
        return 1
    require_complete_reads()
    _print_report(report, status, json_output=json_output)
    return 0
