"""Report the findings that remain in selected checks."""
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
    inventory_check,
    needed_order,
    require_distinct,
    run_policy_checks,
)
from .files import require_complete_reads
from .gate_result import SUBJECT_FIELD, CheckResult
from .policy import RULE_FIELD, CheckDef, Config, GateError, LAYER_ORDER, UsageError
from .runner import COMPLETED


def _requested_check(config: Config, identifier: str) -> CheckDef:
    check = config.checks.get(identifier)
    if check is None:
        known = ", ".join(config.checks) or "none"
        raise UsageError(
            f"qg.py worklist: unknown check {identifier!r}; known checks: {known}"
        )
    return check


def _run_selected(root: Path, config: Config, selected: list[CheckDef]) -> dict[str, CheckResult]:
    """Measure the selected checks and their prerequisites on a valid inventory."""
    inventory, files, classes, code = inventory_check(root, config)
    if code:
        raise GateError(_failure_message(inventory))
    results = run_policy_checks(
        workspace=CheckInventory(root=root, config=config, files=files, classes=classes, inventory_code=code),
        selection=CheckSelectionPlan(selected_ids=needed_order(config, selected)),
    )
    return {result.id: result for result in results}


def _passes(result: CheckResult) -> bool:
    return result.execution == COMPLETED and result.is_satisfied()


def _failure_message(result: CheckResult) -> str:
    reason = f": {result.reason}" if result.reason else ""
    return (
        f"{result.id}: expected a passing check, "
        f"got {result.outcome}{reason}"
    )


def _require_measured(config: Config, selected: list[CheckDef], results: dict[str, CheckResult]) -> None:
    """Refuse a selected check without a measurement and a prerequisite that did not pass."""
    reported = {check.id for check in selected}
    for identifier in needed_order(config, selected):
        result = results[identifier]
        usable = result.is_measured() if identifier in reported else _passes(result)
        if not usable:
            raise GateError(_failure_message(result))


@dataclass(frozen=True)
class _Finding:
    check: str
    label: str
    message: str
    report: gate_result.FindingDocument


class _WorklistReport(TypedDict):
    schema: int
    findings: list[gate_result.FindingDocument]


@dataclass
class _Worklist:
    findings: list[_Finding]

    def to_json(self) -> _WorklistReport:
        return _WorklistReport(
            schema=1,
            findings=[item.report for item in self.findings],
        )


def _worklist_report(
    selected: list[CheckDef], results: dict[str, CheckResult],
) -> _Worklist:
    return _Worklist(_worklist_findings(selected, results))


def _worklist_findings(
    selected: list[CheckDef], measured: dict[str, CheckResult],
) -> list[_Finding]:
    rows = []
    for check in selected:
        for finding in gate_result.remaining_findings(measured[check.id]):
            report = {"check": check.id, **finding}
            names = [str(report[key]) for key in (RULE_FIELD, SUBJECT_FIELD) if key in report]
            rows.append(_Finding(check.id, ": ".join(names), str(report.get("message") or ""), report))
    return rows


def _print_report(
    report: _Worklist, status: gate_result.LayerReport, *, json_output: bool,
) -> None:
    if json_output:
        print(json.dumps({**report.to_json(), **status}, indent=2, allow_nan=False))
        return
    if status:
        print(f"active layer: {status['active_layer'] or 'none'}")
    print("worklist: findings")
    for finding in report.findings:
        print(f"{finding.check}: {finding.label}: {finding.message}")


def _default_worklist(
    root: Path, config: Config,
) -> tuple[list[CheckDef], dict[str, CheckResult], gate_result.LayerReport]:
    measured: dict[str, CheckResult] = {}
    rows = gate_result.layer_ledger(config, [])
    for index, layer in enumerate(LAYER_ORDER):
        if selected := _layer_checks(config, layer):
            measured.update(_run_selected(root, config, selected))
        rows = gate_result.layer_ledger(config, list(measured.values()))
        row = rows[index]
        if row.unmeasured:
            missing = ", ".join(row.unmeasured)
            raise GateError(f"findings unavailable for {missing}")
        if row.debt:
            break
    active = gate_result.active_layer(rows)
    selected = [] if active is None else _layer_checks(config, active.name)
    return selected, measured, gate_result.layer_report(rows)


def _layer_checks(config: Config, layer: str) -> list[CheckDef]:
    return [check for check in config.checks.values() if check.layer == layer]


def _requested_worklist(
    root: Path, config: Config, check_ids: list[str],
) -> tuple[list[CheckDef], dict[str, CheckResult], gate_result.LayerReport]:
    """Measure named checks without computing a layer status."""
    selected = [_requested_check(config, name) for name in check_ids]
    status: gate_result.LayerReport = {}
    return selected, _run_selected(root, config, selected), status


def command_worklist(
    root: Path, config: Config, check_ids: list[str], *, json_output: bool
) -> int:
    """Print findings from selected checks, with optional structured output."""
    output = contextlib.redirect_stdout(sys.stderr) if json_output else contextlib.nullcontext()
    try:
        with output:
            require_distinct("worklist", check_ids)
            if check_ids:
                selected, results, status = _requested_worklist(root, config, check_ids)
            else:
                selected, results, status = _default_worklist(root, config)
            _require_measured(config, selected, results)
            report = _worklist_report(selected, results)
    except UsageError:
        raise
    except (GateError, OSError) as error:
        print(f"worklist: {error}", file=sys.stderr)
        return 1
    require_complete_reads()
    _print_report(report, status, json_output=json_output)
    return 0
