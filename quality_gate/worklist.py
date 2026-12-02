"""The churn x current-value worklist for reasoned baseline entries."""
from __future__ import annotations

import contextlib
import json
import sys
from .checks import CheckInventory, CheckSelectionPlan
from .policy import PolicyValidation
from dataclasses import dataclass
from pathlib import Path
from typing import NotRequired, TypedDict

from . import gate_result, policy
from .adapters import config_from_document
from .checks import (
    inventory_check,
    needed_order,
    require_distinct,
    run_policy_checks,
    advisory_results,
    revision_advisories,
)
from .gate_result import (
    SUBJECT_FIELD,
    CheckResult,
    WorklistRow,
    WorklistRowReport,
    load_check_baseline,
    rank_worklist_rows,
    worklist_file_churn,
    worklist_location_file,
    worklist_max_bound,
)
from .policy import (
    CheckDef,
    Config,
    GateError,
    LAYER_ORDER,
    UsageError,
)
from .ratchet import BaselineEntry, FindingResult, RatchetResult
from .runner import COMPLETED
from .tools import default_lock_path, load_tools
from .trust import POLICY_NAME, revision_config, revision_staging_area

class _NoteReport(TypedDict):
    check: str
    subject: str
    reason: str
    file: NotRequired[str]


class _SlackReport(TypedDict):
    check: str
    subject: str
    bound: float
    value: float
    slack: float


@dataclass(frozen=True)
class _Note:
    check: str
    subject: str
    reason: str
    file: str | None = None

    def to_json(self) -> _NoteReport:
        document = _NoteReport(check=self.check, subject=self.subject, reason=self.reason)
        if self.file is not None:
            document["file"] = self.file
        return document


@dataclass(frozen=True)
class _Slack:
    check: str
    subject: str
    bound: float
    value: float

    def amount(self) -> float:
        return self.value - self.bound

    def to_json(self) -> _SlackReport:
        return _SlackReport(check=self.check, subject=self.subject, bound=self.bound,
                            value=self.value, slack=self.amount())


def _qualifies(check: CheckDef) -> bool:
    return check.baseline is not None and check.threshold is not None


def _worklist_check_problem(check: CheckDef) -> str | None:
    if check.enforcement == "advisory":
        return None
    if check.baseline is None:
        return "expected a baseline, got none"
    if check.threshold is None:
        return "expected a metric with a threshold, got none"
    return None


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


def _finding_file(finding: FindingResult) -> str:
    if finding.locations:
        return finding.locations[0].path
    return worklist_location_file(finding.location)


def _churn(root: Path, file: str, cache: dict[str, int | None]) -> int | None:
    if file not in cache:
        cache[file] = worklist_file_churn(root, file)
    return cache[file]


def _debt_entries(
    entries: list[BaselineEntry], threshold: float | None
) -> list[BaselineEntry]:
    return [
        entry
        for entry in entries
        if worklist_max_bound(entry.direction, entry.bound, threshold)
    ]


def _findings_by_subject(
    findings: list[FindingResult],
) -> dict[str, FindingResult]:
    return {finding.subject: finding for finding in findings}


def _missing_entry_note(check_id: str, entry: BaselineEntry, ratchet: RatchetResult) -> _Note:
    if entry.subject in ratchet.unmeasured:
        return _Note(check_id, entry.subject, "unmeasured")
    if entry.subject in ratchet.resolved:
        return _Note(check_id, entry.subject, "no longer exists")
    raise GateError(f"{check_id}: {entry.subject}: missing ratchet classification")


@dataclass(frozen=True, kw_only=True)
class _WorklistFinding:
    finding: FindingResult | None
    ratchet: RatchetResult
    churn: dict[str, int | None]


def _entry_row(
    root: Path,
    check_id: str,
    entry: BaselineEntry,
    *,
    finding_context: _WorklistFinding,
) -> tuple[WorklistRow | None, _Note | None]:
    finding = finding_context.finding
    if entry.subject not in finding_context.ratchet.measured:
        return None, _missing_entry_note(check_id, entry, finding_context.ratchet)
    if finding is None:
        raise GateError(f"{check_id}: {entry.subject}: measured subject has no finding")
    file = _finding_file(finding)
    count = _churn(root, file, finding_context.churn)
    if count is None:
        return None, _Note(check_id, entry.subject, "churn not measured", file)
    return (
        WorklistRow(
            check_id,
            entry.subject,
            count,
            entry.bound,
            finding.value,
            finding.location,
        ),
        None,
    )


def _check_debt(
    root: Path,
    check: CheckDef,
    result: CheckResult,
    churn: dict[str, int | None],
) -> tuple[list[WorklistRow], list[_Note]]:
    ratchet = result.ratchet
    if ratchet is None:
        return [], []
    assert check.threshold is not None
    entries = _debt_entries(ratchet.entries, check.threshold)
    findings = _findings_by_subject(ratchet.findings)
    rows: list[WorklistRow] = []
    notes: list[_Note] = []
    for entry in entries:
        row, note = _entry_row(
            root,
            check.id,
            entry,
            finding_context=_WorklistFinding(
                finding=findings.get(entry.subject), ratchet=ratchet, churn=churn
            ),
        )
        if row is not None:
            rows.append(row)
        if note is not None:
            notes.append(note)
    return rows, notes


def _collect(
    root: Path,
    selected: list[CheckDef],
    results: dict[str, CheckResult],
) -> tuple[list[WorklistRow], list[_Note]]:
    rows: list[WorklistRow] = []
    notes: list[_Note] = []
    churn: dict[str, int | None] = {}
    for check in selected:
        check_rows, check_notes = _check_debt(
            root, check, results[check.id], churn
        )
        rows.extend(check_rows)
        notes.extend(check_notes)
    return rows, notes


def _slack_for_check(check: CheckDef, result: CheckResult) -> tuple[list[_Slack], list[_Note]]:
    ratchet = result.ratchet
    if ratchet is None:
        return [], []
    return _slack_for_entries(check.id, ratchet)


def _slack_for_entries(check_id: str, ratchet: RatchetResult) -> tuple[list[_Slack], list[_Note]]:
    slack: list[_Slack] = []
    notes: list[_Note] = []
    for entry in _minimum_entries(ratchet.entries):
        item, note = _slack_entry(check_id, entry, ratchet)
        if item is not None:
            slack.append(item)
        if note is not None:
            notes.append(note)
    return slack, notes


def _minimum_entries(entries: list[BaselineEntry]) -> list[BaselineEntry]:
    return [entry for entry in entries if entry.direction == "min"]


def _slack_entry(
    check_id: str, entry: BaselineEntry, ratchet: RatchetResult,
) -> tuple[_Slack | None, _Note | None]:
    value = ratchet.measured.get(entry.subject)
    if value is None:
        if entry.subject in ratchet.resolved:
            return None, _Note(check_id, entry.subject, "no longer exists")
        if entry.subject in ratchet.unmeasured:
            return None, _Note(check_id, entry.subject, "not measured")
        raise GateError(f"{check_id}: {entry.subject}: missing ratchet classification")
    return _Slack(check_id, entry.subject, entry.bound, value), None


def _collect_slack(
    selected: list[CheckDef], results: dict[str, CheckResult]
) -> tuple[list[_Slack], list[_Note]]:
    slack: list[_Slack] = []
    notes: list[_Note] = []
    for check in selected:
        check_slack, check_notes = _slack_for_check(check, results[check.id])
        slack.extend(check_slack)
        notes.extend(check_notes)
    return slack, notes


@dataclass(frozen=True)
class _Advisory:
    check: str
    subject: str
    message: str
    report: gate_result.FindingDocument


class _WorklistReport(TypedDict):
    schema: int
    rows: list[WorklistRowReport]
    slack: list[_SlackReport]
    notes: list[_NoteReport]
    advisory_findings: NotRequired[list[gate_result.FindingDocument]]


@dataclass
class _Worklist:
    rows: list[WorklistRow]
    slack: list[_Slack]
    notes: list[_Note]
    advisory: list[_Advisory]

    def to_json(self) -> _WorklistReport:
        report = _document(self.rows, self.slack, self.notes)
        report["advisory_findings"] = [item.report for item in self.advisory]
        return report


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
    root: Path, config: Config, selected: list[CheckDef], measured: list[CheckResult],
) -> _Worklist:
    if not selected:
        return _Worklist([], [], [], [])
    results = _worklist_measurement(root, config, selected, measured)
    ranked = [check for check in selected if _qualifies(check)]
    rows, notes = _collect(root, ranked, results)
    slack, slack_notes = _collect_slack(ranked, results)
    advisory = _worklist_advisories(selected, results)
    return _Worklist(rank_worklist_rows(rows), slack, notes + slack_notes, advisory)


def _worklist_advisories(
    selected: list[CheckDef], measured: dict[str, CheckResult],
) -> list[_Advisory]:
    rows = []
    for check in selected:
        if check.enforcement != "advisory":
            continue
        for finding in gate_result.advisory_findings(measured[check.id]):
            report = {"check": check.id, **finding}
            rows.append(_Advisory(str(report["check"]), str(report.get(SUBJECT_FIELD, "finding")),
                                  str(report.get("message") or ""), report))
    return rows


def _note_text(note: _Note) -> str:
    if note.file is None:
        return note.reason
    return f"{note.reason} ({note.file})"


def _print_report(report: _Worklist) -> None:
    print("worklist: churn x current value")
    print(
        f"{'CHURN':>5} {'BOUND':>7} {'VALUE':>7} {'CHURNxVALUE':>12}  "
        "CHECK  SUBJECT  LOCATION"
    )
    for row in report.rows:
        assert row.bound is not None
        print(
            f"{row.churn:>5} {row.bound:>7.1f} {row.value:>7.1f} "
            f"{row.product():>12.1f}  {row.check}  {row.subject}  "
            f"{row.location}"
        )
    if report.slack:
        _print_slack(report.slack)
    if report.notes:
        _print_notes(report.notes)
    for finding in report.advisory:
        print(f"{finding.check}: {finding.subject}: {finding.message}")


def _print_slack(slack: list[_Slack]) -> None:
    print("")
    print("Minimum bounds:")
    print(f"{'BOUND':>7} {'VALUE':>7} {'SLACK':>7}  CHECK  SUBJECT")
    for item in slack:
        print(f"{item.bound:>7.1f} {item.value:>7.1f} {item.amount():>7.1f}  "
              f"{item.check}  {item.subject}")


def _print_notes(notes: list[_Note]) -> None:
    print("")
    print("Not ranked:")
    for note in notes:
        print(f"  {note.check}: {note.subject}: {_note_text(note)}")


def _document(rows: list[WorklistRow], slack: list[_Slack], notes: list[_Note]) -> _WorklistReport:
    return _WorklistReport(
        schema=1, rows=[row.to_json() for row in rows],
        slack=[item.to_json() for item in slack], notes=[note.to_json() for note in notes],
    )


def _print_layer_status(status: gate_result.LayerReport) -> None:
    print(f"active layer: {status['active_layer'] or 'none'}")
    for layer in status["layers"]:
        _print_history_debt(layer)


def _print_history_debt(layer: gate_result.LayerDebtReport) -> None:
    for identifier, count in layer["history_debt"].items():
        if count:
            print(f"{layer['name']} history debt: {identifier} ({count} entries, decaying)")


def _default_worklist(
    root: Path, config: Config,
) -> tuple[list[CheckDef], list[CheckResult], gate_result.LayerReport]:
    baselines = gate_result.baseline_entries(config)
    measured: dict[str, CheckResult] = {}
    rows = gate_result.layer_ledger(config, baselines, [])
    for index, layer in enumerate(LAYER_ORDER):
        measured.update((result.id, result) for result in advisory_results(root, config, layer=layer))
        rows = gate_result.layer_ledger(config, baselines, list(measured.values()))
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
        if check.layer == active.name and not check.measures_history
        and _worklist_check_problem(check) is None
    ]


def _worklist_output(
    root: Path, config: Config, check_ids: list[str],
) -> tuple[int, _Worklist | None, gate_result.LayerReport]:
    require_distinct("worklist", check_ids)
    try:
        if check_ids:
            selected = [_requested_check(config, name) for name in check_ids]
            measured: list[CheckResult] = []
            status: gate_result.LayerReport = {}
        else:
            selected, measured, status = _default_worklist(root, config)
        return 0, _worklist_report(root, config, selected, measured), status
    except UsageError:
        raise
    except (GateError, OSError) as error:
        print(f"worklist: {error}", file=sys.stderr)
        return 1, None, {}


def command_worklist(
    root: Path, config: Config, check_ids: list[str], *, json_output: bool
) -> int:
    """Print prioritized debt from selected checks, with optional structured output."""
    output = contextlib.redirect_stdout(sys.stderr) if json_output else contextlib.nullcontext()
    with output:
        code, document, status = _worklist_output(root, config, check_ids)
    if code:
        return code
    assert document is not None
    if json_output:
        print(json.dumps({**document.to_json(), **status}, indent=2, allow_nan=False))
    else:
        if status:
            _print_layer_status(status)
        _print_report(document)
    return code


class _DebtRowReport(TypedDict):
    subject: str
    bound: float
    threshold: float | None
    reason: str


class _CheckDebtReport(TypedDict):
    id: str
    baseline: str
    entries: int
    debt: int
    rows: list[_DebtRowReport]


class _DebtReport(TypedDict):
    schema: int
    revision: str | None
    checks: list[_CheckDebtReport]
    debt: int


@dataclass(frozen=True)
class _DebtRow:
    subject: str
    bound: float
    threshold: float | None
    reason: str

    def to_json(self) -> _DebtRowReport:
        return _DebtRowReport(subject=self.subject, bound=self.bound,
                              threshold=self.threshold, reason=self.reason)


@dataclass(frozen=True)
class _CheckDebt:
    id: str
    baseline: str
    entries: int
    rows: tuple[_DebtRow, ...]

    @property
    def debt(self) -> int:
        return len(self.rows)

    def to_json(self) -> _CheckDebtReport:
        return _CheckDebtReport(id=self.id, baseline=self.baseline, entries=self.entries,
                                debt=self.debt, rows=[row.to_json() for row in self.rows])


def _read_debt_baselines(
    config: Config, names: dict[str, str], revision: str | None,
) -> gate_result.Baselines:
    baselines = {}
    for check in config.checks.values():
        if check.baseline is None:
            continue
        try:
            baselines[check.id] = load_check_baseline(check)
        except GateError as error:
            baseline = names[check.id]
            location = f"{revision}:{baseline}" if revision else baseline
            raise UsageError(f"{location}: {error}") from error
    return baselines


def _check_debts(config: Config, names: dict[str, str], baselines: gate_result.Baselines) -> list[_CheckDebt]:
    reports = []
    for identifier, entries in baselines.items():
        check = config.checks[identifier]
        rows = tuple(
            _DebtRow(entry.subject, entry.bound, check.threshold, entry.reason)
            for entry in _debt_entries(entries, check.threshold)
        )
        reports.append(_CheckDebt(identifier, names[identifier], len(entries), rows))
    return reports


def _debt_total(reports: list[_CheckDebt]) -> int:
    return sum(report.debt for report in reports)


def _print_debt_report(reports: list[_CheckDebt]) -> None:
    for report in reports:
        print(
            f"{report.id}: {report.debt} debt entries of {report.entries}"
        )
    print(f"debt: {_debt_total(reports)} entries")


def _debt_document(
    revision: str | None, reports: list[_CheckDebt]
) -> _DebtReport:
    return _DebtReport(schema=1, revision=revision, checks=[report.to_json() for report in reports],
                       debt=_debt_total(reports))


def _read_debt(
    root: Path, revision: str | None,
) -> tuple[str | None, Config, dict[str, str], gate_result.Baselines]:
    if revision is None:
        path = root / POLICY_NAME
        try:
            decoded_policy = policy.read_policy(path)
        except FileNotFoundError as error:
            raise UsageError(f"{path}: expected a readable configuration file, got {error}") from error
        config = config_from_document(
                     root,
                     path,
                     decoded_policy,
                     validation=PolicyValidation(parse_candidate_inputs=False))
        names = policy.raw_baselines(decoded_policy)
        if any(check.enforcement == "advisory" for check in config.checks.values()):
            config = config_from_document(root, path, decoded_policy)
        return None, config, names, _read_debt_baselines(config, names, None)
    with revision_staging_area() as temporary:
        sha, config, names = revision_config(root, revision, temporary)
        return sha, config, names, _read_debt_baselines(config, names, f"{revision} ({sha})")


def _debt_advisories(root: Path, sha: str | None, config: Config) -> list[CheckResult]:
    if not any(check.enforcement == "advisory" for check in config.checks.values()):
        return []
    load_tools(default_lock_path())
    if sha is not None:
        return revision_advisories(root, sha, config)
    return advisory_results(root, config)


def command_debt(root: Path, revision: str | None, *, json_output: bool) -> int:
    """Report debt at the requested policy revision or the current checkout."""
    try:
        sha, config, names, baselines = _read_debt(root, revision)
        with contextlib.redirect_stdout(sys.stderr):
            measured = _debt_advisories(root, sha, config)
        rows = gate_result.layer_ledger(config, baselines, measured)
    except GateError as error:
        print(f"debt: {error}", file=sys.stderr)
        return error.exit_code
    reports = _check_debts(config, names, baselines)
    status = gate_result.layer_report(rows)
    if json_output:
        print(json.dumps({**_debt_document(sha, reports), **status}, indent=2, allow_nan=False))
    else:
        _print_layer_status(status)
        for row in rows:
            for identifier, findings in row.advisory_findings.items():
                print(f"{identifier}: {findings} advisory findings")
        _print_debt_report(reports)
    return 0
