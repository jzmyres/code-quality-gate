"""Render the printed check log from check results."""
from __future__ import annotations

import contextlib
import json
import sys
from collections import Counter
from collections.abc import Sequence
from itertools import chain
from typing import TextIO

from . import gate_result, guidance, ledger, runner, thresholds
from .adapter_core import AdapterDescriptor
from .gate_result import CheckOutcome, CheckResult, ResultField
from .json_input import JsonObject, JsonValue, array, field as json_field, mapping
from .policy import Builtin
from .runner import ExecutionOutcome


DECISION_MESSAGES = {
    "accepted": "check: passed",
    "partial": "check: partial run",
    "preflight": (
        "check: preflight can miss coverage loss in untouched definitions. Run --full to check them.\n"
        "check: preflight passed"
    ),
}
_DETAIL_LINE = "check: --json holds every detail this log leaves out"
_GENERIC_THRESHOLD_REASON = "findings did not satisfy the threshold"


def unexpected_note(deadline: runner.CheckDeadline) -> str:
    """Attribute an exception to the check and its most recent child, even during output collection."""
    prefix = f"check: {deadline.check}:"
    if deadline.program is None:
        return f"{prefix} failed while running the check"
    output = deadline.output_tail.decode("utf-8", "replace").rstrip()
    return f"{prefix} last output of {deadline.program}: {output or '(no output)'}"


def output_stream(*, json_output: bool) -> contextlib.AbstractContextManager[TextIO | None]:
    """Send human report lines to stderr when stdout carries the JSON document."""
    return contextlib.redirect_stdout(sys.stderr) if json_output else contextlib.nullcontext()


def _builtin_failures(results: list[CheckResult]) -> list[str]:
    return [
        result.id
        for result in results
        if result.kind in Builtin and not result.is_satisfied()
    ]


def _check_failures(results: list[CheckResult]) -> list[str]:
    return [
        result.id
        for result in results
        if result.kind == "check" and not result.is_satisfied()
    ]


def _nonempty_text(value: JsonValue | None) -> str | None:
    if isinstance(value, str) and value:
        return value
    return None


def _first_text(record: JsonObject, keys: tuple[str, ...], default: str) -> str:
    for key in keys:
        value = _nonempty_text(record.get(key))
        if value is not None:
            return value
    return default


def _item_lines(rank: int, item: JsonObject) -> list[str]:
    name = _first_text(item, ("check",), "")
    if item.get("kind") == "check":
        standing = _first_text(item, ("standing",), ExecutionOutcome.RUN_ERROR)
        reason = _first_text(item, ("reason",), "")
        command = _first_text(item, ("command",), "")
        return [f"  {rank}. {name}: {standing}: {reason}", f"  Command: {command}"]
    place = f"{name} {_first_text(item, ('location',), '')}".rstrip()
    count = item.get("count")
    count_text = f" ({count} findings)" if type(count) is int and count > 1 else ""
    problem = [text for key in ("rule", "message", "detail") if (text := _nonempty_text(item.get(key)))]
    return [f"  {rank}. {place}{count_text}: {': '.join(problem)}"]


type _CheckAdvice = dict[str, tuple[guidance.AdapterGuidance, bool]]


def _item_advice_lines(advice: _CheckAdvice, items: list[JsonObject]) -> list[str]:
    ranked = (_nonempty_text(item.get("check")) for item in items)
    required = (name for name, (_, always) in advice.items() if always)
    lines = []
    for check in dict.fromkeys(chain(ranked, required)):
        if check is not None:
            lines.extend(guidance.advice_lines(check, advice[check][0]))
    return lines


def _remaining_part(raw: JsonValue) -> str | None:
    row = mapping(raw, "remaining findings")
    layer = _nonempty_text(row.get("layer"))
    count = row.get("findings")
    if layer is None or type(count) is not int:
        return None
    noun = "finding" if count == 1 else "findings"
    return f"{layer} {count} {noun}"


def _later_line(model: JsonObject) -> str | None:
    remaining = model.get(guidance.REMAINING)
    if not isinstance(remaining, list):
        return None
    parts = [part for raw in remaining if (part := _remaining_part(raw)) is not None]
    if not parts:
        return None
    return (
        f"check: later work waits: {', '.join(parts)}; "
        "run the check again before working on it"
    )


def _failure_parts(results: list[CheckResult]) -> tuple[list[str], list[str], list[str]]:
    by_id = {result.id: result for result in results}
    measured: list[str] = []
    unfinished: list[str] = []
    consequences: list[str] = []
    for name in dict.fromkeys(_builtin_failures(results) + _check_failures(results)):
        result = by_id[name]
        if result.caused_by is not None:
            consequences.append(f"{name} because {', '.join(result.caused_by)}")
        elif result.execution == ExecutionOutcome.COMPLETED and result.outcome == CheckOutcome.FAIL:
            measured.append(name)
        else:
            unfinished.append(name)
    measured.sort(key=lambda name: by_id[name].severity())
    unfinished.sort(key=lambda name: by_id[name].severity())
    return measured, unfinished, consequences


def _header_lines(
    model: JsonObject, later: str | None, consequences: list[str],
) -> list[str]:
    lines: list[str] = []
    if consequences:
        lines.append(f"check: consequences ({'; '.join(consequences)})")
    lines.append("check: standard: python3 -I qg.py standard")
    if ordered := array(model.get(guidance.VALUE_ONLY, []), "value_only"):
        lines.append(f"check: churn not measured; {', '.join(map(str, ordered))} ordered by value alone")
    if later is not None:
        lines.append(later)
    return lines


def _rejection_lines(
    advice: _CheckAdvice, model: JsonObject, roots: list[str], headers: list[str],
) -> list[str]:
    raw_items = model.get(guidance.ITEMS)
    items = [mapping(raw, "next item") for raw in array(raw_items or [], "next_items")]
    lines = list(headers)
    if items:
        lines.append("check: fix first:")
        for rank, item in enumerate(items, 1):
            lines.extend(_item_lines(rank, item))
    lines.extend(_item_advice_lines(advice, items))
    lines.append(f"check: failed ({', '.join(roots)})")
    return lines


def _one_line(text: str) -> str:
    return " ".join(text.splitlines())


def _text_or(value: JsonValue | None, fallback: str) -> str:
    return _nonempty_text(value) or fallback


def _summary_override(result: CheckResult) -> str | None:
    if result.summary:
        return result.summary
    if result.outcome == CheckOutcome.NOT_APPLICABLE and result.reason:
        return _one_line(result.reason)
    return None


def _measured_quantity(result: CheckResult) -> str | None:
    tests = (result.measurement or {}).get(ResultField.TESTS)
    if isinstance(tests, int):
        return f"{tests} tests"
    measured = sum(
        len(entry["paths"]) for entry in result.ledger if entry["status"] == ledger.MEASURED
    )
    return f"{measured} files measured" if measured else None


def _other_rule_suffix(result: CheckResult) -> str:
    if result.is_satisfied():
        return ""
    blocking: set[str] = set()
    other: set[str] = set()
    for doc in result.finding_documents():
        rule = _text_or(doc.get("rule"), result.adapter)
        target = blocking if _is_blocking(doc, result.outcome) else other
        target.add(rule)
    missing = sorted(other - blocking)
    return f"; other rules: {', '.join(missing)}" if missing else ""


def _ledger_gaps(result: CheckResult) -> dict[str, int]:
    gaps: dict[str, int] = {}
    for entry in result.ledger:
        if entry["status"] == ledger.MEASURED or entry.get("kind") == "pending" or not entry["count"]:
            continue
        reason = entry["reason"]
        if entry.get("kind") == "dynamic-evaluation":
            reason = reason.removeprefix(f"{entry['subject']}: ")
        gaps[reason] = gaps.get(reason, 0) + entry["count"]
    return gaps


def _line_prefix(result: CheckResult) -> str:
    if result.execution == "not_run":
        return f"check: {result.id} ({result.adapter}): not run"
    if result.outcome == CheckOutcome.FAIL:
        return f"check: {result.id}: failed"
    label = "passed" if result.outcome == CheckOutcome.PASS else result.outcome.replace("_", " ")
    return f"check: {result.id} ({result.adapter}): {label}"


def _summary_line(result: CheckResult) -> str:
    summary = _summary_override(result) or _measured_quantity(result)
    parts = filter(None, (summary, f"{result.duration_seconds:.3f}s", result.memory))
    line = f"{_line_prefix(result)} ({', '.join(parts)})"
    if gaps := _ledger_gaps(result):
        line += "; not measured: " + ", ".join(
            f"{count} ({reason})" for reason, count in sorted(gaps.items())
        )
    return _one_line(line + _other_rule_suffix(result))


def _numeric_finding_line(
    result: CheckResult, finding: thresholds.FindingResult, comparison: tuple[str, str, str],
) -> str:
    label, detail, limit = comparison
    prefix = f"check: {result.id}: {finding.rule}: "
    document = finding.to_json()
    message = finding.message
    if result.resource_lines:
        prefix += f"{label}\n  "
        message = _first_text(mapping(document["measurement"], "test finding"), ("failure",), message)
    else:
        source = ": ".join(guidance.source_words(document))
        prefix += f"{finding.kind}: {source or label}: "
    line = f"{prefix}{detail} (bound {limit}) at {finding.location}: {_one_line(message)}".removesuffix(": ")
    extra = (str(span) for span in finding.locations or () if str(span) not in finding.location)
    return ", ".join((line, *extra))


def _text_finding_line(result: CheckResult, doc: JsonObject) -> str:
    subject = _text_or(doc.get(ResultField.SUBJECT), result.id)
    rule = _text_or(doc.get("rule"), result.adapter)
    prefix = f"check: {result.id}: {rule}: "
    if "column" in doc:
        return (
            f"{prefix}{_one_line(subject)}: Line: {doc[ResultField.LINE]}, "
            f"Column: {doc['column']}, RuleID: {doc['code']}"
        )
    message = _first_text(doc, ("diagnostic", "message"), subject)
    path = _nonempty_text(doc.get("file"))
    if path and path not in message:
        message = f"{message} at {path}"
    return prefix + _one_line(message)


def _is_blocking(doc: JsonObject, outcome: str) -> bool:
    return doc.get(ResultField.BLOCKING, outcome == CheckOutcome.FAIL) is True


def _finding_lines(result: CheckResult) -> list[str]:
    lines = []
    descriptor = AdapterDescriptor.adapter_for(result.adapter)
    for finding in result.findings:
        if isinstance(finding, thresholds.FindingResult):
            if finding.blocking:
                comparison = thresholds.failure_parts(finding, descriptor)
                lines.append(_numeric_finding_line(result, finding, comparison))
        elif _is_blocking(finding, result.outcome):
            lines.append(_text_finding_line(result, finding))
    return lines


def _reason_needed(result: CheckResult, blocking: Sequence[str]) -> str | None:
    reason = result.reason
    if reason is None or reason in result.report_fields.get("output", ""):
        return None
    if (bool(blocking), reason) == (True, _GENERIC_THRESHOLD_REASON):
        return None
    flat = _one_line(reason)
    searchable = "\n".join((_summary_override(result) or "", *blocking))
    if flat in searchable:
        return None
    return f"check: {result.id}: {flat}"


def _error_line(result: CheckResult) -> str | None:
    error = result.diagnostics.error
    if error is None or error == result.reason or error in (result.reason or ""):
        return None
    return f"check: {result.id}: error: {_one_line(error)}"


def _reader_refusal_lines(result: CheckResult) -> list[str]:
    measurement = result.measurement
    if measurement is None:
        return []
    value = measurement.get("reader_refusals")
    if not isinstance(value, list):
        return []
    return [
        f"check: {result.id}: {row['file']}:{row['line']}: {row['message']}"
        for item in value if isinstance(item, dict)
        for row in (mapping(item, "reader refusals"),)
    ]


def _output_lines(result: CheckResult) -> list[str]:
    diagnostics = result.diagnostics
    if output := result.report_fields.get("output"):
        return [output.rstrip()]
    if diagnostics.argv is None or not diagnostics.output_tail:
        return []
    shown = len(diagnostics.output_tail.encode("utf-8"))
    header = (
        f"check: {result.id}: output tail "
        f"(last {shown} of {diagnostics.output_bytes} bytes):"
    )
    return [header, *(
        f"check: {result.id}: | {line}"
        for line in diagnostics.output_tail.rstrip().splitlines()
    )]


def _failure_notes(result: CheckResult, blocking: Sequence[str]) -> list[str]:
    lines: list[str] = []
    reason = None if result.kind in Builtin and blocking else _reason_needed(result, blocking)
    for line in (reason, _error_line(result)):
        if line is not None:
            lines.append(line)
    if result.diagnostics.argv:
        lines.append(f"check: {result.id}: process memory bound {runner.RunLimits.memory_bound()}")
    lines.extend(_reader_refusal_lines(result))
    lines.extend(_output_lines(result))
    return lines


def _pending_entries(document: gate_result.RunDocument) -> list[JsonObject]:
    raw = document.get("ledger")
    if not isinstance(raw, list):
        return []
    entries: list[JsonObject] = []
    for item in raw:
        row = mapping(item, "ledger")
        if row.get("kind") == "pending":
            entries.append(row)
    return entries


def _print_pending(pending: Sequence[JsonObject], *, rejected: bool) -> None:
    if not pending:
        return
    stream = sys.stderr if rejected else sys.stdout
    for entry in pending:
        check = _text_or(entry.get("check"), "check")
        subject = _text_or(entry.get("subject"), check)
        reason = _one_line(_text_or(entry.get("reason"), "no verdict yet"))
        detail = mapping(entry.get("detail") or {}, "pending detail")
        location = _text_or(detail.get("location"), subject)
        remedy = _text_or(detail.get("remedy"), gate_result.FULL_CHECK_REMEDY)
        print(
            f"check: {check}: {subject} ({location}): {reason}; remedy: {remedy}",
            file=stream, flush=True,
        )


def _pending_summary(pending: Sequence[JsonObject]) -> str:
    if not pending:
        return ""
    counts = Counter(_text_or(entry.get("check"), "check") for entry in pending)
    parts = ", ".join(f"{name} ({count})" for name, count in counts.items())
    return f"; no verdict yet: {len(pending)} ({parts})"


def _print_pass_summary(
    decision: str, results: list[CheckResult], rules: JsonValue, pending: Sequence[JsonObject],
    *, is_preflight: bool,
) -> None:
    omitted = sum(result.outcome == CheckOutcome.NOT_APPLICABLE for result in results)
    verdict = DECISION_MESSAGES[decision]
    if omitted:
        verdict = f"{verdict} with {omitted} not applicable"
    report = mapping(rules, "rules")
    ran_rules = [json_field(item, str, "rule") for item in array(report.get("ran"), "rules.ran")]
    missing_rules = [
        json_field(item, str, "rule") for item in array(report.get("not_run"), "rules.not_run")
    ]
    ran = _text_or(", ".join(ran_rules), "none")
    not_run = _text_or(", ".join(missing_rules), "none")
    pending_text = _pending_summary(pending) if is_preflight else ""
    print(
        f"{verdict} ({len(results) - omitted} checks){pending_text}; {len(ran_rules)} rules ran: {ran}; "
        f"{len(missing_rules)} rules not run: {not_run}",
        flush=True,
    )


def _error_lines(document: gate_result.RunDocument, results: list[CheckResult]) -> list[str]:
    stopped = [result.gap_lines() for result in results if result.configuration_error]
    return [f"check: error: {document.get(ExecutionOutcome.RUN_ERROR)}", *chain.from_iterable(stopped)]


def _group_results(results: list[CheckResult]) -> tuple[list[CheckResult], list[str]]:
    shown: list[CheckResult] = []
    grouped: dict[str, list[str]] = {}
    for result in results:
        if result.execution == "not_run" and result.caused_by:
            grouped.setdefault(_one_line(result.cause()), []).append(result.id)
        else:
            shown.append(result)
    stopped = [
        f"check: not run ({', '.join(names)}): {reason}\n" for reason, names in grouped.items()
    ]
    return shown, stopped


def _print_results(results: list[CheckResult]) -> None:
    affected: set[str] = set()
    shown, stopped = _group_results(results)
    for result in shown:
        summary = _summary_line(result)
        if result.is_satisfied():
            print(summary, flush=True)
        else:
            affected.add(result.id)
            affected.update(result.dependencies)
            blocking = _finding_lines(result)
            notes = _failure_notes(result, blocking)
            print(summary, *blocking, *notes, sep="\n", file=sys.stderr, flush=True)
    sys.stderr.writelines(stopped)
    for result in shown:
        if result.id in affected:
            for line in result.resource_lines:
                print(f"check: {result.id}: {line}", file=sys.stderr, flush=True)


def _rejection_report(document: gate_result.RunDocument, results: list[CheckResult]) -> list[str]:
    model = guidance.ranked_items(mapping(document, "check result"))
    measured, unfinished, consequences = _failure_parts(results)
    advice = {
        row.id: (row.required_advice or document["guidance"]["adapters"][row.adapter],
                 row.required_advice is not None)
        for row in results
    }
    lines = _rejection_lines(
        advice, model, measured, _header_lines(model, _later_line(model), consequences),
    )
    parts: list[str] = []
    if measured:
        parts.append(", ".join(measured))
    if unfinished:
        parts.append(f"unfinished: {', '.join(unfinished)}")
    if consequences:
        parts.append(f"consequences: {'; '.join(consequences)}")
    lines[-1] = f"check: failed ({'; '.join(parts)})"
    return lines


_FAILURE_LINES = {
    ExecutionOutcome.RUN_ERROR: _error_lines,
    runner.REJECTED: _rejection_report,
}


def _change_cost_line(cost: dict[str, int | dict[str, str]]) -> str:
    fields = ", ".join(f"{name}={value}" for name, value in cost.items() if isinstance(value, int) and value)
    return f"check: change cost: {fields}".rstrip()


def _print_commands(commands: runner.Scratch.CommandReport | None) -> None:
    if commands is None:
        return
    ranked = sorted(
        (-cost["starts"], owner, name, cost["requests"], cost["seconds"])
        for owner, work in chain(commands["checks"].items(), commands["phases"].items())
        for name, cost in work["operations"].items()
        if cost["starts"] > 1
    )
    for order, owner, name, requests, seconds in ranked[:3]:
        pair = _one_line(f"{owner}: {name}")
        print(f"check: commands: {pair} ({requests} requests, {-order} starts, {seconds:.3f}s)", flush=True)


def _selected_verdict_line(results: list[CheckResult], not_run: Sequence[str]) -> str:
    passed = sum(result.outcome == CheckOutcome.PASS and result.is_satisfied() for result in results)
    not_applicable = sum(result.outcome == CheckOutcome.NOT_APPLICABLE for result in results)
    omitted = _text_or(", ".join(not_run), "none")
    return (
        f"{DECISION_MESSAGES['partial']}: {passed} passed, {not_applicable} not applicable, "
        f"{len(not_run)} not run: {omitted}; no verdict on the change; "
        "run check --preflight --diff-base REV"
    )


def _publish_verdict(
    document: gate_result.RunDocument, results: list[CheckResult], not_run: Sequence[str],
    pending: Sequence[JsonObject],
) -> None:
    decision = document["decision"]
    failure_lines = _FAILURE_LINES.get(decision)
    selected = "selected" in document
    if failure_lines is None:
        if selected:
            print(_selected_verdict_line(results, not_run), flush=True)
        else:
            _print_pass_summary(
                decision, results, document.get("rules"), pending,
                is_preflight=document.get("preflight") is not None,
            )
        print(_DETAIL_LINE, flush=True)
        return
    lines = list(failure_lines(document, results))
    if selected and decision == runner.REJECTED:
        lines.append(_selected_verdict_line(results, not_run))
    print(*lines, _DETAIL_LINE, sep="\n", file=sys.stderr, flush=True)


def publish_check(
    document: gate_result.RunDocument, results: list[CheckResult], *, json_output: bool,
    not_run: Sequence[str],
) -> None:
    """Publish the result document and its human check log."""
    sys.stdout.flush()
    sys.stderr.flush()
    if json_output:
        print(json.dumps(document, indent=2, allow_nan=False), flush=True)
    pending = _pending_entries(document)
    with output_stream(json_output=json_output):
        _print_commands(document.get("commands"))
        if cost := document.get("change_cost"):
            print(_change_cost_line(cost), flush=True)
        if document["scope"] == "targeted" and document["widening_reasons"]:
            reasons = ", ".join(document["widening_reasons"])
            print(f"check: targeted widening ({reasons})", flush=True)
        _print_results(results)
        _print_pending(pending, rejected=document["decision"] in _FAILURE_LINES)
        _publish_verdict(document, results, not_run, pending)
