"""Define the gate's fix guidance and render or validate it."""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from functools import partial
from typing import Final, Protocol, TypedDict

from .files import Inventory
from .json_input import JsonObject, JsonValue, array, field, mapping
from .policy import Builtin, ConfigError, PolicyTable, RawTable, UnsupportedError
from .runner import ExecutionOutcome
from .thresholds import format_number


class _GuidanceSource(Protocol):
    """Supply the descriptor field read for one registered adapter's guidance."""

    @property
    def guidance(self) -> AdapterGuidance:
        ...


_GENERAL = "general"
_ADAPTERS = "adapters"
_ORDER: Final = "order"
_PRINCIPLES = "principles"
_PRINCIPLE = "principle"
_FIXES = "fixes"
_REFUSED = "refused"
_LIMITS = "limits"
_GENERAL_KEYS = (_ORDER, _PRINCIPLES, _REFUSED, _LIMITS)
_ADAPTER_KEYS = (_PRINCIPLE, _FIXES, _REFUSED, _LIMITS)
_FIELD = "guidance"
_GAMING = re.compile(
    r"baseline|threshold|suppress|exclu|reclassif|fragment|\bskip|test.only|only to satisfy",
    re.IGNORECASE,
)


class _GeneralGuidance(TypedDict):
    order: tuple[str, ...]
    principles: tuple[str, ...]
    refused: tuple[str, ...]
    limits: tuple[str, ...]


class AdapterGuidance(TypedDict):
    """Describe one adapter's principle, recommended fixes, refused remedies and known limits."""
    principle: str
    fixes: tuple[str, ...]
    refused: tuple[str, ...]
    limits: tuple[str, ...]


class Guidance(TypedDict):
    """The general advice and the advice associated with the report's adapters."""
    general: _GeneralGuidance
    adapters: dict[str, AdapterGuidance]


_GENERAL_GUIDANCE = _GeneralGuidance(
    order=(
        "Fix the highest failing layer first: elimination, then architecture, interface, shape, "
        "and detail last. A fix in a higher layer often removes findings below it.",
    ),
    principles=(
        "State what must be guaranteed, derive the minimal design that guarantees it, then "
        "compare it with the existing one.",
        "Elimination comes before patching: first ask whether the mechanism behind the finding "
        "should exist at all. Prefer deleting it, then replacing it with a simpler design that "
        "removes the whole failure class. Patch only a necessary, sound mechanism with a local "
        "defect.",
        "Every fix passes three tests: Principled (it addresses the cause), Simplest (no smaller "
        "change works) and General (it is not tuned to one case).",
        "Simpler wins, all else equal: removing code with equal results is a keep.",
        "Rely on what components guarantee, never on their versions, output formats or internals.",
        "Every fix is enforced by code, so it cannot recur silently: a check, a validating writer, "
        "a test that fails on the original defect, or a runtime refusal. Show the enforcement "
        "failing on the original case.",
        "Scope found while fixing that the goal does not need becomes its own item.",
        "A behaviour-preserving refactor keeps semantics, defaults, ordering, side effects, return "
        "values and error messages. Behaviour changes go in separate commits.",
        "If two fixes fail the same check, write down their shared assumption and run a test that "
        "could disprove it.",
        "On retry, verify which effects of the same request already occurred and apply only the "
        "missing ones.",
        "Give workers separate outputs where possible and use one writer or atomic updates for "
        "shared state.",
        "Before claiming a measured gain, verify comparable work ran, compare the gain with "
        "variation across trials and measure any suspected bottleneck.",
        "Check the promised effect directly against the requirement and write tests that still "
        "pass when only the implementation changes.",
    ),
    refused=(
        "Raising a threshold or bound, or adding a baseline entry, to make a finding pass.",
        "Suppressing, skipping or excluding the finding's subject.",
        "Fragmenting code to meet a number: pass-through wrappers, line-moving single-use "
        "helpers, long sequential call chains or speculative indirection.",
        "Compatibility layers, fallbacks, shims, aliases or migrations kept for old inputs.",
        "A silent fallback or default where an input is missing or invalid.",
    ),
    limits=(
        "Command counts do not see work inside the gate process that starts no program.",
    ),
)


@dataclass(frozen=True)
class _BuiltinCheck:
    name: Builtin
    rules: tuple[str, ...]
    guidance: AdapterGuidance


BUILTIN_CHECKS = (
    _BuiltinCheck(Builtin.INVENTORY, Inventory.RULES, AdapterGuidance(
        principle=(
            "Every repository file belongs to exactly one class; code the gate cannot read fails, "
            "while an ordinary file that is not code is recorded without stopping the run."
        ),
        fixes=(
            "Delete files the repository does not need.",
            "Place the file under an existing rule that accurately describes its role.",
            "Add a precise rule for a genuinely new kind of code and resolve any overlap.",
        ),
        refused=(
            "Using the ordinary-file class to conceal code the gate cannot read.",
            "Classifying executable source as documentation or data to avoid its checks.",
        ),
        limits=(
            "Only the first 4096 bytes of a file with a shared suffix decide whether it is code "
            "or another format.",
            "A file with no known language suffix or name, no interpreter line and no executable "
            "mode is recorded as an ordinary file, not as code, even when its content is binary.",
            "Binary content does not trigger a programming-suffix refusal.",
            "A gitlink is never opened or measured as a file.",
        ),
    )),
    _BuiltinCheck(Builtin.HYGIENE, Inventory.HYGIENE_RULES, AdapterGuidance(
        principle=(
            "Keep only required, appropriately sized source and inputs in the repository's "
            "declared file scope."
        ),
        fixes=(
            "Delete accidental, obsolete or generated files that can be reproduced.",
            "Keep required generated outputs in their designated publication location and make "
            "required inputs as small as their purpose permits.",
        ),
        refused=(
            "Raising the size limit to admit a file that does not belong.",
            "Renaming or relocating a file only to bypass its scope rule.",
        ),
        limits=(
            "Hygiene judges tracked and stageable paths only; an untracked file excluded by "
            "Git ignore rules is not examined.",
            "A file's size is measured with lstat, so a symlink's own length counts, not its target's.",
            "An ignored-file finding stops the check before it measures the other hygiene rules.",
        ),
    )),
)


def _required_list(table: PolicyTable, field: str) -> tuple[str, ...]:
    values = table.strings(field)
    if not values:
        raise table.error(field, "a non-empty array of strings", "an empty array")
    for index, value in enumerate(values):
        if not value.strip():
            raise table.error(f"{field}[{index}]", "a non-empty string", repr(value))
    return values


def _read_general(table: PolicyTable) -> _GeneralGuidance:
    table.check_keys(_GENERAL_KEYS)
    order, principles, refused, limits = (_required_list(table, key) for key in _GENERAL_KEYS)
    return _GeneralGuidance(order=order, principles=principles, refused=refused, limits=limits)


def _read_adapter(table: PolicyTable) -> AdapterGuidance:
    table.check_keys(_ADAPTER_KEYS)
    return AdapterGuidance(
        principle=table.string(_PRINCIPLE),
        fixes=_required_list(table, _FIXES),
        refused=_required_list(table, _REFUSED),
        limits=_required_list(table, _LIMITS),
    )


def _refuse_gaming(texts: Iterable[str], table: PolicyTable) -> None:
    """Refuse advice to pass a check without fixing its finding; only a refused list names those remedies."""
    for text in texts:
        if _GAMING.search(text):
            raise table.error(None, "a remedy that fixes the finding", repr(text))


def _declared_table(guidance: AdapterGuidance | _GeneralGuidance) -> RawTable:
    """Present guidance declared in code as the table its JSON document holds."""
    fields = mapping(guidance, "guidance")
    return {key: list(value) if isinstance(value, tuple) else value for key, value in fields.items()}


def validate_advice(guidance: AdapterGuidance, owner: str) -> None:
    """Require OWNER's complete guidance, with no advice to pass a check without fixing its finding."""
    table = PolicyTable(_declared_table(guidance), owner, _FIELD)
    advice = _read_adapter(table)
    _refuse_gaming((advice["principle"], *advice["fixes"]), table)


def _validate_general(guidance: _GeneralGuidance) -> None:
    """Hold the general guidance to the rules an adapter's guidance meets at registration."""
    table = PolicyTable(_declared_table(guidance), "gate guidance", _GENERAL)
    general = _read_general(table)
    _refuse_gaming((*general["order"], *general["principles"]), table)


_validate_general(_GENERAL_GUIDANCE)
for _check in BUILTIN_CHECKS:
    validate_advice(_check.guidance, f"built-in check {_check.name!r}")


def load_guidance(adapters: Mapping[str, _GuidanceSource]) -> Guidance:
    """Read each registered adapter's guidance, followed by the built-in checks' guidance."""
    entries = {name: descriptor.guidance for name, descriptor in adapters.items()}
    entries.update((check.name, check.guidance) for check in BUILTIN_CHECKS)
    return Guidance(general=_GENERAL_GUIDANCE, adapters=entries)


def run_guidance(catalog: Guidance, adapters: Iterable[str]) -> Guidance:
    """Keep guidance for each reported adapter in its first occurrence order."""
    return Guidance(
        general=catalog["general"],
        adapters={name: catalog["adapters"][name] for name in dict.fromkeys(adapters)},
    )


def _refusal_lines(items: Iterable[str], indent: str = "") -> list[str]:
    return [f"{indent}Never:", *(f"{indent}  - {item}" for item in items)]


def general_lines(guidance: Guidance) -> list[str]:
    """Format the general fix order, principles, refusals and limits shared by every run."""
    general = guidance["general"]
    return [
        "Fix order:", *general["order"], "Principles:", *general["principles"],
        *_refusal_lines(general["refused"]),
        "Does not see:", *(f"  - {limit}" for limit in general["limits"]),
    ]


def advice_lines(check_id: str, advice: AdapterGuidance) -> list[str]:
    """Format one check's principle, fixes, refusals and limits under its id."""
    lines = [f"{check_id}: {advice['principle']}"]
    lines.extend(f"  {index}. {fix}" for index, fix in enumerate(advice["fixes"], 1))
    lines.extend(_refusal_lines(advice["refused"], "  "))
    lines.extend(["  Does not see:", *(f"    - {limit}" for limit in advice["limits"])])
    return lines


def validate_field(document: JsonObject) -> None:
    """Require valid guidance in results, allowing omission in error documents."""
    if _FIELD not in document and document.get("decision") == ExecutionOutcome.RUN_ERROR:
        return
    try:
        table = replace(PolicyTable(dict(document), "check result").table(_FIELD), key="")
        adapters = (
            field(mapping(row, "checks").get("adapter"), str, "checks.adapter")
            for row in array(document.get("checks"), "checks")
        )
        table.check_keys((_GENERAL, _ADAPTERS))
        _read_general(table.table(_GENERAL))
        tables = table.table(_ADAPTERS)
        adapter_names = tuple(dict.fromkeys(adapters))
        tables.check_keys(adapter_names)
        for name in adapter_names:
            _read_adapter(tables.table(name))
    except ConfigError as error:
        raise ValueError(str(error)) from error


_CHECK: Final = "check"
_FINDING: Final = "finding"
_PASS: Final = "pass"
_FAIL: Final = "fail"
_ERROR: Final = "error"
_NOT_APPLICABLE: Final = "not_applicable"
_COMPLETED: Final = "completed"
_NOT_RUN: Final = "not_run"
_BLOCKING: Final = "blocking"
_CHECKS: Final = "checks"
_CHURN: Final = "churn"
_SCORE: Final = "churn_x_value"
_LOCATION: Final = "location"
_SUBJECT: Final = "subject"
_VALUE: Final = "value"
_THRESHOLD: Final = "threshold"
_RULE: Final = "rule"
_REASON: Final = "reason"
_MESSAGE: Final = "message"
_DETAIL: Final = "detail"
_COMMAND: Final = "command"
_COUNT: Final = "count"
_KIND: Final = "kind"
_STANDING: Final = "standing"
_CHECK_FIELD: Final = "check"
_ADAPTER: Final = "adapter"
_LAYER: Final = "layer"
_PATH: Final = "path"
_ERROR_FIELD: Final = "error"
_HISTORY: Final = "history"
_MEASURED: Final = "measured"
_FILES: Final = "files"
_REVISIONS: Final = "revisions"
_SOURCE: Final = "source"
_RANGE: Final = "range"
ITEMS: Final = "items"
RANKED: Final = "ranked"
ORDERED: Final = "ordered"
REMAINING: Final = "remaining"
VALUE_ONLY: Final = "value_only"
CHURN_REPORT: Final = "churn_report"
_DISPLAY: Final = "display_location"
_GROUP: Final = "group"
_FILE: Final = "file"
_LINE: Final = "line"
_MEASUREMENT: Final = "measurement"
_RANKABLE: Final = "rankable"
_START: Final = "start_line"
_END: Final = "end_line"
_UNLAYERED: Final = "unlayered"
_ITEM_LIMIT: Final = 3


class _RankedRow(TypedDict):
    check: str
    adapter: str
    layer: str | None
    subject: str
    rule: str | None
    path: str | None
    location: str
    display_location: str | None
    group: tuple[str, ...]
    value: int | float | None
    threshold: int | float | None
    churn: int | None
    churn_x_value: int | float | None
    rankable: bool
    message: str | None
    order: int


@dataclass(frozen=True)
class _CheckInfo:
    identifier: str
    adapter: str
    kind: str
    outcome: str
    execution: str
    order: int
    layer: str | None
    unsatisfied: bool
    consequence: bool
    rows: tuple[_RankedRow, ...]
    standing: str
    reason: str
    command: str | None


@dataclass(frozen=True)
class _Item:
    row: _RankedRow | None
    check: _CheckInfo
    rows: tuple[_RankedRow, ...]
    by_value: bool = False

    def to_json(self) -> JsonObject:
        if self.row is None:
            return {
                _CHECK_FIELD: self.check.identifier,
                _ADAPTER: self.check.adapter,
                _KIND: _CHECK,
                _SUBJECT: self.check.identifier,
                _RULE: None,
                _LOCATION: None,
                _VALUE: None,
                _THRESHOLD: None,
                _COUNT: 0,
                _CHURN: None,
                _SCORE: None,
                _REASON: self.check.reason,
                _MESSAGE: None,
                _DETAIL: None,
                _COMMAND: self.check.command,
                _STANDING: self.check.standing,
            }
        row = self.row
        return {
            _CHECK_FIELD: row[_CHECK_FIELD],
            _ADAPTER: row[_ADAPTER],
            _KIND: _FINDING,
            _SUBJECT: row[_SUBJECT],
            _RULE: row[_RULE],
            _LOCATION: row[_DISPLAY],
            _VALUE: row[_VALUE],
            _THRESHOLD: row[_THRESHOLD],
            _COUNT: len(self.rows),
            _CHURN: row[_CHURN],
            _SCORE: row[_SCORE],
            _REASON: None,
            _MESSAGE: row[_MESSAGE],
            _DETAIL: _finding_detail(row),
            _COMMAND: None,
            _STANDING: _FAIL,
        }


def _string_value[Value](value: Value) -> str | None:
    if isinstance(value, str) and value:
        return value
    return None


def _optional_text(record: Mapping[str, JsonValue], key: str) -> str | None:
    return _string_value(record.get(key))


def _optional_number(record: Mapping[str, JsonValue], key: str) -> int | float | None:
    value = record.get(key)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return value


def _location_path[Value](
    finding: Mapping[str, Value], locations: Sequence[Mapping[str, Value]],
) -> str | None:
    """Find the repository path of a finding from its spans or display location."""
    if locations:
        path = _string_value(locations[0].get(_PATH))
        if path is not None:
            return path
    display = _string_value(finding.get(_LOCATION)) or ""
    first = display.partition(";")[0].strip()
    file_path, separator, _line = first.rpartition(":")
    return file_path if separator else _string_value(first)


def _first_text(*values: str | None) -> str:
    return next((value for value in values if value), "")


def _one_line(text: str) -> str:
    """Keep the first line of TEXT and count the others, which the check printed in full."""
    first, *others = [line.strip() for line in text.splitlines() if line.strip()] or [""]
    return f"{first} (and {len(others)} more lines)" if others else first


def _display_location(
    finding: Mapping[str, JsonValue], locations: Sequence[Mapping[str, JsonValue]], path: str | None,
) -> str | None:
    """Name the file and lines, preferring a recorded span to a display text that omits its file."""
    display = _optional_text(finding, _LOCATION)
    first = [*locations, {}][0]
    if display is not None and _first_text(_string_value(first.get(_PATH))) in display:
        return display
    start = _optional_number(first, _START)
    if start is None:
        return _optional_text(finding, _FILE) if path is None else path
    end = _optional_number(first, _END)
    suffix = f"-{end}" if end not in (None, start) else ""
    return f"{path}:{start}{suffix}"


def _evidence(finding: Mapping[str, JsonValue]) -> Mapping[str, JsonValue]:
    row = finding.get(_MEASUREMENT)
    return row if isinstance(row, dict) else {}


def source_words(finding: Mapping[str, JsonValue]) -> list[str]:
    """Read the words of the source row a finding measured, whose subject is only a stable key."""
    row = _evidence(finding)
    if not {_PATH, _LINE} <= row.keys():
        return []
    known = (row[_PATH], _first_text(_optional_text(finding, _RULE)).rpartition("/")[2])
    return [text for value in row.values() if (text := _string_value(value)) and text not in known]


def _subject_words(finding: Mapping[str, JsonValue], subject: str) -> list[str]:
    """Name the subject and its message, once when the message already names the subject."""
    message = _optional_text(finding, _MESSAGE)
    if message is None:
        return [subject]
    return [message] if subject in message else [subject, message]


def _group(
    finding: Mapping[str, JsonValue], locations: Sequence[Mapping[str, JsonValue]],
    path: str | None, subject: str,
) -> tuple[str, ...]:
    """Key the findings one fix resolves: the same diagnostic in the same file, or else the subject."""
    has_lines = bool(locations) or path != finding.get(_LOCATION)
    return (
        _first_text(_optional_text(finding, _RULE)),
        _first_text(_optional_text(_evidence(finding), _RULE)),
        _first_text(_optional_text(finding, _FILE), path if has_lines else None, subject),
    )


def _check_reason(check: Mapping[str, JsonValue]) -> str:
    reason = _optional_text(check, _REASON)
    if reason is not None:
        return reason
    diagnostics = check.get("diagnostics")
    if isinstance(diagnostics, dict):
        error = _optional_text(mapping(diagnostics, "diagnostics"), _ERROR_FIELD)
        if error is not None:
            return error
    return f"execution {check.get('execution')}, outcome {check.get('outcome')}"


def _standing(check: Mapping[str, JsonValue]) -> str:
    outcome = check.get("outcome")
    execution = check.get("execution")
    if outcome == _ERROR or execution not in (_COMPLETED, _NOT_RUN):
        return _ERROR
    if outcome == _FAIL:
        return _FAIL
    return "not measured"


def _command(identifier: str, kind: str, standing: str, reason: str) -> str | None:
    if standing == _FAIL:
        return None
    remedy = UnsupportedError.remedy(reason)
    if remedy is not None:
        return remedy
    scope = f"--only {identifier}" if kind == _CHECK else "--full"
    return f"python3 -I qg.py check {scope}"


def _check_unsatisfied(check: Mapping[str, JsonValue], outcome: str) -> bool:
    satisfied = check.get("satisfied")
    if isinstance(satisfied, bool):
        return not satisfied
    return outcome not in (_PASS, _NOT_APPLICABLE)


def _consequence(check: Mapping[str, JsonValue]) -> bool:
    caused_by = check.get("caused_by")
    return isinstance(caused_by, list) and bool(caused_by)


def _history_count(raw: JsonValue) -> int | None:
    if not isinstance(raw, dict):
        return None
    value = mapping(raw, _HISTORY).get(_REVISIONS)
    if type(value) is int and isinstance(value, int):
        return value
    return None


def _history_reason(evidence: Mapping[str, JsonValue]) -> tuple[dict[str, int], JsonObject]:
    reason = field(evidence.get(_REASON), str, "history.reason")
    return {}, {_SOURCE: None, _REASON: reason}


def _history_counts(evidence: Mapping[str, JsonValue]) -> dict[str, int]:
    files = mapping(evidence.get(_FILES, {}), f"{_HISTORY}.files")
    return {
        path: count for path, raw in files.items()
        if (count := _history_count(raw)) is not None
    }


def _history_churn(document: Mapping[str, JsonValue]) -> tuple[dict[str, int], JsonObject]:
    history = document.get(_HISTORY)
    if not isinstance(history, dict):
        return {}, {_SOURCE: None, _REASON: "no history measurement in result"}
    evidence = mapping(history, _HISTORY)
    if evidence.get("status") != _MEASURED:
        return _history_reason(evidence)
    counts = _history_counts(evidence)
    return counts, {
        _SOURCE: "history", _RANGE: evidence.get(_RANGE),
        "parents": evidence.get("parents"), "follow_renames": evidence.get("follow_renames"),
    }


def _layers(document: Mapping[str, JsonValue]) -> tuple[list[str], dict[str, str]]:
    rows = array(document.get("layers", []), "layers")
    order: list[str] = []
    owners: dict[str, str] = {}
    for index, raw in enumerate(rows):
        layer = mapping(raw, f"layers[{index}]")
        name = field(layer.get("name"), str, f"layers[{index}].name")
        order.append(name)
        identifiers = array(layer.get(_CHECKS, []), f"layers[{index}].checks")
        for identifier in identifiers:
            if isinstance(identifier, str):
                owners[identifier] = name
    return order, owners


def _check_base(
    identifier: str, adapter: str, owners: Mapping[str, str], order: int,
) -> _RankedRow:
    return {
        _CHECK_FIELD: identifier,
        _ADAPTER: adapter,
        _LAYER: owners.get(identifier),
        _SUBJECT: identifier,
        _RULE: None,
        _PATH: None,
        _LOCATION: identifier,
        _DISPLAY: None,
        _GROUP: (identifier,),
        _VALUE: None,
        _THRESHOLD: None,
        _CHURN: None,
        _SCORE: None,
        _RANKABLE: False,
        _MESSAGE: None,
        _ORDER: order,
    }


def _locations(finding: Mapping[str, JsonValue]) -> list[JsonObject]:
    value = finding.get("locations")
    if not isinstance(value, list):
        return []
    return [mapping(item, "finding location") for item in value]


def _finding_detail(row: _RankedRow) -> str | None:
    value = row[_VALUE]
    threshold = row[_THRESHOLD]
    if value is None:
        return None
    if threshold is None:
        return f"value {format_number(value)}"
    return f"value {format_number(value)} exceeds bound {format_number(threshold)}"


def _finding_score(value: int | float | None, churn: int | None, *, rankable: bool) -> int | float | None:
    if not rankable or value is None or churn is None:
        return None
    return churn * value


def _rankable_finding(
    finding: Mapping[str, JsonValue], value: int | float | None, subject: str | None,
) -> bool:
    if value is None or subject is None:
        return False
    return _ERROR_FIELD not in finding


def _finding_row(
    base: _RankedRow, finding: Mapping[str, JsonValue], churn: Mapping[str, int],
) -> _RankedRow:
    subject = _optional_text(finding, _SUBJECT)
    value = _optional_number(finding, _VALUE)
    threshold = _optional_number(finding, _THRESHOLD)
    locations = _locations(finding)
    path = _location_path(finding, locations)
    churn_count = None
    if path is not None:
        churn_count = churn.get(path)
    rankable = _rankable_finding(finding, value, subject)
    label = subject if subject is not None else base[_CHECK_FIELD]
    return {
        **base,
        _SUBJECT: label,
        _RULE: _optional_text(finding, _RULE),
        _PATH: path,
        _LOCATION: _first_text(_optional_text(finding, _LOCATION), path, label),
        _DISPLAY: _display_location(finding, locations, path),
        _GROUP: _group(finding, locations, path, label),
        _VALUE: value,
        _THRESHOLD: threshold,
        _CHURN: churn_count,
        _SCORE: _finding_score(value, churn_count, rankable=rankable),
        _RANKABLE: rankable,
        _MESSAGE: _one_line(": ".join(source_words(finding) or _subject_words(finding, label))),
    }


def _check_rows(
    check: Mapping[str, JsonValue], index: int, outcome: str, churn: Mapping[str, int],
    base: _RankedRow,
) -> tuple[_RankedRow, ...]:
    findings = array(check.get("findings", []), f"checks[{index}].findings")
    rows: list[_RankedRow] = []
    for position, raw_finding in enumerate(findings):
        finding = mapping(raw_finding, f"checks[{index}].findings[{position}]")
        flag = finding.get(_BLOCKING)
        blocking = flag is True or (_BLOCKING not in finding and outcome == _FAIL)
        if blocking:
            rows.append(_finding_row(base, finding, churn))
    return tuple(rows)


def _opaque_rows(standing: str, reason: str, base: _RankedRow) -> tuple[_RankedRow, ...]:
    """Count a failure that lists no finding as one, as the layer ledger does."""
    return ({**base, _MESSAGE: reason},) if standing == _FAIL else ()


def _check_info(
    check: Mapping[str, JsonValue], index: int, churn: Mapping[str, int],
    owners: Mapping[str, str],
) -> _CheckInfo:
    identifier = field(check.get("id"), str, f"checks[{index}].id")
    adapter = field(check.get(_ADAPTER), str, f"checks[{index}].adapter")
    kind = _optional_text(check, _KIND) or _CHECK
    outcome = _optional_text(check, "outcome") or "not measured"
    execution = _optional_text(check, "execution") or _NOT_RUN
    base = _check_base(identifier, adapter, owners, index)
    cause = _check_reason(check)
    reason = _one_line(cause)
    standing = _standing(check)
    return _CheckInfo(
        identifier=identifier, adapter=adapter, kind=kind, outcome=outcome,
        execution=execution, order=index, layer=owners.get(identifier),
        unsatisfied=_check_unsatisfied(check, outcome),
        consequence=_consequence(check),
        rows=_check_rows(check, index, outcome, churn, base) or _opaque_rows(standing, reason, base),
        standing=standing, reason=reason,
        command=_command(identifier, kind, standing, cause),
    )


def _read_checks(
    document: Mapping[str, JsonValue], churn: Mapping[str, int], owners: Mapping[str, str],
) -> list[_CheckInfo]:
    rows = array(document.get(_CHECKS, []), _CHECKS)
    infos: list[_CheckInfo] = []
    for index, raw in enumerate(rows):
        infos.append(_check_info(mapping(raw, f"checks[{index}]"), index, churn, owners))
    return infos


def _row_rank(row: _RankedRow, *, by_value: bool = False) -> tuple[int, float, str, str]:
    score = row[_VALUE] if by_value else row[_SCORE]
    if row[_RANKABLE] and score is not None:
        return 0, -float(score), row[_CHECK_FIELD], row[_SUBJECT]
    return 1, 0.0, row[_CHECK_FIELD], row[_SUBJECT]


def _row_key(row: _RankedRow) -> tuple[str, ...]:
    return row[_CHECK_FIELD], *row[_GROUP]


def _group_rows(
    rows: Sequence[_RankedRow], checks: Mapping[str, _CheckInfo],
) -> list[_Item]:
    groups: dict[tuple[str, ...], list[_RankedRow]] = defaultdict(list)
    by_value = any(row[_RANKABLE] and row[_CHURN] is None for row in rows)
    for row in sorted(rows, key=partial(_row_rank, by_value=by_value)):
        groups[_row_key(row)].append(row)
    items: list[_Item] = []
    for members in groups.values():
        representative = members[0]
        items.append(_Item(
            row=representative, check=checks[representative[_CHECK_FIELD]],
            rows=tuple(members), by_value=by_value and len(groups) > 1,
        ))
    return items


def _check_item(info: _CheckInfo) -> _Item:
    return _Item(row=None, check=info, rows=())


def _row_json(row: _RankedRow) -> JsonObject:
    return {
        _CHECK_FIELD: row[_CHECK_FIELD],
        _SUBJECT: row[_SUBJECT],
        _CHURN: row[_CHURN],
        _VALUE: row[_VALUE],
        _SCORE: row[_SCORE],
        _LOCATION: row[_LOCATION],
    }


def _unlayered_items(infos: Iterable[_CheckInfo], checks: Mapping[str, _CheckInfo]) -> list[_Item]:
    items: list[_Item] = []
    for info in infos:
        if info.layer is None and info.unsatisfied and not info.consequence:
            items.extend(_group_rows(info.rows, checks) if info.rows else [_check_item(info)])
    return items


def _layer_position(layer: str | None, layer_order: Sequence[str]) -> int:
    if layer is not None and layer in layer_order:
        return layer_order.index(layer)
    return len(layer_order)


def _failure_candidate(info: _CheckInfo, active_index: int, layer_order: Sequence[str]) -> bool:
    if not info.unsatisfied or info.rows or info.consequence or info.layer is None:
        return False
    return _layer_position(info.layer, layer_order) <= active_index


def _failure_items(
    infos: Iterable[_CheckInfo], layer_order: Sequence[str], active_name: str | None,
) -> list[_Item]:
    active_index = _layer_position(active_name, layer_order)
    items = [
        _check_item(info) for info in infos
        if _failure_candidate(info, active_index, layer_order)
    ]
    return sorted(
        items, key=lambda item: (_layer_position(item.check.layer, layer_order), item.check.order),
    )


def _covered_keys(selected: Iterable[_Item]) -> set[tuple[str, ...]]:
    return {_row_key(item.row) for item in selected if item.row is not None}


def _remaining_rows(
    infos: Iterable[_CheckInfo], covered: set[tuple[str, ...]],
) -> list[_RankedRow]:
    return [
        row for info in infos for row in info.rows
        if _row_key(row) not in covered
    ]


def _remaining_counts(
    infos: Iterable[_CheckInfo], selected: Iterable[_Item], layer_order: Sequence[str],
) -> list[JsonObject]:
    remaining = _remaining_rows(infos, _covered_keys(selected))
    counts = Counter(row[_LAYER] or _UNLAYERED for row in remaining)
    return [
        {"layer": name, "findings": counts[name]}
        for name in (*layer_order, _UNLAYERED) if counts[name]
    ]


def _rankable_rows(rows: Iterable[_RankedRow]) -> list[_RankedRow]:
    return sorted((row for row in rows if row[_SCORE] is not None), key=_row_rank)


def _ranked_output(infos: Iterable[_CheckInfo]) -> tuple[JsonObject, list[JsonObject]]:
    ranked: JsonObject = {}
    ordered: list[_RankedRow] = []
    for info in infos:
        rows = _rankable_rows(info.rows)
        if rows:
            ranked[info.identifier] = [_row_json(row) for row in rows]
        ordered.extend(rows)
    ordered.sort(key=_row_rank)
    return ranked, [_row_json(row) for row in ordered]


def _active_info(info: _CheckInfo, active_name: str | None) -> bool:
    return info.layer == active_name and bool(info.rows) and not info.consequence


def _active_rows(infos: Iterable[_CheckInfo], active_name: str | None) -> list[_RankedRow]:
    rows: list[_RankedRow] = []
    for info in infos:
        if _active_info(info, active_name):
            rows.extend(info.rows)
    return rows


def _selected_items(
    infos: list[_CheckInfo], layer_order: list[str], active_name: str | None,
) -> list[_Item]:
    checks = {info.identifier: info for info in infos}
    items = [
        *_unlayered_items(infos, checks),
        *_failure_items(infos, layer_order, active_name),
        *_group_rows(_active_rows(infos, active_name), checks),
    ]
    return items[:_ITEM_LIMIT]


def ranked_items(document: Mapping[str, JsonValue]) -> JsonObject:
    """Rank the first fix items of DOCUMENT and the ranking evidence shared by its report and map."""
    churn, churn_report = _history_churn(document)
    layer_order, owners = _layers(document)
    infos = _read_checks(document, churn, owners)
    active = document.get("active_layer")
    active_name = active if isinstance(active, str) else None
    selected = _selected_items(infos, layer_order, active_name)
    ranked, ordered = _ranked_output(infos)
    return {
        ITEMS: [item.to_json() for item in selected],
        RANKED: ranked,
        ORDERED: ordered,
        CHURN_REPORT: churn_report,
        REMAINING: _remaining_counts(infos, selected, layer_order),
        VALUE_ONLY: list(dict.fromkeys(
            item.check.layer or item.check.identifier for item in selected if item.by_value
        )),
    }
