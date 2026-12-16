"""Validate the gate's fix guidance against its adapter registry."""
from __future__ import annotations

from collections.abc import Callable, Iterable
from pathlib import Path
from typing import NamedTuple, Protocol, TypedDict

from .json_input import JsonObject, array, field, mapping
from .policy import (
    STANDALONE_BUILTINS,
    ConfigError,
    RawTable,
    check_keys,
    config_error,
    optional_table,
    read_policy,
    string,
    string_list,
)
from .runner import EXECUTION_ERROR, Diagnostics

_GUIDANCE_PATH = Path(__file__).with_suffix(".toml")
_GENERAL = "general"
_ADAPTERS = "adapters"
_ORDER = "order"
_PRINCIPLES = "principles"
_PRINCIPLE = "principle"
_FIXES = "fixes"
_REFUSED = "refused"
_GENERAL_KEYS = (_ORDER, _PRINCIPLES, _REFUSED)
_ADAPTER_KEYS = (_PRINCIPLE, _FIXES, _REFUSED)
_FIELD = "guidance"


class _GeneralGuidance(TypedDict):
    order: tuple[str, ...]
    principles: tuple[str, ...]
    refused: tuple[str, ...]


class _AdapterGuidance(TypedDict):
    principle: str
    fixes: tuple[str, ...]
    refused: tuple[str, ...]


class Guidance(TypedDict):
    """The general advice and the advice associated with the report's adapters."""
    general: _GeneralGuidance
    adapters: dict[str, _AdapterGuidance]


def _required_table(
    parent: RawTable, key: str, path: Path, label: str,
) -> RawTable:
    table = optional_table(parent, key, path, label)
    if table is None:
        raise config_error(path, label, "a table", "missing")
    return table


def _required_list(
    table: RawTable, key: str, path: Path, label: str,
) -> tuple[str, ...]:
    values = string_list(table, key, path, label)
    if not values:
        raise config_error(path, label, "a non-empty array of strings", "an empty array")
    for index, value in enumerate(values):
        if not value.strip():
            raise config_error(path, f"{label}[{index}]", "a non-empty string", repr(value))
    return values


def _read_general(table: RawTable, path: Path) -> _GeneralGuidance:
    check_keys(table, _GENERAL_KEYS, path, _GENERAL)
    order, principles, refused = (
        _required_list(table, key, path, f"{_GENERAL}.{key}") for key in _GENERAL_KEYS
    )
    return _GeneralGuidance(order=order, principles=principles, refused=refused)


def _read_adapter(table: RawTable, path: Path, label: str) -> _AdapterGuidance:
    check_keys(table, _ADAPTER_KEYS, path, label)
    principle_key, *list_keys = _ADAPTER_KEYS
    principle = string(table, principle_key, path, f"{label}.{principle_key}")
    fixes, refused = (_required_list(table, key, path, f"{label}.{key}") for key in list_keys)
    return _AdapterGuidance(principle=principle, fixes=fixes, refused=refused)


def _read_guidance(
    document: RawTable, path: Path, adapters: Iterable[str],
) -> Guidance:
    check_keys(document, (_GENERAL, _ADAPTERS), path, "")
    general = _read_general(_required_table(document, _GENERAL, path, _GENERAL), path)
    tables = _required_table(document, _ADAPTERS, path, _ADAPTERS)
    adapter_names = tuple(dict.fromkeys(adapters))
    check_keys(tables, adapter_names, path, _ADAPTERS)
    entries: dict[str, _AdapterGuidance] = {}
    for name in adapter_names:
        label = f"{_ADAPTERS}.{name}"
        entries[name] = _read_adapter(_required_table(tables, name, path, label), path, label)
    return Guidance(general=general, adapters=entries)


def load_guidance(adapters: Iterable[str], *, path: Path = _GUIDANCE_PATH) -> Guidance:
    """Read bundled guidance once and require a complete, matching adapter catalog."""
    try:
        document = read_policy(path).document
    except FileNotFoundError as error:
        raise config_error(path, _FIELD, "a guidance file", "missing") from error
    return _read_guidance(document, path, (*adapters, *STANDALONE_BUILTINS))


def run_guidance(catalog: Guidance, adapters: Iterable[str]) -> Guidance:
    """Keep guidance for each reported adapter in its first occurrence order."""
    return Guidance(
        general=catalog["general"],
        adapters={name: catalog["adapters"][name] for name in dict.fromkeys(adapters)},
    )


class _Check(Protocol):
    id: str
    adapter: str
    outcome: str
    execution: str
    reason: str | None
    configuration_error: bool
    diagnostics: Diagnostics

    def is_satisfied(self) -> bool:
        ...


def _refusal_lines(items: Iterable[str], indent: str = "") -> list[str]:
    return [f"{indent}Never:", *(f"{indent}  - {item}" for item in items)]


class _Outcome(NamedTuple):
    """Carry one outcome's failure rank, printed label and whether it is a finding."""

    rank: int
    label: str
    finding: bool


_OUTCOMES: dict[str, _Outcome] = {
    EXECUTION_ERROR: _Outcome(rank=0, label=EXECUTION_ERROR, finding=False),
    "unsupported": _Outcome(rank=1, label="not measured", finding=False),
    "fail": _Outcome(rank=2, label="fail", finding=True),
}


def severity(check: _Check) -> int:
    """Rank an unsatisfied check so operational errors precede unmeasured checks and findings."""
    if check.configuration_error:
        return 0
    if check.execution == "not_run":
        return _OUTCOMES["unsupported"].rank
    entry = _OUTCOMES.get(check.outcome)
    return entry.rank if entry is not None else 3


_RESOLVE = (
    "fix the cause above (repair, remove, or reclassify the input, or install the missing "
    "reader or tool), then run: python3 -I qg.py check --full"
)


def _unmeasured_lines(_guidance: Guidance, check: _Check, entry: _Outcome | None) -> list[str]:
    """Name one check that could not measure, its cause, and the one command that resolves it."""
    label = entry.label if entry is not None else check.outcome
    cause = check.reason or check.diagnostics.error or f"execution {check.execution}, outcome {check.outcome}"
    return [f"{check.id}: {label}: {cause}", f"  Command: {_RESOLVE}"]


def _finding_lines(guidance: Guidance, check: _Check, _entry: _Outcome | None) -> list[str]:
    """Give the fix guidance for one check that measured a genuine finding."""
    advice = guidance["adapters"][check.adapter]
    return [
        f"{check.id}: {advice['principle']}",
        *[f"  {index}. {fix}" for index, fix in enumerate(advice["fixes"], 1)],
        *_refusal_lines(advice["refused"], "  "),
    ]


_LINES_BY_FINDING: dict[bool, Callable[[Guidance, _Check, _Outcome | None], list[str]]] = {
    True: _finding_lines,
    False: _unmeasured_lines,
}


def fix_lines(guidance: Guidance, failures: Iterable[_Check]) -> list[str]:
    """Format the general fix order and guidance for each unsatisfied check."""
    general = guidance["general"]
    lines = [
        "Fix order:", *general["order"], "Principles:", *general["principles"],
        *_refusal_lines(general["refused"]),
    ]
    unsatisfied = [check for check in failures if not check.is_satisfied()]
    for check in sorted(unsatisfied, key=severity):
        entry = _OUTCOMES.get(check.outcome)
        lines.extend(_LINES_BY_FINDING[entry is not None and entry.finding](guidance, check, entry))
    return lines


def validate_field(document: JsonObject) -> None:
    """Require valid guidance in results, allowing omission in error documents."""
    if _FIELD not in document and document.get("decision") == EXECUTION_ERROR:
        return
    path = Path("check result")
    try:
        table = _required_table(dict(document), _FIELD, path, _FIELD)
        adapters = (
            field(mapping(row, "checks").get("adapter"), str, "checks.adapter")
            for row in array(document.get("checks"), "checks")
        )
        _read_guidance(table, path, adapters)
    except ConfigError as error:
        raise ValueError(str(error)) from error
