"""Validate the gate's fix guidance against its adapter registry."""
from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import Path
from typing import Protocol, TypedDict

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
from .runner import EXECUTION_ERROR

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
_GAMING = re.compile(
    r"baseline|threshold|suppress|exclu|reclassif|\bskip|test.only|only to satisfy", re.IGNORECASE,
)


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


def _refuse_gaming(guidance: Guidance, path: Path) -> None:
    """Refuse advice to pass a check without fixing its finding; only a refused list names those remedies."""
    general = guidance["general"]
    advised = {_GENERAL: (*general["order"], *general["principles"])}
    for name, advice in guidance["adapters"].items():
        advised[f"{_ADAPTERS}.{name}"] = (advice["principle"], *advice["fixes"])
    for label, texts in advised.items():
        for text in texts:
            if _GAMING.search(text):
                raise config_error(path, label, "a remedy that fixes the finding", repr(text))


def load_guidance(adapters: Iterable[str], *, path: Path = _GUIDANCE_PATH) -> Guidance:
    """Read bundled guidance once and require a complete, matching adapter catalog."""
    try:
        document = read_policy(path).document
    except FileNotFoundError as error:
        raise config_error(path, _FIELD, "a guidance file", "missing") from error
    guidance = _read_guidance(document, path, (*adapters, *STANDALONE_BUILTINS))
    _refuse_gaming(guidance, path)
    return guidance


def run_guidance(catalog: Guidance, adapters: Iterable[str]) -> Guidance:
    """Keep guidance for each reported adapter in its first occurrence order."""
    return Guidance(
        general=catalog["general"],
        adapters={name: catalog["adapters"][name] for name in dict.fromkeys(adapters)},
    )


class _Check(Protocol):
    id: str
    adapter: str

    def gap_lines(self) -> list[str]:
        ...

    def is_satisfied(self) -> bool:
        ...

    def severity(self) -> tuple[bool, bool, bool]:
        ...


def _refusal_lines(items: Iterable[str], indent: str = "") -> list[str]:
    return [f"{indent}Never:", *(f"{indent}  - {item}" for item in items)]


def fix_lines(guidance: Guidance, failures: Iterable[_Check]) -> list[str]:
    """Format the general fix order, then each unsatisfied check's fixes or the command for its gap."""
    general = guidance["general"]
    lines = [
        "Fix order:", *general["order"], "Principles:", *general["principles"],
        *_refusal_lines(general["refused"]),
    ]
    unsatisfied = [check for check in failures if not check.is_satisfied()]
    for check in sorted(unsatisfied, key=lambda check: check.severity()):
        if gap := check.gap_lines():
            lines.extend(gap)
            continue
        advice = guidance["adapters"][check.adapter]
        lines.append(f"{check.id}: {advice['principle']}")
        lines.extend(f"  {index}. {fix}" for index, fix in enumerate(advice["fixes"], 1))
        lines.extend(_refusal_lines(advice["refused"], "  "))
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
