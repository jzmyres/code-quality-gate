"""Define the gate's fix guidance and render or validate it."""
from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from typing import Protocol, TypedDict

from .files import Inventory
from .json_input import JsonObject, array, field, mapping
from .policy import Builtin, ConfigError, PolicyTable, RawTable
from .runner import ExecutionOutcome


class _GuidanceSource(Protocol):
    """Supply the descriptor field read for one registered adapter's guidance."""

    @property
    def guidance(self) -> AdapterGuidance:
        ...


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
    r"baseline|threshold|suppress|exclu|reclassif|fragment|\bskip|test.only|only to satisfy",
    re.IGNORECASE,
)


class _GeneralGuidance(TypedDict):
    order: tuple[str, ...]
    principles: tuple[str, ...]
    refused: tuple[str, ...]


class AdapterGuidance(TypedDict):
    """Describe one adapter's principle, recommended fixes and refused remedies."""
    principle: str
    fixes: tuple[str, ...]
    refused: tuple[str, ...]


class Guidance(TypedDict):
    """The general advice and the advice associated with the report's adapters."""
    general: _GeneralGuidance
    adapters: dict[str, AdapterGuidance]


_GENERAL_GUIDANCE = _GeneralGuidance(
    order=(
        "Fix the highest failing layer first: elimination, then architecture, interface, shape, "
        "and detail last. A fix in a higher layer often removes findings below it.",
        "Within a layer, start with the plan's top items: the most-changed subjects with the "
        "largest values.",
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
    ),
    refused=(
        "Raising a threshold or bound, or adding a baseline entry, to make a finding pass.",
        "Suppressing, skipping or excluding the finding's subject.",
        "Fragmenting code to meet a number: pass-through wrappers, line-moving single-use "
        "helpers, long sequential call chains or speculative indirection.",
        "Compatibility layers, fallbacks, shims, aliases or migrations kept for old inputs.",
        "A silent fallback or default where an input is missing or invalid.",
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
    order, principles, refused = (_required_list(table, key) for key in _GENERAL_KEYS)
    return _GeneralGuidance(order=order, principles=principles, refused=refused)


def _read_adapter(table: PolicyTable) -> AdapterGuidance:
    table.check_keys(_ADAPTER_KEYS)
    principle_key, *list_keys = _ADAPTER_KEYS
    principle = table.string(principle_key)
    fixes, refused = (_required_list(table, key) for key in list_keys)
    return AdapterGuidance(principle=principle, fixes=fixes, refused=refused)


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


class _Check(Protocol):
    id: str
    adapter: str

    def gap_lines(self) -> list[str]:
        ...

    def is_satisfied(self) -> bool:
        ...

    def severity(self) -> tuple[bool, int]:
        ...


def _refusal_lines(items: Iterable[str], indent: str = "") -> list[str]:
    return [f"{indent}Never:", *(f"{indent}  - {item}" for item in items)]


def general_lines(guidance: Guidance) -> list[str]:
    """Format the general fix order, principles and refusals shared by every run."""
    general = guidance["general"]
    return [
        "Fix order:", *general["order"], "Principles:", *general["principles"],
        *_refusal_lines(general["refused"]),
    ]


def advice_lines(check_id: str, advice: AdapterGuidance) -> list[str]:
    """Format one check's principle, recommended fixes and refusals under its id."""
    lines = [f"{check_id}: {advice['principle']}"]
    lines.extend(f"  {index}. {fix}" for index, fix in enumerate(advice["fixes"], 1))
    lines.extend(_refusal_lines(advice["refused"], "  "))
    return lines


def fix_lines(guidance: Guidance, failures: Iterable[_Check]) -> list[str]:
    """Format the general fix order, then each unsatisfied check's fixes or the command for its gap."""
    lines = general_lines(guidance)
    unsatisfied = [check for check in failures if not check.is_satisfied()]
    for check in sorted(unsatisfied, key=lambda check: check.severity()):
        if gap := check.gap_lines():
            lines.extend(gap)
            continue
        lines.extend(advice_lines(check.id, guidance["adapters"][check.adapter]))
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
