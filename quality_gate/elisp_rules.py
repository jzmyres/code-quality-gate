"""The Emacs Lisp default decision rules and repository overrides.

REPEATED_FAMILIES lists the two families whose forms may repeat forms
from other families. The defaults and their validation share this list.
"""
from __future__ import annotations

from pathlib import Path

from .policy import RawTable, check_keys, config_error, optional_table, string_list


REPEATED_FAMILIES = ("loop_clauses", "catch_all")

DEFAULT_RULES = {
    "branch": ("if", "when", "unless", "while", "dolist", "dotimes", "cl-dolist", "cl-dotimes",
               "cl-do", "cl-do*", "dolist-with-progress-reporter", "ignore-errors", "bound-and-true-p"),
    "operands": ("and", "or"),
    "cond": ("cond",),
    "bindings": ("if-let", "if-let*", "when-let", "when-let*", "and-let*"),
    "handlers": ("condition-case", "condition-case-unless-debug"),
    "case": ("pcase", "pcase-exhaustive", "cl-case", "cl-ecase", "cl-typecase"),
    "loop": ("cl-loop",),
}
DEFAULT_RULES[REPEATED_FAMILIES[0]] = (
    "when", "if", "unless", "while", "until", "always", "never", "thereis",
)
DEFAULT_RULES[REPEATED_FAMILIES[1]] = ("t", "_", "otherwise")


def _valid_symbol(value: str) -> bool:
    return bool(value) and value.isprintable() and not any(char.isspace() for char in value)


def _symbols(values: tuple[str, ...], path: Path, key: str) -> tuple[str, ...]:
    seen: set[str] = set()
    for index, value in enumerate(values):
        if not _valid_symbol(value):
            raise config_error(
                path, f"{key}[{index}]", "a non-empty symbol name without whitespace or controls", repr(value)
            )
        if value in seen:
            raise config_error(path, f"{key}[{index}]", "a unique symbol name", repr(value))
        seen.add(value)
    return values


def _validate_families(rules: dict[str, tuple[str, ...]], path: Path, key: str) -> None:
    seen: dict[str, str] = {}
    for family, values in rules.items():
        if family in REPEATED_FAMILIES:
            continue
        for index, value in enumerate(values):
            if value in seen:
                raise config_error(path, f"{key}.{family}[{index}]", "a form in only one decision family",
                                    f"{value!r} also in {key}.{seen[value]}")
            seen[value] = family


def parse_rules(raw: RawTable, path: Path, key: str) -> dict[str, tuple[str, ...]]:
    """Replace supplied families, preserving the Emacs Lisp default for omitted ones."""
    overrides = optional_table(raw, "decision_rules", path, key)
    rules = DEFAULT_RULES.copy()
    if overrides is not None:
        check_keys(overrides, tuple(rules), path, key)
        for family in overrides:
            family_key = f"{key}.{family}"
            rules[family] = _symbols(string_list(overrides, family, path, family_key), path, family_key)
    _validate_families(rules, path, key)
    return rules
