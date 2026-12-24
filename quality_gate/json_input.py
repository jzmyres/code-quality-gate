"""Decode JSON evidence without ambiguous object names or non-JSON constants."""
from __future__ import annotations

import json
from collections.abc import Callable
from functools import partial
from types import NoneType
from typing import Never, TypeGuard

from .policy import JsonValue as JsonValue

type JsonObject = dict[str, JsonValue]


def _object(
    pairs: list[tuple[str, JsonValue]], *, check: Callable[[JsonObject], None] | None,
) -> JsonObject:
    result: JsonObject = {}
    for name, value in pairs:
        if name in result:
            raise ValueError(f"expected unique JSON object names, got duplicate name {name[:128]!r}")
        result[name] = value
    if check is not None:
        check(result)
    return result


def _constant(value: str) -> Never:
    raise ValueError(f"expected a JSON value, got non-JSON constant {value[:128]!r}")


def _is_json[Value](value: Value) -> TypeGuard[JsonValue]:
    """Recognize decoded JSON by every member it holds; the grammar makes object names text."""
    pending: list[Value] = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)
        elif not isinstance(item, (str, int, float, NoneType)):
            return False
    return True


def load_json(text: str, *, check: Callable[[JsonObject], None] | None = None) -> JsonValue:
    """Decode text, refusing invalid JSON, duplicate names, constants and objects that CHECK refuses."""
    if text.startswith("\ufeff"):
        raise json.JSONDecodeError("Unexpected UTF-8 BOM (decode using utf-8-sig)", text, 0)
    decoder = json.JSONDecoder(object_pairs_hook=partial(_object, check=check), parse_constant=_constant)
    document = decoder.decode(text)
    if not _is_json(document):
        raise ValueError("expected JSON values")
    return document


def array[Input](value: Input, label: str) -> list[JsonValue]:
    """Validate that decoded JSON is an array and include the caller's label on failure."""
    if not isinstance(value, list):
        raise ValueError(f"{label}: expected a JSON array")
    return value


def mapping[Input](value: Input, label: str) -> JsonObject:
    """Validate a decoded JSON object before returning its string-keyed members."""
    if not isinstance(value, dict) or not all(isinstance(key, str) for key in value):
        raise ValueError(f"{label}: expected a JSON object")
    return value


def array_of[Input, Item](
    value: Input, expected: type[Item], message: str,
) -> list[Item]:
    """Return VALUE's items when it is a list whose items have EXPECTED type, or raise MESSAGE."""
    if not isinstance(value, list):
        raise ValueError(message)
    items: list[Item] = []
    for item in value:
        if not isinstance(item, expected):
            raise ValueError(message)
        items.append(item)
    return items


def field[Input, Item](value: Input, expected: type[Item], label: str) -> Item:
    """Require a value of the requested runtime type and report its labeled location on failure."""
    if not isinstance(value, expected):
        raise ValueError(f"{label}: expected {expected.__name__}")
    return value


def optional_field[Input, Item](value: Input, expected: type[Item], label: str) -> Item | None:
    """Allow JSON null or otherwise require the requested field type."""
    return None if value is None else field(value, expected, label)
