"""Decode JSON evidence without ambiguous object names or non-JSON constants."""
from __future__ import annotations

import json
from typing import Never

type JsonValue = None | bool | int | float | str | list[JsonValue] | JsonObject
type JsonObject = dict[str, JsonValue]


def _object(pairs: list[tuple[str, JsonValue]]) -> JsonObject:
    result: JsonObject = {}
    for name, value in pairs:
        if name in result:
            raise ValueError(f"expected unique JSON object names, got duplicate name {name[:128]!r}")
        result[name] = value
    return result


def _constant(value: str) -> Never:
    raise ValueError(f"expected a JSON value, got non-JSON constant {value[:128]!r}")


def load_json(text: str) -> JsonValue:
    """Decode text, raising ValueError for invalid JSON, duplicate names or constants."""
    if text.startswith("\ufeff"):
        raise json.JSONDecodeError("Unexpected UTF-8 BOM (decode using utf-8-sig)", text, 0)
    decoder = json.JSONDecoder(object_pairs_hook=_object, parse_constant=_constant)
    document: JsonValue = decoder.decode(text)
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


def field[Input, Item](value: Input, expected: type[Item], label: str) -> Item:
    """Require a value of the requested runtime type and report its labeled location on failure."""
    if not isinstance(value, expected):
        raise ValueError(f"{label}: expected {expected.__name__}")
    return value


def optional_field[Input, Item](value: Input, expected: type[Item], label: str) -> Item | None:
    """Allow JSON null or otherwise require the requested field type."""
    return None if value is None else field(value, expected, label)
