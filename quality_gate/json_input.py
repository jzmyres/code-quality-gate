"""Decode JSON evidence without ambiguous object names or non-JSON constants."""
from __future__ import annotations

import json
from typing import Never


def _object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for name, value in pairs:
        if name in result:
            raise ValueError(f"expected unique JSON object names, got duplicate name {name[:128]!r}")
        result[name] = value
    return result


def _constant(value: str) -> Never:
    raise ValueError(f"expected a JSON value, got non-JSON constant {value[:128]!r}")


def load_json(text: str) -> object:
    """Decode text, raising ValueError for invalid JSON, duplicate names or constants."""
    document: object = json.loads(text, object_pairs_hook=_object, parse_constant=_constant)
    return document


def array(value: object, label: str) -> list[object]:
    if not isinstance(value, list):
        raise ValueError(f"{label}: expected a JSON array")
    return value


def mapping(value: object, label: str) -> dict[str, object]:
    if not isinstance(value, dict) or not all(isinstance(key, str) for key in value):
        raise ValueError(f"{label}: expected a JSON object")
    return value


def field[Item](value: object, expected: type[Item], label: str) -> Item:
    if not isinstance(value, expected):
        raise ValueError(f"{label}: expected {expected.__name__}")
    return value


def optional_field[Item](value: object, expected: type[Item], label: str) -> Item | None:
    return None if value is None else field(value, expected, label)
