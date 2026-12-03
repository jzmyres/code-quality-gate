"""Read decoded JSON fixtures without widening their field types."""
from __future__ import annotations

from support import report_array, report_value

from quality_gate.json_input import JsonObject, mapping

__all__ = ()


def report_object(record: object, *keys: str) -> JsonObject:
    return mapping(report_value(record, *keys), ".".join(keys))


def report_rows(record: object, *keys: str) -> list[JsonObject]:
    name = ".".join(keys)
    return [mapping(row, name) for row in report_array(record, *keys)]
