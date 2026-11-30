"""Resolve language measurements from the records supplied by composition."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass

from .files import MeasurementUnavailable

PYTHON = "python"
LISP = "lisp"
BASH = "bash"


@dataclass(frozen=True)
class Language:
    comments: Callable | None
    module_edges: Callable | None
    crap: Callable | None
    suite_translation: Callable | None
    swallowed_errors: Callable | None
    compat_shims: Callable | None = None
    speculative_generality: Callable | None = None

_MEASUREMENT_NAMES = {
    "comments": "comments", "module_edges": "module edges", "crap": "CRAP",
    "suite_translation": "suite translation", "swallowed_errors": "swallowed errors",
    "compat_shims": "compatibility shims",
    "speculative_generality": "speculative generality",
}


def measurement(registry: Mapping[str, Language], kind: str, language: str | None) -> Callable:
    driver = getattr(registry.get(language), kind, None)
    if driver is None:
        name = language or "unknown language"
        raise MeasurementUnavailable(f"{name}: {_MEASUREMENT_NAMES[kind]} not measured")
    return driver
