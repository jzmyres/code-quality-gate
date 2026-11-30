"""Resolve language measurements from the records supplied by composition."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import PurePath

from .files import MeasurementUnavailableError
from .policy import AdapterName

PYTHON = "python"
LISP = "lisp"
BASH = "bash"
MAKE = "make"
TOML = "toml"


@dataclass(frozen=True)
class SuiteDriver:
    adapter: str
    probe: Callable


@dataclass(frozen=True)
class Language:
    comments: Callable | None
    module_edges: Callable | None
    crap: Callable | None
    suite_translation: Callable | None
    swallowed_errors: Callable | None
    compat_shims: Callable | None = None
    speculative_generality: Callable | None = None
    env_surface: Callable | None = None
    domain_model: Callable | None = None
    definitions: Callable | None = None
    outgoing_edges: Callable | None = None
    environment_reads: Callable | None = None
    variant_shapes: Callable | None = None
    lint: Callable | None = None
    suite: SuiteDriver | None = None
    names: Callable | None = None

_MEASUREMENT_LABELS = {
    "crap": "CRAP",
    AdapterName.COMPAT_SHIMS: "compatibility shims",
    AdapterName.ENV_SURFACE: "environment access",
}


def comment_language(path: str, language: str | None) -> str | None:
    if language is not None:
        return language
    name = PurePath(path).name.lower()
    if name in {"makefile", "gnumakefile"} or name.endswith(".mk"):
        return MAKE
    if name.endswith(".toml"):
        return TOML
    return None


def measurement(registry: Mapping[str, Language], kind: str, language: str | None) -> Callable:
    driver = getattr(registry.get(language), kind, None)
    if driver is None:
        name = language or "unknown language"
        label = _MEASUREMENT_LABELS.get(kind, kind.replace("_", " "))
        raise MeasurementUnavailableError(f"{name}: {label} not measured")
    return driver


KIND_FUNCTION = "function"
KIND_TABLE = "table"


@dataclass(frozen=True)
class Owner:
    path: str
    name: str
    kind: str
    start_line: int
    end_line: int
    literals: frozenset[str]


@dataclass(frozen=True)
class Trial:
    owner: Owner
    first: str
    second: str
    argument: str


@dataclass(frozen=True)
class VariantShapes:
    owners: list[Owner]
    trials: tuple[Trial, ...] = ()


def has_letter(value: str) -> bool:
    return any(char.isalpha() for char in value)
