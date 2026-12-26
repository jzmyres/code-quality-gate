"""Describe the interface evidence shared by the API shape drivers."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, kw_only=True)
class InterfaceDeclarations:
    """Name the definition forms that declare an interface for callers outside the repository."""

    definers: frozenset[str]
    marks: frozenset[str]
    variable_definers: frozenset[str]
    hook_runners: Mapping[str, int | None]


@dataclass(frozen=True, kw_only=True)
class ApiSources:
    """Carry the repository context and the files where findings may be reported."""

    root: Path
    paths: list[str]
    selected: frozenset[str]
    consumed: frozenset[tuple[str, str]]
    tests: frozenset[str]
    import_roots: tuple[str, ...]
    error_root: str | None = None


@dataclass(frozen=True, order=True)
class ApiFinding:
    """Locate an interface violation at its definition or its cross-file reference."""

    path: str
    line: int
    name: str
    rule: str
    message: str


type ApiDriver = Callable[[ApiSources], list[ApiFinding]]
