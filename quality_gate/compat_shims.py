"""Collect second names for definitions from the registered language drivers."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass

from .comments import CommentDriver, CommentSource, ReadError
from .files import MeasurementUnavailableError, partition_languages


@dataclass(frozen=True)
class Source(CommentSource):
    python_import_roots: tuple[str, ...]


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    alias: str
    target: str

    def report(self) -> dict[str, str | int]:
        return {"path": self.path, "line": self.line, "alias": self.alias, "target": self.target}

    def diagnostic(self) -> str:
        return f"{self.path}:{self.line}: {self.alias} aliases {self.target}"

    def unmeasured(self) -> ReadError:
        return ReadError(self.path, f"{self.diagnostic()}: target not measured (unresolved)")


def measure(
    source: Source, languages: Mapping[str, str | None], *,
    driver_for: Callable[[str | None], CommentDriver[Source, Finding]],
) -> tuple[list[Finding], list[ReadError]]:
    findings: list[Finding] = []
    errors: list[ReadError] = []
    for language, paths in partition_languages(languages).items():
        try:
            rows, failures = driver_for(language)(source, paths)
        except MeasurementUnavailableError as error:
            errors.extend(ReadError(path, f"{path}: {error}") for path in paths)
        else:
            findings += rows
            errors += failures
    findings.sort(key=lambda row: (row.path, row.line))
    errors.sort(key=lambda row: row.path)
    return findings, errors
