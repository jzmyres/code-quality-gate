"""Collect swallowed-error findings from the registered language drivers."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass

from .comments import CommentDriver, CommentSource, ReadError
from .files import MeasurementUnavailableError, partition_languages


@dataclass(frozen=True)
class Finding:
    """Describe a source construct that drops an exception or command failure."""
    path: str
    line: int
    language: str
    construct: str
    signature: str

    def report(self) -> dict[str, str | int]:
        """Serialize the location, language and construct used by the check diagnostics."""
        return {
            "path": self.path, "line": self.line, "language": self.language,
            "construct": self.construct,
        }

    def diagnostic(self) -> str:
        """Describe the discarded failure at the reported source location."""
        return f"{self.path}:{self.line}: {self.language}: {self.construct}"


def measure(
    source: CommentSource, languages: Mapping[str, str | None],
    *, driver_for: Callable[[str | None], CommentDriver[CommentSource, Finding]],
) -> tuple[list[Finding], list[ReadError]]:
    """Collect discarded-failure evidence from the language drivers and retain reader errors."""
    findings, errors = [], []
    for language, paths in partition_languages(languages).items():
        rows, failures = _measure_language(source, language, paths, driver_for)
        findings.extend(rows)
        errors.extend(failures)
    return sorted(findings, key=lambda row: (row.path, row.line)), sorted(errors, key=lambda row: row.path)


def _measure_language(
    source: CommentSource, language: str | None, paths: list[str],
    driver_for: Callable[[str | None], CommentDriver[CommentSource, Finding]],
) -> tuple[list[Finding], list[ReadError]]:
    try:
        driver = driver_for(language)
    except MeasurementUnavailableError as error:
        return [], [ReadError(path, f"{path}: {error}") for path in paths]
    return driver(source, paths)
