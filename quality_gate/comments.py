"""Find source comments outside the fixed table of tool-required lines."""
from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .files import MeasurementUnavailable, partition_languages


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    text: str
    signature: str | None = field(default=None, compare=False, repr=False)

    @classmethod
    def from_text(cls, path: str, line: int, text: str) -> Finding:
        signature = hashlib.sha256(text.encode("utf-8")).hexdigest()
        return cls(path, line, text[:60], signature)

    def report(self) -> dict[str, Any]:
        return {"path": self.path, "line": self.line, "text": self.text}


@dataclass(frozen=True)
class ReadError:
    path: str
    text: str


_SHEBANG = r"#![ \t]*/[^ \t\r\n]+(?:[ \t]+[^\r\n]*)?"
_ALLOWED_LINES = {
    "shebang": _SHEBANG,
    "header": r";;; {name} --- (?=\S)[^\r\n]*\S  -\*- lexical-binding: t; -\*-",
    "commentary": r";;; Commentary:",
    "code": r";;; Code:",
    "footer": r";;; {name} ends here",
}


def _allowed(kind: str, text: str, name: str = "") -> bool:
    return re.fullmatch(_ALLOWED_LINES[kind].format(name=re.escape(name)), text) is not None


def _shebang_words(line: str) -> list[str]:
    return line[2:].split() if _allowed("shebang", line) else []


@dataclass(frozen=True)
class CommentSource:
    root: Path
    parse_shell: Callable[..., dict[str, Any]]
    remaining_budget: Callable[[float], float]
    emacs: str
    budget: int


def _python_findings(
    source: Path, path: str, read: Callable[[Path, str], list[Finding]],
) -> list[Finding]:
    """Invoke the injected per-file Python reader."""
    return read(source, path)


def read_files(
    root: Path, files: list[str], read: Callable[[Path, str], list[Finding]],
    errors: tuple[type[Exception], ...] = (OSError, ValueError),
) -> tuple[list[Finding], list[ReadError]]:
    findings, failures = [], []
    for path in files:
        try:
            findings.extend(read(root / path, path))
        except errors as error:
            detail = str(error).removeprefix(f"{path}: ")
            failures.append(ReadError(path, f"cannot read {path}: {detail}"))
    return findings, failures


def _unmeasured(path: str, language: str | None, error: MeasurementUnavailable) -> ReadError:
    if language is None:
        return ReadError(path, f"{path}: no comments driver")
    return ReadError(path, f"{path}: {error}")


def measure(
    root: Path, files: list[str], languages: Mapping[str, str | None],
    parse_shell: Callable[..., dict[str, Any]], remaining_budget: Callable[[float], float],
    emacs: str = "emacs", budget: int = 30, *, driver_for: Callable[[str | None], Callable],
) -> tuple[list[Finding], list[ReadError]]:
    """Report forbidden comments and files that could not be analyzed."""
    source = CommentSource(root, parse_shell, remaining_budget, emacs, budget)
    findings, errors = [], []
    selected = {path: languages.get(path) for path in sorted(set(files))}
    for language, paths in partition_languages(selected).items():
        try:
            driver = driver_for(language)
        except MeasurementUnavailable as error:
            errors.extend(_unmeasured(path, language, error) for path in paths)
            continue
        rows, failures = driver(source, paths)
        findings.extend(rows)
        errors.extend(failures)
    return sorted(findings, key=lambda row: (row.path, row.line)), errors
