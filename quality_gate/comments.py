"""Find source comments outside the fixed table of tool-required lines."""
from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Never

from . import static_findings, thresholds
from .json_input import JsonObject
from .policy import Layer
from .guidance import AdapterGuidance
from .adapter_core import (
    AdapterContext,
    AdapterDescriptor,
    ProfileRule,
    language_measurement,
    run_readers,
    source_selection,
    CatalogRule,
    occurrence_spec,
)
from .files import MeasurementUnavailableError, partition_languages
from .gate_result import CheckResult, ResultField
from .runner import CheckDeadline


@dataclass(frozen=True)
class Finding:
    """Retain the source location, shortened text and optional digest needed to identify a forbidden comment.
    """
    path: str
    line: int
    text: str
    signature: str | None = field(default=None, compare=False, repr=False)

    @classmethod
    def from_text(cls, path: str, line: int, text: str) -> Finding:
        """Hash the entire original comment and retain its first sixty characters for the report."""
        signature = hashlib.sha256(text.encode("utf-8")).hexdigest()
        return cls(path, line, text[:60], signature)

    def report(self) -> dict[str, str | int]:
        """Emit the source location and display text without exposing the internal digest."""
        return {ResultField.PATH: self.path, ResultField.LINE: self.line, "text": self.text}


@dataclass(frozen=True)
class ReadError:
    """Associate a source file with the reason its contents could not be inspected."""
    path: str
    text: str
    unresolved: bool = field(default=False, compare=False, kw_only=True)

    @classmethod
    def for_path(cls, path: str, reason: str) -> ReadError:
        """Record why one source file could not be read."""
        return cls(path, f"{path}: {reason}")

    @classmethod
    def for_paths(cls, paths: list[str], reason: str) -> list[ReadError]:
        """Record why each source file could not be read."""
        return [cls.for_path(path, reason) for path in paths]

_SHEBANG = r"#![ \t]*/[^ \t\r\n]+(?:[ \t]+[^\r\n]*)?"



def shebang_words(line: str) -> list[str]:
    """Split an eligible interpreter directive, yielding no words for ordinary comments."""
    return line[2:].split() if re.fullmatch(_SHEBANG, line) is not None else []


@dataclass(frozen=True)
class CommentSource:
    """Give language readers their repository root, subprocess settings and remaining budget."""
    root: Path
    remaining_budget: Callable[[float], float]
    budget: int


type _ReportDriver[Source, Row, Failure] = Callable[[Source, list[str]], tuple[list[Row], list[Failure]]]
type CommentDriver[Source, Row] = _ReportDriver[Source, Row, ReadError]


def read_files[Item](
    root: Path, files: list[str], read: Callable[[Path, str], list[Item]],
    errors: tuple[type[Exception], ...] = (OSError, ValueError),
) -> tuple[list[Item], list[ReadError]]:
    """Run the supplied parser on each path and collect recoverable read errors with the results."""
    findings, failures = [], []
    for path in files:
        try:
            findings.extend(read(root / path, path))
        except errors as error:
            detail = str(error).removeprefix(f"{path}: ")
            failures.append(ReadError(path, f"cannot read {path}: {detail}"))
    return findings, failures


def measure_languages[Source, Row, Failure](
    source: Source, languages: Mapping[str, str | None], *,
    driver_for: Callable[[str | None], _ReportDriver[Source, Row, Failure]],
    missing: Callable[[str | None, list[str], MeasurementUnavailableError], Iterable[Failure]],
) -> tuple[list[Row], list[Failure]]:
    """Collect the rows and failures of each reader, and the failures MISSING gives where none exists."""
    errors: list[Failure] = []

    def read(
        _language: str | None, driver: _ReportDriver[Source, Row, Failure], paths: list[str],
    ) -> list[Row]:
        rows, failures = driver(source, paths)
        errors.extend(failures)
        return rows

    def unread(
        language: str | None, paths: list[str], error: MeasurementUnavailableError,
    ) -> tuple[Never, ...]:
        errors.extend(missing(language, paths, error))
        return ()

    return run_readers(partition_languages(languages), driver_for, read, missing=unread), errors


def _measure(
    source: CommentSource, files: list[str], languages: Mapping[str, str | None], *,
    driver_for: Callable[[str | None], CommentDriver[CommentSource, Finding]],
) -> tuple[list[Finding], list[ReadError]]:
    """Report forbidden comments and files that could not be analyzed."""
    selected = {path: languages.get(path) for path in sorted(set(files))}
    findings, errors = measure_languages(
        source, selected, driver_for=driver_for,
        missing=lambda language, paths, error: ReadError.for_paths(
            paths, "no comments driver" if language is None else str(error),
        ),
    )
    return sorted(findings, key=lambda row: (row.path, row.line)), errors


def _run_comments(context: AdapterContext) -> CheckResult:
    driver_for: Callable[[str | None], CommentDriver[CommentSource, Finding]] = partial(
        language_measurement, context.language_drivers, ADAPTER.name,
    )
    run, selected, languages = source_selection(context)
    findings, errors = _measure(
        CommentSource(context.root, CheckDeadline.remaining, 30),
        selected, languages, driver_for=driver_for,
    )
    measurement: JsonObject = {"findings": [row.report() for row in findings]}
    return static_findings.source_occurrences(
        run,
        measurement,
        "comment",
        evidence=static_findings.SourceEvidence(
            rows=(
                static_findings.Occurrence(
                    row.path, row.signature, (thresholds.Location(row.path, row.line, row.line),),
                    dict(row.report()), rule=f"{ADAPTER.name}/comment",
                )
                for row in findings
            ),
            errors=[error.text for error in errors],
        ),
    )



_comments_spec = partial(occurrence_spec, metric_version="comments/1")


ADAPTER = AdapterDescriptor(
    "comments",
    (),
    _comments_spec,
    _run_comments,
    runs_suite=False,
    judges_tests=True,
    judges_non_code=True,
    file_local=True,
    measures="tree",
    profile_rule=ProfileRule(0, "comments", required=True, coverage_priority=4),
    layer=Layer.DETAIL,
    guidance=AdapterGuidance(
        principle="Express intent through code, names, types or tests so it stays tied to behavior.",
        fixes=(
            "Delete comments that repeat the code or describe obsolete behavior.",
            "Rename or simplify the code to express its intent directly.",
            "Encode a guarantee in a type, validation or test where it can be enforced.",
        ),
        refused=(
            "Moving the same comment to another place to avoid the check.",
            "Preserving disabled code in comments.",
        ),
        limits=(
            'Recognised interpreter lines and required Emacs library headers and markers '
            'do not count as comments.',
            'Make comments outside recipes and literal shell comments in recipes are read '
            'without expanding Make variables.',
            'A language without a comment reader is not measured.',
        ),
    ),
    rules=CatalogRule.catalog(("python", "lisp", "bash", "make", "toml", "yaml"), "comment"),
)
