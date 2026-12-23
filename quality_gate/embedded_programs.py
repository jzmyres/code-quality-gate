"""Reject production string literals whose text is a program defining functions or classes."""
from __future__ import annotations

import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from functools import partial
from pathlib import Path

from . import static_findings
from .adapter_core import (
    AdapterContext,
    AdapterDescriptor,
    CatalogRule,
    ProfileRule,
    language_measurement,
    source_selection,
)
from .comments import CommentSource, ReadError
from .files import MeasurementUnavailableError, partition_languages
from .gate_result import CheckResult
from .guidance import AdapterGuidance
from .json_input import JsonObject
from .policy import Layer, ParsedSpec, RawTable
from .runner import CheckDeadline

_FIX = "put the program in a source file of its own and pass that file or its text to the process"


@dataclass(frozen=True)
class Finding:
    """Locate one string literal that reads as a program with function or class definitions."""
    path: str
    line: int
    definitions: int

    def message(self) -> str:
        """State the file, line, definition count and required repair."""
        return (
            f"{self.path}:{self.line}: embedded program defines {self.definitions} definitions; {_FIX}"
        )

    def report(self) -> dict[str, str | int]:
        """Serialize the source coordinates, definition count and repair."""
        return {
            "path": self.path,
            "line": self.line,
            "definitions": self.definitions,
            "message": self.message(),
        }


type Driver = Callable[[CommentSource, list[str]], tuple[list[Finding], list[ReadError]]]


def _measure(
    source: CommentSource,
    languages: Mapping[str, str | None],
    *,
    driver_for: Callable[[str | None], Driver],
) -> tuple[list[Finding], list[ReadError]]:
    findings: list[Finding] = []
    errors: list[ReadError] = []
    for language, paths in partition_languages(languages).items():
        try:
            driver = driver_for(language)
        except MeasurementUnavailableError as error:
            errors.extend(ReadError(path, f"{path}: {error}") for path in paths)
            continue
        rows, failures = driver(source, paths)
        findings.extend(rows)
        errors.extend(failures)
    findings.sort(key=lambda row: (row.path, row.line, row.definitions))
    errors.sort(key=lambda row: row.path)
    return findings, errors


def _occurrence(row: Finding) -> static_findings.Occurrence:
    return static_findings.Occurrence.from_line(
        row.path,
        row.line,
        (row.line, row.definitions),
        dict(row.report()),
        rule=f"{ADAPTER.name}/embedded-program",
    )


def _run(context: AdapterContext) -> CheckResult:
    driver_for: Callable[[str | None], Driver] = partial(
        language_measurement, context.language_drivers, ADAPTER.name,
    )
    run, _, selected = source_selection(context)
    source = CommentSource(context.root, CheckDeadline.remaining, 30)
    findings, errors = _measure(source, selected, driver_for=driver_for)
    for row in findings:
        print(f"{context.prefix}: {row.message()}", file=sys.stderr)
    measurement: JsonObject = {"findings": [row.report() for row in findings]}
    return static_findings.source_occurrences(
        run,
        measurement,
        "embedded-program",
        evidence=static_findings.SourceEvidence(
            rows=map(_occurrence, findings),
            errors=[error.text for error in errors],
        ),
    )


def _parse_spec(_raw: RawTable, _root: Path, _path: Path, _key: str) -> ParsedSpec:
    """Read the zero threshold for the embedded-program check."""
    return ParsedSpec(None, "embedded-programs/1", ("static",), threshold=0)


ADAPTER = AdapterDescriptor(
    "embedded_programs",
    (),
    _parse_spec,
    _run,
    location_coverage="complete",
    runs_suite=False,
    judges_tests=False,
    judges_non_code=False,
    file_local=True,
    measures="tree",
    profile_rule=ProfileRule(0, "embedded_programs", required=True, coverage_priority=3),
    layer=Layer.DETAIL,
    guidance=AdapterGuidance(
        principle="Only a source file the gate judges may hold a program.",
        fixes=(
            "Put the program in a source file of its own and pass that file or its text to the process.",
        ),
        refused=(
            "Keeping a program in a string literal so source checks read it as data.",
        ),
    ),
    rules=CatalogRule.catalog(("python", "lisp", "bash"), "embedded-program"),
)
