"""Reject production string literals whose text is a program defining functions or classes."""
from __future__ import annotations

import sys
from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass
from functools import partial

from . import static_findings, usage
from .adapter_core import (
    AdapterContext,
    AdapterDescriptor,
    CatalogRule,
    LanguageRegistry,
    ProfileRule,
    language_measurement,
    run_readers,
    skip_language,
    occurrence_spec,
    source_selection,
)
from .comments import CommentSource, ReadError, SourceText as SourceText, measure_languages
from .gate_result import CheckResult, CheckRun
from .guidance import AdapterGuidance
from .json_input import JsonObject
from .policy import GateError, Layer
from .runner import CheckDeadline

_FIX = "put the program in a source file of its own and pass that file or its text to the process"


type ProgramDriver = Callable[[CommentSource, list[str]], list[int]]


@dataclass(frozen=True)
class _Finding:
    """Locate one string literal that reads as a program with function or class definitions."""
    path: str
    line: int
    definitions: int
    language: str

    def message(self) -> str:
        """State the file, line, program language, definition count and required repair."""
        return (
            f"{self.path}:{self.line}: embedded {self.language} program defines "
            f"{self.definitions} definitions; {_FIX}"
        )

    def report(self) -> dict[str, str | int]:
        """Serialize the source coordinates, program language, definition count and repair."""
        return {
            "path": self.path,
            "line": self.line,
            "language": self.language,
            "definitions": self.definitions,
            "message": self.message(),
        }


type StringDriver = Callable[[CommentSource, list[str]], tuple[list[SourceText], list[ReadError]]]


def _program_counts(
    source: CommentSource, language: str, driver: ProgramDriver, texts: list[str],
) -> list[int]:
    counts = driver(source, texts)
    if len(counts) != len(texts):
        raise ValueError(
            f"{language}: program parser returned {len(counts)} counts for {len(texts)} texts"
        )
    if any(type(count) is not int or count < 0 for count in counts):
        raise ValueError(f"{language}: program parser returned a count outside non-negative integers")
    return counts


def _accepted_languages(
    source: CommentSource, texts: list[str], registry: LanguageRegistry,
    used: Collection[str],
) -> list[tuple[str, int] | None]:
    program_for: Callable[[str], ProgramDriver] = partial(
        language_measurement, registry, "program_definitions",
    )
    ranked = run_readers(
        dict.fromkeys(sorted(language for language in registry if language in used), texts), program_for,
        lambda language, driver, group: [(language, _program_counts(source, language, driver, group))],
        missing=skip_language,
    )
    return [
        max(
            ((language, counts[index]) for language, counts in ranked if counts[index] > 0),
            key=lambda choice: choice[1], default=None,
        )
        for index in range(len(texts))
    ]


def measure_programs(
    source: CommentSource,
    languages: Mapping[str, str | None],
    registry: LanguageRegistry,
    used: Collection[str],
) -> tuple[list[tuple[str, int, SourceText]], list[ReadError]]:
    """Extract string literals that parse as programs with their language and definition count."""
    string_for: Callable[[str | None], StringDriver] = partial(
        language_measurement, registry, ADAPTER.name,
    )
    texts, errors = measure_languages(
        source, languages, driver_for=string_for,
        missing=lambda _language, paths, error: ReadError.for_paths(paths, str(error)),
    )
    accepted = _accepted_languages(source, [row.text for row in texts], registry, used)
    found = [
        (language, count, row)
        for row, accepted_row in zip(texts, accepted, strict=True)
        if accepted_row is not None
        for language, count in (accepted_row,)
    ]
    errors.sort(key=lambda row: row.path)
    return found, errors


def _occurrence(row: _Finding) -> static_findings.Occurrence:
    return static_findings.Occurrence.from_line(
        row.path,
        row.line,
        (row.line, row.language, row.definitions),
        dict(row.report()),
        rule=f"{ADAPTER.name}/embedded-program",
    )


def _unread_errors(unread: Iterable[tuple[str, str]]) -> list[ReadError]:
    return [
        ReadError(language, f"{language}: {reason}")
        for language, reason in unread
    ]


def _measure_used(
    context: AdapterContext, source: CommentSource, languages: Mapping[str, str | None],
) -> tuple[list[tuple[str, int, SourceText]], list[ReadError]]:
    needed = usage.declared_languages(context.language_drivers, "program_definitions")
    use = usage.languages_in_use(
        context.root, context.inventory_files, context.classes, context.language_drivers,
        needed=needed,
    )
    if use.unread:
        return [], _unread_errors(use.unread)
    return measure_programs(source, languages, context.language_drivers, use.languages)


def _report_programs(
    context: AdapterContext,
    run: CheckRun,
    rows: list[tuple[str, int, SourceText]],
    errors: list[ReadError],
) -> CheckResult:
    findings = sorted(
        (_Finding(row.path, row.line, count, language) for language, count, row in rows),
        key=lambda row: (row.path, row.line, row.language, row.definitions),
    )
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


def _run(context: AdapterContext) -> CheckResult:
    run, _, languages = source_selection(context)
    source = CommentSource(context.root, CheckDeadline.remaining, 30)
    try:
        rows, errors = _measure_used(context, source, languages)
    except (GateError, OSError, ValueError) as error:
        return run.failed(error)
    return _report_programs(context, run, rows, errors)


_parse_spec = partial(occurrence_spec, metric_version="embedded-programs/1")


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
