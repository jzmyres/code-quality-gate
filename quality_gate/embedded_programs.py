"""Reject production string literals whose text is a program defining functions or classes."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from functools import partial

from . import static_findings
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
from .comments import CommentSource, ReadError, measure_languages
from .files import partition_languages, source_languages
from .gate_result import CheckResult
from .guidance import AdapterGuidance
from .json_input import JsonObject
from .launches import Entry, Launch, LaunchDriver
from .policy import GateError, Layer
from .runner import CheckDeadline

_FIX = "put the program in a source file of its own and pass that file or its text to the process"


@dataclass(frozen=True)
class SourceText:
    """Locate one string literal and keep the text a program parser reads."""
    path: str
    line: int
    text: str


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


@dataclass(frozen=True)
class ProgramReaders:
    """Pair a language's literal extractor with its program definition counter."""
    sources: StringDriver
    definitions: ProgramDriver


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
) -> list[tuple[str, int] | None]:
    program_for: Callable[[str], ProgramDriver] = partial(
        language_measurement, registry, "program_definitions",
    )
    ranked = run_readers(
        dict.fromkeys(sorted(registry), texts), program_for,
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


def program_readers(context: AdapterContext) -> LanguageRegistry:
    """Limit program recognition to languages present in the inventory or launched by its code."""
    drivers = context.language_drivers
    parsers = set(run_readers(
        dict.fromkeys(drivers),
        partial(language_measurement, drivers, "program_definitions"),
        lambda language, _driver, _paths: (language,),
        missing=skip_language,
    ))
    root = context.root
    groups = partition_languages(source_languages(root, context.inventory_files, context.classes))
    direct = parsers.intersection(groups)
    launched: frozenset[str] = frozenset()
    if direct != parsers:
        reader_for: Callable[[str | None], LaunchDriver] = partial(
            language_measurement, drivers, "launches",
        )

        def interpreters(language: str | None, reader: LaunchDriver, paths: list[str]) -> list[Launch]:
            try:
                return reader(root, paths, Entry.INTERPRETER)
            except (GateError, OSError, ValueError, SyntaxError, RecursionError) as error:
                raise GateError(f"{language}: cannot read launches: {error}") from error

        launches = run_readers(groups, reader_for, interpreters, missing=skip_language)
        launched = frozenset(
            parsers.intersection({launch.language for launch in launches})
        )
    return {name: drivers[name] for name in direct.union(launched)}


def measure_programs(
    source: CommentSource,
    languages: Mapping[str, str | None],
    registry: LanguageRegistry,
    parsers: LanguageRegistry,
) -> tuple[list[tuple[str, int, SourceText]], list[ReadError]]:
    """Extract string literals that parse as programs with their language and definition count."""
    string_for: Callable[[str | None], StringDriver] = partial(
        language_measurement, registry, ADAPTER.name,
    )
    texts, errors = measure_languages(
        source, languages, driver_for=string_for,
        missing=lambda _language, paths, error: ReadError.for_paths(paths, str(error)),
    )
    accepted = _accepted_languages(source, [row.text for row in texts], parsers)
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


def _run(context: AdapterContext) -> CheckResult:
    run, _, selected = source_selection(context)
    source = CommentSource(context.root, CheckDeadline.remaining, 30)
    try:
        rows, errors = measure_programs(source, selected, context.language_drivers, program_readers(context))
    except (GateError, OSError, ValueError) as error:
        return run.failed(error)
    findings = sorted(
        (_Finding(row.path, row.line, count, language) for language, count, row in rows),
        key=lambda row: (row.path, row.line, row.language, row.definitions),
    )
    reports = [row.report() for row in findings]
    measurement: JsonObject = {"findings": reports}
    return static_findings.source_occurrences(
        run,
        measurement,
        "embedded-program",
        evidence=static_findings.SourceEvidence(
            rows=map(_occurrence, findings),
            errors=[error.text for error in errors],
        ),
    )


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
        limits=(
            'A program in a string of a language the repository neither holds nor visibly '
            'launches is not looked for.',
            'Only parsed programs with a function or class definition count.',
            'String literals in test and fixture files are not measured.',
            'A Bash string the pinned parser refuses counts as no program, and only texts '
            'containing a function form are checked.',
            'A language without a string-literal reader is reported not measured.',
        ),
    ),
    rules=CatalogRule.catalog(("python", "lisp", "bash"), "embedded-program"),
)
