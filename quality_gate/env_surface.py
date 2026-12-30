"""Inventory process environment accesses through the registered language readers."""
from __future__ import annotations

import re
from collections import deque
from collections.abc import Callable, Iterable, Iterator
from enum import StrEnum
from functools import partial
from pathlib import Path

from . import static_findings, thresholds
from .guidance import AdapterGuidance
from .adapter_core import (
    AdapterContext,
    AdapterDescriptor,
    ProfileRule,
    adapter_selection,
    language_measurement,
    CatalogRule,
)
from .comments import measure_languages
from .files import source_languages
from .gate_result import CheckResult
from .languages import EnvironmentDriver, EnvironmentFinding
from .policy import CheckDef, GateError, Layer, ParsedSpec, PolicyTable, RawTable
from .json_input import JsonObject, JsonValue


class EnvOperandOption(StrEnum):
    """Options that take a separate argument before the command run by env."""

    UNSET = "-u"
    LONG_UNSET = "--unset"
    DIRECTORY = "-C"
    LONG_DIRECTORY = "--chdir"
    SPLIT = "-S"
    LONG_SPLIT = "--split-string"
    ARGV0 = "--argv0"


def _options(arguments: deque[str | None]) -> Iterator[str | None]:
    while arguments and (arguments[0] or "").startswith("-"):
        option = arguments.popleft()
        assert option is not None
        if option == "--":
            break
        yield from _option_operand(option, arguments)


def _option_operand(option: str, arguments: deque[str | None]) -> Iterator[str | None]:
    if option in {EnvOperandOption.UNSET, EnvOperandOption.LONG_UNSET}:
        yield arguments.popleft() if arguments else None
    elif match := re.fullmatch(r"(?:-u|--unset=)(.+)", option):
        yield match[1]
    elif option in EnvOperandOption and arguments:
        arguments.popleft()


def _changes(arguments: deque[str | None]) -> Iterator[str | None]:
    yield from _options(arguments)
    while arguments:
        word = arguments[0]
        if word is None:
            yield None
            return
        name, equals, _value = word.partition("=")
        if not equals:
            return
        arguments.popleft()
        yield name


def _program(arguments: deque[str | None]) -> str:
    word = arguments.popleft()
    return (word or "").rsplit("/", 1)[-1]


def command_environment(
    path: str, line: int, command: Iterable[str | None],
) -> Iterator[EnvironmentFinding]:
    """Judge the environment operands of a launch, including nested env commands."""
    arguments = deque(command)
    program = ""
    while arguments:
        program = _program(arguments)
        if program == "printenv":
            list(_options(arguments))
            break
        if program != "env":
            return
        for name in _changes(arguments):
            yield EnvironmentFinding(name, path, line, "write", program, read=False, child=True)
        if not arguments:
            break
    else:
        return
    yield from _reads(path, line, program, arguments)


def _reads(
    path: str, line: int, program: str, arguments: deque[str | None],
) -> Iterator[EnvironmentFinding]:
    for name in arguments or (None,):
        yield EnvironmentFinding(name, path, line, "read" if name is not None else "computed", program)


def _env_surface_spec(raw: RawTable, root: Path, path: Path, key: str) -> ParsedSpec:
    """Refuse every configurable key: reads have no allowed names."""
    PolicyTable(raw, path, key).check_keys(CheckDef.COMMON_KEYS)
    return ParsedSpec(None, "env-surface/1", ("static",), threshold=0)


def _run_env_surface(context: AdapterContext) -> CheckResult:
    """Report the complete inventory and fail on every process environment access."""
    _spec, run, selected, _classes = adapter_selection(context)
    findings, errors = _measure_environment(context, selected)
    process_reports: list[JsonValue] = []
    child_reports: list[JsonValue] = []
    gaps: list[JsonValue] = []
    occurrences: list[static_findings.Occurrence] = []
    for row in findings:
        report = row.report()
        if row.child:
            (gaps if row.name is None else child_reports).append(report)
            continue
        process_reports.append(report)
        occurrences.append(static_findings.Occurrence(
            row.path, (row.access, row.name, row.signature),
            (thresholds.Location(row.path, row.line, row.line),), dict(report),
            rule=f"{ADAPTER.name}/{row.access}",
        ))
    measurement: JsonObject = {
        "findings": process_reports,
        "child_environments": child_reports,
        "not_measured": gaps,
    }
    result = static_findings.source_occurrences(
        run,
        measurement,
        "environment",
        evidence=static_findings.SourceEvidence(rows=occurrences, errors=errors),
    )
    if gaps:
        result.record_gap("unresolved child environment name", len(gaps), source="not_measured")
    return result


def _measure_environment(
    context: AdapterContext, selected: list[str],
) -> tuple[list[EnvironmentFinding], list[str]]:
    try:
        sources = source_languages(context.root, selected, context.classes)
    except GateError as error:
        return [], [str(error).replace("cannot read shebang of ", "cannot read ", 1)]
    reader_for: Callable[[str | None], EnvironmentDriver] = partial(
        language_measurement, context.language_drivers, ADAPTER.name,
    )
    findings, errors = measure_languages(
        context.root, sources, driver_for=reader_for,
        missing=lambda _language, paths, error: [f"{path}: {error}" for path in paths],
    )
    return sorted(findings, key=lambda row: (row.path, row.line)), errors


ADAPTER = AdapterDescriptor(
    "env_surface",
    (),
    _env_surface_spec,
    _run_env_surface,
    runs_suite=False,
    judges_tests=True,
    judges_non_code=False,
    measures="tree",
    profile_rule=ProfileRule(0, "env_surface", required=True, coverage_priority=8),
    layer=Layer.INTERFACE,
    guidance=AdapterGuidance(
        principle=(
            "Give callers choices through arguments or flags. Let a child inherit the environment "
            "and make any changes for that child alone."
        ),
        fixes=(
            "Remove a private environment variable and its readers and writers.",
            "Pass a caller's choice directly as an argument or flag.",
            "For a variable another program requires, pass an explicit environment or run "
            "env NAME=VALUE COMMAND. Use env -u NAME COMMAND to remove only NAME.",
        ),
        refused=(
            "Inventing or renaming a private environment variable.",
            "Reading or writing the program's own environment, or copying it to build a child's.",
        ),
        limits=(
            'The shell analysis is static and does not cover eval, computed declare operands, '
            'or writes from printf -v.',
            'The Python reader follows direct local aliases and single module-level string '
            'constants; other dynamic names keep computed inventory behavior.',
            'A dynamic name blocks child-environment recognition wherever it can reach the '
            'names the pair is judged by.',
            'Shell parameter expansion ignores variables proved assigned before use in the same scope '
            'and Bash built-ins. An explicit printenv read still counts.',
        ),
    ),
    rules=CatalogRule.catalog(("python", "lisp", "bash"), "read", "write", "computed"),
)
