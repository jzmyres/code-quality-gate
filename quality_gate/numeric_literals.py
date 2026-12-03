"""Report numeric literals that lack a named definition or policy exception."""
from __future__ import annotations

from dataclasses import dataclass, replace
from pathlib import Path

from . import policy, static_findings
from .ratchet import Location
from .adapter_core import AdapterContext, AdapterDescriptor, adapter_selection, language_measurement
from .comments import CommentDriver, CommentSource, ReadError
from .files import MeasurementUnavailableError, partition_languages, source_languages
from .gate_result import LINE_FIELD, PATH_FIELD, CheckResult
from .runner import remaining_budget
from .shell_syntax import parse_shell


type Number = int | float | complex
_IDENTITY_VALUES = frozenset({0, 1, -1})


@dataclass(frozen=True)
class Finding:
    """Retain the spelling, value and source location of a numeric literal."""

    path: str
    line: int
    language: str
    literal: str
    value: Number

    def report(self) -> dict[str, str | int]:
        """Serialize the finding's subject, message and source location."""
        return {
            PATH_FIELD: self.path, LINE_FIELD: self.line, "language": self.language, "literal": self.literal,
            "subject": self.subject, "message": self.message,
        }

    @property
    def subject(self) -> str:
        """Identify the spelling at its source line."""
        return f"{self.path}:{self.line}:{self.literal}"

    @property
    def message(self) -> str:
        """Explain why the literal was reported."""
        return f"{self.literal} is neither a named constant's value nor an identity or allowed value"


@dataclass(frozen=True)
class _Spec:
    allowed_values: frozenset[int | float]


def _numeric_literals_spec(raw: policy.RawTable, _root: Path, path: Path, key: str) -> policy.ParsedSpec:
    values = raw.get("allowed_values", [])
    if not isinstance(values, list):
        raise policy.config_error(path, f"{key}.allowed_values", "a list of numbers", policy.describe(values))
    allowed: set[int | float] = set()
    for index, value in enumerate(values):
        if type(value) not in (int, float):
            item = f"{key}.allowed_values[{index}]"
            raise policy.config_error(path, item, "a number", policy.describe(value))
        allowed.add(value)
    ceiling = policy.zero_ceiling_spec(raw, path, key, "numeric-literals/1")
    return replace(ceiling, spec=_Spec(frozenset(allowed)))


def _measure(
    context: AdapterContext, selected: list[str], spec: _Spec,
) -> tuple[list[Finding], list[ReadError]]:
    languages = source_languages(context.root, selected, context.config, context.classes)
    source = CommentSource(context.root, parse_shell, remaining_budget, "emacs", 30)
    findings: list[Finding] = []
    errors: list[ReadError] = []
    for language, paths in partition_languages(languages).items():
        rows, failures = _measure_language(context, source, language, paths)
        findings.extend(rows)
        errors.extend(failures)
    exempt = _IDENTITY_VALUES | spec.allowed_values
    rows = sorted(
        (row for row in findings if row.value not in exempt), key=lambda row: (row.path, row.line),
    )
    return rows, sorted(errors, key=lambda error: error.path)


def _run_numeric_literals(context: AdapterContext) -> CheckResult:
    spec, start, selected, _classes = adapter_selection(context)
    assert isinstance(spec, _Spec)
    rows, errors = _measure(context, selected, spec)
    problems = [error.text for error in errors]
    problems.extend(f"{row.subject}: {row.message}" for row in rows)
    measurement: static_findings.SourceMeasurement = {"findings": [row.report() for row in rows]}
    result = static_findings.source_diagnostics(context, start, measurement, problems)
    result.findings = [
        {**row.report(), "locations": [Location(row.path, row.line, row.line).to_json()]}
        for row in rows
    ]
    return result


def _measure_language(
    context: AdapterContext, source: CommentSource, language: str | None, paths: list[str],
) -> tuple[list[Finding], list[ReadError]]:
    try:
        driver: CommentDriver[CommentSource, Finding] = language_measurement(
            context.language_drivers, "numeric_literals", language,
        )
    except MeasurementUnavailableError as error:
        return [], [ReadError(path, f"{path}: {error}") for path in paths]
    return driver(source, paths)


ADAPTER = AdapterDescriptor(
    policy.AdapterName.NUMERIC_LITERALS,
    ("allowed_values",),
    _numeric_literals_spec,
    _run_numeric_literals,
    runs_suite=False,
    measures="tree",
    location_coverage="complete",
    default_direction="max",
    layer=policy.DETAIL_LAYER,
)
