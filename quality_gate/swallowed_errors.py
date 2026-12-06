"""Collect swallowed-error findings from the registered language drivers."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from functools import partial

from . import policy, ratchet, static_findings
from .adapter_core import (
    AdapterContext,
    AdapterDescriptor,
    ProfileRule,
    adapter_selection,
    language_measurement,
    occurrence_spec,
)
from .comments import CommentDriver, CommentSource, ReadError
from .files import MeasurementUnavailableError, partition_languages, source_languages
from .gate_result import LINE_FIELD, PATH_FIELD, CheckResult
from .runner import remaining_budget
from .shell_syntax import parse_shell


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
            PATH_FIELD: self.path, LINE_FIELD: self.line, "language": self.language,
            "construct": self.construct,
        }

    def diagnostic(self) -> str:
        """Describe the discarded failure at the reported source location."""
        return f"{self.path}:{self.line}: {self.language}: {self.construct}"


def _measure(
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


def _swallowed_occurrence(row: Finding) -> static_findings.Occurrence:
    location = ratchet.Location(row.path, row.line, row.line)
    identity = (row.language, row.construct, row.signature)
    return static_findings.Occurrence(row.path, identity, (location,), dict(row.report()))


def _run_swallowed_errors(context: AdapterContext) -> CheckResult:
    driver_for: Callable[[str | None], CommentDriver[CommentSource, Finding]] = partial(
        language_measurement, context.language_drivers, "swallowed_errors",
    )
    _spec, start, selected, _classes = adapter_selection(context)
    languages = source_languages(context.root, selected, context.config, context.classes)
    source = CommentSource(context.root, parse_shell, remaining_budget, 30)
    findings, errors = _measure(source, languages, driver_for=driver_for)
    measurement: static_findings.SourceMeasurement = {"findings": [row.report() for row in findings]}
    problems = [error.text for error in errors]
    if context.check.baseline is None:
        problems.extend(map(Finding.diagnostic, findings))
        return static_findings.source_diagnostics(context, start, measurement, problems)
    return static_findings.source_occurrences(
        context,
        start,
        measurement,
        "swallowed-error",
        evidence=static_findings.SourceEvidence(rows=map(_swallowed_occurrence, findings), errors=problems),
    )



_swallowed_errors_spec = partial(occurrence_spec, metric_version="swallowed-errors/1")


ADAPTER = AdapterDescriptor(
    policy.AdapterName.SWALLOWED_ERRORS,
    ("baseline",),
    _swallowed_errors_spec,
    _run_swallowed_errors,
    runs_suite=False,
    measures="tree",
    profile_rule=ProfileRule(0, "swallowed_errors", required=True, coverage_priority=24, detector=True),
    default_direction="max",
    layer=policy.DETAIL_LAYER,
)
