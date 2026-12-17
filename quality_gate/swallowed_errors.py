"""Collect swallowed-error findings from the registered language drivers."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from functools import partial

from . import policy, ratchet, static_findings
from .adapter_core import (
    CatalogRule,
    AdapterContext,
    AdapterDescriptor,
    ProfileRule,
    language_measurement,
    occurrence_spec,
    source_selection,
)
from .comments import CommentDriver, CommentSource, ReadError
from .files import MeasurementUnavailableError, partition_languages
from .gate_result import LINE_FIELD, PATH_FIELD, CheckResult
from .runner import remaining_budget
from .guidance import AdapterGuidance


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
    return static_findings.Occurrence(
        row.path, identity, (location,), dict(row.report()), rule=f"{ADAPTER.name}/swallowed-error",
    )


def _run_swallowed_errors(context: AdapterContext) -> CheckResult:
    driver_for: Callable[[str | None], CommentDriver[CommentSource, Finding]] = partial(
        language_measurement, context.language_drivers, ADAPTER.name,
    )
    start, _, languages = source_selection(context)
    source = CommentSource(context.root, remaining_budget, 30)
    findings, errors = _measure(source, languages, driver_for=driver_for)
    measurement: static_findings.SourceMeasurement = {"findings": [row.report() for row in findings]}
    result = static_findings.source_occurrences(
        context,
        start,
        measurement,
        "swallowed-error",
        evidence=static_findings.SourceEvidence(
            rows=map(_swallowed_occurrence, findings), errors=[error.text for error in errors],
        ),
    )
    if result.outcome == "fail":
        result.reason = "\n".join(
            f"{row.path}:{row.line}: {row.language}: {row.construct}" for row in findings
        )
    return result


_swallowed_errors_spec = partial(occurrence_spec, metric_version="swallowed-errors/1")


ADAPTER = AdapterDescriptor(
    "swallowed_errors",
    (),
    _swallowed_errors_spec,
    _run_swallowed_errors,
    runs_suite=False,
    judges_tests=True,
    judges_non_code=False,
    file_local=True,
    measures="tree",
    profile_rule=ProfileRule(0, "swallowed_errors", required=True, coverage_priority=24),
    layer=policy.DETAIL_LAYER,
    guidance=AdapterGuidance(
        principle=(
            "Make missing or invalid inputs explicit failures and exercise deliberate degraded behavior."
        ),
        fixes=(
            "Remove an unnecessary catch or fallback so the original error reaches its owner.",
            "Report what failed, the offending input and the expected and actual values.",
            "If degraded operation is required, report that mode and test it.",
        ),
        refused=(
            "Catching broadly to return an empty or default result.",
            "Continuing silently after a required operation fails.",
        ),
    ),
    rules=(
        CatalogRule('swallowed-error', ('python', 'lisp', 'bash')),
    ),
)
