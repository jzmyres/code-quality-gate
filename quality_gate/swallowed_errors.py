"""Collect swallowed-error findings from the registered language drivers."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from functools import partial

from . import static_findings, thresholds
from .json_input import JsonObject, JsonValue
from .policy import Layer
from .adapter_core import (
    AdapterContext,
    AdapterDescriptor,
    ProfileRule,
    language_measurement,
    source_selection,
    CatalogRule,
    occurrence_spec,
)
from .comments import CommentDriver, CommentSource, ReadError, measure_languages
from .gate_result import CheckResult, ResultField
from .runner import CheckDeadline
from .guidance import AdapterGuidance


@dataclass(frozen=True)
class Finding:
    """Describe a source construct that drops an exception or command failure."""
    path: str
    line: int
    language: str
    construct: str
    signature: str

    def report(self) -> JsonObject:
        """Serialize the location, language and construct used by the check diagnostics."""
        return {
            ResultField.PATH: self.path, ResultField.LINE: self.line, "language": self.language,
            "construct": self.construct,
        }


def _measure(
    source: CommentSource, languages: Mapping[str, str | None],
    *, driver_for: Callable[[str | None], CommentDriver[CommentSource, Finding]],
) -> tuple[list[Finding], list[ReadError]]:
    """Collect discarded-failure evidence from the language drivers and retain reader errors."""
    findings, errors = measure_languages(
        source, languages, driver_for=driver_for,
        missing=lambda _language, paths, error: ReadError.for_paths(paths, str(error)),
    )
    return sorted(findings, key=lambda row: (row.path, row.line)), sorted(errors, key=lambda row: row.path)


def _swallowed_occurrence(row: Finding) -> static_findings.Occurrence:
    location = thresholds.Location(row.path, row.line, row.line)
    identity = (row.language, row.construct, row.signature)
    return static_findings.Occurrence(
        row.path, identity, (location,), dict(row.report()), rule=f"{ADAPTER.name}/swallowed-error",
    )


def _run_swallowed_errors(context: AdapterContext) -> CheckResult:
    driver_for: Callable[[str | None], CommentDriver[CommentSource, Finding]] = partial(
        language_measurement, context.language_drivers, ADAPTER.name,
    )
    run, _, languages = source_selection(context)
    source = CommentSource(context.root, CheckDeadline.remaining, 30)
    findings, errors = _measure(source, languages, driver_for=driver_for)
    reported: list[JsonValue] = []
    rows: list[static_findings.Occurrence] = []
    reasons: list[str] = []
    for row in findings:
        reported.append(row.report())
        rows.append(_swallowed_occurrence(row))
        reasons.append(f"{row.path}:{row.line}: {row.language}: {row.construct}")
    measurement: JsonObject = {"findings": reported}
    result = static_findings.source_occurrences(
        run,
        measurement,
        "swallowed-error",
        evidence=static_findings.SourceEvidence(
            rows=rows, errors=[error.text for error in errors],
        ),
    )
    if result.outcome == "fail" and findings:
        result.reason = "\n".join(reasons)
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
    layer=Layer.DETAIL,
    guidance=AdapterGuidance(
        principle=(
            "Make missing or invalid inputs explicit failures and exercise deliberate degraded behavior."
        ),
        fixes=(
            "Remove an unnecessary catch or fallback so the original error reaches its owner.",
            "Remove the empty default or handle the remaining values.",
            "Report what failed, the offending input and the expected and actual values.",
            "If degraded operation is required, report that mode and test it.",
        ),
        refused=(
            "Catching broadly to return an empty or default result.",
            "Continuing silently after a required operation fails.",
        ),
        limits=(
            'A shell fallback that is not a literal simple command is unmeasurable and fails '
            'with its location.',
            'A language without a swallowed-error reader is not measured by this check.',
            'Empty defaults are checked for Python match statements only; an empty Python else '
            'waits for ruff RUF047 to leave preview, Bash *) branches are omitted because '
            'fall-through (;&) can change the exit status, and Emacs Lisp cond and pcase are '
            'expressions where (t nil) states the value.',
        ),
    ),
    rules=CatalogRule.catalog(("python", "lisp", "bash"), "swallowed-error"),
)
