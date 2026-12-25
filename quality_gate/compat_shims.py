"""Collect second names for definitions from the registered language drivers."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from functools import partial

from . import comments, static_findings, thresholds
from .json_input import JsonObject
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
from .comments import CommentDriver, CommentSource, ReadError
from .files import MeasurementUnavailableError, partition_languages
from .gate_result import CheckResult
from .runner import CheckDeadline
from .guidance import AdapterGuidance


@dataclass(frozen=True)
class Source(CommentSource):
    """Supply source readers with the checkout and Python import roots needed to resolve aliases."""
    python_import_roots: tuple[str, ...]


@dataclass(frozen=True)
class Finding:
    """Associate a retained compatibility alias with the backend declaration it forwards to."""
    path: str
    line: int
    alias: str
    target: str

    def report(self) -> dict[str, str | int]:
        """Emit the definition location and alias target used in the adapter report."""
        return asdict(self)

    def diagnostic(self) -> str:
        """Describe the alias at its source location for the human check output."""
        return f"{self.path}:{self.line}: {self.alias} aliases {self.target}"

    def unmeasured(self) -> ReadError:
        """Represent an unresolved target without claiming the alias was verified."""
        return ReadError(self.path, f"{self.diagnostic()}: target not measured (unresolved)")


def _measure(
    source: Source, languages: Mapping[str, str | None], *,
    driver_for: Callable[[str | None], CommentDriver[Source, Finding]],
) -> tuple[list[Finding], list[ReadError]]:
    """Read language-specific compatibility aliases and retain any files reported as unmeasured."""
    findings: list[Finding] = []
    errors: list[ReadError] = []
    for language, paths in partition_languages(languages).items():
        try:
            rows, failures = driver_for(language)(source, paths)
        except MeasurementUnavailableError as error:
            errors.extend(ReadError(path, f"{path}: {error}") for path in paths)
        else:
            findings += rows
            errors += failures
    findings.sort(key=lambda row: (row.path, row.line))
    errors.sort(key=lambda row: row.path)
    return findings, errors


def _shim_occurrence(row: Finding) -> static_findings.Occurrence:
    location = thresholds.Location(row.path, row.line, row.line)
    return static_findings.Occurrence(
        row.path, (row.alias, row.target), (location,), dict(row.report()),
        rule=f"{ADAPTER.name}/compat-shim",
    )


def _run_compat_shims(context: AdapterContext) -> CheckResult:
    driver_for: Callable[[str | None], comments.CommentDriver[Source, Finding]] = partial(
        language_measurement, context.language_drivers, ADAPTER.name,
    )
    run, _, languages = source_selection(context)
    source = Source(
        context.root, CheckDeadline.remaining, 30, context.config.python_import_roots,
    )
    findings, errors = _measure(source, languages, driver_for=driver_for)
    measurement: JsonObject = {"findings": [row.report() for row in findings]}
    return static_findings.source_occurrences(
        run,
        measurement,
        "compat-shim",
        evidence=static_findings.SourceEvidence(
            rows=map(_shim_occurrence, findings), errors=[error.text for error in errors],
        ),
    )


_compat_shims_spec = partial(occurrence_spec, metric_version="compat-shims/1")


ADAPTER = AdapterDescriptor(
    "compat_shims",
    (),
    _compat_shims_spec,
    _run_compat_shims,
    runs_suite=False,
    judges_tests=True,
    judges_non_code=False,
    measures="tree",
    profile_rule=ProfileRule(0, "compat_shims", required=True, coverage_priority=5),
    layer=Layer.INTERFACE,
    guidance=AdapterGuidance(
        principle="Keep one current contract and remove obsolete compatibility paths.",
        fixes=(
            "Delete the obsolete path and update callers to the current contract.",
            "For a necessary default, state the real reason it exists and enforce its contract.",
        ),
        refused=(
            "Keeping old behavior through a fallback, shim, alias or migration.",
            "Using compatibility as the rationale for a default.",
        ),
    ),
    rules=CatalogRule.catalog(("python", "lisp", "bash"), "compat-shim"),
)
