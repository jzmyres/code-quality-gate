"""Collect second names for definitions from the registered language drivers."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from functools import partial
from pathlib import Path

from . import comments, policy, ratchet, static_findings
from .adapter_core import (
    AdapterContext,
    AdapterDescriptor,
    adapter_selection,
    language_measurement,
    occurrence_spec,
)
from .comments import CommentDriver, CommentSource, ReadError
from .files import MeasurementUnavailableError, partition_languages, source_languages
from .gate_result import LINE_FIELD, PATH_FIELD, TARGET_FIELD, CheckResult
from .runner import remaining_budget
from .shell_syntax import parse_shell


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
        return {PATH_FIELD: self.path, LINE_FIELD: self.line, "alias": self.alias, TARGET_FIELD: self.target}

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


def _compat_shims_spec(raw: policy.RawTable, root: Path, path: Path, key: str) -> policy.ParsedSpec:
    return occurrence_spec(raw, root, path, key, metric_version="compat-shims/1")


def _shim_occurrence(row: Finding) -> static_findings.Occurrence:
    location = ratchet.Location(row.path, row.line, row.line)
    return static_findings.Occurrence(row.path, (row.alias, row.target), (location,), dict(row.report()))


def _run_compat_shims(context: AdapterContext) -> CheckResult:
    driver_for: Callable[[str | None], comments.CommentDriver[Source, Finding]] = partial(
        language_measurement, context.language_drivers, "compat_shims",
    )
    _spec, start, selected, _classes = adapter_selection(context)
    languages = source_languages(context.root, selected, context.config, context.classes)
    source = Source(
        context.root, parse_shell, remaining_budget, "emacs", 30, context.config.python_import_roots,
    )
    findings, errors = _measure(source, languages, driver_for=driver_for)
    return _shim_result(context, start, findings, errors)


def _shim_result(
    context: AdapterContext, start: float, findings: list[Finding],
    errors: list[comments.ReadError],
) -> CheckResult:
    measurement: static_findings.SourceMeasurement = {"findings": [row.report() for row in findings]}
    if errors or context.check.baseline is None:
        return static_findings.source_diagnostics(
            context, start, measurement, _shim_problems(findings, errors),
        )
    return static_findings.source_occurrences(
        context,
        start,
        measurement,
        "compat-shim",
        evidence=static_findings.SourceEvidence(rows=map(_shim_occurrence, findings), errors=[]),
    )


def _shim_problems(
    findings: list[Finding], errors: list[comments.ReadError],
) -> list[str]:
    return [error.text for error in errors] + [row.diagnostic() for row in findings]



ADAPTER = AdapterDescriptor(
    policy.AdapterName.COMPAT_SHIMS,
    ("baseline",),
    _compat_shims_spec,
    _run_compat_shims,
    runs_suite=False,
    measures="tree",
    default_direction="max",
    layer=policy.INTERFACE_LAYER,
)
