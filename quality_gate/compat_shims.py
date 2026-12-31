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
from .gate_result import CheckResult
from .runner import CheckDeadline
from .guidance import AdapterGuidance
from .run_state import inventory_scope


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
        return ReadError(
            self.path, f"{self.diagnostic()}: target not measured (unresolved)", unresolved=True,
        )


def _measure(
    source: Source, languages: Mapping[str, str | None], *,
    driver_for: Callable[[str | None], CommentDriver[Source, Finding]],
) -> tuple[list[Finding], list[ReadError]]:
    """Read language-specific compatibility aliases and retain any files reported as unmeasured."""
    findings, errors = comments.measure_languages(
        source, languages, driver_for=driver_for,
        missing=lambda _language, paths, error: ReadError.for_paths(paths, str(error)),
    )
    findings.sort(key=lambda row: (row.path, row.line))
    errors.sort(key=lambda row: row.path)
    return findings, errors


def _shim_occurrence(row: Finding) -> static_findings.Occurrence:
    location = thresholds.Location(row.path, row.line, row.line)
    return static_findings.Occurrence(
        row.path, (row.alias, row.target), (location,), dict(row.report()),
        rule=f"{ADAPTER.name}/compat-shim",
    )


def _texts(errors: list[ReadError], *, unresolved: bool) -> list[str]:
    return [error.text for error in errors if error.unresolved == unresolved]


def _run_compat_shims(context: AdapterContext) -> CheckResult:
    driver_for: Callable[[str | None], comments.CommentDriver[Source, Finding]] = partial(
        language_measurement, context.language_drivers, ADAPTER.name,
    )
    run, _, languages = source_selection(context)
    source = Source(
        context.root, CheckDeadline.remaining, 30, context.config.python_import_roots,
    )
    with inventory_scope(context.root, context.inventory_files):
        findings, errors = _measure(source, languages, driver_for=driver_for)
    not_measured = _texts(errors, unresolved=True)
    measurement: JsonObject = {
        "findings": [row.report() for row in findings],
        "not_measured": not_measured,
    }
    result = static_findings.source_occurrences(
        run,
        measurement,
        "compat-shim",
        evidence=static_findings.SourceEvidence(
            rows=map(_shim_occurrence, findings), errors=_texts(errors, unresolved=False),
        ),
    )
    if not_measured:
        result.record_gap("unresolved target", len(not_measured), source="not_measured")
        if result.is_satisfied():
            result.reason = "\n".join(not_measured)
            result.outcome = "unsupported"
            result.satisfied = False
    return result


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
        limits=(
            'A target whose name binding cannot be read is listed in measurement.not_measured '
            'and named there.',
            'A resolved symbol defined outside the measured files passes as external.',
            'Python assignments of computed values and type expressions such as unions '
            'and subscripted generics are outside the alias rule.',
        ),
    ),
    rules=CatalogRule.catalog(("python", "lisp", "bash"), "compat-shim"),
)
