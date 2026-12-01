"""Evaluate and report diagnostics gathered through the language registry."""
from __future__ import annotations

import sys
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from pathlib import Path

from . import ratchet, static_findings
from .files import MeasurementUnavailableError, partition_languages, source_languages
from .gate_result import (
    AdapterContext, CheckResult, _adapter_selection, _baseline_entries, _finish_ratchet, _tests_result,
)
from .policy import BaselineEntry, GateError


@dataclass(frozen=True)
class LintSpec:
    load_path: tuple[str, ...]
    emacs: str
    budget_seconds: int


@dataclass(frozen=True, order=True)
class Diagnostic:
    path: str
    line: int
    rule: str
    message: str


class LintToolError(GateError):
    def __init__(self, tool: str, files: list[str], reason: str) -> None:
        super().__init__(f"{tool} for {', '.join(files)}: {reason}")


def _occurrence(row: Diagnostic) -> static_findings.Occurrence:
    location = ratchet.Location(row.path, row.line, row.line)
    return static_findings.Occurrence(row.path, (row.rule, row.message), (location,), asdict(row))


type DiagnosticDriver[Spec] = Callable[[Path, list[str], Spec], list[Diagnostic]]


def _collect[Spec](
    root: Path, spec: Spec, sources: Mapping[str, str | None],
    driver_for: Callable[[str | None], DiagnosticDriver[Spec]],
) -> tuple[list[Diagnostic], dict[str, str]]:
    diagnostics: list[Diagnostic] = []
    unavailable: dict[str, str] = {}
    for language, paths in partition_languages(sources).items():
        try:
            driver = driver_for(language)
        except MeasurementUnavailableError as error:
            unavailable.update(dict.fromkeys(paths, str(error)))
        else:
            diagnostics.extend(driver(root, paths, spec))
    return sorted(diagnostics), unavailable


def _report(prefix: str, diagnostics: list[Diagnostic], unavailable: dict[str, str]) -> dict[str, object]:
    for row in diagnostics:
        print(f"{prefix}: {row.path}:{row.line}: {row.rule}: {row.message}", file=sys.stderr)
    for reason in sorted(set(unavailable.values())):
        print(f"{prefix}: {reason}", file=sys.stderr)
    return {
        "diagnostics": [asdict(row) for row in diagnostics],
        "not_measured": [
            {"path": path, "reason": reason} for path, reason in sorted(unavailable.items())
        ],
    }


def _baseline_domain(entries: list[BaselineEntry], unavailable: dict[str, str]) -> ratchet.Domain:
    if not unavailable:
        return ratchet.Domain.all()
    return ratchet.Domain.of_subjects(tuple(
        entry.subject for entry in entries if entry.subject.rpartition(":lint/")[0] not in unavailable
    ))


def run(
    context: AdapterContext, *, driver_for: Callable[[str | None], DiagnosticDriver[LintSpec]],
) -> CheckResult:
    spec, start, selected, _ = _adapter_selection(context)
    assert isinstance(spec, LintSpec)
    try:
        sources = source_languages(context.root, selected, context.config, context.classes)
        diagnostics, unavailable = _collect(context.root, spec, sources, driver_for)
        entries = _baseline_entries(context.check)
    except GateError as error:
        return _tests_result(context.check, spec, start, context.prefix, str(error))
    findings = static_findings.aggregate("lint", (_occurrence(row) for row in diagnostics))
    return _finish_ratchet(
        context.check, findings, entries, context.prefix, start, _baseline_domain(entries, unavailable),
        f"{len(diagnostics)} lint diagnostics measured",
        measurement=_report(context.prefix, diagnostics, unavailable),
    )
