"""Evaluate and report diagnostics gathered through the language registry."""
from __future__ import annotations

import sys
from .gate_result import TimedCheck
from .gate_result import RatchetRecord
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from pathlib import Path

from . import ratchet, static_findings
from .files import MeasurementUnavailableError, partition_languages, source_languages
from .gate_result import (
    AdapterContext, CheckResult, adapter_selection, load_check_baseline, finish_ratchet, tests_result,
)
from .policy import BaselineEntry, GateError


@dataclass(frozen=True)
class LintSpec:
    """Carry the interpreter, load directories and budget for a batch lint invocation."""
    load_path: tuple[str, ...]
    emacs: str
    budget_seconds: int


@dataclass(frozen=True, order=True)
class Diagnostic:
    """Preserve the tool rule, message and source location for a lint or type finding."""
    path: str
    line: int
    rule: str
    message: str


class LintToolError(GateError):
    """Describe tool execution or report failures with the affected file paths."""
    def __init__(self, tool: str, files: list[str], reason: str) -> None:
        super().__init__(f"{tool} for {', '.join(files)}: {reason}")


def occurrence(row: Diagnostic) -> static_findings.Occurrence:
    """Map a diagnostic to a stable occurrence keyed by tool rule and message."""
    return static_findings.Occurrence.from_line(row.path, row.line, (row.rule, row.message), asdict(row))


type DiagnosticDriver[Spec] = Callable[[Path, list[str], Spec], list[Diagnostic]]


def collect[Spec](
    root: Path, spec: Spec, sources: Mapping[str, str | None],
    driver_for: Callable[[str | None], DiagnosticDriver[Spec]],
) -> tuple[list[Diagnostic], dict[str, str]]:
    """Group selected sources by language and collect diagnostics or explicit unavailable reasons."""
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


def report(prefix: str, diagnostics: list[Diagnostic], unavailable: dict[str, str]) -> dict[str, object]:
    """Print diagnostics and prepare the corresponding structured measurement."""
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
    """Measure tool diagnostics and compare them with the configured lint baseline."""
    spec, start, selected, _ = adapter_selection(context)
    assert isinstance(spec, LintSpec)
    try:
        sources = source_languages(context.root, selected, context.config, context.classes)
        diagnostics, unavailable = collect(context.root, spec, sources, driver_for)
        entries = load_check_baseline(context.check)
    except GateError as error:
        return tests_result(
                   str(error),
                   source=TimedCheck(check=context.check, spec=spec, start=start, prefix=context.prefix))
    findings = static_findings.aggregate("lint", (occurrence(row) for row in diagnostics))
    return finish_ratchet(
        context.check,
        context.prefix,
        start,
        f"{len(diagnostics)} lint diagnostics measured",
        record=RatchetRecord(
            findings=findings,
            entries=entries,
            domain=_baseline_domain(entries, unavailable),
            measurement=report(context.prefix, diagnostics, unavailable),
        ),
    )
