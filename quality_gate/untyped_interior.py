"""Measure untyped values outside a validated parser result."""
from __future__ import annotations

import sys
from collections.abc import Callable
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import TypedDict

from . import ratchet, static_findings
from .guidance import AdapterGuidance
from .adapter_core import (
    optional_driver,
    AdapterContext,
    AdapterDescriptor,
    ProfileRule,
    adapter_selection,
    language_measurement,
    CatalogRule,
)
from .files import partition_languages, source_languages
from .gate_result import CheckResult, CheckRun, measurement_payload
from .policy import GateError, Layer, ParsedSpec, PolicyTable, RawTable

_FAMILY = "untyped-interior"


@dataclass(frozen=True)
class _Policy:
    """Identify the fully qualified parser call targets to check."""
    sources: frozenset[str]


class _OccurrenceDetail(TypedDict):
    path: str
    line: int
    code: str
    expression: str
    message: str


@dataclass(frozen=True, order=True, kw_only=True)
class Finding:
    """Keep the expression and its stable identity with its source coordinates."""
    path: str
    line: int
    code: str
    expression: str
    identity: str

    def occurrence(self, key: str) -> static_findings.Occurrence:
        """Report the policy fields that control the occurrence."""
        message = f"{self.path}:{self.line}: {self.code}: {self.expression}"
        if self.code == "untyped-source":
            message += f": unvalidated data from {self.identity} listed in {key}.sources"
        else:
            message += f": untyped value from {self.identity}"
        return static_findings.Occurrence.from_line(
            self.path, self.line, (self.code, self.identity, self.expression),
            _OccurrenceDetail(
                path=self.path, line=self.line, code=self.code, expression=self.expression, message=message,
            ),
            rule=f"{ADAPTER.name}/{self.code}",
        )


type Driver = Callable[[Path, list[str], frozenset[str]], list[Finding]]


def _parse_spec(raw: RawTable, root: Path, path: Path, key: str) -> ParsedSpec:
    """Require parser targets and validate dotted call names."""
    table = PolicyTable(raw, path, key)
    sources = table.strings("sources")
    for index, source in enumerate(sources):
        parts = source.split(".")
        if len(parts) < 2 or not all(part.isidentifier() for part in parts):
            raise table.error(f"sources[{index}]", "a dotted Python function name", repr(source))
    return ParsedSpec(
        _Policy(frozenset(sources)), f"{_FAMILY}/1", ("static",), threshold=0,
    )


def _measure(
    context: AdapterContext, selected: list[str], spec: _Policy,
    driver_for: Callable[[str | None], Driver],
) -> list[Finding]:
    sources = source_languages(context.root, selected, context.classes)
    findings: list[Finding] = []
    for language, paths in partition_languages(sources).items():
        driver = optional_driver(driver_for, language)
        if driver is None:
            continue
        findings.extend(driver(context.root, sorted(paths), spec.sources))
    return sorted(findings)


def _finish(run: CheckRun, rows: list[Finding]) -> CheckResult:
    occurrences = [row.occurrence(f"checks.{run.check.id}") for row in rows]
    return run.judge(
        static_findings.aggregate(_FAMILY, occurrences), f"{len(rows)} untyped interior findings measured",
        measurement_payload({"findings": [item.detail for item in occurrences], "not_measured": []}),
    )


def _run(context: AdapterContext) -> CheckResult:
    """Measure selected Python modules against the threshold."""
    driver_for: Callable[[str | None], Driver] = partial(
        language_measurement, context.language_drivers, ADAPTER.name,
    )
    spec, run, selected, _ = adapter_selection(context)
    assert isinstance(spec, _Policy)
    try:
        rows = _measure(context, selected, spec, driver_for)
    except (GateError, OSError, SyntaxError, ValueError, RecursionError) as error:
        return run.failed(error)
    result = _finish(run, rows)
    for finding in result.findings:
        if isinstance(finding, ratchet.FindingResult) and finding.blocking and finding.measurement:
            print(f"{context.prefix}: {finding.measurement['message']}", file=sys.stderr)
    return result



ADAPTER = AdapterDescriptor(
    "untyped_interior",
    ("sources",),
    _parse_spec,
    _run,
    location_coverage="complete",
    runs_suite=False,
    judges_tests=False,
    judges_non_code=False,
    file_local=True,
    measures="tree",
    profile_rule=ProfileRule(0, "untyped_interior", required=True, coverage_priority=26),
    layer=Layer.INTERFACE,
    guidance=AdapterGuidance(
        principle=(
            "Validate untyped input at the boundary and carry a precise type through the implementation."
        ),
        fixes=(
            "Remove unnecessary untyped representations and conversions.",
            "Parse and validate external values once into an explicit type.",
            "Express internal records and contracts with precise field and value types.",
        ),
        refused=(
            "Passing unchecked untyped values through the implementation.",
            "Using a cast or alias to disguise an unvalidated shape.",
        ),
    ),
    rules=CatalogRule.catalog(("python",), "object-annotation", "untyped-source"),
)
