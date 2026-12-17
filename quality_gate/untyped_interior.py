"""Configure and ratchet uses of untyped data outside declared boundary modules."""
from __future__ import annotations

import sys
from collections.abc import Callable
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import TypedDict

from . import policy, ratchet, static_findings
from .guidance import AdapterGuidance
from .adapter_core import (
    CatalogRule,
    optional_driver,
    AdapterContext,
    AdapterDescriptor,
    ProfileRule,
    adapter_selection,
    language_measurement,
)
from .files import partition_languages, source_languages
from .gate_result import (
    measurement_payload,
    CheckResult,
    RatchetRecord,
    finish_ratchet,
    ratchet_error,
)
from .policy import (
    GateError,
    ParsedSpec,
    RawTable,
    config_error,
    string_list,
    validate_exact_path,
)

_FAMILY = "untyped-interior"


@dataclass(frozen=True)
class _Policy:
    """Identify boundary files and the fully qualified call targets to check."""
    boundary: frozenset[str]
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
        message = (
            f"{self.path}:{self.line}: {self.code}: {self.expression} outside {key}.boundary"
        )
        if self.code == "untyped-source":
            message += f" (source {self.identity} listed in {key}.sources)"
        return static_findings.Occurrence.from_line(
            self.path, self.line, (self.code, self.identity, self.expression),
            _OccurrenceDetail(
                path=self.path, line=self.line, code=self.code, expression=self.expression, message=message,
            ),
            rule=f"{ADAPTER.name}/{self.code}",
        )


type Driver = Callable[[Path, list[str], frozenset[str]], list[Finding]]


def _validate_source(path: Path, key: str, source: str) -> None:
    parts = source.split(".")
    if len(parts) < 2 or not all(part.isidentifier() for part in parts):
        raise config_error(path, key, "a dotted Python function name", repr(source))


def _parse_spec(raw: RawTable, root: Path, path: Path, key: str) -> ParsedSpec:
    """Require both policy lists and validate exact paths and dotted call targets."""
    boundary = string_list(raw, "boundary", path, f"{key}.boundary")
    sources = string_list(raw, "sources", path, f"{key}.sources")
    allowances = []
    for index, filename in enumerate(boundary):
        validate_exact_path(path, f"{key}.boundary[{index}]", filename)
        allowances.append(policy.Allowance(
            "untyped-boundary", f"{key}.boundary", filename, paths=(filename,),
        ))
    for index, source in enumerate(sources):
        _validate_source(path, f"{key}.sources[{index}]", source)
    return ParsedSpec(
        _Policy(frozenset(boundary), frozenset(sources)), f"{_FAMILY}/1", ("static",),
        threshold=0, allowances=tuple(allowances),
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
        interior = sorted(set(paths) - spec.boundary)
        if interior:
            findings.extend(driver(context.root, interior, spec.sources))
    return sorted(findings)


def _finish(
    context: AdapterContext, start: float, rows: list[Finding],
) -> CheckResult:
    occurrences = [row.occurrence(f"checks.{context.check.id}") for row in rows]
    return finish_ratchet(
        context.check, context.prefix, start, f"{len(rows)} untyped interior findings measured",
        record=RatchetRecord(
            findings=static_findings.aggregate(_FAMILY, occurrences),
            measurement=measurement_payload({
                "findings": [item.detail for item in occurrences],
                "not_measured": [],
            }),
        ),
    )


def _run(context: AdapterContext) -> CheckResult:
    """Measure selected Python modules against the threshold."""
    driver_for: Callable[[str | None], Driver] = partial(
        language_measurement, context.language_drivers, ADAPTER.name,
    )
    spec, start, selected, _ = adapter_selection(context)
    assert isinstance(spec, _Policy)
    try:
        rows = _measure(context, selected, spec, driver_for)
    except (GateError, OSError, SyntaxError, ValueError, RecursionError) as error:
        return ratchet_error(context.check, start, context.prefix, error)
    result = _finish(context, start, rows)
    for finding in result.findings:
        if isinstance(finding, ratchet.FindingResult) and finding.blocking and finding.measurement:
            print(f"{context.prefix}: {finding.measurement['message']}", file=sys.stderr)
    return result



ADAPTER = AdapterDescriptor(
    "untyped_interior",
    ("boundary", "sources"),
    _parse_spec,
    _run,
    location_coverage="complete",
    runs_suite=False,
    judges_tests=False,
    judges_non_code=False,
    file_local=True,
    measures="tree",
    profile_rule=ProfileRule(0, "untyped_interior", required=True, coverage_priority=26),
    layer=policy.INTERFACE_LAYER,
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
    rules=(
        CatalogRule('object-annotation', ('python',)), CatalogRule('untyped-source', ('python',)),
    ),
)
