"""Configure and ratchet uses of untyped data outside declared boundary modules."""
from __future__ import annotations

import sys
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import TypedDict

from . import policy, ratchet, static_findings
from .adapter_core import (
    AdapterContext,
    AdapterDescriptor,
    adapter_selection,
    language_measurement,
)
from .files import MeasurementUnavailableError, partition_languages, source_languages
from .gate_result import (
    measurement_payload,
    CheckResult,
    RatchetRecord,
    finish_ratchet,
    load_check_baseline,
    ratchet_error,
)
from .policy import (
    BaselineEntry,
    GateError,
    ParsedSpec,
    RawTable,
    baseline_path,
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
    for index, filename in enumerate(boundary):
        validate_exact_path(path, f"{key}.boundary[{index}]", filename)
    for index, source in enumerate(sources):
        _validate_source(path, f"{key}.sources[{index}]", source)
    return ParsedSpec(
        _Policy(frozenset(boundary), frozenset(sources)), f"{_FAMILY}/1", ("static",),
        threshold=0, baseline=baseline_path(raw, root, path, key),
    )


def _measure(
    context: AdapterContext, selected: list[str], spec: _Policy,
    driver_for: Callable[[str | None], Driver],
) -> tuple[list[Finding], dict[str, str]]:
    sources = source_languages(context.root, selected, context.config, context.classes)
    findings: list[Finding] = []
    unavailable: dict[str, str] = {}
    for language, paths in partition_languages(sources).items():
        try:
            driver = driver_for(language)
        except MeasurementUnavailableError as error:
            unavailable |= dict.fromkeys(paths, str(error))
            continue
        interior = sorted(set(paths) - spec.boundary)
        if interior:
            findings.extend(driver(context.root, interior, spec.sources))
    return sorted(findings), unavailable


def _domain(entries: Iterable[BaselineEntry], unavailable: dict[str, str]) -> ratchet.Domain:
    if not unavailable:
        return ratchet.Domain.all()
    return ratchet.Domain.of_subjects(tuple(
        entry.subject for entry in entries if entry.subject.rpartition(":")[0] not in unavailable
    ))


def _report_unavailable(prefix: str, unavailable: dict[str, str]) -> list[static_findings.UnavailableSource]:
    for reason in sorted(set(unavailable.values())):
        print(f"{prefix}: {reason}", file=sys.stderr)
    return [
        static_findings.UnavailableSource(path=path, reason=reason)
        for path, reason in sorted(unavailable.items())
    ]


def _finish(
    context: AdapterContext, start: float, rows: list[Finding],
    unavailable: dict[str, str], entries: list[BaselineEntry],
) -> CheckResult:
    occurrences = [row.occurrence(f"checks.{context.check.id}") for row in rows]
    return finish_ratchet(
        context.check, context.prefix, start, f"{len(rows)} untyped interior findings measured",
        record=RatchetRecord(
            findings=static_findings.aggregate(_FAMILY, occurrences),
            entries=entries,
            domain=_domain(entries, unavailable),
            measurement=measurement_payload({
                "findings": [item.detail for item in occurrences],
                "not_measured": _report_unavailable(context.prefix, unavailable),
            }),
        ),
    )


def _run(context: AdapterContext) -> CheckResult:
    """Measure selected Python modules and apply the ordinary source occurrence baseline."""
    driver_for: Callable[[str | None], Driver] = partial(
        language_measurement, context.language_drivers, "untyped_interior",
    )
    spec, start, selected, _ = adapter_selection(context)
    assert isinstance(spec, _Policy)
    try:
        rows, unavailable = _measure(context, selected, spec, driver_for)
        entries = load_check_baseline(context.check)
    except (GateError, OSError, SyntaxError, ValueError, RecursionError) as error:
        return ratchet_error(context.check, start, context.prefix, error)
    result = _finish(context, start, rows, unavailable, entries)
    for finding in result.findings:
        if isinstance(finding, ratchet.FindingResult) and finding.blocking and finding.measurement:
            print(f"{context.prefix}: {finding.measurement['message']}", file=sys.stderr)
    return result



ADAPTER = AdapterDescriptor(
    policy.AdapterName.UNTYPED_INTERIOR,
    ("boundary", "sources", "baseline"),
    _parse_spec,
    _run,
    location_coverage="complete",
    default_direction="max",
    runs_suite=False,
    measures="tree",
    layer=policy.INTERFACE_LAYER,
)
