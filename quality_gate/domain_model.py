"""Find recurring parameter sets and primitive-heavy signatures."""
from __future__ import annotations

import sys
from collections import defaultdict
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from functools import partial
from pathlib import Path
from typing import TypedDict

from . import comments, policy, static_findings
from .adapter_core import AdapterContext, AdapterDescriptor, adapter_selection, language_measurement
from .comments import CommentDriver, CommentSource, ReadError
from .files import MeasurementUnavailableError, partition_languages, source_languages
from .gate_result import (
    PATH_FIELD,
    CheckResult,
    check_result,
    ratchet_error,
    measurement_payload,
)
from .policy import GateError, ParsedSpec, RawTable
from .ratchet import Location
from .runner import remaining_budget
from .shell_syntax import parse_shell

DATA_CLUMP = "data_clump"
PRIMITIVE_HEAVY_SIGNATURE = "primitive_heavy_signature"


@dataclass(frozen=True, order=True)
class Function:
    """Locate a callable so signature findings can name every participating definition."""
    path: str
    line: int
    name: str


@dataclass(frozen=True)
class Signature:
    """Capture the parameter vocabulary and primitive-type evidence for a callable."""
    function: Function
    parameters: tuple[str, ...]
    primitive_heavy: bool = False


class _FindingReport(TypedDict):
    kind: str
    subject: str
    message: str
    parameters: list[str]
    functions: list[dict[str, str | int]]
    locations: list[RawTable]


@dataclass(frozen=True)
class _Finding:
    """Record the shared parameter contract and the functions that repeat it."""
    kind: str
    parameters: tuple[str, ...]
    functions: tuple[Function, ...]

    def to_json(self) -> _FindingReport:
        """Serialize the repeated parameter group with the locations of its participating functions."""
        parameters = ", ".join(self.parameters)
        sites = ", ".join(f"{fn.path}:{fn.line} {fn.name}" for fn in self.functions)
        label = self.kind.replace("_", " ")
        first = self.functions[0]
        return _FindingReport(
            kind=self.kind,
            subject=parameters if self.kind == DATA_CLUMP else f"{first.path}:{first.name}",
            message=f"{label} ({parameters}): {sites}",
            parameters=list(self.parameters),
            functions=[asdict(fn) for fn in self.functions],
            locations=[Location(fn.path, fn.line, fn.line).to_json() for fn in self.functions],
        )


def _data_clumps(signatures: list[Signature]) -> list[_Finding]:
    groups: dict[tuple[str, ...], list[Function]] = defaultdict(list)
    for signature in signatures:
        names = tuple(sorted(set(signature.parameters)))
        if len(names) >= 3:
            groups[names].append(signature.function)
    return [
        _Finding(DATA_CLUMP, names, tuple(sorted(functions)))
        for names, functions in sorted(groups.items()) if len(functions) >= 3
    ]


def _findings(signatures: list[Signature]) -> list[_Finding]:
    signatures.sort(key=lambda signature: signature.function)
    return [
        *_data_clumps(signatures),
        *(_Finding(PRIMITIVE_HEAVY_SIGNATURE, signature.parameters, (signature.function,))
          for signature in signatures if signature.primitive_heavy),
    ]


def _measure(
    source: CommentSource,
    languages: Mapping[str, str | None],
    *,
    driver_for: Callable[[str | None], CommentDriver[CommentSource, Signature]],
) -> tuple[list[_Finding], list[static_findings.UnavailableSource], list[ReadError]]:
    """Gather supported language signatures and detect repeated primitive parameter groups."""
    signatures: list[Signature] = []
    unavailable: list[static_findings.UnavailableSource] = []
    errors: list[ReadError] = []
    for language, paths in partition_languages(languages).items():
        try:
            driver = driver_for(language)
        except MeasurementUnavailableError as error:
            unavailable.extend(
                static_findings.UnavailableSource(path=path, reason=str(error)) for path in paths
            )
        else:
            rows, failures = driver(source, paths)
            signatures.extend(rows)
            errors.extend(failures)
    return _findings(signatures), sorted(unavailable, key=lambda row: row[PATH_FIELD]), errors


def _run_domain_model(context: AdapterContext) -> CheckResult:
    driver_for: Callable[[str | None], comments.CommentDriver[comments.CommentSource, Signature]] = partial(
        language_measurement, context.language_drivers, "domain_model",
    )
    _spec, start, selected, _classes = adapter_selection(context)
    source = comments.CommentSource(context.root, parse_shell, remaining_budget, "emacs", 30)
    languages = source_languages(context.root, selected, context.config, context.classes)
    findings, unavailable, errors = _measure(source, languages, driver_for=driver_for)
    if errors:
        return ratchet_error(context.check, start, context.prefix, GateError("\n".join(
            error.text for error in errors
        )))
    rows: list[RawTable] = [dict(finding.to_json()) for finding in findings]
    counts = dict.fromkeys((DATA_CLUMP, PRIMITIVE_HEAVY_SIGNATURE), 0)
    for finding, row in zip(findings, rows, strict=True):
        counts[finding.kind] += 1
        print(f"{context.prefix}: {row['message']}", file=sys.stderr)
    measurement = {"counts": counts, "not_measured": unavailable}
    outcome, reason = ("fail", f"{len(rows)} domain model findings") if rows else ("pass", None)
    return check_result(
        context.check, start, outcome, findings=rows,
        measurement=measurement_payload(measurement), reason=reason,
    )



def _domain_model_spec(_raw: RawTable, _root: Path, _path: Path, _key: str) -> ParsedSpec:
    return ParsedSpec(None, "domain-model/1", ("static",))



ADAPTER = AdapterDescriptor(
    "domain_model",
    (),
    _domain_model_spec,
    _run_domain_model,
    location_coverage="complete",
    runs_suite=False,
    measures="tree",
    layer=policy.SHAPE_LAYER,
)
