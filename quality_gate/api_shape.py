"""Measure the source boundaries exposed to other files in a repository."""
from __future__ import annotations

import re
import sys
from collections.abc import Callable
from dataclasses import asdict, dataclass
from functools import partial
from pathlib import Path

from . import policy, static_findings
from .guidance import AdapterGuidance
from .adapter_core import (
    CatalogRule,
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
    Measurement,
    RatchetRecord,
    finish_ratchet,
    ratchet_error,
)
from .policy import GateError, ParsedSpec, RawTable, zero_ceiling_spec

_STOP_WORDS = frozenset("return returns the a an of for to and".split())
_CASE_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")


def placeholder_docstring(name: str, docstring: str | None) -> bool:
    """Identify docstrings whose informative words are drawn entirely from the definition name."""
    if docstring is None:
        return False
    words = set(re.findall(r"[^\W_]+", docstring.lower())) - _STOP_WORDS
    names = set(re.findall(r"[^\W_]+", _CASE_BOUNDARY.sub(" ", name).lower()))
    return words <= names


@dataclass(frozen=True, kw_only=True)
class ApiSources:
    """Carry the repository context and the files where findings may be reported."""

    root: Path
    paths: list[str]
    selected: frozenset[str]
    entry_files: frozenset[str]
    tests: frozenset[str]
    import_roots: tuple[str, ...]
    error_root: str


@dataclass(frozen=True, order=True)
class ApiFinding:
    """Locate an interface violation at its definition or its cross-file reference."""

    path: str
    line: int
    name: str
    rule: str
    message: str


type ApiDriver = Callable[[ApiSources], list[ApiFinding]]


def _collect(
    context: AdapterContext, selected: list[str], driver_for: Callable[[str | None], ApiDriver],
) -> list[ApiFinding]:
    config = context.config
    assert config.error_root is not None
    files = source_languages(context.root, context.inventory_files, context.classes)
    entry_files = frozenset(path for module in config.modules.values() for path in module.entry_points)
    active = frozenset(selected)
    findings: list[ApiFinding] = []
    for language, paths in partition_languages(files).items():
        if not active.intersection(paths):
            continue
        sources = ApiSources(
            root=context.root, paths=paths, selected=active, entry_files=entry_files,
            tests=context.test_paths, import_roots=config.python_import_roots, error_root=config.error_root,
        )
        findings.extend(driver_for(language)(sources))
    return sorted(set(findings))


def _report(prefix: str, rows: list[ApiFinding]) -> Measurement:
    for row in rows:
        print(f"{prefix}: {row.path}:{row.line}: {row.name!r}: {row.rule}: {row.message}", file=sys.stderr)
    report: dict[str, list[dict[str, str | int]]] = {
        "findings": [asdict(row) for row in rows],
        "not_measured": [],
    }
    return measurement_payload(report)


def _parse_spec(raw: RawTable, _root: Path, path: Path, key: str) -> ParsedSpec:
    """Require a zero ceiling on findings when parsing the check's policy table."""
    return zero_ceiling_spec(raw, path, key, "api-shape/1")


def _run(context: AdapterContext) -> CheckResult:
    """Check the selected interfaces using repository-wide source evidence."""
    driver_for: Callable[[str | None], ApiDriver] = partial(
        language_measurement, context.language_drivers, ADAPTER.name,
    )
    _, start, selected, _ = adapter_selection(context)
    try:
        rows = _collect(context, selected, driver_for)
    except (GateError, OSError, SyntaxError, ValueError) as error:
        return ratchet_error(context.check, start, context.prefix, error)
    occurrences = (
        static_findings.Occurrence.from_line(
            row.path, row.line, (row.name, row.rule), asdict(row),
            rule=f"{ADAPTER.name}/{row.rule}",
        )
        for row in rows
    )
    return finish_ratchet(
        context.check,
        context.prefix,
        start,
        f"{len(rows)} interface findings measured",
        record=RatchetRecord(
            findings=static_findings.aggregate(ADAPTER.name, occurrences),
            measurement=_report(context.prefix, rows),
        ),
    )



ADAPTER = AdapterDescriptor(
    "api_shape",
    (),
    _parse_spec,
    _run,
    location_coverage="complete",
    runs_suite=False,
    judges_tests=False,
    judges_non_code=False,
    measures="tree",
    profile_rule=ProfileRule(0, "api_shape", required=True, coverage_priority=1),
    layer=policy.INTERFACE_LAYER,
    full_measurement_reason="interface dependencies require the full source corpus",
    required_policy_table=policy.API_SHAPE_KEY,
    guidance=AdapterGuidance(
        principle="Expose only the contract production callers need and keep implementation details private.",
        fixes=(
            "Remove unused public definitions or make them private.",
            "Route cross-module calls through the owning module's public interface.",
            "Use the declared error hierarchy and document guarantees that names alone cannot express.",
        ),
        refused=(
            "Making internals public solely for a test or a bypass.",
            "Adding a docstring that repeats the definition's name.",
        ),
    ),
    rules=(
        CatalogRule('cross-file-private', ('python', 'lisp')), CatalogRule('foreign-exception', ('python', 'lisp')), CatalogRule('placeholder-docstring', ('python', 'lisp')), CatalogRule('unused-public', ('python', 'lisp')),
    ),
)
