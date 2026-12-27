"""Measure the source boundaries exposed to other files in a repository."""
from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import asdict
from functools import partial
from pathlib import Path

from . import consumers, static_findings
from .api_contract import ApiDriver as ApiDriver
from .api_contract import ApiFinding as ApiFinding
from .api_contract import ApiSources as ApiSources
from .guidance import AdapterGuidance
from .adapter_core import (
    AdapterContext,
    AdapterDescriptor,
    ProfileRule,
    adapter_selection,
    language_measurement,
    refuse_language,
    run_readers,
    CatalogRule,
)
from .files import partition_languages, source_languages
from .gate_result import CheckResult, Measurement, measurement_payload
from .launches import Launch
from .policy import GateError, Layer, ParsedSpec, RawTable

_STOP_WORDS = frozenset("return returns the a an of for to and".split())
_CASE_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")


def placeholder_docstring(name: str, docstring: str | None) -> bool:
    """Identify docstrings whose informative words are drawn entirely from the definition name."""
    if docstring is None:
        return False
    words = set(re.findall(r"[^\W_]+", docstring.lower())) - _STOP_WORDS
    names = set(re.findall(r"[^\W_]+", _CASE_BOUNDARY.sub(" ", name).lower()))
    return words <= names



def _collect(
    context: AdapterContext, selected: list[str], driver_for: Callable[[str | None], ApiDriver],
) -> tuple[list[ApiFinding], list[Launch]]:
    config = context.config
    files = source_languages(context.root, context.inventory_files, context.classes)
    consumed_by, unresolved = consumers.measure_consumers(context)
    active = frozenset(selected)
    error_root = config.error_root
    groups = {
        language: paths for language, paths in partition_languages(files).items()
        if active.intersection(paths)
    }
    findings = run_readers(
        groups, driver_for,
        lambda _language, driver, paths: driver(ApiSources(
            root=context.root, paths=paths, selected=active,
            consumed=consumed_by([path for path in paths if path not in context.test_paths]),
            tests=context.test_paths, import_roots=config.python_import_roots, error_root=error_root,
        )),
        missing=refuse_language,
    )
    return sorted(set(findings)), unresolved


def _report(rows: list[ApiFinding], unresolved: list[Launch]) -> Measurement:
    report: dict[str, list[dict[str, str | int]]] = {
        "findings": [asdict(row) for row in rows],
        "not_measured": [],
        "unresolved_launches": [
            {"path": launch.path, "line": launch.line, "entry": launch.entry.value} for launch in unresolved
        ],
    }
    return measurement_payload(report)


def _parse_spec(raw: RawTable, _root: Path, path: Path, key: str) -> ParsedSpec:
    """Require a zero ceiling on findings when parsing the check's policy table."""
    return ParsedSpec(None, "api-shape/1", ("static",), threshold=0)


def _run(context: AdapterContext) -> CheckResult:
    """Check the selected interfaces using repository-wide source evidence."""
    driver_for: Callable[[str | None], ApiDriver] = partial(
        language_measurement, context.language_drivers, ADAPTER.name,
    )
    _, run, selected, _ = adapter_selection(context)
    try:
        rows, unresolved = _collect(context, selected, driver_for)
    except (GateError, OSError, SyntaxError, ValueError) as error:
        return run.failed(error)
    occurrences = (
        static_findings.Occurrence.from_line(
            row.path, row.line, (row.name, row.rule), asdict(row),
            rule=f"{ADAPTER.name}/{row.rule}",
        )
        for row in rows
    )
    result = run.judge(
        static_findings.aggregate(ADAPTER.name, occurrences), f"{len(rows)} interface findings measured",
        _report(rows, unresolved),
    )
    if unresolved:
        result.record_gap(
            "unresolved launches", len(unresolved),
            source="unresolved_launches",
        )
    return result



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
    layer=Layer.INTERFACE,
    full_measurement_reason="interface dependencies require the full source corpus",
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
        limits=(
            'A (defvar NAME) declaration without a value is not read as a definition.',
            'An unresolved launch cannot establish use of an entry it does not spell out.',
            'A Python script or module launch alone establishes no use of its definitions.',
            'Test references cannot establish a production consumer.',
            'An unresolved launch is not a finding.',
            'Bash has no api_shape reader, so shell files are not measured by this check.',
        ),
    ),
    rules=CatalogRule.catalog(
        ("python", "lisp"),
        "cross-file-private", "foreign-exception", "placeholder-docstring", "unused-public",
    ),
)
