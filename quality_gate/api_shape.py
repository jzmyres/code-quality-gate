"""Measure the source boundaries exposed to other files in a repository."""
from __future__ import annotations

import re
import sys
from collections.abc import Callable
from dataclasses import asdict, dataclass
from functools import partial
from pathlib import Path, PurePosixPath
from typing import TypedDict

from . import policy, ratchet, static_findings
from .adapter_core import (
    AdapterContext,
    AdapterDescriptor,
    ProfileRule,
    adapter_selection,
    language_measurement,
)
from .files import MeasurementUnavailableError, partition_languages, source_languages
from .gate_result import (
    CheckResult,
    RatchetRecord,
    finish_ratchet,
    ratchet_error,
    measurement_payload,
)
from .policy import GateError, ParsedSpec, RawTable, zero_ceiling_spec

_STOP_WORDS = frozenset("return returns the a an of for to and".split())
_TEST_DIRECTORY = "tests"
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
    import_roots: tuple[str, ...]
    error_root: str

    def is_test(self, path: str) -> bool:
        """Recognize conventional test paths and preserve explicitly declared production entries."""
        parts = PurePosixPath(path).parts
        name = parts[-1]
        return _TEST_DIRECTORY in parts or (path not in self.entry_files and (
            name.startswith(("test_", "test-")) or name.endswith(("_test.py", "-test.el", "-tests.el"))
        ))


@dataclass(frozen=True, order=True)
class ApiFinding:
    """Locate an interface violation at its definition or its cross-file reference."""

    path: str
    line: int
    name: str
    rule: str
    message: str


type ApiDriver = Callable[[ApiSources], list[ApiFinding]]


def _measure_language(
    sources: ApiSources, language: str | None, driver_for: Callable[[str | None], ApiDriver],
) -> tuple[list[ApiFinding], dict[str, str]]:
    try:
        driver = driver_for(language)
    except MeasurementUnavailableError as error:
        return [], dict.fromkeys(sources.selected.intersection(sources.paths), str(error))
    return driver(sources), {}


def _collect(
    context: AdapterContext, selected: list[str], driver_for: Callable[[str | None], ApiDriver],
) -> tuple[list[ApiFinding], dict[str, str]]:
    config = context.config
    assert config.error_root is not None
    files = source_languages(context.root, context.inventory_files, config, context.classes)
    entry_files = frozenset(path for module in config.modules.values() for path in module.entry_points)
    active = frozenset(selected)
    findings: list[ApiFinding] = []
    unavailable: dict[str, str] = {}
    for language, paths in partition_languages(files).items():
        if not active.intersection(paths):
            continue
        sources = ApiSources(
            root=context.root, paths=paths, selected=active, entry_files=entry_files,
            import_roots=config.python_import_roots, error_root=config.error_root,
        )
        rows, reasons = _measure_language(sources, language, driver_for)
        findings.extend(rows)
        unavailable.update(reasons)
    return sorted(set(findings)), unavailable


class _ApiReport(TypedDict):
    findings: list[dict[str, str | int]]
    not_measured: list[static_findings.UnavailableSource]


def _report(
    prefix: str, rows: list[ApiFinding], unavailable: dict[str, str],
) -> _ApiReport:
    for row in rows:
        print(f"{prefix}: {row.path}:{row.line}: {row.name!r}: {row.rule}: {row.message}", file=sys.stderr)
    for reason in sorted(set(unavailable.values())):
        print(f"{prefix}: {reason}", file=sys.stderr)
    return {
        "findings": [asdict(row) for row in rows],
        "not_measured": [
            static_findings.UnavailableSource(path=path, reason=reason)
            for path, reason in sorted(unavailable.items())
        ],
    }


def _parse_spec(raw: RawTable, _root: Path, path: Path, key: str) -> ParsedSpec:
    """Require a zero ceiling on findings when parsing the check's policy table."""
    return zero_ceiling_spec(raw, path, key, "api-shape/1")


def _run(context: AdapterContext) -> CheckResult:
    """Check the selected interfaces using repository-wide source evidence."""
    driver_for: Callable[[str | None], ApiDriver] = partial(
        language_measurement, context.language_drivers, policy.AdapterName.API_SHAPE,
    )
    _, start, selected, _ = adapter_selection(context)
    try:
        rows, unavailable = _collect(context, selected, driver_for)
    except (GateError, OSError, SyntaxError, ValueError) as error:
        return ratchet_error(context.check, start, context.prefix, GateError(str(error)))
    occurrences = (
        static_findings.Occurrence.from_line(row.path, row.line, (row.name, row.rule), asdict(row))
        for row in rows
    )
    return finish_ratchet(
        context.check,
        context.prefix,
        start,
        f"{len(rows)} interface findings measured",
        record=RatchetRecord(
            findings=static_findings.aggregate(policy.AdapterName.API_SHAPE, occurrences),
            entries=[],
            domain=ratchet.Domain.all(),
            measurement=measurement_payload(_report(context.prefix, rows, unavailable)),
        ),
    )



ADAPTER = AdapterDescriptor(
    policy.AdapterName.API_SHAPE,
    (),
    _parse_spec,
    _run,
    location_coverage="complete",
    default_direction="max",
    runs_suite=False,
    measures="tree",
    profile_rule=ProfileRule(0, "api_shape", required=True, coverage_priority=1),
    layer=policy.INTERFACE_LAYER,
    full_measurement_reason="interface dependencies require the full source corpus",
    required_policy_table=policy.API_SHAPE_KEY,
)
