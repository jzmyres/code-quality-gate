"""Evaluate and report diagnostics gathered through the language registry."""
from __future__ import annotations

import sys
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from functools import partial
from pathlib import Path
from typing import TypedDict

from . import elisp_tests, policy, ratchet, static_findings
from .adapter_core import (
    AdapterContext,
    AdapterDescriptor,
    adapter_selection,
    language_measurement,
    spec_budget,
)
from .files import MeasurementUnavailableError, partition_languages, read_regular, source_languages
from .gate_result import (
    measurement_payload,
    CheckResult,
    RatchetRecord,
    TimedCheck,
    finish_ratchet,
    load_check_baseline,
    tests_result,
)
from .policy import BaselineEntry, GateError, ParsedSpec, RawTable, config_error, string


@dataclass(frozen=True)
class LintSpec:
    """Carry the tool configuration, load directories and budget for lint."""
    load_path: tuple[str, ...]
    emacs: str
    budget_seconds: int
    ruff_config: str | None = None


_RUFF_PROJECT = "pyproject.toml"
_RUFF_CONFIG_NAMES = ("ruff.toml", ".ruff.toml", _RUFF_PROJECT)


def _parse_ruff_config(raw: RawTable, path: Path, key: str) -> str | None:
    """Accept only the repository-root Ruff configuration filenames."""
    if "ruff_config" not in raw:
        return None
    field = f"{key}.ruff_config"
    name = string(raw, "ruff_config", path, field)
    if name not in _RUFF_CONFIG_NAMES:
        choices = ", ".join(_RUFF_CONFIG_NAMES)
        raise config_error(path, field, f"a repository-root config ({choices})", repr(name))
    return name


def _ruff_settings(content: bytes, name: str) -> RawTable:
    document = policy.decode_policy(content, name).document
    if name != _RUFF_PROJECT:
        return document
    match document:
        case {"tool": {"ruff": dict(settings)}}:
            return settings
        case _:
            raise GateError(f"{name}: expected a [tool.ruff] table")


def _validate_ruff_config(context: AdapterContext, name: str) -> None:
    if name not in context.config.protect_paths:
        raise GateError(f"{name}: Ruff config must be listed literally in [protect].paths")
    content = read_regular(context.root, name)
    if content is None:
        raise GateError(f"{name}: Ruff config must be a regular file")
    if "extend" in _ruff_settings(content, name):
        raise GateError(f"{name}: Ruff config must be self-contained; extend is unsupported")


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


class _UnmeasuredDiagnostic(TypedDict):
    path: str
    reason: str


class _LintMeasurement(TypedDict):
    diagnostics: list[dict[str, str | int]]
    not_measured: list[_UnmeasuredDiagnostic]


def report(prefix: str, diagnostics: list[Diagnostic], unavailable: dict[str, str]) -> _LintMeasurement:
    """Print diagnostics and prepare the corresponding structured measurement."""
    for row in diagnostics:
        print(f"{prefix}: {row.path}:{row.line}: {row.rule}: {row.message}", file=sys.stderr)
    for reason in sorted(set(unavailable.values())):
        print(f"{prefix}: {reason}", file=sys.stderr)
    return {
        "diagnostics": [asdict(row) for row in diagnostics],
        "not_measured": [
            _UnmeasuredDiagnostic(path=path, reason=reason) for path, reason in sorted(unavailable.items())
        ],
    }


def _baseline_domain(entries: list[BaselineEntry], unavailable: dict[str, str]) -> ratchet.Domain:
    if not unavailable:
        return ratchet.Domain.all()
    return ratchet.Domain.of_subjects(tuple(
        entry.subject for entry in entries if entry.subject.rpartition(":lint/")[0] not in unavailable
    ))


def _run(context: AdapterContext) -> CheckResult:
    """Measure tool diagnostics and compare them with the configured lint baseline."""
    driver_for: Callable[[str | None], DiagnosticDriver[LintSpec]] = partial(
        language_measurement, context.language_drivers, "lint",
    )
    spec, start, selected, _ = adapter_selection(context)
    assert isinstance(spec, LintSpec)
    try:
        sources = source_languages(context.root, selected, context.config, context.classes)
        if spec.ruff_config is not None and "python" in sources.values():
            _validate_ruff_config(context, spec.ruff_config)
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
            measurement=measurement_payload(report(context.prefix, diagnostics, unavailable)),
        ),
    )



def _lint_spec(raw: RawTable, root: Path, path: Path, key: str) -> ParsedSpec:
    return ParsedSpec(
        LintSpec(*elisp_tests.common_spec(raw, root, path, key),
                 ruff_config=_parse_ruff_config(raw, path, key)), "lint/1", ("static",), threshold=0,
    )



ADAPTER = AdapterDescriptor(
    policy.AdapterName.LINT,
    ("baseline", "load_path", "emacs", "budget_seconds", "ruff_config"),
    _lint_spec,
    _run,
    location_coverage="complete",
    default_direction="max",
    budget=spec_budget,
    parse_candidate_inputs=True,
    runs_suite=False,
    measures="tree",
    layer=policy.DETAIL_LAYER,
)
