"""Evaluate and report diagnostics gathered through the language registry."""
from __future__ import annotations

import sys
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from functools import partial
from pathlib import Path
from typing import NamedTuple, TypedDict

from . import policy, ratchet, static_findings
from .adapter_core import (
    AdapterContext,
    AdapterDescriptor,
    ProfileRule,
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
from .policy import (
    DEFAULT_TESTS_BUDGET_SECONDS,
    BaselineEntry,
    GateError,
    IntegerBounds,
    ParsedSpec,
    RawTable,
    config_error,
    integer,
    optional_string_list,
    string,
)


@dataclass(frozen=True)
class LintSpec:
    """Carry the tool configuration, load directories and budget for lint."""
    load_path: tuple[str, ...]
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


def _occurrence(row: Diagnostic) -> static_findings.Occurrence:
    """Map a diagnostic to a stable occurrence keyed by tool rule and message."""
    return static_findings.Occurrence.from_line(row.path, row.line, (row.rule, row.message), asdict(row))


type DiagnosticDriver[Spec] = Callable[[Path, list[str], Spec], list[Diagnostic]]


class _DiagnosticBatch(NamedTuple):
    """Keep the tool diagnostics and the sources the tool could not measure."""

    diagnostics: list[Diagnostic]
    unavailable: dict[str, str]


def collect[Spec](
    root: Path, spec: Spec, sources: Mapping[str, str | None],
    driver_for: Callable[[str | None], DiagnosticDriver[Spec]],
) -> _DiagnosticBatch:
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
    return _DiagnosticBatch(sorted(diagnostics), unavailable)


class _UnmeasuredDiagnostic(TypedDict):
    path: str
    reason: str


class _LintMeasurement(TypedDict):
    diagnostics: list[dict[str, str | int]]
    not_measured: list[_UnmeasuredDiagnostic]


def _report(prefix: str, diagnostics: list[Diagnostic], unavailable: dict[str, str]) -> _LintMeasurement:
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


def finish_diagnostics(
    source: TimedCheck, batch: _DiagnosticBatch, *,
    summary: str, entries: list[BaselineEntry], domain: ratchet.Domain,
) -> CheckResult:
    """Report tool diagnostics and evaluate their occurrences against the measured baseline."""
    findings = static_findings.aggregate(
        source.check.adapter, (_occurrence(row) for row in batch.diagnostics),
    )
    return finish_ratchet(
        source.check,
        source.prefix,
        source.start,
        summary,
        record=RatchetRecord(
            findings=findings,
            entries=entries,
            domain=domain,
            measurement=measurement_payload(_report(source.prefix, batch.diagnostics, batch.unavailable)),
        ),
    )


def _run(context: AdapterContext) -> CheckResult:
    """Measure tool diagnostics and compare them with the configured lint baseline."""
    driver_for: Callable[[str | None], DiagnosticDriver[LintSpec]] = partial(
        language_measurement, context.language_drivers, ADAPTER.name,
    )
    spec, start, selected, _ = adapter_selection(context)
    assert isinstance(spec, LintSpec)
    source = TimedCheck(check=context.check, spec=spec, start=start, prefix=context.prefix)
    try:
        sources = source_languages(context.root, selected, context.config, context.classes)
        if spec.ruff_config is not None and "python" in sources.values():
            _validate_ruff_config(context, spec.ruff_config)
        batch = collect(context.root, spec, sources, driver_for)
        entries = load_check_baseline(context.check)
    except GateError as error:
        return tests_result(str(error), source=source)
    return finish_diagnostics(
        source, batch,
        summary=f"{len(batch.diagnostics)} lint diagnostics measured",
        entries=entries,
        domain=static_findings.measured_subjects(entries, batch.unavailable, ":lint/"),
    )



def _resolved_path(root: Path, target: Path, path: Path, key: str, kind: str) -> Path:
    try:
        return (root / target).resolve()
    except (OSError, RuntimeError) as error:
        raise config_error(path, key, f"a repository-relative {kind}", str(error)) from error


def _safe_relative(value: str, target: Path) -> bool:
    return bool(value.strip()) and "\0" not in value and not target.is_absolute() and ".." not in target.parts


def validate_relative_path(root: Path | None, value: str, path: Path, key: str, kind: str) -> None:
    """Validate an Emacs check path against the repository root when supplied."""
    if root is None:
        return
    target = Path(value)
    if not _safe_relative(value, target):
        raise config_error(path, key, f"a repository-relative {kind}", repr(value))
    resolved = _resolved_path(root, target, path, key, kind)
    if not resolved.is_relative_to(root.resolve()):
        raise config_error(path, key, f"a repository-relative {kind}", repr(value))
    exists = resolved.is_file() if kind == "regular file" else resolved.is_dir()
    if not exists:
        raise config_error(path, key, f"a {kind}", f"{value!r} is missing or not a {kind}")


def common_spec(
    raw: RawTable, root: Path | None, path: Path, key: str
) -> tuple[tuple[str, ...], int]:
    """Read normalized Emacs load directories and budget shared by lint and test checks."""
    load_path = optional_string_list(raw, "load_path", path, f"{key}.load_path")
    for index, directory in enumerate(load_path):
        validate_relative_path(root, directory, path, f"{key}.load_path[{index}]", "directory")
    budget = integer(
                 raw,
                 "budget_seconds",
                 path,
                 f"{key}.budget_seconds",
                 bounds=IntegerBounds(default=DEFAULT_TESTS_BUDGET_SECONDS, minimum=1))
    return load_path, budget


def _lint_spec(raw: RawTable, root: Path, path: Path, key: str) -> ParsedSpec:
    return ParsedSpec(
        LintSpec(*common_spec(raw, root, path, key),
                 ruff_config=_parse_ruff_config(raw, path, key)), "lint/1", ("static",), threshold=0,
    )



ADAPTER = AdapterDescriptor(
    "lint",
    ("baseline", "load_path", "budget_seconds", "ruff_config"),
    _lint_spec,
    _run,
    location_coverage="complete",
    default_direction="max",
    budget=spec_budget,
    parse_candidate_inputs=True,
    runs_suite=False,
    measures="tree",
    profile_rule=ProfileRule(0, "lint", required=True, coverage_priority=10),
    layer=policy.DETAIL_LAYER,
    full_measurement_reason="lint configuration and Emacs load inputs require the full batch",
)
