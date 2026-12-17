"""Evaluate and report diagnostics gathered through the language registry."""
from __future__ import annotations

import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import NamedTuple

from . import policy, static_findings
from .guidance import AdapterGuidance
from .adapter_core import (
    optional_driver,
    AdapterContext,
    AdapterDescriptor,
    ProfileRule,
    adapter_selection,
    language_measurement,
    spec_budget,
    CatalogRule,
)
from .files import partition_languages, read_regular, source_languages
from .gate_result import (
    measurement_payload,
    CheckResult,
    Measurement,
    RatchetRecord,
    TimedCheck,
    finish_ratchet,
    ratchet_error,
    tests_result,
)
from .graph_evidence import SourceReadError
from .policy import (
    DEFAULT_TESTS_BUDGET_SECONDS,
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

    @property
    def ruff_path(self) -> str:
        """Name the Ruff configuration file this check reads: the declared one or the default."""
        return self.ruff_config or _DEFAULT_RUFF_CONFIG


_DEFAULT_RUFF_CONFIG = "ruff.toml"
RUFF_FLOOR_RULES = (
    "E", "F", "W", "B", "N", "ANN", "RUF100", "PLR0124", "FBT", "PLR0913",
    "D100", "D101", "D102", "D103",
)
_LINE_LENGTH = "line-length"
_MAX_LINE_LENGTH = "pycodestyle.max-line-length"
_MAX_ARGS = "pylint.max-args"
RUFF_FLOOR_LIMITS = {_LINE_LENGTH: 110, _MAX_LINE_LENGTH: 110, _MAX_ARGS: 5}
_RUFF_CONFIG_NAMES = (_DEFAULT_RUFF_CONFIG, ".ruff.toml", "pyproject.toml")
_EXTEND_PER_FILE = "extend-per-file-ignores"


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


def ruff_limits(settings: RawTable) -> dict[str, int]:
    """Read each floor limit a Ruff configuration sets, its lint table's value over its top level's."""
    limits: dict[str, int] = {}
    for table in (settings, settings.get("lint")):
        for key in RUFF_FLOOR_LIMITS:
            section, _, option = key.rpartition(".")
            scope = table.get(section) if section and isinstance(table, dict) else table
            value = scope.get(option) if isinstance(scope, dict) else None
            if type(value) is int:
                limits[key] = value
    return limits


def ruff_floor_limits(settings: RawTable) -> tuple[str, ...]:
    """Give the floor run the consumer's line and argument limits, capped at the standard."""
    limits = ruff_limits(settings)
    line_standard, arguments_standard = RUFF_FLOOR_LIMITS[_LINE_LENGTH], RUFF_FLOOR_LIMITS[_MAX_ARGS]
    line = min(limits.get(_MAX_LINE_LENGTH, limits.get(_LINE_LENGTH, line_standard)), line_standard)
    arguments = min(limits.get(_MAX_ARGS, arguments_standard), arguments_standard)
    return (
        f"--line-length={line}",
        f"--config=lint.{_MAX_LINE_LENGTH}={line}",
        f"--config=lint.{_MAX_ARGS}={arguments}",
    )


def validate_ruff_config(root: Path, name: str) -> RawTable:
    """Refuse a Ruff config that is not one regular file or whose ignores no Ruff option can override.

    Return its settings.
    """
    content = read_regular(root, name)
    if content is None:
        raise GateError(f"{name}: Ruff config must be a regular file")
    settings = policy.ruff_settings(content, name)
    if "extend" in settings:
        raise GateError(f"{name}: Ruff config must be self-contained; extend is unsupported")
    tables = (settings, settings.get("lint"))
    if any(isinstance(table, dict) and _EXTEND_PER_FILE in table for table in tables):
        raise GateError(f"{name}: {_EXTEND_PER_FILE} is unsupported; use per-file-ignores")
    return settings


@dataclass(frozen=True, order=True)
class Diagnostic:
    """Preserve the tool rule, message and source location for a lint or type finding."""
    path: str
    line: int
    rule: str
    message: str
    catalog_rule: str = field(kw_only=True)


def _diagnostic_detail(row: Diagnostic) -> dict[str, str | int]:
    return {
        "path": row.path, "line": row.line, "rule": row.rule, "message": row.message,
    }


class LintToolError(GateError):
    """Describe tool execution or report failures with the affected file paths."""
    def __init__(self, tool: str, files: list[str], reason: str) -> None:
        super().__init__(f"{tool} for {', '.join(files)}: {reason}")


def _occurrence(row: Diagnostic, adapter: str) -> static_findings.Occurrence:
    """Map a diagnostic to a stable occurrence keyed by tool rule and message."""
    return static_findings.Occurrence.from_line(
        row.path, row.line, (row.rule, row.message), _diagnostic_detail(row),
        rule=f"{adapter}/{row.catalog_rule}",
    )


type DiagnosticDriver[Spec] = Callable[[Path, list[str], Spec], list[Diagnostic]]


class _DiagnosticBatch(NamedTuple):
    """Keep the tool diagnostics."""

    diagnostics: list[Diagnostic]


def collect[Spec](
    context: AdapterContext, spec: Spec, selected: list[str],
    driver_for: Callable[[str | None], DiagnosticDriver[Spec]],
) -> _DiagnosticBatch:
    """Run the driver of each language among the selected files."""
    diagnostics: list[Diagnostic] = []
    sources = source_languages(context.root, selected, context.classes)
    for language, paths in partition_languages(sources).items():
        driver = optional_driver(driver_for, language)
        if driver is not None:
            diagnostics.extend(driver(context.root, paths, spec))
    return _DiagnosticBatch(sorted(diagnostics))


def _report(prefix: str, diagnostics: list[Diagnostic]) -> Measurement:
    """Print diagnostics and prepare the corresponding structured measurement."""
    for row in diagnostics:
        print(f"{prefix}: {row.path}:{row.line}: {row.rule}: {row.message}", file=sys.stderr)
    report: dict[str, list[dict[str, str | int]]] = {
        "diagnostics": [_diagnostic_detail(row) for row in diagnostics],
        "not_measured": [],
    }
    return measurement_payload(report)


def measure_diagnostics(
    source: TimedCheck, noun: str, measure: Callable[[], _DiagnosticBatch],
) -> CheckResult:
    """Run the language tools and evaluate the occurrences of their diagnostics against the threshold."""
    try:
        batch = measure()
    except SourceReadError as error:
        return ratchet_error(source.check, source.start, source.prefix, error)
    except GateError as error:
        return tests_result(str(error), source=source)
    findings = static_findings.aggregate(
        source.check.adapter, (_occurrence(row, source.check.adapter) for row in batch.diagnostics),
    )
    return finish_ratchet(
        source.check,
        source.prefix,
        source.start,
        f"{len(batch.diagnostics)} {noun} diagnostics measured",
        record=RatchetRecord(
            findings=findings,
            measurement=_report(source.prefix, batch.diagnostics),
        ),
    )


def _run(context: AdapterContext) -> CheckResult:
    """Measure tool diagnostics and compare them with the threshold."""
    driver_for: Callable[[str | None], DiagnosticDriver[LintSpec]] = partial(
        language_measurement, context.language_drivers, ADAPTER.name,
    )
    spec, start, selected, _ = adapter_selection(context)
    assert isinstance(spec, LintSpec)
    source = TimedCheck(check=context.check, spec=spec, start=start, prefix=context.prefix)
    return measure_diagnostics(source, "lint", partial(collect, context, spec, selected, driver_for))


def _resolved_path(root: Path, target: Path, path: Path, key: str, kind: str) -> Path:
    try:
        return (root / target).resolve()
    except (OSError, RuntimeError) as error:
        raise config_error(path, key, f"a repository-relative {kind}", str(error)) from error


def _safe_relative(value: str, target: Path) -> bool:
    return bool(value.strip()) and "\0" not in value and not target.is_absolute() and ".." not in target.parts


_PATH_TYPE_LABELS: dict[Callable[[Path], bool], str] = {
    Path.is_file: "regular file",
    Path.is_dir: "directory",
}


def validate_relative_path(
    root: Path | None, value: str, path: Path, key: str, matches: Callable[[Path], bool],
) -> None:
    """Validate an Emacs check path against the repository root when supplied."""
    if root is None:
        return
    kind = _PATH_TYPE_LABELS[matches]
    target = Path(value)
    if not _safe_relative(value, target):
        raise config_error(path, key, f"a repository-relative {kind}", repr(value))
    resolved = _resolved_path(root, target, path, key, kind)
    if not resolved.is_relative_to(root.resolve()):
        raise config_error(path, key, f"a repository-relative {kind}", repr(value))
    if not matches(resolved):
        raise config_error(path, key, f"a {kind}", f"{value!r} is missing or not a {kind}")


def common_spec(
    raw: RawTable, root: Path | None, path: Path, key: str
) -> tuple[tuple[str, ...], int]:
    """Read normalized Emacs load directories and budget shared by lint and test checks."""
    load_path = optional_string_list(raw, "load_path", path, f"{key}.load_path")
    for index, directory in enumerate(load_path):
        validate_relative_path(root, directory, path, f"{key}.load_path[{index}]", Path.is_dir)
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
    ("load_path", "budget_seconds", "ruff_config"),
    _lint_spec,
    _run,
    location_coverage="complete",
    budget=spec_budget,
    runs_suite=False,
    judges_tests=True,
    judges_non_code=False,
    measures="tree",
    profile_rule=ProfileRule(0, "lint", required=True, coverage_priority=10),
    layer=policy.DETAIL_LAYER,
    full_measurement_reason="lint configuration and Emacs load inputs require the full batch",
    guidance=AdapterGuidance(
        principle="Resolve the source issue reported by the language tool while preserving behavior.",
        fixes=(
            "Delete unused constructs or redundant expressions.",
            "Rewrite the construct in the language's supported, idiomatic form.",
            "Restore the declared tool and its required inputs if the check could not run.",
        ),
        refused=(
            "Disabling or suppressing the diagnostic.",
            "Treating an unavailable tool or unreadable report as a pass.",
        ),
    ),
    rules=(
        CatalogRule("ruff", ("python",), delegated=True),
        CatalogRule("shellcheck", ("bash",), delegated=True),
        CatalogRule("byte-compile", ("lisp",), delegated=True),
        CatalogRule("checkdoc", ("lisp",), delegated=True),
    ),
)
