"""Evaluate and report diagnostics gathered through the language registry."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import NamedTuple

from . import static_findings
from .guidance import AdapterGuidance
from .adapter_core import (
    run_readers,
    skip_language,
    AdapterContext,
    AdapterDescriptor,
    ProfileRule,
    adapter_selection,
    spec_budget,
    language_measurement,
    CatalogRule,
)
from .files import Repository, partition_languages, source_languages
from .gate_result import CheckResult, CheckRun, Measurement, measurement_payload
from .graph_evidence import SourceReadError
from .policy import CheckDef, ConfigDocument, GateError, Layer, ParsedSpec, PolicyTable, RawTable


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
RUFF_LINE_LENGTH = "line-length"
RUFF_MAX_LINE_LENGTH = "pycodestyle.max-line-length"
RUFF_MAX_ARGS = "pylint.max-args"
RUFF_FLOOR_LIMITS = {RUFF_LINE_LENGTH: 110, RUFF_MAX_LINE_LENGTH: 110, RUFF_MAX_ARGS: 5}
_RUFF_CONFIG_NAMES = (_DEFAULT_RUFF_CONFIG, ".ruff.toml", ConfigDocument.PROJECT_NAME)
_EXTEND_PER_FILE = "extend-per-file-ignores"
RUFF_IGNORE_SETTINGS = frozenset({
    "ignore", "extend-ignore", "per-file-ignores", _EXTEND_PER_FILE,
})


def ruff_limits(settings: RawTable) -> dict[str, int]:
    """Read each floor limit a Ruff configuration sets, its lint table's value over its top level's."""
    limits = {}
    for table in (settings, settings.get("lint")):
        if not isinstance(table, dict):
            continue
        for key in RUFF_FLOOR_LIMITS:
            section, _, option = key.rpartition(".")
            scope = table.get(section) if section else table
            match scope:
                case dict() if type(value := scope.get(option)) is int:
                    limits[key] = value
    return limits


def validate_ruff_config(root: Path, name: str) -> RawTable:
    """Refuse a Ruff config that is not one regular file or whose ignores no Ruff option can override.

    Return its settings.
    """
    content = Repository(root).read(name)
    if content is None:
        raise GateError(f"{name}: Ruff config must be a regular file")
    settings = ConfigDocument(name, content).ruff_settings()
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


type DiagnosticDriver[Spec] = Callable[[Path, list[str], Spec], list[Diagnostic]]


class _DiagnosticBatch(NamedTuple):
    """Keep the tool diagnostics."""

    diagnostics: list[Diagnostic]


def collect[Spec](
    context: AdapterContext, spec: Spec, selected: list[str],
    driver_for: Callable[[str | None], DiagnosticDriver[Spec]],
) -> _DiagnosticBatch:
    """Run the driver of each language among the selected files."""
    sources = source_languages(context.root, selected, context.classes)
    diagnostics = run_readers(
        partition_languages(sources), driver_for,
        lambda _language, driver, paths: driver(context.root, paths, spec),
        missing=skip_language,
    )
    return _DiagnosticBatch(sorted(diagnostics))


def _report(diagnostics: list[Diagnostic]) -> Measurement:
    """Prepare the structured measurement for the diagnostics."""
    report: dict[str, list[dict[str, str | int]]] = {
        "diagnostics": [_diagnostic_detail(row) for row in diagnostics],
        "not_measured": [],
    }
    return measurement_payload(report)


def measure_diagnostics(
    run: CheckRun, noun: str, measure: Callable[[], _DiagnosticBatch],
) -> CheckResult:
    """Run the language tools and evaluate the occurrences of their diagnostics against the threshold."""
    try:
        batch = measure()
    except SourceReadError as error:
        return run.failed(error)
    except GateError as error:
        return run.stopped(str(error))
    findings = static_findings.aggregate(
        run.check.adapter,
        (
            static_findings.Occurrence.from_line(
                row.path, row.line, (row.rule, row.message), _diagnostic_detail(row),
                rule=f"{run.check.adapter}/{row.catalog_rule}",
            )
            for row in batch.diagnostics
        ),
    )
    return run.judge(
        findings, f"{len(batch.diagnostics)} {noun} diagnostics measured",
        _report(batch.diagnostics),
    )


def _run(context: AdapterContext) -> CheckResult:
    """Measure tool diagnostics and compare them with the threshold."""
    driver_for: Callable[[str | None], DiagnosticDriver[LintSpec]] = partial(
        language_measurement, context.language_drivers, ADAPTER.name,
    )
    spec, run, selected, _ = adapter_selection(context)
    assert isinstance(spec, LintSpec)
    return measure_diagnostics(run, "lint", partial(collect, context, spec, selected, driver_for))


def _safe_relative(value: str, target: Path) -> bool:
    return bool(value.strip()) and "\0" not in value and not target.is_absolute() and ".." not in target.parts


_PATH_TYPE_LABELS: dict[Callable[[Path], bool], str] = {
    Path.is_file: "regular file",
    Path.is_dir: "directory",
}


def validate_relative_path(
    root: Path | None, value: str, table: PolicyTable, field: str, matches: Callable[[Path], bool],
) -> None:
    """Validate an Emacs check path against the repository root when supplied."""
    if root is None:
        return
    kind = _PATH_TYPE_LABELS[matches]
    target = Path(value)
    if not _safe_relative(value, target):
        raise table.error(field, f"a repository-relative {kind}", repr(value))
    try:
        resolved = (root / target).resolve()
    except (OSError, RuntimeError) as error:
        raise table.error(field, f"a repository-relative {kind}", str(error)) from error
    if not resolved.is_relative_to(root.resolve()):
        raise table.error(field, f"a repository-relative {kind}", repr(value))
    if not matches(resolved):
        raise table.error(field, f"a {kind}", f"{value!r} is missing or not a {kind}")


def common_spec(table: PolicyTable, root: Path | None) -> tuple[tuple[str, ...], int]:
    """Read normalized Emacs load directories and budget shared by lint and test checks."""
    load_path = table.strings("load_path", ())
    for index, directory in enumerate(load_path):
        validate_relative_path(root, directory, table, f"load_path[{index}]", Path.is_dir)
    return load_path, table.budget_seconds()


def _lint_spec(raw: RawTable, root: Path, path: Path, key: str) -> ParsedSpec:
    table = PolicyTable(raw, path, key)
    load_path, budget = common_spec(table, root)
    ruff_config = None
    if "ruff_config" in raw:
        name = table.string("ruff_config")
        if name not in _RUFF_CONFIG_NAMES:
            choices = ", ".join(_RUFF_CONFIG_NAMES)
            raise table.error("ruff_config", f"a repository-root config ({choices})", repr(name))
        ruff_config = name
    return ParsedSpec(
        LintSpec(load_path, budget, ruff_config=ruff_config), "lint/1", ("static",), threshold=0,
    )



def _judged_configuration(check: CheckDef) -> tuple[str, ...]:
    spec = check.spec
    assert isinstance(spec, LintSpec)
    return (spec.ruff_path,)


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
    profile_rule=ProfileRule(
        0, "lint", required=True, coverage_priority=10,
        limits=((RUFF_MAX_ARGS, RUFF_FLOOR_LIMITS[RUFF_MAX_ARGS]),),
        limit_reasons={
            RUFF_MAX_ARGS: "Ruff PLR0913 bounds a function's parameters at the standard floor",
        },
        spread_rules={RUFF_MAX_ARGS: "shape/CPF"},
    ),
    layer=Layer.DETAIL,
    full_measurement_reason="lint configuration and Emacs load inputs require the full batch",
    configuration_inputs=_judged_configuration,
    guidance=AdapterGuidance(
        principle="Resolve the source issue reported by the language tool while preserving behavior.",
        fixes=(
            "Delete unused constructs or redundant expressions.",
            "Rewrite the construct in the language's supported, idiomatic form.",
            "Declare what a Python module offers in __all__, and describe each offered definition by "
            "what its caller can rely on. Use an empty list of exports in a module that only holds "
            "tests, and keep its module docstring. List and describe fixtures and helpers offered "
            "by conftest.py and shared support modules.",
            "Restore the declared tool and its required inputs if the check could not run.",
        ),
        refused=(
            "Disabling or suppressing the diagnostic.",
            "Treating an unavailable tool or unreadable report as a pass.",
        ),
        limits=(
            'ShellCheck is taken from PATH and is not pinned or version-checked; neither '
            '.shellcheckrc nor SHELLCHECK_OPTS has an effect.',
            'Emacs Lisp lint uses the Emacs found on PATH, and directory-local variables such '
            'as .dir-locals.el have no effect.',
            'Emacs Lisp data files with suffix .eld are never compiled or checkdoced.',
            'A language without a lint reader is not measured by this check.',
        ),
    ),
    rules=(
        CatalogRule("ruff", ("python",), delegated=True),
        CatalogRule("shellcheck", ("bash",), delegated=True),
        CatalogRule("byte-compile", ("lisp",), delegated=True),
        CatalogRule("checkdoc", ("lisp",), delegated=True),
    ),
)
