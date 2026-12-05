"""Describe checks and validate adapter registrations."""
from __future__ import annotations

import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import date
from enum import StrEnum
from functools import partial
from pathlib import Path
from typing import (
    Callable,
    NamedTuple,
    NotRequired,
    Protocol,
    TypedDict,
    Unpack,
    runtime_checkable,
)

from . import policy, ratchet
from .files import DiffBaseOverride, MeasurementUnavailableError, select_files
from .gate_result import CheckResult
from .graph_evidence import AffectedScope, GraphCache
from .policy import (
    COMMON_CHECK_KEYS,
    RATCHET_BUDGET_SECONDS,
    REQUIRED_STRING,
    AdapterSpec,
    CheckDef,
    Config,
    ConfigError,
    DuplicateKey,
    MeasurementSource,
    ParsedSpec,
    PolicyParser,
    RawTable,
    baseline_path,
    config_error,
    read_scalar,
    test_check_dependencies,
    unique,
)
from .runner import mark_step

class PreflightPart(StrEnum):
    """Classify how an adapter participates in a preflight check."""

    WHOLE = "whole"
    SCOPED = "scoped"
    NOT_COVERED = "not_covered"


@dataclass(frozen=True)
class AdapterDescriptor:
    """Describe an adapter. A sampled measurement can vary on reruns of the same tree."""

    name: str
    keys: tuple[str, ...]
    parse: PolicyParser | None
    run: Callable[[AdapterContext], CheckResult] | None
    location_coverage: str = "none"
    display: Callable[[float], str] = ratchet.baseline_number
    subject_noun: str = ""
    failure_wording: str = "metric"
    default_direction: str | None = None
    extras: tuple[str, ...] = ()
    requires_adapter: str | None = None
    requires_tests: bool = False
    budget: Callable[[AdapterSpec], int] | None = None
    entry_direction: Callable[[str, str], str] | None = None
    parse_candidate_inputs: bool = False
    no_tests_hint: str = ""
    runs_suite: bool = field(kw_only=True)
    measures: MeasurementSource = field(kw_only=True)
    preflight: PreflightPart = field(kw_only=True)
    layer: str | None = None
    map_fields: tuple[str, ...] = ()
    change_check: bool = False
    sampled: bool = False
    run_alone: Callable[[AdapterContext, str], CheckResult] | None = None
    metric_version: Callable[[str, str | None, Mapping[str, CheckDef]], str] | None = None

    def allowed_keys(self) -> tuple[str, ...]:
        """Return the common policy fields and adapter-specific fields accepted at load time."""
        return (*COMMON_CHECK_KEYS, *self.keys)

    def budget_seconds(self, spec: AdapterSpec) -> int:
        """Return the configured execution limit or the standard budget."""
        return RATCHET_BUDGET_SECONDS if self.budget is None else self.budget(spec)

    def direction_for_subject(self, subject: str, configured: str) -> str:
        """Apply any subject-specific direction before comparing the measurement to its bounds."""
        if self.entry_direction is not None:
            return self.entry_direction(subject, configured)
        return self.default_direction or configured

    def required_checks(
        self, requires: str | None, earlier: list[CheckDef]
    ) -> tuple[str, ...]:
        """The earlier check ids a check of this adapter depends on."""
        if not self.requires_tests or self.name == policy.AdapterName.MUTATION:
            return tuple(test_check_dependencies(requires, ()))
        dependencies = test_check_dependencies(requires, earlier)
        if self.name != policy.AdapterName.TEST_COST:
            dependencies.extend(
                check.id for check in earlier if check.adapter == policy.AdapterName.PYTHON_CRAP
            )
        return tuple(dependencies)

    def resolve_metric_version(
        self, default: str, requires: str | None, checks: Mapping[str, CheckDef],
    ) -> str:
        """Resolve the check's metric version using any adapter-provided hook."""
        if self.metric_version is not None:
            return self.metric_version(default, requires, checks)
        return default


@runtime_checkable
class _BudgetedSpec(Protocol):
    @property
    def budget_seconds(self) -> int:
        ...


def spec_budget(spec: AdapterSpec) -> int:
    """Read the execution limit from a parsed specification."""
    assert isinstance(spec, _BudgetedSpec)
    budgeted: _BudgetedSpec = spec
    return budgeted.budget_seconds


OCCURRENCE_FAILURE_WORDING = "occurrences"
ADAPTERS: dict[str, AdapterDescriptor] = {}


def register_adapter(descriptor: AdapterDescriptor) -> AdapterDescriptor:
    """Validate and install a descriptor under its policy name."""
    name = descriptor.name
    label = f"adapter {name!r}"
    if name in ADAPTERS:
        raise ValueError(f"{label}: duplicate name")
    _validate_adapter_keys(descriptor.keys, label)
    if descriptor.budget is not None and not callable(descriptor.budget):
        raise ValueError(f"{label}: budget must be callable")
    if descriptor.measures not in ("tree", "history"):
        raise ValueError(f"{label}: measures must be 'tree' or 'history'")
    if descriptor.preflight not in PreflightPart:
        raise ValueError(f"{label}: preflight must be 'whole', 'scoped' or 'not_covered'")
    if (
        descriptor.runs_suite
        or descriptor.requires_tests
        or descriptor.requires_adapter is not None
    ) and descriptor.preflight != PreflightPart.NOT_COVERED:
        raise ValueError(
            f"{label}: preflight must be 'not_covered' when adapter runs a suite or requires suite evidence"
        )
    ADAPTERS[name] = descriptor
    return descriptor


def _validate_adapter_keys(keys: tuple[str, ...], label: str) -> None:
    if not isinstance(keys, tuple):
        raise ValueError(f"{label}: keys must be a tuple")
    seen = set(COMMON_CHECK_KEYS)
    try:
        for index, key in enumerate(keys):
            field = f"keys[{index}]"
            read_scalar(label, field, key, REQUIRED_STRING)
            unique(
                seen,
                key,
                config_error,
                problem=DuplicateKey(
                    path=label,
                    where=field,
                    expected="a distinct adapter key",
                    actual=f"duplicate or reserved key {key!r}",
                ),
            )
    except ConfigError as error:
        raise ValueError(str(error)) from error


def remove_adapter(name: str) -> None:
    """Drop the descriptor registered under the supplied name."""
    ADAPTERS.pop(name, None)


def adapter_for(name: str | AdapterDescriptor | None) -> AdapterDescriptor | None:
    """Resolve a descriptor or registered adapter name for a ratchet consumer."""
    if isinstance(name, AdapterDescriptor):
        return name
    return ADAPTERS.get(name) if name is not None else None


class _RatchetOptions(TypedDict):
    threshold: float
    enforcement: str
    prefix: str
    domain: ratchet.Domain
    today: NotRequired[date | None]
    direction: NotRequired[str]


class _BaselineOptions(TypedDict):
    check_id: str
    metric_version: str
    allowed_extras: NotRequired[tuple[str, ...]]
    direction: NotRequired[str]


def evaluate(findings: list[ratchet.Finding], entries: list[ratchet.BaselineEntry], *,
             adapter: str | AdapterDescriptor, **options: Unpack[_RatchetOptions]) -> ratchet.RatchetResult:
    """Apply the adapter's threshold and subject rules to measured findings."""
    criteria = ratchet.RatchetCriteria(
        threshold=options["threshold"], enforcement=options["enforcement"], prefix=options["prefix"],
        direction=options.get("direction", "max"), adapter=adapter, descriptor=adapter_for(adapter),
    )
    return ratchet.evaluate(
        findings, entries, domain=options["domain"], today=options.get("today"), criteria=criteria
    )


def load_baseline(path: Path, *, adapter: str | AdapterDescriptor | None = None,
                  **options: Unpack[_BaselineOptions]) -> list[ratchet.BaselineEntry]:
    """Read baseline entries using the adapter's subject rules."""
    metric = ratchet.BaselineMetric(
        check_id=options["check_id"], metric_version=options["metric_version"],
        allowed_extras=options.get("allowed_extras", ()), direction=options.get("direction", "max"),
        descriptor=adapter_for(adapter),
    )
    return ratchet.load_baseline(path, metric=metric)


def adapter_names() -> tuple[str, ...]:
    """Return the registered policy names in registration order."""
    return tuple(ADAPTERS)


@dataclass(frozen=True)
class Reporting:
    """Choose the language-specific fields that expose coverage counts and empty measurements."""
    points_key: str
    hits_key: str
    zero_points_reason: str
    line_only: bool = False


class _CoverageDetails(TypedDict, total=False):
    """Additional coverage observations supplied by a language driver."""

    excluded_lines: list[int] | tuple[int, ...]
    branches: int
    covered_branches: int
    coverage: float


@dataclass(frozen=True)
class Measurement:
    """Describe one source entity with its complexity and the coverage evidence used to score it."""
    identity: str
    path: str
    start_line: int
    end_line: int
    cc: int
    points: int
    hits: int
    reporting: Reporting
    extra_fields: _CoverageDetails = field(default_factory=_CoverageDetails)


type LanguageRegistry = Mapping[str, object]


@dataclass(frozen=True)
class AdapterContext:
    """One check's inputs, passed unchanged to its descriptor's runner."""

    root: Path
    config: Config
    check: CheckDef
    files: list[str]
    classes: dict[str, str]
    prefix: str
    prior: dict[str, CheckResult]
    evidence_dir: Path
    base_override: DiffBaseOverride | None = None
    inventory_files: list[str] = field(kw_only=True)
    language_drivers: LanguageRegistry = field(kw_only=True)
    graph_cache: GraphCache | None = field(default=None, kw_only=True)
    affected: AffectedScope | None = field(default=None, kw_only=True)
    record_test_map: bool = field(default=False, kw_only=True)


class _AdapterSelection(NamedTuple):
    """Keep the parsed adapter spec with the timing and inventory used to execute it."""

    spec: AdapterSpec
    start: float
    files: list[str]
    classes: list[str]


def adapter_selection(context: AdapterContext) -> _AdapterSelection:
    """Capture the check start time and return the policy specification and selected files."""
    check = context.check
    spec = check.spec
    start = time.monotonic()
    mark_step("file selection")
    selected, names = select_files(
        context.config, check, context.files, context.classes
    )
    return _AdapterSelection(spec, start, selected, names)


@dataclass(frozen=True)
class ElispTestsSpec:
    """Keep the suite file, load directories, Emacs command and execution budget from policy."""
    suite: str
    load_path: tuple[str, ...]
    emacs: str
    budget_seconds: int


suite_spec = partial(ParsedSpec, metric_version="test-count/1", evidence=("tests",))


_OCCURRENCE_METRIC_VERSIONS = {
    policy.AdapterName.COMMENTS: "comments/1",
    policy.AdapterName.COMPAT_SHIMS: "compat-shims/1",
    policy.AdapterName.SWALLOWED_ERRORS: "swallowed-errors/1",
}


def occurrence_spec(
    raw: RawTable, root: Path, path: Path, key: str, *, adapter: str,
) -> ParsedSpec:
    """Read the baseline for a static occurrence check with a zero threshold."""
    return ParsedSpec(
        None, _OCCURRENCE_METRIC_VERSIONS[adapter], ("static",), threshold=0,
        baseline=baseline_path(raw, root, path, key),
    )


_MEASUREMENT_LABELS = {
    "crap": "CRAP",
    policy.AdapterName.API_SHAPE: "api_shape",
    policy.AdapterName.COMPAT_SHIMS: "compatibility shims",
    policy.AdapterName.ENV_SURFACE: "environment access",
}


def unavailable_measurement(kind: str, language: str | None) -> MeasurementUnavailableError:
    """Explain why a language cannot produce evidence for a requested measurement."""
    name = language or "unknown language"
    label = _MEASUREMENT_LABELS.get(kind, kind.replace("_", " "))
    return MeasurementUnavailableError(f"{name}: {label} not measured")


def language_measurement[**Args, Result](
    registry: LanguageRegistry, kind: str, language: str | None,
) -> Callable[Args, Result]:
    """Resolve a callable measurement from the supplied language records."""
    record = registry.get(language) if language is not None else None
    driver: Callable[Args, Result] | None = getattr(record, kind, None)
    if not callable(driver):
        raise unavailable_measurement(kind, language)
    return driver


def deferred_measurement[**Args, Result](
    registry: LanguageRegistry, kind: str, language: str,
) -> Callable[Args, Result]:
    """Resolve a measurement when its inputs are ready and failures can be reported."""
    def measure(*args: Args.args, **kwargs: Args.kwargs) -> Result:
        driver: Callable[Args, Result] = language_measurement(registry, kind, language)
        return driver(*args, **kwargs)

    return measure
