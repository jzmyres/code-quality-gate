"""Describe checks and validate adapter registrations."""
from __future__ import annotations

import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import date
from functools import partial
from pathlib import Path
from typing import Callable, Literal, NotRequired, Protocol, TypedDict, Unpack, runtime_checkable

from . import policy, ratchet
from .files import CheckSelection, DiffBaseOverride, MeasurementUnavailableError, select_files
from .gate_result import CheckResult
from .graph_evidence import GraphCache
from .policy import (
    COMMON_CHECK_KEYS,
    RATCHET_BUDGET_SECONDS,
    REQUIRED_STRING,
    CheckDef,
    Config,
    ConfigError,
    DuplicateKey,
    MeasurementSource,
    ParsedSpec,
    RawTable,
    baseline_path,
    config_error,
    read_scalar,
    test_check_dependencies,
    unique,
)
from .runner import mark_step

DependencyKind = Literal["file", "definition", "declared-inputs", "graph"]


def default_budget(_spec: object) -> int:
    """Supply the standard budget for checks without a policy-specific limit."""
    return RATCHET_BUDGET_SECONDS


@dataclass(frozen=True)
class AdapterDescriptor:
    """Everything the core needs to know about one adapter."""

    name: str
    keys: tuple[str, ...]
    parse: Callable[[dict[str, object], Path, Path, str], ParsedSpec] | None
    run: Callable[[AdapterContext], CheckResult] | None
    location_coverage: str = "none"
    display: Callable[[float], str] = ratchet.baseline_number
    subject_noun: str = ""
    failure_wording: str = "metric"
    default_direction: str | None = None
    extras: tuple[str, ...] = ()
    requires_adapter: str | None = None
    requires_tests: bool = False
    budget: Callable[[object], int] = default_budget
    entry_direction: Callable[[str, str], str] | None = None
    parse_candidate_inputs: bool = False
    no_tests_hint: str = ""
    runs_suite: bool = field(kw_only=True)
    measures: MeasurementSource = field(kw_only=True)
    dependency: DependencyKind = field(default="graph", kw_only=True)
    inventory_wide: bool = field(default=False, kw_only=True)
    file_scope_languages: frozenset[str] = field(default=frozenset(), kw_only=True)
    file_scope_refusal: Callable[[object], str | None] | None = field(default=None, kw_only=True)
    layer: str | None = None
    advisory_context_adapters: tuple[str, ...] = ()
    map_fields: tuple[str, ...] = ()

    def allowed_keys(self) -> tuple[str, ...]:
        """Return the common policy fields and adapter-specific fields accepted at load time."""
        return (*COMMON_CHECK_KEYS, *self.keys)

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
            return () if requires is None else (requires,)
        return (
            *test_check_dependencies(requires, earlier),
            *(check.id for check in earlier if check.adapter == "python_crap"),
        )


@runtime_checkable
class _BudgetedSpec(Protocol):
    @property
    def budget_seconds(self) -> int:
        ...


@runtime_checkable
class RequestedScopeSpec(Protocol):
    """An older adapter specification with an explicit comparison scope."""

    @property
    def scope(self) -> str:
        """Return the scope requested by policy."""


@runtime_checkable
class DeclaredInputsSpec(Protocol):
    """A command specification that declares its complete file input set."""

    @property
    def inputs(self) -> tuple[str, ...]:
        """Return the repository-relative patterns affecting execution."""

    @property
    def run(self) -> tuple[str, ...]:
        """Return the command arguments before expansion."""


def spec_budget(spec: object) -> int:
    """Read the execution limit from a parsed specification."""
    assert isinstance(spec, _BudgetedSpec)
    return spec.budget_seconds


OCCURRENCE_FAILURE_WORDING = "occurrences"
ADAPTERS: dict[str, AdapterDescriptor] = {}


def register_adapter(descriptor: AdapterDescriptor) -> AdapterDescriptor:
    """Validate and install a descriptor under its policy name."""
    name = descriptor.name
    label = f"adapter {name!r}"
    if name in ADAPTERS:
        raise ValueError(f"{label}: duplicate name")
    _validate_adapter_keys(descriptor.keys, label)
    if not callable(descriptor.budget):
        raise ValueError(f"{label}: budget must be callable")
    if descriptor.measures not in ("tree", "history"):
        raise ValueError(f"{label}: measures must be 'tree' or 'history'")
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
    selection: CheckSelection | None = None
    inventory_files: list[str] = field(kw_only=True)
    language_drivers: LanguageRegistry = field(kw_only=True)
    graph_cache: GraphCache | None = field(default=None, kw_only=True)
    file_subset: bool = field(default=False, kw_only=True)
    whole_tree: bool = field(default=False, kw_only=True)


def adapter_selection(
    context: AdapterContext,
) -> tuple[object, float, list[str], list[str]]:
    """Capture the check start time and return the policy specification and selected files."""
    check = context.check
    spec = check.spec
    start = time.monotonic()
    mark_step("file selection")
    selected, names = select_files(
        context.config, check, context.files, context.classes
    )
    return spec, start, selected, names


@dataclass(frozen=True)
class ElispTestsSpec:
    """Keep the suite file, load directories, Emacs command and execution budget from policy."""
    suite: str
    load_path: tuple[str, ...]
    emacs: str
    budget_seconds: int


suite_spec = partial(ParsedSpec, metric_version="test-count/1", evidence=("tests",))


def occurrence_spec(
    raw: RawTable, root: Path, path: Path, key: str, *, metric_version: str,
) -> ParsedSpec:
    """Read the baseline for a static occurrence check with a zero threshold."""
    return ParsedSpec(None, metric_version, ("static",), threshold=0,
                      baseline=baseline_path(raw, root, path, key))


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
    driver: object = getattr(record, kind, None)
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
