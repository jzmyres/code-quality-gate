"""Describe checks and validate adapter registrations."""
from __future__ import annotations

import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Callable, ClassVar, NamedTuple, NotRequired, Protocol, TypedDict, Unpack, runtime_checkable

from . import ratchet
from .files import (
    DiffBaseOverride, InventoryClasses, MeasurementUnavailableError, partition_languages, select_files,
    source_languages,
)
from .gate_result import CheckResult
from .graph_evidence import GraphCache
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
    SubjectPathRule,
    SuiteSpec,
    baseline_path,
    config_error,
    read_scalar,
    test_check_dependencies,
    unique,
)
from .runner import mark_step


@dataclass(frozen=True)
class ProfileRule:
    """Record an adapter's standard bounds and reasons and its applicable driver."""
    required: bool = field(kw_only=True)
    threshold: int | None = None
    driver: str | None = None
    repository_wide: bool = field(default=False, kw_only=True)
    detector: bool = field(default=False, kw_only=True)
    limits: tuple[tuple[str, int | float], ...] = ()
    threshold_reason: str | None = field(default=None, kw_only=True)
    limit_reasons: Mapping[str, str] = field(default_factory=dict, kw_only=True)
    coverage_priority: int = field(default=0, repr=False, kw_only=True)

    def __post_init__(self) -> None:
        if self.driver is None and not self.repository_wide:
            raise ValueError("ProfileRule requires a driver or repository_wide=True")
        if self.driver is not None and self.repository_wide:
            raise ValueError("ProfileRule cannot have both a driver and repository_wide=True")

    def supports(self, language: str, drivers: LanguageRegistry) -> bool:
        """Check whether a language has the driver required by this profile entry."""
        return self.driver is None or getattr(drivers.get(language), self.driver, None) is not None

    def empty_selection_reason(
        self, files: list[str], classes: dict[str, str], drivers: LanguageRegistry,
    ) -> str | None:
        """Explain when an enforced check selected no files despite applicable repository inputs."""
        if not self.required:
            return None
        if self.repository_wide:
            return f"the inventory detects {len(files)} files" if files else None
        if isinstance(classes, InventoryClasses):
            return _covered_language_counts(self, classes, drivers)
        return None


def _covered_language_counts(
    rule: ProfileRule, inventory: InventoryClasses, drivers: LanguageRegistry,
) -> str | None:
    covered = [
        f"{language}: {len(paths)} files detected"
        for language, paths in sorted(detected_languages(inventory).items())
        if rule.supports(language, drivers)
    ]
    return ", ".join(covered) or None


def detected_languages(inventory: InventoryClasses) -> dict[str, list[str]]:
    """Group inventoried source files by their known language."""
    return {
        language: paths for language, paths in partition_languages(inventory.languages).items()
        if language is not None
    }


@dataclass(frozen=True)
class SelectedRun:
    """Hold a suite run on selected files and the files handed to its runner."""
    result: CheckResult
    files: list[str]


class SourceGap(NamedTuple):
    """Name the missing evidence for a test check, with its language and suite files."""
    suite: str
    language: str | None
    paths: tuple[str, ...]
    driver: str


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
    requires_suite_coverage: str | None = None
    suite_coverage_runners: Mapping[str, str] = field(default_factory=dict)
    requires_tests: bool = False
    budget: Callable[[AdapterSpec], int] | None = None
    entry_direction: Callable[[str, str], str] | None = None
    parse_candidate_inputs: bool = False
    parser_validates_keys: bool = False
    no_tests_hint: str = ""
    runs_suite: bool = field(kw_only=True)
    measures: MeasurementSource = field(kw_only=True)
    profile_rule: ProfileRule = field(kw_only=True)
    judges_tests: bool = field(kw_only=True)
    judges_non_code: bool = field(kw_only=True)
    layer: str | None = None
    map_fields: tuple[str, ...] = ()
    change_check: bool = False
    sampled: bool = False
    run_selection: Callable[[AdapterContext, frozenset[str]], SelectedRun | str] | None = None
    subject_path_rule: SubjectPathRule = SubjectPathRule.FILE
    full_measurement_reason: str | None = None
    read_only_graph: bool = False
    reports_function_measurements: bool = False
    coverage_scored_functions: bool = False
    relocatable_subject_family: str | None = None
    explicit_suite_only: bool = False
    depends_on_prior_suite_coverage: bool = True
    provides_suite_coverage: bool = False
    can_skip_empty_selection: Callable[[AdapterContext], bool] | None = None
    declaration_evidence: str | None = None
    declared_after: str | None = None
    declaration_order_reason: str = ""
    required_policy_table: str | None = None
    enforces_module_contracts: bool = False
    reports_clone_groups: bool = False
    file_local: bool = False
    metric_version: Callable[[CheckDef], str] | None = None
    with_language: Callable[[AdapterDescriptor, str], AdapterDescriptor] | None = None
    read_languages: Callable[[AdapterContext], Mapping[str | None, Sequence[str]]] | None = None
    source_gaps: Callable[[AdapterContext], Sequence[SourceGap]] | None = None

    @property
    def needs_suite_evidence(self) -> bool:
        """Report whether the adapter consumes suite evidence: test outcomes or another adapter's result."""
        return self.requires_tests or self.requires_adapter is not None

    @property
    def needs_suite(self) -> bool:
        """Report whether the adapter runs a test suite or consumes a suite's evidence."""
        return self.runs_suite or self.needs_suite_evidence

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
        """Return the required check ids from the validated earlier checks."""
        if not self.requires_tests or self.explicit_suite_only:
            return tuple(test_check_dependencies(requires, ()))
        dependencies = test_check_dependencies(requires, earlier)
        if self.depends_on_prior_suite_coverage:
            for check in earlier:
                descriptor = check.descriptor
                assert descriptor is not None
                if descriptor.provides_suite_coverage:
                    dependencies.append(check.id)
        return tuple(dependencies)

    def resolve_metric_version(self, default: str, required: CheckDef | None) -> str:
        """Return the metric version the adapter derives from its required check, else DEFAULT."""
        if self.metric_version is None or required is None:
            return default
        return self.metric_version(required)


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
PROFILE_DRIVER_VALIDATOR: Callable[[str, str], None] | None = None


def register_adapter(descriptor: AdapterDescriptor) -> AdapterDescriptor:
    """Validate and install a descriptor under its policy name."""
    name = descriptor.name
    label = f"adapter {name!r}"
    if name in ADAPTERS:
        raise ValueError(f"{label}: duplicate name")
    _validate_descriptor(descriptor, label)
    if (driver := descriptor.profile_rule.driver) is not None:
        if PROFILE_DRIVER_VALIDATOR is None:
            raise ValueError(f"{label}: no language fields configured for profile_rule.driver {driver!r}")
        PROFILE_DRIVER_VALIDATOR(label, driver)
    ADAPTERS[name] = descriptor
    return descriptor


def _validate_descriptor(descriptor: AdapterDescriptor, label: str) -> None:
    allowed_rules = tuple(SubjectPathRule)
    checks: tuple[tuple[Callable[[], bool], str], ...] = (
        (
            lambda: isinstance(vars(descriptor).get("profile_rule"), ProfileRule),
            "profile_rule must be a ProfileRule",
        ),
        (lambda: _validate_adapter_keys(descriptor.keys, label), "keys must be a tuple"),
        (lambda: descriptor.budget is None or callable(descriptor.budget), "budget must be callable"),
        (lambda: descriptor.measures in ("tree", "history"), "measures must be 'tree' or 'history'"),
        (
            lambda: descriptor.subject_path_rule in allowed_rules,
            "unknown subject_path_rule {descriptor.subject_path_rule!r}, "
            f"expected one of {', '.join(allowed_rules)}",
        ),
        (
            lambda: not (descriptor.file_local and descriptor.needs_suite),
            "file_local cannot be combined with a test suite or its evidence",
        ),
    )
    for predicate, message in checks:
        if not predicate():
            raise ValueError(f"{label}: {message.format(descriptor=descriptor)}")


def _validate_adapter_keys(keys: tuple[str, ...], label: str) -> bool:
    if not isinstance(keys, tuple):
        return False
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
    return True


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
    own_hits: int | None = None
    requires_execution: bool = True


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


def source_selection(context: AdapterContext) -> tuple[float, list[str], dict[str, str | None]]:
    """Select the check's source paths and classify their languages."""
    _, start, selected, _ = adapter_selection(context)
    return start, selected, source_languages(context.root, selected, context.config, context.classes)


@dataclass(frozen=True)
class ElispTestsSpec(SuiteSpec):
    """Keep the suite, load directories and execution budget from policy."""
    runner_language: ClassVar[str] = "lisp"
    suite: str
    load_path: tuple[str, ...]
    budget_seconds: int

    @property
    def declared_paths(self) -> tuple[str, ...]:
        """Name the suite file the ERT runner loads."""
        return (self.suite,)


def occurrence_spec(
    raw: RawTable, root: Path, path: Path, key: str, *, metric_version: str,
) -> ParsedSpec:
    """Read the baseline for a static occurrence check with a zero threshold."""
    return ParsedSpec(
        None, metric_version, ("static",), threshold=0,
        baseline=baseline_path(raw, root, path, key),
    )


def unavailable_measurement(kind: str, language: str | None) -> MeasurementUnavailableError:
    """Explain why a language cannot produce evidence for a requested measurement."""
    name = language or "unknown language"
    return MeasurementUnavailableError(f"{name}: {kind.replace('_', ' ')} not measured")


def language_measurement[**Args, Result](
    registry: LanguageRegistry, kind: str, language: str | None,
) -> Callable[Args, Result]:
    """Resolve a callable measurement from the supplied language records."""
    record = registry.get(language) if language is not None else None
    driver: Callable[Args, Result] | None = getattr(record, kind, None)
    if not callable(driver):
        raise unavailable_measurement(kind, language)
    return driver


def deferred_suite_translation[**Args, Result](
    registry: LanguageRegistry, language: str,
) -> Callable[Args, Result]:
    """Resolve a suite translator when its inputs are ready and failures can be reported."""
    def measure(*args: Args.args, **kwargs: Args.kwargs) -> Result:
        driver: Callable[Args, Result] = language_measurement(registry, "suite_translation", language)
        return driver(*args, **kwargs)

    return measure
