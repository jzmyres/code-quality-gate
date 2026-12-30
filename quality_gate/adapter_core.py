"""Describe checks and validate adapter registrations."""
from __future__ import annotations

from collections.abc import Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, ClassVar, NamedTuple, Never, Protocol, TypedDict, runtime_checkable

from . import thresholds
from .files import (
    DiffBaseOverride, InventoryClasses, MeasurementUnavailableError,
    select_files, source_languages,
)
from .gate_result import CheckResult, CheckRun
from .graph_evidence import GraphCache
from .guidance import AdapterGuidance, validate_advice
from .policy import (
    AdapterSpec,
    CheckDef,
    Config,
    ConfigError,
    LanguageRegistry as LanguageRegistry,
    MeasurementSource,
    ParsedSpec,
    PolicyParser,
    PolicyTable,
    CHECK_BUDGET_SECONDS,
    RawTable,
)
from .runner import CheckDeadline


@dataclass(frozen=True)
class CatalogRule:
    """Name one kind of finding and the languages it reads.

    A DELEGATED rule is an external analyser run for its own languages, while every other rule reads all
    the languages its adapter's drivers read.
    """
    FINDING: ClassVar[str] = "finding"
    REFUSAL: ClassVar[str] = "refusal"
    OCCURRENCES: ClassVar[str] = "occurrences"
    EXCESS: ClassVar[str] = "excess"
    EDGES: ClassVar[str] = "edges"
    NODES: ClassVar[str] = "nodes"
    UNITS: ClassVar[frozenset[str]] = frozenset({OCCURRENCES, EXCESS, EDGES, NODES})
    id: str
    languages: tuple[str, ...]
    unit: str = field(kw_only=True)
    delegated: bool = field(default=False, kw_only=True)
    diagnostic_code: bool = field(default=False, kw_only=True)
    kind: str = field(default=FINDING, kw_only=True)
    compares: str | None = field(default=None, kw_only=True)
    comparison_only: bool = field(default=False, kw_only=True)

    def __post_init__(self) -> None:
        if self.unit not in self.UNITS:
            choices = ", ".join(sorted(self.UNITS))
            raise ValueError(f"rule {self.id!r}: expected unit in {choices}, got {self.unit!r}")

    @staticmethod
    def catalog(
        languages: tuple[str, ...], *identifiers: str, unit: str, kind: str = FINDING,
        compares: str | None = None, comparison_only: bool = False,
    ) -> tuple["CatalogRule", ...]:
        """Name the kinds of finding an adapter's own readers report for LANGUAGES."""
        return tuple(
            CatalogRule(identifier, languages, unit=unit, kind=kind, compares=compares,
                        comparison_only=comparison_only)
            for identifier in identifiers
        )


@dataclass(frozen=True)
class ProfileRule:
    """Record an adapter's standard bounds and reasons and its applicable driver."""
    required: bool = field(kw_only=True)
    threshold: int | None = None
    driver: str | None = None
    repository_wide: bool = field(default=False, kw_only=True)
    limits: tuple[tuple[str, int | float], ...] = ()
    threshold_reason: str | None = field(default=None, kw_only=True)
    limit_reasons: Mapping[str, str] = field(default_factory=dict, kw_only=True)
    spread_rules: Mapping[str, str] = field(default_factory=dict, kw_only=True)
    spread_exceptions: Mapping[str, str] = field(default_factory=dict, kw_only=True)
    coverage_priority: int = field(default=0, repr=False, kw_only=True)
    measured_languages: Callable[[LanguageRegistry], Collection[str]] | None = field(
        default=None, repr=False, kw_only=True,
    )

    def __post_init__(self) -> None:
        if self.driver is None and not self.repository_wide:
            raise ValueError("ProfileRule requires a driver or repository_wide=True")
        if self.driver is not None and self.repository_wide:
            raise ValueError("ProfileRule cannot have both a driver and repository_wide=True")

    def spread_gaps(self, catalog: Collection[str]) -> list[str]:
        """List each positive limit lacking a spread rule in CATALOG or an explicit exception."""
        rules = dict(self.spread_rules)
        for key, limit in (("threshold", self.threshold), *self.limits):
            if limit and not self.spread_exceptions.get(key, "").strip():
                rules.setdefault(key, "")
        return [
            f"limit {key} names no rule for the same work spread over more parts"
            for key, rule in rules.items() if rule not in catalog
        ]

    def supports(self, language: str, drivers: LanguageRegistry) -> bool:
        """Check whether a declared reader measures the language: its own, or one that names it."""
        if self.measured_languages is not None:
            return language in self.measured_languages(drivers)
        return self.driver is None or declared_reader(drivers, self.driver, language) is not None

    def empty_selection_reason(
        self, files: list[str], classes: dict[str, str], drivers: LanguageRegistry,
    ) -> str | None:
        """Explain when a required check selected no files despite applicable repository inputs."""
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
        for language, paths in sorted(inventory.detected_languages().items())
        if rule.supports(language, drivers)
    ]
    return ", ".join(covered) or None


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


def _test_check_dependencies(
    requires: str | None, earlier: list[CheckDef], coverage: str | None = None,
) -> list[str]:
    """Use the named suite or all earlier suites providing the required evidence."""
    if requires is not None:
        return [requires]
    matches: Callable[[CheckDef], bool] = (
        (lambda check: coverage in check.suite_coverage) if coverage is not None
        else (lambda check: check.produces_tests)
    )
    return [check.id for check in earlier if matches(check)]


@dataclass(frozen=True)
class AdapterDescriptor:
    """Describe an adapter. A sampled measurement can vary on reruns of the same tree."""

    name: str
    keys: tuple[str, ...]
    parse: PolicyParser | None
    run: Callable[[AdapterContext], CheckResult] | None
    location_coverage: str = "none"
    display: Callable[[float], str] = thresholds.format_number
    subject_noun: str = ""
    failure_wording: str = "metric"
    requires_adapter: str | None = None
    requires_suite_coverage: str | None = None
    requires_tests: bool = False
    suite_evidence: bool = False
    budget: Callable[[AdapterSpec], int] | None = None
    parser_validates_keys: bool = False
    runs_suite: bool = field(kw_only=True)
    measures: MeasurementSource = field(kw_only=True)
    profile_rule: ProfileRule = field(kw_only=True)
    rules: tuple[CatalogRule, ...] = field(kw_only=True)
    judges_tests: bool = field(kw_only=True)
    judges_non_code: bool = field(kw_only=True)
    guidance: AdapterGuidance = field(kw_only=True)
    layer: str | None = None
    map_fields: tuple[str, ...] = ()
    change_check: bool = False
    sampled: bool = False
    run_selection: Callable[[AdapterContext, frozenset[str]], SelectedRun | str] | None = None
    full_measurement_reason: str | None = None
    read_only_graph: bool = False
    read_only_shapes: bool = False
    compares_static: bool = False
    reports_function_measurements: bool = False
    coverage_scored_functions: bool = False
    depends_on_prior_suite_coverage: bool = True
    provides_suite_coverage: bool = False
    can_skip_empty_selection: Callable[[AdapterContext], bool] | None = None
    declaration_evidence: str | None = None
    declared_after: tuple[str, ...] = ()
    declaration_order_reason: str = ""
    selects_inventory_code: bool = False
    reports_clone_groups: bool = False
    file_local: bool = False
    affected_by_change: bool = False
    compares: str | None = None
    metric_version: str | None = None
    with_language: Callable[[AdapterDescriptor, str], AdapterDescriptor] | None = None
    read_languages: Callable[[AdapterContext], Mapping[str | None, Sequence[str]]] | None = None
    source_gaps: Callable[[AdapterContext], Sequence[SourceGap]] | None = None
    static_subset: Callable[[AdapterContext], CheckResult] | None = None
    configuration_inputs: Callable[[CheckDef], Iterable[str]] = lambda _check: ()
    OCCURRENCE_FAILURE_WORDING: ClassVar[str] = "occurrences"

    @staticmethod
    def adapter_for(name: str | AdapterDescriptor | None) -> AdapterDescriptor | None:
        """Resolve a descriptor or registered adapter name for a threshold check."""
        if isinstance(name, AdapterDescriptor):
            return name
        return ADAPTERS.get(name) if name is not None else None

    @staticmethod
    def register_adapter(
        descriptor: AdapterDescriptor, *, capabilities: Collection[str],
        language_drivers: LanguageRegistry, peers: Collection[AdapterDescriptor],
    ) -> AdapterDescriptor:
        """Validate and install a descriptor whose rules match the capabilities and language readers."""
        name = descriptor.name
        label = f"adapter {name!r}"
        checks: tuple[tuple[Callable[[], bool], str], ...] = (
            (lambda: name not in ADAPTERS, "duplicate name"),
            (
                lambda: isinstance(vars(descriptor).get("profile_rule"), ProfileRule),
                "profile_rule must be a ProfileRule",
            ),
            (
                lambda: _names_rules(descriptor),
                "rules must be a non-empty tuple of CatalogRule with unique ids",
            ),
            (
                lambda: _rule_comparisons(descriptor),
                "compares must describe each base comparison on both the check and its rules",
            ),
            (lambda: _validate_adapter_keys(descriptor.keys, label), "keys must be a tuple"),
            (lambda: callable(descriptor.budget) or descriptor.budget is None, "budget must be callable"),
            (lambda: descriptor.measures in ("tree", "history"), "measures must be 'tree' or 'history'"),
            (
                lambda: (descriptor.file_local, descriptor.needs_suite) != (True, True),
                "file_local cannot be combined with a test suite or its evidence",
            ),
        )
        for predicate, message in checks:
            if not predicate():
                raise ValueError(f"{label}: {message.format(descriptor=descriptor)}")
        try:
            validate_advice(descriptor.guidance, label)
        except ConfigError as error:
            raise ValueError(str(error)) from error
        _validate_spread(descriptor, peers, label)
        driver = descriptor.profile_rule.driver
        if driver not in {None, *capabilities}:
            raise ValueError(
                f"{label}: profile_rule.driver {driver!r} is not a measurement, "
                f"expected one of {', '.join(capabilities)}",
            )
        _validate_rule_languages(descriptor, label, language_drivers)
        ADAPTERS[name] = descriptor
        return descriptor

    @staticmethod
    def remove_adapter(name: str) -> None:
        """Drop the descriptor registered under the supplied name."""
        ADAPTERS.pop(name, None)

    @staticmethod
    def adapter_names() -> tuple[str, ...]:
        """Return the registered policy names in registration order."""
        return tuple(ADAPTERS)

    @property
    def needs_suite_evidence(self) -> bool:
        """Report whether the adapter consumes suite evidence: test outcomes or another adapter's result."""
        return self.requires_tests or self.requires_adapter is not None or self.suite_evidence

    @property
    def needs_suite(self) -> bool:
        """Report whether the adapter runs a test suite or consumes a suite's evidence."""
        return self.runs_suite or self.needs_suite_evidence

    def budget_seconds(self, spec: AdapterSpec) -> int:
        """Return the configured execution limit or the standard budget."""
        return CHECK_BUDGET_SECONDS if self.budget is None else self.budget(spec)

    def required_checks(
        self, requires: str | None, earlier: list[CheckDef]
    ) -> tuple[str, ...]:
        """Return the required check ids from the validated earlier checks."""
        if not self.requires_tests:
            return tuple(_test_check_dependencies(requires, []))
        dependencies = _test_check_dependencies(requires, earlier, self.requires_suite_coverage)
        if self.depends_on_prior_suite_coverage:
            for check in earlier:
                descriptor = check.descriptor
                assert descriptor is not None
                if descriptor.provides_suite_coverage:
                    dependencies.append(check.id)
        return tuple(dependencies)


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


ADAPTERS: dict[str, AdapterDescriptor] = {}


def _read_languages(profile: ProfileRule, language_drivers: LanguageRegistry) -> set[str]:
    """Name the languages the profile's drivers read, none when the adapter reads no language."""
    if profile.driver is None:
        return set()
    return {language for language in language_drivers if profile.supports(language, language_drivers)}


def _covered_languages(rule: CatalogRule, rules: tuple[CatalogRule, ...]) -> set[str]:
    """Name the languages RULE answers for, which delegated analysers share between them."""
    analysers = [peer for peer in rules if peer.delegated] if rule.delegated else [rule]
    return {language for peer in analysers for language in peer.languages}


def _validate_rule_languages(
    descriptor: AdapterDescriptor, label: str, language_drivers: LanguageRegistry,
) -> None:
    """Refuse a rule whose languages differ from those the adapter's drivers read."""
    read = _read_languages(descriptor.profile_rule, language_drivers)
    for rule in descriptor.rules:
        if extra := sorted(set(rule.languages) - read):
            raise ValueError(f"{label}: rule {rule.id!r} lists {extra[0]!r}, which its drivers do not read")
        if missing := sorted(read - _covered_languages(rule, descriptor.rules)):
            raise ValueError(f"{label}: rule {rule.id!r} omits {missing[0]!r}, which its drivers read")


def _names_rules(descriptor: AdapterDescriptor) -> bool:
    rules = vars(descriptor).get("rules")
    if not isinstance(rules, tuple):
        return False
    identifiers = {rule.id for rule in rules if isinstance(rule, CatalogRule)} - {""}
    return bool(rules) and len(identifiers) == len(rules)


def _valid_comparison(value: str | None, *, required: bool) -> bool:
    if value is None:
        return not required
    return isinstance(value, str) and bool(value.strip())


def _rule_comparisons(descriptor: AdapterDescriptor) -> bool:
    declared = any(rule.compares is not None for rule in descriptor.rules)
    if not _valid_comparison(descriptor.compares, required=declared):
        return False
    return declared == bool(descriptor.compares) and all(
        _valid_comparison(rule.compares, required=rule.comparison_only)
        for rule in descriptor.rules
    )


def _validate_spread(
    descriptor: AdapterDescriptor, peers: Collection[AdapterDescriptor], label: str,
) -> None:
    catalog = {f"{owner.name}/{rule.id}" for owner in (*peers, descriptor) for rule in owner.rules}
    if gaps := descriptor.profile_rule.spread_gaps(catalog):
        raise ValueError(f"{label}: {gaps[0]}")


def _validate_adapter_keys(keys: tuple[str, ...], label: str) -> bool:
    if not isinstance(keys, tuple):
        return False
    seen = set(CheckDef.COMMON_KEYS)
    try:
        for index, key in enumerate(keys):
            field = f"keys[{index}]"
            declared = PolicyTable({field: key}, label)
            declared.unique(
                seen, declared.string(field), field, "a distinct adapter key",
                actual=f"duplicate or reserved key {key!r}",
            )
    except ConfigError as error:
        raise ValueError(str(error)) from error
    return True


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
    base_override: DiffBaseOverride = field(default_factory=DiffBaseOverride)
    replay: tuple[CheckResult, ...] = field(default=(), kw_only=True)
    inventory_files: list[str] = field(kw_only=True)
    language_drivers: LanguageRegistry = field(kw_only=True)
    measure_static: Callable[
        [AdapterContext, AdapterContext, list[str]],
        tuple[dict[str, CheckResult], dict[str, CheckResult]],
    ] | None = field(default=None, kw_only=True)
    graph_cache: GraphCache | None = field(default=None, kw_only=True)
    changed_only: bool = field(default=False, kw_only=True)
    preflight: bool = field(default=False, kw_only=True)
    selection_note: str = field(default="", kw_only=True)
    pending: bool = field(default=False, kw_only=True)
    partial_coverage: bool = field(default=False, kw_only=True)
    settings_root: Path | None = field(default=None, kw_only=True)
    ignore_suppressions: bool = field(default=False, kw_only=True)
    builtin_rules: Mapping[str, tuple[CatalogRule, ...]] = field(default_factory=dict, kw_only=True)
    continuations: dict[str, Callable[[AdapterContext], CheckResult]] = field(
        default_factory=dict, kw_only=True,
    )

    @property
    def production_paths(self) -> Iterator[str]:
        """Yield all inventoried code paths outside the suite."""
        return (
            path for path, kind in self.classes.items()
            if InventoryClasses.is_code(kind) and not InventoryClasses.is_test(kind)
        )

    @property
    def test_paths(self) -> frozenset[str]:
        """List the inventory files that a test-flagged class holds."""
        return frozenset(
            path for path in self.inventory_files
            if InventoryClasses.is_test(self.classes.get(path))
        )

    def test_files(self, language: str) -> list[str]:
        """List the test paths written in LANGUAGE."""
        paths = sorted(self.test_paths)
        kinds = source_languages(self.root, paths, self.classes)
        return [path for path in paths if kinds[path] == language]

    def registered_languages(self, paths: list[str]) -> dict[str, str]:
        """Keep the paths whose language has a driver."""
        classified = source_languages(self.root, paths, self.classes)
        return {
            path: kind for path, kind in classified.items()
            if kind is not None and kind in self.language_drivers
        }


class _AdapterSelection(NamedTuple):
    """Keep the parsed adapter spec with the run and inventory used to execute it."""

    spec: AdapterSpec
    run: CheckRun
    files: list[str]
    classes: list[str]


def adapter_selection(context: AdapterContext) -> _AdapterSelection:
    """Start the check's run and return it with the policy specification and selected files."""
    check = context.check
    run = CheckRun(check, context.prefix)
    CheckDeadline.mark("file selection")
    selected, names = select_files(
        context.config, check, context.files, context.classes, context.language_drivers,
    )
    return _AdapterSelection(check.spec, run, selected, names)


def source_selection(context: AdapterContext) -> tuple[CheckRun, list[str], dict[str, str | None]]:
    """Select the check's source paths and classify their languages."""
    _, run, selected, _ = adapter_selection(context)
    return run, selected, source_languages(context.root, selected, context.classes)


def occurrence_spec(
    raw: RawTable, root: Path, path: Path, key: str, *, metric_version: str,
) -> ParsedSpec:
    """Read the zero threshold for a static occurrence check."""
    return ParsedSpec(None, metric_version, ("static",), threshold=0)


def declared_reader[Reader](
    registry: LanguageRegistry, kind: str, language: str | None,
) -> Reader | None:
    """Look up the reader a language's record declares for a measurement."""
    record = registry.get(language) if language is not None else None
    return None if record is None else record.measurement(kind)


def language_measurement[**Args, Result](
    registry: LanguageRegistry, kind: str, language: str | None,
) -> Callable[Args, Result]:
    """Resolve a callable measurement, raising when the language declares none."""
    reader: Callable[Args, Result] | None = declared_reader(registry, kind, language)
    if reader is None:
        name = language or "unknown language"
        raise MeasurementUnavailableError(f"{name}: {kind.replace('_', ' ')} not measured")
    return reader


def skip_language[Language, Group](
    _language: Language, _group: Group, _error: MeasurementUnavailableError,
) -> tuple[Never, ...]:
    """Leave out a language without a reader, whose absence the ledger records."""
    return ()


def refuse_language[Language, Group](
    _language: Language, _group: Group, error: MeasurementUnavailableError,
) -> Never:
    """Stop the measurement at a language without a reader."""
    raise error


def run_readers[Language, Group, Reader, Row](
    groups: Mapping[Language, Group],
    reader_for: Callable[[Language], Reader],
    read: Callable[[Language, Reader, Group], Iterable[Row]],
    *,
    missing: Callable[[Language, Group, MeasurementUnavailableError], Iterable[Row]],
) -> list[Row]:
    """Join the rows READ takes from each language's reader, or MISSING gives where none is declared."""
    rows: list[Row] = []
    for language, group in groups.items():
        try:
            reader = reader_for(language)
        except MeasurementUnavailableError as error:
            rows.extend(missing(language, group, error))
        else:
            rows.extend(read(language, reader, group))
    return rows
