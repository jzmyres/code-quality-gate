"""The required adapters and their standard policy bounds."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from . import languages
from .adapter_core import ADAPTERS, AdapterDescriptor, ProfileRule, adapter_for, detected_languages
from .files import InventoryClasses, selection_classes, validate_inventory
from .module_graph import validate_contract_selection
from .policy import CheckDef, Config, ConfigError, check_language, test_class_names


@dataclass(frozen=True, kw_only=True)
class _AlarmFix:
    """Name a gate commit and the unittest that reproduces its false alarm."""

    commit: str
    test_id: str


@dataclass(frozen=True, kw_only=True)
class _AlarmReview:
    """Record a review of one detector on one repository."""

    adapter: str
    repository: str
    date: str
    findings: int
    false_alarms: int
    fixes: tuple[_AlarmFix, ...] = ()


ALARMS = (
    _AlarmReview(
        adapter="variant_dispatch", repository="spacemacs-config", date="2026-12-01",
        findings=143, false_alarms=76,
        fixes=(
            _AlarmFix(
                commit="2afb8a8",
                test_id="test_variant_dispatch.VocabularyLiteralTests."
                "test_a_module_without_a_dependency_cannot_copy_the_table",
            ),
            _AlarmFix(
                commit="812d9f6",
                test_id="test_variant_dispatch.LispDispatchTests."
                "test_fixed_arguments_preserve_a_dependent_copy",
            ),
        ),
    ),
    _AlarmReview(
        adapter="speculative_generality", repository="spacemacs-config", date="2026-12-01",
        findings=37, false_alarms=18,
        fixes=(_AlarmFix(
            commit="0b638c0",
            test_id="test_speculative_generality.SpeculativeGeneralityTests."
            "test_elisp_revert_callback_signature_is_not_speculative",
        ),),
    ),
    _AlarmReview(
        adapter="shape", repository="spacemacs-config", date="2026-12-01",
        findings=10, false_alarms=9,
        fixes=(_AlarmFix(
            commit="0b638c0",
            test_id="test_shape.SharedShapeTests.test_elisp_pcase_predicate_is_used",
        ),),
    ),
    _AlarmReview(
        adapter="speculative_generality", repository="code-quality-gate", date="2026-12-06",
        findings=1, false_alarms=1,
        fixes=(_AlarmFix(
            commit="dbb0749",
            test_id="test_speculative_generality.SpeculativeGeneralityTests."
            "test_protocol_method_parameters_are_not_judged",
        ),),
    ),
    _AlarmReview(
        adapter="shape", repository="code-quality-gate", date="2026-12-06",
        findings=1, false_alarms=1,
        fixes=(_AlarmFix(
            commit="4572b61",
            test_id="test_shape.SharedShapeTests.test_python_protocol_method_is_not_uncalled",
        ),),
    ),
    _AlarmReview(
        adapter="swallowed_errors", repository="code-quality-gate", date="2026-12-12",
        findings=3, false_alarms=3,
        fixes=(
            _AlarmFix(
                commit="315652e",
                test_id="test_swallowed_errors.SwallowedErrorsTests."
                "test_python_logging_exception_and_exc_info_preserve_errors",
            ),
            _AlarmFix(
                commit="315652e",
                test_id="test_swallowed_errors.SwallowedErrorsTests."
                "test_python_suppress_requires_a_genuine_import",
            ),
            _AlarmFix(
                commit="315652e",
                test_id="test_swallowed_errors.SwallowedErrorsTests."
                "test_elisp_success_clause_and_named_handlers",
            ),
        ),
    ),
)


def _threshold_error(
    config: Config, check: CheckDef, key: str, value: str | int | float | None, standard: str | int | float,
) -> ConfigError:
    return ConfigError(f"{config.path}: checks.{check.id}.{key}: {value}, standard is {standard}")


def _validate_thresholds(config: Config, check: CheckDef, rule: ProfileRule) -> None:
    threshold = check.threshold
    descriptor = check.descriptor
    assert descriptor is not None
    assert rule.threshold is not None
    if threshold is None or threshold > rule.threshold:
        raise _threshold_error(config, check, "threshold", threshold, rule.threshold)


def _validate_measurement_cutoffs(config: Config, check: CheckDef, rule: ProfileRule) -> None:
    for key, standard in rule.limits:
        value = getattr(check.spec, key)
        if value > standard:
            raise _threshold_error(config, check, key, value, standard)


def _configured_coverage(config: Config) -> dict[str, dict[str | None, set[str]]]:
    adapters: dict[str, dict[str | None, set[str]]] = {}
    for check in config.checks.values():
        selections = adapters.setdefault(check.adapter, {})
        if check.enforcement == "enforced":
            language = check_language(check)
            selections.setdefault(language, set()).update(selection_classes(config, check))
    return adapters


def _detector_has_evidence(adapter: str) -> bool:
    repositories: set[str] = set()
    for review in ALARMS:
        if review.adapter != adapter:
            continue
        if review.false_alarms > 0 and not review.fixes:
            return False
        repositories.add(review.repository)
    return len(repositories) >= 2


def _requires_enforced_check(config: Config, adapter: str, rule: ProfileRule, *, configured: bool) -> bool:
    if not rule.required:
        return False
    if not rule.detector or _detector_has_evidence(adapter):
        return True
    if not configured:
        raise ConfigError(f"{config.path}: standard profile requires a {adapter} check")
    return False


def _require_coverage(
    config: Config, inventory: InventoryClasses, drivers: Mapping[str, languages.Language],
) -> None:
    groups = detected_languages(inventory)
    coverage = _configured_coverage(config)
    for descriptor in sorted(ADAPTERS.values(), key=lambda item: item.profile_rule.coverage_priority):
        adapter, rule = descriptor.name, descriptor.profile_rule
        if not _requires_enforced_check(config, adapter, rule, configured=adapter in coverage):
            continue
        requirement = f"{config.path}: standard profile requires an enforced {adapter} check"
        selected = coverage.get(adapter, {})
        if not rule.repository_wide:
            _require_language_coverage(
                requirement,
                descriptor,
                selected,
                drivers,
                inventory_sources=_LanguageFiles(config=config, inventory=inventory, groups=groups))
        elif None not in selected:
            raise ConfigError(f"{requirement} for the repository ({len(inventory)} files detected)")


@dataclass(frozen=True, kw_only=True)
class _LanguageFiles:
    config: Config
    inventory: InventoryClasses
    groups: dict[str, list[str]]


def _unjudged_classes(config: Config, descriptor: AdapterDescriptor) -> frozenset[str]:
    """Name the classes whose files the check does not judge, so the profile does not require them."""
    tests = test_class_names(config)
    return frozenset(
        name for name, definition in config.classes.items()
        if (name in tests and not descriptor.judges_tests)
        or (not definition.code and not descriptor.judges_non_code)
    )


def _require_language_coverage(
    requirement: str,
    descriptor: AdapterDescriptor,
    selected: Mapping[str | None, set[str]],
    drivers: Mapping[str, languages.Language],
    *,
    inventory_sources: _LanguageFiles,
) -> None:
    rule = descriptor.profile_rule
    inventory = inventory_sources.inventory
    shared = selected.get(None, set())
    unjudged = _unjudged_classes(inventory_sources.config, descriptor)
    for language, paths in inventory_sources.groups.items():
        if not rule.supports(language, drivers):
            continue
        allowed = unjudged | selected.get(language, shared)
        for path in paths:
            class_name = inventory.get(path)
            if class_name not in allowed:
                raise ConfigError(
                    f"{requirement} selecting {language} ({len(paths)} files detected): "
                    f"{path} in class {class_name!r} is not selected",
                )


def _measured_languages(drivers: Mapping[str, languages.Language]) -> frozenset[str]:
    """Return the languages that some required per-file check measures."""
    return frozenset(
        language
        for descriptor in ADAPTERS.values()
        if descriptor.profile_rule.required and not descriptor.profile_rule.repository_wide
        for language in drivers
        if descriptor.profile_rule.supports(language, drivers)
    )


def _require_code_is_measured(
    config: Config,
    inventory: InventoryClasses,
    drivers: Mapping[str, languages.Language],
    non_code: set[str],
) -> None:
    """Refuse a code file that no required per-file check can measure, whatever its class declares."""
    measured = _measured_languages(drivers)
    for path, language in inventory.languages.items():
        class_name = inventory.get(path)
        if class_name in non_code or language in measured:
            continue
        described = "unknown language" if language is None else language
        raise ConfigError(
            f"{config.path}: standard profile has no required check that measures {described} code: "
            f"{path} in class {class_name!r} is not measured"
        )


def _validate_check_thresholds(config: Config) -> None:
    for check in config.checks.values():
        descriptor = adapter_for(check.adapter)
        if descriptor is None:
            continue
        rule = descriptor.profile_rule
        if rule.required and rule.threshold is not None:
            _validate_thresholds(config, check, rule)
            _validate_measurement_cutoffs(config, check, rule)


def validate(root: Path | None, config: Config, drivers: Mapping[str, languages.Language]) -> Config:
    """Require profile coverage for the candidate's detected languages and reject loosened thresholds."""
    _validate_check_thresholds(config)
    if root is not None and (root / ".git").exists():
        _, inventory, _ = validate_inventory(root, config)
        assert isinstance(inventory, InventoryClasses)
        validate_contract_selection(config, inventory)
        non_code = {name for name, definition in config.classes.items() if not definition.code}
        _require_code_is_measured(config, inventory, drivers, non_code)
        _require_coverage(config, inventory, drivers)
    return config
