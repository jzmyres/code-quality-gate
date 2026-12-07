"""The required adapters and their standard policy bounds."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from . import languages
from .adapter_core import ADAPTERS, ProfileRule, adapter_for, detected_languages
from .files import InventoryClasses, selection_classes, validate_inventory
from .module_graph import validate_contract_selection
from .policy import CheckDef, Config, ConfigError, crap_language, suite_language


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
)


def _threshold_error(
    config: Config, check: CheckDef, key: str, value: str | int | float, standard: str | int | float,
) -> ConfigError:
    return ConfigError(f"{config.path}: checks.{check.id}.{key}: {value}, standard is {standard}")


def _validate_thresholds(config: Config, check: CheckDef, rule: ProfileRule) -> None:
    threshold = check.threshold
    descriptor = check.descriptor
    assert descriptor is not None
    direction = descriptor.default_direction or check.direction
    assert rule.threshold is not None
    if threshold is None or threshold > rule.threshold or direction != "max":
        raise _threshold_error(
            config, check, "threshold", f"{threshold} ({direction})", f"{rule.threshold} (max)",
        )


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
            language = suite_language(check) or crap_language(check)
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
        if rule.is_language_specific():
            _require_language_coverage(
                requirement,
                rule,
                selected,
                drivers,
                inventory_sources=_LanguageFiles(inventory=inventory, groups=groups))
        elif None not in selected:
            raise ConfigError(f"{requirement} for the repository ({len(inventory)} files detected)")


@dataclass(frozen=True, kw_only=True)
class _LanguageFiles:
    inventory: InventoryClasses
    groups: dict[str, list[str]]


def _require_language_coverage(
    requirement: str,
    rule: ProfileRule,
    selected: Mapping[str | None, set[str]],
    drivers: Mapping[str, languages.Language],
    *,
    inventory_sources: _LanguageFiles,
) -> None:
    shared = selected.get(None)
    for language, paths in inventory_sources.groups.items():
        if rule.supports(language, drivers) and not _selects_language(
            rule, selected.get(language, shared), inventory_sources.inventory, paths
        ):
            raise ConfigError(f"{requirement} selecting {language} ({len(paths)} files detected)")


def _selects_language(
    rule: ProfileRule, selected: set[str] | None, inventory: InventoryClasses, paths: list[str],
) -> bool:
    if selected is None:
        return False
    return rule.repository_wide or any(inventory.get(path) in selected for path in paths)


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
        _require_coverage(config, inventory, drivers)
    return config
