"""The required adapters and their standard policy bounds."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from . import languages
from .files import InventoryClasses, _selection_classes, partition_languages, validate_inventory
from .policy import AdapterName, CheckDef, Config, ConfigError


@dataclass(frozen=True)
class ProfileRule:
    required: bool
    threshold: int | None = None
    driver: str | None = None
    language: str | None = None
    repository_wide: bool = False
    limits: tuple[tuple[str, int | float], ...] = ()

    def is_language_specific(self) -> bool:
        return self.driver is not None or self.language is not None

    def supports(self, language: str, drivers: Mapping[str, languages.Language]) -> bool:
        if self.language is not None and self.language != language:
            return False
        return self.driver is None or getattr(drivers.get(language), self.driver, None) is not None

    def empty_selection_reason(
        self, files: list[str], classes: dict[str, str], drivers: Mapping[str, languages.Language],
    ) -> str | None:
        if not self.required:
            return None
        if not self.is_language_specific():
            return f"the inventory detects {len(files)} files" if files else None
        if isinstance(classes, InventoryClasses):
            return _covered_language_counts(self, classes, drivers)
        return None


def _covered_language_counts(
    rule: ProfileRule, inventory: InventoryClasses, drivers: Mapping[str, languages.Language],
) -> str | None:
    covered = [
        f"{language}: {len(paths)} files detected"
        for language, paths in sorted(_detected_languages(inventory).items())
        if rule.supports(language, drivers)
    ]
    return ", ".join(covered) or None


PROFILE = {
    AdapterName.CLONES: ProfileRule(True, 0, limits=(("min_tokens", 50),)),
    AdapterName.COMMAND: ProfileRule(False),
    AdapterName.COMMENTS: ProfileRule(True, 0, "comments"),
    AdapterName.COMPAT_SHIMS: ProfileRule(True, 0, "compat_shims"),
    "dead_code": ProfileRule(True, 0, language=languages.PYTHON),
    "domain_model": ProfileRule(False, driver="domain_model"),
    AdapterName.ELISP_CRAP: ProfileRule(True, 6, "crap", languages.LISP),
    AdapterName.ELISP_TESTS: ProfileRule(True, driver="suite_translation", language=languages.LISP),
    AdapterName.ENV_SURFACE: ProfileRule(True, 0, "environment_reads"),
    "fails_first": ProfileRule(True, 0, "suite"),
    AdapterName.LINT: ProfileRule(True, 0, "lint"),
    "module_contracts": ProfileRule(True, repository_wide=True),
    AdapterName.MODULE_GRAPH: ProfileRule(True, 0, "module_edges"),
    AdapterName.MODULE_TREE: ProfileRule(True, 0, "module_edges", repository_wide=True),
    AdapterName.NAMES: ProfileRule(True, 0, "names"),
    AdapterName.PYTHON_CRAP: ProfileRule(True, 6, "crap", languages.PYTHON),
    "python_mutation": ProfileRule(False, language=languages.PYTHON),
    AdapterName.SHAPE: ProfileRule(
        True, 0, "shape_facts",
        limits=(("max_chain", 6), ("clone_min_tokens", 30), ("clone_similarity", 0.95)),
    ),
    AdapterName.PYTHON_TESTS: ProfileRule(True, driver="suite_translation", language=languages.PYTHON),
    "secrets": ProfileRule(True, repository_wide=True),
    AdapterName.SOURCE_CHARS: ProfileRule(True, 0),
    "speculative_generality": ProfileRule(True, 0, "speculative_generality"),
    "swallowed_errors": ProfileRule(True, 0, "swallowed_errors"),
    AdapterName.TYPES: ProfileRule(True, 0, "types", languages.PYTHON),
    AdapterName.VARIANT_DISPATCH: ProfileRule(True, 0, "variant_shapes"),
    AdapterName.VERIFICATION: ProfileRule(True, 0, language=languages.PYTHON),
}


def _threshold_error(
    config: Config, check: CheckDef, key: str, value: object, standard: object,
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


def _enforced_checks(config: Config) -> dict[str, set[str]]:
    enforced: dict[str, set[str]] = {}
    for check in config.checks.values():
        if check.enforcement == "enforced":
            enforced.setdefault(check.adapter, set()).update(_selection_classes(config, check))
    if config.module_contracts:
        enforced["module_contracts"] = set()
    return enforced


def _require_coverage(
    config: Config, inventory: InventoryClasses, drivers: Mapping[str, languages.Language],
) -> None:
    groups = _detected_languages(inventory)
    enforced = _enforced_checks(config)
    for adapter, rule in PROFILE.items():
        if not rule.required:
            continue
        requirement = f"{config.path}: standard profile requires an enforced {adapter} check"
        if rule.is_language_specific():
            _require_language_coverage(requirement, rule, enforced.get(adapter), inventory, groups, drivers)
        elif adapter not in enforced:
            raise ConfigError(f"{requirement} for the repository ({len(inventory)} files detected)")


def _require_language_coverage(
    requirement: str, rule: ProfileRule, selected: set[str] | None, inventory: InventoryClasses,
    groups: dict[str, list[str]], drivers: Mapping[str, languages.Language],
) -> None:
    for language, paths in groups.items():
        if rule.supports(language, drivers) and not _selects_language(rule, selected, inventory, paths):
            raise ConfigError(f"{requirement} selecting {language} ({len(paths)} files detected)")


def _selects_language(
    rule: ProfileRule, selected: set[str] | None, inventory: InventoryClasses, paths: list[str],
) -> bool:
    if selected is None:
        return False
    return rule.repository_wide or any(inventory.get(path) in selected for path in paths)


def _detected_languages(inventory: InventoryClasses) -> dict[str, list[str]]:
    return {
        language: paths for language, paths in partition_languages(inventory.languages).items()
        if language is not None
    }


def _validate_check_thresholds(config: Config) -> None:
    for check in config.checks.values():
        rule = PROFILE.get(check.adapter)
        if rule is not None and rule.required and rule.threshold is not None:
            _validate_thresholds(config, check, rule)
            _validate_measurement_cutoffs(config, check, rule)


def validate(root: Path | None, config: Config, drivers: Mapping[str, languages.Language]) -> Config:
    _validate_check_thresholds(config)
    if root is not None and (root / ".git").exists():
        _, inventory, _ = validate_inventory(root, config)
        assert isinstance(inventory, InventoryClasses)
        _require_coverage(config, inventory, drivers)
    return config
