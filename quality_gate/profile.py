"""The required adapters and their standard policy bounds."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from . import languages
from .files import InventoryClasses, selection_classes, partition_languages, validate_inventory
from .policy import AdapterName, CheckDef, Config, ConfigError


@dataclass(frozen=True)
class ProfileRule:
    """Record an adapter's standard bounds and reasons, applicable driver and coverage obligations."""
    required: bool = field(kw_only=True)
    threshold: int | None = None
    driver: str | None = None
    language: str | None = None
    repository_wide: bool = field(default=False, kw_only=True)
    limits: tuple[tuple[str, int | float], ...] = ()
    threshold_reason: str | None = field(default=None, kw_only=True)
    limit_reasons: Mapping[str, str] = field(default_factory=dict, kw_only=True)

    def is_language_specific(self) -> bool:
        """Distinguish requirements that apply to detected languages from whole-repository rules."""
        return self.driver is not None or self.language is not None

    def supports(self, language: str, drivers: Mapping[str, languages.Language]) -> bool:
        """Check whether a language has the driver required by this profile entry."""
        if self.language is not None and self.language != language:
            return False
        return self.driver is None or getattr(drivers.get(language), self.driver, None) is not None

    def empty_selection_reason(
        self, files: list[str], classes: dict[str, str], drivers: Mapping[str, languages.Language],
    ) -> str | None:
        """Explain when an enforced check selected no files despite applicable repository inputs."""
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


_CRAP_REASON = "owner 2026-11-14: CRAP at most 6, with no baselines"
_SHAPE_REASON = "not derived: no recorded origin; derivation is queue row GTD"


PROFILE = {
    AdapterName.API_SHAPE: ProfileRule(0, AdapterName.API_SHAPE, required=True),
    AdapterName.CLONES: ProfileRule(
        0, required=True, limits=(("min_tokens", 50),),
        limit_reasons={
            "min_tokens": (
                "jscpd's default minimum clone size (its --min-tokens default); the gate pins jscpd"
            ),
        },
    ),
    AdapterName.COMMAND: ProfileRule(required=False),
    AdapterName.COMMENTS: ProfileRule(0, "comments", required=True),
    AdapterName.COMPAT_SHIMS: ProfileRule(0, "compat_shims", required=True),
    "dead_code": ProfileRule(0, required=True, language=languages.PYTHON),
    "domain_model": ProfileRule(required=False, driver="domain_model"),
    AdapterName.ELISP_CRAP: ProfileRule(
        6, "crap", languages.LISP, required=True, threshold_reason=_CRAP_REASON,
    ),
    AdapterName.ELISP_TESTS: ProfileRule(required=True, driver="suite_translation", language=languages.LISP),
    AdapterName.ENV_SURFACE: ProfileRule(0, "environment_reads", required=True),
    "fails_first": ProfileRule(0, "suite", required=True),
    AdapterName.LINT: ProfileRule(0, "lint", required=True),
    "module_contracts": ProfileRule(required=True, repository_wide=True),
    AdapterName.MODULE_GRAPH: ProfileRule(0, "module_edges", required=True),
    AdapterName.MODULE_TREE: ProfileRule(0, "module_edges", required=True, repository_wide=True),
    AdapterName.TREE_EDGES: ProfileRule(0, "module_edges", required=True, repository_wide=True),
    AdapterName.NAMES: ProfileRule(0, AdapterName.NAMES, required=True),
    AdapterName.PARALLEL_VARIANTS: ProfileRule(0, "shapes", required=False),
    AdapterName.PATH_SCOPE: ProfileRule(0, required=False),
    AdapterName.PYTHON_CRAP: ProfileRule(
        6, "crap", languages.PYTHON, required=True, threshold_reason=_CRAP_REASON,
    ),
    AdapterName.MUTATION: ProfileRule(0, "mutants", required=False),
    AdapterName.SHAPE: ProfileRule(
        0, "shape_facts", required=True,
        limits=(("max_chain", 6), ("clone_min_tokens", 30), ("clone_similarity", 0.95)),
        limit_reasons={
            "max_chain": _SHAPE_REASON,
            "clone_min_tokens": _SHAPE_REASON,
            "clone_similarity": _SHAPE_REASON,
        },
    ),
    AdapterName.PYTHON_TESTS: ProfileRule(
        required=True, driver="suite_translation", language=languages.PYTHON
    ),
    "secrets": ProfileRule(required=True, repository_wide=True),
    AdapterName.SHELL_CRAP: ProfileRule(
        6, "crap", languages.BASH, required=True, threshold_reason=_CRAP_REASON,
    ),
    AdapterName.SOURCE_CHARS: ProfileRule(0, required=True),
    AdapterName.SURFACE_OWNER: ProfileRule(0, "surfaces", required=True),
    AdapterName.TEST_COST: ProfileRule(required=False),
    "speculative_generality": ProfileRule(0, "speculative_generality", required=True),
    "swallowed_errors": ProfileRule(0, "swallowed_errors", required=True),
    AdapterName.TYPES: ProfileRule(0, "types", languages.PYTHON, required=True),
    AdapterName.UNTYPED_INTERIOR: ProfileRule(0, "untyped_interior", required=True),
    AdapterName.VARIANT_DISPATCH: ProfileRule(0, "variant_shapes", required=True),
    AdapterName.VERIFICATION: ProfileRule(0, required=True, language=languages.PYTHON),
}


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


def _enforced_checks(config: Config) -> dict[str, set[str]]:
    enforced: dict[str, set[str]] = {}
    for check in config.checks.values():
        if check.enforcement == "enforced":
            enforced.setdefault(check.adapter, set()).update(selection_classes(config, check))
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
            _require_language_coverage(
                requirement,
                rule,
                enforced.get(adapter),
                drivers,
                inventory_sources=_LanguageFiles(inventory=inventory, groups=groups))
        elif adapter not in enforced:
            raise ConfigError(f"{requirement} for the repository ({len(inventory)} files detected)")


@dataclass(frozen=True, kw_only=True)
class _LanguageFiles:
    inventory: InventoryClasses
    groups: dict[str, list[str]]


def _require_language_coverage(
    requirement: str,
    rule: ProfileRule,
    selected: set[str] | None,
    drivers: Mapping[str, languages.Language],
    *,
    inventory_sources: _LanguageFiles,
) -> None:
    for language, paths in inventory_sources.groups.items():
        if rule.supports(language, drivers) and not _selects_language(
            rule, selected, inventory_sources.inventory, paths
        ):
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
    """Require profile coverage for the candidate's detected languages and reject loosened thresholds."""
    _validate_check_thresholds(config)
    if root is not None and (root / ".git").exists():
        _, inventory, _ = validate_inventory(root, config)
        assert isinstance(inventory, InventoryClasses)
        _require_coverage(config, inventory, drivers)
    return config
