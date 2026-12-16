"""The required adapters and their standard policy bounds."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from . import languages
from .adapter_core import (
    ADAPTERS, AdapterContext, AdapterDescriptor, ProfileRule, adapter_for, check_read_paths,
    detected_languages,
)
from .files import InventoryClasses, partition_languages, selection_classes, validate_inventory
from .module_graph import validate_contract_selection
from .policy import CheckDef, Config, ConfigError, evidence_languages, test_class_names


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


def _configured_coverage(
    config: Config, inventory: InventoryClasses,
) -> dict[str, dict[str | None, set[str]]]:
    adapters: dict[str, dict[str | None, set[str]]] = {}
    for check in config.checks.values():
        selections = adapters.setdefault(check.adapter, {})
        for language in evidence_languages(config, check) or {None}:
            selections.setdefault(language, set()).update(selection_classes(config, check, inventory))
    return adapters


def _require_coverage(
    config: Config,
    inventory: InventoryClasses,
    drivers: Mapping[str, languages.Language],
    *,
    root: Path,
    files: list[str],
) -> None:
    groups = detected_languages(inventory)
    coverage = _configured_coverage(config, inventory)
    sources = _LanguageFiles(
        config=config, inventory=inventory, groups=groups, drivers=drivers, root=root, files=files,
        unreadable=_unreadable_files(inventory, drivers),
    )
    for descriptor in sorted(ADAPTERS.values(), key=lambda item: item.profile_rule.coverage_priority):
        adapter, rule = descriptor.name, descriptor.profile_rule
        if not rule.required:
            continue
        requirement = f"{config.path}: standard profile requires a {adapter} check"
        selected = coverage.get(adapter, {})
        if not rule.repository_wide:
            _require_language_coverage(
                requirement, descriptor, selected, drivers, inventory_sources=sources,
            )
            _require_measured_languages(requirement, descriptor, sources)
        elif None not in selected:
            raise ConfigError(f"{requirement} for the repository ({len(inventory)} files detected)")


def _read_files(descriptor: AdapterDescriptor, sources: _LanguageFiles) -> set[str]:
    """Return the files an adapter's configured checks read, with or without a driver for them."""
    read: set[str] = set()
    for check in sources.config.checks.values():
        if check.adapter == descriptor.name:
            context = AdapterContext(
                sources.root, sources.config, check, sources.files, sources.inventory, f"check: {check.id}",
                {}, sources.root, inventory_files=sources.files, language_drivers=sources.drivers,
            )
            read.update(*check_read_paths(context, descriptor).values())
    return read


def _measured_languages(drivers: Mapping[str, languages.Language]) -> frozenset[str]:
    """Return the languages that some required per-file check measures."""
    return frozenset(
        language
        for descriptor in ADAPTERS.values()
        if descriptor.profile_rule.required and not descriptor.profile_rule.repository_wide
        for language in drivers
        if descriptor.profile_rule.supports(language, drivers)
        and languages.profile_applies(language, drivers)
    )


def _unreadable_files(
    inventory: InventoryClasses, drivers: Mapping[str, languages.Language],
) -> frozenset[str]:
    """Return the files whose language a required per-file check does not measure."""
    measured = _measured_languages(drivers)
    return frozenset(
        path for path, language in inventory.languages.items()
        if language not in measured and languages.profile_applies(language, drivers)
    )


def _unmeasured_code(descriptor: AdapterDescriptor, sources: _LanguageFiles) -> dict[str | None, list[str]]:
    """Group by language the code a rule must measure and has no driver for.

    The policy may leave code out of the rule's checks only while another required rule reads its
    language, so narrowing every check never lets unreadable code load.
    """
    inventory, rule = sources.inventory, descriptor.profile_rule
    tests = test_class_names(sources.config)
    candidates = (_read_files(descriptor, sources) | sources.unreadable) & inventory.code_paths
    supported = {language for language in sources.groups if rule.supports(language, sources.drivers)}
    return partition_languages({
        path: inventory.languages[path] for path in sorted(candidates)
        if languages.profile_applies(inventory.languages[path], sources.drivers)
        and inventory.languages[path] not in supported
        and not _excused_file(descriptor, inventory, path, tests)
    })


def _require_measured_languages(
    requirement: str, descriptor: AdapterDescriptor, sources: _LanguageFiles,
) -> None:
    """Refuse code in a language the rule has no driver for, naming the language and one file."""
    rule = descriptor.profile_rule
    for language, paths in _unmeasured_code(descriptor, sources).items():
        raise ConfigError(
            f"{requirement} that measures {language or 'unknown language'} code "
            f"({len(paths)} files detected): "
            f"{paths[0]} in class {sources.inventory.get(paths[0])!r} is not measured "
            f"(no {rule.driver} reader)"
        )


@dataclass(frozen=True, kw_only=True)
class _LanguageFiles:
    config: Config
    inventory: InventoryClasses
    groups: dict[str, list[str]]
    drivers: Mapping[str, languages.Language]
    root: Path
    files: list[str]
    unreadable: frozenset[str]


def _excused_file(
    descriptor: AdapterDescriptor, inventory: InventoryClasses, path: str, tests: frozenset[str],
) -> bool:
    """Report whether a check need not select a file whose language it judges."""
    if not descriptor.judges_non_code and path not in inventory.code_paths:
        return True
    return not descriptor.judges_tests and inventory.get(path) in tests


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
    tests = test_class_names(inventory_sources.config)
    for language, paths in inventory_sources.groups.items():
        if not languages.profile_applies(language, drivers):
            continue
        if not rule.supports(language, drivers):
            continue
        allowed = selected.get(language, shared)
        for path in paths:
            class_name = inventory.get(path)
            if class_name not in allowed and not _excused_file(descriptor, inventory, path, tests):
                raise ConfigError(
                    f"{requirement} selecting {language} ({len(paths)} files detected): "
                    f"{path} in class {class_name!r} is not selected",
                )


def _validate_required_checks(config: Config) -> None:
    for check in config.checks.values():
        descriptor = adapter_for(check.adapter)
        if descriptor is None or not descriptor.profile_rule.required:
            continue
        rule = descriptor.profile_rule
        if rule.threshold is not None:
            _validate_thresholds(config, check, rule)
            _validate_measurement_cutoffs(config, check, rule)


def validate(root: Path | None, config: Config, drivers: Mapping[str, languages.Language]) -> Config:
    """Require profile coverage for the candidate's detected languages and reject loosened checks."""
    _validate_required_checks(config)
    if root is not None and (root / ".git").exists():
        files, inventory, _ = validate_inventory(root, config)
        assert isinstance(inventory, InventoryClasses)
        validate_contract_selection(config, inventory)
        _require_coverage(config, inventory, drivers, root=root, files=files)
    return config
