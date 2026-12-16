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
from .files import InventoryClasses, selection_classes, validate_inventory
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
) -> tuple[dict[str, dict[str | None, set[str]]], dict[str, list[CheckDef]]]:
    adapters: dict[str, dict[str | None, set[str]]] = {}
    checks: dict[str, list[CheckDef]] = {}
    for check in config.checks.values():
        checks.setdefault(check.adapter, []).append(check)
        selections = adapters.setdefault(check.adapter, {})
        for language in evidence_languages(config, check) or {None}:
            selections.setdefault(language, set()).update(selection_classes(config, check, inventory))
    return adapters, checks


def _require_coverage(
    config: Config,
    inventory: InventoryClasses,
    drivers: Mapping[str, languages.Language],
    *,
    root: Path,
    files: list[str],
) -> None:
    groups = detected_languages(inventory)
    coverage, checks = _configured_coverage(config, inventory)
    sources = _LanguageFiles(
        config=config, inventory=inventory, groups=groups, drivers=drivers, root=root, files=files,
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
            for check in checks.get(adapter, ()):
                _require_selected_languages_measured(descriptor, check, sources)
        elif None not in selected:
            raise ConfigError(f"{requirement} for the repository ({len(inventory)} files detected)")


def _require_selected_languages_measured(
    descriptor: AdapterDescriptor,
    check: CheckDef,
    sources: _LanguageFiles,
) -> None:
    """Refuse a required rule whose check reads code of a language without its driver."""
    inventory = sources.inventory
    context = AdapterContext(
        sources.root, sources.config, check, sources.files, inventory, f"check: {check.id}",
        {}, sources.root, inventory_files=sources.files, language_drivers=sources.drivers,
    )
    read = check_read_paths(context, descriptor)
    for language, paths in read.items():
        code = sorted(set(paths).intersection(inventory.code_paths))
        if not code:
            continue
        if language is not None and descriptor.profile_rule.supports(language, sources.drivers):
            continue
        described = "unknown language" if language is None else language
        path = code[0]
        raise ConfigError(
            f"{sources.config.path}: standard profile requires a {descriptor.name} check that measures "
            f"{described} code ({len(code)} files detected): "
            f"{path} in class {inventory.get(path)!r} is not measured"
        )


@dataclass(frozen=True, kw_only=True)
class _LanguageFiles:
    config: Config
    inventory: InventoryClasses
    groups: dict[str, list[str]]
    drivers: Mapping[str, languages.Language]
    root: Path
    files: list[str]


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
