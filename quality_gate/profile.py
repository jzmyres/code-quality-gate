"""The required adapters and their standard policy bounds."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from . import languages, lint, names
from .adapter_core import (
    ADAPTERS, AdapterContext, AdapterDescriptor, ProfileRule, check_read_paths,
)
from .files import Inventory, InventoryClasses, Repository, partition_languages, selection_classes
from .module_graph import validate_contract_selection
from .policy import CheckDef, Config, ConfigDocument, ConfigError, RawTable

_RUFF_FLOOR = "profile/ruff-floor"
_NAMES_FLOOR = "profile/names-floor"
_RUFF_NAME_EXEMPTIONS = ("ignore-names", "extend-ignore-names")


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


def _configured_coverage(
    config: Config, inventory: InventoryClasses,
) -> dict[str, dict[str | None, set[str]]]:
    adapters: dict[str, dict[str | None, set[str]]] = {}
    for check in config.checks.values():
        selections = adapters.setdefault(check.adapter, {})
        for language in config.evidence_languages(check) or {None}:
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
    groups = inventory.detected_languages()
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
    )


def _unreadable_files(
    inventory: InventoryClasses, drivers: Mapping[str, languages.Language],
) -> frozenset[str]:
    """Return the files whose language no required per-file check measures."""
    measured = _measured_languages(drivers)
    return frozenset(path for path, language in inventory.languages.items() if language not in measured)


def _unmeasured_code(descriptor: AdapterDescriptor, sources: _LanguageFiles) -> dict[str | None, list[str]]:
    """Group by language the code a rule must measure and has no driver for.

    The policy may leave code out of the rule's checks only while another required rule reads its
    language, so narrowing every check never lets unreadable code load.
    """
    inventory, rule = sources.inventory, descriptor.profile_rule
    tests = sources.config.test_classes
    candidates = (_read_files(descriptor, sources) | sources.unreadable) & inventory.code_paths
    supported = {language for language in sources.groups if rule.supports(language, sources.drivers)}
    return partition_languages({
        path: inventory.languages[path] for path in sorted(candidates)
        if inventory.languages[path] not in supported
        and not _excused_file(descriptor, inventory, path, tests)
    })


def _require_measured_languages(
    requirement: str, descriptor: AdapterDescriptor, sources: _LanguageFiles,
) -> None:
    """Refuse code in a language the rule has no driver for, naming the language and one file."""
    for language, paths in _unmeasured_code(descriptor, sources).items():
        raise ConfigError(
            f"{requirement} that measures {language or 'unknown language'} code "
            f"({len(paths)} files detected): "
            f"{paths[0]} in class {sources.inventory.get(paths[0])!r} is not measured "
            f"(no {descriptor.profile_rule.driver} reader)"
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
    tests = inventory_sources.config.test_classes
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


def _ruff_tables(settings: RawTable) -> tuple[RawTable, ...]:
    lint_table = settings.get("lint")
    return (settings, lint_table) if isinstance(lint_table, dict) else (settings,)


def _ruff_strings[Value](value: Value) -> tuple[str, ...]:
    return (
        tuple(item.strip() for item in value if isinstance(item, str) and item.strip())
        if isinstance(value, list) else ()
    )


def _ruff_selection(settings: RawTable) -> tuple[str, ...] | None:
    tables = _ruff_tables(settings)
    if not any("select" in table for table in tables):
        return None
    return tuple(
        code
        for table in tables
        for key in ("select", "extend-select")
        for code in _ruff_strings(table.get(key))
    )


def _validate_ruff_selection(
    config: Config, check: CheckDef, name: str, selection: tuple[str, ...],
) -> None:
    missing = [
        rule for rule in lint.RUFF_FLOOR_RULES
        if not any(
            code.upper() == "ALL" or rule.upper().startswith(code.upper())
            for code in selection
        )
    ]
    if missing:
        raise ConfigError(
            f"{config.path}: checks.{check.id}.ruff_config: {name}: select omits "
            f"{', '.join(missing)}, standard requires {', '.join(lint.RUFF_FLOOR_RULES)}",
            rule=_RUFF_FLOOR,
        )


def _exemption_entries[Value](value: Value) -> tuple[str, ...]:
    if isinstance(value, dict):
        return tuple(entry for item in value.values() for entry in _exemption_entries(item))
    if isinstance(value, str):
        return (value,) if value.strip() else ()
    return _ruff_strings(value)


def _exempts_rule(code: str, rule: str) -> bool:
    return rule.startswith(code) or (
        code.startswith(rule) and not rule[-1].isdigit() and code[len(rule)].isdigit()
    )


def _exempts_floor(entry: str) -> bool:
    code = entry.strip().upper()
    return code == "ALL" or any(_exempts_rule(code, rule) for rule in lint.RUFF_FLOOR_RULES)


def _exemption_error(
    config: Config, check: CheckDef, name: str, setting: str, entry: str,
) -> ConfigError:
    return ConfigError(
        f"{config.path}: checks.{check.id}.ruff_config: {name}: {setting}: "
        f"{entry} exempts a standard name or rule, standard allows no exemption",
        rule=_RUFF_FLOOR,
    )


def _validate_no_name_exemptions(
    config: Config, check: CheckDef, name: str, table: RawTable, prefix: str = "",
) -> None:
    for key, value in table.items():
        setting = f"{prefix}{key}"
        if key in _RUFF_NAME_EXEMPTIONS:
            for entry in _exemption_entries(value):
                raise _exemption_error(config, check, name, setting, entry)
        elif isinstance(value, dict):
            _validate_no_name_exemptions(config, check, name, value, f"{setting}.")


def _validate_no_rule_exemptions(
    config: Config, check: CheckDef, name: str, settings: RawTable,
) -> None:
    tables = [(settings, "")]
    lint_table = settings.get("lint")
    if isinstance(lint_table, dict):
        tables.append((lint_table, "lint."))
    for table, prefix in tables:
        for key in lint.RUFF_IGNORE_SETTINGS:
            for entry in _exemption_entries(table.get(key)):
                if _exempts_floor(entry):
                    raise _exemption_error(config, check, name, f"{prefix}{key}", entry)


def _validate_ruff_limits(
    config: Config, check: CheckDef, name: str, settings: RawTable,
) -> None:
    for key, value in lint.ruff_limits(settings).items():
        standard = lint.RUFF_FLOOR_LIMITS[key]
        if value > standard:
            raise ConfigError(
                f"{config.path}: checks.{check.id}.ruff_config: {name}: "
                f"{key} {value}, standard is at most {standard}",
                rule=_RUFF_FLOOR,
            )


def _validate_ruff_standard(config: Config, check: CheckDef, root: Path | None) -> None:
    spec = check.spec
    if root is None or not isinstance(spec, lint.LintSpec):
        return
    content = Repository(root).read_input(spec.ruff_path)
    if content is None:
        return
    settings = ConfigDocument(spec.ruff_path, content).ruff_settings()
    _validate_no_name_exemptions(config, check, spec.ruff_path, settings)
    _validate_no_rule_exemptions(config, check, spec.ruff_path, settings)
    selection = _ruff_selection(settings)
    if selection is not None:
        _validate_ruff_selection(config, check, spec.ruff_path, selection)
    _validate_ruff_limits(config, check, spec.ruff_path, settings)


def _validate_names_standard(config: Config) -> None:
    policy = config.names
    if policy is None:
        return
    missing = [name for name in names.STANDARD_BANNED_NAMES if name not in policy.banned]
    if missing:
        raise ConfigError(
            f"{config.path}: names.banned: missing {', '.join(missing)}, "
            f"standard requires {', '.join(names.STANDARD_BANNED_NAMES)}",
            rule=_NAMES_FLOOR,
        )
    if policy.min_length < names.STANDARD_MIN_NAME_LENGTH:
        raise ConfigError(
            f"{config.path}: names.min_length: {policy.min_length}, "
            f"standard is {names.STANDARD_MIN_NAME_LENGTH}",
            rule=_NAMES_FLOOR,
        )


def _validate_required_checks(config: Config, root: Path | None) -> None:
    for check in config.checks.values():
        descriptor = AdapterDescriptor.adapter_for(check.adapter)
        if descriptor is None:
            continue
        rule = descriptor.profile_rule
        if rule.threshold is not None:
            _validate_thresholds(config, check, rule)
            for key, standard in rule.limits:
                value = getattr(check.spec, key)
                if value > standard:
                    raise _threshold_error(config, check, key, value, standard)
        _validate_ruff_standard(config, check, root)


def validate(root: Path | None, config: Config, drivers: Mapping[str, languages.Language]) -> Config:
    """Require profile coverage for the candidate's detected languages and reject loosened checks."""
    _validate_required_checks(config, root)
    _validate_names_standard(config)
    if root is not None and (root / ".git").exists():
        files, inventory, _ = Inventory(root, config).classify()
        validate_contract_selection(config, inventory)
        _require_coverage(config, inventory, languages.Languages(drivers).profiled(), root=root, files=files)
    return config
