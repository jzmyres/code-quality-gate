"""The standard profile: the settings it fixes and the code that applies it to a policy."""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import replace
from pathlib import Path

from . import languages, lint
from .adapter_core import ADAPTERS, AdapterDescriptor
from .files import Inventory, InventoryClasses, Repository, select_files, source_languages
from .policy import (
    CheckDef, Config, ConfigDocument, ConfigError, GateError, PolicyTable, RawTable,
)

_RUFF_FLOOR = "profile/ruff-floor"
_RUFF_NAME_EXEMPTIONS = ("ignore-names", "extend-ignore-names")
_SUITE_ADAPTER = "tests"
_CRAP_ADAPTER = "crap"
_UNTYPED_ADAPTER = "untyped_interior"
_KNOWN_SOURCES = ("json.loads", "json.load", "tomllib.loads", "tomllib.load")


def _standard_ids() -> dict[str, str]:
    """Name the one check of each required adapter that needs no suite of its own."""
    return {
        descriptor.name.replace("_", "-"): descriptor.name
        for descriptor in sorted(
            (item for item in ADAPTERS.values() if item.profile_rule.required),
            key=lambda item: item.profile_rule.coverage_priority,
        )
        if descriptor.name not in (_SUITE_ADAPTER, _CRAP_ADAPTER)
    }


def _crap_check_ids(drivers: Mapping[str, languages.Language]) -> dict[str, str]:
    return {
        language: record.crap.check_id
        for language, record in drivers.items()
        if record.crap is not None
    }


def _judged_languages(
    descriptor: AdapterDescriptor, drivers: Mapping[str, languages.Language], inventory: InventoryClasses,
) -> Iterator[str]:
    """List the language of each inventoried file that the adapter judges and reads."""
    for path, language in inventory.languages.items():
        judged = descriptor.judges_tests or not InventoryClasses.is_test(inventory.get(path))
        if judged and language is not None and descriptor.profile_rule.supports(language, drivers):
            yield language


def _validate_check_ids(config: Config, drivers: Mapping[str, languages.Language]) -> None:
    """Keep each standard check at its own id, including each language's coverage check."""
    standard = _standard_ids()
    coverage = _crap_check_ids(drivers)
    owners = standard | dict.fromkeys(coverage.values(), _CRAP_ADAPTER)
    ids = {adapter: name for name, adapter in standard.items()}
    for check in config.checks.values():
        key = f"{config.path}: checks.{check.id}.adapter"
        owner = owners.get(check.id, check.adapter)
        if owner != check.adapter:
            raise ConfigError(f"{key}: expected the standard adapter {owner!r}, got {check.adapter!r}")
        expected = ids.get(check.adapter, check.id)
        if check.crap_language is not None:
            expected = coverage[check.crap_language]
        if check.id != expected:
            raise ConfigError(
                f"{key}: expected check id {expected!r} for adapter {check.adapter!r}, "
                f"got {check.id!r}"
            )


def _standard_table(adapter: str, fields: PolicyTable) -> RawTable:
    table = {"adapter": adapter, **fields.fields}
    if adapter == _UNTYPED_ADAPTER:
        sources = fields.strings("sources", ())
        for index, source in enumerate(sources):
            if source in _KNOWN_SOURCES:
                raise fields.error(f"sources[{index}]", "an additional parser", repr(source))
        table["sources"] = [*_KNOWN_SOURCES, *sources]
    return table


def _standard_tables(
    declared: PolicyTable, scored: Iterable[str], applied: Iterable[str], crap_ids: Mapping[str, str],
) -> RawTable:
    """Give the policy's own checks, then CRAP for each language, then the rest of the standard."""
    standard = _standard_ids()
    crap: RawTable = {
        crap_ids[language]: {"adapter": _CRAP_ADAPTER, language: {}}
        for language in scored
    }
    reserved = standard.keys() | crap.keys()
    own = {name: fields for name, fields in declared.fields.items() if name not in reserved}
    tables = replace(declared, fields=dict.fromkeys(applied, {}) | declared.fields)
    return own | crap | {
        name: _standard_table(adapter, tables.table(name))
        for name, adapter in standard.items() if name in tables.fields
    }


def _standard_checks(
    config: Config, declared: PolicyTable, drivers: Mapping[str, languages.Language],
    inventory: InventoryClasses,
) -> dict[str, CheckDef]:
    crap_ids = _crap_check_ids(drivers)
    scored = Counter(_judged_languages(ADAPTERS[_CRAP_ADAPTER], drivers, inventory))
    applied = [
        name for name, adapter in _standard_ids().items()
        if ADAPTERS[adapter].profile_rule.repository_wide
        or any(_judged_languages(ADAPTERS[adapter], drivers, inventory))
    ]
    tables = replace(declared, fields=_standard_tables(declared, scored, applied, crap_ids))
    checks = tables.parse_checks(config.root, ADAPTERS)
    for language, count in scored.items():
        if not checks[crap_ids[language]].required:
            raise ConfigError(
                f"{config.path}: checks: expected a tests check whose suite measures {language} code "
                f"({count} files detected), got no suite that measures {language}"
            )
    return checks


def _apply_standard(
    root: Path, config: Config, declared: PolicyTable, drivers: Mapping[str, languages.Language],
) -> Config:
    """Give the policy every check of the standard for the languages of its tree."""
    files, inventory, _ = Inventory(root, config).classify()
    profiled = languages.Languages(drivers).profiled()
    standard = _standard_checks(config, declared, profiled, inventory)
    api_shape = standard.get("api-shape")
    if config.error_root is None and api_shape is not None:
        selected, _ = select_files(config, api_shape, files, inventory, drivers)
        required = {name for name, record in drivers.items() if record.requires_error_root}
        if required.intersection(source_languages(root, selected, inventory).values()):
            raise ConfigError(
                f"{config.path}: api_shape.error_root: expected a fully qualified Python class name, "
                "got missing"
            )
    return replace(config, checks=standard)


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
    return _ruff_strings([value] if isinstance(value, str) else value)


def _exempts_floor(entry: str) -> bool:
    code = entry.strip().upper()
    prefix = code.rstrip("0123456789")
    return code == "ALL" or any(
        rule.startswith(code) or (code.startswith(rule) and prefix == rule)
        for rule in lint.RUFF_FLOOR_RULES
    )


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


def _ruff_settings(
    config: Config, check: CheckDef, spec: lint.LintSpec, root: Path,
) -> RawTable | None:
    key = f"{config.path}: checks.{check.id}.ruff_config"
    try:
        content = Repository(root).read_input(spec.ruff_path)
        if content is not None:
            return ConfigDocument(spec.ruff_path, content).ruff_settings()
    except GateError as error:
        raise ConfigError(f"{key}: {error}") from error
    if spec.ruff_config is not None:
        raise ConfigError(
            f"{key}: {spec.ruff_path}: expected a readable TOML configuration file, got missing"
        )
    return None


def _validate_ruff_standard(config: Config, check: CheckDef, root: Path | None) -> None:
    spec = check.spec
    if root is None or not isinstance(spec, lint.LintSpec):
        return
    settings = _ruff_settings(config, check, spec, root)
    if settings is None:
        return
    _validate_no_name_exemptions(config, check, spec.ruff_path, settings)
    _validate_no_rule_exemptions(config, check, spec.ruff_path, settings)
    selection = _ruff_selection(settings)
    if selection is not None:
        _validate_ruff_selection(config, check, spec.ruff_path, selection)
    _validate_ruff_limits(config, check, spec.ruff_path, settings)


def validate(root: Path | None, config: Config, drivers: Mapping[str, languages.Language]) -> Config:
    """Return POLICY with every check of the standard."""
    _validate_check_ids(config, drivers)
    declared = PolicyTable.of(config.declared.get("checks", {}), config.path, "checks")
    standard = (
        _apply_standard(root, config, declared, drivers)
        if root is not None and (root / ".git").exists() else config
    )
    for check in standard.checks.values():
        _validate_ruff_standard(standard, check, root)
    return standard
