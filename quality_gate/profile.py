"""The standard profile: the settings it fixes and the code that applies it to a policy."""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import replace
from pathlib import Path
from types import MappingProxyType

from . import languages, lint, names
from .adapter_core import ADAPTERS, AdapterDescriptor
from .files import Inventory, InventoryClasses, Repository
from .policy import (
    CheckDef, Config, ConfigDocument, ConfigError, NamesPolicy, PolicyTable, RawTable, RawValue,
)

_RUFF_FLOOR = "profile/ruff-floor"
_RUFF_NAME_EXEMPTIONS = ("ignore-names", "extend-ignore-names")
_SUITE_ADAPTER = "tests"
_CRAP_ADAPTER = "crap"
_UNTYPED_ADAPTER = "untyped_interior"
_CRAP_CHECKS = MappingProxyType({"python": "crap", "bash": "shell-crap", "lisp": "elisp-crap"})
_KNOWN_SOURCES = ("json.loads", "json.load", "tomllib.loads", "tomllib.load")
_SETTINGS: Mapping[str, RawTable] = MappingProxyType({
    "shape": {"scope": "tree", "base": "HEAD"},
    _UNTYPED_ADAPTER: {"sources": []},
})
_FIXED_TABLES = MappingProxyType({"names": ("banned", "min_length"), "hygiene": ("max_bytes",)})
_FIXED_SETTINGS = MappingProxyType({
    _CRAP_ADAPTER: ("threshold", "requires"),
    "clones": ("min_tokens",),
    "shape": ("max_chain", "clone_min_tokens", "clone_similarity", "crap_check"),
    "module_depth": ("threshold",),
    "test_cost": ("max_test_cost_medians", "max_changed_test_cost_medians"),
    "source_chars": ("allow", "deny"),
})


def _required_adapters() -> list[AdapterDescriptor]:
    return sorted(
        (descriptor for descriptor in ADAPTERS.values() if descriptor.profile_rule.required),
        key=lambda item: item.profile_rule.coverage_priority,
    )


def _standard_ids() -> dict[str, str]:
    """Name the one check of each required adapter that needs no suite of its own."""
    return {
        descriptor.name.replace("_", "-"): descriptor.name for descriptor in _required_adapters()
        if descriptor.name not in (_SUITE_ADAPTER, _CRAP_ADAPTER)
    }


def _fixed_keys(check: CheckDef) -> tuple[str, ...]:
    """Name the keys of a check's table that the standard fixes."""
    owners = {**_standard_ids(), **dict.fromkeys(_CRAP_CHECKS.values(), _CRAP_ADAPTER)}
    reserved = owners.get(check.id) != (check.adapter if check.adapter in owners.values() else None)
    return (
        *_FIXED_SETTINGS.get(check.adapter, ()),
        *(("classes",) if ADAPTERS[check.adapter].profile_rule.required else ()),
        *(("adapter",) if reserved else ()),
    )


def _given(table: PolicyTable, keys: Iterable[str]) -> list[tuple[str, RawValue]]:
    return [(table.where(key), table.fields[key]) for key in keys if key in table.fields]


def _fixed_settings(config: Config, declared: PolicyTable) -> Iterator[tuple[str, RawValue]]:
    """List each setting of the policy that the standard fixes, with the value it gives."""
    for section, keys in _FIXED_TABLES.items():
        yield from _given(PolicyTable.of(config.declared.get(section, {}), config.path, section), keys)
    for name in declared.fields:
        table = declared.table(name)
        yield from _given(table, _fixed_keys(config.checks[name]))
        if config.checks[name].adapter == _UNTYPED_ADAPTER:
            yield from (
                (table.where(f"sources[{index}]"), source)
                for index, source in enumerate(table.strings("sources")) if source in _KNOWN_SOURCES
            )


def _judged_languages(
    descriptor: AdapterDescriptor, drivers: Mapping[str, languages.Language], inventory: InventoryClasses,
) -> Iterator[str]:
    """List the language of each inventoried file that the adapter judges and reads."""
    for path, language in inventory.languages.items():
        judged = descriptor.judges_tests or not InventoryClasses.is_test(inventory.get(path))
        if judged and language is not None and descriptor.profile_rule.supports(language, drivers):
            yield language


def _unread_languages(
    readers: list[AdapterDescriptor], drivers: Mapping[str, languages.Language],
    inventory: InventoryClasses,
) -> set[str | None]:
    """List the languages of the code that none of the adapters has a reader for."""
    return {
        language for path in inventory.code_paths
        if (language := inventory.languages[path]) is None
        or not any(item.profile_rule.supports(language, drivers) for item in readers)
    }


def _language_adapters() -> list[AdapterDescriptor]:
    """List the required adapters that read files by their language."""
    return [item for item in _required_adapters() if not item.profile_rule.repository_wide]


def _refuse_unmeasured(
    config: Config, drivers: Mapping[str, languages.Language], inventory: InventoryClasses,
) -> None:
    """Refuse code in a language that no required per-file check reads."""
    readers = _language_adapters()
    unread = _unread_languages(readers, drivers, inventory)
    paths = [path for path in sorted(inventory.code_paths) if inventory.languages[path] in unread]
    if paths:
        language = inventory.languages[paths[0]]
        count = list(map(inventory.languages.get, paths)).count(language)
        raise ConfigError(
            f"{config.path}: standard profile requires a {readers[0].name} check that "
            f"measures {language or 'unknown language'} code ({count} "
            f"files detected): {paths[0]} in class {inventory.get(paths[0])!r} is not measured "
            f"(no {readers[0].profile_rule.driver} reader)"
        )


def _crap_suites(
    config: Config, drivers: Mapping[str, languages.Language], inventory: InventoryClasses,
) -> dict[str, tuple[str, ...]]:
    """Name every suite that measures each language with production code to score."""
    scored = Counter(_judged_languages(ADAPTERS[_CRAP_ADAPTER], drivers, inventory))
    suites = {
        language: tuple(check.id for check in config.checks.values() if language in check.suite_coverage)
        for language in scored
    }
    for language, measuring in suites.items():
        if not measuring:
            raise ConfigError(
                f"{config.path}: checks: expected a tests check whose suite measures {language} code "
                f"({scored[language]} files detected), got no suite that measures {language}"
            )
    return suites


def _standard_table(adapter: str, fields: RawTable) -> RawTable:
    table = {"adapter": adapter, **_SETTINGS.get(adapter, {}), **fields}
    if adapter == _UNTYPED_ADAPTER:
        table["sources"] = [*_KNOWN_SOURCES, *PolicyTable(table, "").strings("sources")]
    return table


def _standard_tables(
    declared: PolicyTable, suites: Mapping[str, tuple[str, ...]], applied: Iterable[str],
) -> RawTable:
    """Give the policy's own checks, then CRAP for each language, then the rest of the standard."""
    standard = _standard_ids()
    own = {name: fields for name, fields in declared.fields.items() if name not in standard}
    crap: RawTable = {
        _CRAP_CHECKS[language]: {"adapter": _CRAP_ADAPTER, "requires": measuring[0], language: {}}
        for language, measuring in suites.items()
    }
    tables = replace(declared, fields=dict.fromkeys(applied, {}) | declared.fields)
    return own | crap | {
        name: _standard_table(adapter, tables.table(name).fields)
        for name, adapter in standard.items() if name in tables.fields
    }


def _read_classes(
    check: CheckDef, drivers: Mapping[str, languages.Language], inventory: InventoryClasses,
) -> tuple[str, ...] | None:
    """Leave out of a standard check the classes whose language its adapter has no reader for."""
    reader = ADAPTERS[check.adapter]
    if not reader.profile_rule.required:
        return check.classes
    unread = _unread_languages([reader], drivers, inventory)
    left_out = {inventory[path] for path in inventory.code_paths if inventory.languages[path] in unread}
    return tuple(sorted(InventoryClasses.TABLE.keys() - left_out)) if left_out else None


def _standard_checks(
    config: Config, declared: PolicyTable, drivers: Mapping[str, languages.Language],
    inventory: InventoryClasses,
) -> dict[str, CheckDef]:
    suites = _crap_suites(config, drivers, inventory)
    applied = [
        name for name, adapter in _standard_ids().items()
        if ADAPTERS[adapter].profile_rule.repository_wide
        or any(_judged_languages(ADAPTERS[adapter], drivers, inventory))
    ]
    tables = replace(declared, fields=_standard_tables(declared, suites, applied))
    required = {_CRAP_CHECKS[language]: measuring for language, measuring in suites.items()}
    return {
        name: replace(
            check, required=required.get(name, check.required),
            classes=_read_classes(check, drivers, inventory),
        )
        for name, check in tables.parse_checks(config.root, ADAPTERS).items()
    }


def _apply_standard(
    root: Path, config: Config, declared: PolicyTable, drivers: Mapping[str, languages.Language],
) -> Config:
    """Give the policy every check of the standard for the languages of its tree."""
    _files, inventory, _ = Inventory(root, config).classify()
    profiled = languages.Languages(drivers).profiled()
    _refuse_unmeasured(config, profiled, inventory)
    standard = _standard_checks(config, declared, profiled, inventory)
    if config.error_root is None and "api-shape" in standard:
        raise ConfigError(
            f"{config.path}: api_shape.error_root: expected a fully qualified Python class name, "
            "got missing"
        )
    return replace(
        config, checks=standard,
        names=NamesPolicy(frozenset(names.STANDARD_BANNED_NAMES), names.STANDARD_MIN_NAME_LENGTH),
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


def validate(root: Path | None, config: Config, drivers: Mapping[str, languages.Language]) -> Config:
    """Return POLICY with every check of the standard, refusing the settings that the standard fixes."""
    declared = PolicyTable.of(config.declared.get("checks", {}), config.path, "checks")
    if fixed := list(_fixed_settings(config, declared)):
        refusals = "; ".join(f"{key}: fixed by the standard, got {value!r}" for key, value in fixed)
        raise ConfigError(f"{config.path}: {refusals}")
    standard = (
        _apply_standard(root, config, declared, drivers)
        if root is not None and (root / ".git").exists() else config
    )
    for check in standard.checks.values():
        _validate_ruff_standard(standard, check, root)
    return standard
