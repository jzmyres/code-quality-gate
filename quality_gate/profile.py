"""The standard profile's check settings and the code that applies it to a policy."""
from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from types import MappingProxyType

from . import languages, lint, names, test_cost
from .adapter_core import ADAPTERS, AdapterDescriptor
from .files import Inventory, InventoryClasses, Repository
from .policy import (
    CheckDef, Config, ConfigDocument, ConfigError, NamesPolicy, PolicyTable, RawTable, RawValue,
)

_RUFF_FLOOR = "profile/ruff-floor"
_RUFF_NAME_EXEMPTIONS = ("ignore-names", "extend-ignore-names")
_CHECKS_KEY = "checks"
_SUITE_ADAPTER = "tests"
_CRAP_ADAPTER = "crap"
_CRAP_CHECKS = MappingProxyType({"python": "crap", "bash": "shell-crap", "lisp": "elisp-crap"})
_STANDARD_SOURCES = MappingProxyType({
    "python": ("json.loads", "json.load", "tomllib.loads", "tomllib.load"),
})
_FIXED_TOP_TABLES = MappingProxyType({
    "names": ("banned", "min_length"),
    "history": (
        "commits", "min_revs", "min_shared_revs", "min_coupling", "max_changeset_size", "reasons",
    ),
    "hygiene": ("max_bytes",),
})
_FIXED_CHECK_KEYS = MappingProxyType({
    "clones": ("min_tokens",),
    "shape": ("max_chain", "clone_min_tokens", "clone_similarity", "crap_check"),
    "module_depth": ("threshold",),
    "test_cost": ("max_test_cost_medians", "max_changed_test_cost_medians"),
    "source_chars": ("allow", "deny"),
    "crap": ("threshold", "requires"),
})
_TEST_COST_REASONS = MappingProxyType({
    "max_test_cost_medians": (
        "GCOSTBOUND 12-19: twice the 99.9th percentile of per-test cost, rounded up to a whole "
        "check median, so a test as heavy as the heaviest in a thousand passes at double its cost. "
        "Six runs of one gate tree (idle, loaded, full, three CPUs; 18,792 readings): p50 1.00, "
        "p90 10.48, p99 44.36, p99.9 76.19, max 105.34 check medians; 2 x 76.19 = 152.37. The "
        "highest reading plus its test's spread over the runs is 132.85. Editor: highest reading in "
        "its gate logs 113.01; its main suite reports no per-test CPU, so it has no percentile"
    ),
    "max_changed_test_cost_medians": (
        "99th percentile of per-test cost, 38 check medians over 2,567 gate tests at milestone "
        "1320096 (owner 12-03 via Fable review); new, assertion-altered and setup-changed tests are "
        "confirmed alone against this ceiling"
    ),
})


def _standard_adapters() -> dict[str, str]:
    ordered = sorted(ADAPTERS.items(), key=lambda item: item[1].profile_rule.coverage_priority)
    excluded = (_SUITE_ADAPTER, _CRAP_ADAPTER, "verification")
    return {
        name.replace("_", "-"): name
        for name, descriptor in ordered
        if descriptor.profile_rule.required and name not in excluded
    }


def _fixed_error(config: Config, key: str, value: RawValue) -> ConfigError:
    return ConfigError(f"{config.path}: {key}: fixed by the standard, got {value!r}")


def _declared_checks(config: Config) -> RawTable:
    return PolicyTable.of(config.declared.get(_CHECKS_KEY, {}), config.path, _CHECKS_KEY).fields


def _check_fields(raw_checks: RawTable, check_id: str, path: Path) -> RawTable:
    return PolicyTable.of(raw_checks.get(check_id, {}), path, f"checks.{check_id}").fields


def _top_table_keys(section: str, fixed: tuple[str, ...], table: RawTable) -> list[str]:
    hits = [f"{section}.{field}" for field in fixed if field in table]
    if hits:
        return hits
    return [] if section == "hygiene" else [section]


def _refuse_top_tables(config: Config) -> None:
    for section, fixed in _FIXED_TOP_TABLES.items():
        if section not in config.declared:
            continue
        raw = config.declared[section]
        keys = _top_table_keys(section, fixed, PolicyTable.of(raw, config.path, section).fields)
        if keys:
            detail = "; ".join(map("{}: fixed by the standard".format, keys))
            raise ConfigError(f"{config.path}: {detail}, got {raw!r}")


def _refuse_untyped_sources(config: Config, check_id: str, fields: RawTable) -> None:
    sources = PolicyTable(fields, config.path, f"checks.{check_id}").strings("sources", ())
    for index, source in enumerate(sources):
        if source in _STANDARD_SOURCES["python"]:
            raise _fixed_error(config, f"checks.{check_id}.sources[{index}]", source)


def _refuse_check_identity(
    config: Config, check_id: str, fields: RawTable, adapter: str, required: frozenset[str],
) -> None:
    if adapter == _CRAP_ADAPTER or check_id in _CRAP_CHECKS.values():
        raise _fixed_error(config, f"checks.{check_id}", fields)
    if adapter in required - {_SUITE_ADAPTER} and check_id != adapter.replace("_", "-"):
        raise _fixed_error(config, f"checks.{check_id}.adapter", adapter)
    if adapter == "untyped_interior":
        _refuse_untyped_sources(config, check_id, fields)


def _refuse_check_entry(
    config: Config, check_id: str, raw: RawValue, required: frozenset[str],
) -> None:
    fields = PolicyTable.of(raw, config.path, f"checks.{check_id}").fields
    adapter = fields.get("adapter")
    if not isinstance(adapter, str):
        return
    candidates = (
        *(("classes",) if adapter in required else ()),
        *_FIXED_CHECK_KEYS.get(adapter, ()),
    )
    for field in candidates:
        if field in fields:
            raise _fixed_error(config, f"checks.{check_id}.{field}", fields[field])
    _refuse_check_identity(config, check_id, fields, adapter, required)


def _refuse_fixed(config: Config) -> None:
    _refuse_top_tables(config)
    required = frozenset(
        name for name, descriptor in ADAPTERS.items() if descriptor.profile_rule.required
    )
    for check_id, raw in _declared_checks(config).items():
        _refuse_check_entry(config, check_id, raw, required)


def _bound_fields(adapter: str, limits: Mapping[str, int | float]) -> RawTable:
    rule = ADAPTERS[adapter].profile_rule
    fields: RawTable = dict(limits)
    reasons: RawTable = {}
    for key in limits:
        reason = rule.threshold_reason if key == "threshold" else rule.limit_reasons.get(key)
        if reason:
            reasons[key] = reason
    if reasons:
        fields["reasons"] = reasons
    return fields


def _standard_table(check_id: str, adapter: str) -> RawTable:
    fields: RawTable = {"adapter": adapter}
    match check_id:
        case "clones":
            from . import clones

            fields.update(_bound_fields(adapter, {"min_tokens": clones.DEFAULT_MIN_TOKENS}))
        case "shape":
            from . import shape

            fields.update(_bound_fields(adapter, {
                "max_chain": shape.DEFAULT_MAX_CHAIN,
                "clone_min_tokens": shape.DEFAULT_CLONE_MIN_TOKENS,
                "clone_similarity": shape.DEFAULT_CLONE_SIMILARITY,
            }))
            fields["scope"] = "tree"
            fields["base"] = "HEAD"
        case "untyped-interior":
            fields["sources"] = list(_STANDARD_SOURCES["python"])
        case "variant-dispatch":
            fields["scope"] = "tree"
    return fields


def _module_depth_table() -> RawTable:
    from . import module_depth

    return {
        "adapter": "module_depth",
        **_bound_fields("module_depth", {"threshold": module_depth.standard_bound()}),
    }


def _test_cost_table() -> RawTable:
    return {
        "adapter": "test_cost",
        "max_test_cost_medians": test_cost.STANDARD_TEST_COST_MEDIANS,
        "max_changed_test_cost_medians": test_cost.STANDARD_CHANGED_TEST_COST_MEDIANS,
        "reasons": dict(_TEST_COST_REASONS),
    }


_OPTIONAL_BUILDERS = MappingProxyType({
    "module_depth": _module_depth_table,
    "test_cost": _test_cost_table,
})


def _optional_table(adapter: str) -> RawTable:
    return _OPTIONAL_BUILDERS[adapter]()


def _merge_standard(
    base: RawTable, fields: RawTable, path: Path, check_id: str, *, untyped: bool = False,
) -> RawTable:
    merged = {**base, **fields}
    reasons = fields.get("reasons")
    existing = base.get("reasons")
    if isinstance(reasons, dict):
        merged["reasons"] = {**(existing if isinstance(existing, dict) else {}), **reasons}
    if untyped and "sources" in fields:
        extra = PolicyTable(fields, path, f"checks.{check_id}").strings("sources", ())
        merged["sources"] = list(dict.fromkeys((*_STANDARD_SOURCES["python"], *extra)))
    return merged


def _production_languages(inventory: InventoryClasses) -> dict[str, list[str]]:
    groups: dict[str, list[str]] = {}
    for path in sorted(inventory.code_paths):
        if InventoryClasses.is_test(inventory.get(path)):
            continue
        language = inventory.languages.get(path)
        if language is not None:
            groups.setdefault(language, []).append(path)
    return groups


def _applies(
    adapter: str, drivers: Mapping[str, languages.Language], inventory: InventoryClasses,
) -> bool:
    rule = ADAPTERS[adapter].profile_rule
    return rule.repository_wide or any(
        rule.supports(language, drivers)
        for language in inventory.languages.values() if language is not None
    )


def _unmeasured_descriptor(
    language: str | None,
    drivers: Mapping[str, languages.Language],
    descriptors: list[AdapterDescriptor],
) -> AdapterDescriptor | None:
    for item in descriptors:
        if language is not None and item.profile_rule.supports(language, drivers):
            return None
    return descriptors[0]


def _required_descriptors() -> list[AdapterDescriptor]:
    return sorted(
        (
            descriptor for descriptor in ADAPTERS.values()
            if descriptor.profile_rule.required and not descriptor.profile_rule.repository_wide
        ),
        key=lambda item: item.profile_rule.coverage_priority,
    )


def _refuse_unmeasured(
    config: Config, drivers: Mapping[str, languages.Language], inventory: InventoryClasses,
) -> None:
    descriptors = _required_descriptors()
    counts = Counter(inventory.languages.get(item) for item in inventory.code_paths)
    for path in sorted(inventory.code_paths):
        language = inventory.languages.get(path)
        descriptor = _unmeasured_descriptor(language, drivers, descriptors)
        if descriptor is None:
            continue
        raise ConfigError(
            f"{config.path}: standard profile requires a {descriptor.name} check that "
            f"measures {language or 'unknown language'} code ({counts[language]} "
            f"files detected): {path} in class {inventory.get(path)!r} is not measured "
            f"(no {descriptor.profile_rule.driver} reader)"
        )


def _declared_standard_tables(
    config: Config, standard: Mapping[str, str],
) -> tuple[dict[str, RawTable], RawTable]:
    raw_checks = _declared_checks(config)
    tables: dict[str, RawTable] = {}
    verification: RawTable = {}
    for check_id in config.checks:
        fields = _check_fields(raw_checks, check_id, config.path)
        adapter = fields.get("adapter")
        if adapter == "verification":
            verification = fields
        elif check_id in standard:
            tables[check_id] = _merge_standard(
                _standard_table(check_id, standard[check_id]), fields, config.path, check_id,
                untyped=adapter == "untyped_interior",
            )
        elif isinstance(adapter, str) and adapter in _OPTIONAL_BUILDERS:
            tables[check_id] = _merge_standard(
                _optional_table(adapter), fields, config.path, check_id,
            )
        else:
            tables[check_id] = dict(fields)
    return tables, verification


def _declared_suites(config: Config) -> dict[str, list[str]]:
    suites: dict[str, list[str]] = {}
    for check in config.checks.values():
        for language in check.suite_coverage:
            suites.setdefault(language, []).append(check.id)
    return suites


def _add_crap_tables(
    config: Config,
    drivers: Mapping[str, languages.Language],
    inventory: InventoryClasses,
    tables: dict[str, RawTable],
) -> dict[str, tuple[str, ...]]:
    from . import crap

    suites = _declared_suites(config)
    profiled = languages.Languages(drivers).profiled()
    requirements: dict[str, tuple[str, ...]] = {}
    for language, paths in _production_languages(inventory).items():
        record = profiled.get(language)
        if record is None or record.crap is None:
            continue
        bound = suites.get(language)
        if not bound:
            raise ConfigError(
                f"{config.path}: {language}: standard profile requires a tests check that "
                f"measures {language} code ({len(paths)} files detected): {paths[0]} has no suite; "
                f"expected a suite that measures {language}"
            )
        check_id = _CRAP_CHECKS.get(language, f"{language}-crap")
        tables[check_id] = {
            "adapter": _CRAP_ADAPTER, "requires": bound[0], language: {},
            **_bound_fields(_CRAP_ADAPTER, {"threshold": crap.DEFAULT_CRAP_THRESHOLD}),
        }
        requirements[check_id] = tuple(bound)
    return requirements


def _standard_tables(
    config: Config, drivers: Mapping[str, languages.Language], inventory: InventoryClasses,
) -> tuple[dict[str, RawTable], dict[str, tuple[str, ...]]]:
    standard = _standard_adapters()
    tables, verification = _declared_standard_tables(config, standard)
    for check_id, adapter in standard.items():
        if check_id not in tables and _applies(adapter, drivers, inventory):
            tables[check_id] = _standard_table(check_id, adapter)
    requirements = _add_crap_tables(config, drivers, inventory, tables)
    if verification or _applies("verification", drivers, inventory):
        tables["verification"] = _merge_standard(
            _standard_table("verification", "verification"), verification,
            config.path, "verification",
        )
    return tables, requirements


def _require_error_root(
    config: Config, drivers: Mapping[str, languages.Language], inventory: InventoryClasses,
) -> None:
    if config.error_root is not None:
        return
    applies = ADAPTERS["api_shape"].profile_rule.supports
    if any(applies(language, drivers) for language in _production_languages(inventory)):
        raise ConfigError(
            f"{config.path}: api_shape.error_root: expected a fully qualified Python class name, "
            "got missing"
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
    """Apply the standard check settings to POLICY and refuse settings the standard owns."""
    _refuse_fixed(config)
    if root is None or not (root / ".git").exists():
        return config
    _files, inventory, _ = Inventory(root, config).classify()
    profiled = languages.Languages(drivers).profiled()
    _refuse_unmeasured(config, profiled, inventory)
    tables, requirements = _standard_tables(config, profiled, inventory)
    declared = PolicyTable(
        {name: dict(fields) for name, fields in tables.items()}, config.path, _CHECKS_KEY,
    )
    standard_ids = set(_standard_adapters()) | set(_CRAP_CHECKS.values()) | {"verification"}
    checks = {
        check_id: replace(
            check,
            required=requirements.get(check_id, check.required),
            standard=check_id in standard_ids,
        )
        for check_id, check in declared.parse_checks(config.root, ADAPTERS).items()
    }
    updated = config.apply_standard(
        checks,
        NamesPolicy(frozenset(names.STANDARD_BANNED_NAMES), names.STANDARD_MIN_NAME_LENGTH),
    )
    _require_error_root(updated, profiled, inventory)
    for check in updated.checks.values():
        _validate_ruff_standard(updated, check, root)
    return updated
