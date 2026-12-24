"""The standard profile's check settings and the code that applies it to a policy."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from types import MappingProxyType
from typing import cast

from . import languages, lint, names, test_cost
from .adapter_core import ADAPTERS, AdapterDescriptor
from .files import Inventory, InventoryClasses, Repository, partition_languages
from .policy import (
    CheckDef, Config, ConfigDocument, ConfigError, NamesPolicy, PolicyTable, RawTable, RawValue,
)

_RUFF_FLOOR = "profile/ruff-floor"
_RUFF_NAME_EXEMPTIONS = ("ignore-names", "extend-ignore-names")
_CHECKS_KEY = "checks"
_SUITE_ADAPTER = "tests"
_CRAP_ADAPTER = "crap"
_CRAP_CHECKS = MappingProxyType({"python": "crap", "bash": "shell-crap", "lisp": "elisp-crap"})
_CRAP_LANGUAGES = MappingProxyType({check: language for language, check in _CRAP_CHECKS.items()})
_STANDARD_SOURCES = MappingProxyType({
    "python": ("json.loads", "json.load", "tomllib.loads", "tomllib.load"),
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
    ordered = sorted(
        ADAPTERS.items(), key=lambda item: item[1].profile_rule.coverage_priority,
    )
    return {
        name.replace("_", "-"): name
        for name, descriptor in ordered
        if descriptor.profile_rule.required and name not in (_SUITE_ADAPTER, _CRAP_ADAPTER)
    }


def _fixed_error(config: Config, key: str, value: RawValue) -> ConfigError:
    return ConfigError(f"{config.path}: {key}: fixed by the standard, got {value!r}")


def _declared_checks(config: Config) -> RawTable:
    value = config.declared.get(_CHECKS_KEY, {})
    return PolicyTable.of(value, config.path, _CHECKS_KEY).fields


def _check_fields(raw_checks: RawTable, check_id: str, path: Path) -> RawTable:
    return PolicyTable.of(raw_checks.get(check_id, {}), path, f"checks.{check_id}").fields


class _FixedRefusals:
    """Refuse policy values the standard owns, naming the key that declared them."""

    def __init__(self, config: Config) -> None:
        self.config = config
        self.declared = config.declared
        self.raw_checks = _declared_checks(config)
        self.required = frozenset(
            name for name, descriptor in ADAPTERS.items() if descriptor.profile_rule.required
        )

    def run(self) -> None:
        self._refuse_names()
        self._refuse_history()
        self._refuse_hygiene()
        for check_id in self.raw_checks:
            self._refuse_check(check_id)

    def _refuse_names(self) -> None:
        if "names" not in self.declared:
            return
        table = PolicyTable.of(self.declared["names"], self.config.path, "names").fields
        fixed = {"banned", "min_length"} & table.keys()
        keys = [f"names.{field}" for field in sorted(fixed)] or ["names"]
        detail = "; ".join(f"{key}: fixed by the standard" for key in keys)
        raise ConfigError(
            f"{self.config.path}: {detail}, got {self.declared['names']!r}",
        )

    def _refuse_history(self) -> None:
        if "history" not in self.declared:
            return
        table = PolicyTable.of(self.declared["history"], self.config.path, "history").fields
        for field in (
            "commits", "min_revs", "min_shared_revs", "min_coupling", "max_changeset_size",
            "reasons",
        ):
            if field in table:
                raise _fixed_error(self.config, f"history.{field}", table[field])
        raise _fixed_error(self.config, "history", self.declared["history"])

    def _refuse_hygiene(self) -> None:
        if "hygiene" not in self.declared:
            return
        table = PolicyTable.of(self.declared["hygiene"], self.config.path, "hygiene").fields
        if "max_bytes" in table:
            raise _fixed_error(self.config, "hygiene.max_bytes", table["max_bytes"])

    def _refuse_check(self, check_id: str) -> None:
        fields = _check_fields(self.raw_checks, check_id, self.config.path)
        adapter = fields.get("adapter")
        if not isinstance(adapter, str):
            return
        for refusal in (self._fixed_fields, self._canonical_id, self._untyped_sources):
            refusal(check_id, fields, adapter)

    def _fixed_fields(self, check_id: str, fields: RawTable, adapter: str) -> None:
        key = f"checks.{check_id}"
        required_keys = ("classes",) if adapter in self.required else ()
        candidate_keys = (*required_keys, *_FIXED_CHECK_KEYS.get(adapter, ()))
        present = [field for field in candidate_keys if field in fields]
        if present:
            field = present[0]
            raise _fixed_error(self.config, f"{key}.{field}", fields[field])

    def _canonical_id(self, check_id: str, _fields: RawTable, adapter: str) -> None:
        expected = adapter.replace("_", "-")
        if adapter in self.required - {_SUITE_ADAPTER} and check_id != expected:
            raise _fixed_error(self.config, f"checks.{check_id}.adapter", adapter)

    def _untyped_sources(self, check_id: str, fields: RawTable, adapter: str) -> None:
        if adapter != "untyped_interior":
            return
        sources = cast(list[str], fields.get("sources", ()))
        known = _STANDARD_SOURCES["python"]
        for index, source in enumerate(sources):
            if source in known:
                raise _fixed_error(self.config, f"checks.{check_id}.sources[{index}]", source)


def _limit_fields(adapter: str, limits: Mapping[str, int | float]) -> RawTable:
    rule = ADAPTERS[adapter].profile_rule
    fields: RawTable = dict(limits)
    reasons: RawTable = {
        key: reason for key in limits if (reason := rule.limit_reasons.get(key))
    }
    if reasons:
        fields["reasons"] = reasons
    return fields


def _threshold_fields(adapter: str, threshold: int | float) -> RawTable:
    rule = ADAPTERS[adapter].profile_rule
    fields: RawTable = {"threshold": threshold}
    if rule.threshold_reason:
        fields["reasons"] = {"threshold": rule.threshold_reason}
    return fields


def _standard_table(check_id: str, adapter: str) -> RawTable:
    fields: RawTable = {"adapter": adapter}
    match check_id:
        case "clones":
            from . import clones

            fields.update(_limit_fields(adapter, {"min_tokens": clones.DEFAULT_MIN_TOKENS}))
        case "shape":
            from . import shape

            fields.update(_limit_fields(adapter, {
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


def _optional_table(adapter: str) -> RawTable:
    fields: RawTable = {"adapter": adapter}
    if adapter == "module-depth":
        from . import module_depth

        fields.update(_threshold_fields("module_depth", module_depth.standard_bound()))
    elif adapter == "test_cost":
        fields["max_test_cost_medians"] = test_cost.STANDARD_TEST_COST_MEDIANS
        fields["max_changed_test_cost_medians"] = test_cost.STANDARD_CHANGED_TEST_COST_MEDIANS
        fields["reasons"] = dict(_TEST_COST_REASONS)
    return fields


def _merge_standard(base: RawTable, fields: RawTable, *, extras: bool = False) -> RawTable:
    merged = {**base, **fields}
    reasons = fields.get("reasons")
    if isinstance(reasons, dict):
        existing = base.get("reasons")
        merged["reasons"] = {
            **(existing if isinstance(existing, dict) else {}), **reasons,
        }
    if extras and "sources" in fields:
        merged["sources"] = _merged_sources(base.get("sources"), fields["sources"])
    return merged


def _merged_sources(base: RawValue, extra: RawValue) -> list[str]:
    assert isinstance(base, list)
    assert isinstance(extra, list)
    return list(dict.fromkeys([*cast(list[str], base), *cast(list[str], extra)]))


def _production_languages(inventory: InventoryClasses) -> dict[str, list[str]]:
    groups: dict[str, list[str]] = {}
    for path in sorted(inventory.code_paths):
        if InventoryClasses.is_test(inventory.get(path)):
            continue
        language = inventory.languages.get(path)
        if language is not None:
            groups.setdefault(language, []).append(path)
    return groups


def _required_descriptors() -> list[AdapterDescriptor]:
    return sorted(
        (
            descriptor for descriptor in ADAPTERS.values()
            if descriptor.profile_rule.required and not descriptor.profile_rule.repository_wide
        ),
        key=lambda item: item.profile_rule.coverage_priority,
    )


def _crap_table(language: str, suites: tuple[str, ...]) -> RawTable:
    from . import crap

    fields: RawTable = {"adapter": "crap", "requires": suites[0], language: {}}
    fields.update(_threshold_fields("crap", crap.DEFAULT_CRAP_THRESHOLD))
    return fields


def _applies(
    adapter: str, drivers: Mapping[str, languages.Language], inventory: InventoryClasses,
) -> bool:
    rule = ADAPTERS[adapter].profile_rule
    return rule.repository_wide or any(
        rule.supports(language, drivers)
        for language in inventory.languages.values() if language is not None
    )


class _StandardChecks:
    """Derive the standard checks for a repository and refuse unmeasured code."""

    def __init__(
        self, config: Config, drivers: Mapping[str, languages.Language], inventory: InventoryClasses,
    ) -> None:
        self.config = config
        self.drivers = drivers
        self.inventory = inventory
        self.standard = _standard_adapters()
        self.raw_checks = _declared_checks(config)
        self.descriptors = _required_descriptors()
        self._verification: RawTable | None = None

    def refuse_unmeasured(self) -> None:
        for path in sorted(self.inventory.code_paths):
            language = self.inventory.languages.get(path)
            descriptor = self._unmeasured_descriptor(language)
            if descriptor is None:
                continue
            raise ConfigError(
                f"{self.config.path}: standard profile requires a {descriptor.name} check that "
                f"measures {language or 'unknown language'} code ({len(self._paths(language))} "
                f"files detected): {path} in class {self.inventory.get(path)!r} is not measured "
                f"(no {descriptor.profile_rule.driver} reader)"
            )

    def _paths(self, language: str | None) -> list[str]:
        return [
            path for path in sorted(self.inventory.code_paths)
            if self.inventory.languages.get(path) == language
        ]

    def _is_measured(self, language: str | None) -> bool:
        return language is not None and any(
            descriptor.profile_rule.supports(language, self.drivers)
            for descriptor in self.descriptors
        )

    def _unmeasured_descriptor(self, language: str | None) -> AdapterDescriptor | None:
        if self._is_measured(language):
            return None
        for descriptor in self.descriptors:
            if language is None or not descriptor.profile_rule.supports(language, self.drivers):
                return descriptor
        return None

    def standardized(self) -> tuple[dict[str, RawTable], dict[str, tuple[str, ...]]]:
        tables = self._declared_tables()
        self._add_standard(tables)
        requirements = self._add_crap(tables)
        self._add_verification(tables)
        return tables, requirements

    def _declared_tables(self) -> dict[str, RawTable]:
        tables: dict[str, RawTable] = {}
        for check_id in self.config.checks:
            fields = _check_fields(self.raw_checks, check_id, self.config.path)
            table = self._declared_table(check_id, fields)
            if table is not None:
                tables[check_id] = table
        return tables

    def _declared_table(self, check_id: str, fields: RawTable) -> RawTable | None:
        adapter = fields.get("adapter")
        if adapter == "verification":
            self._verification = fields
            return None
        if check_id in self.standard:
            return _merge_standard(
                _standard_table(check_id, self.standard[check_id]), fields,
                extras=adapter == "untyped_interior",
            )
        if adapter in ("module_depth", "test_cost"):
            return _merge_standard(_optional_table(str(adapter)), fields)
        return dict(fields)

    def _must_add(self, check_id: str, tables: Mapping[str, RawTable]) -> bool:
        adapter = self.standard[check_id]
        return (
            check_id != "verification"
            and check_id not in tables
            and _applies(adapter, self.drivers, self.inventory)
        )

    def _add_standard(self, tables: dict[str, RawTable]) -> None:
        for check_id, adapter in self.standard.items():
            if self._must_add(check_id, tables):
                tables[check_id] = _standard_table(check_id, adapter)

    def _suite_declarations(self) -> dict[str, list[str]]:
        suites: dict[str, list[str]] = {}
        for check in self.config.checks.values():
            for language in check.suite_coverage:
                suites.setdefault(language, []).append(check.id)
        return suites

    def _requires_crap(self, language: str) -> bool:
        record = languages.Languages(self.drivers).profiled().get(language)
        return record is not None and record.crap is not None

    def _crap_requirement(
        self, language: str, paths: list[str], suites: list[str] | None,
    ) -> tuple[str, str, tuple[str, ...]]:
        if not suites:
            raise ConfigError(
                f"{self.config.path}: {language}: standard profile requires a tests check that "
                f"measures {language} code ({len(paths)} files detected): {paths[0]} has no suite; "
                f"expected a suite that measures {language}"
            )
        check_id = _CRAP_CHECKS.get(language, f"{language}-crap")
        return language, check_id, tuple(suites)

    def _crap_requirements(self) -> list[tuple[str, str, tuple[str, ...]]]:
        suites = self._suite_declarations()
        return [
            self._crap_requirement(language, paths, suites.get(language))
            for language, paths in _production_languages(self.inventory).items()
            if self._requires_crap(language)
        ]

    def _add_crap(self, tables: dict[str, RawTable]) -> dict[str, tuple[str, ...]]:
        requirements: dict[str, tuple[str, ...]] = {}
        for language, check_id, suites in self._crap_requirements():
            tables[check_id] = _crap_table(language, suites)
            requirements[check_id] = suites
        return requirements

    def _add_verification(self, tables: dict[str, RawTable]) -> None:
        applies = _applies("verification", self.drivers, self.inventory)
        if applies or self._verification is not None:
            tables["verification"] = _merge_standard(
                _standard_table("verification", self.standard["verification"]),
                self._verification or {},
            )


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
    _FixedRefusals(config).run()
    if root is None or not (root / ".git").exists():
        return config
    _files, inventory, _ = Inventory(root, config).classify()
    profiled = languages.Languages(drivers).profiled()
    standard = _StandardChecks(config, profiled, inventory)
    standard.refuse_unmeasured()
    tables, requirements = standard.standardized()
    declared = PolicyTable(
        {name: dict(fields) for name, fields in tables.items()}, config.path, _CHECKS_KEY,
    )
    checks = declared.parse_checks(config.root, ADAPTERS)
    standard_ids = set(_standard_adapters()) | set(_CRAP_CHECKS.values())
    checks = {
        check_id: replace(
            check,
            required=requirements.get(check_id, check.required),
            standard=check_id in standard_ids,
        )
        for check_id, check in checks.items()
    }
    updated = config.apply_standard(
        checks,
        NamesPolicy(
            frozenset(names.STANDARD_BANNED_NAMES), names.STANDARD_MIN_NAME_LENGTH,
        ),
    )
    _require_error_root(updated, profiled, inventory)
    for check in updated.checks.values():
        _validate_ruff_standard(updated, check, root)
    return updated
