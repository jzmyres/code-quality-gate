"""Configuration loading and the policy data types."""
from __future__ import annotations

import hashlib
import math
import tomllib
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, replace
from dataclasses import field as dataclass_field
from datetime import date
from pathlib import Path
from typing import Callable, Generic, Protocol, TypeGuard, TypeVar

STANDALONE_BUILTINS = ("inventory", "hygiene")
RATCHET_BUDGET_SECONDS = 600
DEFAULT_MAX_BYTES = 10 * 1024 * 1024
DEFAULT_BUDGET_SECONDS = 600
DEFAULT_TESTS_BUDGET_SECONDS = 900
DEFAULT_CRAP_THRESHOLD = 6.0
DEFAULT_PYTHON_IMPORT_ROOTS = (".",)
SUPPORTED_SCHEMA = 2
MODULE_CONTRACTS_ID = "module-contracts"
LAYER_ORDER = ("elimination", "architecture", "interface", "shape", "detail")
COMMON_CHECK_KEYS = ("adapter", "tier", "enforcement", "direction")
TOP_LEVEL_KEYS = (
    "schema",
    "code",
    "module_dirs",
    "python_import_roots",
    "classes",
    "rule",
    "hygiene",
    "checks",
    "names",
    "history",
    "levels",
    "not_applicable",
    "protect",
    "modules",
    "capabilities",
)


class AdapterName:
    """Adapter identifiers shared by policy and reporting."""

    CLONES = "clones"
    COMMAND = "command"
    COMMENTS = "comments"
    COMPAT_SHIMS = "compat_shims"
    ELISP_CRAP = "elisp_crap"
    ELISP_TESTS = "elisp_tests"
    ENV_SURFACE = "env_surface"
    LINT = "lint"
    MODULE_GRAPH = "module_graph"
    MODULE_TREE = "module_tree"
    NAMES = "names"
    PYTHON_CRAP = "python_crap"
    PYTHON_TESTS = "python_tests"
    SHAPE = "shape"
    SOURCE_CHARS = "source_chars"
    TYPES = "types"
    VARIANT_DISPATCH = "variant_dispatch"
    VERIFICATION = "verification"


class GateError(Exception):
    """A check could not pass."""

    exit_code = 1


class UnsupportedError(GateError):
    """The evidence a check needs is missing, so the check cannot pass."""


class UsageError(GateError):
    """The command or its configuration is malformed."""

    exit_code = 2


class ConfigError(UsageError):
    """quality-gate.toml is missing or invalid."""


@dataclass(frozen=True)
class Rule:
    index: int
    pattern: str
    class_name: str
    reason: str


@dataclass(frozen=True)
class ClassDef:
    name: str
    code: bool
    description: str
    checks: tuple[str, ...]


@dataclass(frozen=True)
class BaselineEntry:
    subject: str
    bound: float
    reason: str
    expires: date | None = None
    extras: dict[str, list[str]] = dataclass_field(default_factory=dict)
    direction: str = "max"


@dataclass(frozen=True)
class CheckDef:
    id: str
    adapter: str
    tier: int
    enforcement: str
    metric_version: str
    evidence: tuple[str, ...]
    spec: object
    threshold: float | None
    baseline: Path | None
    direction: str = "max"
    effective_baseline: tuple[BaselineEntry, ...] | None = None
    required: tuple[str, ...] = ()
    layer: str | None = None
    descriptor: PolicyAdapter | None = dataclass_field(default=None, repr=False, compare=False)
    diff_reference: str | None = None


@dataclass(frozen=True)
class NotApplicable:
    class_name: str
    tier: int
    reason: str


@dataclass(frozen=True)
class ModuleDef:
    files: tuple[str, ...]
    entry_points: tuple[str, ...]
    allowed_dependencies: tuple[str, ...]
    protected_paths: tuple[str, ...] = ()
    residual: bool = False


@dataclass(frozen=True)
class CapabilityDef:
    owner: str
    entry_points: tuple[str, ...]


@dataclass(frozen=True)
class PublicationTree:
    pattern: str
    reason: str


@dataclass(frozen=True)
class HistorySpec:
    commits: int
    min_revs: int
    min_shared_revs: int
    min_coupling: int
    max_changeset_size: int


@dataclass(frozen=True)
class NamesPolicy:
    banned: frozenset[str]
    min_length: int


@dataclass(frozen=True)
class Config:
    path: Path
    root: Path
    schema: int
    code_patterns: tuple[str, ...]
    code_shebangs: tuple[str, ...]
    classes: dict[str, ClassDef]
    rules: tuple[Rule, ...]
    max_bytes: int
    checks: dict[str, CheckDef]
    required_tiers: tuple[int, ...]
    not_applicable: tuple[NotApplicable, ...]
    modules: dict[str, ModuleDef]
    module_contracts: bool
    capabilities: dict[str, CapabilityDef]
    policy_sha256: str
    protect_paths: tuple[str, ...] = ()
    module_dirs: tuple[str, ...] | None = None
    module_contracts_layer: str | None = None
    shared_base: str | None = None
    python_import_roots: tuple[str, ...] = DEFAULT_PYTHON_IMPORT_ROOTS
    trusted_policy: bool = False
    policy_from_trusted_directory: bool = False
    publication_trees: tuple[PublicationTree, ...] = ()
    forbidden_paths: tuple[str, ...] = ()
    history: HistorySpec | None = None
    names: NamesPolicy | None = None


@dataclass(frozen=True)
class ParsedSpec:
    """One check's parsed adapter specification and its shared properties."""

    spec: object
    metric_version: str
    evidence: tuple[str, ...]
    threshold: float | None = None
    baseline: Path | None = None
    requires: str | None = None
    diff_reference: str | None = None


type PolicyParser = Callable[[dict[str, object], Path, Path, str], ParsedSpec]


class PolicyAdapter(Protocol):
    @property
    def name(self) -> str:
        ...

    @property
    def parse(self) -> PolicyParser | None:
        ...

    @property
    def parse_candidate_inputs(self) -> bool:
        ...

    @property
    def layer(self) -> str | None:
        ...

    @property
    def requires_adapter(self) -> str | None:
        ...

    @property
    def requires_tests(self) -> bool:
        ...

    @property
    def no_tests_hint(self) -> str:
        ...

    @property
    def extras(self) -> tuple[str, ...]:
        ...

    @property
    def default_direction(self) -> str | None:
        ...

    @property
    def location_coverage(self) -> str:
        ...

    @property
    def subject_noun(self) -> str:
        ...

    @property
    def failure_wording(self) -> str:
        ...

    def display(self, value: float, /) -> str:
        ...

    def budget(self, spec: object, /) -> int:
        ...

    def direction_for_subject(self, subject: str, configured: str) -> str:
        ...

    def allowed_keys(self) -> tuple[str, ...]:
        ...

    def required_checks(self, requires: str | None, earlier: list[CheckDef]) -> tuple[str, ...]:
        ...


class _CandidatePolicyAdapter(Protocol):
    @property
    def parse(self) -> Callable[[dict[str, object], Path | None, Path, str], ParsedSpec] | None:
        ...


def _parses_candidate_inputs(descriptor: PolicyAdapter) -> TypeGuard[_CandidatePolicyAdapter]:
    return descriptor.parse_candidate_inputs


def _baseline(
    raw: dict[str, object], root: Path, path: Path, full_key: str
) -> Path | None:
    if "baseline" not in raw:
        return None
    name = _string(raw, "baseline", path, f"{full_key}.baseline")
    if "\x00" in name:
        raise _config_error(
            path, f"{full_key}.baseline", "a path without NUL", repr(name)
        )
    baseline = Path(name)
    if not baseline.is_absolute():
        baseline = root / baseline
    return baseline


def _config_error(path: Path | str, key: str, expected: str, actual: str) -> ConfigError:
    return ConfigError(f"{path}: {key}: expected {expected}, got {actual}")


def _describe(value: object) -> str:
    if isinstance(value, (str, int, float, bool)):
        return f"{type(value).__name__} {value!r}"
    return type(value).__name__


_Location = TypeVar("_Location", Path, str)


_Key = TypeVar("_Key")


def _unique(
    seen: set[_Key],
    key: _Key,
    path: _Location,
    where: str,
    expected: str,
    actual: str,
    error: Callable[[_Location, str, str, str], Exception],
) -> None:
    if key in seen:
        raise error(path, where, expected, actual)
    seen.add(key)


def _check_keys(
    table: dict[str, object], allowed: tuple[str, ...], path: Path, full_key: str
) -> None:
    for key in table:
        if key in allowed:
            continue
        where = f"{full_key}.{key}" if full_key else key
        names = ", ".join(sorted(allowed))
        raise ConfigError(
            f"{path}: {where}: unknown key; expected an allowed key; allowed keys: {names}; got {key!r}"
        )


_Value = TypeVar("_Value")
_ReadValue = TypeVar("_ReadValue", covariant=True)


def _identity(value: _Value) -> _Value:
    return value


@dataclass(frozen=True)
class _ValueRule(Generic[_ReadValue]):
    expected: str
    read: Callable[[Path | str, str, object], _ReadValue]


def _typed_value(
    path: Path | str, key: str, value: object, kind: type[_Value], expected: str,
) -> _Value:
    if not isinstance(value, kind):
        raise _config_error(path, key, expected, _describe(value))
    return value


def _text_value(path: Path | str, key: str, value: object, *, allow_empty: bool) -> str:
    text = _typed_value(path, key, value, str, "a string")
    if not allow_empty and not text.strip():
        raise _config_error(path, key, "a non-empty string", _describe(value))
    return text


def _typed_list(
    path: Path | str, key: str, value: object, rule: _ValueRule[_Value],
) -> tuple[_Value, ...]:
    if not isinstance(value, list):
        raise _config_error(path, key, f"a list of {rule.expected}", _describe(value))
    return tuple(rule.read(path, f"{key}[{index}]", item) for index, item in enumerate(value))


def _integer_value(
    path: Path | str, key: str, value: object, minimum: int | float, maximum: int | float,
    below: str, above: str,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise _config_error(path, key, "an integer", _describe(value))
    if value < minimum:
        raise _config_error(path, key, below, str(value))
    if value > maximum:
        raise _config_error(path, key, above, str(value))
    return value


def _number_value(path: Path | str, key: str, value: object, minimum: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise _config_error(path, key, "a finite number", _describe(value))
    if value < minimum:
        raise _config_error(path, key, f"a finite number >= {minimum}", str(value))
    return float(value)


def _tier_value(
    path: Path | str, key: str, value: object, below: str, above: str,
) -> int:
    return _integer_value(path, key, value, 1, 4, below, above)


_STRING_ITEM = _ValueRule("strings", lambda path, key, value: _text_value(path, key, value, allow_empty=True))
_STRING = _ValueRule(
    "a non-empty string", lambda path, key, value: _text_value(path, key, value, allow_empty=False),
)
_STRING_ALLOW_EMPTY = _ValueRule("a non-empty string", _STRING_ITEM.read)
_STRING_LIST = _ValueRule(
    "a list of strings", lambda path, key, value: _typed_list(path, key, value, _STRING_ITEM),
)
_BOOLEAN = _ValueRule(
    "a boolean", lambda path, key, value: _typed_value(path, key, value, bool, "a boolean"),
)
_TABLE: _ValueRule[dict[str, object]] = _ValueRule(
    "a table", lambda path, key, value: _typed_value(path, key, value, dict, "a table"),
)
_TIER = _ValueRule(
    "an integer",
    lambda path, key, value: _tier_value(path, key, value, "an integer >= 1", "an integer <= 4"),
)
_TIER_RANGE = "an integer from 1 to 4"
_INTEGER_ITEM = _ValueRule(
    "integers", lambda path, key, value: _tier_value(path, key, value, _TIER_RANGE, _TIER_RANGE),
)
_INTEGER_LIST = _ValueRule(
    "a list of integers", lambda path, key, value: _typed_list(path, key, value, _INTEGER_ITEM),
)


def _read_scalar(
    path: Path | str, full_key: str, value: object, rule: _ValueRule[_Value],
) -> _Value:
    return rule.read(path, full_key, value)


def _read_value(
    parent: dict[str, object],
    key: str,
    path: Path,
    full_key: str,
    rule: _ValueRule[_Value],
    *,
    default: _Value | None = None,
) -> _Value:
    if key not in parent:
        if default is not None:
            return default
        raise _config_error(path, full_key, rule.expected, "missing")
    return _read_scalar(path, full_key, parent[key], rule)


def _optional_table(
    parent: dict[str, object], key: str, path: Path, full_key: str
) -> dict[str, object] | None:
    if key not in parent:
        return None
    value = parent[key]
    if not isinstance(value, dict):
        raise _config_error(path, full_key, "a table", _describe(value))
    return value


def _string(
    parent: dict[str, object],
    key: str,
    path: Path,
    full_key: str,
    *,
    allow_empty: bool = False,
) -> str:
    rule = _STRING_ALLOW_EMPTY if allow_empty else _STRING
    return _read_value(parent, key, path, full_key, rule)


def _string_list(
    parent: dict[str, object], key: str, path: Path, full_key: str
) -> tuple[str, ...]:
    return _read_value(parent, key, path, full_key, _STRING_LIST)


def _optional_string_list(
    parent: dict[str, object], key: str, path: Path, full_key: str
) -> tuple[str, ...]:
    if key not in parent:
        return ()
    return _string_list(parent, key, path, full_key)


def _validate_module_path(path: Path, item: str, value: str) -> None:
    if "\x00" in value or {"", ".", ".."}.intersection(value.split("/")):
        raise _config_error(path, item, "a canonical repository-relative path", repr(value))


def _validate_module_item(
    path: Path, item: str, field: str, value: str, modules: dict[str, object],
) -> None:
    if field == "allowed_dependencies":
        if value not in modules:
            raise _config_error(path, item, "a declared module", f"unknown module {value!r}")
    else:
        _validate_module_path(path, item, value)


def _module_values(
    raw: dict[str, object], name: str, field: str, path: Path, modules: dict[str, object],
) -> tuple[str, ...]:
    key = f"modules.{name}.{field}"
    values = _string_list(raw, field, path, key)
    if field == "files" and not values:
        raise _config_error(path, key, "a non-empty list of file patterns", "an empty list")
    seen: set[str] = set()
    for index, value in enumerate(values):
        item = f"{key}[{index}]"
        _unique(seen, value, path, item, "a unique value", f"duplicate {value!r}", _config_error)
        _validate_module_item(path, item, field, value, modules)
    return values


def _validate_exact_path(path: Path, item: str, value: str) -> None:
    _validate_module_path(path, item, value)
    if set(value).intersection("*?[]"):
        raise _config_error(path, item, "an exact path without glob syntax", repr(value))


def _module_file_patterns(
    raw: dict[str, object], name: str, path: Path, modules: dict[str, object], *, residual: bool,
) -> tuple[str, ...]:
    if not residual:
        return _module_values(raw, name, "files", path, modules)
    key = f"modules.{name}.files"
    patterns = _optional_string_list(raw, "files", path, key)
    if patterns:
        raise _config_error(path, key, "omitted or empty files for a residual module", repr(raw["files"]))
    return patterns


def _parse_modules(document: dict[str, object], path: Path) -> dict[str, ModuleDef]:
    raw_modules = _read_value(document, "modules", path, "[modules]", _TABLE)
    fields = ("files", "entry_points", "allowed_dependencies", "protected_paths", "residual")
    protected: set[str] = set()
    residual_owner = None
    modules = {}
    for name in raw_modules:
        key = f"modules.{name}"
        raw = _read_value(raw_modules, name, path, key, _TABLE)
        _check_keys(raw, fields, path, key)
        residual = _optional_boolean(raw, "residual", False, path, key)
        if residual:
            if residual_owner is not None:
                raise _config_error(path, f"{key}.residual", "at most one residual module",
                                    f"already declared by {residual_owner!r}")
            residual_owner = name
        protected_key = f"{key}.protected_paths"
        paths = _optional_string_list(raw, "protected_paths", path, protected_key)
        for index, value in enumerate(paths):
            item = f"{protected_key}[{index}]"
            _validate_exact_path(path, item, value)
            _unique(protected, value, path, item, "a unique protected path", f"duplicate {value!r}",
                    _config_error)
        modules[name] = ModuleDef(
            files=_module_file_patterns(raw, name, path, raw_modules, residual=residual),
            entry_points=_module_values(raw, name, "entry_points", path, raw_modules),
            allowed_dependencies=_module_values(raw, name, "allowed_dependencies", path, raw_modules),
            protected_paths=paths,
            residual=residual,
        )
    return modules


def _capability_entry_points(raw: dict[str, object], path: Path, key: str) -> tuple[str, ...]:
    values = _string_list(raw, "entry_points", path, key)
    if not values:
        raise _config_error(path, key, "a non-empty list of exact paths", "an empty list")
    seen: set[str] = set()
    for index, value in enumerate(values):
        item = f"{key}[{index}]"
        _validate_exact_path(path, item, value)
        _unique(seen, value, path, item, "a unique value", f"duplicate {value!r}", _config_error)
    return values


def _parse_capabilities(
    document: dict[str, object], path: Path, modules: dict[str, ModuleDef], module_contracts: bool,
) -> dict[str, CapabilityDef]:
    declarations = _read_value(document, "capabilities", path, "capabilities", _TABLE, default={})
    if declarations and not module_contracts:
        raise _config_error(path, "capabilities", "[checks.module-contracts]", "missing")
    capabilities = {}
    for name in declarations:
        key = f"capabilities.{name}"
        _read_scalar(path, key, name, _STRING)
        raw = _read_value(declarations, name, path, key, _TABLE)
        _check_keys(raw, ("owner", "entry_points"), path, key)
        owner_key = f"{key}.owner"
        owner = _string(raw, "owner", path, owner_key)
        if owner not in modules:
            raise _config_error(path, owner_key, "a declared module", f"unknown module {owner!r}")
        capabilities[name] = CapabilityDef(owner, _capability_entry_points(raw, path, f"{key}.entry_points"))
    return capabilities


def _scope(
    raw: dict[str, object], path: Path, full_key: str, default: str
) -> str:
    if "scope" not in raw:
        return default
    scope = _string(raw, "scope", path, f"{full_key}.scope")
    if scope not in ("all", "changed"):
        raise ConfigError(
            f"{path}: {full_key}.scope: expected one of all, changed; "
            f"got {scope!r}"
        )
    return scope


def _names(
    raw: dict[str, object],
    key: str,
    expected: tuple[str, ...],
    path: Path,
    full_key: str,
) -> None:
    if key not in raw:
        return
    values = _string_list(raw, key, path, f"{full_key}.{key}")
    if set(values) != set(expected) or len(values) != len(expected):
        raise ConfigError(
            f"{path}: {full_key}.{key}: expected exactly "
            f"{', '.join(expected)}; got {', '.join(values) or 'nothing'}"
        )


def _optional_string(
    parent: dict[str, object], key: str, default: str, path: Path, full_key: str
) -> str:
    if key not in parent:
        return default
    return _string(parent, key, path, f"{full_key}.{key}")


def _optional_boolean(
    parent: dict[str, object], key: str, default: bool, path: Path, full_key: str
) -> bool:
    if key not in parent:
        return default
    return _read_value(parent, key, path, f"{full_key}.{key}", _BOOLEAN)


def _integer(
    parent: dict[str, object],
    key: str,
    path: Path,
    full_key: str,
    *,
    default: int | None = None,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    lower = minimum if minimum is not None else -math.inf
    upper = maximum if maximum is not None else math.inf
    rule = _ValueRule(
        "an integer",
        lambda location, field, value: _integer_value(
            location, field, value, lower, upper, f"an integer >= {lower}", f"an integer <= {upper}",
        ),
    )
    return _read_value(parent, key, path, full_key, rule, default=default)


def _number(
    parent: dict[str, object],
    key: str,
    path: Path,
    full_key: str,
    *,
    default: float | None = None,
    minimum: float | None = None,
) -> float:
    lower = minimum if minimum is not None else -math.inf
    rule = _ValueRule(
        "a number", lambda location, field, value: _number_value(location, field, value, lower),
    )
    return _read_value(parent, key, path, full_key, rule, default=default)


def _integer_list(
    parent: dict[str, object], key: str, path: Path, full_key: str
) -> tuple[int, ...]:
    return _read_value(parent, key, path, full_key, _INTEGER_LIST)


def _parse_classes(
    document: dict[str, object], path: Path
) -> dict[str, ClassDef]:
    classes_raw = _read_value(document, "classes", path, "classes", _TABLE)
    classes: dict[str, ClassDef] = {}
    for name, raw in classes_raw.items():
        full_key = f"classes.{name}"
        if not isinstance(raw, dict):
            raise _config_error(path, full_key, "a table", _describe(raw))
        _check_keys(raw, ("code", "description", "checks"), path, full_key)
        checks = _optional_string_list(raw, "checks", path, f"{full_key}.checks")
        classes[name] = ClassDef(
            name=name,
            code=_read_value(raw, "code", path, f"{full_key}.code", _BOOLEAN),
            description=_string(raw, "description", path, f"{full_key}.description"),
            checks=checks,
        )
    return classes


def _parse_rules(document: dict[str, object], path: Path) -> tuple[Rule, ...]:
    raw_rules = document.get("rule", [])
    if not isinstance(raw_rules, list):
        raise _config_error(path, "rule", "an array of tables", _describe(raw_rules))
    rules: list[Rule] = []
    for index, raw in enumerate(raw_rules):
        full_key = f"rule[{index}]"
        if not isinstance(raw, dict):
            raise _config_error(path, full_key, "a table", _describe(raw))
        _check_keys(raw, ("pattern", "class", "reason"), path, full_key)
        rules.append(
            Rule(
                index=index,
                pattern=_string(
                    raw, "pattern", path, f"{full_key}.pattern", allow_empty=True
                ),
                class_name=_string(raw, "class", path, f"{full_key}.class"),
                reason=_string(
                    raw, "reason", path, f"{full_key}.reason", allow_empty=True
                ),
            )
        )
    return tuple(rules)


def _argv_list(
    parent: dict[str, object], key: str, path: Path, full_key: str
) -> tuple[str, ...]:
    values = _string_list(parent, key, path, full_key)
    for index, value in enumerate(values):
        if "\x00" in value:
            raise _config_error(
                path,
                f"{full_key}[{index}]",
                "an argument without NUL",
                "embedded NUL",
            )
    return values


class _TestEvidence(Protocol):
    @property
    def id(self) -> str:
        ...

    @property
    def evidence(self) -> tuple[str, ...]:
        ...


def _test_check_dependencies(
    requires: str | None,
    earlier: Iterable[_TestEvidence],
) -> list[str]:
    """The configured test check, or every earlier check producing tests."""
    if requires is not None:
        return [requires]
    return [
        check.id for check in earlier
        if "tests" in check.evidence
    ]


def _required(config: Config, check: CheckDef) -> list[str]:
    return list(check.required)


def _policy_order(config: Config, needed: set[str]) -> list[str]:
    return [identifier for identifier in config.checks if identifier in needed]


def _parse_direction(
    raw: dict[str, object], path: Path, full_key: str
) -> str:
    if "direction" not in raw:
        return "max"
    direction = _string(raw, "direction", path, f"{full_key}.direction")
    if direction not in ("max", "min"):
        raise _config_error(
            path,
            f"{full_key}.direction",
            "one of max, min",
            _describe(direction),
        )
    return direction


def _requires_match(
    descriptor: PolicyAdapter, required: CheckDef | None
) -> bool:
    if required is None:
        return False
    if descriptor.requires_adapter is not None:
        return required.adapter == descriptor.requires_adapter
    if descriptor.requires_tests:
        return "tests" in required.evidence
    return True


def _validate_requires(
    checks: dict[str, CheckDef],
    name: str,
    requires: str | None,
    path: Path,
    descriptor: PolicyAdapter,
) -> None:
    if requires is None:
        return
    required = checks.get(requires)
    if _requires_match(descriptor, required):
        return
    actual = (
        f"unknown check {requires!r}"
        if required is None
        else f"{requires!r} is a {required.adapter} check"
    )
    expected = f"the id of a {descriptor.requires_adapter} check declared earlier"
    if descriptor.requires_tests:
        expected = "the id of an earlier check that produces tests"
        if required is not None:
            assert required.descriptor is not None
            actual += (
                " that produces no tests"
                f"{required.descriptor.no_tests_hint}"
            )
    raise _config_error(
        path,
        f"checks.{name}.requires",
        expected,
        actual,
    )


def _check_header(
    raw: dict[str, object], path: Path, full_key: str, adapters: Mapping[str, PolicyAdapter],
) -> tuple[PolicyAdapter, int, str]:
    adapter = _string(raw, "adapter", path, f"{full_key}.adapter")
    descriptor = adapters.get(adapter)
    if descriptor is None or descriptor.parse is None:
        names = ", ".join(item.name for item in adapters.values() if item.parse is not None)
        raise _config_error(
            path,
            f"{full_key}.adapter",
            f"one of {names}",
            _describe(adapter),
        )
    tier = _integer(
        raw, "tier", path, f"{full_key}.tier", minimum=1, maximum=4
    )
    enforcement = _string(raw, "enforcement", path, f"{full_key}.enforcement")
    if enforcement not in ("enforced", "advisory"):
        raise _config_error(
            path,
            f"{full_key}.enforcement",
            "one of enforced, advisory",
            _describe(enforcement),
        )
    return descriptor, tier, enforcement


def _command_layer(raw: dict[str, object], path: Path, key: str, enforcement: str) -> str | None:
    if not {"baseline", "layer"}.intersection(raw) and enforcement == "enforced":
        return None
    layer = raw.get("layer")
    if not isinstance(layer, str) or layer not in LAYER_ORDER:
        actual = repr(layer) if "layer" in raw else "missing"
        raise _config_error(path, f"{key}.layer", f"one of {', '.join(LAYER_ORDER)}", actual)
    return layer


def _check_layer(
    raw: dict[str, object], path: Path, key: str, declared: str | None, enforcement: str,
) -> str | None:
    if declared == "configured":
        return _command_layer(raw, path, key, enforcement)
    if declared != "no_debt":
        return declared
    if "baseline" in raw:
        raise _config_error(
            path, f"{key}.baseline", "a correctness check without debt", repr(raw["baseline"]),
        )
    if enforcement == "advisory":
        raise _config_error(path, f"{key}.enforcement", "a correctness check without debt", repr(enforcement))
    return None


def _parse_check_inputs(
    raw: dict[str, object], root: Path, candidate: Path | None, path: Path, key: str,
    descriptor: PolicyAdapter,
) -> ParsedSpec:
    if _parses_candidate_inputs(descriptor):
        parse_candidate = descriptor.parse
        assert parse_candidate is not None
        parts = parse_candidate(raw, candidate, path, key)
        return replace(parts, baseline=_baseline(raw, root, path, key))
    parse = descriptor.parse
    assert parse is not None
    return parse(raw, root, path, key)


def _parse_check(
    name: str,
    raw: object,
    root: Path,
    path: Path,
    checks: dict[str, CheckDef],
    candidate_root: Path,
    parse_candidate_inputs: bool,
    adapters: Mapping[str, PolicyAdapter],
) -> CheckDef:
    full_key = f"checks.{name}"
    if not name.strip():
        raise _config_error(path, full_key, "a non-empty check id", "an empty key")
    if not isinstance(raw, dict):
        raise _config_error(path, full_key, "a table", _describe(raw))
    descriptor, tier, enforcement = _check_header(raw, path, full_key, adapters)
    layer = _check_layer(raw, path, full_key, descriptor.layer, enforcement)
    _check_keys(raw, descriptor.allowed_keys(), path, full_key)
    candidate = candidate_root if parse_candidate_inputs else None
    parts = _parse_check_inputs(raw, root, candidate, path, full_key, descriptor)
    direction = _parse_direction(raw, path, full_key)
    required = descriptor.required_checks(parts.requires, list(checks.values()))
    check = CheckDef(
        id=name,
        adapter=descriptor.name,
        tier=tier,
        enforcement=enforcement,
        metric_version=parts.metric_version,
        evidence=parts.evidence,
        spec=parts.spec,
        threshold=parts.threshold,
        baseline=parts.baseline,
        direction=direction,
        required=required,
        layer=layer,
        descriptor=descriptor,
        diff_reference=parts.diff_reference,
    )
    _validate_requires(checks, name, parts.requires, path, descriptor)
    return check


def _validate_crap_before_verification(
    checks: dict[str, CheckDef], path: Path
) -> None:
    verifications: list[str] = []
    for check in checks.values():
        if check.adapter == AdapterName.VERIFICATION:
            verifications.append(check.id)
        elif check.adapter == AdapterName.PYTHON_CRAP and verifications:
            raise _config_error(
                path,
                f"checks.{check.id}",
                "every python_crap check before every verification check, "
                "because verification counts the exclusions of every CRAP "
                "check, so it must come after them",
                f"python_crap check {check.id!r} declared after verification "
                f"check {verifications[-1]!r}",
            )


def _reject_builtin_check(name: str, raw: object, path: Path) -> None:
    configured = f"configured check {name!r} conflicts with built-in check {name!r}"
    if name in STANDALONE_BUILTINS:
        raise ConfigError(f"{path}: checks.{name}: {configured}")
    adapter = raw.get("adapter") if isinstance(raw, dict) else None
    if name == MODULE_CONTRACTS_ID and adapter not in (None, "module_contracts"):
        raise _config_error(
            path, f"checks.{name}.adapter", "module_contracts for this reserved check id",
            f"{adapter!r} ({configured})",
        )


def _parse_checks(
    document: dict[str, object], root: Path, path: Path, *,
    adapters: Mapping[str, PolicyAdapter], validate_headers: bool = True,
    candidate_root: Path | None = None, parse_candidate_inputs: bool = True,
) -> tuple[dict[str, CheckDef], str | None]:
    raw_checks = _optional_table(document, "checks", path, "checks")
    if raw_checks is None:
        return {}, None
    checks: dict[str, CheckDef] = {}
    shared_base = None
    for name, raw in raw_checks.items():
        _reject_builtin_check(name, raw, path)
        if name == MODULE_CONTRACTS_ID:
            shared_base = _validate_module_contract_check(raw_checks, path)
            continue
        checks[name] = _parse_check(name, raw, root, path, checks,
                                    candidate_root or root, parse_candidate_inputs, adapters)
    _validate_crap_before_verification(checks, path)
    _validate_baselines(checks, path, validate_headers=validate_headers)
    return checks, shared_base


def _validate_module_contract_check(checks: dict[str, object], path: Path) -> str | None:
    key = f"checks.{MODULE_CONTRACTS_ID}"
    raw = _read_value(checks, MODULE_CONTRACTS_ID, path, key, _TABLE)
    _check_keys(raw, ("adapter", "tier", "enforcement", "shared_base"), path, key)
    adapter = _string(raw, "adapter", path, f"{key}.adapter")
    if adapter != "module_contracts":
        raise _config_error(
            path, f"{key}.adapter", "module_contracts for this reserved check id", repr(adapter),
        )
    _integer(raw, "tier", path, f"{key}.tier", minimum=1, maximum=4)
    enforcement = _string(raw, "enforcement", path, f"{key}.enforcement")
    if enforcement != "enforced":
        raise _config_error(path, f"{key}.enforcement", "enforced", repr(enforcement))
    if "shared_base" not in raw:
        return None
    base_key = f"{key}.shared_base"
    shared_base = _string(raw, "shared_base", path, base_key)
    if "\x00" in shared_base:
        raise _config_error(path, base_key, "a revision without NUL characters", repr(shared_base))
    return shared_base


def _header_string(
    document: dict[str, object], key: str, path: Path, expected: str
) -> str:
    value = document.get(key)
    if not isinstance(value, str) or not value.strip():
        raise _config_error(
            path,
            key,
            expected,
            "missing" if value is None else _describe(value),
        )
    return value


def _baseline_header(path: Path) -> tuple[str, str] | None:
    """Read a baseline's identity header, deferring malformed TOML to the check."""
    try:
        with path.open("rb") as stream:
            document = tomllib.load(stream)
    except FileNotFoundError as error:
        raise ConfigError(
            f"{path}: expected an existing baseline file, got missing"
        ) from error
    except (OSError, tomllib.TOMLDecodeError, UnicodeDecodeError):
        return None
    return (
        _header_string(
            document, "check", path, 'a baseline header check = "CHECK ID"'
        ),
        _header_string(
            document,
            "metric_version",
            path,
            'a baseline header metric_version = "VERSION"',
        ),
    )


def _baseline_key(path: Path) -> Path:
    try:
        return path.resolve()
    except OSError:
        return path.absolute()


def _check_baseline_header(
    path: Path, name: str, check: CheckDef
) -> None:
    header = _baseline_header(path)
    if header is None:
        return
    expected = {
        "check": (check.id, f"(from checks.{name})"),
        "metric_version": (check.metric_version, f"(from checks.{name})"),
    }
    actual = {
        "check": header[0],
        "metric_version": header[1],
    }
    for key, value in actual.items():
        want, source = expected[key]
        if value != want:
            raise _config_error(
                path,
                key,
                f"{want!r} {source}",
                f"{value!r}",
            )


def _validate_baselines(
    checks: dict[str, CheckDef], path: Path, *, validate_headers: bool = True
) -> None:
    owners: dict[Path, str] = {}
    for name, check in checks.items():
        if check.baseline is None:
            continue
        key = _baseline_key(check.baseline)
        owner = owners.get(key)
        if owner is not None:
            raise _config_error(
                path,
                f"checks.{name}.baseline",
                "a baseline path used by exactly one check",
                f"{check.baseline} is also used by checks.{owner}",
            )
        owners[key] = name
        if not check.baseline.is_file():
            raise _config_error(
                path,
                f"checks.{name}.baseline",
                "an existing baseline file or no baseline key",
                f"{check.baseline} does not exist",
            )
        if validate_headers:
            _check_baseline_header(check.baseline, name, check)


def _parse_levels(
    document: dict[str, object], path: Path
) -> tuple[int, ...]:
    levels = _optional_table(document, "levels", path, "levels")
    if levels is None:
        return (1,)
    _check_keys(levels, ("required_tiers",), path, "levels")
    if "required_tiers" not in levels:
        return (1,)
    required = _integer_list(levels, "required_tiers", path, "levels.required_tiers")
    if 1 not in required:
        raise _config_error(
            path,
            "levels.required_tiers",
            "a list of tiers containing 1",
            repr(list(required)),
        )
    return required


_NOT_APPLICABLE_KEYS = ("class", "tier", "reason")
_NOT_APPLICABLE_LIST: _ValueRule[list[object]] = _ValueRule(
    "an array of tables",
    lambda path, key, value: _typed_value(path, key, value, list, "an array of tables"),
)


def _parse_not_applicable(
    document: dict[str, object], classes: dict[str, ClassDef], path: Path
) -> tuple[NotApplicable, ...]:
    raw_entries = _read_value(
        document,
        "not_applicable",
        path,
        "not_applicable",
        _NOT_APPLICABLE_LIST,
        default=[],
    )
    entries: list[NotApplicable] = []
    seen: set[tuple[str, int]] = set()
    for index, row in enumerate(raw_entries):
        full_key = f"not_applicable[{index}]"
        raw = _read_scalar(path, full_key, row, _TABLE)
        _check_keys(raw, _NOT_APPLICABLE_KEYS, path, full_key)
        class_name = _string(raw, "class", path, f"{full_key}.class")
        if class_name not in classes:
            known = ", ".join(sorted(classes)) or "none"
            raise _config_error(
                path, f"{full_key}.class", f"a configured class ({known})",
                f"unknown class {class_name!r}",
            )
        tier = _read_value(raw, "tier", path, f"{full_key}.tier", _TIER)
        reason = _string(raw, "reason", path, f"{full_key}.reason")
        _unique(
            seen,
            (class_name, tier),
            path,
            full_key,
            "one entry per class and tier",
            f"duplicate {class_name!r} tier {tier}",
            _config_error,
        )
        entries.append(NotApplicable(class_name, tier, reason))
    return tuple(entries)


def _declared_schema(document: dict[str, object], path: Path) -> int:
    if "schema" not in document:
        raise _config_error(path, "schema", str(SUPPORTED_SCHEMA), "missing")
    declared_schema = document["schema"]
    if (
        isinstance(declared_schema, bool)
        or not isinstance(declared_schema, int)
        or declared_schema != SUPPORTED_SCHEMA
    ):
        raise _config_error(
            path, "schema", str(SUPPORTED_SCHEMA), _describe(declared_schema)
        )
    return SUPPORTED_SCHEMA


def _reasoned_path_patterns(
    parent: dict[str, object], path: Path, key: str, label: str
) -> tuple[PublicationTree, ...]:
    trees = []
    patterns: set[str] = set()
    for item, raw in _table_rows(parent, path, key, label):
        _check_keys(raw, ("pattern", "reason"), path, item)
        pattern = _string(raw, "pattern", path, f"{item}.pattern")
        _validate_module_path(path, f"{item}.pattern", pattern)
        _unique(patterns, pattern, path, item, "a unique pattern", f"duplicate {pattern!r}", _config_error)
        trees.append(PublicationTree(pattern, _string(raw, "reason", path, f"{item}.reason")))
    return tuple(trees)


def _parse_hygiene(
    document: dict[str, object], path: Path
) -> tuple[int, tuple[PublicationTree, ...], tuple[str, ...]]:
    hygiene = _optional_table(document, "hygiene", path, "hygiene") or {}
    _check_keys(hygiene, ("max_bytes", "publication_trees", "forbidden_paths"), path, "hygiene")
    max_bytes = _integer(
        hygiene,
        "max_bytes",
        path,
        "hygiene.max_bytes",
        default=DEFAULT_MAX_BYTES,
        minimum=0,
    )
    key = "hygiene.forbidden_paths"
    forbidden = _optional_string_list(hygiene, "forbidden_paths", path, key)
    for index, pattern in enumerate(forbidden):
        _validate_module_path(path, f"{key}[{index}]", pattern)
    trees = _reasoned_path_patterns(hygiene, path, "publication_trees", "hygiene.publication_trees")
    return max_bytes, trees, forbidden


def _parse_protect(document: dict[str, object], path: Path) -> tuple[str, ...]:
    protect = _optional_table(document, "protect", path, "protect")
    if protect is None:
        return ()
    _check_keys(protect, ("paths",), path, "protect")
    return _optional_string_list(protect, "paths", path, "protect.paths")


def _validate_module_directory(path: Path, key: str, directory: object) -> None:
    if not isinstance(directory, str):
        raise _config_error(path, key, "a string", repr(directory))
    if {"", ".", ".."}.intersection(directory.split("/")) or "\x00" in directory:
        raise _config_error(path, key, "a repository-relative directory path", repr(directory))


def _parse_module_dirs(document: dict[str, object], path: Path) -> tuple[str, ...] | None:
    if "module_dirs" not in document:
        return None
    directories = document["module_dirs"]
    if not isinstance(directories, list):
        raise _config_error(path, "module_dirs", "a list of strings", repr(directories))
    seen: set[str] = set()
    for index, directory in enumerate(directories):
        key = f"module_dirs[{index}]"
        _validate_module_directory(path, key, directory)
        _unique(seen, directory, path, key, "a unique directory", f"duplicate {directory!r}", _config_error)
    return tuple(directories)


def _parse_python_import_roots(document: dict[str, object], path: Path) -> tuple[str, ...]:
    key = "python_import_roots"
    if key not in document:
        return DEFAULT_PYTHON_IMPORT_ROOTS
    roots = _string_list(document, key, path, key)
    if not roots:
        raise _config_error(path, key, "a non-empty list of directories", "an empty list")
    seen: set[str] = set()
    for index, directory in enumerate(roots):
        item = f"{key}[{index}]"
        if directory != ".":
            _validate_exact_path(path, item, directory)
        _unique(seen, directory, path, item, "a unique directory", f"duplicate {directory!r}", _config_error)
    return roots


def _table_rows(
    document: dict[str, object], path: Path, name: str, label: str,
) -> Iterator[tuple[str, dict[str, object]]]:
    raw = document.get(name, [])
    if not isinstance(raw, list):
        raise _config_error(path, label, "an array of tables", _describe(raw))
    for index, row in enumerate(raw):
        key = f"{label}[{index}]"
        yield key, _read_scalar(path, key, row, _TABLE)


def _parse_history(document: dict[str, object], path: Path) -> HistorySpec | None:
    if "history" not in document:
        return None
    raw = _read_value(document, "history", path, "history", _TABLE)
    _check_keys(
        raw, ("commits", "min_revs", "min_shared_revs", "min_coupling", "max_changeset_size"),
        path, "history",
    )
    return HistorySpec(
        commits=_integer(raw, "commits", path, "history.commits", minimum=1),
        min_revs=_integer(raw, "min_revs", path, "history.min_revs", default=5, minimum=1),
        min_shared_revs=_integer(
            raw, "min_shared_revs", path, "history.min_shared_revs", default=5, minimum=1,
        ),
        min_coupling=_integer(
            raw, "min_coupling", path, "history.min_coupling", default=30, minimum=0, maximum=100,
        ),
        max_changeset_size=_integer(
            raw, "max_changeset_size", path, "history.max_changeset_size", default=30, minimum=1,
        ),
    )


def _parse_names(
    document: dict[str, object], path: Path, checks: dict[str, CheckDef],
) -> NamesPolicy | None:
    table = _optional_table(document, "names", path, "names")
    if table is None:
        if any(check.adapter == AdapterName.NAMES for check in checks.values()):
            raise _config_error(path, "names", "a table for the names check", "missing")
        return None
    _check_keys(table, ("banned", "min_length"), path, "names")
    return NamesPolicy(
        frozenset(_string_list(table, "banned", path, "names.banned")),
        _integer(table, "min_length", path, "names.min_length", minimum=1),
    )


def _config_from_data(
    root: Path, path: Path, decoded: DecodedPolicy, *,
    adapters: Mapping[str, PolicyAdapter], validate_headers: bool = True,
    candidate_root: Path | None = None, parse_candidate_inputs: bool = True,
) -> Config:
    document = decoded.document
    _check_keys(document, TOP_LEVEL_KEYS, path, "")
    schema = _declared_schema(document, path)

    code = _read_value(document, "code", path, "code", _TABLE)
    _check_keys(code, ("patterns", "shebangs"), path, "code")
    patterns = _string_list(code, "patterns", path, "code.patterns")
    shebangs = _string_list(code, "shebangs", path, "code.shebangs")

    classes = _parse_classes(document, path)
    rules = _parse_rules(document, path)
    max_bytes, publication_trees, forbidden_paths = _parse_hygiene(document, path)
    checks, shared_base = _parse_checks(
        document, root, path, adapters=adapters, validate_headers=validate_headers,
        candidate_root=candidate_root,
        parse_candidate_inputs=parse_candidate_inputs,
    )
    required_tiers = _parse_levels(document, path)
    not_applicable = _parse_not_applicable(document, classes, path)
    protect_paths = _parse_protect(document, path)
    module_dirs = _parse_module_dirs(document, path)
    module_contracts = MODULE_CONTRACTS_ID in (_optional_table(document, "checks", path, "checks") or {})
    modules = (
        _parse_modules(document, path) if module_contracts or "modules" in document else {}
    )

    return Config(
        path=path,
        root=root,
        schema=schema,
        policy_sha256=decoded.sha256,
        code_patterns=patterns,
        code_shebangs=shebangs,
        classes=classes,
        rules=rules,
        max_bytes=max_bytes,
        publication_trees=publication_trees,
        forbidden_paths=forbidden_paths,
        checks=checks,
        history=_parse_history(document, path),
        names=_parse_names(document, path, checks),
        required_tiers=required_tiers,
        not_applicable=not_applicable,
        protect_paths=protect_paths,
        module_dirs=module_dirs,
        modules=modules,
        module_contracts=module_contracts,
        module_contracts_layer=adapters["module_contracts"].layer if module_contracts else None,
        capabilities=_parse_capabilities(document, path, modules, module_contracts),
        shared_base=shared_base,
        python_import_roots=_parse_python_import_roots(document, path),
    )


@dataclass(frozen=True)
class DecodedPolicy:
    document: dict[str, object]
    sha256: str


def decode_policy(raw: bytes, label: str) -> DecodedPolicy:
    """Decode the policy bytes from the caller's selected source."""
    try:
        document = tomllib.loads(raw.decode("utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as error:
        raise ConfigError(f"{label}: expected valid TOML, got {error}") from error
    return DecodedPolicy(document, hashlib.sha256(raw).hexdigest())


def raw_baselines(decoded: DecodedPolicy) -> dict[str, str]:
    """Return string baseline declarations in their original order and spelling."""
    checks = decoded.document.get("checks")
    if not isinstance(checks, dict):
        return {}
    return {
        name: raw["baseline"]
        for name, raw in checks.items()
        if isinstance(raw, dict) and isinstance(raw.get("baseline"), str)
    }


def read_policy(path: Path) -> DecodedPolicy:
    """Read a policy file from the working tree and decode its contents."""
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        raise
    except OSError as error:
        raise ConfigError(
            f"{path}: expected a readable configuration file, got {error}"
        ) from error
    return decode_policy(raw, str(path))


def load_config(root: Path, *, adapters: Mapping[str, PolicyAdapter], validate_headers: bool = True,
                candidate_root: Path | None = None,
                parse_candidate_inputs: bool = True) -> Config:
    path = root / "quality-gate.toml"
    try:
        decoded = read_policy(path)
    except FileNotFoundError:
        raise ConfigError(
            f"{path}: expected a configuration file, got missing"
        ) from None
    return _config_from_data(root, path, decoded, adapters=adapters, validate_headers=validate_headers,
                             candidate_root=candidate_root,
                             parse_candidate_inputs=parse_candidate_inputs)
