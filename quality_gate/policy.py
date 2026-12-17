"""Configuration loading and the policy data types."""
from __future__ import annotations

import hashlib
import math
import tomllib
from collections.abc import Collection, Iterable, Mapping
from dataclasses import Field, dataclass, replace
from dataclasses import field as dataclass_field
from pathlib import Path
from typing import Callable, ClassVar, Final, Generic, Literal, Protocol, TypeVar

INVENTORY = "inventory"
HYGIENE = "hygiene"
PROFILE = "profile"
RUFF_FLOOR_RULE = "ruff-floor"
NAMES_FLOOR_RULE = "names-floor"
PROFILE_RULES = (RUFF_FLOOR_RULE, NAMES_FLOOR_RULE)
STANDALONE_BUILTINS = (INVENTORY, HYGIENE)
RATCHET_BUDGET_SECONDS = 600
DEFAULT_MAX_BYTES = 10 * 1024 * 1024
DEFAULT_BUDGET_SECONDS = 600
DEFAULT_TESTS_BUDGET_SECONDS = 900
DEFAULT_PYTHON_IMPORT_ROOTS = (".",)
WORKERS_TOKEN = "{workers}"
SUPPORTED_SCHEMA = 2
DETAIL_LAYER = "detail"
SHAPE_LAYER = "shape"
LAYER_ORDER = ("elimination", "architecture", "interface", SHAPE_LAYER, DETAIL_LAYER)
ELIMINATION_LAYER = LAYER_ORDER[0]
ARCHITECTURE_LAYER = LAYER_ORDER[1]
INTERFACE_LAYER = LAYER_ORDER[2]
_HISTORY_KEY = "history"
_SURVEY_HISTORY_COMMITS = 500
MODULES_KEY = "modules"
ADAPTER_FIELD = "adapter"
_REASONS_KEY = "reasons"
CLASSES_KEY = "classes"
COMMON_CHECK_KEYS = (ADAPTER_FIELD, _REASONS_KEY, CLASSES_KEY)
CODE_KEY = "code"
CHECKS_KEY = "checks"
SCHEMA_KEY = "schema"
MODULE_DIRS_KEY = "module_dirs"
_PYTHON_IMPORT_ROOTS_KEY = "python_import_roots"
RULE_FIELD: Final = "rule"
NAMES_KEY = "names"
API_SHAPE_KEY = "api_shape"
POLICY_NAME = "quality-gate.toml"
CAPABILITIES_KEY = "capabilities"
TOP_LEVEL_KEYS = (
    SCHEMA_KEY,
    MODULE_DIRS_KEY,
    _PYTHON_IMPORT_ROOTS_KEY,
    CLASSES_KEY,
    RULE_FIELD,
    HYGIENE,
    CHECKS_KEY,
    NAMES_KEY,
    API_SHAPE_KEY,
    _HISTORY_KEY,
    MODULES_KEY,
    CAPABILITIES_KEY,
)


class GateError(Exception):
    """A check could not pass."""

    exit_code = 1


TOOLS_FETCH = "python3 -I qg.py tools fetch"


class UnsupportedError(GateError):
    """The evidence a check needs is missing, so the check cannot pass."""


class UsageError(GateError):
    """The command or its configuration is malformed."""

    exit_code = 2


class ConfigError(UsageError):
    """quality-gate.toml is missing or invalid."""


class StandardRefusal(ConfigError):
    """Refuse a configuration that narrows a gate-owned standard, naming the profile rule it breaks."""

    def __init__(self, rule: str, message: str) -> None:
        super().__init__(message)
        self.rule = rule


@dataclass(frozen=True)
class Rule:
    """Preserve the inventory rule's document index, path glob, destination class and reason."""
    index: int
    pattern: str
    class_name: str
    reason: str


@dataclass(frozen=True)
class Allowance:
    """Identify one policy allowance entry by its kind, policy key and subject."""

    kind: str
    key: str
    subject: str
    owner: str = ""
    paths: tuple[str, ...] = ()

    @property
    def id(self) -> str:
        """Hash the kind, policy key and subject into a stable identifier."""
        return hashlib.sha256(f"{self.kind}\0{self.key}\0{self.subject}".encode()).hexdigest()


def ordered_allowances(rows: Iterable[Allowance]) -> tuple[Allowance, ...]:
    """Order allowance entries by their stable identifier without duplicates."""
    return tuple(sorted(
        set(rows),
        key=lambda row: (row.id, row.kind, row.key, row.subject, row.owner, row.paths),
    ))


@dataclass(frozen=True)
class ClassDef:
    """Associate an inventory class with its code and test classification."""
    name: str
    code: bool = dataclass_field(kw_only=True)
    test: bool = dataclass_field(kw_only=True, default=False)
    description: str


@dataclass(frozen=True)
class CheckDef:
    """Represent a validated check entry with its adapter, dependencies and effective limits."""
    id: str
    adapter: str
    metric_version: str
    evidence: tuple[str, ...]
    spec: AdapterSpec
    threshold: float | None
    required: tuple[str, ...] = ()
    layer: str | None = None
    descriptor: PolicyAdapter | None = dataclass_field(default=None, repr=False, compare=False)
    diff_reference: str | None = None
    suite_coverage: frozenset[str] = frozenset()
    classes: tuple[str, ...] | None = None
    allowances: tuple[Allowance, ...] = ()


@dataclass(frozen=True)
class ModuleDef:
    """Describe a module's owned paths, public entry files and allowed direct dependencies."""
    files: tuple[str, ...]
    entry_points: tuple[str, ...]
    allowed_dependencies: tuple[str, ...]
    residual: bool = False


@dataclass(frozen=True)
class CapabilityDef:
    """Identify the module and public files that provide a named capability."""
    owner: str
    entry_points: tuple[str, ...]


@dataclass(frozen=True)
class _PublicationTree:
    """Pair a hygiene path allowance with the reason generated output may be published."""
    pattern: str
    reason: str


@dataclass(frozen=True)
class HistorySpec:
    """Set the commit window and inclusion cutoffs for repository coupling evidence."""
    commits: int
    min_revs: int
    min_shared_revs: int
    min_coupling: int
    max_changeset_size: int


@dataclass(frozen=True)
class NamesPolicy:
    """Hold the disallowed source spellings and minimum length for binding validation."""
    banned: frozenset[str]
    min_length: int


@dataclass(frozen=True)
class Config:
    """Store the validated policy snapshot, repository root and all effective check selections."""
    path: Path
    root: Path
    schema: int
    classes: dict[str, ClassDef]
    rules: tuple[Rule, ...]
    max_bytes: int
    checks: dict[str, CheckDef]
    modules: dict[str, ModuleDef]
    modules_declared: bool = dataclass_field(default=False, kw_only=True)
    capabilities: dict[str, CapabilityDef]
    policy_sha256: str
    allowances: tuple[Allowance, ...] = ()
    module_dirs: tuple[str, ...] | None = None
    python_import_roots: tuple[str, ...] = DEFAULT_PYTHON_IMPORT_ROOTS
    publication_trees: tuple[_PublicationTree, ...] = ()
    forbidden_paths: tuple[str, ...] = ()
    history: HistorySpec | None = None
    names: NamesPolicy | None = None
    error_root: str | None = None
    unknown_checks: tuple[tuple[str, str], ...] = ()

    def policy_allowances(self) -> tuple[Allowance, ...]:
        """List every allowance declared by the policy file."""
        return ordered_allowances((
            *self.allowances,
            *(item for check in self.checks.values() for item in check.allowances),
        ))

    def owner_allowances(self, owner: str) -> tuple[Allowance, ...]:
        """List the policy allowances owned by one check or built-in."""
        return ordered_allowances(
            item for item in self.policy_allowances() if item.owner == owner
        )

    def checks_module_contracts(self, identifier: str) -> bool:
        """Identify the configured check responsible for the declared contracts."""
        return self.modules_declared and identifier == "module-graph"


@dataclass(frozen=True)
class ParsedSpec:
    """One check's parsed adapter specification and its shared properties."""

    spec: AdapterSpec
    metric_version: str
    evidence: tuple[str, ...]
    threshold: float | None = None
    requires: str | None = None
    diff_reference: str | None = None
    suite_coverage: frozenset[str] = frozenset()
    descriptor: PolicyAdapter | None = None
    allowances: tuple[Allowance, ...] = ()


def zero_ceiling_spec(
    raw: RawTable, path: Path, key: str, metric_version: str,
) -> ParsedSpec:
    """Set a zero threshold on static findings."""
    return ParsedSpec(None, metric_version, ("static",), threshold=0)


class _SpecRecord(Protocol):
    __dataclass_fields__: ClassVar[dict[str, Field[object]]]


@dataclass(frozen=True)
class SuiteSpec:
    """Identify the runner that parsed a native suite configuration."""

    runner_language: ClassVar[str]


def suite_language(check: CheckDef) -> str | None:
    """Return the runner language for a native test check."""
    return check.spec.runner_language if isinstance(check.spec, SuiteSpec) else None


def crap_language(check: CheckDef) -> str | None:
    """Return the language named by a CRAP check's policy table."""
    return check.descriptor.requires_suite_coverage if check.descriptor is not None else None


def scored_languages(config: Config, suite: CheckDef) -> frozenset[str]:
    """Return the languages whose CRAP checks score the coverage SUITE records."""
    return frozenset(
        language for check in config.checks.values()
        if suite.id in check.required and (language := crap_language(check)) is not None
    )


def check_language(check: CheckDef) -> str | None:
    """Return the evidence language fixed by a tests or CRAP policy table."""
    return suite_language(check) or crap_language(check)


def evidence_languages(config: Config, check: CheckDef) -> frozenset[str]:
    """Return the languages a tests or CRAP check is bound to; every other check is bound to none."""
    language = check_language(check)
    return scored_languages(config, check) | ({language} if language is not None else set())


def check_adapter_label(check: CheckDef) -> str:
    """Include the required coverage language when naming the adapter in a diagnostic."""
    language = crap_language(check)
    return f"{language} {check.adapter}" if language is not None else check.adapter


type AdapterSpec = _SpecRecord | tuple[_PublicationTree, ...] | None
type RawTable = dict[str, object]
type PolicyParser = Callable[[RawTable, Path, Path, str], ParsedSpec]
type MeasurementSource = Literal["tree", "history"]


class _ProfileRuleView(Protocol):
    """View the profile fields file selection reads from an adapter's rule."""
    @property
    def driver(self) -> str | None:
        """Name the language driver field a file's language must provide."""
        ...

    @property
    def repository_wide(self) -> bool:
        """Indicate whether selection ignores file kinds and languages."""
        ...

    def supports(self, language: str, drivers: Mapping[str, object]) -> bool:
        """Check whether a language has the driver this rule requires."""
        ...


class PolicyAdapter(Protocol):
    """Specify the registry metadata needed to validate and interpret a policy check."""
    @property
    def name(self) -> str:
        """Expose the identifier a check uses to select this adapter."""
        ...

    @property
    def parse(self) -> PolicyParser | None:
        """Provide the adapter-specific policy parser, if its checks have configurable inputs."""
        ...

    @property
    def parser_validates_keys(self) -> bool:
        """Indicate whether the parser validates keys against its selected configuration."""
        ...

    @property
    def layer(self) -> str | None:
        """Provide the layer assigned to this adapter for debt ordering."""
        ...

    @property
    def measures(self) -> MeasurementSource:
        """Declare whether a check measures the checkout or commit history."""
        ...

    @property
    def change_check(self) -> bool:
        """Indicate whether the adapter judges a change from a diff base."""
        ...

    @property
    def requires_adapter(self) -> str | None:
        """Identify the adapter that must supply prerequisite evidence."""
        ...

    @property
    def requires_suite_coverage(self) -> str | None:
        """Identify the language coverage a prerequisite suite must record."""
        ...

    @property
    def declaration_evidence(self) -> str | None:
        """Identify evidence this adapter supplies to checks declared after it."""
        ...

    @property
    def declared_after(self) -> str | None:
        """Identify evidence whose providers must all be declared before this adapter."""
        ...

    @property
    def declaration_order_reason(self) -> str:
        """Explain why the evidence providers must be declared earlier."""
        ...

    @property
    def required_policy_table(self) -> str | None:
        """Name the top-level table required when this adapter is configured."""
        ...

    @property
    def selects_inventory_code(self) -> bool:
        """Indicate whether the adapter selects every inventory code file itself."""
        ...

    @property
    def judges_tests(self) -> bool:
        """Indicate whether the adapter reads files of test-flagged classes."""
        ...

    @property
    def judges_non_code(self) -> bool:
        """Indicate whether the adapter reads files outside the inventory's code paths."""
        ...

    @property
    def profile_rule(self) -> _ProfileRuleView:
        """Provide the standard profile rule selection reads for this adapter."""
        ...

    @property
    def enforces_module_contracts(self) -> bool:
        """Indicate whether this adapter can enforce the declared module contracts."""
        ...

    @property
    def reports_clone_groups(self) -> bool:
        """Indicate whether the repository map treats findings as clone groups."""
        ...

    @property
    def requires_tests(self) -> bool:
        """Indicate whether the prerequisite must provide executed suite evidence."""
        ...

    @property
    def suite_coverage_runners(self) -> Mapping[str, str]:
        """Describe the configured adapter's runners for each coverage language."""
        ...

    @property
    def provides_suite_coverage(self) -> bool:
        """Indicate whether later checks can depend on this check for suite coverage."""
        ...

    @property
    def no_tests_hint(self) -> str:
        """Add context when naming a configured prerequisite with no test evidence."""
        ...

    @property
    def location_coverage(self) -> str:
        """Declare how completely the adapter attaches source locations to its findings."""
        ...

    @property
    def reports_function_measurements(self) -> bool:
        """Include the function measurement list even when there are no measurements."""
        ...

    @property
    def coverage_scored_functions(self) -> bool:
        """Declare that the check scores functions using coverage and supplies their history subjects."""
        ...

    @property
    def map_fields(self) -> tuple[str, ...]:
        """Name the adapter's measurement fields understood by the repository map."""
        ...

    @property
    def subject_noun(self) -> str:
        """Choose the measured entity's label for human-facing threshold diagnostics."""
        ...

    @property
    def failure_wording(self) -> str:
        """Choose the threshold diagnostic format appropriate to the adapter's metric."""
        ...

    def display(self, value: float, /) -> str:
        """Format a measured number for the adapter's result and comparison messages."""
        ...

    def budget_seconds(self, spec: AdapterSpec, /) -> int:
        """Return the maximum execution allowance for the parsed adapter specification."""
        ...

    def allowed_keys(self) -> tuple[str, ...]:
        """Return the policy fields that may appear in this adapter's check table."""
        ...

    def required_checks(self, requires: str | None, earlier: list[CheckDef]) -> tuple[str, ...]:
        """Resolve this check's required predecessors from the validated earlier entries."""
        ...

    def resolve_metric_version(self, default: str, required: CheckDef | None) -> str:
        """Resolve this check's metric version from its parsed default and its validated required check."""
        ...


def config_error(path: Path | str, key: str, expected: str, actual: str) -> ConfigError:
    """Describe a malformed policy field with its source path, expected value and actual value."""
    return ConfigError(f"{path}: {key}: expected {expected}, got {actual}")


def describe(value: object) -> str:
    """Render a policy value with enough type and content detail to explain a validation error."""
    if isinstance(value, (str, int, float, bool)):
        return f"{type(value).__name__} {value!r}"
    return type(value).__name__


_Location = TypeVar("_Location", bound=Path | str)


_Key = TypeVar("_Key")


@dataclass(frozen=True, kw_only=True)
class DuplicateKey[Location: Path | str]:
    """Preserve the input location and comparison text used to diagnose a repeated entry."""
    path: Location
    where: str
    expected: str
    actual: str


@dataclass(frozen=True, kw_only=True)
class _IntegerRange:
    minimum: int | float
    maximum: int | float
    below: str
    above: str


@dataclass(frozen=True, kw_only=True)
class _PolicyLocation:
    path: Path
    full_key: str


@dataclass(frozen=True, kw_only=True)
class IntegerBounds:
    """Set the default and permitted inclusive range for an integer policy field."""
    default: int | None = None
    minimum: int | None = None
    maximum: int | None = None


_DEFAULT_INTEGER_BOUNDS = IntegerBounds()


@dataclass(frozen=True, kw_only=True)
class NumberBounds:
    """Set the default and minimum for a finite numeric policy field."""
    default: float | None = None
    minimum: float | None = None


_DEFAULT_NUMBER_BOUNDS = NumberBounds()


def unique(
    seen: set[_Key],
    key: _Key,
    error: Callable[[_Location, str, str, str], Exception],
    *,
    problem: DuplicateKey[_Location],
) -> None:
    """Reject repeated keys in the caller's collection with its supplied policy diagnostic."""
    path = problem.path
    where = problem.where
    expected = problem.expected
    actual = problem.actual
    if key in seen:
        raise error(path, where, expected, actual)
    seen.add(key)


def check_keys(
    table: dict[str, object], allowed: tuple[str, ...], path: Path, full_key: str
) -> None:
    """Reject any table member outside the accepted policy keys."""
    for key in table:
        if key in allowed:
            continue
        where = f"{full_key}.{key}" if full_key else key
        names = ", ".join(sorted(allowed))
        raise ConfigError(
            f"{path}: {where}: unknown key; expected an allowed key; allowed keys: {names}; got {key!r}"
        )


def check_language_table(
    raw: RawTable, location: tuple[Path, str], *, languages: Collection[str], kind: str,
    shared_keys: tuple[str, ...] = (),
) -> tuple[str, RawTable]:
    """Validate check-level keys before selecting the single language table."""
    path, key = location
    allowed_keys = (*COMMON_CHECK_KEYS, *shared_keys)
    tables: dict[str, RawTable] = {}
    check_fields: RawTable = {}
    for name, value in raw.items():
        if isinstance(value, dict) and name not in allowed_keys:
            tables[name] = value
        else:
            check_fields[name] = value
    check_keys(check_fields, allowed_keys, path, key)
    match list(tables.items()):
        case [(language, fields)] if language in languages:
            return language, fields
    allowed_languages = ", ".join(sorted(languages))
    raise config_error(
        path, key, f"exactly one {kind} table ({allowed_languages})", ", ".join(sorted(tables)) or "none",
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
        raise config_error(path, key, expected, describe(value))
    return value


def _text_value(path: Path | str, key: str, value: object, *, allow_empty: bool) -> str:
    text = _typed_value(path, key, value, str, "a string")
    if not allow_empty and not text.strip():
        raise config_error(path, key, "a non-empty string", describe(value))
    return text


def _typed_list(
    path: Path | str, key: str, value: object, rule: _ValueRule[_Value],
) -> tuple[_Value, ...]:
    if not isinstance(value, list):
        raise config_error(path, key, f"a list of {rule.expected}", describe(value))
    return tuple(rule.read(path, f"{key}[{index}]", item) for index, item in enumerate(value))


def _integer_value(
    path: Path | str,
    key: str,
    value: object,
    *,
    range_check: _IntegerRange,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise config_error(path, key, "an integer", describe(value))
    if value < range_check.minimum:
        raise config_error(path, key, range_check.below, str(value))
    if value > range_check.maximum:
        raise config_error(path, key, range_check.above, str(value))
    return value


def _number_value(path: Path | str, key: str, value: object, minimum: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise config_error(path, key, "a finite number", describe(value))
    if value < minimum:
        raise config_error(path, key, f"a finite number >= {minimum}", str(value))
    return float(value)


_STRING_ITEM = _ValueRule("strings", lambda path, key, value: _text_value(path, key, value, allow_empty=True))
REQUIRED_STRING = _ValueRule(
    "a non-empty string", lambda path, key, value: _text_value(path, key, value, allow_empty=False),
)
_STRING_ALLOW_EMPTY = _ValueRule("a non-empty string", _STRING_ITEM.read)
_STRING_LIST = _ValueRule(
    "a list of strings", lambda path, key, value: _typed_list(path, key, value, _STRING_ITEM),
)
_BOOLEAN = _ValueRule(
    "a boolean", lambda path, key, value: _typed_value(path, key, value, bool, "a boolean"),
)
POLICY_TABLE: _ValueRule[dict[str, object]] = _ValueRule(
    "a table", lambda path, key, value: _typed_value(path, key, value, dict, "a table"),
)
def read_scalar(
    path: Path | str, full_key: str, value: object, rule: _ValueRule[_Value],
) -> _Value:
    """Validate a single field against the caller's value rule and report its policy location."""
    return rule.read(path, full_key, value)


def _read_value(
    parent: dict[str, object],
    key: str,
    rule: _ValueRule[_Value],
    *,
    default: _Value | None = None,
    location: _PolicyLocation,
) -> _Value:
    if key not in parent:
        if default is not None:
            return default
        raise config_error(location.path, location.full_key, rule.expected, "missing")
    return read_scalar(location.path, location.full_key, parent[key], rule)


def optional_table(
    parent: dict[str, object], key: str, path: Path, full_key: str
) -> dict[str, object] | None:
    """Return a validated child table or no value when the field is absent."""
    if key not in parent:
        return None
    value = parent[key]
    if not isinstance(value, dict):
        raise config_error(path, full_key, "a table", describe(value))
    return value


def string(
    parent: dict[str, object],
    key: str,
    path: Path,
    full_key: str,
    *,
    allow_empty: bool = False,
) -> str:
    """Read a string field and reject blanks unless that key explicitly permits them."""
    rule = _STRING_ALLOW_EMPTY if allow_empty else REQUIRED_STRING
    return _read_value(parent, key, rule, location=_PolicyLocation(path=path, full_key=full_key))


def string_list(
    parent: dict[str, object], key: str, path: Path, full_key: str
) -> tuple[str, ...]:
    """Read an array of strings and reject values with other element types."""
    return _read_value(parent, key, _STRING_LIST, location=_PolicyLocation(path=path, full_key=full_key))


def optional_string_list(
    parent: dict[str, object], key: str, path: Path, full_key: str
) -> tuple[str, ...]:
    """Treat an omitted array as empty and validate elements when it is present."""
    if key not in parent:
        return ()
    return string_list(parent, key, path, full_key)


def _validate_module_path(path: Path, item: str, value: str) -> None:
    """Accept a repository-relative module path pattern with the policy's path restrictions."""
    if "\x00" in value or {"", ".", ".."}.intersection(value.split("/")):
        raise config_error(path, item, "a canonical repository-relative path", repr(value))


def _validate_module_item(
    path: Path, item: str, field: str, value: str, modules: dict[str, object],
) -> None:
    if field == "allowed_dependencies":
        if value not in modules:
            raise config_error(path, item, "a declared module", f"unknown module {value!r}")
    else:
        _validate_module_path(path, item, value)


def _module_values(
    raw: dict[str, object], name: str, field: str, path: Path, modules: dict[str, object],
) -> tuple[str, ...]:
    key = f"modules.{name}.{field}"
    values = string_list(raw, field, path, key)
    if field == "files" and not values:
        raise config_error(path, key, "a non-empty list of file patterns", "an empty list")
    seen: set[str] = set()
    for index, value in enumerate(values):
        item = f"{key}[{index}]"
        unique(
            seen,
            value,
            config_error,
            problem=DuplicateKey(
                path=path, where=item, expected="a unique value", actual=f"duplicate {value!r}"
            ),
        )
        _validate_module_item(path, item, field, value, modules)
    return values


def validate_exact_path(path: Path, item: str, value: str) -> None:
    """Validate a literal repository-relative filename, rejecting glob syntax and escapes."""
    _validate_module_path(path, item, value)
    if set(value).intersection("*?[]"):
        raise config_error(path, item, "an exact path without glob syntax", repr(value))


def _module_file_patterns(
    raw: dict[str, object], name: str, path: Path, modules: dict[str, object], *, residual: bool,
) -> tuple[str, ...]:
    if not residual:
        return _module_values(raw, name, "files", path, modules)
    key = f"modules.{name}.files"
    patterns = optional_string_list(raw, "files", path, key)
    if patterns:
        raise config_error(path, key, "omitted or empty files for a residual module", repr(raw["files"]))
    return patterns


def parse_modules(document: dict[str, object], path: Path) -> dict[str, ModuleDef]:
    """Read module ownership, entry points and allowed dependencies from the policy document."""
    raw_modules = _read_value(
                      document,
                      MODULES_KEY,
                      POLICY_TABLE,
                      location=_PolicyLocation(path=path, full_key="[modules]"))
    fields = ("files", "entry_points", "allowed_dependencies", "residual")
    residual_owner = None
    modules = {}
    for name in raw_modules:
        key = f"modules.{name}"
        raw = _read_value(raw_modules,
                  name,
                  POLICY_TABLE,
                  location=_PolicyLocation(path=path, full_key=key))
        check_keys(raw, fields, path, key)
        residual = optional_boolean(raw, "residual", default=False, path=path, full_key=key)
        if residual:
            if residual_owner is not None:
                raise config_error(path, f"{key}.residual", "at most one residual module",
                                    f"already declared by {residual_owner!r}")
            residual_owner = name
        modules[name] = ModuleDef(
            files=_module_file_patterns(raw, name, path, raw_modules, residual=residual),
            entry_points=_module_values(raw, name, "entry_points", path, raw_modules),
            allowed_dependencies=_module_values(raw, name, "allowed_dependencies", path, raw_modules),
            residual=residual,
        )
    return modules


def _capability_entry_points(raw: dict[str, object], path: Path, key: str) -> tuple[str, ...]:
    values = string_list(raw, "entry_points", path, key)
    if not values:
        raise config_error(path, key, "a non-empty list of exact paths", "an empty list")
    seen: set[str] = set()
    for index, value in enumerate(values):
        item = f"{key}[{index}]"
        validate_exact_path(path, item, value)
        unique(
            seen,
            value,
            config_error,
            problem=DuplicateKey(
                path=path, where=item, expected="a unique value", actual=f"duplicate {value!r}"
            ),
        )
    return values


def _parse_capabilities(
    document: dict[str, object], path: Path, modules: dict[str, ModuleDef],
) -> dict[str, CapabilityDef]:
    declarations = _read_value(
                       document,
                       CAPABILITIES_KEY,
                       POLICY_TABLE,
                       default={},
                       location=_PolicyLocation(path=path, full_key=CAPABILITIES_KEY))
    if declarations and MODULES_KEY not in document:
        raise config_error(path, CAPABILITIES_KEY, "[modules] and [checks.module-graph]", "missing")
    capabilities = {}
    for name in declarations:
        key = f"capabilities.{name}"
        read_scalar(path, key, name, REQUIRED_STRING)
        raw = _read_value(
                  declarations,
                  name,
                  POLICY_TABLE,
                  location=_PolicyLocation(path=path, full_key=key))
        check_keys(raw, ("owner", "entry_points"), path, key)
        owner_key = f"{key}.owner"
        owner = string(raw, "owner", path, owner_key)
        if owner not in modules:
            raise config_error(path, owner_key, "a declared module", f"unknown module {owner!r}")
        capabilities[name] = CapabilityDef(owner, _capability_entry_points(raw, path, f"{key}.entry_points"))
    return capabilities


def optional_string(
    parent: dict[str, object], key: str, default: str, path: Path, full_key: str
) -> str:
    """Read a supplied string or use the default when the key is absent."""
    if key not in parent:
        return default
    return string(parent, key, path, f"{full_key}.{key}")


def optional_boolean(
    parent: dict[str, object], key: str, *, default: bool, path: Path, full_key: str
) -> bool:
    """Require a Boolean field when present and use the declared default otherwise."""
    if key not in parent:
        return default
    return _read_value(
               parent,
               key,
               _BOOLEAN,
               location=_PolicyLocation(path=path, full_key=f"{full_key}.{key}"))


def integer(
    parent: dict[str, object],
    key: str,
    path: Path,
    full_key: str,
    *,
    bounds: IntegerBounds = _DEFAULT_INTEGER_BOUNDS,
) -> int:
    """Read an integer field within the supplied bounds, rejecting Boolean values."""
    lower = bounds.minimum if bounds.minimum is not None else -math.inf
    upper = bounds.maximum if bounds.maximum is not None else math.inf
    rule = _ValueRule(
        "an integer",
        lambda location, field, value: _integer_value(
            location,
            field,
            value,
            range_check=_IntegerRange(
                minimum=lower, maximum=upper, below=f"an integer >= {lower}", above=f"an integer <= {upper}"
            ),
        ),
    )
    return _read_value(
               parent,
               key,
               rule,
               default=bounds.default,
               location=_PolicyLocation(path=path, full_key=full_key))


def policy_number(
    parent: dict[str, object],
    key: str,
    path: Path,
    full_key: str,
    *,
    bounds: NumberBounds = _DEFAULT_NUMBER_BOUNDS,
) -> float:
    """Read a finite numeric policy value and enforce any supplied lower bound."""
    lower = bounds.minimum if bounds.minimum is not None else -math.inf
    rule = _ValueRule(
        "a number", lambda location, field, value: _number_value(location, field, value, lower),
    )
    return _read_value(
               parent,
               key,
               rule,
               default=bounds.default,
               location=_PolicyLocation(path=path, full_key=full_key))


def _parse_classes(
    document: dict[str, object], path: Path
) -> dict[str, ClassDef]:
    classes_raw = _read_value(
                      document,
                      CLASSES_KEY,
                      POLICY_TABLE,
                      location=_PolicyLocation(path=path, full_key=CLASSES_KEY))
    classes: dict[str, ClassDef] = {}
    for name, raw in classes_raw.items():
        full_key = f"classes.{name}"
        if not isinstance(raw, dict):
            raise config_error(path, full_key, "a table", describe(raw))
        if CHECKS_KEY in raw:
            raise ConfigError(
                f"{path}: {full_key}.{CHECKS_KEY}: a class {CHECKS_KEY!r} list is refused: "
                "checks select files by the kinds their adapters judge and languages they "
                f"read; narrow a check with its {CLASSES_KEY!r} key instead"
            )
        check_keys(raw, ("code", "description", "test"), path, full_key)
        classes[name] = ClassDef(
            name=name,
            code=_read_value(
                     raw,
                     "code",
                     _BOOLEAN,
                     location=_PolicyLocation(path=path, full_key=f"{full_key}.code")),
            test=optional_boolean(raw, "test", default=False, path=path, full_key=full_key),
            description=string(raw, "description", path, f"{full_key}.description"),
        )
    return classes


def test_class_names(config: Config) -> frozenset[str]:
    """Name the classes whose files are tests, the one fact every check reads to select test files."""
    return frozenset(name for name, definition in config.classes.items() if definition.test)


def parse_rules(document: dict[str, object], path: Path) -> tuple[Rule, ...]:
    """Read inventory rules in document order for later path classification."""
    raw_rules = document.get(RULE_FIELD, [])
    if not isinstance(raw_rules, list):
        raise config_error(path, RULE_FIELD, "an array of tables", describe(raw_rules))
    rules: list[Rule] = []
    for index, raw in enumerate(raw_rules):
        full_key = f"rule[{index}]"
        if not isinstance(raw, dict):
            raise config_error(path, full_key, "a table", describe(raw))
        check_keys(raw, ("pattern", "class", "reason"), path, full_key)
        rules.append(
            Rule(
                index=index,
                pattern=string(
                    raw, "pattern", path, f"{full_key}.pattern", allow_empty=True
                ),
                class_name=string(raw, CLASS_FIELD, path, f"{full_key}.class"),
                reason=string(
                    raw, REASON_FIELD, path, f"{full_key}.reason", allow_empty=True
                ),
            )
        )
    return tuple(rules)


def command_argv(
    parent: dict[str, object], path: Path, check_key: str,
) -> tuple[str, ...]:
    """Validate the run array for a check and reject embedded NUL or inline {workers}."""
    full_key = f"{check_key}.run"
    values = string_list(parent, "run", path, full_key)
    for index, value in enumerate(values):
        if "\x00" in value:
            raise config_error(
                path,
                f"{full_key}[{index}]",
                "an argument without NUL",
                "embedded NUL",
            )
        if WORKERS_TOKEN in value and value != WORKERS_TOKEN:
            raise config_error(
                path,
                f"{full_key}[{index}]",
                f"standalone {WORKERS_TOKEN}",
                repr(value),
            )
    return values


class _TestEvidence(Protocol):
    @property
    def id(self) -> str:
        ...

    @property
    def evidence(self) -> tuple[str, ...]:
        ...


def test_check_dependencies(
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


def policy_order(config: Config, needed: set[str]) -> list[str]:
    """Order selected checks and their transitive prerequisites according to the policy."""
    return [identifier for identifier in config.checks if identifier in needed]


def _requirement_mismatch(descriptor: PolicyAdapter, required: CheckDef) -> str | None:
    required_descriptor = required.descriptor
    assert required_descriptor is not None
    actual = f"{required.id!r} is a {required.adapter} check"
    if descriptor.requires_tests:
        if "tests" in required.evidence:
            return None
        return ("expected the id of an earlier check that produces tests, "
                f"got {actual} that produces no tests{required_descriptor.no_tests_hint}")
    if descriptor.requires_adapter not in (None, required.adapter):
        return f"expected the id of a {descriptor.requires_adapter} check declared earlier, got {actual}"
    language = descriptor.requires_suite_coverage
    if language is None or language in required.suite_coverage:
        return None
    runner = required_descriptor.suite_coverage_runners.get(language, "runner that provides it")
    prefix = f"{required.id!r} runs {suite_language(required)}; {language} coverage needs a tests check"
    return f"{prefix} with a {runner}"


def _validate_requires(
    checks: dict[str, CheckDef],
    name: str,
    requires: str | None,
    path: Path,
    descriptor: PolicyAdapter,
) -> None:
    if requires is None:
        return
    key = f"checks.{name}.requires"
    required = checks.get(requires)
    if required is None:
        expected = (
            "the id of an earlier check that produces tests" if descriptor.requires_tests
            else f"the id of a {descriptor.requires_adapter} check declared earlier"
        )
        raise config_error(path, key, expected, f"unknown check {requires!r}")
    if mismatch := _requirement_mismatch(descriptor, required):
        raise ConfigError(f"{path}: {key}: {mismatch}")


def _check_header(
    raw: dict[str, object], path: Path, full_key: str, adapters: Mapping[str, PolicyAdapter],
) -> PolicyAdapter:
    adapter = string(raw, ADAPTER_FIELD, path, f"{full_key}.adapter")
    descriptor = adapters.get(adapter)
    if descriptor is None or descriptor.parse is None:
        names = ", ".join(item.name for item in adapters.values() if item.parse is not None)
        raise config_error(
            path,
            f"{full_key}.adapter",
            f"one of {names}",
            describe(adapter),
        )
    return descriptor


def _command_layer(raw: dict[str, object], path: Path, key: str) -> str | None:
    if "layer" not in raw:
        return None
    layer = raw["layer"]
    if not isinstance(layer, str) or layer not in LAYER_ORDER:
        raise config_error(path, f"{key}.layer", f"one of {', '.join(LAYER_ORDER)}", repr(layer))
    return layer


def _check_layer(
    raw: dict[str, object], path: Path, key: str, declared: str | None,
) -> str | None:
    if declared == "configured":
        return _command_layer(raw, path, key)
    return None if declared == "no_debt" else declared


def _parse_check_inputs(
    raw: dict[str, object],
    key: str,
    descriptor: PolicyAdapter,
    *,
    root: Path,
    path: Path,
) -> ParsedSpec:
    parse = descriptor.parse
    assert parse is not None
    return parse(raw, root, path, key)


def _narrowed_classes(
    raw: RawTable, path: Path, full_key: str, classes: Mapping[str, ClassDef],
) -> tuple[str, ...] | None:
    """Read a check's optional class narrowing and refuse a list that is empty or names an unknown class."""
    if CLASSES_KEY not in raw:
        return None
    names = string_list(raw, CLASSES_KEY, path, f"{full_key}.{CLASSES_KEY}")
    if not names:
        raise config_error(path, f"{full_key}.classes", "at least one inventory class", "an empty list")
    unknown = sorted(set(names) - classes.keys())
    if unknown:
        known = ", ".join(sorted(classes))
        raise ConfigError(
            f"{path}: {full_key}.classes: expected inventory classes from [{known}], "
            f"got unknown classes {unknown}"
        )
    return names


def _check_definition(
    name: str,
    raw: object,
    *,
    adapters: Mapping[str, PolicyAdapter],
    path: Path,
) -> tuple[CheckDef, RawTable]:
    full_key = f"checks.{name}"
    if not name.strip():
        raise config_error(path, full_key, "a non-empty check id", "an empty key")
    if not isinstance(raw, dict):
        raise config_error(path, full_key, "a table", describe(raw))
    descriptor = _check_header(raw, path, full_key, adapters)
    layer = _check_layer(raw, path, full_key, descriptor.layer)
    return CheckDef(
        id=name, adapter=descriptor.name,
        metric_version="", evidence=(), spec=None, threshold=None,
        layer=layer, descriptor=descriptor,
    ), raw


def _adapter_spec(check: CheckDef, raw: RawTable, *, root: Path, path: Path) -> ParsedSpec:
    full_key = f"checks.{check.id}"
    descriptor = check.descriptor
    assert descriptor is not None
    if not descriptor.parser_validates_keys:
        check_keys(raw, descriptor.allowed_keys(), path, full_key)
    parsed = _parse_check_inputs(raw, full_key, descriptor, root=root, path=path)
    validate_threshold_reasons(raw, path, full_key)
    return parsed


def _threshold_keys(raw: RawTable) -> set[str]:
    return {key for key, value in raw.items() if type(value) in (int, float) and value != 0}


def validate_threshold_reasons(raw: RawTable, path: Path, full_key: str) -> None:
    """Require a reason for each nonzero numeric setting in current policy."""
    reasons_key = f"{full_key}.{_REASONS_KEY}"
    reasons = optional_table(raw, _REASONS_KEY, path, reasons_key) or {}
    thresholds = _threshold_keys(raw)
    for key, reason in reasons.items():
        reason_key = f"{reasons_key}.{key}"
        if key not in thresholds:
            raise config_error(
                path, reason_key, "a key with a nonzero numeric value", describe(raw.get(key)),
            )
        read_scalar(path, reason_key, reason, REQUIRED_STRING)
    for key in sorted(thresholds - reasons.keys()):
        raise config_error(path, f"{full_key}.{key}", f"a non-empty reason in {reasons_key}", repr(raw[key]))


def _complete_check(
    check: CheckDef, parts: ParsedSpec, checks: dict[str, CheckDef], path: Path,
) -> CheckDef:
    descriptor = parts.descriptor or check.descriptor
    assert descriptor is not None
    _validate_requires(checks, check.id, parts.requires, path, descriptor)
    required = descriptor.required_checks(parts.requires, list(checks.values()))
    return replace(
        check,
        metric_version=check.metric_version or descriptor.resolve_metric_version(
            parts.metric_version, checks.get(parts.requires) if parts.requires is not None else None,
        ),
        evidence=parts.evidence,
        spec=parts.spec,
        threshold=parts.threshold,
        required=required,
        diff_reference=parts.diff_reference,
        suite_coverage=parts.suite_coverage,
        descriptor=descriptor,
        allowances=tuple(
            replace(allowance, owner=check.id) for allowance in parts.allowances
        ),
    )


def _publication_allowances(publication_trees: tuple[_PublicationTree, ...]) -> tuple[Allowance, ...]:
    return tuple(
        Allowance("publication-path", "hygiene.publication_trees", tree.pattern, HYGIENE)
        for tree in publication_trees
    )


def _policy_allowances(
    modules: Mapping[str, ModuleDef],
    capabilities: Mapping[str, CapabilityDef],
    publication_trees: tuple[_PublicationTree, ...],
) -> tuple[Allowance, ...]:
    """List module, capability and hygiene allowances declared by the policy file."""
    rows: list[Allowance] = []
    for name, module in modules.items():
        rows.extend(
            Allowance("public-entry-point", f"modules.{name}.entry_points", path, "module-graph", (path,))
            for path in module.entry_points
        )
        rows.extend(
            Allowance(
                "dependency-allowance", f"modules.{name}.allowed_dependencies", target, "module-graph",
            )
            for target in module.allowed_dependencies
        )
    for name, capability in capabilities.items():
        rows.extend(
            Allowance(
                "public-entry-point", f"capabilities.{name}.entry_points", path, "module-graph",
                (path,),
            )
            for path in capability.entry_points
        )
    return (*rows, *_publication_allowances(publication_trees))


def _validate_declaration_order(checks: dict[str, CheckDef], path: Path) -> None:
    latest_consumers: dict[str, CheckDef] = {}
    for check in checks.values():
        descriptor = check.descriptor
        assert descriptor is not None
        evidence = descriptor.declaration_evidence
        if evidence is not None and (consumer := latest_consumers.get(evidence)) is not None:
            assert consumer.descriptor is not None
            producer = check_adapter_label(check)
            raise config_error(
                path,
                f"checks.{check.id}",
                f"every {producer} check before every {consumer.adapter} check, "
                f"because {consumer.descriptor.declaration_order_reason}",
                f"{producer} check {check.id!r} declared after {consumer.adapter} "
                f"check {consumer.id!r}",
            )
        if descriptor.declared_after is not None:
            latest_consumers[descriptor.declared_after] = check


def _reject_builtin_check(name: str, path: Path) -> None:
    if name == "module-contracts":
        raise ConfigError(f"{path}: checks.{name}: use [checks.module-graph] for declared module contracts")
    if name in STANDALONE_BUILTINS:
        configured = f"configured check {name!r} conflicts with built-in check {name!r}"
        raise ConfigError(f"{path}: checks.{name}: {configured}")


def _configured_checks(
    document: RawTable, path: Path, *, adapters: Mapping[str, PolicyAdapter],
) -> RawTable:
    raw_checks = optional_table(document, CHECKS_KEY, path, CHECKS_KEY) or {}
    for name in raw_checks:
        if not name.strip():
            raise config_error(path, "checks.", "a non-empty check id", "an empty key")
        _reject_builtin_check(name, path)
    if MODULES_KEY in document:
        _require_module_contract_check(path, raw_checks, adapters)
    return raw_checks


def _unknown_adapter(raw: object, adapters: Mapping[str, PolicyAdapter]) -> str | None:
    adapter = raw.get(ADAPTER_FIELD) if isinstance(raw, dict) else None
    return adapter if isinstance(adapter, str) and adapter and adapter not in adapters else None


def _parse_checks(
    raw_checks: RawTable,
    root: Path,
    path: Path,
    *,
    adapters: Mapping[str, PolicyAdapter],
    allow_unknown: bool = False,
) -> tuple[dict[str, CheckDef], tuple[tuple[str, str], ...]]:
    definitions: dict[str, tuple[CheckDef, RawTable]] = {}
    unknown: list[tuple[str, str]] = []
    for name, raw in raw_checks.items():
        adapter = _unknown_adapter(raw, adapters) if allow_unknown else None
        if adapter is not None:
            unknown.append((name, adapter))
            continue
        definitions[name] = _check_definition(name, raw, adapters=adapters, path=path)
    checks: dict[str, CheckDef] = {}
    for name, (check, table) in definitions.items():
        checks[name] = _complete_check(
            check, _adapter_spec(check, table, root=root, path=path), checks, path,
        )
    _validate_declaration_order(checks, path)
    return checks, tuple(unknown)


def _narrow_checks(
    checks: dict[str, CheckDef], raw_checks: RawTable, path: Path, classes: Mapping[str, ClassDef],
) -> dict[str, CheckDef]:
    """Apply each check's classes key once the class table is known."""
    narrowed: dict[str, CheckDef] = {}
    for name, check in checks.items():
        raw = raw_checks[name]
        assert isinstance(raw, dict)
        narrowed[name] = replace(
            check, classes=_narrowed_classes(raw, path, f"checks.{name}", classes),
        )
    return narrowed


CLASS_FIELD = "class"
REASON_FIELD = "reason"


def _declared_schema(document: dict[str, object], path: Path) -> int:
    if SCHEMA_KEY not in document:
        raise config_error(path, SCHEMA_KEY, str(SUPPORTED_SCHEMA), "missing")
    declared_schema = document[SCHEMA_KEY]
    if (
        isinstance(declared_schema, bool)
        or not isinstance(declared_schema, int)
        or declared_schema != SUPPORTED_SCHEMA
    ):
        raise config_error(
            path, SCHEMA_KEY, str(SUPPORTED_SCHEMA), describe(declared_schema)
        )
    return SUPPORTED_SCHEMA


def _reasoned_path_patterns(
    parent: dict[str, object], path: Path
) -> tuple[_PublicationTree, ...]:
    """Read path allowances that must each carry a reason for their inclusion."""
    rows = parent.get("publication_trees", [])
    label = "hygiene.publication_trees"
    if not isinstance(rows, list):
        raise config_error(path, label, "an array of tables", describe(rows))
    trees = []
    patterns: set[str] = set()
    for index, row in enumerate(rows):
        item = f"{label}[{index}]"
        raw = read_scalar(path, item, row, POLICY_TABLE)
        check_keys(raw, ("pattern", REASON_FIELD), path, item)
        pattern = string(raw, "pattern", path, f"{item}.pattern")
        _validate_module_path(path, f"{item}.pattern", pattern)
        unique(
            patterns,
            pattern,
            config_error,
            problem=DuplicateKey(
                path=path, where=item, expected="a unique pattern", actual=f"duplicate {pattern!r}"
            ),
        )
        trees.append(_PublicationTree(pattern, string(raw, REASON_FIELD, path, f"{item}.reason")))
    return tuple(trees)


def _parse_hygiene(
    document: dict[str, object], path: Path
) -> tuple[int, tuple[_PublicationTree, ...], tuple[str, ...]]:
    hygiene = optional_table(document, HYGIENE, path, HYGIENE) or {}
    check_keys(hygiene, ("max_bytes", "publication_trees", "forbidden_paths"), path, HYGIENE)
    max_bytes = integer(
        hygiene,
        "max_bytes",
        path,
        "hygiene.max_bytes",
        bounds=IntegerBounds(default=DEFAULT_MAX_BYTES, minimum=0),
    )
    key = "hygiene.forbidden_paths"
    forbidden = optional_string_list(hygiene, "forbidden_paths", path, key)
    for index, pattern in enumerate(forbidden):
        _validate_module_path(path, f"{key}[{index}]", pattern)
    trees = _reasoned_path_patterns(hygiene, path)
    return max_bytes, trees, forbidden


def _validate_module_directory(path: Path, key: str, directory: object) -> None:
    if not isinstance(directory, str):
        raise config_error(path, key, "a string", repr(directory))
    if {"", ".", ".."}.intersection(directory.split("/")) or "\x00" in directory:
        raise config_error(path, key, "a repository-relative directory path", repr(directory))


def _parse_module_dirs(document: dict[str, object], path: Path) -> tuple[str, ...] | None:
    if MODULE_DIRS_KEY not in document:
        return None
    directories = document[MODULE_DIRS_KEY]
    if not isinstance(directories, list):
        raise config_error(path, MODULE_DIRS_KEY, "a list of strings", repr(directories))
    seen: set[str] = set()
    for index, directory in enumerate(directories):
        key = f"module_dirs[{index}]"
        _validate_module_directory(path, key, directory)
        unique(
            seen,
            directory,
            config_error,
            problem=DuplicateKey(
                path=path, where=key, expected="a unique directory", actual=f"duplicate {directory!r}"
            ),
        )
    return tuple(directories)


def _parse_python_import_roots(document: dict[str, object], path: Path) -> tuple[str, ...]:
    key = "python_import_roots"
    if key not in document:
        return DEFAULT_PYTHON_IMPORT_ROOTS
    roots = string_list(document, key, path, key)
    if not roots:
        raise config_error(path, key, "a non-empty list of directories", "an empty list")
    seen: set[str] = set()
    for index, directory in enumerate(roots):
        item = f"{key}[{index}]"
        if directory != ".":
            validate_exact_path(path, item, directory)
        unique(
            seen,
            directory,
            config_error,
            problem=DuplicateKey(
                path=path, where=item, expected="a unique directory", actual=f"duplicate {directory!r}"
            ),
        )
    return roots


def _parse_history(
    document: dict[str, object], path: Path,
) -> HistorySpec | None:
    if _HISTORY_KEY not in document:
        return None
    raw = _read_value(
        document, _HISTORY_KEY, POLICY_TABLE,
        location=_PolicyLocation(path=path, full_key=_HISTORY_KEY),
    )
    check_keys(
        raw, ("commits", "min_revs", "min_shared_revs", "min_coupling", "max_changeset_size", _REASONS_KEY),
        path, _HISTORY_KEY,
    )
    history = HistorySpec(
        commits=integer(raw, "commits", path, "history.commits", bounds=IntegerBounds(minimum=1)),
        min_revs=integer(
                     raw,
                     "min_revs",
                     path,
                     "history.min_revs",
                     bounds=IntegerBounds(default=5, minimum=1)),
        min_shared_revs=integer(
            raw,
            "min_shared_revs",
            path,
            "history.min_shared_revs",
            bounds=IntegerBounds(default=5, minimum=1),
        ),
        min_coupling=integer(
            raw,
            "min_coupling",
            path,
            "history.min_coupling",
            bounds=IntegerBounds(default=30, minimum=0, maximum=100),
        ),
        max_changeset_size=integer(
            raw,
            "max_changeset_size",
            path,
            "history.max_changeset_size",
            bounds=IntegerBounds(default=30, minimum=1),
        ),
    )
    validate_threshold_reasons(raw, path, _HISTORY_KEY)
    return history


def survey_history(path: Path) -> HistorySpec | None:
    """Parse the survey's history policy using the loader's defaults."""
    return _parse_history({_HISTORY_KEY: {
        "commits": _SURVEY_HISTORY_COMMITS,
        _REASONS_KEY: {"commits": "Use the gate's measured history window (GTD1 12-03)"},
    }}, path)


def _parse_names(
    document: dict[str, object], path: Path, required_tables: set[str],
) -> NamesPolicy | None:
    table = optional_table(document, NAMES_KEY, path, NAMES_KEY)
    if table is None:
        if NAMES_KEY in required_tables:
            raise config_error(path, NAMES_KEY, "a table for the names check", "missing")
        return None
    check_keys(table, ("banned", "min_length"), path, NAMES_KEY)
    return NamesPolicy(
        frozenset(string_list(table, "banned", path, "names.banned")),
        integer(table, "min_length", path, "names.min_length", bounds=IntegerBounds(minimum=1)),
    )


def _qualified_error_root(table: dict[str, object], path: Path) -> str:
    check_keys(table, ("error_root",), path, API_SHAPE_KEY)
    root = string(table, "error_root", path, "api_shape.error_root")
    parts = root.split(".")
    if len(parts) < 2 or not all(part.isidentifier() for part in parts):
        raise config_error(path, "api_shape.error_root", "a fully qualified Python class name", repr(root))
    return root


def _parse_error_root(
    document: dict[str, object], path: Path, required_tables: set[str],
) -> str | None:
    table = optional_table(document, API_SHAPE_KEY, path, API_SHAPE_KEY)
    if table is not None:
        return _qualified_error_root(table, path)
    if API_SHAPE_KEY in required_tables:
        raise config_error(path, "api_shape.error_root", "a fully qualified Python class name", "missing")
    return None


def _require_module_contract_check(
    path: Path, checks: RawTable, adapters: Mapping[str, PolicyAdapter],
) -> None:
    raw_check = checks.get("module-graph")
    if raw_check is None:
        raise config_error(path, "[modules]", "[checks.module-graph]", "missing")
    check = read_scalar(path, "checks.module-graph", raw_check, POLICY_TABLE)
    adapter = check.get(ADAPTER_FIELD)
    descriptor = adapters.get(adapter) if isinstance(adapter, str) else None
    if descriptor is None or not descriptor.enforces_module_contracts:
        raise config_error(path, "checks.module-graph.adapter", "module_graph", describe(adapter))


def _inventory_selecting(check: CheckDef) -> bool:
    descriptor = check.descriptor
    return descriptor is not None and descriptor.selects_inventory_code


def _refuse_selecting_check(path: Path, check: CheckDef) -> None:
    if check.classes is not None:
        raise ConfigError(
            f"{path}: checks.{check.id}.{CLASSES_KEY}: check {check.id!r} selects every "
            f"inventory code file itself and does not accept a {CLASSES_KEY!r} key"
        )


def _refuse_inventory_selection(
    path: Path, checks: dict[str, CheckDef],
) -> None:
    """Refuse class selections for checks that select every inventory code file themselves."""
    for check in checks.values():
        if _inventory_selecting(check):
            _refuse_selecting_check(path, check)


def _config_from_document(
    root: Path,
    path: Path,
    decoded: _DecodedPolicy,
    *,
    adapters: Mapping[str, PolicyAdapter],
    allow_unknown: bool = False,
) -> Config:
    """Resolve a decoded policy's sections into the validated configuration."""
    document = decoded.document
    if CODE_KEY in document:
        raise ConfigError(
            f"{path}: top-level key {CODE_KEY!r} is refused (expected "
            "no [code] table): the inventory alone decides what is code"
        )
    check_keys(document, TOP_LEVEL_KEYS, path, "")
    schema = _declared_schema(document, path)

    classes = _parse_classes(document, path)
    rules = parse_rules(document, path)
    max_bytes, publication_trees, forbidden_paths = _parse_hygiene(document, path)
    modules_declared = MODULES_KEY in document
    modules = parse_modules(document, path) if modules_declared else {}
    raw_checks = _configured_checks(document, path, adapters=adapters)
    parsed_checks, unknown_checks = _parse_checks(
        raw_checks, root, path, adapters=adapters, allow_unknown=allow_unknown,
    )
    checks = _narrow_checks(parsed_checks, raw_checks, path, classes)
    _refuse_inventory_selection(path, checks)
    module_dirs = _parse_module_dirs(document, path)
    required_tables = {
        descriptor.required_policy_table
        for check in checks.values()
        if (descriptor := check.descriptor) is not None and descriptor.required_policy_table is not None
    }

    capabilities = _parse_capabilities(document, path, modules)
    return Config(
        path=path,
        root=root,
        schema=schema,
        policy_sha256=decoded.sha256,
        allowances=_policy_allowances(modules, capabilities, publication_trees),
        classes=classes,
        rules=rules,
        max_bytes=max_bytes,
        publication_trees=publication_trees,
        forbidden_paths=forbidden_paths,
        checks=checks,
        history=_parse_history(document, path),
        names=_parse_names(document, path, required_tables),
        error_root=_parse_error_root(document, path, required_tables),
        module_dirs=module_dirs,
        modules=modules,
        modules_declared=modules_declared,
        capabilities=capabilities,
        python_import_roots=_parse_python_import_roots(document, path),
        unknown_checks=unknown_checks,
    )


_RUFF_PROJECT = "pyproject.toml"


def ruff_settings(content: bytes, name: str) -> RawTable:
    """Decode a Ruff configuration document, or its [tool.ruff] table for pyproject.toml."""
    document = decode_policy(content, name).document
    if name != _RUFF_PROJECT:
        return document
    match document:
        case {"tool": {"ruff": dict(settings)}}:
            return settings
        case _:
            raise GateError(f"{name}: expected a [tool.ruff] table")


@dataclass(frozen=True)
class _DecodedPolicy:
    """Keep the decoded document and the digest of the exact bytes that supplied it."""
    document: dict[str, object]
    sha256: str


def decode_policy(raw: bytes, label: str) -> _DecodedPolicy:
    """Decode the policy bytes from the caller's selected source."""
    try:
        document = tomllib.loads(raw.decode("utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as error:
        raise ConfigError(f"{label}: expected valid TOML, got {error}") from error
    return _DecodedPolicy(document, hashlib.sha256(raw).hexdigest())


def read_policy(path: Path) -> _DecodedPolicy:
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


@dataclass
class PolicyRecord:
    """Keep the digest of the policy bytes a run read, for a result written before the run completes."""
    sha256: str | None = None


def load_config(
    root: Path, raw: bytes | None, *, adapters: Mapping[str, PolicyAdapter], allow_unknown: bool = False,
) -> Config:
    """Validate the policy bytes read from the repository against the supplied adapter registry."""
    path = root / POLICY_NAME
    if raw is None:
        raise ConfigError(f"{path}: expected a configuration file, got missing")
    return _config_from_document(
        root, path, decode_policy(raw, str(path)), adapters=adapters, allow_unknown=allow_unknown,
    )
