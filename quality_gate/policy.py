"""Configuration loading and the policy data types."""
from __future__ import annotations

import fnmatch
import hashlib
import json
import math
import tomllib
from collections.abc import Collection, Hashable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
from dataclasses import field as dataclass_field
from datetime import date, time
from enum import StrEnum
from functools import cached_property
from pathlib import Path
from typing import Callable, ClassVar, Final, Literal, Protocol, TypeGuard

RATCHET_BUDGET_SECONDS = 600
RULE_FIELD: Final = "rule"
_SUITE_BUDGET_SECONDS = 900
_SUPPORTED_SCHEMA = 2
_HISTORY_KEY = "history"
_MODULES_KEY = "modules"
_REASONS_KEY = "reasons"
_CLASSES_KEY = "classes"
_CODE_KEY = "code"
_CHECKS_KEY = "checks"
_SCHEMA_KEY = "schema"
_MODULE_DIRS_KEY = "module_dirs"
_PYTHON_IMPORT_ROOTS_KEY = "python_import_roots"
_NAMES_KEY = "names"
_API_SHAPE_KEY = "api_shape"
_CAPABILITIES_KEY = "capabilities"
_REASON_KEY = "reason"
_ADAPTER_KEY = "adapter"
_WORKERS_TOKEN = "{workers}"


type JsonValue = None | bool | int | float | str | Sequence[JsonValue] | Mapping[str, JsonValue]
type RawValue = JsonValue | date | time | Sequence[RawValue] | Mapping[str, RawValue]
type RawTable = dict[str, RawValue]


class _LanguageRecord(Protocol):
    """Answer which measurements one registered language declares."""

    def measurement[Reader](self, kind: str) -> Reader | None:
        """Return the reader declared for KIND, or None when the language declares none."""
        ...


type LanguageRegistry = Mapping[str, _LanguageRecord]


class Builtin(StrEnum):
    """Name the checks every run includes without a policy entry."""

    INVENTORY = "inventory"
    HYGIENE = "hygiene"


class Layer(StrEnum):
    """Order the debt layers from the first to fix to the last."""

    ELIMINATION = "elimination"
    ARCHITECTURE = "architecture"
    INTERFACE = "interface"
    SHAPE = "shape"
    DETAIL = "detail"


_TOP_LEVEL_KEYS = (
    _SCHEMA_KEY,
    _MODULE_DIRS_KEY,
    _PYTHON_IMPORT_ROOTS_KEY,
    _CLASSES_KEY,
    RULE_FIELD,
    Builtin.HYGIENE,
    _CHECKS_KEY,
    _NAMES_KEY,
    _API_SHAPE_KEY,
    _HISTORY_KEY,
    _MODULES_KEY,
    _CAPABILITIES_KEY,
)


class GateError(Exception):
    """A check could not pass."""

    exit_code = 1


class UnsupportedError(GateError):
    """The evidence a check needs is missing, so the check cannot pass."""

    _FETCH_TOOLS = "python3 -I qg.py tools fetch"

    @classmethod
    def for_tool(cls, problem: str) -> UnsupportedError:
        """Report a pinned tool's problem with the command that installs the tool."""
        return cls(f"{problem}; run '{cls._FETCH_TOOLS}'")

    @classmethod
    def remedy(cls, cause: str) -> str | None:
        """Return the installing command when a recorded cause names it."""
        return cls._FETCH_TOOLS if cls._FETCH_TOOLS in cause else None


class UsageError(GateError):
    """The command or its configuration is malformed."""

    exit_code = 2


class ConfigError(UsageError):
    """quality-gate.toml is missing or invalid.

    A refusal of a narrowed gate-owned standard names the catalog rule it breaks in RULE.
    """

    def __init__(self, message: str, *, rule: str = "") -> None:
        super().__init__(message)
        self.rule = rule


def _describe[Value](value: Value) -> str:
    """Render a policy value with enough type and content detail to explain a validation error."""
    if isinstance(value, (str, int, float, bool)):
        return f"{type(value).__name__} {value!r}"
    return type(value).__name__


def _threshold_keys(raw: RawTable) -> set[str]:
    return {key for key, value in raw.items() if type(value) in (int, float) and value != 0}


@dataclass(frozen=True)
class PolicyTable:
    """Read the fields of one located TOML table, naming the file and full key in every refusal.

    A reader with a default returns it when the field is absent; without one it refuses the absence.
    """

    fields: RawTable
    path: Path | str
    key: str = ""

    @classmethod
    def of[Value](cls, value: Value, path: Path | str, key: str) -> PolicyTable:
        """Locate a decoded value that must be a table."""
        if not isinstance(value, dict):
            raise cls({}, path, key).error(None, "a table", _describe(value))
        return cls(value, path, key)

    def where(self, field: str | None) -> str:
        """Name a field's full policy key, or the table's own key."""
        if field is None:
            return self.key
        return f"{self.key}.{field}" if self.key else field

    def error(self, field: str | None, expected: str, actual: str) -> ConfigError:
        """Describe a malformed field, or the whole table, with its expected and actual value."""
        return ConfigError(f"{self.path}: {self.where(field)}: expected {expected}, got {actual}")

    def mismatch(self, field: str, expected: str) -> ConfigError:
        """Describe a field by the value it holds."""
        actual = _describe(self.fields[field]) if field in self.fields else "missing"
        return self.error(field, expected, actual)

    def check_keys(self, allowed: tuple[str, ...]) -> None:
        """Reject any member outside the accepted keys."""
        for key in self.fields:
            if key in allowed:
                continue
            names = ", ".join(sorted(allowed))
            raise ConfigError(
                f"{self.path}: {self.where(key)}: unknown key; expected an allowed key; "
                f"allowed keys: {names}; got {key!r}"
            )

    def text(self, field: str) -> str:
        """Read a string that may be blank."""
        if field not in self.fields:
            raise self.mismatch(field, "a non-empty string")
        value = self.fields[field]
        if not isinstance(value, str):
            raise self.mismatch(field, "a string")
        return value

    def string(self, field: str, default: str | None = None) -> str:
        """Read a string and reject a blank one."""
        if default is not None and field not in self.fields:
            return default
        value = self.text(field)
        if not value.strip():
            raise self.mismatch(field, "a non-empty string")
        return value

    def strings(self, field: str, default: tuple[str, ...] | None = None) -> tuple[str, ...]:
        """Read an array of strings."""
        if default is not None and field not in self.fields:
            return default
        values = self.fields.get(field)
        if not isinstance(values, list):
            raise self.mismatch(field, "a list of strings")
        texts: list[str] = []
        for index, value in enumerate(values):
            if not isinstance(value, str):
                raise self.error(f"{field}[{index}]", "a string", _describe(value))
            texts.append(value)
        return tuple(texts)

    def boolean(self, field: str, *, default: bool | None = None) -> bool:
        """Read a Boolean."""
        value = self.fields.get(field, default)
        if not isinstance(value, bool):
            raise self.mismatch(field, "a boolean")
        return value

    def integer(
        self, field: str, default: int | None = None, *,
        minimum: float = -math.inf, maximum: float = math.inf,
    ) -> int:
        """Read an integer within the inclusive bounds, rejecting Boolean values."""
        value = self.fields.get(field, default)
        if isinstance(value, bool) or not isinstance(value, int):
            raise self.mismatch(field, "an integer")
        if value < minimum:
            raise self.error(field, f"an integer >= {minimum}", str(value))
        if value > maximum:
            raise self.error(field, f"an integer <= {maximum}", str(value))
        return value

    def budget_seconds(self, default: int = _SUITE_BUDGET_SECONDS) -> int:
        """Read the execution budget, which defaults to the allowance of a whole suite."""
        return self.integer("budget_seconds", default, minimum=1)

    def number(self, field: str, default: float | None = None, *, minimum: float = -math.inf) -> float:
        """Read a finite number and enforce the lower bound."""
        value = self.fields.get(field, default)
        if value is None:
            raise self.mismatch(field, "a number")
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
            raise self.mismatch(field, "a finite number")
        if value < minimum:
            raise self.error(field, f"a finite number >= {minimum}", str(value))
        return float(value)

    def table(self, field: str) -> PolicyTable:
        """Read a required child table."""
        if field not in self.fields:
            raise self.mismatch(field, "a table")
        return PolicyTable.of(self.fields[field], self.path, self.where(field))

    def optional_table(self, field: str) -> PolicyTable | None:
        """Read a child table, or return None when the field is absent."""
        return self.table(field) if field in self.fields else None

    def tables(self, field: str) -> Iterator[PolicyTable]:
        """Read an array of tables one at a time, treating an absent field as an empty array."""
        rows = self.fields.get(field, [])
        if not isinstance(rows, list):
            raise self.mismatch(field, "an array of tables")
        for index, row in enumerate(rows):
            yield PolicyTable.of(row, self.path, self.where(f"{field}[{index}]"))

    def unique[Entry: Hashable](
        self, seen: set[Entry], entry: Entry, field: str | None, expected: str,
        *, actual: str | None = None,
    ) -> None:
        """Record an entry and refuse one the caller has already seen."""
        if entry in seen:
            raise self.error(field, expected, actual or f"duplicate {entry!r}")
        seen.add(entry)

    def relative_path(self, field: str, value: str) -> None:
        """Refuse a path pattern that is not canonical and repository-relative."""
        if "\x00" in value or {"", ".", ".."}.intersection(value.split("/")):
            raise self.error(field, "a canonical repository-relative path", repr(value))

    def exact_path(self, field: str, value: str) -> str:
        """Return a literal repository-relative filename, refusing glob syntax and escapes."""
        self.relative_path(field, value)
        if set(value).intersection("*?[]"):
            raise self.error(field, "an exact path without glob syntax", repr(value))
        return value

    def argv(self) -> tuple[str, ...]:
        """Read the run array and reject embedded NUL or an inline workers token."""
        values = self.strings("run")
        for index, value in enumerate(values):
            if "\x00" in value:
                raise self.error(f"run[{index}]", "an argument without NUL", "embedded NUL")
            if _WORKERS_TOKEN in value and value != _WORKERS_TOKEN:
                raise self.error(f"run[{index}]", f"standalone {_WORKERS_TOKEN}", repr(value))
        if not values:
            raise self.error("run", "a non-empty argument list", "an empty list")
        return values

    @staticmethod
    def expand_workers(argv: tuple[str, ...], workers: Callable[[], int]) -> tuple[str, ...]:
        """Replace each workers token a run array holds, counting the workers only when one does."""
        if _WORKERS_TOKEN not in argv:
            return argv
        count = str(workers())
        return tuple(count if argument == _WORKERS_TOKEN else argument for argument in argv)

    def language(
        self, languages: Collection[str], *, kind: str, shared_keys: tuple[str, ...] = (),
    ) -> tuple[str, PolicyTable]:
        """Validate a check's own keys and return its single language table."""
        allowed_keys = (*CheckDef.COMMON_KEYS, *shared_keys)
        tables: RawTable = {}
        check_fields: RawTable = {}
        for name, value in self.fields.items():
            if isinstance(value, dict) and name not in allowed_keys:
                tables[name] = value
            else:
                check_fields[name] = value
        replace(self, fields=check_fields).check_keys(allowed_keys)
        match list(tables):
            case [language] if language in languages:
                return language, self.table(language)
        allowed_languages = ", ".join(sorted(languages))
        raise self.error(
            None, f"exactly one {kind} table ({allowed_languages})", ", ".join(sorted(tables)) or "none",
        )

    def check_reasons(self) -> None:
        """Require a reason for each nonzero numeric setting in current policy."""
        reasons = PolicyTable.of(self.fields.get(_REASONS_KEY, {}), self.path, self.where(_REASONS_KEY))
        thresholds = _threshold_keys(self.fields)
        for key in reasons.fields:
            if key not in thresholds:
                raise reasons.error(
                    key, "a key with a nonzero numeric value", _describe(self.fields.get(key)),
                )
            reasons.string(key)
        for key in sorted(thresholds - reasons.fields.keys()):
            raise self.error(key, f"a non-empty reason in {reasons.key}", repr(self.fields[key]))


@dataclass(frozen=True)
class Rule:
    """Preserve the inventory rule's document index, path glob, destination class and reason."""
    index: int
    pattern: str
    class_name: str
    reason: str

    def matches(self, path: str) -> bool:
        """Tell whether the rule's path pattern selects a repository-relative name."""
        return fnmatch.fnmatchcase(path, self.pattern)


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

    @staticmethod
    def ordered(rows: Iterable[Allowance]) -> tuple[Allowance, ...]:
        """Order allowance entries by their stable identifier without duplicates."""
        return tuple(sorted(
            set(rows),
            key=lambda row: (row.id, row.kind, row.key, row.subject, row.owner, row.paths),
        ))


@dataclass(frozen=True)
class _ClassDef:
    """Associate an inventory class with its code and test classification."""
    name: str
    code: bool = dataclass_field(kw_only=True)
    test: bool = dataclass_field(kw_only=True, default=False)
    description: str


@dataclass(frozen=True)
class CheckDef:
    """Represent a validated check entry with its adapter, dependencies and effective limits."""

    COMMON_KEYS: ClassVar[tuple[str, ...]] = (_ADAPTER_KEY, _REASONS_KEY, _CLASSES_KEY)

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

    @property
    def produces_tests(self) -> bool:
        """Report whether the check runs tests whose outcomes later checks read."""
        return "tests" in self.evidence

    @property
    def suite_language(self) -> str | None:
        """Return the runner language of a native test check."""
        return self.spec.runner_language if isinstance(self.spec, SuiteSpec) else None

    @property
    def crap_language(self) -> str | None:
        """Return the language named by a CRAP check's policy table."""
        return self.descriptor.requires_suite_coverage if self.descriptor is not None else None

    @property
    def language(self) -> str | None:
        """Return the evidence language fixed by a tests or CRAP policy table."""
        return self.suite_language or self.crap_language

    @property
    def adapter_label(self) -> str:
        """Name the adapter in a diagnostic, with the coverage language it requires."""
        return f"{self.crap_language} {self.adapter}" if self.crap_language is not None else self.adapter

    def judges(self, *, test: bool, code: bool) -> bool:
        """Report whether the check's adapter judges files of a test and code kind."""
        if self.descriptor is None:
            return True
        return (self.descriptor.judges_tests or not test) and (self.descriptor.judges_non_code or code)


@dataclass(frozen=True)
class _ModuleDef:
    """Describe a module's owned paths, public entry files and allowed direct dependencies."""
    files: tuple[str, ...]
    entry_points: tuple[str, ...]
    allowed_dependencies: tuple[str, ...]
    residual: bool = False


@dataclass(frozen=True)
class _CapabilityDef:
    """Identify the module and public files that provide a named capability."""
    owner: str
    entry_points: tuple[str, ...]


@dataclass(frozen=True)
class ModuleContracts:
    """Hold the modules and capabilities a policy declares and the files that may enter them."""

    modules: Mapping[str, _ModuleDef] = dataclass_field(default_factory=dict)
    capabilities: Mapping[str, _CapabilityDef] = dataclass_field(default_factory=dict)
    declared: bool = False

    @property
    def residual(self) -> str | None:
        """Name the module that owns every code file no other module claims."""
        return next((name for name, module in self.modules.items() if module.residual), None)

    def entry_points(self) -> Iterator[tuple[str, str, tuple[str, ...]]]:
        """List the policy key, owning module and entry files of each module, then of each capability."""
        for name, module in sorted(self.modules.items()):
            yield f"modules.{name}", name, module.entry_points
        for name, capability in sorted(self.capabilities.items(), key=lambda item: item[0]):
            yield f"capabilities.{name}", capability.owner, capability.entry_points


@dataclass(frozen=True)
class _PublicationTree:
    """Pair a hygiene path allowance with the reason generated output may be published."""
    pattern: str
    reason: str


@dataclass(frozen=True)
class _HistorySpec:
    """Set the commit window and inclusion cutoffs for repository coupling evidence."""
    commits: int
    min_revs: int = 5
    min_shared_revs: int = 5
    min_coupling: int = 30
    max_changeset_size: int = 30


@dataclass(frozen=True)
class _NamesPolicy:
    """Hold the disallowed source spellings and minimum length for binding validation."""
    banned: frozenset[str]
    min_length: int

    def problem(self, name: str) -> tuple[str, str] | None:
        """Name the rule a binding's spelling breaks and the reason, ignoring its outer underscores."""
        spelling = name.strip("_")
        if name == "_":
            return None
        if not self.banned.isdisjoint((name, spelling)):
            return "banned", "banned name"
        if len(spelling) < self.min_length:
            return "min_length", f"expected at least {self.min_length} characters"
        return None


_SURVEY_HISTORY_COMMITS = 500
_GLOB_LITERALS = str.maketrans({"[": "[[]", "*": "[*]", "?": "[?]"})


@dataclass(frozen=True)
class Config:
    """Store the validated policy snapshot, repository root and all effective check selections."""
    path: Path
    root: Path
    classes: dict[str, _ClassDef]
    rules: tuple[Rule, ...]
    checks: dict[str, CheckDef]
    policy_sha256: str
    schema: int = _SUPPORTED_SCHEMA
    max_bytes: int = 10 * 1024 * 1024
    module_contracts: ModuleContracts = dataclass_field(default_factory=ModuleContracts)
    allowances: tuple[Allowance, ...] = ()
    module_dirs: tuple[str, ...] | None = None
    python_import_roots: tuple[str, ...] = (".",)
    publication_trees: tuple[_PublicationTree, ...] = ()
    forbidden_paths: tuple[str, ...] = ()
    history: _HistorySpec | None = None
    names: _NamesPolicy | None = None
    error_root: str | None = None
    unknown_checks: tuple[tuple[str, str], ...] = ()

    @classmethod
    def for_survey(cls, path: Path, files: Mapping[str, str], check: CheckDef, *, other: str) -> Config:
        """Build the policy a survey judges a tree by, with one class for each language.

        FILES maps each tracked path to its class; every class but OTHER holds source code.
        """
        identity = json.dumps([check.metric_version, files], sort_keys=True)
        languages = sorted(set(files.values()) - {other})
        return cls(
            path=path, root=path.parent,
            classes={
                **{name: _ClassDef(name=name, code=True, description=name) for name in languages},
                other: _ClassDef(name=other, code=False, description="Other tracked files"),
            },
            rules=tuple(
                Rule(index, name.translate(_GLOB_LITERALS), class_name, "tracked file")
                for index, (name, class_name) in enumerate(files.items())
            ),
            checks={check.id: check}, policy_sha256=hashlib.sha256(identity.encode()).hexdigest(),
            history=_HistorySpec(_SURVEY_HISTORY_COMMITS),
        )

    def policy_allowances(self) -> tuple[Allowance, ...]:
        """List every allowance declared by the policy file."""
        return Allowance.ordered((
            *self.allowances,
            *(item for check in self.checks.values() for item in check.allowances),
        ))

    def matching_rules(self, path: str) -> list[Rule]:
        """List the inventory rules whose pattern selects a repository-relative name."""
        return [rule for rule in self.rules if rule.matches(path)]

    def owner_allowances(self, owner: str) -> tuple[Allowance, ...]:
        """List the policy allowances owned by one check or built-in."""
        return Allowance.ordered(
            item for item in self.policy_allowances() if item.owner == owner
        )

    def checks_module_contracts(self, identifier: str) -> bool:
        """Identify the configured check responsible for the declared contracts."""
        return self.module_contracts.declared and identifier == "module-graph"

    @property
    def test_classes(self) -> frozenset[str]:
        """Name the classes whose files are tests, the one fact every check reads to select test files."""
        return frozenset(name for name, definition in self.classes.items() if definition.test)

    def scored_languages(self, suite: CheckDef) -> frozenset[str]:
        """Return the languages whose CRAP checks score the coverage SUITE records."""
        return frozenset(
            language for check in self.checks.values()
            if suite.id in check.required and (language := check.crap_language) is not None
        )

    def evidence_languages(self, check: CheckDef) -> frozenset[str]:
        """Return the languages a tests or CRAP check is bound to; every other check is bound to none."""
        return self.scored_languages(check) | ({check.language} if check.language is not None else set())

    def ordered_checks(self, needed: set[str]) -> list[str]:
        """Order selected checks and their transitive prerequisites according to the policy."""
        return [identifier for identifier in self.checks if identifier in needed]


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


class _SpecField(Protocol):
    name: str


class _SpecRecord(Protocol):
    @property
    def __dataclass_fields__(self) -> Mapping[str, _SpecField]: ...


@dataclass(frozen=True)
class SuiteSpec:
    """Identify the runner that parsed a native suite configuration."""

    runner_language: ClassVar[str]


type AdapterSpec = _SpecRecord | tuple[_PublicationTree, ...] | None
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

    def supports(self, language: str, drivers: LanguageRegistry) -> bool:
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


def _module_values(module: PolicyTable, field: str, modules: Collection[str]) -> tuple[str, ...]:
    values = module.strings(field)
    if field == "files" and not values:
        raise module.error(field, "a non-empty list of file patterns", "an empty list")
    seen: set[str] = set()
    for index, value in enumerate(values):
        item = f"{field}[{index}]"
        module.unique(seen, value, item, "a unique value")
        if field != "allowed_dependencies":
            module.relative_path(item, value)
        elif value not in modules:
            raise module.error(item, "a declared module", f"unknown module {value!r}")
    return values


def _parse_capability(capability: PolicyTable, modules: Collection[str]) -> _CapabilityDef:
    capability.check_keys(("owner", "entry_points"))
    owner = capability.string("owner")
    if owner not in modules:
        raise capability.error("owner", "a declared module", f"unknown module {owner!r}")
    entry_points = capability.strings("entry_points")
    if not entry_points:
        raise capability.error("entry_points", "a non-empty list of exact paths", "an empty list")
    seen: set[str] = set()
    for index, value in enumerate(entry_points):
        item = f"entry_points[{index}]"
        capability.exact_path(item, value)
        capability.unique(seen, value, item, "a unique value")
    return _CapabilityDef(owner, entry_points)


def _parse_capabilities(
    document: PolicyTable, modules: Collection[str],
) -> dict[str, _CapabilityDef]:
    declarations = document.optional_table(_CAPABILITIES_KEY)
    if declarations is None or not declarations.fields:
        return {}
    if _MODULES_KEY not in document.fields:
        raise document.error(_CAPABILITIES_KEY, "[modules] and [checks.module-graph]", "missing")
    capabilities = {}
    for name in declarations.fields:
        if not name.strip():
            raise declarations.error(name, "a non-empty string", _describe(name))
        capabilities[name] = _parse_capability(declarations.table(name), modules)
    return capabilities


def _parse_classes(document: PolicyTable) -> dict[str, _ClassDef]:
    declared = document.table(_CLASSES_KEY)
    classes: dict[str, _ClassDef] = {}
    for name in declared.fields:
        table = declared.table(name)
        if _CHECKS_KEY in table.fields:
            raise ConfigError(
                f"{table.path}: {table.where(_CHECKS_KEY)}: "
                f"a class {_CHECKS_KEY!r} list is refused: "
                "checks select files by the kinds their adapters judge and languages they "
                f"read; narrow a check with its {_CLASSES_KEY!r} key instead"
            )
        table.check_keys((_CODE_KEY, "description", "test"))
        classes[name] = _ClassDef(
            name=name,
            code=table.boolean(_CODE_KEY),
            test=table.boolean("test", default=False),
            description=table.string("description"),
        )
    return classes


def _requirement_mismatch(descriptor: PolicyAdapter, required: CheckDef) -> str | None:
    required_descriptor = required.descriptor
    assert required_descriptor is not None
    actual = f"{required.id!r} is a {required.adapter} check"
    if descriptor.requires_tests:
        if required.produces_tests:
            return None
        return ("expected the id of an earlier check that produces tests, "
                f"got {actual} that produces no tests{required_descriptor.no_tests_hint}")
    if descriptor.requires_adapter not in (None, required.adapter):
        return f"expected the id of a {descriptor.requires_adapter} check declared earlier, got {actual}"
    language = descriptor.requires_suite_coverage
    if language is None or language in required.suite_coverage:
        return None
    runner = required_descriptor.suite_coverage_runners.get(language, "runner that provides it")
    prefix = f"{required.id!r} runs {required.suite_language}; {language} coverage needs a tests check"
    return f"{prefix} with a {runner}"


def _validate_requires(
    checks: dict[str, CheckDef], table: PolicyTable, requires: str | None, descriptor: PolicyAdapter,
) -> None:
    if requires is None:
        return
    required = checks.get(requires)
    if required is None:
        expected = (
            "the id of an earlier check that produces tests" if descriptor.requires_tests
            else f"the id of a {descriptor.requires_adapter} check declared earlier"
        )
        raise table.error("requires", expected, f"unknown check {requires!r}")
    if mismatch := _requirement_mismatch(descriptor, required):
        raise ConfigError(f"{table.path}: {table.where('requires')}: {mismatch}")


def _check_header(table: PolicyTable, adapters: Mapping[str, PolicyAdapter]) -> PolicyAdapter:
    descriptor = adapters.get(table.string(_ADAPTER_KEY))
    if descriptor is None or descriptor.parse is None:
        names = ", ".join(item.name for item in adapters.values() if item.parse is not None)
        raise table.mismatch(_ADAPTER_KEY, f"one of {names}")
    return descriptor


def _check_definition(name: str, table: PolicyTable, adapters: Mapping[str, PolicyAdapter]) -> CheckDef:
    descriptor = _check_header(table, adapters)
    configured = table.fields.get("layer")
    if descriptor.layer != "configured":
        layer = None if descriptor.layer == "no_debt" else descriptor.layer
    elif configured is None or isinstance(configured, str) and configured in Layer:
        layer = configured
    else:
        raise table.error("layer", f"one of {', '.join(Layer)}", repr(configured))
    return CheckDef(
        id=name, adapter=descriptor.name,
        metric_version="", evidence=(), spec=None, threshold=None,
        layer=layer, descriptor=descriptor,
    )


def _complete_check(
    check: CheckDef, parts: ParsedSpec, checks: dict[str, CheckDef], table: PolicyTable,
) -> CheckDef:
    descriptor = parts.descriptor or check.descriptor
    assert descriptor is not None
    _validate_requires(checks, table, parts.requires, descriptor)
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
        Allowance("publication-path", "hygiene.publication_trees", tree.pattern, Builtin.HYGIENE)
        for tree in publication_trees
    )


def _policy_allowances(
    contracts: ModuleContracts, publication_trees: tuple[_PublicationTree, ...],
) -> tuple[Allowance, ...]:
    """List module, capability and hygiene allowances declared by the policy file."""
    rows = [
        Allowance("public-entry-point", f"{key}.entry_points", path, "module-graph", (path,))
        for key, _, paths in contracts.entry_points() for path in paths
    ]
    rows.extend(
        Allowance("dependency-allowance", f"modules.{name}.allowed_dependencies", target, "module-graph")
        for name, module in contracts.modules.items() for target in module.allowed_dependencies
    )
    return (*rows, *_publication_allowances(publication_trees))


def _validate_declaration_order(checks: dict[str, CheckDef], document: PolicyTable) -> None:
    latest_consumers: dict[str, CheckDef] = {}
    for check in checks.values():
        descriptor = check.descriptor
        assert descriptor is not None
        evidence = descriptor.declaration_evidence
        if evidence is not None and (consumer := latest_consumers.get(evidence)) is not None:
            assert consumer.descriptor is not None
            producer = check.adapter_label
            raise document.error(
                f"checks.{check.id}",
                f"every {producer} check before every {consumer.adapter} check, "
                f"because {consumer.descriptor.declaration_order_reason}",
                f"{producer} check {check.id!r} declared after {consumer.adapter} "
                f"check {consumer.id!r}",
            )
        if descriptor.declared_after is not None:
            latest_consumers[descriptor.declared_after] = check


def _reject_builtin_check(name: str, path: Path | str) -> None:
    if name == "module-contracts":
        raise ConfigError(f"{path}: checks.{name}: use [checks.module-graph] for declared module contracts")
    if name in Builtin:
        configured = f"configured check {name!r} conflicts with built-in check {name!r}"
        raise ConfigError(f"{path}: checks.{name}: {configured}")


def _configured_checks(document: PolicyTable, adapters: Mapping[str, PolicyAdapter]) -> PolicyTable:
    declared = document.optional_table(_CHECKS_KEY) or replace(document, fields={}, key=_CHECKS_KEY)
    for name in declared.fields:
        if not name.strip():
            raise declared.error("", "a non-empty check id", "an empty key")
        _reject_builtin_check(name, document.path)
    if _MODULES_KEY in document.fields:
        _require_module_contract_check(declared, adapters)
    return declared


def _unknown_adapter[Value](raw: Value, adapters: Mapping[str, PolicyAdapter]) -> str | None:
    adapter = raw.get(_ADAPTER_KEY) if isinstance(raw, dict) else None
    return adapter if isinstance(adapter, str) and adapter and adapter not in adapters else None


def _parse_checks(
    declared: PolicyTable, root: Path, *, adapters: Mapping[str, PolicyAdapter], allow_unknown: bool = False,
) -> tuple[dict[str, CheckDef], tuple[tuple[str, str], ...]]:
    definitions: dict[str, CheckDef] = {}
    unknown: list[tuple[str, str]] = []
    for name, raw in declared.fields.items():
        adapter = _unknown_adapter(raw, adapters) if allow_unknown else None
        if adapter is not None:
            unknown.append((name, adapter))
            continue
        definitions[name] = _check_definition(name, declared.table(name), adapters)
    checks: dict[str, CheckDef] = {}
    for name, check in definitions.items():
        table = declared.table(name)
        descriptor = check.descriptor
        assert descriptor is not None
        if not descriptor.parser_validates_keys:
            table.check_keys(descriptor.allowed_keys())
        parse = descriptor.parse
        assert parse is not None
        parsed = parse(table.fields, root, Path(table.path), table.key)
        table.check_reasons()
        checks[name] = _complete_check(check, parsed, checks, table)
    _validate_declaration_order(checks, replace(declared, key=""))
    return checks, tuple(unknown)


def _narrow_check(
    check: CheckDef, table: PolicyTable, classes: Mapping[str, _ClassDef],
) -> CheckDef:
    """Apply a check's classes key once the class table is known."""
    if _CLASSES_KEY not in table.fields:
        return check
    names = table.strings(_CLASSES_KEY)
    if not names:
        raise table.error(_CLASSES_KEY, "at least one inventory class", "an empty list")
    unknown = sorted(set(names) - classes.keys())
    if unknown:
        known = ", ".join(sorted(classes))
        raise ConfigError(
            f"{table.path}: {table.where(_CLASSES_KEY)}: expected inventory classes from [{known}], "
            f"got unknown classes {unknown}"
        )
    return replace(check, classes=names)


def _declared_schema(document: PolicyTable) -> int:
    declared_schema = document.fields.get(_SCHEMA_KEY)
    if isinstance(declared_schema, bool) or declared_schema != _SUPPORTED_SCHEMA:
        raise document.mismatch(_SCHEMA_KEY, str(_SUPPORTED_SCHEMA))
    if not isinstance(declared_schema, int):
        raise document.mismatch(_SCHEMA_KEY, str(_SUPPORTED_SCHEMA))
    return _SUPPORTED_SCHEMA


def _parse_hygiene(document: PolicyTable) -> tuple[int, tuple[_PublicationTree, ...], tuple[str, ...]]:
    hygiene = document.optional_table(Builtin.HYGIENE) or replace(document, fields={})
    hygiene.check_keys(("max_bytes", "publication_trees", "forbidden_paths"))
    max_bytes = hygiene.integer("max_bytes", Config.max_bytes, minimum=0)
    forbidden = hygiene.strings("forbidden_paths", ())
    for index, pattern in enumerate(forbidden):
        hygiene.relative_path(f"forbidden_paths[{index}]", pattern)
    trees: list[_PublicationTree] = []
    seen_patterns: set[str] = set()
    for row in hygiene.tables("publication_trees"):
        row.check_keys(("pattern", _REASON_KEY))
        pattern = row.string("pattern")
        row.relative_path("pattern", pattern)
        row.unique(seen_patterns, pattern, None, "a unique pattern")
        trees.append(_PublicationTree(pattern, row.string(_REASON_KEY)))
    return max_bytes, tuple(trees), forbidden


def _validate_module_directory[Value](document: PolicyTable, key: str, directory: Value) -> str:
    if not isinstance(directory, str):
        raise document.error(key, "a string", repr(directory))
    if {"", ".", ".."}.intersection(directory.split("/")) or "\x00" in directory:
        raise document.error(key, "a repository-relative directory path", repr(directory))
    return directory


def _parse_module_dirs(document: PolicyTable) -> tuple[str, ...] | None:
    if _MODULE_DIRS_KEY not in document.fields:
        return None
    declared = document.fields[_MODULE_DIRS_KEY]
    if not isinstance(declared, list):
        raise document.error(_MODULE_DIRS_KEY, "a list of strings", repr(declared))
    seen: set[str] = set()
    directories = []
    for index, value in enumerate(declared):
        key = f"{_MODULE_DIRS_KEY}[{index}]"
        directory = _validate_module_directory(document, key, value)
        document.unique(seen, directory, key, "a unique directory")
        directories.append(directory)
    return tuple(directories)


def _parse_python_import_roots(document: PolicyTable) -> tuple[str, ...]:
    roots = document.strings(_PYTHON_IMPORT_ROOTS_KEY, Config.python_import_roots)
    if not roots:
        raise document.error(_PYTHON_IMPORT_ROOTS_KEY, "a non-empty list of directories", "an empty list")
    seen: set[str] = set()
    for index, directory in enumerate(roots):
        item = f"{_PYTHON_IMPORT_ROOTS_KEY}[{index}]"
        if directory != ".":
            document.exact_path(item, directory)
        document.unique(seen, directory, item, "a unique directory")
    return roots


def _parse_history(document: PolicyTable) -> _HistorySpec | None:
    history = document.optional_table(_HISTORY_KEY)
    if history is None:
        return None
    history.check_keys((
        "commits", "min_revs", "min_shared_revs", "min_coupling", "max_changeset_size", _REASONS_KEY,
    ))
    spec = _HistorySpec(
        commits=history.integer("commits", minimum=1),
        min_revs=history.integer("min_revs", _HistorySpec.min_revs, minimum=1),
        min_shared_revs=history.integer("min_shared_revs", _HistorySpec.min_shared_revs, minimum=1),
        min_coupling=history.integer("min_coupling", _HistorySpec.min_coupling, minimum=0, maximum=100),
        max_changeset_size=history.integer(
            "max_changeset_size", _HistorySpec.max_changeset_size, minimum=1,
        ),
    )
    history.check_reasons()
    return spec


def _parse_names(document: PolicyTable, required_tables: set[str]) -> _NamesPolicy | None:
    table = document.optional_table(_NAMES_KEY)
    if table is None:
        if _NAMES_KEY in required_tables:
            raise document.error(_NAMES_KEY, "a table for the names check", "missing")
        return None
    table.check_keys(("banned", "min_length"))
    return _NamesPolicy(frozenset(table.strings("banned")), table.integer("min_length", minimum=1))


def _qualified_error_root(table: PolicyTable) -> str:
    table.check_keys(("error_root",))
    root = table.string("error_root")
    parts = root.split(".")
    if len(parts) < 2 or not all(part.isidentifier() for part in parts):
        raise table.error("error_root", "a fully qualified Python class name", repr(root))
    return root


def _parse_error_root(document: PolicyTable, required_tables: set[str]) -> str | None:
    table = document.optional_table(_API_SHAPE_KEY)
    if table is not None:
        return _qualified_error_root(table)
    if _API_SHAPE_KEY in required_tables:
        raise document.error(
            f"{_API_SHAPE_KEY}.error_root", "a fully qualified Python class name", "missing",
        )
    return None


def _require_module_contract_check(
    declared: PolicyTable, adapters: Mapping[str, PolicyAdapter],
) -> None:
    if "module-graph" not in declared.fields:
        raise replace(declared, key="").error("[modules]", "[checks.module-graph]", "missing")
    check = declared.table("module-graph")
    adapter = check.fields.get(_ADAPTER_KEY)
    descriptor = adapters.get(adapter) if isinstance(adapter, str) else None
    if descriptor is None or not descriptor.enforces_module_contracts:
        raise check.error(_ADAPTER_KEY, "module_graph", _describe(adapter))


def _refuse_inventory_selection(path: Path, checks: dict[str, CheckDef]) -> None:
    """Refuse class selections for checks that select every inventory code file themselves."""
    for check in checks.values():
        descriptor = check.descriptor
        if (
            descriptor is not None and descriptor.selects_inventory_code
            and check.classes is not None
        ):
            raise ConfigError(
                f"{path}: checks.{check.id}.{_CLASSES_KEY}: check {check.id!r} selects every "
                f"inventory code file itself and does not accept a {_CLASSES_KEY!r} key"
            )


def _is_raw_value[Value](value: Value) -> TypeGuard[RawValue]:
    if isinstance(value, dict):
        return all(isinstance(key, str) and _is_raw_value(item) for key, item in value.items())
    if isinstance(value, list):
        return all(map(_is_raw_value, value))
    return isinstance(value, (str, int, float, date, time))


def _decode(raw: bytes, label: Path | str) -> RawTable:
    """Decode configuration bytes, naming their source in a refusal."""
    try:
        decoded = tomllib.loads(raw.decode("utf-8"))
        if not _is_raw_value(decoded) or not isinstance(decoded, dict):
            raise ValueError("a value of no TOML type")
        return decoded
    except (ValueError, RecursionError) as error:
        raise ConfigError(f"{label}: expected valid TOML, got {error}") from error


@dataclass(frozen=True)
class ConfigDocument:
    """Keep the bytes of one TOML configuration file, their digest and the sections they declare.

    The bytes are decoded on first use, so a file that is not valid TOML still has its digest.
    """

    POLICY_NAME: ClassVar[str] = "quality-gate.toml"

    path: Path | str
    raw: bytes

    @classmethod
    def read(cls, path: Path) -> ConfigDocument:
        """Read a configuration file from the working tree, leaving an absent one to the caller."""
        try:
            return cls(path, path.read_bytes())
        except FileNotFoundError:
            raise
        except OSError as error:
            raise ConfigError(
                f"{path}: expected a readable configuration file, got {error}"
            ) from error

    @property
    def sha256(self) -> str:
        """Digest the bytes that supplied the document."""
        return hashlib.sha256(self.raw).hexdigest()

    @cached_property
    def table(self) -> PolicyTable:
        """Decode the document's top-level table."""
        return PolicyTable(_decode(self.raw, self.path), self.path)

    def rules(self) -> tuple[Rule, ...]:
        """Read inventory rules in document order for later path classification."""
        rules: list[Rule] = []
        for index, row in enumerate(self.table.tables(RULE_FIELD)):
            row.check_keys(("pattern", "class", _REASON_KEY))
            rules.append(Rule(
                index=index,
                pattern=row.text("pattern"),
                class_name=row.string("class"),
                reason=row.text(_REASON_KEY),
            ))
        return tuple(rules)

    def code_rules(self) -> tuple[Rule, ...]:
        """Read the inventory rules whose class the document declares as code."""
        rules = self.rules()
        classes = self.table.optional_table(_CLASSES_KEY)
        if classes is None:
            return ()
        rows = {rule.class_name: classes.optional_table(rule.class_name) for rule in rules}
        return tuple(
            rule for rule in rules
            if (row := rows[rule.class_name]) is not None and row.fields.get(_CODE_KEY) is True
        )

    def module_contracts(self) -> ModuleContracts:
        """Read the declared modules, which own files, without the capabilities they provide."""
        document = self.table
        declared = PolicyTable.of(document.fields.get(_MODULES_KEY, {}), document.path, f"[{_MODULES_KEY}]")
        names = replace(declared, key=_MODULES_KEY)
        modules: dict[str, _ModuleDef] = {}
        contracts = ModuleContracts(modules, declared=_MODULES_KEY in document.fields)
        for name in names.fields:
            module = names.table(name)
            module.check_keys(("files", "entry_points", "allowed_dependencies", "residual"))
            residual = module.boolean("residual", default=False)
            if not residual:
                files = _module_values(module, "files", names.fields)
            elif contracts.residual is not None:
                raise module.error(
                    "residual", "at most one residual module", f"already declared by {contracts.residual!r}",
                )
            elif files := module.strings("files", ()):
                raise module.error(
                    "files", "omitted or empty files for a residual module", repr(module.fields["files"]),
                )
            modules[name] = _ModuleDef(
                files=files,
                entry_points=_module_values(module, "entry_points", names.fields),
                allowed_dependencies=_module_values(module, "allowed_dependencies", names.fields),
                residual=residual,
            )
        return contracts

    def ruff_settings(self) -> RawTable:
        """Return a Ruff configuration, which pyproject.toml holds in its [tool.ruff] table."""
        document = self.table.fields
        if self.path != "pyproject.toml":
            return document
        match document:
            case {"tool": {"ruff": dict(settings)}}:
                return settings
            case _:
                raise GateError(f"{self.path}: expected a [tool.ruff] table")

    def config(self, adapters: Mapping[str, PolicyAdapter], *, allow_unknown: bool = False) -> Config:
        """Validate the policy against the supplied adapter registry."""
        document = self.table
        if _CODE_KEY in document.fields:
            raise ConfigError(
                f"{self.path}: top-level key {_CODE_KEY!r} is refused (expected "
                "no [code] table): the inventory alone decides what is code"
            )
        document.check_keys(_TOP_LEVEL_KEYS)
        schema = _declared_schema(document)
        path = Path(self.path)
        classes = _parse_classes(document)
        rules = self.rules()
        max_bytes, publication_trees, forbidden_paths = _parse_hygiene(document)
        contracts = self.module_contracts()
        declared = _configured_checks(document, adapters)
        parsed_checks, unknown_checks = _parse_checks(
            declared, path.parent, adapters=adapters, allow_unknown=allow_unknown,
        )
        checks = {
            name: _narrow_check(check, declared.table(name), classes)
            for name, check in parsed_checks.items()
        }
        _refuse_inventory_selection(path, checks)
        module_dirs = _parse_module_dirs(document)
        required_tables = {
            descriptor.required_policy_table
            for check in checks.values()
            if (descriptor := check.descriptor) is not None and descriptor.required_policy_table is not None
        }
        contracts = replace(contracts, capabilities=_parse_capabilities(document, contracts.modules))
        return Config(
            path=path,
            root=path.parent,
            schema=schema,
            policy_sha256=self.sha256,
            allowances=_policy_allowances(contracts, publication_trees),
            classes=classes,
            rules=rules,
            max_bytes=max_bytes,
            publication_trees=publication_trees,
            forbidden_paths=forbidden_paths,
            checks=checks,
            history=_parse_history(document),
            names=_parse_names(document, required_tables),
            error_root=_parse_error_root(document, required_tables),
            module_dirs=module_dirs,
            module_contracts=contracts,
            python_import_roots=_parse_python_import_roots(document),
            unknown_checks=unknown_checks,
        )
