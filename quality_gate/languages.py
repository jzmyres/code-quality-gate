"""Resolve language measurements from the records supplied by composition."""
from __future__ import annotations

from collections.abc import Callable, Hashable, Iterable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from functools import partial
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Generic, Protocol, TypeVar

from . import comments
from .adapter_core import (
    AdapterContext,
    LanguageRegistry,
    unavailable_measurement,
)
from .files import MAKE as MAKE
from .files import TOML as TOML
from .files import YAML as YAML
from .files import source_languages
from .gate_result import ACCESS_FIELD, LINE_FIELD, NAME_FIELD, PATH_FIELD, CheckResult
from .graph_evidence import EdgeDriver
from .lint import DiagnosticDriver, LintSpec
from .policy import (
    DEFAULT_PYTHON_IMPORT_ROOTS,
    CheckDef,
    RawTable,
)
from .runner import RunResult
from .test_results import SuiteDriver, SuiteTranslation
from .type_check import TypesSpec

if TYPE_CHECKING:
    from . import (
        api_shape, compat_shims, names,
        speculative_generality, swallowed_errors,
    )
    from .untyped_interior import Driver as UntypedInteriorDriver


PYTHON = "python"
LISP = "lisp"
BASH = "bash"

NAMESPACE_FUNCTION = "function"
NAMESPACE_VALUE = "value"
NAMESPACE_VARIABLE = "variable"
NAMESPACE_MODULE = "module"
NAMESPACE_BOTH = "both"
LANGUAGE_NAMESPACES: dict[str, tuple[str, str]] = {
    PYTHON: (NAMESPACE_MODULE, NAMESPACE_MODULE),
    LISP: (NAMESPACE_FUNCTION, NAMESPACE_VALUE),
    BASH: (NAMESPACE_FUNCTION, NAMESPACE_VARIABLE),
}


def language_namespaces(language: str) -> tuple[str, str]:
    """Give the call and value namespaces a language binds names in."""
    return LANGUAGE_NAMESPACES[language]


def namespace_reaches(use: str, definition: str) -> bool:
    """Recognize a use in one namespace reaching a definition in another."""
    return use == NAMESPACE_BOTH or use == definition


@dataclass(frozen=True)
class CrapSpec:
    """Name the test check that records coverage."""

    requires: str


type SourceDriver = Callable[[Path, str], Iterable[Hashable]]
type _CommentDriver[Row] = comments.CommentDriver[comments.CommentSource, Row]
type _ShimDriver = comments.CommentDriver[compat_shims.Source, compat_shims.Finding]
type _GeneralityDriver = Callable[
    [speculative_generality.Source, list[str], speculative_generality.Measurement], None,
]


class SurfaceRole(StrEnum):
    """Identify the external operation that gives a literal its meaning."""

    COMMAND = "command"
    STATE_PATH = "state path"
    DATA_FORMAT = "data format"


@dataclass(frozen=True)
class Surface:
    """Locate a literal use of an external surface in one source module."""

    path: str
    line: int
    role: SurfaceRole
    literal: str
    vector: tuple[str, ...] | None = None
    executable: str | None = None


class TableScope(StrEnum):
    """Name where a literal use may find the declared table that owns it."""

    REPOSITORY = "repository"
    SOURCED = "sourced"


type SurfaceDriver = Callable[[Path, list[str]], list[Surface]]
type Suppressions = tuple[list[int], list[tuple[int, str]]]
type SuppressionsReader = Callable[[Path, list[str]], Iterable[tuple[str, Suppressions]]]


@dataclass(frozen=True, kw_only=True)
class CrapDriver:
    """Supply the policy and measurement capabilities for one language's CRAP check."""

    requires_suite_coverage: str
    metric_version: str | Callable[[CheckDef | None], str]
    measure: Callable[[AdapterContext], CheckResult]
    keys: tuple[str, ...] = ()
    parse: Callable[[RawTable, Path, str, str], CrapSpec] | None = None
    provides_suite_coverage: bool = False
    declaration_evidence: str | None = None
    can_skip_empty_selection: Callable[[AdapterContext], bool] | None = None


@dataclass(frozen=True)
class Language:
    """Register the measurements a source language supports through the same dispatch table."""
    comments: _CommentDriver[comments.Finding] | None
    module_edges: EdgeDriver | None
    crap: CrapDriver | None
    suite_translation: SuiteTranslation | None
    swallowed_errors: _CommentDriver[swallowed_errors.Finding] | None
    compat_shims: _ShimDriver | None = None
    speculative_generality: _GeneralityDriver | None = None
    env_surface: EnvironmentDriver | None = None
    definitions: SourceDriver | None = None
    outgoing_edges: SourceDriver | None = None
    environment_reads: SourceDriver | None = None
    variant_shapes: VariantDriver | None = None
    fixed_positions: FixedPositions | None = None
    table_scope: TableScope = TableScope.REPOSITORY
    shape_facts: ShapeDriver | None = None
    mutants: MutantDriver | None = None
    mutation_runner: MutationRunner | None = None
    lint: DiagnosticDriver[LintSpec] | None = None
    suite: SuiteDriver | None = None
    names: _CommentDriver[names.Binding] | None = None
    types: DiagnosticDriver[TypesSpec] | None = None
    api_shape: api_shape.ApiDriver | None = None
    untyped_interior: UntypedInteriorDriver | None = None
    module_initializer: str | None = None
    surfaces: SurfaceDriver | None = None
    suppressions: SuppressionsReader | None = None
    private_name: Callable[[str], bool] | None = None
    profile: bool = field(default=True, kw_only=True)

    def capability(self, kind: str) -> object | None:
        """Return the measurement driver declared for KIND, or None when this language lacks it."""
        select = CAPABILITIES.get(kind)
        return None if select is None else select(self)


type _Capability = Callable[[Language], object | None]
CAPABILITIES: Mapping[str, _Capability] = MappingProxyType({
    "comments": lambda record: record.comments,
    "module_edges": lambda record: record.module_edges,
    "crap": lambda record: record.crap,
    "suite_translation": lambda record: record.suite_translation,
    "swallowed_errors": lambda record: record.swallowed_errors,
    "compat_shims": lambda record: record.compat_shims,
    "speculative_generality": lambda record: record.speculative_generality,
    "env_surface": lambda record: record.env_surface,
    "definitions": lambda record: record.definitions,
    "outgoing_edges": lambda record: record.outgoing_edges,
    "environment_reads": lambda record: record.environment_reads,
    "variant_shapes": lambda record: record.variant_shapes,
    "shape_facts": lambda record: record.shape_facts,
    "mutants": lambda record: record.mutants,
    "mutation_runner": lambda record: record.mutation_runner,
    "lint": lambda record: record.lint,
    "suite": lambda record: record.suite,
    "names": lambda record: record.names,
    "types": lambda record: record.types,
    "api_shape": lambda record: record.api_shape,
    "untyped_interior": lambda record: record.untyped_interior,
    "surfaces": lambda record: record.surfaces,
    "suppressions": lambda record: record.suppressions,
    "private_name": lambda record: record.private_name,
})


def profile_applies(language: str | None, registry: LanguageRegistry) -> bool:
    """Report whether a language is subject to the standard profile."""
    record = registry.get(language) if language is not None else None
    return not isinstance(record, Language) or record.profile


@dataclass(frozen=True)
class EnvironmentFinding:
    """Locate an environment read, write or computed access for policy comparison."""
    name: str | None
    path: str
    line: int
    access: str
    signature: str | None = field(default=None, compare=False, repr=False)
    keyed_read: bool = field(default=False, compare=False, repr=False)

    def report(self) -> dict[str, str | int | None]:
        """Export the access kind, variable spelling and source coordinates."""
        return {
            NAME_FIELD: self.name, PATH_FIELD: self.path, LINE_FIELD: self.line, ACCESS_FIELD: self.access,
        }


type EnvironmentDriver = Callable[
    [Path, list[str]], tuple[list[EnvironmentFinding], list[str]],
]


def driver[Driver](
    registry: Mapping[str, Language], kind: str, language: str | None,
    select: Callable[[Language], Driver | None],
) -> Driver:
    """Resolve a typed driver using the caller's record selector, raising if unsupported."""
    record = registry.get(language) if language is not None else None
    if record is not None and kind in CAPABILITIES and (selected := select(record)) is not None:
        return selected
    raise unavailable_measurement(kind, language)


KIND_FUNCTION = "function"
KIND_TABLE = "table"


@dataclass(frozen=True)
class Owner:
    """Retain the source span and literal vocabulary of a dispatch function or table."""
    path: str
    name: str
    kind: str
    start_line: int
    end_line: int
    literals: frozenset[str]


@dataclass(frozen=True)
class Trial:
    """Identify sequential alternatives that probe the same input format within an owner."""
    owner: Owner
    first: str
    second: str
    argument: str


@dataclass(frozen=True)
class LiteralUse:
    """Locate a literal used outside an expression that declares it."""

    path: str
    line: int
    literal: str
    callee: tuple[str, ...] = ()


@dataclass(frozen=True)
class TableReader:
    """Record the names read directly in a callable's body."""

    path: str
    name: str
    reads: frozenset[tuple[str, ...]]


@dataclass(frozen=True)
class VariantShapes:
    """Collect vocabulary declarations, external uses, and format-probing trials."""
    owners: list[Owner]
    trials: tuple[Trial, ...] = ()
    uses: tuple[LiteralUse, ...] = ()
    readers: tuple[TableReader, ...] = ()


type FixedPositions = Mapping[str, frozenset[str]]
type VariantDriver = Callable[[Path, list[str], FixedPositions], VariantShapes]


def has_letter(value: str) -> bool:
    """Recognize text containing at least one Unicode letter."""
    return any(char.isalpha() for char in value)


def is_vocabulary_literal(value: str) -> bool:
    """Recognize a vocabulary value with at least two characters and a letter."""
    return len(value) >= 2 and has_letter(value)


class FunctionShape(Protocol):
    """Define the named definition evidence required by language-neutral function checks."""
    @property
    def identity(self) -> str:
        """Provide the repository-wide key used to match a function across revisions."""
        ...

    @property
    def path(self) -> str:
        """Locate the definition's repository-relative source file."""
        ...

    @property
    def name(self) -> str:
        """Expose the qualified function name within its source file."""
        ...

    @property
    def start_line(self) -> int:
        """Provide the first source line used to locate and compare this definition."""
        ...

    @property
    def end_line(self) -> int:
        """Provide the inclusive last line used to bound definition evidence."""
        ...

    @property
    def cc(self) -> int:
        """Provide the language driver's cyclomatic complexity count."""
        ...

    @property
    def final_name(self) -> str:
        """Expose the unqualified identifier used for call-site matching."""
        ...

    @property
    def is_method(self) -> bool:
        """Indicate whether method receiver semantics apply to the definition."""
        ...

    @property
    def protocol_method(self) -> bool:
        """Indicate whether the language calls this method through a protocol rather than by name."""
        ...

    @property
    def binding_scope(self) -> str | None:
        """Give the scope that owns the name, if the definition binds in the file."""
        ...

    @property
    def namespace(self) -> str:
        """Name the namespace a use of this definition's name must reach."""
        ...


    @property
    def signature_line(self) -> int:
        """Locate the source line where the callable declaration begins."""
        ...

    @property
    def definition(self) -> str:
        """Return the comparable representation of the complete callable definition."""
        ...

    @property
    def wrapper(self) -> Wrapper | None:
        """Describe a forwarding body when it passes arguments to another callable."""
        ...

    @property
    def tokens(self) -> tuple[str, ...]:
        """Normalize body tokens for comparisons across renamed variables and formatting."""
        ...


@dataclass(frozen=True)
class NativeFunction:
    """Retain function spans and normalized tokens from a non-Python reader."""
    path: str
    name: str
    start_line: int
    end_line: int
    cc: int
    definition: str
    tokens: tuple[str, ...]
    wrapper: Wrapper | None = None
    is_method: bool = False
    namespace: str = NAMESPACE_FUNCTION
    binding_scope: str | None = ""

    @property
    def identity(self) -> str:
        """Combine the source path and callable name into a cross-file key."""
        return f"{self.path}:{self.name}"

    @property
    def final_name(self) -> str:
        """Expose the Lisp or shell name used to match calls."""
        return self.name

    @property
    def protocol_method(self) -> bool:
        """Report that Lisp and shell definitions have no protocol-invoked methods."""
        return False

    @property
    def signature_line(self) -> int:
        """Locate the first declaration line reported by the native reader."""
        return self.start_line


@dataclass(frozen=True)
class CallSite:
    """Record a callable occurrence and whether the reader counted it as a direct callee."""
    name: str
    target: str
    path: str
    line: int
    caller: str | None
    enclosing: tuple[str, ...] | None = None
    direct_callee: bool = False
    definition: str | None = None
    exact: bool = False
    unresolved: bool = False
    dispatch_name: str | None = None
    namespace: str = NAMESPACE_MODULE

    @property
    def use_key(self) -> str | None:
        """Use the definition identity for a resolved call, including absence."""
        if self.exact:
            return self.definition
        return self.definition or self.dispatch_name or self.name


_ShapeFunction = TypeVar("_ShapeFunction", bound=FunctionShape, covariant=True)


@dataclass(frozen=True)
class FileIndex(Generic[_ShapeFunction]):
    """Group a file's definitions, caller evidence and references made by its tests.

    Value definitions carry scopes and names.
    """
    functions: tuple[_ShapeFunction, ...]
    calls: tuple[CallSite, ...]
    tests: frozenset[str]
    is_test: bool = False
    references: tuple[CallSite, ...] = ()
    strings: tuple[tuple[str, int], ...] = ()
    module_names: frozenset[str] = frozenset()
    values: tuple[tuple[str, str], ...] = ()


class ShapeIndexes[Function: FunctionShape](dict[str, FileIndex[Function]]):
    """Carry function value references alongside a batch of file indexes."""

    def __init__(
        self, files: Mapping[str, FileIndex[Function]], references: tuple[CallSite, ...],
    ) -> None:
        super().__init__(files)
        self.references = references


@dataclass(frozen=True)
class Wrapper:
    """Represent an argument-preserving call and the constants supplied by the forwarding body."""
    callee: str
    forwarded: tuple[str, ...]
    constants: int


@dataclass(frozen=True)
class ShapeSources:
    """Supply live paths or historical bytes together with a reader's suite."""

    root: Path
    contents: Mapping[str, bytes | None]
    suites: frozenset[str] = frozenset()
    python_import_roots: tuple[str, ...] = DEFAULT_PYTHON_IMPORT_ROOTS


type ShapeDriver = Callable[[ShapeSources], Mapping[str, FileIndex[FunctionShape]]]


@dataclass(frozen=True)
class Mutation:
    """Replace the half-open UTF-8 byte span in a copied source file."""

    operator: str
    line: int
    start: int
    end: int
    replacement: str
    mutated_line: str
    rule: str | None = None

    def apply(self, source: bytes) -> bytes:
        """Splice the replacement into the original bytes."""
        if not 0 <= self.start <= self.end <= len(source):
            raise ValueError("mutation span falls outside the source file")
        return source[:self.start] + self.replacement.encode("utf-8") + source[self.end:]


@dataclass(frozen=True)
class Mutants:
    """Hold the candidate edits and an optional function-entry reachability probe."""

    changes: list[Mutation]
    reach: Callable[[Path], Mutation] | None = None


type MutantDriver = Callable[[FunctionShape, bytes, int], Mutants]


@dataclass(frozen=True, kw_only=True)
class MutationAttempt:
    """Supply one original or mutant cohort run inside a mutation copy."""

    function: FunctionShape
    tests: tuple[str, ...]
    stage: str
    mode: str
    copy_root: Path
    source_root: Path
    seconds: float
    budget_cut: bool
    tools_dir: Path
    import_roots: tuple[str, ...]
    environment: Mapping[str, str]
    remaining: Callable[[], float]
    baseline: bool | CohortEvidence | None = None


class CohortEvidence(Protocol):
    """Evidence a cohort driver attaches to a completed result."""


@dataclass(frozen=True, kw_only=True)
class CohortResult:
    """Report one cohort run's completion, failure, budget and refusal reason."""

    completed: bool
    failed: bool = False
    over_budget: bool = False
    reason: str | None = None
    error: str | None = None
    evidence: CohortEvidence | None = None


@dataclass(frozen=True)
class MutationSuite:
    """A required test command built by a language driver, with its evidence check."""

    command: tuple[str, ...]
    files: tuple[str, ...]
    failure_exit: int | None = None
    verify: Callable[[RunResult, float], str | None] | None = None


@dataclass(frozen=True, kw_only=True)
class MutationRunner:
    """Supply discovery modes and cohort execution for one language."""

    modes: tuple[str, ...] = ()
    freeze: Callable[[str], bool] | None = None
    required_suite: Callable[[AdapterContext, CheckDef], MutationSuite | None] | None = None
    run_cohort: Callable[[MutationAttempt], CohortResult] | None = None
    test_files: Callable[[AdapterContext, str], list[str]] | None = None
    cohorts: Callable[
        [AdapterContext, list[FunctionShape], list[str], str, Callable[[Path, str], str]],
        tuple[dict[str, tuple[str, ...]], dict[str, tuple[str, ...]]],
    ] | None = None
    required_message: str = ""


def mutation_modes(registry: Mapping[str, Language]) -> tuple[str, ...]:
    """List every discovery mode declared by the registered mutation runners."""
    modes: list[str] = []
    for record in registry.values():
        if record.mutation_runner is not None:
            modes.extend(mode for mode in record.mutation_runner.modes if mode not in modes)
    return tuple(modes)


def source_mutation(
    source: bytes, start: int, end: int, operator: str, replacement: str,
) -> Mutation:
    """Show a native reader's edit in the context of its original source line."""
    first = source.rfind(b"\n", 0, start) + 1
    last = source.find(b"\n", end)
    suffix = source[end:] if last < 0 else source[end:last]
    changed = source[first:start] + replacement.encode("utf-8") + suffix
    return Mutation(operator, source.count(b"\n", 0, start) + 1, start, end, replacement,
                    changed.decode("utf-8").strip())


def language_records(registry: LanguageRegistry) -> Mapping[str, Language]:
    """Give checks that inspect whole language records their concrete type."""
    records = {}
    for name, record in registry.items():
        if not isinstance(record, Language):
            raise TypeError(f"{name}: expected a language record, got {type(record).__name__}")
        records[name] = record
    return records


def driver_lookup[Driver](
    registry: LanguageRegistry, kind: str, select: Callable[[Language], Driver | None],
) -> Callable[[str | None], Driver]:
    """Bind a check's typed lookup to the supplied language records."""
    return partial(driver, language_records(registry), kind, select=select)


def registered_languages(context: AdapterContext, paths: list[str]) -> dict[str, str]:
    """Keep the paths whose language has a registered driver, propagating cached classification errors."""
    if context.graph_cache is not None:
        errors = context.graph_cache.classification_errors
        blocked = errors.keys() & paths
        if blocked:
            raise errors[min(blocked)]
    classified = source_languages(context.root, paths, context.classes)
    return {path: kind for path, kind in classified.items()
            if kind is not None and kind in context.language_drivers}


def suite_drivers(registry: LanguageRegistry) -> dict[str, SuiteDriver]:
    """List the languages that can supply native suite evidence."""
    return {
        name: driver
        for name, record in language_records(registry).items()
        if isinstance(driver := record.capability("suite"), SuiteDriver)
    }


def test_files(context: AdapterContext, language: str | None) -> list[str]:
    """List the inventory files a test-flagged class holds: of LANGUAGE, or of every language when None."""
    paths = sorted(context.test_paths)
    if language is None:
        return paths
    kinds = source_languages(context.root, paths, context.classes)
    return [path for path in paths if kinds[path] == language]


def shape_test_paths(context: AdapterContext) -> frozenset[str]:
    """Take every test-flagged file, whatever its language: which names a test references needs no runner."""
    return context.test_paths
