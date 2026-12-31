"""Resolve language measurements from the records supplied by composition."""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Hashable, Iterable, Mapping
from dataclasses import dataclass, field, fields
from functools import partial
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, ClassVar, Generic, Literal, Protocol, TypeVar

from . import comments
from .adapter_core import AdapterContext, LanguageRegistry, language_measurement
from .definition_identity import Definition
from .crap_evidence import CrapDriver
from .file_reads import FileReadDriver
from .files import DynamicEvaluation, MeasurementUnavailableError, SourceLanguage
from .gate_result import ResultField
from .graph_evidence import EdgeDriver
from .launches import InterpreterContract, LaunchDriver
from .lint import DiagnosticDriver, LintSpec
from .policy import CheckDef, JsonValue
from .runner import RunResult, Scratch
from .test_results import SuiteDriver
from .type_check import TypesSpec

if TYPE_CHECKING:
    from . import compat_shims, embedded_programs, names, speculative_generality, swallowed_errors
    from .api_contract import ApiDriver
    from .untyped_interior import Driver as UntypedInteriorDriver


type SourceDriver = Callable[[Path, str], Iterable[Hashable]]
type InterfaceDriver = Callable[[Path, list[str]], frozenset[tuple[str, str]]]
type FormDriver = Callable[[Path, list[str]], list[frozenset[str]]]
type DynamicEvaluations = Callable[[Path, list[str]], list[DynamicEvaluation]]
type _CommentDriver[Row] = comments.CommentDriver[comments.CommentSource, Row]
type _ProgramDriver = Callable[[comments.CommentSource, list[str]], list[int]]
type _ShimDriver = comments.CommentDriver[compat_shims.Source, compat_shims.Finding]
type _GeneralityDriver = Callable[
    [speculative_generality.Source, list[str], speculative_generality.Measurement], None,
]


@dataclass(frozen=True)
class Surface:
    """Locate a use of an external surface in one source module.

    ROLE names the external operation that gives the literal its meaning. LITERAL is None where a
    process launch does not spell out its program.
    """
    COMMAND: ClassVar[str] = "command"
    STATE_PATH: ClassVar[str] = "state path"
    DATA_FORMAT: ClassVar[str] = "data format"
    ROLES: ClassVar[tuple[str, ...]] = (COMMAND, STATE_PATH, DATA_FORMAT)

    path: str
    line: int
    role: str
    literal: str | None
    vector: tuple[str, ...] | None = None

    def __post_init__(self) -> None:
        if self.role not in self.ROLES:
            raise ValueError(f"{self.role!r} is not a surface role, expected one of {', '.join(self.ROLES)}")


type SurfaceDriver = Callable[[Path, list[str]], list[Surface]]
type Suppressions = tuple[list[int], list[tuple[int, str]]]
type SuppressionsReader = Callable[[Path, list[str]], Iterable[tuple[str, Suppressions]]]
type TestDefinitionsDriver = Callable[[Path, str], bool]
type CodeFormsDriver = Callable[[Path, list[str]], dict[str, str]]
type ModulePathsDriver = Callable[[AdapterContext, list[str], set[str]], set[str]]


_FACT: Mapping[str, bool] = MappingProxyType({"fact": True})


@dataclass(frozen=True)
class Language:
    """Register the measurements a source language supports.

    Each field declares one capability, except a field marked _FACT: it describes the language to its
    readers or the profile and measures nothing. A language with sourced tables sees a declared table
    only from the files that source it; in any other one a literal's table may stand anywhere.
    """
    comments: _CommentDriver[comments.Finding] | None
    module_edges: EdgeDriver | None
    crap: CrapDriver | None
    swallowed_errors: _CommentDriver[swallowed_errors.Finding] | None
    compat_shims: _ShimDriver | None = None
    speculative_generality: _GeneralityDriver | None = None
    embedded_programs: _CommentDriver[embedded_programs.SourceText] | None = None
    program_definitions: _ProgramDriver | None = None
    env_surface: EnvironmentDriver | None = None
    test_definitions: TestDefinitionsDriver | None = None
    code_forms: CodeFormsDriver | None = None
    module_paths: ModulePathsDriver | None = None
    launch_contract: InterpreterContract | None = None
    reads_settings: bool = field(default=False, metadata=_FACT)
    definitions: SourceDriver | None = None
    outgoing_edges: SourceDriver | None = None
    environment_reads: SourceDriver | None = None
    variant_shapes: VariantDriver | None = None
    fixed_positions: FixedPositions | None = field(default=None, metadata=_FACT)
    sourced_tables: bool = field(default=False, metadata=_FACT)
    shape_facts: ShapeDriver | None = None
    mutants: MutantDriver | None = None
    mutation_runner: MutationRunner | None = None
    required_mutation_suite: Callable[[AdapterContext, CheckDef], MutationSuite | None] | None = None
    lint: DiagnosticDriver[LintSpec] | None = None
    suite: SuiteDriver | None = None
    names: _CommentDriver[names.Binding] | None = None
    types: DiagnosticDriver[TypesSpec] | None = None
    api_shape: ApiDriver | None = None
    untyped_interior: UntypedInteriorDriver | None = None
    module_initializer: str | None = field(default=None, metadata=_FACT)
    interfaces: InterfaceDriver | None = None
    launches: LaunchDriver | None = None
    forms: FormDriver | None = None
    surfaces: SurfaceDriver | None = None
    file_reads: FileReadDriver | None = None
    suppressions: SuppressionsReader | None = None
    dynamic_evaluations: DynamicEvaluations | None = None
    private_name: Callable[[str], bool] | None = field(default=None, metadata=_FACT)
    sourced_private_name: Callable[[str], bool] | None = field(default=None, metadata=_FACT)
    suite_languages: tuple[str, ...] = field(default=(), metadata=_FACT)
    requires_error_root: bool = field(default=False, kw_only=True, metadata=_FACT)
    profile: bool = field(default=True, kw_only=True, metadata=_FACT)

    @classmethod
    def capabilities(cls) -> tuple[str, ...]:
        """Name every measurement a language can declare a reader for."""
        return tuple(entry.name for entry in fields(cls) if entry.metadata != _FACT)

    def measurement[Reader](self, kind: str) -> Reader | None:
        """Return the reader declared for KIND, refusing a KIND that names no capability."""
        if kind not in (capabilities := self.capabilities()):
            raise ValueError(f"{kind!r} is not a measurement, expected one of {', '.join(capabilities)}")
        reader: Reader | None = getattr(self, kind)
        return reader


class Languages(dict[str, Language]):
    """Hold the language records of a registry that adapters pass on without knowing their type."""

    def __init__(self, registry: LanguageRegistry) -> None:
        records = {}
        for name, record in registry.items():
            if not isinstance(record, Language):
                raise TypeError(f"{name}: expected a language record, got {type(record).__name__}")
            records[name] = record
        super().__init__(records)

    def profiled(self) -> dict[str, Language]:
        """Keep the languages whose files the standard profile judges."""
        return {name: record for name, record in self.items() if record.profile}

    def suites(self) -> dict[str, SuiteDriver]:
        """List the languages that can supply native suite evidence."""
        return {name: record.suite for name, record in self.items() if record.suite is not None}

    def reader[**Args, Result](self, kind: str) -> Callable[[str | None], Callable[Args, Result]]:
        """Bind the lookup of a language's measurement to these records."""
        return partial(language_measurement, self, kind)

    def _public_name_rule(self, language: str) -> tuple[Callable[[str], bool], bool]:
        record = self[language]
        if record.private_name is not None:
            return record.private_name, False
        if record.sourced_tables and record.sourced_private_name is not None:
            return record.sourced_private_name, True
        raise MeasurementUnavailableError(f"{language}: public names not measured")

    def public_names(self, language: str) -> Callable[[ShapeSources], dict[tuple[str, str, str], str]]:
        """Bind the reader that maps a language's public names, keyed with owner and namespace, to files."""
        shape_facts: ShapeDriver = language_measurement(self, "shape_facts", language)
        private_name, by_file = self._public_name_rule(language)
        return lambda sources: {
            key: path for path, index in shape_facts(sources).items()
            for key in (
                index.sourced_public_names(path, private_name, SourceLanguage(language))
                if by_file else index.public_names(path, private_name, SourceLanguage(language))
            )
        }


@dataclass(frozen=True)
class EnvironmentFinding:
    """Locate an environment read, write or computed access for policy comparison."""
    name: str | None
    path: str
    line: int
    access: str
    signature: str | None = field(default=None, compare=False, repr=False)
    read: bool = field(default=True, compare=False, repr=False)
    child: bool = field(default=False, compare=False, repr=False)

    def report(self) -> dict[str, str | int | None]:
        """Export the access kind, variable spelling and source coordinates."""
        return {
            ResultField.NAME: self.name, ResultField.PATH: self.path, ResultField.LINE: self.line,
            "access": self.access,
        }


type EnvironmentDriver = Callable[
    [Path, list[str]], tuple[list[EnvironmentFinding], list[str]],
]


@dataclass(frozen=True)
class Owner:
    """Retain the source span and literal vocabulary of a dispatch function or a declared table."""
    path: str
    name: str
    start_line: int
    end_line: int
    literals: frozenset[str]
    table: bool = field(default=False, kw_only=True)

    @property
    def kind(self) -> str:
        """Say in a report what declares the vocabulary."""
        return "table" if self.table else "function"


@dataclass(frozen=True)
class _Trial:
    """Identify sequential alternatives that probe the same input format within an owner."""
    owner: Owner
    first: str
    second: str
    argument: str


@dataclass(frozen=True)
class _LiteralUse:
    """Locate a literal used outside an expression that declares it."""
    path: str
    line: int
    literal: str
    callee: tuple[str, ...]


@dataclass(frozen=True)
class VariantShapes:
    """Collect vocabulary declarations, external uses, variant tables, and format-probing trials.

    READERS holds the names read directly in the body of each callable, by its file and name.
    DEFINITIONS holds the first and last line of each callable, by its file and name.
    LOOKUPS holds the file, table name and row field of each call of a value looked up in a table.
    """

    @dataclass(frozen=True)
    class Table:
        """Locate a declared table and the callables its rows name.

        Each entry holds the field of the row that names the callable, or none when the callable is the
        whole row, then the row's key and the callable's name.
        """
        path: str
        name: str
        start_line: int
        end_line: int
        entries: tuple[tuple[str | None, str, tuple[str, ...]], ...]

    @dataclass(frozen=True)
    class Reference:
        """Locate a name read in executable code and the definition whose body reads it, if any."""
        path: str
        line: int
        name: tuple[str, ...]
        owner: str
        called: bool = field(kw_only=True)

    owners: list[Owner] = field(default_factory=list)
    trials: list[_Trial] = field(default_factory=list)
    uses: list[_LiteralUse] = field(default_factory=list)
    not_measured: set[tuple[str, int, str]] = field(default_factory=set)
    readers: dict[tuple[str, str], frozenset[tuple[str, ...]]] = field(default_factory=dict)
    labels: dict[str, str] = field(default_factory=dict)
    definitions: dict[tuple[str, str], tuple[int, int]] = field(default_factory=dict)
    class_definitions: set[tuple[str, str]] = field(default_factory=set)
    tables: list[Table] = field(default_factory=list)
    references: list[Reference] = field(default_factory=list)
    lookups: set[tuple[str, tuple[str, ...], str | None]] = field(default_factory=set)

    @staticmethod
    def vocabulary(values: Iterable[str]) -> frozenset[str]:
        """Keep the values that can name a variant: at least two characters, one of them a letter."""
        return frozenset(value for value in values if len(value) >= 2 and any(map(str.isalpha, value)))

    def label(self, value: str) -> str:
        """Name VALUE as the literal or member spelling that callers read."""
        return self.labels.get(value, value)

    def add_owner(self, owner: Owner) -> None:
        """Record the span of a function, and OWNER itself when it declares any vocabulary."""
        if not owner.table:
            self.definitions[owner.path, owner.name] = (owner.start_line, owner.end_line)
        if owner.literals:
            self.owners.append(owner)

    def add_trial(self, owner: Owner, first: str, second: str, argument: str) -> None:
        """Record that OWNER tries one reader and then another on the same argument."""
        self.trials.append(_Trial(owner, first, second, argument))

    def add_use(self, path: str, line: int, literal: str, callee: tuple[str, ...]) -> None:
        """Record a vocabulary literal used in an operand or an argument of CALLEE."""
        if self.vocabulary((self.label(literal),)):
            self.uses.append(_LiteralUse(path, line, literal, callee))

    def unresolved_lookup(self, path: str, line: int, *, other_file: bool) -> None:
        """Locate a selection whose mapping cannot be traced across a scope boundary."""
        boundary = "file" if other_file else "function"
        self.not_measured.add((path, line, f"lookup in another {boundary} is not measured"))

    class Paths(list[str]):
        """Selected files and the repository context for resolving their imports."""

        def __init__(self, context: AdapterContext, paths: list[str]) -> None:
            super().__init__(paths)
            self.root = context.root
            self.python_import_roots = context.config.python_import_roots

    def read(
        self, context: AdapterContext, paths: list[str], reader: VariantDriver, language: Language,
    ) -> None:
        """Collect a language's evidence using its declared fixed positions."""
        positions: FixedPositions = defaultdict(frozenset, language.fixed_positions or {})
        other = reader(context.root, self.Paths(context, paths), positions)
        self.owners.extend(other.owners)
        self.trials.extend(other.trials)
        self.uses.extend(other.uses)
        self.not_measured.update(other.not_measured)
        self.readers.update(other.readers)
        self.labels.update(other.labels)
        self.definitions.update(other.definitions)
        self.class_definitions.update(other.class_definitions)
        self.tables.extend(other.tables)
        self.references.extend(other.references)
        self.lookups.update(other.lookups)


type FixedPositions = Mapping[str, frozenset[str]]
type VariantDriver = Callable[[Path, VariantShapes.Paths, FixedPositions], VariantShapes]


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

    @property
    def decision_statements(self) -> tuple[tuple[str, ...], ...]:
        """Normalize each whole statement that holds a decision for moved-code comparison."""
        ...


@dataclass(frozen=True)
class NativeFunction(Definition):
    """Retain function spans and normalized tokens from a non-Python reader."""
    end_line: int
    cc: int
    definition: str
    tokens: tuple[str, ...]
    wrapper: Wrapper | None = None
    is_method: bool = False
    namespace: str = field(kw_only=True)
    binding_scope: str | None = ""
    decision_statements: tuple[tuple[str, ...], ...] = field(kw_only=True)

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


_EVERY_NAMESPACE = "both"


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
    namespace: str = field(kw_only=True)

    @classmethod
    def from_string(cls, name: str, path: str, line: int, definition: str) -> CallSite:
        """Record a string that spells the NAME of a definition, in whatever namespace it binds."""
        return cls(name, name, path, line, None, definition=definition, namespace=_EVERY_NAMESPACE)

    def reaches(self, namespace: str) -> bool:
        """Tell whether the use can name a definition that binds in NAMESPACE."""
        return self.namespace in (_EVERY_NAMESPACE, namespace)

    @property
    def reaches_callable(self) -> bool:
        """Tell whether the use can name a callable of its language."""
        return any(self.reaches(language.call_namespace) for language in SourceLanguage)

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

    Value definitions carry scopes and names. Origins hold the file and name of each definition that
    the file's uses resolve to, or None in a language whose names are global.
    """
    functions: tuple[_ShapeFunction, ...]
    calls: tuple[CallSite, ...]
    tests: frozenset[str]
    is_test: bool = False
    references: tuple[CallSite, ...] = ()
    strings: tuple[tuple[str, int], ...] = ()
    module_names: frozenset[str] = frozenset()
    values: tuple[tuple[str, str], ...] = ()
    origins: frozenset[tuple[str, str]] | None = None
    unreachable: tuple[int, ...] | None = None
    literal_words: tuple[tuple[str, int], ...] = ()

    def bindings(self, namespaces: SourceLanguage) -> set[tuple[str, str, str]]:
        """Name each definition outside a function body by its namespace, scope and name."""
        return {(namespaces.value_namespace, scope, name) for scope, name in self.values} | {
            (namespaces.call_namespace, scope, function.final_name) for function in self.functions
            if (scope := function.binding_scope) is not None
        }

    def public_names(
        self, path: str, private: Callable[[str], bool], namespaces: SourceLanguage,
    ) -> set[tuple[str, str, str]]:
        """Key each public binding by PATH, or "" where names are global, its namespace and scoped name."""
        owner = "" if self.origins is None else path
        return {
            (owner, namespace, f"{scope}{name}") for namespace, scope, name in self.bindings(namespaces)
            if not any(map(private, f"{scope}{name}".split(".")))
        }

    def sourced_public_names(
        self, path: str, private: Callable[[str], bool], namespaces: SourceLanguage,
    ) -> set[tuple[str, str, str]]:
        """Key each public binding in a sourced file by PATH, its namespace and full name."""
        return {
            (path, namespace, f"{scope}{name}") for namespace, scope, name in self.bindings(namespaces)
            if not private(f"{scope}{name}")
        }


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
    python_import_roots: tuple[str, ...] = field(kw_only=True)
    suites: frozenset[str] = frozenset()
    history: Literal["definitions", "calls"] | None = field(default=None, kw_only=True)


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

    @classmethod
    def of_source(cls, source: bytes, start: int, end: int, operator: str, replacement: str) -> Mutation:
        """Show a native reader's edit in the context of its original source line."""
        first = source.rfind(b"\n", 0, start) + 1
        last = source.find(b"\n", end)
        suffix = source[end:] if last < 0 else source[end:last]
        changed = source[first:start] + replacement.encode("utf-8") + suffix
        return cls(operator, source.count(b"\n", 0, start) + 1, start, end, replacement,
                   changed.decode("utf-8").strip())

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


type MutantDriver = Callable[[FunctionShape, bytes], Mutants]


@dataclass(frozen=True, kw_only=True)
class MutationAttempt:
    """Supply one original or mutant cohort run inside a mutation copy."""

    function: FunctionShape | None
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
    leftovers: list[Scratch.RunLeftover] = field(default_factory=list)
    baseline: CohortResult | None = None


class _CohortEvidence(Protocol):
    """Evidence a cohort driver attaches to a completed result."""


@dataclass(frozen=True, kw_only=True)
class CohortResult:
    """Report one cohort run's completion, failure, budget and refusal reason."""

    completed: bool
    failed: bool = False
    over_budget: bool = False
    unavailable: bool = False
    reason: str | None = None
    error: str | None = None
    evidence: _CohortEvidence | None = None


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
    discovery_mode: Callable[[list[CheckDef]], str] | None = None
    freeze: Callable[[str], bool] | None = None
    run_cohort: Callable[[MutationAttempt], CohortResult] | None = None
    run_file: Callable[[MutationAttempt], CohortResult] | None = None
    combine_baseline: Callable[
        [Mapping[str, JsonValue], tuple[str, ...]], CohortResult,
    ] | None = None
    encode_baseline: Callable[[CohortResult], JsonValue] | None = None
    test_files: Callable[[AdapterContext, str], list[str]] | None = None
    cohorts: Callable[
        [AdapterContext, list[FunctionShape], list[str], str, Callable[[Path, str], str]],
        tuple[dict[str, tuple[str, ...]], dict[str, tuple[str, ...]]],
    ] | None = None
    required_message: str = ""
