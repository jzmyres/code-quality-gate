"""Resolve language measurements from the records supplied by composition."""
from __future__ import annotations

from collections.abc import Callable, Hashable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Generic, Protocol, TypeVar

from . import comments
from .comments import MAKE as MAKE, TOML as TOML, comment_language as comment_language
from .files import MeasurementUnavailableError
from .graph_evidence import EdgeDriver
from .lint import DiagnosticDriver, LintSpec
from .policy import AdapterName
from .type_check import TypesSpec

if TYPE_CHECKING:
    from . import compat_shims, domain_model, names, speculative_generality, swallowed_errors
    from .env_surface import Finding as EnvironmentFinding


PYTHON = "python"
LISP = "lisp"
BASH = "bash"


@dataclass(frozen=True)
class SuiteDriver:
    adapter: str
    probe: Callable[[Path, object, Path, dict[str, str] | None], object]


type SourceDriver = Callable[[Path, str], Iterable[Hashable]]
type _CommentDriver[Row] = comments.CommentDriver[comments.CommentSource, Row]
type _ShimDriver = comments.CommentDriver[compat_shims.Source, compat_shims.Finding]
type _GeneralityDriver = Callable[
    [speculative_generality.Source, list[str], speculative_generality.Measurement], None,
]


@dataclass(frozen=True)
class Language:
    comments: _CommentDriver[comments.Finding] | None
    module_edges: EdgeDriver | None
    crap: Callable[..., object] | None
    suite_translation: Callable[..., object] | None
    swallowed_errors: _CommentDriver[swallowed_errors.Finding] | None
    compat_shims: _ShimDriver | None = None
    speculative_generality: _GeneralityDriver | None = None
    env_surface: EnvironmentDriver | None = None
    domain_model: _CommentDriver[domain_model.Signature] | None = None
    definitions: SourceDriver | None = None
    outgoing_edges: SourceDriver | None = None
    environment_reads: SourceDriver | None = None
    variant_shapes: Callable[[Path, list[str]], VariantShapes] | None = None
    shape_facts: ShapeDriver | None = None
    lint: DiagnosticDriver[LintSpec] | None = None
    suite: SuiteDriver | None = None
    names: _CommentDriver[names.Binding] | None = None
    types: DiagnosticDriver[TypesSpec] | None = None


type EnvironmentDriver = Callable[
    [Path, list[str], comments.ShellCommentParser], tuple[list[EnvironmentFinding], list[str]],
]


_MEASUREMENT_LABELS = {
    "crap": "CRAP",
    AdapterName.COMPAT_SHIMS: "compatibility shims",
    AdapterName.ENV_SURFACE: "environment access",
}


def _unavailable(kind: str, language: str | None) -> MeasurementUnavailableError:
    name = language or "unknown language"
    label = _MEASUREMENT_LABELS.get(kind, kind.replace("_", " "))
    return MeasurementUnavailableError(f"{name}: {label} not measured")


def measurement(
    registry: Mapping[str, Language], kind: str, language: str | None,
) -> Callable[..., object]:
    record = registry.get(language) if language is not None else None
    driver: object = getattr(record, kind, None)
    if not callable(driver):
        raise _unavailable(kind, language)
    return driver


def driver[Driver](
    registry: Mapping[str, Language], kind: str, language: str | None,
    select: Callable[[Language], Driver | None],
) -> Driver:
    record = registry.get(language) if language is not None else None
    if record is not None and (selected := select(record)) is not None:
        return selected
    raise _unavailable(kind, language)


KIND_FUNCTION = "function"
KIND_TABLE = "table"


@dataclass(frozen=True)
class Owner:
    path: str
    name: str
    kind: str
    start_line: int
    end_line: int
    literals: frozenset[str]


@dataclass(frozen=True)
class Trial:
    owner: Owner
    first: str
    second: str
    argument: str


@dataclass(frozen=True)
class VariantShapes:
    owners: list[Owner]
    trials: tuple[Trial, ...] = ()


def has_letter(value: str) -> bool:
    return any(char.isalpha() for char in value)


class FunctionShape(Protocol):
    @property
    def identity(self) -> str:
        ...

    @property
    def path(self) -> str:
        ...

    @property
    def name(self) -> str:
        ...

    @property
    def start_line(self) -> int:
        ...

    @property
    def end_line(self) -> int:
        ...

    @property
    def cc(self) -> int:
        ...

    @property
    def final_name(self) -> str:
        ...

    @property
    def is_method(self) -> bool:
        ...


    @property
    def signature_line(self) -> int:
        ...

    @property
    def definition(self) -> str:
        ...

    @property
    def wrapper(self) -> Wrapper | None:
        ...

    @property
    def tokens(self) -> tuple[str, ...]:
        ...


@dataclass(frozen=True)
class NativeFunction:
    path: str
    name: str
    start_line: int
    end_line: int
    cc: int
    definition: str
    tokens: tuple[str, ...]
    wrapper: Wrapper | None = None
    is_method: bool = False

    @property
    def identity(self) -> str:
        return f"{self.path}:{self.name}"

    @property
    def final_name(self) -> str:
        return self.name

    @property
    def signature_line(self) -> int:
        return self.start_line


@dataclass(frozen=True)
class CallSite:
    name: str
    target: str
    path: str
    line: int
    caller: str | None


_ShapeFunction = TypeVar("_ShapeFunction", bound=FunctionShape, covariant=True)


@dataclass(frozen=True)
class FileIndex(Generic[_ShapeFunction]):
    functions: tuple[_ShapeFunction, ...]
    calls: tuple[CallSite, ...]
    tests: frozenset[str]
    is_test: bool = False


@dataclass(frozen=True)
class Wrapper:
    callee: str
    forwarded: tuple[str, ...]
    constants: int


@dataclass(frozen=True)
class ElispCrapSpec:
    """Emacs Lisp coverage and function shape use the same decision rules."""

    requires: str
    decision_rules: dict[str, tuple[str, ...]]


type ShapeDriver = Callable[
    [Path, Mapping[str, bytes | None], frozenset[str], ElispCrapSpec | None],
    dict[str, FileIndex[FunctionShape]],
]


def _is_test_path(relative: str) -> bool:
    parts = PurePosixPath(relative).parts
    if "tests" in parts:
        return True
    name = parts[-1] if parts else relative
    return name.startswith("test_") or name.endswith("_test.py")



def is_native_test_path(path: str, suites: frozenset[str]) -> bool:
    return path in suites or _is_test_path(path) or path.endswith(("-test.el", "-tests.el", "_test.sh"))
