"""Dependency evidence shared by the gate and the module graph readers."""
from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from operator import itemgetter
from pathlib import Path
from typing import Final, NotRequired, TypedDict

from .json_input import JsonObject
from .policy import DEFAULT_PYTHON_IMPORT_ROOTS, GateError, RawTable


type EdgeRow = dict[str, str | int | list[str]]


@dataclass(frozen=True, order=True)
class Edge:
    """Locate a statically resolved dependency between two source paths."""
    source: str
    target: str
    line: int
    kind: str = "import"
    target_line: int | None = field(default=None, kw_only=True, compare=False)
    via: tuple[str, ...] = field(default=(), kw_only=True, compare=False)

    def to_json(self) -> EdgeRow:
        """Expose the resolved target, dependency kind and source location to graph consumers."""
        row: EdgeRow = {
            "source": self.source, "target": self.target, "line": self.line, "kind": self.kind,
        }
        if self.target_line is not None:
            row["target_line"] = self.target_line
        if self.via:
            row["via"] = list(self.via)
        return row


class LocatedDiagnostic(TypedDict):
    """Locate a dependency reader diagnostic in the original source."""

    file: str
    line: int
    message: str


class UnresolvedDiagnostic(LocatedDiagnostic):
    """Retain the lookup operand and why it could not be resolved."""

    kind: str
    operand: str | None
    reason: str


READER_STAGE_FIELD: Final = "stage"


class ReaderRefusal(LocatedDiagnostic):
    """Identify the graph reader stage that could not complete."""

    kind: str
    stage: str


class Provider(TypedDict):
    """Record the feature made available at one source location."""

    file: str
    line: int
    feature: str


type ReaderDiagnostic = UnresolvedDiagnostic | ReaderRefusal

_LOCATED_ORDER = itemgetter("file", "line")
GRAPH_MODULES_FIELD: Final = "modules"
GRAPH_EDGES_FIELD: Final = "edges"


class _DependencyReport(TypedDict):
    """Serialize graph extraction evidence, including partial reader results."""

    unresolved: list[UnresolvedDiagnostic]
    reader_refusals: list[ReaderDiagnostic]
    providers: list[Provider]
    python_import_roots: list[str]
    outside_extractor: NotRequired[list[LocatedDiagnostic]]
    modules: NotRequired[list[str]]
    edges: NotRequired[list[EdgeRow]]


def _outside_diagnostics(rows: list[ReaderDiagnostic]) -> list[LocatedDiagnostic]:
    return [
        LocatedDiagnostic(file=row["file"], line=row["line"], message=row["message"])
        for row in sorted(rows, key=_LOCATED_ORDER)
    ]


@dataclass(frozen=True)
class FunctionSite:
    """Locate a named function call or definition in a measured file."""
    path: str
    line: int
    name: str


@dataclass
class FunctionEvidence:
    """Keep calls and definitions from one language's static reader."""
    calls: list[FunctionSite] = field(default_factory=list)
    definitions: list[FunctionSite] = field(default_factory=list)


@dataclass
class DependencyEvidence:
    """Accumulate providers and unresolved references while dependency extraction is in progress."""
    unresolved: list[UnresolvedDiagnostic] = field(default_factory=list)
    reader_refusals: list[ReaderDiagnostic] = field(default_factory=list)
    providers: list[Provider] = field(default_factory=list)
    python_import_roots: tuple[str, ...] = DEFAULT_PYTHON_IMPORT_ROOTS
    functions: dict[str, FunctionEvidence] = field(default_factory=dict)

    def diagnostics(self) -> list[LocatedDiagnostic]:
        """Render unresolved dependencies and reader refusals as human-readable messages."""
        return _outside_diagnostics([*self.unresolved, *self.reader_refusals])

    def report(self) -> _DependencyReport:
        """Serialize source resolution facts that remain available after incomplete extraction."""
        roots = (
            list(self.python_import_roots) if self.python_import_roots != DEFAULT_PYTHON_IMPORT_ROOTS else []
        )
        report = _DependencyReport(
            unresolved=[row.copy() for row in sorted(self.unresolved, key=_LOCATED_ORDER)],
            reader_refusals=[row.copy() for row in self.reader_refusals],
            providers=[row.copy() for row in self.providers],
            python_import_roots=roots,
        )
        outside = self.diagnostics()
        if outside:
            report["outside_extractor"] = outside
        return report


@dataclass(frozen=True)
class Extraction:
    """Extracted evidence in occurrence order, before report and finding projections."""

    modules: list[str]
    edges: list[Edge]
    evidence: DependencyEvidence

    def report(self) -> _DependencyReport:
        """Combine resolved source edges and unresolved reader evidence for a graph result."""
        return {
            GRAPH_MODULES_FIELD: self.modules.copy(),
            GRAPH_EDGES_FIELD: [edge.to_json() for edge in sorted(self.edges)],
            **self.evidence.report(),
        }


GraphKey = tuple[tuple[tuple[str, str], ...], tuple[str, ...]]


@dataclass(frozen=True)
class GraphSource:
    """Supply classified paths, module ownership and the allowed workspace for a language reader."""
    root: Path
    modules: list[str]
    paths: dict[str, str]
    evidence: DependencyEvidence
    parse_shell: Callable[[bytes, str], JsonObject] | None
    evidence_dir: Path | None
    budget: int


ElispGraphRows = dict[str, list[RawTable]]
EdgeDriver = Callable[[GraphSource, list[str], ElispGraphRows | None], Iterable[Edge]]


@dataclass
class GraphCache:
    """Keep graph work reusable while the candidate source snapshot remains unchanged."""
    completed: dict[GraphKey, Extraction] = field(default_factory=dict)
    diagnosed: set[int] = field(default_factory=set)
    classification_errors: dict[str, GateError] = field(default_factory=dict)

    def clear(self) -> None:
        """Discard cached graph measurements when a check may have mutated their inputs."""
        self.completed.clear()
        self.diagnosed.clear()


class AlwaysAffectedImport(TypedDict):
    """Locate an import whose dependencies the preflight could not resolve."""

    file: str
    line: int
    reason: str


class PreflightAffected(TypedDict):
    """Report the changed files, transitive dependents and owning test files."""
    changed: list[str]
    dependent: list[str]
    owning_tests: list[str]
    always_affected: list[AlwaysAffectedImport]
    graph_evaluated: bool


@dataclass(frozen=True)
class AffectedScope:
    """Hold the computed changed files, transitive dependents, owning tests and widening state."""

    changed: tuple[str, ...]
    dependent: tuple[str, ...]
    owning_tests: tuple[str, ...]
    always_affected: tuple[AlwaysAffectedImport, ...] = ()
    graph_evaluated: bool = True
    widened: bool = False
    widened_reason: str | None = None
    mapped_tests: tuple[str, ...] = ()
    map_used: bool = False
    suite_widened_reason: str | None = None
    suite_not_covered_reason: str | None = None

    def affected_files(self) -> tuple[str, ...]:
        """Return every path in the preflight selection in sorted order."""
        always = {item["file"] for item in self.always_affected}
        return tuple(sorted(always.union(self.changed, self.dependent, self.owning_tests)))

    def to_json(self) -> PreflightAffected:
        """Serialize affected paths and located diagnostics for the preflight result section."""
        return PreflightAffected(
            changed=list(self.changed),
            dependent=list(self.dependent),
            owning_tests=list(self.owning_tests),
            always_affected=list(self.always_affected),
            graph_evaluated=self.graph_evaluated,
        )
