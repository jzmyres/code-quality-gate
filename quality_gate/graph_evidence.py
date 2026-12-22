"""Dependency evidence shared by the gate and the module graph readers."""
from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from enum import StrEnum
from operator import itemgetter
from pathlib import Path
from typing import ClassVar, Final, NamedTuple, NotRequired, TypedDict

from .json_input import JsonObject
from .policy import Config, GateError


type EdgeRow = dict[str, str | int | list[str]]


@dataclass(frozen=True, order=True)
class Edge:
    """Locate a statically resolved dependency between two source paths."""
    LAUNCH: ClassVar[str] = "launch"
    source: str
    target: str
    line: int
    kind: str = "import"
    target_line: int | None = field(default=None, kw_only=True, compare=False)
    via: tuple[str, ...] = field(default=(), kw_only=True, compare=False)
    uses_names: bool = field(default=True, kw_only=True, compare=False)

    @property
    def runs_program(self) -> bool:
        """Tell a run of the target as a program from an import, a source or a load of its names."""
        return self.kind == "execute" or not self.uses_names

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


class _LocatedDiagnostic(TypedDict):
    """Locate a dependency reader diagnostic in the original source."""

    file: str
    line: int
    message: str


class UnresolvedDiagnostic(_LocatedDiagnostic):
    """Retain the lookup operand and why it could not be resolved."""

    kind: str
    operand: str | None
    reason: str
    possible_targets: list[str]
    extraction_finding: NotRequired[bool]
    uses_names: NotRequired[bool]


class ReaderRefusal(_LocatedDiagnostic):
    """Identify the graph reader stage that could not complete."""

    kind: str
    stage: str


class SourceReadError(GateError, ValueError):
    """A reader failure attributable to one source file."""

    def __init__(self, message: str, *, line: int = 1, stage: str = "reader") -> None:
        super().__init__(message)
        self.line = line
        self.stage = stage

    def refusal(self, source: str) -> ReaderRefusal:
        """Record this failure at the source location available to the reader."""
        return ReaderRefusal(
            file=source, line=self.line, kind="reader-error", stage=self.stage, message=str(self),
        )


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
    reader_refusals: list[ReaderRefusal]
    providers: list[Provider]
    python_import_roots: list[str]
    outside_extractor: NotRequired[list[_LocatedDiagnostic]]
    modules: NotRequired[list[str]]
    edges: NotRequired[list[EdgeRow]]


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


class ImportBinding(NamedTuple):
    """Relate a source name to its resolved module and optional member."""

    source: str
    target: str
    local: tuple[str, ...]
    member: tuple[str, ...]


@dataclass
class DependencyEvidence:
    """Accumulate providers and unresolved references while dependency extraction is in progress."""
    unresolved: list[UnresolvedDiagnostic] = field(default_factory=list)
    reader_refusals: list[ReaderRefusal] = field(default_factory=list)
    providers: list[Provider] = field(default_factory=list)
    python_import_roots: tuple[str, ...] = Config.python_import_roots
    functions: dict[str, FunctionEvidence] = field(default_factory=dict)
    bindings: list[ImportBinding] = field(default_factory=list)

    def diagnostics(self) -> list[ReaderDiagnostic]:
        """Order unresolved dependencies and reader refusals by source location."""
        return sorted([*self.unresolved, *self.reader_refusals], key=_LOCATED_ORDER)

    def unresolved_loads(self) -> list[UnresolvedDiagnostic]:
        """Keep the references that can hide an import or a load, leaving out process launches."""
        return [row for row in self.unresolved if row["kind"] != Edge.LAUNCH]

    def _outside_extractor(self) -> list[_LocatedDiagnostic]:
        """Project each diagnostic to the located fields the report publishes."""
        return [
            _LocatedDiagnostic(file=row["file"], line=row["line"], message=row["message"])
            for row in self.diagnostics()
        ]

    def report(self) -> _DependencyReport:
        """Serialize source resolution facts that remain available after incomplete extraction."""
        roots = (
            list(self.python_import_roots) if self.python_import_roots != Config.python_import_roots else []
        )
        unresolved = []
        for row in sorted(self.unresolved, key=_LOCATED_ORDER):
            public = row.copy()
            public.pop("uses_names", None)
            unresolved.append(public)
        report = _DependencyReport(
            unresolved=unresolved,
            reader_refusals=[row.copy() for row in self.reader_refusals],
            providers=[row.copy() for row in self.providers],
            python_import_roots=roots,
        )
        outside = self._outside_extractor()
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


class Direction(StrEnum):
    """Choose the dependency direction a traversal follows."""

    FORWARD = "forward"
    REVERSE = "reverse"


class DependencyGraph:
    """Index the edges between the files a decision considers, to traverse them in its own direction."""

    def __init__(self, edges: Iterable[Edge]) -> None:
        outgoing: dict[str, set[str]] = {}
        incoming: dict[str, set[str]] = {}
        for edge in edges:
            outgoing.setdefault(edge.source, set()).add(edge.target)
            incoming.setdefault(edge.target, set()).add(edge.source)
        self._directions: dict[Direction, dict[str, set[str]]] = {
            Direction.FORWARD: outgoing,
            Direction.REVERSE: incoming,
        }

    def reachable(self, starts: Iterable[str], direction: Direction) -> set[str]:
        """Return every starting path and each path its edges reach in direction."""
        adjacency = self._directions[direction]
        reached = set(starts)
        pending = list(reached)
        while pending:
            new = adjacency.get(pending.pop(), set()) - reached
            reached.update(new)
            pending.extend(new)
        return reached


GraphKey = tuple[tuple[tuple[str, str], ...], tuple[str, ...]]


@dataclass(frozen=True)
class GraphSource:
    """Supply classified paths, module ownership and the allowed workspace for a language reader."""
    root: Path
    modules: list[str]
    paths: dict[str, str]
    evidence: DependencyEvidence
    evidence_dir: Path | None
    budget: int


ElispGraphRows = dict[str, list[JsonObject]]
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
