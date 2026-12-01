"""Dependency evidence shared by the gate and the module graph readers."""
from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from operator import itemgetter
from pathlib import Path

from .policy import GateError


@dataclass(frozen=True, order=True)
class Edge:
    source: str
    target: str
    line: int
    kind: str = "import"

    def to_json(self) -> dict[str, str | int]:
        return {"source": self.source, "target": self.target, "line": self.line, "kind": self.kind}


_LOCATED_ORDER = itemgetter("file", "line")


def _outside_diagnostics(rows: list[dict[str, object]]) -> list[dict[str, object]]:
    return [
        {key: row[key] for key in ("file", "line", "message")}
        for row in sorted(rows, key=_LOCATED_ORDER)
    ]


@dataclass
class DependencyEvidence:
    unresolved: list[dict[str, object]] = field(default_factory=list)
    reader_refusals: list[dict[str, object]] = field(default_factory=list)
    providers: list[dict[str, object]] = field(default_factory=list)
    python_import_roots: tuple[str, ...] = (".",)

    def diagnostics(self) -> list[dict[str, object]]:
        return _outside_diagnostics([*self.unresolved, *self.reader_refusals])

    def report(self) -> dict[str, object]:
        roots = list(self.python_import_roots) if self.python_import_roots != (".",) else []
        report: dict[str, object] = {
            "unresolved": [row.copy() for row in sorted(self.unresolved, key=_LOCATED_ORDER)],
            "reader_refusals": [row.copy() for row in self.reader_refusals],
            "providers": [row.copy() for row in self.providers],
            "python_import_roots": roots,
        }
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

    def report(self) -> dict[str, object]:
        return {
            "modules": self.modules.copy(),
            "edges": [edge.to_json() for edge in sorted(self.edges)],
            **self.evidence.report(),
        }


GraphKey = tuple[tuple[tuple[str, str], ...], tuple[str, ...]]


@dataclass(frozen=True)
class GraphSource:
    root: Path
    modules: list[str]
    paths: dict[str, str]
    evidence: DependencyEvidence
    parse_shell: Callable[[bytes, str], dict[str, object]] | None
    evidence_dir: Path | None
    budget: int


ElispGraphRows = dict[str, list[dict[str, object]]]
EdgeDriver = Callable[[GraphSource, list[str], ElispGraphRows | None], Iterable[Edge]]


@dataclass
class GraphCache:
    completed: dict[GraphKey, Extraction] = field(default_factory=dict)
    diagnosed: set[int] = field(default_factory=set)
    classification_errors: dict[str, GateError] = field(default_factory=dict)

    def clear(self) -> None:
        self.completed.clear()
        self.diagnosed.clear()
