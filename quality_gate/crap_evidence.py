"""Carry the CRAP facts a language supplies and the evidence metadata of its driver."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Final

from .adapter_core import AdapterContext, Measurement
from .policy import UnsupportedError
from .runner import Diagnostics, ExecutionOutcome

STATEMENTS: Final = "statements"
EXECUTED: Final = "executed"
POINTS: Final = "points"
HITS: Final = "hits"
EXCLUDED_LINES: Final = "excluded_lines"


@dataclass(frozen=True)
class CrapUnmeasured:
    """Name a file a language could not measure and why."""
    path: str
    reason: str


@dataclass(frozen=True)
class CrapFacts:
    """Carry the function measurements and unmeasured-file reasons a language supplies."""
    records: list[Measurement]
    unmeasured_files: tuple[CrapUnmeasured, ...] | None = None
    failures: tuple[str, ...] = ()
    excluded_lines: dict[str, tuple[int, ...]] | None = None


@dataclass(frozen=True)
class CrapDriver:
    """Register a language's CRAP facts provider and its evidence metadata."""
    measure: Callable[[AdapterContext, list[str]], CrapFacts]
    metric_version: str
    probe: Callable[[AdapterContext], None] | None = None
    can_skip_empty_selection: Callable[[AdapterContext], bool] | None = None
    provides_suite_coverage: bool = False
    declaration_evidence: str | None = None


class CrapUnavailableError(UnsupportedError):
    """Report why a language cannot measure; the shared check chooses the verdict."""
    def __init__(
        self, reason: str, *, execution: str = ExecutionOutcome.COMPLETED,
        diagnostics: Diagnostics | None = None,
    ) -> None:
        super().__init__(reason)
        self.execution = execution
        self.diagnostics = diagnostics
