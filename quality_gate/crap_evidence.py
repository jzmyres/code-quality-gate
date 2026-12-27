"""Carry the CRAP facts a language supplies and the evidence metadata of its driver."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace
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
    unmeasured_files: tuple[CrapUnmeasured, ...] = ()
    failures: tuple[str, ...] = ()
    excluded_lines: dict[str, tuple[int, ...]] | None = None

    def complete(self, context: AdapterContext, driver: CrapDriver, selected: list[str]) -> CrapFacts:
        """Add only files that still need measurement against the combined coverage."""
        covered = {row.path for row in self.records}
        remaining = [path for path in selected if path not in covered]
        if not remaining:
            return self
        fresh = driver.measure(context, remaining)
        if self.excluded_lines is not None:
            assert fresh.excluded_lines is not None
            fresh.excluded_lines.update(self.excluded_lines)
        return replace(fresh, records=self.records + fresh.records)


@dataclass(frozen=True)
class CrapDriver:
    """Register a language's CRAP facts provider and its evidence metadata."""
    measure: Callable[[AdapterContext, list[str]], CrapFacts]
    check_id: str
    metric_version: str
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
