"""Carry suite evidence shared by language readers and result assembly."""
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TypedDict


@dataclass(frozen=True)
class CoverageEvidence:
    """Carry the combined dataset path and the exact settings used to interpret it."""
    path: Path
    configuration: Path
    settings: str


class EdebugDefinition(TypedDict):
    """Describe one definition instrumented by the ERT child."""
    symbol: str
    file: str
    position: int
    stop_points: int
    reached: int
    visits: list[int]
    entered: bool


type SuiteCoverage = CoverageEvidence | Sequence[EdebugDefinition] | None
