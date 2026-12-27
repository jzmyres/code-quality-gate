"""Carry suite evidence shared by language readers and result assembly."""
from __future__ import annotations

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


class PhaseTiming(TypedDict):
    """CPU and elapsed time for an invoked test phase."""

    cpu_seconds: float
    wall_seconds: float
    waited_child_cpu_seconds: float
