"""Evaluate protected burn-down order independently of candidate improvements."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, timezone
from collections.abc import Callable
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path

    from .policy import CheckDef, Config, Stage
    from .ratchet import BaselineEntry


TARGET_TRAILER = "Quality-Gate-Stage"


def today() -> date:
    return datetime.now(timezone.utc).date()


def entry_has_debt(entry: BaselineEntry, threshold: float | None) -> bool:
    return entry.direction == "max" and threshold is not None and entry.bound > threshold


def excluded_entries(config: Config, day: date) -> set[tuple[str, str]]:
    return {
        (item.check, item.subject)
        for item in config.stage_exceptions if day <= item.expires
    }


def staged(config: Config, identifier: str) -> bool:
    return any(identifier in stage.checks for stage in config.stages)


@dataclass(frozen=True)
class StageStatus:
    stage: Stage
    debt: int
    failing: tuple[str, ...] = ()

    @property
    def pending(self) -> bool:
        return bool(self.debt or self.failing)

    def to_json(self) -> dict:
        return {
            "name": self.stage.name,
            "checks": list(self.stage.checks),
            "debt": self.debt,
            "failing": list(self.failing),
        }


def statuses(
    stages: tuple[Stage, ...], counts: dict[str, int], failing: set[str]
) -> tuple[StageStatus, ...]:
    return tuple(
        StageStatus(stage, sum(counts.get(check, 0) for check in stage.checks),
                    tuple(check for check in stage.checks if check in failing))
        for stage in stages
    )


def active_stage(rows: tuple[StageStatus, ...]) -> Stage | None:
    return next((row.stage for row in rows if row.pending), None)


def report(rows: tuple[StageStatus, ...]) -> dict:
    active = active_stage(rows)
    return {
        "active_stage": active.name if active is not None else None,
        "stages": [row.to_json() for row in rows],
    }


def _count_debt(
    check: CheckDef, entries: list[BaselineEntry], excluded: set[tuple[str, str]],
) -> int:
    return sum(
        entry_has_debt(entry, check.threshold) and (check.id, entry.subject) not in excluded
        for entry in entries
    )


def baseline_counts(
    config: Config, day: date, entries_for: Callable[[CheckDef], list[BaselineEntry]],
) -> dict[str, int]:
    excluded = excluded_entries(config, day)
    identifiers = {identifier for stage in config.stages for identifier in stage.checks}
    return {
        check.id: _count_debt(check, entries_for(check), excluded)
        for check in config.checks.values() if check.id in identifiers
    }


def target_from_commit(root: Path, revision: str) -> str | None:
    from .files import _git
    from .policy import UsageError

    pretty = f"%(trailers:key={TARGET_TRAILER},separator=%x00,unfold=true)"
    raw = _git(root, ["log", "-1", f"--format={pretty}", revision], "stage target")
    trailers = raw.decode("utf-8").strip()
    if not trailers:
        return None
    if "\x00" in trailers:
        raise UsageError(f"{revision}: expected at most one {TARGET_TRAILER} trailer")
    return trailers.partition(":")[2].strip()


def target_refusal(rows: tuple[StageStatus, ...], target: str) -> str | None:
    order = {row.stage.name: index for index, row in enumerate(rows)}
    if target not in order:
        return f"target stage {target!r} is absent from the trusted policy"
    active = active_stage(rows)
    if active is None:
        return f"target stage {target!r} cannot run because the trusted policy has no active stage"
    if order[target] > order[active.name]:
        return f"target stage {target!r} follows active stage {active.name!r} in the trusted policy"
    return None
