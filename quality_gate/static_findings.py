"""Stable source-finding identities for tree-wide, occurrence-based ratchets."""
from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass

from .ratchet import Finding, Location


@dataclass(frozen=True)
class Occurrence:
    """Describe one observed instance of a finding and the fields used for stable deduplication."""
    path: str
    identity: object
    locations: tuple[Location, ...]
    detail: dict[str, object]

    @classmethod
    def from_line(cls, path: str, line: int, identity: object, detail: dict[str, object]) -> Occurrence:
        """Create a point occurrence whose start and end refer to the same source line."""
        return cls(path, identity, (Location(path, line, line),), detail)

    def subject(self, family: str) -> str:
        """Hash the identity fields into a location-independent key scoped by file and rule family."""
        encoded = json.dumps(self.identity, sort_keys=True, ensure_ascii=True).encode()
        return f"{self.path}:{family}/{hashlib.sha256(encoded).hexdigest()}"


def _finding(subject: str, rows: list[Occurrence]) -> Finding:
    locations = tuple(sorted(
        {location for row in rows for location in row.locations},
        key=lambda row: (row.path, row.start_line, row.end_line),
    ))
    return Finding(subject, len(rows), str(locations[0]), rows[0].detail, locations)


def aggregate(family: str, occurrences: Iterable[Occurrence]) -> list[Finding]:
    """Group repeated occurrences into stable finding subjects with all observed locations."""
    grouped: dict[str, list[Occurrence]] = defaultdict(list)
    for row in occurrences:
        grouped[row.subject(family)].append(row)
    return [_finding(subject, grouped[subject]) for subject in sorted(grouped)]
