"""Stable source-finding identities for tree-wide, occurrence-based ratchets."""
from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from .ratchet import Finding, Location


@dataclass(frozen=True)
class Occurrence:
    path: str
    identity: Any
    locations: tuple[Location, ...]
    detail: dict[str, Any]

    def subject(self, family: str) -> str:
        encoded = json.dumps(self.identity, sort_keys=True, ensure_ascii=True).encode()
        return f"{self.path}:{family}/{hashlib.sha256(encoded).hexdigest()}"


def _finding(subject: str, rows: list[Occurrence]) -> Finding:
    locations = tuple(sorted(
        {location for row in rows for location in row.locations},
        key=lambda row: (row.path, row.start_line, row.end_line),
    ))
    return Finding(subject, len(rows), str(locations[0]), rows[0].detail, locations)


def aggregate(family: str, occurrences: Iterable[Occurrence]) -> list[Finding]:
    grouped: dict[str, list[Occurrence]] = defaultdict(list)
    for row in occurrences:
        grouped[row.subject(family)].append(row)
    return [_finding(subject, grouped[subject]) for subject in sorted(grouped)]
