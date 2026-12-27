"""Distinguish repeated definitions without changing any unique name."""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field, replace


@dataclass(frozen=True)
class Definition:
    """Locate a qualified name and distinguish its occurrences within a file."""

    path: str
    name: str
    start_line: int
    suffix: str = field(default="", kw_only=True)
    occurrence: int = field(default=0, kw_only=True)

    @property
    def identity(self) -> str:
        """Keep the file and name stable unless the file repeats that name."""
        return f"{self.path}:{self.name}{self.suffix}"


def distinguish[Item: Definition](definitions: Sequence[Item]) -> Iterator[Item]:
    """Reserve literal names before numbering coincident or conflicting lines."""
    counts: Counter[str] = Counter()
    lines: Counter[tuple[str, int]] = Counter()
    for item in definitions:
        counts[item.identity] += 1
        lines[item.identity, item.start_line] += 1
    occurrences: Counter[str] = Counter()
    numbers: Counter[str] = Counter()
    for item in definitions:
        if counts[item.identity] == 1:
            yield item
            continue
        suffix = f"@{item.start_line}"
        stem = item.identity + suffix
        if lines[item.identity, item.start_line] + counts[stem] > 1:
            numbers[stem] += 1
            while f"{stem}#{numbers[stem]}" in counts:
                numbers[stem] += 1
            suffix += f"#{numbers[stem]}"
        yield replace(item, suffix=suffix, occurrence=occurrences[stem])
        occurrences[stem] += 1
