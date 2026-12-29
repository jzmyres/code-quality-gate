"""Match file reads against inventory paths without expanding patterns on disk."""
from __future__ import annotations

import glob
import posixpath
from collections.abc import Callable
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path

_SLOT = "\0"


@dataclass(frozen=True)
class FilePattern:
    """Carry literal path components and computed slots until a read uses the path."""

    text: str

    @classmethod
    def literal(cls, value: str) -> FilePattern:
        """Keep metacharacters in ordinary filenames literal."""
        return cls(glob.escape(value))

    @classmethod
    def unknown(cls) -> FilePattern:
        """Represent a value that gives no evidence on its own."""
        return cls(_SLOT)

    def join(self, right: FilePattern) -> FilePattern:
        """Join a directory and a path, respecting absolute operands."""
        return FilePattern(posixpath.join(self.text, right.text))

    def concat(self, right: FilePattern) -> FilePattern:
        """Preserve separators exactly as the source concatenates them."""
        return FilePattern(self.text + right.text)

    def parent(self) -> FilePattern:
        """Resolve a parent relative to the repository, including escapes above its root."""
        path = posixpath.normpath(self.text)
        if path in {_SLOT, ".."}:
            return self
        return FilePattern(posixpath.normpath(posixpath.join(path, "..")))

    def at(self, path: str, line: int) -> FileRead:
        """Bind the normalized path to the site that reads it."""
        pattern = posixpath.normpath(self.text)
        if pattern.startswith(_SLOT + "/"):
            pattern = "**" + pattern[1:]
        return FileRead(path, line, pattern)


@dataclass(frozen=True)
class FileRead:
    """Locate a file read and constrain the paths it can reach."""

    path: str
    line: int
    pattern: str

    @property
    def unresolved(self) -> bool:
        """Identify a computed operand without a known leading component."""
        return self.pattern.removeprefix("**/").startswith(_SLOT)

    def matches(self, candidate: str) -> bool:
        """Require a known path prefix and match globs one directory at a time."""
        if self.unresolved:
            return False
        return _match_components(self.pattern.replace(_SLOT, "*").split("/"), candidate.split("/"))


def _match_components(pattern: list[str], parts: list[str]) -> bool:
    positions = {0}
    for part in pattern:
        if part == "**":
            positions = set(range(min(positions, default=len(parts) + 1), len(parts) + 1))
        else:
            positions = {
                index + 1 for index in positions
                if index < len(parts) and fnmatchcase(parts[index], part)
            }
    return len(parts) in positions


type FileReadDriver = Callable[[Path, list[str]], list[FileRead]]
