"""Own the JSON files exchanged with test and measurement subprocesses."""
from __future__ import annotations

import contextlib
import json
import sys
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import NamedTuple

from .json_input import load_json


class FailureKind(StrEnum):
    """Distinguish assertion failures and missing definitions from other errors."""

    ASSERTION = "assertion"
    MISSING_DEFINITION = "missing_definition"
    OTHER = "other"


class Failure(NamedTuple):
    """Report a missing name and its possible Python attribute owners."""

    kind: FailureKind
    identifier: str | None = None
    owners: tuple[str, ...] | None = None


@dataclass(frozen=True)
class RunState:
    """Locate and write the inputs and results in a subprocess run directory."""

    directory: Path

    @property
    def result(self) -> Path:
        """Locate the result to pass to a child or to publish as evidence."""
        return self.directory / "result.json"

    @property
    def repository_files(self) -> Path:
        """Locate the repository inventory exchanged with a child process."""
        return self.directory / "repository-files.json"

    def write_repository_files(self, files: Iterable[str]) -> Path:
        """Write the repository inventory for a child process and return its path."""
        path = self.repository_files
        path.write_text(json.dumps(list(files)), encoding="utf-8")
        return path

    def write_source_manifest[Value](
        self, sources: list[str] | Mapping[str, Value], *, ensure_ascii: bool,
    ) -> Path:
        """Write the source manifest and return the argument for the batch reader."""
        path = self.directory / "files.json"
        path.write_text(json.dumps(sources, ensure_ascii=ensure_ascii), encoding="utf-8")
        return path

    def write_request(
        self, selection: dict[str, str] | None, *, excluded: Collection[str] | None = None,
    ) -> Path:
        """Write a suite selection, including the excluded defining files for ERT."""
        path = self.directory / "request.json"
        request: Mapping[str, str | list[str] | dict[str, str] | None] | None = selection
        if excluded is not None:
            request = {"tests": selection, "excluded": sorted(excluded)}
        path.write_text(json.dumps(request), encoding="utf-8")
        return path

    def write_merged_result[Value](self, document: Mapping[str, Value]) -> Path:
        """Persist the merged ERT result with the suite's canonical JSON encoding."""
        path = self.result
        path.write_text(
            json.dumps(document, sort_keys=True, separators=(",", ":"), allow_nan=False), encoding="utf-8",
        )
        return path


@dataclass(frozen=True)
class RepositoryInventory:
    """Carry the repository root and the inventory paths of the run."""
    root: Path
    files: frozenset[str]


def repository_file(root: Path, files: Collection[str], path: str | Path) -> bool:
    """Report whether the inventory FILES lists PATH or a directory enclosing a listed file."""
    resolved_root = root.resolve()
    candidate = resolved_root / Path(path)
    try:
        resolved = candidate.resolve()
        relative = resolved.relative_to(resolved_root).as_posix()
    except (OSError, RuntimeError, ValueError):
        return False
    return relative in files or (
        resolved.is_dir() and any(name.startswith(f"{relative}/") for name in files)
    )


def relative_source(path: str | Path, root: Path | None = None) -> str:
    """Name PATH relative to ROOT, or to the working directory when ROOT is absent."""
    base = Path.cwd().resolve() if root is None else root.resolve()
    return Path(path).resolve().relative_to(base).as_posix()


_CURRENT_INVENTORY: RepositoryInventory | None = None


@contextlib.contextmanager
def inventory_scope(root: Path, files: Iterable[str]) -> Iterator[None]:
    """Expose one repository inventory to readers in the current process."""
    global _CURRENT_INVENTORY
    previous = _CURRENT_INVENTORY
    _CURRENT_INVENTORY = RepositoryInventory(root.resolve(), frozenset(files))
    try:
        yield
    finally:
        _CURRENT_INVENTORY = previous


_REPOSITORY_OPTION = "--repository-files"


def take_repository_option(argv: Sequence[str]) -> tuple[list[str], Path | None]:
    """Remove --repository-files PATH from ARGV and return the remaining arguments and path."""
    remaining: list[str] = []
    path: Path | None = None
    iterator = iter(argv)
    for argument in iterator:
        if argument != _REPOSITORY_OPTION:
            remaining.append(argument)
            continue
        try:
            path = Path(next(iterator))
        except StopIteration as error:
            raise ValueError(f"{_REPOSITORY_OPTION}: expected a path") from error
    return remaining, path


def current_inventory() -> RepositoryInventory:
    """Read the inventory handed to this process through --repository-files or the scope."""
    global _CURRENT_INVENTORY
    if _CURRENT_INVENTORY is None:
        _remaining, path = take_repository_option(sys.argv[1:])
        if path is None:
            raise ValueError("repository inventory is missing: expected --repository-files PATH")
        _CURRENT_INVENTORY = RepositoryInventory(
            Path.cwd().resolve(), read_repository_files(path),
        )
    return _CURRENT_INVENTORY


def read_repository_files(path: Path) -> frozenset[str]:
    """Read the inventory file a parent process handed to a child."""
    document = load_json(path.read_text(encoding="utf-8"))
    if isinstance(document, list) and all(isinstance(name, str) for name in document):
        return frozenset(document)
    raise ValueError(f"{path}: expected a repository file inventory list of strings")


def read_selection(path: Path) -> dict[str, str] | None:
    """Read the suite selection of a request, None when the child collects every test."""
    document = load_json(path.read_text(encoding="utf-8"))
    if document is None:
        return None
    if isinstance(document, dict):
        selection = {name: source for name, source in document.items() if isinstance(source, str)}
        if len(selection) == len(document):
            return selection
    raise ValueError("expected a test selection keyed by test ID with source paths")


def read_result[Document](path: Path, decode: Callable[[str], Document]) -> Document:
    """Read a UTF-8 child result with the decoder for its report format."""
    return decode(path.read_text(encoding="utf-8"))

