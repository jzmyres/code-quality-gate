"""Own the JSON files exchanged with test and measurement subprocesses."""
from __future__ import annotations

import contextlib
import json
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping
from contextvars import ContextVar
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

    def write_repository_files(self, files: Iterable[str]) -> None:
        """Persist the run inventory alongside the child report."""
        self.repository_files.write_text(json.dumps(list(files)), encoding="utf-8")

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

    def source(self, path: str | Path) -> str | None:
        """Name a resolved file only if the run included it in this checkout."""
        resolved = (self.root / path).resolve()
        if not resolved.is_relative_to(self.root):
            return None
        relative = resolved.relative_to(self.root).as_posix()
        if relative in self.files or (
            resolved.is_dir() and any(name.startswith(f"{relative}/") for name in self.files)
        ):
            return relative
        return None


def relative_source(path: str | Path) -> str:
    """Name an explicitly selected source relative to the working directory."""
    return Path(path).resolve().relative_to(Path.cwd()).as_posix()


current_inventory: ContextVar[RepositoryInventory] = ContextVar("current_inventory")


@contextlib.contextmanager
def inventory_scope(root: Path, files: Iterable[str]) -> Iterator[None]:
    """Bind ownership for the duration of a reader or runner invocation."""
    token = current_inventory.set(RepositoryInventory(root.resolve(), frozenset(files)))
    try:
        yield
    finally:
        current_inventory.reset(token)


def child_inventory(path: Path | None) -> contextlib.AbstractContextManager[None]:
    """Bind the supplied manifest or require an already bound in-process inventory."""
    if path is None:
        current_inventory.get()
        return contextlib.nullcontext()
    return inventory_scope(Path.cwd(), read_repository_files(path))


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

