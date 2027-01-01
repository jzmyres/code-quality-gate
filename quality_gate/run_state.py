"""Own the JSON files exchanged with test and measurement subprocesses."""
from __future__ import annotations

import contextlib
import json
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from contextvars import ContextVar
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import NamedTuple

from .json_input import JsonValue, load_json


class FailureKind(StrEnum):
    """Distinguish assertion failures and missing definitions from other errors."""

    ASSERTION = "assertion"
    MISSING_DEFINITION = "missing_definition"
    OTHER = "other"


class Phase(StrEnum):
    """Name the part of a test's run that raised a failure."""

    LOAD = "load"
    SETUP = "setup"
    BODY = "body"
    CLEANUP = "cleanup"
    UNKNOWN = "unknown"


class Failure(NamedTuple):
    """Report a failure's kind and phase, any missing name with its owners, its message and its places."""

    kind: FailureKind
    identifier: str | None = None
    owners: tuple[str, ...] | None = None
    phase: Phase = Phase.UNKNOWN
    message: str = ""
    places: tuple[str, ...] = ()

    @property
    def is_assertion(self) -> bool:
        """Include assertions of every phase."""
        return self.kind is FailureKind.ASSERTION

    @property
    def proves_red(self) -> bool:
        """Accept only an assertion that the test body raised."""
        return self.is_assertion and self.phase is Phase.BODY

    def text(self) -> str:
        """Name the phase and the places beside the whole message."""
        places = f" at {', '.join(self.places)}" if self.places else ""
        return f"{self.phase} {self.kind.replace('_', ' ')}{places}: {self.message}"


class Occurrence(NamedTuple):
    """Identify one collected test by native ID, origins, place and state.

    Empty state means no parameters. None means no reliable match is possible.
    """

    name: str
    source: str
    collector: str
    place: int = 1
    total: int = 1
    state: str | None = ""

    @property
    def origin(self) -> str:
        """Name both files, the place among equals and the state that tells them apart."""
        origin = f"defined in {self.source}, collected by {self.collector}"
        if self.total == 1:
            return origin
        state = ("cannot be told apart from another test with this ID" if self.state is None
                 else f"state {self.state[:8]}")
        return f"{origin}, {self.place} of {self.total}, {state}"

    @property
    def label(self) -> str:
        """Show the native ID, with the origin of a test that shares its ID and files with others."""
        return self.name if self.total == 1 else f"{self.name} ({self.origin})"

    @classmethod
    def parse(cls, row: JsonValue) -> Occurrence:
        """Validate one encoded test key."""
        match row:
            case [str() as name, str() as source, str() as collector, int() as place, int() as total,
                  (str() | None) as state] if 1 <= place <= total:
                return cls(name, source, collector, place, total, state)
        raise ValueError(f"expected a test key with its ID, files, place and state, got {row!r}")


class CollectedTest(NamedTuple):
    """Hold a collected test with the source and assertion digest that discovery reads."""

    test: Occurrence
    definition: str | None = None
    assertions: str | None = None


class Receipt(NamedTuple):
    """Hold what one started or blocked test reported."""

    test: Occurrence
    outcome: str
    executed_assertions: int | None
    failures: list[Failure]


def select_occurrences(
    collected: Mapping[int, Occurrence], requested: Iterable[Occurrence],
) -> dict[int, Occurrence]:
    """Map the position of each requested test in the whole collection to the request it answers."""
    selected = {test for test in requested if test.state is not None}
    return {position: test for position, test in collected.items() if test in selected}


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
        self, selection: Sequence[Occurrence] | None, *, excluded: Collection[str] | None = None,
    ) -> Path:
        """Write a suite selection, including the excluded defining files for ERT."""
        path = self.directory / "request.json"
        request: (
            Sequence[Occurrence] | Mapping[str, Sequence[Occurrence] | list[str] | None] | None
        ) = selection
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


def read_selection(path: Path) -> list[Occurrence] | None:
    """Read the suite selection of a request, None when the child collects every test."""
    document = load_json(path.read_text(encoding="utf-8"))
    if document is None:
        return None
    if not isinstance(document, list) or not document:
        raise ValueError("expected a test selection with at least one test key")
    return [Occurrence.parse(row) for row in document]


def selection_spellings(*, abbreviated: bool) -> dict[str, str]:
    """Map each selection spelling to its option, adding argparse prefixes when ABBREVIATED."""
    return {
        name[:end]: name
        for name in ("--files", "--not-files")
        for end in range(3 if abbreviated else len(name), len(name) + 1)
    }


def split_selection(arguments: list[str]) -> tuple[list[str], list[str]]:
    """Split a run's own arguments from the trailing selection that the adapter appends."""
    spellings = selection_spellings(abbreviated=False)
    marks = [index for index, argument in enumerate(arguments) if argument in spellings]
    end = marks[0] if marks else len(arguments)
    return arguments[:end], arguments[end:]


def read_result[Document](path: Path, decode: Callable[[str], Document]) -> Document:
    """Read a UTF-8 child result with the decoder for its report format."""
    return decode(path.read_text(encoding="utf-8"))

