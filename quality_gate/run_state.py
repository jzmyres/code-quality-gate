"""Own the JSON files exchanged with test and measurement subprocesses."""
from __future__ import annotations

import json
from collections.abc import Callable, Collection, Mapping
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

