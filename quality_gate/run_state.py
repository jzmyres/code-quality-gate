"""Own the JSON files exchanged with test and measurement subprocesses."""
from __future__ import annotations

import json
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import NamedTuple

from .json_input import array, field, load_json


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
    def test_files(self) -> Path:
        """Locate the defining-file manifest passed to an ERT discovery probe."""
        return self.directory / "test-files.json"

    def write_source_manifest(
        self, sources: list[str] | Mapping[str, object], *, ensure_ascii: bool,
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
        request: Mapping[str, object] | None = selection
        if excluded is not None:
            request = {"tests": selection, "excluded": sorted(excluded)}
        path.write_text(json.dumps(request), encoding="utf-8")
        return path

    def write_test_files(self, files: Collection[str]) -> None:
        """Write the sorted defining paths available to a replay probe."""
        self.test_files.write_text(json.dumps(sorted(files)), encoding="utf-8")

    def read_test_files(self, *, strict: bool) -> set[str]:
        """Return the recorded defining paths, or an empty set before discovery writes them."""
        path = self.test_files
        if not path.exists():
            return set()
        content = path.read_text(encoding="utf-8")
        reported = array(load_json(content) if strict else json.loads(content), path.name)
        return {field(file, str, path.name) for file in reported}

    def write_merged_result(self, document: Mapping[str, object]) -> Path:
        """Persist the merged ERT result with the suite's canonical JSON encoding."""
        path = self.result
        path.write_text(
            json.dumps(document, sort_keys=True, separators=(",", ":"), allow_nan=False), encoding="utf-8",
        )
        return path


def read_result[Document](path: Path, decode: Callable[[str], Document]) -> Document:
    """Read a UTF-8 child result with the decoder for its report format."""
    return decode(path.read_text(encoding="utf-8"))


READ_MANIFEST = r"""
  (defun qg-reader-manifest (&rest options)
    (with-temp-buffer
      (insert-file-contents (pop command-line-args-left))
      (apply #'json-parse-buffer :array-type 'list options)))
"""
