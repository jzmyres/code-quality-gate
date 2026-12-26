"""Determine which registered languages a classified repository uses."""
from __future__ import annotations

from collections.abc import Callable, Set
from functools import partial
from pathlib import Path

from .adapter_core import language_measurement, run_readers, skip_language
from .files import partition_languages, source_languages
from .launches import Entry, Launch, LaunchDriver
from .policy import GateError, LanguageRegistry


def languages_in_use(
    root: Path, files: list[str], classes: dict[str, str], drivers: LanguageRegistry,
    needed: Set[str],
) -> frozenset[str]:
    """Find the requested languages from files and, only where necessary, visible interpreter launches."""
    groups = partition_languages(source_languages(root, files, classes))
    direct = needed.intersection(groups)
    if direct == needed:
        return frozenset(direct)
    reader_for: Callable[[str | None], LaunchDriver] = partial(language_measurement, drivers, "launches")

    def interpreters(language: str | None, reader: LaunchDriver, paths: list[str]) -> list[Launch]:
        try:
            return reader(root, paths, Entry.INTERPRETER)
        except (GateError, OSError, ValueError, SyntaxError, RecursionError) as error:
            raise GateError(f"{language}: cannot read launches: {error}") from error

    launches = run_readers(groups, reader_for, interpreters, missing=skip_language)
    return frozenset(direct).union(
        launch.language for launch in launches if launch.language is not None and launch.language in needed
    )
