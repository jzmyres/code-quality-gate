"""Combine the source languages present with those the repository launches."""
from __future__ import annotations

import os
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from functools import partial
from pathlib import Path, PurePosixPath
from typing import NamedTuple

from .adapter_core import (
    declared_reader, language_measurement, run_readers, skip_language,
)
from .files import (
    InventoryClasses, MeasurementUnavailableError, SourceLanguage, partition_languages,
    source_languages,
)
from .languages import Surface
from .launches import ContractLookup, Launch, LaunchDriver
from .policy import GateError, LanguageRegistry
from .tools import tool_cache_dir


type _Rows = Callable[[Path, list[str]], Sequence[Surface | Launch]]


@dataclass(frozen=True)
class _LanguageUse:
    """Hold the languages in use and launches whose source reader could not finish."""

    languages: frozenset[str]
    unread: tuple[tuple[str, str], ...] = ()


class _CacheKey(NamedTuple):
    """Identify one classified tree and the tool environment that measured its launches."""

    root: str
    files: tuple[tuple[str, str | None, tuple[int, int, int] | None], ...]
    drivers: tuple[tuple[str, int], ...]
    executable_path: tuple[str, ...]
    tools: str


_CACHE: dict[_CacheKey, _LanguageUse] = {}
_CACHE_ENTRIES = 64


def declared_languages(drivers: LanguageRegistry, capability: str) -> frozenset[str]:
    """Name every registered language that declares the named reader."""
    return frozenset(
        language for language in drivers
        if declared_reader(drivers, capability, language) is not None
    )


def _program_reader(
    driver: LaunchDriver, contracts: ContractLookup, root: Path, paths: list[str],
) -> list[Launch]:
    return driver(root, paths, contracts)


def _launch_reader(drivers: LanguageRegistry, language: str) -> _Rows:
    record = drivers.get(language)
    if record is None:
        raise MeasurementUnavailableError(f"{language}: no language record")
    surfaces: _Rows | None = record.measurement("surfaces")
    if surfaces is not None:
        return surfaces
    launches: LaunchDriver | None = record.measurement("launches")
    if launches is None:
        raise MeasurementUnavailableError(f"{language}: launches not measured")
    contracts: ContractLookup = partial(language_measurement, drivers, "launch_contract")
    return partial(_program_reader, launches, contracts)


def _surface_language(row: Surface) -> str | None:
    if row.role == Surface.COMMAND and row.literal is not None:
        name = PurePosixPath(row.literal).name.rstrip("-.0123456789")
        return SourceLanguage.of_interpreter(name)
    return None


def _row_languages(rows: Sequence[Surface | Launch]) -> Iterator[str]:
    for row in rows:
        found = _surface_language(row) if isinstance(row, Surface) else row.language
        if found is not None:
            yield found


def _launch_languages(
    root: Path,
    sources: Mapping[str, str],
    drivers: LanguageRegistry,
) -> tuple[list[str], list[tuple[str, str]]]:
    unread: list[tuple[str, str]] = []

    def read(language: str, reader: _Rows, paths: list[str]) -> Iterable[str]:
        try:
            return _row_languages(reader(root, paths))
        except (GateError, OSError, ValueError, RecursionError) as error:
            unread.append((language, str(error)))
            return ()

    found = run_readers(
        partition_languages(sources),
        partial(_launch_reader, drivers),
        read,
        missing=skip_language,
    )
    return list(found), unread


def _file_state(root: Path, path: str) -> tuple[int, int, int] | None:
    try:
        state = (root / path).lstat()
    except OSError:
        return None
    return state.st_size, state.st_mtime_ns, state.st_ctime_ns


def _signature(
    root: Path,
    files: list[str],
    classes: dict[str, str],
    drivers: LanguageRegistry,
) -> _CacheKey:
    entries = tuple(
        (path, classes.get(path), _file_state(root, path)) for path in sorted(files)
    )
    records = tuple((name, id(record)) for name, record in sorted(drivers.items()))
    return _CacheKey(
        str(root.resolve()), entries, records, tuple(os.get_exec_path()),
        str(tool_cache_dir().resolve()),
    )


def _direct_languages(
    classified: Mapping[str, str | None], drivers: LanguageRegistry,
) -> frozenset[str]:
    return frozenset(
        language for language in classified.values()
        if language is not None and language in drivers
    )


def _is_launch_source(
    path: str,
    language: str | None,
    classes: dict[str, str],
    drivers: LanguageRegistry,
) -> bool:
    return (
        language is not None and language in drivers
        and not (
            isinstance(classes, InventoryClasses)
            and InventoryClasses.is_test(classes.get(path))
        )
    )


def _launch_sources(
    classified: Mapping[str, str | None],
    classes: dict[str, str],
    drivers: LanguageRegistry,
) -> dict[str, str]:
    return {
        path: language for path, language in classified.items()
        if language is not None and _is_launch_source(path, language, classes, drivers)
    }


def _measured_use(
    root: Path,
    classified: Mapping[str, str | None],
    classes: dict[str, str],
    drivers: LanguageRegistry,
    direct: frozenset[str],
) -> _LanguageUse:
    launched, unread = _launch_languages(
        root, _launch_sources(classified, classes, drivers), drivers,
    )
    return _LanguageUse(direct.union(launched), tuple(unread))


def _remember(signature: _CacheKey, result: _LanguageUse) -> None:
    if result.unread:
        return
    if len(_CACHE) >= _CACHE_ENTRIES:
        _CACHE.clear()
    _CACHE[signature] = result


def languages_in_use(
    root: Path,
    files: list[str],
    classes: dict[str, str],
    drivers: LanguageRegistry,
    *,
    needed: Collection[str] = (),
) -> _LanguageUse:
    """Read the languages of classified files and the interpreters their production code launches."""
    classified = source_languages(root, files, classes)
    direct = _direct_languages(classified, drivers)
    if needed and set(needed) <= direct:
        return _LanguageUse(direct)
    signature = _signature(root, files, classes, drivers)
    cached = _CACHE.get(signature)
    if cached is not None:
        return cached
    result = _measured_use(root, classified, classes, drivers, direct)
    _remember(signature, result)
    return result
