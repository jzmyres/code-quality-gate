"""Measure what consumes a definition without referring to it: launches and declared interfaces."""
from __future__ import annotations

import itertools
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator, Mapping, Set
from functools import partial

from . import languages, programs
from .adapter_core import AdapterContext, optional_driver
from .files import SourceLanguage, partition_languages
from .launches import COMPUTED, Entry, Launch, LaunchDriver, command_launches


def _language_launches(context: AdapterContext, classified: Mapping[str, str]) -> Iterator[Launch]:
    driver_for: Callable[[str | None], LaunchDriver] = languages.Languages(
        context.language_drivers,
    ).reader("launches")
    for language, paths in partition_languages(classified).items():
        if (driver := optional_driver(driver_for, language)) is not None:
            yield from driver(context.root, paths)


def _form_names(context: AdapterContext, forms: list[tuple[Launch, str]]) -> tuple[set[str], list[Launch]]:
    """Name what the launched forms refer to, and the launches whose form cannot be read."""
    if not forms:
        return set(), []
    driver_for: Callable[[str | None], languages.FormDriver] = languages.Languages(
        context.language_drivers,
    ).reader("forms")
    launches, texts = zip(*forms, strict=True)
    read = driver_for(SourceLanguage.LISP)(context.root, list(texts))
    unread = [launch for launch, found in zip(launches, read, strict=True) if COMPUTED in "".join(found)]
    return set[str]().union(*read), unread


def _packaging_definitions(
    context: AdapterContext, classified: Mapping[str, str],
) -> Iterator[tuple[str, str]]:
    for module, attribute in programs.packaging_entries(context):
        if name := attribute.partition(".")[0]:
            yield from ((path, name) for path in programs.module_paths(context, classified, {module}))


def _consumed(
    context: AdapterContext, launched: Mapping[str, Set[str]], packaged: Set[tuple[str, str]],
    paths: Iterable[str],
) -> frozenset[tuple[str, str]]:
    """Join what the launches and each language's declarations consume among the files' definitions."""
    driver_for: Callable[[str | None], languages.InterfaceDriver] = languages.Languages(
        context.language_drivers,
    ).reader("interfaces")
    consumed = set(packaged)
    for language, files in partition_languages(context.registered_languages(sorted(paths))).items():
        consumed.update(itertools.product(files, launched.get(language, ())))
        if (driver := optional_driver(driver_for, language)) is not None:
            consumed |= driver(context.root, files)
    return frozenset(consumed)


def measure_consumers(
    context: AdapterContext,
) -> tuple[Callable[[Iterable[str]], frozenset[tuple[str, str]]], list[Launch]]:
    """Read the launches once; give what consumes the definitions of files, and the unread launches."""
    production = sorted(set(context.inventory_files) - context.test_paths)
    classified = context.registered_languages(production)
    spelled: defaultdict[Entry, list[tuple[Launch, str]]] = defaultdict(list)
    unresolved: list[Launch] = []
    declared = (
        launch for _, words in programs.policy_commands(context.config)
        for launch in command_launches(context.config.path.name, 1, words)
    )
    for launch in [*_language_launches(context, classified), *declared]:
        if launch.value is None:
            unresolved.append(launch)
        else:
            spelled[launch.entry].append((launch, launch.value))
    referred, refused = _form_names(context, spelled[Entry.FORM])
    launched = {
        SourceLanguage.LISP.value: frozenset(value for _, value in spelled[Entry.FUNCTION]) | referred,
    }
    unread = sorted([*unresolved, *refused], key=lambda launch: (launch.path, launch.line, launch.entry))
    packaged = frozenset(_packaging_definitions(context, classified))
    return partial(_consumed, context, launched, packaged), unread
