"""Measure what consumes a definition without referring to it: launches and declared interfaces."""
from __future__ import annotations

import itertools
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator, Mapping, Set
from functools import partial

from . import languages, programs
from .adapter_core import AdapterContext, optional_driver
from .files import partition_languages
from .launches import COMPUTED, ContractLookup, Entry, Launch, LaunchDriver, command_launches


def _language_launches(
    context: AdapterContext, classified: Mapping[str, str],
) -> Iterator[tuple[str, Launch]]:
    driver_for: Callable[[str | None], LaunchDriver] = languages.Languages(
        context.language_drivers,
    ).reader("launches")
    for language, paths in partition_languages(classified).items():
        if (driver := optional_driver(driver_for, language)) is not None:
            yield from ((language, launch) for launch in driver(context.root, paths))


def _form_names(
    context: AdapterContext, forms: Mapping[str, list[tuple[Launch, str]]],
) -> tuple[dict[str, set[str]], list[Launch]]:
    """Name what the launched forms refer to, and the launches whose form cannot be read."""
    driver_for: Callable[[str | None], languages.FormDriver] = languages.Languages(
        context.language_drivers,
    ).reader("forms")
    named: dict[str, set[str]] = {}
    unread: list[Launch] = []
    for language, entries in forms.items():
        launches, texts = zip(*entries, strict=True)
        read = driver_for(language)(context.root, list(texts))
        named[language] = set[str]().union(*read)
        unread.extend(
            launch for launch, found in zip(launches, read, strict=True)
            if COMPUTED in "".join(found)
        )
    return named, unread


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


type _LaunchFunctionMap = defaultdict[str, set[str]]
type _LaunchFormMap = defaultdict[str, list[tuple[Launch, str]]]
type _LaunchConsumer = Callable[
    [_LaunchFunctionMap, _LaunchFormMap, str | None, Launch, str], None,
]


def _consume_function(
    functions: _LaunchFunctionMap, _forms: _LaunchFormMap,
    source_language: str | None, launch: Launch, value: str,
) -> None:
    target = launch.language or source_language
    if target is not None:
        functions[target].add(value)


def _consume_form(
    _functions: _LaunchFunctionMap, forms: _LaunchFormMap,
    source_language: str | None, launch: Launch, value: str,
) -> None:
    target = launch.language or source_language
    if target is not None:
        forms[target].append((launch, value))


def _ignore_launch(
    _functions: _LaunchFunctionMap, _forms: _LaunchFormMap,
    _source_language: str | None, _launch: Launch, _value: str,
) -> None:
    return None


_LAUNCH_CONSUMERS: Mapping[Entry, _LaunchConsumer] = {
    Entry.FUNCTION: _consume_function,
    Entry.FORM: _consume_form,
}


def measure_consumers(
    context: AdapterContext,
) -> tuple[Callable[[Iterable[str]], frozenset[tuple[str, str]]], list[Launch]]:
    """Read the launches once; give what consumes the definitions of files, and the unread launches."""
    production = sorted(set(context.inventory_files) - context.test_paths)
    classified = context.registered_languages(production)
    contracts: ContractLookup = languages.Languages(context.language_drivers).reader("launch_contract")
    functions: _LaunchFunctionMap = defaultdict(set)
    forms: _LaunchFormMap = defaultdict(list)
    unresolved: list[Launch] = []
    declared = map(
        partial(command_launches, context.config.path.name, 1, contracts=contracts),
        programs.policy_commands(context.config),
    )
    launches = itertools.chain(
        _language_launches(context, classified),
        zip(itertools.repeat(None), itertools.chain.from_iterable(declared)),
    )
    for source_language, launch in launches:
        value = launch.value
        if value is None:
            unresolved.append(launch)
            continue
        _LAUNCH_CONSUMERS.get(launch.entry, _ignore_launch)(
            functions, forms, source_language, launch, value,
        )
    referred, refused = _form_names(context, forms)
    launched = {
        language: frozenset(functions.get(language, set()) | referred.get(language, set()))
        for language in functions.keys() | referred.keys()
    }
    unread = sorted([*unresolved, *refused], key=lambda launch: (launch.path, launch.line, launch.entry))
    packaged = frozenset(_packaging_definitions(context, classified))
    return partial(_consumed, context, launched, packaged), unread
