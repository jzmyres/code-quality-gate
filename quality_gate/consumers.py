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
from .policy import ConfigDocument, DeclaredSuite, PolicyTable


def _language_launches(
    context: AdapterContext, classified: Mapping[str, str], contracts: ContractLookup,
) -> Iterator[Launch]:
    driver_for: Callable[[str | None], LaunchDriver] = languages.Languages(
        context.language_drivers,
    ).reader("launches")
    for language, paths in partition_languages(classified).items():
        if (driver := optional_driver(driver_for, language)) is not None:
            yield from driver(context.root, paths, contracts)


def _read_forms(
    context: AdapterContext, forms: Mapping[str, list[tuple[Launch, str]]],
    functions: defaultdict[str, set[str]],
) -> list[Launch]:
    """Collect function names from launched forms and return unreadable launches."""
    driver_for: Callable[[str | None], languages.FormDriver] = languages.Languages(
        context.language_drivers,
    ).reader("forms")
    unread: list[Launch] = []
    for language, entries in forms.items():
        launches, texts = zip(*entries, strict=True)
        read = driver_for(language)(context.root, list(texts))
        functions[language].update(*read)
        unread.extend(
            launch for launch, found in zip(launches, read, strict=True)
            if COMPUTED in "".join(found)
        )
    return unread


def _tables(parents: Iterable[PolicyTable], *names: str) -> list[PolicyTable]:
    """Read the named tables of each parent, or every table when no name is given."""
    found = (parent.optional_table(name) for parent in parents for name in names or parent.fields)
    return [table for table in found if table is not None]


def _packaging_definitions(
    context: AdapterContext, classified: Mapping[str, str],
) -> Iterator[tuple[str, str]]:
    if ConfigDocument.PROJECT_NAME not in context.inventory_files:
        return
    document = ConfigDocument.read(context.root / ConfigDocument.PROJECT_NAME).table
    projects = _tables([document], "project")
    groups = [*_tables(projects, "scripts", "gui-scripts"), *_tables(_tables(projects, "entry-points"))]
    for group in groups:
        for field in group.fields:
            module, _, attribute = group.string(field).partition("[")[0].partition(":")
            if name := attribute.strip().partition(".")[0]:
                yield from (
                    (path, name)
                    for path in programs.module_paths(context, classified, {module.strip()})
                )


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


def _launch_typed(
    functions: defaultdict[str, set[str]], forms: defaultdict[str, list[tuple[Launch, str]]],
    unresolved: list[Launch], launch: Launch,
) -> None:
    language, value = launch.language, launch.value
    if not (isinstance(language, str) and isinstance(value, str)):
        return
    if launch.entry == Entry.FUNCTION:
        functions[language].add(value)
    else:
        forms[language].append((launch, value))


def _launch_unresolved(
    functions: defaultdict[str, set[str]], forms: defaultdict[str, list[tuple[Launch, str]]],
    unresolved: list[Launch], launch: Launch,
) -> None:
    unresolved.append(launch)


def _launch_ignored(
    functions: defaultdict[str, set[str]], forms: defaultdict[str, list[tuple[Launch, str]]],
    unresolved: list[Launch], launch: Launch,
) -> None:
    return None


_LAUNCH_HANDLERS = {
    (Entry.FUNCTION, False): _launch_typed,
    (Entry.FORM, False): _launch_typed,
    (Entry.MODULE, False): _launch_ignored,
    (Entry.SCRIPT, False): _launch_ignored,
    (Entry.FUNCTION, True): _launch_unresolved,
    (Entry.FORM, True): _launch_unresolved,
    (Entry.MODULE, True): _launch_unresolved,
    (Entry.SCRIPT, True): _launch_unresolved,
}


def measure_consumers(
    context: AdapterContext,
) -> tuple[Callable[[Iterable[str]], frozenset[tuple[str, str]]], list[Launch]]:
    """Read the launches once; give what consumes the definitions of files, and the unread launches."""
    production = sorted(set(context.inventory_files) - context.test_paths)
    classified = context.registered_languages(production)
    contracts: ContractLookup = languages.Languages(context.language_drivers).reader("launch_contract")
    forms: defaultdict[str, list[tuple[Launch, str]]] = defaultdict(list)
    functions: defaultdict[str, set[str]] = defaultdict(set)
    unresolved: list[Launch] = []
    commands: list[tuple[str, ...]] = []
    for check in context.config.checks.values():
        if isinstance(check.spec, DeclaredSuite):
            commands.append(check.spec.declared_paths)
    declared = map(
        partial(command_launches, context.config.path.name, 1, contracts=contracts),
        commands,
    )
    for launch in itertools.chain(
        _language_launches(context, classified, contracts), itertools.chain.from_iterable(declared),
    ):
        _LAUNCH_HANDLERS[launch.entry, launch.value is None](
            functions, forms, unresolved, launch,
        )
    refused = _read_forms(context, forms, functions)
    unread = sorted([*unresolved, *refused], key=lambda launch: (launch.path, launch.line, launch.entry))
    packaged = frozenset(_packaging_definitions(context, classified))
    return partial(_consumed, context, functions, packaged), unread
