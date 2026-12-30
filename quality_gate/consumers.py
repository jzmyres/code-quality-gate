"""Measure what consumes a definition without referring to it: launches and declared interfaces."""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator, Mapping, Set
from functools import partial

from . import languages, programs
from .adapter_core import AdapterContext, refuse_language, run_readers, skip_language
from .files import partition_languages
from .launches import COMPUTED, ContractLookup, Entry, Launch, LaunchDriver, command_launches
from .policy import AdapterSpec, ConfigDocument, DeclaredSuite, PolicyTable


def _launches(
    context: AdapterContext, classified: Mapping[str, str], contracts: ContractLookup,
) -> Iterator[Launch]:
    driver_for: Callable[[str | None], LaunchDriver] = languages.Languages(
        context.language_drivers,
    ).reader("launches")
    yield from run_readers(
        partition_languages(classified), driver_for,
        lambda _language, driver, paths: driver(context.root, paths, contracts),
        missing=skip_language,
    )
    for check in context.config.checks.values():
        spec: AdapterSpec | DeclaredSuite = check.spec
        if isinstance(spec, DeclaredSuite):
            yield from command_launches(
                context.config.path.name, 1, spec.declared_paths, contracts=contracts,
            )


def _read_forms(
    context: AdapterContext, forms: Mapping[str, list[tuple[Launch, str]]],
    functions: defaultdict[str, set[str]],
) -> list[Launch]:
    """Collect function names from launched forms and return unreadable launches."""
    driver_for: Callable[[str | None], languages.FormDriver] = languages.Languages(
        context.language_drivers,
    ).reader("forms")

    def read(
        language: str, driver: languages.FormDriver, entries: list[tuple[Launch, str]],
    ) -> list[Launch]:
        found = driver(context.root, [text for _, text in entries])
        functions[language].update(*found)
        return [
            launch for (launch, _), names in zip(entries, found, strict=True)
            if COMPUTED in "".join(names)
        ]

    return run_readers(forms, driver_for, read, missing=refuse_language)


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
    classified = context.registered_languages(sorted(paths))
    declared = run_readers(
        partition_languages(classified), driver_for,
        lambda _language, driver, files: driver(context.root, files),
        missing=skip_language,
    )
    return frozenset(packaged).union(declared, (
        (path, name) for path, language in classified.items() for name in launched.get(language, ())
    ))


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
    for launch in _launches(context, classified, contracts):
        match launch:
            case Launch(value=None):
                unresolved.append(launch)
            case Launch(entry=Entry.FUNCTION, language=str(language), value=str(value)):
                functions[language].add(value)
            case Launch(entry=Entry.FORM, language=str(language), value=str(value)):
                forms[language].append((launch, value))
    refused = _read_forms(context, forms, functions)
    unread = sorted([*unresolved, *refused], key=lambda launch: (launch.path, launch.line, launch.entry))
    packaged = frozenset(_packaging_definitions(context, classified))
    return partial(_consumed, context, functions, packaged), unread
