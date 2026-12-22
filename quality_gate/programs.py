"""Measure the repository files that are run as programs."""
from __future__ import annotations

import posixpath
import re
from collections.abc import Callable, Iterable, Iterator, Mapping
from itertools import pairwise
from pathlib import Path

from . import languages, module_graph
from .adapter_core import AdapterContext, optional_driver
from .command import CommandSpec
from .comments import make_code
from .files import SourceLanguage, partition_languages
from .policy import Config, ConfigDocument, DeclaredSuite, PolicyTable

type _Launch = tuple[str, tuple[str, ...]]

_WORD = re.compile(r"[\w./+@-]+")


def _command_words(row: languages.Surface) -> tuple[str, ...]:
    words = (row.literal, *(row.vector or ()))
    return tuple(filter(None, words)) if row.role == languages.Surface.COMMAND else ()


def _surface_launches(context: AdapterContext, classified: Mapping[str, str]) -> Iterator[_Launch]:
    driver_for: Callable[
        [str | None], Callable[[Path, list[str]], list[languages.Surface]],
    ] = languages.Languages(context.language_drivers).reader("surfaces")
    for language, paths in partition_languages(classified).items():
        if (driver := optional_driver(driver_for, language)) is not None:
            yield from ((row.path, _command_words(row)) for row in driver(context.root, paths))


def policy_commands(config: Config) -> Iterator[_Launch]:
    """Give the words of each command and suite declaration the policy runs."""
    for check in config.checks.values():
        if isinstance(check.spec, CommandSpec):
            yield "", check.spec.run
        elif isinstance(check.spec, DeclaredSuite):
            yield "", check.spec.declared_paths


def _make_launches(root: Path, classified: Mapping[str, str]) -> Iterator[_Launch]:
    for path, language in classified.items():
        if language == SourceLanguage.MAKE:
            yield path, tuple(_WORD.findall(make_code((root / path).read_text(encoding="utf-8"))))


def _tables(parents: Iterable[PolicyTable], *names: str) -> list[PolicyTable]:
    """Read the named tables of each parent, or every table when no name is given."""
    found = (parent.optional_table(name) for parent in parents for name in names or parent.fields)
    return [table for table in found if table is not None]


def packaging_entries(context: AdapterContext) -> Iterator[tuple[str, str]]:
    """Name the module and the object of each script and entry point the root project declares."""
    if ConfigDocument.PROJECT_NAME not in context.inventory_files:
        return
    document = ConfigDocument.read(context.root / ConfigDocument.PROJECT_NAME).table
    projects = _tables([document], "project")
    groups = [*_tables(projects, "scripts", "gui-scripts"), *_tables(_tables(projects, "entry-points"))]
    entries = (group.string(name) for group in groups for name in group.fields)
    for entry in entries:
        module, _, attribute = entry.partition("[")[0].partition(":")
        yield module.strip(), attribute.strip()


def _launched_paths(root: Path, launch: _Launch) -> Iterator[str]:
    source, words = launch
    for word in words:
        for folder in (posixpath.dirname(source), ""):
            yield posixpath.relpath(posixpath.join(root, folder, word), root)


def module_paths(
    context: AdapterContext, classified: Mapping[str, str], modules: set[str],
) -> set[str]:
    """Return the Python files that the module names, or their main modules, resolve to."""
    if not modules:
        return set()
    modules = modules | {f"{name}.__main__" for name in modules}
    imports = module_graph.PythonImports.from_repository(context.root, context.config.python_import_roots)
    python = partition_languages(classified).get(SourceLanguage.PYTHON, [])
    return {path for path, names in imports.identities(python).items() if names & modules}


def program_files(context: AdapterContext) -> frozenset[str]:
    """Return the inventoried files that the repository launches or names as commands."""
    classified = context.registered_languages(sorted(context.inventory_files))
    launches = [
        *_surface_launches(context, classified), *policy_commands(context.config),
        *_make_launches(context.root, classified),
    ]
    graph = module_graph.read_graph(context, classified, module_graph.GraphExecution(
        evidence_dir=context.evidence_dir, driver_for=module_graph.edge_driver(context.language_drivers),
    ))
    targets = {edge.target for edge in graph.edges if edge.runs_program}
    modules = set(dict(packaging_entries(context)))
    for launch in launches:
        targets.update(_launched_paths(context.root, launch))
        modules.update(name for option, name in pairwise(launch[1]) if option == "-m")
    targets.update(module_paths(context, classified, modules))
    return frozenset(targets.intersection(context.inventory_files))
