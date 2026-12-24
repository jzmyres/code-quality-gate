"""Read the policy commands and packaging entries that consume definitions."""
from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping

from . import module_graph
from .adapter_core import AdapterContext
from .files import SourceLanguage, partition_languages
from .policy import Config, ConfigDocument, DeclaredSuite, PolicyTable

type _Launch = tuple[str, tuple[str, ...]]


def policy_commands(config: Config) -> Iterator[_Launch]:
    """Give the words of each suite declaration the policy runs."""
    for check in config.checks.values():
        if isinstance(check.spec, DeclaredSuite):
            yield "", check.spec.declared_paths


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
