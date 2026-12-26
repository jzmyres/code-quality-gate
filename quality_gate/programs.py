"""Resolve module paths for packaging entries that consume definitions."""
from __future__ import annotations

from collections.abc import Callable, Mapping

from . import languages
from .adapter_core import AdapterContext, run_readers, skip_language
from .files import partition_languages


def module_paths(
    context: AdapterContext, classified: Mapping[str, str], modules: set[str],
) -> set[str]:
    """Return the files that the module names, or their main modules, resolve to."""
    if not modules:
        return set()
    reader_for: Callable[[str | None], languages.ModulePathsDriver] = languages.Languages(
        context.language_drivers,
    ).reader("module_paths")
    return set(run_readers(
        partition_languages(classified), reader_for,
        lambda _language, reader, paths: reader(context, paths, modules),
        missing=skip_language,
    ))
