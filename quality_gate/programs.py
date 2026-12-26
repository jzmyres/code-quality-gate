"""Resolve module paths for packaging entries that consume definitions."""
from __future__ import annotations

from collections.abc import Mapping

from . import languages
from .adapter_core import AdapterContext
from .files import partition_languages


def module_paths(
    context: AdapterContext, classified: Mapping[str, str], modules: set[str],
) -> set[str]:
    """Return the files that the module names, or their main modules, resolve to."""
    if not modules:
        return set()
    found: set[str] = set()
    records = languages.Languages(context.language_drivers)
    for language, paths in partition_languages(classified).items():
        reader = records[language].module_paths
        if reader is not None:
            found |= reader(context, paths, modules)
    return found
