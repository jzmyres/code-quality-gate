"""Read shared facts about shell source, launch options, and test definitions."""
from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from . import shell_syntax
from .launches import Entry, Words, operand_index


def interpreter_entries[Word](
    name: str, arguments: Sequence[Word], words: Words[Word],
) -> Sequence[tuple[Entry, Word]]:
    """Read the entries a shell command names after its options."""
    index = operand_index(arguments, words, shell_syntax.SHELL_INTERPRETERS[name.encode()].advance)
    return () if index is None else tuple((Entry.SCRIPT, word) for word in arguments[index:index + 1])


def test_definitions(_root: Path, _path: str) -> bool:
    """Report that Bash source declares no test cases of its own."""
    return False


def is_private_name(name: str) -> bool:
    """Recognize the leading-underscore convention for private Bash bindings."""
    return name.startswith("_")
