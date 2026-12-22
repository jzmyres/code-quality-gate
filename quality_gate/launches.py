"""Read the entries a command names by its interpreter's command-line contract."""
from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from itertools import islice
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import Protocol

from .files import SourceLanguage
from .shell_syntax import SHELL_INTERPRETERS, script_index


class Entry(StrEnum):
    """Name what a launch hands its interpreter to run."""

    FUNCTION = "function"
    FORM = "form"
    MODULE = "module"
    SCRIPT = "script"


@dataclass(frozen=True)
class Launch:
    """Locate one entry a launch names; VALUE is None when the source does not spell it."""

    path: str
    line: int
    entry: Entry
    value: str | None


type LaunchDriver = Callable[[Path, list[str]], list[Launch]]


@dataclass(frozen=True)
class Words[Word]:
    """Read the words of a command, whatever represents them."""

    literal: Callable[[Word], str | None]
    spread: Callable[[Word], bool]
    inline: Callable[[str], Word]


COMPUTED = "\ue000"
_TEXT_WORDS = Words[str | None](literal=lambda word: word, spread=lambda _word: False, inline=str)
_VERSION_CHARACTERS = "-.0123456789"
_PYTHON_OPTION = re.compile(rb"-(?![^-cmWX]*m).*", re.DOTALL)
_PYTHON_MODULE_OPTION = re.compile(rb"-[^-cmWX]*m(.*)", re.DOTALL)
_PYTHON_CODE_OPTION = re.compile(rb"-(?:[^-cmWX]*c.*)?", re.DOTALL)
_PYTHON_VALUE_OPTION = re.compile(rb"-(?:[^-cmWX]*[WX]|-check-hash-based-pycs)")
_EMACS_OPTIONS: dict[str, Entry | None] = {
    **dict.fromkeys((
        "-l", "-load", "--load", "-script", "--script", "-scriptload", "--scriptload", "-x",
    ), Entry.SCRIPT),
    **dict.fromkeys(("-f", "-funcall", "--funcall"), Entry.FUNCTION),
    **dict.fromkeys(("-eval", "--eval", "-execute", "--execute"), Entry.FORM),
    **dict.fromkeys(("-L", "-directory", "--directory", "--insert", "-insert", "-i")),
}


def _python_option_width(literal: bytes | None) -> int | None:
    """Return the option width, 0 for the script or module, or None for code or stdin."""
    if literal is None or not _PYTHON_OPTION.fullmatch(literal):
        return 0
    if literal == b"--":
        return -1
    if _PYTHON_CODE_OPTION.fullmatch(literal):
        return None
    return 2 if _PYTHON_VALUE_OPTION.fullmatch(literal) else 1


def _bytes(literal: str | None) -> bytes:
    return (literal or "").encode(errors="surrogatepass")


def _operand_index[Word](
    arguments: Sequence[Word], words: Words[Word], advance: Callable[[bytes | None], int | None],
) -> int | None:
    """Find the operand after an interpreter's options, or the spread argument that may hold it."""
    known = next((index for index, word in enumerate(arguments) if words.spread(word)), len(arguments))
    index = script_index([_bytes(words.literal(word)) for word in arguments[:known]], advance)
    return None if index is None else min(index, known)


def _python_entries[Word](
    _name: str, arguments: Sequence[Word], words: Words[Word],
) -> Sequence[tuple[Entry, Word]]:
    index = _operand_index(arguments, words, _python_option_width)
    if index is None or index >= len(arguments):
        return ()
    option = _PYTHON_MODULE_OPTION.fullmatch(_bytes(words.literal(arguments[index])))
    if option is None:
        return ((Entry.SCRIPT, arguments[index]),)
    if option[1]:
        return ((Entry.MODULE, words.inline(option[1].decode(errors="surrogatepass"))),)
    return tuple((Entry.MODULE, word) for word in arguments[index + 1:index + 2])


def _emacs_operand[Word](
    argument: Word, remaining: Iterator[Word], words: Words[Word],
) -> Iterator[tuple[Entry, Word]]:
    """Take the operand of an option that has one, and give it when the option runs it."""
    flag, inline, value = (words.literal(argument) or "").partition("=")
    if flag not in _EMACS_OPTIONS:
        return
    operands = (words.inline(value),) if inline else tuple(islice(remaining, 1))
    if (entry := _EMACS_OPTIONS[flag]) is not None:
        yield from ((entry, operand) for operand in operands)


def _emacs_entries[Word](
    _name: str, arguments: Sequence[Word], words: Words[Word],
) -> Iterator[tuple[Entry, Word]]:
    remaining = iter(arguments)
    for argument in remaining:
        if words.spread(argument):
            yield Entry.SCRIPT, argument
            return
        if words.literal(argument) == "--":
            return
        yield from _emacs_operand(argument, remaining, words)


def _shell_entries[Word](
    name: str, arguments: Sequence[Word], words: Words[Word],
) -> Sequence[tuple[Entry, Word]]:
    index = _operand_index(arguments, words, SHELL_INTERPRETERS[name.encode()].advance)
    return () if index is None else tuple((Entry.SCRIPT, word) for word in arguments[index:index + 1])


class _InterpreterContract(Protocol):
    def __call__[Word](
        self, name: str, arguments: Sequence[Word], words: Words[Word], /,
    ) -> Iterable[tuple[Entry, Word]]: ...


_CONTRACTS: Mapping[str | None, _InterpreterContract] = MappingProxyType({
    SourceLanguage.LISP: _emacs_entries,
    SourceLanguage.PYTHON: _python_entries,
    SourceLanguage.BASH: _shell_entries,
})


def command_entries[Word](
    command: Sequence[Word], words: Words[Word], *, search_path: bool,
) -> Sequence[tuple[Entry, Word]]:
    """Name the entries a command runs: its interpreter's operands, or the program it names by path."""
    program, *arguments = command
    literal = words.literal(program)
    name = PurePosixPath(literal or "").name.rstrip(_VERSION_CHARACTERS)
    contract = _CONTRACTS.get(SourceLanguage.of_interpreter(name))
    if contract is not None:
        return tuple(contract(name, arguments, words))
    if search_path and literal is not None and "/" not in literal:
        return ()
    return ((Entry.SCRIPT, program),)


def _spelled(word: str | None) -> str | None:
    return None if word is None or COMPUTED in word else word


def command_launches(path: str, line: int, command: Sequence[str | None]) -> Iterator[Launch]:
    """Locate the entries of a command; a word is None or holds COMPUTED where its text is computed."""
    if command:
        program, *arguments = command
        words = (_spelled(program), *arguments)
        for entry, value in command_entries(words, _TEXT_WORDS, search_path=True):
            yield Launch(path, line, entry, value if entry == Entry.FORM else _spelled(value))
