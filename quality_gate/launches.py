"""Read the entries a command names by its interpreter's command-line contract."""
from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path, PurePosixPath
from typing import Literal, Protocol

from .files import SourceLanguage


class Entry(StrEnum):
    """Name what a launch hands its interpreter to run."""

    INTERPRETER = "interpreter"
    FUNCTION = "function"
    FORM = "form"
    MODULE = "module"
    SCRIPT = "script"


@dataclass(frozen=True)
class Words[Word]:
    """Read the words of a command, whatever represents them."""

    literal: Callable[[Word], str | None]
    spread: Callable[[Word], bool]
    inline: Callable[[str], Word]

    def encoded(self, word: Word) -> bytes:
        """Encode the literal portion of an argument for option parsing."""
        return (self.literal(word) or "").encode(errors="surrogatepass")

    def spread_prefix(self, arguments: Sequence[Word]) -> int:
        """Count the leading arguments before a spread word."""
        for index, word in enumerate(arguments):
            if self.spread(word):
                return index
        return len(arguments)


class InterpreterContract(Protocol):
    """Read the entries an interpreter's options and operands name."""

    def __call__[Word](
        self, name: str, arguments: Sequence[Word], words: Words[Word], /,
    ) -> Iterable[tuple[Entry, Word]]:
        """Read each entry the interpreter command runs."""
        ...


type ContractLookup = Callable[[str | None], InterpreterContract] | Literal[Entry.INTERPRETER]


@dataclass(frozen=True)
class Launch:
    """Locate one entry a launch names; VALUE is None when the source does not spell it."""

    path: str
    line: int
    entry: Entry
    value: str | None
    language: str | None = field(default=None, kw_only=True)


type LaunchDriver = Callable[[Path, list[str], ContractLookup], list[Launch]]


COMPUTED = "\ue000"
_TEXT_WORDS = Words[str | None](literal=lambda word: word, spread=lambda _word: False, inline=str)
_VERSION_CHARACTERS = "-.0123456789"


def script_index(
    words: Sequence[bytes | None], advance: Callable[[bytes | None], int | None],
) -> int | None:
    """Return where an interpreter's script stands, past the last word if missing, or None for code.

    ADVANCE gives the width of an option, 0 for the script, -1 after --, or None for code or stdin.
    """
    index = 0
    while index < len(words):
        width = advance(words[index])
        if width is None:
            return None
        if width <= 0:
            return index - width
        index += width
    return index


def operand_index[Word](
    arguments: Sequence[Word], words: Words[Word], advance: Callable[[bytes | None], int | None],
) -> int | None:
    """Find the operand after an interpreter's options, or the spread argument that may hold it."""
    known = words.spread_prefix(arguments)
    index = script_index([words.encoded(word) for word in arguments[:known]], advance)
    return None if index is None else min(index, known)


def command_entries[Word](
    command: Sequence[Word], words: Words[Word], *, search_path: bool,
    contracts: ContractLookup,
) -> tuple[str | None, Sequence[tuple[Entry, Word]]]:
    """Name the language and entries a command runs, or the program it names by path."""
    program, *arguments = command
    literal = words.literal(program)
    if literal is None:
        return None, ((Entry.SCRIPT, program),)
    name = PurePosixPath(literal).name.rstrip(_VERSION_CHARACTERS)
    language = SourceLanguage.of_interpreter(name)
    if language is not None:
        if contracts is Entry.INTERPRETER:
            return language, ((Entry.INTERPRETER, program),)
        contract = contracts(language)
        return language, tuple(contract(name, arguments, words))
    if search_path and "/" not in literal:
        return None, ()
    return None, ((Entry.SCRIPT, program),)


def _spelled(word: str | None) -> str | None:
    return None if word is None or COMPUTED in word else word


def command_launches(
    path: str, line: int, command: Sequence[str | None], contracts: ContractLookup,
) -> Iterator[Launch]:
    """Locate the entries of a command; a word is None or holds COMPUTED where its text is computed."""
    if command:
        program, *arguments = command
        words = (_spelled(program), *arguments)
        language, entries = command_entries(words, _TEXT_WORDS, search_path=True, contracts=contracts)
        for entry, value in entries:
            yield Launch(
                path, line, entry, value if entry == Entry.FORM else _spelled(value),
                language=language,
            )
