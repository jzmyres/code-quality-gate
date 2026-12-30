"""Read shared facts about Emacs Lisp source, launch options, tests, and environment accesses."""
from __future__ import annotations

import json
import re
from collections.abc import Iterator, Sequence
from itertools import islice
from pathlib import Path
from typing import Final

from .elisp import env_surface_command
from .json_input import array, load_json, mapping, optional_field
from .json_input import field as json_field
from .launches import Entry, Words
from .languages import EnvironmentFinding
from .run_state import RunState, read_result
from .runner import Scratch, read_child


_EMACS_OPTIONS: dict[str, Entry | None] = {
    **dict.fromkeys((
        "-l", "-load", "--load", "-script", "--script", "-scriptload", "--scriptload", "-x",
    ), Entry.SCRIPT),
    **dict.fromkeys(("-f", "-funcall", "--funcall"), Entry.FUNCTION),
    **dict.fromkeys(("-eval", "--eval", "-execute", "--execute"), Entry.FORM),
    **dict.fromkeys(("-L", "-directory", "--directory", "--insert", "-insert", "-i")),
}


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


def interpreter_entries[Word](
    _name: str, arguments: Sequence[Word], words: Words[Word],
) -> Iterator[tuple[Entry, Word]]:
    """Read the entries an Emacs Lisp command names after its options."""
    remaining = iter(arguments)
    for argument in remaining:
        if words.spread(argument):
            yield Entry.SCRIPT, argument
            return
        if words.literal(argument) == "--":
            return
        yield from _emacs_operand(argument, remaining, words)


def test_definitions(root: Path, path: str) -> bool:
    """Tell a test-flagged Emacs Lisp file that holds ERT cases from its support files."""
    try:
        return "(ert-deftest" in (root / path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return True


def measure_env_surface(
    root: Path, files: list[str], *, budget: int = 30,
) -> tuple[list[EnvironmentFinding], list[str]]:
    """Read selected Emacs Lisp files and return inventory rows and driver errors."""
    names = " ".join(json.dumps(path, ensure_ascii=False) for path in files)
    try:
        with Scratch.directory(prefix="qg-env-surface-") as temporary:
            report = RunState(Path(temporary)).result
            form = f"(qg-env-surface--run '({names}) {json.dumps(str(report), ensure_ascii=False)})"
            command = env_surface_command(form)
            read_child(command, cwd=root, budget=budget)
            document = mapping(read_result(report, load_json), "Emacs environment report")
        finding_rows = array(document.get("findings"), "Emacs environment findings")
        error_rows = array(document.get("errors"), "Emacs environment errors")
        findings = [
            EnvironmentFinding(
                optional_field(values.get("name"), str, "environment finding name"),
                json_field(values.get("path"), str, "environment finding path"),
                json_field(values.get("line"), int, "environment finding line"),
                json_field(values.get("access"), str, "environment finding access"),
                read=json_field(values.get("read"), bool, "environment finding read"),
            )
            for row in finding_rows
            for values in (mapping(row, "environment finding"),)
        ]
        errors = [json_field(error, str, "environment error") for error in error_rows]
        return findings, errors
    except (OSError, TypeError, ValueError, KeyError) as error:
        return [], [f"cannot read Emacs Lisp files {', '.join(files)}: {error}"]


_ELISP_HEADER: Final = "header"
_ELISP_COMMENTARY: Final = "commentary"
_ELISP_CODE: Final = "code"
_ELISP_FOOTER: Final = "footer"
_ELISP_ALLOWED_LINES = {
    _ELISP_HEADER: r";;; {name} --- (?=\S)[^\r\n]*\S  -\*- lexical-binding: t; -\*-",
    _ELISP_COMMENTARY: r";;; Commentary:",
    _ELISP_CODE: r";;; Code:",
    _ELISP_FOOTER: r";;; {name} ends here",
}


def _elisp_allowed(kind: str, text: str, name: str = "") -> bool:
    return re.fullmatch(_ELISP_ALLOWED_LINES[kind].format(name=re.escape(name)), text) is not None


def _elisp_sections(
    physical_lines: dict[int, str], first_code: int, commentary: int | None, code: int | None,
) -> dict[str, int]:
    if commentary is None or commentary >= first_code:
        return {}
    if not _elisp_allowed(_ELISP_COMMENTARY, physical_lines.get(commentary, "")):
        return {}
    sections = {_ELISP_COMMENTARY: commentary}
    if code is not None and commentary < code:
        sections[_ELISP_CODE] = code
    return sections


type CommentRow = tuple[int, str, str]
type CommentPositions = tuple[int, int, int | None, int | None]


def elisp_exempt_lines(
    rows: list[CommentRow], name: str, positions: CommentPositions, *, emacs_script: bool
) -> set[int]:
    """Recognize conventional Elisp markers only at their reader-confirmed positions."""
    last, first_code, commentary, code = positions
    physical_lines = {line: physical for line, _, physical in rows}
    eligible = {_ELISP_HEADER: 2 if emacs_script else 1, _ELISP_FOOTER: last}
    eligible.update(_elisp_sections(physical_lines, first_code, commentary, code))
    return {
        line for kind, line in eligible.items()
        if _elisp_allowed(kind, physical_lines.get(line, ""), name)
    }


_ELISP_FORM_TOKEN = re.compile(
    r'("(?:\\.|[^"\\])*")|;[^\n]*|(\?\\?.)|(\()|([^\s()\'";,]+)'
)


def clone_lines(root: Path, path: str) -> tuple[int, ...]:
    """Return list-form and expression starting lines in PATH."""
    text = (root / path).read_text(encoding="utf-8", errors="replace")
    return tuple(
        text.count("\n", 0, match.start()) + 1
        for match in _ELISP_FORM_TOKEN.finditer(text)
        if any(match.group(i) for i in (1, 2, 3, 4))
    )
