"""Find comments and recipe commands in Makefiles."""
from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path

from .comments import CommentSource, Finding, ReadError, read_files
from .launches import COMPUTED


_MAKE_TOKENS = re.compile(r"\\[\s\S]|[$][$]|[$][({@%<?^+*|\w]|::?:?=|[:#;=(){}]")
_MAKE_RECIPE_PREFIX = re.compile(r"\s*\.RECIPEPREFIX\s*(?::+|\?|\+|!)?=\s*(.)?")
_MAKE_DEFINE = re.compile(r"\s*(?:(?:override|export|private)\s+)*define\s")
_MAKE_CLOSE = {"$(": ")", "${": "}", "(": ")", "{": "}"}
_MAKE_ASSIGNMENT = re.compile(
    r"\s*(?:(?:override|export|private)\s+)*([\w.-]+)\s*(\?|\+|::?:?)?=(.*)", re.DOTALL,
)
_MAKE_CONTINUATION = re.compile(r"\s*\\\n\s*")
_MAKE_CONDITIONAL = re.compile(r"(?:ifn?(?:eq|def)|else|endif)(?![^\s(])")
_SHELL_COMMENT_TOKENS = re.compile(
    r"""\\\n\0?|\\[\s\S]|\$\{[^}]*\}|'[^']*'|"(?:\\[\s\S]|[^"\\])*"|"""
    r"""[ \t;|&<>()]+|#|[^ \t;|&<>()#'"\\]+|."""
)


def _make_tokens(line: str) -> Iterator[tuple[str, int, int]]:
    tokens = _MAKE_TOKENS.finditer(line)
    for token in tokens:
        end = token.end()
        if token[0] in {"$(", "${"}:
            end = _make_reference_end(token[0], tokens, len(line))
        yield token[0], token.start(), end


def _make_reference_end(opener: str, tokens: Iterator[re.Match[str]], end: int) -> int:
    closing = [_MAKE_CLOSE[opener]]
    for token in tokens:
        value = token[0]
        if value == closing[-1]:
            closing.pop()
            if not closing:
                return token.end()
        elif value in _MAKE_CLOSE:
            closing.append(_MAKE_CLOSE[value])
    return end


def _make_separators(line: str) -> tuple[bool, int | None, int | None]:
    rule = assignment = False
    for token, start, end in _make_tokens(line):
        match token:
            case "#":
                return rule, None, start
            case ":" if not assignment:
                rule = True
            case "=" | ":=" | "::=" | ":::=" if not assignment:
                assignment = True
                rule = False
            case ";" if rule:
                return rule, end, None
    return rule, None, None


def _recipe_text(line: str) -> str:
    text = list(line)
    for token, start, end in _make_tokens(line):
        if token in {"$(", "${"}:
            text[start:end] = "x" * (end - start)
    return "".join(text)


def _recipe_comment(line: str, start: int, prefix: str) -> int | None:
    start = len(line) - len(line[start:].lstrip(" \t@+-"))
    boundary = True
    shell = _recipe_text(line).replace("\\\n" + prefix, "\\\n\0")
    for token in _SHELL_COMMENT_TOKENS.finditer(shell, start):
        text = token[0]
        if text.startswith("\\\n"):
            continue
        if boundary and text.startswith("#"):
            return token.start()
        boundary = text[0] in " \t;|&<>()"
    return None


@dataclass
class _MakeComments:
    prefix: str = "\t"
    in_rule: bool = False
    definition: int = 0
    recipe: int | None = None

    def scan(self, line: str) -> int | None:
        """Locate the comment of a logical line and record where its recipe command starts."""
        self.recipe = None
        if self.in_rule and line.startswith(self.prefix):
            self.recipe = 1
            return _recipe_comment(line, 1, self.prefix)
        if self.definition and line.split(maxsplit=1)[:1] != ["endef"]:
            self.definition += bool(_MAKE_DEFINE.match(line))
            return None
        rule, inline, index = _make_separators(line)
        self.update_rule(line[:index].strip(), rule=rule)
        if inline is not None:
            self.recipe = inline
            return _recipe_comment(line, inline, self.prefix)
        return index

    def update_rule(self, text: str, *, rule: bool) -> None:
        if text and not _MAKE_CONDITIONAL.match(text):
            self.in_rule = rule
            self.definition += bool(_MAKE_DEFINE.match(text)) - (text == "endef")
        if setting := _MAKE_RECIPE_PREFIX.fullmatch(text):
            self.prefix = setting[1] or "\t"


def _make_chunks(text: str) -> Iterator[tuple[int, str]]:
    """Number each logical makefile line."""
    first, lines = 1, []
    for number, line in enumerate(text.split("\n"), 1):
        lines.append(line)
        if (len(line) - len(line.rstrip("\\"))) % 2 == 0:
            yield first, "\n".join(lines)
            first, lines = number + 1, []
    if lines:
        yield first, "\n".join(lines)


def _expand_make(text: str, variables: Mapping[str, str], seen: frozenset[str]) -> str:
    """Write TEXT as the shell receives it, with COMPUTED for what only make can compute."""
    parts: list[str] = []
    copied = 0
    for token, start, end in _make_tokens(text):
        match token:
            case "$$":
                expansion = "$"
            case _ if token.startswith("$"):
                name = text[start + 1:end].strip("(){}")
                expansion = (
                    _expand_make(variables[name], variables, seen | {name})
                    if name in variables and name not in seen else COMPUTED
                )
            case _:
                continue
        parts.extend((text[copied:start], expansion))
        copied = end
    return "".join((*parts, text[copied:]))


def _conditional_step(line: str, depth: int) -> int:
    match = _MAKE_CONDITIONAL.match(line)
    if match is None:
        return depth
    if match[0] == "endif":
        return max(0, depth - 1)
    return depth if match[0] == "else" else depth + 1


def _assign_make(variables: dict[str, str], assignment: re.Match[str], *, conditional: bool) -> None:
    name, operator = assignment[1], assignment[2]
    if conditional:
        variables[name] = COMPUTED
        return
    value = _MAKE_CONTINUATION.sub(" ", assignment[3]).strip()
    if operator == "+" and name in variables:
        variables[name] = f"{variables[name]} {value}"
    elif operator != "?" or name not in variables:
        variables[name] = value


def make_recipes(text: str) -> Iterator[tuple[int, str]]:
    """Number each recipe command of a makefile, expanding the variables the makefile sets."""
    scan = _MakeComments()
    variables: dict[str, str] = {}
    recipes: list[tuple[int, str]] = []
    depth = 0
    for number, line in _make_chunks(text):
        comment = scan.scan(line)
        if scan.recipe is not None:
            recipes.append((number, line[scan.recipe:]))
        elif not scan.definition:
            header = line[:comment]
            if assignment := _MAKE_ASSIGNMENT.fullmatch(header):
                _assign_make(variables, assignment, conditional=bool(depth))
            else:
                depth = _conditional_step(header.strip(), depth)
    for number, command in recipes:
        yield number, _expand_make(command, variables, frozenset()).lstrip(" \t@+-")


def _make_comments(source: Path, path: str) -> list[Finding]:
    findings = []
    scan = _MakeComments()
    for number, line in _make_chunks(source.read_text(encoding="utf-8")):
        index = scan.scan(line)
        if index is not None:
            number += line.count("\n", 0, index)
            findings.append(Finding.from_text(path, number, line[index:].partition("\n")[0]))
    return findings


def measure_comments(context: CommentSource, files: list[str]) -> tuple[list[Finding], list[ReadError]]:
    """Inspect make directives and recipe bodies using the current recipe prefix."""
    return read_files(context.root, files, _make_comments)
