"""Find source comments outside the fixed table of tool-required lines."""
from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path, PurePath

from .files import MeasurementUnavailableError, partition_languages


MAKE = "make"
TOML = "toml"


def comment_language(path: str, language: str | None) -> str | None:
    if language is not None:
        return language
    name = PurePath(path).name.lower()
    if name in {"makefile", "gnumakefile"} or name.endswith(".mk"):
        return MAKE
    if name.endswith(".toml"):
        return TOML
    return None




@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    text: str
    signature: str | None = field(default=None, compare=False, repr=False)

    @classmethod
    def from_text(cls, path: str, line: int, text: str) -> Finding:
        signature = hashlib.sha256(text.encode("utf-8")).hexdigest()
        return cls(path, line, text[:60], signature)

    def report(self) -> dict[str, str | int]:
        return {"path": self.path, "line": self.line, "text": self.text}


@dataclass(frozen=True)
class ReadError:
    path: str
    text: str


_SHEBANG = r"#![ \t]*/[^ \t\r\n]+(?:[ \t]+[^\r\n]*)?"
_ALLOWED_LINES = {
    "shebang": _SHEBANG,
    "header": r";;; {name} --- (?=\S)[^\r\n]*\S  -\*- lexical-binding: t; -\*-",
    "commentary": r";;; Commentary:",
    "code": r";;; Code:",
    "footer": r";;; {name} ends here",
}


def _allowed(kind: str, text: str, name: str = "") -> bool:
    return re.fullmatch(_ALLOWED_LINES[kind].format(name=re.escape(name)), text) is not None


def _shebang_words(line: str) -> list[str]:
    return line[2:].split() if _allowed("shebang", line) else []


type ShellCommentParser = Callable[
    [bytes, str, Callable[[dict[str, object]], dict[str, type]]], dict[str, object]
]


@dataclass(frozen=True)
class CommentSource:
    root: Path
    parse_shell: ShellCommentParser
    remaining_budget: Callable[[float], float]
    emacs: str
    budget: int


type CommentDriver[Source, Row] = Callable[[Source, list[str]], tuple[list[Row], list[ReadError]]]


def _python_findings(
    source: Path, path: str, read: Callable[[Path, str], list[Finding]],
) -> list[Finding]:
    """Invoke the injected per-file Python reader."""
    return read(source, path)


def read_files[Item](
    root: Path, files: list[str], read: Callable[[Path, str], list[Item]],
    errors: tuple[type[Exception], ...] = (OSError, ValueError),
) -> tuple[list[Item], list[ReadError]]:
    findings, failures = [], []
    for path in files:
        try:
            findings.extend(read(root / path, path))
        except errors as error:
            detail = str(error).removeprefix(f"{path}: ")
            failures.append(ReadError(path, f"cannot read {path}: {detail}"))
    return findings, failures


_TOML_TOKENS = re.compile(
    r'"""(?:[^"\\]|\\[\s\S]|"(?!""))*"{3,5}'
    r"|'''(?:[^']|'(?!''))*'{3,5}"
    r'|"(?:[^"\\\n]|\\.)*"'
    r"|'[^'\n]*'"
    r"|(?P<comment>#[^\n]*)"
)


def _toml_comments(source: Path, path: str) -> list[Finding]:
    text = source.read_text(encoding="utf-8")
    findings = []
    line, offset = 1, 0
    for token in _TOML_TOKENS.finditer(text):
        line += text.count("\n", offset, token.start())
        if token.group("comment") is not None:
            findings.append(Finding.from_text(path, line, token[0]))
        offset = token.start()
    return findings


def measure_toml(context: CommentSource, files: list[str]) -> tuple[list[Finding], list[ReadError]]:
    return read_files(context.root, files, _toml_comments)


_MAKE_TOKENS = re.compile(r"\\[\s\S]|[$][$]|[$][({]|::?:?=|[:#;=(){}]")
_MAKE_RECIPE_PREFIX = re.compile(r"\s*\.RECIPEPREFIX\s*(?::+|\?|\+|!)?=\s*(.)?")
_MAKE_DEFINE = re.compile(r"\s*(?:(?:override|export|private)\s+)*define\s")
_MAKE_CLOSE = {"$(": ")", "${": "}", "(": ")", "{": "}"}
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


def _make_lines(text: str) -> Iterator[tuple[int, str]]:
    first, lines = 1, []
    for number, line in enumerate(text.split("\n"), 1):
        lines.append(line)
        if (len(line) - len(line.rstrip("\\"))) % 2 == 0:
            yield first, "\n".join(lines)
            first, lines = number + 1, []
    if lines:
        yield first, "\n".join(lines)


@dataclass
class _MakeComments:
    prefix: str = "\t"
    in_rule: bool = False
    definition: int = 0

    def scan(self, line: str) -> int | None:
        if self.in_rule and line.startswith(self.prefix):
            return _recipe_comment(line, 1, self.prefix)
        if self.definition and line.split(maxsplit=1)[:1] != ["endef"]:
            self.definition += bool(_MAKE_DEFINE.match(line))
            return None
        rule, inline, index = _make_separators(line)
        self.update_rule(line[:index].strip(), rule)
        if inline is not None:
            return _recipe_comment(line, inline, self.prefix)
        return index

    def update_rule(self, text: str, rule: bool) -> None:
        if text:
            self.in_rule = rule
            self.definition += bool(_MAKE_DEFINE.match(text)) - (text == "endef")
        if setting := _MAKE_RECIPE_PREFIX.fullmatch(text):
            self.prefix = setting[1] or "\t"


def _make_comments(source: Path, path: str) -> list[Finding]:
    findings = []
    scan = _MakeComments()
    for number, line in _make_lines(source.read_text(encoding="utf-8")):
        if (index := scan.scan(line)) is not None:
            number += line.count("\n", 0, index)
            findings.append(Finding.from_text(path, number, line[index:].partition("\n")[0]))
    return findings


def measure_make(context: CommentSource, files: list[str]) -> tuple[list[Finding], list[ReadError]]:
    return read_files(context.root, files, _make_comments)


def _unmeasured(path: str, language: str | None, error: MeasurementUnavailableError) -> ReadError:
    if language is None:
        return ReadError(path, f"{path}: no comments driver")
    return ReadError(path, f"{path}: {error}")


def measure(
    root: Path, files: list[str], languages: Mapping[str, str | None],
    parse_shell: ShellCommentParser,
    remaining_budget: Callable[[float], float],
    emacs: str = "emacs", budget: int = 30, *,
    driver_for: Callable[[str | None], CommentDriver[CommentSource, Finding]],
) -> tuple[list[Finding], list[ReadError]]:
    """Report forbidden comments and files that could not be analyzed."""
    source = CommentSource(root, parse_shell, remaining_budget, emacs, budget)
    findings: list[Finding] = []
    errors: list[ReadError] = []
    selected = {path: comment_language(path, languages.get(path)) for path in sorted(set(files))}
    for language, paths in partition_languages(selected).items():
        try:
            driver = driver_for(language)
        except MeasurementUnavailableError as error:
            errors.extend(_unmeasured(path, language, error) for path in paths)
            continue
        rows, failures = driver(source, paths)
        findings.extend(rows)
        errors.extend(failures)
    return sorted(findings, key=lambda row: (row.path, row.line)), errors
