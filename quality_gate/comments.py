"""Find source comments outside the fixed table of tool-required lines."""
from __future__ import annotations

import ast
import hashlib
import io
import re
import tokenize
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path, PurePath
from typing import Final

from . import policy, ratchet, static_findings
from .adapter_core import (
    AdapterContext,
    AdapterDescriptor,
    ProfileRule,
    adapter_selection,
    language_measurement,
    occurrence_spec,
)
from .files import MeasurementUnavailableError, partition_languages, source_languages
from .gate_result import LINE_FIELD, PATH_FIELD, CheckResult
from .json_input import JsonObject
from .runner import remaining_budget
from .shell_syntax import ShellFields, parse_shell

MAKE = "make"
TOML = "toml"
YAML = "yaml"


def comment_language(path: str, language: str | None) -> str | None:
    """Choose a comment reader using the detected language or a recognized configuration filename."""
    if language is not None:
        return language
    name = PurePath(path).name.lower()
    if name in {"makefile", "gnumakefile"} or name.endswith(".mk"):
        return MAKE
    if name.endswith(".toml"):
        return TOML
    if name.endswith((".yaml", ".yml")):
        return YAML
    return None


@dataclass(frozen=True)
class Finding:
    """Retain the source location, shortened text and optional digest needed to identify a forbidden comment.
    """
    path: str
    line: int
    text: str
    signature: str | None = field(default=None, compare=False, repr=False)

    @classmethod
    def from_text(cls, path: str, line: int, text: str) -> Finding:
        """Hash the entire original comment and retain its first sixty characters for the report."""
        signature = hashlib.sha256(text.encode("utf-8")).hexdigest()
        return cls(path, line, text[:60], signature)

    def report(self) -> dict[str, str | int]:
        """Emit the source location and display text without exposing the internal digest."""
        return {PATH_FIELD: self.path, LINE_FIELD: self.line, "text": self.text}


@dataclass(frozen=True)
class ReadError:
    """Associate a source file with the reason its contents could not be inspected."""
    path: str
    text: str


_SHEBANG = r"#![ \t]*/[^ \t\r\n]+(?:[ \t]+[^\r\n]*)?"
_SHEBANG_SECTION: Final = "shebang"
_HEADER: Final = "header"
_COMMENTARY: Final = "commentary"
_CODE: Final = "code"
_FOOTER: Final = "footer"
_ALLOWED_LINES = {
    _SHEBANG_SECTION: _SHEBANG,
    _HEADER: r";;; {name} --- (?=\S)[^\r\n]*\S  -\*- lexical-binding: t; -\*-",
    _COMMENTARY: r";;; Commentary:",
    _CODE: r";;; Code:",
    _FOOTER: r";;; {name} ends here",
}


def _allowed(kind: str, text: str, name: str = "") -> bool:
    return re.fullmatch(_ALLOWED_LINES[kind].format(name=re.escape(name)), text) is not None


def shebang_words(line: str) -> list[str]:
    """Split an eligible interpreter directive, yielding no words for ordinary comments."""
    return line[2:].split() if _allowed(_SHEBANG_SECTION, line) else []


def _elisp_sections(
    physical_lines: dict[int, str], first_code: int, commentary: int | None, code: int | None,
) -> dict[str, int]:
    if commentary is None or commentary >= first_code:
        return {}
    if not _allowed(_COMMENTARY, physical_lines.get(commentary, "")):
        return {}
    sections = {_COMMENTARY: commentary}
    if code is not None and commentary < code:
        sections[_CODE] = code
    return sections


type CommentRow = tuple[int, str, str]
type CommentPositions = tuple[int, int, int | None, int | None]


def elisp_exempt_lines(
    rows: list[CommentRow], name: str, positions: CommentPositions, *, emacs_script: bool
) -> set[int]:
    """Recognize conventional Elisp markers only at their reader-confirmed positions."""
    last, first_code, commentary, code = positions
    physical_lines = {line: physical for line, _, physical in rows}
    eligible = {_HEADER: 2 if emacs_script else 1, _FOOTER: last}
    eligible.update(_elisp_sections(physical_lines, first_code, commentary, code))
    return {
        line for kind, line in eligible.items()
        if _allowed(kind, physical_lines.get(line, ""), name)
    }


type ShellCommentParser = Callable[[bytes, str, ShellFields], JsonObject]


@dataclass(frozen=True)
class CommentSource:
    """Give language readers their repository root, subprocess settings and remaining budget."""
    root: Path
    parse_shell: ShellCommentParser
    remaining_budget: Callable[[float], float]
    budget: int


type CommentDriver[Source, Row] = Callable[[Source, list[str]], tuple[list[Row], list[ReadError]]]


def _python_findings(source: Path, path: str) -> list[Finding]:
    with tokenize.open(source) as stream:
        content = stream.read()
        has_bom = stream.encoding == "utf-8-sig"
    ast.parse(content, filename=path)
    tokens = tokenize.generate_tokens(io.StringIO(content).readline)
    return [
        Finding.from_text(path, token.start[0], token.string)
        for token in tokens if token.type == tokenize.COMMENT
        and not (token.start[0] == 1 and not has_bom and _allowed(_SHEBANG_SECTION, token.line.rstrip("\n")))
    ]


def measure_python(
    context: CommentSource, files: list[str],
) -> tuple[list[Finding], list[ReadError]]:
    """Scan valid Python source for comments, retaining read and parse failures."""
    errors = (OSError, SyntaxError, tokenize.TokenError, ValueError)
    return read_files(context.root, files, _python_findings, errors)


def read_files[Item](
    root: Path, files: list[str], read: Callable[[Path, str], list[Item]],
    errors: tuple[type[Exception], ...] = (OSError, ValueError),
) -> tuple[list[Item], list[ReadError]]:
    """Run the supplied parser on each path and collect recoverable read errors with the results."""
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
    """Report comments recognized by the TOML lexer across the selected files."""
    return read_files(context.root, files, _toml_comments)


_YAML_BLOCK_HEADER = re.compile(r"[|>](?:([1-9])[+-]?|[+-]([1-9])?)?(?=[ \t]|$)")
_YAML_DOCUMENT_MARKER = re.compile(r"(?:---|\.\.\.)(?=[ \t]|$)")
_YAML_PROPERTY = re.compile(r"![^ \t]*|&[^ \t,\[\]{}]+")
_YAML_QUOTES = {
    "'": re.compile(r"(?:[^']|'')*(')?"),
    '"': re.compile(r'(?:[^"\\]|\\.)*(")?\\?'),
}
_YAML_PLAIN = re.compile(r"(?:[^#:]+|:(?![ \t]|$)|(?<![ \t])#)+")
_YAML_FLOW_PLAIN = re.compile(r"(?:[^#:,\[\]{}]+|:(?![ \t,\[\]{}]|$)|(?<![ \t])#)+")


@dataclass
class _YamlBlock:
    minimum: int
    inferred: bool

    def contains(self, line: str) -> bool:
        if not line.strip(" \t"):
            return True
        indent = len(line) - len(line.lstrip(" "))
        if indent < self.minimum:
            return False
        if self.inferred:
            self.minimum = indent
            self.inferred = False
        return True


@dataclass
class _YamlComments:
    block: _YamlBlock | None = None
    quote: str | None = None
    flow_depth: int = 0
    plain_parent: int | None = None

    def _quoted_end(self, line: str, start: int) -> int:
        assert self.quote is not None
        token = _YAML_QUOTES[self.quote].match(line, start)
        assert token is not None
        if token[1]:
            self.quote = None
        return token.end()

    def _plain_end(self, line: str, start: int) -> int:
        pattern = _YAML_FLOW_PLAIN if self.flow_depth else _YAML_PLAIN
        token = pattern.match(line, start)
        return token.end() if token else start

    def _continues_plain(self, line: str, indent: int) -> bool:
        if self.plain_parent is None or line[indent:indent + 1] == "#":
            return False
        return bool(self.flow_depth) or indent > self.plain_parent

    def _start(self, line: str, indent: int) -> int:
        if self.quote is not None:
            return self._quoted_end(line, 0)
        if not indent and (marker := _YAML_DOCUMENT_MARKER.match(line)):
            return marker.end()
        if self._continues_plain(line, indent):
            return self._plain_end(line, indent)
        return indent

    def _set_block(self, header: re.Match[str], parent: int) -> None:
        width = header[1] or header[2]
        self.block = _YamlBlock(parent + int(width or "1"), inferred=width is None)

    def _separator(self, line: str, start: int) -> bool:
        char = line[start]
        following = line[start + 1:start + 2]
        return char in "-?:" and (following in ("", " ", "\t") or (char == ":" and self.flow_depth > 0))

    def scan(self, line: str) -> int | None:
        if self.block is not None and self.block.contains(line):
            return None
        self.block = None
        indent = len(line) - len(line.lstrip(" "))
        start = self._start(line, indent)
        if line.strip(" \t") and start == indent:
            self.plain_parent = None
        return self._scan_line(line, start, indent)

    def _scan_line(self, line: str, start: int, indent: int) -> int | None:
        parent = node = indent
        while start < len(line):
            char = line[start]
            if char in " \t":
                start += 1
            elif char == "#":
                self.plain_parent = None
                return start
            elif self._separator(line, start):
                parent = start if char == "-" else node
                start += 1
                node = len(line) - len(line[start:].lstrip(" \t"))
                self.plain_parent = None
            else:
                start = self._node_end(line, start, parent)
        return None

    def _node_end(self, line: str, start: int, parent: int) -> int:
        char = line[start]
        if char in _YAML_QUOTES:
            self.quote = char
            return self._quoted_end(line, start + 1)
        if char in "[{]},":
            self.flow_depth = max(0, self.flow_depth + (char in "[{") - (char in "]}"))
            self.plain_parent = None
            return start + 1
        if prop := _YAML_PROPERTY.match(line, start):
            return prop.end()
        if not self.flow_depth and (header := _YAML_BLOCK_HEADER.match(line, start)):
            self._set_block(header, parent)
            return header.end()
        self.plain_parent = parent
        return self._plain_end(line, start)


def _yaml_comments(source: Path, path: str) -> list[Finding]:
    findings = []
    scanner = _YamlComments()
    for number, line in enumerate(source.read_text(encoding="utf-8-sig").split("\n"), 1):
        if (start := scanner.scan(line)) is not None:
            findings.append(Finding.from_text(path, number, line[start:]))
    return findings


def measure_yaml(context: CommentSource, files: list[str]) -> tuple[list[Finding], list[ReadError]]:
    """Report YAML comments outside plain, quoted, and block scalar content."""
    return read_files(context.root, files, _yaml_comments)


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
        self.update_rule(line[:index].strip(), rule=rule)
        if inline is not None:
            return _recipe_comment(line, inline, self.prefix)
        return index

    def update_rule(self, text: str, *, rule: bool) -> None:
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
    """Inspect make directives and recipe bodies using the current recipe prefix."""
    return read_files(context.root, files, _make_comments)


def _unmeasured(path: str, language: str | None, error: MeasurementUnavailableError) -> ReadError:
    if language is None:
        return ReadError(path, f"{path}: no comments driver")
    return ReadError(path, f"{path}: {error}")


def _measure(
    source: CommentSource, files: list[str], languages: Mapping[str, str | None], *,
    driver_for: Callable[[str | None], CommentDriver[CommentSource, Finding]],
) -> tuple[list[Finding], list[ReadError]]:
    """Report forbidden comments and files that could not be analyzed."""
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


def _comment_occurrence(row: Finding) -> static_findings.Occurrence:
    location = ratchet.Location(row.path, row.line, row.line)
    return static_findings.Occurrence(row.path, row.signature, (location,), dict(row.report()))


def _comments_problems(findings: list[Finding], errors: list[ReadError]) -> list[str]:
    ordered = [(error.path, 0, error.text) for error in errors]
    ordered.extend((row.path, row.line, f"{row.path}:{row.line}: {row.text}") for row in findings)
    ordered.sort(key=lambda item: item[:2])
    return [text for _, _, text in ordered]


def _run_comments(context: AdapterContext) -> CheckResult:
    driver_for: Callable[[str | None], CommentDriver[CommentSource, Finding]] = partial(
        language_measurement, context.language_drivers, "comments",
    )
    _spec, start, selected, _classes = adapter_selection(context)
    languages = source_languages(context.root, selected, context.config, context.classes)
    findings, errors = _measure(
        CommentSource(context.root, parse_shell, remaining_budget, 30),
        selected, languages, driver_for=driver_for,
    )
    measurement: static_findings.SourceMeasurement = {"findings": [row.report() for row in findings]}
    if context.check.baseline is None:
        return static_findings.source_diagnostics(
            context, start, measurement, _comments_problems(findings, errors),
        )
    return static_findings.source_occurrences(
        context,
        start,
        measurement,
        "comment",
        evidence=static_findings.SourceEvidence(
            rows=(_comment_occurrence(row) for row in findings), errors=[error.text for error in errors]
        ),
    )



_comments_spec = partial(occurrence_spec, metric_version="comments/1")


ADAPTER = AdapterDescriptor(
    policy.AdapterName.COMMENTS,
    ("baseline",),
    _comments_spec,
    _run_comments,
    runs_suite=False,
    measures="tree",
    profile_rule=ProfileRule(0, "comments", required=True, coverage_priority=4),
    layer=policy.DETAIL_LAYER,
)
