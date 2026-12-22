"""Find source comments outside the fixed table of tool-required lines."""
from __future__ import annotations

import hashlib
import io
import re
import tokenize
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Final

from . import ratchet, static_findings
from .json_input import JsonObject
from .launches import COMPUTED
from .policy import Layer
from .guidance import AdapterGuidance
from .adapter_core import (
    AdapterContext,
    AdapterDescriptor,
    ProfileRule,
    language_measurement,
    source_selection,
    CatalogRule,
    occurrence_spec,
)
from .files import MeasurementUnavailableError, partition_languages
from .gate_result import CheckResult, ResultField
from .python_syntax import read_python
from .runner import CheckDeadline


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
        return {ResultField.PATH: self.path, ResultField.LINE: self.line, "text": self.text}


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


@dataclass(frozen=True)
class CommentSource:
    """Give language readers their repository root, subprocess settings and remaining budget."""
    root: Path
    remaining_budget: Callable[[float], float]
    budget: int


type CommentDriver[Source, Row] = Callable[[Source, list[str]], tuple[list[Row], list[ReadError]]]


def _python_findings(source: Path, path: str) -> list[Finding]:
    _, content, encoding = read_python(path, source)
    has_bom = encoding == "utf-8-sig"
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


def _make_lines(text: str) -> Iterator[tuple[int, str, int | None]]:
    """Number each logical makefile line and locate its comment."""
    scan = _MakeComments()
    for number, line in _make_chunks(text):
        yield number, line, scan.scan(line)


def make_code(text: str) -> str:
    """Drop the comments of a makefile."""
    return "\n".join(line[:index] for _, line, index in _make_lines(text))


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
    for number, line, index in _make_lines(source.read_text(encoding="utf-8")):
        if index is not None:
            number += line.count("\n", 0, index)
            findings.append(Finding.from_text(path, number, line[index:].partition("\n")[0]))
    return findings


def measure_make(context: CommentSource, files: list[str]) -> tuple[list[Finding], list[ReadError]]:
    """Inspect make directives and recipe bodies using the current recipe prefix."""
    return read_files(context.root, files, _make_comments)


def measure_languages[Row](
    source: CommentSource, languages: Mapping[str, str | None], *,
    driver_for: Callable[[str | None], CommentDriver[CommentSource, Row]],
    unknown: str | None,
) -> tuple[list[Row], list[ReadError]]:
    """Collect each language reader's rows and failures; a file of no language reads `unknown` when given."""
    findings: list[Row] = []
    errors: list[ReadError] = []
    for language, paths in partition_languages(languages).items():
        try:
            driver = driver_for(language)
        except MeasurementUnavailableError as error:
            reason = unknown if language is None and unknown is not None else str(error)
            errors.extend(ReadError(path, f"{path}: {reason}") for path in paths)
            continue
        rows, failures = driver(source, paths)
        findings.extend(rows)
        errors.extend(failures)
    return findings, errors


def _measure(
    source: CommentSource, files: list[str], languages: Mapping[str, str | None], *,
    driver_for: Callable[[str | None], CommentDriver[CommentSource, Finding]],
) -> tuple[list[Finding], list[ReadError]]:
    """Report forbidden comments and files that could not be analyzed."""
    selected = {path: languages.get(path) for path in sorted(set(files))}
    findings, errors = measure_languages(
        source, selected, driver_for=driver_for, unknown="no comments driver",
    )
    return sorted(findings, key=lambda row: (row.path, row.line)), errors


def _run_comments(context: AdapterContext) -> CheckResult:
    driver_for: Callable[[str | None], CommentDriver[CommentSource, Finding]] = partial(
        language_measurement, context.language_drivers, ADAPTER.name,
    )
    run, selected, languages = source_selection(context)
    findings, errors = _measure(
        CommentSource(context.root, CheckDeadline.remaining, 30),
        selected, languages, driver_for=driver_for,
    )
    measurement: JsonObject = {"findings": [row.report() for row in findings]}
    return static_findings.source_occurrences(
        run,
        measurement,
        "comment",
        evidence=static_findings.SourceEvidence(
            rows=(
                static_findings.Occurrence(
                    row.path, row.signature, (ratchet.Location(row.path, row.line, row.line),),
                    dict(row.report()), rule=f"{ADAPTER.name}/comment",
                )
                for row in findings
            ),
            errors=[error.text for error in errors],
        ),
    )



_comments_spec = partial(occurrence_spec, metric_version="comments/1")


ADAPTER = AdapterDescriptor(
    "comments",
    (),
    _comments_spec,
    _run_comments,
    runs_suite=False,
    judges_tests=True,
    judges_non_code=True,
    file_local=True,
    measures="tree",
    profile_rule=ProfileRule(0, "comments", required=True, coverage_priority=4),
    layer=Layer.DETAIL,
    guidance=AdapterGuidance(
        principle="Express intent through code, names, types or tests so it stays tied to behavior.",
        fixes=(
            "Delete comments that repeat the code or describe obsolete behavior.",
            "Rename or simplify the code to express its intent directly.",
            "Encode a guarantee in a type, validation or test where it can be enforced.",
        ),
        refused=(
            "Moving the same comment to another place to avoid the check.",
            "Preserving disabled code in comments.",
        ),
    ),
    rules=CatalogRule.catalog(("python", "lisp", "bash", "make", "toml", "yaml"), "comment"),
)
