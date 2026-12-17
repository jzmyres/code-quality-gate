"""Measure shell comments, swallowed errors, and module dependencies."""
from __future__ import annotations

import json
import math
import re
import shlex
import shutil
from .module_graph import UnresolvedReference
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from functools import partial
from itertools import dropwhile
from pathlib import Path
from types import NoneType

from . import comments, compat_shims, crap
from . import shell_syntax, swallowed_errors
from .adapter_core import Measurement, Reporting
from .comments import Finding, shebang_words
from .files import PROCESS_LAUNCH, DynamicEvaluation
from .graph_evidence import (
    FunctionEvidence, FunctionSite, ReaderRefusal, SourceReadError, UnresolvedDiagnostic,
)
from .json_input import JsonObject
from .languages import (
    BASH, KIND_FUNCTION, KIND_TABLE, NAMESPACE_FUNCTION, NAMESPACE_VARIABLE, CallSite,
    EnvironmentFinding, FileIndex, FunctionShape,
    LiteralUse, Mutation, Mutants, NativeFunction, Owner,
    ShapeSources, Suppressions, Surface, SurfaceRole, TableReader, VariantShapes, Wrapper,
    has_letter, is_vocabulary_literal, source_mutation,
)
from .module_graph import Edge, ElispGraphRows, GraphSource, measured_path, unresolved


type _ShellScalar = str | bool | int | float | None
type _ShellValue = _ShellScalar | list[_ShellValue] | dict[str, _ShellValue]
type ShellParser = Callable[[bytes, str], JsonObject]


def _shell_comment_fields(node: JsonObject) -> dict[str, type]:
    if "Hash" not in node:
        return {}
    fields: dict[str, type] = {"Hash.Line": int}
    if "Text" in node:
        fields["Text"] = str
    return fields


def _shell_comment_nodes[Value](tree: dict[str, Value]) -> Iterator[dict[str, Value]]:
    pending: list[dict[str, Value] | Value] = [tree]
    while pending:
        node = pending.pop()
        if isinstance(node, list):
            pending.extend(reversed(node))
        if isinstance(node, dict):
            if "Hash" in node:
                yield node
            pending.extend(reversed(node.values()))


def _shell_comments(fields: _ShellFields, tree: JsonObject) -> Iterator[tuple[int, str]]:
    for node in _shell_comment_nodes(tree):
        text = "#" + fields.read(node, "Text", str) if "Text" in node else "#"
        yield fields.read(node, "Hash.Line", int), text


def _shell_findings(source: Path, path: str) -> list[Finding]:
    content = source.read_bytes()
    tree = shell_syntax.parse_shell(content, path, _shell_comment_fields)
    return [
        Finding.from_text(path, line, text)
        for line, text in _shell_comments(_ShellFields(path, content), tree)
        if not (line == 1 and content.startswith(b"#!") and shebang_words(text))
    ]


def _read_comments(context: comments.CommentSource, source: Path, path: str) -> list[Finding]:
    findings = _shell_findings(source, path)
    if context.remaining_budget(float("inf")) <= 0:
        raise ValueError("shfmt deadline exceeded")
    return findings


def measure_comments(
    context: comments.CommentSource, files: list[str],
) -> tuple[list[Finding], list[comments.ReadError]]:
    """Find shell comments while respecting the parser's source positions and valid interpreter lines."""
    return comments.read_files(
        context.root, files, lambda source, path: _read_comments(context, source, path),
    )


_SHELL_LITERAL = "Lit"
_SHELL_SINGLE_QUOTE = "SglQuoted"
_SHELL_DOUBLE_QUOTE = "DblQuoted"


_SHELL_BINARY_COMMAND = "BinaryCmd"
_SHELL_CASE_CLAUSE = "CaseClause"
_SHELL_IF_CLAUSE = "IfClause"
_SHELL_FILE = "File"
_SHELL_CALL = "CallExpr"
_SHELL_BLOCK = "Block"
_SHELL_SUBSHELL = "Subshell"
_SHELL_ARITHMETIC_COMMAND = "ArithmCmd"
_SHELL_BINARY_ARITHMETIC = "BinaryArithm"
_SHELL_TEST = "TestClause"
_SHELL_BINARY_TEST = "BinaryTest"
_SHELL_DECLARATION = "DeclClause"
_SHELL_FOR_CLAUSE = "ForClause"
_SHELL_LET_CLAUSE = "LetClause"

_SHELL_SCHEMA: dict[str, dict[str, list[str] | str | type]] = {
    _SHELL_FILE: {"Stmts": ["Stmt"]},
    "Stmt": {"Cmd": "", "Redirs": ["Redirect"]},
    _SHELL_CALL: {"Assigns": ["Assign"], "Args": ["Word"]},
    "Assign": {"Index": "", "Value": "Word", "Array": "ArrayExpr"},
    "Redirect": {"Word": "Word", "Hdoc": "Word"},
    _SHELL_BLOCK: {"Stmts": ["Stmt"]},
    _SHELL_SUBSHELL: {"Stmts": ["Stmt"]},
    _SHELL_IF_CLAUSE: {"Cond": ["Stmt"], "Then": ["Stmt"], "Else": "ElseClause"},
    "ElseClause": {"Cond": ["Stmt"], "Then": ["Stmt"], "Else": "ElseClause"},
    "WhileClause": {"Cond": ["Stmt"], "Do": ["Stmt"]},
    _SHELL_FOR_CLAUSE: {"Loop": "", "Do": ["Stmt"]},
    "WordIter": {"Items": ["Word"]},
    "CStyleLoop": {"Init": "", "Cond": "", "Post": ""},
    _SHELL_BINARY_COMMAND: {"X": "Stmt", "Y": "Stmt"},
    "FuncDecl": {"Body": "Stmt"},
    "Word": {"Parts": [""]},
    _SHELL_DOUBLE_QUOTE: {"Parts": [""]},
    "CmdSubst": {"Stmts": ["Stmt"]},
    "ProcSubst": {"Stmts": ["Stmt"]},
    "ParamExp": {"Index": "", "Slice": "Slice", "Repl": "Replace", "Exp": "Expansion"},
    "Slice": {"Offset": "", "Length": ""},
    "Replace": {"Orig": "Word", "With": "Word"},
    "Expansion": {"Op": str, "Word": "Word"},
    "ArithmExp": {"X": ""},
    _SHELL_ARITHMETIC_COMMAND: {"X": ""},
    _SHELL_BINARY_ARITHMETIC: {"X": "", "Y": ""},
    "UnaryArithm": {"X": ""},
    "ParenArithm": {"X": ""},
    _SHELL_TEST: {"X": ""},
    _SHELL_BINARY_TEST: {"X": "", "Y": ""},
    "UnaryTest": {"X": ""},
    "ParenTest": {"X": ""},
    _SHELL_CASE_CLAUSE: {"Word": "Word", "Items": ["CaseItem"]},
    "CaseItem": {"Patterns": ["Word"], "Stmts": ["Stmt"]},
    _SHELL_DECLARATION: {"Args": ["Assign"]},
    "ArrayExpr": {"Elems": ["ArrayElem"]},
    "ArrayElem": {"Index": "", "Value": "Word"},
    "TimeClause": {"Stmt": "Stmt"},
    "CoprocClause": {"Name": "Word", "Stmt": "Stmt"},
    _SHELL_LET_CLAUSE: {"Exprs": [""]},
    "TestDecl": {"Description": "Word", "Body": "Stmt"},
    _SHELL_LITERAL: {"Value": str},
    _SHELL_SINGLE_QUOTE: {},
    "ExtGlob": {},
}

_SHELL_OPTIONAL_FIELDS: dict[tuple[str, str], _ShellScalar | list[JsonObject]] = {
    (_SHELL_FILE, "Stmts"): [],
    ("Stmt", "Cmd"): None,
    ("Stmt", "Negated"): False,
    ("Stmt", "Redirs"): [],
    (_SHELL_CALL, "Assigns"): [],
    (_SHELL_CALL, "Args"): [],
    ("Assign", "Index"): None,
    ("Assign", "Naked"): False,
    ("Assign", "Value"): None,
    ("Assign", "Array"): None,
    ("Redirect", "Hdoc"): None,
    ("Redirect", "N"): None,
    (_SHELL_BLOCK, "Stmts"): [],
    (_SHELL_SUBSHELL, "Stmts"): [],
    (_SHELL_IF_CLAUSE, "Else"): None,
    ("ElseClause", "Cond"): [],
    ("ElseClause", "Else"): None,
    ("WordIter", "Items"): [],
    ("CStyleLoop", "Init"): None,
    ("CStyleLoop", "Cond"): None,
    ("CStyleLoop", "Post"): None,
    (_SHELL_DOUBLE_QUOTE, "Parts"): [],
    (_SHELL_DOUBLE_QUOTE, "Dollar"): False,
    (_SHELL_SINGLE_QUOTE, "Dollar"): False,
    (_SHELL_SINGLE_QUOTE, "Value"): "",
    ("CmdSubst", "Stmts"): [],
    ("ProcSubst", "Stmts"): [],
    ("ParamExp", "Index"): None,
    ("ParamExp", "Slice"): None,
    ("ParamExp", "Repl"): None,
    ("ParamExp", "Exp"): None,
    ("Slice", "Offset"): None,
    ("Slice", "Length"): None,
    ("Replace", "Orig"): None,
    ("Replace", "With"): None,
    ("Expansion", "Word"): None,
    (_SHELL_CASE_CLAUSE, "Items"): [],
    ("CaseItem", "Stmts"): [],
    (_SHELL_DECLARATION, "Args"): [],
    ("ArrayExpr", "Elems"): [],
    ("ArrayElem", "Index"): None,
    ("ArrayElem", "Value"): None,
    ("TimeClause", "Stmt"): None,
    ("CoprocClause", "Name"): None,
}


@dataclass(frozen=True)
class _ShellFields:
    source: str
    content: bytes

    def error(self, detail: str) -> ValueError:
        return ValueError(f"{self.source}: shfmt JSON {detail}")

    def value[Value](
        self, node: JsonObject, field: str, expected: type[Value], kind: str = "",
    ) -> Value | None:
        parent, _, key = field.rpartition(".")
        if parent:
            node = self.node(node, parent)
        try:
            value = node[key]
        except KeyError:
            if (kind, field) in _SHELL_OPTIONAL_FIELDS:
                default = _SHELL_OPTIONAL_FIELDS[kind, field]
                assert default is None or isinstance(default, expected)
                return default
            raise self.error(f"missing field {field}") from None
        if type(value) is not expected:
            raise self.error(f"field {field} must be {expected.__name__}")
        assert isinstance(value, expected)
        return value

    def read[Scalar: (str, int, bool)](
        self, node: JsonObject, field: str, expected: type[Scalar], kind: str = "",
    ) -> Scalar:
        value = self.value(node, field, expected, kind)
        assert isinstance(value, expected)
        return value

    def optional_node(self, node: JsonObject, field: str, kind: str) -> JsonObject | None:
        value = self.value(node, field, dict, kind)
        assert value is None or isinstance(value, dict)
        return value

    def node(self, node: JsonObject, field: str) -> JsonObject:
        value = self.value(node, field, dict)
        assert isinstance(value, dict)
        return value

    def nodes(self, node: JsonObject, field: str, kind: str = "") -> list[JsonObject]:
        value = self.value(node, field, list, kind)
        assert isinstance(value, list)
        if any(type(child) is not dict for child in value):
            raise self.error(f"field {field} must contain objects")
        return value


_SHELL_PATH_CHARS = rb"[A-Za-z0-9._/+-]+"
_SHELL_PATH = re.compile(_SHELL_PATH_CHARS)
_SHELL_POSSIBLE_RUN = re.compile(rb"[/{}*?\[]|^~|=~")
_SHELL_DIRECTORY_PARTS: dict[bytes, JsonObject] = {
    b'"$(dirname "$0")"': {
        "Type": "CmdSubst",
        "Stmts": [{"Cmd": {"Type": _SHELL_CALL, "Args": [
            {"Parts": [{"Type": _SHELL_LITERAL, "Value": "dirname"}]},
            {"Parts": [{"Type": _SHELL_DOUBLE_QUOTE, "Parts": [
                {"Type": "ParamExp", "Short": True, "Param": {"Value": "0"}},
            ]}]},
        ]}}],
    },
    b'"${BASH_SOURCE%/*}"': {
        "Type": "ParamExp",
        "Param": {"Value": "BASH_SOURCE"},
        "Exp": {"Op": "%", "Word": {"Parts": [{"Type": _SHELL_LITERAL, "Value": "/*"}]}},
    },
}
_SHELL_DIRECTORY_PATH = re.compile(
    rb"(" + rb"|".join(map(re.escape, _SHELL_DIRECTORY_PARTS)) + rb")(/" + _SHELL_PATH_CHARS + rb")"
)
_SHELL_LITERAL_LOCATIONS = {"Pos", "End", "ValuePos", "ValueEnd"}
_SHELL_SUBTREE_LOCATIONS = _SHELL_LITERAL_LOCATIONS | {"Position", "Left", "Right", "Rbrace"}
_ShellWord = tuple[list[JsonObject], bytes]


def _read_shell_file(root: Path, source: str, parse_shell: ShellParser) -> tuple[_ShellFields, JsonObject]:
    try:
        content = (root / source).read_bytes()
    except OSError as error:
        raise SourceReadError(f"{source}: {error}", stage="preparation") from error
    return _ShellFields(source, content), parse_shell(content, source)


def read_shell(
    root: Path, sources: Sequence[str], parse_shell: ShellParser | None,
    *, refusals: list[ReaderRefusal] | None = None,
) -> dict[str, tuple[_ShellFields, JsonObject]]:
    """Parse the selected shell sources and retain byte positions for later dependency diagnostics."""
    scripts = {}
    for source in sources:
        if parse_shell is None:
            raise ValueError(f"{source}: shell parser is required")
        try:
            scripts[source] = _read_shell_file(root, source, parse_shell)
        except SourceReadError as error:
            if refusals is None:
                raise
            refusals.append(error.refusal(source))
    return scripts


_SHELLCHECK_SUPPRESSION = re.compile(
    r"#\s*shellcheck\s(?:[^#]*\s)?(?:disable=|extended-analysis=false\b)"
)


def _suppressing_directives(fields: _ShellFields, tree: JsonObject) -> list[tuple[int, str]]:
    return sorted(
        (line, text) for line, text in _shell_comments(fields, tree)
        if _SHELLCHECK_SUPPRESSION.match(text)
    )


def _shell_suppressions(fields: _ShellFields, tree: JsonObject) -> Suppressions:
    """Split ShellCheck directives at the first command: those before it hold for the whole file."""
    statements = fields.nodes(tree, "Stmts", _SHELL_FILE)
    first = fields.read(statements[0], "Pos.Line", int) if statements else math.inf
    directives = _suppressing_directives(fields, tree)
    return (
        [line for line, _ in directives if line >= first],
        [(line, text) for line, text in directives if line < first],
    )


def measure_suppressions(
    root: Path, files: list[str], *, parse_shell: ShellParser,
) -> Iterator[tuple[str, Suppressions]]:
    """Read the line and file-wide ShellCheck suppressions in Bash files."""
    for path, script in read_shell(root, files, parse_shell).items():
        yield path, _shell_suppressions(*script)


def _shell_word(word: JsonObject, fields: _ShellFields) -> _ShellWord:
    parts = fields.nodes(word, "Parts")
    start = fields.read(word, "Pos.Offset", int)
    end = fields.read(word, "End.Offset", int)
    spelling = fields.content[start:end] if 0 <= start < end <= len(fields.content) else b""
    return parts, spelling


def _shell_literal(part: JsonObject, spelling: bytes, fields: _ShellFields) -> bool:
    return (
        fields.read(part, "Type", str) == _SHELL_LITERAL
        and not part.keys() - _SHELL_LITERAL_LOCATIONS - {"Type", "Value"}
        and spelling == fields.read(part, "Value", str).encode()
    )


def _shell_plain_word(word: _ShellWord, fields: _ShellFields) -> bool:
    parts, spelling = word
    return len(parts) == 1 and _shell_literal(parts[0], spelling, fields)


def _shell_subtree_value[Expected](
    actual: JsonObject, key: str, expected: Expected, fields: _ShellFields,
) -> bool:
    if isinstance(expected, dict):
        return _shell_subtree(fields.node(actual, key), expected, fields)
    if isinstance(expected, list):
        nodes = fields.nodes(actual, key)
        return len(nodes) == len(expected) and all(
            _shell_subtree(node, shape, fields) for node, shape in zip(nodes, expected, strict=True)
        )
    return fields.value(actual, key, type(expected)) == expected


def _shell_subtree(actual: JsonObject, expected: JsonObject, fields: _ShellFields) -> bool:
    """Match syntax fields, treating Dollar as a location only on ParamExp."""
    locations = _SHELL_SUBTREE_LOCATIONS | ({"Dollar"} if "Param" in expected else set())
    return actual.keys() - locations == expected.keys() and all(
        _shell_subtree_value(actual, key, value, fields) for key, value in expected.items()
    )

def _shell_directory_target(
    parts: list[JsonObject], prefix: bytes, tail: bytes, fields: _ShellFields,
) -> str | None:
    if len(parts) != 2:
        return None
    quote, literal = parts
    expected: JsonObject = {"Type": _SHELL_DOUBLE_QUOTE, "Parts": [_SHELL_DIRECTORY_PARTS[prefix]]}
    if _shell_subtree(quote, expected, fields) and _shell_literal(literal, tail, fields):
        return "." + tail.decode("ascii")
    return None


def _shell_target(word: _ShellWord, fields: _ShellFields) -> str | None:
    parts, spelling = word
    if _SHELL_PATH.fullmatch(spelling) and _shell_plain_word(word, fields):
        return spelling.decode("ascii")
    if directory := _SHELL_DIRECTORY_PATH.fullmatch(spelling):
        prefix, tail = directory.groups()
        return _shell_directory_target(parts, prefix, tail, fields)
    return None


_SHELL_ASSIGNMENT_PREFIX = re.compile(rb"[A-Za-z_][A-Za-z_0-9]*\+?=")
_SHELL_ACTIVE_LITERAL = b" \t\r\n\\'\x22`$*?[]{};|&<>()"


@dataclass
class _SourceWordProof:
    spelling: bytes
    allow_continuation: bool
    assignment_prefix: bool
    offset: int = 0

    def take(self, value: bytes, *, continuations: bool = False) -> bool:
        if not self.spelling.startswith(value, self.offset):
            return False
        self.offset += len(value)
        if continuations:
            self.skip_continuations()
        return True

    def skip_continuations(self) -> None:
        if self.allow_continuation:
            while self.take(b"\\\n"):
                pass

    def literal(self, value: bytes, *, quoted: bool) -> bool:
        for index, byte in enumerate(value):
            active = _unproved_quoted_byte(value, index, byte) if quoted else self.active(byte)
            if active or not self.take(bytes((byte,)), continuations=True):
                return False
        return True

    def active(self, byte: int) -> bool:
        if byte in _SHELL_ACTIVE_LITERAL:
            return True
        if byte != ord("~"):
            return False
        if self.offset == 0:
            return True
        return self.assignment_prefix and self.spelling[self.offset - 1] in b"=:"


def _unproved_quoted_byte(value: bytes, index: int, byte: int) -> bool:
    if byte == ord("\\"):
        return index + 1 == len(value) or value[index + 1] in b'\\`"$\n'
    return byte in b'`"$'


def _source_literal(part: JsonObject, proof: _SourceWordProof, fields: _ShellFields) -> bytes | None:
    value = fields.read(part, "Value", str).encode()
    return value if proof.literal(value, quoted=False) else None


def _source_single_quote(part: JsonObject, proof: _SourceWordProof, fields: _ShellFields) -> bytes | None:
    if fields.read(part, "Dollar", bool, _SHELL_SINGLE_QUOTE):
        return None
    value = fields.read(part, "Value", str, _SHELL_SINGLE_QUOTE).encode()
    if b"'" not in value and proof.take(b"'" + value + b"'", continuations=True):
        return value
    return None


def _source_quoted_literals(
    parts: list[JsonObject], proof: _SourceWordProof, fields: _ShellFields
) -> bytes | None:
    values = []
    for part in parts:
        if fields.read(part, "Type", str) != _SHELL_LITERAL:
            return None
        value = fields.read(part, "Value", str).encode()
        if not proof.literal(value, quoted=True):
            return None
        values.append(value)
    return b"".join(values)


def _source_double_quote(part: JsonObject, proof: _SourceWordProof, fields: _ShellFields) -> bytes | None:
    if fields.read(part, "Dollar", bool, _SHELL_DOUBLE_QUOTE) or not proof.take(b'"', continuations=True):
        return None
    value = _source_quoted_literals(fields.nodes(part, "Parts", _SHELL_DOUBLE_QUOTE), proof, fields)
    if value is not None and proof.take(b'"', continuations=True):
        return value
    return None


def _source_word_part(part: JsonObject, proof: _SourceWordProof, fields: _ShellFields) -> bytes | None:
    kind = fields.read(part, "Type", str)
    if kind == _SHELL_LITERAL:
        return _source_literal(part, proof, fields)
    if kind == _SHELL_SINGLE_QUOTE:
        return _source_single_quote(part, proof, fields)
    if kind == _SHELL_DOUBLE_QUOTE:
        return _source_double_quote(part, proof, fields)
    return None


def _source_word_bytes(
    parts: list[JsonObject], proof: _SourceWordProof, fields: _ShellFields,
) -> bytes | None:
    values = []
    for part in parts:
        value = _source_word_part(part, proof, fields)
        if value is None:
            return None
        values.append(value)
    if values and proof.offset == len(proof.spelling):
        return b"".join(values)
    return None


def _source_word(word: _ShellWord, fields: _ShellFields, *, head: bool = False) -> bytes | None:
    parts, spelling = word
    if not head and b"\\\n" in spelling:
        return None
    proof = _SourceWordProof(spelling, head, _SHELL_ASSIGNMENT_PREFIX.match(spelling) is not None)
    proof.skip_continuations()
    return _source_word_bytes(parts, proof, fields)


_UNVERIFIED_SOURCE_WORD = "path word is computed or cannot be verified"


@dataclass(frozen=True)
class _ShellDependency:
    kind: str
    path: str | None
    operand: str | None
    reason: str | None = None
    computed: bool = False


    def outside(self, source: str, line: int, all_targets: tuple[str, ...]) -> UnresolvedDiagnostic:
        """Record the failed resolution and the paths its operand still permits."""
        if self.path is None:
            detail = "target is outside the parser"
            reason = self.reason or _UNVERIFIED_SOURCE_WORD
        else:
            detail = f"unresolved path {self.path!r}"
            reason = "path has no measured target"
        return unresolved(
            source, line, reason, f"shell {self.kind}: {detail}",
            reference=UnresolvedReference(
                kind=self.kind, operand=self.operand, possible_targets=all_targets if self.computed else (),
            ),
        )


_SHELL_SOURCE = "source"
_SHELL_SOURCE_FORMS = frozenset({_SHELL_SOURCE.encode(), b"."})


def _shell_path_operand(kind: str, word: _ShellWord, fields: _ShellFields) -> _ShellDependency:
    spelling = word[1].decode(errors="replace")
    if _SHELL_DIRECTORY_PATH.fullmatch(word[1]):
        target = _shell_target(word, fields)
        return _ShellDependency(kind, target, spelling, computed=target is None)
    literal = _source_word(word, fields)
    if literal is None:
        return _ShellDependency(kind, None, spelling, computed=True)
    target = literal.decode("utf-8") if literal and b"\0" not in literal else None
    return _ShellDependency(kind, target, spelling)


def _shell_source_call(words: list[_ShellWord], fields: _ShellFields) -> _ShellDependency:
    if len(words) == 1:
        return _ShellDependency(_SHELL_SOURCE, None, None, "path operand is missing")
    dependency = _shell_path_operand(_SHELL_SOURCE, words[1], fields)
    if dependency.path is not None and dependency.path.startswith(("-", "+")):
        return replace(dependency, path=None, reason="path operand is an option")
    return dependency


_INTERPRETER_OPTION_WORD = re.compile(rb"[+-].+", re.DOTALL)


@dataclass(frozen=True)
class _InterpreterGrammar:
    long_options: Mapping[bytes, int]
    short_arguments: frozenset[int]
    command_flags: Mapping[bytes, frozenset[int]]

    def advance(self, literal: bytes | None) -> int | None:
        """Return the option width, 0 for the script, -1 after --, or None for code or stdin."""
        if literal is None or not _INTERPRETER_OPTION_WORD.fullmatch(literal):
            return 0
        if not literal.startswith(b"--") and not self.command_flags[literal[:1]].isdisjoint(literal[1:]):
            return None
        return self.width(literal)

    def width(self, literal: bytes) -> int:
        """Count the words an option takes, or return -1 for the end of the options."""
        if literal.startswith(b"--"):
            return self.long_options[literal] if literal in self.long_options else 1
        return 1 + int(not self.short_arguments.isdisjoint(literal[1:]))


_INTERPRETER_END_OPTIONS = {b"--": -1}
_SHELL_INTERPRETERS = {
    b"bash": _InterpreterGrammar(
        {**_INTERPRETER_END_OPTIONS, b"--rcfile": 2, b"--init-file": 2},
        frozenset(b"oO"), dict.fromkeys((b"-", b"+"), frozenset(b"cs")),
    ),
    b"sh": _InterpreterGrammar(
        _INTERPRETER_END_OPTIONS, frozenset(b"o"), {b"-": frozenset(b"cs"), b"+": frozenset(b"c")},
    ),
}


_DYNAMIC_INTERPRETERS = {
    **_SHELL_INTERPRETERS,
    b"dash": _SHELL_INTERPRETERS[b"sh"],
    b"rbash": _SHELL_INTERPRETERS[b"bash"],
    b"ksh": _SHELL_INTERPRETERS[b"sh"],
    b"mksh": _SHELL_INTERPRETERS[b"sh"],
    b"posh": _SHELL_INTERPRETERS[b"sh"],
}
_SHELL_DYNAMIC_HINT = re.compile(rb"\beval\b|sh\b(?:[^\n]|(?<=\\)\n)*[+-][A-Za-z]*c")
_SHELL_CODE_OPTION = re.compile(rb"[+-][A-Za-z]*c[A-Za-z]*")
_SHELL_PRINTERS = frozenset({b"echo", b"printf"})
_SHELL_BUILTIN_RUNNERS = frozenset({b"builtin", b"command"})


def _interpreter_script(
    words: list[_ShellWord], fields: _ShellFields, grammar: _InterpreterGrammar,
) -> _ShellWord | None:
    index = 0
    while index < len(words):
        advance = grammar.advance(_source_word(words[index], fields))
        if advance is None:
            return None
        if advance <= 0:
            return next(iter(words[index - advance:]), None)
        index += advance
    return None


def _direct_execute(command: _ShellWord, fields: _ShellFields) -> _ShellDependency | None:
    _, head = command
    if b"/" in head:
        target = _shell_target(command, fields)
        return _ShellDependency("execute", target, head.decode(errors="replace"), computed=target is None)
    if not _shell_plain_word(command, fields) or _SHELL_POSSIBLE_RUN.search(head):
        return _ShellDependency("execute", None, head.decode(errors="replace"), computed=True)
    return None


def _shell_execute_call(words: list[_ShellWord], fields: _ShellFields) -> _ShellDependency | None:
    command = words[0]
    if command[1] not in _SHELL_INTERPRETERS or not _shell_plain_word(command, fields):
        return _direct_execute(command, fields)
    script = _interpreter_script(words[1:], fields, _SHELL_INTERPRETERS[command[1]])
    if script is None:
        return None
    return _shell_path_operand("execute", script, fields)


def _option_width(literal: bytes | None, grammar: _InterpreterGrammar, *, evaluates: bool) -> int:
    """Count the words to pass before an interpreter's operand, or return 0 there and -1 at --.

    A computed word before -c may be an option, so it is passed; -- marks a computed script path.
    """
    if literal is None:
        return int(not evaluates)
    return grammar.width(literal) if _INTERPRETER_OPTION_WORD.fullmatch(literal) else 0


def _interpreter_code(
    words: list[_ShellWord], fields: _ShellFields, grammar: _InterpreterGrammar,
) -> _ShellWord | None:
    """Return the operand an interpreter evaluates as code, or None when it runs a script or stdin."""
    evaluates = False
    while words:
        literal = _source_word(words[0], fields)
        width = _option_width(literal, grammar, evaluates=evaluates)
        words = words[abs(width):]
        if width <= 0:
            break
        evaluates |= _SHELL_CODE_OPTION.fullmatch(literal or b"") is not None
    return words[0] if evaluates and words else None


def _interprets_data(name: bytes, words: list[_ShellWord], fields: _ShellFields) -> bool:
    if name not in _DYNAMIC_INTERPRETERS:
        return False
    code = _interpreter_code(words, fields, _DYNAMIC_INTERPRETERS[name])
    return code is not None and _source_word(code, fields) is None


def _runs_eval(names: list[bytes]) -> bool:
    command, *operands = dropwhile(_SHELL_BUILTIN_RUNNERS.__contains__, [*names, b""])
    return command == b"eval" and len(operands) > 1


def _program_name(word: _ShellWord, fields: _ShellFields) -> bytes:
    return (_source_word(word, fields, head=True) or b"").rsplit(b"/", 1)[-1]


def _shell_evaluators(words: list[_ShellWord], fields: _ShellFields) -> list[str]:
    """Name each evaluator of data in a call, including an interpreter that another command runs."""
    names = [_program_name(word, fields) for word in words]
    if names[0] in _SHELL_PRINTERS:
        return []
    return ["eval"] * _runs_eval(names) + [
        f"{name.decode()} -c" for index, name in enumerate(names)
        if _interprets_data(name, words[index + 1:], fields)
    ]


def _shell_dynamic_rows(fields: _ShellFields, tree: JsonObject) -> Iterator[DynamicEvaluation]:
    for node, kind in _shell_nodes(tree, fields):
        if kind == _SHELL_CALL and (args := fields.nodes(node, "Args", kind)):
            line = fields.read(node, "Pos.Line", int)
            words = [_shell_word(word, fields) for word in args]
            yield from (
                DynamicEvaluation(fields.source, line, name) for name in _shell_evaluators(words, fields)
            )


_SHELL_LAUNCH_HINT = re.compile(rb"[$`]")


def _shell_call_words(
    node: JsonObject, fields: _ShellFields, kind: str,
) -> list[_ShellWord] | None:
    args = fields.nodes(node, "Args", kind)
    if not args:
        return None
    return [_shell_word(arg, fields) for arg in args]


def _shell_call_program(
    node: JsonObject, fields: _ShellFields, kind: str,
) -> _ShellWord | None:
    words = _shell_call_words(node, fields, kind)
    if words is None:
        return None
    return _shell_program_word(words, fields)


def _shell_launch_rows(fields: _ShellFields, tree: JsonObject) -> Iterator[DynamicEvaluation]:
    for node, kind in _shell_nodes(tree, fields):
        if kind != _SHELL_CALL:
            continue
        word = _shell_call_program(node, fields, kind)
        if word is None:
            continue
        if _source_word(word, fields, head=True) is None:
            line = fields.read(node, "Pos.Line", int)
            yield DynamicEvaluation(fields.source, line, PROCESS_LAUNCH)


def measure_dynamic_evaluations(
    root: Path, files: list[str], *, parse_shell: ShellParser,
) -> list[DynamicEvaluation]:
    """Find shell eval, interpreter -c and unresolved program launches."""
    rows: list[DynamicEvaluation] = []
    for path in sorted(files):
        content = (root / path).read_bytes()
        if (
            _SHELL_DYNAMIC_HINT.search(content) is None
            and _SHELL_LAUNCH_HINT.search(content) is None
        ):
            continue
        tree = parse_shell(content, path)
        fields = _ShellFields(path, content)
        rows.extend(sorted(_shell_dynamic_rows(fields, tree)))
        rows.extend(_shell_launch_rows(fields, tree))
    return rows


def _shell_children(
    node: JsonObject, kind: str, schema: dict[str, list[str] | str | type], fields: _ShellFields,
) -> Iterator[tuple[JsonObject, str]]:
    for name, role in schema.items():
        if isinstance(role, list):
            yield from ((child, role[0]) for child in fields.nodes(node, name, kind))
        elif isinstance(role, type):
            fields.value(node, name, role, kind)
        elif (child := fields.optional_node(node, name, kind)) is not None:
            yield child, role


def _shell_schema(kind: str, fields: _ShellFields) -> dict[str, list[str] | str | type]:
    try:
        return _SHELL_SCHEMA[kind]
    except KeyError:
        raise fields.error(f"unsupported field Type value {kind!r}") from None


def _shell_nodes(
    tree: JsonObject, fields: _ShellFields, *, root_kind: str = "",
) -> Iterator[tuple[JsonObject, str]]:
    pending = [(tree, root_kind)]
    while pending:
        node, kind = pending.pop()
        kind = kind or fields.read(node, "Type", str)
        schema = _shell_schema(kind, fields)
        yield node, kind
        pending.extend(reversed(list(_shell_children(node, kind, schema, fields))))


_SHELL_NAME = re.compile(r"[A-Za-z_][A-Za-z_0-9]*")
_ENV_ASSIGNMENT = re.compile(rb"([A-Za-z_][A-Za-z_0-9]*)=")
_BASH_VARIABLES = frozenset("""
    _ BASH BASHOPTS BASHPID BASH_ALIASES BASH_ARGC BASH_ARGV BASH_ARGV0 BASH_CMDS
    BASH_COMMAND BASH_COMPAT BASH_ENV BASH_EXECUTION_STRING BASH_LINENO
    BASH_LOADABLES_PATH BASH_REMATCH BASH_SOURCE BASH_SUBSHELL BASH_TRAPSIG
    BASH_MONOSECONDS BASH_VERSINFO BASH_VERSION BASH_XTRACEFD CDPATH CHILD_MAX
    COLUMNS COMP_CWORD COMP_KEY COMP_LINE COMP_POINT COMP_TYPE COMP_WORDBREAKS
    COMP_WORDS COMPREPLY COPROC DIRSTACK EPOCHREALTIME EPOCHSECONDS EMACS ENV
    EUID EXECIGNORE FCEDIT FIGNORE FUNCNAME FUNCNEST GLOBSORT GLOBIGNORE GROUPS
    HISTCMD HISTCONTROL HISTFILE HISTFILESIZE HISTIGNORE HISTSIZE HISTTIMEFORMAT
    HOME HOSTFILE HOSTNAME HOSTTYPE IFS IGNOREEOF INPUTRC INSIDE_EMACS LANG
    LC_ALL LC_COLLATE LC_CTYPE LC_MESSAGES LC_NUMERIC LC_TIME LINENO LINES
    MACHTYPE MAIL MAILCHECK MAILPATH MAPFILE OLDPWD OPTARG OPTERR OPTIND OSTYPE
    PATH PIPESTATUS POSIXLY_CORRECT PPID PROMPT_COMMAND PROMPT_DIRTRIM PS0 PS1
    PS2 PS3 PS4 PWD RANDOM READLINE_ARGUMENT READLINE_LINE READLINE_MARK
    READLINE_POINT REPLY SECONDS SHELL SHELLOPTS SHLVL SRANDOM TIMEFORMAT TMOUT
    TMPDIR UID auto_resume histchars
""".split())


@dataclass
class _ShellEnvironment:
    fields: _ShellFields
    assigned: set[str]
    inferred: list[EnvironmentFinding]
    accesses: list[EnvironmentFinding]

    def record(self, name: str | None, node: JsonObject, access: str, operation: str) -> None:
        line = self.fields.read(node, "Pos.Line", int)
        row = EnvironmentFinding(name, self.fields.source, line, access, operation)
        (self.inferred if operation == "expansion" else self.accesses).append(row)

    def assignment(self, node: JsonObject, operation: str | None) -> None:
        name, assigned = _assignment_name(node, self.fields)
        if _SHELL_NAME.fullmatch(name) is None:
            return
        if assigned:
            self.assigned.add(name)
        if operation:
            self.record(name, node, "write", operation)

    def declaration(self, node: JsonObject) -> None:
        fields = self.fields
        variant = fields.read(node, "Variant.Value", str)
        options, operands = _declaration_arguments(fields.nodes(node, "Args", _SHELL_DECLARATION), fields)
        if b"p" in options or (variant == "export" and b"f" in options):
            return
        operation = variant if _declaration_exports(variant, options) else None
        for arg in operands:
            self.assignment(arg, operation)

    def call(self, node: JsonObject) -> None:
        fields = self.fields
        args = fields.nodes(node, "Args", _SHELL_CALL)
        for assignment in fields.nodes(node, "Assigns", _SHELL_CALL):
            self.assignment(assignment, "prefix assignment" if args else None)
        if args:
            self.command(args, node)

    def command(self, args: list[JsonObject], node: JsonObject) -> None:
        decoded = _source_word(_shell_word(args[0], self.fields), self.fields, head=True) or b""
        command = decoded.rsplit(b"/", 1)[-1]
        if decoded == b"read":
            self.read_assignments(args[1:])
        elif command in {b"env", b"printenv"}:
            self.environment_command(command, args[1:], node)

    def read_assignments(self, args: list[JsonObject]) -> None:
        fields = self.fields
        for arg in _shell_operands(args, fields, b"read"):
            name = _operand_literal(arg, fields).decode()
            if _SHELL_NAME.fullmatch(name):
                self.assigned.add(name)

    def expansion(self, node: JsonObject) -> None:
        name = self.fields.read(node, "Param.Value", str)
        if _SHELL_NAME.fullmatch(name) and name not in _BASH_VARIABLES:
            self.record(name, node, "read", "expansion")

    def environment_command(self, command: bytes, args: list[JsonObject], node: JsonObject) -> None:
        operation = command.decode()
        if not args:
            self.record(None, node, "computed", operation)
            return
        for arg in _shell_operands(args, self.fields, command):
            word = _shell_word(arg, self.fields)
            literal = _source_word(word, self.fields)
            if command == b"printenv":
                if literal is None:
                    self.record(None, arg, "computed", operation)
                else:
                    self.record(literal.decode(), arg, "read", operation)
                continue
            name = _literal_assignment(word, literal)
            if name is None:
                break
            self.assigned.add(name)
            self.record(name, arg, "write", operation)


def _literal_assignment(word: _ShellWord, literal: bytes | None) -> str | None:
    match = _ENV_ASSIGNMENT.match(literal or word[1].removeprefix(b'"'))
    return match[1].decode() if match else None


def _assignment_name(node: JsonObject, fields: _ShellFields) -> tuple[str, bool]:
    naked = fields.read(node, "Naked", bool, "Assign")
    if "Name" in node or not naked:
        return fields.read(node, "Name.Value", str), not naked
    value = fields.node(node, "Value")
    word = _shell_word(value, fields)
    literal = _source_word(word, fields)
    if literal is None:
        name = _literal_assignment(word, literal)
        return name or "", name is not None
    name, equals, _ = literal.decode().partition("=")
    return name, bool(equals)


def _shell_value_names(node: JsonObject, kind: str, fields: _ShellFields) -> Iterator[tuple[str, int]]:
    if kind == "WordIter":
        yield fields.read(node, "Name.Value", str), fields.read(node, "Pos.Line", int)
    for assign in _assignment_nodes(node, kind, fields):
        name, has_value = _assignment_name(assign, fields)
        if has_value:
            yield name, fields.read(assign, "Pos.Line", int)


def _assignment_nodes(node: JsonObject, kind: str, fields: _ShellFields) -> Sequence[JsonObject]:
    if kind == _SHELL_CALL and not fields.nodes(node, "Args", kind):
        return fields.nodes(node, "Assigns", kind)
    if kind == _SHELL_DECLARATION:
        return fields.nodes(node, "Args", kind)
    return ()


def _declaration_option(arg: JsonObject, fields: _ShellFields) -> bytes | None:
    if "Name" in arg or "Value" not in arg:
        return None
    value = fields.node(arg, "Value")
    literal = _operand_literal(value, fields)
    return literal if literal.startswith((b"-", b"+")) else None


def _declaration_arguments(args: list[JsonObject], fields: _ShellFields) -> tuple[bytes, list[JsonObject]]:
    options: list[bytes] = []
    for index, arg in enumerate(args):
        option = _declaration_option(arg, fields)
        if option is None:
            return b"".join(options), args[index:]
        if option == b"--":
            return b"".join(options), args[index + 1:]
        options.append(option)
    return b"".join(options), []


def _declaration_exports(variant: str, options: bytes) -> bool:
    if variant == "export":
        return True
    if variant in {"declare", "typeset"}:
        export_flags = re.compile(rb"[+-][^+-]*x[^+-]*").findall(options)
        return bool(export_flags) and export_flags[-1].startswith(b"-")
    return False


_SHELL_OPERAND_OPTIONS = {
    b"env": {b"-u", b"--unset", b"-C", b"--chdir", b"-S", b"--split-string", b"--argv0"},
    b"read": {b"-d", b"-i", b"-n", b"-N", b"-p", b"-t", b"-u"},
    b"printenv": set(),
}


def _operand_literal(arg: JsonObject, fields: _ShellFields) -> bytes:
    return _source_word(_shell_word(arg, fields), fields) or b""


def _shell_operands(args: list[JsonObject], fields: _ShellFields, command: bytes) -> Iterator[JsonObject]:
    remaining = iter(args)
    for arg in remaining:
        literal = _operand_literal(arg, fields)
        if literal == b"--":
            break
        if not literal.startswith(b"-"):
            yield arg
            break
        if literal in _SHELL_OPERAND_OPTIONS[command]:
            next(remaining, None)
    yield from remaining


def _shell_environment(fields: _ShellFields, tree: JsonObject) -> _ShellEnvironment:
    environment = _ShellEnvironment(fields, set(), [], [])
    for node, kind in _shell_nodes(tree, fields):
        if kind == _SHELL_CALL:
            environment.call(node)
        elif kind == _SHELL_DECLARATION:
            environment.declaration(node)
        elif kind == "WordIter":
            environment.assigned.add(fields.read(node, "Name.Value", str))
        elif kind == "ParamExp":
            environment.expansion(node)
    return environment


def measure_env_surface(root: Path, files: list[str]) -> tuple[list[EnvironmentFinding], list[str]]:
    """Extract static and computed environment accesses from parsed shell source."""
    findings, inferred, errors = [], [], []
    assigned: set[str] = set()
    for path in files:
        try:
            content = (root / path).read_bytes()
            tree = shell_syntax.parse_shell(content, path, lambda _node: {})
            environment = _shell_environment(_ShellFields(path, content), tree)
        except (OSError, ValueError) as error:
            errors.append(f"cannot read {path}: {str(error).removeprefix(f'{path}: ')}")
            continue
        assigned.update(environment.assigned)
        findings.extend(environment.accesses)
        inferred.extend(environment.inferred)
    findings.extend(row for row in inferred if row.name not in assigned)
    return findings, errors


def _shell_function_names(
    scripts: Mapping[str, tuple[_ShellFields, JsonObject]],
) -> frozenset[str]:
    names: set[str] = set()
    for fields, tree in scripts.values():
        for node, kind in _shell_nodes(tree, fields):
            if kind == "FuncDecl":
                names.add(fields.read(node, "Name.Value", str))
    return frozenset(names)


def _shell_language_program(program: str, functions: frozenset[str]) -> bool:
    return (
        program in _BASH_BUILTINS
        or program in _OPEN_GROUP_POSIX_UTILITIES
        or program in functions
    )


_SHELL_LAUNCH_WRAPPERS = frozenset({b"exec", b"command", b"builtin", b"env"})
_SHELL_WRAPPER_ARGUMENTS = {
    b"exec": frozenset({b"-a"}),
    b"command": frozenset(),
    b"builtin": frozenset(),
    b"env": _SHELL_OPERAND_OPTIONS[b"env"],
}


def _shell_wrapper_query(name: bytes, literal: bytes) -> bool:
    if name != b"command" or not literal.startswith(b"-"):
        return False
    return b"v" in literal or b"V" in literal


def _shell_wrapper_skips(name: bytes, literal: bytes) -> bool:
    if name == b"env" and _ENV_ASSIGNMENT.match(literal):
        return True
    return literal == b"--" or literal.startswith(b"-")


def _shell_wrapper_width(name: bytes, literal: bytes) -> int:
    if literal == b"--":
        return 1
    if literal in _SHELL_WRAPPER_ARGUMENTS[name]:
        return 2
    return 1


def _shell_wrapper_operand(name: bytes, words: list[_ShellWord], fields: _ShellFields) -> list[_ShellWord]:
    index = 0
    while index < len(words):
        word = words[index]
        literal = _source_word(word, fields)
        if literal is None:
            return words[index:]
        if _shell_wrapper_query(name, literal):
            return []
        if not _shell_wrapper_skips(name, literal):
            return words[index:]
        index += _shell_wrapper_width(name, literal)
    return []


def _shell_program_word(words: list[_ShellWord], fields: _ShellFields) -> _ShellWord | None:
    pending = words
    while pending:
        literal = _source_word(pending[0], fields, head=True)
        if literal is None:
            return pending[0]
        name = literal.rsplit(b"/", 1)[-1]
        if name not in _SHELL_LAUNCH_WRAPPERS:
            return pending[0]
        pending = _shell_wrapper_operand(name, pending[1:], fields)
    return None


def _shell_surface_rows(
    path: str, fields: _ShellFields, tree: JsonObject, functions: frozenset[str],
) -> Iterator[Surface]:
    for node, kind in _shell_nodes(tree, fields):
        if kind != _SHELL_CALL:
            continue
        word = _shell_call_program(node, fields, kind)
        if word is None:
            continue
        line = fields.read(node, "Pos.Line", int)
        literal = _source_word(word, fields, head=True)
        if literal is None:
            yield Surface(path, line, SurfaceRole.COMMAND, "", unresolved=True)
            continue
        program = literal.decode("utf-8", errors="replace")
        if not _shell_language_program(program, functions):
            yield Surface(path, line, SurfaceRole.COMMAND, program)


def measure_surfaces(
    root: Path, files: list[str], *, parse_shell: ShellParser,
) -> list[Surface]:
    """Report shell simple-command programs except builtins, measured functions and POSIX utilities."""
    scripts = read_shell(root, files, parse_shell)
    functions = _shell_function_names(scripts)
    return [
        row for path, (fields, tree) in scripts.items()
        for row in _shell_surface_rows(path, fields, tree, functions)
    ]


def shell_dependencies(
    shell: dict[str, tuple[_ShellFields, JsonObject]], *, functions: FunctionEvidence | None = None,
) -> Iterator[tuple[str, int, _ShellDependency]]:
    """Enumerate shell sourcing or execution calls with their parsed source coordinates."""
    for fields, tree in shell.values():
        yield from _shell_file_dependencies(tree, fields, functions)


def _shell_file_dependencies(
    tree: JsonObject, fields: _ShellFields, functions: FunctionEvidence | None,
) -> Iterator[tuple[str, int, _ShellDependency]]:
    for node, kind in _shell_nodes(tree, fields):
        if kind == "FuncDecl" and functions is not None:
            functions.definitions.append(FunctionSite(
                fields.source, fields.read(node, "Pos.Line", int), fields.read(node, "Name.Value", str),
            ))
        elif kind == _SHELL_CALL:
            line = fields.read(node, "Pos.Line", int)
            args = fields.nodes(node, "Args", _SHELL_CALL)
            if args:
                yield from _shell_graph_call(line, fields, args, functions)


def _shell_graph_call(
    line: int, fields: _ShellFields, args: list[JsonObject], functions: FunctionEvidence | None,
) -> Iterator[tuple[str, int, _ShellDependency]]:
    words = [_shell_word(word, fields) for word in args]
    head = _source_word(words[0], fields, head=True)
    if head in _SHELL_SOURCE_FORMS:
        yield fields.source, line, _shell_source_call(words, fields)
    else:
        if head and functions is not None:
            functions.calls.append(FunctionSite(fields.source, line, head.decode(errors="replace")))
        if dependency := _shell_execute_call(words, fields):
            yield fields.source, line, dependency


def measure_edges(graph: GraphSource, sources: list[str], _prepared: ElispGraphRows | None) -> Iterator[Edge]:
    """Resolve shell file dependencies or return the evidence that prevented a static target."""
    scripts = read_shell(
        graph.root, sources, shell_syntax.GRAPH_SHELL_PARSER, refusals=graph.evidence.reader_refusals,
    )
    functions = graph.evidence.functions.setdefault(BASH, FunctionEvidence())
    all_targets = tuple(sorted(graph.paths.values()))
    for source, line, call in shell_dependencies(scripts, functions=functions):
        path = call.path
        target = measured_path(graph.root, source, graph.paths, path) if path else None
        if target is not None:
            yield Edge(source, target, line, call.kind)
            continue
        graph.evidence.unresolved.append(call.outside(source, line, all_targets))


def _is_status_expansion(node: JsonObject) -> bool:
    parameter = node.get("Param")
    value = parameter.get("Value") if isinstance(parameter, dict) else None
    return (node.get("Type"), value) == ("ParamExp", "?")


def _observable_output(redirects: list[JsonObject], fields: _ShellFields, *, captured: bool) -> bool:
    """Whether standard output stays observable; a substitution CAPTURED it unless redirected."""
    silent = {b"/dev/null", b"-", b"1"} if captured else {b"/dev/null", b"-"}
    for redirect in reversed(redirects):
        descriptor = fields.optional_node(redirect, "N", "Redirect")
        if descriptor is not None and fields.read(descriptor, "Value", str) != "1":
            continue
        if fields.read(redirect, "Op", str).startswith(">"):
            word = fields.node(redirect, "Word")
            target = _source_word(_shell_word(word, fields), fields, head=True)
            return target not in silent
    return not captured


def _reporting_command(command: JsonObject, fields: _ShellFields) -> list[JsonObject]:
    if fields.read(command, "Type", str) != _SHELL_CALL:
        return []
    args = fields.nodes(command, "Args", _SHELL_CALL)
    if args and _source_word(_shell_word(args[0], fields), fields, head=True) in _SHELL_PRINTERS:
        return args[1:]
    return []


def _reports_status(stmt: JsonObject, fields: _ShellFields, *, captured: bool) -> bool:
    """Whether STMT prints the failed status `$?` where it can be observed."""
    command = fields.optional_node(stmt, "Cmd", "Stmt")
    if command is None:
        return False
    args = _reporting_command(command, fields)
    redirects = fields.nodes(stmt, "Redirs", "Stmt")
    if not _observable_output(redirects, fields, captured=captured):
        return False
    return any(
        _is_status_expansion(node)
        for argument in args for node, _ in _shell_nodes(argument, fields, root_kind="Word")
    )


def _arguments_report_status(args: list[JsonObject], fields: _ShellFields) -> bool:
    for argument in args:
        for node, kind in _shell_nodes(argument, fields, root_kind="Word"):
            if kind == "CmdSubst":
                statements = fields.nodes(node, "Stmts", kind)
                if statements and _reports_status(statements[0], fields, captured=True):
                    return True
    return False


def _unmeasurable_fallback(node: JsonObject, fields: _ShellFields, detail: str) -> ValueError:
    line = fields.read(node, "OpPos.Line", int)
    return ValueError(f"{fields.source}:{line}: shell fallback cannot be measured: {detail}")


_SHELL_GROUPS = frozenset({_SHELL_BLOCK, _SHELL_SUBSHELL})


@dataclass(frozen=True)
class _FallbackStatus:
    """The statement whose status a fallback leaves, and the group statement that first sees `$?`."""

    final: JsonObject
    negated: bool
    first: JsonObject | None


def _group_statements(statement: JsonObject, fields: _ShellFields) -> list[JsonObject] | None:
    """The statements of a brace group or subshell, or None for any other command."""
    command = fields.optional_node(statement, "Cmd", "Stmt")
    if command is None:
        return None
    kind = fields.read(command, "Type", str)
    return fields.nodes(command, "Stmts", kind) if kind in _SHELL_GROUPS else None


def _fallback_status(node: JsonObject, fields: _ShellFields) -> _FallbackStatus:
    """Follow brace groups and subshells to the last statement, whose status they return."""
    statement = fields.node(node, "Y")
    negated = fields.read(statement, "Negated", bool, "Stmt")
    first = None
    while (statements := _group_statements(statement, fields)) is not None:
        if not statements:
            raise _unmeasurable_fallback(node, fields, "fallback group is empty")
        first = statements[0] if first is None else first
        statement = statements[-1]
        negated ^= fields.read(statement, "Negated", bool, "Stmt")
    return _FallbackStatus(statement, negated, first)


def _fallback_args(node: JsonObject, right: JsonObject, fields: _ShellFields) -> list[JsonObject]:
    """The fallback command's arguments; an assignment-only fallback has none."""
    command = fields.optional_node(right, "Cmd", "Stmt")
    if command is None or fields.read(command, "Type", str) != _SHELL_CALL:
        raise _unmeasurable_fallback(node, fields, "fallback is not a simple command")
    args = fields.nodes(command, "Args", _SHELL_CALL)
    if args:
        return args
    if fields.nodes(command, "Assigns", _SHELL_CALL):
        return args
    raise _unmeasurable_fallback(node, fields, "fallback has no command")


_DISCARDING_FALLBACKS = {(b"true", False): b"true", (b":", False): b":", (b"false", True): b"! false"}


def _shell_fallback(node: JsonObject, fields: _ShellFields) -> bytes | None:
    status = _fallback_status(node, fields)
    args = _fallback_args(node, status.final, fields)
    if not args:
        return None
    head = _source_word(_shell_word(args[0], fields), fields, head=True)
    if head is None:
        raise _unmeasurable_fallback(node, fields, "fallback command is not a literal word")
    target = _DISCARDING_FALLBACKS.get((head, status.negated))
    return None if target is None or _status_reported(status, args, fields) else target


def _status_reported(status: _FallbackStatus, args: list[JsonObject], fields: _ShellFields) -> bool:
    """Whether the fallback prints the failed status in its arguments or its group's first statement."""
    if _arguments_report_status(args[1:], fields):
        return True
    first = status.first
    return first is not None and first is not status.final and _reports_status(first, fields, captured=False)


def _shell_swallowed_rows(fields: _ShellFields, tree: JsonObject) -> Iterator[swallowed_errors.Finding]:
    for node, kind in _shell_nodes(tree, fields):
        if kind != _SHELL_BINARY_COMMAND or fields.read(node, "Op", str) != "||":
            continue
        target = _shell_fallback(node, fields)
        if target is not None:
            line = fields.read(node, "OpPos.Line", int)
            start = fields.read(node, "Pos.Offset", int)
            end = fields.read(node, "End.Offset", int)
            signature = fields.content[start:end].decode(errors="replace")
            yield swallowed_errors.Finding(fields.source, line, "bash", f"|| {target.decode()}", signature)


def _read_swallowed(
    context: comments.CommentSource, source: Path, path: str,
) -> list[swallowed_errors.Finding]:
    content = source.read_bytes()
    tree = shell_syntax.parse_shell(content, path, lambda _node: {})
    rows = list(_shell_swallowed_rows(_ShellFields(path, content), tree))
    if context.remaining_budget(float("inf")) <= 0:
        raise ValueError("shfmt deadline exceeded")
    return rows


def measure_swallowed_errors(
    context: comments.CommentSource, files: list[str],
) -> tuple[list[swallowed_errors.Finding], list[comments.ReadError]]:
    """Locate constructs that intentionally discard shell command status."""
    return comments.read_files(context.root, files, partial(_read_swallowed, context))


_BASH_BUILTINS = frozenset("""
    . : [ alias bg bind break builtin caller cd command compgen complete compopt
    continue declare dirs disown echo enable eval exec exit export false fc fg
    getopts hash help history jobs kill let local logout mapfile popd printf pushd
    pwd read readarray readonly return set shift shopt source test times trap true
    type typeset ulimit umask unalias unset wait
""".split())

_OPEN_GROUP_POSIX_UTILITIES_SOURCE = (
    "Open Group Base Specifications Issue 8, Utilities index"
)
_OPEN_GROUP_POSIX_UTILITIES = frozenset("""
    admin alias ar asa at awk basename batch bc bg c17 cal calendar cat cd cflow
    chgrp chmod chown cksum cmp comm command compress cp crontab csplit ctags cut
    cxref date dd delta df diff dirname du echo ed env ex expand expr false fc fg
    file find fold fort77 fuser gencat get getconf getent getopts grep hash head
    iconv id ipcrm ipcs jobs join kill lex link ln locale localedef logger logname
    lp ls m4 mail mailx make man mkdir mkfifo mktemp mknod more mv newgrp nice nl
    nm nohup od paste patch pathchk pax pr print printf prs ps pwd qalter qdel
    qhold qmove qmsg qrerun qrls qselect qsig qstat qsub read renice rm rmdel
    rmdir sact sccs sdiff sed sh sleep sort split strings strip stty tabs tail
    talk tee test time times tput tr true tsort tty type ulimit umask unalias
    uname uncompress unexpand uniq unlink uucp uudecode uuencode uustat uux val
    vi wait wc what who write xargs yacc zcat
""".split())


def _simple_shell_command(statement: JsonObject, fields: _ShellFields) -> JsonObject | None:
    if fields.nodes(statement, "Redirs", "Stmt") or any(
        statement.get(flag) for flag in ("Negated", "Background", "Coprocess")
    ):
        return None
    return fields.optional_node(statement, "Cmd", "Stmt")


def _shell_forward_call(body: JsonObject, fields: _ShellFields) -> JsonObject | None:
    group = _simple_shell_command(body, fields)
    if group is None:
        return None
    kind = fields.read(group, "Type", str)
    if "Stmts" not in _SHELL_SCHEMA[kind]:
        return None
    statements = fields.nodes(group, "Stmts", kind)
    if len(statements) == 1:
        return _simple_shell_command(statements[0], fields)
    return None


def _shell_call_args(call: JsonObject | None, fields: _ShellFields) -> list[JsonObject]:
    if call is None or call.get("Type") != _SHELL_CALL or fields.nodes(call, "Assigns", _SHELL_CALL):
        return []
    return fields.nodes(call, "Args", _SHELL_CALL)


def _shell_forward_target(body: JsonObject, fields: _ShellFields) -> tuple[str, bool] | None:
    args = _shell_call_args(_shell_forward_call(body, fields), fields)
    if len(args) != 2 or _shell_word(args[1], fields)[1] != b'"$@"':
        return None
    word = _shell_word(args[0], fields)
    target = _source_word(word, fields, head=True)
    return (target or word[1]).decode(errors="replace"), bool(target)


def _shell_shim_rows(
    context: compat_shims.Source, source: Path, path: str,
) -> list[tuple[str, compat_shims.Finding | None, bool]]:
    content = source.read_bytes()
    tree = shell_syntax.parse_shell(content, path, lambda _node: {})
    fields = _ShellFields(path, content)
    rows: list[tuple[str, compat_shims.Finding | None, bool]] = []
    for node, kind in _shell_nodes(tree, fields):
        if kind == "FuncDecl":
            alias = fields.read(node, "Name.Value", str)
            forward = _shell_forward_target(fields.node(node, "Body"), fields)
            if forward is None:
                rows.append((alias, None, False))
                continue
            target, literal = forward
            line = fields.read(node, "Pos.Line", int)
            rows.append((alias, compat_shims.Finding(path, line, alias, target), literal))
    if context.remaining_budget(float("inf")) <= 0:
        raise ValueError("shfmt deadline exceeded")
    return rows


def measure_compat_shims(
    context: compat_shims.Source, files: list[str],
) -> tuple[list[compat_shims.Finding], list[comments.ReadError]]:
    """Collect forwarding shell wrappers from parsed function bodies."""
    rows, errors = comments.read_files(context.root, files, partial(_shell_shim_rows, context))
    names = {name for name, _, _ in rows}
    findings = []
    for _, row, literal in rows:
        if row is None:
            continue
        match _shell_target_status(context.root, row, names, literal=literal):
            case True:
                findings.append(row)
            case None:
                errors.append(row.unmeasured())
    return findings, errors


def _shell_target_status(
    root: Path, row: compat_shims.Finding, names: set[str], *, literal: bool,
) -> bool | None:
    if not literal:
        return None
    if row.target == row.alias:
        return False
    if row.target in names:
        return True
    return False if _external_shell_target(root, row.target) else None


def _external_shell_target(root: Path, name: str) -> bool:
    if name in _BASH_BUILTINS:
        return True
    command = shutil.which(str(root / name) if "/" in name else name)
    return command is not None and not Path(command).resolve().is_relative_to(root)


def _variant_shell_text(word: JsonObject, fields: _ShellFields) -> str | None:
    value = _source_word(_shell_word(word, fields), fields)
    if value is None:
        return None
    literal = value.decode()
    return literal if has_letter(literal) else None


def _variant_shell_literal(word: JsonObject, fields: _ShellFields) -> str | None:
    value = _variant_shell_text(word, fields)
    return value if value is not None and len(value) >= 2 else None


def _variant_shell_subject(word: JsonObject, fields: _ShellFields) -> str | None:
    parts = fields.nodes(word, "Parts")
    match parts:
        case [{"Type": "DblQuoted", "Parts": list() as inner}]:
            parts = inner
    match parts:
        case [{"Type": "ParamExp", "Param": {"Value": str() as name}, **syntax}]:
            if syntax.keys() <= _VARIANT_PARAMETER_FIELDS:
                return name
    return None


_VARIANT_PARAMETER_FIELDS = _SHELL_LITERAL_LOCATIONS | {"Dollar", "Rbrace", "Short"}
_VARIANT_TEST_OPS = {"=", "==", "!="}


def _variant_shell_test(command: JsonObject, fields: _ShellFields) -> tuple[JsonObject, JsonObject] | None:
    match command:
        case {
            "Type": kind,
            "X": {"Type": expression, "Op": op, "X": dict() as left, "Y": dict() as right},
        } if kind == _SHELL_TEST and expression == _SHELL_BINARY_TEST:
            return (left, right) if op in _VARIANT_TEST_OPS else None
        case {"Type": kind, "Args": _} if kind == _SHELL_CALL:
            return _variant_shell_test_args(fields.nodes(command, "Args"), fields)
    return None


def _variant_shell_test_args(
    args: list[JsonObject], fields: _ShellFields
) -> tuple[JsonObject, JsonObject] | None:
    words = [_shell_word(arg, fields)[1] for arg in args]
    match words:
        case [b"[", _, op, _, b"]"] | [b"test", _, op, _]:
            if op.decode() in _VARIANT_TEST_OPS:
                return args[1], args[3]
    return None


def _variant_shell_comparison(clause: JsonObject, fields: _ShellFields) -> tuple[str, str] | None:
    match clause.get("Cond"):
        case [{"Cmd": dict() as command}]:
            operands = _variant_shell_test(command, fields)
            if operands:
                left, right = operands
                for subject, literal in ((left, right), (right, left)):
                    name = _variant_shell_subject(subject, fields)
                    value = _variant_shell_literal(literal, fields)
                    if name is not None and value is not None:
                        return name, value
    return None


def _variant_shell_if(clause: JsonObject, fields: _ShellFields) -> set[str]:
    subjects: dict[str, set[str]] = {}
    while clause.get("Cond"):
        comparison = _variant_shell_comparison(clause, fields)
        if comparison:
            subject, value = comparison
            subjects.setdefault(subject, set()).add(value)
        clause = fields.node(clause, "Else") if "Else" in clause else {}
    return set().union(*(values for values in subjects.values() if len(values) > 1))


def _variant_shell_case(clause: JsonObject, fields: _ShellFields) -> set[str]:
    subject = fields.node(clause, "Word")
    if _variant_shell_subject(subject, fields) is None:
        return set()
    literals: set[str] = set()
    for item in fields.nodes(clause, "Items", _SHELL_CASE_CLAUSE):
        for word in fields.nodes(item, "Patterns"):
            value = _variant_shell_literal(word, fields)
            if value is not None:
                literals.add(value)
    return literals


def _variant_shell_keys(array: JsonObject, fields: _ShellFields) -> frozenset[str]:
    keys = set()
    for element in fields.nodes(array, "Elems", "ArrayExpr"):
        index = fields.optional_node(element, "Index", "ArrayElem")
        if index is None or index.get("Type") != "Word":
            return frozenset()
        key = _variant_shell_text(index, fields)
        if key is None:
            return frozenset()
        if is_vocabulary_literal(key):
            keys.add(key)
    return frozenset(keys)


def _variant_shell_declarations(tree: JsonObject, fields: _ShellFields) -> Iterator[JsonObject]:
    for statement in fields.nodes(tree, "Stmts", _SHELL_FILE):
        command = fields.optional_node(statement, "Cmd", "Stmt")
        match command:
            case {
                "Type": kind, "Variant": {"Value": "declare" | "typeset" | "readonly"}, "Args": _,
            } if kind == _SHELL_DECLARATION:
                assert command is not None
                args = fields.nodes(command, "Args")
                if any(_variant_shell_array_option(arg, fields) for arg in args):
                    yield from args


def _variant_shell_array_option(arg: JsonObject, fields: _ShellFields) -> bool:
    return bool(arg.get("Naked")) and _variant_shell_literal(fields.node(arg, "Value"), fields) == "-A"


def _variant_shell_tables(tree: JsonObject, fields: _ShellFields) -> Iterator[tuple[Owner, JsonObject]]:
    for arg in _variant_shell_declarations(tree, fields):
        if "Array" in arg and len(keys := _variant_shell_keys(fields.node(arg, "Array"), fields)) > 1:
            owner = _variant_shell_owner(fields, arg, fields.read(arg, "Name.Value", str), KIND_TABLE, keys)
            yield owner, fields.node(arg, "Array")


def _variant_shell_owner(
    fields: _ShellFields, node: JsonObject, name: str, kind: str, literals: frozenset[str],
) -> Owner:
    return Owner(fields.source, name, kind, fields.read(node, "Pos.Line", int),
                 fields.read(node, "End.Line", int), literals)


def _variant_shell_scope(
    node: JsonObject, kind: str, fields: _ShellFields, owners: list[Owner], literals: set[str],
) -> None:
    if kind == "FuncDecl":
        _variant_shell_function(node, fields, owners)
        return
    literals.update(_variant_shell_branch_literals(node, kind, fields))
    schema = _shell_schema(kind, fields)
    for child, role in _shell_children(node, kind, schema, fields):
        _variant_shell_scope(child, role or fields.read(child, "Type", str), fields, owners, literals)


def _variant_shell_function(node: JsonObject, fields: _ShellFields, owners: list[Owner]) -> None:
    local: set[str] = set()
    _variant_shell_scope(fields.node(node, "Body"), "Stmt", fields, owners, local)
    if local:
        owners.append(_variant_shell_owner(
            fields, node, fields.read(node, "Name.Value", str), KIND_FUNCTION, frozenset(local),
        ))


_VARIANT_SHELL_BRANCHES = {_SHELL_CASE_CLAUSE: _variant_shell_case, _SHELL_IF_CLAUSE: _variant_shell_if}


def _variant_shell_branch_literals(node: JsonObject, kind: str, fields: _ShellFields) -> set[str]:
    reader = _VARIANT_SHELL_BRANCHES.get(kind)
    if reader is not None and len(values := reader(node, fields)) > 1:
        return values
    return set()


def _shell_comparison_words(node: JsonObject, fields: _ShellFields) -> Iterator[JsonObject]:
    if node.get("Op") in {"=", "==", "!=", "<", ">", "=~"}:
        for side in ("X", "Y"):
            operand = fields.node(node, side)
            if operand.get("Type") == "Word":
                yield operand


def _shell_index_or_default(node: JsonObject, kind: str, fields: _ShellFields) -> JsonObject | None:
    if "Index" in node:
        index = fields.optional_node(node, "Index", kind)
        return index if index is not None and index.get("Type") == "Word" else None
    if kind == "Expansion" and node.get("Op") in {"-", ":-", "=", ":="}:
        return fields.optional_node(node, "Word", kind)
    return None


def _shell_command_arguments(
    args: list[JsonObject], fields: _ShellFields, alias_option: bytes | None,
) -> Iterator[JsonObject]:
    words = iter(args)
    for word in words:
        text = _operand_literal(word, fields)
        if not text.startswith(b"-"):
            break
        if text in (b"--", alias_option):
            next(words, None)
        if text == b"--":
            break
    return words


def _shell_call_literal_words(
    args: list[JsonObject], callee: str, fields: _ShellFields, fixed: Mapping[str, frozenset[str]],
) -> Iterator[JsonObject]:
    if callee in fixed["message"]:
        return iter(())
    if callee in fixed["source-file"]:
        return iter(args[1:])
    if callee in fixed["command"]:
        return _shell_command_arguments(args, fields, b"-a" if callee == "exec" else None)
    return iter(args)


def _shell_literal_words(
    node: JsonObject, kind: str, fields: _ShellFields, callee: tuple[str, ...],
    fixed: Mapping[str, frozenset[str]],
) -> Iterator[JsonObject]:
    match kind:
        case _ if kind == _SHELL_CALL:
            args = fields.nodes(node, "Args", kind)
            yield from _shell_call_literal_words(args[1:], next(iter(callee), ""), fields, fixed)
        case "CaseItem":
            yield from fields.nodes(node, "Patterns", kind)
        case _ if kind == _SHELL_BINARY_TEST:
            yield from _shell_comparison_words(node, fields)
        case _ if (word := _shell_index_or_default(node, kind, fields)) is not None:
            yield word


def _shell_table_contains(
    declarations: list[tuple[int, int, frozenset[str]]], offset: int, literal: str,
) -> bool:
    return any(start <= offset < end and literal in owned for start, end, owned in declarations)


def _variant_shell_callee(node: JsonObject, kind: str, fields: _ShellFields) -> tuple[str, ...]:
    if kind == _SHELL_CALL and (args := fields.nodes(node, "Args", kind)):
        if head := _source_word(_shell_word(args[0], fields), fields, head=True):
            return (head.decode(errors="replace"),)
    return ()


def _shell_literal_uses(
    tree: JsonObject, fields: _ShellFields, tables: list[tuple[Owner, JsonObject]],
    fixed: Mapping[str, frozenset[str]],
) -> Iterator[LiteralUse]:
    declarations = [
        (fields.read(array, "Pos.Offset", int), fields.read(array, "End.Offset", int), owner.literals)
        for owner, array in tables
    ]
    for node, kind in _shell_nodes(tree, fields):
        callee = _variant_shell_callee(node, kind, fields)
        for word in _shell_literal_words(node, kind, fields, callee, fixed):
            literal = _variant_shell_literal(word, fields)
            if literal is None:
                continue
            offset = fields.read(word, "Pos.Offset", int)
            if not _shell_table_contains(declarations, offset, literal):
                yield LiteralUse(fields.source, fields.read(word, "Pos.Line", int), literal, callee)


def _shell_table_readers(tree: JsonObject, fields: _ShellFields) -> Iterator[TableReader]:
    for node, kind in _shell_nodes(tree, fields):
        if kind == "FuncDecl":
            body = fields.node(node, "Body")
            reads = frozenset(
                (fields.read(child, "Param.Value", str),)
                for child, role in _shell_nodes(body, fields, root_kind="Stmt") if role == "ParamExp"
            )
            yield TableReader(fields.source, fields.read(node, "Name.Value", str), reads)


def measure_variant_shapes(
    root: Path, paths: list[str], fixed: Mapping[str, frozenset[str]], *, parse_shell: ShellParser,
) -> VariantShapes:
    """Read shell dispatch vocabularies and literal uses through the configured parser."""
    owners: list[Owner] = []
    uses: list[LiteralUse] = []
    readers: list[TableReader] = []
    for fields, tree in read_shell(root, paths, parse_shell).values():
        tables = list(_variant_shell_tables(tree, fields))
        owners.extend(owner for owner, _array in tables)
        uses.extend(_shell_literal_uses(tree, fields, tables, fixed))
        readers.extend(_shell_table_readers(tree, fields))
        literals: set[str] = set()
        _variant_shell_scope(tree, _SHELL_FILE, fields, owners, literals)
        if literals:
            owners.append(_variant_shell_owner(fields, tree, "<module>", KIND_FUNCTION, frozenset(literals)))
    return VariantShapes(owners, uses=tuple(uses), readers=tuple(readers))


_SHELL_BRANCHES = frozenset({_SHELL_IF_CLAUSE, "WhileClause", _SHELL_FOR_CLAUSE})
_SHELL_TOKEN_MARKERS = {
    "Stmt": ((), (";",)),
    "Word": ((), ()),
    _SHELL_CALL: ((), ()),
    _SHELL_SINGLE_QUOTE: (("S",), ()),
}
_SHELL_POSITIONAL = re.compile(rb'"\$(?:([1-9])|\{([1-9][0-9]*)\})"')


def _shell_structure[Value](value: Value) -> _ShellValue:
    if isinstance(value, list):
        return list(map(_shell_structure, value))
    if isinstance(value, dict):
        return {
            key: _shell_structure(value[key]) for key in value.keys() - {"Comments", "Last"}
            if not _shell_location(value[key])
        }
    assert isinstance(value, (str, bool, int, float, NoneType))
    return value


def _shell_location[Value](value: Value) -> bool:
    return isinstance(value, dict) and value.keys() == {"Offset", "Line", "Col"}


def _shell_catch_all(item: JsonObject, fields: _ShellFields) -> bool:
    patterns = fields.nodes(item, "Patterns", "CaseItem")
    return any(_shell_word(word, fields)[1] == b"*" for word in patterns)


_SHELL_DECISION_RULES: dict[str, Callable[[JsonObject, _ShellFields, str], int]] = {
    "ElseClause": lambda node, fields, _operator: (
        int(bool(fields.nodes(node, "Cond", "ElseClause")))
    ),
    _SHELL_BINARY_COMMAND: lambda _node, _fields, operator: (
        int(operator in {"&&", "||"})
    ),
    _SHELL_CASE_CLAUSE: lambda node, fields, _operator: (
        sum(not _shell_catch_all(item, fields) for item in fields.nodes(node, "Items", _SHELL_CASE_CLAUSE))
    ),
}


def _shell_decisions(node: JsonObject, kind: str, operator: str, fields: _ShellFields) -> int:
    if counter := _SHELL_DECISION_RULES.get(kind):
        return counter(node, fields, operator)
    return int(kind in _SHELL_BRANCHES)


def _shell_token_head(
    node: JsonObject, kind: str, operator: str, fields: _ShellFields, prefix: tuple[str, ...],
) -> tuple[str, ...]:
    if kind == _SHELL_LITERAL:
        return ("N",) if fields.read(node, "Value", str).isdecimal() else ("ID",)
    return (*prefix, operator) if operator else prefix


@dataclass(frozen=True)
class _ShellShapeSyntax:
    kind: str
    children: tuple[tuple[JsonObject, str], ...]
    prefix: tuple[str, ...]
    suffix: tuple[str, ...]
    decisions: int
    invocation: _ShellInvocation | None
    operator: str
    background: bool

    @property
    def child_shell(self) -> bool:
        return (
            self.kind in {_SHELL_SUBSHELL, "CmdSubst", "ProcSubst", "CoprocClause"}
            or self.background or (self.kind == _SHELL_BINARY_COMMAND and self.operator in ("|", "|&"))
        )


def _shell_shape_syntax(node: JsonObject, kind: str, fields: _ShellFields) -> _ShellShapeSyntax:
    kind = kind or fields.read(node, "Type", str)
    schema = _shell_schema(kind, fields)
    operator = fields.read(node, "Op", str) if "Op" in node else ""
    prefix, suffix = _SHELL_TOKEN_MARKERS.get(kind, ((kind,), ()))
    prefix = _shell_token_head(node, kind, operator, fields, prefix)
    return _ShellShapeSyntax(
        kind, tuple(_shell_children(node, kind, schema, fields)), prefix, suffix,
        _shell_decisions(node, kind, operator, fields),
        _shell_shape_invocation(node, fields) if kind == _SHELL_CALL else None,
        operator, bool(node.get("Background") or node.get("Coprocess")),
    )


@dataclass(frozen=True)
class _ShellArgument:
    literal: bytes | None
    position: str | None


def _shell_forwarded_position(spelling: bytes) -> str | None:
    if spelling == b'"$@"':
        return "$@"
    if match := _SHELL_POSITIONAL.fullmatch(spelling):
        return "$" + (match[1] or match[2]).decode()
    return None


def _shell_all_forwarded(positional: tuple[str, ...]) -> bool:
    required = {f"${index}" for index in range(1, len(positional) + 1)}
    return positional == ("$@",) or (bool(positional) and set(positional) == required)


_SHELL_UNKNOWN_ARGUMENT = _ShellArgument(None, None)
_SHELL_CALLBACKS = {b"trap": 2}
_SHELL_SUITE_CALLBACKS = {**_SHELL_CALLBACKS, b"run": 1}


@dataclass(frozen=True)
class _ShellInvocation:
    name: bytes
    arguments: tuple[_ShellArgument, ...]
    line: int
    assignments: bool

    def targets(self, callbacks: Mapping[bytes, int]) -> Iterator[str]:
        yield self.name.decode("utf-8", "replace")
        if (required := callbacks.get(self.name)) is not None and len(self.arguments) >= required:
            literal = self.arguments[0].literal
            if literal is not None and _SHELL_NAME.fullmatch(name := literal.decode("utf-8", "replace")):
                yield name

    def wrapper(self) -> Wrapper | None:
        if self.assignments or _SHELL_UNKNOWN_ARGUMENT in self.arguments:
            return None
        positional = tuple(arg.position for arg in self.arguments if arg.position is not None)
        if _shell_all_forwarded(positional):
            constants = len(self.arguments) - len(positional)
            return Wrapper(self.name.decode("utf-8", "replace"), positional, constants)
        return None


def _shell_call_sites(
    invocation: _ShellInvocation, source: str, enclosing: tuple[str, ...], callbacks: Mapping[bytes, int],
) -> Iterator[CallSite]:
    """Bind function calls and proved callbacks to their declaring shell scope."""
    caller = next(iter(enclosing), None)
    for target in invocation.targets(callbacks):
        yield CallSite(target, target, source, invocation.line, caller,
                       enclosing=enclosing, namespace=NAMESPACE_FUNCTION)


def _shell_shape_argument(node: JsonObject, fields: _ShellFields) -> _ShellArgument:
    word = _shell_word(node, fields)
    return _ShellArgument(_source_word(word, fields), _shell_forwarded_position(word[1]))


def _shell_shape_invocation(node: JsonObject, fields: _ShellFields) -> _ShellInvocation | None:
    args = fields.nodes(node, "Args", _SHELL_CALL)
    if not args or not (name := _source_word(_shell_word(args[0], fields), fields, head=True)):
        return None
    return _ShellInvocation(
        name, tuple(_shell_shape_argument(arg, fields) for arg in args[1:]),
        fields.read(node, "Pos.Line", int), bool(fields.nodes(node, "Assigns", _SHELL_CALL)),
    )


@dataclass(frozen=True)
class _ShellBody:
    decisions: int
    tokens: tuple[str, ...]


@dataclass
class _ShellShape:
    fields: _ShellFields
    callbacks: Mapping[bytes, int]
    functions: list[NativeFunction] = field(default_factory=list)
    calls: list[CallSite] = field(default_factory=list)
    strings: list[tuple[str, int]] = field(default_factory=list)
    invocations: dict[int, _ShellInvocation] = field(default_factory=dict)
    values: list[tuple[str, str]] = field(default_factory=list)
    references: list[CallSite] = field(default_factory=list)

    def record_values(self, node: JsonObject, kind: str, *, top: bool) -> None:
        if top:
            self.values.extend(("", name) for name, _ in _shell_value_names(node, kind, self.fields))

    def record_expansion(self, node: JsonObject, kind: str, enclosing: tuple[str, ...]) -> None:
        if kind != "ParamExp":
            return
        name = self.fields.read(node, "Param.Value", str)
        if _SHELL_NAME.fullmatch(name):
            self.references.append(CallSite(
                name, name, self.fields.source, self.fields.read(node, "Pos.Line", int),
                next(iter(enclosing), None), enclosing=enclosing, namespace=NAMESPACE_VARIABLE,
            ))

    def walk(
        self, node: JsonObject, kind: str, enclosing: tuple[str, ...] = (), *,
        top: bool = True,
    ) -> _ShellBody:
        syntax = _shell_shape_syntax(node, kind, self.fields)
        self.strings.extend(self.literals(node, syntax))
        self.record_values(node, syntax.kind, top=top)
        self.record_expansion(node, syntax.kind, enclosing)
        if syntax.kind == "FuncDecl":
            function = self.function(node, enclosing, top=top)
            return _ShellBody(0, (*syntax.prefix, *function.tokens))
        if (invocation := syntax.invocation) is not None:
            self.invocations[id(node)] = invocation
            self.calls.extend(_shell_call_sites(invocation, self.fields.source, enclosing, self.callbacks))
        decisions = syntax.decisions
        tokens = list(syntax.prefix)
        child_top = top and not syntax.child_shell
        for child, role in syntax.children:
            part = self.walk(child, role, enclosing, top=child_top)
            decisions += part.decisions
            tokens.extend(part.tokens)
        tokens.extend(syntax.suffix)
        return _ShellBody(decisions, tuple(tokens))

    def literals(self, node: JsonObject, syntax: _ShellShapeSyntax) -> Iterator[tuple[str, int]]:
        """Read the literal portions of shell quotes from the parsed syntax."""
        if syntax.kind == _SHELL_SINGLE_QUOTE:
            yield (
                self.fields.read(node, "Value", str, _SHELL_SINGLE_QUOTE),
                self.fields.read(node, "Pos.Line", int),
            )
        elif syntax.kind == _SHELL_DOUBLE_QUOTE:
            yield from (
                (self.fields.read(part, "Value", str), self.fields.read(part, "Pos.Line", int))
                for part, _ in syntax.children if self.fields.read(part, "Type", str) == _SHELL_LITERAL
            )

    def function(
        self, node: JsonObject, enclosing: tuple[str, ...], *, top: bool,
    ) -> NativeFunction:
        name = self.fields.read(node, "Name.Value", str)
        body_node = self.fields.node(node, "Body")
        body = self.walk(
            body_node, "Stmt", (f"{self.fields.source}:{name}", *enclosing), top=False,
        )
        forwarding = _shell_forward_call(body_node, self.fields)
        invocation = self.invocations.get(id(forwarding))
        function = NativeFunction(
            self.fields.source, name, self.fields.read(node, "Pos.Line", int),
            self.fields.read(node, "End.Line", int), 1 + body.decisions,
            json.dumps(_shell_structure(node), sort_keys=True), body.tokens,
            invocation.wrapper() if invocation is not None else None,
            binding_scope="" if top else None,
        )
        self.functions.append(function)
        return function


def measure_shape_facts(
    sources: ShapeSources, *, parse_shell: ShellParser,
) -> dict[str, FileIndex[FunctionShape]]:
    """Index shell functions and command invocations from live or historical source."""
    indexes: dict[str, FileIndex[FunctionShape]] = {}
    for path, content in sources.contents.items():
        if content is None:
            content = (sources.root / path).read_bytes()
        is_suite = path in sources.suites
        callbacks = _SHELL_SUITE_CALLBACKS if is_suite else _SHELL_CALLBACKS
        shell = _ShellShape(_ShellFields(path, content), callbacks)
        shell.walk(parse_shell(content, path), _SHELL_FILE)
        tests = frozenset(site.name for site in shell.calls) if is_suite else frozenset()
        indexes[path] = FileIndex(
            tuple(shell.functions), tuple(shell.calls), tests, is_suite,
            references=tuple(shell.references), strings=tuple(shell.strings), values=tuple(shell.values),
        )
    return indexes


_SHELL_TRACE_COMMANDS = frozenset({
    _SHELL_ARITHMETIC_COMMAND, _SHELL_CALL, _SHELL_CASE_CLAUSE, _SHELL_DECLARATION,
    _SHELL_FOR_CLAUSE, _SHELL_LET_CLAUSE, _SHELL_TEST,
})
_SHELL_LOGIC_NODES = frozenset({_SHELL_BINARY_COMMAND, _SHELL_BINARY_TEST, _SHELL_BINARY_ARITHMETIC})
_SHELL_REPORTING = Reporting(crap.STATEMENTS, crap.EXECUTED, "no Bash traceable statements")


def _shell_coverage_decisions(node: JsonObject, kind: str, fields: _ShellFields) -> int:
    if kind == _SHELL_CASE_CLAUSE:
        return len(fields.nodes(node, "Items", kind))
    if kind in _SHELL_LOGIC_NODES:
        return int(fields.read(node, "Op", str) in {"&&", "||"})
    return _shell_decisions(node, kind, "", fields)


@dataclass
class _ShellCoverage:
    name: str
    start: int
    end: int
    lines: set[int] = field(default_factory=set)
    cc: int = 1

    def measurement(self, path: str, executed: set[int]) -> Measurement:
        return Measurement(
            f"{path}:{self.name}", path, self.start, self.end, self.cc,
            len(self.lines), len(self.lines & executed), _SHELL_REPORTING,
            requires_execution=self.name != "<module>",
        )


@dataclass
class _ShellCoverageTree:
    fields: _ShellFields
    owners: dict[str, _ShellCoverage] = field(default_factory=dict)

    def walk(self, node: JsonObject, kind: str, owner: _ShellCoverage) -> None:
        kind = kind or self.fields.read(node, "Type", str)
        schema = _shell_schema(kind, self.fields)
        if kind == "FuncDecl":
            self.function(node)
            return
        if kind in _SHELL_TRACE_COMMANDS:
            owner.lines.add(self.fields.read(node, "Pos.Line", int))
        owner.cc += _shell_coverage_decisions(node, kind, self.fields)
        for child, role in _shell_children(node, kind, schema, self.fields):
            self.walk(child, role, owner)

    def function(self, node: JsonObject) -> None:
        name = self.fields.read(node, "Name.Value", str)
        start = self.fields.read(node, "Pos.Line", int)
        if name in self.owners:
            first = self.owners[name].start
            raise self.fields.error(f"duplicate function {name!r} at lines {first} and {start}")
        owner = _ShellCoverage(name, start, self.fields.read(node, "End.Line", int))
        self.owners[name] = owner
        self.walk(self.fields.node(node, "Body"), "Stmt", owner)


def measure_coverage(
    path: str, content: bytes, executed: dict[str, set[int]], *, parse_shell: ShellParser,
) -> list[Measurement]:
    """Identify shfmt functions and module statements, then count Bash trace hits."""
    tree = parse_shell(content, path)
    coverage = _ShellCoverageTree(_ShellFields(path, content))
    module = _ShellCoverage("<module>", 1, len(content.splitlines()))
    coverage.walk(tree, _SHELL_FILE, module)
    records = [
        owner.measurement(path, executed.get(owner.name, set()))
        for owner in coverage.owners.values()
    ]
    if module.lines:
        records.append(module.measurement(path, set().union(*executed.values())))
    return records


_SHELL_TEST_SWAPS = {
    b"-eq": "-ne", b"-ne": "-eq", b"-lt": "-le", b"-le": "-lt",
    b"=": "!=", b"!=": "=", b"-z": "-n", b"-n": "-z",
}
_SHELL_LOGIC_SWAPS = {"&&": "||", "||": "&&"}
_SHELL_EXIT_SWAPS = {b"0": "1", b"1": "0"}


def _shell_word_mutation(
    word: JsonObject, fields: _ShellFields, swaps: Mapping[bytes, str], *, label: str = "",
) -> Iterator[Mutation]:
    literal = _source_word(_shell_word(word, fields), fields)
    if literal is not None and (replacement := swaps.get(literal)) is not None:
        start = fields.read(word, "Pos.Offset", int)
        end = fields.read(word, "End.Offset", int)
        yield source_mutation(fields.content, start, end, label + replacement, replacement)


def _shell_test_arguments(args: list[JsonObject], fields: _ShellFields) -> Iterator[Mutation]:
    while len(args) > 1 and _source_word(_shell_word(args[0], fields), fields) == b"!":
        yield from _shell_word_mutation(args[0], fields, {b"!": ""}, label="drop !")
        args = args[1:]
    if len(args) == 2:
        yield from _shell_word_mutation(args[0], fields, _SHELL_TEST_SWAPS)
    elif len(args) == 3:
        yield from _shell_word_mutation(args[1], fields, _SHELL_TEST_SWAPS)


def _shell_call_mutants(node: JsonObject, fields: _ShellFields) -> Iterator[Mutation]:
    args = fields.nodes(node, "Args", _SHELL_CALL)
    if not args:
        return
    name = _source_word(_shell_word(args[0], fields), fields, head=True)
    if name == b"test":
        yield from _shell_test_arguments(args[1:], fields)
    elif name == b"exit" and len(args) == 2:
        yield from _shell_word_mutation(args[1], fields, _SHELL_EXIT_SWAPS, label="exit ")
    elif _shell_bracket_test(args, fields):
        yield from _shell_test_arguments(args[1:-1], fields)


def _shell_bracket_test(args: list[JsonObject], fields: _ShellFields) -> bool:
    return _shell_word(args[0], fields)[1] == b"[" and _shell_word(args[-1], fields)[1] == b"]"


def _shell_operator_mutants(node: JsonObject, kind: str, fields: _ShellFields) -> Iterator[Mutation]:
    if kind == "Stmt" and fields.read(node, "Negated", bool, kind):
        start = fields.read(node, "Pos.Offset", int)
        yield source_mutation(fields.content, start, start + 1, "drop !", "")
    if kind in {_SHELL_BINARY_COMMAND, _SHELL_BINARY_TEST, "UnaryTest"}:
        yield from _shell_token_mutant(node, fields)


def _shell_token_mutant(node: JsonObject, fields: _ShellFields) -> Iterator[Mutation]:
    operator = fields.read(node, "Op", str)
    start = fields.read(node, "OpPos.Offset", int)
    if replacement := _SHELL_LOGIC_SWAPS.get(operator) or _SHELL_TEST_SWAPS.get(operator.encode()):
        yield source_mutation(fields.content, start, start + len(operator), replacement, replacement)
    elif operator == "!":
        yield source_mutation(fields.content, start, start + 1, "drop !", "")


def _shell_body_mutants(node: JsonObject, kind: str, fields: _ShellFields) -> Iterator[Mutation]:
    kind = kind or fields.read(node, "Type", str)
    if kind == "FuncDecl":
        return
    yield from _shell_operator_mutants(node, kind, fields)
    if kind == _SHELL_CALL:
        yield from _shell_call_mutants(node, fields)
    for child, role in _shell_children(node, kind, _SHELL_SCHEMA[kind], fields):
        yield from _shell_body_mutants(child, role, fields)


def _shell_entry_probe(marker: Path, *, start: int, end: int, source: bytes) -> Mutation:
    replacement = "{ command printf reached > " + shlex.quote(str(marker)) + "; }"
    return source_mutation(source, start, end, "reach", replacement)


def measure_mutants(
    function: FunctionShape, source: bytes, limit: int, *, parse_shell: ShellParser,
) -> Mutants:
    """Locate Bash mutation targets with the pinned parser's UTF-8 offsets."""
    fields = _ShellFields(function.path, source)
    tree = parse_shell(source, function.path)
    body = _shell_mutation_body(tree, fields, function)
    changes = sorted(_shell_body_mutants(body, "Stmt", fields), key=lambda edit: edit.start)
    return Mutants(changes[:limit], reach=partial(
        _shell_entry_probe, start=fields.read(body, "Pos.Offset", int),
        end=fields.read(body, "End.Offset", int), source=source,
    ))


def _shell_mutation_body(tree: JsonObject, fields: _ShellFields, function: FunctionShape) -> JsonObject:
    for node, kind in _shell_nodes(tree, fields):
        if kind == "FuncDecl" and _same_shell_definition(node, fields, function):
            return fields.node(node, "Body")
    raise fields.error(f"cannot locate function {function.name} at line {function.start_line}")


def _same_shell_definition(node: JsonObject, fields: _ShellFields, function: FunctionShape) -> bool:
    return (
        fields.read(node, "Name.Value", str) == function.name
        and fields.read(node, "Pos.Line", int) == function.start_line
        and json.dumps(_shell_structure(node), sort_keys=True) == function.definition
    )
