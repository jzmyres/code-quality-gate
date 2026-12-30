"""Measure shell comments, swallowed errors, and module dependencies."""
from __future__ import annotations

import json
import math
import re
import shlex
import shutil
from .module_graph import UnresolvedReference
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from functools import partial
from itertools import dropwhile, takewhile
from pathlib import Path
from types import NoneType

from . import comments, compat_shims, embedded_programs
from . import shell_syntax, swallowed_errors
from .adapter_core import Measurement, Reporting
from .definition_identity import Definition, distinguish
from .crap_evidence import EXECUTED, STATEMENTS
from .comments import Finding, shebang_words
from .make_lang import make_recipes
from .file_reads import FilePattern, FileRead
from .files import DynamicEvaluation, SourceLanguage
from .run_state import current_inventory
from .graph_evidence import (
    FunctionEvidence, FunctionSite, ReaderRefusal, SourceReadError, UnresolvedDiagnostic,
)
from .json_input import JsonObject, JsonValue
from .env_surface import EnvOperandOption, command_environment
from .launches import ContractLookup, Entry, Launch, command_launches, script_index
from .languages import (
    CallSite, EnvironmentFinding, FileIndex, FunctionShape, Mutation, Mutants, NativeFunction, Owner,
    ShapeSources, Suppressions, Surface, VariantShapes, Wrapper,
)
from .module_graph import Edge, GraphRows, GraphSource, measured_path, unresolved
from .runner import Scratch, ExecutionOutcome, RunLimits, explicit_environment, run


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


def _read_comments(context: comments.CommentSource, source: Path, path: str) -> list[Finding]:
    content = source.read_bytes()
    tree = shell_syntax.parse_shell(content, path, _shell_comment_fields)
    findings = [
        Finding.from_text(path, line, text)
        for line, text in _shell_comments(_ShellFields(path, content), tree)
        if not (line == 1 and content.startswith(b"#!") and shebang_words(text))
    ]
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
_SHELL_COMMAND_SUBSTITUTION = "CmdSubst"
_SHELL_PROCESS_SUBSTITUTION = "ProcSubst"
_SHELL_SUBSTITUTIONS = frozenset({_SHELL_COMMAND_SUBSTITUTION, _SHELL_PROCESS_SUBSTITUTION})
_SHELL_ARITHMETIC_COMMAND = "ArithmCmd"
_SHELL_BINARY_ARITHMETIC = "BinaryArithm"
_SHELL_TEST = "TestClause"
_SHELL_BINARY_TEST = "BinaryTest"
_SHELL_DECLARATION = "DeclClause"
_SHELL_ASSIGNMENT = "Assign"
_SHELL_FOR_CLAUSE = "ForClause"
_SHELL_WHILE_CLAUSE = "WhileClause"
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
    _SHELL_WHILE_CLAUSE: {"Cond": ["Stmt"], "Do": ["Stmt"]},
    _SHELL_FOR_CLAUSE: {"Loop": "", "Do": ["Stmt"]},
    "WordIter": {"Items": ["Word"]},
    "CStyleLoop": {"Init": "", "Cond": "", "Post": ""},
    _SHELL_BINARY_COMMAND: {"X": "Stmt", "Y": "Stmt"},
    "FuncDecl": {"Body": "Stmt"},
    "Word": {"Parts": [""]},
    _SHELL_DOUBLE_QUOTE: {"Parts": [""]},
    _SHELL_COMMAND_SUBSTITUTION: {"Stmts": ["Stmt"]},
    _SHELL_PROCESS_SUBSTITUTION: {"Stmts": ["Stmt"]},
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
    (_SHELL_COMMAND_SUBSTITUTION, "Stmts"): [],
    (_SHELL_PROCESS_SUBSTITUTION, "Stmts"): [],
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
_SHELL_POSSIBLE_RUN = re.compile(rb"[/{}*?]|^~|=~|^[^\[]*\[[!^]?+.+\]")
_SHELL_DIRECTORY_PARTS: dict[bytes, JsonObject] = {
    b'"$(dirname "$0")"': {
        "Type": _SHELL_COMMAND_SUBSTITUTION,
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
_SHELL_POS_FIELD = "Pos"
_SHELL_END_FIELD = "End"
_SHELL_LITERAL_LOCATIONS = {_SHELL_POS_FIELD, _SHELL_END_FIELD, "ValuePos", "ValueEnd"}
_SHELL_SUBTREE_LOCATIONS = _SHELL_LITERAL_LOCATIONS | {"Position", "Left", "Right", "Rbrace"}
_ShellWord = tuple[list[JsonObject], bytes]


def _read_shell(
    root: Path, sources: Sequence[str], parse_shell: ShellParser | None,
    *, refusals: list[ReaderRefusal] | None = None,
) -> dict[str, tuple[_ShellFields, JsonObject]]:
    """Parse the selected shell sources and retain byte positions for later dependency diagnostics."""
    scripts = {}
    for source in sources:
        if parse_shell is None:
            raise ValueError(f"{source}: shell parser is required")
        try:
            try:
                content = (root / source).read_bytes()
            except OSError as error:
                raise SourceReadError(f"{source}: {error}", stage="preparation") from error
            script = _ShellFields(source, content), parse_shell(content, source)
        except SourceReadError as error:
            if refusals is None:
                raise
            refusals.append(error.refusal(source))
        else:
            scripts[source] = script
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
    for path, script in _read_shell(root, files, parse_shell).items():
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
        value = fields.read(part, "Value", str).encode()
        return value if proof.literal(value, quoted=False) else None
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


_GRAPH_INTERPRETERS = frozenset({b"bash", b"sh"})
_SHELL_DYNAMIC_HINT = re.compile(rb"\beval\b|sh\b(?:[^\n]|(?<=\\)\n)*[+-][A-Za-z]*c")
_SHELL_CODE_OPTION = re.compile(rb"[+-][A-Za-z]*c[A-Za-z]*")
_SHELL_PRINTERS = frozenset({b"echo", b"printf"})
_SHELL_BUILTIN_RUNNERS = frozenset({b"builtin", b"command"})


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
    if command[1] not in _GRAPH_INTERPRETERS or not _shell_plain_word(command, fields):
        return _direct_execute(command, fields)
    grammar = shell_syntax.SHELL_INTERPRETERS[command[1]]
    operands = words[1:]
    index = script_index([_source_word(word, fields) for word in operands], grammar.advance)
    if index is None or index >= len(operands):
        return None
    return _shell_path_operand("execute", operands[index], fields)


def _option_width(literal: bytes | None, grammar: shell_syntax.InterpreterGrammar, *, evaluates: bool) -> int:
    """Count the words to pass before an interpreter's operand, or return 0 there and -1 at --.

    A computed word before -c may be an option, so it is passed; -- marks a computed script path.
    """
    if literal is None:
        return int(not evaluates)
    return grammar.width(literal) if shell_syntax.INTERPRETER_OPTION.fullmatch(literal) else 0


def _interpreter_code(
    words: list[_ShellWord], fields: _ShellFields, grammar: shell_syntax.InterpreterGrammar,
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
    if name not in shell_syntax.SHELL_INTERPRETERS:
        return False
    code = _interpreter_code(words, fields, shell_syntax.SHELL_INTERPRETERS[name])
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


def measure_dynamic_evaluations(
    root: Path, files: list[str], *, parse_shell: ShellParser,
) -> list[DynamicEvaluation]:
    """Find shell eval and interpreter -c commands whose data is not literal."""
    rows: list[DynamicEvaluation] = []
    for path in sorted(files):
        content = (root / path).read_bytes()
        if _SHELL_DYNAMIC_HINT.search(content) is not None:
            tree = parse_shell(content, path)
            rows.extend(sorted(_shell_dynamic_rows(_ShellFields(path, content), tree)))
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
    accesses: list[EnvironmentFinding]
    outer: set[str] | None = None

    def record(
        self, name: str, node: JsonObject, access: str, operation: str, *,
        child: bool = False,
    ) -> None:
        line = self.fields.read(node, "Pos.Line", int)
        self.accesses.append(EnvironmentFinding(
            name, self.fields.source, line, access, operation, read=access == "read", child=child,
        ))

    def assignment(self, node: JsonObject, operation: str | None, *, child: bool = False) -> None:
        name, assigned = _assignment_name(node, self.fields)
        if _SHELL_NAME.fullmatch(name):
            if assigned and not child and node.keys().isdisjoint(("Append", "Index")):
                self.assigned.add(name)
            if operation:
                self.record(name, node, "write", operation, child=child)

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
            self.assignment(assignment, "prefix assignment" if args else None, child=bool(args))
        if args and _source_word(_shell_word(args[0], fields), fields, head=True) == b"read":
            self.read_assignments(args[1:])
        command = _launched_arguments(args, fields, keep_env=True)
        if command:
            words = _launch_words(command, fields, assignments=True)
            line = fields.read(node, "Pos.Line", int)
            self.accesses.extend(command_environment(fields.source, line, words))

    def read_assignments(self, args: list[JsonObject]) -> None:
        fields = self.fields
        for arg in _shell_operands(args, fields, b"read"):
            name = _operand_literal(arg, fields).decode()
            if _SHELL_NAME.fullmatch(name):
                self.assigned.add(name)

    def expansion(self, node: JsonObject) -> None:
        name = self.fields.read(node, "Param.Value", str)
        if _SHELL_NAME.fullmatch(name) and name not in _BASH_VARIABLES and name not in self.assigned:
            self.record(name, node, "read", "expansion")

    def walk(self, node: JsonObject, role: str) -> None:
        kind = role or self.fields.read(node, "Type", str)
        schema = _shell_schema(kind, self.fields)
        scope = self.scope(node, kind)
        for name, spec in schema.items():
            if name in {"Then", "Else", "Y"}:
                scope = replace(self, assigned=self.assigned.copy())
            for child, child_role in _shell_children(node, kind, {name: spec}, self.fields):
                scope.walk(child, child_role)
        handlers = {
            _SHELL_CALL: self.call, _SHELL_DECLARATION: self.declaration,
            "ParamExp": self.expansion, "WordIter": self.iteration,
        }
        if kind in handlers:
            handlers[kind](node)

    def iteration(self, node: JsonObject) -> None:
        self.assigned.add(self.fields.read(node, "Name.Value", str))

    def scope(self, node: JsonObject, kind: str) -> _ShellEnvironment:
        if kind == "FuncDecl":
            outer = self.assigned if self.outer is None else self.outer
            return replace(self, assigned=outer.copy(), outer=outer)
        if kind == "Stmt" and node.keys().isdisjoint(("Background", "Coprocess", "Redirs")):
            return self
        if kind in {_SHELL_BLOCK, _SHELL_IF_CLAUSE}:
            return self
        return replace(self, assigned=self.assigned.copy())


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


_COPY_TARGET_OPTIONS = (b"-t", b"--target-directory")
_SHELL_OPERAND_OPTIONS = {
    b"env": {option.encode() for option in EnvOperandOption},
    b"read": {b"-d", b"-i", b"-n", b"-N", b"-p", b"-t", b"-u"},
    b"cat": set(),
    b"cp": {b"-S", b"--suffix", *_COPY_TARGET_OPTIONS},
    b"exec": {b"-a"},
    b"command": set(),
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


def measure_env_surface(root: Path, files: list[str]) -> tuple[list[EnvironmentFinding], list[str]]:
    """Extract static and computed environment accesses from parsed shell source."""
    findings: list[EnvironmentFinding] = []
    errors = []
    for path in files:
        try:
            content = (root / path).read_bytes()
            tree = shell_syntax.parse_shell(content, path, lambda _node: {})
            environment = _ShellEnvironment(_ShellFields(path, content), set(), [])
            environment.walk(tree, _SHELL_FILE)
        except (OSError, ValueError) as error:
            errors.append(f"cannot read {path}: {str(error).removeprefix(f'{path}: ')}")
            continue
        findings.extend(environment.accesses)
    return findings, errors


_SHELL_WRAPPERS = frozenset({b"exec", b"command", b"env"})


def _wrapped_command(name: bytes, args: list[JsonObject], fields: _ShellFields) -> list[JsonObject]:
    """Return the command that the wrapper NAME runs; 'command -v' only looks one up."""
    operands = list(_shell_operands(args, fields, name))
    literals = [_operand_literal(arg, fields) for arg in args]
    skipped = len(args) - len(operands)
    if name == b"command" and b"v" in b"".join(literals[:skipped]).lower():
        return []
    assigned = takewhile(_ENV_ASSIGNMENT.match, literals[skipped:])
    return operands[len(list(assigned)):]


def _launched_arguments(
    args: list[JsonObject], fields: _ShellFields, *, keep_env: bool = False,
) -> list[JsonObject]:
    """Return a simple command from the word that names its program, past the wrappers before it."""
    while args:
        name = _program_name(_shell_word(args[0], fields), fields)
        if name not in _SHELL_WRAPPERS or (keep_env and name == b"env"):
            break
        args = _wrapped_command(name, args[1:], fields)
    return args


def _launch_words(
    args: list[JsonObject], fields: _ShellFields, *, assignments: bool = False,
) -> Iterator[str | None]:
    for index, argument in enumerate(args):
        word = _shell_word(argument, fields)
        literal = _source_word(word, fields, head=not index)
        if literal is not None:
            yield literal.decode(errors="replace")
        elif assignments and (name := _literal_assignment(word, literal)):
            yield f"{name}="
        else:
            yield None


def _launches(
    fields: _ShellFields, tree: JsonObject, contracts: ContractLookup,
) -> Iterator[Launch]:
    for node, kind in _shell_nodes(tree, fields):
        if kind == _SHELL_CALL:
            args = _launched_arguments(fields.nodes(node, "Args", kind), fields)
            line = fields.read(node, "Pos.Line", int)
            yield from command_launches(fields.source, line, list(_launch_words(args, fields)), contracts)


def _unread_launch(refusal: ReaderRefusal) -> Launch:
    return Launch(refusal["file"], refusal["line"], Entry.SCRIPT, None)


def measure_launches(
    root: Path, files: list[str], contracts: ContractLookup, *, parse_shell: ShellParser,
) -> list[Launch]:
    """Read the entries that the commands of shell files name."""
    refusals: list[ReaderRefusal] = []
    scripts = _read_shell(root, files, parse_shell, refusals=refusals)
    launches = [
        launch for fields, tree in scripts.values() for launch in _launches(fields, tree, contracts)
    ]
    return [*launches, *map(_unread_launch, refusals)]


def measure_make_launches(
    root: Path, files: list[str], contracts: ContractLookup, *, parse_shell: ShellParser,
) -> list[Launch]:
    """Read the entries that the recipe commands of makefiles name."""
    launches: list[Launch] = []
    for path in files:
        for number, command in make_recipes((root / path).read_text(encoding="utf-8")):
            content = ("\n" * (number - 1) + command).encode()
            try:
                tree = parse_shell(content, path)
            except SourceReadError as error:
                launches.append(_unread_launch({**error.refusal(path), "line": number}))
            else:
                launches.extend(_launches(_ShellFields(path, content), tree, contracts))
    return launches


_READ_COMMANDS = {b"cat", b"cp"}


def _read_operands(tree: JsonObject, fields: _ShellFields) -> Iterator[JsonObject]:
    for node, kind in _shell_nodes(tree, fields):
        if kind == "Redirect" and fields.read(node, "Op", str) in {"<", "<>"}:
            yield fields.node(node, "Word")
        elif kind == _SHELL_CALL:
            args = _launched_arguments(fields.nodes(node, "Args", kind), fields)
            yield from _command_inputs(args, fields)


def _command_inputs(args: list[JsonObject], fields: _ShellFields) -> Iterator[JsonObject]:
    if not args:
        return
    command = _program_name(_shell_word(args[0], fields), fields)
    if command not in _READ_COMMANDS:
        return
    operands = list(_shell_operands(args[1:], fields, command))
    options = args[1:len(args) - len(operands)]
    if command == b"cp" and not any(
        _operand_literal(option, fields).startswith(_COPY_TARGET_OPTIONS) for option in options
    ):
        operands = operands[:-1]
    yield from operands


def _read_parts(
    parts: list[JsonObject], fields: _ShellFields, literal: Callable[[str], FilePattern] = FilePattern,
) -> FilePattern:
    pattern = FilePattern.literal("")
    for part in parts:
        kind = fields.read(part, "Type", str)
        if kind == _SHELL_LITERAL:
            item = literal(fields.read(part, "Value", str))
        elif kind == _SHELL_SINGLE_QUOTE:
            quoted = _SHELL_STRING_READERS[kind](part, fields)
            assert quoted is not None
            item = FilePattern.literal(quoted[1])
        elif kind == _SHELL_DOUBLE_QUOTE:
            item = _read_parts(fields.nodes(part, "Parts", kind), fields, FilePattern.literal)
        else:
            item = FilePattern.unknown()
        pattern = pattern.concat(item)
    return pattern


def _shell_commands(fields: _ShellFields, tree: JsonObject) -> Iterator[Surface]:
    """Locate the program of each simple command, without a literal for one from an expansion."""
    for node, kind in _shell_nodes(tree, fields):
        args = _launched_arguments(fields.nodes(node, "Args", kind), fields) if kind == _SHELL_CALL else []
        for argument in args[:1]:
            word = _shell_word(argument, fields)
            if word[1] != b"[":
                program = _source_word(word, fields, head=True)
                yield Surface(
                    fields.source, fields.read(node, "Pos.Line", int), Surface.COMMAND,
                    None if program is None else program.decode(errors="replace"),
                )


def measure_file_reads(root: Path, files: list[str], *, parse_shell: ShellParser) -> list[FileRead]:
    """Find the files that redirections and reading commands of shell files take as input."""
    return [
        _read_parts(fields.nodes(word, "Parts"), fields).at(
            fields.source, fields.read(word, "Pos.Line", int),
        )
        for fields, tree in _read_shell(root, files, parse_shell).values()
        for word in _read_operands(tree, fields)
    ]


def measure_surfaces(root: Path, files: list[str], *, parse_shell: ShellParser) -> list[Surface]:
    """Find the commands shell files run that neither the shell language nor a measured file defines."""
    defined = set(_BASH_BUILTINS.union(*_UTILITIES_BY_SOURCE.values()))
    rows: list[Surface] = []
    for fields, tree in _read_shell(root, files, parse_shell).values():
        rows.extend(_shell_commands(fields, tree))
        defined.update(
            fields.read(node, "Name.Value", str)
            for node, kind in _shell_nodes(tree, fields) if kind == "FuncDecl"
        )
    return [row for row in rows if row.literal not in defined]


def _shell_dependencies(
    shell: dict[str, tuple[_ShellFields, JsonObject]], *, functions: FunctionEvidence | None = None,
) -> Iterator[tuple[str, int, _ShellDependency]]:
    """Enumerate shell sourcing or execution calls with their parsed source coordinates."""
    for fields, tree in shell.values():
        yield from _shell_file_dependencies(tree, fields, functions)


def measure_outgoing_edges(
    root: Path, path: str, *, parse_shell: ShellParser,
) -> Iterator[tuple[str, str, str]]:
    """Read literal dependency edges from a shell file for change cost."""
    for _, _, call in _shell_dependencies(_read_shell(root, [path], parse_shell)):
        if call.path is None:
            raise ValueError(call.reason or f"computed {call.kind} target {call.operand!r}")
        yield path, call.kind, call.path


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


def measure_edges(graph: GraphSource, sources: list[str], _prepared: GraphRows | None) -> Iterator[Edge]:
    """Resolve shell file dependencies or return the evidence that prevented a static target."""
    scripts = _read_shell(
        graph.root, sources, shell_syntax.GRAPH_SHELL_PARSER, refusals=graph.evidence.reader_refusals,
    )
    functions = graph.evidence.functions.setdefault(SourceLanguage.BASH, FunctionEvidence())
    all_targets = tuple(sorted(graph.paths.values()))
    for source, line, call in _shell_dependencies(scripts, functions=functions):
        path = call.path
        target = measured_path(graph.root, source, graph.paths, path) if path else None
        if target is not None:
            yield Edge(source, target, line, call.kind)
            continue
        graph.evidence.unresolved.append(call.outside(source, line, all_targets))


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
        (
            parameter.get("Value") if isinstance(parameter := node.get("Param"), dict) else None,
            node.get("Type"),
        ) == ("?", "ParamExp")
        for argument in args for node, _ in _shell_nodes(argument, fields, root_kind="Word")
    )


def _arguments_report_status(args: list[JsonObject], fields: _ShellFields) -> bool:
    for argument in args:
        for node, kind in _shell_nodes(argument, fields, root_kind="Word"):
            if kind == _SHELL_COMMAND_SUBSTITUTION:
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


def _fallback_status(node: JsonObject, fields: _ShellFields) -> _FallbackStatus:
    """Follow brace groups and subshells to the last statement, whose status they return."""
    statement = fields.node(node, "Y")
    negated = fields.read(statement, "Negated", bool, "Stmt")
    first = None
    while True:
        command = fields.optional_node(statement, "Cmd", "Stmt")
        if command is None:
            break
        kind = fields.read(command, "Type", str)
        if kind not in _SHELL_GROUPS:
            break
        statements = fields.nodes(command, "Stmts", kind)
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


_ANSI_C_ESCAPES = {
    "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f",
    "n": "\n", "r": "\r", "t": "\t", "v": "\v", "\\": "\\", "'": "'", '"': '"',
}
_ANSI_C_PATTERN = re.compile(r"\\(x[0-9a-fA-F]{1,2}|[0-7]{1,3}|[abefnrtvE\\'\"])")


def _ansi_c_escape(match: re.Match[str]) -> str:
    token = match[1]
    if token.startswith("x"):
        return chr(int(token[1:], 16))
    if token[0].isdigit():
        return chr(int(token, 8) % 256)
    return _ANSI_C_ESCAPES[token]


def _shell_single_literal(node: JsonObject, fields: _ShellFields) -> tuple[int, str]:
    value = fields.read(node, "Value", str, _SHELL_SINGLE_QUOTE)
    if fields.read(node, "Dollar", bool, _SHELL_SINGLE_QUOTE):
        value = _ANSI_C_PATTERN.sub(_ansi_c_escape, value)
    return fields.read(node, "Pos.Line", int), value


def _shell_double_literal(node: JsonObject, fields: _ShellFields) -> tuple[int, str]:
    return _shell_parts_literal(node, fields, _SHELL_DOUBLE_QUOTE)


def _shell_parts_literal(node: JsonObject, fields: _ShellFields, kind: str) -> tuple[int, str]:
    parts = fields.nodes(node, "Parts", kind)
    return (
        fields.read(node, "Pos.Line", int),
        "".join(
            fields.read(part, "Value", str)
            if fields.read(part, "Type", str) == _SHELL_LITERAL else "$1"
            for part in parts
        ),
    )


def _shell_heredoc_literal(node: JsonObject, fields: _ShellFields) -> tuple[int, str] | None:
    heredoc = fields.optional_node(node, "Hdoc", "Redirect")
    if heredoc is None:
        return None
    line, text = _shell_parts_literal(heredoc, fields, "")
    if node.get("Op") == "<<-":
        text = "\n".join(row.lstrip("\t") for row in text.split("\n"))
    return line, text


_SHELL_STRING_READERS: dict[str, Callable[[JsonObject, _ShellFields], tuple[int, str] | None]] = {
    _SHELL_SINGLE_QUOTE: _shell_single_literal,
    _SHELL_DOUBLE_QUOTE: _shell_double_literal,
    "Redirect": _shell_heredoc_literal,
}


def _shell_embedded_file(source: Path, path: str) -> list[embedded_programs.SourceText]:
    content = source.read_bytes()
    tree = shell_syntax.parse_shell(content, path, lambda _node: {})
    fields = _ShellFields(path, content)
    texts: list[embedded_programs.SourceText] = []
    for node, kind in _shell_nodes(tree, fields):
        reader = _SHELL_STRING_READERS.get(kind)
        if reader is not None and (entry := reader(node, fields)) is not None:
            texts.append(embedded_programs.SourceText(path, *entry))
    return texts


def _measure_embedded_programs(
    context: comments.CommentSource, files: list[str],
) -> tuple[list[embedded_programs.SourceText], list[comments.ReadError]]:
    """Read shell string literals and here-document bodies with their source positions."""
    return comments.read_files(context.root, files, _shell_embedded_file)


def _shell_json_nodes(document: JsonValue) -> Iterator[JsonObject]:
    pending: list[JsonValue] = [document]
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            yield item
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)


_SHELL_SYNTAX_BUDGET_SECONDS = 30


def _bash_accepts(text: str, path: str) -> bool:
    with Scratch.shared_answer():
        child = run(
            ["bash", "-n"],
            stdin=text.encode("utf-8", "replace"),
            env=explicit_environment(),
            limits=RunLimits(budget_seconds=_SHELL_SYNTAX_BUDGET_SECONDS),
        )
    match child.execution, child.returncode:
        case ExecutionOutcome.COMPLETED, 0:
            return True
        case ExecutionOutcome.COMPLETED, 2:
            return False
        case _:
            detail = child.error or child.stderr_text.strip()
            raise ValueError(
                f"{path}: cannot run bash: {child.execution}, exit {child.returncode}: {detail}"
            )


def _shell_program_definitions(text: str, path: str) -> int:
    if "(" not in text and "function" not in text.replace("\\\n", ""):
        return 0
    if not _bash_accepts(text, path):
        return 0
    content = text.encode("utf-8", "replace")
    try:
        tree = shell_syntax.parse_shell(content, path, lambda _node: {})
    except SourceReadError:
        return 0
    return sum(node.get("Type") == "FuncDecl" for node in _shell_json_nodes(tree))


def _measure_program_definitions(
    _context: comments.CommentSource, texts: list[str],
) -> list[int]:
    """Count shell functions when Bash accepts each text as a program."""
    return [_shell_program_definitions(text, "<embedded-programs>") for text in texts]


EMBEDDED_PROGRAMS = embedded_programs.ProgramReaders(
    _measure_embedded_programs, _measure_program_definitions,
)

_BASH_BUILTINS = frozenset("""
    . : [ alias bg bind break builtin caller cd command compgen complete compopt
    continue declare dirs disown echo enable eval exec exit export false fc fg
    getopts hash help history jobs kill let local logout mapfile popd printf pushd
    pwd read readarray readonly return set shift shopt source test times trap true
    type typeset ulimit umask unalias unset wait
""".split())

_UTILITIES_BY_SOURCE = {"https://pubs.opengroup.org/onlinepubs/9799919799/idx/utilities.html": frozenset("""
    admin alias ar asa at awk basename batch bc bg c17 cal cat cd cflow chgrp chmod chown cksum cmp
    comm command compress cp crontab csplit ctags cut cxref date dd delta df diff dirname du echo ed
    env ex expand expr false fc fg file find fold fuser gencat get getconf getopts gettext grep hash
    head iconv id ipcrm ipcs jobs join kill lex link ln locale localedef logger logname lp ls m4 mailx
    make man mesg mkdir mkfifo more msgfmt mv newgrp ngettext nice nl nm nohup od paste patch pathchk
    pax pr printf prs ps pwd read readlink realpath renice rm rmdel rmdir sact sccs sed sh sleep sort
    split strings strip stty tabs tail talk tee test time timeout touch tput tr true tsort tty type
    ulimit umask unalias uname uncompress unexpand unget uniq unlink uucp uudecode uuencode uustat uux
    val vi wait wc what who write xargs xgettext yacc zcat
""".split())}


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
        return False
    if row.target == row.alias:
        return False
    if row.target in names:
        return True
    return False if _external_shell_target(root, row.target) else None


def _external_shell_target(root: Path, name: str) -> bool:
    if name in _BASH_BUILTINS:
        return True
    command = shutil.which(str(root / name) if "/" in name else name)
    return command is not None and current_inventory.get().source(Path(command).absolute()) is None


def _variant_shell_literal(word: JsonObject, fields: _ShellFields) -> str | None:
    value = _shell_word_text(word, fields)
    return value if value and VariantShapes.vocabulary((value,)) else None


def _variant_shell_subject(word: JsonObject, fields: _ShellFields) -> str | None:
    match _shell_word_parts(word, fields):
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
            match _variant_shell_test_args(fields.nodes(command, "Args"), fields):
                case [left, op, right] if _shell_word(op, fields)[1].decode() in _VARIANT_TEST_OPS:
                    return left, right
    return None


def _variant_shell_test_args(args: list[JsonObject], fields: _ShellFields) -> list[JsonObject]:
    match args:
        case [command, *words] if _shell_word(command, fields)[1] == b"test":
            operands = words
        case [command, *words, end] if (
            _shell_word(command, fields)[1] == b"[" and _shell_word(end, fields)[1] == b"]"
        ):
            operands = words
        case _:
            return []
    return list(dropwhile(lambda word: _operand_literal(word, fields) == b"!", operands))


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


def _variant_shell_declarations(tree: JsonObject, fields: _ShellFields) -> Iterator[JsonObject]:
    for statement in fields.nodes(tree, "Stmts", _SHELL_FILE):
        command = fields.optional_node(statement, "Cmd", "Stmt")
        match command:
            case {
                "Type": kind, "Variant": {"Value": "declare" | "typeset" | "readonly"}, "Args": _,
            } if kind == _SHELL_DECLARATION:
                assert command is not None
                args = fields.nodes(command, "Args")
                if any(
                    bool(arg.get("Naked"))
                    and _variant_shell_literal(fields.node(arg, "Value"), fields) == "-A"
                    for arg in args
                ):
                    yield from args


def _variant_shell_owner(
    fields: _ShellFields, node: JsonObject, name: str, literals: frozenset[str],
) -> Owner:
    return Owner(fields.source, name, fields.read(node, "Pos.Line", int),
                 fields.read(node, "End.Line", int), literals)


_VARIANT_SHELL_BRANCHES = {_SHELL_CASE_CLAUSE: _variant_shell_case, _SHELL_IF_CLAUSE: _variant_shell_if}


def _shell_comparison_words(node: JsonObject, fields: _ShellFields) -> Iterator[JsonObject]:
    if node.get("Op") in {"=", "==", "!=", "<", ">", "=~"}:
        for side in ("X", "Y"):
            operand = fields.node(node, side)
            if operand.get("Type") == "Word":
                yield operand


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


def _shell_word_text(word: JsonObject, fields: _ShellFields) -> str | None:
    literal = _source_word(_shell_word(word, fields), fields)
    return literal.decode(errors="replace") if literal else None


def _shell_word_parts(word: JsonObject, fields: _ShellFields) -> list[JsonObject]:
    parts = fields.nodes(word, "Parts")
    if len(parts) == 1 and parts[0].get("Type") == _SHELL_DOUBLE_QUOTE:
        return fields.nodes(parts[0], "Parts", _SHELL_DOUBLE_QUOTE)
    return parts


_SHELL_ARRAY_PREFIX = re.compile(rf"({_SHELL_NAME.pattern})\[")
_SHELL_SUBSCRIPT_EXPANSION = re.compile(r"\$[\w{@*#?!$(-]|`")


def _shell_index_expands(part: JsonObject, kind: str, fields: _ShellFields) -> bool:
    if kind == "ArithmExp":
        return any(
            _SHELL_NAME.fullmatch(fields.read(term, "Value", str))
            for term, syntax in _shell_nodes(part, fields) if syntax == _SHELL_LITERAL
        )
    return kind == "ParamExp" or kind in _SHELL_SUBSTITUTIONS


def _shell_index_prefix(
    index: JsonObject, fields: _ShellFields, *, root_kind: str = "",
) -> str | None:
    """Read up to the first expansion, including deferred subscripts in test words."""
    prefix = ""
    for part, kind in _shell_nodes(index, fields, root_kind=root_kind):
        if _shell_index_expands(part, kind, fields):
            return prefix
        if kind in {_SHELL_LITERAL, _SHELL_SINGLE_QUOTE}:
            prefix += fields.read(part, "Value", str, kind)
    if root_kind == "Word" and _SHELL_SUBSCRIPT_EXPANSION.search(prefix):
        return prefix
    return None


def _shell_call_table(
    word: JsonObject, fields: _ShellFields, aliases: Mapping[str, str | None],
) -> str | None:
    """Name the array whose one entry supplies WORD, directly or through a variable."""
    match _shell_word_parts(word, fields):
        case [{"Type": "ParamExp", "Param": {"Value": str() as name}, "Index": dict() as index, **syntax}]:
            selected = (
                syntax.keys() <= _VARIANT_PARAMETER_FIELDS and _shell_index_prefix(index, fields) is not None
            )
            return name if selected else None
    variable = _variant_shell_subject(word, fields)
    return None if variable is None else aliases.get(variable)


@dataclass
class _ShellArray:
    assignment: JsonObject
    keys: list[tuple[str, int]] = field(default_factory=list)
    entries: list[tuple[None, str, tuple[str]]] = field(default_factory=list)
    literal: bool = True

    def add(self, element: JsonObject, fields: _ShellFields, position: int) -> None:
        index = fields.optional_node(element, "Index", "ArrayElem")
        value = fields.optional_node(element, "Value", "ArrayElem")
        key: str | None = None
        if index is None:
            key = str(position)
        elif index.get("Type") == "Word":
            key = _shell_word_text(index, fields)
        match index, key:
            case dict(), str() if any(map(str.isalpha, key)):
                self.keys.append((key, fields.read(index, "Pos.Line", int)))
            case _:
                self.literal = False
        match key, value:
            case str(), dict() if (target := _shell_word_text(value, fields)):
                self.entries.append((None, key, (target,)))

    def record(self, fields: _ShellFields, name: str, shapes: VariantShapes, *, declared: bool) -> None:
        keys = VariantShapes.vocabulary(key for key, _ in self.keys)
        if declared and self.literal and len(keys) > 1:
            table = _variant_shell_owner(fields, self.assignment, name, keys)
            shapes.owners.append(replace(table, table=True))
        else:
            for key, line in self.keys:
                shapes.add_use(fields.source, line, key, ())


_ShellScope = tuple[int, ...]


@dataclass(frozen=True)
class _ShellVariantReader:
    fields: _ShellFields
    shapes: VariantShapes
    owner: str
    fixed: Mapping[str, frozenset[str]]
    aliases: dict[str, str | None] = field(default_factory=dict)
    arrays: dict[tuple[_ShellScope, str], _ShellArray] = field(default_factory=dict)
    reads: list[tuple[_ShellScope, str, int]] = field(default_factory=list)
    vocabulary: set[str] = field(default_factory=set)
    scopes: _ShellScope = ()

    def span(self, node: JsonObject) -> tuple[int, int]:
        return self.fields.read(node, "Pos.Line", int), self.fields.read(node, "End.Line", int)

    def assignment(self, node: JsonObject) -> None:
        match node:
            case {"Name": {"Value": str() as name}, "Array": dict() as array}:
                mapping = self.arrays[self.scopes, name] = _ShellArray(node)
                for position, element in enumerate(self.fields.nodes(array, "Elems", "ArrayExpr")):
                    mapping.add(element, self.fields, position)
                self.shapes.tables.append(
                    VariantShapes.Table(self.fields.source, name, *self.span(node), tuple(mapping.entries)),
                )
            case {"Name": {"Value": str() as name}, "Index": _}:
                mapping = self.arrays.setdefault((self.scopes, name), _ShellArray(node))
                mapping.add(node, self.fields, len(mapping.keys))
            case {"Name": {"Value": str() as name}, "Value": dict() as value}:
                self.aliases[name] = _shell_call_table(value, self.fields, self.aliases)

    def expansion(self, node: JsonObject) -> None:
        name = self.fields.read(node, "Param.Value", str)
        if self.owner:
            key = (self.fields.source, self.owner)
            self.shapes.readers[key] |= {(name,)}
        index = self.fields.optional_node(node, "Index", "ParamExp")
        match node:
            case {"Excl": True, "Index": {"Parts": [{"Type": "Lit", "Value": "@" | "*"}]}}:
                deciding = True
            case _:
                deciding = index is not None and _shell_index_prefix(index, self.fields) is not None
        if deciding:
            self.reads.append((self.scopes, name, self.span(node)[0]))

    def unary_test(self, node: JsonObject) -> None:
        self.membership(self.fields.read(node, "Op", str), self.fields.node(node, "X"))

    def membership(self, operator: str, operand: JsonObject) -> None:
        if operator != "-v":
            return
        prefix = _shell_index_prefix(operand, self.fields, root_kind="Word")
        if prefix and (match := _SHELL_ARRAY_PREFIX.match(prefix)):
            self.reads.append((self.scopes, match.group(1), self.span(operand)[0]))

    def decisions(self, tree: JsonObject, locations: Mapping[str, set[str]]) -> None:
        declarations = list(_variant_shell_declarations(tree, self.fields))
        decided = set()
        for scopes, name, line in self.reads:
            if (key := self.visible(scopes, name)) is not None:
                decided.add(key)
            elif name in locations:
                self.shapes.unresolved_lookup(
                    self.fields.source, line, other_file=self.fields.source not in locations[name],
                )
        for key in sorted(decided):
            mapping = self.arrays[key]
            mapping.record(self.fields, key[1], self.shapes, declared=mapping.assignment in declarations)

    def visible(self, scopes: _ShellScope, name: str) -> tuple[_ShellScope, str] | None:
        return max(
            (key for key in self.arrays if key[1] == name and scopes[:len(key[0])] == key[0]),
            key=lambda key: len(key[0]), default=None,
        )

    def child(self, node: JsonObject) -> _ShellVariantReader:
        return replace(self, aliases=self.aliases.copy(), scopes=(*self.scopes, id(node)))

    def children(
        self, node: JsonObject, kind: str,
    ) -> Iterator[tuple[tuple[JsonObject, str], _ShellVariantReader]]:
        syntax = _shell_shape_syntax(node, kind, self.fields)
        if syntax.pipeline:
            return ((child, self.child(child[0])) for child in reversed(syntax.children))
        next_scope = self.child(node) if syntax.child_shell else self
        return ((child, next_scope) for child in reversed(syntax.children))

    def function(self, node: JsonObject) -> _ShellVariantReader:
        name = self.fields.read(node, "Name.Value", str)
        self.shapes.readers[self.fields.source, name] = frozenset()
        return replace(
            self, owner=name, aliases=self.aliases.copy(), vocabulary=set(), scopes=(id(node),),
        )

    def call(self, node: JsonObject) -> None:
        args = self.fields.nodes(node, "Args", _SHELL_CALL)
        for command in args[:1]:
            head = _source_word(_shell_word(command, self.fields), self.fields, head=True)
            callee: tuple[str, ...] = ()
            if head is not None:
                callee = (head.decode(),)
                self.shapes.references.append(VariantShapes.Reference(
                    self.fields.source, self.span(node)[0], callee, self.owner, called=True,
                ))
            match _variant_shell_test_args(args, self.fields):
                case [operator, operand]:
                    self.membership(_operand_literal(operator, self.fields).decode(), operand)
            words = _shell_call_literal_words(args[1:], "".join(callee), self.fields, self.fixed)
            self.literals(words, callee)
            table = _shell_call_table(command, self.fields, self.aliases)
            if table is not None:
                self.shapes.lookups.add((self.fields.source, (table,), None))

    def operands(self, node: JsonObject, kind: str) -> None:
        match kind, node:
            case _ if branch := _VARIANT_SHELL_BRANCHES.get(kind):
                values = branch(node, self.fields)
                if len(values) > 1:
                    self.vocabulary.update(values)
            case "CaseItem", _:
                self.literals(self.fields.nodes(node, "Patterns", kind), ())
            case _ if kind == _SHELL_BINARY_TEST:
                self.literals(_shell_comparison_words(node, self.fields), ())
            case "Expansion", {"Op": "-" | ":-" | "=" | ":=", "Word": dict() as word}:
                self.literals([word], ())

    def literals(self, words: Iterable[JsonObject], callee: tuple[str, ...]) -> None:
        for word in words:
            if literal := _variant_shell_literal(word, self.fields):
                self.shapes.add_use(self.fields.source, self.span(word)[0], literal, callee)


_SHELL_VARIANT_HANDLERS = {
    _SHELL_CALL: _ShellVariantReader.call,
    _SHELL_ASSIGNMENT: _ShellVariantReader.assignment,
    "ParamExp": _ShellVariantReader.expansion,
    "UnaryTest": _ShellVariantReader.unary_test,
}


def _shell_variant_walk(reader: _ShellVariantReader, tree: JsonObject) -> None:
    functions = []
    pending = [((tree, _SHELL_FILE), reader)]
    fields = reader.fields
    while pending:
        (node, kind), scope = pending.pop()
        kind = kind or fields.read(node, "Type", str)
        if kind == "FuncDecl":
            scope = scope.function(node)
            functions.append((node, scope))
        elif handler := _SHELL_VARIANT_HANDLERS.get(kind):
            handler(scope, node)
        else:
            scope.operands(node, kind)
        pending.extend(scope.children(node, kind))
    for node, scope in functions:
        reader.shapes.add_owner(_variant_shell_owner(fields, node, scope.owner, frozenset(scope.vocabulary)))


def measure_variant_shapes(
    root: Path, paths: list[str], fixed: Mapping[str, frozenset[str]], *, parse_shell: ShellParser,
) -> VariantShapes:
    """Read shell dispatch vocabularies and literal uses through the configured parser."""
    shapes = VariantShapes()
    readers = []
    locations: dict[str, set[str]] = {}
    for fields, tree in _read_shell(root, paths, parse_shell).values():
        reader = _ShellVariantReader(fields, shapes, "", fixed)
        _shell_variant_walk(reader, tree)
        readers.append((reader, tree))
        for _, name in reader.arrays:
            locations.setdefault(name, set()).add(fields.source)
        if reader.vocabulary:
            shapes.owners.append(_variant_shell_owner(fields, tree, "<module>", frozenset(reader.vocabulary)))
    for reader, tree in readers:
        reader.decisions(tree, locations)
    return shapes


_SHELL_BRANCHES = frozenset({_SHELL_IF_CLAUSE, _SHELL_WHILE_CLAUSE, _SHELL_FOR_CLAUSE})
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


def measure_code_forms(root: Path, files: list[str], *, parse_shell: ShellParser) -> dict[str, str]:
    """Keep the Bash syntax that distinguishes commands from comments and layout."""
    scripts = _read_shell(root, files, parse_shell)
    return {
        path: json.dumps(_shell_structure(tree), sort_keys=True)
        for path, (_, tree) in scripts.items()
    }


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
    def pipeline(self) -> bool:
        return self.kind == _SHELL_BINARY_COMMAND and self.operator in ("|", "|&")

    @property
    def child_shell(self) -> bool:
        return (
            self.kind in {_SHELL_SUBSHELL, "CoprocClause"} or self.kind in _SHELL_SUBSTITUTIONS
            or self.background or self.pipeline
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
                       enclosing=enclosing, namespace=SourceLanguage.BASH.call_namespace)


def _shell_shape_argument(node: JsonObject, fields: _ShellFields) -> _ShellArgument:
    word = _shell_word(node, fields)
    literal = _source_word(word, fields)
    spelling = word[1]
    if spelling == b'"$@"':
        position = "$@"
    elif match := _SHELL_POSITIONAL.fullmatch(spelling):
        position = "$" + (match[1] or match[2]).decode()
    else:
        position = None
    return _ShellArgument(literal, position)


def _shell_shape_invocation(node: JsonObject, fields: _ShellFields) -> _ShellInvocation | None:
    args = fields.nodes(node, "Args", _SHELL_CALL)
    if not args or not (name := _source_word(_shell_word(args[0], fields), fields, head=True)):
        return None
    return _ShellInvocation(
        name, tuple(_shell_shape_argument(arg, fields) for arg in args[1:]),
        fields.read(node, "Pos.Line", int), bool(fields.nodes(node, "Assigns", _SHELL_CALL)),
    )


_SHELL_VALUE_WORD_START = {_SHELL_CALL: 1, "Assign": 0, "ArrayElem": 0}


def _shell_value_words(syntax: _ShellShapeSyntax, fields: _ShellFields) -> Iterator[tuple[str, int]]:
    if syntax.kind not in _SHELL_VALUE_WORD_START:
        return
    words = [child for child, role in syntax.children if role == "Word"]
    for word in words[_SHELL_VALUE_WORD_START[syntax.kind]:]:
        if literal := _source_word(_shell_word(word, fields), fields):
            yield literal.decode(), fields.read(word, "Pos.Line", int)


@dataclass(frozen=True)
class _ShellBody:
    decisions: int
    tokens: tuple[str, ...]
    statements: tuple[tuple[str, ...], ...] = ()


@dataclass(frozen=True)
class _ShellDeclaration(Definition):
    node: JsonObject


def _shell_declarations(tree: JsonObject, fields: _ShellFields) -> dict[int, _ShellDeclaration]:
    declarations = [
        _ShellDeclaration(
            fields.source, fields.read(node, "Name.Value", str), fields.read(node, "Pos.Line", int), node,
        )
        for node, kind in _shell_nodes(tree, fields) if kind == "FuncDecl"
    ]
    return {id(item.node): item for item in distinguish(declarations)}


@dataclass
class _ShellShape:
    fields: _ShellFields
    callbacks: Mapping[bytes, int]
    declarations: Mapping[int, Definition] = field(default_factory=dict)
    functions: list[NativeFunction] = field(default_factory=list)
    calls: list[CallSite] = field(default_factory=list)
    strings: list[tuple[str, int]] = field(default_factory=list)
    literal_words: list[tuple[str, int]] = field(default_factory=list)
    invocations: dict[int, _ShellInvocation] = field(default_factory=dict)
    values: list[tuple[str, str]] = field(default_factory=list)
    references: list[CallSite] = field(default_factory=list)

    def record_values(self, node: JsonObject, kind: str, *, top: bool) -> None:
        if not top:
            return
        if kind == "WordIter":
            name = self.fields.read(node, "Name.Value", str)
            self.fields.read(node, "Pos.Line", int)
            self.values.append(("", name))
        for assign in _assignment_nodes(node, kind, self.fields):
            name, has_value = _assignment_name(assign, self.fields)
            if has_value:
                self.fields.read(assign, "Pos.Line", int)
                self.values.append(("", name))

    def record_expansion(self, node: JsonObject, kind: str, enclosing: tuple[str, ...]) -> None:
        if kind != "ParamExp":
            return
        name = self.fields.read(node, "Param.Value", str)
        if _SHELL_NAME.fullmatch(name):
            self.references.append(CallSite(
                name, name, self.fields.source, self.fields.read(node, "Pos.Line", int),
                next(iter(enclosing), None), enclosing=enclosing,
                namespace=SourceLanguage.BASH.value_namespace,
            ))

    def walk(
        self, node: JsonObject, kind: str, enclosing: tuple[str, ...] = (), *,
        top: bool = True,
    ) -> _ShellBody:
        syntax = _shell_shape_syntax(node, kind, self.fields)
        self.strings.extend(self.literals(node, syntax))
        self.literal_words.extend(_shell_value_words(syntax, self.fields))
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
        statements: list[tuple[str, ...]] = []
        child_top = top and not syntax.child_shell
        for child, role in syntax.children:
            part = self.walk(child, role, enclosing, top=child_top)
            decisions += part.decisions
            tokens.extend(part.tokens)
            statements.extend(part.statements)
        tokens.extend(syntax.suffix)
        whole = tuple(tokens)
        if (kind, bool(decisions)) == ("Stmt", True):
            statements.append(whole)
        return _ShellBody(decisions, whole, tuple(statements))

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
        declaration = self.declarations[id(node)]
        body_node = self.fields.node(node, "Body")
        body = self.walk(body_node, "Stmt", (declaration.identity, *enclosing), top=False)
        forwarding = _shell_forward_call(body_node, self.fields)
        invocation = self.invocations.get(id(forwarding))
        function = NativeFunction(
            declaration.path, declaration.name, declaration.start_line,
            self.fields.read(node, "End.Line", int), 1 + body.decisions,
            json.dumps(_shell_structure(node), sort_keys=True), body.tokens,
            invocation.wrapper() if invocation is not None else None,
            namespace=SourceLanguage.BASH.call_namespace,
            binding_scope="" if top else None,
            suffix=declaration.suffix, occurrence=declaration.occurrence,
            decision_statements=body.statements,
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
        fields = _ShellFields(path, content)
        tree = parse_shell(content, path)
        shell = _ShellShape(fields, callbacks, _shell_declarations(tree, fields))
        shell.walk(tree, _SHELL_FILE)
        tests = frozenset(site.name for site in shell.calls) if is_suite else frozenset()
        indexes[path] = FileIndex(
            tuple(shell.functions), tuple(shell.calls), tests, is_suite,
            references=tuple(shell.references), strings=tuple(shell.strings), values=tuple(shell.values),
            literal_words=tuple(shell.literal_words),
        )
    return indexes


_SHELL_TRACE_COMMANDS = frozenset({
    _SHELL_ARITHMETIC_COMMAND, _SHELL_CALL, _SHELL_CASE_CLAUSE, _SHELL_DECLARATION,
    _SHELL_FOR_CLAUSE, _SHELL_LET_CLAUSE, _SHELL_TEST,
})
_SHELL_LOGIC_NODES = frozenset({_SHELL_BINARY_COMMAND, _SHELL_BINARY_TEST, _SHELL_BINARY_ARITHMETIC})
_SHELL_REPORTING = Reporting(STATEMENTS, EXECUTED, "no Bash traceable statements")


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

    def measurement(self, definition: Definition, executed: set[int]) -> Measurement:
        return Measurement(
            definition.identity, definition.path, self.start, self.end, self.cc,
            len(self.lines), len(self.lines & executed), _SHELL_REPORTING,
            requires_execution=self.name != "<module>",
        )


@dataclass
class _ShellCoverageTree:
    fields: _ShellFields
    owners: list[_ShellCoverage] = field(default_factory=list)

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
        owner = _ShellCoverage(name, start, self.fields.read(node, "End.Line", int))
        self.owners.append(owner)
        self.walk(self.fields.node(node, "Body"), "Stmt", owner)


def measure_coverage(
    path: str, content: bytes, executed: dict[str, set[int]], *, parse_shell: ShellParser,
) -> list[Measurement]:
    """Identify shfmt functions and module statements, then count Bash trace hits."""
    tree = parse_shell(content, path)
    coverage = _ShellCoverageTree(_ShellFields(path, content))
    module = _ShellCoverage("<module>", 1, len(content.splitlines()))
    coverage.walk(tree, _SHELL_FILE, module)
    definitions = distinguish([Definition(path, owner.name, owner.start) for owner in coverage.owners])
    records = [
        owner.measurement(definition, executed.get(owner.name, set()))
        for owner, definition in zip(coverage.owners, definitions, strict=True)
    ]
    if module.lines:
        subject = Definition(path, module.name, module.start)
        records.append(module.measurement(subject, set().union(*executed.values())))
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
        yield Mutation.of_source(fields.content, start, end, label + replacement, replacement)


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
        yield Mutation.of_source(fields.content, start, start + 1, "drop !", "")
    if kind in {_SHELL_BINARY_COMMAND, _SHELL_BINARY_TEST, "UnaryTest"}:
        yield from _shell_token_mutant(node, fields)


def _shell_token_mutant(node: JsonObject, fields: _ShellFields) -> Iterator[Mutation]:
    operator = fields.read(node, "Op", str)
    start = fields.read(node, "OpPos.Offset", int)
    if replacement := _SHELL_LOGIC_SWAPS.get(operator) or _SHELL_TEST_SWAPS.get(operator.encode()):
        yield Mutation.of_source(fields.content, start, start + len(operator), replacement, replacement)
    elif operator == "!":
        yield Mutation.of_source(fields.content, start, start + 1, "drop !", "")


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
    return Mutation.of_source(source, start, end, "reach", replacement)


def measure_mutants(
    function: FunctionShape, source: bytes, *, parse_shell: ShellParser,
) -> Mutants:
    """Locate Bash mutation targets with the pinned parser's UTF-8 offsets."""
    fields = _ShellFields(function.path, source)
    tree = parse_shell(source, function.path)
    for declaration in _shell_declarations(tree, fields).values():
        node = declaration.node
        if (
            declaration.identity == function.identity
            and declaration.start_line == function.start_line
            and json.dumps(_shell_structure(node), sort_keys=True) == function.definition
        ):
            body = fields.node(node, "Body")
            changes = sorted(_shell_body_mutants(body, "Stmt", fields), key=lambda edit: edit.start)
            return Mutants(changes, reach=partial(
                _shell_entry_probe, start=fields.read(body, "Pos.Offset", int),
                end=fields.read(body, "End.Offset", int), source=source,
            ))
    raise fields.error(f"cannot locate function {function.name} at line {function.start_line}")
