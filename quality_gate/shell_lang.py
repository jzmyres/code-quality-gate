"""Measure shell comments, swallowed errors, and module dependencies."""
from __future__ import annotations

import re
import shutil
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Any

from . import comments, compat_shims, env_surface, speculative_generality, swallowed_errors
from .comments import Finding, _allowed
from .languages import KIND_FUNCTION, KIND_TABLE, Owner, VariantShapes, has_letter
from .module_graph import Edge, GraphSource, _measured_path, _unresolved


def _shell_comment_fields(node: dict[str, Any]) -> dict[str, type]:
    if "Hash" not in node:
        return {}
    fields = {"Hash.Line": int}
    if "Text" in node:
        fields["Text"] = str
    return fields


def _shell_comment_nodes(tree: dict[str, Any]) -> Iterator[dict[str, Any]]:
    pending = [tree]
    while pending:
        node = pending.pop()
        if isinstance(node, list):
            pending.extend(reversed(node))
        if isinstance(node, dict):
            if "Hash" in node:
                yield node
            pending.extend(reversed(node.values()))


def _shell_findings(
    source: Path, path: str, parse_shell: Callable[..., dict[str, Any]],
) -> list[Finding]:
    content = source.read_bytes()
    tree = parse_shell(content, path, _shell_comment_fields)
    findings = []
    for node in _shell_comment_nodes(tree):
        line = node["Hash"]["Line"]
        text = "#" + node.get("Text", "")
        if not (line == 1 and content.startswith(b"#!") and _allowed("shebang", text)):
            findings.append(Finding.from_text(path, line, text))
    return findings


def _read_comments(context: comments.CommentSource, source: Path, path: str) -> list[Finding]:
    findings = _shell_findings(source, path, context.parse_shell)
    if context.remaining_budget(float("inf")) <= 0:
        raise ValueError("shfmt deadline exceeded")
    return findings


def measure_comments(
    context: comments.CommentSource, files: list[str],
) -> tuple[list[Finding], list[comments.ReadError]]:
    return comments.read_files(
        context.root, files, lambda source, path: _read_comments(context, source, path),
    )


_SHELL_LITERAL = "Lit"
_SHELL_SINGLE_QUOTE = "SglQuoted"
_SHELL_DOUBLE_QUOTE = "DblQuoted"


_SHELL_SCHEMA = {
    "File": {"Stmts": ["Stmt"]},
    "Stmt": {"Cmd": "", "Redirs": ["Redirect"]},
    "CallExpr": {"Assigns": ["Assign"], "Args": ["Word"]},
    "Assign": {"Index": "", "Value": "Word", "Array": "ArrayExpr"},
    "Redirect": {"Word": "Word", "Hdoc": "Word"},
    "Block": {"Stmts": ["Stmt"]},
    "Subshell": {"Stmts": ["Stmt"]},
    "IfClause": {"Cond": ["Stmt"], "Then": ["Stmt"], "Else": "ElseClause"},
    "ElseClause": {"Cond": ["Stmt"], "Then": ["Stmt"], "Else": "ElseClause"},
    "WhileClause": {"Cond": ["Stmt"], "Do": ["Stmt"]},
    "ForClause": {"Loop": "", "Do": ["Stmt"]},
    "WordIter": {"Items": ["Word"]},
    "CStyleLoop": {"Init": "", "Cond": "", "Post": ""},
    "BinaryCmd": {"X": "Stmt", "Y": "Stmt"},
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
    "ArithmCmd": {"X": ""},
    "BinaryArithm": {"X": "", "Y": ""},
    "UnaryArithm": {"X": ""},
    "ParenArithm": {"X": ""},
    "TestClause": {"X": ""},
    "BinaryTest": {"X": "", "Y": ""},
    "UnaryTest": {"X": ""},
    "ParenTest": {"X": ""},
    "CaseClause": {"Word": "Word", "Items": ["CaseItem"]},
    "CaseItem": {"Patterns": ["Word"], "Stmts": ["Stmt"]},
    "DeclClause": {"Args": ["Assign"]},
    "ArrayExpr": {"Elems": ["ArrayElem"]},
    "ArrayElem": {"Index": "", "Value": "Word"},
    "TimeClause": {"Stmt": "Stmt"},
    "CoprocClause": {"Name": "Word", "Stmt": "Stmt"},
    "LetClause": {"Exprs": [""]},
    "TestDecl": {"Description": "Word", "Body": "Stmt"},
    _SHELL_LITERAL: {"Value": str},
    _SHELL_SINGLE_QUOTE: {},
    "ExtGlob": {},
}

_SHELL_OPTIONAL_FIELDS = {
    ("File", "Stmts"): [],
    ("Stmt", "Cmd"): None,
    ("Stmt", "Negated"): False,
    ("Stmt", "Redirs"): [],
    ("CallExpr", "Assigns"): [],
    ("CallExpr", "Args"): [],
    ("Assign", "Index"): None,
    ("Assign", "Naked"): False,
    ("Assign", "Value"): None,
    ("Assign", "Array"): None,
    ("Redirect", "Hdoc"): None,
    ("Block", "Stmts"): [],
    ("Subshell", "Stmts"): [],
    ("IfClause", "Else"): None,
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
    ("CaseClause", "Items"): [],
    ("CaseItem", "Stmts"): [],
    ("DeclClause", "Args"): [],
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

    def missing(self, field: str, kind: str) -> Any:
        key = kind, field
        if key in _SHELL_OPTIONAL_FIELDS:
            return _SHELL_OPTIONAL_FIELDS[key]
        raise self.error(f"missing field {field}")

    def read(self, node: dict, field: str, expected: type, kind: str = "") -> Any:
        parent, _, key = field.rpartition(".")
        if parent:
            node = self.read(node, parent, dict)
        try:
            value = node[key]
        except KeyError:
            return self.missing(field, kind)
        return self.checked(value, field, expected)

    def checked(self, value: Any, field: str, expected: type) -> Any:
        if type(value) is not expected:
            raise self.error(f"field {field} must be {expected.__name__}")
        if expected is list and any(type(child) is not dict for child in value):
            raise self.error(f"field {field} must contain objects")
        return value


_SHELL_PATH_CHARS = rb"[A-Za-z0-9._/+-]+"
_SHELL_PATH = re.compile(_SHELL_PATH_CHARS)
_SHELL_POSSIBLE_RUN = re.compile(rb"[/{}*?\[]|^~|=~")
_SHELL_DIRECTORY_PARTS = {
    b'"$(dirname "$0")"': {
        "Type": "CmdSubst",
        "Stmts": [{"Cmd": {"Type": "CallExpr", "Args": [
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
_SHELL_INTERPRETERS = {b"bash", b"sh"}
_ShellWord = tuple[list[dict], bytes]


def _read_shell(
    root: Path, sources: Sequence[str], parse_shell: Callable[[bytes, str], dict] | None,
) -> dict[str, tuple[_ShellFields, dict]]:
    scripts = {}
    for source in sources:
        if parse_shell is None:
            raise ValueError(f"{source}: shell parser is required")
        try:
            content = (root / source).read_bytes()
        except OSError as error:
            raise ValueError(f"cannot read {source}: {error}") from error
        scripts[source] = _ShellFields(source, content), parse_shell(content, source)
    return scripts


def _shell_word(word: dict, fields: _ShellFields) -> _ShellWord:
    parts = fields.read(word, "Parts", list)
    start = fields.read(word, "Pos.Offset", int)
    end = fields.read(word, "End.Offset", int)
    spelling = fields.content[start:end] if 0 <= start < end <= len(fields.content) else b""
    return parts, spelling


def _shell_literal(part: dict, spelling: bytes, fields: _ShellFields) -> bool:
    return (
        fields.read(part, "Type", str) == _SHELL_LITERAL
        and not part.keys() - _SHELL_LITERAL_LOCATIONS - {"Type", "Value"}
        and spelling == fields.read(part, "Value", str).encode()
    )


def _shell_plain_word(word: _ShellWord, fields: _ShellFields) -> bool:
    parts, spelling = word
    return len(parts) == 1 and _shell_literal(parts[0], spelling, fields)


def _shell_subtree_value(actual: Any, expected: Any, fields: _ShellFields) -> bool:
    if isinstance(expected, dict):
        return _shell_subtree(actual, expected, fields)
    if isinstance(expected, list):
        return len(actual) == len(expected) and all(
            _shell_subtree(node, shape, fields) for node, shape in zip(actual, expected, strict=True)
        )
    return actual == expected


def _shell_subtree(actual: dict, expected: dict, fields: _ShellFields) -> bool:
    """Match syntax fields, treating Dollar as a location only on ParamExp."""
    locations = _SHELL_SUBTREE_LOCATIONS | ({"Dollar"} if "Param" in expected else set())
    return actual.keys() - locations == expected.keys() and all(
        _shell_subtree_value(fields.read(actual, key, type(value)), value, fields)
        for key, value in expected.items()
    )


def _shell_directory_target(
    parts: list[dict], prefix: bytes, tail: bytes, fields: _ShellFields,
) -> str | None:
    if len(parts) != 2:
        return None
    quote, literal = parts
    expected = {"Type": _SHELL_DOUBLE_QUOTE, "Parts": [_SHELL_DIRECTORY_PARTS[prefix]]}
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


def _shell_argument_target(word: _ShellWord, fields: _ShellFields) -> str | None:
    if word[1].startswith((b"-", b"+")):
        return None
    return _shell_target(word, fields)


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


def _source_literal(part: dict, proof: _SourceWordProof, fields: _ShellFields) -> bytes | None:
    value = fields.read(part, "Value", str).encode()
    return value if proof.literal(value, quoted=False) else None


def _source_single_quote(part: dict, proof: _SourceWordProof, fields: _ShellFields) -> bytes | None:
    if fields.read(part, "Dollar", bool, _SHELL_SINGLE_QUOTE):
        return None
    value = fields.read(part, "Value", str, _SHELL_SINGLE_QUOTE).encode()
    if b"'" not in value and proof.take(b"'" + value + b"'", continuations=True):
        return value
    return None


def _source_quoted_literals(parts: list[dict], proof: _SourceWordProof, fields: _ShellFields) -> bytes | None:
    values = []
    for part in parts:
        if fields.read(part, "Type", str) != _SHELL_LITERAL:
            return None
        value = fields.read(part, "Value", str).encode()
        if not proof.literal(value, quoted=True):
            return None
        values.append(value)
    return b"".join(values)


def _source_double_quote(part: dict, proof: _SourceWordProof, fields: _ShellFields) -> bytes | None:
    if fields.read(part, "Dollar", bool, _SHELL_DOUBLE_QUOTE) or not proof.take(b'"', continuations=True):
        return None
    value = _source_quoted_literals(fields.read(part, "Parts", list, _SHELL_DOUBLE_QUOTE), proof, fields)
    if value is not None and proof.take(b'"', continuations=True):
        return value
    return None


def _source_word_part(part: dict, proof: _SourceWordProof, fields: _ShellFields) -> bytes | None:
    kind = fields.read(part, "Type", str)
    if kind == _SHELL_LITERAL:
        return _source_literal(part, proof, fields)
    if kind == _SHELL_SINGLE_QUOTE:
        return _source_single_quote(part, proof, fields)
    if kind == _SHELL_DOUBLE_QUOTE:
        return _source_double_quote(part, proof, fields)
    return None


def _source_word_bytes(parts: list[dict], proof: _SourceWordProof, fields: _ShellFields) -> bytes | None:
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


def _decoded_source_operand(decoded: bytes | None) -> tuple[str | None, str | None]:
    if decoded is None:
        return None, _UNVERIFIED_SOURCE_WORD
    if decoded.startswith((b"-", b"+")):
        return None, "path operand is an option"
    if not decoded or b"\0" in decoded:
        return None, _UNVERIFIED_SOURCE_WORD
    return decoded.decode("utf-8"), None


def _source_operand(word: _ShellWord, fields: _ShellFields) -> tuple[str | None, str | None]:
    if _SHELL_DIRECTORY_PATH.fullmatch(word[1]):
        target = _shell_target(word, fields)
        return target, None if target is not None else _UNVERIFIED_SOURCE_WORD
    return _decoded_source_operand(_source_word(word, fields))


@dataclass(frozen=True)
class _ShellDependency:
    kind: str
    path: str | None
    operand: str | None
    reason: str | None = None


def _shell_source_call(words: list[_ShellWord], fields: _ShellFields) -> _ShellDependency:
    if len(words) == 1:
        return _ShellDependency("source", None, None, "path operand is missing")
    target, reason = _source_operand(words[1], fields)
    return _ShellDependency("source", target, words[1][1].decode(errors="replace"), reason)


def _shell_execute_call(words: list[_ShellWord], fields: _ShellFields) -> _ShellDependency | None:
    command = words[0]
    _, head = command
    if b"/" in head:
        return _ShellDependency("execute", _shell_target(command, fields), head.decode(errors="replace"))
    if not _shell_plain_word(command, fields) or _SHELL_POSSIBLE_RUN.search(head):
        return _ShellDependency("execute", None, head.decode(errors="replace"))
    if head in _SHELL_INTERPRETERS and len(words) > 1:
        return _ShellDependency(
            "execute", _shell_argument_target(words[1], fields), words[1][1].decode(errors="replace"),
        )
    return None


def _shell_dependency(words: list[_ShellWord], fields: _ShellFields) -> _ShellDependency | None:
    if not words:
        return None
    if _source_word(words[0], fields, head=True) in {b"source", b"."}:
        return _shell_source_call(words, fields)
    return _shell_execute_call(words, fields)


def _shell_children(
    node: dict, kind: str, schema: dict[str, list[str] | str | type], fields: _ShellFields,
) -> Iterator[tuple[dict, str]]:
    for name, role in schema.items():
        if isinstance(role, list):
            yield from ((child, role[0]) for child in fields.read(node, name, list, kind))
        elif isinstance(role, type):
            fields.read(node, name, role, kind)
        elif (child := fields.read(node, name, dict, kind)) is not None:
            yield child, role


def _shell_nodes(tree: dict, fields: _ShellFields) -> Iterator[tuple[dict, str]]:
    pending = [(tree, "")]
    while pending:
        node, kind = pending.pop()
        kind = kind or fields.read(node, "Type", str)
        if kind not in _SHELL_SCHEMA:
            raise fields.error(f"unsupported field Type value {kind!r}")
        yield node, kind
        pending.extend(reversed(list(_shell_children(node, kind, _SHELL_SCHEMA[kind], fields))))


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
    inferred: list[env_surface.Finding]
    accesses: list[env_surface.Finding]

    def record(self, name: str | None, node: dict, access: str, operation: str) -> None:
        line = self.fields.read(node, "Pos.Line", int)
        row = env_surface.Finding(name, self.fields.source, line, access, operation)
        (self.inferred if operation == "expansion" else self.accesses).append(row)

    def assignment(self, node: dict, operation: str | None) -> None:
        name, assigned = _assignment_name(node, self.fields)
        if _SHELL_NAME.fullmatch(name) is None:
            return
        if assigned:
            self.assigned.add(name)
        if operation:
            self.record(name, node, "write", operation)

    def declaration(self, node: dict) -> None:
        fields = self.fields
        variant = fields.read(node, "Variant.Value", str)
        options, operands = _declaration_arguments(fields.read(node, "Args", list, "DeclClause"), fields)
        if b"p" in options or (variant == "export" and b"f" in options):
            return
        operation = variant if _declaration_exports(variant, options) else None
        for arg in operands:
            self.assignment(arg, operation)

    def call(self, node: dict) -> None:
        fields = self.fields
        args = fields.read(node, "Args", list, "CallExpr")
        for assignment in fields.read(node, "Assigns", list, "CallExpr"):
            self.assignment(assignment, "prefix assignment" if args else None)
        if args:
            self.command(args, node)

    def command(self, args: list[dict], node: dict) -> None:
        decoded = _source_word(_shell_word(args[0], self.fields), self.fields, head=True) or b""
        command = decoded.rsplit(b"/", 1)[-1]
        if decoded == b"read":
            self.read_assignments(args[1:])
        elif command in {b"env", b"printenv"}:
            self.environment_command(command, args[1:], node)

    def read_assignments(self, args: list[dict]) -> None:
        fields = self.fields
        for arg in _shell_operands(args, fields, b"read"):
            name = _operand_literal(arg, fields).decode()
            if _SHELL_NAME.fullmatch(name):
                self.assigned.add(name)

    def expansion(self, node: dict) -> None:
        name = self.fields.read(node, "Param.Value", str)
        if _SHELL_NAME.fullmatch(name) and name not in _BASH_VARIABLES:
            self.record(name, node, "read", "expansion")

    def environment_command(self, command: bytes, args: list[dict], node: dict) -> None:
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


def _assignment_name(node: dict, fields: _ShellFields) -> tuple[str, bool]:
    naked = fields.read(node, "Naked", bool, "Assign")
    if "Name" in node or not naked:
        return fields.read(node, "Name.Value", str), not naked
    value = fields.read(node, "Value", dict)
    word = _shell_word(value, fields)
    literal = _source_word(word, fields)
    if literal is None:
        name = _literal_assignment(word, literal)
        return name or "", name is not None
    name, equals, _ = literal.decode().partition("=")
    return name, bool(equals)


def _declaration_option(arg: dict, fields: _ShellFields) -> bytes | None:
    if "Name" in arg or "Value" not in arg:
        return None
    value = fields.read(arg, "Value", dict)
    literal = _operand_literal(value, fields)
    return literal if literal.startswith((b"-", b"+")) else None


def _declaration_arguments(args: list[dict], fields: _ShellFields) -> tuple[bytes, list[dict]]:
    options = []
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
        export_flags = re.findall(rb"[+-][^+-]*x[^+-]*", options)
        return (export_flags or [b""])[-1].startswith(b"-")
    return False


_SHELL_OPERAND_OPTIONS = {
    b"env": {b"-u", b"--unset", b"-C", b"--chdir", b"-S", b"--split-string", b"--argv0"},
    b"read": {b"-d", b"-i", b"-n", b"-N", b"-p", b"-t", b"-u"},
    b"printenv": set(),
}


def _operand_literal(arg: dict, fields: _ShellFields) -> bytes:
    return _source_word(_shell_word(arg, fields), fields) or b""


def _shell_operands(args: list[dict], fields: _ShellFields, command: bytes) -> Iterator[dict]:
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


def _shell_environment(fields: _ShellFields, tree: dict) -> _ShellEnvironment:
    environment = _ShellEnvironment(fields, set(), [], [])
    for node, kind in _shell_nodes(tree, fields):
        if kind == "CallExpr":
            environment.call(node)
        elif kind == "DeclClause":
            environment.declaration(node)
        elif kind == "WordIter":
            environment.assigned.add(fields.read(node, "Name.Value", str))
        elif kind == "ParamExp":
            environment.expansion(node)
    return environment


def measure_env_surface(
    root: Path, files: list[str], *, parse_shell: Callable,
) -> tuple[list[env_surface.Finding], list[str]]:
    findings, inferred, errors = [], [], []
    assigned: set[str] = set()
    for path in files:
        try:
            content = (root / path).read_bytes()
            tree = parse_shell(content, path, lambda _node: {})
            environment = _shell_environment(_ShellFields(path, content), tree)
        except (OSError, ValueError) as error:
            errors.append(f"cannot read {path}: {str(error).removeprefix(f'{path}: ')}")
            continue
        assigned.update(environment.assigned)
        findings.extend(environment.accesses)
        inferred.extend(environment.inferred)
    findings.extend(row for row in inferred if row.name not in assigned)
    return findings, errors


def _shell_dependencies(
    shell: dict[str, tuple[_ShellFields, dict]],
) -> Iterator[tuple[str, int, _ShellDependency]]:
    for fields, tree in shell.values():
        for node, kind in _shell_nodes(tree, fields):
            if kind != "CallExpr":
                continue
            line = fields.read(node, "Pos.Line", int)
            args = fields.read(node, "Args", list, "CallExpr")
            if dependency := _shell_dependency([_shell_word(word, fields) for word in args], fields):
                yield fields.source, line, dependency


def measure_edges(graph: GraphSource, sources: list[str], _prepared: dict | None) -> Iterator[Edge]:
    scripts = _read_shell(graph.root, sources, graph.parse_shell)
    for source, line, call in _shell_dependencies(scripts):
        path = call.path
        target = _measured_path(graph.root, source, graph.paths, path) if path else None
        if target is not None:
            yield Edge(source, target, line, call.kind)
            continue
        if path is None:
            detail = "target is outside the parser"
            reason = call.reason or _UNVERIFIED_SOURCE_WORD
        else:
            detail = f"unresolved path {path!r}"
            reason = "path has no measured target"
        graph.evidence.unresolved.append(_unresolved(
            source, line, call.kind, call.operand, reason, f"shell {call.kind}: {detail}",
        ))


def _shell_fallback(node: dict, fields: _ShellFields) -> bytes | None:
    right = fields.read(node, "Y", dict)
    if fields.read(right, "Negated", bool, "Stmt"):
        return None
    command = fields.read(right, "Cmd", dict, "Stmt")
    if command is None or fields.read(command, "Type", str) != "CallExpr":
        return None
    args = fields.read(command, "Args", list, "CallExpr")
    if len(args) == 1:
        return _source_word(_shell_word(args[0], fields), fields, head=True)
    return None


def _shell_swallowed_rows(fields: _ShellFields, tree: dict) -> Iterator[swallowed_errors.Finding]:
    for node, kind in _shell_nodes(tree, fields):
        if kind != "BinaryCmd" or fields.read(node, "Op", str) != "||":
            continue
        target = _shell_fallback(node, fields)
        if target in {b"true", b":"}:
            line = fields.read(node, "OpPos.Line", int)
            start = fields.read(node, "Pos.Offset", int)
            end = fields.read(node, "End.Offset", int)
            signature = fields.content[start:end].decode(errors="replace")
            yield swallowed_errors.Finding(fields.source, line, "bash", f"|| {target.decode()}", signature)


def _read_swallowed(
    context: comments.CommentSource, source: Path, path: str,
) -> list[swallowed_errors.Finding]:
    content = source.read_bytes()
    tree = context.parse_shell(content, path, lambda _node: {})
    rows = list(_shell_swallowed_rows(_ShellFields(path, content), tree))
    if context.remaining_budget(float("inf")) <= 0:
        raise ValueError("shfmt deadline exceeded")
    return rows


def measure_swallowed_errors(
    context: comments.CommentSource, files: list[str],
) -> tuple[list[swallowed_errors.Finding], list[comments.ReadError]]:
    return comments.read_files(context.root, files, partial(_read_swallowed, context))


_BASH_BUILTINS = frozenset("""
    . : [ alias bg bind break builtin caller cd command compgen complete compopt
    continue declare dirs disown echo enable eval exec exit export false fc fg
    getopts hash help history jobs kill let local logout mapfile popd printf pushd
    pwd read readarray readonly return set shift shopt source test times trap true
    type typeset ulimit umask unalias unset wait
""".split())


def _simple_shell_command(statement: dict, fields: _ShellFields) -> dict | None:
    if fields.read(statement, "Redirs", list, "Stmt") or any(
        statement.get(flag) for flag in ("Negated", "Background", "Coprocess")
    ):
        return None
    return fields.read(statement, "Cmd", dict, "Stmt")


def _shell_forward_call(body: dict, fields: _ShellFields) -> dict | None:
    group = _simple_shell_command(body, fields)
    if group is None:
        return None
    kind = fields.read(group, "Type", str)
    if "Stmts" not in _SHELL_SCHEMA[kind]:
        return None
    statements = fields.read(group, "Stmts", list, kind)
    if len(statements) == 1:
        return _simple_shell_command(statements[0], fields)
    return None


def _shell_call_args(call: dict | None, fields: _ShellFields) -> list[dict]:
    if call is None or call.get("Type") != "CallExpr" or fields.read(call, "Assigns", list, "CallExpr"):
        return []
    return fields.read(call, "Args", list, "CallExpr")


def _shell_forward_target(body: dict, fields: _ShellFields) -> tuple[str, bool] | None:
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
    tree = context.parse_shell(content, path, lambda _node: {})
    fields = _ShellFields(path, content)
    rows = []
    for node, kind in _shell_nodes(tree, fields):
        if kind == "FuncDecl":
            alias = fields.read(node, "Name.Value", str)
            forward = _shell_forward_target(fields.read(node, "Body", dict), fields)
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
    rows, errors = comments.read_files(context.root, files, partial(_shell_shim_rows, context))
    names = {name for name, _, _ in rows}
    findings = []
    for _, row, literal in rows:
        if row is None:
            continue
        match _shell_target_status(context.root, row, names, literal):
            case True:
                findings.append(row)
            case None:
                errors.append(row.unmeasured())
    return findings, errors


def _shell_target_status(
    root: Path, row: compat_shims.Finding, names: set[str], literal: bool,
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


def measure_speculative_generality(
    _context: speculative_generality.Source, files: list[str], result: speculative_generality.Measurement,
) -> None:
    result.unmeasured.extend(
        speculative_generality.Unmeasured(path, "bash: speculative generality not measured") for path in files
    )


def _variant_shell_literal(word: dict, fields: _ShellFields) -> str | None:
    value = _source_word(_shell_word(word, fields), fields)
    return None if value is None else value.decode()


def _variant_shell_subject(word: dict, fields: _ShellFields) -> str | None:
    parts = fields.read(word, "Parts", list)
    match parts:
        case [{"Type": "DblQuoted", "Parts": inner}]:
            parts = inner
    match parts:
        case [{"Type": "ParamExp", "Param": {"Value": name}, **syntax}]:
            if syntax.keys() <= _VARIANT_PARAMETER_FIELDS:
                return name
    return None


_VARIANT_PARAMETER_FIELDS = _SHELL_LITERAL_LOCATIONS | {"Dollar", "Rbrace", "Short"}
_VARIANT_TEST_OPS = {"=", "==", "!="}


def _variant_shell_test(command: dict, fields: _ShellFields) -> tuple[dict, dict] | None:
    match command:
        case {"Type": "TestClause", "X": {"Type": "BinaryTest", "Op": op, "X": left, "Y": right}}:
            return (left, right) if op in _VARIANT_TEST_OPS else None
        case {"Type": "CallExpr", "Args": args}:
            return _variant_shell_test_args(args, fields)
    return None


def _variant_shell_test_args(args: list[dict], fields: _ShellFields) -> tuple[dict, dict] | None:
    words = [_shell_word(arg, fields)[1] for arg in args]
    match words:
        case [b"[", _, op, _, b"]"] | [b"test", _, op, _]:
            if op.decode() in _VARIANT_TEST_OPS:
                return args[1], args[3]
    return None


def _variant_shell_comparison(clause: dict, fields: _ShellFields) -> tuple[str, str] | None:
    match clause.get("Cond"):
        case [{"Cmd": command}]:
            operands = _variant_shell_test(command, fields)
            if operands:
                left, right = operands
                for subject, literal in ((left, right), (right, left)):
                    name = _variant_shell_subject(subject, fields)
                    value = _variant_shell_literal(literal, fields)
                    if name is not None and value is not None:
                        return name, value
    return None


def _variant_shell_if(clause: dict, fields: _ShellFields) -> set[str]:
    subjects: dict[str, set[str]] = {}
    while clause.get("Cond"):
        comparison = _variant_shell_comparison(clause, fields)
        if comparison:
            subject, value = comparison
            if has_letter(value):
                subjects.setdefault(subject, set()).add(value)
        clause = clause.get("Else", {})
    return set().union(*(values for values in subjects.values() if len(values) > 1))


def _variant_shell_case(clause: dict, fields: _ShellFields) -> set[str]:
    subject = fields.read(clause, "Word", dict)
    if _variant_shell_subject(subject, fields) is None:
        return set()
    literals: set[str] = set()
    for item in fields.read(clause, "Items", list, "CaseClause"):
        for word in fields.read(item, "Patterns", list):
            value = _variant_shell_literal(word, fields)
            if value is not None and has_letter(value):
                literals.add(value)
    return literals


def _variant_shell_keys(array: dict, fields: _ShellFields) -> frozenset[str]:
    keys = set()
    for element in fields.read(array, "Elems", list, "ArrayExpr"):
        index = fields.read(element, "Index", dict, "ArrayElem")
        if index is None or index.get("Type") != "Word":
            return frozenset()
        key = _variant_shell_literal(index, fields)
        if key is None:
            return frozenset()
        if has_letter(key):
            keys.add(key)
    return frozenset(keys)


def _variant_shell_declarations(tree: dict, fields: _ShellFields) -> Iterator[dict]:
    for statement in fields.read(tree, "Stmts", list, "File"):
        command = fields.read(statement, "Cmd", dict, "Stmt")
        match command:
            case {
                "Type": "DeclClause", "Variant": {"Value": "declare" | "typeset" | "readonly"}, "Args": args,
            }:
                if any(_variant_shell_array_option(arg, fields) for arg in args):
                    yield from args


def _variant_shell_array_option(arg: dict, fields: _ShellFields) -> bool:
    return bool(arg.get("Naked")) and _variant_shell_literal(arg["Value"], fields) == "-A"


def _variant_shell_tables(tree: dict, fields: _ShellFields) -> Iterator[Owner]:
    for arg in _variant_shell_declarations(tree, fields):
        if "Array" in arg and len(keys := _variant_shell_keys(arg["Array"], fields)) > 1:
            yield _variant_shell_owner(fields, arg, arg["Name"]["Value"], KIND_TABLE, keys)


def _variant_shell_owner(
    fields: _ShellFields, node: dict, name: str, kind: str, literals: frozenset[str],
) -> Owner:
    return Owner(fields.source, name, kind, fields.read(node, "Pos.Line", int),
                 fields.read(node, "End.Line", int), literals)


def _variant_shell_scope(
    node: dict, kind: str, fields: _ShellFields, owners: list[Owner], literals: set[str],
) -> None:
    if kind == "FuncDecl":
        _variant_shell_function(node, fields, owners)
        return
    literals.update(_variant_shell_branch_literals(node, kind, fields))
    if kind not in _SHELL_SCHEMA:
        raise fields.error(f"unsupported field Type value {kind!r}")
    for child, role in _shell_children(node, kind, _SHELL_SCHEMA[kind], fields):
        _variant_shell_scope(child, role or fields.read(child, "Type", str), fields, owners, literals)


def _variant_shell_function(node: dict, fields: _ShellFields, owners: list[Owner]) -> None:
    local: set[str] = set()
    _variant_shell_scope(node["Body"], "Stmt", fields, owners, local)
    if local:
        owners.append(_variant_shell_owner(
            fields, node, node["Name"]["Value"], KIND_FUNCTION, frozenset(local),
        ))


_VARIANT_SHELL_BRANCHES = {"CaseClause": _variant_shell_case, "IfClause": _variant_shell_if}


def _variant_shell_branch_literals(node: dict, kind: str, fields: _ShellFields) -> set[str]:
    reader = _VARIANT_SHELL_BRANCHES.get(kind)
    if reader is not None and len(values := reader(node, fields)) > 1:
        return values
    return set()


def measure_variant_shapes(root: Path, paths: list[str], *, parse_shell: Callable) -> VariantShapes:
    owners: list[Owner] = []
    for fields, tree in _read_shell(root, paths, parse_shell).values():
        owners.extend(_variant_shell_tables(tree, fields))
        literals: set[str] = set()
        _variant_shell_scope(tree, "File", fields, owners, literals)
        if literals:
            owners.append(_variant_shell_owner(fields, tree, "<module>", KIND_FUNCTION, frozenset(literals)))
    return VariantShapes(owners)
