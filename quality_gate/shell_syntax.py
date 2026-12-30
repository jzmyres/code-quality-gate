"""Read Bash syntax through the gate's pinned shfmt parser."""
from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from functools import partial
from pathlib import Path

from .graph_evidence import SourceReadError
from .json_input import JsonObject, JsonValue, array, load_json, mapping
from .policy import GateError, UnsupportedError
from .runner import (
    CheckDeadline,
    ExecutionOutcome,
    RunLimits,
    Scratch,
)
from .runner import run as run
from .tools import tool_binary

type ShellFields = Callable[[JsonObject], dict[str, type]]

TRACE_LOG = "shell-xtrace.log"
TRACE_STARTUP = "shell_trace.sh"
_SOURCE_POSITION = re.compile(r"([1-9][0-9]*):[0-9]+:")
INTERPRETER_OPTION = re.compile(rb"[+-].+", re.DOTALL)


@dataclass(frozen=True)
class InterpreterGrammar:
    """Read the options a shell takes before the script it runs."""

    long_options: Mapping[bytes, int]
    short_arguments: frozenset[int]
    command_flags: Mapping[bytes, frozenset[int]]

    def advance(self, literal: bytes | None) -> int | None:
        """Return the option width, 0 for the script, -1 after --, or None for code or stdin."""
        if literal is None or not INTERPRETER_OPTION.fullmatch(literal):
            return 0
        if not literal.startswith(b"--") and not self.command_flags[literal[:1]].isdisjoint(literal[1:]):
            return None
        return self.width(literal)

    def width(self, literal: bytes) -> int:
        """Count the words an option takes, or return -1 for the end of the options."""
        if literal.startswith(b"--"):
            return self.long_options[literal] if literal in self.long_options else 1
        return 1 + int(not self.short_arguments.isdisjoint(literal[1:]))


_END_OPTIONS = {b"--": -1}
_BASH_GRAMMAR = InterpreterGrammar(
    {**_END_OPTIONS, b"--rcfile": 2, b"--init-file": 2},
    frozenset(b"oO"), dict.fromkeys((b"-", b"+"), frozenset(b"cs")),
)
_SH_GRAMMAR = InterpreterGrammar(
    _END_OPTIONS, frozenset(b"o"), {b"-": frozenset(b"cs"), b"+": frozenset(b"c")},
)
SHELL_INTERPRETERS = {
    **dict.fromkeys((b"bash", b"rbash"), _BASH_GRAMMAR),
    **dict.fromkeys((b"sh", b"dash", b"ksh", b"mksh", b"posh"), _SH_GRAMMAR),
}


def _check_fields(node: JsonObject, fields: dict[str, type], filename: str) -> None:
    for field, expected in fields.items():
        first, *rest = field.split(".")
        try:
            value = node[first]
            for key in rest:
                value = mapping(value, key)[key]
        except (KeyError, ValueError) as error:
            raise ValueError(f"{filename}: shfmt JSON missing field {field}") from error
        if type(value) is not expected:
            raise ValueError(f"{filename}: shfmt JSON field {field} must be {expected.__name__}")


def _require_time(filename: str, remaining: float) -> None:
    if remaining <= 0:
        raise ValueError(f"{filename}: shfmt deadline exceeded")


class _ToolUnavailableError(UnsupportedError, ValueError):
    pass


@dataclass(frozen=True)
class _Shfmt:
    binary: Path
    filename: str
    budget = 30
    parse_failure = "shfmt parse failed"

    def invoke(self, content: bytes, *flags: str, failure: str = parse_failure) -> bytes:
        filename = self.filename
        _require_time(filename, CheckDeadline.remaining(self.budget))
        with Scratch.shared_answer():
            result = run(
                [str(self.binary), *flags, "-ln=bash", "--filename", filename],
                stdin=content, limits=RunLimits(budget_seconds=self.budget, capture_limit=None),
            )
        _require_time(filename, CheckDeadline.remaining(self.budget))
        outcome = ExecutionOutcome.from_execution(result.execution)
        if outcome.budget:
            _require_time(filename, 0)
        if outcome.error:
            raise _ToolUnavailableError(f"{filename}: cannot run shfmt: {result.error}")
        if (outcome.completed, result.returncode) == (True, 0):
            return result.stdout
        detail = result.stderr_text.strip() or f"{result.execution}, exit {result.returncode}"
        message = f"{filename}: {failure}: {detail}"
        position = _SOURCE_POSITION.match(detail.removeprefix(f"{filename}:"))
        match (result.execution, result.returncode, failure, position):
            case (ExecutionOutcome.COMPLETED, 1, _Shfmt.parse_failure, re.Match() as match):
                raise SourceReadError(message, line=int(match[1]))
        raise ValueError(message)


def _unwrapped(tree: JsonObject) -> JsonObject:
    """Flatten grouping blocks in source order and keep their comments on the file."""
    statements = tree.get("Stmts")
    if not isinstance(statements, list):
        return tree
    pending = list(reversed(statements))
    comments = [*array(tree.get("Last", []), "Last")]
    flattened = []
    while pending:
        statement = pending.pop()
        match statement:
            case {"Cmd": {"Type": "Block", "Stmts": list(children), **block}, **rest} if (
                rest.keys() <= {"Pos", "End", "Position", "Semicolon", "Comments"}
            ):
                comments.extend(array(rest.get("Comments", []), "Comments"))
                comments.extend(array(block.get("Last", []), "Last"))
                pending.extend(reversed(children))
            case _:
                flattened.append(statement)
    if comments:
        tree["Last"] = comments
    return {**tree, "Stmts": flattened}


def _parse(
    content: bytes,
    filename: str,
    required_fields: ShellFields,
    *,
    verify_reproduction: bool,
) -> JsonObject:
    """Parse bytes and validate the caller's required dotted fields for each object."""
    _require_time(filename, CheckDeadline.remaining(_Shfmt.budget))
    invoke = _Shfmt(tool_binary("shfmt").absolute(), filename).invoke
    encoded = invoke(content, "--to-json")
    try:
        tree = load_json(
            encoded.decode(json.detect_encoding(encoded), "surrogatepass"),
            check=lambda node: _check_fields(node, required_fields(node), filename),
        )
    except (json.JSONDecodeError, UnicodeError, RecursionError) as error:
        raise ValueError(f"{filename}: invalid shfmt JSON: {error}") from error
    if not isinstance(tree, dict):
        raise ValueError(f"{filename}: shfmt JSON tree must be an object")
    if verify_reproduction:
        failure = "shfmt parser tree does not reproduce the file"
        reproduced = invoke(encoded, "--from-json", failure=failure)
        if reproduced != invoke(content):
            raise ValueError(f"{filename}: {failure}")
    tree = _unwrapped(tree)
    _require_time(filename, CheckDeadline.remaining(_Shfmt.budget))
    return tree


def parse_shell(
    content: bytes, filename: str, required_fields: ShellFields,
    *, verify_reproduction: bool = False,
) -> JsonObject:
    """Parse Bash with the pinned reader and the active check budget."""
    CheckDeadline.mark(f"shfmt parsing {filename}")
    try:
        return _parse(content, filename, required_fields, verify_reproduction=verify_reproduction)
    except (CheckDeadline.TimeoutError, SourceReadError, _ToolUnavailableError):
        raise
    except (UnsupportedError, OSError) as error:
        raise _ToolUnavailableError(f"{filename}: cannot run shfmt: {error}") from error
    except GateError as error:
        raise ValueError(f"{filename}: cannot run shfmt: {error}") from error


GRAPH_SHELL_PARSER = partial(parse_shell, required_fields=lambda _node: {}, verify_reproduction=True)


def clone_lines(root: Path, path: str) -> tuple[int, ...]:
    """Return statement and expression starting lines in PATH."""
    pending: list[JsonValue] = [GRAPH_SHELL_PARSER((root / path).read_bytes(), path)]
    lines: list[int] = []
    while pending:
        match pending.pop():
            case dict() as node:
                match node:
                    case (
                        {"Cmd": _, "Pos": {"Line": int(line)}}
                        | {"Parts": _, "Pos": {"Line": int(line)}}
                        | {"X": _, "Pos": {"Line": int(line)}}
                        | {"Param": _, "Pos": {"Line": int(line)}}
                    ):
                        lines.append(line)
                pending.extend(node.values())
            case list() as items:
                pending.extend(items)
    return tuple(lines)


def comment_nodes[Value](tree: dict[str, Value]) -> Iterator[dict[str, Value]]:
    """Yield comment nodes in syntax order, including nested statements."""
    pending: list[dict[str, Value] | Value] = [tree]
    while pending:
        node = pending.pop()
        if isinstance(node, list):
            pending.extend(reversed(node))
        if isinstance(node, dict):
            if "Hash" in node:
                yield node
            pending.extend(reversed(node.values()))
