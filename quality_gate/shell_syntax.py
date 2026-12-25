"""Read Bash syntax through the gate's pinned shfmt parser."""
from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterator, Mapping, Sequence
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
    RunResult,
)
from .runner import run as run
from .tools import tool_binary

type ShellFields = Callable[[JsonObject], dict[str, type]]
type ShellRunner = Callable[[list[str], bytes, int], RunResult]

TRACE_LOG = "shell-xtrace.log"
TRACE_STARTUP = "shell_trace.sh"
_PARSE_FAILED = "shfmt parse failed"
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


def _decode_tree(output: bytes, filename: str, required_fields: ShellFields) -> JsonObject:
    try:
        tree = load_json(
            output.decode(json.detect_encoding(output), "surrogatepass"),
            check=lambda node: _check_fields(node, required_fields(node), filename),
        )
    except (json.JSONDecodeError, UnicodeError, RecursionError) as error:
        raise ValueError(f"{filename}: invalid shfmt JSON: {error}") from error
    if not isinstance(tree, dict):
        raise ValueError(f"{filename}: shfmt JSON tree must be an object")
    return tree


def _require_time(filename: str, remaining: float) -> None:
    if remaining <= 0:
        raise ValueError(f"{filename}: shfmt deadline exceeded")


def _parse_failure(result: RunResult, filename: str, failure: str) -> ValueError:
    detail = result.stderr_text.strip() or f"{result.execution}, exit {result.returncode}"
    message = f"{filename}: {failure}: {detail}"
    if (result.execution, result.returncode, failure) == (ExecutionOutcome.COMPLETED, 1, _PARSE_FAILED):
        if position := _SOURCE_POSITION.match(detail.removeprefix(f"{filename}:")):
            return SourceReadError(message, line=int(position[1]))
    return ValueError(message)


class _ToolUnavailableError(UnsupportedError, ValueError):
    pass


def _output(
    result: RunResult, filename: str, execution_outcome: Callable[[str], ExecutionOutcome], failure: str,
) -> bytes:
    outcome = execution_outcome(result.execution)
    if outcome.budget:
        _require_time(filename, 0)
    if outcome.error:
        raise _ToolUnavailableError(f"{filename}: cannot run shfmt: {result.error}")
    if not outcome.completed or result.returncode != 0:
        raise _parse_failure(result, filename, failure)
    return result.stdout


@dataclass(frozen=True, kw_only=True)
class _ShellParserRuntime:
    """Provide the pinned shfmt lookup, execution callbacks and budget for parsing source bytes."""
    tool_binary: Callable[[str], Path]
    run: ShellRunner
    execution_outcome: Callable[[str], ExecutionOutcome]
    remaining_budget: Callable[[float], float]
    verify_reproduction: bool = False


def _unwrapped(statements: list[JsonValue], comments: list[JsonValue]) -> Iterator[JsonValue]:
    """Replace each block that only groups statements with those statements, and collect its comments."""
    for statement in statements:
        match statement:
            case {"Cmd": {"Type": "Block", "Stmts": list(children), **block}, **rest} if (
                rest.keys() <= {"Pos", "End", "Position", "Semicolon", "Comments"}
            ):
                comments.extend(array(rest.get("Comments", []), "Comments"))
                comments.extend(array(block.get("Last", []), "Last"))
                yield from _unwrapped(children, comments)
            case _:
                yield statement


def _parse(
    content: bytes,
    filename: str,
    required_fields: ShellFields,
    *,
    parser: _ShellParserRuntime,
) -> JsonObject:
    """Parse bytes and validate the caller's required dotted fields for each object."""

    remaining_budget = parser.remaining_budget
    budget = 30
    def invoke(input_bytes: bytes, *flags: str, failure: str = _PARSE_FAILED) -> bytes:
        _require_time(filename, remaining_budget(budget))
        result = parser.run(
            [str(binary), *flags, "-ln=bash", "--filename", filename],
            input_bytes, budget,
        )
        _require_time(filename, remaining_budget(budget))
        return _output(result, filename, parser.execution_outcome, failure)

    _require_time(filename, remaining_budget(budget))
    binary = parser.tool_binary("shfmt").absolute()
    encoded = invoke(content, "--to-json")
    tree = _decode_tree(encoded, filename, required_fields)
    if parser.verify_reproduction:
        failure = "shfmt parser tree does not reproduce the file"
        reproduced = invoke(encoded, "--from-json", failure=failure)
        if reproduced != invoke(content):
            raise ValueError(f"{filename}: {failure}")
    match tree:
        case {"Stmts": list(statements)}:
            comments = [*array(tree.get("Last", []), "Last")]
            tree = {**tree, "Stmts": list(_unwrapped(statements, comments))}
            if comments:
                tree["Last"] = comments
    _require_time(filename, remaining_budget(budget))
    return tree


def parse_shell(
    content: bytes, filename: str, required_fields: ShellFields,
    *, verify_reproduction: bool = False,
) -> JsonObject:
    """Parse Bash with the pinned reader and the active check budget."""
    CheckDeadline.mark(f"shfmt parsing {filename}")
    try:
        return _parse(
            content,
            filename,
            required_fields,
            parser=_ShellParserRuntime(
                tool_binary=tool_binary,
                run=lambda argv, stdin, budget: run(
                    argv, stdin=stdin, limits=RunLimits(budget_seconds=budget, capture_limit=None)
                ),
                execution_outcome=ExecutionOutcome.from_execution,
                remaining_budget=CheckDeadline.remaining,
                verify_reproduction=verify_reproduction,
            ),
        )
    except (CheckDeadline.TimeoutError, SourceReadError, _ToolUnavailableError):
        raise
    except (UnsupportedError, OSError) as error:
        raise _ToolUnavailableError(f"{filename}: cannot run shfmt: {error}") from error
    except GateError as error:
        raise ValueError(f"{filename}: cannot run shfmt: {error}") from error


GRAPH_SHELL_PARSER = partial(parse_shell, required_fields=lambda _node: {}, verify_reproduction=True)
