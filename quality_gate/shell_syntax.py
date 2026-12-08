"""Read Bash syntax through the gate's pinned shfmt parser."""
from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from functools import partial
from pathlib import Path

from .graph_evidence import SourceReadError
from .json_input import JsonObject, mapping
from .policy import GateError
from .runner import (
    COMPLETED,
    ExecutionOutcome,
    RunLimits,
    RunResult,
    RunTimeoutError,
    execution_outcome,
    mark_step,
    remaining_budget,
)
from .runner import run as run
from .tools import tool_binary

type ShellFields = Callable[[JsonObject], dict[str, type]]
type ShellRunner = Callable[[list[str], bytes, int], RunResult]

TRACE_LOG = "shell-xtrace.log"
TRACE_STARTUP = "shell_trace.sh"
_PARSE_FAILED = "shfmt parse failed"
_SOURCE_POSITION = re.compile(r"([1-9][0-9]*):[0-9]+:")


def _check_fields(node: JsonObject, fields: dict[str, type], filename: str) -> JsonObject:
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
    return node


def _decode_tree(output: bytes, filename: str, required_fields: ShellFields) -> JsonObject:
    decoder = json.JSONDecoder(object_hook=lambda node: _check_fields(node, required_fields(node), filename))
    try:
        tree = decoder.decode(output.decode(json.detect_encoding(output), "surrogatepass"))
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
    if (result.execution, result.returncode, failure) == (COMPLETED, 1, _PARSE_FAILED):
        if position := _SOURCE_POSITION.match(detail.removeprefix(f"{filename}:")):
            return SourceReadError(message, line=int(position[1]))
    return ValueError(message)


def _output(
    result: RunResult, filename: str, execution_outcome: Callable[[str], ExecutionOutcome], failure: str,
) -> bytes:
    outcome = execution_outcome(result.execution)
    if outcome.budget:
        _require_time(filename, 0)
    if outcome.error:
        raise ValueError(f"{filename}: cannot run shfmt: {result.error}")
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
    _require_time(filename, remaining_budget(budget))
    return tree


def parse_shell(
    content: bytes, filename: str, required_fields: ShellFields,
    *, verify_reproduction: bool = False,
) -> JsonObject:
    """Parse Bash with the pinned reader and the active check budget."""
    mark_step(f"shfmt parsing {filename}")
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
                execution_outcome=execution_outcome,
                remaining_budget=remaining_budget,
                verify_reproduction=verify_reproduction,
            ),
        )
    except (RunTimeoutError, SourceReadError):
        raise
    except (GateError, OSError) as error:
        raise ValueError(f"{filename}: cannot run shfmt: {error}") from error


GRAPH_SHELL_PARSER = partial(parse_shell, required_fields=lambda _node: {}, verify_reproduction=True)
