"""Collect ShellCheck diagnostics for Bash sources."""
from __future__ import annotations

import re
import shutil
from pathlib import Path

from .json_input import field, load_json, mapping
from .files import SourceLanguage
from .lint import Diagnostic, LintSpec, LintToolError, scratch_overlay
from .policy import GateError
from .runner import ExecutionOutcome, RunLimits, RunResult, CheckDeadline, record_missing_tool, run
from .shell_syntax import GRAPH_SHELL_PARSER, comment_nodes

SHELLCHECK = "shellcheck"
_SHELLCHECK_COMMENT = re.compile(r"#\s*shellcheck\b", re.IGNORECASE)
_SHELLCHECK_OUTCOMES = frozenset({(ExecutionOutcome.COMPLETED, 0), (ExecutionOutcome.COMPLETED, 1)})


def _run_shellcheck(root: Path, files: list[str], spec: LintSpec) -> RunResult:
    """Run ShellCheck without the configuration files and environment options that hide its rules."""
    executable = shutil.which(SHELLCHECK)
    environment = {"LC_ALL": "C.UTF-8"}
    if executable is None:
        record_missing_tool(SHELLCHECK, SourceLanguage.BASH)
        environment["PATH"] = ""
    command = executable or SHELLCHECK
    child = run([command, "--norc", "--format=json1", "--", *files], cwd=root, env=environment,
                limits=RunLimits(budget_seconds=spec.budget_seconds, capture_limit=None))
    if (child.execution, child.returncode) not in _SHELLCHECK_OUTCOMES:
        details = child.error or child.stderr_text.strip()
        raise ValueError(f"{child.execution}, exit {child.returncode}: {details}")
    return child


def _report(child: RunResult, files: list[str]) -> list[Diagnostic]:
    match load_json(child.stdout.decode("utf-8")):
        case {"comments": list(rows)} if bool(rows) == (child.returncode == 1):
            diagnostics: list[Diagnostic] = []
            for row in rows:
                match row:
                    case {
                        "file": str(path), "line": int(line), "code": int(code), "message": str(message),
                    } if path in files and line > 0 and message:
                        diagnostics.append(Diagnostic(path, line, f"SC{code}", message,
                                                      catalog_rule="shellcheck"))
                    case _:
                        raise ValueError("invalid ShellCheck diagnostic")
            return diagnostics
    raise ValueError("expected a complete ShellCheck report matching the exit status")


def _blank_shellcheck(root: Path, files: list[str], directives: list[Diagnostic]) -> dict[str, bytes]:
    """Neutralize ShellCheck directives and compare non-disable options verbatim."""
    overrides: dict[str, bytes] = {}
    for path in files:
        content = (root / path).read_bytes()
        buffer = bytearray(content)
        for node in comment_nodes(GRAPH_SHELL_PARSER(content, path)):
            pos = mapping(node.get("Hash"), f"{path}: comment position")
            offset = field(pos.get("Offset"), int, f"{path}: comment offset")
            raw = content[offset:].split(b"\n", 1)[0].removesuffix(b"\r")
            text = raw.decode(errors="replace")
            if not _SHELLCHECK_COMMENT.match(text):
                continue
            buffer[offset:offset + len(raw)] = b" " * len(raw)
            if not re.fullmatch(r"#\s*shellcheck(?:\s+disable=[^\s#]+)+\s*(?:#.*)?", text):
                line = content.count(b"\n", 0, offset) + 1
                directives.append(Diagnostic(
                    path, line, f"{path}:{line}:{text}", "ShellCheck option", catalog_rule="shellcheck",
                ))
        if buffer != content:
            overrides[path] = bytes(buffer)
    return overrides


def measure(root: Path, files: list[str], spec: LintSpec) -> list[Diagnostic]:
    """Run the ShellCheck found on PATH with its default rules, refusing a file that is not Bash syntax."""
    CheckDeadline.mark("ShellCheck command")
    try:
        directives: list[Diagnostic] = []
        overrides = _blank_shellcheck(root, files, directives) if spec.ignore_suppressions else {}
        with scratch_overlay(root, files, overrides) as overlay:
            diagnostics = _report(_run_shellcheck(overlay, files, spec), files)
    except (GateError, OSError, ValueError) as error:
        raise LintToolError("ShellCheck", files, str(error)) from error
    for path in sorted({row.path for row in diagnostics}):
        GRAPH_SHELL_PARSER((root / path).read_bytes(), path)
    return diagnostics + directives
