"""Collect ShellCheck diagnostics for Bash sources."""
from __future__ import annotations

import os
import shutil
from pathlib import Path

from .json_input import load_json
from .files import SourceLanguage
from .lint import Diagnostic, LintSpec, LintToolError
from .runner import ExecutionOutcome, RunLimits, RunResult, CheckDeadline, record_missing_tool, run
from .shell_syntax import GRAPH_SHELL_PARSER

SHELLCHECK = "shellcheck"


def _run_shellcheck(root: Path, files: list[str], spec: LintSpec) -> RunResult:
    """Run ShellCheck without the configuration files and environment options that hide its rules."""
    search_path = os.environ.get("PATH", os.defpath)
    if shutil.which(SHELLCHECK, path=search_path) is None:
        record_missing_tool(SHELLCHECK, SourceLanguage.BASH)
    child = run(
        [SHELLCHECK, "--norc", "--format=json1", "--", *files],
        cwd=root,
        env={"PATH": search_path, "LC_ALL": "C.UTF-8"},
        limits=RunLimits(budget_seconds=spec.budget_seconds, capture_limit=None),
    )
    if child.execution != ExecutionOutcome.COMPLETED or child.returncode not in (0, 1):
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
                        diagnostics.append(Diagnostic(
                            path, line, f"SC{code}", message, catalog_rule="shellcheck",
                        ))
                    case _:
                        raise ValueError("invalid ShellCheck diagnostic")
            return diagnostics
    raise ValueError("expected a complete ShellCheck report matching the exit status")


def measure(root: Path, files: list[str], spec: LintSpec) -> list[Diagnostic]:
    """Run the ShellCheck found on PATH with its default rules, refusing a file that is not Bash syntax."""
    CheckDeadline.mark("ShellCheck command")
    try:
        diagnostics = _report(_run_shellcheck(root, files, spec), files)
    except ValueError as error:
        raise LintToolError("ShellCheck", files, str(error)) from error
    for path in sorted({row.path for row in diagnostics}):
        GRAPH_SHELL_PARSER((root / path).read_bytes(), path)
    return diagnostics
