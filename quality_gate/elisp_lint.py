"""Collect diagnostics from isolated batch Emacs lint runs."""
from __future__ import annotations

from dataclasses import dataclass
import re
from pathlib import Path
from typing import Literal, TypedDict, TypeGuard

from .elisp import BATCH_PREFIX, lint_command
from .elisp_lang import definitions
from .elisp_tests import (
    ELISP_MINIMUM_VERSION, lisp_string, ert_temporary_directory,
    validate_report_version, version_reason,
)
from .graph_evidence import SourceReadError
from .json_input import JsonObject, load_json
from .lint import Diagnostic, LintSpec, LintToolError
from .run_state import RunState, read_result
from .runner import Scratch, ExecutionOutcome, RunLimits, RunResult, CheckDeadline, run

LintMode = Literal["compile", "checkdoc"]


class _Issue(TypedDict):
    file: str
    line: int
    message: str


class _Report(TypedDict):
    emacs_version: str
    mode: LintMode
    files: list[str]
    failed: list[str]
    issues: list[_Issue]


def _command(spec: LintSpec, mode: LintMode, files: list[str], output: Path, report: Path) -> list[str]:
    names = " ".join(lisp_string(name) for name in files)
    entry = {"compile": "qg-elisp-lint--compile", "checkdoc": "qg-elisp-lint--checkdoc"}[mode]
    report_path = lisp_string(str(report))
    arguments = report_path
    if mode == "compile":
        honor = "nil" if spec.ignore_suppressions else "t"
        arguments = f"{lisp_string(str(output))} {report_path} {honor}"
    form = f"({entry} '({names}) {arguments})"
    return lint_command(form, spec.load_path)


def _issue_location(issue: JsonObject, files: list[str]) -> bool:
    line = issue["line"]
    return issue["file"] in files and isinstance(line, int) and not isinstance(line, bool) and line > 0


def _issue_valid[Value](issue: Value, files: list[str]) -> TypeGuard[_Issue]:
    if not isinstance(issue, dict) or set(issue) != {"file", "line", "message"}:
        return False
    return _issue_location(issue, files) and isinstance(issue["message"], str) and bool(issue["message"])


def _document_header(document: JsonObject, files: list[str], mode: LintMode) -> bool:
    keys = {"emacs_version", "mode", "files", "failed", "issues"}
    return set(document) == keys and document["mode"] == mode and files == document["files"]


def _document_valid[Value](document: Value, files: list[str], mode: LintMode) -> TypeGuard[_Report]:
    if not isinstance(document, dict) or not _document_header(document, files, mode):
        return False
    failed, issues = document["failed"], document["issues"]
    if not isinstance(failed, list) or not isinstance(issues, list):
        return False
    return _content_valid(failed, issues, files, mode)


def _failed_valid[Value](failed: list[Value], files: list[str]) -> bool:
    return all(isinstance(name, str) and name in files for name in failed)


def _content_valid[Value](failed: list[Value], issues: list[Value], files: list[str], mode: LintMode) -> bool:
    return (_failed_valid(failed, files) and all(_issue_valid(issue, files) for issue in issues)
            and not (issues if mode == "compile" else failed))


def _read_document(path: Path, files: list[str], mode: LintMode, version: str) -> _Report:
    try:
        document = read_result(path, load_json)
    except (OSError, UnicodeError, ValueError) as error:
        raise ValueError(f"a JSON lint report, got {error}") from error
    validate_report_version(document, version)
    if not _document_valid(document, files, mode):
        raise ValueError(f"invalid {mode} report")
    return document


def _compile_diagnostics(path: str, child: RunResult) -> list[Diagnostic]:
    pattern = rf"^{re.escape(path)}:([1-9][0-9]*):(?:[0-9]+:)? (.+)"
    matches = re.findall(pattern, child.combined_text, re.MULTILINE)
    if not matches:
        raise ValueError(f"could not read a location from compiler output: {child.combined_text.strip()}")
    return [
        Diagnostic(path, int(line), "byte-compile", message, catalog_rule="byte-compile")
        for line, message in matches
    ]


@dataclass(frozen=True, kw_only=True)
class _LintPass:
    version: str
    mode: LintMode


def _batch_diagnostics(
    spec: LintSpec, root: Path, files: list[str], directory: Path, *, emacs_pass: _LintPass,
) -> list[Diagnostic]:
    mode = emacs_pass.mode
    report = RunState(directory).result
    report.unlink(missing_ok=True)
    CheckDeadline.mark(f"Emacs lint {mode}")
    child = run(
        _command(spec, mode, files, directory, report),
        cwd=root,
        limits=RunLimits(budget_seconds=spec.budget_seconds, capture_limit=None),
    )
    try:
        if (child.execution, child.returncode) != (ExecutionOutcome.COMPLETED, 0):
            status = f"{child.execution}, exit {child.returncode}"
            details = child.error or child.stderr_text.strip()
            raise ValueError(
                f"{status}: {details} (process memory bound {child.memory_bound_text})"
            )
        document = _read_document(report, files, mode, emacs_pass.version)
        if document["failed"]:
            return _compile_diagnostics(files[0], child)
    except ValueError as error:
        raise LintToolError(f"Emacs {mode} ({BATCH_PREFIX[0]})", files, str(error)) from error
    return [
        Diagnostic(issue["file"], issue["line"], "checkdoc", issue["message"], catalog_rule="checkdoc")
        for issue in document["issues"]
    ]


def measure(root: Path, files: list[str], spec: LintSpec) -> list[Diagnostic]:
    """Run isolated byte compilation and Checkdoc, returning diagnostics with file and line information."""
    CheckDeadline.mark("Emacs lint version check")
    with Scratch.shared_answer():
        child = run([*BATCH_PREFIX, "--eval", "(princ emacs-version)"],
                    cwd=root, limits=RunLimits(budget_seconds=spec.budget_seconds))
    reason = version_reason(child, ELISP_MINIMUM_VERSION)
    if reason is not None:
        raise LintToolError("Emacs", files, reason)
    version = child.combined_text.strip()
    with ert_temporary_directory() as temporary:
        directory = Path(temporary)
        diagnostics = []
        for path in files:
            diagnostics.extend(_batch_diagnostics(
                                   spec,
                                   root,
                                   [path],
                                   directory,
                                   emacs_pass=_LintPass(version=version, mode="compile")))
        if diagnostics:
            try:
                list(definitions(root, files, spec.budget_seconds))
            except SourceReadError:
                raise
            except ValueError as error:
                raise LintToolError(f"Emacs reader ({BATCH_PREFIX[0]})", files, str(error)) from error
        diagnostics.extend(_batch_diagnostics(
                               spec,
                               root,
                               files,
                               directory,
                               emacs_pass=_LintPass(version=version, mode="checkdoc")))
    return diagnostics
