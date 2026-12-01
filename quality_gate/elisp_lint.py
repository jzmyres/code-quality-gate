"""Collect diagnostics from isolated batch Emacs lint runs."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Literal, TypedDict, TypeGuard

from .elisp_batch import batch_command
from .elisp_tests import (
    ELISP_MINIMUM_VERSION, _lisp_string, _temporary, _validate_report_version, _version_reason,
)
from .json_input import load_json
from .lint import Diagnostic, LintSpec, LintToolError
from .runner import RunResult, mark_step, run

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
    names = " ".join(_lisp_string(name) for name in files)
    extra = _lisp_string(str(output)) + " " if mode == "compile" else ""
    form = f"(qg-elisp-lint-{mode} '({names}) {extra}{_lisp_string(str(report))})"
    helper = Path(__file__).with_name("elisp") / "qg-elisp-lint.el"
    return batch_command(spec.emacs, helper, form, spec.load_path)


def _issue_location(issue: dict[str, object], files: list[str]) -> bool:
    line = issue["line"]
    return issue["file"] in files and isinstance(line, int) and not isinstance(line, bool) and line > 0


def _issue_valid(issue: object, files: list[str]) -> TypeGuard[_Issue]:
    if not isinstance(issue, dict) or set(issue) != {"file", "line", "message"}:
        return False
    return _issue_location(issue, files) and isinstance(issue["message"], str) and bool(issue["message"])


def _document_header(document: dict[str, object], files: list[str], mode: LintMode) -> bool:
    keys = {"emacs_version", "mode", "files", "failed", "issues"}
    return set(document) == keys and document["mode"] == mode and files == document["files"]


def _document_valid(document: object, files: list[str], mode: LintMode) -> TypeGuard[_Report]:
    if not isinstance(document, dict) or not _document_header(document, files, mode):
        return False
    failed, issues = document["failed"], document["issues"]
    if not isinstance(failed, list) or not isinstance(issues, list):
        return False
    return _content_valid(failed, issues, files, mode)


def _failed_valid(failed: list[object], files: list[str]) -> bool:
    return all(isinstance(name, str) and name in files for name in failed)


def _content_valid(failed: list[object], issues: list[object], files: list[str], mode: LintMode) -> bool:
    return (_failed_valid(failed, files) and all(_issue_valid(issue, files) for issue in issues)
            and not (issues if mode == "compile" else failed))


def _read_document(path: Path, files: list[str], mode: LintMode, version: str) -> _Report:
    try:
        document = load_json(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError) as error:
        raise ValueError(f"a JSON lint report, got {error}") from error
    _validate_report_version(document, version)
    if not _document_valid(document, files, mode):
        raise ValueError(f"invalid {mode} report")
    return document


def _compile_diagnostics(path: str, child: RunResult) -> list[Diagnostic]:
    pattern = rf"^{re.escape(path)}:([1-9][0-9]*):(?:[0-9]+:)? (.+)"
    matches = re.findall(pattern, child.combined_text, re.MULTILINE)
    if child.output_truncated or not matches:
        raise ValueError(f"could not read a location from compiler output: {child.combined_text.strip()}")
    return [Diagnostic(path, int(line), "byte-compile", message) for line, message in matches]


def _batch_diagnostics(
    spec: LintSpec, root: Path, files: list[str], directory: Path, version: str, mode: LintMode,
) -> list[Diagnostic]:
    report = directory / "result.json"
    report.unlink(missing_ok=True)
    mark_step(f"Emacs lint {mode}")
    child = run(_command(spec, mode, files, directory, report), cwd=root, budget_seconds=spec.budget_seconds)
    try:
        if (child.execution, child.returncode) != ("completed", 0):
            status = f"{child.execution}, exit {child.returncode}"
            details = child.error or child.stderr_text.strip()
            raise ValueError(f"{status}: {details}")
        document = _read_document(report, files, mode, version)
        if document["failed"]:
            return _compile_diagnostics(files[0], child)
    except ValueError as error:
        raise LintToolError(f"Emacs {mode} ({spec.emacs})", files, str(error)) from error
    return [
        Diagnostic(issue["file"], issue["line"], "checkdoc", issue["message"])
        for issue in document["issues"]
    ]


def measure(root: Path, files: list[str], spec: LintSpec) -> list[Diagnostic]:
    mark_step("Emacs lint version check")
    child = run([spec.emacs, "-Q", "--batch", "--eval", "(princ emacs-version)"],
                cwd=root, budget_seconds=spec.budget_seconds)
    reason = _version_reason(child, spec.emacs, ELISP_MINIMUM_VERSION)
    if reason is not None:
        raise LintToolError("Emacs", files, reason)
    version = child.combined_text.strip()
    with _temporary() as temporary:
        directory = Path(temporary)
        diagnostics = []
        for path in files:
            diagnostics.extend(_batch_diagnostics(spec, root, [path], directory, version, "compile"))
        diagnostics.extend(_batch_diagnostics(spec, root, files, directory, version, "checkdoc"))
    return diagnostics
