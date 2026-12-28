"""Enforce at most three short pages, one bounded agent folder and no other documents."""
from __future__ import annotations

import os
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from functools import partial
from pathlib import PurePosixPath
from typing import Final

from . import languages
from .adapter_core import (
    AdapterContext, AdapterDescriptor, CatalogRule, ProfileRule,
    occurrence_spec, refuse_language, run_readers,
)
from .file_reads import FilePattern, FileReadDriver
from .files import InventoryClasses, Repository, partition_languages, source_languages
from .gate_result import CheckResult, CheckRun, measurement_payload
from .guidance import AdapterGuidance
from .policy import GateError, Layer
from .runner import CheckDeadline
from .thresholds import Finding

_PAGES: Final = "README.md, AGENTS.md, DESIGN.md"
_README_NAME, _AGENTS_NAME, _DESIGN_NAME = _PAGES.split(", ")
_AGENT_DIR: Final = "agent"
_AGENT_PATH: Final = PurePosixPath(_AGENT_DIR)
_AGENT_FILE_MAX_WORDS: Final = 1000
_AGENT_MAX_FILES: Final = 3
_PAGE_BOUNDS: Final[Mapping[str, int]] = {_README_NAME: 1000, _AGENTS_NAME: 2000, _DESIGN_NAME: 1000}

_EXTRA_RULE: Final = "extra-document"
_BOUND_RULE: Final = "word-bound"
_AGENT_RULE: Final = "agent-folder"
_AGENT_ONLY_NAMES: Final = frozenset({
    "CLAUDE.MD", "CLAUDE.LOCAL.MD", "GEMINI.MD", "CODEX.MD",
    "COPILOT.MD", "CURSOR.MD", "WINDSURF.MD", "QWEN.MD", "OPENCODE.MD",
})

_PRINCIPLE: Final = (
    f"Keep at most three: {_PAGES}.\n"
    "What agents decided or learned: at most three short files in agent/."
)
_STEP_ONE: Final = (
    "Go through each flagged file once. For each statement, take the first line that fits:\n"
    "     - the code, --help or an error message already says it: drop it.\n"
    "     - it is no longer true: drop it.\n"
    "     - it says what must always hold: one sentence in DESIGN.md.\n"
    "     - it is a rule for agents: one sentence in AGENTS.md.\n"
    "     - it is a decision with its reason, or a trap that nothing prevents yet: one entry in agent/.\n"
    "     - a user needs it to install or start: README.md.\n"
    "     - a user needs it while using the program: its --help or error message.\n"
    "     - it says why, when or how fast something was: drop it; Git keeps the history."
)
_STEP_TWO: Final = "Delete the file and every mention of it in one commit; Git keeps the old text."
_REFUSED: Final = (
    "Moving the text into a new page, a comment, a docstring or another file type.",
    "Splitting or renaming a page to get under a bound.",
    "Shortening by joining lines: words count.",
)


@dataclass(frozen=True)
class _FileMeasure:
    target: str
    words: int | None
    size_text: str
    gap: str | None = None


def _measure_file(repo: Repository, relative: str) -> _FileMeasure:
    path = repo.root / relative
    if not path.is_symlink():
        return _count_words(repo, relative)
    prefix = f"link to {os.readlink(path)}"
    resolved = path.resolve(strict=False)
    if not resolved.is_relative_to(repo.root):
        return _FileMeasure(relative, None, f"{prefix} (outside repository)", "outside repository")
    if not resolved.is_file():
        return _FileMeasure(relative, None, f"{prefix} (target missing)", "no regular target")
    measured = _count_words(repo, resolved.relative_to(repo.root).as_posix())
    return replace(measured, size_text=f"{prefix}, {measured.size_text}")


def _count_words(repo: Repository, target: str) -> _FileMeasure:
    raw = repo.read(target)
    if raw is None:
        return _FileMeasure(target, None, "unreadable", "not a regular file")
    try:
        words = len(raw.decode("utf-8").split())
    except UnicodeDecodeError:
        return _FileMeasure(target, None, f"{len(raw)} bytes (not UTF-8)", "cannot decode as UTF-8")
    noun = "word" if words == 1 else "words"
    return _FileMeasure(target, words, f"{words} {noun}")


def _totals_summary(total_docs: int, total_words: int) -> str:
    doc_noun = "document" if total_docs == 1 else "documents"
    word_noun = "word" if total_words == 1 else "words"
    return f"{total_docs} {doc_noun}, {total_words} {word_noun}"


@dataclass
class _Audit:
    repo: Repository
    classes: InventoryClasses
    findings: list[Finding] = field(default_factory=list)
    documents: dict[str, int | None] = field(default_factory=dict)
    gaps: list[str] = field(default_factory=list)
    refusals: list[str] = field(default_factory=list)

    def record(self, relative: str) -> _FileMeasure:
        measured = _measure_file(self.repo, relative)
        self.documents[measured.target] = measured.words
        if measured.gap is not None:
            self.gaps.append(f"{relative} ({measured.gap})")
        return measured

    def check_words(self, relative: str, bound: int, *, extra: bool = False) -> _FileMeasure:
        measured = self.record(relative)
        words = measured.words
        if words is None:
            self.refusals.append(f"{relative} ({measured.gap})")
        elif words > bound:
            excess = words - bound
            noun = "word" if excess == 1 else "words"
            self.findings.append(Finding(
                subject=f"{relative} (words)" if extra else relative, value=words, threshold=bound,
                location=relative, kind=_BOUND_RULE, rule=f"{ADAPTER.name}/{_BOUND_RULE}",
                measurement={"path": relative, "words": words, "bound": bound, "remove": excess},
                message=f"{words} words exceeds bound {bound}; remove {excess} {noun}",
            ))
        return measured

    def agent_violation(self, path: str, message: str, *, count: int | None = None) -> None:
        self.findings.append(Finding(
            subject=path, value=count or 1, threshold=_AGENT_MAX_FILES if count else 0,
            location=path, kind=_AGENT_RULE, rule=f"{ADAPTER.name}/{_AGENT_RULE}",
            measurement={"path": path, "count": count}, message=message,
        ))


def _extra_document(audit: _Audit, relative: str, *, program_page: bool = False) -> None:
    measured = audit.record(relative)
    message = f"{measured.size_text} (not an allowed document)"
    if program_page:
        action = "merge it into" if _AGENTS_NAME in audit.classes else "rename it to"
        message = f"{measured.size_text}; only one program reads it; {action} {_AGENTS_NAME}"
    audit.findings.append(Finding(
        subject=relative, value=measured.words or 1,
        location=relative, kind=_EXTRA_RULE, rule=f"{ADAPTER.name}/{_EXTRA_RULE}",
        measurement={"path": relative, "words": measured.words, "size": measured.size_text},
        message=message,
    ))


def _check_extras(context: AdapterContext, audit: _Audit, names: Sequence[str]) -> None:
    paths = sorted(audit.classes.code_paths - context.test_paths)
    driver_for: Callable[[str | None], FileReadDriver] = languages.Languages(
        context.language_drivers,
    ).reader("file_reads")
    reads = run_readers(
        partition_languages(source_languages(context.root, paths, audit.classes)), driver_for,
        lambda _language, driver, sources: driver(context.root, sources),
        missing=refuse_language,
    )
    patterns = {read.pattern for read in reads}
    for name in names:
        if FilePattern.literal(name).text in patterns:
            continue
        for read in reads:
            if read.matches(name):
                audit.gaps.append(f"{name} (computed read at {read.path}:{read.line})")
                break
        else:
            _extra_document(audit, name)


def _agent_notes(audit: _Audit, files: list[str]) -> list[str]:
    directory = audit.repo.root / _AGENT_DIR
    if directory.is_symlink() or _AGENT_DIR in audit.classes:
        audit.agent_violation(_AGENT_DIR, f"{_AGENT_DIR} must be a regular folder")
        return []
    for entry in sorted(directory.glob("*/")):
        audit.agent_violation(f"{_AGENT_DIR}/{entry.name}", f"no folders allowed in {_AGENT_DIR}/")
    return [name for name in files if _valid_note(audit, name)]


def _valid_note(audit: _Audit, name: str) -> bool:
    path = audit.repo.root / name
    if path.is_dir():
        return False
    if audit.classes.is_markdown(name) and path.is_file():
        return True
    measured = audit.record(name) if audit.classes.is_document(name) else _measure_file(audit.repo, name)
    audit.agent_violation(name, f"{measured.size_text} (only Markdown files allowed in {_AGENT_DIR}/)")
    return False


def _check_pages(context: AdapterContext, audit: _Audit, files: list[str]) -> None:
    extras = []
    for name in files:
        if name in _PAGE_BOUNDS:
            audit.check_words(name, _PAGE_BOUNDS[name])
        elif audit.classes.is_legal(name) or name.startswith(f"{_AGENT_DIR}/"):
            audit.record(name)
        else:
            extras.append(name)
    if extras:
        _check_extras(context, audit, extras)


def _scan(context: AdapterContext, audit: _Audit) -> None:
    notes = []
    pages = []
    for name in sorted(context.inventory_files):
        path = PurePosixPath(name)
        document = audit.classes.is_document(name)
        if document and path.name.upper() in _AGENT_ONLY_NAMES:
            _extra_document(audit, name, program_page=True)
        elif path.parent == _AGENT_PATH:
            notes.append(name)
        elif document:
            pages.append(name)
    _check_pages(context, audit, pages)
    _check_notes(audit, _agent_notes(audit, notes))


def _check_notes(audit: _Audit, markdown: list[str]) -> None:
    for index, name in enumerate(markdown):
        extra = index >= _AGENT_MAX_FILES
        measured = audit.check_words(name, _AGENT_FILE_MAX_WORDS, extra=extra)
        if not extra:
            continue
        audit.agent_violation(
            name, f"{len(markdown)} Markdown files in {_AGENT_DIR}/ exceeds bound "
            f"{_AGENT_MAX_FILES}; {measured.size_text}",
            count=len(markdown),
        )


def _audit_result(audit: _Audit, run: CheckRun) -> CheckResult:
    count = len(audit.documents)
    words = sum(value for value in audit.documents.values() if value is not None)
    result = run.judge(audit.findings, _totals_summary(count, words), measurement_payload({
        "documents": count, "words": words,
        "files": [{"path": path, "words": value} for path, value in audit.documents.items()],
        "not_measured": [{"detail": gap} for gap in audit.gaps],
    }))
    for gap in audit.gaps:
        result.record_gap(gap, 1, source="not_measured")
    run.refuse_sources(result, audit.refusals)
    return result


def _run_documents(context: AdapterContext) -> CheckResult:
    run = CheckRun(context.check, context.prefix)
    assert isinstance(context.classes, InventoryClasses)
    audit = _Audit(Repository(context.root.resolve()), context.classes)
    try:
        CheckDeadline.mark("document audit")
        _scan(context, audit)
    except (GateError, OSError, ValueError, RecursionError) as error:
        return run.failed(error)
    result = _audit_result(audit, run)
    if audit.findings:
        advice = ADAPTER.guidance.copy()
        if all(finding.kind == _BOUND_RULE for finding in audit.findings):
            advice["fixes"] = (_STEP_ONE,)
        result.required_advice = advice
    return result


ADAPTER = AdapterDescriptor(
    "documents",
    (),
    partial(occurrence_spec, metric_version="documents/1"),
    _run_documents,
    location_coverage="complete",
    runs_suite=False,
    judges_tests=False,
    judges_non_code=True,
    measures="tree",
    profile_rule=ProfileRule(0, required=True, repository_wide=True, coverage_priority=22),
    layer=Layer.ELIMINATION,
    guidance=AdapterGuidance(
        principle=_PRINCIPLE,
        fixes=(_STEP_ONE, _STEP_TWO),
        refused=_REFUSED,
        limits=(
            f"Word bounds are {_README_NAME} {_PAGE_BOUNDS[_README_NAME]:,}, "
            f"{_DESIGN_NAME} {_PAGE_BOUNDS[_DESIGN_NAME]:,}, {_AGENTS_NAME} {_PAGE_BOUNDS[_AGENTS_NAME]:,}, "
            f"and at most {_AGENT_MAX_FILES} Markdown files in agent/ "
            f"at {_AGENT_FILE_MAX_WORDS:,} words each.",
            "Only documents reported by inventory (excluding the TeX family and test fixtures) "
            "are counted; PDFs and other generated files are not documents.",
            "Only literal or folder-scoped reads through the supported Python, Emacs Lisp and "
            "shell file-read forms excuse a document; an unconstrained computed path excuses no file.",
            "Who may change a page is not checked by the gate.",
        ),
    ),
    rules=CatalogRule.catalog((), _EXTRA_RULE, _BOUND_RULE, _AGENT_RULE),
)
