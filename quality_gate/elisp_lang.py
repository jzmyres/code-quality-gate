"""Measure Emacs Lisp comments, swallowed errors, and module dependencies."""
from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence, Set
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path, PurePosixPath

from . import compat_shims, elisp_batch, gate_result, graph_evidence, module_graph
from . import swallowed_errors
from . import names as naming
from . import speculative_generality as generality
from .api_shape import ApiFinding, ApiSources, placeholder_docstring
from .comments import (
    CommentPositions,
    CommentRow,
    CommentSource,
    Finding,
    ReadError,
    elisp_exempt_lines,
    read_files,
    shebang_words,
)
from .elisp_rules import DEFAULT_RULES
from .graph_evidence import (
    DependencyEvidence, FunctionEvidence, FunctionSite, Provider, ReaderRefusal, SourceReadError,
)
from .json_input import array, load_json, optional_field
from .json_input import field as json_field
from .languages import (
    LISP,
    NAMESPACE_FUNCTION,
    CallSite,
    FileIndex,
    FunctionShape,
    LiteralUse,
    Mutants,
    Mutation,
    NativeFunction,
    Owner,
    ShapeIndexes,
    ShapeSources,
    Suppressions,
    Surface,
    SurfaceRole,
    TableReader,
    VariantShapes,
    Wrapper,
    is_vocabulary_literal,
    source_mutation,
    namespace_reaches,
)
from .files import PROCESS_LAUNCH, DynamicEvaluation
from .module_graph import Edge, ElispGraphRows, GraphSource, UnresolvedReference, unresolved
from .policy import DEFAULT_TESTS_BUDGET_SECONDS, RATCHET_BUDGET_SECONDS, GateError
from .run_state import RunState, read_result
from .runner import RunLimits, RunResult, execution_outcome, mark_step, read_child, run, temporary_directory

_ELISP_SHAPE_READER_BUDGET_SECONDS = 30
_ELISP_MUTATION_READER_BUDGET_SECONDS = 30
_ELISP_HELPERS = Path(__file__).with_name("elisp")

_ELISP_SCAN = r"""
(progn
  (require 'json)
  (require 'qg-elisp-list)

  (defun qg-comments-mask (start end)
    "Blank START through END while preserving positions and line breaks."
    (let ((text (buffer-substring-no-properties start end)))
      (goto-char start)
      (delete-region start end)
      (insert (replace-regexp-in-string "[^\n]" " " text))))

  (defun qg-comments-character-p (start)
    "Return whether the question mark at START can start a character literal."
    (or (= start (point-min))
        (and (not (nth 5 (save-excursion (syntax-ppss (1- start)))))
             (or (memq (char-syntax (char-before start)) '(?\  ?\( ?\) ?\' ?\" ?>))
                 (and (eq (char-before start) ?@)
                      (eq (char-before (1- start)) ?,))))))

  (defun qg-comments-scan ()
    "Record comments and mask them for the reader.
Temporarily mask character literals during the syntax scan."
    (let (rows characters)
      (while (re-search-forward "[;?]" nil t)
        (let* ((start (match-beginning 0))
               (end (point))
               (state (syntax-ppss start)))
          (goto-char end)
          (unless (or (nth 3 state) (nth 4 state) (nth 5 state))
            (cond
             ((and (eq (char-after start) ??) (qg-comments-character-p start))
              (goto-char start)
              (read (current-buffer))
              (push (cons start (buffer-substring-no-properties start (point))) characters)
              (qg-comments-mask start (point)))
             ((let ((after (syntax-ppss end)))
                (and (nth 4 after) (eq (nth 8 after) start)))
              (end-of-line)
              (push (vector (line-number-at-pos start)
                            (buffer-substring-no-properties start (point))
                            (save-excursion
                              (goto-char start)
                              (buffer-substring-no-properties
                               (line-beginning-position) (line-end-position))))
                    rows)
              (qg-comments-mask start (point)))))))
      (dolist (character characters)
        (goto-char (car character))
        (delete-char (length (cdr character)))
        (insert (cdr character)))
      (vconcat (nreverse rows))))

  (defun qg-comments-file (path)
    (let ((input (qg-elisp-list-read-file path)))
      (unless (stringp (car input))
        (let ((failure (car input)))
          (error "%s (line %s at %s:%s)"
                 (nth 4 failure) (nth 1 failure) path (nth 1 failure))))
      (with-temp-buffer
        (insert-file-contents path)
        (delay-mode-hooks (emacs-lisp-mode))
        (goto-char (point-max))
        (skip-chars-backward " \t\r\n\f")
        (let ((last (line-number-at-pos))
              (commentary (lm-commentary-start))
              (code (lm-code-start)))
          (goto-char (point-min))
          (let* ((shebang (when (looking-at "#!")
                            (prog1 (concat (when (coding-system-get buffer-file-coding-system :bom)
                                             "\uFEFF")
                                           (buffer-substring-no-properties (point) (line-end-position)))
                              (qg-comments-mask (point) (line-end-position))
                              (goto-char (point-min)))))
                 (rows (qg-comments-scan)))
            (goto-char (point-min))
            (skip-chars-forward " \t\r\n\f")
            (let ((first-code (+ (line-number-at-pos) (if (eobp) 1 0))))
              (vector rows last first-code
                      (and commentary (line-number-at-pos commentary))
                      (and code (line-number-at-pos code)) shebang)))))))

  (let ((results (mapcar
                  (lambda (path)
                    (condition-case failure
                        (vector path (qg-comments-file path) nil)
                      (error (vector path nil (error-message-string failure)))))
                  (qg-elisp-list-manifest))))
    (princ (json-encode (vconcat results)))))
"""


@dataclass(frozen=True)
class _CommentReport:
    path: str
    comments: list[CommentRow]
    positions: CommentPositions
    shebang: str | None


def _elisp_reports(root: Path, files: list[str], budget: int) -> list[_CommentReport | ReadError]:
    with temporary_directory(prefix="qg-comments-") as temporary:
        manifest = RunState(Path(temporary)).write_source_manifest(files, ensure_ascii=False)
        command = [
            *elisp_batch.batch_command(Path("lisp-mnt"), _ELISP_SCAN, (str(_ELISP_HELPERS),)),
            str(manifest),
        ]
        stdout = read_child(command, cwd=root, budget=budget)
    document: object = json.loads(stdout)
    return [_elisp_comment_report(row) for row in array(document, "Emacs comment report")]


def _emacs_script(shebang: str) -> bool:
    words = shebang_words(shebang)
    if not words:
        return False
    interpreter, *arguments = words
    name = Path(interpreter).name
    if name == "env":
        return bool(arguments) and Path(arguments[0]).name == "emacs"
    return name == "emacs"


def _comment_row(row: object) -> CommentRow:
    match row:
        case [int() as line, str() as text, str() as physical]:
            return line, text, physical
        case _:
            raise ValueError("invalid Emacs comment row")


def _elisp_comment_report(report: object) -> _CommentReport | ReadError:
    match report:
        case [str(path), [list(comments), int(last), int(first), commentary, code, shebang], None]:
            label = f"{path}: invalid Emacs comment report"
            positions = (
                last, first, optional_field(commentary, int, label), optional_field(code, int, label),
            )
            return _CommentReport(path, [_comment_row(row) for row in comments], positions,
                                  optional_field(shebang, str, label))
        case [str(path), _, str(error)]:
            return ReadError(path, f"cannot read {path}: {error}")
        case [str(path), _, None]:
            raise ValueError(f"{path}: invalid Emacs comment report")
    raise ValueError("invalid Emacs comment file report")


def _elisp_rows(report: _CommentReport) -> list[Finding]:
    path, rows, shebang = report.path, report.comments, report.shebang
    emacs_script = _emacs_script(shebang or "")
    exempt = elisp_exempt_lines(rows, Path(path).name, report.positions, emacs_script=emacs_script)
    findings = [Finding.from_text(path, line, text) for line, text, _ in rows if line not in exempt]
    if shebang and not emacs_script:
        findings.insert(0, Finding.from_text(path, 1, shebang.removeprefix("\ufeff")))
    return findings


def _elisp_findings(
    root: Path, files: list[str], budget: int,
) -> tuple[list[Finding], list[ReadError]]:
    try:
        reports = _elisp_reports(root, files, budget)
    except (OSError, ValueError) as error:
        return [], [ReadError(path, f"cannot read {path}: {error}") for path in files]

    findings, errors = [], []
    for report in reports:
        if isinstance(report, ReadError):
            errors.append(report)
        else:
            findings.extend(_elisp_rows(report))
    return findings, errors


def measure_comments(context: CommentSource, files: list[str]) -> tuple[list[Finding], list[ReadError]]:
    """Read positioned comments and omit only supported script and file markers."""
    return _elisp_findings(context.root, files, context.budget)


_ELISP_LINT_DIRECTIVE = re.compile(
    r"(?<![\w-])(no-byte-compile|checkdoc-[a-z-]+"
    r"|byte-compile-(?:warnings|error-on-warn|docstring-max-column))\s*:"
)
_ELISP_DEFINITION_DIRECTIVES = frozenset({"checkdoc-order", "checkdoc-params"})


def _form_batch(context: CommentSource, files: list[str], helper: Path | None, form: str) -> bytes:
    command = elisp_batch.batch_command(helper, form)
    return _run_reader(context.root, files, command, context.budget)


def _run_reader(root: Path, files: list[str], command: list[str], budget: float) -> bytes:
    with temporary_directory(prefix="qg-elisp-reader-") as directory:
        manifest = RunState(Path(directory)).write_source_manifest(files, ensure_ascii=False)
        result = run(
            [*command, str(manifest)], cwd=root, limits=RunLimits(budget_seconds=budget, capture_limit=None)
        )
    return _reader_output(result)


def _reader_output(result: RunResult) -> bytes:
    if not execution_outcome(result.execution).completed or result.returncode != 0:
        status = f"Emacs execution {result.execution}, exit code {result.returncode}"
        raise ValueError(result.error or result.stderr_text.strip() or status)
    return result.stdout


type _FormReports = Mapping[str, tuple[Sequence[object] | None, str | None]]


def _form_reports(report_bytes: bytes, files: list[str]) -> _FormReports:
    document: object = json.loads(report_bytes)
    reports: dict[str, tuple[list[object] | None, str | None]] = {}
    for row in array(document, "Emacs reader report"):
        match row:
            case [str() as path, list() as rows, None]:
                reports[path] = (rows, None)
            case [str() as path, None, str() as error]:
                reports[path] = (None, error)
            case _:
                raise ValueError("invalid Emacs reader file report")
    if reports.keys() != set(files):
        raise ValueError("expected an Emacs reader report for each selected file")
    return reports


_ELISP_SOURCE_ERROR = re.compile(
    r"line (?P<line>\d+) at .*?:\d+: Emacs Lisp source with a (?P<stage>preparation|reader) error"
)


def _source_read_error(path: str, error: str) -> SourceReadError:
    match = _ELISP_SOURCE_ERROR.search(error)
    if match is None:
        return SourceReadError(f"{path}: {error}")
    return SourceReadError(f"{path}: {error}", line=int(match["line"]), stage=match["stage"])


def _form_rows(reports: _FormReports, path: str) -> Sequence[object]:
    rows, error = reports[path]
    if error is not None:
        raise _source_read_error(path, error)
    assert rows is not None
    return rows


def definitions(root: Path, files: list[str], budget: float) -> Iterator[tuple[str, str, str | None]]:
    """Read each Elisp definition's path, name and function stub without evaluating the files."""
    command = elisp_batch.batch_command(elisp_batch.LIST_HELPER, elisp_batch.DEFINITIONS_READER)
    reports = _form_reports(_run_reader(root, files, command, budget), files)
    for path in files:
        for row in _form_rows(reports, path):
            match row:
                case [str() as name, str() | None as stub]:
                    yield path, name, stub
                case _:
                    raise ValueError(f"{path}: invalid Emacs definition row")


def _surface_arguments(vector: object, invalid_row: str) -> tuple[str, ...] | None:
    if vector is None:
        return None
    return tuple(_elisp_text_list(vector, invalid_row))


def _validated_surface(
    path: str, line: int, role: str, literal: str, vector: object, invalid_row: str,
) -> Surface:
    if type(line) is not int:
        raise ValueError(invalid_row)
    if line <= 0:
        raise ValueError(invalid_row)
    if role == "unresolved command":
        if vector is not None:
            raise ValueError(invalid_row)
        return Surface(path, line, SurfaceRole.COMMAND, "", unresolved=True)
    return Surface(path, line, SurfaceRole(role), literal, _surface_arguments(vector, invalid_row))


def _surface_row(path: str, row: object, invalid_row: str) -> Surface:
    match row:
        case [int() as line, str() as role, str() as literal, vector]:
            return _validated_surface(path, line, role, literal, vector, invalid_row)
    raise ValueError(invalid_row)


def _surface_rows(reports: _FormReports, path: str) -> Iterator[Surface]:
    invalid_row = f"{path}: invalid Emacs surface row"
    for row in _form_rows(reports, path):
        yield _surface_row(path, row, invalid_row)


def measure_surfaces(root: Path, paths: list[str]) -> list[Surface]:
    """Read literal process programs, file paths and alist format values with batch Emacs."""
    mark_step("Emacs Lisp external surfaces")
    helper = _ELISP_HELPERS / "qg-elisp-surface-owner.el"
    command = elisp_batch.batch_command(helper, "(qg-elisp-surface-owner--main)")
    reports = _form_reports(_run_reader(root, paths, command, 30), paths)
    return [row for path in reports for row in _surface_rows(reports, path)]


def _elisp_names_file(reports: _FormReports, _source: Path, path: str) -> list[naming.Binding]:
    findings = []
    for row in _form_rows(reports, path):
        match row:
            case [int() as line, str() as name, bool() as global_symbol]:
                findings.append(naming.Binding(path, line, name, global_symbol=global_symbol))
            case _:
                raise ValueError("invalid Emacs names row")
    return findings


def measure_names(
    context: CommentSource, files: list[str],
) -> tuple[list[naming.Binding], list[ReadError]]:
    """Measure global and local bindings from positioned forms in each selected source."""
    try:
        report = _form_batch(context, files, elisp_batch.LIST_HELPER, elisp_batch.NAMES_READER)
        reports = _form_reports(report, files)
    except (OSError, ValueError, TypeError) as error:
        return [], [ReadError(path, f"cannot read {path}: {error}") for path in files]
    return read_files(context.root, files, partial(_elisp_names_file, reports))


def _swallowed_file(reports: _FormReports, _source: Path, path: str) -> list[swallowed_errors.Finding]:
    findings = []
    for row in _form_rows(reports, path):
        match row:
            case [int() as line, str() as construct, str() as signature]:
                findings.append(swallowed_errors.Finding(path, line, "lisp", construct, signature))
            case _:
                raise ValueError("invalid Emacs swallowed error row")
    return findings


def measure_swallowed_errors(
    context: CommentSource, files: list[str],
) -> tuple[list[swallowed_errors.Finding], list[ReadError]]:
    """Use the batch reader to locate handlers that discard broad errors."""
    try:
        report_bytes = _form_batch(
            context, files, _ELISP_HELPERS / "qg-elisp-swallowed.el", "(qg-elisp-swallowed--main)",
        )
        reports = _form_reports(report_bytes, files)
    except (OSError, ValueError, TypeError) as error:
        return [], [ReadError(path, f"cannot read {path}: {error}") for path in files]
    return read_files(context.root, files, partial(_swallowed_file, reports))


def _form_lines(root: Path, files: list[str], form: str) -> dict[str, list[int]]:
    """Return the lines of the forms that one report of the shared form walker names per file."""
    command = elisp_batch.batch_command(_ELISP_HELPERS / "qg-elisp-swallowed.el", form)
    reports = _form_reports(_run_reader(root, files, command, RATCHET_BUDGET_SECONDS), files)
    return {path: [row.line for row in _swallowed_file(reports, root, path)] for path in files}


_ELISP_EVAL_HINT = re.compile(rb"(?<![\w-])eval(?![\w-])")
_ELISP_LAUNCH_HINT = re.compile(
    rb"(?<![\w-])(?:call-process|process-file|start-process|make-process)(?![\w-])"
)


def _elisp_launch_evaluations(
    root: Path, files: list[str],
) -> list[DynamicEvaluation]:
    candidates = [
        path for path in sorted(files)
        if _ELISP_LAUNCH_HINT.search((root / path).read_bytes())
    ]
    if not candidates:
        return []
    return [
        DynamicEvaluation(row.path, row.line, PROCESS_LAUNCH)
        for row in measure_surfaces(root, candidates) if row.unresolved
    ]


def measure_dynamic_evaluations(root: Path, files: list[str]) -> list[DynamicEvaluation]:
    """Find the Emacs Lisp forms that evaluate data with eval or launch dynamic programs."""
    candidates = [path for path in sorted(files) if _ELISP_EVAL_HINT.search((root / path).read_bytes())]
    rows = []
    if candidates:
        lines = _form_lines(root, candidates, "(qg-elisp-swallowed--evaluations-main)")
        rows.extend(
            DynamicEvaluation(path, line, "eval")
            for path in candidates for line in sorted(lines[path])
        )
    rows.extend(_elisp_launch_evaluations(root, files))
    return sorted(rows)


def _comment_suppressions(report: _CommentReport) -> Suppressions:
    """Split lint directives in comments into those for one definition and those for the whole file."""
    lines: list[int] = []
    file_wide: list[tuple[int, str]] = []
    for line, text, _ in report.comments:
        for match in _ELISP_LINT_DIRECTIVE.finditer(text):
            if match[1] in _ELISP_DEFINITION_DIRECTIVES:
                lines.append(line)
            else:
                file_wide.append((line, match[1]))
    return lines, file_wide


def measure_suppressions(root: Path, files: list[str]) -> Iterator[tuple[str, Suppressions]]:
    """Read the compiler and Checkdoc suppressions in forms, comments and file-local variables."""
    mark_step("Emacs Lisp lint suppressions")
    forms = _form_lines(root, files, "(qg-elisp-swallowed--warnings-main)")
    for report in _elisp_reports(root, files, RATCHET_BUDGET_SECONDS):
        if isinstance(report, ReadError):
            raise GateError(report.text)
        lines, file_wide = _comment_suppressions(report)
        yield report.path, (sorted(lines + forms[report.path]), file_wide)


def _elisp_shim_file(
    rows: Sequence[object], path: str,
) -> list[tuple[compat_shims.Finding, str]]:
    findings = []
    for row in rows:
        match row:
            case [int() as line, str() as alias, str() as target, str() as status]:
                findings.append((compat_shims.Finding(path, line, alias, target), status))
            case _:
                raise ValueError("invalid Emacs compatibility shim row")
    return findings


def measure_compat_shims(
    context: compat_shims.Source, files: list[str],
) -> tuple[list[compat_shims.Finding], list[ReadError]]:
    """Extract alias definitions and report target resolution failures with their locations."""
    try:
        report_bytes = _form_batch(
            context, files, _ELISP_HELPERS / "qg-elisp-shims.el", "(qg-elisp-shims--main)",
        )
        reports = _form_reports(report_bytes, files)
    except (OSError, ValueError, TypeError) as error:
        return [], [ReadError(path, f"cannot read {path}: {error}") for path in files]
    rows, errors = read_files(
        context.root, files, lambda _source, path: _elisp_shim_file(_form_rows(reports, path), path),
    )
    findings = []
    for row, status in rows:
        match status:
            case "internal":
                findings.append(row)
            case "external":
                continue
            case _:
                errors.append(row.unmeasured())
    return findings, errors


class GraphField:
    """Shared field names in the Emacs graph reader protocol."""

    KIND = "kind"
    NAME = "name"
    REASON = "reason"


def _elisp_feature_key(record: Mapping[str, object]) -> bool:
    key = record.get("feature-key")
    return isinstance(key, list) and all(type(code) is int and 0 <= code < 2**22 for code in key)


def _valid_elisp_payload(record: Mapping[str, object], modules: set[str], *, single: bool) -> bool:
    match record:
        case {GraphField.KIND: "call" | "definition", GraphField.NAME: str()}:
            return True
        case {
            GraphField.KIND: "require" | module_graph.PATH_LOAD,
            gate_result.TARGET_FIELD: str() as target,
        }:
            return target in modules
        case (
            {GraphField.KIND: "outside", "form": "require" | "provide" | "load" | "load-file",
             "operand": str(), GraphField.REASON: str(), "message": str()}
            | {GraphField.KIND: "filename-lookup", "form": "require" | "load" | "load-file",
               GraphField.NAME: str(), "operand": str(), "description": str(),
               "exact": bool(), "append": bool()}
        ):
            return True
        case {
            GraphField.KIND: "reader-error",
            "message": str(),
            graph_evidence.READER_STAGE_FIELD: "preparation" | "reader",
        }:
            return single
        case (
            {GraphField.KIND: "provider", "feature": str()} | {GraphField.KIND: "binding"}
            | {GraphField.KIND: "feature-lookup", "operand": str(), "description": str()}
        ):
            return _elisp_feature_key(record)
    return False


def _graph_elisp_records(records: object, path: str, modules: set[str]) -> list[dict[str, object]]:
    if not isinstance(records, list):
        raise ValueError(f"{path}: expected a list of Emacs reader records")
    single = len(records) == 1
    rows = []
    for index, record in enumerate(records):
        match record:
            case dict() as row if (
                type(line := row.get(gate_result.LINE_FIELD)) is int and line > 0
                and _valid_elisp_payload(row, modules, single=single)
            ):
                rows.append(row)
            case _:
                raise ValueError(f"{path}: invalid Emacs reader record at index {index}")
    return rows


def graph_elisp_report(report: Path, files: list[str], modules: set[str]) -> ElispGraphRows:
    """Validate batch graph rows against the requested sources and module identities."""
    document = read_result(report, load_json)
    if not isinstance(document, dict) or document.keys() != set(files):
        raise ValueError("expected an Emacs reader report for each selected file")
    return {path: _graph_elisp_records(document[path], path, modules) for path in files}


def _read_graph_elisp(
    graph: GraphSource, files: list[str],
) -> ElispGraphRows:
    try:
        with temporary_directory(prefix="qg-module-graph-", dir=graph.evidence_dir) as directory:
            state = RunState(Path(directory))
            report = state.result
            manifest = state.write_source_manifest({"sources": files}, ensure_ascii=False)
            mark_step("Emacs module graph")
            command = elisp_batch.batch_command(elisp_batch.LIST_HELPER, elisp_batch.MODULE_GRAPH_READER)
            child = run([*command, str(manifest), str(report)], cwd=graph.root,
                        limits=RunLimits(budget_seconds=graph.budget))
            if not execution_outcome(child.execution).completed or child.returncode != 0:
                status = f"Emacs execution {child.execution}, exit code {child.returncode}"
                raise ValueError(child.error or child.stderr_text.strip() or status)
            extracted = graph_elisp_report(report, files, set(graph.modules))
            return _bind_elisp(extracted, set(graph.modules))
    except (OSError, ValueError, RecursionError) as error:
        raise ValueError(f"cannot read Emacs Lisp module graph for {', '.join(files)}: {error}") from error


def _elisp_records(elisp: ElispGraphRows, *kinds: str) -> Iterator[tuple[str, dict[str, object]]]:
    sources = sorted(elisp)
    return (
        (source, row) for kind in kinds for source in sources for row in elisp[source]
        if row[GraphField.KIND] == kind
    )


def _text(row: Mapping[str, object], key: str) -> str:
    return json_field(row[key], str, key)


def _line(row: Mapping[str, object]) -> int:
    return json_field(row[gate_result.LINE_FIELD], int, gate_result.LINE_FIELD)


def feature_key(row: Mapping[str, object]) -> tuple[int, ...]:
    """Normalize the feature name a reader row declares or looks up."""
    return tuple(json_field(code, int, "feature key") for code in array(row["feature-key"], "feature key"))


def _elisp_filename_candidates(row: dict[str, object], modules: set[str]) -> set[str]:
    name = _text(row, GraphField.NAME)
    names = ((name, row["exact"]), (name + ".el", row["append"]))
    return {name for name, allowed in names if allowed and name in modules}


def _elisp_binding(
    row: dict[str, object], head: str, candidates: set[str], missing: str, ambiguous: str
) -> dict[str, object]:
    if len(candidates) == 1:
        deferred = row.get("deferred") is True
        if head == "require":
            kind = "deferred-require" if deferred else "require"
        else:
            kind = module_graph.DEFERRED_PATH_LOAD if deferred else module_graph.PATH_LOAD
        return {
            GraphField.KIND: kind,
            gate_result.LINE_FIELD: row[gate_result.LINE_FIELD],
            gate_result.TARGET_FIELD: next(iter(candidates)),
        }
    reason = f'{row["description"]} {ambiguous if candidates else missing}'
    return {
        GraphField.KIND: "outside", gate_result.LINE_FIELD: row[gate_result.LINE_FIELD],
        "form": head, "operand": row["operand"], "possible": sorted(candidates),
        GraphField.REASON: reason, "message": f"{reason} and is outside the extractor",
    }


@dataclass(frozen=True)
class _ElispResolver:
    modules: set[str]
    providers: Mapping[tuple[int, ...], set[str]]

    def possible(self, row: Mapping[str, object]) -> set[str]:
        """Resolve the established part of an outside reference's operand."""
        form = _text(row, "form")
        names = row.get("names")
        files = (self.modules & set(json_field(name, str, "filename evidence")
                                   for name in array(names, "filename evidence"))
                 if names is not None else self.modules)
        if form != "require":
            return files
        if "feature-key" in row:
            return files & self.providers.get(feature_key(row), set())
        return files & set().union(*self.providers.values())

    def lookup(self, row: dict[str, object]) -> dict[str, object]:
        match row[GraphField.KIND]:
            case "feature-lookup":
                return _elisp_binding(
                    row, "require", self.providers.get(feature_key(row), set()),
                    "has no measured provider", "has multiple measured providers",
                )
            case "filename-lookup":
                return _elisp_binding(
                    row, _text(row, "form"), _elisp_filename_candidates(row, self.modules),
                    "has no measured target", "matches multiple measured files",
                )
            case "outside":
                return {**_elisp_display_row(row), "possible": sorted(self.possible(row))}
            case _:
                return _elisp_display_row(row)


def _bind_elisp(sources: ElispGraphRows, modules: set[str]) -> ElispGraphRows:
    providers: dict[tuple[int, ...], set[str]] = defaultdict(set)
    for path, row in _elisp_records(sources, "provider", "binding"):
        providers[feature_key(row)].add(path)
    resolver = _ElispResolver(modules, providers)
    return {
        path: [resolver.lookup(row) for row in rows if row[GraphField.KIND] != "binding"]
        for path, rows in sources.items()
    }


def _elisp_display_row(row: dict[str, object]) -> dict[str, object]:
    return {name: value for name, value in row.items() if name != "feature-key"}


def _elisp_reader_errors(elisp: ElispGraphRows) -> list[ReaderRefusal]:
    return [
        ReaderRefusal(
            file=source, line=_line(row), kind=_text(row, GraphField.KIND),
            stage=_text(row, graph_evidence.READER_STAGE_FIELD), message=_text(row, "message"),
        )
        for source, row in _elisp_records(elisp, "reader-error")
    ]


def _elisp_function_sites(elisp: ElispGraphRows, kind: str) -> list[FunctionSite]:
    return [
        FunctionSite(path, _line(row), _text(row, GraphField.NAME))
        for path, row in _elisp_records(elisp, kind)
    ]


def _record_elisp_outside(elisp: ElispGraphRows, evidence: DependencyEvidence) -> None:
    for source, row in _elisp_records(elisp, "outside"):
        if _text(row, "form") == "provide":
            continue
        evidence.unresolved.append(
            unresolved(
                source,
                _line(row),
                _text(row, GraphField.REASON),
                _text(row, "message"),
                reference=UnresolvedReference(
                    kind=_text(row, "form"), operand=_text(row, "operand"),
                    possible_targets=tuple(_elisp_text_list(array(row["possible"], "targets"), "target")),
                )),
        )


def measure_edges(graph: GraphSource, sources: list[str], prepared: ElispGraphRows | None) -> Iterator[Edge]:
    """Resolve feature and filename dependencies, recording unresolved reader evidence."""
    if not sources:
        return
    elisp = _read_graph_elisp(graph, sources) if prepared is None else prepared
    evidence = graph.evidence
    evidence.reader_refusals.extend(_elisp_reader_errors(elisp))
    providers = [
        Provider(file=source, line=_line(row), feature=_text(row, "feature"))
        for source, row in _elisp_records(elisp, "provider")
    ]
    evidence.providers.extend(providers)
    _record_elisp_outside(elisp, evidence)
    evidence.functions[LISP] = FunctionEvidence(
        calls=_elisp_function_sites(elisp, "call"), definitions=_elisp_function_sites(elisp, "definition"),
    )
    for source, row in _elisp_records(
        elisp, "require", "deferred-require", module_graph.PATH_LOAD, module_graph.DEFERRED_PATH_LOAD,
    ):
        yield Edge(source, _text(row, gate_result.TARGET_FIELD), _line(row), _text(row, GraphField.KIND))


type _GeneralityRow = tuple[str, int, str, tuple[object, ...]]


def _generality_elisp_file(reports: _FormReports, _source: Path, path: str) -> list[_GeneralityRow]:
    rows = []
    for row in _form_rows(reports, path):
        match row:
            case [int() as line, str() as kind, *arguments]:
                rows.append((path, line, kind, tuple(arguments)))
            case _:
                raise ValueError("invalid Emacs generality row")
    return rows


def _generality_elisp_reports(context: CommentSource, files: list[str]) -> _FormReports:
    try:
        report_bytes = _form_batch(
            context, files, _ELISP_HELPERS / "qg-elisp-generality.el", "(qg-elisp-generality--main)",
        )
        return _form_reports(report_bytes, files)
    except (OSError, ValueError, TypeError) as error:
        return dict.fromkeys(files, ((), str(error)))


def _elisp_key_arguments(
    names: dict[str, str], values: list[str | None], keywords: list[str | None]
) -> dict[str, str | None] | None:
    if len(values) % 2 or None in keywords[::2]:
        return None
    bound: dict[str, str | None] = {}
    for keyword, value in zip(keywords[::2], values[1::2], strict=True):
        if keyword is not None and keyword in names:
            bound.setdefault(names[keyword], value)
    return bound


def _elisp_key_names(parameters: list[_Parameter]) -> dict[str, str]:
    names = {}
    for name, mode, *keys in parameters:
        if mode == "&key":
            names.update(dict.fromkeys(keys or [f":{name}"], name))
    return names


_ELISP_REQUIRED_MODE = "required"
_ELISP_PARAMETER_DEFAULTS = {_ELISP_REQUIRED_MODE: False, "&optional": True, "&key": True}
_ELISP_POSITIONAL_MODES = frozenset(_ELISP_PARAMETER_DEFAULTS) - {"&key"}


@dataclass(frozen=True)
class _ElispSignature:
    positional: list[str]
    required: int
    keys: dict[str, str]
    accepts_rest: bool

    @classmethod
    def read(cls, parameters: list[_Parameter | None]) -> _ElispSignature | None:
        concrete: list[_Parameter] = []
        positional: list[str] = []
        modes: list[str] = []
        for parameter in parameters:
            if parameter is None:
                return None
            name, mode, *_keys = parameter
            concrete.append(parameter)
            modes.append(mode)
            if mode in _ELISP_POSITIONAL_MODES:
                positional.append(name)
        return cls(positional, modes.count(_ELISP_REQUIRED_MODE), _elisp_key_names(concrete),
                   bool({"&rest", "&body"}.intersection(modes)))


def _elisp_arguments(
    signature: _ElispSignature, values: list[str | None], keywords: list[str | None],
) -> dict[str, str | None] | None:
    if len(values) < signature.required:
        return None
    bound = dict(zip(signature.positional, values, strict=False))
    rest = len(signature.positional)
    return _elisp_bind_tail(signature, values[rest:], keywords[rest:], bound)


def _elisp_bind_tail(
    signature: _ElispSignature,
    values: list[str | None],
    keywords: list[str | None],
    bound: dict[str, str | None],
) -> dict[str, str | None] | None:
    if signature.keys:
        additional = _elisp_key_arguments(signature.keys, values, keywords)
        return None if additional is None else bound | additional
    if values and not signature.accepts_rest:
        return None
    return bound


type _Parameter = tuple[str, str, *tuple[str, ...]]
type _Functions = dict[str, list[tuple[generality.Calls, _ElispSignature | None]]]
type _FunctionEvent = tuple[str, int, str, list[_Parameter | None]]
type _CallEvent = tuple[str, int, str, list[str | None], list[str | None]]
type _NameEvent = tuple[str, int, str]
type _OptionalTextEvent = tuple[str, int, str, str | None]
type _TextEvent = tuple[str, int, str, str]
type _NamesEvent = tuple[str, int, list[str]]
type _SubclassEvent = tuple[str, int, str, list[str]]


@dataclass
class _GeneralityEvents:
    functions: list[_FunctionEvent] = field(default_factory=list)
    calls: list[_CallEvent] = field(default_factory=list)
    references: set[str] = field(default_factory=set)
    unpacked: list[_NameEvent] = field(default_factory=list)
    computed: list[_NamesEvent] = field(default_factory=list)
    custom: list[_OptionalTextEvent] = field(default_factory=list)
    write: list[_OptionalTextEvent] = field(default_factory=list)
    binding: list[_OptionalTextEvent] = field(default_factory=list)
    lookup: list[_TextEvent] = field(default_factory=list)
    literal_lookup: list[_NameEvent] = field(default_factory=list)
    abstraction: list[_TextEvent] = field(default_factory=list)
    method: list[_TextEvent] = field(default_factory=list)
    subclass: list[_SubclassEvent] = field(default_factory=list)


def _parameter(value: object) -> _Parameter | None:
    if value is None:
        return None
    match value:
        case [str() as name, str() as mode, *keys]:
            return name, mode, *(json_field(key, str, "parameter keyword") for key in keys)
        case _:
            raise ValueError("invalid Emacs parameter")


def _optional_text(value: object) -> str | None:
    return None if value is None else json_field(value, str, "Emacs form value")


def _elisp_optional_texts(values: list[object]) -> list[str | None]:
    return [_optional_text(value) for value in values]


def _elisp_invocation(events: _GeneralityEvents, row: _GeneralityRow) -> None:
    path, line, kind, arguments = row
    match kind, arguments:
        case "function", [str() as name, list() as parameters]:
            events.functions.append((path, line, name, [_parameter(parameter) for parameter in parameters]))
        case "call", [str() as name, list() as values, list() as keywords]:
            events.calls.append((path, line, name, _elisp_optional_texts(values),
                                 _elisp_optional_texts(keywords)))
        case _:
            _elisp_declaration(events, row)


def _elisp_text_list(value: object, label: str) -> list[str]:
    return [json_field(item, str, label) for item in array(value, label)]


def _elisp_declaration(events: _GeneralityEvents, row: _GeneralityRow) -> None:
    path, line, kind, arguments = row
    match kind, arguments:
        case "subclass", [str() as name, list() as bases]:
            events.subclass.append((path, line, name, _elisp_text_list(bases, kind)))
        case "computed", [list() as targets]:
            events.computed.append((path, line, _elisp_text_list(targets, kind)))


def _elisp_group(rows: list[_GeneralityRow]) -> _GeneralityEvents:
    events = _GeneralityEvents()
    optional_text = {"custom": events.custom, "write": events.write, "binding": events.binding}
    names = {"unpacked": events.unpacked, "literal_lookup": events.literal_lookup}
    texts = {"lookup": events.lookup, "abstraction": events.abstraction, "method": events.method}
    for row in rows:
        path, line, kind, arguments = row
        match kind, arguments:
            case "reference", [str() as name]:
                events.references.add(name)
            case _, [str() as name] if kind in names:
                names[kind].append((path, line, name))
            case _, [str() as name, value] if kind in optional_text:
                optional_text[kind].append((path, line, name, _optional_text(value)))
            case _, [str() as name, str() as text] if kind in texts:
                texts[kind].append((path, line, name, text))
            case _:
                _elisp_invocation(events, row)
    return events


def _generality_elisp_functions(events: list[_FunctionEvent]) -> _Functions:
    functions: _Functions = defaultdict(list)
    for path, line, name, parameters in events:
        defaults = {param[0]: _ELISP_PARAMETER_DEFAULTS[param[1]] for param in parameters
                    if param and param[1] in _ELISP_PARAMETER_DEFAULTS}
        info = generality.Calls(generality.Definition(path, line, name), defaults)
        functions[name].append((info, _ElispSignature.read(parameters)))
    return functions


def _generality_elisp_bind(events: list[_CallEvent], functions: _Functions) -> None:
    for _path, _line, name, values, keywords in events:
        definitions = functions.get(name, [])
        for info, signature in definitions:
            bound = None
            if signature is not None and len(definitions) == 1:
                bound = _elisp_arguments(signature, values, keywords)
            if bound is None:
                info.unresolved = "unresolved argument binding"
            else:
                info.arguments.append(bound)


def _generality_elisp_computed(
    events: list[_NamesEvent], functions: _Functions, result: generality.Measurement
) -> None:
    for path, line, names in events:
        targets = functions.keys() & set(names)
        if not targets:
            result.unavailable(generality.Definition(path, line, "<call>"), "computed call target")
        for target in targets:
            for info, _ in functions[target]:
                info.unresolved = "computed call target"


def _generality_elisp_calls(
    events: _GeneralityEvents, policy: generality.Policy, result: generality.Measurement
) -> None:
    functions = _generality_elisp_functions(events.functions)
    _generality_elisp_bind(events.calls, functions)
    for _path, _line, name in events.unpacked:
        for info, _ in functions.get(name, []):
            info.unresolved = "unpacked arguments"
    _generality_elisp_computed(events.computed, functions, result)
    for name, definitions in functions.items():
        for info, _ in definitions:
            if name in events.references:
                info.record_value_reference()
            info.collect(policy, result)


@dataclass
class _GeneralityElispData:
    writes: defaultdict[str, set[str | None]]
    bindings: Counter[str]
    lookups: set[tuple[str, str]]
    implementations: Counter[tuple[str, str]]

    @classmethod
    def from_events(cls, events: _GeneralityEvents, settings: _GeneralityEvents) -> _GeneralityElispData:
        writes: defaultdict[str, set[str | None]] = defaultdict(set)
        for _path, _line, name, value in (*events.write, *settings.write):
            writes[name].add(value)
        bindings = Counter(name for _path, _line, name, _kind in events.binding)
        lookups = {(name, kind) for _path, _line, name, kind in events.lookup}
        return cls(writes, bindings, lookups, _elisp_implementation_counts(events))

    def unchanged(self, name: str, default: str | None) -> bool:
        return self.writes[name] <= ({default} if default is not None else set())

    def singleton(self, name: str, table: str | None) -> bool:
        return (name, table) in self.lookups and self.bindings[name] == 1


def _elisp_implementation_counts(events: _GeneralityEvents) -> Counter[tuple[str, str]]:
    methods = {(name, signature) for _path, _line, name, signature in events.method}
    implementations = Counter(("generic", name) for name, _signature in methods)
    for _path, _line, name, bases in events.subclass:
        implementations.update(("class", base) for base in set(bases) - {name})
    return implementations


def _generality_elisp_data(
    events: _GeneralityEvents, evidence: _GeneralityElispData
) -> Iterator[generality.Finding]:
    for path, line, name, default in events.custom:
        if evidence.unchanged(name, default):
            yield generality.Finding(generality.Definition(path, line, name), "unchanged_defcustom")
    for path, line, family, name in events.abstraction:
        if evidence.implementations[family, name] == 1:
            yield generality.Finding(generality.Definition(path, line, name), "single_implementation")


def _generality_elisp_tables(
    events: _GeneralityEvents, evidence: _GeneralityElispData
) -> Iterator[generality.Finding]:
    tables = {generality.Definition(path, line, name) for path, line, name in events.literal_lookup}
    for path, line, name, table in events.binding:
        if evidence.singleton(name, table):
            tables.add(generality.Definition(path, line, name))
    for definition in tables:
        yield generality.Finding(definition, "single_entry_dispatch")


def measure_speculative_generality(
    context: generality.Source, files: list[str], result: generality.Measurement,
) -> None:
    """Update the shared report with Lisp call evidence and reader refusals."""
    settings = sorted(set(context.policy.settings_files) - set(files))
    reports = _generality_elisp_reports(context, [*files, *settings])
    reader = partial(_generality_elisp_file, reports)
    events, errors = read_files(context.root, files, reader)
    extra, settings_errors = read_files(context.root, settings, reader)
    result.errors.extend([*errors, *settings_errors])
    grouped = _elisp_group(events)
    evidence = _GeneralityElispData.from_events(grouped, _elisp_group(extra))
    _generality_elisp_calls(grouped, context.policy, result)
    for row in (*_generality_elisp_data(grouped, evidence), *_generality_elisp_tables(grouped, evidence)):
        result.record(context.policy, row)


def _elisp_variant_literals(sets: Sequence[object]) -> frozenset[str]:
    literals: set[str] = set()
    for group in sets:
        values = _elisp_text_list(array(group, "variant set"), "variant literal")
        vocabulary = {value for value in values if is_vocabulary_literal(value)}
        if len(vocabulary) > 1:
            literals.update(vocabulary)
    return frozenset(literals)


def _elisp_variant_use(path: str, line: int, literal: str, callee: str | None) -> Iterator[LiteralUse]:
    if is_vocabulary_literal(literal):
        yield LiteralUse(path, line, literal, (callee,) if callee else ())


def _elisp_variant_reader(path: str, name: str, reads: list[object]) -> TableReader:
    names = _elisp_text_list(reads, "table read")
    return TableReader(path, name, frozenset((value,) for value in names))


def _elisp_variant_shape(path: str, row: object) -> Iterator[Owner | LiteralUse | TableReader]:
    match row:
        case [str() as name, str() as kind, int() as start, int() as end, list() as sets]:
            literals = _elisp_variant_literals(sets)
            if literals:
                yield Owner(path, name, kind, start, end, literals)
        case [int() as line, str() as literal, (str() | None) as callee]:
            yield from _elisp_variant_use(path, line, literal, callee)
        case [str() as name, list() as reads]:
            yield _elisp_variant_reader(path, name, reads)
        case _:
            raise ValueError(f"{path}: invalid Emacs variant row")


def _elisp_variant_file(
    path: str, report: tuple[Sequence[object] | None, str | None],
) -> Iterator[Owner | LiteralUse | TableReader]:
    rows, error = report
    if error is not None:
        raise _source_read_error(path, error)
    for row in rows or ():
        yield from _elisp_variant_shape(path, row)


def measure_variant_shapes(
    root: Path, paths: list[str], fixed: Mapping[str, frozenset[str]],
) -> VariantShapes:
    """Read vocabularies and external literal uses with batch Emacs."""
    mark_step("Emacs Lisp variant shapes")
    helper = _ELISP_HELPERS / "qg-elisp-variant.el"
    positions = " ".join(f"({role} {' '.join(sorted(names))})" for role, names in fixed.items())
    form = f"(progn (setq qg-elisp-variant--fixed-positions '({positions})) {elisp_batch.VARIANT_READER})"
    command = elisp_batch.batch_command(helper, form)
    reports = _form_reports(_run_reader(root, paths, command, 30), paths)
    owners: list[Owner] = []
    uses: list[LiteralUse] = []
    readers: list[TableReader] = []
    for path, report in reports.items():
        for shape in _elisp_variant_file(path, report):
            if isinstance(shape, Owner):
                owners.append(shape)
            elif isinstance(shape, TableReader):
                readers.append(shape)
            else:
                uses.append(shape)
    return VariantShapes(owners, uses=tuple(uses), readers=tuple(readers))


def _elisp_shape_manifest(
    root: Path, sources: Mapping[str, bytes | None], directory: Path,
) -> list[tuple[str, str]]:
    entries = []
    for path, content in sources.items():
        source = root / path
        if content is not None:
            source = directory / "base" / path
            source.parent.mkdir(parents=True, exist_ok=True)
            source.write_bytes(content)
        entries.append((path, str(source)))
    return entries


def _elisp_shape_wrapper(row: object) -> Wrapper | None:
    match row:
        case None:
            return None
        case [str(callee), list(parameters), int(constants)]:
            names = tuple(json_field(name, str, "forwarded parameter") for name in parameters)
            return Wrapper(callee, names, constants)
    raise ValueError("invalid Emacs wrapper report")


def _elisp_shape_function(path: str, row: object) -> NativeFunction:
    match row:
        case [str(name), int(start), int(end), int(cc), str(definition), list(tokens), forwarding]:
            return NativeFunction(path, name, start, end, cc, definition,
                                  tuple(json_field(token, str, "shape token") for token in tokens),
                                  _elisp_shape_wrapper(forwarding))
    raise ValueError(f"{path}: invalid Emacs function shape report")


def _elisp_shape_call(path: str, row: object) -> CallSite:
    match row:
        case [str(name), int(line), list(owners), bool(direct_callee)]:
            enclosing = tuple(f"{path}:{owner}" for owner in _elisp_text_list(owners, "call owner"))
            return CallSite(name, name, path, line, next(iter(enclosing), None),
                            enclosing=enclosing, direct_callee=direct_callee,
                            namespace=NAMESPACE_FUNCTION)
    raise ValueError(f"{path}: invalid Emacs call site")


def _elisp_shape_reference(path: str, row: object) -> CallSite:
    match row:
        case [str(name), int(line), list(owners), str(namespace), bool(direct_callee)]:
            enclosing = tuple(f"{path}:{owner}" for owner in _elisp_text_list(owners, "reference owner"))
            return CallSite(name, name, path, line, next(iter(enclosing), None),
                            enclosing=enclosing, namespace=namespace, direct_callee=direct_callee)
    raise ValueError(f"{path}: invalid Emacs reference site")


def _elisp_shape_rows[Item](
    path: str, rows: list[object], read: Callable[[str, object], Item],
) -> tuple[Item, ...]:
    return tuple(read(path, row) for row in rows)


def _elisp_suite_tests(sites: Iterable[CallSite], *, is_test: bool) -> frozenset[str]:
    if not is_test:
        return frozenset()
    return frozenset(
        site.name for site in sites
        if not site.enclosing and namespace_reaches(site.namespace, NAMESPACE_FUNCTION)
    )


def _elisp_shape_index(
    report: object, suites: frozenset[str],
) -> tuple[str, FileIndex[FunctionShape], tuple[CallSite, ...]]:
    match report:
        case [str(path), list(rows), list(calls), list(values), None | "", list(references), list(strings)]:
            is_test = path in suites
            parsed_calls = _elisp_shape_rows(path, calls, _elisp_shape_call)
            parsed_references = _elisp_shape_rows(path, references, _elisp_shape_reference)
            index = FileIndex(
                _elisp_shape_rows(path, rows, _elisp_shape_function),
                parsed_calls,
                _elisp_suite_tests((*parsed_calls, *parsed_references), is_test=is_test),
                is_test,
                strings=_elisp_shape_rows(path, strings, _elisp_shape_string),
                values=tuple(("", name) for name, _ in _elisp_shape_rows(path, values, _elisp_shape_string)),
                references=parsed_references,
            )
            return path, index, parsed_references
        case [str(path), _, _, _, str(error), _, _]:
            raise _source_read_error(path, error)
    raise ValueError("invalid Emacs function shape file report")


def _elisp_shape_string(path: str, row: object) -> tuple[str, int]:
    match row:
        case [str(value), int(line)]:
            return value, line
    raise ValueError(f"{path}: invalid Emacs string literal")


def measure_shape_facts(sources: ShapeSources) -> ShapeIndexes[FunctionShape]:
    """Index function bodies, calls and values for the chosen revisions and test suites."""
    with temporary_directory(prefix="qg-elisp-shape-") as temporary:
        directory = Path(temporary)
        entries = _elisp_shape_manifest(sources.root, sources.contents, directory)
        manifest = RunState(directory).write_source_manifest(
            {"sources": entries, "rules": list(DEFAULT_RULES.items())}, ensure_ascii=True,
        )
        mark_step("Emacs Lisp function shapes")
        helper = _ELISP_HELPERS / "qg-elisp-complexity.el"
        command = elisp_batch.batch_command(helper, elisp_batch.SHAPE_READER)
        child = run(
            [*command, str(manifest)], cwd=sources.root,
            limits=RunLimits(budget_seconds=_ELISP_SHAPE_READER_BUDGET_SECONDS, capture_limit=None),
        )
    rows = array(load_json(_reader_output(child).decode("utf-8")), "Emacs function shape reports")
    indexes: dict[str, FileIndex[FunctionShape]] = {}
    references: list[CallSite] = []
    for row in rows:
        path, index, sites = _elisp_shape_index(row, sources.suites)
        indexes[path] = index
        references.extend(sites)
    if len(indexes) != len(rows) or indexes.keys() != sources.contents.keys():
        files = ", ".join(sources.contents)
        raise ValueError(f"expected one Emacs function shape report per requested file: {files}")
    return ShapeIndexes(indexes, tuple(references))


type _ApiRow = tuple[str, str, int, str, str | None, bool]


def _api_row(path: str, row: object) -> _ApiRow:
    match row:
        case [str() as kind, int() as line, str() as name, doc, exempt] if (
            doc is None or isinstance(doc, str)
        ) and (exempt is True or exempt is None):
            return path, kind, line, name, doc, exempt is True
    raise ValueError(f"{path}: invalid Emacs interface report row")


def _api_rows(reports: _FormReports, paths: list[str]) -> Iterator[_ApiRow]:
    for path in paths:
        for row in _form_rows(reports, path):
            yield _api_row(path, row)


def _elisp_api_indexes(
    rows: list[_ApiRow],
) -> tuple[dict[str, set[str]], dict[str, set[str]], frozenset[str]]:
    owners: dict[str, set[str]] = defaultdict(set)
    referenced: dict[str, set[str]] = defaultdict(set)
    entries: set[str] = set()
    for path, kind, _, name, _, _ in rows:
        if kind == "reference":
            referenced[name].add(path)
        elif kind == "entry":
            entries.add(name)
        elif name.startswith(PurePosixPath(path).stem + "--"):
            owners[name].add(path)
    return owners, referenced, frozenset(entries)


def _elisp_interface_finding(row: _ApiRow, owners: dict[str, set[str]]) -> ApiFinding | None:
    path, kind, line, name, doc, _ = row
    if kind == "definition" and placeholder_docstring(name, doc):
        return ApiFinding(
            path, line, name, "placeholder-docstring", "docstring only repeats the definition name",
        )
    if kind == "reference" and (providers := owners.get(name)) and path not in providers:
        return ApiFinding(
            path, line, name, "cross-file-private", f"private to {', '.join(sorted(providers))}",
        )
    return None


def is_private_name(name: str) -> bool:
    """Recognize the double-hyphen separator that marks an Emacs Lisp name as internal."""
    return "--" in name


def _elisp_unused_public(
    row: _ApiRow, referenced: Mapping[str, Set[str]], entries: frozenset[str],
) -> ApiFinding | None:
    path, kind, line, name, _, exempt = row
    if kind != "definition" or exempt or name in entries or is_private_name(name):
        return None
    if not (referenced.get(name, frozenset()) - {path}):
        return ApiFinding(
            path, line, name, "unused-public",
            "no other production module uses it; use a private name",
        )
    return None


def _api_findings(rows: list[_ApiRow], selected: frozenset[str]) -> list[ApiFinding]:
    owners, referenced, entries = _elisp_api_indexes(rows)
    findings: list[ApiFinding] = []
    for row in rows:
        if row[0] not in selected:
            continue
        if (finding := _elisp_interface_finding(row, owners)):
            findings.append(finding)
        if (finding := _elisp_unused_public(row, referenced, entries)):
            findings.append(finding)
    return findings


def measure_api_shape(sources: ApiSources) -> list[ApiFinding]:
    """Read positioned Lisp definitions and references in an isolated batch Emacs."""
    paths = [path for path in sources.paths if path not in sources.tests]
    command = elisp_batch.batch_command(elisp_batch.LIST_HELPER, elisp_batch.API_READER)
    report = _run_reader(sources.root, paths, command, DEFAULT_TESTS_BUDGET_SECONDS)
    return _api_findings(list(_api_rows(_form_reports(report, paths), paths)), sources.selected)


def _elisp_mutant(source: bytes, line_starts: list[int], row: object) -> Mutation:
    match row:
        case [int(first), int(column), int(last), int(end_column), str(operator), str(replacement)]:
            if 0 < first <= last <= len(line_starts):
                start = line_starts[first - 1] + column
                end = line_starts[last - 1] + end_column
                if 0 <= start < end <= len(source):
                    return source_mutation(source, start, end, operator, replacement)
    raise ValueError("invalid Emacs mutation span")


def measure_mutants(function: FunctionShape, source: bytes, limit: int) -> Mutants:
    """Exchange UTF-8 source locations and replacement text with the batch Emacs reader."""
    with temporary_directory(prefix="qg-elisp-mutation-") as temporary:
        directory = Path(temporary)
        entries = _elisp_shape_manifest(directory, {function.path: source}, directory)
        manifest = RunState(directory).write_source_manifest(
            {"sources": entries, "rules": list(DEFAULT_RULES.items())}, ensure_ascii=True,
        )
        command = elisp_batch.batch_command(
            _ELISP_HELPERS / "qg-elisp-complexity.el", elisp_batch.MUTATION_READER,
        )
        child = run(
            [*command, function.name, str(function.start_line), str(manifest)], cwd=directory,
            limits=RunLimits(budget_seconds=_ELISP_MUTATION_READER_BUDGET_SECONDS, capture_limit=None),
        )
    try:
        report = load_json(_reader_output(child).decode("utf-8"))
    except ValueError as error:
        raise _source_read_error(function.path, str(error)) from error
    if report is None:
        raise ValueError(f"{function.path}:{function.start_line}: cannot locate definition {function.name}")
    return _elisp_mutation_spans(source, list(array(report, "Emacs mutation spans")[:limit]))


def _elisp_mutation_spans(source: bytes, rows: list[object]) -> Mutants:
    line_starts = [3 if source.startswith(b"\xef\xbb\xbf") else 0]
    line_starts.extend(offset + 1 for offset, byte in enumerate(source) if byte == 10)
    return Mutants([_elisp_mutant(source, line_starts, row) for row in rows])
