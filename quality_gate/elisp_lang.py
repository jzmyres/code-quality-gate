"""Measure Emacs Lisp comments, swallowed errors, and module dependencies."""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence, Set
from dataclasses import dataclass, field
from enum import StrEnum
from functools import partial, reduce
from pathlib import Path, PurePosixPath
from typing import NamedTuple

from . import compat_shims, embedded_programs, module_graph
from . import swallowed_errors
from . import names as naming
from . import speculative_generality as generality
from .definition_identity import distinguish
from .api_contract import ApiFinding, InterfaceDeclarations
from .api_shape import placeholder_docstring
from .comments import CommentSource, Finding, ReadError, read_files, shebang_words
from .elisp_facts import CommentPositions, CommentRow, elisp_exempt_lines
from .elisp import (
    api_command,
    comments_command,
    definitions_command,
    generality_command,
    graph_command,
    list_command,
    mutation_command,
    names_command,
    shape_command,
    shims_command,
    surface_owner_command,
    swallowed_command,
    variant_command,
)
from .elisp_rules import DEFAULT_RULES
from .elisp_tests import lisp_string
from .graph_evidence import (
    DependencyEvidence, FunctionEvidence, FunctionSite, Provider, ReaderRefusal, SourceReadError,
)
from .json_input import JsonObject, JsonValue, array, load_json, optional_field
from .json_input import field as json_field
from .launches import COMPUTED, ContractLookup, Launch, command_launches
from .languages import (
    CallSite,
    FileIndex,
    FunctionShape,
    Mutants,
    Mutation,
    NativeFunction,
    Owner,
    ShapeSources,
    Suppressions,
    Surface,
    VariantShapes,
    Wrapper,
)
from .file_reads import FilePattern, FileRead
from .files import DynamicEvaluation, SourceLanguage
from .module_graph import Edge, GraphRows, GraphSource, UnresolvedReference, unresolved
from .policy import GateError, CHECK_BUDGET_SECONDS, UnsupportedError
from .run_state import RunState, read_result
from .runner import RunLimits, RunResult, ExecutionOutcome, CheckDeadline, read_child, run, Scratch

_ELISP_SHAPE_READER_BUDGET_SECONDS = 30
_ELISP_MUTATION_READER_BUDGET_SECONDS = 30


@dataclass(frozen=True)
class _CommentReport:
    path: str
    comments: list[CommentRow]
    positions: CommentPositions
    shebang: str | None


def _elisp_reports(root: Path, files: list[str], budget: int) -> list[_CommentReport | ReadError]:
    with Scratch.directory(prefix="qg-comments-") as temporary:
        manifest = RunState(Path(temporary)).write_source_manifest(files, ensure_ascii=False)
        command = [
            *comments_command(), str(manifest),
        ]
        with Scratch.shared_answer():
            stdout = read_child(command, cwd=root, budget=budget)
    document = load_json(stdout.decode("utf-8"))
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


def _elisp_comment_report(report: JsonValue) -> _CommentReport | ReadError:
    match report:
        case [str(path), [list(comments), int(last), int(first), commentary, code, shebang], None]:
            label = f"{path}: invalid Emacs comment report"
            positions = (
                last, first, optional_field(commentary, int, label), optional_field(code, int, label),
            )
            rows: list[CommentRow] = []
            for row in comments:
                match row:
                    case [int() as line, str() as text, str() as physical]:
                        rows.append((line, text, physical))
                    case _:
                        raise ValueError("invalid Emacs comment row")
            return _CommentReport(path, rows, positions, optional_field(shebang, str, label))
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


def measure_comments(context: CommentSource, files: list[str]) -> tuple[list[Finding], list[ReadError]]:
    """Read positioned comments and omit only supported script and file markers."""
    try:
        reports = _elisp_reports(context.root, files, context.budget)
    except (OSError, ValueError) as error:
        return [], [ReadError(path, f"cannot read {path}: {error}") for path in files]
    findings, errors = [], []
    for report in reports:
        if isinstance(report, ReadError):
            errors.append(report)
        else:
            findings.extend(_elisp_rows(report))
    return findings, errors


_ELISP_LINT_DIRECTIVE = re.compile(
    r"(?<![\w-])(no-byte-compile|checkdoc-[a-z-]+"
    r"|byte-compile-(?:warnings|error-on-warn|docstring-max-column))\s*:"
)
_ELISP_DEFINITION_DIRECTIVES = frozenset({"checkdoc-order", "checkdoc-params"})


def _form_batch(context: CommentSource, files: list[str], command: list[str]) -> bytes:
    return _run_reader(context.root, files, command, context.budget)


def _run_reader(root: Path, files: list[str], command: list[str], budget: float) -> bytes:
    with Scratch.directory(prefix="qg-elisp-reader-") as directory:
        manifest = RunState(Path(directory)).write_source_manifest(files, ensure_ascii=False)
        with Scratch.shared_answer():
            result = run(
                [*command, str(manifest)], cwd=root,
                limits=RunLimits(budget_seconds=budget, capture_limit=None),
            )
    return _reader_output(result)


def _reader_output(result: RunResult) -> bytes:
    if not ExecutionOutcome.from_execution(result.execution).completed or result.returncode != 0:
        status = f"Emacs execution {result.execution}, exit code {result.returncode}"
        raise ValueError(result.error or result.stderr_text.strip() or status)
    return result.stdout


type _FormReports = Mapping[str, tuple[Sequence[JsonValue] | None, str | None]]


def _form_reports(report_bytes: bytes, files: list[str]) -> _FormReports:
    document = load_json(report_bytes.decode("utf-8"))
    reports: dict[str, tuple[list[JsonValue] | None, str | None]] = {}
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


def _form_files[Row](
    context: CommentSource, files: list[str], command: list[str],
    parse: Callable[[_FormReports, Path, str], list[Row]],
) -> tuple[list[Row], list[ReadError]]:
    try:
        report = _form_batch(context, files, command)
        reports = _form_reports(report, files)
    except (OSError, ValueError, TypeError) as error:
        return [], [ReadError(path, f"cannot read {path}: {error}") for path in files]
    return read_files(context.root, files, partial(parse, reports))


_ELISP_SOURCE_ERROR = re.compile(
    r"line (?P<line>\d+) at .*?:\d+: Emacs Lisp source with a (?P<stage>preparation|reader) error"
)


def _source_read_error(path: str, error: str) -> SourceReadError:
    match = _ELISP_SOURCE_ERROR.search(error)
    if match is None:
        return SourceReadError(f"{path}: {error}")
    return SourceReadError(f"{path}: {error}", line=int(match["line"]), stage=match["stage"])


def _form_rows(reports: _FormReports, path: str) -> Sequence[JsonValue]:
    rows, error = reports[path]
    if error is not None:
        raise _source_read_error(path, error)
    assert rows is not None
    return rows


def measure_code_forms(root: Path, files: list[str]) -> dict[str, str]:
    """Compare source forms without layout, comments or documentation strings."""
    command = list_command(
        "(let ((qg-elisp-list--read-forms #'qg-elisp-list--code-forms)) (qg-elisp-list-report #'identity))",
    )
    reports = _form_reports(_run_reader(root, files, command, 30), files)
    forms = {}
    for path in files:
        form, = _form_rows(reports, path)
        forms[path] = json_field(form, str, f"{path}: Emacs code forms")
    return forms


def definitions(root: Path, files: list[str], budget: float) -> Iterator[tuple[str, str, str | None]]:
    """Read each Elisp definition's path, name and function stub without evaluating the files."""
    command = definitions_command()
    reports = _form_reports(_run_reader(root, files, command, budget), files)
    for path in files:
        for row in _form_rows(reports, path):
            match row:
                case [str() as name, str() | None as stub]:
                    yield path, name, stub
                case _:
                    raise ValueError(f"{path}: invalid Emacs definition row")


def _decode_lit(items: list[JsonValue], _source: str, invalid: str) -> FilePattern:
    if len(items) == 1 and isinstance(items[0], str):
        return FilePattern.literal(items[0])
    raise ValueError(invalid)


def _decode_atom(
    factory: Callable[[str], FilePattern], items: list[JsonValue], source: str, invalid: str,
) -> FilePattern:
    if items:
        raise ValueError(invalid)
    return factory(source)


def _decode_dirname(items: list[JsonValue], source: str, invalid: str) -> FilePattern:
    if len(items) != 1:
        raise ValueError(invalid)
    directory = _decode_path_expr(items[0], source, invalid).parent()
    return directory.join(FilePattern.literal(""))


def _decode_combine(
    combine: Callable[[FilePattern, FilePattern], FilePattern],
    items: list[JsonValue],
    source: str,
    invalid: str,
) -> FilePattern:
    if not items:
        raise ValueError(invalid)
    return reduce(combine, (_decode_path_expr(item, source, invalid) for item in items))


_FILE_READ = "file read"
_PATH_DECODERS: Mapping[str, Callable[[list[JsonValue], str, str], FilePattern]] = {
    "lit": _decode_lit,
    "file": partial(_decode_atom, FilePattern.literal),
    "unknown": partial(_decode_atom, lambda _source: FilePattern.unknown()),
    "dirname": _decode_dirname,
    "join": partial(_decode_combine, FilePattern.join),
    "concat": partial(_decode_combine, FilePattern.concat),
}


def _decode_path_expr(expr: JsonValue, source: str, invalid: str) -> FilePattern:
    match expr:
        case [str() as kind, *items] if (decoder := _PATH_DECODERS.get(kind)) is not None:
            return decoder(items, source, invalid)
    raise ValueError(invalid)


@dataclass(frozen=True)
class _SurfaceReading:
    paths: list[str]
    reports: _FormReports

    def _rows(self, *, reads: bool) -> Iterator[tuple[str, Sequence[JsonValue]]]:
        for path in self.paths:
            for row in _form_rows(self.reports, path):
                values = array(row, f"{path}: Emacs surface row")
                if (values[1:2] == [_FILE_READ]) == reads:
                    yield path, values

    def external(self) -> list[Surface]:
        """Locate literal process programs, file paths and alist format values."""
        surfaces: list[Surface] = []
        for path, row in self._rows(reads=False):
            invalid_row = f"{path}: invalid Emacs surface row"
            match row:
                case [int() as line, str() as role, (str() | None) as literal, vector] if (
                    type(line) is int and line > 0
                ):
                    arguments = None if vector is None else tuple(_elisp_text_list(vector, invalid_row))
                    surfaces.append(Surface(path, line, role, literal, arguments))
                case _:
                    raise ValueError(invalid_row)
        return surfaces

    def file_reads(self) -> list[FileRead]:
        """Locate each file input with the paths its operand can name."""
        found: list[FileRead] = []
        for path, row in self._rows(reads=True):
            invalid_row = f"{path}: invalid Emacs file read row"
            match row:
                case [int() as line, _, expr] if type(line) is int and line > 0:
                    found.append(_decode_path_expr(expr, path, invalid_row).at(path, line))
                case _:
                    raise ValueError(invalid_row)
        return found


def measure_surfaces(root: Path, paths: list[str]) -> _SurfaceReading:
    """Read the external surfaces and file inputs of positioned forms with batch Emacs."""
    CheckDeadline.mark("Emacs Lisp external surfaces")
    command = surface_owner_command()
    return _SurfaceReading(paths, _form_reports(_run_reader(root, paths, command, 30), paths))


def _elisp_names_file[Row](
    reports: Mapping[str, tuple[Sequence[Row] | None, str | None]], _source: Path, path: str,
) -> list[naming.Binding]:
    rows, error = reports[path]
    if error is not None:
        raise _source_read_error(path, error)
    assert rows is not None
    findings = []
    for value in rows:
        match array(value, "Emacs names row"):
            case [int() as line, str() as name, bool() as global_symbol]:
                findings.append(naming.Binding(path, line, name, global_symbol=global_symbol))
            case _:
                raise ValueError("invalid Emacs names row")
    return findings


def measure_names(
    context: CommentSource, files: list[str],
) -> tuple[list[naming.Binding], list[ReadError]]:
    """Measure global and local bindings from positioned forms in each selected source."""
    return _form_files(context, files, names_command(), _elisp_names_file)


def _elisp_texts_file(
    reports: _FormReports, _source: Path, path: str,
) -> list[embedded_programs.SourceText]:
    texts = []
    for value in _form_rows(reports, path):
        match value:
            case [int() as line, str() as text] if type(line) is int and line > 0:
                texts.append(embedded_programs.SourceText(path, line, text))
            case _:
                raise ValueError(f"{path}: invalid Emacs embedded program row")
    return texts


def _measure_embedded_programs(
    context: CommentSource, files: list[str],
) -> tuple[list[embedded_programs.SourceText], list[ReadError]]:
    """Read Emacs Lisp string literal texts with their source positions."""
    return _form_files(
        context, files, list_command("(qg-elisp-list--string-values-main)"), _elisp_texts_file,
    )


def _elisp_program_counts(values: Sequence[JsonValue], expected: int) -> list[int]:
    if len(values) != expected:
        raise ValueError(f"Emacs program parser returned {len(values)} counts for {expected} texts")
    counts: list[int] = []
    for value in values:
        if type(value) is not int or value < 0:
            raise ValueError("Emacs program parser count must be a non-negative integer")
        assert isinstance(value, int)
        counts.append(value)
    return counts


def _measure_program_definitions(
    context: CommentSource, texts: list[str],
) -> list[int]:
    """Count functions and classes when Emacs Lisp reads each text as a program."""
    if not texts:
        return []
    safe_texts = [text.encode("utf-8", "replace").decode("utf-8") for text in texts]
    with Scratch.directory(prefix="qg-elisp-programs-") as directory:
        manifest = RunState(Path(directory)).write_source_manifest(safe_texts, ensure_ascii=False)
        with Scratch.shared_answer():
            result = run(
                [*list_command("(qg-elisp-list--program-counts-main)"), str(manifest)],
                cwd=context.root,
                limits=RunLimits(budget_seconds=context.budget, capture_limit=None),
            )
    values = array(load_json(_reader_output(result).decode("utf-8")), "Emacs program counts")
    return _elisp_program_counts(values, len(texts))


EMBEDDED_PROGRAMS = embedded_programs.ProgramReaders(
    _measure_embedded_programs, _measure_program_definitions,
)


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
    return _form_files(
        context, files, swallowed_command("(qg-elisp-swallowed--main)"), _swallowed_file,
    )


def _form_lines(root: Path, files: list[str], form: str) -> dict[str, list[int]]:
    """Return the lines of the forms that one report of the shared form walker names per file."""
    command = swallowed_command(form)
    reports = _form_reports(_run_reader(root, files, command, CHECK_BUDGET_SECONDS), files)
    return {path: [row.line for row in _swallowed_file(reports, root, path)] for path in files}


_ELISP_EVAL_HINT = re.compile(rb"(?<![\w-])eval(?![\w-])")


def measure_dynamic_evaluations(root: Path, files: list[str]) -> list[DynamicEvaluation]:
    """Find the Emacs Lisp forms that evaluate data with eval."""
    candidates = [path for path in sorted(files) if _ELISP_EVAL_HINT.search((root / path).read_bytes())]
    if not candidates:
        return []
    lines = _form_lines(root, candidates, "(qg-elisp-swallowed--evaluations-main)")
    return [DynamicEvaluation(path, line, "eval") for path in candidates for line in sorted(lines[path])]


def measure_suppressions(root: Path, files: list[str]) -> Iterator[tuple[str, Suppressions]]:
    """Read the compiler and Checkdoc suppressions in forms, comments and file-local variables."""
    CheckDeadline.mark("Emacs Lisp lint suppressions")
    forms = _form_lines(root, files, "(qg-elisp-swallowed--warnings-main)")
    for report in _elisp_reports(root, files, CHECK_BUDGET_SECONDS):
        if isinstance(report, ReadError):
            raise GateError(report.text)
        lines: list[int] = []
        file_wide: list[tuple[int, str]] = []
        for line, text, _ in report.comments:
            for match in _ELISP_LINT_DIRECTIVE.finditer(text):
                if match[1] in _ELISP_DEFINITION_DIRECTIVES:
                    lines.append(line)
                else:
                    file_wide.append((line, match[1]))
        yield report.path, (sorted(lines + forms[report.path]), file_wide)


def _shim_file(
    reports: _FormReports, _source: Path, path: str,
) -> list[compat_shims.Finding | ReadError]:
    findings: list[compat_shims.Finding | ReadError] = []
    for row in _form_rows(reports, path):
        match row:
            case [int() as line, str() as alias, str() as target, str() as status]:
                finding = compat_shims.Finding(path, line, alias, target)
                if status == "internal":
                    findings.append(finding)
                elif status != "external":
                    findings.append(finding.unmeasured())
            case _:
                raise ValueError("invalid Emacs compatibility shim row")
    return findings


def measure_compat_shims(
    context: compat_shims.Source, files: list[str],
) -> tuple[list[compat_shims.Finding], list[ReadError]]:
    """Extract alias definitions and report target resolution failures with their locations."""
    rows, errors = _form_files(context, files, shims_command(), _shim_file)
    findings = []
    for row in rows:
        if isinstance(row, ReadError):
            errors.append(row)
        else:
            findings.append(row)
    return findings, errors


class _GraphField:
    """Shared field names in the Emacs graph reader protocol."""

    KIND = "kind"
    LINE = "line"
    NAME = "name"
    REASON = "reason"
    TARGET = "target"
    STAGE = "stage"


def _elisp__feature_key(record: Mapping[str, JsonValue]) -> bool:
    key = record.get("feature-key")
    return isinstance(key, list) and all(type(code) is int and 0 <= code < 2**22 for code in key)


def _valid_elisp_payload(record: Mapping[str, JsonValue], modules: set[str], *, single: bool) -> bool:
    match record:
        case {_GraphField.KIND: "call" | "definition", _GraphField.NAME: str()}:
            return True
        case {
            _GraphField.KIND: "require" | module_graph.PATH_LOAD,
            _GraphField.TARGET: str() as target,
        }:
            return target in modules
        case (
            {_GraphField.KIND: "outside", "form": "require" | "provide" | "load" | "load-file",
             "operand": str(), _GraphField.REASON: str(), "message": str()}
            | {_GraphField.KIND: "filename-lookup", "form": "require" | "load" | "load-file",
               _GraphField.NAME: str(), "operand": str(), "description": str(),
               "exact": bool(), "append": bool()}
            | {_GraphField.KIND: Edge.LAUNCH, "operand": str(),
               _GraphField.REASON: str(), "message": str()}
        ):
            return True
        case {
            _GraphField.KIND: "reader-error",
            "message": str(),
            _GraphField.STAGE: "preparation" | "reader",
        }:
            return single
        case (
            {_GraphField.KIND: "provider", "feature": str()} | {_GraphField.KIND: "binding"}
            | {_GraphField.KIND: "feature-lookup", "operand": str(), "description": str()}
        ):
            return _elisp__feature_key(record)
    return False


def _graph_elisp_records[Value](
    records: Value, path: str, modules: set[str],
) -> list[JsonObject]:
    if not isinstance(records, list):
        raise ValueError(f"{path}: expected a list of Emacs reader records")
    single = len(records) == 1
    rows = []
    for index, record in enumerate(records):
        match record:
            case dict() as row if (
                type(line := row.get(_GraphField.LINE)) is int and line > 0
                and _valid_elisp_payload(row, modules, single=single)
            ):
                rows.append(row)
            case _:
                raise ValueError(f"{path}: invalid Emacs reader record at index {index}")
    return rows


def _graph_elisp_report(report: Path, files: list[str], modules: set[str]) -> GraphRows:
    """Validate batch graph rows against the requested sources and module identities."""
    document = read_result(report, load_json)
    if not isinstance(document, dict) or document.keys() != set(files):
        raise ValueError("expected an Emacs reader report for each selected file")
    return {path: _graph_elisp_records(document[path], path, modules) for path in files}


def _read_graph_elisp(
    graph: GraphSource, files: list[str],
) -> GraphRows:
    try:
        with Scratch.directory(prefix="qg-module-graph-", dir=graph.evidence_dir) as directory:
            state = RunState(Path(directory))
            report = state.result
            manifest = state.write_source_manifest({"sources": files}, ensure_ascii=False)
            CheckDeadline.mark("Emacs module graph")
            command = graph_command()
            child = run([*command, str(manifest), str(report)], cwd=graph.root,
                        limits=RunLimits(budget_seconds=graph.budget))
            if not ExecutionOutcome.from_execution(child.execution).completed or child.returncode != 0:
                status = f"Emacs execution {child.execution}, exit code {child.returncode}"
                raise ValueError(child.error or child.stderr_text.strip() or status)
            extracted = _graph_elisp_report(report, files, set(graph.modules))
            return _bind_elisp(extracted, set(graph.modules))
    except (OSError, ValueError, RecursionError) as error:
        raise ValueError(f"cannot read Emacs Lisp module graph for {', '.join(files)}: {error}") from error


def _elisp_records(elisp: GraphRows, *kinds: str) -> Iterator[tuple[str, JsonObject]]:
    sources = sorted(elisp)
    return (
        (source, row) for kind in kinds for source in sources for row in elisp[source]
        if row[_GraphField.KIND] == kind
    )


def _text(row: Mapping[str, JsonValue], key: str) -> str:
    return json_field(row[key], str, key)


def _line(row: Mapping[str, JsonValue]) -> int:
    return json_field(row[_GraphField.LINE], int, _GraphField.LINE)


def _feature_key(row: Mapping[str, JsonValue]) -> tuple[int, ...]:
    """Normalize the feature name a reader row declares or looks up."""
    return tuple(json_field(code, int, "feature key") for code in array(row["feature-key"], "feature key"))


class _ElispFeatureEdge(NamedTuple):
    path: str
    form: str
    feature: tuple[int, ...]
    deferred: JsonValue


class _ElispFilenameEdge(NamedTuple):
    path: str
    form: str
    name: str
    exact: bool
    append: bool
    deferred: JsonValue


type _ElispEdge = _ElispFeatureEdge | _ElispFilenameEdge


def measure_outgoing_edges(root: Path, path: str) -> Iterator[_ElispEdge]:
    """Read literal dependency edges from an Emacs Lisp file for change cost."""
    with Scratch.directory(prefix="qg-change-elisp-") as directory:
        state = RunState(Path(directory))
        report = state.result
        manifest = state.write_source_manifest({"sources": [path]}, ensure_ascii=True)
        command = graph_command()
        child = run(
            [*command, str(manifest), str(report)],
            cwd=root,
            limits=RunLimits(budget_seconds=CHECK_BUDGET_SECONDS),
        )
        if (child.execution, child.returncode) != (ExecutionOutcome.COMPLETED, 0):
            raise GateError(child.error or child.stderr_text.strip() or f"Emacs reader: {child.execution}")
        rows = _graph_elisp_report(report, [path], set())
    yield from _elisp_edge_lookups(path, rows)


def _elisp_edge_lookups(path: str, rows: GraphRows) -> Iterator[_ElispEdge]:
    for row in rows[path]:
        deferred_value = row.get("deferred", False)
        assert isinstance(deferred_value, (str, int, float, type(None), list, dict))
        deferred: JsonValue = deferred_value
        match row:
            case {_GraphField.KIND: "feature-lookup"}:
                yield _ElispFeatureEdge(path, "require", _feature_key(row), deferred)
            case {_GraphField.KIND: "filename-lookup", "form": str() as form,
                  _GraphField.NAME: str() as name,
                  "exact": bool() as exact, "append": bool() as append}:
                yield _ElispFilenameEdge(path, form, name, exact, append, deferred)
            case {_GraphField.KIND: "reader-error" | "outside", "message": str() as reason} if (
                row.get("form") != "provide"
            ):
                raise ValueError(reason)




def _elisp_filename_candidates(row: Mapping[str, JsonValue], modules: set[str]) -> set[str]:
    name = _text(row, _GraphField.NAME)
    names = ((name, row["exact"]), (name + ".el", row["append"]))
    return {name for name, allowed in names if allowed and name in modules}


def _elisp_binding(
    row: Mapping[str, JsonValue], head: str, candidates: set[str], missing: str, ambiguous: str
) -> JsonObject:
    if len(candidates) == 1:
        deferred = row.get("deferred") is True
        if head == "require":
            kind = "deferred-require" if deferred else "require"
        else:
            kind = module_graph.DEFERRED_PATH_LOAD if deferred else module_graph.PATH_LOAD
        return {
            _GraphField.KIND: kind,
            _GraphField.LINE: row[_GraphField.LINE],
            _GraphField.TARGET: next(iter(candidates)),
        }
    reason = f'{row["description"]} {ambiguous if candidates else missing}'
    return {
        _GraphField.KIND: "outside", _GraphField.LINE: row[_GraphField.LINE],
        "form": head, "operand": row["operand"], "possible": sorted(candidates),
        _GraphField.REASON: reason, "message": f"{reason} and is outside the extractor",
    }


@dataclass(frozen=True)
class _ElispResolver:
    modules: set[str]
    providers: Mapping[tuple[int, ...], set[str]]

    def possible(self, row: Mapping[str, JsonValue]) -> set[str]:
        """Resolve the established part of an outside reference's operand."""
        form = _text(row, "form")
        names = row.get("names")
        files = (self.modules & set(json_field(name, str, "filename evidence")
                                   for name in array(names, "filename evidence"))
                 if names is not None else self.modules)
        if form != "require":
            return files
        if "feature-key" in row:
            return files & self.providers.get(_feature_key(row), set())
        return files & set().union(*self.providers.values())

    def lookup(self, row: JsonObject) -> JsonObject:
        match row[_GraphField.KIND]:
            case "feature-lookup":
                return _elisp_binding(
                    row, "require", self.providers.get(_feature_key(row), set()),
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


def _bind_elisp[Row](
    sources: Mapping[str, Sequence[Row]], modules: set[str],
) -> GraphRows:
    normalized: GraphRows = {
        path: _graph_elisp_records(rows, path, modules)
        for path, rows in sources.items()
    }
    providers: dict[tuple[int, ...], set[str]] = defaultdict(set)
    for path, row in _elisp_records(normalized, "provider", "binding"):
        providers[_feature_key(row)].add(path)
    resolver = _ElispResolver(modules, providers)
    return {
        path: [resolver.lookup(row) for row in rows if row[_GraphField.KIND] != "binding"]
        for path, rows in normalized.items()
    }


def _elisp_display_row(row: Mapping[str, JsonValue]) -> JsonObject:
    return {name: value for name, value in row.items() if name != "feature-key"}


def _elisp_reader_errors(elisp: GraphRows) -> list[ReaderRefusal]:
    return [
        ReaderRefusal(
            file=source, line=_line(row), kind=_text(row, _GraphField.KIND),
            stage=_text(row, _GraphField.STAGE), message=_text(row, "message"),
        )
        for source, row in _elisp_records(elisp, "reader-error")
    ]


def _elisp_function_sites(elisp: GraphRows, kind: str) -> list[FunctionSite]:
    return [
        FunctionSite(path, _line(row), _text(row, _GraphField.NAME))
        for path, row in _elisp_records(elisp, kind)
    ]


def _record_elisp_outside(elisp: GraphRows, evidence: DependencyEvidence) -> None:
    for source, row in _elisp_records(elisp, "outside", Edge.LAUNCH):
        kind = _text(row, _GraphField.KIND)
        if kind == Edge.LAUNCH:
            evidence.unresolved.append(unresolved(
                source, _line(row), _text(row, _GraphField.REASON), _text(row, "message"),
                reference=UnresolvedReference(
                    kind=Edge.LAUNCH, operand=_text(row, "operand"), possible_targets=(),
                ),
            ))
        elif _text(row, "form") != "provide":
            evidence.unresolved.append(unresolved(
                source,
                _line(row),
                _text(row, _GraphField.REASON),
                _text(row, "message"),
                reference=UnresolvedReference(
                    kind=_text(row, "form"), operand=_text(row, "operand"),
                    possible_targets=tuple(_elisp_text_list(array(row["possible"], "targets"), "target")),
                ),
            ))


def measure_edges(graph: GraphSource, sources: list[str], prepared: GraphRows | None) -> Iterator[Edge]:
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
    evidence.functions[SourceLanguage.LISP] = FunctionEvidence(
        calls=_elisp_function_sites(elisp, "call"), definitions=_elisp_function_sites(elisp, "definition"),
    )
    for source, row in _elisp_records(
        elisp, "require", "deferred-require", module_graph.PATH_LOAD, module_graph.DEFERRED_PATH_LOAD,
    ):
        yield Edge(source, _text(row, _GraphField.TARGET), _line(row), _text(row, _GraphField.KIND))


type _GeneralityRow = tuple[str, int, str, tuple[JsonValue, ...]]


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
        report_bytes = _form_batch(context, files, generality_command())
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
    tail_values = values[rest:]
    tail_keywords = keywords[rest:]
    if signature.keys:
        additional = _elisp_key_arguments(signature.keys, tail_values, tail_keywords)
        return None if additional is None else bound | additional
    if tail_values and not signature.accepts_rest:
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


def _parameter(value: JsonValue) -> _Parameter | None:
    if value is None:
        return None
    match value:
        case [str() as name, str() as mode, *keys]:
            return name, mode, *(json_field(key, str, "parameter keyword") for key in keys)
        case _:
            raise ValueError("invalid Emacs parameter")


def _optional_text(value: JsonValue) -> str | None:
    return None if value is None else json_field(value, str, "Emacs form value")


def _elisp_optional_texts(values: Sequence[JsonValue]) -> list[str | None]:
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
            match kind, arguments:
                case "subclass", [str() as name, list() as bases]:
                    events.subclass.append((path, line, name, _elisp_text_list(bases, kind)))
                case "computed", [list() as targets]:
                    events.computed.append((path, line, _elisp_text_list(targets, kind)))


def _elisp_text_list(value: JsonValue, label: str) -> list[str]:
    return [json_field(item, str, label) for item in array(value, label)]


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
    events: _GeneralityEvents, result: generality.Measurement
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
            info.collect(result)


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
    settings = sorted(set(context.settings_files) - set(files))
    reports = _generality_elisp_reports(context, [*files, *settings])
    reader = partial(_generality_elisp_file, reports)
    events, errors = read_files(context.root, files, reader)
    extra, settings_errors = read_files(context.root, settings, reader)
    result.errors.extend([*errors, *settings_errors])
    grouped = _elisp_group(events)
    evidence = _GeneralityElispData.from_events(grouped, _elisp_group(extra))
    _generality_elisp_calls(grouped, result)
    for path, line, name, default in grouped.custom:
        if evidence.unchanged(name, default):
            result.findings.append(generality.Finding(
                generality.Definition(path, line, name), "unchanged_defcustom",
            ))
    for path, line, family, name in grouped.abstraction:
        if evidence.implementations[family, name] == 1:
            result.findings.append(generality.Finding(
                generality.Definition(path, line, name), "single_implementation",
            ))
    result.findings.extend(_generality_elisp_tables(grouped, evidence))


def _elisp_variant_literals(sets: Sequence[JsonValue]) -> frozenset[str]:
    literals: set[str] = set()
    for group in sets:
        vocabulary = VariantShapes.vocabulary(
            _elisp_text_list(array(group, "variant set"), "variant literal"),
        )
        if len(vocabulary) > 1:
            literals.update(vocabulary)
    return frozenset(literals)


def _elisp_variant_entry(entry: JsonValue) -> tuple[str | None, str, tuple[str, ...]]:
    match entry:
        case [(str() | None) as field_name, str() as key, str() as name]:
            return field_name, key, (name,)
        case _:
            raise ValueError("invalid Emacs variant table entry")


def _elisp_variant_row(path: str, row: JsonValue, shapes: VariantShapes) -> None:
    match row:
        case [str() as name, int() as start, int() as end, list() as entries]:
            shapes.tables.append(
                VariantShapes.Table(path, name, start, end, tuple(map(_elisp_variant_entry, entries))),
            )
        case [int() as line, str() as name, str() as owner, bool() as called]:
            shapes.references.append(VariantShapes.Reference(path, line, (name,), owner, called=called))
        case [str() as name, (str() | None) as field_name]:
            shapes.lookups.add((path, (name,), field_name))
        case ["unmeasured", int() as line, str() as reason]:
            shapes.not_measured.add((path, line, reason))
        case _:
            raise ValueError(f"{path}: invalid Emacs variant row")


def _elisp_variant_shape(path: str, row: JsonValue, shapes: VariantShapes) -> None:
    match row:
        case [str() as name, str() as kind, int() as start, int() as end, list() as sets]:
            shapes.add_owner(
                Owner(path, name, start, end, _elisp_variant_literals(sets), table=kind == "table"),
            )
        case [int() as line, str() as literal, (str() | None) as callee]:
            shapes.add_use(path, line, literal, tuple(filter(None, [callee])))
        case [str() as name, list() as reads]:
            names = _elisp_text_list(reads, "table read")
            shapes.readers[path, name] = frozenset(zip(names))
        case _:
            _elisp_variant_row(path, row, shapes)


def measure_variant_shapes(
    root: Path, paths: list[str], fixed: Mapping[str, frozenset[str]],
) -> VariantShapes:
    """Read vocabularies and external literal uses with batch Emacs."""
    CheckDeadline.mark("Emacs Lisp variant shapes")
    positions = " ".join(f"({role} {' '.join(sorted(names))})" for role, names in fixed.items())
    form = (
        f"(progn (require 'qg-elisp-variant) "
        f"(setq qg-elisp-variant--fixed-positions '({positions})) (qg-variant--main))"
    )
    command = variant_command(form)
    reports = _form_reports(_run_reader(root, paths, command, 30), paths)
    shapes = VariantShapes()
    for path, (rows, error) in reports.items():
        if error is not None:
            raise _source_read_error(path, error)
        for row in rows or ():
            _elisp_variant_shape(path, row, shapes)
    return shapes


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


def _elisp_shape_tokens(value: JsonValue, label: str) -> tuple[str, ...]:
    match value:
        case list(items):
            return tuple(json_field(token, str, label) for token in items)
    raise ValueError(f"invalid Emacs {label}")


def _elisp_shape_function(path: str, row: JsonValue) -> NativeFunction:
    match row:
        case [
            str(name), int(start), int(end), int(cc), str(definition), list(tokens), forwarding,
            list(statement_rows),
        ]:
            shape = _elisp_shape_tokens(tokens, "shape token")
            statements = tuple(
                _elisp_shape_tokens(statement, "decision statement") for statement in statement_rows
            )
            match forwarding:
                case None:
                    wrapper = None
                case [str(callee), list(parameters), int(constants)]:
                    names = tuple(json_field(name, str, "forwarded parameter") for name in parameters)
                    wrapper = Wrapper(callee, names, constants)
                case _:
                    raise ValueError("invalid Emacs wrapper report")
            return NativeFunction(
                path, name, start, end, cc, definition, shape, wrapper,
                namespace=SourceLanguage.LISP.call_namespace,
                decision_statements=statements,
            )
    raise ValueError(f"{path}: invalid Emacs function shape report")


def _elisp_shape_site(path: str, functions: Sequence[NativeFunction], row: JsonValue) -> CallSite:
    match row:
        case [str(name), int(line), list(owners), bool(direct_callee)]:
            namespace = SourceLanguage.LISP.call_namespace
        case [str(name), int(line), list(owners), str(namespace), bool(direct_callee)]:
            pass
        case _:
            raise ValueError(f"{path}: invalid Emacs call or reference site")
    enclosing = tuple(functions[json_field(index, int, "owner")].identity for index in owners)
    return CallSite(name, name, path, line, next(iter(enclosing), None),
                    enclosing=enclosing, namespace=namespace, direct_callee=direct_callee)


def _elisp_shape_rows[Item](
    path: str, rows: Sequence[JsonValue], read: Callable[[str, JsonValue], Item],
) -> tuple[Item, ...]:
    return tuple(read(path, row) for row in rows)


def _elisp_suite_tests(sites: Iterable[CallSite], *, is_test: bool) -> frozenset[str]:
    if not is_test:
        return frozenset()
    return frozenset(
        site.name for site in sites
        if not site.enclosing and site.reaches(SourceLanguage.LISP.call_namespace)
    )


def _elisp_shape_index[Value](
    report: Value, suites: frozenset[str],
) -> tuple[str, FileIndex[FunctionShape]]:
    match array(report, "Emacs function shape reports"):
        case [str(path), list(rows), list(calls), list(values), None | "", list(references), list(strings)]:
            is_test = path in suites
            functions = tuple(distinguish(_elisp_shape_rows(path, rows, _elisp_shape_function)))
            parsed_calls = tuple(_elisp_shape_site(path, functions, row) for row in calls)
            parsed_references = tuple(_elisp_shape_site(path, functions, row) for row in references)
            index = FileIndex(
                functions,
                parsed_calls,
                _elisp_suite_tests((*parsed_calls, *parsed_references), is_test=is_test),
                is_test,
                strings=_elisp_shape_rows(path, strings, _elisp_shape_string),
                values=tuple(("", name) for name, _ in _elisp_shape_rows(path, values, _elisp_shape_string)),
                references=parsed_references,
            )
            return path, index
        case [str(path), _, _, _, str(error), _, _]:
            raise _source_read_error(path, error)
    raise ValueError("invalid Emacs function shape file report")


def _elisp_shape_string(path: str, row: JsonValue) -> tuple[str, int]:
    match row:
        case [str(value), int(line)]:
            return value, line
    raise ValueError(f"{path}: invalid Emacs string literal")


def measure_shape_facts(sources: ShapeSources) -> dict[str, FileIndex[FunctionShape]]:
    """Index function bodies, calls and values for the chosen revisions and test suites."""
    with Scratch.directory(prefix="qg-elisp-shape-") as temporary:
        directory = Path(temporary)
        entries = _elisp_shape_manifest(sources.root, sources.contents, directory)
        manifest = RunState(directory).write_source_manifest(
            {"sources": entries, "rules": list(DEFAULT_RULES.items())}, ensure_ascii=True,
        )
        CheckDeadline.mark("Emacs Lisp function shapes")
        command = shape_command()
        with Scratch.shared_answer():
            child = run(
                [*command, str(manifest)], cwd=sources.root,
                limits=RunLimits(budget_seconds=_ELISP_SHAPE_READER_BUDGET_SECONDS, capture_limit=None),
            )
    rows = array(load_json(_reader_output(child).decode("utf-8")), "Emacs function shape reports")
    indexes = dict(_elisp_shape_index(row, sources.suites) for row in rows)
    if len(indexes) != len(rows) or indexes.keys() != sources.contents.keys():
        files = ", ".join(sources.contents)
        raise ValueError(f"expected one Emacs function shape report per requested file: {files}")
    return indexes


class _ApiKind(StrEnum):
    DEFINITION = "definition"
    REFERENCE = "reference"
    QUOTED = "quoted"
    LAUNCH = "launch"


type _ApiDetail = str | int | None
type _ApiRow = tuple[str, str, int, str, str | None, tuple[_ApiDetail, ...]]


def _api_row[Value](path: str, row: Value) -> _ApiRow:
    invalid = f"{path}: invalid Emacs interface report row"
    match array(row, invalid):
        case [str() as kind, int() as line, str() as name, str() | None as doc, list() as detail]:
            words = tuple(item for item in detail if isinstance(item, str | int | None))
            if len(words) == len(detail):
                return path, kind, line, name, doc, words
    raise ValueError(invalid)


def _runs_hook(kind: str, detail: tuple[_ApiDetail, ...], runners: Mapping[str, int | None]) -> bool:
    match detail:
        case (str() as runner, int() as index) if kind == _ApiKind.QUOTED and runner in runners:
            count = runners[runner]
            return count is None or index < count
    return False


def _declares(
    detail: tuple[_ApiDetail, ...], name: str, declarations: InterfaceDeclarations, hooks: Set[str],
) -> bool:
    head, *marks = detail
    return (
        head in declarations.definers
        or bool(declarations.marks.intersection(marks))
        or (head in declarations.variable_definers and name in hooks)
    )


def _elisp_api_indexes(rows: list[_ApiRow]) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    owners: dict[str, set[str]] = defaultdict(set)
    referenced: dict[str, set[str]] = defaultdict(set)
    for path, kind, _, name, _, _ in rows:
        if kind == _ApiKind.REFERENCE:
            referenced[name].add(path)
        elif kind == _ApiKind.DEFINITION and name.startswith(PurePosixPath(path).stem + "--"):
            owners[name].add(path)
    return owners, referenced


def _elisp_interface_finding(row: _ApiRow, owners: dict[str, set[str]]) -> ApiFinding | None:
    path, kind, line, name, doc, _ = row
    if kind == _ApiKind.DEFINITION and placeholder_docstring(name, doc):
        return ApiFinding(
            path, line, name, "placeholder-docstring", "docstring only repeats the definition name",
        )
    if kind == _ApiKind.REFERENCE and (providers := owners.get(name)) and path not in providers:
        return ApiFinding(
            path, line, name, "cross-file-private", f"private to {', '.join(sorted(providers))}",
        )
    return None


def is_private_name(name: str) -> bool:
    """Recognize the double-hyphen separator that marks an Emacs Lisp name as internal."""
    return "--" in name


def _elisp_unused_public(
    row: _ApiRow, referenced: Mapping[str, Set[str]], consumed: Set[tuple[str, str]],
) -> ApiFinding | None:
    path, kind, line, name, _, _ = row
    if kind != _ApiKind.DEFINITION or is_private_name(name) or (path, name) in consumed:
        return None
    if not (referenced.get(name, frozenset()) - {path}):
        return ApiFinding(
            path, line, name, "unused-public",
            "no other production module uses it; use a private name",
        )
    return None


_API_READER_SECONDS = 900


@dataclass(frozen=True)
class _ApiReading:
    paths: list[str]
    reports: _FormReports

    def _rows(self) -> list[_ApiRow]:
        return [_api_row(path, row) for path in self.paths for row in _form_rows(self.reports, path)]

    def findings(self, selected: frozenset[str], consumed: Set[tuple[str, str]]) -> list[ApiFinding]:
        """Judge the definitions and references of the selected files."""
        rows = self._rows()
        owners, referenced = _elisp_api_indexes(rows)
        findings: list[ApiFinding] = []
        for row in rows:
            if row[0] not in selected:
                continue
            for finding in (
                _elisp_interface_finding(row, owners),
                _elisp_unused_public(row, referenced, consumed),
            ):
                if finding is not None:
                    findings.append(finding)
        return findings

    def interfaces(self, declarations: InterfaceDeclarations) -> frozenset[tuple[str, str]]:
        """Name the definitions of each file that declare an outside interface."""
        rows = self._rows()
        hooks = {
            name for _, kind, _, name, _, detail in rows
            if _runs_hook(kind, detail, declarations.hook_runners)
        }
        return frozenset(
            (path, name) for path, kind, _, name, _, detail in rows
            if kind == _ApiKind.DEFINITION and _declares(detail, name, declarations, hooks)
        )

    def launches(self, contracts: ContractLookup) -> list[Launch]:
        """Read the entries of each process call, with None where its form does not spell one."""
        launches: list[Launch] = []
        for path, kind, line, _, _, detail in self._rows():
            if kind == _ApiKind.LAUNCH:
                words = [word if isinstance(word, str) else None for word in detail]
                launches.extend(command_launches(path, line, words, contracts))
        return launches

    def references(self) -> list[frozenset[str]]:
        """Name what each file refers to; a file the reader refuses refers to COMPUTED."""
        return [
            frozenset({COMPUTED}) if self.reports[path][1] is not None else frozenset(
                name for _, kind, _, name, _, _ in (
                    _api_row(path, row) for row in _form_rows(self.reports, path)
                ) if kind == _ApiKind.REFERENCE
            )
            for path in self.paths
        ]


def measure_api(root: Path, paths: list[str]) -> _ApiReading:
    """Read positioned Lisp definitions and references in an isolated batch Emacs."""
    report = _run_reader(root, paths, api_command(), _API_READER_SECONDS)
    return _ApiReading(paths, _form_reports(report, paths))


def _elisp_mutant(source: bytes, line_starts: list[int], row: JsonValue) -> Mutation:
    match row:
        case [int(first), int(column), int(last), int(end_column), str(operator), str(replacement)]:
            if 0 < first <= last <= len(line_starts):
                start = line_starts[first - 1] + column
                end = line_starts[last - 1] + end_column
                if 0 <= start < end <= len(source):
                    return Mutation.of_source(source, start, end, operator, replacement)
    raise ValueError("invalid Emacs mutation span")


def measure_mutants(function: FunctionShape, source: bytes) -> Mutants:
    """Exchange UTF-8 source locations and replacement text with the batch Emacs reader."""
    with Scratch.directory(prefix="qg-elisp-mutation-") as temporary:
        directory = Path(temporary)
        entries = _elisp_shape_manifest(directory, {function.path: source}, directory)
        manifest = RunState(directory).write_source_manifest(
            {"sources": entries, "rules": list(DEFAULT_RULES.items())}, ensure_ascii=True,
        )
        command = mutation_command()
        child = run(
            [*command, function.name, str(function.start_line), str(manifest)], cwd=directory,
            limits=RunLimits(budget_seconds=_ELISP_MUTATION_READER_BUDGET_SECONDS, capture_limit=None),
        )
    if ExecutionOutcome.from_execution(child.execution).error:
        raise UnsupportedError(f"{function.path}: {child.error or child.execution}")
    try:
        report = load_json(_reader_output(child).decode("utf-8"))
    except ValueError as error:
        raise _source_read_error(function.path, str(error)) from error
    if report is None:
        raise ValueError(f"{function.path}:{function.start_line}: cannot locate definition {function.name}")
    assert isinstance(function, NativeFunction)
    return _elisp_mutants(array(report, "Emacs mutation spans"), source, function.occurrence)


def _elisp_mutants(rows: Sequence[JsonValue], source: bytes, occurrence: int) -> Mutants:
    """Separate the edit that marks the function entry from the mutants that follow it."""
    line_starts = [3 if source.startswith(b"\xef\xbb\xbf") else 0]
    line_starts.extend(match.end() for match in re.finditer(b"\n", source))
    bodies: list[list[Mutation]] = []
    try:
        for row in rows:
            edit = _elisp_mutant(source, line_starts, row)
            if edit.operator == "reach":
                bodies.append([])
            bodies[-1].append(edit)
        entry, *changes = bodies[occurrence]
    except IndexError as error:
        raise ValueError(f"missing Emacs mutation entry {occurrence + 1}") from error
    return Mutants(changes, reach=partial(_elisp_entry_probe, entry=entry, source=source))


def _elisp_entry_probe(marker: Path, *, entry: Mutation, source: bytes) -> Mutation:
    """Record a call before the first evaluated form and leave the definition as it is."""
    record = f"(write-region \"reached\" nil {lisp_string(str(marker))} nil 'silent)"
    return Mutation.of_source(source, entry.start, entry.end, entry.operator, f"{record} {entry.replacement}")
