"""Measure Emacs Lisp comments, swallowed errors, and module dependencies."""
from __future__ import annotations

import json
import subprocess
from collections import Counter, defaultdict
from collections.abc import Iterator
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from . import compat_shims, domain_model, elisp_batch, swallowed_errors
from . import names as naming
from . import speculative_generality as generality
from .comments import CommentSource, Finding, ReadError, _allowed, _shebang_words, read_files
from .json_input import load_json
from .languages import Owner, VariantShapes, has_letter
from .module_graph import Edge, GraphSource, _unresolved
from .runner import execution_outcome, mark_step, run


_ELISP_SCAN = r"""
(progn
  (require 'json)
""" + elisp_batch.READ_MANIFEST + r"""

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
            (while (not (eobp))
              (read (current-buffer))
              (skip-chars-forward " \t\r\n\f"))
            (vector rows last first-code
                    (and commentary (line-number-at-pos commentary))
                    (and code (line-number-at-pos code)) shebang))))))

  (let ((results (mapcar
                  (lambda (path)
                    (condition-case failure
                        (vector path (qg-comments-file path) nil)
                      (error (vector path nil (error-message-string failure)))))
                  (qg-reader-manifest))))
    (princ (json-encode (vconcat results)))))
"""


def _elisp_sections(
    physical_lines: dict[int, str], first_code: int, commentary: int | None, code: int | None,
) -> dict[str, int]:
    if commentary is None or commentary >= first_code:
        return {}
    if not _allowed("commentary", physical_lines.get(commentary, "")):
        return {}
    sections = {"commentary": commentary}
    if code is not None and commentary < code:
        sections["code"] = code
    return sections


def _elisp_exempt_lines(rows: list, name: str, positions: list, emacs_script: bool) -> set[int]:
    last, first_code, commentary, code = positions
    physical_lines = {line: physical for line, _, physical in rows}
    eligible = {"header": 2 if emacs_script else 1, "footer": last}
    eligible.update(_elisp_sections(physical_lines, first_code, commentary, code))
    return {
        line for kind, line in eligible.items()
        if _allowed(kind, physical_lines.get(line, ""), name)
    }


def _elisp_reports(root: Path, files: list[str], emacs: str, budget: int) -> list:
    with TemporaryDirectory(prefix="qg-comments-") as temporary:
        manifest = Path(temporary) / "files.json"
        manifest.write_text(json.dumps(files, ensure_ascii=False), encoding="utf-8")
        command = [*elisp_batch.batch_command(emacs, Path("lisp-mnt"), _ELISP_SCAN), str(manifest)]
        result = subprocess.run(command, cwd=root, timeout=budget, capture_output=True, check=True)
    return json.loads(result.stdout)


def _emacs_script(shebang: str) -> bool:
    words = _shebang_words(shebang)
    if not words:
        return False
    interpreter, *arguments = words
    name = Path(interpreter).name
    if name == "env":
        return bool(arguments) and Path(arguments[0]).name == "emacs"
    return name == "emacs"


def _elisp_rows(path: str, report: list) -> list[Finding]:
    rows, *positions, shebang = report
    emacs_script = _emacs_script(shebang or "")
    exempt = _elisp_exempt_lines(rows, Path(path).name, positions, emacs_script)
    findings = [Finding.from_text(path, line, text) for line, text, _ in rows if line not in exempt]
    if shebang and not emacs_script:
        findings.insert(0, Finding.from_text(path, 1, shebang.removeprefix("\ufeff")))
    return findings


def _elisp_findings(
    root: Path, files: list[str], emacs: str, budget: int,
) -> tuple[list[Finding], list[ReadError]]:
    try:
        reports = _elisp_reports(root, files, emacs, budget)
    except (OSError, subprocess.SubprocessError, ValueError) as error:
        return [], [ReadError(path, f"cannot read {path}: {error}") for path in files]

    findings, errors = [], []
    for path, report, error in reports:
        if error is None:
            findings.extend(_elisp_rows(path, report))
        else:
            errors.append(ReadError(path, f"cannot read {path}: {error}"))
    return findings, errors


def measure_comments(context: CommentSource, files: list[str]) -> tuple[list[Finding], list[ReadError]]:
    return _elisp_findings(context.root, files, context.emacs, context.budget)


_ELISP_HELPERS = Path(__file__).with_name("elisp")


def _form_batch(context: CommentSource, files: list[str], helper: Path | None, form: str) -> bytes:
    with TemporaryDirectory(prefix="qg-elisp-reader-") as directory:
        manifest = Path(directory) / "files.json"
        manifest.write_text(json.dumps(files, ensure_ascii=False), encoding="utf-8")
        command = elisp_batch.batch_command(context.emacs, helper, form)
        result = run([*command, str(manifest)], cwd=context.root,
                     budget_seconds=context.budget, capture_limit=None)
    if not execution_outcome(result.execution).completed or result.returncode != 0:
        status = f"Emacs execution {result.execution}, exit code {result.returncode}"
        raise ValueError(result.error or result.stderr_text.strip() or status)
    return result.stdout


def _form_reports(report_bytes: bytes, files: list[str]) -> dict[str, tuple]:
    reports = {path: (rows, error) for path, rows, error in json.loads(report_bytes)}
    if reports.keys() != set(files):
        raise ValueError("expected an Emacs reader report for each selected file")
    return reports


def _elisp_names_file(reports: dict[str, tuple], _source: Path, path: str) -> list[naming.Binding]:
    rows, error = reports[path]
    if error is not None:
        raise ValueError(error)
    return [naming.Binding(path, line, name, global_symbol) for line, name, global_symbol in rows]


def measure_names(
    context: CommentSource, files: list[str],
) -> tuple[list[naming.Binding], list[ReadError]]:
    try:
        report = _form_batch(context, files, None, elisp_batch.NAMES_READER)
        reports = _form_reports(report, files)
    except (OSError, ValueError, TypeError) as error:
        return [], [ReadError(path, f"cannot read {path}: {error}") for path in files]
    return read_files(context.root, files, partial(_elisp_names_file, reports))


def _swallowed_file(reports: dict[str, tuple], _source: Path, path: str) -> list[swallowed_errors.Finding]:
    rows, error = reports[path]
    if error is not None:
        raise ValueError(error)
    return [
        swallowed_errors.Finding(path, line, "lisp", construct, signature)
        for line, construct, signature in rows
    ]


def measure_swallowed_errors(
    context: CommentSource, files: list[str],
) -> tuple[list[swallowed_errors.Finding], list[ReadError]]:
    try:
        report_bytes = _form_batch(
            context, files, _ELISP_HELPERS / "qg-elisp-swallowed.el", "(qg-elisp-swallowed-main)",
        )
        reports = _form_reports(report_bytes, files)
    except (OSError, ValueError, TypeError) as error:
        return [], [ReadError(path, f"cannot read {path}: {error}") for path in files]
    return read_files(context.root, files, partial(_swallowed_file, reports))


def _elisp_shim_file(
    reports: dict[str, tuple], _source: Path, path: str,
) -> list[tuple[compat_shims.Finding, str]]:
    rows, error = reports[path]
    if error is not None:
        raise ValueError(error)
    return [(compat_shims.Finding(path, line, alias, target), status)
            for line, alias, target, status in rows]


def measure_compat_shims(
    context: compat_shims.Source, files: list[str],
) -> tuple[list[compat_shims.Finding], list[ReadError]]:
    try:
        report_bytes = _form_batch(
            context, files, _ELISP_HELPERS / "qg-elisp-shims.el", "(qg-elisp-shims-main)",
        )
        reports = _form_reports(report_bytes, files)
    except (OSError, ValueError, TypeError) as error:
        return [], [ReadError(path, f"cannot read {path}: {error}") for path in files]
    rows, errors = read_files(context.root, files, partial(_elisp_shim_file, reports))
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


def _elisp_feature_key(record: dict) -> bool:
    key = record.get("feature-key")
    return isinstance(key, list) and all(type(code) is int and 0 <= code < 2**22 for code in key)


def _valid_elisp_payload(record: dict, modules: set[str], *, single: bool) -> bool:
    match record:
        case {"kind": "require" | "path-load", "target": str() as target}:
            return target in modules
        case (
            {"kind": "outside", "form": "require" | "provide" | "load" | "load-file",
             "operand": str(), "reason": str(), "message": str()}
            | {"kind": "filename-lookup", "form": "require" | "load" | "load-file", "name": str(),
               "operand": str(), "description": str(), "exact": bool(), "append": bool()}
        ):
            return True
        case {"kind": "reader-error", "message": str(), "stage": "preparation" | "reader"}:
            return single
        case (
            {"kind": "provider", "feature": str()} | {"kind": "binding"}
            | {"kind": "feature-lookup", "operand": str(), "description": str()}
        ):
            return _elisp_feature_key(record)
    return False


def _graph_elisp_records(records: Any, path: str, modules: set[str]) -> list[dict]:
    if not isinstance(records, list):
        raise ValueError(f"{path}: expected a list of Emacs reader records")
    single = len(records) == 1
    for index, record in enumerate(records):
        match record:
            case {"line": int() as line} if (
                type(line) is int and line > 0 and _valid_elisp_payload(record, modules, single=single)
            ):
                continue
        raise ValueError(f"{path}: invalid Emacs reader record at index {index}")
    return records


def _graph_elisp_report(report: Path, files: list[str], modules: set[str]) -> dict[str, list[dict]]:
    document = load_json(report.read_text(encoding="utf-8"))
    if not isinstance(document, dict) or document.keys() != set(files):
        raise ValueError("expected an Emacs reader report for each selected file")
    return {path: _graph_elisp_records(document[path], path, modules) for path in files}


def _read_graph_elisp(
    graph: GraphSource, files: list[str],
) -> dict[str, list[dict]]:
    try:
        with TemporaryDirectory(prefix="qg-module-graph-", dir=graph.evidence_dir) as directory:
            manifest = Path(directory) / "files.json"
            report = Path(directory) / "result.json"
            inputs = {"sources": files}
            manifest.write_text(json.dumps(inputs, ensure_ascii=False), encoding="utf-8")
            mark_step("Emacs module graph")
            command = elisp_batch.batch_command("emacs", None, elisp_batch.MODULE_GRAPH_READER)
            child = run([*command, str(manifest), str(report)], cwd=graph.root,
                        budget_seconds=graph.budget)
            if not execution_outcome(child.execution).completed or child.returncode != 0:
                status = f"Emacs execution {child.execution}, exit code {child.returncode}"
                raise ValueError(child.error or child.stderr_text.strip() or status)
            extracted = _graph_elisp_report(report, files, set(graph.modules))
            return bind_elisp(extracted, set(graph.modules))
    except (OSError, ValueError, RecursionError) as error:
        raise ValueError(f"cannot read Emacs Lisp module graph for {', '.join(files)}: {error}") from error


def _elisp_records(elisp: dict[str, list[dict]], *kinds: str) -> Iterator[tuple[str, dict]]:
    sources = sorted(elisp)
    return (
        (source, row) for kind in kinds for source in sources for row in elisp[source] if row["kind"] == kind
    )


def _elisp_filename_candidates(row: dict, modules: set[str]) -> set[str]:
    names = ((row["name"], row["exact"]), (row["name"] + ".el", row["append"]))
    return {name for name, allowed in names if allowed and name in modules}


def _elisp_binding(row: dict, head: str, candidates: set[str], missing: str, ambiguous: str) -> dict:
    if len(candidates) == 1:
        kind = "path-load"
        if head == "require":
            kind = "deferred-require" if row.get("deferred") is True else "require"
        return {"kind": kind, "line": row["line"], "target": next(iter(candidates))}
    reason = f'{row["description"]} {ambiguous if candidates else missing}'
    return {
        "kind": "outside", "line": row["line"], "form": head, "operand": row["operand"],
        "reason": reason, "message": f"{reason} and is outside the extractor",
    }


def _elisp_lookup(row: dict, modules: set[str], providers: dict[tuple[int, ...], set[str]]) -> dict:
    if row["kind"] == "feature-lookup":
        return _elisp_binding(
            row, "require", providers.get(tuple(row["feature-key"]), set()),
            "has no measured provider", "has multiple measured providers",
        )
    if row["kind"] == "filename-lookup":
        return _elisp_binding(
            row, row["form"], _elisp_filename_candidates(row, modules),
            "has no measured target", "matches multiple measured files",
        )
    return _elisp_display_row(row)


def _elisp_providers(sources: dict[str, list[dict]]) -> dict[tuple[int, ...], set[str]]:
    providers: dict[tuple[int, ...], set[str]] = defaultdict(set)
    for path, rows in sources.items():
        for row in rows:
            if row["kind"] in {"provider", "binding"}:
                providers[tuple(row["feature-key"])].add(path)
    return providers


def bind_elisp(sources: dict[str, list[dict]], modules: set[str]) -> dict[str, list[dict]]:
    providers = _elisp_providers(sources)
    return {
        path: [_elisp_lookup(row, modules, providers) for row in rows if row["kind"] != "binding"]
        for path, rows in sources.items()
    }


def _elisp_display_row(row: dict) -> dict:
    return {name: value for name, value in row.items() if name != "feature-key"}


def elisp_reader_errors(elisp: dict[str, list[dict]]) -> list[dict]:
    return [
        {"file": source, **{key: row[key] for key in ("line", "kind", "stage", "message")}}
        for source, row in _elisp_records(elisp, "reader-error")
    ]


def measure_edges(graph: GraphSource, sources: list[str], prepared: dict | None) -> Iterator[Edge]:
    if not sources:
        return
    elisp = _read_graph_elisp(graph, sources) if prepared is None else prepared
    evidence = graph.evidence
    evidence.reader_refusals.extend(elisp_reader_errors(elisp))
    for source, row in _elisp_records(elisp, "outside"):
        evidence.unresolved.append(
            _unresolved(source, row["line"], row["form"], row["operand"], row["reason"], row["message"]),
        )
    evidence.providers.extend(
        {"file": source, "line": row["line"], "feature": row["feature"]}
        for source, row in _elisp_records(elisp, "provider")
    )
    for source, row in _elisp_records(elisp, "require", "deferred-require", "path-load"):
        yield Edge(source, row["target"], row["line"], row["kind"])


def _generality_elisp_file(reports: dict[str, tuple], _source: Path, path: str) -> list[tuple]:
    rows, error = reports[path]
    if error is not None:
        raise ValueError(error)
    return [(path, *row) for row in rows]


def _generality_elisp_reports(context: CommentSource, files: list[str]) -> dict[str, tuple]:
    try:
        report_bytes = _form_batch(
            context, files, _ELISP_HELPERS / "qg-elisp-generality.el", "(qg-elisp-generality-main)",
        )
        return _form_reports(report_bytes, files)
    except (OSError, ValueError, TypeError) as error:
        return dict.fromkeys(files, ((), str(error)))


def measure_domain_model(
    context: CommentSource, files: list[str],
) -> tuple[list[domain_model.Signature], list[ReadError]]:
    reports = _generality_elisp_reports(context, files)
    events, errors = read_files(context.root, files, partial(_generality_elisp_file, reports))
    functions = _elisp_group(events)["function"]
    return [
        domain_model.Signature(
            domain_model.Function(path, line, name),
            tuple(param[0] for param in parameters if param and param[1] != "&aux"),
        )
        for path, line, name, parameters in functions
    ], errors


def _elisp_key_arguments(names: dict, values: list, keywords: list) -> dict | None:
    if len(values) % 2 or None in keywords[::2]:
        return None
    bound = {}
    for keyword, value in zip(keywords[::2], values[1::2], strict=True):
        if keyword in names:
            bound.setdefault(names[keyword], value)
    return bound


def _elisp_key_names(parameters: list) -> dict:
    return {key: name for name, mode, *keys in parameters if mode == "&key"
            for key in (keys or [f":{name}"])}


_ELISP_REQUIRED_MODE = "required"
_ELISP_PARAMETER_DEFAULTS = {_ELISP_REQUIRED_MODE: False, "&optional": True, "&key": True}
_ELISP_POSITIONAL_MODES = frozenset(_ELISP_PARAMETER_DEFAULTS) - {"&key"}


def _elisp_arguments(parameters: list, values: list, keywords: list) -> dict | None:
    if None in parameters:
        return None
    positional = [name for name, mode, *_ in parameters if mode in _ELISP_POSITIONAL_MODES]
    required = sum(param[1] == _ELISP_REQUIRED_MODE for param in parameters)
    if len(values) < required:
        return None
    bound = dict(zip(positional, values, strict=False))
    rest = len(positional)
    return _elisp_bind_tail(parameters, values[rest:], keywords[rest:], bound)


def _elisp_bind_tail(parameters: list, values: list, keywords: list, bound: dict) -> dict | None:
    keys = _elisp_key_names(parameters)
    if keys:
        additional = _elisp_key_arguments(keys, values, keywords)
        return None if additional is None else bound | additional
    if values and not any(param[1] in ("&rest", "&body") for param in parameters):
        return None
    return bound


def _generality_elisp_functions(events: list) -> dict:
    functions = defaultdict(list)
    for path, line, name, parameters in events:
        defaults = {param[0]: _ELISP_PARAMETER_DEFAULTS[param[1]] for param in parameters
                    if param and param[1] in _ELISP_PARAMETER_DEFAULTS}
        info = generality.Calls(generality.Definition(path, line, name), defaults)
        functions[name].append((info, parameters))
    return functions


def _generality_elisp_bind(events: list, functions: dict) -> None:
    for _path, _line, name, values, keywords in events:
        definitions = functions.get(name, ())
        for info, parameters in definitions:
            bound = _elisp_arguments(parameters, values, keywords) if len(definitions) == 1 else None
            if bound is None:
                info.unresolved = "unresolved argument binding"
            else:
                info.arguments.append(bound)


def _generality_elisp_computed(events: list, functions: dict, result: generality.Measurement) -> None:
    for path, line, names in events:
        targets = functions.keys() & set(names)
        if not targets:
            result.unavailable(generality.Definition(path, line, "<call>"), "computed call target")
        for target in targets:
            for info, _ in functions[target]:
                info.unresolved = "computed call target"


def _generality_elisp_calls(events: dict, policy: generality.Policy, result: generality.Measurement) -> None:
    functions = _generality_elisp_functions(events["function"])
    _generality_elisp_bind(events["call"], functions)
    for _path, _line, name in events["unpacked"]:
        for info, _ in functions.get(name, ()):
            info.unresolved = "unpacked arguments"
    _generality_elisp_computed(events["computed"], functions, result)
    for definitions in functions.values():
        for info, _ in definitions:
            info.collect(policy, result)


def _elisp_group(rows: list) -> defaultdict[str, list]:
    events = defaultdict(list)
    for path, line, kind, *fields in rows:
        events[kind].append((path, line, *fields))
    return events


@dataclass
class _GeneralityElispData:
    writes: dict
    bindings: Counter
    lookups: set
    implementations: Counter

    @classmethod
    def from_events(cls, events: dict, settings: dict):
        writes = defaultdict(set)
        for _path, _line, name, value in (*events["write"], *settings["write"]):
            writes[name].add(value)
        bindings = Counter(name for _path, _line, name, _kind in events["binding"])
        lookups = {(name, kind) for _path, _line, name, kind in events["lookup"]}
        return cls(writes, bindings, lookups, _elisp_implementation_counts(events))

    def unchanged(self, name: str, default: str | None) -> bool:
        return self.writes[name] <= ({default} if default is not None else set())

    def singleton(self, name: str, table: str) -> bool:
        return (name, table) in self.lookups and self.bindings[name] == 1


def _elisp_implementation_counts(events: dict) -> Counter:
    methods = {(name, signature) for _path, _line, name, signature in events["method"]}
    implementations = Counter(("generic", name) for name, _signature in methods)
    for _path, _line, name, bases in events["subclass"]:
        implementations.update(("class", base) for base in set(bases) - {name})
    return implementations


def _generality_elisp_data(events: dict, evidence: _GeneralityElispData) -> Iterator[generality.Finding]:
    for path, line, name, default in events["custom"]:
        if evidence.unchanged(name, default):
            yield generality.Finding(generality.Definition(path, line, name), "unchanged_defcustom")
    for path, line, family, name in events["abstraction"]:
        if evidence.implementations[family, name] == 1:
            yield generality.Finding(generality.Definition(path, line, name), "single_implementation")


def _generality_elisp_tables(events: dict, evidence: _GeneralityElispData) -> Iterator[generality.Finding]:
    tables = {generality.Definition(path, line, name) for path, line, name in events["literal_lookup"]}
    for path, line, name, table in events["binding"]:
        if evidence.singleton(name, table):
            tables.add(generality.Definition(path, line, name))
    for definition in tables:
        yield generality.Finding(definition, "single_entry_dispatch")


def measure_speculative_generality(
    context: generality.Source, files: list[str], result: generality.Measurement,
) -> None:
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


def _elisp_variant_literals(sets: list[list[str]]) -> frozenset[str]:
    vocabularies = (set(filter(has_letter, values)) for values in sets)
    return frozenset().union(*(words for words in vocabularies if len(words) > 1))


def _elisp_variant_owners(path: str, rows: list) -> Iterator[Owner]:
    for name, kind, start, end, sets in rows:
        literals = _elisp_variant_literals(sets)
        if literals:
            yield Owner(path, name, kind, start, end, literals)


def measure_variant_shapes(root: Path, paths: list[str]) -> VariantShapes:
    with TemporaryDirectory(prefix="qg-elisp-variants-") as directory:
        manifest = Path(directory) / "files.json"
        manifest.write_text(json.dumps(paths), encoding="utf-8")
        mark_step("Emacs Lisp variant shapes")
        command = elisp_batch.batch_command("emacs", None, elisp_batch.VARIANT_READER)
        child = run([*command, str(manifest)], cwd=root, budget_seconds=30, capture_limit=None)
    if (child.execution, child.returncode) != ("completed", 0):
        raise ValueError(child.error or child.stderr_text.strip() or f"Emacs reader: {child.execution}")
    owners = []
    for path, rows, error in json.loads(child.stdout):
        if error:
            raise ValueError(f"{path}: {error}")
        owners.extend(_elisp_variant_owners(path, rows))
    return VariantShapes(owners)
