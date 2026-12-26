"""Exercise the Emacs Lisp readers on the same set of binding forms."""
from __future__ import annotations

import inspect
import json
import re
import subprocess
from collections.abc import Callable, Iterable
from functools import partial
from unittest import mock

from support import FixtureCase

from quality_gate import compat_shims, elisp_crap, elisp_lang, elisp_lint, speculative_generality
from quality_gate import adapters
from quality_gate.api_contract import ApiFinding
from quality_gate.api_shape import ApiSources
from quality_gate.comments import CommentSource, ReadError
from quality_gate.elisp_rules import DEFAULT_RULES
from quality_gate.graph_evidence import DependencyEvidence, GraphSource, SourceReadError
from quality_gate.files import SourceLanguage
from quality_gate.languages import Languages, NativeFunction, ShapeSources, VariantShapes
from quality_gate.lint import LintSpec
from quality_gate.policy import GateError, UnsupportedError
from quality_gate.runner import RunLimits, RunResult, read_child, run

__all__ = ()


BINDINGS = """\
;;; bindings.el --- Exercise binding forms  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Reader fixture.
;;; Code:
(require 'cl-lib)
(require 'env)

(defvar bindings-value nil "A value for dynamic binding.")

(defun bindings-sample (cell)
  "Read CELL from several binding forms."
  (let ((first (car cell)))
    (let* ((second (cdr cell)) (pair (cons first second)))
      (with-environment-variables (("GIT_OPTIONAL_LOCKS" "0"))
        (pcase-let ((`(,left . ,right) pair))
          (cl-letf (((car cell) left))
            (dlet ((bindings-value right))
              (if left (list cell bindings-value) right))))))))

(provide 'bindings)
;;; bindings.el ends here
"""


_READER_SOURCE = """\
;;; source.el --- Reader fixture  -*- lexical-binding: t; -*-
;;; Commentary:
;;; Fixture source.
;;; Code:
(require 'fixture)
(provide 'source)
(defvar source-value nil "A value.")
(defun source-sample (input)
  "Read INPUT for the fixture."
  (let ((quoted '(source-quoted (source-nested))))
    (source-called
     quoted
     input
     "source-string"
     'source-symbol
     (if input 'source-then 'source-else))))
'(defun source-quoted-definition () '(source-data))
(defun source-other (input)
  "Decide INPUT."
  (if (< input 10)
      (source-called 1)
    '(list
      (< quoted-input 10)
      4)))
(defun source-dispatch (input)
  "Dispatch INPUT."
  (cond ((equal input "alpha") (source-called 1))
        ((equal input "beta") (source-called 2))))
'(ignore-errors (source-quoted-failure))
(ignore-errors (source-raised))
'(defalias 'source-quoted-alias 'source-target)
(defun source-target () "Return nil." nil)
(defalias 'source-alias #'source-target)
'(call-process "quoted-command" nil nil nil "quoted-argument")
(call-process "executed-command" nil nil nil "executed-argument")
'(getenv "QUOTED_ENV")
(getenv "EXECUTED_ENV")
'(require 'quoted-feature)
'(source-called 9)
(source-called 3)
;; source-comment
(with-temp-file MARKER (insert "ran"))
;;; source.el ends here
"""


_SHAPES = {
    "dotted": "(defun dotted-sample (value) (when value (work . tail)) (cond (value . tail)))",
    "symbol": "(defun symbol-sample (value) (let bindings value) (condition-case nil value handler))",
    "shared": "(defun shared-sample () '(#1=(a b) #1#))",
    "character": "(progn (defun character-sample () (list ?\" ?) ?()) (provide 'character))",
    "deep": f"(defun deep-sample (value) {'(list ' * 250}1{')' * 250})",
    "long": f"(defun long-sample (value) (list{' value' * 900}))",
}


_NO_DETECTOR_PROBE = """\
import json
import sys
import time
from pathlib import Path

time.monotonic = lambda: 0.0
sys.path.insert(0, sys.argv[1])
from quality_gate import compat_shims, elisp_crap, elisp_facts, elisp_lang, elisp_lint
from quality_gate.comments import CommentSource
from quality_gate.elisp_rules import DEFAULT_RULES
from quality_gate.graph_evidence import DependencyEvidence, GraphSource, SourceReadError
from quality_gate.files import SourceLanguage
from quality_gate.languages import Languages, ShapeSources
from quality_gate.lint import LintSpec
from quality_gate.runner import RunLimits, run

root = Path(sys.argv[2])
marker = Path(sys.argv[3])
fixed_positions = json.loads(sys.argv[4])
path = "source.el"
files = [path, "fixture.el"]
result = {}
failed = []
evaluated = []


def capture(name, reader):
    try:
        result[name] = reader()
    except Exception as error:
        failed.append(f"{name}: {type(error).__name__}: {error}")
    if marker.exists():
        evaluated.append(name)
        marker.unlink()


source = CommentSource(root, float, 30)
shims = compat_shims.Source(root, float, 30, ())


def observations(measurement, describe):
    rows, errors = measurement
    return {"rows": [describe(row) for row in rows], "errors": [error.text for error in errors]}


capture("comments", lambda: observations(
    elisp_lang.measure_comments(source, [path]), lambda row: [row.path, row.line, row.text],
))
capture("names", lambda: observations(
    elisp_lang.measure_names(source, files),
    lambda row: [row.path, row.line, row.name, row.global_symbol],
))
capture("definitions", lambda: {
    "rows": [[item[0], item[1], item[2] is not None] for item in elisp_lang.definitions(root, files, 30)],
})
capture("shims", lambda: observations(
    elisp_lang.measure_compat_shims(shims, [path]), lambda row: [row.path, row.line, row.alias, row.target],
))


def graph_reader():
    graph = GraphSource(
        root, files, {item: item for item in files},
        DependencyEvidence(python_import_roots=()), None, 30,
        Languages({}).reader("launch_contract"),
    )
    edges = [[edge.source, edge.target, edge.line, edge.kind]
             for edge in elisp_lang.measure_edges(graph, files, None)]
    return {
        "edges": edges,
        "providers": [[row["file"], row["line"], row["feature"]] for row in graph.evidence.providers],
        "refusals": [[row["file"], row["line"], row["stage"]] for row in graph.evidence.reader_refusals],
        "definitions": [[site.path, site.line, site.name]
                        for site in graph.evidence.functions[SourceLanguage.LISP].definitions],
        "calls": sorted({(site.path, site.line, site.name)
                         for site in graph.evidence.functions[SourceLanguage.LISP].calls}),
    }


capture("graph", graph_reader)
def environment_reader():
    rows, errors = elisp_facts.measure_env_surface(root, [path], budget=30)
    return {"rows": [[row.path, row.line, row.name, row.access] for row in rows], "errors": errors}


capture("env", environment_reader)


def complexity_reader():
    report = root / "complexity.json"
    command = elisp_crap._command(root, [path], report, DEFAULT_RULES)
    child = run(command, cwd=root, limits=RunLimits(budget_seconds=30, capture_limit=None))
    document = json.loads(report.read_text(encoding="utf-8"))
    return {
        "returncode": child.returncode,
        "definitions": [[row["name"], row["line"], row["end_line"], row["cc"]]
                        for row in document.get("definitions", [])],
        "error": document.get("error"),
    }


capture("complexity", complexity_reader)
capture("lint", lambda: [
    [row.path, row.line, row.rule]
    for row in elisp_lint.measure(root, [path], LintSpec((".",), 30))
])


def generality_reader():
    reports = elisp_lang._generality_elisp_reports(source, files)
    rows = {file: [list(row) for row in elisp_lang._form_rows(reports, file)] for file in files}
    calls = [[row[0], row[1], row[2]] for row in rows[path] if len(row) > 1 and row[1] == "call"]
    return {"calls": calls, "errors": [[file, value[1]] for file, value in reports.items()
                                       if value[1] is not None]}


capture("generality", generality_reader)
capture("surfaces", lambda: [
    [row.path, row.line, str(row.role), row.literal, row.vector]
    for row in elisp_lang.measure_surfaces(root, [path])
])
capture("variant", lambda: {
    "owners": [[row.path, row.name, row.kind, row.start_line, row.end_line, sorted(row.literals)]
               for row in elisp_lang.measure_variant_shapes(root, [path], fixed_positions).owners],
})


index = elisp_lang.measure_shape_facts(ShapeSources(root, {path: None}, python_import_roots=()))[path]


def shape_reader():
    return {
        "functions": [[row.name, row.start_line, row.end_line, row.cc] for row in index.functions],
        "calls": sorted({(row.name, row.line) for row in index.calls}),
        "references": sorted({(row.name, row.line, row.namespace) for row in index.references}),
    }


capture("shape", shape_reader)


capture("api", lambda: [
    [row.path, row.line, row.name, row.rule]
    for row in elisp_lang.measure_api(root, [path]).findings(frozenset([path]), frozenset())
])


def mutation_reader():
    function = next(row for row in index.functions if row.name == "source-other")
    mutants = elisp_lang.measure_mutants(function, (root / path).read_bytes())
    return [[change.operator, change.line, change.start, change.end, change.replacement]
            for change in mutants.changes]


capture("mutation", mutation_reader)
result["failed"] = failed
result["evaluated"] = evaluated
print(json.dumps(result, sort_keys=True))
"""


def _lisp_api_shape(sources: ApiSources) -> list[ApiFinding]:
    reader = adapters.LANGUAGE_DRIVERS[SourceLanguage.LISP].api_shape
    assert reader is not None
    return reader(sources)


def _failure_line(text: str) -> int | None:
    match = re.search(r"\bline (\d+)", text)
    return int(match[1]) if match is not None else None


def _read_failure_pairs(errors: Iterable[ReadError]) -> list[tuple[str, int | None]]:
    return [(error.path, _failure_line(error.text)) for error in errors]


def _text_failure_pairs(errors: Iterable[str]) -> list[tuple[str, int | None]]:
    return [
        (error.split(": ", 1)[0].split()[-1], _failure_line(error))
        for error in errors
    ]


def _exception_failure_pairs(read: Callable[[], object]) -> list[tuple[str, int | None]]:
    try:
        read()
    except Exception as error:
        line = error.line if isinstance(error, SourceReadError) else None
        return [(str(error).split(":", 1)[0], line)]
    return []


class BindingReaderTests(FixtureCase):
    """Run the source readers over a single valid Emacs Lisp file."""

    def test_all_elisp_readers_accept_binding_forms(self) -> None:
        from quality_gate import elisp_facts
        path = "bindings.el"
        self.add_file(path, BINDINGS)
        files = [path]
        source = speculative_generality.Source(self.repo, float, 30, (), ())
        shims = compat_shims.Source(self.repo, float, 30, ())
        generality = speculative_generality.Measurement()
        graph = GraphSource(
            self.repo, files, {path: path}, DependencyEvidence(python_import_roots=()), None, 30,
            Languages(adapters.language_drivers()).reader("launch_contract"),
        )

        error_readers: dict[str, Callable[[], object]] = {
            "comments": lambda: elisp_lang.measure_comments(source, files)[1],
            "names": lambda: elisp_lang.measure_names(source, files)[1],
            "swallowed errors": lambda: elisp_lang.measure_swallowed_errors(source, files)[1],
            "compatibility shims": lambda: elisp_lang.measure_compat_shims(shims, files)[1],
            "module graph": lambda: elisp_lang._elisp_reader_errors(
                elisp_lang._read_graph_elisp(graph, files),
            ),
            "environment surface": lambda: elisp_facts.measure_env_surface(
                self.repo, files, budget=30,
            )[1],
            "complexity": partial(self.complexity_error, files),
            "compile and checkdoc": partial(elisp_lint.measure, self.repo, files, LintSpec((), 30)),
        }
        for name, read_errors in error_readers.items():
            with self.subTest(reader=name):
                self.assertFalse(read_errors())
        with self.subTest(reader="speculative generality"):
            elisp_lang.measure_speculative_generality(source, files, generality)
            self.assertFalse(generality.errors)

        api = ApiSources(root=self.repo, paths=files, selected=frozenset(files),
                         consumed=frozenset(), tests=frozenset(), import_roots=(), error_root="")
        function = NativeFunction(
            path, "bindings-sample", 10, 18, 0, "", (),
            namespace=SourceLanguage.LISP.call_namespace, decision_statements=(),
        )
        readers: dict[str, Callable[[], object]] = {
            "surface owner": partial(elisp_lang.measure_surfaces, self.repo, files),
            "variant dispatch": partial(
                elisp_lang.measure_variant_shapes, self.repo, files,
                adapters.LANGUAGE_DRIVERS[SourceLanguage.LISP].fixed_positions or {},
            ),
            "shape": partial(
                elisp_lang.measure_shape_facts,
                ShapeSources(self.repo, {path: None}, python_import_roots=()),
            ),
            "API shape": partial(_lisp_api_shape, api),
            "mutation": partial(elisp_lang.measure_mutants, function, BINDINGS.encode()),
        }
        for name, read_facts in readers.items():
            with self.subTest(reader=name):
                read_facts()

    def complexity_error(self, files: list[str]) -> str | None:
        report = self.base / "complexity.json"
        command = elisp_crap._command(self.repo, files, report, DEFAULT_RULES)
        read_child(command, cwd=self.repo, budget=30)
        return elisp_crap._read_result(report, files)[1]

    def test_comment_report_validates_rows_and_report_shapes(self) -> None:
        path = "sample.el"
        report = elisp_lang._elisp_comment_report(
            [path, [[[1, "# note", "# note"]], 2, 1, None, None, None], None]
        )
        assert isinstance(report, elisp_lang._CommentReport)
        self.assertEqual((report.path, report.comments), (path, [(1, "# note", "# note")]))
        with self.assertRaisesRegex(ValueError, "invalid Emacs comment row"):
            elisp_lang._elisp_comment_report(
                [path, [[[1, 2, 3]], 2, 1, None, None, None], None]
            )
        with self.assertRaisesRegex(ValueError, "invalid Emacs comment file report"):
            elisp_lang._elisp_comment_report("invalid")
        with self.assertRaisesRegex(ValueError, rf"{re.escape(path)}: invalid Emacs comment report"):
            elisp_lang._elisp_comment_report([path, None, None])

    def test_variant_shape_rejects_an_invalid_row(self) -> None:
        with self.assertRaisesRegex(ValueError, r"sample\.el: invalid Emacs variant row"):
            elisp_lang._elisp_variant_shape("sample.el", ["invalid"], VariantShapes())

    def test_shape_function_rejects_invalid_rows(self) -> None:
        with self.assertRaisesRegex(ValueError, r"sample\.el: invalid Emacs function shape report"):
            elisp_lang._elisp_shape_function("sample.el", ["invalid"])
        with self.assertRaisesRegex(ValueError, "invalid Emacs wrapper report"):
            elisp_lang._elisp_shape_function("sample.el", ["sample", 1, 1, 1, "", [], ["bad"], []])
        with self.assertRaisesRegex(ValueError, "shape token"):
            elisp_lang._elisp_shape_function("sample.el", ["sample", 1, 1, 1, "", [1], ["bad"], []])

    def test_suppressions_refuse_an_unreadable_file(self) -> None:
        path = "sample.el"
        with (
            mock.patch.object(elisp_lang, "_form_lines", return_value={path: []}),
            mock.patch.object(
                elisp_lang, "_elisp_reports",
                return_value=[ReadError(path, f"cannot read {path}: broken")],
            ),
            self.assertRaisesRegex(GateError, rf"cannot read {path}: broken"),
        ):
            list(elisp_lang.measure_suppressions(self.repo, [path]))

    def test_form_readers_keep_quoted_and_executable_positions_without_detector(self) -> None:
        """Read multiline source with the swallowed detector unavailable to other analyses."""
        gate = self.fixture_gate()
        detector = gate / "quality_gate" / "elisp" / "qg-elisp-swallowed.el"
        detector.rename(detector.with_name("qg-elisp-swallowed-disabled.el"))
        marker = self.base / "executed-marker"
        self.add_file("source.el", _READER_SOURCE.replace("MARKER", json.dumps(str(marker))))
        self.add_file("fixture.el", "(provide 'fixture)\n")
        probe = self.base / "reader_probe.py"
        probe.write_text(_NO_DETECTOR_PROBE, encoding="utf-8")
        fixed_positions = adapters.LANGUAGE_DRIVERS[SourceLanguage.LISP].fixed_positions
        completed = subprocess.run(
            [
                *self.python_prefix(), str(probe), str(gate), str(self.repo), str(marker),
                json.dumps(fixed_positions, default=sorted),
            ],
            cwd=self.repo, env=self.env(), capture_output=True, text=True,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        document = json.loads(completed.stdout)
        self.assertEqual(document["failed"], [])
        self.assertEqual(document["evaluated"], [])
        self.assertFalse(marker.exists())
        source = CommentSource(self.repo, float, 30)
        swallowed, errors = elisp_lang.measure_swallowed_errors(source, ["source.el"])
        self.assertEqual(errors, [])
        self.assertEqual([(row.line, row.construct) for row in swallowed], [(30, "ignore-errors")])
        self.assertFalse(marker.exists())

        self.assertEqual(document["comments"]["errors"], [])
        self.assertIn(["source.el", 41, ";; source-comment"], document["comments"]["rows"])
        self.assertEqual(document["names"]["errors"], [])
        self.assertIn(["source.el", 8, "source-sample", True], document["names"]["rows"])
        self.assertIn(["source.el", 10, "quoted", False], document["names"]["rows"])
        self.assertNotIn("source-quoted-definition", [row[2] for row in document["names"]["rows"]])
        self.assertEqual(document["definitions"]["rows"], [
            ["source.el", "source-value", False],
            ["source.el", "source-sample", True],
            ["source.el", "source-other", True],
            ["source.el", "source-dispatch", True],
            ["source.el", "source-target", True],
        ])
        self.assertEqual(document["shims"]["errors"], [])
        self.assertEqual(document["shims"]["rows"], [
            ["source.el", 33, "source-alias", "source-target"],
        ])
        self.assertEqual(document["graph"]["edges"], [["source.el", "fixture.el", 5, "require"]])
        self.assertEqual(document["graph"]["refusals"], [])
        self.assertIn(["source.el", 6, "source"], document["graph"]["providers"])
        self.assertIn(["source.el", 8, "source-sample"], document["graph"]["definitions"])
        self.assertIn(["source.el", 40, "source-called"], document["graph"]["calls"])
        self.assertNotIn(["source.el", 39, "source-called"], document["graph"]["calls"])
        self.assertEqual(document["env"]["errors"], [])
        self.assertEqual(document["env"]["rows"], [["source.el", 37, "EXECUTED_ENV", "read"]])
        self.assertEqual(document["complexity"]["returncode"], 0)
        self.assertIsNone(document["complexity"]["error"])
        self.assertEqual(document["complexity"]["definitions"], [
            ["source-sample", 8, 16, 2],
            ["source-other", 18, 24, 2],
            ["source-dispatch", 25, 28, 3],
            ["source-target", 32, 32, 1],
        ])
        self.assertNotIn(17, [row[1] for row in document["lint"]])
        self.assertNotIn(29, [row[1] for row in document["lint"]])
        self.assertEqual(document["generality"]["errors"], [])
        self.assertIn([40, "call", "source-called"], document["generality"]["calls"])
        self.assertNotIn(39, [row[0] for row in document["generality"]["calls"]])
        self.assertIn(
            ["source.el", 35, "command", "executed-command", ["executed-command", "executed-argument"]],
            document["surfaces"],
        )
        self.assertNotIn("quoted-command", str(document["surfaces"]))
        self.assertEqual(document["variant"]["owners"], [
            ["source.el", "source-dispatch", "function", 25, 28, ["alpha", "beta"]],
        ])
        self.assertIn(["source-sample", 8, 16, 2], document["shape"]["functions"])
        self.assertIn(["source-called", 40], document["shape"]["calls"])
        self.assertNotIn(["source-called", 39], document["shape"]["calls"])
        self.assertIn(["source-quoted", 10, "both"], document["shape"]["references"])
        self.assertIn(["source-data", 17, "both"], document["shape"]["references"])
        self.assertIn(["source.el", 8, "source-sample", "unused-public"], document["api"])
        self.assertNotIn("source-quoted-definition", [row[2] for row in document["api"]])
        self.assertIn(["<=", 20], [row[:2] for row in document["mutation"]])
        self.assertNotIn(23, [row[1] for row in document["mutation"]])

    def test_form_readers_report_the_same_malformed_source_and_line(self) -> None:
        from quality_gate import elisp_facts
        """Attribute one malformed source to the same line alongside a valid file."""
        valid = "valid.el"
        broken = "broken.el"
        self.add_file(valid, (
            "(defun valid-target () \"Return nil.\" nil)\n"
            "(defalias 'valid-alias #'valid-target)\n"
            "(getenv \"VALID_ENV\")\n"
            "(ignore-errors (work))\n"
        ))
        self.add_file(broken, (
            "(require 'fixture)\n"
            "(provide 'broken)\n"
            "(defun broken-sample ()\n"
            "  \"Broken.\"\n"
            "  ("
        ))
        files = [valid, broken]
        source = speculative_generality.Source(self.repo, float, 30, (), ())
        shims = compat_shims.Source(self.repo, float, 30, ())
        generality = speculative_generality.Measurement()
        api = ApiSources(root=self.repo, paths=files, selected=frozenset(files),
                         consumed=frozenset(), tests=frozenset(), import_roots=(), error_root="")
        graph = GraphSource(
            self.repo, files, {path: path for path in files},
            DependencyEvidence(python_import_roots=()), None, 30,
            Languages(adapters.language_drivers()).reader("launch_contract"),
        )

        def generality_failure() -> list[tuple[str, int | None]]:
            elisp_lang.measure_speculative_generality(source, files, generality)
            return _read_failure_pairs(generality.errors)

        def complexity_failure() -> list[tuple[str, int | None]]:
            report = self.base / "complexity.json"
            command = elisp_crap._command(self.repo, files, report, DEFAULT_RULES)
            run(command, cwd=self.repo, limits=RunLimits(budget_seconds=30, capture_limit=None))
            error = json.loads(report.read_text(encoding="utf-8")).get("error")
            return _text_failure_pairs([error] if error is not None else [])

        failures: dict[str, Callable[[], list[tuple[str, int | None]]]] = {
            "comments": lambda: _read_failure_pairs(elisp_lang.measure_comments(source, files)[1]),
            "names": lambda: _read_failure_pairs(elisp_lang.measure_names(source, files)[1]),
            "swallowed errors": lambda: _read_failure_pairs(
                elisp_lang.measure_swallowed_errors(source, files)[1],
            ),
            "compatibility shims": lambda: _read_failure_pairs(
                elisp_lang.measure_compat_shims(shims, files)[1],
            ),
            "definitions": lambda: _exception_failure_pairs(
                lambda: list(elisp_lang.definitions(self.repo, files, 30)),
            ),
            "module graph": lambda: [
                (row["file"], row["line"])
                for row in elisp_lang._elisp_reader_errors(
                    elisp_lang._read_graph_elisp(graph, files),
                )
            ],
            "environment surface": lambda: _text_failure_pairs(
                elisp_facts.measure_env_surface(self.repo, files, budget=30)[1],
            ),
            "complexity": complexity_failure,
            "compile and checkdoc": lambda: _exception_failure_pairs(
                lambda: elisp_lint.measure(self.repo, files, LintSpec((".",), 30)),
            ),
            "speculative generality": generality_failure,
            "surface owner": lambda: _exception_failure_pairs(
                lambda: elisp_lang.measure_surfaces(self.repo, files),
            ),
            "variant dispatch": lambda: _exception_failure_pairs(
                lambda: elisp_lang.measure_variant_shapes(
                    self.repo, files, adapters.LANGUAGE_DRIVERS[SourceLanguage.LISP].fixed_positions or {},
                ),
            ),
            "shape": lambda: _exception_failure_pairs(
                lambda: elisp_lang.measure_shape_facts(
                    ShapeSources(self.repo, dict.fromkeys(files), python_import_roots=()),
                ),
            ),
            "API shape": lambda: _exception_failure_pairs(
                lambda: _lisp_api_shape(api),
            ),
            "mutation": lambda: _exception_failure_pairs(
                lambda: elisp_lang.measure_mutants(
                    NativeFunction(
                        broken, "broken-sample", 3, 5, 0, "", (),
                        namespace=SourceLanguage.LISP.call_namespace, decision_statements=(),
                    ),
                    (self.repo / broken).read_bytes(),
                ),
            ),
        }
        self.assertIsNone(_failure_line("without a location"))
        for name, read_failures in failures.items():
            with self.subTest(reader=name):
                self.assertEqual(read_failures(), [(broken, 5)])

    def test_mutation_reader_execution_error_is_unsupported(self) -> None:
        path = "sample.el"
        self.add_file(path, "(defun sample (x) x)\n")
        function = NativeFunction(
            path, "sample", 1, 1, 0, "", (),
            namespace=SourceLanguage.LISP.call_namespace, decision_statements=(),
        )
        missing = RunResult((), "error", None, error="emacs missing")
        content = (self.repo / path).read_bytes()
        raised: BaseException | None = None
        with mock.patch.object(elisp_lang, "run", return_value=missing):
            try:
                if "limit" in inspect.signature(elisp_lang.measure_mutants).parameters:
                    vars(elisp_lang)["measure_mutants"](function, content, 20)
                else:
                    elisp_lang.measure_mutants(function, content)
            except GateError as error:
                raised = error
        self.assertIsInstance(raised, UnsupportedError)
        self.assertRegex(str(raised), r"sample\.el: emacs missing")

    def test_form_readers_read_every_shape_the_lisp_reader_accepts(self) -> None:
        from quality_gate import elisp_facts
        """Locate code after deep, long, shared and oddly shaped forms."""
        for name, text in _SHAPES.items():
            self.add_file(f"{name}.el", (
                f"{text}\n"
                f"(defun {name}-last (value) (ignore-errors "
                "(call-process \"tool\" (getenv \"VAR\") value)))\n"
                f"(defalias '{name}-alias #'{name}-last)\n"
                f"(provide '{name}) ; end\n"
            ))
        files = [f"{name}.el" for name in _SHAPES]
        expected = {(f"{name}.el", f"{name}-last") for name in _SHAPES}
        source = speculative_generality.Source(self.repo, float, 30, (), ())
        names, errors = elisp_lang.measure_names(source, files)
        self.assertEqual(errors, [])
        globals_found = {(row.path, row.name) for row in names if row.line == 2 and row.global_symbol}
        self.assertEqual(globals_found, expected)
        self.assertTrue(expected.issubset(row[:2] for row in elisp_lang.definitions(self.repo, files, 30)))
        comments, errors = elisp_lang.measure_comments(source, files)
        self.assertEqual(errors, [])
        self.assertEqual({row.path for row in comments if row.line == 4}, set(files))
        handlers, errors = elisp_lang.measure_swallowed_errors(source, files)
        self.assertEqual(errors, [])
        self.assertEqual({row.path for row in handlers if row.line == 2}, set(files))
        shims = compat_shims.Source(self.repo, float, 30, ())
        aliases, errors = elisp_lang.measure_compat_shims(shims, files)
        self.assertEqual(errors, [])
        self.assertEqual({(row.path, row.target) for row in aliases}, expected)
        evidence = DependencyEvidence(python_import_roots=())
        graph = GraphSource(
            self.repo, files, {path: path for path in files}, evidence, None, 30,
            Languages(adapters.language_drivers()).reader("launch_contract"),
        )
        self.assertEqual(list(elisp_lang.measure_edges(graph, files, None)), [])
        self.assertEqual({row["file"] for row in evidence.providers if row["line"] == 4}, set(files))
        reads, failures = elisp_facts.measure_env_surface(self.repo, files, budget=30)
        self.assertEqual(failures, [])
        self.assertEqual({row.path for row in reads if row.name == "VAR"}, set(files))
        self.assertIsNone(self.complexity_error(files))
        generality = speculative_generality.Measurement()
        elisp_lang.measure_speculative_generality(source, files, generality)
        self.assertEqual(generality.errors, [])
        surfaces = elisp_lang.measure_surfaces(self.repo, files)
        self.assertEqual({row.path for row in surfaces if row.literal == "tool"}, set(files))
        variants = elisp_lang.measure_variant_shapes(self.repo, files, {})
        self.assertTrue(expected.issubset(variants.readers))
        index = elisp_lang.measure_shape_facts(
            ShapeSources(self.repo, dict.fromkeys(files), python_import_roots=()),
        )
        self.assertEqual({(path, row.name) for path in files for row in index[path].functions
                          if row.start_line == 2}, expected)
        api = elisp_lang.measure_api(self.repo, files)
        findings = api.findings(frozenset(files), frozenset())
        self.assertTrue(expected.issubset((row.path, row.name) for row in findings))
        function = NativeFunction(
            "deep.el", "deep-sample", 1, 1, 0, "", (),
            namespace=SourceLanguage.LISP.call_namespace, decision_statements=(),
        )
        mutants = elisp_lang.measure_mutants(function, (self.repo / function.path).read_bytes())
        self.assertEqual([change.replacement for change in mutants.changes], ["2"])
