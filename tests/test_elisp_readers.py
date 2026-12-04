"""Exercise the Emacs Lisp readers on the same set of binding forms."""
from __future__ import annotations

from collections.abc import Callable
from functools import partial

from support import FixtureCase

from quality_gate import compat_shims, elisp_crap, elisp_lang, elisp_lint, env_surface, speculative_generality
from quality_gate import variant_dispatch
from quality_gate.api_shape import ApiSources
from quality_gate.elisp_rules import DEFAULT_RULES
from quality_gate.graph_evidence import DependencyEvidence, GraphSource
from quality_gate.json_input import JsonObject
from quality_gate.languages import LISP, NativeFunction, ShapeSources
from quality_gate.lint import LintSpec
from quality_gate.runner import read_child
from quality_gate.shell_syntax import ShellFields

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


class BindingReaderTests(FixtureCase):
    """Run the source readers over a single valid Emacs Lisp file."""

    def test_all_elisp_readers_accept_binding_forms(self) -> None:
        path = "bindings.el"
        self.add_file(path, BINDINGS)
        files = [path]
        source = speculative_generality.Source(
            self.repo, self.unused_shell_parser, float, "emacs", 30, (), speculative_generality.Policy(),
        )
        shims = compat_shims.Source(self.repo, self.unused_shell_parser, float, "emacs", 30, ())
        generality = speculative_generality.Measurement()
        graph = GraphSource(self.repo, files, {path: path}, DependencyEvidence(), None, None, 30)

        error_readers: dict[str, Callable[[], object]] = {
            "comments": lambda: elisp_lang.measure_comments(source, files)[1],
            "names": lambda: elisp_lang.measure_names(source, files)[1],
            "swallowed errors": lambda: elisp_lang.measure_swallowed_errors(source, files)[1],
            "compatibility shims": lambda: elisp_lang.measure_compat_shims(shims, files)[1],
            "module graph": lambda: elisp_lang._elisp_reader_errors(
                elisp_lang._read_graph_elisp(graph, files),
            ),
            "environment surface": lambda: env_surface._elisp_findings(self.repo, files, 30)[1],
            "complexity": partial(self.complexity_error, files),
            "compile and checkdoc": partial(elisp_lint.measure, self.repo, files, LintSpec((), "emacs", 30)),
        }
        for name, read_errors in error_readers.items():
            with self.subTest(reader=name):
                self.assertFalse(read_errors())
        with self.subTest(reader="speculative generality"):
            elisp_lang.measure_speculative_generality(source, files, generality)
            self.assertFalse(generality.errors)

        api = ApiSources(root=self.repo, paths=files, selected=frozenset(files),
                         entry_files=frozenset(), import_roots=(), error_root="")
        function = NativeFunction(path, "bindings-sample", 10, 18, 0, "", ())
        readers: dict[str, Callable[[], object]] = {
            "surface owner": partial(elisp_lang.measure_surfaces, self.repo, files),
            "variant dispatch": partial(
                elisp_lang.measure_variant_shapes, self.repo, files,
                fixed=variant_dispatch.FIXED_POSITIONS[LISP],
            ),
            "shape": partial(elisp_lang.measure_shape_facts, ShapeSources(self.repo, {path: None})),
            "API shape": partial(elisp_lang.measure_api_shape, api),
            "mutation": partial(elisp_lang.measure_mutants, function, BINDINGS.encode(), 5),
        }
        for name, read_facts in readers.items():
            with self.subTest(reader=name):
                read_facts()

    def test_elisp_domain_model_reader_accepts_binding_forms(self) -> None:
        path = "bindings.el"
        self.add_file(path, BINDINGS)
        source = speculative_generality.Source(
            self.repo, self.unused_shell_parser, float, "emacs", 30, (), speculative_generality.Policy(),
        )
        _, read_errors = elisp_lang.measure_domain_model(source, [path])
        self.assertFalse(read_errors)

    def complexity_error(self, files: list[str]) -> str | None:
        report = self.base / "complexity.json"
        command = elisp_crap._command("emacs", self.repo, files, report, DEFAULT_RULES)
        read_child(command, cwd=self.repo, budget=30)
        return elisp_crap._read_result(report, files)[1]

    @staticmethod
    def unused_shell_parser(
        _source: bytes, _path: str, _validate: ShellFields,
    ) -> JsonObject:
        raise AssertionError("an Emacs Lisp reader called the shell parser")
