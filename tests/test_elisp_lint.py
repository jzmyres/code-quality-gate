"""Exercise the Emacs driver of the unified lint check."""
from __future__ import annotations

import json
import shlex
import shutil

from support import BASE_CONFIG, FixtureCase, output, report_rows, report_text
from test_lint import LINT_CONFIG, LISP_SOURCE

__all__ = ()


CLEAN_MODULE = LISP_SOURCE.replace('value"', 'value."').replace("lint-sample-missing-value)", "42)")


def config(options: str = "", extra_rules: str = "") -> str:
    return BASE_CONFIG.replace('checks = ["smoke"]', 'checks = ["smoke", "lint"]').replace(
        'pattern = "*.py"', 'pattern = "src/*.el"',
    ) + LINT_CONFIG + options + extra_rules


class ElispLintTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        self.emacs = shutil.which("emacs")
        assert self.emacs is not None
        (self.repo / "a.py").unlink()
        self.add_file("src/lint-sample.el", CLEAN_MODULE)
        self.write_config(config())

    def check_lint(self, expected: int) -> dict[str, object]:
        result, document = self.run_json()
        self.assertEqual(result.returncode, expected, output(result))
        return self.check_by_id(document, "lint")

    def test_load_path_resolves_dependency_and_compilation_leaves_no_artifacts(self) -> None:
        self.add_file("lib/dependency.el", "(defun dependency-value () 42)\n(provide 'dependency)\n")
        self.add_file("src/lint-sample.el", CLEAN_MODULE.replace("(defun", "(require 'dependency)\n\n(defun")
                      .replace("42)", "(dependency-value))"))
        extra_rules = """
[classes.support]
code = true
description = "Unmeasured support code"
checks = ["smoke"]
[[rule]]
pattern = "lib/*.el"
class = "support"
reason = "Dependency fixture"
"""
        self.write_config(config('load_path = ["lib", "src"]\n', extra_rules))
        self.commit_all()
        self.assertEqual(report_rows(self.check_lint(0), "measurement", "diagnostics"), [])
        self.assertEqual(list(self.repo.rglob("*.elc")), [])
        self.assertEqual(self.git("status", "--short").stdout, "")

    def test_each_file_compiles_in_its_own_emacs(self) -> None:
        first = CLEAN_MODULE.replace("(defun", "(defmacro fixture-macro () 42)\n\n(defun")
        self.add_file("src/lint-sample.el", first)
        second = CLEAN_MODULE.replace("lint-sample", "second").replace("42)", "(fixture-macro))")
        self.add_file("src/second.el", second)
        check = self.check_lint(1)
        diagnostics = report_rows(check, "measurement", "diagnostics")
        self.assertTrue(any(
            row["path"] == "src/second.el" and row["rule"] == "byte-compile"
            and "fixture-macro" in report_text(row, "message")
            for row in diagnostics
        ))
        self.assertEqual(list(self.repo.rglob("*.elc")), [])

    def test_missing_emacs_and_invalid_child_reports_fail(self) -> None:
        wrapper = self.base / "bad-emacs-report"
        wrapper.write_text(
            '#!/bin/sh\nif [ "$4" = "(princ emacs-version)" ]; then\n'
            f'  exec {shlex.quote(self.emacs or "")} "$@"\nfi\n'
            'exec "$0.fixture" "$@"\n',
            encoding="utf-8",
        )
        wrapper.chmod(0o755)
        self.write_config(config('emacs = "no-such-qg-emacs"\n'))
        check = self.check_lint(1)
        self.assertIn("no-such-qg-emacs", report_text(check, "reason"))
        self.assertIn("src/lint-sample.el", report_text(check, "reason"))

        fixture = wrapper.with_suffix(".fixture")
        self.write_config(config(f"emacs = {json.dumps(str(wrapper))}\n"))
        for status, message in ((0, "JSON lint report"), (7, "exit 7")):
            with self.subTest(status=status):
                fixture.write_text(f"#!/bin/sh\nexit {status}\n", encoding="utf-8")
                fixture.chmod(0o755)
                check = self.check_lint(1)
                self.assertEqual(check["outcome"], "fail")
                self.assertIn("Emacs compile", report_text(check, "reason"))
                self.assertIn("src/lint-sample.el", report_text(check, "reason"))
                self.assertIn(message, report_text(check, "reason"))
