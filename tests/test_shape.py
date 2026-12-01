"""Exercise the shared shape rules through both additional language drivers."""
from __future__ import annotations

import json
import os
import shutil
import unittest
from unittest import mock

from support import FixtureCase, output, report_field, report_rows, report_text

from quality_gate import adapters, elisp_crap, elisp_lang, languages, runner, shape

__all__ = ()


ELISP_CASES = {
    "CPF": (
        """(defun measure (value)
  (when value 1) (when value 2) (when value 3)
  (when value 4) (when value 5) (when value 6))
(measure t)
""",
        """(defun measure (value) (step value) (when value 6))
(defun step (value)
  (when value 1) (when value 2) (when value 3)
  (when value 4) (when value 5))
(measure t)
""",
    ),
    "PTW-SU": ("", '(cl-defun render (item) "Render ITEM." (format "%s" item))\n(render 1)\n'),
    "SCC": ("", """(defun first () (second))
(defun second () (third))
(defmacro third () 3)
(first)
"""),
    "LTC": ("", """(defun first (item)
  (when item (+ item 1) (- item 2) (* item 3) (message "%s" item) (list item 5) (max item 6)))
(defun second (value)
  (when value (+ value 6) (- value 7) (* value 8) (message "%d" value) (list value 9) (max value 8)))
(first 1)
(second 2)
"""),
    "UNCALLED": ("", "(defmacro forgotten () (list #'forgotten))\n"),
    "clean": ("", "(defun export-value (item) (format \"%s\" item))\n"),
}

SHELL_CASES = {
    "CPF": (
        """measure() {
    if probe; then :; fi
    if probe; then :; fi
    if probe; then :; fi
    if probe; then :; fi
    if probe; then :; fi
    if probe; then :; fi
}
measure
""",
        """measure() {
    step
    if probe; then :; fi
}
step() {
    if probe; then :; fi
    if probe; then :; fi
    if probe; then :; fi
    if probe; then :; fi
    if probe; then :; fi
}
measure
""",
    ),
    "PTW-SU": ("", 'render() { printf "%s" "$@"; }\nrender one\n'),
    "SCC": ("", "first() { second; }\nsecond() { third; }\nthird() { :; }\nfirst\n"),
    "LTC": ("", """first() {
    printf '%s' "$1"
    if test -n "$1"; then
        printf '%s' "$2"
    else
        printf '%s' "$3"
    fi
    printf '%s' "$1"
}
second() {
    printf '%d' "$2"
    if test -n "$2"; then
        printf '%d' "$3"
    else
        printf '%d' "$4"
    fi
    printf '%d' "$2"
}
first 1 2 3
second 1 2 3
"""),
    "UNCALLED": ("", "forgotten() { :; }\n"),
    "clean": ("", """export_value() { printf "%s" "$1"; }
export_value one
export_value two
render_dynamic() { printf "%s" "$@" "$suffix"; }
render_dynamic one
"""),
}


class SharedShapeTests(FixtureCase):
    def configure_shape(self, suffix: str, *, adapter: str = "shape") -> None:
        code = self.read_file("quality-gate.toml")
        self.write_config(code + f"""
[classes.native]
code = true
description = "Native shape fixtures"
checks = ["shape"]

[[rule]]
pattern = "src/*.{suffix}"
class = "native"
reason = "Native source"

[[rule]]
pattern = "tests/*.{suffix}"
class = "native"
reason = "Native suite"

[checks.fixture-tests]
adapter = "python_tests"
tier = 1
enforcement = "enforced"
run = ["{{python}}", "-m", "unittest"]
tests_pattern = '^Ran ([0-9]+) tests? in'

[checks.fixture-crap]
adapter = "python_crap"
tier = 1
enforcement = "enforced"
requires = "fixture-tests"
threshold = 6

[checks.shape]
adapter = "{adapter}"
tier = 1
enforcement = "enforced"
scope = "changed"
base = "HEAD"
crap_check = "fixture-crap"
max_chain = 2
""")

    def assert_rules(self, suffix: str, cases: dict[str, tuple[str, str]]) -> None:
        self.configure_shape(suffix)
        path = f"src/sample.{suffix}"
        self.commit_all("base")
        for rule, (before, after) in cases.items():
            with self.subTest(rule=rule):
                self.add_file(path, before)
                self.git("add", "-A")
                self.git("commit", "-q", "--allow-empty", "-m", "fixture base")
                self.add_file(path, after)
                try:
                    result, document = self.run_json("--only", "shape", env=self.default_tool_env())
                    check = self.check_by_id(document, "shape")
                    expected = set() if rule == "clean" else {rule}
                    self.assertEqual(
                        {report_text(item, "measurement", "rule") for item in report_rows(check, "findings")},
                        expected, output(result),
                    )
                    self.assertEqual(check["outcome"], "pass" if rule == "clean" else "fail", output(result))
                    measured = report_field(check, int, "measurement", "functions")
                    self.assertGreater(measured, 0, output(result))
                finally:
                    self.git("checkout", "--", path)

    @unittest.skipUnless(shutil.which("emacs"), "requires batch Emacs")
    def test_elisp_rules(self) -> None:
        self.add_file("tests/shape-suite.el", "(ert-deftest exports-value () (should (export-value 1)))\n")
        self.assert_rules("el", ELISP_CASES)

    @unittest.skipUnless(shutil.which("emacs"), "requires batch Emacs")
    def test_elisp_cpf_counts_value_references(self) -> None:
        self.assert_elisp_cpf_reference("#'my-tabs-update-tab-line")

    @unittest.skipUnless(shutil.which("emacs"), "requires batch Emacs")
    def test_elisp_cpf_counts_quoted_symbols(self) -> None:
        self.assert_elisp_cpf_reference("'my-tabs-update-tab-line")

    @unittest.skipUnless(shutil.which("emacs"), "requires batch Emacs")
    def test_elisp_cpf_counts_bare_symbols(self) -> None:
        self.assert_elisp_cpf_reference("my-tabs-update-tab-line")

    def assert_elisp_cpf_reference(self, reference: str) -> None:
        before, after = ELISP_CASES["CPF"]
        self.add_file("tests/shape-suite.el", "")
        hook = f"(add-hook 'after-change-major-mode-hook {reference})"
        source = after.replace("(step value)", f"(my-tabs-update-tab-line value) {hook}")
        source = source.replace("(defun step ", "(defun my-tabs-update-tab-line ")
        self.assert_rules("el", {"clean": (before, source)})

    @unittest.skipUnless(shutil.which("emacs"), "requires batch Emacs")
    def test_elisp_function_references_in_hooks(self) -> None:
        self.add_file("tests/shape-suite.el", "")
        self.assert_rules("el", {"clean": ("", """\
(defun refresh () (message "refresh")) (add-hook 'after-save-hook #'refresh)
(defun finish () (message "finish"))
(add-hook 'after-save-hook 'finish)
""")})

    def assert_elisp_references(self, source: str) -> None:
        self.add_file("tests/shape-suite.el", "")
        self.assert_rules("el", {"clean": ("", source)})

    @unittest.skipUnless(shutil.which("emacs"), "requires batch Emacs")
    def test_elisp_pcase_predicate_is_used(self) -> None:
        self.assert_elisp_references("""\
(defun sample-identity-p (value) (stringp value))
(pcase record (`(:identity ,(pred sample-identity-p)) t))
""")

    @unittest.skipUnless(shutil.which("emacs"), "requires batch Emacs")
    def test_elisp_quoted_table_predicate_is_used(self) -> None:
        self.assert_elisp_references("""\
(defun sample-port-p (value) (integerp value))
(defconst sample-fields '(("Port" (sample-port-p "an optional integer"))))
(funcall (caadr (assoc "Port" sample-fields)) port)
""")

    @unittest.skipUnless(shutil.which("emacs"), "requires batch Emacs")
    def test_elisp_quoted_project_hook_is_used(self) -> None:
        self.assert_elisp_references("""\
(defun sample-project (directory) (cons 'transient directory))
(let ((project-find-functions '(sample-project)))
  (project-current))
""")

    @unittest.skipUnless(shutil.which("emacs"), "requires batch Emacs")
    def test_elisp_menu_visibility_predicate_is_used(self) -> None:
        self.assert_elisp_references("""\
(defun sample-server-project-p () (file-remote-p default-directory))
(define-key map [server] '(menu-item "Server Terminal" sample-server
                                     :visible (sample-server-project-p)))
""")

    @unittest.skipUnless(shutil.which("emacs"), "requires batch Emacs")
    def test_elisp_comments_strings_and_self_references_leave_function_uncalled(self) -> None:
        source = """\
(defun sample-forgotten ()
  "Return sample-forgotten as a symbol."
  'sample-forgotten)
;; sample-forgotten
(message "sample-forgotten")
"""
        self.add_file("tests/shape-suite.el", "")
        self.assert_rules("el", {
            "UNCALLED": ("", source),
            "clean": ("", source + "'(sample-forgotten)\n"),
        })

    def test_shell_rules(self) -> None:
        self.add_file("tests/shape-suite.sh", "#!/bin/bash\nforgotten\n")
        self.assert_rules("sh", SHELL_CASES)

    def test_shell_reader_uses_only_declared_suite_references(self) -> None:
        path = "suite.sh"
        content = {path: b"check_sample() { run sample; }\n"}
        driver = shape._shape_driver(adapters.language_drivers())(languages.BASH)
        with mock.patch.dict(os.environ, self.default_tool_env(), clear=True):
            unregistered = driver(languages.ShapeSources(self.repo, content))
            registered = driver(languages.ShapeSources(self.repo, content, suites=frozenset({path})))
        self.assertEqual(unregistered[path].tests, frozenset())
        self.assertIn("sample", registered[path].tests)
        self.assertTrue(registered[path].is_test)
        function: languages.FunctionShape = registered[path].functions[0]
        self.assertFalse(function.is_method)

    def test_shell_complexity_excludes_a_nonfinal_catch_all(self) -> None:
        path = "sample.sh"
        source = b"""sample() {
    if first; then :; elif second; then :; else :; fi
    first && second || third
    case $1 in *) :;; active|ready) :;; esac
}
"""
        driver = shape._shape_driver(adapters.language_drivers())(languages.BASH)
        with mock.patch.dict(os.environ, self.default_tool_env(), clear=True):
            index = driver(languages.ShapeSources(self.repo, {path: source}))[path]
        function, = index.functions
        self.assertEqual(function.cc, 6)

    @unittest.skipUnless(shutil.which("emacs"), "requires batch Emacs")
    def test_elisp_shape_uses_configured_decision_rules(self) -> None:
        driver = shape._shape_driver(adapters.language_drivers())(languages.LISP)
        path = "src/sample.el"
        content = {path: b"(defun sample (value) (custom-branch value 1 2))\n"}
        settings = elisp_crap.ElispCrapSpec(
            "tests", {"branch": ("custom-branch",)},
        )
        self.assertIn("custom-branch", settings.decision_rules["branch"])
        indexes = driver(languages.ShapeSources(self.repo, content, complexity=settings))
        self.assertEqual(indexes[path].functions[0].cc, 2)

    def test_elisp_shape_reader_rejects_failed_and_malformed_reports(self) -> None:
        cases: tuple[tuple[list[object], str], ...] = (
            (["sample.el", None, None, None, "cannot read file", []], "sample.el: cannot read file"),
            (["sample.el", [], [], []], "invalid Emacs function shape file report"),
        )
        for report, message in cases:
            with self.subTest(report=report), self.assertRaisesRegex(ValueError, message):
                elisp_lang._elisp_shape_index(report, frozenset())

    def test_elisp_shape_reader_requires_one_report_per_source(self) -> None:
        path = "sample.el"
        driver = shape._shape_driver(adapters.language_drivers())(languages.LISP)
        row: list[object] = [path, [], [], [], None, []]
        reports: tuple[list[list[object]], ...] = ([], [row, row], [["unrequested.el", *row[1:]]])
        for rows in reports:
            child = runner.RunResult(
                argv=(), execution="completed", returncode=0, stdout=json.dumps(rows).encode(),
            )
            with (
                self.subTest(rows=rows),
                mock.patch.object(elisp_lang, "run", return_value=child),
                self.assertRaisesRegex(ValueError, path),
            ):
                driver(languages.ShapeSources(self.repo, {path: b""}))

    @unittest.skipUnless(shutil.which("emacs"), "requires batch Emacs")
    def test_native_calls_can_follow_a_definition_on_the_same_line(self) -> None:
        cases = (
            (languages.LISP, "sample.el", b"(defun sample () 1) (sample)\n"),
            (languages.BASH, "sample.sh", b"sample() { :; }; sample\n"),
        )
        with mock.patch.dict(os.environ, self.default_tool_env(), clear=True):
            for language, path, source in cases:
                with self.subTest(language=language):
                    driver = shape._shape_driver(adapters.language_drivers())(language)
                    index = driver(languages.ShapeSources(self.repo, {path: source}))[path]
                    function, = index.functions
                    calls = {"sample": tuple(site for site in index.calls if site.name == "sample")}
                    self.assertTrue(shape._called_outside(calls, function))

    def test_old_adapter_name_is_unknown(self) -> None:
        self.configure_shape("sh", adapter="python_shape")
        result = self.run_qg("check", "--only", "shape")
        self.assertNotEqual(result.returncode, 0, output(result))
        self.assertIn("checks.shape.adapter: expected one of", output(result))
        self.assertIn("got str 'python_shape'", output(result))
