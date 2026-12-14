"""End-to-end Emacs Lisp complexity, Edebug scoring and ratchet tests."""
from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import tomllib
from pathlib import Path

from support import (
    FixtureCase,
    baseline_text,
    output,
    report_array,
    report_field,
    report_object,
    report_rows,
    report_text,
    report_value,
)
from support_elisp_tests import MODULE, SUITE, config
from support_trust import TrustCase

from quality_gate import elisp_crap

__all__ = ()


def write_complexity_wrapper(wrapper: Path, command: str) -> dict[str, str]:
    """Intercept the complexity helper while forwarding other Emacs invocations."""
    emacs = shutil.which("emacs")
    assert emacs is not None
    wrapper.write_text(
        '#!/bin/sh\n'
        f'real_emacs={shlex.quote(emacs)}\n'
        'intercept() {\n'
        '    while [ "$#" -ge 4 ]; do\n'
        '        case "$1:$2:$3" in\n'
        f'            -l:*qg-elisp-complexity.el:--eval) {command};;\n'
        '        esac\n'
        '        shift\n'
        '    done\n'
        '}\n'
        'intercept "$@"\n'
        'exec "$real_emacs" "$@"\n',
        encoding="utf-8",
    )
    wrapper.chmod(0o755)
    return {"PATH": f"{wrapper.parent}{os.pathsep}{os.environ['PATH']}"}


COMPLEXITY_SOURCE = """\
;;; complexity.el --- rule fixture -*- lexical-binding: t -*-
(require 'cl-lib)
(defun branches (x)
  (if x 1 2) (when x 1) (unless x 1) (while nil x)
  (dolist (v nil) v) (dotimes (v 0) v)
  (cl-dolist (v nil) v) (cl-dotimes (v 0) v)
  (cl-do ((v 0)) ((> v 0)) v) (cl-do* ((v 0)) ((> v 0)) v)
  (dolist-with-progress-reporter (v nil "fixture") v)
  (ignore-errors x) (bound-and-true-p x))
(defun operands (x) (and x x x) (or x x))
(defun clauses (x) (cond ((eq x 1) 1) ((eq x 2) 2) (t 3)))
(defun no-catchall (x) (cond ((eq x 1) 1) ((eq x 2) 2)))
(defun bindings (x)
  (if-let ((a x) (b x)) (+ a b))
  (if-let* ((a x) (b a)) (+ a b))
  (when-let ((a x) (b x)) (+ a b))
  (when-let* ((a x) (b a)) (+ a b))
  (and-let* ((a x) (b a)) (+ a b)))
(defun handlers (x)
  (condition-case err (if x 1 2) (error err) (quit err))
  (condition-case-unless-debug err x (error err)))
(defun case-pcase (x)
  (pcase x (`(if ,a ,b) (if x a b)) (_ 0)))
(defun case-exhaustive (x)
  (pcase-exhaustive x ('a 1) (_ 0)))
(defun case-cl (x) (cl-case x (a 1) (otherwise 0)))
(defun case-ecase (x) (cl-ecase x (a 1) (b 2)))
(defun case-type (x) (cl-typecase x (integer 1) (t 0)))
(defun loop-clauses (x)
  (cl-loop for v in x when v collect v while v until nil always v never nil thereis v))
(defun loop-if-unless (x)
  (cl-loop for v in x if v collect v)
  (cl-loop for v in x unless v collect v))
(defun quoted () (identity '(if x (when y (if z 1 2)) (cond (t (if a b c))))))
(defsubst inline-fn (x) (if x 1 2))
(defmacro macro-fn (x) `(if ,x 1 2))
(cl-defun extended-fn (&optional x) (if x 1 2))
(let () (defun nested-non-subject () (if t 1 2)))
"""

NESTED_SOURCE = """\
(defun outer.inner () (+ 3 4))
(defun outer (flag)
  (if flag
      (cl-labels ((inner () 1)) #'inner)
    (cl-labels ((inner () 2)) #'inner)))
"""

NESTED_SUBJECTS = (
    'src/core.el:["outer",["inner",1]]',
    'src/core.el:["outer",["inner",2]]',
)


EXPECTED_COMPLEXITY = {
    "branches": 14,
    "operands": 4,
    "clauses": 3,
    "no-catchall": 3,
    "bindings": 11,
    "handlers": 5,
    "case-pcase": 3,
    "case-exhaustive": 2,
    "case-cl": 2,
    "case-ecase": 3,
    "case-type": 2,
    "loop-clauses": 8,
    "loop-if-unless": 5,
    "quoted": 1,
    "inline-fn": 2,
    "macro-fn": 2,
    "extended-fn": 2,
}


def crap_config(*, threshold: float | None = 6, requires: str = "legacy-tests") -> str:
    threshold_line = f"threshold = {threshold}\n" if threshold is not None else ""
    if threshold:
        threshold_line += 'reasons.threshold = "exercise the configured CRAP cutoff"\n'
    return (config().replace('checks = ["legacy-tests"]', 'checks = ["legacy-tests", "crap"]')
            + f'''\n[checks.crap]
adapter = "crap"
enforcement = "enforced"
requires = "{requires}"
{threshold_line}baseline = "crap.toml"
[checks.crap.lisp]
''')


def simple_suite(body: str = "(should t)") -> str:
    return ("(require 'ert)\n(ert-deftest fixture () " + body + ")\n"
            "(ert-run-tests-batch-and-exit t)\n")


def uncovered_config() -> str:
    return crap_config() + '''\n[classes.extra]
code = true
description = "not instrumented"
checks = ["crap"]
[[rule]]
pattern = "other/*.el"
class = "extra"
reason = "additional source"
'''


def by_subject(check: dict[str, object]) -> dict[str, dict[str, object]]:
    return {report_text(item, "subject"): item for item in report_rows(check, "findings")}


class ElispCrapTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        for path, contents in (("src/core.el", MODULE), ("tests/suite.el", SUITE)):
            self.add_file(path, contents)
        (self.repo / "a.py").unlink()
        self.add_file(
            "crap.toml",
            baseline_text([], check="crap", metric_version="elisp-edebug/1"),
        )
        self.write_config(crap_config())

    def run_crap(
        self, *args: str, env: dict[str, str] | None = None,
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object], dict[str, object]]:
        result, document = self.run_json(*args, env=env)
        return result, document, self.check_by_id(document, "crap")

    def test_evidence_is_removed_with_the_run_directory(self) -> None:
        self.add_file(
            "tests/suite.el",
            "(require 'ert)\n"
            "(ert-deftest sample-one () (should (= (sample-used 1) 2)))\n"
            "(ert-deftest sample-two () (should (= (sample-unused 1) 3)))\n"
            "(ert-run-tests-batch-and-exit t)\n",
        )
        self.add_file("crap.toml", baseline_text([], check="crap", metric_version="elisp-edebug/1"))
        _result, document = self.run_evidence_check()
        self.assertEqual(self.check_by_id(document, "legacy-tests")["outcome"], "pass")
        crap = self.check_by_id(document, "crap")
        self.assertEqual(crap["outcome"], "pass")
        self.assertTrue(crap["findings"])

    def test_function_measurements_report_public_names(self) -> None:
        self.add_file(
            "src/core.el",
            "(defun my-mod-open () (my-mod--parse))\n"
            "(defun my-mod--parse () (identity 1))\n",
        )
        self.add_file("tests/suite.el", simple_suite("(should (= (my-mod-open) 1))"))
        result, _document, check = self.run_crap()
        self.assertEqual(result.returncode, 0, output(result))
        rows = report_rows(check, "measurement", "function_measurements")
        flags = {row["subject"]: row.get("public") for row in rows}
        self.assertIs(flags["src/core.el:my-mod--parse"], expr2=False)
        self.assertIs(flags["src/core.el:my-mod-open"], expr2=True)

    def test_complexity_table_and_subjects(self) -> None:
        self.add_file("src/core.el", COMPLEXITY_SOURCE)
        self.add_file("tests/suite.el", simple_suite())
        self.write_config(crap_config(threshold=10000))
        result, _document, check = self.run_crap()
        self.assertEqual(result.returncode, 1, output(result))
        findings = by_subject(check)
        self.assertEqual(set(findings), {f"src/core.el:{name}" for name in EXPECTED_COMPLEXITY})
        for name, expected in EXPECTED_COMPLEXITY.items():
            with self.subTest(name=name):
                self.assertEqual(report_value(findings[f"src/core.el:{name}"], "measurement", "cc"), expected)
        self.assertEqual(check["metric_version"], "elisp-edebug/1")
        self.assertEqual(findings["src/core.el:branches"]["location"], "src/core.el:3")

    def test_scores_and_lambda_attribution(self) -> None:
        body = "(if x (if (eq x 'yes) (+ 1 2) (+ 3 4)) (+ 5 6))"
        self.add_file("src/core.el", f"(defun reached (x) {body})\n"
                      f"(defun never (x) {body})\n(defun partial (x) {body})\n"
                      "(defun outer (x) (funcall (lambda (v) (+ v 1)) x))\n")
        self.add_file("tests/suite.el", simple_suite(
            "(progn (reached 'yes) (reached 'no) (reached nil) (partial 'yes) (outer 1) (should t))"))
        self.write_config(crap_config(threshold=100))
        result, document, check = self.run_crap()
        self.assertEqual(result.returncode, 1, output(result))
        findings = by_subject(check)
        reached, never, partial = (
            findings[f"src/core.el:{name}"] for name in ("reached", "never", "partial")
        )
        self.assertEqual(report_value(reached, "measurement", "cc"), 3)
        self.assertEqual(reached["value"], 3)
        self.assertEqual(never["value"], 12)
        self.assertEqual(never["threshold"], 0.0)
        measurement = report_object(partial, "measurement")
        self.assertGreater(report_field(measurement, int, "hits"), 0)
        self.assertLess(report_field(measurement, int, "hits"), report_field(measurement, int, "points"))
        self.assertEqual(
            partial["value"],
            9 * (1 - report_field(measurement, int, "hits") / report_field(measurement, int, "points")) ** 3
            + 3,
        )
        entries = self.check_by_id(document, "legacy-tests")["definitions"]
        outer = report_object(findings["src/core.el:outer"], "measurement")
        function = next(item for item in report_array(entries) if report_value(item, "symbol") == "outer")
        self.assertGreater(report_field(outer, int, "points"), report_field(function, int, "stop_points"))
        self.assertEqual(report_field(outer, int, "hits"), report_field(outer, int, "points"))

    def run_nested(self, calls: str) -> tuple[int, dict[str, dict[str, object]]]:
        self.add_file("tests/suite.el", simple_suite(f"(progn (outer.inner) {calls} (should t))"))
        result, _document, check = self.run_crap()
        findings = by_subject(check)
        self.assertEqual(
            set(findings), {"src/core.el:outer.inner", "src/core.el:outer", *NESTED_SUBJECTS},
        )
        return result.returncode, findings

    def test_nested_functions_begin_unexecuted(self) -> None:
        self.add_file("src/core.el", NESTED_SOURCE)
        code, findings = self.run_nested("(outer t) (outer nil)")
        self.assertEqual(code, 1)
        self.assertEqual(
            [(subject, row["value"], row["threshold"]) for subject, row in findings.items()
             if row["blocking"]],
            [(subject, 2.0, 0.0) for subject in NESTED_SUBJECTS],
        )
        self.assertEqual(
            [report_value(findings[subject], "measurement", "hits") for subject in NESTED_SUBJECTS],
            [0, 0],
        )

    def test_nested_function_execution_is_independent(self) -> None:
        self.add_file("src/core.el", NESTED_SOURCE)
        code, findings = self.run_nested("(outer t) (funcall (outer nil))")
        self.assertEqual(code, 1)
        self.assertEqual(findings[NESTED_SUBJECTS[0]]["value"], 2.0)
        self.assertEqual(findings[NESTED_SUBJECTS[0]]["threshold"], 0.0)
        self.assertEqual(findings[NESTED_SUBJECTS[1]]["value"], 1.0)
        self.assertEqual(
            [subject for subject, row in findings.items() if row["blocking"]],
            [NESTED_SUBJECTS[0]],
        )

    def test_nested_functions_can_be_fully_exercised(self) -> None:
        self.add_file("src/core.el", NESTED_SOURCE)
        code, findings = self.run_nested("(funcall (outer t)) (funcall (outer nil))")
        self.assertEqual(code, 0)
        self.assertEqual([findings[subject]["value"] for subject in NESTED_SUBJECTS], [1.0, 1.0])
        self.assertEqual(findings["src/core.el:outer"]["value"], 2.0)
        self.assertFalse(any(row["blocking"] for row in findings.values()))

    def test_nested_subjects_survive_line_moves_and_an_array_name(self) -> None:
        symbol = r'\[\"outer\"\,\[\"inner\"\,1\]\]'
        name = '["outer",["inner",1]]'
        top_subject = "src/core.el:" + json.dumps([name], separators=(",", ":"))
        shifted_source = (
            ";; before\n\n" + NESTED_SOURCE.replace("  (if flag", "\n  (if flag", 1)
            + f"(defun {symbol} () (+ 3 4))\n"
        )
        self.add_file("src/core.el", NESTED_SOURCE)
        original = set(elisp_crap.definition_identities(self.repo, ["src/core.el"]))
        self.assertTrue(set(NESTED_SUBJECTS) <= original)
        self.add_file("src/core.el", shifted_source)
        shifted = elisp_crap.definition_identities(self.repo, ["src/core.el"])
        self.assertCountEqual(shifted, original | {top_subject})
        self.add_file("tests/suite.el", simple_suite(
            f"(progn (outer.inner) (funcall (outer t)) (funcall (outer nil)) ({symbol}) (should t))"
        ))
        result, _document, check = self.run_crap()
        self.assertEqual(result.returncode, 0, output(result))
        findings = by_subject(check)
        self.assertEqual(set(findings), set(shifted))
        self.assertEqual(findings[top_subject]["value"], 1.0)

    def test_a_local_bound_to_an_expression_defines_no_function_of_its_own(self) -> None:
        self.add_file(
            "src/core.el",
            "(defun pair (xs)\n"
            "  (cl-flet ((head #'car)\n"
            "            (tail (lambda (x)\n"
            "                    (cdr x))))\n"
            "    (cons (head xs) (tail xs))))\n",
        )
        self.add_file("tests/suite.el", simple_suite("(should (equal (pair '(1 2)) '(1 2)))"))
        result, _document, check = self.run_crap()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(
            set(by_subject(check)), {"src/core.el:pair", 'src/core.el:["pair",[null,1]]'},
        )

    def test_adjacent_definitions_have_exclusive_end_positions(self) -> None:
        self.add_file("src/core.el", "(defun first () (+ 1 2))(defun second () (+ 3 4))\n")
        self.add_file("tests/suite.el", simple_suite("(should (= (second) 7))"))
        result, _document, check = self.run_crap()
        self.assertEqual(result.returncode, 1, output(result))
        findings = by_subject(check)
        self.assertEqual(report_value(findings["src/core.el:first"], "measurement", "hits"), 0)
        second = report_object(findings["src/core.el:second"], "measurement")
        self.assertEqual(second["hits"], second["points"])

    def test_attribution_never_crosses_files(self) -> None:
        (self.repo / "src/core.el").unlink()
        self.add_file("src/first.el", "(defun alpha () (+ 1 2))\n")
        self.add_file("src/second.el", "(defun bravo () (+ 3 4))\n")
        self.add_file("tests/suite.el", simple_suite("(should (= (bravo) 7))"))
        result, _document, check = self.run_crap()
        self.assertEqual(result.returncode, 1, output(result))
        findings = by_subject(check)
        self.assertEqual(report_value(findings["src/first.el:alpha"], "measurement", "hits"), 0)
        second = report_object(findings["src/second.el:bravo"], "measurement")
        self.assertEqual(second["hits"], second["points"])

    def test_attribution_matches_an_instrumented_alias_to_the_selected_file(self) -> None:
        self.add_file(
            "tests/suite.el",
            "(require 'ert)\n"
            "(ert-deftest sample-one () (should (= (sample-used 1) 2)))\n"
            "(ert-deftest sample-two () (should (= (sample-unused 1) 3)))\n"
            "(ert-run-tests-batch-and-exit t)\n",
        )
        text = crap_config().replace('pattern = "src/*.el"', 'pattern = "src/core.el"')
        self.write_config(text + '''\n[classes.alias]
code = true
description = "The same file selected only for tests"
checks = ["legacy-tests"]
[[rule]]
pattern = "src/alias.el"
class = "alias"
reason = "another path to the instrumented file"
''')
        alias = self.repo / "src/alias.el"
        for hard_link in (False, True):
            with self.subTest(hard_link=hard_link):
                if hard_link:
                    os.link(self.repo / "src/core.el", alias)
                else:
                    alias.symlink_to("core.el")
                try:
                    result, document, check = self.run_crap()
                    self.assertEqual(result.returncode, 0, output(result))
                    evidence = self.check_by_id(document, "legacy-tests")["definitions"]
                    self.assertEqual(
                        {report_value(item, "file") for item in report_array(evidence)}, {"src/alias.el"}
                    )
                    used = report_object(by_subject(check)["src/core.el:sample-used"], "measurement")
                    self.assertGreater(report_field(used, int, "points"), 0)
                    self.assertGreater(report_field(used, int, "hits"), 0)
                finally:
                    alias.unlink()

    def test_empty_and_docstring_only_definitions_are_unmeasured(self) -> None:
        self.add_file("src/core.el", '(defun empty ())\n(defun documented () "Only a docstring.")\n')
        self.add_file("tests/suite.el", simple_suite())
        result, _document, check = self.run_crap()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(check["outcome"], "fail")
        self.assertEqual(check["findings"], [])
        for line, name in enumerate(("empty", "documented"), start=1):
            self.assertIn(
                f"src/core.el:{name}: unmeasured (no Edebug stop point in this definition "
                f"at src/core.el:{line})",
                result.stderr,
            )

    def set_debt_fixture(self) -> None:
        self.add_file("src/core.el", "(defun never (x) (if x (if x 1 2) 3))\n"
                      "(defun small () (+ 1 2))\n")
        self.add_file("tests/suite.el", simple_suite("(should (= (small) 3))"))

    def write_baseline(self, bound: float) -> None:
        self.add_file("crap.toml", baseline_text([
            {"subject": "src/core.el:never", "bound": bound, "reason": "legacy debt"},
            {"subject": "src/core.el:small", "bound": 5, "reason": "now resolved"},
            {"subject": "src/core.el:removed", "bound": 10, "reason": "removed"},
        ], check="crap", metric_version="elisp-edebug/1"))

    def test_ratchet_bounds_and_prune(self) -> None:
        self.set_debt_fixture()
        self.write_config(crap_config(threshold=None))
        result, _document, check = self.run_crap()
        self.assertEqual(result.returncode, 1, output(result))
        findings = by_subject(check)
        self.assertIn("src/core.el:never", findings, output(result))
        self.assertEqual(findings["src/core.el:never"]["value"], 12)
        self.assertIn("value 12.0 exceeds threshold 0.0", result.stderr)
        for bound, code in ((11.99, 1), (12, 0), (15, 0)):
            with self.subTest(bound=bound):
                self.write_baseline(bound)
                result, _document, check = self.run_crap()
                self.assertEqual(result.returncode, code, output(result))
                self.assertEqual(check["satisfied"], code == 0)
                self.assertEqual(by_subject(check)["src/core.el:never"]["covered_by_baseline"], code == 0)
        result, document, check = self.run_crap("--prune", "crap")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertTrue(report_value(document, "prune", "performed"))
        self.assertIn("src/core.el:removed", report_array(check, "resolved_baseline_entries"))
        entries = tomllib.loads(self.read_file("crap.toml"))["entry"]
        self.assertEqual([(item["subject"], item["bound"]) for item in entries], [("src/core.el:never", 12)])

    def test_threshold_must_be_finite(self) -> None:
        for value in ("nan", "inf", "-inf"):
            with self.subTest(value=value):
                self.write_config(crap_config().replace("threshold = 6", f"threshold = {value}"))
                result, document = self.run_json()
                self.assertEqual(result.returncode, 2, output(result))
                self.assertEqual(document["decision"], "error")
                self.assertIn("checks.crap.threshold", result.stderr)
                self.assertIn("finite", result.stderr)

    def test_requires_must_name_an_earlier_elisp_tests_check(self) -> None:
        later = '''\n[checks.later]\nadapter = "tests"\n'''
        later += 'enforcement = "enforced"\n[checks.later.lisp]\nsuite = "tests/suite.el"\n'
        for required, suffix in (("missing", ""), ("smoke", ""), ("later", later)):
            with self.subTest(required=required):
                self.write_config(crap_config(requires=required) + suffix)
                result, document = self.run_json()
                self.assertEqual(result.returncode, 2, output(result))
                self.assertEqual(document["decision"], "error")
                self.assertIn("checks.crap.requires", result.stderr)
                self.assertIn(required, result.stderr)
                self.assertIn("tests check declared earlier", result.stderr)

    def test_failed_required_check_is_unsupported(self) -> None:
        self.add_file("tests/suite.el", simple_suite("(should nil)"))
        result, document, check = self.run_crap()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(self.check_by_id(document, "legacy-tests")["outcome"], "fail")
        self.assertEqual(check["outcome"], "unsupported")
        self.assertEqual(check["findings"], [])
        self.assertIn("coverage unreliable: legacy-tests did not pass", result.stderr)

    def test_no_selected_files_fails(self) -> None:
        text = crap_config().replace('checks = ["legacy-tests", "crap"]',
                                     'checks = ["legacy-tests"]')
        self.write_config(text + '''\n[classes.empty]
code = true
description = "empty selection"
checks = ["crap"]
''')
        result, document = self.run_json()
        check = self.check_by_id(document, "crap")
        self.assertIn("no files selected", result.stderr)
        reason = report_text(check, "reason")
        self.assertIn("lisp:", reason)
        self.assertIn("zero inputs is not a pass", reason)
        self.assertEqual((result.returncode, check["outcome"]), (1, "fail"), output(result))
        self.add_file("tests/suite.el", simple_suite("(should nil)"))
        result, _document, check = self.run_crap()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(check["outcome"], "unsupported")
        self.assertIn("coverage unreliable: legacy-tests did not pass", report_text(check, "reason"))

    def test_missing_instrumentation_is_configuration_error(self) -> None:
        self.add_file("other/uncovered.el", "(defun other () 1)\n")
        self.write_config(uncovered_config())
        result, document = self.run_json()
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(document["decision"], "error")
        for text in ("other/uncovered.el", "crap", "legacy-tests"):
            self.assertIn(text, result.stderr)

    def test_duplicate_identity_names_both_lines(self) -> None:
        self.add_file("src/core.el", "(defun same () (+ 1 2))\n\n(defun same () (+ 3 4))\n")
        self.add_file("tests/suite.el", simple_suite())
        result, _document, check = self.run_crap()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(check["outcome"], "fail")
        for text in ("duplicate function identity src/core.el:same", "src/core.el:1", "src/core.el:3"):
            self.assertIn(text, result.stderr)

    def test_reader_failure_names_file(self) -> None:
        cases = (
            ('(with-temp-file "src/core.el" (insert "(defun broken ("))', "End of file"),
            ('(delete-file "src/core.el")', "No such file"),
        )
        for action, error in cases:
            with self.subTest(error=error):
                self.add_file("src/core.el", MODULE)
                self.add_file("tests/suite.el", simple_suite(f"(progn {action} (should t))"))
                result, document, check = self.run_crap()
                self.assertEqual(result.returncode, 1, output(result))
                self.assertEqual(self.check_by_id(document, "legacy-tests")["outcome"], "pass")
                self.assertEqual(check["outcome"], "fail")
                self.assertIn("Cannot read src/core.el", result.stderr)
                self.assertIn(error, result.stderr)

    def test_complexity_child_failure_and_invalid_result(self) -> None:
        bad_helper = self.base / "bad-helper.el"
        bad_helper.write_text('''\
(defun qg-elisp-complexity-run (_root _files result)
  (with-temp-file result (insert "{\\"definitions\\":[{}]}")))
''', encoding="utf-8")
        wrapper = self.base / "emacs"
        cases = (
            ("""exec "$real_emacs" -Q --batch --eval '(kill-emacs 3)'""", "unsupported", "exit 3"),
            (f'exec "$real_emacs" -Q --batch -l {shlex.quote(str(bad_helper))} --eval "$4"',
             "error", "expected valid complexity definitions"),
        )
        for command, outcome, reason in cases:
            with self.subTest(outcome=outcome):
                env = write_complexity_wrapper(wrapper, command)
                result, _document, check = self.run_crap(env=env)
                self.assertEqual(result.returncode, 1, output(result))
                self.assertEqual(check["outcome"], outcome)
                self.assertIn(reason, result.stderr)

    def test_symbol_names_are_preserved(self) -> None:
        self.add_file("src/core.el", "(defun foo:bar () (+ 1 2))\n"
                      "(defun foo\\ bar () (+ 1 2))\n(defun λ () (+ 1 2))\n"
                      "(defun ## () (+ 1 2))\n")
        self.add_file("tests/suite.el", simple_suite("(should (= (foo:bar) 3))"))
        result, _document, check = self.run_crap()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(set(by_subject(check)), {
            "src/core.el:foo:bar", "src/core.el:foo bar", "src/core.el:λ", "src/core.el:",
        })

    def test_duplicate_complexity_definitions_are_an_error(self) -> None:
        report = ('{"definitions":[{"file":"src/core.el","name":"sample-used",'
                  '"line":2,"end_line":3,"start":1,"end":200,"cc":100}],"definitions":[]}')
        helper = self.base / "duplicate-helper.el"
        helper.write_text('(defun qg-elisp-complexity-run (_root _files result) '
                          f'(with-temp-file result (insert {json.dumps(report)})))\n', encoding="utf-8")
        wrapper = self.base / "emacs"
        env = write_complexity_wrapper(
            wrapper, f'exec "$real_emacs" -Q --batch -l {shlex.quote(str(helper))} --eval "$4"',
        )
        result, _document, check = self.run_crap(env=env)
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(check["outcome"], "error")
        self.assertIn("expected a complexity JSON result", report_text(check, "reason"))
        self.assertIn("duplicate name 'definitions'", report_text(check, "reason"))
        self.assertEqual(check["findings"], [])

    def test_suite_runs_only_once(self) -> None:
        counter = self.base / "suite-runs"
        expression = ('(with-temp-buffer (insert "run\\n") '
                      f'(append-to-file (point-min) (point-max) {json.dumps(str(counter))}))')
        self.add_file(
            "tests/suite.el",
            simple_suite(
                "(progn (sample-used 1) (sample-unused 1) " + expression + " (should t))"
            ),
        )
        result, _document, check = self.run_crap()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(check["outcome"], "pass")
        self.assertEqual(counter.read_text(encoding="utf-8").splitlines(), ["run"])

class ElispCrapTrustTests(TrustCase):
    def test_trusted_policy_refuses_suite_symlink_outside_candidate(self) -> None:
        (self.repo / "a.py").unlink()
        self.add_file("src/core.el", MODULE)
        suite = self.add_file("tests/suite.el", SUITE)
        self.add_file(
            "crap.toml",
            baseline_text([], check="crap", metric_version="elisp-edebug/1"),
        )
        self.write_config(crap_config())
        revision = self.directory_revision()
        outside = self.base / "outside.el"
        outside.write_text(SUITE, encoding="utf-8")
        suite.unlink()
        suite.symlink_to(outside)
        result, document = self.trust_json(revision)
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(document["decision"], "error")
        self.assertIn("checks.legacy-tests.lisp.suite", result.stderr)
        self.assertIn("repository-relative", result.stderr)
