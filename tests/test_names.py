"""Exercise naming rules through the gate on disposable repositories."""
from __future__ import annotations

import subprocess
import unittest

from support import BASE_CONFIG, GATE, FixtureCase, output, report_object, report_rows

from quality_gate import adapters, names
from quality_gate.files import SourceLanguage

__all__ = ()


NAMES_POLICY = BASE_CONFIG + '''
[names]
banned = ["data", "x"]
min_length = 2

[checks.names]
adapter = "names"

'''

LINT_POLICY = BASE_CONFIG + '''
[checks.lint]
adapter = "lint"
'''


class NamesTests(FixtureCase):
    def check_names(self) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        self.add_file("sample.sh", "#!/bin/bash\nx=1\n")
        self.write_config(NAMES_POLICY)
        result, document = self.run_json("--only", "names")
        self.assertEqual(result.returncode, 1, output(result))
        return result, self.check_by_id(document, "names")

    def test_ruff_rejects_a_mixed_case_python_function(self) -> None:
        self.write_config(LINT_POLICY)
        self.add_file("ruff.toml", (GATE / "ruff.toml").read_bytes())
        self.add_file("a.py", '"""Demonstrate the casing rule."""\ndef CalculateTotal() -> int:\n'
                      '    """Provide the value used by the fixture consumer."""\n    return 1\n')

        result, document = self.run_json("--only", "lint", env=self.default_tool_env())

        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(document, "lint")
        self.assertEqual([row["rule"] for row in report_rows(check, "measurement", "diagnostics")], ["N802"])

    def test_rejects_banned_bindings_in_python_and_elisp(self) -> None:
        self.add_file("a.py", "\ndef calculate(data):\n    return data\n")
        self.add_file("sample.el", "(defun sample-compute (data) data)\n(setq x 1)\n")

        _, check = self.check_names()

        self.assertTrue(
            all(row["blocking"] and row["threshold"] == 0 for row in report_rows(check, "findings"))
        )
        self.assertEqual([
            (row["path"], row["line"], row["name"], row["rule"])
            for row in report_rows(check, "measurement", "findings")
        ], [
            ("a.py", 2, "data", "banned"),
            ("sample.el", 1, "data", "banned"),
            ("sample.el", 2, "x", "banned"),
        ])

    def test_rejects_short_bindings_in_python_and_elisp(self) -> None:
        self.add_file("a.py", "q = 1\n")
        self.add_file("sample.el", "(defvar sample-count (let ((q 1)) q))\n")

        _, check = self.check_names()

        self.assertEqual([
            (row["path"], row["line"], row["name"], row["rule"])
            for row in report_rows(check, "measurement", "findings")
        ], [("a.py", 1, "q", "min_length"), ("sample.el", 1, "q", "min_length")])

    def test_rejects_an_elisp_global_without_the_file_prefix(self) -> None:
        self.add_file("sample.el", "(eval-and-compile\n  (defalias 'calculate #'identity))\n")

        result, check = self.check_names()

        finding, = report_rows(check, "measurement", "findings")
        self.assertEqual((finding["path"], finding["line"], finding["name"], finding["rule"]),
                         ("sample.el", 2, "calculate", "file_prefix"))
        self.assertIn("expected prefix 'sample-'", result.stderr)

    def test_rejects_an_elisp_private_global_with_a_single_dash(self) -> None:
        self.add_file("sample.el", "(defun sample-internal-compute () 1)\n")

        result, check = self.check_names()

        finding, = report_rows(check, "measurement", "findings")
        self.assertEqual((finding["name"], finding["rule"]), ("sample-internal-compute", "private_prefix"))
        self.assertIn("expected prefix 'sample--'", result.stderr)

    def test_clean_names_exclude_shell_without_a_reader(self) -> None:
        self.add_file(
            "a.py", "from math import prod\n\n"
            "def calculate(values):\n"
            "    match values:\n"
            "        case {'count': count, **remaining}:\n"
            "            return count, remaining\n"
            "    for x, q in values:\n"
            "        return prod(q for _, q in values)\n"
            "    _ = None\n",
        )
        self.add_file(
            "sample.el", "(defun sample--internal-compute (values)\n"
            "  (dolist (x values) (identity x))\n"
            "  '(defvar data 1))\n",
        )
        self.add_file("sample.sh", "#!/bin/bash\nx=1\n")
        self.write_config(NAMES_POLICY)
        result, document = self.run_json("--only", "names")
        self.assertEqual(result.returncode, 0, output(result))
        check = self.check_by_id(document, "names")
        self.assertEqual((check["outcome"], check["reason"]), ("pass", None))
        self.assertNotIn("missing_readers", report_object(check.get("measurement", {})))
        self.assertEqual(
            [row for row in report_rows(document, "ledger")
             if row["check"] == "names" and row["language"] == "bash"],
            [{
                "check": "names", "rule": "names", "language": "bash",
                "status": "excluded", "reason": "the check leaves out class bash",
                "paths": ["sample.sh"],
            }],
        )
        self.assertNotIn("bash: not measured (no names reader)", result.stderr)
        rule = adapters.ADAPTERS["names"].profile_rule
        self.assertTrue(rule.required)
        self.assertTrue(rule.supports(SourceLanguage.PYTHON, adapters.language_drivers()))
        self.assertTrue(rule.supports(SourceLanguage.LISP, adapters.language_drivers()))
        self.assertFalse(rule.supports(SourceLanguage.BASH, adapters.language_drivers()))

    def test_python_reader_preserves_encoded_names_and_reports_syntax_errors(self) -> None:
        from quality_gate import comments, names, python_lang, runner

        path = self.add_file("encoded.py", b"# coding: latin-1\ncaf\xe9 = 1\n")
        broken = self.add_file("broken.py", "def invalid(:\n")
        source = comments.CommentSource(
            self.repo, runner.CheckDeadline.remaining, 30,
        )

        expected = [names.Binding("encoded.py", 2, "caf\u00e9")]
        self.assertEqual(python_lang._python_names(path, path.name), expected)
        bindings, errors = python_lang.measure_names(source, [broken.name, path.name])

        self.assertEqual(bindings, expected)
        failure, = errors
        self.assertEqual(failure.path, "broken.py")
        self.assertIn("invalid syntax", failure.text)

    def test_elisp_reader_preserves_global_flags_and_reports_reader_errors(self) -> None:
        from quality_gate import comments, elisp_lang, names, runner

        path = self.add_file("sample.el", "(defun sample-build\n    (values) values)\n")
        broken = self.add_file("broken.el", ")\n")
        source = comments.CommentSource(
            self.repo, runner.CheckDeadline.remaining, 30,
        )

        expected = [
            names.Binding("sample.el", 1, "sample-build", global_symbol=True),
            names.Binding("sample.el", 2, "values"),
        ]
        reports = {"sample.el": ([[1, "sample-build", True], [2, "values", False]], None)}
        self.assertEqual(elisp_lang._elisp_names_file(reports, path, path.name), expected)
        bindings, errors = elisp_lang.measure_names(source, [broken.name, path.name])

        self.assertEqual(bindings, expected)
        failure, = errors
        self.assertEqual(failure.path, "broken.el")
        self.assertIn("Emacs Lisp source with a reader error", failure.text)


class NameHelperContractTests(unittest.TestCase):
    def test_elisp_prefix_chooses_file_or_private_prefix(self) -> None:
        self.assertEqual(names._elisp_prefix("sample", "sample-run"), ("file_prefix", "sample-"))
        self.assertEqual(
            names._elisp_prefix("sample", "sample-run-private-now"), ("file_prefix", "sample-"),
        )
        for private in (
            "sample-internal-run", "sample-private-run", "sample-run-internal", "sample-run-private",
            "sample-_run", "sample--run", "sample-run--now",
        ):
            with self.subTest(name=private):
                self.assertEqual(
                    names._elisp_prefix("sample", private), ("private_prefix", "sample--"),
                )
