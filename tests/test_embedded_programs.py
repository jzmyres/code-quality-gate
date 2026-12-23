"""Exercise embedded-program findings across the language readers."""
from __future__ import annotations

import ast
import io
import runpy
import subprocess
import sys
import unittest
from unittest import mock

from support import BASE_CONFIG, GATE, FixtureCase, only_finding, output, report_rows, report_value

__all__ = ()

CHECK = "embedded-programs"
CONFIG = BASE_CONFIG + """
[checks.embedded-programs]
adapter = "embedded_programs"
"""


class EmbeddedProgramsTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        self.write_config(CONFIG)

    def run_report(self, expected: int) -> tuple[object, dict[str, object]]:
        self.git("add", "-A")
        result, report = self.run_json("--only", CHECK, env=self.default_tool_env())
        self.assertEqual(result.returncode, expected, output(result))
        self.stderr = result.stderr
        return result, report

    def run_check(self, expected: int) -> dict[str, object]:
        _, report = self.run_report(expected)
        return self.check_by_id(report, CHECK)

    def test_plain_string_program_names_file_line_definitions_and_fix(self) -> None:
        self.add_file(
            "sample.py",
            'PROGRAM = """\\\ndef first():\n    return 1\n\nclass Second:\n'
            '    def method(self):\n        return 2\n"""\n',
        )
        check = self.run_check(1)
        finding = only_finding(check)
        self.assertEqual(finding["location"], "sample.py:1")
        self.assertEqual(finding["locations"], [{"path": "sample.py", "start_line": 1, "end_line": 1}])
        self.assertEqual(report_value(check, "measurement", "findings"), [{
            "path": "sample.py",
            "line": 1,
            "definitions": 3,
            "message": (
                "sample.py:1: embedded program defines 3 definitions; put the program in a source file "
                "of its own and pass that file or its text to the process"
            ),
        }])
        self.assertIn("put the program in a source file of its own", self.stderr)
        self.assertIn("pass that file or its text to the process", self.stderr)

    def test_formatted_string_program_is_a_finding(self) -> None:
        self.add_file(
            "sample.py",
            'PROGRAM = f"""\ndef formatted():\n    return {1}\n"""\n',
        )
        check = self.run_check(1)
        finding = only_finding(check)
        self.assertEqual(report_value(finding, "measurement", "definitions"), 1)
        self.assertEqual(finding["location"], "sample.py:1")

    def test_text_stays_text(self) -> None:
        self.add_file(
            "sample.py",
            'PROSE = "def and class are ordinary words"\n'
            'REGEX = r"def\\s+\\w+\\(\\s*\\).*:"\n'
            'TEMPLATE = "def {name}():\\n    return 1\\n"\n'
            'FORMATTED_TEMPLATE = f"def {name}():\\n    pass\\n"\n'
            'DATA = "{\\"def\\": \\"value\\"}"\n'
            'COMMAND = "python3 -c \'print(1)\'"\n',
        )
        self.add_file("sample.el", '(defconst qg-prose "plain words only")\n')
        self.add_file("sample.sh", "message='echo hello'\npattern='f() { '\n")
        check = self.run_check(0)
        self.assertEqual(report_rows(check, "findings"), [])

    def test_test_and_fixture_files_are_not_measured(self) -> None:
        program = 'PROGRAM = "def hidden():\\n    return 1\\n"\n'
        self.add_file("tests/test_sample.py", program)
        self.add_file("tests/fixtures/sample.txt", program)
        self.add_file("docs.md", program)
        check = self.run_check(0)
        self.assertEqual(report_rows(check, "findings"), [])

    def test_one_rule_measures_python_lisp_and_shell(self) -> None:
        self.add_file("sample.py", 'PROGRAM = "def python_program():\\n    return 1\\n"\n')
        self.add_file(
            "sample.el",
            '(defconst qg-program "(defun lisp-program () nil)\n(defclass LispClass () ())")\n',
        )
        self.add_file("sample.sh", "program='first() { echo hi; }\nsecond() { echo hi; }'\n")
        _, report = self.run_report(1)
        check = self.check_by_id(report, CHECK)
        findings = report_rows(check, "findings")
        self.assertEqual(
            [finding["rule"] for finding in findings],
            ["embedded_programs/embedded-program"] * 3,
        )
        self.assertEqual(
            sorted((report_value(finding, "measurement", "path"),
                    report_value(finding, "measurement", "definitions")) for finding in findings),
            [("sample.el", 2), ("sample.py", 1), ("sample.sh", 2)],
        )
        ledger = {
            (row["language"], row["status"]) for row in report_rows(report, "ledger")
            if row["rule"] == "embedded_programs"
        }
        self.assertEqual(ledger, {("python", "measured"), ("lisp", "measured"), ("bash", "measured")})

    def test_gate_bootstrap_is_a_source_file(self) -> None:
        script = GATE / "quality_gate" / "unittest_bootstrap.py"
        self.assertTrue(script.is_file(), str(script))
        run = subprocess.run(
            [sys.executable, "-I", str(script), "0", "unittest", "--help"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("usage: unittest_bootstrap.py", run.stdout)

    def test_language_parsers_count_definitions(self) -> None:
        try:
            from quality_gate.python_lang import _python_program_definitions
            from quality_gate.shell_lang import _shell_program_definitions
            python_definitions = _python_program_definitions(
                "def first():\n    pass\nclass Second:\n    pass\n")
            python_prose = _python_program_definitions("prose only")
            shell_definitions = _shell_program_definitions(
                "first() { echo hi; }\nsecond() { echo hi; }\n", "sample.sh:1")
            shell_prose = _shell_program_definitions("echo hello", "sample.sh:2")
        except (ImportError, NotImplementedError) as error:
            self.fail(f"missing program definition parsers: {error}")
        self.assertEqual(python_definitions, 2)
        self.assertEqual(python_prose, 0)
        self.assertEqual(shell_definitions, 2)
        self.assertEqual(shell_prose, 0)

    def test_bootstrap_runs_modes_and_counts_completed_cases(self) -> None:
        try:
            from quality_gate import unittest_bootstrap

            output_stream = io.StringIO()
            runner = unittest_bootstrap._CompletedRunner(stream=output_stream, verbosity=0)
            result = runner._makeResult()
            case = unittest.FunctionTestCase(lambda: None)
            result.startTest(case)
            result.addSubTest(case, case, None)
            result.addSkip(case, "skip")
            result.stopTest(case)
            with mock.patch.object(sys, "stderr", output_stream):
                result.stopTestRun()
            self.assertEqual(result.completed, 1)
            self.assertIn("CompletedUnskippedTests: 1", output_stream.getvalue())
            old_argv, old_path = list(sys.argv), list(sys.path)
            try:
                with mock.patch.object(unittest, "main") as main:
                    main.return_value.result.wasSuccessful.return_value = True
                    self.assertEqual(unittest_bootstrap._main(["boot", "0", "unittest", "-q"]), 0)
                    main.return_value.result.wasSuccessful.return_value = False
                    self.assertEqual(unittest_bootstrap._main(["boot", "0", "unittest", "-q"]), 1)
                with mock.patch.object(runpy, "run_path") as run_path:
                    self.assertEqual(
                        unittest_bootstrap._main(["boot", "0", "script", "program.py", "arg"]), 0,
                    )
                    run_path.assert_called_once_with("program.py", run_name="__main__")
            finally:
                sys.argv = old_argv
                sys.path = old_path
        except (ImportError, AttributeError, NotImplementedError, TypeError) as error:
            self.fail(f"bootstrap runner unavailable: {error}")

    def test_literal_readers_render_strings(self) -> None:
        try:
            from quality_gate.json_input import JsonObject
            from quality_gate.python_lang import (
                _embedded_python_literals,
                _joined_literal,
                _joined_nested,
            )
            from quality_gate.shell_lang import (
                _ShellFields,
                _shell_double_literal,
                _shell_single_literal,
            )
            module = ast.parse('f"def f():\\n    return {1}\\n"')
            statement = module.body[0]
            assert isinstance(statement, ast.Expr)
            joined = statement.value
            assert isinstance(joined, ast.JoinedStr)
            self.assertEqual(_joined_literal(joined), (1, "def f():\n    return 0\n"))
            self.assertEqual(
                list(_embedded_python_literals(module)), [(1, "def f():\n    return 0\n")],
            )
            nested = ast.parse('f"{\'inner\'}"').body[0]
            assert isinstance(nested, ast.Expr)
            assert isinstance(nested.value, ast.JoinedStr)
            self.assertEqual(list(_joined_nested(nested.value)), [(1, "inner")])
            fields = _ShellFields("sample.sh", b"")
            single: JsonObject = {"Type": "SglQuoted", "Pos": {"Line": 1}, "Value": "true"}
            double: JsonObject = {
                "Type": "DblQuoted", "Pos": {"Line": 2}, "Parts": [{"Type": "Lit", "Value": "x"}],
            }
            self.assertEqual(_shell_single_literal(single, fields), (1, "true"))
            self.assertEqual(_shell_double_literal(double, fields), (2, "x"))
        except (ImportError, NotImplementedError) as error:
            self.fail(f"missing literal reader: {error}")
