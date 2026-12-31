"""Exercise embedded-program findings across the language readers."""
from __future__ import annotations

import ast
import io
import runpy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from typing import override

from quality_gate.json_input import JsonValue
from support import (
    PARTIAL_EXIT,
    BASE_CONFIG, GATE, FixtureCase, only_finding, output, report_object,
    report_rows, report_value,
)

__all__ = ()

CHECK = "embedded-programs"
CONFIG = BASE_CONFIG + """
[checks.embedded-programs]
adapter = "embedded_programs"
"""


class EmbeddedProgramsTests(FixtureCase):
    @override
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

    def assert_findings(self, expected: list[tuple[str, int, str, int]]) -> None:
        check = self.run_check(1)
        measurements = [report_object(row, "measurement") for row in report_rows(check, "findings")]
        self.assertEqual(
            sorted((measurement.get("path"), measurement.get("line"),
                    measurement.get("language"), measurement.get("definitions"))
                   for measurement in measurements),
            expected,
        )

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
            "language": "python",
            "definitions": 3,
            "message": (
                "sample.py:1: embedded python program defines 3 definitions; put the program in a source "
                "file of its own and pass that file or its text to the process"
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
        self.add_file("sample_no_program.py", 'SHAPE = "(){}"\n')
        self.add_file("sample_refused.sh", "empty='(){}'\nword='f() word'\nbrace='f() {}'\n")
        self.add_file(
            "sample.sh",
            "message='echo hello'\npattern='f() { '\ntemplate=\"${name}() { echo hi; }\"\n",
        )
        check = self.run_check(PARTIAL_EXIT)
        self.assertEqual(report_rows(check, "findings"), [])

    def test_shell_formatted_and_quoted_programs_are_findings(self) -> None:
        self.add_file(
            "sample.sh",
            'interpolated="helper() { echo $1; }"\n'
            'locale=$"second() { echo hi; }"\n'
            "ansic=$'third() {\\x0a  echo \\041\\n}'\n"
            "multiline=$'fourth() {\n  echo hi\n}'\n",
        )
        check = self.run_check(1)
        findings = report_rows(check, "findings")
        self.assertEqual(
            sorted((report_value(finding, "measurement", "line"),
                    report_value(finding, "measurement", "definitions")) for finding in findings),
            [(1, 1), (2, 1), (3, 1), (4, 1)],
        )

    def test_foreign_language_programs_and_heredocs_are_findings(self) -> None:
        self.add_file(
            "sample.py",
            'PROGRAM = "(defun hidden () nil)\\n(defclass Hidden () ())"\n',
        )
        self.add_file(
            "sample.sh",
            'program=\'first() { echo hi; }\nsecond() { echo hi; }\'\n'
            "cat <<'PROGRAM'\n"
            "def heredoc_program():\n"
            "    return 1\n"
            "PROGRAM\n",
        )
        self.add_file(
            "sample.el",
            '(defconst qg-program "f() { :; }\\n(defun hidden () nil)")\n',
        )
        self.assert_findings([
            ("sample.el", 1, "lisp", 1),
            ("sample.py", 1, "lisp", 2),
            ("sample.sh", 1, "bash", 2),
            ("sample.sh", 4, "python", 1),
        ])

    def test_languages_not_present_or_launched_are_not_parsed(self) -> None:
        self.add_file(
            "sample.py",
            'BASH = "first() { echo hi; }\\nsecond() { echo hi; }"\n'
            'LISP = "(defun hidden () nil)\\n(defclass Hidden () ())"\n'
            'import subprocess\nsubprocess.run([command(), LISP])\n',
        )
        self.git("add", "-A")
        env = {**self.default_tool_env(), "PATH": self.restricted_path("git", "python3")}
        result, report = self.run_json("--only", CHECK, env=env)
        self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
        check = self.check_by_id(report, CHECK)
        self.assertEqual(check["outcome"], "pass")
        self.assertEqual(report_rows(check, "findings"), [])

    def test_a_launched_language_still_finds_its_string_program(self) -> None:
        bash = "first() { echo hi; }\nsecond() { echo hi; }"
        lisp = "(defun hidden () nil)\n(defclass Hidden () ())"
        cases = (
            ("bash", bash, lisp, 'subprocess.run(["bash", "-c", LAUNCHED], check=True)'),
            ("lisp", lisp, bash,
             'subprocess.run(["emacs", "-Q", "--batch", "--eval", LAUNCHED], check=True)'),
        )
        env = {
            **self.default_tool_env(),
            "PATH": self.restricted_path("git", "python3", "bash", "emacs"),
        }
        for language, launched, hidden, call in cases:
            with self.subTest(language=language):
                self.add_file(
                    "sample.py",
                    'import subprocess\n\n'
                    f'LAUNCHED = {launched!r}\n'
                    f'HIDDEN = {hidden!r}\n\n'
                    'def run() -> None:\n'
                    '    """Run the launched program held in a string."""\n'
                    f'    {call}\n',
                )
                self.git("add", "-A")
                result, report = self.run_json("--only", CHECK, env=env)
                self.assertEqual(result.returncode, 1, output(result))
                check = self.check_by_id(report, CHECK)
                self.assertEqual(
                    sorted((
                        report_value(row, "measurement", "language"),
                        report_value(row, "measurement", "definitions"),
                    ) for row in report_rows(check, "findings")),
                    [(language, 2)],
                )

    def test_a_visible_async_launch_selects_only_its_interpreter(self) -> None:
        self.add_file(
            "sample.py",
            'import asyncio\n'
            'CODE = "(defun hidden () nil)"\n'
            'TEXT = "unused() { :; }"\n'
            'asyncio.create_subprocess_exec("emacs", "--eval", CODE)\n',
        )
        self.assert_findings([("sample.py", 2, "lisp", 1)])

    def test_a_missing_tool_for_a_launched_language_is_a_named_gap(self) -> None:
        self.add_file(
            "sample.py",
            'import subprocess\n\n'
            'LISP = "(defun hidden () nil)\\n(defclass Hidden () ())"\n\n'
            'def run() -> None:\n'
            '    """Run the Emacs program held in a string."""\n'
            '    subprocess.run(["emacs", "-Q", "--batch", "--eval", LISP], check=True)\n',
        )
        self.git("add", "-A")
        env = {**self.default_tool_env(), "PATH": self.restricted_path("git", "python3")}
        result, report = self.run_json("--only", CHECK, env=env)
        check = self.check_by_id(report, CHECK)
        self.assert_missing_tool(result, check, language="lisp", tool="emacs")
        self.assertNotIn("Traceback", result.stderr)
        self.add_file("sample.el", "(defun hidden () nil)\n")
        self.git("add", "-A")
        result, report = self.run_json("--only", CHECK, env=env)
        check = self.check_by_id(report, CHECK)
        self.assert_missing_tool(result, check, language="lisp", tool="emacs")
        self.assertNotIn("Traceback", result.stderr)

    def test_refused_shell_text_is_no_program(self) -> None:
        self.add_file(
            "sample.sh",
            "empty='(){}'\n"
            "word='f() word'\n"
            "brace='f() {}'\n"
            "unclosed='f() { '\n"
            "valid='first() { echo hi; }'\n",
        )
        check = self.run_check(1)
        measurements = [report_object(row, "measurement") for row in report_rows(check, "findings")]
        self.assertEqual(
            [(measurement.get("line"), measurement.get("language"))
             for measurement in measurements],
            [(5, "bash")],
        )

    def test_shell_batch_handles_assignments_preceding_errors_binary_bodies_and_indented_heredocs(
        self,
    ) -> None:
        self.add_file(
            "sample.py",
            'ASSIGN = "x=1"\n'
            'BROKEN = \'echo "\'\n'
            'AFTER_BROKEN = \'f() { echo "a"; }\'\n'
            'BINARY = \'f() { :; } && { :; }\'\n'
            'PIPE = \'f() { :; } | cat\'\n'
            'NEGATED = \'f() ! { :; } && :\'\n'
            'IF_OPEN = "if true; then"\n'
            'IF_CLOSE = "fi"\n',
        )
        self.add_file(
            "sample.sh",
            "if true; then\n"
            "\tcat <<-PROGRAM\n"
            "\tdef indented():\n"
            "\t    return 1\n"
            "\tPROGRAM\n"
            "fi\n",
        )
        self.assert_findings([
            ("sample.py", 3, "bash", 1),
            ("sample.py", 4, "bash", 1),
            ("sample.py", 5, "bash", 1),
            ("sample.sh", 3, "python", 1),
        ])

    def test_test_and_fixture_files_are_not_measured(self) -> None:
        program = 'PROGRAM = "def hidden():\\n    return 1\\n"\n'
        self.add_file("tests/test_sample.py", program)
        self.add_file("tests/fixtures/sample.txt", program)
        self.add_file("docs.md", program)
        check = self.run_check(PARTIAL_EXIT)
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

    def test_text_with_an_escape_that_lisp_refuses_is_no_program(self) -> None:
        self.add_file("sample.el", '(defvar sample-text "\\"\\\\uses\\"")\n')
        self.assertEqual(self.run_check(PARTIAL_EXIT)["outcome"], "pass")

    def test_language_parsers_count_definitions(self) -> None:
        try:
            from quality_gate.python_programs import _python_program_definitions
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

    def test_shell_line_continued_function_is_counted(self) -> None:
        from quality_gate.shell_lang import _shell_program_definitions

        self.assertEqual(_shell_program_definitions("func\\\ntion f { :; }", "sample.sh:1"), 1)
        self.assertEqual(_shell_program_definitions("fu\\\nn\\\nc\\\ntion f { :; }", "sample.sh:2"), 1)

    def test_program_parsers_prefilter_strings_without_definition_markers(self) -> None:
        from quality_gate import python_programs, shell_lang

        with mock.patch.object(python_programs, "read_python") as parse_python:
            self.assertEqual(python_programs._python_program_definitions("plain value"), 0)
        parse_python.assert_not_called()
        with mock.patch.object(shell_lang, "_bash_accepts") as bash_check:
            self.assertEqual(shell_lang._shell_program_definitions("loss (train)", "sample.sh:1"), 0)
        bash_check.assert_not_called()

    def test_bash_syntax_check_failure_is_an_error(self) -> None:
        from quality_gate import shell_lang
        from quality_gate.runner import RunResult
        from quality_gate.shell_lang import _bash_accepts

        failures = (
            RunResult(("bash", "-n"), "completed", 1, stderr=b"boom"),
            RunResult(("bash", "-n"), "completed", 127, stderr=b"missing"),
            RunResult(("bash", "-n"), "error", None, error="cannot start"),
            RunResult(("bash", "-n"), "budget", None, timed_out=True),
        )
        for result in failures:
            with (
                self.subTest(execution=result.execution, returncode=result.returncode),
                mock.patch.object(shell_lang, "run", return_value=result),
            ):
                with self.assertRaisesRegex(ValueError, r"sample\.sh:1: cannot run bash:"):
                    _bash_accepts("f() { :; }", "sample.sh:1")
                with self.assertRaisesRegex(ValueError, r"sample\.sh:1: cannot run bash:"):
                    shell_lang._shell_program_definitions("f() { :; }", "sample.sh:1")

    def test_bootstrap_runs_modes_and_counts_completed_cases(self) -> None:
        try:
            from quality_gate import unittest_bootstrap

            output_stream = io.StringIO()
            runner = unittest.TextTestRunner(
                stream=output_stream, verbosity=0, resultclass=unittest_bootstrap._CompletedResult,
            )
            result = runner._makeResult()
            assert isinstance(result, unittest_bootstrap._CompletedResult)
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
            old_resultclass = unittest.TextTestRunner.resultclass
            try:
                with mock.patch.object(unittest, "main") as main:
                    main.return_value.result.wasSuccessful.return_value = True
                    self.assertEqual(unittest_bootstrap._main(["boot", "0", "unittest", "-q"]), 0)
                    self.assertIs(unittest.TextTestRunner.resultclass, unittest_bootstrap._CompletedResult)
                    main.return_value.result.wasSuccessful.return_value = False
                    self.assertEqual(unittest_bootstrap._main(["boot", "0", "unittest", "-q"]), 1)
                with mock.patch.object(runpy, "run_path") as run_path:
                    self.assertEqual(
                        unittest_bootstrap._main(["boot", "0", "script", "program.py", "arg"]), 0,
                    )
                    run_path.assert_called_once_with("program.py", run_name="__main__")
            finally:
                unittest.TextTestRunner.resultclass = old_resultclass
                sys.argv = old_argv
                sys.path = old_path
            with tempfile.TemporaryDirectory() as directory:
                script = Path(directory) / "run_suite.py"
                script.write_text(
                    "import unittest\n"
                    "class Sample(unittest.TestCase):\n"
                    "    def test_pass(self):\n"
                    "        self.assertTrue(True)\n"
                    "suite = unittest.defaultTestLoader.loadTestsFromTestCase(Sample)\n"
                    "unittest.TextTestRunner().run(suite)\n",
                    encoding="utf-8",
                )
                run = subprocess.run(
                    [sys.executable, "-I", str(GATE / "quality_gate" / "unittest_bootstrap.py"),
                     "0", "script", str(script)],
                    capture_output=True, text=True, check=False,
                )
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertIn("CompletedUnskippedTests: 1", run.stderr)
        except (ImportError, AttributeError, NotImplementedError, TypeError) as error:
            self.fail(f"bootstrap runner unavailable: {error}")

    def test_literal_readers_render_strings(self) -> None:
        try:
            from quality_gate.json_input import JsonObject
            from quality_gate.python_programs import (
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
            ansic: JsonObject = {
                "Type": "SglQuoted", "Pos": {"Line": 3}, "Dollar": True,
                "Value": r"a\x0a\041\tb",
            }
            double: JsonObject = {
                "Type": "DblQuoted", "Pos": {"Line": 2}, "Parts": [{"Type": "Lit", "Value": "x"}],
            }
            expanded: JsonObject = {
                "Type": "DblQuoted", "Pos": {"Line": 4}, "Dollar": True,
                "Parts": [{"Type": "Lit", "Value": "echo "}, {"Type": "ParamExp"}],
            }
            self.assertEqual(_shell_single_literal(single, fields), (1, "true"))
            self.assertEqual(_shell_single_literal(ansic, fields), (3, "a\n!\tb"))
            self.assertEqual(_shell_double_literal(double, fields), (2, "x"))
            self.assertEqual(_shell_double_literal(expanded, fields), (4, "echo $1"))
        except (ImportError, NotImplementedError) as error:
            self.fail(f"missing literal reader: {error}")

    def test_elisp_programs_file_validates_rows(self) -> None:
        try:
            from quality_gate.elisp_lang import _elisp_texts_file
            from quality_gate.embedded_programs import SourceText

            self.assertEqual(
                _elisp_texts_file(
                    {"sample.el": ([[2, "(defun sample () nil)"]], None)},
                    Path("sample.el"), "sample.el",
                ),
                [SourceText("sample.el", 2, "(defun sample () nil)")],
            )
            bad_rows: tuple[list[JsonValue], ...] = (
                [True, "text"], [0, "text"], [1, 3],
            )
            for bad in bad_rows:
                with self.assertRaises(ValueError):
                    _elisp_texts_file({"sample.el": (bad, None)}, Path("sample.el"), "sample.el")
        except (ImportError, NotImplementedError) as error:
            self.fail(f"missing elisp programs reader: {error}")
