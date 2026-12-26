"""Prove the printed check log states passing checks once and carries failures in full."""
from __future__ import annotations

import unittest
from unittest import mock

from support import (
    BASE_CONFIG,
    PYTHON_TEST_HEADER,
    FixtureCase,
    output,
    report_array,
    report_object,
    report_rows,
    report_text,
    report_value,
)
from support_python_tests import tests_config

__all__ = ()


CONFIG = BASE_CONFIG + """
[checks.path-scope]
adapter = "path_scope"

[checks.comments]
adapter = "comments"
"""


class QuietLogTests(FixtureCase):
    def test_passing_check_line_reports_counts_and_does_not_grow_with_left_out_files(self) -> None:
        self.write_config(CONFIG)
        self.add_file("pkg/settings.md", "value = 1\n")
        for index in range(2):
            self.add_file(f"tests/case_{index}.txt", "value\n")
        self.commit_all()
        checks = ("--only", "path-scope", "comments", "smoke")
        first, initial = self.run_json(*checks, env=self.default_tool_env())
        self.assertEqual(first.returncode, 0, output(first))
        self.add_file("script.sh", "#!/bin/bash\nexit 0\n")
        for index in range(2, 40):
            self.add_file(f"tests/case_{index}.txt", "value\n")
        self.commit_all()
        result, document = self.run_json(*checks, env=self.default_tool_env())
        self.assertGreater(len(report_rows(document, "ledger")), len(report_rows(initial, "ledger")))
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(len(result.stderr.splitlines()), len(first.stderr.splitlines()))
        path_line, = [
            line for line in result.stderr.splitlines()
            if line.startswith("check: path-scope (path_scope): passed (")
        ]
        self.assertRegex(path_line, r"\d+ files measured, \d+\.\d+s")
        self.assertIn("not measured: 40 (class 'fixture' is not selected)", path_line)
        check = self.check_by_id(document, "path-scope")
        measurement = report_object(check, "measurement")
        left_out = report_object(measurement, "left_out")
        self.assertEqual(len(report_array(left_out, "class 'fixture' is not selected")), 40)
        for index in range(40):
            self.assertNotIn(f"tests/case_{index}.txt", result.stderr)
        comment_line, = [
            line for line in result.stderr.splitlines()
            if line.startswith("check: comments (comments): passed (")
        ]
        self.assertRegex(comment_line, r"\d+ distinct source findings measured, \d+\.\d+s")
        self.assertIn("not measured:", comment_line)
        self.assertIn("no comments reader", comment_line)

    def test_failing_check_prints_every_blocking_finding_once_and_json_keeps_places(self) -> None:
        self.write_config(CONFIG)
        self.add_file(
            "pkg/settings.md",
            "# note\n"
            'first = "/home/alice/settings"\n'
            'second = "/home/bob/settings"\n'
            'third = "/home/alice/settings"\n',
        )
        self.add_file("tests/ignored.txt", "value\n")
        self.commit_all()
        result, document = self.run_json("--only", "path-scope")
        self.assertEqual(result.returncode, 1, output(result))
        finding_lines = [
            line for line in result.stderr.splitlines()
            if line.startswith("check: path-scope: path_scope/path-scope:")
        ]
        self.assertEqual(len(finding_lines), 2, result.stderr)
        for line in finding_lines:
            self.assertRegex(line, r"pkg/settings\.md:\d+")
            self.assertIn("exceeds threshold 0 (bound 0)", line)
        repeated, = [line for line in finding_lines if "/home/alice/settings" in line]
        self.assertIn("value 2", repeated)
        self.assertIn("pkg/settings.md:2", repeated)
        self.assertIn("pkg/settings.md:4", repeated)
        self.assertIn("check: path-scope: failed (", result.stderr)
        self.assertEqual(
            result.stderr.splitlines()[-1], "check: --json holds every detail this log leaves out",
        )
        self.assertNotIn("tests/ignored.txt", result.stderr)
        check = self.check_by_id(document, "path-scope")
        self.assertEqual(len(report_rows(check, "findings")), 2)
        left_out = report_object(report_object(check, "measurement"), "left_out")
        self.assertIn(
            "tests/ignored.txt",
            report_array(left_out, "class 'fixture' is not selected"),
        )

    def test_threshold_error_keeps_the_rejected_subject_in_the_report(self) -> None:
        from quality_gate import source_chars, thresholds

        bad = thresholds.Finding("duplicate", 1, "a.py:2", rule="source_chars/character")
        with mock.patch.object(source_chars, "_measure_source_chars", return_value=[bad, bad]):
            result, document = self.run_json("--only", "smoke")
        check = self.check_by_id(document, "smoke")
        self.assertEqual(check["outcome"], "error", result.stderr)
        message = "duplicate measured subject 'duplicate'"
        self.assertIn(message, result.stderr)
        self.assertIn("output", check)
        self.assertIn(message, report_text(check, "output"))

    def test_failed_suite_keeps_name_condition_output_and_resources(self) -> None:
        self.add_file(
            "tests/test_failing.py",
            PYTHON_TEST_HEADER
            + "\nclass Failing(unittest.TestCase):\n"
            "    def test_broken(self):\n"
            "        print('printed-output-marker')\n"
            "        print('x' * 5000)\n"
            "        self.assertTrue(False, 'condition-marker')\n",
        )
        self.write_config(tests_config())
        result, document = self.run_json(env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        self.assertIn("check: tests: failed (1 tests", result.stderr)
        self.assertIn("check: tests: tests/failure: test_failing.Failing.test_broken", result.stderr)
        self.assertRegex(result.stderr, r'tests/test_failing\.py", line \d+')
        self.assertIn("condition-marker", result.stderr)
        self.assertIn("printed-output-marker", result.stderr)
        self.assertIn("slowest tests:", result.stderr)
        self.assertIn("highest-memory tests:", result.stderr)
        check = self.check_by_id(document, "tests")
        self.assertIn("output", check)
        self.assertIn("printed-output-marker", report_text(check, "output"))
        self.assertNotIn("printed-output-marker", report_text(check, "diagnostics", "output_tail"))
        finding, = report_rows(check, "findings")
        self.assertIn("condition-marker", report_text(finding, "measurement", "failure"))
        self.assertEqual(
            result.stderr.splitlines()[-1],
            "check: --json holds every detail this log leaves out",
        )

    def test_passing_suite_prints_one_line_and_keeps_resources_in_json(self) -> None:
        self.add_file(
            "tests/test_passing.py",
            PYTHON_TEST_HEADER
            + "\nclass Passing(unittest.TestCase):\n"
            "    def test_ok(self):\n"
            "        self.assertTrue(True)\n",
        )
        self.write_config(tests_config())
        result, document = self.run_json(env=self.default_tool_env())
        self.assertEqual(result.returncode, 0, output(result))
        self.assertNotIn("slowest tests", result.stderr)
        self.assertNotIn("highest-memory tests", result.stderr)
        suite_line, = [
            line for line in result.stderr.splitlines()
            if line.startswith("check: tests (tests): passed (")
        ]
        self.assertRegex(suite_line, r"\d+ tests, .*\d+\.\d+s")
        check = self.check_by_id(document, "tests")
        resources = report_value(check, "test_resources")
        self.assertIsInstance(resources, dict)
        assert isinstance(resources, dict)
        self.assertIn("slowest_tests", resources)
        self.assertIn("highest_memory_tests", resources)

    def test_failing_suite_consumer_prints_suite_resources(self) -> None:
        self.add_file(
            "tests/test_run.py",
            PYTHON_TEST_HEADER
            + "\nclass Run(unittest.TestCase):\n"
            "    def test_run(self):\n"
            "        self.assertTrue(True)\n",
        )
        self.add_file(
            "tests/test_other.py",
            PYTHON_TEST_HEADER
            + "\nclass Other(unittest.TestCase):\n"
            "    def test_other(self):\n"
            "        self.assertTrue(True)\n",
        )
        self.write_config(
            tests_config(
                run='["{python}", "-m", "unittest", "discover", "-s", "tests", "-p", "test_run.py"]',
            ) + "\n[checks.verification]\nadapter = \"verification\"\n"
        )
        result, document = self.run_json("--only", "verification", env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        self.assertRegex(result.stderr, r"check: tests \(tests\): passed \(\d+ tests,")
        self.assertIn("slowest tests:", result.stderr)
        self.assertIn("highest-memory tests:", result.stderr)
        check = self.check_by_id(document, "verification")
        self.assertEqual(check["outcome"], "fail", output(result))
        self.assertIn("tests/test_other.py", result.stderr)

    def test_a_failing_suite_does_not_print_an_independent_suites_resources(self) -> None:
        self.add_file("tests/test_ok.py", PYTHON_TEST_HEADER + """
class Cases(unittest.TestCase):
    def test_ok(self):
        self.assertTrue(True)
""")
        self.add_file("tests/fail.py", "raise SystemExit(1)\n")
        other = tests_config(run='["{python}", "tests/fail.py"]')
        bad = other[other.index("[checks."):].replace("checks.tests", "checks.bad")
        self.write_config(tests_config() + bad)
        result, document = self.run_json(env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(self.check_by_id(document, "tests")["outcome"], "pass")
        self.assertEqual(self.check_by_id(document, "bad")["outcome"], "fail")
        self.assertIn("check: bad: slowest tests:", result.stderr)
        self.assertNotIn("check: tests: slowest tests:", result.stderr)
        self.assertNotIn("check: tests: highest-memory tests:", result.stderr)

    def test_unresolved_places_are_a_counted_gap_not_lines(self) -> None:
        self.write_config(BASE_CONFIG + '\n[checks.module-graph]\nadapter = "module_graph"\n')
        first, initial = self.run_json("--only", "module-graph")
        self.assertEqual(first.returncode, 0, output(first))
        for index in range(5):
            self.add_file(f"pkg/mod_{index}.py", "import runpy\nrunpy.run_path('missing')\n")
        result, document = self.run_json("--only", "module-graph")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(len(result.stderr.splitlines()), len(first.stderr.splitlines()))
        self.assertNotIn("unresolved path load", result.stderr)
        line, = [
            item for item in result.stderr.splitlines()
            if item.startswith("check: module-graph (module_graph): passed (")
        ]
        self.assertRegex(line, r"\d+ modules measured, \d+\.\d+s")
        self.assertIn("not measured: 5 (unresolved dependencies)", line)
        check = self.check_by_id(document, "module-graph")
        self.assertEqual(len(report_rows(check, "measurement", "unresolved")), 5)
        before = self.check_by_id(initial, "module-graph")
        self.assertEqual(
            len(report_array(check, "measurement", "modules")),
            len(report_array(before, "measurement", "modules")) + 5,
        )


if __name__ == "__main__":
    unittest.main()
