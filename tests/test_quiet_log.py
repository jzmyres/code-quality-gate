"""Prove the printed check log states passing checks once and carries failures in full."""
from __future__ import annotations

import unittest
from unittest import mock

from support import (
    PARTIAL_EXIT,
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
        self.assertEqual(first.returncode, PARTIAL_EXIT, output(first))
        self.add_file("script.sh", "#!/bin/bash\nexit 0\n")
        for index in range(2, 40):
            self.add_file(f"tests/case_{index}.txt", "value\n")
        self.commit_all()
        result, document = self.run_json(*checks, env=self.default_tool_env())
        self.assertGreater(len(report_rows(document, "ledger")), len(report_rows(initial, "ledger")))
        self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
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
        self.add_file(
            "tests/fail.py",
            "import unittest\n\nclass Fail(unittest.TestCase):\n"
            "    def test_fail(self):\n        self.fail('deliberate')\n",
        )
        other = tests_config(
            run='["{python}", "-m", "unittest", "discover", "-s", "tests", "-p", "fail.py"]',
        )
        bad = other[other.index("[checks."):].replace("checks.tests", "checks.bad")
        self.write_config(tests_config() + bad)
        result, document = self.run_json(env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(self.check_by_id(document, "tests")["outcome"], "pass")
        self.assertEqual(self.check_by_id(document, "bad")["outcome"], "fail")
        self.assertIn("check: bad: slowest tests:", result.stderr)
        self.assertNotIn("check: tests: slowest tests:", result.stderr)
        self.assertNotIn("check: tests: highest-memory tests:", result.stderr)

    def test_path_scope_gap_survives_a_renamed_measurement_field(self) -> None:
        from dataclasses import replace

        from quality_gate import adapters, path_scope
        from quality_gate.adapter_core import AdapterContext
        from quality_gate.gate_result import CheckResult

        self.write_config(CONFIG)
        self.add_file("pkg/settings.md", "value = 1\n")
        for index in range(3):
            self.add_file(f"tests/case_{index}.txt", "value\n")
        self.commit_all()
        descriptor = path_scope.ADAPTER
        assert descriptor.run is not None
        original = descriptor.run
        measured: list[CheckResult] = []

        def renamed(context: AdapterContext) -> CheckResult:
            result = original(context)
            measured.append(result)
            measurement = dict(result.measurement or {})
            measurement["excluded_paths"] = measurement.pop("left_out")
            result.measurement = measurement
            return result

        with mock.patch.dict(adapters.ADAPTERS, {"path_scope": replace(descriptor, run=renamed)}):
            result, _document = self.run_json("--only", "path-scope")
        self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
        line, = [
            item for item in result.stderr.splitlines()
            if item.startswith("check: path-scope (path_scope): passed (")
        ]
        self.assertIn("not measured: 3 (class 'fixture' is not selected)", line)
        gap, = [
            entry for entry in measured[0].ledger
            if entry.get("kind") == "gap" and entry["reason"] == "class 'fixture' is not selected"
        ]
        self.assertEqual((gap["count"], gap["status"]), (3, "excluded"))

    def test_registered_check_modules_do_not_print(self) -> None:
        import ast
        import inspect
        from pathlib import Path

        from quality_gate import adapters

        modules = set()
        for descriptor in adapters.ADAPTERS.values():
            if descriptor.run is None:
                continue
            source = inspect.getsourcefile(inspect.unwrap(descriptor.run))
            if source is None:
                self.fail(f"no source file for {descriptor.name}")
            modules.add(Path(source))
        for path in sorted(modules):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            printed = [
                node.lineno for node in ast.walk(tree)
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id == "print"
            ]
            self.assertEqual(printed, [], f"{path}: check module prints")

    def test_gap_writer_refuses_missing_reasons_and_nonpositive_counts(self) -> None:
        from quality_gate.policy import GateError
        from support import fixture_check, stub_check_result

        result = stub_check_result(fixture_check(), 1)
        for reason, count in (("", 1), ("unread", 0), ("unread", -1)):
            with self.subTest(reason=reason, count=count):
                with self.assertRaisesRegex(GateError, "gap needs a reason and positive count"):
                    try:
                        result.record_gap(reason, count)
                    except (AttributeError, NotImplementedError) as error:
                        self.fail(f"no validating gap writer: {error}")
                self.assertEqual(result.ledger, ())

    def test_report_publishes_only_ledger_counts_and_keeps_the_json_separate(self) -> None:
        import contextlib
        import io
        import json

        from quality_gate.gate_result import RunDocument
        from support import fixture_check, stub_check_result

        result = stub_check_result(fixture_check(), 1, measurement={"files": 1})
        document = RunDocument(
            schema=3, gate_version="fixture", revision=None, dirty=False, policy_sha256=None,
            decision="accepted", state="accepted", checks=[result.to_json()], scope="targeted",
            widening_reasons=["base"], rules={"ran": ["one"], "not_run": []},
            change_cost={"lines_added": 2, "lines_removed": 0},
        )
        stdout, stderr = io.StringIO(), io.StringIO()
        try:
            from quality_gate import report
            result.record_gap("unread", 2)
            result.record_gap("unread", 1)
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                report.publish_check(document, [result], json_output=True, not_run=())
        except (ImportError, AttributeError, NotImplementedError) as error:
            self.fail(f"cannot publish the check's ledger: {error}")
        self.assertEqual(json.loads(stdout.getvalue()), document)
        self.assertEqual(stderr.getvalue().splitlines(), [
            "check: change cost: lines_added=2",
            "check: targeted widening (base)",
            "check: fixture (source_chars): passed (0.000s); not measured: 3 (unread)",
            "check: passed (1 checks); 1 rules ran: one; 0 rules not run: none",
            "check: --json holds every detail this log leaves out",
        ])

    def test_unexpected_note_distinguishes_a_silent_child_from_no_child(self) -> None:
        import time

        from quality_gate import runner

        with runner.CheckDeadline.scope("sample", time.monotonic(), 10) as deadline:
            try:
                from quality_gate import report
                before = report.unexpected_note(deadline)
                runner.run(["true"], limits=runner.RunLimits(budget_seconds=5))
                after = report.unexpected_note(deadline)
            except (ImportError, AttributeError, NotImplementedError) as error:
                self.fail(f"cannot identify the check's last child: {error}")
        self.assertEqual(before, "check: sample: failed while running the check")
        self.assertEqual(after, "check: sample: last output of true: (no output)")

    def test_unexpected_error_shows_check_name_error_and_last_program_output(self) -> None:
        from dataclasses import replace
        import sys

        from quality_gate import adapters, runner
        from quality_gate.adapter_core import AdapterContext
        from quality_gate.gate_result import CheckResult
        from quality_gate.policy import ParsedSpec
        from support_adapters import STUB_ADAPTER

        def crash(context: AdapterContext) -> CheckResult:
            runner.run([sys.executable, "--version"], limits=runner.RunLimits(budget_seconds=10))
            runner.run(["cat"], stdin=b"last-output-marker", limits=runner.RunLimits(budget_seconds=10))
            raise RuntimeError("unexpected-crash-marker")

        descriptor = replace(
            STUB_ADAPTER, name="crash-stub", keys=(),
            parse=lambda _raw, _root, _path, _key: ParsedSpec(None, "crash/1", ("static",)),
            run=crash,
        )
        self.write_config('schema = 2\n\n[checks.smoke]\nadapter = "crash-stub"\n')
        with mock.patch.dict(adapters.ADAPTERS, {"crash-stub": descriptor}):
            result = self.run_qg("check")
        self.assertIn("check: smoke:", result.stderr)
        self.assertIn("unexpected-crash-marker", result.stderr)
        self.assertIn("last output of cat: last-output-marker", result.stderr)

    def test_every_adapter_refuses_unaccounted_measurements_even_beside_another_gap(self) -> None:
        from dataclasses import replace

        from quality_gate import adapters, ledger, policy
        from quality_gate.files import InventoryClasses
        from support import fixture_check, fixture_context, stub_check_result
        from support_adapters import STUB_ADAPTER

        for descriptor in (*adapters.ADAPTERS.values(), STUB_ADAPTER):
            check = fixture_check("sample", descriptor.name)
            context = replace(
                fixture_context(check=check), classes=InventoryClasses({}, {}, set(), gitlinks=set()),
            )
            for field in ("left_out", "omitted_files"):
                with self.subTest(adapter=descriptor.name, field=field):
                    result = stub_check_result(check, 1, measurement={field: {"unread": ["a.py"]}})
                    result.ledger = ({
                        "check": check.id, "rule": check.adapter, "language": None,
                        "status": "not measured", "reason": "other gap", "paths": ["b.py"],
                    },)
                    with self.assertRaisesRegex(policy.GateError, f"outside the ledger: {field}"):
                        ledger.record(context, descriptor, result, {})

    def test_check_cannot_publish_a_gap_as_an_extra_result_field(self) -> None:
        from quality_gate import policy
        from support import fixture_check, stub_check_result
        from support_adapters import STUB_ADAPTER

        check = fixture_check("sample", STUB_ADAPTER.name)
        for surface in ("result", "report"):
            with self.subTest(surface=surface):
                result = stub_check_result(check, 1)
                if surface == "result":
                    vars(result)["missed"] = ["a.py"]
                else:
                    vars(result)["report_fields"] = {"missed": ["a.py"]}
                with self.assertRaisesRegex(policy.GateError, "outside the result contract: missed"):
                    result.to_json()

    def test_unresolved_places_are_a_counted_gap_not_lines(self) -> None:
        self.write_config(BASE_CONFIG + '\n[checks.module-graph]\nadapter = "module_graph"\n')
        first, initial = self.run_json("--only", "module-graph")
        self.assertEqual(first.returncode, PARTIAL_EXIT, output(first))
        for index in range(5):
            self.add_file(f"pkg/mod_{index}.py", "import runpy\nrunpy.run_path('missing')\n")
        result, document = self.run_json("--only", "module-graph")
        self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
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
