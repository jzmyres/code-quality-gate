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
        self.assertEqual(result.returncode, 0, output(result))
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

    def test_report_and_capture_helpers_are_gone_from_checks(self) -> None:
        import dataclasses

        from quality_gate import checks, gate_result

        self.assertNotIn("_CapturedText", vars(checks))
        self.assertNotIn("_GAP_COLLECTORS", vars(checks))
        self.assertNotIn("test_gaps", {field.name for field in dataclasses.fields(gate_result.CheckResult)})

    def test_report_module_publishes_the_printed_form(self) -> None:
        import contextlib
        import io

        from quality_gate import checks, gate_result
        self.assertNotIn("_GAP_COLLECTORS", vars(checks))
        report = checks.report
        result = gate_result.CheckResult(
            id="fixture", kind="check", adapter="fixture", evidence=(), metric_version="fixture/1",
            outcome="pass", execution="completed", duration_seconds=0.0, budget_seconds=None,
        )
        document = gate_result.RunDocument(
            schema=3, gate_version="fixture", revision=None, dirty=False, policy_sha256=None,
            decision="accepted", state="accepted", checks=[], scope="full", widening_reasons=[],
            rules={"ran": [], "not_run": []},
        )
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            report.publish_check(document, [result], [], json_output=False)
        self.assertIn("check: fixture (fixture): passed (", stdout.getvalue())
        self.assertEqual(stderr.getvalue(), "")

    def test_gap_and_report_helpers_cover_every_gap_form(self) -> None:
        import contextlib
        import io

        from quality_gate import checks, gate_result, ledger, policy, shape
        from quality_gate.languages import CallSite

        self.assertNotIn("_GAP_COLLECTORS", vars(checks))
        report = checks.report
        self.assertIn("public_rows", vars(ledger))
        self.assertIn("_validate_measurement_gaps", vars(ledger))
        self.assertIn("_measurement_has_gap", vars(ledger))
        self.assertIn("_expressed_languages", vars(ledger))
        self.assertIn("_record_shape_gaps", vars(shape))
        self.assertIn("_gap_reason", vars(shape))

        def make_result(
            outcome: str = "pass", *,
            ledger: tuple[gate_result.LedgerEntry, ...] = (),
            measurement: gate_result.Measurement | None = None,
            summary: str = "", reason: str = "",
        ) -> gate_result.CheckResult:
            return gate_result.CheckResult(
                id="fixture", kind="check", adapter="fixture", evidence=(),
                metric_version="fixture/1", outcome=gate_result.CheckOutcome(outcome),
                execution="completed", duration_seconds=0.0, budget_seconds=None,
                ledger=ledger, measurement=measurement, summary=summary, reason=reason,
            )

        def entry(status: str, reason: str, paths: list[str]) -> gate_result.LedgerEntry:
            return {
                "check": "fixture", "rule": "fixture", "language": None, "status": status,
                "reason": reason, "paths": paths,
            }

        gaps_row = entry(ledger.NOT_MEASURED, "missing thing", [])
        gaps_row["kind"] = "gap"
        gaps_row["count"] = 2
        excluded_row = entry(ledger.EXCLUDED, "left out", ["a.py", "b.py"])
        empty_excluded = entry(ledger.EXCLUDED, "ignored", [])
        empty_missing = entry(ledger.NOT_MEASURED, "empty paths gap", [])
        dynamic_row = entry(ledger.NOT_MEASURED, "a.py:1: dynamic thing not measured", ["a.py"])
        dynamic_row["kind"] = "dynamic-evaluation"
        dynamic_row["subject"] = "a.py:1"
        measured_row = entry(ledger.MEASURED, "read", ["a.py"])
        result = make_result(ledger=(gaps_row, excluded_row, empty_excluded, empty_missing,
                                     dynamic_row, measured_row))
        self.assertEqual(report._ledger_gaps(result), {
            "missing thing": 2, "left out": 2, "empty paths gap": 1,
            "dynamic thing not measured": 1,
        })
        self.assertEqual(report._line_prefix(make_result()), "check: fixture (fixture): passed")
        self.assertEqual(report._line_prefix(make_result("fail")), "check: fixture: failed")
        self.assertEqual(
            report._line_prefix(make_result("not_applicable")),
            "check: fixture (fixture): not applicable",
        )
        self.assertEqual(report._gap_suffix({}), "")
        self.assertEqual(report._gap_suffix({"reason": 1}), "; not measured: 1 (reason)")
        measured = make_result(
            summary="2 items", measurement={"tests": 2}, ledger=(gaps_row,),
        )
        measured.memory = "1 MiB"
        self.assertIn("2 items, 0.000s, 1 MiB", report._summary_line(measured))
        self.assertIn("not measured: 2 (missing thing)", report._summary_line(measured))
        self.assertIn("2 tests", report._summary_line(make_result(measurement={"tests": 2})))
        self.assertIn("1 files measured", report._summary_line(make_result(ledger=(measured_row,))))
        self.assertEqual(
            report._summary_line(make_result("not_applicable", reason="no files")),
            "check: fixture (fixture): not applicable (no files, 0.000s)",
        )
        self.assertEqual(report._summary_line(make_result()), "check: fixture (fixture): passed (0.000s)")
        self.assertEqual(report._change_cost_line({"lines_added": 2}), "check: change cost: lines_added=2")
        self.assertEqual(report._change_cost_line({"lines_added": 0}), "check: change cost:")

        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            report._print_pass_summary(
                "accepted", [make_result(), make_result("not_applicable")],
                {"ran": ["a/b"], "not_run": []},
            )
            report._print_pass_summary("accepted", [make_result()], {"ran": [], "not_run": ["c/d"]})
        self.assertIn("with 1 not applicable", stdout.getvalue())
        self.assertIn("1 rules ran: a/b", stdout.getvalue())
        self.assertIn("1 rules not run: c/d", stdout.getvalue())

        document = gate_result.RunDocument(
            schema=3, gate_version="fixture", revision=None, dirty=False, policy_sha256=None,
            decision="accepted", state="accepted", checks=[], scope="targeted", widening_reasons=["base"],
            rules={"ran": [], "not_run": []}, change_cost={"lines_added": 2, "lines_removed": 0},
        )
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            report.publish_check(document, [make_result()], [], json_output=False)
            report.publish_check(document, [make_result()], ["notice"], json_output=True)
        self.assertIn("check: change cost: lines_added=2", stdout.getvalue())
        self.assertIn("check: targeted widening (base)", stdout.getvalue())
        self.assertIn('"decision": "accepted"', stdout.getvalue())
        self.assertIn("notice", stderr.getvalue())

        ledger._validate_measurement_gaps(make_result())
        ledger._validate_measurement_gaps(make_result(measurement={"files": 1}))
        self.assertFalse(ledger._measurement_has_gap({"files": 1}))
        self.assertTrue(ledger._measurement_has_gap({"left_out": {"reason": ["a.py"]}}))
        self.assertFalse(ledger._suites_have_gaps([{"status": "measured", "unmeasured_tests": []}]))
        self.assertTrue(ledger._suites_have_gaps([{"status": "not measured"}]))
        self.assertTrue(ledger._suites_have_gaps([{"status": "measured", "unmeasured_tests": ["a"]}]))
        self.assertFalse(ledger._scope_unmeasured({"status": "measured"}))
        self.assertTrue(ledger._scope_unmeasured({"status": "not measured"}))
        self.assertTrue(ledger._measurement_has_gap({"suites": [{"status": "not measured"}]}))
        self.assertTrue(ledger._measurement_has_gap({"changed_test_scope": {"status": "not measured"}}))
        gap_result = make_result(measurement={"left_out": {"class": ["a.py"]}}, ledger=(gaps_row,))
        ledger._validate_measurement_gaps(gap_result)
        language_row = entry(ledger.NOT_MEASURED, "no reader", [])
        self.assertEqual(ledger._expressed_languages([language_row]), {None})
        ledger._validate_measurement_gaps(
            make_result(measurement={"left_out": {"class": ["a.py"]}}, ledger=(language_row,)),
        )
        with self.assertRaisesRegex(policy.GateError, "outside the ledger"):
            ledger._validate_measurement_gaps(
                make_result(measurement={"left_out": {"class": ["a.py"]}}),
            )

        site = CallSite("call", "target", "a.py", 1, None, namespace="")
        shape_input = shape._ShapeInput(
            functions=(), before={}, added=(), uses=shape._ShapeUses(),
            spec=shape._ShapeSpec(6, 30, 0.95, None), limit=6, unresolved_calls=(site,),
        )
        refactor = shape._RefactorReport(
            dirty=True, active=True,
            unmeasured=(shape._RefactorUnmeasured("b.py", "sha", ("commit",), "no parse"),),
        )
        self.assertEqual(shape._gap_reason(""), "not measured")
        self.assertEqual(shape._gap_reason("reason"), "reason")
        shape_result = make_result()
        shape._record_shape_gaps(shape_result, [shape_input], refactor)
        self.assertEqual(report._ledger_gaps(shape_result), {
            "working tree changes have no commit subject": 1,
            "no parse": 1,
            "unresolved calls": 1,
        })
        empty_result = make_result()
        shape._record_shape_gaps(empty_result, [], shape._RefactorReport())
        self.assertEqual(empty_result.ledger, ())

        self.assertEqual(ledger.public_rows([make_result(ledger=(gaps_row, measured_row))]), [measured_row])

    def test_unexpected_error_shows_check_name_error_and_last_program_output(self) -> None:
        from dataclasses import replace
        import sys

        from quality_gate import adapters, runner
        from quality_gate.adapter_core import AdapterContext
        from quality_gate.gate_result import CheckResult
        from quality_gate.policy import ParsedSpec
        from support_adapters import STUB_ADAPTER

        def crash(context: AdapterContext) -> CheckResult:
            runner.run(
                [sys.executable, "-c", "print('last-output-marker'); raise SystemExit(1)"],
                limits=runner.RunLimits(budget_seconds=10),
            )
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
        self.assertIn("last-output-marker", result.stderr)

    def test_a_check_recording_gaps_outside_the_ledger_is_refused(self) -> None:
        from dataclasses import replace

        from quality_gate import adapters, gate_result
        from quality_gate.adapter_core import AdapterContext
        from quality_gate.gate_result import CheckResult
        from quality_gate.policy import ParsedSpec
        from support_adapters import STUB_ADAPTER

        def old_style(context: AdapterContext) -> CheckResult:
            return gate_result.CheckRun(context.check, context.prefix).result(
                "pass", measurement={"left_out": {"class 'fixture' is not selected": ["a.py"]}},
            )

        descriptor = replace(
            STUB_ADAPTER, name="gap-stub", keys=(),
            parse=lambda _raw, _root, _path, _key: ParsedSpec(None, "gap/1", ("static",)),
            run=old_style,
        )
        self.write_config('schema = 2\n\n[checks.smoke]\nadapter = "gap-stub"\n')
        with mock.patch.dict(adapters.ADAPTERS, {"gap-stub": descriptor}):
            result = self.run_qg("check")
        self.assertEqual(result.returncode, 1, output(result))
        self.assertIn("outside the ledger", result.stderr)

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
