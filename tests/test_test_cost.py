"""Test the CPU budget against suites run by the gate."""
from __future__ import annotations

import contextlib
import json
import subprocess
import sys
import textwrap
import time
import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import mock

from support import (
    BASE_CONFIG, FixtureCase, SHARD_COMMAND, fixture_check, fixture_context, output, report_field,
    report_rows, report_text, report_value,
)
from support_elisp_tests import COST_CASES, MODULE, config as elisp_config
from support_pytest import PYTEST_RUN, create_pytest_venv
from support_python_tests import tests_config

from quality_gate import coverage_tool, pytest_cost, runner, test_cost, tools


_UNITTEST_RUN = '["{python}", "-m", "unittest", "discover", "-s", "tests"]'
_CPU_BURN = """\
    import subprocess
    import sys
    command = "from time import process_time as now; " \\
        "deadline = now() + 0.12\\nwhile now() < deadline: pass"
    completed = subprocess.run([sys.executable, "-c", command], check=True)
    assert completed.returncode == 0
"""
_SLEEP = "    import time\n    time.sleep(0.12)\n    self.assertTrue(True)\n"
_SUBJECT = "tests:test_sample.Sample.test_example"
_MEASURED_READINGS = ((77.84, 105.34), (87.40, 104.83), (65.42, 93.57), (68.34, 80.84), (66.01, 77.13))
_FAILED_READINGS = (256.61 - 28.15, 256.61)


class TestCostTests(FixtureCase):
    """Exercise CPU budgets using the actual gate and suite drivers."""

    def _configure(
        self, *, ceiling: float = 1.0, changed_ceiling: float | None = None,
        run: str = SHARD_COMMAND,
    ) -> None:
        (self.repo / "a.py").unlink(missing_ok=True)
        self.enterContext(mock.patch.object(test_cost, "STANDARD_CEILING", ceiling))
        changed = ceiling if changed_ceiling is None else changed_ceiling
        self.enterContext(mock.patch.object(test_cost, "STANDARD_CHANGED_CEILING", changed))
        config = tests_config(run=run)
        self.write_config(config + textwrap.dedent("""
            [checks.test-cost]
            adapter = "test_cost"
            """))

    def _add_cases(self, *cases: tuple[str, str]) -> None:
        source = "import unittest\n\nclass Sample(unittest.TestCase):\n"
        for name, body in cases:
            source += f"    def {name}(self):\n" + textwrap.indent(body, "    ")
        self.add_file("tests/test_sample.py", source)

    def _add_ert_candidate(self, seconds: str) -> str:
        (self.repo / "a.py").unlink()
        self.enterContext(mock.patch.object(test_cost, "STANDARD_CEILING", 4.0))
        self.enterContext(mock.patch.object(test_cost, "STANDARD_CHANGED_CEILING", 4.0))
        config = elisp_config()
        self.write_config(config + textwrap.dedent("""
            [checks.test-cost]
            adapter = "test_cost"
            requires = "legacy-tests"
            """))
        self.add_file("src/core.el", MODULE)
        path = "tests/suite.el"
        batch = "(ert-run-tests-batch-and-exit t)\n"
        self.add_file(path, COST_CASES + batch)
        self.commit_all()
        self.add_file(path, COST_CASES + textwrap.dedent(f"""\
            (ert-deftest sample-cost-new ()
              (sample-cost-burn {seconds})
              (should t))
            """) + batch)
        self.enterContext(mock.patch.object(runner.Workers, "default", return_value=1))
        return "legacy-tests:sample-cost-new"

    def _add_timed_cases(self, *cpu_seconds: float, filename: str = "test_sample.py") -> None:
        readings = {f"test_case_{index}": seconds for index, seconds in enumerate(cpu_seconds)}
        source = textwrap.dedent(f"""\
            import unittest
            from unittest import mock

            class Sample(unittest.TestCase):
                @classmethod
                def setUpClass(cls):
                    cls.clock = cls.enterClassContext(mock.patch('__main__.cpu_time'))
                    cls.readings = {readings!r}

                def run(self, result=None):
                    self.clock.side_effect = (0.0, self.readings[self._testMethodName])
                    return super().run(result)
            """)
        for index in range(len(cpu_seconds)):
            source += f"    def test_case_{index}(self):\n        self.assertTrue(True)\n"
        self.add_file(f"tests/{filename}", source)

    def _configure_two_suites(self, ceiling: float) -> None:
        run = '["{python}", "-m", "unittest", "discover", "-s", "tests", "-p", "test_sample.py"]'
        self._configure(ceiling=ceiling, run=run)
        config = self.read_file("quality-gate.toml")
        start = config.index("[checks.tests]")
        end = config.index("[checks.test-cost]", start)
        second_suite = config[start:end].replace("[checks.tests", "[checks.other-tests")
        second_suite = second_suite.replace("test_sample.py", "test_other.py")
        self.write_config(config.replace("[checks.test-cost]", second_suite + "[checks.test-cost]"))
        self._add_timed_cases(0.4, 0.4, 1.0)
        self._add_timed_cases(0.02, 0.02, 0.02, 0.02, 1.0, filename="test_other.py")

    def _measure(self, exit_code: int, *args: str) -> dict[str, object]:
        result, document = self.run_json("--only", "test-cost", *args, env=self.default_tool_env())
        self.assertEqual(result.returncode, exit_code, output(result))
        return self.check_by_id(document, "test-cost")

    def _check_pytest_timing(self) -> None:
        from quality_gate import pytest_cost, python_tests

        report = self.base / "pytest-results.json"
        (self.base / "repository-files.json").write_text(
            json.dumps(["tests/test_sample.py"]), encoding="utf-8",
        )
        invocation = SimpleNamespace(dir=Path.cwd())
        worker = mock.Mock(workeroutput={}, invocation_params=invocation, rootpath=Path.cwd())
        controller = mock.Mock(invocation_params=invocation, rootpath=Path.cwd())
        controller.getoption.return_value = str(report)
        options = {
            "--qg-cost-report": str(report), "--qg-only": None, "--qg-files": None,
        }
        worker.getoption.side_effect = options.get
        pytest = mock.Mock(
            hookimpl=lambda **_options: lambda hook: hook,
            raises=contextlib.nullcontext, warns=contextlib.nullcontext,
        )
        parser = mock.Mock()
        pytest_cost.pytest_addoption(parser)
        self.assertEqual(
            parser.addoption.call_args_list,
            [
                mock.call("--qg-cost-report"), mock.call("--qg-only"),
                mock.call("--qg-files", action="append"), mock.call("--qg-not-files", action="append"),
            ],
        )
        with mock.patch.object(pytest_cost, "import_module", return_value=pytest):
            pytest_cost.pytest_configure(worker)
            pytest_cost.pytest_configure(controller)
        recorder = worker.pluginmanager.register.call_args.args[0]
        source = {"location": ("test_sample.py", 0, ""), "path": Path.cwd() / "test_sample.py"}
        node = SimpleNamespace(nodeid="test_sample.py::test_cost", **source)
        missing = "test_sample.py::test_deselected"
        sibling = SimpleNamespace(nodeid=missing)
        items = [sibling, node]
        recorder.pytest_collection_modifyitems(items)
        self.assertEqual(items, [sibling, node])
        worker.hook.pytest_deselected.assert_not_called()
        options["--qg-only"] = node.nodeid
        worker.hook.pytest_deselected.side_effect = lambda *, items: recorder.pytest_deselected(items)
        recorder.pytest_collection_modifyitems(items)
        self.assertEqual(items, [node])
        worker.hook.pytest_deselected.assert_called_once_with(items=[sibling])
        recorder.pytest_collection_finish(SimpleNamespace(items=items))
        protocol = recorder.pytest_runtest_protocol(node)
        next(protocol)
        subprocess.run([sys.executable, "-c", textwrap.dedent(_CPU_BURN)], check=True)
        recorder.pytest_runtest_logreport(SimpleNamespace(failed=False, skipped=False, when="call"))
        self.assertEqual(list(protocol), [])
        for name, details in (
            ("failed", SimpleNamespace(failed=True, skipped=False, when="call", longreprtext="failure")),
            ("errored", SimpleNamespace(failed=True, skipped=False, when="setup", longreprtext="error")),
            ("skipped", SimpleNamespace(failed=False, skipped=True, when="setup")),
        ):
            outcome_node = SimpleNamespace(nodeid=f"test_sample.py::test_{name}", **source)
            protocol = recorder.pytest_runtest_protocol(outcome_node)
            next(protocol)
            recorder.pytest_runtest_logreport(details)
            self.assertEqual(list(protocol), [])
        recorder.pytest_sessionfinish()
        receipt = controller.pluginmanager.register.call_args.args[0]
        receipt.pytest_xdist_node_collection_finished([node.nodeid])
        receipt.pytest_testnodedown(SimpleNamespace(workeroutput=worker.workeroutput))
        receipt.pytest_sessionfinish()
        records, error = python_tests._pytest_result_report(report)
        self.assertIsNone(error)
        assert records is not None
        measured, failed, errored, skipped, deselected = records
        assert measured.cpu_seconds is not None
        self.assertGreater(measured.cpu_seconds, 0.04)
        self.assertEqual(
            (failed.outcome, errored.outcome, skipped.outcome), ("failed", "errored", "skipped"),
        )
        self.assertEqual(deselected.name, missing)
        self.assertIsNone(deselected.cpu_seconds)
        selected, error = python_tests._pytest_result_report(report, only=node.nodeid)
        self.assertIsNone(selected)
        assert error is not None
        self.assertIn(f"expected one executed pytest row for {node.nodeid!r}", error)
        self.assertIn("('test_sample.py::test_failed', 'failed')", error)

    def test_pytest_selection_rejects_failed_sibling_without_cpu_timing(self) -> None:
        """A failed sibling invalidates single-node evidence even without timing."""
        from quality_gate import python_tests, test_results

        report = self.base / "pytest-results.json"
        name = "test_sample.py::test_selected"
        sibling = "test_sample.py::test_failed"
        records = [
            test_results.TestRecord(name, test_results.Outcome.PASSED, 1.0, None, "passed", cpu_seconds=1.0),
            test_results.TestRecord(sibling, test_results.Outcome.FAILED, None, None, "failed"),
        ]
        selected, error = python_tests._pytest_selected_result(report, name, records)
        self.assertIsNone(selected)
        assert error is not None
        self.assertIn(f"expected one executed pytest row for {name!r}", error)
        self.assertIn(repr([(name, "passed"), (sibling, "failed")]), error)

    def test_cpu_burning_child_exceeds_the_ceiling(self) -> None:
        """Charge a test for CPU consumed in a child it waits for."""
        self._configure(ceiling=1.5, changed_ceiling=1.5)
        self._add_cases(("test_quick", "    self.assertTrue(True)\n"))
        self.commit_all()
        self._add_cases(("test_example", _CPU_BURN), ("test_quick", "    self.assertTrue(True)\n"))
        cost = self._measure(1, "--diff-base", "HEAD")
        finding, = [row for row in report_rows(cost, "findings") if row["blocking"]]
        self.assertEqual(finding["subject"], _SUBJECT)
        self._check_pytest_timing()
        self.assertTrue(report_field(finding, bool, "measurement", "confirmed"))
        self.assertGreater(report_field(finding, float, "measurement", "alone_cost_medians"), 1.5)
        self.assertGreater(report_field(finding, float, "measurement", "in_run_cost_medians"), 1.5)

    def _add_expensive_test(
        self, statement: str = "self.assertTrue(True)", *, cpu_seconds: float = 1.0,
    ) -> str:
        self._add_timed_cases(0.01, 0.01, cpu_seconds)
        path = "tests/test_sample.py"
        self.add_file(path, self.read_file(path).removesuffix("        self.assertTrue(True)\n")
                      + f"        {statement}\n")
        return "tests:test_sample.Sample.test_case_2"

    def _add_order_dependent_test(self, *, fail_alone: bool = False, alone_cpu: float = 0.01) -> str:
        self._add_timed_cases(0.01, 0.01)
        self.commit_all()
        subject = self._add_expensive_test(
            "self.assertEqual(self.readings['test_case_2'], 1.0)" if fail_alone else "self.assertTrue(True)",
            cpu_seconds=alone_cpu,
        )
        path = "tests/test_sample.py"
        self.add_file(path, self.read_file(path).replace(
            "def test_case_0(self):\n",
            "def test_case_0(self):\n"
            "        self.readings['test_case_2'] = 1.0\n",
        ))
        return subject

    def test_confirmation_reports_a_temporary_entry_left_only_when_run_alone(self) -> None:
        """Keep the offending test and entry in the outer check result."""
        self._configure(ceiling=4)
        subject = self._add_order_dependent_test()
        path = "tests/test_sample.py"
        self.add_file(path, self.read_file(path).replace(
            "def test_case_2(self):\n",
            "def test_case_2(self):\n"
            "        import pathlib, tempfile\n"
            "        if self.readings['test_case_2'] == 0.01:\n"
            "            (pathlib.Path(tempfile.gettempdir()) / 'alone.txt').touch()\n",
        ))
        cost = self._measure(1, "--diff-base", "HEAD")
        findings = [row for row in report_rows(cost, "findings") if row["blocking"]]
        self.assertEqual([row["subject"] for row in findings], ["alone.txt"])
        self.assertEqual(findings[0]["rule"], "test_cost/leftover")
        self.assertIn(subject, report_text(cost, "reason"))

    def test_new_test_below_the_ceiling_alone_is_not_confirmed(self) -> None:
        """Judge an order-dependent reading by its cost alone."""
        self._configure(ceiling=255.0, changed_ceiling=38.0, run=_UNITTEST_RUN)
        subject = self._add_order_dependent_test()
        cost = self._measure(0, "--diff-base", "HEAD")
        rows = report_rows(cost, "measurement", "changed_tests")
        row = next(row for row in rows if row["subject"] == subject)
        self.assertFalse(report_field(row, bool, "confirmed"))
        self.assertEqual(row["in_run_cost_medians"], 100.0)
        self.assertEqual(row["alone_cost_medians"], 1.0)
        self.assertEqual(report_value(cost, "measurement", "confirmation"),
                         {"candidates": 1, "rerun": 1, "confirmed": 0, "not_measured": 0})

    def test_changed_cost_is_confirmed_once_before_the_remaining_cases(self) -> None:
        """Keep the isolated timing when the full suite also puts the test over its limit."""
        self._configure(ceiling=4, run=_UNITTEST_RUN)
        self._add_timed_cases(0.01, filename="test_other.py")
        other = "tests/test_other.py"
        self.add_file(other, self.read_file(other) + (
            "        with open('visits', 'a') as log:\n            log.write('other ')\n"
        ))
        subject = self._add_order_dependent_test()
        sample = "tests/test_sample.py"
        self.add_file(sample, self.read_file(sample) + (
            "        with open('visits', 'a') as log:\n"
            "            log.write('suite ' if self.readings['test_case_2'] == 1.0 else 'alone ')\n"
        ))
        result, document = self.run_json("--full", "--diff-base", "HEAD")
        self.assertEqual((result.returncode, document["decision"]), (0, "accepted"), output(result))
        self.assertEqual(self.read_file("visits").split(), ["suite", "alone", "other"])
        cost = self.check_by_id(document, "test-cost")
        changed = report_rows(cost, "measurement", "changed_tests")
        self.assertEqual(next(row["reading"] for row in changed if row["subject"] == subject), "alone")
        self.assertEqual(report_value(cost, "measurement", "measured_tests"), 4)

    def test_overlapping_splits_never_mix_alone_and_in_run_costs(self) -> None:
        """Only the first group crosses the general ceiling before confirmation."""
        self._configure(ceiling=test_cost.STANDARD_CEILING, run=_UNITTEST_RUN)
        path = "tests/test_sample.py"
        self._add_timed_cases(1, 1, 1, 1, 120, 90, 80)
        header = self.read_file(path).partition("    def test_case_4")[0]
        self.add_file(path, header + """
    def test_case_4(self):
        self.assertEqual(1 + 1, 2)
        self.assertEqual(2 + 2, 4)
    def test_case_5(self):
        self.assertEqual(3 + 3, 6)
        self.assertEqual(4 + 4, 8)
""")
        self.commit_all()
        self.add_file(path, header + """
    def test_case_4(self):
        self.readings["test_case_6"] = 40
        self.assertEqual(1 + 1, 2)
    def test_case_5(self):
        self.assertEqual(3 + 3, 6)
    def test_case_6(self):
        self.assertEqual(2 + 2, 4)
        self.assertEqual(4 + 4, 8)
""")
        cost = self._measure(1, "--diff-base", "HEAD")
        blocking = [row for row in report_rows(cost, "findings") if row["blocking"]]
        self.assertEqual([(row["rule"], row["threshold"], row["value"]) for row in blocking],
                         [("test_cost/split", 153, 200)])
        self.assertEqual(report_value(blocking[0], "measurement", "origin"), "test_sample.Sample.test_case_4")

    def test_a_split_without_a_reading_for_every_part_is_not_measured(self) -> None:
        """Name the skipped part so a partial CPU total cannot pass as the whole test."""
        self._configure(ceiling=test_cost.STANDARD_CEILING, run=_UNITTEST_RUN)
        first = "    self.assertEqual(1 + 1, 2)\n"
        second = "    self.assertEqual(2 + 2, 4)\n"
        self._add_cases(("test_whole", first + second))
        self.commit_all()
        unavailable = "    self.skipTest('no CPU reading')\n" + second
        self._add_cases(("test_left", first), ("test_right", unavailable))
        cost = self._measure(1, "--diff-base", "HEAD")
        self.assertEqual(cost["outcome"], "unsupported")
        self.assertIn("test_sample.Sample.test_right", report_text(cost, "reason"))

    def test_parts_of_a_split_test_answer_to_the_ceiling_together_when_run_alone(self) -> None:
        """Join the parts by their alone readings, and leave parts that cost less alone unreported."""
        self._configure(ceiling=255.0, changed_ceiling=38.0, run=_UNITTEST_RUN)
        path = "tests/test_sample.py"
        self._add_timed_cases(*[0.01] * 6, 0.5)
        whole = self.read_file(path)
        work = "        self.assertEqual(pow(2, 2), 4)\n", "        self.assertEqual(pow(3, 2), 9)\n"
        self.add_file(path, whole + "".join(work))
        self.commit_all()
        reports = []
        for alone in (0.1, 0.3):
            self._add_timed_cases(*[0.01] * 6, alone, alone)
            source = self.read_file(path).replace(
                "def test_case_0(self):\n",
                "def test_case_0(self):\n"
                "        self.readings.update(test_case_6=0.35, test_case_7=0.35)\n",
            )
            head, last = source.split("    def test_case_7(self):\n")
            self.add_file(path, f"{head}{work[0]}    def test_case_7(self):\n{last}{work[1]}")
            reports.append(self._measure(int(alone > 0.2), "--diff-base", "HEAD"))
        reduced, spread = reports
        self.assertEqual([row for row in report_rows(reduced, "findings") if row["blocking"]], [])
        finding, = [row for row in report_rows(spread, "findings") if row["blocking"]]
        parts = [f"test_sample.Sample.test_case_{index}" for index in (6, 7)]
        self.assertEqual((finding["rule"], finding["threshold"]), ("test_cost/split", 38.0))
        self.assertEqual(finding["subject"], f"tests:{parts[0]} split into {', '.join(parts)}")
        self.assertAlmostEqual(report_field(finding, float, "value"), 60.0)
        self.assertEqual(report_value(finding, "measurement", "parts"), parts)
        self.assertEqual(report_value(spread, "measurement", "confirmation"),
                         {"candidates": 2, "rerun": 2, "confirmed": 0, "not_measured": 0})

    def test_unchanged_test_below_the_ceiling_alone_is_not_confirmed(self) -> None:
        """Judge an unchanged test over its in-run ceiling by its cost alone."""
        self._configure(ceiling=50.0, changed_ceiling=38.0, run=_UNITTEST_RUN)
        subject = self._add_order_dependent_test(alone_cpu=0.45)
        self.commit_all()
        cost = self._measure(0, "--diff-base", "HEAD")
        row = next(
            row for row in report_rows(cost, "measurement", "slowest_tests") if row["subject"] == subject
        )
        self.assertEqual(row["reading"], "alone")
        self.assertFalse(report_field(row, bool, "confirmed"))
        self.assertEqual(row["in_run_cost_medians"], 100.0)
        self.assertEqual(row["in_run_cpu_seconds"], 1.0)
        self.assertEqual(row["alone_cost_medians"], 45.0)
        self.assertEqual(row["cpu_seconds"], 0.45)
        self.assertEqual(
            report_value(cost, "measurement", "confirmation"),
            {"candidates": 1, "rerun": 1, "confirmed": 0, "not_measured": 0},
        )
        self.assertEqual([row for row in report_rows(cost, "findings") if row["blocking"]], [])

    def test_expensive_unchanged_test_is_confirmed_by_its_alone_reading(self) -> None:
        """Report an unchanged test that stays over its ceiling alone."""
        self._configure(ceiling=50.0, changed_ceiling=38.0, run=_UNITTEST_RUN)
        subject = self._add_order_dependent_test(alone_cpu=0.75)
        self.commit_all()
        cost = self._measure(1, "--diff-base", "HEAD")
        finding, = [row for row in report_rows(cost, "findings") if row["blocking"]]
        self.assertEqual((finding["subject"], finding["value"]), (subject, 75.0))
        measurement = finding["measurement"]
        self.assertEqual(report_value(measurement, "reading"), "alone")
        self.assertTrue(report_field(measurement, bool, "confirmed"))
        self.assertEqual(report_value(measurement, "in_run_cost_medians"), 100.0)
        self.assertEqual(report_value(measurement, "alone_cost_medians"), 75.0)
        self.assertEqual(
            report_value(cost, "measurement", "confirmation"),
            {"candidates": 1, "rerun": 1, "confirmed": 1, "not_measured": 0},
        )

    def test_ert_candidate_below_the_ceiling_alone_is_not_confirmed(self) -> None:
        """Confirm ERT cost without state set by another test in the suite."""
        subject = self._add_ert_candidate("(if sample-cost-ready 0.12 0.01)")
        cost = self._measure(0, "--diff-base", "HEAD")
        rows = report_rows(cost, "measurement", "changed_tests")
        row = next(row for row in rows if row["subject"] == subject)
        self.assertEqual(row["reading"], "alone")
        self.assertFalse(report_field(row, bool, "confirmed"))
        self.assertGreater(report_field(row, float, "in_run_cost_medians"), 4.0)
        self.assertLess(report_field(row, float, "alone_cost_medians"), 4.0)

    def test_ert_candidate_above_the_ceiling_alone_is_confirmed(self) -> None:
        """Report a blocking finding when an ERT candidate still burns CPU alone."""
        subject = self._add_ert_candidate("0.12")
        cost = self._measure(1, "--diff-base", "HEAD")
        self.assertEqual(cost["outcome"], "fail", cost["reason"])
        finding, = [row for row in report_rows(cost, "findings") if row["blocking"]]
        self.assertEqual(finding["subject"], subject)
        self.assertEqual(report_value(finding, "measurement", "reading"), "alone")
        self.assertTrue(report_field(finding, bool, "measurement", "confirmed"))

    def _altered_finding(self) -> dict[str, object]:
        self._configure(ceiling=255.0, changed_ceiling=38.0, run=_UNITTEST_RUN)
        subject = self._add_expensive_test()
        self.commit_all()
        self._add_expensive_test("self.assertEqual(2 + 2, 4)")
        cost = self._measure(1, "--diff-base", "HEAD")
        finding, = [row for row in report_rows(cost, "findings") if row["blocking"]]
        self.assertEqual(finding["subject"], subject)
        return finding

    def test_altered_test_above_38_medians_alone_is_confirmed(self) -> None:
        """Confirm the stricter limit for a changed assertion."""
        finding = self._altered_finding()
        self.assertEqual(finding["threshold"], 38.0)
        self.assertTrue(report_field(finding, bool, "measurement", "confirmed"))
        self.assertEqual(report_value(finding, "measurement", "alone_cost_medians"), 100.0)

    def test_expensive_unchanged_test_runs_once(self) -> None:
        """Use in-run cost for a test unchanged against the base."""
        self._configure(ceiling=255.0, changed_ceiling=38.0, run=_UNITTEST_RUN)
        counter = self.base / "runs"
        self._add_expensive_test(
            f"with open({str(counter)!r}, 'a') as stream:\n"
            "            stream.write('run\\n')\n"
            "        self.assertTrue(True)",
        )
        self.commit_all()
        cost = self._measure(0, "--diff-base", "HEAD")
        self.assertEqual(counter.read_text(encoding="utf-8").splitlines(), ["run"])
        self.assertEqual(report_value(cost, "measurement", "confirmation", "candidates"), 0)

    def test_candidate_that_fails_alone_is_not_measured(self) -> None:
        """Expose the selected test's failing outcome."""
        self._configure(ceiling=255.0, changed_ceiling=38.0, run=_UNITTEST_RUN)
        subject = self._add_order_dependent_test(fail_alone=True)
        cost = self._measure(1, "--diff-base", "HEAD")
        self.assertEqual(cost["outcome"], "unsupported")
        self.assertIn(
            f"alone run of {subject}: expected outcome passed with CPU seconds, got command exited 1",
            str(cost["reason"]),
        )
        self.assertEqual(report_value(cost, "measurement", "confirmation", "not_measured"), 1)

    def test_unchanged_candidate_that_fails_alone_is_not_measured(self) -> None:
        """Expose the selected unchanged test's failing outcome."""
        self._configure(ceiling=50.0, changed_ceiling=38.0, run=_UNITTEST_RUN)
        subject = self._add_order_dependent_test(fail_alone=True)
        self.commit_all()
        cost = self._measure(1, "--diff-base", "HEAD")
        self.assertEqual(cost["outcome"], "unsupported")
        row = next(
            row for row in report_rows(cost, "measurement", "slowest_tests") if row["subject"] == subject
        )
        self.assertEqual(row["in_run_cost_medians"], 100.0)
        self.assertEqual(report_value(row, "alone", "status"), "not measured")
        self.assertIn(
            f"alone run of {subject}: expected outcome passed with CPU seconds, got command exited 1",
            str(cost["reason"]),
        )
        self.assertEqual(report_value(cost, "measurement", "confirmation", "not_measured"), 1)

    def test_candidate_without_adapter_support_is_not_measured(self) -> None:
        """Identify the adapter that lacks single-test execution."""
        from quality_gate import adapters

        self._configure(ceiling=255.0, changed_ceiling=38.0, run=_UNITTEST_RUN)
        self._add_timed_cases(0.01, 0.01)
        self.commit_all()
        subject = self._add_expensive_test()
        registry = dict(adapters.language_drivers())
        python = registry["python"]
        assert python.suite is not None
        registry["python"] = replace(python, suite=replace(python.suite, run_alone=None))
        with mock.patch.object(adapters, "LANGUAGE_DRIVERS", registry):
            cost = self._measure(1, "--diff-base", "HEAD")
        self.assertEqual(cost["outcome"], "unsupported")
        self.assertIn(
            f"alone run of {subject}: expected a suite that can run one test alone, "
            "got tests with runner python",
            str(cost["reason"]),
        )
        self.assertEqual(report_value(cost, "measurement", "confirmation", "rerun"), 0)

    def test_sleep_does_not_spend_the_cpu_budget(self) -> None:
        """Retain elapsed wall time while judging CPU seconds alone."""
        self._configure(run=_UNITTEST_RUN)
        self._add_cases(("test_example", _SLEEP))
        self.commit_all("suite cost baseline")
        cost = self._measure(0)
        row, = report_rows(cost, "measurement", "slowest_tests")
        self.assertEqual(row["cost_medians"], 1.0)
        self.assertLess(report_field(row, float, "cpu_seconds"), 0.04)
        self.assertGreaterEqual(report_field(row, float, "wall_seconds"), 0.12)

    def test_equal_cpu_times_have_equal_costs_across_suites(self) -> None:
        """Normalize equal CPU times by the pooled median even when suite medians differ."""
        self._configure_two_suites(ceiling=60.0)
        self.commit_all("suite cost baseline")
        cost = self._measure(0)
        rows = report_rows(cost, "measurement", "slowest_tests")
        equal_cpu = {row["suite"]: row["cost_medians"] for row in rows if row["cpu_seconds"] == 1.0}
        pooled_median = (0.02 + 0.4) / 2
        self.assertEqual(equal_cpu, {"tests": 1.0 / pooled_median, "other-tests": 1.0 / pooled_median})
        self.assertEqual(report_field(cost, float, "measurement", "median_cpu_seconds"), pooled_median)
        suites = report_rows(cost, "measurement", "suites")
        self.assertEqual([(suite["suite"], suite["measured_tests"]) for suite in suites], [
            ("tests", 3), ("other-tests", 5),
        ])
        for suite in suites:
            self.assertNotIn("median_cpu_seconds", suite)
            self.assertEqual(suite["unmeasured_tests"], [])

    def test_one_ceiling_applies_to_equal_cpu_times_across_suites(self) -> None:
        """Flag both one-second tests at a ceiling between their former suite-relative costs."""
        self._configure_two_suites(ceiling=3.0)
        self.commit_all("suite cost baseline")
        cost = self._measure(1)
        blocking = {row["subject"] for row in report_rows(cost, "findings") if row["blocking"]}
        self.assertEqual(blocking, {
            "tests:test_sample.Sample.test_case_2", "other-tests:test_other.Sample.test_case_4",
        })

    def test_the_shipped_ceiling_gives_an_unchanged_tree_one_verdict(self) -> None:
        """Judge each test alike at its lowest and highest reading and one spread above it.

        The measured readings are the five heaviest tests of one tree, in check medians, over six runs:
        idle, loaded, full and on three CPUs. The failed one is the reading that failed an unchanged
        main on 2026-12-18, with the widest spread of those runs below it.
        """
        self._configure(ceiling=test_cost.STANDARD_CEILING, run=_UNITTEST_RUN)
        tests = (*_MEASURED_READINGS, _FAILED_READINGS)
        typical = (1.0,) * (len(tests) + 1)
        for spreads in (0, 1, 2):
            with self.subTest(spreads=spreads):
                self._add_timed_cases(*typical, *(low + spreads * (high - low) for low, high in tests))
                self.commit_all("suite cost baseline")
                cost = self._measure(1)
                blocking = [row["subject"] for row in report_rows(cost, "findings") if row["blocking"]]
                self.assertEqual(blocking, [f"tests:test_sample.Sample.test_case_{2 * len(tests)}"])

    def test_scaling_suite_cpu_preserves_findings_and_verdict(self) -> None:
        """Keep the finding identities, costs and verdict under uniform CPU scaling."""
        timings = (0.25, 0.5, 0.75, 1.0)
        self._add_timed_cases(*timings)
        self.commit_all("unscaled suite")
        for ceiling, exit_code in ((2.0, 0), (1.5, 1)):
            with self.subTest(ceiling=ceiling):
                self._configure(ceiling=ceiling, run=_UNITTEST_RUN)
                self._add_timed_cases(*timings)
                original = self._measure(exit_code)
                self._add_timed_cases(*(3 * seconds for seconds in timings))
                scaled = self._measure(exit_code)
                original_rows = report_rows(original, "findings")
                scaled_rows = report_rows(scaled, "findings")
                self.assertEqual(original["outcome"], scaled["outcome"])
                self.assertEqual(sum(row["blocking"] is True for row in original_rows), exit_code)
                for first, second in zip(original_rows, scaled_rows, strict=True):
                    first_evidence, second_evidence = first.pop("measurement"), second.pop("measurement")
                    self.assertEqual(report_field(first_evidence, float, "cost_medians"), first["value"])
                    self.assertEqual(report_field(second_evidence, float, "cost_medians"), second["value"])
                    self.assertEqual(report_field(second_evidence, float, "cpu_seconds"),
                                     3 * report_field(first_evidence, float, "cpu_seconds"))
                self.assertEqual(original_rows, scaled_rows)
                for cost, cpu, median_cpu in ((original, 1.0, 0.625), (scaled, 3.0, 1.875)):
                    row = report_rows(cost, "measurement", "slowest_tests")[0]
                    self.assertEqual(row["cost_medians"], 1.6)
                    self.assertEqual(row["cpu_seconds"], cpu)
                    self.assertEqual(report_value(cost, "measurement", "median_cpu_seconds"), median_cpu)

    def test_passing_cost_line_counts_tests_without_a_reading(self) -> None:
        """A measured suite can still lack timings for individual cases."""
        self._configure(run=_UNITTEST_RUN)
        self._add_cases(("test_seen", "    self.assertTrue(True)\n"),
                        ("test_absent", "    self.skipTest('fixture')\n"))
        self.commit_all()
        result, document = self.run_json(
            "--only", "test-cost", "--diff-base", "HEAD", env=self.default_tool_env(),
        )
        cost = self.check_by_id(document, "test-cost")
        self.assertEqual(cost["outcome"], "pass", result.stderr)
        suite, = report_rows(cost, "measurement", "suites")
        self.assertEqual(suite["unmeasured_tests"], ["test_sample.Sample.test_absent"])
        self.assertRegex(
            result.stderr, r"check: tests .*passed \(1 tests, .*not measured: 1 \(skipped tests\)",
        )
        self.assertRegex(result.stderr, r"check: test-cost .*passed .*not measured: 1 \(no test timing\)")

    def test_check_with_zero_median_is_not_measured(self) -> None:
        """Report a zero median even when some of the tests consumed CPU."""
        self._configure(ceiling=2.0, run=_UNITTEST_RUN)
        self._add_timed_cases(0.0, 0.0, 1.0)
        self.commit_all("suite cost baseline")
        cost = self._measure(1)
        self.assertEqual(cost["outcome"], "unsupported")
        suite, = report_rows(cost, "measurement", "suites")
        self.assertEqual(suite["status"], "measured")
        self.assertEqual(suite["measured_tests"], 3)
        self.assertEqual(report_field(cost, float, "measurement", "median_cpu_seconds"), 0.0)
        self.assertEqual(cost["reason"], "test-cost: check median CPU time is zero")
        self.assertEqual(report_rows(cost, "measurement", "slowest_tests"), [])

    def test_seconds_policy_key_is_unknown(self) -> None:
        """Reject the retired key through the ordinary policy validation path."""
        self._configure(ceiling=2.0, run=_UNITTEST_RUN)
        self._add_timed_cases(1.0)
        self.write_config(self.read_file("quality-gate.toml") + "max_test_cpu_seconds = 1\n")
        result, _ = self.run_json("--only", "test-cost", env=self.default_tool_env())
        self.assertIn("unknown key", result.stderr)
        self.assertIn("max_test_cpu_seconds", result.stderr)


    def test_only_new_test_uses_the_stricter_diff_ceiling(self) -> None:
        """Keep the ordinary ceiling for an unchanged sibling."""
        self._configure(ceiling=2.0, changed_ceiling=0.25)
        self._add_cases(("test_existing", _CPU_BURN))
        self.commit_all()
        self._add_cases(
            ("test_existing", _CPU_BURN),
            ("test_example", _CPU_BURN),
        )
        automatic = self._measure(1)
        cost = self._measure(1, "--diff-base", "HEAD")
        self.assertEqual(
            [row["subject"] for row in report_rows(automatic, "findings") if row["blocking"]],
            [row["subject"] for row in report_rows(cost, "findings") if row["blocking"]],
        )
        finding, = [row for row in report_rows(cost, "findings") if row["blocking"]]
        self.assertEqual(finding["subject"], _SUBJECT)
        self.assertEqual(finding["threshold"], 0.25)

    def test_suite_without_a_per_test_driver_is_not_measured(self) -> None:
        """Keep a suite with aggregate-only evidence out of the CPU verdict."""
        run = json.dumps(["{python}", "tests/count.py"])
        self._configure(run=run)
        self.add_file("tests/count.py", "print('Ran 1 test in 0.1s')\n")
        self.commit_all("suite cost baseline")
        cost = self._measure(1)
        self.assertEqual(cost["outcome"], "unsupported")
        suite, = report_rows(cost, "measurement", "suites")
        self.assertEqual(suite["status"], "not measured")
        self.assertIsNone(report_value(cost, "measurement", "median_cpu_seconds"))
        self.assertIn("tests", str(suite["reason"]))
        self.assertIn("per-test", str(suite["reason"]))

    def test_over_budget_pytest_test_is_confirmed_by_a_rerun(self) -> None:
        """Confirm an over-budget changed pytest test by re-running that node alone."""
        pytest_python = create_pytest_venv(self.base / "pytest-venv")
        (self.repo / "a.py").unlink(missing_ok=True)
        base_tests = (
            "def test_fast_one() -> None:\n    assert True\n\n"
            "def test_fast_two() -> None:\n    assert True\n\n"
            "def test_fast_three() -> None:\n    assert True\n"
        )
        self.add_file("tests/conftest.py", textwrap.dedent("""\
            from itertools import accumulate
            import sys


            def pytest_collection_finish(session):
                recorder = sys.modules.get("quality_gate.pytest_cost")
                if recorder is None:
                    return
                intervals = (
                    seconds
                    for item in session.items
                    for seconds in (0, 0.5 if item.name == "test_expensive" else 0.01)
                )
                recorder.cpu_time = accumulate(intervals).__next__
            """))
        self.add_file("tests/test_sample.py", base_tests)
        self.write_config(BASE_CONFIG)
        self.commit_all()
        config = tests_config(
            run=PYTEST_RUN, tests_pattern=r"(\d+) passed",
        )
        self.write_config(config + textwrap.dedent("""
            [checks.test-cost]
            adapter = "test_cost"
            """))
        self.add_file(
            "tests/test_sample.py",
            base_tests + "\n"
            "def test_expensive() -> None:\n"
            "    assert True\n",
        )
        with mock.patch.object(sys, "executable", str(pytest_python)):
            cost = self._measure(1, "--diff-base", "HEAD")
        self.assertEqual(cost["outcome"], "fail", cost)
        self.assertEqual(
            report_value(cost, "measurement", "confirmation"),
            {"candidates": 1, "rerun": 1, "confirmed": 1, "not_measured": 0},
        )
        finding, = [row for row in report_rows(cost, "findings") if row["blocking"]]
        self.assertEqual(finding["subject"], "tests:tests/test_sample.py::test_expensive")
        self.assertEqual(report_value(finding, "measurement", "reading"), "alone")
        self.assertTrue(report_field(finding, bool, "measurement", "confirmed"))


class TestCostHelperTests(unittest.TestCase):
    """Exercise the per-suite timing accumulator directly."""

    def test_observe_keeps_slowest_timing_and_records_unmeasured_cases(self) -> None:
        """Keep the slowest timing per case and record cases without one."""
        costs = test_cost._SuiteCosts("sample", "python")
        costs._observe("empty", None)
        costs._observe("case", test_cost._Timing(1.0, 2.0))
        costs._observe("case", test_cost._Timing(0.5, 1.0))
        self.assertEqual(costs.measured, {"case": test_cost._Timing(1.0, 2.0)})
        costs._observe("case", test_cost._Timing(1.5, 3.0))
        self.assertEqual(costs.measured["case"], test_cost._Timing(1.5, 3.0))
        self.assertEqual(costs.unmeasured, {"empty"})

    def test_unchanged_candidate_with_spent_budget_is_not_measured(self) -> None:
        """Leave an over-ceiling unchanged test without a verdict when the budget is spent."""
        check = fixture_check(
            "test-cost", "test_cost", test_cost._TestCostSpec(38.0), threshold=50.0,
        )
        context = fixture_context(check=check, prefix="check: test-cost")
        suite = test_cost._SuiteCosts("tests", None)
        suite.measured["case"] = test_cost._Timing(1.0, 1.0)
        suite.measured["fast"] = test_cost._Timing(0.01, 0.01)
        evidence = test_cost._CostEvidence([suite], test_cost._ChangedScope(commit="base"), 0.01, 38.0)
        with mock.patch.object(time, "monotonic", return_value=100.0):
            findings, measurement, reasons = test_cost._confirmed_costs(context, evidence, 50.0)
        self.assertEqual(reasons, ["alone run of tests:case: test-cost budget exhausted"])
        self.assertEqual([finding.subject for finding in findings], ["tests:fast"])
        row = report_rows(measurement, "slowest_tests")[0]
        self.assertEqual(row["subject"], "tests:case")
        self.assertEqual(
            row["alone"],
            {"status": "not measured", "reason": "alone run of tests:case: test-cost budget exhausted"},
        )
        self.assertEqual(row["in_run_cost_medians"], 100.0)
        self.assertFalse(report_field(row, bool, "confirmed"))


    def test_inventory_controls_which_definition_is_the_repository_own(self) -> None:
        """Treat a defining file not listed by the inventory as outside the repository."""
        from quality_gate import pytest_cost

        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            report = root / "report.json"
            (root / "repository-files.json").write_text(
                json.dumps(["tests/test_sample.py"]), encoding="utf-8",
            )
            config = SimpleNamespace(
                invocation_params=SimpleNamespace(dir=root),
                rootpath=root,
                getoption=lambda name: str(report) if name == "--qg-cost-report" else None,
            )
            recorder = pytest_cost._Recorder(config)
            item = SimpleNamespace(
                location=(".venv/lib/python3/site-packages/library.py", 0, ""),
                path=root / "tests/test_sample.py",
            )
            with contextlib.chdir(root):
                self.assertEqual(recorder.source(item), ("tests/test_sample.py", 1))

    def test_pytest_journals_the_running_test_in_every_process(self) -> None:
        """The controller and each xdist worker journal a test's start before it runs and its end after."""
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            report = root / "report.json"
            (root / "repository-files.json").write_text("[]", encoding="utf-8")
            config = SimpleNamespace(
                invocation_params=SimpleNamespace(dir=root), rootpath=root,
                getoption=lambda name: str(report) if name == "--qg-cost-report" else None,
            )
            for worker in (None, "gw1"):
                name = f"test_sample.py::test_{worker}"
                recorder = pytest_cost._Recorder(config)
                recorder.worker = worker
                item = SimpleNamespace(
                    nodeid=name, location=("test_sample.py", 0, ""), path=root / "test_sample.py",
                )
                counter = SimpleNamespace(start=lambda: None, stop=lambda: 0)
                with (
                    self.subTest(worker=worker),
                    mock.patch.object(pytest_cost, "assertion_counter", return_value=counter),
                ):
                    protocol = recorder.pytest_runtest_protocol(item)
                    next(protocol)
                    running = self._journal_events(report, name)
                    self.assertEqual(list(protocol), [])
                    self.assertEqual(running, ["started"])
                    self.assertEqual(self._journal_events(report, name), ["started", "ended"])
                    recorder.pytest_sessionfinish()

    def _journal_events(self, report: Path, name: str) -> list[str]:
        frames = [
            json.loads(line) for path in report.with_suffix(".journal").glob("*.jsonl")
            for line in path.read_text(encoding="utf-8").splitlines()
        ]
        return [event for event, test_id, _at in frames if test_id == name]


class PytestWorkerNodeTests(unittest.TestCase):
    """The pytest-xdist node hook hands each worker the pinned coverage and the cost data directory."""

    def test_worker_node_receives_the_pinned_coverage_and_data_directory(self) -> None:
        """The node's workerinput names the pinned coverage module and the report's directory."""
        _tool, installation = tools.installed_tool(coverage_tool.coverage_tool_name())
        with (
            mock.patch.object(sys, "path", [str(installation), *sys.path]),
            mock.patch.dict(sys.modules),
            TemporaryDirectory() as directory,
        ):
            report = Path(directory) / "cost.json"
            coverage_tool.write_coverage_config(report.parent, report.parent)
            config = SimpleNamespace(
                invocation_params=SimpleNamespace(dir=Path(directory)),
                getoption=lambda name: str(report) if name == "--qg-cost-report" else None,
            )
            node = SimpleNamespace(workerinput={})
            pytest_cost._Recorder(config).pytest_configure_node(node)
        self.assertEqual(Path(node.workerinput["qg_coverage"]).parent.parent, installation)
        self.assertEqual(node.workerinput["qg_coverage_data"], str(Path(directory)))


if __name__ == "__main__":
    unittest.main()
