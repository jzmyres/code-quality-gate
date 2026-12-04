"""Test the CPU budget against suites run by the gate."""
from __future__ import annotations

import json
import subprocess
import sys
import textwrap
import unittest
from types import SimpleNamespace
from unittest import mock

from support import FixtureCase, GATE, output, report_field, report_rows
from support_python_tests import tests_config


_SHARD_RUN = json.dumps(["{python}", str(GATE / "quality_gate" / "test_shards.py"), "-s", "tests"])
_CPU_BURN = """\
    import subprocess
    import sys
    command = "from time import process_time as now; " \\
        "deadline = now() + 0.12\\nwhile now() < deadline: pass"
    subprocess.run([sys.executable, "-c", command], check=True)
"""
_SLEEP = "    import time\n    time.sleep(0.12)\n"
_SUBJECT = "tests:test_sample.Sample.test_example"


class TestCostTests(FixtureCase):
    """Exercise enforced CPU budgets using the actual gate and suite drivers."""

    def _configure(self, *, ceiling: float = 0.04, extra: str = "", run: str = _SHARD_RUN) -> None:
        (self.repo / "a.py").unlink()
        config = tests_config(run=run).replace('checks = ["tests"]', 'checks = ["tests", "test-cost"]')
        self.write_config(config + textwrap.dedent(f"""
            [checks.test-cost]
            adapter = "test_cost"
            tier = 1
            enforcement = "enforced"
            max_test_cpu_seconds = {ceiling}
            """) + extra)

    def _add_cases(self, *cases: tuple[str, str]) -> None:
        source = "import unittest\n\nclass Sample(unittest.TestCase):\n"
        for name, body in cases:
            source += f"    def {name}(self):\n" + textwrap.indent(body, "    ")
        self.add_file("tests/test_sample.py", source)

    def _measure(self, exit_code: int, *args: str) -> dict[str, object]:
        result, document = self.run_json("--only", "test-cost", *args, env=self.default_tool_env())
        self.assertEqual(result.returncode, exit_code, output(result))
        return self.check_by_id(document, "test-cost")

    def _check_pytest_timing(self) -> None:
        from quality_gate import pytest_cost, python_tests

        report = self.base / "pytest-results.json"
        worker = mock.Mock(workeroutput={})
        controller = mock.Mock()
        controller.getoption.return_value = str(report)
        pytest = mock.Mock(hookimpl=lambda **_options: lambda hook: hook)
        parser = mock.Mock()
        pytest_cost.pytest_addoption(parser)
        parser.addoption.assert_called_once_with("--qg-cost-report")
        with mock.patch.object(pytest_cost, "import_module", return_value=pytest):
            pytest_cost.pytest_configure(worker)
            pytest_cost.pytest_configure(controller)
        recorder = worker.pluginmanager.register.call_args.args[0]
        node = SimpleNamespace(nodeid="test_sample.py::test_cost")
        recorder.pytest_collection_finish(SimpleNamespace(items=[node]))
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
            outcome_node = SimpleNamespace(nodeid=f"test_sample.py::test_{name}")
            protocol = recorder.pytest_runtest_protocol(outcome_node)
            next(protocol)
            recorder.pytest_runtest_logreport(details)
            self.assertEqual(list(protocol), [])
        recorder.pytest_sessionfinish()
        receipt = controller.pluginmanager.register.call_args.args[0]
        missing = "test_sample.py::test_deselected"
        receipt.pytest_deselected([SimpleNamespace(nodeid=missing)])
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

    def test_cpu_burning_child_exceeds_the_ceiling(self) -> None:
        """Charge a test for CPU consumed in a child it waits for."""
        self._configure()
        self._add_cases(("test_example", _CPU_BURN))
        cost = self._measure(1)
        finding, = report_rows(cost, "findings")
        self.assertEqual(finding["subject"], _SUBJECT)
        self.assertTrue(finding["blocking"])
        self._check_pytest_timing()

    def test_sleep_does_not_spend_the_cpu_budget(self) -> None:
        """Retain elapsed wall time while judging CPU seconds alone."""
        self._configure(run='["{python}", "-m", "unittest", "discover", "-s", "tests"]')
        self._add_cases(("test_example", _SLEEP))
        cost = self._measure(0)
        row, = report_rows(cost, "measurement", "slowest_tests")
        self.assertLess(report_field(row, float, "cpu_seconds"), 0.04)
        self.assertGreaterEqual(report_field(row, float, "wall_seconds"), 0.12)

    def test_baseline_accepts_and_tightens_a_bound_then_rejects_a_regression(self) -> None:
        """Accept reasoned debt within its bound and tighten the bound on prune."""
        self._configure(extra='baseline = "quality-gate-test-cost.toml"\n')
        self._add_cases(("test_example", _CPU_BURN))
        baseline = "quality-gate-test-cost.toml"
        self.add_file(baseline, textwrap.dedent(f"""\
            check = "test-cost"
            metric_version = "test-cost/1"
            [[entry]]
            subject = "{_SUBJECT}"
            bound = 0.5
            reason = "A waited-for child burns CPU in this fixture"
            """))
        cost = self._measure(0)
        finding, = report_rows(cost, "findings")
        self.assertFalse(finding["blocking"])
        result, _ = self.run_json("--prune", "test-cost", env=self.default_tool_env())
        self.assertEqual(result.returncode, 0, output(result))
        self.assertNotIn("bound = 0.5", self.read_file(baseline))
        self.add_file(baseline, self.read_file(baseline).split("bound =")[0] +
                      'bound = 0.05\nreason = "Fixture bound"\n')
        cost = self._measure(1)
        finding, = report_rows(cost, "findings")
        self.assertTrue(finding["blocking"])

    def test_only_new_test_uses_the_stricter_diff_ceiling(self) -> None:
        """Use the stricter limit only for identities absent from the judged base."""
        self._configure(ceiling=1.0, extra="max_new_test_cpu_seconds = 0.04\n")
        self._add_cases(("test_existing", _CPU_BURN))
        self.commit_all()
        self._add_cases(
            ("test_existing", _CPU_BURN + "    self.assertTrue(True)\n"),
            ("test_example", _CPU_BURN),
        )
        self._measure(0)
        cost = self._measure(1, "--diff-base", "HEAD")
        finding, = [row for row in report_rows(cost, "findings") if row["blocking"]]
        self.assertEqual(finding["subject"], _SUBJECT)
        self.assertEqual(finding["threshold"], 0.04)

    def test_suite_without_a_per_test_driver_is_not_measured(self) -> None:
        """Keep a suite with aggregate-only evidence out of the CPU verdict."""
        run = json.dumps(["{python}", "tests/count.py"])
        self._configure(run=run)
        self.add_file("tests/count.py", "print('Ran 1 test in 0.1s')\n")
        cost = self._measure(1)
        self.assertEqual(cost["outcome"], "unsupported")
        suite, = report_rows(cost, "measurement", "suites")
        self.assertEqual(suite["status"], "not measured")
        self.assertIn("per-test", str(suite["reason"]))


if __name__ == "__main__":
    unittest.main()
