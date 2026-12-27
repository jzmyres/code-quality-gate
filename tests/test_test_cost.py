"""Exercise per-test timing and the shared pytest recorder."""
from __future__ import annotations

import contextlib
import json
import subprocess
import sys
import textwrap
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import mock

from support import FixtureCase

from quality_gate import coverage_tool, pytest_cost, python_tests, tools

__all__ = ()

_CPU_BURN = """\
    import subprocess
    import sys
    command = "from time import process_time as now; " \\
        "deadline = now() + 0.12\\nwhile now() < deadline: pass"
    completed = subprocess.run([sys.executable, "-c", command], check=True)
    assert completed.returncode == 0
"""


class TestCostHelperTests(FixtureCase):
    def test_pytest_recorder_measures_cpu_and_outcomes(self) -> None:
        report = self.base / "pytest-results.json"
        (self.base / "repository-files.json").write_text(
            json.dumps(["tests/test_sample.py"]), encoding="utf-8",
        )
        invocation = SimpleNamespace(dir=Path.cwd())
        worker = mock.Mock(workeroutput={}, invocation_params=invocation, rootpath=Path.cwd())
        controller = mock.Mock(invocation_params=invocation, rootpath=Path.cwd())
        controller.getoption.return_value = str(report)
        options = {
            "--qg-cost-report": str(report), "--qg-files": None, "--qg-not-files": None,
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
                mock.call("--qg-cost-report"),
                mock.call("--qg-files", action="append"),
                mock.call("--qg-not-files", action="append"),
            ],
        )
        with mock.patch.object(pytest_cost, "import_module", return_value=pytest):
            pytest_cost.pytest_configure(worker)
            pytest_cost.pytest_configure(controller)
        recorder = worker.pluginmanager.register.call_args.args[0]
        source = {"location": ("test_sample.py", 0, ""), "path": Path.cwd() / "test_sample.py"}
        node = SimpleNamespace(nodeid="test_sample.py::test_cost", **source)
        other_item = SimpleNamespace(nodeid="test_sample.py::test_sibling")
        items = [other_item, node]
        recorder.pytest_collection_modifyitems(items)
        self.assertEqual(items, [other_item, node])
        recorder.pytest_deselected([other_item])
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
        measured, failed, errored, skipped, unexecuted = records
        assert measured.cpu_seconds is not None
        self.assertGreater(measured.cpu_seconds, 0.04)
        self.assertIsInstance(measured.duration, float)
        self.assertEqual(
            (failed.outcome, errored.outcome, skipped.outcome), ("failed", "errored", "skipped"),
        )
        self.assertEqual(unexecuted.name, "test_sample.py::test_sibling")
        self.assertIsNone(unexecuted.cpu_seconds)

    def test_inventory_controls_which_definition_is_the_repository_own(self) -> None:
        """Treat a defining file not listed by the inventory as outside the repository."""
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
    """The pytest-xdist node hook hands each worker the pinned coverage and the timing data directory."""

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
