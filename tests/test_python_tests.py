"""Tests for the Python suite runner and its child command arguments."""
from __future__ import annotations

import ast
import contextlib
import errno
import importlib
import io
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest import mock

from support import (
    GATE,
    PYTHON_TEST_HEADER,
    SHARD_RUNNER,
    DrivenClock,
    FixtureCase,
    assert_gate_temporary_directory,
    assert_sampled_test,
    assert_suite_failure_only,
    assert_temporary_failure,
    assert_temporary_finding,
    assert_temporary_listing_error,
    assert_unreadable_cgroup,
    copy_tree_writable,
    fixture_context,
    long_temporary_directory,
    output,
    report_array,
    report_object,
    report_rows,
    report_text,
    unreadable_cgroup,
)
from support_pytest import pinned_pytest_directories
from support_python_tests import PRODUCTION_SOURCE, tests_config, write_probe_suite

from quality_gate import (
    adapters, output_patterns, pytest_cost, python_tests, regexrun, runner, suite_probe, suites, test_results,
)
from quality_gate.adapter_core import AdapterContext
from quality_gate.gate_result import CheckResult, CoverageEvidence
from quality_gate.resources import Sampler

__all__ = ()

sys.path.insert(0, str(GATE))
checks = importlib.import_module("quality_gate.checks")
coverage_tool = importlib.import_module("quality_gate.coverage_tool")
covrun = importlib.import_module("quality_gate.covrun")
gate_tools = importlib.import_module("quality_gate.tools")
policy = importlib.import_module("quality_gate.policy")


def assert_tests_pass(
    case: FixtureCase,
    result: subprocess.CompletedProcess[str],
    document: dict[str, object],
    expected: int,
    *,
    cases_unmeasured: bool = False,
) -> dict[str, object]:
    case.assertEqual(result.returncode, 0, output(result))
    check = case.check_by_id(document, "tests")
    case.assertEqual(check["outcome"], "pass")
    measurement: dict[str, object] = {"tests": expected}
    if cases_unmeasured:
        measurement["missing_readers"] = [
            {"language": "python", "driver": driver, "paths": []}
            for driver in ("test assertions", "test leaks")
        ]
    case.assertEqual(check["measurement"], measurement)
    return check


class CopyTreeWritableTests(unittest.TestCase):
    def test_a_read_only_tree_is_copied_writable_without_touching_the_source(self) -> None:
        with tempfile.TemporaryDirectory(prefix="qg-copy-") as temporary:
            base = Path(temporary)
            source = base / "source"
            nested = source / "nested"
            nested.mkdir(parents=True)
            files = [source / "top.txt", nested / "nested.txt"]
            for path in files:
                path.write_text(path.name, encoding="utf-8")
            for path in (source, nested):
                path.chmod(0o555)
            for path in files:
                path.chmod(0o444)
            source_paths = (source, nested, *files)
            source_modes = {
                path: stat.S_IMODE(path.lstat().st_mode) for path in source_paths
            }
            destination = base / "destination"
            try:
                copy_tree_writable(source, destination)
                for path in [destination, *destination.rglob("*")]:
                    self.assertTrue(
                        stat.S_IMODE(path.lstat().st_mode) & stat.S_IWUSR,
                        path,
                    )
                self.assertEqual(
                    {
                        path: stat.S_IMODE(path.lstat().st_mode)
                        for path in source_paths
                    },
                    source_modes,
                )
            finally:
                for path in (source, nested):
                    path.chmod(stat.S_IMODE(path.lstat().st_mode) | stat.S_IWUSR)


class PythonTestsTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        (self.repo / "a.py").unlink()
        self.write_config(tests_config())

    def add_production_source(self) -> None:
        """Give the suite production Python to cover, so it runs under coverage."""
        self.add_file("sample.py", "def value():\n    return 1\n")
        self.write_config(tests_config() + PRODUCTION_SOURCE)

    def add_test(self, name: str, body: str) -> None:
        self.add_file(
            f"tests/{name}.py",
            PYTHON_TEST_HEADER + "\nclass Sample(unittest.TestCase):\n" + body,
        )

    def run_tests(
        self, *, env: dict[str, str] | None = None
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        return self.run_json(env=env or self.default_tool_env())

    def failed_tests(
        self, *needles: str
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        result, document = self.run_tests()
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(document, "tests")
        self.assertEqual(check["outcome"], "fail")
        for needle in needles:
            self.assertIn(needle, result.stderr)
        return result, check

    def unsupported_tests(
        self,
        *needles: str,
        env: dict[str, str] | None = None,
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        result, document = self.run_tests(env=env)
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(document, "tests")
        self.assertEqual(check["outcome"], "unsupported")
        self.assertIsInstance(check["reason"], str)
        for needle in needles:
            self.assertIn(needle, result.stderr)
        return result, check

    def test_a_test_that_meets_the_memory_bound_fails_naming_the_check_bound_and_test(self) -> None:
        bound = 64 << 20
        name = "test_memory.Sample.test_allocates_past_bound"
        for label, body in (
            (
                "direct allocation",
                "    def test_allocates_past_bound(self):\n"
                "        self.assertTrue(bytearray(128 << 20))\n",
            ),
            (
                "after a failing subtest",
                "    def test_allocates_past_bound(self):\n"
                "        with self.subTest('first'):\n"
                "            self.fail('boom')\n"
                "        with self.subTest('second'):\n"
                "            self.assertTrue(bytearray(128 << 20))\n",
            ),
        ):
            with self.subTest(case=label):
                self.add_test("test_memory", body)
                with mock.patch.object(runner, "PROCESS_MEMORY_BOUND", bound, create=True):
                    result, document = self.run_tests()
                self.assertEqual(result.returncode, 1, output(result))
                check = self.check_by_id(document, "tests")
                reason = report_text(check, "reason")
                expected = f"process memory bound 64 MiB exceeded while running {name}"
                self.assertEqual(check["outcome"], "fail", check)
                self.assertNotEqual(check["outcome"], "not_applicable", check)
                self.assertTrue(reason.startswith("command exited 1"), reason)
                self.assertIn(expected, reason)
                self.assertIn("check: tests", result.stderr)
                self.assertIn(expected, result.stderr)

    def test_program_exhausting_memory_before_discovery_reports_its_bound(self) -> None:
        self.add_file(
            "tests/suite.py",
            "import unittest\n"
            "bytearray(128 << 20)\n"
            "class Suite(unittest.TestCase):\n"
            "    def test_started(self):\n"
            "        self.assertTrue(True)\n"
            "unittest.main()\n",
        )
        self.write_config(tests_config(run='["{python}", "tests/suite.py"]'))
        with mock.patch.object(runner, "PROCESS_MEMORY_BOUND", 64 << 20, create=True):
            result, document = self.run_tests()
        check = self.check_by_id(document, "tests")
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(check["outcome"], "fail", check)
        reason = report_text(check, "reason")
        self.assertIn("MemoryError", reason)
        self.assertIn("process memory bound 64 MiB", reason)
        self.assertIn("MemoryError", result.stderr)
        self.assertIn("check: tests: process memory bound 64 MiB", result.stderr)

    def test_suite_failing_before_tests_reports_last_error_and_memory_bound(self) -> None:
        message = "Memory allocation still failed after 10 retries, giving up"
        self.write_config(tests_config(run=json.dumps(["bash", "tests/suite.sh"])))
        self.add_file("tests/suite.sh", f"#!/bin/bash\nprintf '%s\\n' '{message}' >&2\nexit 1\n")
        _result, check = self.failed_tests(message)
        reason = report_text(check, "reason")
        self.assertIn(message, reason)
        self.assertIn(f"process memory bound {runner.RunLimits.memory_bound()}", reason)

    def test_early_failure_preserves_the_last_stderr_after_capture_and_later_stdout(self) -> None:
        message = "invalid fields: first; ;last"
        self.add_file(
            "tests/suite.sh",
            f"printf '%{runner.CAPTURE_LIMIT}s\\n' log >&2\n"
            f"echo '{message}' >&2\n"
            f"printf '%{runner.TAIL_LIMIT}s\\n' done\n"
            "exit 1\n",
        )
        self.write_config(tests_config(run='["bash", "tests/suite.sh"]'))
        _result, check = self.failed_tests("command exited 1")
        self.assertIn(message, report_text(check, "reason"))

    def test_suite_process_starts_with_one_openmp_thread_and_chooses_more_before_import(self) -> None:
        self.add_file("tests/library.py", "import os\nTHREADS = os.environ['OMP_NUM_THREADS']\n")
        self.add_test(
            "test_threads",
            "    def test_threads(self):\n"
            "        import os, subprocess\n"
            "        from unittest.mock import patch\n"
            "        self.assertEqual(os.environ['OMP_NUM_THREADS'], '1')\n"
            "        self.assertEqual(subprocess.check_output(['printenv', 'OMP_NUM_THREADS']), b'1\\n')\n"
            "        with patch.dict(os.environ, OMP_NUM_THREADS='4'):\n"
            "            import library\n"
            "            self.assertEqual(library.THREADS, '4')\n",
        )
        caller_env = self.default_tool_env()
        caller_env["OMP_NUM_THREADS"] = "8"
        result, document = self.run_tests(env=caller_env)
        assert_tests_pass(self, result, document, 1)

    def test_tests_pass_and_report_the_count(self) -> None:
        self.add_test(
            "test_sample",
            "    def test_one(self):\n        self.assertTrue(True)\n\n"
            "    def test_two(self):\n        self.assertTrue(True)\n",
        )
        result, document = self.run_tests()
        check = assert_tests_pass(self, result, document, 2)
        self.assertEqual(check["execution"], "completed")
        self.assertEqual(check["metric_version"], "test-count/1")
        self.assertEqual(check["findings"], [])
        self.assertIn("passed (2 tests", result.stderr)

    def test_an_assertion_of_a_library_below_the_ignored_root_counts(self) -> None:
        """Count an assertion through a library whose ignored file is not inventoried."""
        self.write_config(tests_config(run=json.dumps(["{python}", SHARD_RUNNER, "-s", "tests"])))
        self.add_file(".gitignore", ".venv/\n__pycache__/\nquality_gate/test_shards.py\n")
        self.add_file(".venv/lib/python3/site-packages/library.py", (
            "def assert_equal(left, right):\n"
            "    if left != right:\n"
            "        raise AssertionError\n"
        ))
        self.add_file("tests/test_sample.py", PYTHON_TEST_HEADER + (
            "sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "
            "'.venv/lib/python3/site-packages'))\n"
            "from library import assert_equal\n\n"
            "class Sample(unittest.TestCase):\n"
            "    def test_library(self):\n"
            "        assert_equal(1, 1)\n"
        ))
        result, document = self.run_tests()
        self.assertEqual(result.returncode, 0, output(result))
        check = self.check_by_id(document, "tests")
        self.assertEqual(check["outcome"], "pass")
        self.assertEqual(check["measurement"], {"tests": 1})

    def test_an_assertion_free_passing_test_fails_but_a_helper_assertion_passes(self) -> None:
        self.add_test(
            "test_assertions",
            "    def test_free(self):\n"
            "        taken = False\n"
            "        if taken: assert taken\n"
            "        self.assert_setup()\n"
            "        self.assertRaises(ValueError)\n\n"
            "    def assert_setup(self):\n        pass\n\n"
            "    def test_helper(self):\n        self._check()\n\n"
            "    def _check(self):\n"
            "        check = self.assertTrue\n"
            "        check(True)\n"
            "    def test_mock_assertion(self):\n"
            "        from unittest.mock import Mock\n"
            "        operation = Mock()\n"
            "        operation(42)\n"
            "        operation.assert_called_once_with(42)\n"
            "    def test_context(self):\n"
            "        with self.assertRaises(ValueError):\n"
            "            raise ValueError('checked')\n",
        )
        _result, check = self.failed_tests(
            "test executed no assertion: test_assertions.Sample.test_free"
        )
        self.assertEqual(
            [finding["subject"] for finding in report_rows(check, "findings")],
            ["test_assertions.Sample.test_free"],
        )
        outcomes = {row["id"]: row["outcome"] for row in report_rows(check, "test_results")}
        self.assertEqual(outcomes["test_assertions.Sample.test_helper"], "passed")
        self.assertEqual(outcomes["test_assertions.Sample.test_free"], "passed")

    def test_a_case_that_leaks_interpreter_state_fails_naming_its_change(self) -> None:
        cases = (
            (
                "sys.path",
                "        import sys\n"
                "        sys.path.append('/leaked-path')\n",
                ("sys.path", "/leaked-path"),
            ),
            (
                "sys.argv",
                "        import sys\n"
                "        sys.argv.append('leaked-arg')\n",
                ("sys.argv", "leaked-arg"),
            ),
            (
                "os.environ",
                "        import os\n"
                "        os.environ['LEAKED_KEY'] = 'leaked-value'\n",
                ("os.environ", "LEAKED_KEY", "leaked-value"),
            ),
        )
        for variable, change, needles in cases:
            with self.subTest(variable=variable):
                self.add_test(
                    "test_leak",
                    "    def test_leak(self):\n" + change + "        self.assertTrue(True)\n",
                )
                result, check = self.failed_tests(*needles)
                self.assertIn("tests/leak", result.stderr)
                findings = report_rows(check, "findings")
                self.assertEqual([finding["rule"] for finding in findings], ["tests/leak"])

    def test_the_shard_runner_fails_a_case_that_leaks_interpreter_state(self) -> None:
        self.use_shard_runner()
        self.add_test(
            "test_leak",
            "    def test_leak(self):\n"
            "        import sys\n"
            "        sys.path.append('/leaked-path')\n"
            "        self.assertTrue(True)\n",
        )
        result, check = self.failed_tests("tests/leak", "sys.path", "/leaked-path")
        self.assertEqual(report_rows(check, "test_results")[0]["outcome"], "leak")

    def test_shard_fixture_reports_resources_and_writes_evidence(self) -> None:
        self.use_shard_runner()
        self.add_test(
            "test_sample",
            "    def test_slow(self):\n"
            "        __import__('time').sleep(0.35)\n"
            "        self.assertTrue(True)\n",
        )
        reported_rows: list[dict[str, object]] = []
        publish = test_results._report_resources

        def capture(
            context: AdapterContext, result: CheckResult, sampler: Sampler, *, sharded: bool = False,
        ) -> CheckResult:
            result = publish(context, result, sampler, sharded=sharded)
            path = context.evidence_dir / "test-resources.json"
            reported_rows.extend(report_rows(json.loads(path.read_text(encoding="utf-8"))))
            return result

        with mock.patch.object(test_results, "_report_resources", side_effect=capture):
            result, document = self.run_json("--full", env=self.default_tool_env())
        check = assert_tests_pass(self, result, document, 1)
        self.assertEqual(reported_rows, check["test_results"])
        row, = reported_rows
        assert_sampled_test(self, row)
        summary = report_object(check, "test_resources")
        self.assertEqual(summary["slowest_tests"], [row])
        self.assertEqual(summary["highest_memory_tests"], [row])
        self.assertIn(row["worker_pid"], {worker["worker_pid"] for worker in report_rows(summary, "workers")})
        self.assertRegex(result.stderr, r"passed \(1 tests, [\d.]+s, peak \d+ MiB PSS, \d+ processes\)")

    def test_resource_evidence_write_failure_fails_the_check(self) -> None:
        self.use_shard_runner()
        self.add_test("test_sample", "    def test_pass(self):\n        pass\n")
        publish = test_results._report_resources
        paths: list[Path] = []

        def block_write(
            context: AdapterContext, result: CheckResult, sampler: Sampler, *, sharded: bool = False,
        ) -> CheckResult:
            path = context.evidence_dir / "test-resources.json"
            path.mkdir()
            paths.append(path)
            return publish(context, result, sampler, sharded=sharded)

        with mock.patch.object(test_results, "_report_resources", side_effect=block_write):
            result, document = self.run_json("--full", env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(document, "tests")
        self.assertEqual(check["outcome"], "fail")
        self.assertIn(str(paths[0]), report_text(check, "reason"))
        self.assertIn(os.strerror(errno.EISDIR), report_text(check, "reason"))
        self.assertEqual(check["measurement"], {"tests": 1})
        self.assertIn("test_resources", check)
        self.assertIn("check: tests: failed (1 tests", result.stderr)

    def test_full_run_passes_configured_unittest_discovery_arguments(self) -> None:
        self.add_test("selected", "    def test_selected(self):\n        self.assertTrue(True)\n")
        self.add_test("test_unselected", "    def test_unselected(self):\n        self.fail('excluded')\n")
        argv = ["-m", "unittest", "discover", "-s", "tests", "-p", "selected.py", "-v"]
        tools_dir = self.restricted_tools(coverage_tool.coverage_tool_name())
        environment = {"PATH": self.restricted_path("git", "python3")}
        self.write_config(tests_config(run=json.dumps(["{python}", *argv])))
        result, document = self.run_json("--full", tools_dir=tools_dir, env=environment)
        check = assert_tests_pass(self, result, document, 1)
        self.assertEqual(document["scope"], "full")
        diagnostics = report_object(check, "diagnostics")
        self.assertIn(
            "test_selected (selected.Sample.test_selected) ... ok",
            report_text(diagnostics, "output_tail"),
        )
        arguments = argv[2:]
        self.assertEqual(report_array(diagnostics, "argv")[-len(arguments):], arguments)
        row, = report_rows(check, "test_results")
        self.assertIn("cpu_seconds", row)

    def test_a_crashing_suite_fails_with_its_exit_status(self) -> None:
        self.add_test(
            "test_crash",
            "    def test_crash(self):\n        import os\n        os._exit(3)\n",
        )
        _result, check = self.failed_tests("command exited 3")
        self.assertEqual(
            check["reason"],
            f"command exited 3; process memory bound {runner.RunLimits.memory_bound()}",
        )

    def test_a_temporary_file_left_by_the_suite_fails(self) -> None:
        self.add_test(
            "test_temporary",
            "    def test_left(self):\n"
            "        import os\n"
            "        import tempfile\n"
            "        descriptor, path = tempfile.mkstemp(prefix='qg-left-')\n"
            "        os.close(descriptor)\n"
            "        self.assertTrue(os.path.exists(path))\n",
        )
        _result, check = self.failed_tests(
            "1 entry (1 path) left in the suite's TMPDIR:", "qg-left-"
        )
        self.assertIn("qg-left-", report_text(check, "reason"))
        assert_temporary_finding(self, check, entry="qg-left-", run="tests")

    def test_a_bash_suite_leaving_a_temporary_file_fails(self) -> None:
        self.write_config(tests_config(
            run=json.dumps(["bash", "tests/suite.sh"]),
            tests_pattern=r"^Ran (\d+) tests? in",
        ))
        self.add_file(
            "tests/suite.sh",
            "#!/bin/bash\n: > \"$TMPDIR/leftover.txt\"\nprintf 'Ran 1 test in 0.001s\\n'\n",
        )
        _result, check = self.failed_tests(
            "1 entry (1 path) left in the suite's TMPDIR: leftover.txt"
        )
        assert_temporary_finding(self, check, entry="leftover.txt", run="tests")
        self.assertEqual(report_text(check, "reason"),
                         "1 entry (1 path) left in the suite's TMPDIR: leftover.txt")

    def test_more_entries_than_the_limit_end_with_and_n_more(self) -> None:
        names = [f"left-{index:02d}" for index in range(11)]
        body = (
            "    def test_left(self):\n"
            "        import os\n"
            "        import pathlib\n"
            "        temporary = pathlib.Path(os.environ['TMPDIR'])\n"
            + "".join(
                f"        (temporary / {name!r}).write_text('')\n" for name in names
            )
            + "        self.assertTrue(temporary.is_dir())\n"
        )
        self.add_test("test_temporary", body)
        _result, check = self.failed_tests("left-00")
        self.assertEqual(
            report_text(check, "reason"),
            f"11 entries (11 paths) left in the suite's TMPDIR: "
            f"{', '.join(sorted(names)[:10])}, and 1 more",
        )
        findings = report_rows(check, "findings")
        self.assertEqual(len(findings), 11, findings)
        self.assertEqual(
            [report_text(row, "subject") for row in findings], sorted(names),
        )
        self.assertTrue(all(report_text(row, "rule") == "tests/leak" for row in findings))

    def test_a_temporary_file_removed_by_the_suite_passes(self) -> None:
        self.add_test(
            "test_temporary",
            "    def test_removed(self):\n"
            "        import os\n"
            "        import tempfile\n"
            "        descriptor, path = tempfile.mkstemp(prefix='qg-left-')\n"
            "        os.close(descriptor)\n"
            "        os.unlink(path)\n"
            "        self.assertFalse(os.path.exists(path))\n",
        )
        result, document = self.run_tests()
        assert_tests_pass(self, result, document, 1)

    def test_a_failing_suite_reports_only_its_failure_and_removes_leftovers(self) -> None:
        marker = self.base / "failed-suite-tmpdir"
        self.add_test(
            "test_temporary",
            "    def test_left(self):\n"
            "        import os\n"
            "        import pathlib\n"
            "        import tempfile\n"
            "        tempfile.mkdtemp(prefix='qg-left-')\n"
            f"        pathlib.Path({str(marker)!r}).write_text(os.environ['TMPDIR'])\n"
            "        self.fail('deliberate')\n",
        )
        _result, check = self.failed_tests("command exited 1")
        self.assertEqual(report_text(check, "reason"), "command exited 1")
        assert_suite_failure_only(
            self, check, marker, failure="command exited 1",
            subject="test_temporary.Sample.test_left",
        )

    def test_a_read_only_temporary_tree_fails_and_is_removed(self) -> None:
        marker = self.base / "read-only-tmpdir"
        self.add_test(
            "test_temporary",
            "    def test_left(self):\n"
            "        import os\n"
            "        import pathlib\n"
            "        import tempfile\n"
            "        directory = pathlib.Path(tempfile.mkdtemp(prefix='qg-read-only-'))\n"
            f"        pathlib.Path({str(marker)!r}).write_text(os.environ['TMPDIR'])\n"
            "        evidence = directory / 'evidence'\n"
            "        evidence.write_text('left')\n"
            "        evidence.chmod(0o444)\n"
            "        directory.chmod(0o555)\n"
            "        self.assertTrue(directory.is_dir())\n",
        )
        _result, check = self.failed_tests(
            "1 entry (2 paths) left in the suite's TMPDIR: qg-read-only-",
            "(2 paths)",
        )
        assert_temporary_failure(self, check, marker)

    def test_the_reason_counts_entries_and_their_paths(self) -> None:
        self.add_test(
            "test_temporary",
            "    def test_left(self):\n"
            "        import os\n"
            "        import pathlib\n"
            "        temporary = pathlib.Path(os.environ['TMPDIR'])\n"
            "        held = temporary / 'a-dir'\n"
            "        held.mkdir()\n"
            "        for name in ('one', 'two', 'three'):\n"
            "            (held / name).write_text('')\n"
            "        (temporary / 'b.el').write_text('')\n"
            "        (temporary / 'c.txt').write_text('')\n"
            "        self.assertTrue(held.is_dir())\n",
        )
        _result, check = self.failed_tests(
            "3 entries (6 paths) left in the suite's TMPDIR: "
            "a-dir (4 paths), b.el, c.txt"
        )
        self.assertEqual(
            check["reason"],
            "3 entries (6 paths) left in the suite's TMPDIR: "
            "a-dir (4 paths), b.el, c.txt",
        )
        self.assertEqual(
            [(row["rule"], row["subject"]) for row in report_rows(check, "findings")],
            [("tests/leak", "a-dir"), ("tests/leak", "b.el"), ("tests/leak", "c.txt")],
        )

    def test_an_unreadable_temporary_subtree_fails_closed_and_names_its_path(self) -> None:
        marker = self.base / "unreadable-tmpdir"
        self.add_test(
            "test_unreadable",
            "    def test_unreadable(self):\n"
            "        import os\n"
            "        import pathlib\n"
            f"        pathlib.Path({str(marker)!r}).write_text(os.environ['TMPDIR'])\n"
            "        directory = pathlib.Path(os.environ['TMPDIR']) / 'unreadable'\n"
            "        directory.mkdir()\n"
            "        self.assertTrue(directory.is_dir())\n"
            "        directory.chmod(0)\n",
        )
        result, document = self.run_tests()
        assert_temporary_listing_error(self, result, document, marker)

    def test_the_suite_receives_the_gate_temporary_directory(self) -> None:
        caller = long_temporary_directory(self)
        marker = self.base / "suite-tmpdir"
        self.add_test(
            "test_tmpdir",
            "    def test_tmpdir(self):\n"
            "        import os\n"
            "        import pathlib\n"
            f"        pathlib.Path({str(marker)!r}).write_text(os.environ['TMPDIR'])\n"
            "        self.assertTrue(pathlib.Path(os.environ['TMPDIR']).is_dir())\n",
        )
        caller_env = self.default_tool_env()
        caller_env["TMPDIR"] = str(caller)
        result, document = self.run_tests(env=caller_env)
        self.assertEqual(result.returncode, 0, output(result))
        assert_gate_temporary_directory(self, marker, caller)

    def test_a_long_caller_tmpdir_leaves_room_for_a_unix_socket(self) -> None:
        caller = long_temporary_directory(self)
        socket_name = "s" * 28
        self.add_test(
            "test_socket",
            "    def test_socket(self):\n"
            "        import os\n"
            "        import pathlib\n"
            "        path = pathlib.Path(os.environ['TMPDIR']) / "
            f"{socket_name!r}\n"
            "        self.assertLessEqual(len(os.fsencode(path)), 107)\n",
        )
        caller_env = self.default_tool_env()
        caller_env["TMPDIR"] = str(caller)
        result, document = self.run_tests(env=caller_env)
        assert_tests_pass(self, result, document, 1)

    def test_zero_tests_fails(self) -> None:
        self.add_file("tests/helper.py", "VALUE = 1\n")
        self.failed_tests(
            "no test executed: 0 ran, 0 skipped",
            "zero tests is not a pass",
        )

    def test_all_skipped_tests_fail_as_no_test_executed(self) -> None:
        self.write_config(
            tests_config(skipped_pattern=r"skipped=(\d+)")
        )
        self.add_test(
            "test_skipped",
            "    @unittest.skip('deliberate')\n"
            "    def test_skipped(self):\n"
            "        self.assertTrue(True)\n",
        )
        _result, check = self.failed_tests(
            "no test executed: 1 ran, 1 skipped",
            "zero tests is not a pass",
        )
        self.assertEqual(check["measurement"], {"tests": 0})

    def test_summary_after_the_capture_limit_is_read_from_the_tail(self) -> None:
        self.add_file(
            "tests/long_summary.py",
            "print('x' * (1024 * 1024 + 1))\n"
            "print('Ran 3 tests in 0.1s')\n",
        )
        self.write_config(
            tests_config(run='["{python}", "tests/long_summary.py"]')
        )
        result, document = self.run_tests()
        assert_tests_pass(self, result, document, 3, cases_unmeasured=True)
        self.assertIn("not measured: 1 (no test assertions reader)", result.stderr)

    def test_an_opaque_test_command_reports_assertions_not_measured(self) -> None:
        self.add_file(
            "tests/opaque_summary.py",
            "print('Ran 2 tests in 0.1s')\n",
        )
        self.write_config(
            tests_config(run='["{python}", "tests/opaque_summary.py"]')
        )
        result, document = self.run_tests()
        assert_tests_pass(self, result, document, 2, cases_unmeasured=True)
        assertion_lines = [
            line for line in result.stderr.splitlines() if "assertion" in line
        ]
        self.assertEqual(len(assertion_lines), 1, result.stderr)
        self.assertTrue(assertion_lines[0].startswith("check: tests (tests): passed ("))
        self.assertIn("not measured: 1 (no test assertions reader)", assertion_lines[0])

    def test_a_lost_summary_names_the_capture_limit(self) -> None:
        self.add_file(
            "tests/long_summary.py",
            "print('x' * (1024 * 1024 + 1), end='')\n"
            "print('Ran 3 tests in 0.1s')\n"
            "print('y' * (4096 - len('Ran 3 tests in 0.1s\\n')), end='')\n",
        )
        self.write_config(
            tests_config(run='["{python}", "tests/long_summary.py"]')
        )
        self.unsupported_tests(
            "output of 1052673 bytes exceeded the capture", "did not match"
        )

    def test_ambiguous_test_summary_is_unsupported(self) -> None:
        self.add_file(
            "tests/summary.py",
            "print('Ran 1 test in 0.1s')\n"
            "print('Ran 2 tests in 0.2s')\n",
        )
        self.write_config(
            tests_config(run='["{python}", "tests/summary.py"]')
        )
        self.unsupported_tests("ambiguous test summary")

    def test_ambiguous_test_summary_on_failure_is_unsupported(self) -> None:
        self.add_file(
            "tests/failing_summary.py",
            "import sys\n"
            "print('Ran 1 test in 0.1s')\n"
            "print('Ran 2 tests in 0.2s')\n"
            "sys.exit(1)\n",
        )
        self.write_config(
            tests_config(run='["{python}", "tests/failing_summary.py"]')
        )
        self.unsupported_tests("ambiguous test summary")

    def test_failing_test_fails(self) -> None:
        self.add_test(
            "test_failure",
            "    def test_fails(self):\n        self.fail('deliberate')\n",
        )
        self.failed_tests("command exited 1", "deliberate")

    def use_shard_runner(self, start: str = "tests") -> None:
        self.write_config(tests_config(run=json.dumps([
            "{python}", SHARD_RUNNER, "-s", start,
        ])))

    def test_suite_probe_imports_the_measured_repository_package(self) -> None:
        from quality_gate.adapters import load_config
        from quality_gate.python_tests import probe_suite

        self.use_shard_runner()
        self.add_file("quality_gate/__init__.py", 'ORIGIN = "measured repository"\n')
        source = "tests/test_origin.py"
        self.add_file(source, """\
import sys
import unittest
from collections.abc import Iterator

from quality_gate import ORIGIN

class PackageOrigin(unittest.TestCase):
    def test_origin(self):
        self.assertEqual(ORIGIN, "measured repository")
        self.assertTrue(sys.flags.isolated)
""")
        spec = load_config(self.repo).checks["tests"].spec
        assert isinstance(spec, python_tests._PythonTestsSpec)
        directory = self.base / "probe"
        directory.mkdir()
        selected = {"test_origin.PackageOrigin.test_origin": source}

        (directory / "repository-files.json").write_text(json.dumps([source]), encoding="utf-8")
        replay = probe_suite(self.repo, spec, directory, selected)

        self.assertEqual(replay.tests, selected)
        self.assertEqual(replay.collection_errors, {})
        self.assertEqual(replay.outcomes, dict.fromkeys(selected, "passed"))

    def test_probe_suite_expands_the_workers_token(self) -> None:
        from quality_gate.adapters import load_config

        self.write_config(tests_config(run=json.dumps([
            "{python}", SHARD_RUNNER, "-s", "tests", "--workers", "{workers}",
        ])))
        self.add_test("test_worker_probe", "    def test_passes(self):\n        pass\n")
        spec = load_config(self.repo).checks["tests"].spec
        directory = self.base / "probe"
        directory.mkdir()

        (directory / "repository-files.json").write_text(json.dumps(["tests/test_worker_probe.py"]))
        with mock.patch.object(python_tests, "run", wraps=python_tests.run) as launch:
            evidence = python_tests.probe_suite(self.repo, spec, directory, None)

        self.assertEqual(launch.call_args.args[0][-2:], ["--workers", str(runner.Workers.default())])
        self.assertEqual(
            evidence.tests,
            {"test_worker_probe.Sample.test_passes": "tests/test_worker_probe.py"},
        )
        self.assertEqual(evidence.collection_errors, {})

    def assert_failed_ids(self, check: dict[str, object], *failures: tuple[str, str, str]) -> None:
        findings = report_rows(check, "findings")
        self.assertEqual([
            {key: value for key, value in finding.items() if key != "measurement"} for finding in findings
        ], [{
            "subject": test_id, "rule": "tests/failure", "value": 1, "threshold": 0, "blocking": True,
            "location": "unittest", "locations": None, "kind": "metric",
        } for test_id, _, _ in failures])
        for finding, (_, outcome, text) in zip(findings, failures, strict=True):
            measurement = report_object(finding, "measurement")
            self.assertEqual(report_text(measurement, "outcome"), outcome)
            self.assertIn(text, report_text(measurement, "failure"))

    def test_shard_suite_reports_two_failing_test_ids(self) -> None:
        self.use_shard_runner()
        self.add_test(
            "test_failures",
            "    def test_one(self):\n        self.fail('first failure')\n"
            "    def test_two(self):\n        self.fail('second failure')\n",
        )
        _result, check = self.failed_tests("command exited 1", "first failure", "second failure")
        self.assert_failed_ids(
            check,
            ("test_failures.Sample.test_one", "failure", "first failure"),
            ("test_failures.Sample.test_two", "failure", "second failure"),
        )
        self.assertEqual(check["measurement"], {"tests": 2})

    def test_workers_token_expands_to_the_worker_count(self) -> None:
        recorded_path = self.base / "workers.json"
        self.add_file(
            "tests/record_workers.py",
            "import json, sys\n"
            f"open({str(recorded_path)!r}, 'w', encoding='utf-8').write(json.dumps(sys.argv[1:]))\n"
            "print('Ran 1 test in 0.001s')\n",
        )
        self.write_config(tests_config(run='["{python}", "tests/record_workers.py", "-n", "{workers}"]'))
        result, document = self.run_tests()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(self.check_by_id(document, "tests")["outcome"], "pass")
        self.assertEqual(
            json.loads(recorded_path.read_text(encoding="utf-8")),
            ["-n", str(runner.Workers.default())],
        )

    def test_shard_runner_refuses_a_policy_worker_count(self) -> None:
        self.add_test("test_unused", "    def test_passes(self):\n        pass\n")
        for arguments, detail in (
            (["-j", "7"], "-j '7'"),
            (["-j7"], "-j '7'"),
            (["-j=7"], "-j '7'"),
            (["--workers", "7"], "--workers '7'"),
            (["--workers=7"], "--workers '7'"),
            (["-j"], "-j without a value"),
        ):
            with self.subTest(arguments=arguments):
                self.write_config(tests_config(run=json.dumps([
                    "{python}", SHARD_RUNNER, "-s", "tests", *arguments,
                ])))
                result, document = self.run_tests()
                self.assertEqual(result.returncode, 2, output(result))
                self.assertEqual(document["decision"], "error")
                self.assertIn("checks.tests.python.run", result.stderr)
                self.assertIn(detail, result.stderr)
                self.assertIn("the adapter supplies the worker count", result.stderr)

    def test_python_tests_refuses_a_policy_selection(self) -> None:
        test_id = "test_sample.Sample.test_passes"
        self.add_test("test_sample", "    def test_passes(self):\n        pass\n")
        for command, selection in (
            ([SHARD_RUNNER, "-s", "tests"], ["--only", test_id]),
            ([SHARD_RUNNER, "-s", "tests"], [f"--only={test_id}"]),
            ([SHARD_RUNNER, "-s", "tests"], ["--on", test_id]),
            (["-m", "unittest"], ["--only", test_id, "discover", "-s", "tests"]),
        ):
            with self.subTest(command=command, selection=selection):
                argv = ["{python}", *command, *selection]
                self.write_config(tests_config(run=json.dumps(argv)))
                result, document = self.run_tests()
                self.assertEqual(document["decision"], "error")
                self.assertIn(
                    f"checks.tests.python.run: --only {test_id!r}: the adapter supplies the selection",
                    result.stderr,
                )
                self.assertEqual(result.returncode, 2, output(result))

    def test_shard_suite_reports_unittest_import_error_id(self) -> None:
        self.use_shard_runner()
        self.add_file("tests/test_broken.py", "raise ImportError('broken fixture import')\n")
        _result, check = self.failed_tests("command exited 1", "broken fixture import")
        self.assert_failed_ids(
            check, ("unittest.loader._FailedTest.test_broken", "error", "broken fixture import"),
        )

    def test_shard_suite_reports_setup_class_error_id(self) -> None:
        self.use_shard_runner()
        self.add_test(
            "test_setup",
            "    @classmethod\n    def setUpClass(cls):\n"
            "        raise RuntimeError('broken class fixture')\n"
            "    def test_blocked(self):\n        self.fail('must not run')\n",
        )
        _result, check = self.failed_tests("command exited 5", "broken class fixture")
        self.assert_failed_ids(check, ("setUpClass (test_setup.Sample)", "error", "broken class fixture"))

    def test_shard_discovery_failure_preserves_the_exit_reason(self) -> None:
        self.use_shard_runner("missing")
        self.add_test("test_unused", "    def test_passes(self):\n        pass\n")
        _result, check = self.failed_tests("command exited 1", "expected an importable test directory")
        self.assertIn("test-results.json: test result report is missing", report_text(check, "reason"))
        self.assertEqual(check["findings"], [])

    def test_shard_cgroup_read_error_names_the_file(self) -> None:
        self.use_shard_runner()
        self.add_test("test_unused", "    def test_passes(self):\n        pass\n")
        with unreadable_cgroup(self.base) as cpu_max:
            result, document = self.run_tests()
        assert_unreadable_cgroup(self, result, document, "tests", cpu_max)

    def test_failed_command_without_summary_has_no_measurement(self) -> None:
        self.add_file(
            "tests/test_shards.py",
            "import sys\nassert len(sys.argv) == 1\nprint('no summary')\nsys.exit(1)\n",
        )
        self.write_config(
            tests_config(run='["{python}", "tests/test_shards.py"]')
        )
        _result, check = self.failed_tests("command exited 1", "no summary")
        self.assertNotIn("measurement", check)
        self.assertEqual(check["findings"], [])

    def test_failed_command_with_zero_executed_tests_reports_counts(self) -> None:
        self.add_file(
            "tests/failing.py",
            "import sys\n"
            "print('Ran 1 test in 0.1s')\n"
            "print('skipped=1')\n"
            "sys.exit(1)\n",
        )
        self.write_config(
            tests_config(
                run='["{python}", "tests/failing.py"]',
                skipped_pattern=r"skipped=(\d+)",
            )
        )
        _result, check = self.failed_tests(
            "command exited 1 and no test executed: 1 ran, 1 skipped",
            "zero tests is not a pass",
        )
        self.assertEqual(check["measurement"], {"tests": 0})

    def test_timeout_reports_budget(self) -> None:
        marker = self.base / "test-started"
        self.write_config(tests_config(budget=1))
        self.add_test(
            "test_slow",
            "    def test_slow(self):\n        import pathlib, time\n"
            f"        pathlib.Path({str(marker)!r}).touch()\n"
            "        time.sleep(10)\n",
        )
        with DrivenClock((marker.exists, 1.0)).driving():
            result, document = self.run_tests()
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(document, "tests")
        self.assertEqual(check["outcome"], "fail")
        self.assertEqual(check["execution"], "budget")
        self.assertEqual(check["budget_seconds"], 1)
        self.assertIn("exceeded its 1 second budget", result.stderr)
        reason = report_text(check, "reason")
        self.assertIn("running test: test_slow.Sample.test_slow", reason)
        running, = report_rows(check, "running_tests")
        self.assertEqual(running["id"], "test_slow.Sample.test_slow")
        duration = running["duration_seconds"]
        assert isinstance(duration, (int, float))
        self.assertGreaterEqual(duration, 0)

    def test_ambiguous_skipped_summary_is_unsupported(self) -> None:
        self.add_file(
            "tests/summary.py",
            "print('Ran 1 test in 0.1s')\n"
            "print('skipped=0')\n"
            "print('skipped=1')\n",
        )
        self.write_config(
            tests_config(
                run='["{python}", "tests/summary.py"]',
                skipped_pattern=r"skipped=(\d+)",
            )
        )
        self.unsupported_tests("ambiguous skipped summary")

    def test_negative_skipped_count_is_unsupported(self) -> None:
        self.add_file(
            "tests/summary.py",
            "print('Ran 1 test in 0.1s')\n"
            "print('skipped=-1')\n",
        )
        self.write_config(
            tests_config(
                run='["{python}", "tests/summary.py"]',
                skipped_pattern=r"skipped=(-?\d+)",
            )
        )
        self.unsupported_tests("not a test count")

    def test_a_child_that_exits_without_saving_is_unsupported(self) -> None:

        """The child registers before it runs and exits before coverage saves its data."""
        self.add_production_source()
        self.add_file("tests/abrupt_child.py", "import os\nos._exit(0)\n")
        self.add_test(
            "test_abrupt",
            "    def test_abrupt(self):\n"
            "        import os\n"
            "        import pathlib\n"
            "        import subprocess\n"
            "        runner = next(i for i, arg in enumerate(sys.orig_argv) if arg.endswith('/covrun.py'))\n"
            "        prefix = sys.orig_argv[:runner + 8]\n"
            "        child = (pathlib.Path(__file__).resolve().parent\n"
            "                 / 'abrupt_child.py')\n"
            "        completed = subprocess.run([*prefix, str(child)], check=True,\n"
            "                       env=os.environ.copy())\n"
            "        self.assertEqual(completed.returncode, 0)\n"
        )
        _result, check = self.unsupported_tests("abrupt_child.py", "is missing")
        self.assertIn("coverage combination failed", report_text(check, "reason"))

    def test_unmatched_tests_pattern_is_unsupported(self) -> None:
        self.write_config(tests_config(tests_pattern=r"NEVER (\d+)"))
        self.add_test(
            "test_sample",
            "    def test_one(self):\n        self.assertTrue(True)\n",
        )
        _result, check = self.unsupported_tests(
            "tests_pattern", "did not match"
        )
        self.assertIn("did not match", report_text(check, "reason"))

    def test_missing_coverage_is_unsupported(self) -> None:
        self.add_production_source()
        self.add_test(
            "test_sample",
            "    def test_one(self):\n        self.assertTrue(True)\n",
        )
        self.use_tool_cache(self.base / "empty-tools")
        result, check = self.unsupported_tests("not installed", "tools fetch", env=self.env())
        self.assertIn("not installed", report_text(check, "reason"))

    def test_full_gate_leaves_the_coverage_install_byte_identical(self) -> None:
        source = coverage_tool._coverage_installation()
        tools = self.base / "tools"
        destination = tools / source.name
        shutil.copytree(source, destination, symlinks=True)
        self.fixture_gate()
        self.set_tool_payload(coverage_tool.coverage_tool_name(), self.payload_digest(destination))
        self.add_test(
            "test_sample",
            "    def test_one(self):\n        import sample\n        self.assertEqual(sample.value(), 1)\n",
        )
        self.add_file("sample.py", "def value():\n    return 1\n")
        config = tests_config()
        config += PRODUCTION_SOURCE + (
            "\n[checks.crap]\n"
            'adapter = "crap"\npython = {}\n'
            'requires = "tests"\n'
            "threshold = 6\n"
            'reasons.threshold = "exercise CRAP at the standard threshold"\n'
        )
        self.write_config(config)
        before = self.payload_digest(destination)
        with mock.patch.object(sys, "path", list(sys.path)):
            result, document = self.run_json(tools_dir=tools)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(self.payload_digest(destination), before)
        self.assertEqual(list(destination.rglob("__pycache__")), [])
        self.assertEqual(list(destination.rglob("*.pyc")), [])


class TrustedCoverageLockTests(FixtureCase):
    def test_trusted_lock_reaches_the_coverage_runner(self) -> None:
        installed = coverage_tool._coverage_installation()
        tool_cache = self.base / "gate-tools"
        destination = tool_cache / installed.name
        copy_tree_writable(installed, destination)
        (destination / "pinned-upgrade.txt").write_text(
            "pinned\n", encoding="utf-8"
        )
        digest = self.payload_digest(destination)
        bundled = gate_tools.load_tools(GATE / "tools.lock.toml")[
            coverage_tool.coverage_tool_name()
        ]
        self.assertNotEqual(digest, bundled.payload_sha256)
        bundled_lock = (GATE / "tools.lock.toml").read_text(encoding="utf-8")
        trusted_lock = bundled_lock.replace(
            f'payload_sha256 = "{bundled.payload_sha256}"',
            f'payload_sha256 = "{digest}"',
        )
        self.assertNotEqual(trusted_lock, bundled_lock)
        (self.fixture_gate() / "tools.lock.toml").write_text(trusted_lock, encoding="utf-8")
        self.add_file(
            "tests/test_sample.py",
            PYTHON_TEST_HEADER
            + "\nclass Sample(unittest.TestCase):\n"
            "    def test_one(self):\n"
            "        self.assertTrue(True)\n",
        )
        (self.repo / "a.py").unlink()
        self.write_config(tests_config())
        result, document = self.run_json(tools_dir=tool_cache)
        assert_tests_pass(self, result, document, 1)


class CovrunTests(unittest.TestCase):
    def test_usage_and_missing_coverage_are_reported(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()) as stderr:
            self.assertEqual(covrun._run([]), 2)
        self.assertIn("expected DATA_DIR", stderr.getvalue())

        with tempfile.TemporaryDirectory() as temporary:
            missing = Path(temporary) / "missing"
            with contextlib.redirect_stderr(io.StringIO()) as stderr:
                code = covrun._run(
                    [
                        "covrun.py",
                        temporary,
                        temporary,
                        str(missing),
                        "7.16.2",
                        "0" * 64,
                        str(Path(temporary) / "config"),
                        str(Path(temporary) / "registry"),
                        "prog.py",
                    ]
                )
            self.assertEqual(code, 2)
            self.assertIn("coverage is not installed", stderr.getvalue())

        module = ModuleType("coverage")
        with (
            mock.patch.object(covrun, "import_module", return_value=module),
            mock.patch.object(sys, "dont_write_bytecode", new=True),
        ):
            entry, reason = covrun._coverage_class(self.coverage_dir)
            coverage_class = mock.Mock()
            vars(module)["Coverage"] = coverage_class
            available, available_reason = covrun._coverage_class(self.coverage_dir)
        self.assertIsNone(entry)
        self.assertIn(str(self.coverage_dir), reason or "")
        self.assertIn("coverage.Coverage is unavailable", reason or "")
        self.assertIs(available, coverage_class)
        self.assertIsNone(available_reason)

    def test_coverage_verification_rejects_unloaded_or_invalid_payload(self) -> None:
        with mock.patch.object(covrun.importlib.util, "spec_from_file_location", return_value=None):
            with self.assertRaisesRegex(ValueError, "cannot load the payload verifier"):
                covrun._verify_coverage(
                    self.coverage_dir, self.coverage.version, self.coverage.payload_sha256
                )
        missing_loader = SimpleNamespace(loader=None)
        with mock.patch.object(
            covrun.importlib.util, "spec_from_file_location", return_value=missing_loader
        ):
            with self.assertRaisesRegex(ValueError, "cannot load the payload verifier"):
                covrun._verify_coverage(
                    self.coverage_dir, self.coverage.version, self.coverage.payload_sha256
                )
        spec = mock.Mock()
        spec.loader.exec_module.side_effect = OSError("loader failed")
        with (
            mock.patch.object(covrun.importlib.util, "spec_from_file_location", return_value=spec),
            mock.patch.object(covrun.importlib.util, "module_from_spec", return_value=mock.Mock()),
        ):
            with self.assertRaisesRegex(ValueError, "cannot load the payload verifier"):
                covrun._verify_coverage(
                    self.coverage_dir, self.coverage.version, self.coverage.payload_sha256
                )
        missing = self.base / "missing-coverage"
        with self.assertRaises(ValueError) as raised:
            covrun._verify_coverage(missing, self.coverage.version, self.coverage.payload_sha256)
        message = str(raised.exception)
        self.assertIn(f"coverage {self.coverage.version}: payload tree at {missing} is invalid", message)
        self.assertIn(f"expected {self.coverage.payload_sha256}, got invalid", message)

    def test_run_reports_missing_and_invalid_coverage_configuration(self) -> None:
        invalid = self.base / "invalid.ini"
        invalid.write_text("[other]\nvalue = 1\n", encoding="utf-8")
        cases = (
            (self.base / "missing.ini", "coverage configuration is missing"),
        )
        for config, expected in cases:
            with self.subTest(config=config.name):
                with contextlib.redirect_stderr(io.StringIO()) as stderr:
                    code = covrun._run([
                        "covrun.py", str(self.data_dir), str(self.source_root),
                        str(self.coverage_dir), self.coverage.version, self.coverage.payload_sha256,
                        str(config), str(self.registry), "prog.py",
                    ])
                self.assertEqual(code, 2)
                self.assertIn(expected, stderr.getvalue())

    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory(prefix="qg-covrun-")
        self.addCleanup(self._temporary.cleanup)
        self.base = Path(self._temporary.name)
        self.data_dir = self.base / "data"
        self.data_dir.mkdir()
        self.source_root = self.base / "root"
        self.source_root.mkdir()
        self.coverage_dir = coverage_tool._coverage_installation()
        self.coverage = gate_tools.load_tools(GATE / "tools.lock.toml")[
            coverage_tool.coverage_tool_name()
        ]
        self.config_file = coverage_tool.write_coverage_config(self.data_dir, self.source_root)
        self.registry = coverage_tool.registry_dir(self.data_dir)
        self.runner = GATE / "quality_gate" / "covrun.py"

    def script(self, name: str, text: str) -> Path:
        path = self.source_root / name
        path.write_text(text, encoding="utf-8")
        return path

    def prefix_arguments(self, coverage_dir: Path) -> list[str]:
        return [
            str(coverage_dir),
            self.coverage.version,
            self.coverage.payload_sha256,
            str(self.config_file),
            str(self.registry),
        ]

    def tampered(self, name: str, sentinel_name: str) -> tuple[Path, Path, Path]:
        destination = self.base / name / self.coverage_dir.name
        copy_tree_writable(self.coverage_dir, destination)
        init = destination / "coverage" / "__init__.py"
        init.write_text(init.read_text() + "TAMPERED = 1\n", encoding="utf-8")
        sentinel = self.base / sentinel_name
        script = self.script(
            "probe.py",
            f"open({str(sentinel)!r}, 'w').write('ran\\n')\n",
        )
        return destination, sentinel, script

    def command(self, program: str, *arguments: str) -> list[str]:
        return [
            sys.executable,
            "-I",
            str(self.runner),
            str(self.data_dir),
            str(self.source_root),
            *self.prefix_arguments(self.coverage_dir),
            program,
            *arguments,
        ]

    def run_program(
        self, program: str, *arguments: str, cwd: Path | None = None
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            self.command(program, *arguments),
            cwd=cwd,
            capture_output=True,
            text=True,
        )

    def registration(self) -> tuple[Path, dict[str, str]]:
        records = list(
            coverage_tool.registry_dir(self.data_dir).glob("*.json")
        )
        self.assertEqual(len(records), 1, records)
        document = json.loads(records[0].read_text(encoding="utf-8"))
        return records[0], document

    def combine(self) -> None:
        coverage_tool.combine_coverage(
            self.data_dir,
            self.base / "combined" / ".coverage",
            coverage_tool.coverage_config_text(self.source_root),
        )

    def test_a_command_whose_program_is_an_option_is_refused(self) -> None:
        script = str(self.script("prog.py", "print('ran')\n"))
        cases = (
            (["--timid", script], "--timid"),
            (["-p", script], "-p"),
            (["--branch", script], "--branch"),
            (["-m", "--timid", "unittest"], "--timid"),
            (["-m"], "-m"),
        )
        for command, offending in cases:
            with self.subTest(command=command):
                with contextlib.redirect_stderr(io.StringIO()) as stderr:
                    code = covrun._run(
                        [
                            "covrun.py", str(self.data_dir), str(self.source_root),
                            *self.prefix_arguments(self.coverage_dir), *command,
                        ]
                    )
                self.assertEqual(code, 2)
                self.assertIn(f"got {offending!r}", stderr.getvalue())
                self.assertIn("expected a script or '-m MODULE'", stderr.getvalue())
                self.assertFalse(self.registry.exists())

    def test_an_option_after_the_module_goes_to_the_module(self) -> None:
        result = self.run_program("-m", "unittest", "--timid", cwd=self.source_root)
        self.assertNotIn("expected a script or '-m MODULE'", result.stderr)
        self.assertIn("unrecognized arguments: --timid", result.stderr)
        self.assertTrue(self.registry.exists())

    def test_program_imports_its_own_quality_gate_package(self) -> None:
        package = self.source_root / "quality_gate"
        package.mkdir()
        (package / "__init__.py").write_text("", encoding="utf-8")
        candidate = package / "candidate.py"
        candidate.write_text(
            "def candidate_only():\n    return 'candidate'\n",
            encoding="utf-8",
        )
        script = self.script(
            "prog.py",
            "import pathlib\n"
            "import sys\n"
            "sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))\n"
            "from quality_gate.candidate import candidate_only\n"
            "assert candidate_only() == 'candidate'\n",
        )
        result = self.run_program(str(script), cwd=self.base)
        self.assertEqual(result.returncode, 0, output(result))
        self.combine()
        coverage = coverage_tool.import_coverage()
        coverage_bytes = coverage.CoverageData(str(self.base / "combined" / ".coverage"))
        coverage_bytes.read()
        self.assertIn(2, coverage_bytes.lines(str(candidate)) or [])

    def test_measured_program_has_no_quality_gate_module(self) -> None:
        report = self.base / "modules.json"
        script = self.script(
            "probe.py",
            "import json\n"
            "import sys\n"
            "names = sorted(\n"
            "    name for name in sys.modules\n"
            "    if name == 'quality_gate'\n"
            "    or name.startswith('quality_gate.')\n"
            ")\n"
            f"open({str(report)!r}, 'w', encoding='utf-8')"
            ".write(json.dumps(names))\n",
        )
        result = self.run_program(str(script))
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(
            json.loads(report.read_text(encoding="utf-8")), []
        )
        _record, document = self.registration()
        self.assertTrue((self.data_dir / document["dataset"]).is_file())

    def test_source_has_no_quality_gate_import(self) -> None:
        tree = ast.parse(self.runner.read_text(encoding="utf-8"))
        imported: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.extend(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                imported.append(node.module or "")
        offenders = [
            name
            for name in imported
            if name == "quality_gate" or name.startswith("quality_gate.")
        ]
        self.assertEqual(offenders, [])

    def start(self, program: str) -> subprocess.Popen[str]:
        return subprocess.Popen(
            self.command(program),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    def read_ready(self, process: subprocess.Popen[str]) -> None:
        assert process.stdout is not None
        self.assertEqual(process.stdout.readline(), "ready\n")

    def finish(
        self, process: subprocess.Popen[str], *, kill: bool
    ) -> int:
        if kill:
            process.kill()
        else:
            process.terminate()
        try:
            return process.wait()
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
            process.communicate()

    def test_run_wires_the_gate_configuration_before_execution(self) -> None:
        events: list[str] = []
        created: list[dict[str, object]] = []

        class FakeCoverage:
            def __init__(self, **options: object) -> None:
                created.append(options)

            def start(self) -> None:
                events.append("start")

            def stop(self) -> None:
                events.append("stop")

            def save(self) -> None:
                events.append("save")

        script = self.script(
            "prog.py",
            "import os, sys\n"
            "here = os.path.dirname(os.path.abspath(__file__))\n"
            "with open(os.path.join(here, 'argv.txt'), 'w') as out:\n"
            "    out.write(' '.join(sys.argv[1:]))\n"
            "with open(os.path.join(here, 'file.txt'), 'w') as out:\n"
            "    out.write(__file__)\n"
            "raise SystemExit(7)\n",
        )

        def run(program: str) -> SystemExit:
            with (
                mock.patch.object(os, "putenv") as putenv,
                mock.patch.object(
                    covrun, "_coverage_class", return_value=(FakeCoverage, None)
                ),
                mock.patch.object(sys, "path", list(sys.path)),
                mock.patch.object(sys, "argv", list(sys.argv)),
            ):
                with self.assertRaises(SystemExit) as raised:
                    covrun._run(
                        [
                            "covrun.py",
                            str(self.data_dir),
                            str(self.source_root),
                            *self.prefix_arguments(self.coverage_dir),
                            program,
                            "--secret",
                        ]
                    )
                self.assertFalse(putenv.called)
            return raised.exception

        self.assertEqual(run(str(script)).code, 7)
        record, document = self.registration()
        self.assertEqual(document["program"], str(script))
        self.assertEqual(
            created,
            [
                {
                    "data_file": str(self.data_dir / document["dataset"]),
                    "source": [str(self.source_root)],
                    "config_file": str(self.config_file),
                    "check_preimported": False,
                }
            ],
        )
        self.assertEqual(events, ["start", "stop", "save"])
        self.assertEqual(
            (script.parent / "argv.txt").read_text(encoding="utf-8"), "--secret"
        )
        self.assertNotIn("--secret", record.read_text(encoding="utf-8"))

        previous = os.getcwd()
        os.chdir(self.source_root)
        try:
            self.assertEqual(run("prog.py").code, 7)
        finally:
            os.chdir(previous)
        self.assertTrue(
            Path((script.parent / "file.txt").read_text(encoding="utf-8")).is_absolute()
        )

    def test_a_missing_program_exits_1_and_writes_no_dataset(self) -> None:
        missing = self.source_root / "absent.py"
        factory = mock.Mock(return_value=(mock.Mock(), None))
        with (
            mock.patch.object(sys, "path", list(sys.path)),
            mock.patch.object(covrun, "_coverage_class", factory, create=True),
            contextlib.redirect_stderr(io.StringIO()) as stderr,
        ):
            code = covrun._run(
                [
                    "covrun.py",
                    str(self.data_dir),
                    str(self.source_root),
                    *self.prefix_arguments(self.coverage_dir),
                    str(missing),
                ]
            )
        self.assertEqual(code, 1)
        self.assertIn(f"covrun: program {missing} not found", stderr.getvalue())
        factory.assert_not_called()
        self.registration()
        self.assertFalse(any(self.data_dir.glob(".coverage.*")))

    def test_keyboard_interrupt_still_counts(self) -> None:
        script = self.script("prog.py", "x = 1\nraise KeyboardInterrupt\n")
        result = self.run_program(str(script))
        self.assertEqual(result.returncode, -signal.SIGINT, output(result))
        self.assertIn("KeyboardInterrupt", result.stderr)
        _record, document = self.registration()
        self.assertEqual(document["program"], str(script))
        self.assertTrue((self.data_dir / document["dataset"]).is_file())
        self.combine()
        self.assertTrue((self.base / "combined" / ".coverage").is_file())

    def test_sigterm_saves_without_changing_the_signal_status(self) -> None:
        script = self.script(
            "prog.py",
            "import time\nprint('ready', flush=True)\ntime.sleep(60)\n",
        )
        process = self.start(str(script))
        self.read_ready(process)
        self.assertEqual(
            self.finish(process, kill=False), -signal.SIGTERM
        )
        _record, document = self.registration()
        self.assertTrue((self.data_dir / document["dataset"]).is_file())
        self.combine()

    def test_sigkill_before_the_dataset_is_saved_is_unsupported(self) -> None:
        script = self.script(
            "prog.py",
            "import time\nprint('ready', flush=True)\ntime.sleep(60)\n",
        )
        process = self.start(str(script))
        self.read_ready(process)
        self.assertEqual(
            self.finish(process, kill=True), -signal.SIGKILL
        )
        record, document = self.registration()
        with self.assertRaises(policy.UnsupportedError) as raised:
            self.combine()
        message = str(raised.exception)
        self.assertIn(record.stem, message)
        self.assertIn(str(script), message)
        self.assertIn(document["dataset"], message)

    def test_run_refuses_tampered_coverage_before_it_is_imported(self) -> None:
        destination, sentinel, script = self.tampered(
            "tampered-run", "ran-in-process"
        )
        with contextlib.redirect_stderr(io.StringIO()) as stderr:
            code = covrun._run(
                [
                    "covrun.py",
                    str(self.data_dir),
                    str(self.source_root),
                    *self.prefix_arguments(destination),
                    str(script),
                ]
            )
        self.assertEqual(code, 2)
        self.assertIn("payload digest mismatch", stderr.getvalue())
        self.assertIn(str(destination), stderr.getvalue())
        self.assertFalse(sentinel.exists())

    def test_tampered_coverage_is_refused_before_it_is_imported(self) -> None:
        destination, sentinel, script = self.tampered("tampered-tools", "ran")
        result = subprocess.run(
            [
                sys.executable,
                "-I",
                str(self.runner),
                str(self.data_dir),
                str(self.source_root),
                *self.prefix_arguments(destination),
                str(script),
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("payload digest mismatch", result.stderr)
        self.assertIn(str(destination), result.stderr)
        self.assertFalse(sentinel.exists())

    def test_registration_names_the_program_without_its_arguments(
        self,
    ) -> None:
        script = self.script("prog.py", "print('done')\n")
        result = self.run_program(str(script), "--secret", "value")
        self.assertEqual(result.returncode, 0, output(result))
        record, document = self.registration()
        self.assertEqual(document["program"], str(script))
        self.assertTrue((self.data_dir / document["dataset"]).is_file())
        self.assertNotIn("--secret", record.read_text(encoding="utf-8"))

    def test_registration_names_a_module_command(self) -> None:
        self.assertEqual(
            covrun._program(["-m", "prog", "--secret"]), "-m prog"
        )
        self.assertEqual(covrun._program(["prog.py", "--secret"]), "prog.py")


class CoverageRegistryTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory(prefix="qg-registry-")
        self.addCleanup(self._temporary.cleanup)
        self.data_dir = Path(self._temporary.name) / "data"
        self.data_dir.mkdir()
        coverage_tool.write_coverage_config(self.data_dir, self.data_dir)
        self.registry = coverage_tool.registry_dir(self.data_dir)
        self.registry.mkdir()

    def record(
        self,
        *,
        dataset: str = ".coverage.abc",
        text: str | None = None,
    ) -> Path:
        path: Path = self.registry / "abc.json"
        path.write_text(
            text
            if text is not None
            else json.dumps({"dataset": dataset, "program": "prog.py"}),
            encoding="utf-8",
        )
        return path

    def combine(self) -> None:
        coverage_tool.combine_coverage(
            self.data_dir,
            self.data_dir / "combined" / ".coverage",
            coverage_tool.coverage_config_text(self.data_dir),
        )

    def test_no_registration_is_unsupported(self) -> None:
        with self.assertRaises(policy.UnsupportedError) as raised:
            self.combine()
        self.assertIn("no coverage invocation registered", str(raised.exception))

    def test_missing_dataset_names_the_invocation_program_and_dataset(
        self,
    ) -> None:
        record = self.record()
        with self.assertRaises(policy.UnsupportedError) as raised:
            self.combine()
        message = str(raised.exception)
        self.assertIn(record.stem, message)
        self.assertIn("prog.py", message)
        self.assertIn(".coverage.abc", message)
        self.assertIn("is missing", message)

    def test_importing_the_pinned_coverage_leaves_sys_path_unchanged(self) -> None:
        _, installation = gate_tools.installed_tool(coverage_tool.coverage_tool_name())
        path = [entry for entry in sys.path if entry != str(installation)]
        before = list(path)
        with mock.patch.object(sys, "path", path):
            self.assertEqual(coverage_tool.import_coverage().__name__, "coverage")
            self.assertEqual(sys.path, before)

    def test_a_record_without_a_dataset_is_unsupported(self) -> None:
        record = self.record(text=json.dumps({"program": "prog.py"}))
        with self.assertRaises(policy.UnsupportedError) as raised:
            self.combine()
        message = str(raised.exception)
        self.assertIn("no usable dataset", message)
        self.assertIn(str(record), message)

    def test_unsafe_dataset_names_are_unsupported(self) -> None:
        for name in ("../x", "/absolute/.coverage", ""):
            with self.subTest(name=name):
                record = self.record(dataset=name)
                with self.assertRaises(policy.UnsupportedError) as raised:
                    self.combine()
                message = str(raised.exception)
                self.assertIn("unsafe dataset", message)
                self.assertIn(str(record), message)

    def test_truncated_record_is_unsupported_with_its_path(self) -> None:
        record = self.record(text='{"dataset": ".coverage.abc"')
        with self.assertRaises(policy.UnsupportedError) as raised:
            self.combine()
        message = str(raised.exception)
        self.assertIn("is unreadable", message)
        self.assertIn(str(record), message)

    def test_duplicate_dataset_is_unsupported_with_its_path(self) -> None:
        record = self.record(text='{"dataset":"../unsafe","dataset":".coverage.abc","program":"prog.py"}')
        with self.assertRaises(policy.UnsupportedError) as raised:
            self.combine()
        message = str(raised.exception)
        self.assertIn("is unreadable", message)
        self.assertIn("duplicate name 'dataset'", message)
        self.assertIn(str(record), message)

    def test_corrupt_dataset_names_the_invocation_program_and_dataset(
        self,
    ) -> None:
        record = self.record()
        (self.data_dir / ".coverage.abc").write_text(
            "garbage", encoding="utf-8"
        )
        with self.assertRaises(policy.UnsupportedError) as raised:
            self.combine()
        message = str(raised.exception)
        self.assertIn("corrupt", message)
        self.assertIn(record.stem, message)
        self.assertIn("prog.py", message)
        self.assertIn(".coverage.abc", message)

    def test_combine_refuses_a_corrupt_worker_dataset(self) -> None:
        self.record()
        coverage = coverage_tool.import_coverage()
        registered_dataset = coverage.CoverageData(
            str(self.data_dir / ".coverage.abc")
        )
        registered_dataset.add_lines({str(self.data_dir / "sample.py"): [1]})
        registered_dataset.write()
        (self.data_dir / ".coverage.gw0").write_text("garbage", encoding="utf-8")
        with self.assertRaises(policy.GateError) as raised:
            self.combine()
        self.assertIn(".coverage.gw0", str(raised.exception))


class PythonTestsCheckHelperTests(unittest.TestCase):
    def setUp(self) -> None:
        tests_pattern = r"^Ran ([0-9]+) tests? in"
        skipped_pattern = r"skipped=([0-9]+)"
        self.spec = python_tests._PythonTestsSpec(
            run=(),
            tests_pattern=tests_pattern,
            tests_pattern_re=re.compile(tests_pattern, re.MULTILINE),
            skipped_pattern=skipped_pattern,
            skipped_pattern_re=re.compile(skipped_pattern, re.MULTILINE),
            budget_seconds=600,
        )
        self.check = policy.CheckDef(
            id="tests",
            adapter="tests",
            metric_version="test-count/1",
            evidence=("tests",),
            spec=self.spec,
            threshold=None,
        )

    def finish_suite(
        self, combined: str, data_dir: Path, *,
        report: Path | None = None, child: runner.RunResult | None = None,
    ) -> CheckResult:
        if child is None:
            child = runner.RunResult(
                argv=(), execution="completed", returncode=0, stdout=combined.encode(),
            )
        context = replace(
            fixture_context(root=data_dir, check=self.check, config=adapters.load_config(GATE)),
            evidence_dir=data_dir.parent,
        )
        with (
            mock.patch.object(python_tests, "_test_command", return_value=((), report)),
            mock.patch.object(python_tests, "_tests_setup", return_value=(data_dir, [])),
            mock.patch.object(test_results, "run", return_value=child),
            contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()),
        ):
            return suites.run_tests(context)

    def counts(self, combined: str) -> CheckResult:
        data_dir = self.result_report_path().parent
        evidence = test_results.CoverageEvidence(data_dir / ".coverage", data_dir / "coverage.ini", "")
        with mock.patch.object(python_tests, "_tests_evidence", return_value=evidence):
            return self.finish_suite(combined, data_dir)

    def result_report_path(self) -> Path:
        data_dir = Path(self.enterContext(tempfile.TemporaryDirectory())) / "data"
        data_dir.mkdir()
        return data_dir / "failed.json"

    def test_instrumented_command_handles_pytest_unittest_doctest_and_other_launchers(self) -> None:
        data_dir = Path("/data")
        pytest_command, pytest_report = python_tests._instrumented_command(
            Path("/repo"), ("{python}", "-m", "pytest", "tests"), data_dir
        )
        self.assertEqual(pytest_command[:1], ("{python}",))
        self.assertEqual(pytest_command[1], str(Path(suite_probe.__file__).resolve()))
        self.assertEqual(pytest_command[2], "--_qg-pytest-run")
        self.assertEqual(pytest_command[4:], ("tests",))
        self.assertEqual(pytest_report, data_dir / "pytest-results.json")
        unittest_command, unittest_report = python_tests._instrumented_command(
            Path("/repo"), ("python3", "-m", "unittest", "tests"), data_dir
        )
        self.assertEqual(unittest_command[:1], ("python3",))
        self.assertEqual(unittest_command[1], str(Path(python_tests.test_shards.__file__).resolve()))
        self.assertEqual(unittest_command[2], "--_qg-unittest-run")
        self.assertEqual(unittest_report, data_dir / "unittest-results.json")
        doctest_command = ("{python}", "-m", "doctest", "sample.py")
        self.assertEqual(
            python_tests._instrumented_command(Path("/repo"), doctest_command, data_dir),
            (doctest_command, None),
        )
        with mock.patch.object(
            python_tests, "_probe_command", return_value=("/usr/bin/python3", "pytest", ())
        ):
            other_command, other_report = python_tests._instrumented_command(
                Path("/repo"), ("launcher", "tests"), data_dir
            )
        self.assertEqual(other_command[:2], (
            "/usr/bin/python3", str(Path(suite_probe.__file__).resolve()),
        ))
        self.assertEqual(other_report, data_dir / "pytest-results.json")

    def test_pytest_record_handles_not_run_and_rejects_invalid_duration(self) -> None:
        from quality_gate.json_input import JsonObject

        row: JsonObject = {
            "id": "tests/test_sample.py::test_good",
            "outcome": "not run",
            "condition": None,
            "path": "tests/test_sample.py",
            "line": 1,
            "cpu_seconds": None,
            "duration_seconds": None,
            "xdist_worker": None,
            "started_at": None,
            "ended_at": None,
            "worker_pid": None,
            "assertions": None,
        }
        record = python_tests._pytest_record(row, 3)
        self.assertEqual(
            (record.name, record.outcome, record.duration, record.cpu_seconds, record.position),
            ("tests/test_sample.py::test_good", test_results.Outcome.NOT_RUN, None, None, 3),
        )
        invalid: JsonObject = {
            **row, "outcome": "passed", "cpu_seconds": -1.0, "duration_seconds": 0.1,
            "started_at": 10.0, "ended_at": 10.5, "worker_pid": 1234, "assertions": 0,
        }
        with self.assertRaisesRegex(ValueError, "expected finite nonnegative CPU and wall seconds"):
            python_tests._pytest_record(invalid, 0)

    def test_pytest_record_without_a_valid_source_is_an_invalid_report(self) -> None:
        row = {
            "id": "tests/test_sample.py::test_bad",
            "outcome": "failed",
            "condition": "failure",
            "cpu_seconds": 0.1,
            "duration_seconds": 0.1,
            "worker_pid": 1234,
            "xdist_worker": None,
            "started_at": 10.0,
            "ended_at": 10.5,
            "assertions": 1,
        }
        cases: tuple[tuple[str, dict[str, object], str], ...] = (
            ("without a path", {}, ".path: expected a repository-relative test file"),
            ("with line 0", {"path": "tests/test_sample.py", "line": 0},
             ".line: expected a positive integer"),
        )
        for label, source, defect in cases:
            with self.subTest(case=label):
                path = self.result_report_path()
                path.write_text(json.dumps([{**row, **source}]), encoding="utf-8")
                records, error = python_tests._pytest_result_report(path)
                self.assertIsNone(records)
                self.assertIsNotNone(error)
                assert error is not None
                self.assertIn(f"{path}: invalid pytest result report", error)
                self.assertIn(defect, error)

    def test_pytest_record_without_a_valid_xdist_worker_is_an_invalid_report(self) -> None:
        row = {
            "id": "tests/test_sample.py::test_good", "outcome": "passed", "condition": None,
            "path": "tests/test_sample.py", "line": 1, "cpu_seconds": 0.1, "duration_seconds": 0.1,
            "worker_pid": 1234, "started_at": 10.0, "ended_at": 10.5,
        }
        not_run = {"outcome": "not run", "cpu_seconds": None, "duration_seconds": None}
        cases: tuple[tuple[str, dict[str, object], str], ...] = (
            ("missing", {}, "'xdist_worker'"), ("a number", {"xdist_worker": 0}, "0"),
            ("a list on a not run row", {**not_run, "xdist_worker": ["gw0"]}, "expected str"),
        )
        for label, worker, defect in cases:
            with self.subTest(case=label):
                path = self.result_report_path()
                path.write_text(json.dumps([{**row, **worker}]), encoding="utf-8")
                records, error = python_tests._pytest_result_report(path)
                self.assertIsNone(records)
                self.assertIn(f"{path}: invalid pytest result report", error or "")
                self.assertIn(defect, error or "")

    def test_pytest_record_with_an_invalid_assertion_count_is_an_invalid_report(self) -> None:
        row = {
            "id": "tests/test_sample.py::test_good", "outcome": "passed", "condition": None,
            "path": "tests/test_sample.py", "line": 1, "cpu_seconds": 0.1, "duration_seconds": 0.1,
            "worker_pid": 1234, "xdist_worker": None, "started_at": 10.0, "ended_at": 10.5, "assertions": 1,
        }
        for label, count in (("negative", -1), ("text", "2"), ("fraction", 1.5), ("boolean", True)):
            with self.subTest(case=label):
                path = self.result_report_path()
                path.write_text(json.dumps([{**row, "assertions": count}]), encoding="utf-8")
                records, error = python_tests._pytest_result_report(path)
                self.assertIsNone(records)
                self.assertIn(f"{path}: invalid pytest result report", error or "")
                self.assertIn(".assertions: expected a nonnegative integer", error or "")
        path = self.result_report_path()
        path.write_text(json.dumps([{**row, "assertions": 2}]), encoding="utf-8")
        records, error = python_tests._pytest_result_report(path)
        self.assertIsNone(error)
        assert records is not None
        self.assertEqual([record.assertions for record in records], [2])

    def test_pytest_selection_with_an_invalid_xdist_worker_is_refused(self) -> None:
        name = "tests/test_sample.py::test_good"
        path = self.result_report_path()
        path.write_text(json.dumps([{
            "id": name, "outcome": "passed", "condition": None,
            "path": "tests/test_sample.py", "line": 1, "cpu_seconds": 0.1, "duration_seconds": 0.1,
            "worker_pid": 1234, "xdist_worker": 0, "started_at": 10.0, "ended_at": 10.5,
        }]), encoding="utf-8")
        records, error = python_tests._pytest_result_report(path, only=name)
        self.assertIsNone(records)
        self.assertIn(f"expected one executed pytest row for {name!r}", error or "")
        self.assertIn("pytest result 0: expected str", error or "")

    def test_pytest_row_of_a_worker_without_a_saved_dataset_is_refused(self) -> None:
        path = self.result_report_path()
        path.write_text(json.dumps([{
            "id": "tests/test_sample.py::test_good", "outcome": "passed", "condition": None,
            "path": "tests/test_sample.py", "line": 1, "cpu_seconds": 0.1, "duration_seconds": 0.1,
            "worker_pid": 1234, "xdist_worker": "gw3", "started_at": 10.0, "ended_at": 10.5,
            "assertions": 1,
        }]), encoding="utf-8")
        records, error = python_tests._pytest_result_report(path)
        self.assertIsNone(records)
        self.assertIn(f"pytest-xdist worker gw3 saved no coverage dataset in {path.parent}", error or "")
        (path.parent / ".coverage.gw3").write_bytes(b"")
        records, error = python_tests._pytest_result_report(path)
        self.assertIsNone(error)
        self.assertEqual([record.name for record in records or []], ["tests/test_sample.py::test_good"])

    def test_pytest_worker_without_a_dataset_is_accepted_without_coverage(self) -> None:
        path = self.result_report_path()
        path.write_text(json.dumps([{
            "id": "tests/test_sample.py::test_good", "outcome": "passed", "xdist_worker": "gw3",
            "path": "tests/test_sample.py", "line": 1, "condition": None, "assertions": 1,
            "cpu_seconds": 0.1, "duration_seconds": 0.1, "worker_pid": 1234,
            "started_at": 10.0, "ended_at": 10.5,
        }]), encoding="utf-8")
        records, error = python_tests._pytest_result_report(path, coverage=False)
        self.assertEqual(
            (error, [record.name for record in records or []]),
            (None, ["tests/test_sample.py::test_good"]),
        )

    def test_pytest_controller_refuses_remote_and_proxied_workers(self) -> None:
        class UsageError(Exception):
            pass

        pytest = SimpleNamespace(
            hookimpl=lambda **_options: lambda hook: hook, UsageError=UsageError,
            raises=contextlib.nullcontext, warns=contextlib.nullcontext,
        )
        option = SimpleNamespace(tx=["popen", "2*popen", "ssh=host"], px=["id=proxy"])
        report = self.result_report_path()
        (report.parent / "repository-files.json").write_text("[]", encoding="utf-8")
        config = mock.Mock(option=option, invocation_params=SimpleNamespace(dir=Path.cwd()))
        config.getoption.return_value = str(report)
        with mock.patch.object(pytest_cost, "import_module", return_value=pytest):
            with self.assertRaises(UsageError) as raised:
                pytest_cost.pytest_configure(config)
            self.assertIn(
                "cannot measure coverage for --tx=ssh=host --px=id=proxy", str(raised.exception),
            )
            config.pluginmanager.register.assert_not_called()
            option.tx, option.px = ["popen", "12*popen"], []
            pytest_cost.pytest_configure(config)
        recorder = config.pluginmanager.register.call_args.args[0]
        self.assertEqual((recorder.worker, recorder.coverage), (None, None))

    def test_pytest_worker_measures_itself_with_the_pinned_coverage_package(self) -> None:
        class UsageError(Exception):
            pass

        data_dir = self.result_report_path().parent
        (data_dir / "repository-files.json").write_text("[]", encoding="utf-8")
        pinned = data_dir / "pinned" / "coverage" / "__init__.py"
        session = mock.Mock()
        session.get_data.return_value.data_filename.return_value = "stray.coverage"
        package = SimpleNamespace(__file__=str(pinned), Coverage=mock.Mock())
        pytest = SimpleNamespace(
            hookimpl=lambda **_options: lambda hook: hook, UsageError=UsageError,
            raises=contextlib.nullcontext, warns=contextlib.nullcontext,
        )
        modules = {"pytest": pytest, "coverage": package}
        config = mock.Mock(
            workerinput={
                "workerid": "gw1", "qg_coverage": str(pinned), "qg_coverage_data": str(data_dir),
                "qg_cost_report": str(data_dir / "cost.json"),
            },
            invocation_params=SimpleNamespace(dir=Path.cwd()),
            workeroutput={},
        )
        cases: tuple[tuple[str, object, object, str], ...] = (
            ("another package", data_dir / "other.py", None, f"got {data_dir / 'other.py'}"),
            ("an active session", pinned, session, "already active with dataset stray.coverage"),
        )
        with mock.patch.object(pytest_cost, "import_module", side_effect=modules.__getitem__), \
                mock.patch.object(sys, "path", list(sys.path)):
            for label, imported, active, defect in cases:
                with self.subTest(case=label):
                    package.__file__ = str(imported)
                    package.Coverage.current.return_value = active
                    with self.assertRaises(UsageError) as raised:
                        pytest_cost.pytest_configure(config)
                    message = str(raised.exception)
                    self.assertIn("cannot measure coverage for pytest-xdist worker gw1", message)
                    self.assertIn(defect, message)
                    self.assertEqual(sys.path[0], str(pinned.parent.parent))
            package.__file__ = str(pinned)
            package.Coverage.current.return_value = None
            pytest_cost.pytest_configure(config)
            recorder = config.pluginmanager.register.call_args.args[0]
            recorder.pytest_sessionfinish()
        package.Coverage.assert_called_once_with(
            data_file=str(data_dir / ".coverage.gw1"), config_file=str(data_dir / "coverage.ini"),
        )
        started = package.Coverage.return_value
        self.assertEqual(
            [call[0] for call in started.method_calls], ["start", "stop", "save"],
        )
        self.assertEqual(recorder.worker, "gw1")
        self.assertEqual(config.workeroutput, {"qg_test_cost": []})

    def assert_report_refused(self, path: Path, defect: str) -> None:
        with self.assertRaises(ValueError) as raised:
            python_tests._read_result_report(path)
        self.assertIn(str(path), str(raised.exception))
        self.assertIn(defect, str(raised.exception))

    def result_report_document(self, *, ended_at: float = 1.25) -> dict[str, object]:
        return {
            "ids": ["case.test"],
            "records": [
                [0, "case.test", "passed", [["case.test", "passed", ""]], 0.25, None, 123, 1.0, ended_at,
                 None, "tests/test_case.py", 1],
            ],
            "fixtures": [],
        }

    def test_result_report_reads_test_ids(self) -> None:
        path = self.result_report_path()
        document = self.result_report_document()
        path.write_text(json.dumps(document), encoding="utf-8")
        self.assertEqual(python_tests._read_result_report(path), document)

    def test_result_report_keeps_the_file_defining_each_test(self) -> None:
        path = self.result_report_path()
        record: list[object] = [
            0, "case.test", "passed", [["case.test", "passed", ""]], 0.25, None, 123, 1.0, 1.25,
            None, None, 1,
        ]

        def report(source: object) -> tuple[list[object] | None, str | None]:
            record[10] = source
            document = {"ids": ["case.test"], "records": [record], "fixtures": []}
            path.write_text(json.dumps(document), encoding="utf-8")
            records, reason = python_tests._result_report(path)
            return None if records is None else [item.source for item in records], reason

        self.assertEqual(report("tests/test_case.py"), ([("tests/test_case.py", None)], None))
        self.assertEqual(report(None), ([None], None))
        for source in ("", 1):
            with self.subTest(source=source):
                sources, reason = report(source)
                self.assertIsNone(sources)
                self.assertIn(f"invalid test source {source!r}", reason or "")

    def test_result_report_refuses_records_without_boundaries(self) -> None:
        path = self.result_report_path()
        document = {
            "ids": ["case.test"],
            "records": [[0, "case.test", "passed", [["case.test", "passed", ""]], 0.25, None]],
            "fixtures": [],
        }
        path.write_text(json.dumps(document), encoding="utf-8")
        self.assert_report_refused(path, "position 1 ('case.test'): invalid terminal record shape")

    def test_result_report_routes_invalid_boundary_to_the_evidence_error(self) -> None:
        path = self.result_report_path()
        document = self.result_report_document(ended_at=0.5)
        path.write_text(json.dumps(document), encoding="utf-8")
        records, reason = python_tests._result_report(path)
        self.assertIsNone(records)
        self.assertIn(f"{path}: invalid test result report: position 1 ('case.test')", reason or "")
        self.assertIn("ended_at: expected a finite time >= started_at (1.0), got 0.5", reason or "")

    def test_result_report_refuses_invalid_fixture_boundary_metadata(self) -> None:
        path = self.result_report_path()
        fixture = "setUpClass (case.Example)"
        for metadata, field in (([0, None, None], "worker_pid"), ([123, None, 1.0], "ended_at")):
            with self.subTest(field=field):
                document = {
                    "ids": ["case.Example.test"],
                    "records": [
                        [0, "case.Example.test", "blocked", [], None, fixture, *metadata, None, None, None],
                    ],
                    "fixtures": [[fixture, "error", "setup failed"]],
                }
                path.write_text(json.dumps(document), encoding="utf-8")
                records, reason = python_tests._result_report(path)
                self.assertIsNone(records)
                self.assertIn(f"position 1 ('case.Example.test'): {field}:", reason or "")

    def test_result_report_refuses_missing_file(self) -> None:
        self.assert_report_refused(self.result_report_path(), "missing")

    def test_result_report_refuses_unreadable_file(self) -> None:
        path = self.result_report_path()
        path.mkdir()
        self.assert_report_refused(path, "invalid test result report")

    def test_result_report_refuses_invalid_json(self) -> None:
        path = self.result_report_path()
        for document in ('{"failed":', '{"failed": [], "failed": []}'):
            with self.subTest(document=document):
                path.write_text(document, encoding="utf-8")
                self.assert_report_refused(path, "invalid test result report")

    def test_result_report_refuses_extra_key(self) -> None:
        path = self.result_report_path()
        path.write_text('{"ids": [], "records": [], "fixtures": [], "extra": []}', encoding="utf-8")
        self.assert_report_refused(path, "only the ids, records and fixtures keys")

    def test_result_report_refuses_invalid_ids(self) -> None:
        path = self.result_report_path()
        for value in (42, ["valid.id", 42]):
            with self.subTest(value=value):
                path.write_text(json.dumps({"ids": value, "records": [], "fixtures": []}), encoding="utf-8")
                self.assert_report_refused(path, "discovery ID list of strings")

    def test_test_command_matches_policy_runner_relative_to_the_root(self) -> None:
        coverage_bytes = self.result_report_path().parent
        with mock.patch.object(runner.Workers, "default", return_value=4):
            command, report = python_tests._test_command(
                GATE, ("{python}", "quality_gate/test_shards.py", "-s", "tests"), coverage_bytes,
            )
        self.assertEqual(report, coverage_bytes / "test-results.json")
        self.assertEqual(command, (
            "{python}", "quality_gate/test_shards.py", "-s", "tests", "--result-report", str(report),
            "--workers", "4", "--repository-files", str(coverage_bytes / "repository-files.json"),
            "--environment", "{environment}",
        ))

    def test_missing_or_unreadable_coverage_configuration_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            data_dir = Path(temporary)
            settings = coverage_tool.coverage_config_text(data_dir)
            missing = coverage_tool.coverage_config_problem(data_dir, settings)
            self.assertIn("coverage.ini", missing)
            self.assertIn("cannot be read", missing)
            coverage_tool.write_coverage_config(data_dir, data_dir)
            with mock.patch.object(coverage_tool.os, "open", side_effect=PermissionError("denied")):
                unreadable = coverage_tool.coverage_config_problem(data_dir, settings)
            self.assertIn("coverage.ini", unreadable)
            self.assertIn("denied", unreadable)

    def test_only_a_suite_ended_by_its_budget_or_a_signal_names_its_running_tests(self) -> None:
        report_path = self.result_report_path()
        journal = report_path.with_suffix(".journal")
        journal.mkdir()
        (journal / "main.jsonl").write_text('["started", "case.slow", 1.0]\n', encoding="utf-8")
        context = fixture_context(
            root=report_path.parent, check=self.check, config=adapters.load_config(GATE),
        )
        unreported = "runner does not report which test is running"
        for execution, returncode, report, names, reason in (
            ("budget", -15, report_path, ["case.slow"], "running test: case.slow for "),
            ("signal", -9, report_path, ["case.slow"], "running test: case.slow for "),
            ("budget", -15, None, [], unreported),
            ("completed", 1, report_path, None, "test result report is missing"),
        ):
            child = runner.RunResult(
                argv=(), execution=execution, returncode=returncode,
                stdout=b"helper terminated by signal 9\n",
            )
            with (
                self.subTest(execution=execution, report=report),
                mock.patch.object(python_tests, "_tests_setup", return_value=(report_path.parent, [])),
                mock.patch.object(python_tests, "_test_command", return_value=((), report)),
                mock.patch.object(test_results, "run", return_value=child),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                result = suites.run_tests(context)
                rows = result.report_fields.get("running_tests")
                self.assertEqual(None if rows is None else [row["id"] for row in rows], names)
                self.assertIn(reason, result.reason or "")
                self.assertEqual(unreported in (result.reason or ""), report is None)

    def setup_failure(self, error: Exception) -> CheckResult:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        context = fixture_context(
            root=Path(temporary.name), check=self.check, config=adapters.load_config(GATE),
        )
        with (
            mock.patch.object(python_tests, "_test_command", return_value=((), None)),
            mock.patch.object(python_tests, "_coverage_prefix", side_effect=error),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            return suites.run_tests(context)

    def test_setup_reports_an_unsupported_coverage_install(self) -> None:
        setup = self.setup_failure(
            policy.UnsupportedError("coverage is not installed")
        )
        self.assertEqual(setup.outcome, "unsupported")
        self.assertEqual(setup.execution, "error")
        self.assertEqual(setup.reason, "coverage is not installed")
        self.assertEqual(
            setup.diagnostics.error, "coverage is not installed"
        )

    def test_setup_reports_an_oserror_as_an_error(self) -> None:
        setup = self.setup_failure(OSError("denied"))
        self.assertEqual(setup.outcome, "error")
        self.assertEqual(setup.execution, "error")
        self.assertEqual(
            setup.reason, "cannot create coverage data directory: denied"
        )

    def test_execution_failure_handles_each_unfinished_run(self) -> None:
        cases = (
            (
                runner.RunResult(
                    argv=(),
                    execution="error",
                    returncode=None,
                    error="cannot start",
                ),
                "error",
                "error",
                "cannot start",
            ),
            (
                runner.RunResult(
                    argv=(), execution="budget", returncode=-15
                ),
                "fail",
                "budget",
                "command exceeded its 600 second budget",
            ),
            (
                runner.RunResult(
                    argv=(), execution="signal", returncode=-15
                ),
                "fail",
                "signal",
                "command terminated by signal 15",
            ),
        )
        report_path = self.result_report_path()
        config = adapters.load_config(GATE)
        context = fixture_context(
            root=report_path.parent, check=self.check, config=config, prefix="check: tests",
        )
        for run_result, outcome, execution, reason in cases:
            with self.subTest(execution=run_result.execution):
                with (
                    mock.patch.object(python_tests, "_tests_setup", return_value=(report_path.parent, [])),
                    mock.patch.object(python_tests, "_test_command", return_value=((), report_path)),
                    mock.patch.object(test_results, "run", return_value=run_result),
                    mock.patch.object(python_tests, "_result_report") as read_report,
                    contextlib.redirect_stderr(io.StringIO()),
                ):
                    result = suites.run_tests(context)
                read_report.assert_not_called()
            assert result is not None
            self.assertEqual(result.outcome, outcome)
            self.assertEqual(result.execution, execution)
            self.assertEqual(result.findings, [])
            self.assertTrue((result.reason or "").startswith(reason))
            if execution == "budget":
                self.assertIn("deadline:", result.reason or "")
                self.assertIn("elapsed:", result.reason or "")

    def test_counts_returns_a_matching_failure(self) -> None:
        with mock.patch.object(
            output_patterns, "pattern_matches", return_value=(None, None)
        ), contextlib.redirect_stderr(io.StringIO()):
            result = self.counts("ignored")
        self.assertEqual(result.outcome, "error")
        self.assertEqual(result.reason, "test summary matching failed")

    def test_counts_marks_an_invalid_summary_unsupported(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()):
            result = self.counts(
                "Ran 1 test in 0.1s\nskipped=2"
            )
        self.assertEqual(result.outcome, "unsupported")
        self.assertEqual(result.reason, "skipped 2 tests but only 1 ran")

    def test_native_report_preserves_exit_status_with_ambiguous_summary(self) -> None:
        report = self.result_report_path()
        report.write_text('{"ids":[],"records":[],"fixtures":[]}', encoding="utf-8")
        child = runner.RunResult(
            argv=(), execution="completed", returncode=1,
            stdout=b"Ran 1 test in 0.1s\nRan 2 tests in 0.2s\n",
        )
        result = self.finish_suite("", report.parent, report=report, child=child)
        self.assertEqual(result.outcome, "unsupported")
        self.assertTrue(
            (result.reason or "").startswith("command exited 1; ambiguous test summary"), result.reason
        )
        self.assertEqual(result.report_fields["test_results"], [])

    def test_counts_rejects_zero_executed_tests(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()):
            result = self.counts(
                "Ran 1 test in 0.1s\nskipped=1"
            )
        self.assertEqual(result.outcome, "fail")
        self.assertEqual(result.measurement, {"tests": 0})
        self.assertEqual(
            result.reason,
            "no test executed: 1 ran, 1 skipped; "
            "zero tests is not a pass",
        )

    def test_counts_returns_the_executed_test_count(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            result = self.counts("Ran 3 tests in 0.1s\nskipped=1")
        self.assertEqual(result.outcome, "pass")
        self.assertEqual(
            (result.tests_ran, result.tests_skipped, result.measurement, result.reader_gaps),
            (3, 1, {"tests": 2}, (("python", "test assertions"), ("python", "test leaks"))),
        )

    def test_evidence_builds_the_pass_result(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        evidence_dir = Path(temporary.name)
        data_dir = evidence_dir / "data"
        data_dir.mkdir()
        coverage_tool.write_coverage_config(data_dir, data_dir)
        with mock.patch.object(python_tests, "combine_coverage", return_value=None):
            result = self.finish_suite("Ran 3 tests in 0.1s\nskipped=1", data_dir)
        self.assertEqual(result.outcome, "pass")
        self.assertEqual(result.measurement, {"tests": 2})
        self.assertEqual(result.reader_gaps, (("python", "test assertions"), ("python", "test leaks")))
        self.assertEqual(result.tests_ran, 3)
        self.assertEqual(result.tests_skipped, 1)
        self.assertEqual(
            result.evidence_path,
            evidence_dir / "combined" / ".coverage",
        )
        coverage = result.adapter_data
        assert isinstance(coverage, CoverageEvidence)
        self.assertEqual(coverage.configuration, data_dir / "coverage.ini")
        self.assertEqual(
            coverage.settings, coverage_tool.coverage_config_text(data_dir)
        )


class TestSummaryTests(unittest.TestCase):
    def spec(
        self,
        tests_pattern: str = r"^Ran ([0-9]+) tests? in",
        skipped_pattern: str | None = r"skipped=([0-9]+)",
    ) -> python_tests._PythonTestsSpec:
        return python_tests._PythonTestsSpec(
            run=(),
            tests_pattern=tests_pattern,
            tests_pattern_re=re.compile(tests_pattern, re.MULTILINE),
            skipped_pattern=skipped_pattern,
            skipped_pattern_re=(
                re.compile(skipped_pattern, re.MULTILINE)
                if skipped_pattern is not None
                else None
            ),
            budget_seconds=600,
        )

    def summarize(
        self, spec: python_tests._PythonTestsSpec, output: str
    ) -> tuple[int | None, int | None, str | None]:
        patterns = {"tests": spec.tests_pattern}
        if spec.skipped_pattern is not None:
            patterns["skipped"] = spec.skipped_pattern
        matches = regexrun._evaluate({"text": output, "patterns": patterns})
        return output_patterns.summarize_matches(
            spec, matches["tests"], matches.get("skipped", [])
        )

    def test_summary_counts_skipped_and_reports_errors(self) -> None:
        spec = self.spec()
        self.assertIsNotNone(spec.skipped_pattern_re)
        ran, skipped, error = self.summarize(spec, "Ran 3 tests in 0.01s\nskipped=1")
        self.assertEqual((ran, skipped, error), (3, 1, None))
        ran, skipped, error = self.summarize(self.spec(), "no summary")
        self.assertEqual((ran, skipped), (None, None))
        self.assertIn("did not match", error or "")

    def test_non_integer_counts_are_rejected(self) -> None:
        ran, skipped, error = self.summarize(
            self.spec(tests_pattern=r"^Ran ([A-Za-z]+) tests? in"),
            "Ran many tests in 0.01s",
        )
        self.assertEqual((ran, skipped), (None, None))
        self.assertIn("tests_pattern", error or "")
        self.assertIn("not a test count", error or "")

        ran, skipped, error = self.summarize(
            self.spec(skipped_pattern=r"skipped=([A-Za-z]+)"),
            "Ran 1 test in 0.01s\nskipped=many",
        )
        self.assertEqual((ran, skipped), (None, None))
        self.assertIn("skipped_pattern", error or "")
        self.assertIn("not a test count", error or "")

    def test_ambiguous_skipped_summary_is_rejected(self) -> None:
        ran, skipped, error = self.summarize(
            self.spec(), "Ran 2 tests in 0.1s\nskipped=0\nskipped=1"
        )
        self.assertEqual((ran, skipped), (None, None))
        self.assertIn("ambiguous skipped summary", error or "")

    def test_negative_counts_are_rejected(self) -> None:
        ran, skipped, error = self.summarize(
            self.spec(skipped_pattern=r"skipped=(-?[0-9]+)"),
            "Ran 2 tests in 0.1s\nskipped=-1",
        )
        self.assertEqual((ran, skipped), (None, None))
        self.assertIn("not a test count", error or "")
        ran, skipped, error = self.summarize(
            self.spec(tests_pattern=r"^Ran (-?[0-9]+) tests? in"),
            "Ran -1 test in 0.1s",
        )
        self.assertEqual((ran, skipped), (None, None))
        self.assertIn("not a test count", error or "")

    def test_an_absent_optional_capture_is_zero(self) -> None:
        ran, skipped, error = self.summarize(
            self.spec(skipped_pattern=r"skipped(?:=([0-9]+))?"),
            "Ran 1 test in 0.1s\nskipped",
        )
        self.assertEqual((ran, skipped, error), (1, 0, None))

    def test_more_skipped_than_ran_is_rejected(self) -> None:
        ran, skipped, error = self.summarize(
            self.spec(), "Ran 1 test in 0.01s\nskipped=2"
        )
        self.assertEqual((ran, skipped), (None, None))
        self.assertEqual(error, "skipped 2 tests but only 1 ran")


class SuiteProbeEntryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(mock.patch.object(sys, "path", [*map(str, pinned_pytest_directories()), *sys.path]))
        self.enterContext(mock.patch.dict(sys.modules))
        self.enterContext(contextlib.chdir(self.root))
        for number in (signal.SIGINT, signal.SIGTERM):
            self.addCleanup(signal.signal, number, signal.getsignal(number))
        self.request = write_probe_suite(self.root)

    def test_unlisted_pytest_collection_failure_keeps_its_node_id(self) -> None:
        report = self.root / "report.json"
        (self.root / "tests/test_external.py").write_text("raise RuntimeError('broken import')\n")
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            suite_probe._probe_main([
                suite_probe.PYTEST, str(self.request), str(report), "--rootdir=tests", "tests",
            ])
        evidence = json.loads(report.read_text(encoding="utf-8"))
        self.assertEqual(list(evidence["collection_errors"]), ["test_external.py"])
        self.assertEqual(list(evidence["collection_failures"]), ["test_external.py"])

    def test_probe_main_writes_the_pytest_collection_report(self) -> None:
        report = self.root / "report.json"
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            suite_probe._probe_main([suite_probe.PYTEST, str(self.request), str(report), "tests"])
        tests = json.loads(report.read_text(encoding="utf-8"))["tests"]
        self.assertEqual(tests, {
            "tests/test_probe.py::PassingTest::test_other": "tests/test_probe.py",
            "tests/test_probe.py::PassingTest::test_passes": "tests/test_probe.py",
        })

    def test_reused_assertion_function_follows_each_runs_inventory(self) -> None:
        report = self.root / "cost.json"
        helper = "equality.py"
        source = "tests/test_equal.py"
        (self.root / helper).write_text(
            "def assert_equal(left, right):\n    if left != right: raise AssertionError\n", encoding="utf-8",
        )
        (self.root / source).write_text(
            "from equality import assert_equal\ndef test_equal(): assert_equal(1, 1)\n", encoding="utf-8",
        )
        inventory = self.root / "repository-files.json"
        for files, expected in (([source, helper], 0), ([source], 1)):
            inventory.write_text(json.dumps(files), encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as output:
                status = suite_probe._pytest_run([str(report), source])
            self.assertEqual(status, 0, output.getvalue())
            record, = json.loads(report.read_text(encoding="utf-8"))
            self.assertEqual(record["assertions"], expected)

    def test_pytest_run_writes_the_cost_report_for_the_selected_test(self) -> None:
        report = self.root / "cost.json"
        selected = "tests/test_probe.py::PassingTest::test_passes"
        with contextlib.redirect_stdout(io.StringIO()):
            status = suite_probe._pytest_run([str(report), "--capture=no", "tests", "--only", selected])
        self.assertEqual(status, 0)
        records = json.loads(report.read_text(encoding="utf-8"))
        outcomes = {record["id"]: record["outcome"] for record in records}
        self.assertEqual(outcomes, {
            "tests/test_probe.py::PassingTest::test_other": "not run",
            selected: "passed",
        })


class SuiteProbeHelperTests(unittest.TestCase):
    def test_registers_xdist_checks_both_plugin_spellings(self) -> None:
        for name in ("xdist", "xdist.plugin"):
            with self.subTest(name=name):
                plugins = SimpleNamespace(
                    hasplugin=lambda candidate, selected=name: candidate == selected,
                )
                self.assertTrue(suite_probe._registers_xdist(plugins))
        plugins = SimpleNamespace(hasplugin=lambda plugin: False)
        self.assertFalse(suite_probe._registers_xdist(plugins))


if __name__ == "__main__":
    unittest.main()
