"""Compare gate evidence with native unittest and ERT observations."""
from __future__ import annotations

import functools
import io
import itertools
import json
import os
import shutil
import subprocess
import sys
import unittest
from collections.abc import Callable, Iterable, Iterator, Sequence
from pathlib import Path
from types import SimpleNamespace
from typing import Never, Unpack
from unittest import mock

from support import (
    BASE_CONFIG,
    GATE,
    PYTHON_COMMON_RULE_LINES,
    FixtureCase,
    RunOptions,
    output,
    report_array,
    report_field,
    report_rows,
    report_text,
)
from support_python_tests import PRODUCTION_SOURCE

from quality_gate import python_tests, runner, shell_syntax
from quality_gate.runner import RunResult

__all__ = ()


SHARDS = GATE / "quality_gate" / "test_shards.py"
shards = python_tests.test_shards

PYTHON_POLICY = r"""
schema = 2
[classes.test]
code = true
test = true
description = "Unittest suite"
[classes.config]
code = false
description = "Configuration"
[classes.doc]
code = false
description = "Documentation"
[checks.tests]
adapter = "{adapter}"
{runner_table}run = {run}
tests_pattern = '^Ran (\d+) tests? in'
{skipped_line}
[[rule]]
pattern = "tests/*.py"
class = "test"
reason = "unittest discovery"
"""

ERT_POLICY = BASE_CONFIG + """
[classes.elisp-module]
code = true
description = "Instrumented Elisp"
[classes.ert-suite]
code = true
test = true
description = "ERT suite"
[checks.legacy-tests]
adapter = "tests"
[checks.legacy-tests.lisp]
suite = "tests/suite.el"
[[rule]]
pattern = "src/*.el"
class = "elisp-module"
reason = "instrumented code"
[[rule]]
pattern = "tests/*.el"
class = "ert-suite"
reason = "ERT entry point"
"""

ERT_MODULE = "(defun fixture-increment (value) (1+ value))\n"

NATIVE_UNITTEST = """\
import json
import sys
import unittest
from collections.abc import Callable, Iterable, Iterator, Sequence

class NativeResult(unittest.TestResult):
    def __init__(self, cases):
        super().__init__()
        self.positions = {id(test): pos for pos, test in enumerate(cases)}
        self.results = {}

    def addSuccess(self, test):
        self.completed(test, "passed")

    def addSkip(self, test, reason):
        self.completed(test, "skipped")

    def completed(self, test, outcome):
        pos = self.positions[id(test)]
        self.results[pos] = (pos, test.id(), outcome)

def flatten(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from flatten(item)
        else:
            yield item

suite = unittest.defaultTestLoader.discover("tests")
cases = list(flatten(suite))
result = NativeResult(cases)
suite(result)
print(json.dumps([result.results[pos] for pos in range(len(cases))]))
"""

PYTHON_CASES = """\
import unittest
from collections.abc import Callable, Iterable, Iterator, Sequence
from pathlib import Path

with Path("discovery.log").open("a", encoding="utf-8") as stream:
    print(__name__, file=stream)

class Repeated(unittest.TestCase):
    def setUp(self):
        with Path("calls.log").open("a", encoding="utf-8") as stream:
            print(self.id(), file=stream)

    def test_pass(self):
        self.assertTrue(True)

    def test_skip(self):
        self.skipTest("invoked")
"""

PYTHON_HOOK = """\

def load_tests(loader, suite, pattern):
    return unittest.TestSuite([Repeated("test_pass"), Repeated("test_skip"), Repeated("test_pass")])
"""

ERT_SUITE = """\
(require 'ert)
(require 'json)

(defconst fixture-selector '(member fixture-pass fixture-skip fixture-expected))

(defun fixture-log-ert (event row)
  (let ((create-lockfiles nil))
    (write-region
     (concat (json-encode (list (emacs-pid) (symbol-name event) row)) "\\n")
     nil NATIVE-LOG t 'silent)))

(defun fixture-observe-ert (run selector listener &rest args)
  (let ((full-selection (ert-select-tests fixture-selector t)))
    (apply run selector
           (lambda (event &rest data)
             (when (eq event 'run-started)
               (fixture-log-ert
                event (vconcat (mapcar #'ert-test-name full-selection))))
             (when (eq event 'test-ended)
               (let* ((test (nth 1 data))
                      (result (nth 2 data)))
                 (fixture-log-ert
                  event (list (cl-position test full-selection)
                              (ert-test-name test) (type-of result)
                              (ert-test-result-duration result)))))
             (apply listener event data))
           args)))

(advice-add 'ert-run-tests :around #'fixture-observe-ert)
(ert-deftest fixture-pass () (should (= (fixture-increment 1) 2)))
(ert-deftest fixture-expected () :expected-result :failed (should nil))
(ert-deftest fixture-skip () (ert-skip "measured skip"))
(ert-run-tests-batch-and-exit fixture-selector)
"""


def python_policy(
    argv: list[str], *, adapter: str = "tests", skipped_pattern: str | None = None
) -> str:
    skipped_line = "" if skipped_pattern is None else f"skipped_pattern = {json.dumps(skipped_pattern)}"
    runner_table = "[checks.tests.python]\n" if adapter == "tests" else ""
    check = PYTHON_POLICY.format(
        adapter=adapter, runner_table=runner_table, run=json.dumps(argv), skipped_line=skipped_line,
    )
    return "\n".join([check, *PYTHON_COMMON_RULE_LINES])


class TestEvidenceTests(FixtureCase):
    def assert_occurrences(self, expected: Iterable[object], actual: Iterable[object]) -> None:
        differences = [
            f"occurrence {position}: expected {want!r}, got {got!r}"
            for position, (want, got) in enumerate(itertools.zip_longest(expected, actual))
            if want != got
        ]
        self.assertEqual(differences, [])

    def gate_rows(self, identifier: str, *args: str, status: int = 0) -> dict[str, object]:
        env = self.default_tool_env()
        result, document = self.run_json("--only", identifier, *args, env=env)
        self.assertEqual(result.returncode, status, output(result))
        return self.check_by_id(document, identifier)

    def setup_python(self) -> None:
        (self.repo / "a.py").unlink()
        self.add_file("tests/test_repeat.py", PYTHON_CASES + PYTHON_HOOK)
        self.add_file("tests/test_other.py", PYTHON_CASES)
        self.enterContext(mock.patch.object(runner.Workers, "default", return_value=2))
        argv = ["{python}", str(SHARDS), "-s", "tests"]
        self.write_config(python_policy(argv))
        self.commit_all()

    def native_unittest(self) -> list[list[object]]:
        self.add_file("native.py", NATIVE_UNITTEST)
        result = subprocess.run([sys.executable, "-B", "native.py"], cwd=self.repo, check=True,
                                capture_output=True, text=True)
        (self.repo / "native.py").unlink()
        expected = [report_array(row) for row in report_array(json.loads(result.stdout))]
        self.assert_work(expected, discoveries=1)
        return expected

    def assert_work(self, expected: Sequence[Sequence[object]], *, discoveries: int) -> None:
        for filename, lines in (
            ("calls.log", [row[1] for row in expected]),
            ("discovery.log", ["test_other", "test_repeat"] * discoveries),
        ):
            path = self.repo / filename
            self.assertCountEqual(path.read_text(encoding="utf-8").splitlines(), lines)
            path.unlink()

    def test_unittest_direct_and_partial_report_native_occurrences(self) -> None:
        self.setup_python()
        expected = self.native_unittest()
        report_path = self.base / "result.json"
        for workers in ("1", "2"):
            with self.subTest(workers=workers):
                environment = self.env()
                subprocess.run([sys.executable, "-I", "-B", str(SHARDS), "-s", "tests", "-j", workers,
                                "--environment", json.dumps(environment),
                                "--result-report", str(report_path)], cwd=self.repo, check=True,
                               env=environment, capture_output=True, text=True)
                report = json.loads(report_path.read_text(encoding="utf-8"))
                self.assert_occurrences(expected, [row[:3] for row in report["records"]])
                self.assertEqual(report["ids"], [row[1] for row in expected])
                self.assert_work(expected, discoveries=1 if workers == "1" else 3)
        for scope in ((), ("--base", "HEAD")):
            with self.subTest(scope=scope):
                check = self.gate_rows("tests", *scope)
                rows = report_rows(check, "test_results")
                keys = ("position", "id", "outcome")
                self.assert_occurrences(expected, [[row[key] for key in keys] for row in rows])
                self.assertTrue(all(report_field(row, float, "duration_seconds") >= 0 for row in rows))
                self.assert_work(expected, discoveries=3)

    def test_ert_matches_native_completions_from_the_child_run(self) -> None:
        self.assertIsNotNone(shutil.which("emacs"))
        self.add_file("src/core.el", ERT_MODULE)
        self.write_config(ERT_POLICY)
        native = self.base / "native.jsonl"
        self.add_file("tests/suite.el", ERT_SUITE.replace("NATIVE-LOG", json.dumps(str(native))))
        self.commit_all()
        for scope in ((), ("--base", "HEAD")):
            with self.subTest(scope=scope):
                if scope:
                    self.add_file("src/core.el", ERT_MODULE + "\n")
                check = self.gate_rows("legacy-tests", *scope)
                self.assert_native_ert_results(check, native)

    def assert_native_ert_results(self, check: dict[str, object], native: Path) -> None:
        records = [json.loads(line) for line in native.read_text(encoding="utf-8").splitlines()]
        native.unlink()
        selected = ["fixture-pass", "fixture-skip", "fixture-expected"]
        selections = [(pid, row) for pid, event, row in records if event == "run-started"]
        completions = [(pid, row) for pid, event, row in records if event == "test-ended"]
        self.assertCountEqual([pid for pid, _ in selections], {pid for pid, _ in completions})
        for pid, selection in selections:
            self.assertEqual(selection, selected, f"Emacs process {pid}")
        expected = sorted((row for _, row in completions), key=lambda row: row[0])
        self.assert_occurrences(list(enumerate(selected)), [tuple(row[:2]) for row in expected])
        keys = ("position", "id", "outcome", "duration_seconds")
        rows = report_rows(check, "test_results")
        self.assert_occurrences(expected, [[row[key] for key in keys] for row in rows])
        self.assertTrue(all(row["expected"] for row in rows))
        self.assertEqual(
            check["measurement"],
            {
                "tests": 2,
                "missing_readers": [
                    {"language": "lisp", "driver": "test leaks", "paths": []},
                ],
            },
        )

    def replace_python_report(
        self, run: Callable[..., RunResult], defect: str, command: list[str], **kwargs: Unpack[RunOptions],
    ) -> RunResult:
        child = run(command, **kwargs)
        if "--result-report" not in command:
            return child
        self.assertEqual(child.returncode, 0, child.combined_text)
        path = Path(command[command.index("--result-report") + 1])
        if defect == "absent":
            path.unlink()
        else:
            report = json.loads(path.read_text(encoding="utf-8"))
            self.corrupt_report(report["records"], defect)
            path.write_text(json.dumps(report), encoding="utf-8")
        return child

    def test_completed_shard_command_requires_valid_evidence(self) -> None:
        self.setup_python()
        self.enterContext(mock.patch.object(runner.Workers, "default", return_value=1))
        name = "test_other.Repeated.test_pass"
        for defect in ("absent", "missing", "duplicated", "wrong-id", "duration"):
            with self.subTest(defect=defect):
                run = python_tests.run
                with mock.patch.object(
                    python_tests, "run",
                    side_effect=functools.partial(self.replace_python_report, run, defect),
                ):
                    check = self.gate_rows("tests", status=1)
                self.assertIn("test-results.json", report_text(check, "reason"))
                if defect != "absent":
                    self.assertIn(name, report_text(check, "reason"))
                self.assertNotIn("test_results", check)
                (self.repo / "calls.log").unlink()
                (self.repo / "discovery.log").unlink()

    def test_exit_zero_with_native_failure_evidence_is_rejected(self) -> None:
        self.setup_python()
        failing = PYTHON_CASES.replace("        self.assertTrue(True)", "        self.fail('native')")
        self.add_file("tests/test_other.py", failing)
        run = python_tests.run

        def force_exit_zero(command: list[str], **kwargs: Unpack[RunOptions]) -> RunResult:
            child = run(command, **kwargs)
            if "--result-report" in command:
                self.assertEqual(child.returncode, 1, child.combined_text)
                child.returncode = 0
            return child

        with mock.patch.object(python_tests, "run", side_effect=force_exit_zero):
            check = self.gate_rows("tests", status=1)
        name = "test_other.Repeated.test_pass"
        self.assertIn("command exited 0 with failing unittest evidence", report_text(check, "reason"))
        self.assertEqual([finding["subject"] for finding in report_rows(check, "findings")], [name])
        self.assertEqual(report_rows(check, "test_results")[0]["outcome"], "failure")

    def test_summary_coverage_and_temporary_failures_keep_valid_rows(self) -> None:
        self.setup_python()
        self.add_file("sample.py", "VALUE = 1\n")
        config = self.read_file("quality-gate.toml") + PRODUCTION_SOURCE
        self.write_config(config.replace("Ran ", "Unmatched "))
        check = self.gate_rows("tests", status=1)
        self.assertIn("did not match", report_text(check, "reason"))
        self.assertEqual(len(report_rows(check, "test_results")), 5)
        self.write_config(config)
        self.clear_work_logs()
        error = python_tests.GateError("broken")
        with mock.patch.object(python_tests, "combine_coverage", side_effect=error):
            check = self.gate_rows("tests", status=1)
        self.assertIn("coverage combination failed", report_text(check, "reason"))
        self.assertEqual(len(report_rows(check, "test_results")), 5)
        self.clear_work_logs()
        self.add_file("tests/test_other.py", PYTHON_CASES.replace(
            "        self.assertTrue(True)",
            "        import tempfile\n        tempfile.mkdtemp()\n        self.assertTrue(True)",
        ))
        check = self.gate_rows("tests", status=1)
        self.assertIn("suite's TMPDIR", report_text(check, "reason"))
        self.assertEqual(len(report_rows(check, "test_results")), 5)

    def clear_work_logs(self) -> None:
        for filename in ("calls.log", "discovery.log"):
            (self.repo / filename).unlink()

    def test_unittest_reports_cases_and_opaque_commands_keep_aggregate_counts(self) -> None:
        self.setup_python()
        argv = ["{python}", "-m", "unittest", "discover", "-s", "tests"]
        self.write_config(python_policy(argv, skipped_pattern=r"skipped=(\d+)"))
        check = self.gate_rows("tests")
        self.assertEqual(check["measurement"], {"tests": 3, "coverage_mode": "line"})
        self.assertEqual(len(report_rows(check, "test_results")), 5)
        self.clear_work_logs()
        argv = [sys.executable, "-c", "print('Ran 5 tests in 1s')"]
        self.write_config(python_policy(argv, adapter="command"))
        check = self.gate_rows("tests")
        self.assertEqual(check["measurement"], {"tests": 5})
        self.assertNotIn("test_results", check)

    def test_unittest_empty_discovery_writes_receipt_with_no_tests_exit(self) -> None:
        (self.repo / "tests").mkdir()
        report = self.base / "unittest-results.json"
        environment = self.env()
        arguments = [
            "--_qg-unittest-run", str(report), "--environment", json.dumps(environment),
            "discover", "-s", "tests",
        ]
        result = subprocess.run(
            [*self.python_prefix(), str(SHARDS), *arguments],
            cwd=self.repo, env=environment, capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 5, output(result))
        receipt = json.loads(report.read_text(encoding="utf-8"))
        self.assertEqual(receipt, {"ids": [], "records": [], "fixtures": []})

    @staticmethod
    def corrupt_report(records: list[list[object]], defect: str) -> None:
        if defect == "missing":
            del records[0]
        elif defect == "duplicated":
            records.insert(0, records[0])
        elif defect == "wrong-id":
            records[0][1] = "same.position.different.id"
        else:
            records[0][4] = None

    def test_partial_base_preserves_the_configured_workers(self) -> None:
        self.setup_python()
        with (
            mock.patch.object(python_tests, "run", wraps=python_tests.run) as launch,
            mock.patch.object(shell_syntax, "run", wraps=shell_syntax.run) as adapter_launch,
        ):
            check = self.gate_rows("tests", "--base", "HEAD")
        commands = (*launch.call_args_list, *adapter_launch.call_args_list)
        command, = [call.args[0] for call in commands if str(SHARDS) in call.args[0]]
        self.assertNotIn("--affected", command)
        self.assertEqual(command[command.index("--workers") + 1], "2")
        worker_prefix = json.loads(command[command.index("--python-prefix") + 1])
        self.assertEqual(worker_prefix, command[:command.index(str(SHARDS))])
        self.assertIn("--result-report", command)
        self.assertTrue(check["test_results"])


class CallbackTimingTests(unittest.TestCase):
    def test_start_and_stop_boundaries_exclude_bookkeeping_and_event_collection(self) -> None:
        current_time = 0.0

        def advance(_result: unittest.TestResult, _test: unittest.TestCase) -> None:
            nonlocal current_time
            current_time += 10.0

        def emit(event: str, _value: object) -> None:
            nonlocal current_time
            if event == "started":
                current_time += 20.0

        def skip() -> Never:
            nonlocal current_time
            current_time += 0.125
            raise unittest.SkipTest("invoked")

        test = unittest.FunctionTestCase(skip)
        native_events = shards._ShardResult.events

        def harvest(result: shards._ShardResult, test: unittest.TestCase) -> Iterator[shards.CaseEvent]:
            advance(result, test)
            yield from native_events(result, test)

        with (
            mock.patch.object(shards, "time", SimpleNamespace(monotonic=lambda: current_time)),
            mock.patch.object(shards, "wall_time", lambda: 100.0 + current_time),
            mock.patch.object(shards, "cpu_time", lambda: current_time / 2),
            mock.patch.object(unittest.TextTestResult, "startTest", advance),
            mock.patch.object(shards._ShardResult, "events", harvest),
        ):
            result = shards._ShardResult(
                mock.Mock(wraps=io.StringIO()), descriptions=True, verbosity=0, ids=[test.id()], observe=emit
            )
            result.scheduled_test = test
            result.position = 0
            test(result)
        self.assertEqual(result.records, [
            [0, test.id(), "skipped", [(test.id(), "skipped", "invoked")], 0.125, None,
             os.getpid(), 130.0, 130.125, 0.0625, "tests/test_test_efficiency.py", 0],
        ])
