"""Real Emacs fixture tests for the ERT and Edebug collector."""
from __future__ import annotations

import json
import os
import shlex
import shutil
import signal
import subprocess
import unittest
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from functools import partial
from pathlib import Path
from unittest import mock

from support import (
    GATE,
    DrivenClock,
    FixtureCase,
    assert_gate_temporary_directory,
    assert_sampled_test,
    assert_suite_failure_only,
    assert_temporary_failure,
    assert_temporary_finding,
    assert_temporary_listing_error,
    assert_unreadable_cgroup,
    caller_environment,
    long_temporary_directory,
    output,
    report_field,
    report_object,
    report_rows,
    report_text,
    report_value,
    search_path,
    unreadable_cgroup,
    wait_until,
    written,
)
from support_adapters import STUB_ADAPTER
from support_elisp_tests import MODULE, SUITE, config
from support_runner import interruptible

from quality_gate import adapters, elisp_shards, policy
from quality_gate import elisp_tests as collector
from quality_gate import runner as gate_runner
from quality_gate.adapter_core import AdapterContext
from quality_gate.gate_result import CheckResult, CheckRun
from quality_gate.runner import TAIL_LIMIT

__all__ = ()


REPORT_VERSION_MISMATCHES: tuple[object, ...] = (
    "29.3",
    "garbage",
    "9" * 45000,
    "30.1 ",
    "30.01",
    None,
    42,
    [],
    {},
)
PASSING_RESULT: collector._ErtResult = {
    "position": 0, "id": "passing", "outcome": "ert-test-passed", "expected": True,
    "duration_seconds": 0.125, "file": "tests/suite.el", "worker_pid": 123, "started_at": 1.0,
    "ended_at": 1.125, "assertions": 1,
}


def assert_report_version_mismatch(case: unittest.TestCase, reason: str, version: object) -> None:
    case.assertIn("Emacs version 30.1 from preflight", reason)
    shown = str(version)[:128] + ("..." if len(str(version)) > 128 else "")
    case.assertIn(repr(shown), reason)
    case.assertLess(len(reason), 256)


@dataclass(frozen=True)
class _EvidenceConsumer:
    requires: str


def _evidence_consumer_parse(
    raw: policy.RawTable, root: Path, path: Path, full_key: str
) -> policy.ParsedSpec:
    requires = policy.PolicyTable(raw, path, full_key).string("requires")
    return policy.ParsedSpec(_EvidenceConsumer(requires), "fixture/1", (), requires=requires)


def _evidence_consumer_run(context: AdapterContext) -> CheckResult:
    from quality_gate.json_input import JsonValue
    check, prior = context.check, context.prior
    spec = check.spec
    assert isinstance(spec, _EvidenceConsumer)
    evidence = prior[spec.requires].evidence_path
    assert evidence is not None
    document: JsonValue = json.loads(evidence.read_text(encoding="utf-8"))
    return CheckRun(check, context.prefix).result("pass", measurement={"evidence": document})


type _ErtRun = tuple[subprocess.CompletedProcess[str], dict[str, object]]


def _finding_values(check: dict[str, object]) -> list[tuple[object, object]]:
    return [(item["subject"], item["value"]) for item in report_rows(check, "findings")]


def _unsuppressed(*paths: str) -> list[tuple[str, int]]:
    """List the verification findings of files that hold no suppression."""
    return [
        (f"exclusions:{path}:{kind}", 0) for path in paths for kind in ("file-suppression", "noqa")
    ]


class ElispTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        self.emacs = shutil.which("emacs")
        (self.repo / "a.py").unlink()
        self.add_file("src/core.el", MODULE)
        self.add_file("tests/suite.el", SUITE)
        self.write_config(config())

    def run_check(self) -> _ErtRun:
        result, document = self.run_json()
        return result, self.check_by_id(document, "legacy-tests")

    def assert_outcome(self, expected: str, *needles: str) -> _ErtRun:
        result, check = self.run_check()
        self.assertEqual(result.returncode, 0 if expected == "pass" else 1, output(result))
        self.assertEqual(check["outcome"], expected, output(result))
        for needle in needles:
            self.assertIn(needle, result.stderr)
        return result, check

    def use_workers(self, count: int, *, edit_reports: Callable[[Path], None] | None = None) -> None:
        supervisor = gate_runner.ProcessSupervisor
        command = supervisor.script_command

        def with_coverage(script: Path, arguments: Sequence[str], *, prefix: Sequence[str]) -> list[str]:
            if script == Path(collector.__file__).with_name("elisp_shards.py"):
                prefix = self.python_prefix()
            return command(script, arguments, prefix=prefix)

        self.enterContext(mock.patch.object(gate_runner.Workers, "default", return_value=count))
        self.enterContext(mock.patch.object(supervisor, "script_command", side_effect=with_coverage))
        if edit_reports is not None:
            worker_count = elisp_shards.selected_worker_count

            def read_count(path: Path, limit: int) -> int | None:
                edit_reports(path.parent)
                return worker_count(path, limit)

            self.enterContext(mock.patch.object(collector, "selected_worker_count", side_effect=read_count))

    def add_shard_suite(
        self, names: Sequence[str], *, bodies: Mapping[str, str] | None = None, selector: str | None = None,
    ) -> None:
        runs = self.base / "runs"
        runs.mkdir()
        log = json.dumps(str(runs / "%d"))
        marker = f"(format {log} (emacs-pid))"
        bodies = bodies or {}
        tests = [
            f"(ert-deftest {name} () "
            f'(write-region (format "%s %d %s\\n" \'{name} (emacs-pid) (getenv "TMPDIR")) '
            f'nil {marker} t \'silent) {bodies.get(name, "(should t)")})'
            for name in names
        ]
        selector = selector or "'(member " + " ".join(names) + ")"
        self.add_file("tests/suite.el", "\n".join(
            ["(require 'ert)", f"(with-temp-file {marker})", *tests,
             f"(ert-run-tests-batch-and-exit {selector})", ""],
        ))

    def shard_runs(self) -> list[tuple[str, str, Path]]:
        rows = [line.split(maxsplit=2) for path in (self.base / "runs").iterdir()
                for line in path.read_text().splitlines()]
        return [(name, pid, Path(directory)) for name, pid, directory in rows]

    def test_missing_child_status_distinguishes_incomplete_and_completed_children(self) -> None:
        path = Path("result.json")
        incomplete = gate_runner.RunResult((), "error", None)
        self.assertIs(collector._missing_child_status(incomplete, path), incomplete)
        completed = gate_runner.RunResult((), "completed", 7)
        missing = collector._missing_child_status(completed, path)
        self.assertEqual(
            (missing.returncode, missing.execution, missing.error),
            (None, collector._EXECUTION_ERROR, "missing status result.json, supervisor exit 7"),
        )

    def test_child_status_reports_text_errors_and_refuses_other_status_types(self) -> None:
        directory = self.base / "child-status"
        workdir = directory / "child-0"
        workdir.mkdir(parents=True)
        shards = collector._Shards(
            collector.ElispTestsSpec("tests/suite.el", (), 60),
            self.repo, [], directory, self.base, None,
        )
        group = gate_runner.RunResult((), "completed", 0)
        (workdir / "exit.json").write_text(json.dumps("child failed"), encoding="utf-8")
        failed = collector._child_status(shards, 0, group)
        self.assertEqual(
            (failed.returncode, failed.execution, failed.error),
            (None, collector._EXECUTION_ERROR, "child failed"),
        )
        (workdir / "exit.json").write_text(json.dumps(1.5), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, r"expected an exit status, got 1\.5"):
            collector._child_status(shards, 0, group)

    def test_run_alone_rejects_an_unknown_test_name(self) -> None:
        """Name the missing test in the staged child's failure."""
        self.use_workers(3)
        policy_config = adapters.load_config(self.repo)
        check = policy_config.checks["legacy-tests"]
        files = ["src/core.el"]
        context = AdapterContext(
            self.repo, policy_config, check, files, {files[0]: "lisp"}, "fixture", {}, self.base,
            language_drivers=adapters.language_drivers(), inventory_files=files,
        )
        name = "missing-ert-case"
        driver = adapters.language_drivers()["lisp"].suite
        assert driver is not None and driver.run_alone is not None, "ERT suite driver lacks run_alone"
        result = driver.run_alone(context, name)
        self.assertEqual(result.outcome, "fail")
        self.assertIn(name, result.reason or "")

    def test_seven_tests_run_once_in_selector_order_across_three_children(self) -> None:
        self.use_workers(3)
        names = ["case-z", "case-a", "case-y", "case-b", "case-x", "case-c", "case-w"]
        self.add_shard_suite(names, bodies={
            "case-x": '(ert-skip "fixture")',
            "case-z": "(progn (sleep-for 0.35) (should t))",
        })
        with mock.patch.object(collector, "_merge_documents", wraps=collector._merge_documents) as merge:
            _result, check = self.assert_outcome("pass")
        document = merge.call_args.args[0][0]
        self.assertEqual([document[key] for key in ("selected", "passed", "failed", "skipped")], [7, 6, 0, 1])
        self.assertEqual(
            check["measurement"],
            {
                "tests": 6,
                "missing_readers": [
                    {"language": "lisp", "driver": "test leaks", "paths": []},
                ],
            },
        )
        self.assertEqual([(row["position"], row["id"]) for row in report_rows(check, "test_results")],
                         list(enumerate(names)))
        self.assertEqual(
            [row["outcome"] for row in report_rows(check, "test_results")].count("ert-test-skipped"), 1
        )
        runs = self.shard_runs()
        self.assertCountEqual([name for name, _, _ in runs], names)
        self.assertEqual({row["id"]: row["worker_pid"] for row in report_rows(check, "test_results")},
                         {name: int(pid) for name, pid, _ in runs})
        row = report_rows(check, "test_results")[0]
        assert_sampled_test(self, row)
        summary = report_object(check, "test_resources")
        self.assertEqual(report_rows(summary, "slowest_tests")[0], row)
        self.assertEqual({worker["worker_pid"] for worker in report_rows(summary, "workers")},
                         {int(pid) for _, pid, _ in runs})
        groups = {pid: [name for name, process, _ in runs if process == pid] for _, pid, _ in runs}
        self.assertCountEqual([tuple(group) for group in groups.values()],
                              [tuple(names[index::3]) for index in range(3)])
        directories = {directory for _, _, directory in runs}
        self.assertEqual(len(directories), 3)
        self.assertTrue(all(not directory.exists() for directory in directories))

    def test_child_selection_difference_is_unsupported(self) -> None:
        self.use_workers(2)
        marker = json.dumps(str(self.base / "selection"))
        selector = (f"(if (file-exists-p {marker}) '(member case-one) "
                    f"(with-temp-file {marker} (insert \"selected\")) '(member case-one case-two))")
        self.add_shard_suite(["case-one", "case-two"], selector=selector)
        _result, check = self.assert_outcome("fail", "child 1", "position 1", "case-two")
        self.assertNotIn("test_results", check)

    def test_child_result_count_must_match_its_share(self) -> None:
        def edit_reports(directory: Path) -> None:
            path = directory / "child-1" / "result.json"
            report = json.loads(path.read_text(encoding="utf-8"))
            report.update(selected=2, passed=2)
            path.write_text(json.dumps(report), encoding="utf-8")

        self.use_workers(2, edit_reports=edit_reports)
        _result, check = self.assert_outcome("fail")
        self.assertIn("child 1: result.json: expected a valid result, got "
                      "ERT result counts disagree with native totals", report_text(check, "reason"))

    def test_child_missing_position_is_unsupported(self) -> None:
        def edit_reports(directory: Path) -> None:
            path = directory / "child-1" / "result.json"
            report = json.loads(path.read_text(encoding="utf-8"))
            report["test_results"].clear()
            path.write_text(json.dumps(report), encoding="utf-8")

        self.use_workers(2, edit_reports=edit_reports)
        _result, check = self.assert_outcome("fail")
        self.assertIn("child 1: result.json: expected a valid result, got "
                      "ERT selection position 1 ('sample-two'): missing result", report_text(check, "reason"))

    def test_child_worker_count_must_match_the_parent(self) -> None:
        def edit_reports(directory: Path) -> None:
            first_path = directory / "child-0" / "result.json"
            first = json.loads(first_path.read_text(encoding="utf-8"))
            second = json.loads((directory / "child-1" / "result.json").read_text(encoding="utf-8"))
            first.update(selected=2, passed=2, test_results=first["test_results"] + second["test_results"])
            first_path.write_text(json.dumps(first), encoding="utf-8")
            (directory / "workers.json").write_text("1", encoding="utf-8")

        self.use_workers(2, edit_reports=edit_reports)
        _result, check = self.assert_outcome("fail")
        self.assertIn(
            "child 0: expected child 0 to report a worker count of 2, got 1", report_text(check, "reason")
        )

    def test_child_instrumented_definitions_must_match(self) -> None:
        def edit_reports(directory: Path) -> None:
            path = directory / "child-1" / "result.json"
            report = json.loads(path.read_text(encoding="utf-8"))
            report["definitions"].clear()
            path.write_text(json.dumps(report), encoding="utf-8")

        self.use_workers(2, edit_reports=edit_reports)
        _result, check = self.assert_outcome("fail")
        self.assertIn("child 1: result.json: expected a valid result, got "
                      "instrumented definitions differ", report_text(check, "reason"))

    def test_stop_point_visits_are_summed_across_two_children(self) -> None:
        self.use_workers(2)
        self.add_file("src/core.el", "(defun sample-once () (+ 1 2))\n")
        names = ["case-one", "case-two"]
        self.add_shard_suite(names, bodies=dict.fromkeys(names, "(should (= (sample-once) 3))"))
        original = collector._reached
        visited = []

        def collect(counts: list[int]) -> int:
            visited.append(list(counts))
            return original(counts)

        with mock.patch.object(collector, "_reached", side_effect=collect, create=True):
            _result, check = self.assert_outcome("pass")
        definition, = report_rows(check, "definitions")
        points = definition["stop_points"]
        assert isinstance(points, int)
        self.assertIn([2] * points, visited)
        self.assertEqual(definition["reached"], definition["stop_points"])
        self.assertEqual(len({pid for _, pid, _ in self.shard_runs()}), 2)

    def test_a_test_that_meets_the_memory_bound_fails_naming_the_bound_and_test(self) -> None:
        self.add_file(
            "tests/suite.el",
            "(require 'ert)\n"
            "(ert-deftest memory-hungry () "
            "(let ((data (make-string (* 128 1024 1024) ?x))) (should data)))\n"
            "(ert-run-tests-batch-and-exit t)\n",
        )
        bound = 64 << 20
        with mock.patch.object(gate_runner, "PROCESS_MEMORY_BOUND", bound, create=True):
            result, check = self.run_check()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(check["outcome"], "fail", check)
        self.assertIn(
            "process memory bound 64 MiB exceeded while running memory-hungry",
            report_text(check, "reason"),
        )
        self.assertIn("check: legacy-tests", result.stderr)
        self.assertIn("process memory bound 64 MiB exceeded", result.stderr)
        self.assertIn("memory-hungry", result.stderr)

    def test_an_accepted_ert_outcome_cannot_hide_memory_exhaustion(self) -> None:
        self.add_file(
            "tests/suite.el",
            "(require 'ert)\n"
            "(ert-deftest hungry () :expected-result '(or :passed :failed) "
            "(should t) (should (make-string (* 128 1024 1024) ?x)))\n"
            "(ert-run-tests-batch-and-exit t)\n",
        )
        with mock.patch.object(gate_runner, "PROCESS_MEMORY_BOUND", 64 << 20, create=True):
            self.assert_outcome("fail", "process memory bound 64 MiB exceeded while running hungry")

    def test_failure_in_one_shard_names_the_test(self) -> None:
        self.use_workers(2)
        self.add_shard_suite(["case-passing", "case-broken"],
                             bodies={"case-broken": '(ert-fail "fixture shard failure")'})
        _result, check = self.assert_outcome("fail", "case-broken", "fixture shard failure")
        self.assertEqual([finding["subject"] for finding in report_rows(check, "findings")], ["case-broken"])
        self.assertEqual(len({pid for _, pid, _ in self.shard_runs()}), 2)

    def test_a_sharded_child_that_dies_prints_its_output_tail(self) -> None:
        self.use_workers(2)
        self.add_shard_suite(
            ["case-passing", "case-died"],
            bodies={"case-died": '(progn (message "fixture child died") (kill-emacs 1))'},
        )
        _result, check = self.assert_outcome("fail", "child 1: result.json", "fixture child died")
        reason = report_text(check, "reason")
        self.assertIn("fixture child died", reason)
        self.assertIn(f"process memory bound {gate_runner.RunLimits.memory_bound()}", reason)

    def test_an_invalid_report_does_not_hide_another_childs_early_exit(self) -> None:
        def corrupt_first_report(directory: Path) -> None:
            (directory / "child-0" / "result.json").write_text("{}", encoding="utf-8")

        self.use_workers(2, edit_reports=corrupt_first_report)
        self.add_shard_suite(["passing", "dying"], bodies={
            "dying": '(progn (message "worker stopped") (kill-emacs 2))',
        })
        _result, check = self.assert_outcome("fail", "child 0:", "child 1:")
        self.assertIn("worker stopped", report_text(check, "reason"))

    def test_an_unnamed_result_cannot_hide_a_startup_error(self) -> None:
        def unnamed_report(directory: Path) -> None:
            report = {"emacs_version": "invalid", "test_results": [{}]}
            (directory / "child-0" / "result.json").write_text(json.dumps(report), encoding="utf-8")

        self.use_workers(1, edit_reports=unnamed_report)
        self.add_file("tests/suite.el", '(message "initialization failed")\n(kill-emacs 1)\n')
        _result, check = self.assert_outcome("fail", "expected Emacs version")
        reason = report_text(check, "reason")
        self.assertIn("initialization failed", reason)
        self.assertIn(f"process memory bound {gate_runner.RunLimits.memory_bound()}", reason)

    def test_worker_count_is_capped_at_the_selection_size(self) -> None:
        self.use_workers(4)
        self.add_shard_suite(["case-one", "case-two"])
        self.assert_outcome("pass")
        self.assertEqual(len(list((self.base / "runs").iterdir())), 2)

    def test_cgroup_read_error_names_the_file(self) -> None:
        with unreadable_cgroup(self.base) as cpu_max:
            result, document = self.run_json()
        assert_unreadable_cgroup(self, result, document, "legacy-tests", cpu_max)

    def test_pass_definitions_and_version(self) -> None:
        result, check = self.assert_outcome("pass")
        self.assertEqual(
            check["measurement"],
            {
                "tests": 2,
                "missing_readers": [
                    {"language": "lisp", "driver": "test leaks", "paths": []},
                ],
            },
        )
        self.assertEqual(report_rows(check, "findings"), [])
        definitions = report_rows(check, "definitions")
        functions = {item["symbol"]: item for item in definitions}
        used, unused = functions["sample-used"], functions["sample-unused"]
        self.assertGreater(report_field(used, int, "stop_points"), 0)
        self.assertEqual(used["reached"], used["stop_points"])
        self.assertGreater(report_field(unused, int, "stop_points"), 0)
        self.assertEqual(unused["reached"], 0)
        lambdas = [item for item in definitions if item["symbol"] not in {"sample-used", "sample-unused"}]
        self.assertEqual(len(lambdas), 1, definitions)
        self.assertGreater(report_field(lambdas[0], int, "position"), report_field(used, int, "position"))
        self.assertLess(report_field(lambdas[0], int, "position"), report_field(unused, int, "position"))
        self.assertTrue(all(item["file"] == "src/core.el" for item in definitions))
        version = subprocess.run(["emacs", "-Q", "--batch", "--eval", "(princ emacs-version)"],
                                 check=True, capture_output=True, text=True).stdout
        self.assertEqual(check["tool"], {"name": "Emacs", "version": version})
        self.assertNotIn("emacs_version", check)
        self.assertIn(f"Emacs {version}", result.stderr)

    def test_leak_rule_is_not_measured_for_ert_suites(self) -> None:
        result, check = self.assert_outcome("pass")
        self.assertIn("not measured: 1 (no test leaks reader)", result.stderr)
        self.assertEqual(report_rows(check, "measurement", "missing_readers"), [
            {"language": "lisp", "driver": "test leaks", "paths": []},
        ])

    def test_an_assertion_free_passing_test_fails_but_a_helper_assertion_passes(self) -> None:
        self.add_file("tests/suite.el", "(require 'ert)\n"
                      "(defun assertion-helper () (should t))\n"
                      "(ert-deftest assertion-free () t)\n"
                      "(ert-deftest via-helper () (assertion-helper))\n"
                      "(ert-run-tests-batch-and-exit t)\n")
        _result, check = self.assert_outcome(
            "fail", "test executed no assertion: assertion-free"
        )
        self.assertEqual(
            [finding["subject"] for finding in report_rows(check, "findings")],
            ["assertion-free"],
        )
        outcomes = {row["id"]: row["outcome"] for row in report_rows(check, "test_results")}
        self.assertEqual(outcomes["via-helper"], "ert-test-passed")
        self.assertEqual(outcomes["assertion-free"], "ert-test-passed")

    def test_evidence_document_reaches_a_dependent_check(self) -> None:
        self.write_config(config() + '''
[checks.consumer]
adapter = "evidence_consumer"
requires = "legacy-tests"
''')
        descriptor = replace(
            STUB_ADAPTER, name="evidence_consumer", keys=("requires",), parse=_evidence_consumer_parse,
            run=_evidence_consumer_run, requires_adapter="tests",
        )
        with mock.patch.dict(adapters.ADAPTERS, {"evidence_consumer": descriptor}):
            result = self.run_qg("check", "--json")
        document = self.parse_json(result)
        self.assertEqual(result.returncode, 0, output(result))
        measured = self.check_by_id(document, "legacy-tests")
        evidence = report_value(self.check_by_id(document, "consumer"), "measurement", "evidence")
        self.assertEqual(report_value(evidence, "selected"), 2)
        self.assertTrue(report_value(evidence, "definitions"))
        self.assertEqual(report_value(evidence, "definitions"), measured["definitions"])
        self.assertEqual(report_value(evidence, "emacs_version"), report_value(measured, "tool", "version"))

    def test_a_temporary_file_left_by_the_suite_fails(self) -> None:
        self.add_file("tests/suite.el", "(require 'ert)\n"
                      "(ert-deftest temporary ()\n"
                      "  (let ((path (make-temp-file \"qg-left-\")))\n"
                      "    (should (file-exists-p path))))\n"
                      "(ert-run-tests-batch-and-exit t)\n")
        _result, check = self.assert_outcome(
            "fail", "1 entry (1 path) left in the suite's TMPDIR:", "qg-left-"
        )
        self.assertIn("qg-left-", report_text(check, "reason"))
        assert_temporary_finding(self, check, entry="qg-left-", run="legacy-tests")

    def test_a_temporary_file_removed_by_the_suite_passes(self) -> None:
        self.add_file("tests/suite.el", "(require 'ert)\n"
                      "(ert-deftest temporary ()\n"
                      "  (let ((path (make-temp-file \"qg-left-\")))\n"
                      "    (delete-file path)\n"
                      "    (should (not (file-exists-p path)))))\n"
                      "(ert-run-tests-batch-and-exit t)\n")
        _result, check = self.assert_outcome("pass")
        self.assertEqual(
            check["measurement"],
            {
                "tests": 1,
                "missing_readers": [
                    {"language": "lisp", "driver": "test leaks", "paths": []},
                ],
            },
        )

    def test_a_failing_suite_reports_only_its_failure_and_removes_leftovers(self) -> None:
        marker = self.base / "failed-suite-tmpdir"
        self.add_file("tests/suite.el", "(require 'ert)\n"
                      "(ert-deftest temporary ()\n"
                      "  (make-temp-file \"qg-left-\")\n"
                      f"  (with-temp-file {json.dumps(str(marker))} (insert (getenv \"TMPDIR\")))\n"
                      "  (ert-fail \"deliberate\"))\n"
                      "(ert-run-tests-batch-and-exit t)\n")
        _result, check = self.assert_outcome("fail", "deliberate")
        assert_suite_failure_only(
            self, check, marker, failure="deliberate", subject="temporary",
        )

    def test_a_failed_suite_removes_an_unreadable_tree_without_trying_to_list_it(self) -> None:
        self.add_file("tests/suite.el", "(require 'ert)\n"
                      "(ert-deftest temporary ()\n"
                      "  (set-file-modes (make-temp-file \"qg-left-\" t) #o000)\n"
                      "  (ert-fail \"deliberate\"))\n"
                      "(ert-run-tests-batch-and-exit t)\n")
        _, check = self.assert_outcome("fail", "deliberate")
        self.assertNotIn("TMPDIR", report_text(check, "reason"))

    def test_a_read_only_temporary_tree_fails_and_is_removed(self) -> None:
        marker = self.base / "read-only-tmpdir"
        self.add_file("tests/suite.el", "(require 'ert)\n"
                      "(ert-deftest temporary ()\n"
                      "  (let* ((directory (make-temp-file \"qg-read-only-\" t))\n"
                      "         (evidence (expand-file-name \"evidence\" directory)))\n"
                      "    (with-temp-file evidence (insert \"left\"))\n"
                      "    (should (file-directory-p directory))\n"
                      "    (set-file-modes evidence #o444)\n"
                      "    (set-file-modes directory #o555)\n"
                      f"    (with-temp-file {json.dumps(str(marker))} "
                      "(insert (getenv \"TMPDIR\")))))\n"
                      "(ert-run-tests-batch-and-exit t)\n")
        _result, check = self.assert_outcome(
            "fail",
            "1 entry (2 paths) left in the suite's TMPDIR: qg-read-only-",
            "(2 paths)",
        )
        assert_temporary_failure(self, check, marker)

    def test_an_unreadable_temporary_subtree_fails_closed_and_names_its_path(self) -> None:
        marker = self.base / "unreadable-tmpdir"
        self.add_file("tests/suite.el", "(require 'ert)\n"
                      "(ert-deftest unreadable ()\n"
                      f"  (with-temp-file {json.dumps(str(marker))} "
                      "(insert (getenv \"TMPDIR\")))\n"
                      "  (let ((directory (expand-file-name \"unreadable\" "
                      "(getenv \"TMPDIR\"))))\n"
                      "    (make-directory directory)\n"
                      "    (should (file-directory-p directory))\n"
                      "    (set-file-modes directory #o000)))\n"
                      "(ert-run-tests-batch-and-exit t)\n")
        result, document = self.run_json()
        assert_temporary_listing_error(self, result, document, marker)

    def test_the_suite_receives_the_gate_temporary_directory(self) -> None:
        caller = long_temporary_directory(self)
        marker = self.base / "suite-tmpdir"
        self.add_file("tests/suite.el", "(require 'ert)\n"
                      "(ert-deftest temporary ()\n"
                      f"  (with-temp-file {json.dumps(str(marker))} "
                      "(insert (getenv \"TMPDIR\")))\n"
                      "  (should (file-directory-p (getenv \"TMPDIR\"))))\n"
                      "(ert-run-tests-batch-and-exit t)\n")
        caller_env = self.default_tool_env()
        caller_env["TMPDIR"] = str(caller)
        result, document = self.run_json(env=caller_env)
        self.assertEqual(result.returncode, 0, output(result))
        assert_gate_temporary_directory(self, marker, caller)

    def test_redefined_symbols_keep_each_definition_and_position(self) -> None:
        self.add_file("src/core.el", "(defun redefined () (+ 0 1))\n(defun redefined () (+ 1 1))\n")
        self.add_file("tests/suite.el", "(require 'ert)\n"
                      "(ert-deftest redefinition () (should (= (redefined) 2)))\n"
                      "(ert-run-tests-batch-and-exit t)\n")
        _result, check = self.assert_outcome("pass")
        definitions = sorted(
            report_rows(check, "definitions"), key=lambda item: report_field(item, int, "position")
        )
        self.assertEqual([item["symbol"] for item in definitions], ["redefined", "redefined"])
        self.assertLess(
            report_field(definitions[0], int, "position"), report_field(definitions[1], int, "position")
        )
        self.assertEqual(definitions[0]["reached"], 0)
        self.assertGreater(report_field(definitions[1], int, "reached"), 0)

    def test_failure_names_test_and_ert_condition(self) -> None:
        self.add_file("tests/suite.el", "(require 'ert)\n(ert-deftest broken () (should (= 1 2)))\n"
                      "(ert-run-tests-batch-and-exit t)\n")
        _result, check = self.assert_outcome("fail", "broken", "ert-test-failed", "(= 1 2)")
        tail = report_text(check, "diagnostics", "output_tail")
        self.assertIn("broken", tail)
        self.assertIn("(= 1 2)", tail)


    def test_ert_quit_is_reported_even_when_native_counts_exclude_it(self) -> None:
        for spec, expected, reason in (
            ("", False, "(quit)"),
            (":expected-result '(satisfies ert-test-quit-p) ", True, "did not complete all selected tests"),
        ):
            with self.subTest(expected=expected):
                self.add_file("tests/suite.el", "(require 'ert)\n"
                              f"(ert-deftest quitting () {spec}(signal 'quit nil))\n"
                              "(ert-run-tests-batch-and-exit t)\n")
                _result, check = self.assert_outcome("fail", reason)
                subjects = [finding["subject"] for finding in report_rows(check, "findings")]
                self.assertEqual(subjects, [] if expected else ["quitting"])
                row, = report_rows(check, "test_results")
                self.assertEqual(row["outcome"], "ert-test-quit")
                self.assertEqual(row["expected"], expected)
                self.assertGreaterEqual(report_field(row, float, "duration_seconds"), 0)

    def test_emacs_signal_preserves_execution_diagnostics(self) -> None:
        self.add_file("tests/suite.el", "(require 'ert)\n"
                      "(ert-deftest interrupted () (signal-process (emacs-pid) 'SIGKILL))\n"
                      "(ert-run-tests-batch-and-exit t)\n")
        _result, check = self.assert_outcome("fail", "command terminated by signal 9")
        self.assertEqual(check["execution"], "signal")
        self.assertEqual(report_value(check, "diagnostics", "signal"), 9)
        self.assertNotIn("test_results", check)
        self.assertIn("running test: interrupted", report_text(check, "reason"))
        running, = report_rows(check, "running_tests")
        self.assertEqual(running["id"], "interrupted")
        self.assertGreaterEqual(report_field(running, float, "duration_seconds"), 0)

    def test_no_tests_and_all_skipped_fail(self) -> None:
        suites = [
            ("(ert-run-tests-batch-and-exit \"no-such-test\")", 0),
            ("(ert-deftest skip-one () (ert-skip \"fixture\"))\n"
             "(ert-run-tests-batch-and-exit t)", 1),
        ]
        for suite, total in suites:
            with self.subTest(total=total):
                self.add_file("tests/suite.el", "(require 'ert)\n" + suite + "\n")
                _, check = self.assert_outcome("fail")
                self.assertEqual(report_text(check, "reason"),
                                 f"no test executed: {total} ran, {total} skipped; zero tests is not a pass")

    def test_unexpected_results_carry_their_failure_outcomes(self) -> None:
        suite = (
            "(require 'ert)\n"
            "(ert-deftest broken () (should (= 1 2)))\n"
            "(ert-deftest unexpected-pass () :expected-result :failed (should t))\n"
            "(ert-run-tests-batch-and-exit t)\n"
        )
        self.add_file("tests/suite.el", suite)
        _result, check = self.assert_outcome("fail", "broken", "unexpected-pass")
        outcomes = {row["id"]: row for row in report_rows(check, "test_results")}
        by_subject = {row["subject"]: row for row in report_rows(check, "findings")}
        self.assertEqual(sorted(by_subject), ["broken", "unexpected-pass"])
        for subject, finding in by_subject.items():
            with self.subTest(subject=subject):
                fields = ("value", "threshold", "blocking", "location", "locations")
                kept = {key: finding[key] for key in fields}
                self.assertEqual(kept, {
                    "value": 1, "threshold": 0, "blocking": True,
                    "location": "tests/suite.el", "locations": None,
                })
                evidence = report_object(finding, "measurement")
                self.assertEqual(evidence["outcome"], outcomes[subject]["outcome"])
                self.assertEqual(evidence["failure"], outcomes[subject]["condition"])
        self.assertIn("(= 1 2)", str(report_object(by_subject["broken"], "measurement")["failure"]))

    def test_expected_failures_and_unexpected_passes_follow_ert(self) -> None:
        self.add_file("tests/suite.el", "(require 'ert)\n"
                      "(ert-deftest expected () :expected-result :failed (should nil))\n"
                      "(ert-deftest passing () (should t))\n"
                      "(ert-deftest skipped () (ert-skip \"fixture\"))\n"
                      "(ert-run-tests-batch-and-exit t)\n")
        _result, check = self.assert_outcome("pass")
        self.assertEqual(
            check["measurement"],
            {
                "tests": 2,
                "missing_readers": [
                    {"language": "lisp", "driver": "test leaks", "paths": []},
                ],
            },
        )
        self.add_file("tests/suite.el", "(require 'ert)\n"
                      "(ert-deftest surprising () :expected-result :failed (should t))\n"
                      "(ert-run-tests-batch-and-exit t)\n")
        self.assert_outcome("fail", "surprising", "PASSED")

    def test_suite_contract_is_exactly_one_batch_call(self) -> None:
        for suite, message in (("(message \"no tests\")", "called 0 times"),
                               (SUITE + "(ert-run-tests-batch-and-exit t)", "more than once")):
            with self.subTest(message=message):
                self.add_file("tests/suite.el", suite)
                self.assert_outcome("fail", "suite", message)

    def test_module_and_suite_load_errors_name_the_file(self) -> None:
        self.add_file("src/core.el", '(error "bad module")\n')
        self.assert_outcome("fail", "src/core.el", "bad module")
        self.add_file("src/core.el", MODULE)
        self.add_file("tests/suite.el", '(error "bad suite")\n')
        self.assert_outcome("fail", "tests/suite.el", "bad suite")

    def test_missing_emacs_is_unsupported(self) -> None:
        for program in ("git", "python3"):
            executable = shutil.which(program)
            assert executable is not None
            (self.base / program).symlink_to(executable)
        with caller_environment(self.env({"PATH": str(self.base)})):
            self.assert_outcome("unsupported", "No such file or directory: 'emacs'", "expected")

    def emacs_wrapper(self) -> Path:
        wrapper = self.base / "emacs"
        if not wrapper.exists():
            self.enterContext(caller_environment(self.env({"PATH": search_path(self.base)})))
        return wrapper

    def version_probe(self, version: str) -> tuple[Path, Path]:
        wrapper = self.emacs_wrapper()
        log = self.base / "emacs-calls"
        log.unlink(missing_ok=True)
        wrapper.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> ' + shlex.quote(str(log)) + '\n'
                           'case "$*" in\n'
                           '  "-Q --batch --eval (princ emacs-version)") printf "%s" '
                           + shlex.quote(version) + ';;\n'
                           '  *) echo "unexpected suite or measurement command" >&2; exit 99;;\n'
                           'esac\n', encoding="utf-8")
        wrapper.chmod(0o755)
        text = config()
        text += '''
[checks.crap]
adapter = "crap"
lisp = {}
'''
        text += """
[checks.lint]
adapter = "lint"
"""
        self.write_config(text)
        return wrapper, log

    def test_old_emacs_is_refused_by_every_elisp_check_before_any_suite(self) -> None:
        _wrapper, log = self.version_probe("29.3")
        result, document = self.run_json("--only", "legacy-tests", "crap", "lint")
        self.assertEqual(result.returncode, 1, output(result))
        reason = "found Emacs 29.3; minimum required is Emacs 30.1"
        expected = {
            "legacy-tests": ("unsupported", reason),
            "crap": ("unsupported", "coverage unreliable: legacy-tests did not pass"),
            "lint": ("fail", f"Emacs for src/core.el, tests/suite.el: {reason}"),
        }
        for name, refusal in expected.items():
            with self.subTest(check=name):
                check = self.check_by_id(document, name)
                self.assertEqual((check["outcome"], report_text(check, "reason")), refusal, output(result))
        self.assertEqual(log.read_text().splitlines(),
                         ["-Q --batch --eval (princ emacs-version)"])

    def test_oversized_emacs_versions_are_refused_by_every_elisp_check(self) -> None:
        """Exercise the integer limit, component bound and total text bound separately."""
        for version in ("999999999" * 5000 + ".1", "1234567890.1", "1." * 64 + "1", "garbage"):
            with self.subTest(version=version[:32]):
                _wrapper, log = self.version_probe(version)
                result, document = self.run_json("--only", "legacy-tests", "crap", "lint")
                self.assertEqual(result.returncode, 1, output(result))
                self.assertNotIn("Traceback", result.stderr)
                self.assert_crap_names_the_refused_suite(document, result)
                for name in ("legacy-tests", "lint"):
                    with self.subTest(check=name):
                        check = self.check_by_id(document, name)
                        outcome = "fail" if name == "lint" else "unsupported"
                        self.assertEqual(check["outcome"], outcome, output(result))
                        reason = report_text(check, "reason")
                        self.assertIn("'emacs'", reason)
                        shown = version[:128] + ("..." if len(version) > 128 else "")
                        self.assertIn(repr(shown), reason)
                        self.assertLess(len(reason), len("emacs") + 288)
                self.assertEqual(log.read_text().splitlines(),
                                 ["-Q --batch --eval (princ emacs-version)"])

    def assert_crap_names_the_refused_suite(
        self, document: dict[str, object], result: subprocess.CompletedProcess[str],
    ) -> None:
        check = self.check_by_id(document, "crap")
        self.assertEqual(
            (check["outcome"], check["reason"]),
            ("unsupported", "coverage unreliable: legacy-tests did not pass"), output(result),
        )

    def assert_probe_refused(self, log: Path, shown: str,
                            *, truncated: bool = False, exit_code: int = 0) -> None:
        result, document = self.run_json("--only", "legacy-tests", "crap", "lint")
        self.assertEqual(log.read_text().splitlines(),
                         ["-Q --batch --eval (princ emacs-version)"])
        self.assertEqual(result.returncode, 1, output(result))
        self.assert_crap_names_the_refused_suite(document, result)
        for name in ("legacy-tests", "lint"):
            check = self.check_by_id(document, name)
            reason = report_text(check, "reason")
            with self.subTest(check=name):
                self.assertIn(shown, reason)
                outcome = "fail" if name == "lint" else "unsupported"
                self.assertEqual(check["outcome"], outcome, output(result))
                self.assertIn("'emacs'", reason)
                self.assertLess(len(reason), len("emacs") + 288)
                if name == "lint":
                    self.assertIn("Emacs for src/core.el", reason)
                else:
                    self.assertEqual(report_value(check, "diagnostics", "output_truncated"), truncated)
                    self.assertEqual(report_value(check, "diagnostics", "exit_code"), exit_code)

    def test_truncated_emacs_version_is_unsupported_before_any_measurement(self) -> None:
        """Isolate the truncation flag with a captured prefix that fits the version bound."""
        version = "30.1" + " " * (1024 * 1024) + "suffix"
        pipes = gate_runner._Pipes

        def limited_capture(
            process: subprocess.Popen[bytes], limit: int | None, tail: bytearray, *, desired: int | None,
        ) -> gate_runner._Pipes:
            effective = limit if desired is None or limit is None else desired
            return pipes(process, effective, tail)

        long_workspace = self.base / ("w" * 128)
        long_workspace.mkdir()
        self.repo.rename(long_workspace / "repo")
        self.repo = long_workspace / "repo"
        for capture_limit in (None, 128):
            with self.subTest(capture_limit=capture_limit):
                _wrapper, log = self.version_probe(version)
                shown = version[:128] + ("..." if capture_limit is None else "")
                limited = partial(limited_capture, desired=capture_limit)
                with mock.patch.object(gate_runner, "_Pipes", side_effect=limited):
                    self.assert_probe_refused(log, repr(shown), truncated=True)

    def test_emacs_version_size_is_bounded_before_stripping_whitespace(self) -> None:
        for version in ("30.1" + " " * 125, " " * 125 + "30.1"):
            with self.subTest(version=version):
                _wrapper, log = self.version_probe(version)
                self.assert_probe_refused(log, repr(version[:128] + "..."))

    def test_failed_emacs_version_probe_has_a_bounded_reason_for_every_check(self) -> None:
        wrapper, log = self.version_probe("9" * 45000)
        text = wrapper.read_text(encoding="utf-8")
        wrapper.write_text(text.replace(";;", "; exit 7;;", 1), encoding="utf-8")
        self.assert_probe_refused(
            log, "9" * 128 + "...", truncated=True, exit_code=7
        )

    def test_invalid_emacs_version_probe_is_unsupported(self) -> None:
        wrapper = self.emacs_wrapper()
        for command in ("printf garbage", "exit 7", "exit 0"):
            with self.subTest(command=command):
                wrapper.write_text(f"#!/bin/sh\n{command}\n", encoding="utf-8")
                wrapper.chmod(0o755)
                self.assert_outcome("unsupported", "expected", "got", "version")

    def test_emacs_version_probe_has_the_check_budget(self) -> None:
        marker = self.base / "emacs-started"
        wrapper = self.emacs_wrapper()
        wrapper.write_text(
            f"#!/bin/sh\ntouch {shlex.quote(str(marker))}\nexec sleep 20\n", encoding="utf-8"
        )
        wrapper.chmod(0o755)
        self.write_config(config(
            'budget_seconds = 1\n'
            'reasons.budget_seconds = "exercise timeout during startup"'
        ))
        with DrivenClock((marker.exists, 1.0)).driving():
            _result, check = self.assert_outcome("fail", "version", "budget")
        self.assertEqual(check["execution"], "budget")

    def test_emacs_minimum_compares_numeric_versions(self) -> None:
        assert self.emacs is not None
        wrapper = self.emacs_wrapper()
        for version, outcome in (("30.0", "unsupported"), ("30.1", "pass"),
                                 ("30.10", "pass"), ("31.0", "pass")):
            with self.subTest(version=version):
                wrapper.write_text('#!/bin/sh\nif [ "$4" = "(princ emacs-version)" ]; then\n'
                                   f'  printf "{version}"\nelse\n  exec {shlex.quote(self.emacs)} -Q --batch '
                                   f"--eval '(setq emacs-version {json.dumps(version)})' \"$@\"\nfi\n",
                                   encoding="utf-8")
                wrapper.chmod(0o755)
                self.assert_outcome(outcome)

    def report_version(self, version: object, *, exit_code: int = 0) -> None:
        assert self.emacs is not None
        wrapper = self.emacs_wrapper()
        wrapper.write_text('#!/bin/sh\nif [ "$4" = "(princ emacs-version)" ]; then\n'
                           '  printf "30.1"\n  exit 0\nfi\n'
                           f'{shlex.quote(self.emacs)} "$@"\nexit {exit_code}\n', encoding="utf-8")
        wrapper.chmod(0o755)
        document = {"emacs_version": version, "selected": 1, "passed": 1, "failed": 0,
                    "skipped": 0, "selected_ids": ["passing"],
                    "test_results": [PASSING_RESULT], "definitions": []}
        encoded = json.dumps(json.dumps(document))
        self.add_file("tests/suite.el", SUITE + f"(defun json-encode (_object) {encoded})\n")

    def test_report_version_must_equal_preflight_before_use(self) -> None:
        for version in REPORT_VERSION_MISMATCHES:
            with self.subTest(version=str(version)[:32]):
                with self.assertRaises(ValueError) as raised:
                    collector.validate_report_version({"emacs_version": version}, "30.1")
                assert_report_version_mismatch(self, str(raised.exception), version)

        self.use_workers(1)
        for version, exit_code in (("29.3", 0), ("29.3", 7), ("9" * 45000, 0)):
            with self.subTest(version=version[:32], exit_code=exit_code):
                self.report_version(version, exit_code=exit_code)
                result, check = self.assert_outcome("fail")
                reason = report_text(check, "reason")
                self.assertIn("expected Emacs version 30.1 from preflight", reason)
                assert_report_version_mismatch(self, reason, version)
                self.assertLess(len(result.stderr), 2 * TAIL_LIMIT)
                self.assertNotIn("9" * (TAIL_LIMIT + 1), result.stderr)
                self.assertNotIn("tool", check)

    def test_report_matching_preflight_is_accepted(self) -> None:
        self.use_workers(1)
        self.report_version("30.1")
        _result, check = self.assert_outcome("pass")
        self.assertEqual(check["tool"], {"name": "Emacs", "version": "30.1"})

    def test_result_row_requires_each_boundary_key(self) -> None:
        for key in ("worker_pid", "started_at", "ended_at"):
            with self.subTest(key=key):
                row: dict[str, object] = dict(PASSING_RESULT)
                del row[key]
                with self.assertRaisesRegex(ValueError, rf"ERT selection position 0 \('passing'\).*{key}"):
                    collector._validate_result(row, 0, "passing")

    def test_invalid_boundary_is_reported_as_a_malformed_ert_result(self) -> None:
        self.use_workers(1)
        document = {
            "emacs_version": "30.1", "selected": 1, "passed": 1, "failed": 0,
            "skipped": 0, "selected_ids": ["passing"],
            "test_results": [dict(PASSING_RESULT, started_at=-1)], "definitions": [],
        }
        encoded = json.dumps(json.dumps(document))
        self.report_version("30.1")
        self.add_file("tests/suite.el", SUITE + f"(defun json-encode (_object) {encoded})\n")
        self.assert_outcome(
            "fail", "result.json: expected a valid result",
            "ERT selection position 0 ('passing'): started_at: expected a finite time >= 0, got -1",
        )

    def test_kill_emacs_and_malformed_result_are_unsupported(self) -> None:
        for suite in ("(require 'ert)\n(ert-deftest die () (kill-emacs 0))\n"
                      "(ert-run-tests-batch-and-exit t)\n",
                      SUITE + '(defun json-encode (_object) "broken json")\n'):
            with self.subTest(suite=suite):
                self.add_file("tests/suite.el", suite)
                self.assert_outcome("fail", "expected", "got")

    def test_invalid_json_measurements_are_unsupported(self) -> None:
        valid: collector._ErtReport = {"emacs_version": "30.1", "selected": 1, "passed": 1, "failed": 0,
                 "skipped": 0, "selected_ids": ["passing"],
                 "test_results": [PASSING_RESULT], "definitions": []}
        documents = [
            {"missing": "keys"},
            {"error": 1},
            {**valid, "selected": True},
            {**valid, "passed": 0},
            {**valid, "selected_ids": ["different"]},
            {**valid, "test_results": []},
            {**valid, "test_results": "bad"},
            {**valid, "test_results": [{**valid["test_results"][0], "duration_seconds": -1}]},
            {**valid, "test_results": valid["test_results"] * 2},
            {**valid, "selected": 2, "passed": 2, "selected_ids": ["passing", "passing"],
             "test_results": [valid["test_results"][0], {**valid["test_results"][0], "position": 1}]},
            {**valid, "definitions": ["bad"]},
            {**valid, "definitions": [{"symbol": None, "file": "src/core.el", "position": 1,
                                        "stop_points": 1, "reached": 0, "visits": [0],
                                        "entered": False}]},
            {**valid, "definitions": [{"symbol": "x", "file": "../outside.el", "position": 1,
                                        "stop_points": 1, "reached": 0, "visits": [0],
                                        "entered": False}]},
            {**valid, "definitions": [{"symbol": "x", "file": "src/core.el", "position": 0,
                                        "stop_points": 1, "reached": 0, "visits": [0],
                                        "entered": False}]},
            {**valid, "definitions": [{"symbol": "x", "file": "src/core.el", "position": 1,
                                        "stop_points": 1, "reached": 2, "visits": [1],
                                        "entered": True}]},
            {**valid, "definitions": [{"symbol": "x", "file": "tests/suite.el", "position": 1,
                                        "stop_points": 1, "reached": 1, "visits": [1],
                                        "entered": True}]},
        ]
        selection = collector._ShardSelection(selected=["src/core.el"])
        for document in documents:
            with self.subTest(document=document):
                with self.assertRaises(ValueError):
                    collector._validate_document(document, selection=selection)

        with self.assertRaises(ValueError) as raised:
            collector.validate_report_version({**valid, "emacs_version": ""}, "30.1")
        assert_report_version_mismatch(self, str(raised.exception), "")

        for document in ([], {"error": ""}):
            with self.subTest(document=document):
                encoded = json.dumps(json.dumps(document))
                self.add_file("tests/suite.el", SUITE + f"(defun json-encode (_object) {encoded})\n")
                _result, check = self.assert_outcome("fail", "result.json", "expected", "got")
                self.assertNotIn("test_results", check)
                self.assertEqual(report_value(check, "diagnostics", "exit_code"), 0)

    def test_ert_receipt_validates_and_retains_cpu_seconds(self) -> None:
        row = {**PASSING_RESULT, "cpu_seconds": 0.25}
        assert collector._validate_result(row, 0, "passing")
        self.assertEqual(collector._ert_record(row).cpu_seconds, 0.25)
        with self.assertRaisesRegex(ValueError, "invalid CPU time"):
            collector._validate_result({**row, "cpu_seconds": -1}, 0, "passing")

    def test_duplicate_test_count_is_unsupported(self) -> None:
        report = ('{"emacs_version":"30.1","selected":1,"passed":1,"failed":1,"failed":0,'
                  '"skipped":0,"selected_ids":[],"test_results":[],"definitions":[]}')
        self.report_version("30.1")
        self.add_file("tests/suite.el", SUITE + f"(defun json-encode (_object) {json.dumps(report)})\n")
        _result, check = self.assert_outcome("fail", "JSON result document", "duplicate name 'failed'")

    def test_budget_kills_emacs_and_its_process_group(self) -> None:
        marker = self.base / "emacs-pid"
        child_marker = self.base / "child-pid"
        self.add_file("tests/suite.el", "(require 'ert)\n"
                      f'(with-temp-file {json.dumps(str(marker))} (insert (number-to-string (emacs-pid))))\n'
                      f'(let ((p (start-process "qg-child" nil "sleep" "20"))) '
                      f'(with-temp-file {json.dumps(str(child_marker))} '
                      '(insert (number-to-string (process-id p)))))\n'
                      "(ert-deftest slow () (sleep-for 20))\n"
                      "(ert-run-tests-batch-and-exit t)\n")
        self.write_config(config(
            'budget_seconds = 1\nreasons.budget_seconds = "exercise the suite timeout"'
        ))
        with DrivenClock((lambda: written(child_marker), 1.0)).driving():
            _result, check = self.assert_outcome("fail", "budget")
        self.assertEqual(check["execution"], "budget")
        pid = int(marker.read_text(encoding="utf-8"))
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)
        child_pid = int(child_marker.read_text(encoding="utf-8"))
        status = Path(f"/proc/{child_pid}/stat")
        if status.exists():
            self.assertEqual(status.read_text(encoding="utf-8").split()[2], "Z")

    def test_instrumented_suite_is_configuration_error(self) -> None:
        suite, alias = self.repo / "tests/suite.el", self.repo / "src/alias.el"
        for hard_link in (False, True):
            with self.subTest(hard_link=hard_link):
                if hard_link:
                    alias.unlink()
                    suite.unlink()
                    os.link(self.repo / "src/core.el", suite)
                else:
                    alias.symlink_to("../tests/suite.el")
                result, document = self.run_json()
                self.assertEqual(result.returncode, 2, output(result))
                self.assertEqual(document["decision"], "error")
                self.assertIn("legacy-tests", result.stderr)
                self.assertIn("tests/suite.el", result.stderr)

    def test_empty_class_still_runs_the_suite(self) -> None:
        (self.repo / "src/core.el").unlink()
        self.add_file("tests/suite.el", "(require 'ert)\n(ert-deftest only () (should t))\n"
                      "(ert-run-tests-batch-and-exit t)\n")
        _result, check = self.assert_outcome("pass")
        self.assertEqual(
            check["measurement"],
            {
                "tests": 1,
                "missing_readers": [
                    {"language": "lisp", "driver": "test leaks", "paths": []},
                ],
            },
        )
        self.assertEqual(report_rows(check, "definitions"), [])

    def test_load_path_and_load_file_context(self) -> None:
        self.add_file("tests/lib/dependency.el", "(defun dependency-function () t)\n(provide 'dependency)\n")
        self.add_file("src/core.el", '(require \'dependency)\n'
                      '(unless (equal (file-name-nondirectory load-file-name) "core.el") '
                      '(error "bad load context"))\n' + MODULE)
        self.assert_outcome("fail", "src/core.el", "dependency")
        self.write_config(config('load_path = ["tests/lib"]'))
        _result, check = self.assert_outcome("pass")
        self.assertNotIn(
            "dependency-function", [item["symbol"] for item in report_rows(check, "definitions")]
        )

    def test_load_path_order_and_quoted_file_names(self) -> None:
        (self.repo / "src/core.el").unlink()
        self.add_file('src/module "one".el', "(require 'choice)\n(defun chosen () (choice))\n")
        self.add_file("tests/lib first/choice.el", "(defun choice () 'first)\n(provide 'choice)\n")
        self.add_file("tests/lib second/choice.el", "(defun choice () 'second)\n(provide 'choice)\n")
        self.add_file('tests/suite "one".el', "(require 'ert)\n"
                      "(ert-deftest choice-test () (should (eq (chosen) 'first)))\n"
                      "(ert-run-tests-batch-and-exit t)\n")
        text = config('load_path = ["tests/lib first", "tests/lib second"]')
        text = text.replace('suite = "tests/suite.el"', 'suite = ' + json.dumps('tests/suite "one".el'))
        self.write_config(text)
        _result, check = self.assert_outcome("pass")
        self.assertEqual(report_rows(check, "definitions")[0]["file"], 'src/module "one".el')

    def verify_ert(self, *, suite: str = "tests/suite.el") -> _ErtRun:
        text = config().replace(
            'suite = "tests/suite.el"', f'suite = "{suite}"',
        )
        text += '\n[checks.verification]\nadapter = "verification"\n'
        self.write_config(text)
        result, document = self.run_json()
        return result, self.check_by_id(document, "verification")

    def verify_unrun(self, *names: str) -> _ErtRun:
        """Verify a runner that loads only the suite, with one ERT file per name beside it."""
        self.add_file(
            "tests/runner.el",
            '(load (expand-file-name "suite.el" (file-name-directory load-file-name)) nil t)\n',
        )
        for name in names:
            self.add_file(
                f"tests/{name}.el", f"(require 'ert)\n(ert-deftest {name} () (should t))\n",
            )
        return self.verify_ert(suite="tests/runner.el")

    def test_verification_consumes_ert_counts_and_test_files(self) -> None:
        result, check = self.verify_ert()
        self.assertEqual((result.returncode, check["outcome"]), (0, "pass"), output(result))
        self.assertEqual(
            _finding_values(check),
            [*_unsuppressed("src/core.el", "tests/suite.el"), ("tests:legacy-tests:skipped", 0)],
        )
        self.assertNotIn("not measured (no test source)", result.stderr)
        self.assertNotIn("test source", json.dumps(check.get("measurement")))

    def test_verification_counts_lisp_suppressions_by_their_scope(self) -> None:
        self.add_file("src/quiet.el", (
            ";;; quiet.el --- fixture -*- lexical-binding: t; no-byte-compile: t -*-\n"
            "(defun quiet (value)\n"
            "  ;; checkdoc-params: (value)\n"
            "  \"Mention with-no-warnings and byte-compile-warnings: in text.\"\n"
            "  (with-suppressed-warnings ((obsolete old)) (old value))\n"
            "  '(with-no-warnings value))\n"
            ";; Local Variables:\n;; byte-compile-warnings: (not obsolete)\n;; End:\n"
        ))
        result, check = self.verify_ert()
        self.assertEqual((result.returncode, check["outcome"]), (1, "fail"), output(result))
        self.assertEqual({
            row["subject"]: (row["value"], row["location"]) for row in report_rows(check, "findings")
            if row["value"]
        }, {
            "exclusions:src/quiet.el:noqa": (2, "src/quiet.el:3"),
            "exclusions:src/quiet.el:file-suppression": (2, "src/quiet.el:1 (no-byte-compile)"),
            "exclusions:src/quiet.el:suppression": (4, "src/quiet.el:3 (checkdoc-params)"),
            "exclusions:src/quiet.el:suppression-blanket": (1, "src/quiet.el:1 (no-byte-compile)"),
        })

    def test_verification_reports_unrun_test_flagged_ert_files(self) -> None:
        result, check = self.verify_unrun("missed")
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(_finding_values(check), [
            *_unsuppressed("src/core.el", "tests/missed.el", "tests/runner.el", "tests/suite.el"),
            ("tests:legacy-tests:not-run:tests/missed.el", 1),
            ("tests:legacy-tests:skipped", 0),
        ])
        self.assertNotIn("no suite file", result.stderr)

    def test_verification_does_not_flag_a_suite_runner_loaded_support_file(self) -> None:
        self.add_file(
            "tests/runner.el",
            "(defconst fixture-root (file-name-directory (or load-file-name buffer-file-name)))\n"
            '(load (expand-file-name "support.el" fixture-root) nil t)\n'
            '(load (expand-file-name "suite.el" fixture-root) nil t)\n',
        )
        self.add_file("tests/support.el", "(defvar fixture-support-marker t)\n")
        result, check = self.verify_ert(suite="tests/runner.el")
        self.assertEqual(check["outcome"], "pass", output(result))
        self.assertEqual(_finding_values(check), [
            *_unsuppressed("src/core.el", "tests/runner.el", "tests/suite.el", "tests/support.el"),
            ("tests:legacy-tests:skipped", 0),
        ])

    def test_lisp_suite_files_are_test_flagged_lisp_files(self) -> None:
        result, check = self.verify_unrun("one", "two")
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(_finding_values(check), [
            *_unsuppressed(
                "src/core.el", "tests/one.el", "tests/runner.el", "tests/suite.el", "tests/two.el",
            ),
            ("tests:legacy-tests:not-run:tests/one.el", 1),
            ("tests:legacy-tests:not-run:tests/two.el", 1),
            ("tests:legacy-tests:skipped", 0),
        ])

    def test_an_ert_test_classes_key_is_an_unknown_key(self) -> None:
        self.write_config(config('test_classes = ["suite"]'))
        result, document = self.run_json()
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(document["decision"], "error")
        self.assertIn("checks.legacy-tests.lisp.test_classes: unknown key", result.stderr)

    def test_ert_rows_name_the_defining_file_or_null(self) -> None:
        self.assertEqual(collector._ert_record(PASSING_RESULT).source, ("tests/suite.el", None))
        self.assertIsNone(collector._ert_record({**PASSING_RESULT, "file": None}).source)
        for value in ("", 1):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "invalid test file"):
                collector._validate_result({**PASSING_RESULT, "file": value}, 0, "passing")

    def test_verification_counts_skipped_ert_tests(self) -> None:
        self.add_file("tests/suite.el", "(require 'ert)\n"
                      "(ert-deftest passing () (should t))\n"
                      "(ert-deftest skipped () (ert-skip \"fixture\"))\n"
                      "(ert-run-tests-batch-and-exit t)\n")
        result, check = self.verify_ert()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(check["outcome"], "fail")
        self.assertEqual(
            _finding_values(check),
            [*_unsuppressed("src/core.el", "tests/suite.el"), ("tests:legacy-tests:skipped", 1)],
        )
        self.assertIn("tests:legacy-tests:skipped", result.stderr)
        self.assertIn("exceeds threshold 0", result.stderr)

    def test_invalid_suite_files_are_configuration_errors(self) -> None:
        os.mkfifo(self.repo / "tests/fifo.el")
        (self.repo / "outside.el").symlink_to(self.base / "outside-target.el")
        (self.base / "outside-target.el").write_text(SUITE, encoding="utf-8")
        (self.repo / "loop").symlink_to("loop")
        for path in ("tests/fifo.el", "outside.el", "loop"):
            with self.subTest(path=path):
                self.write_config(config().replace('suite = "tests/suite.el"', f'suite = "{path}"'))
                result, document = self.run_json()
                self.assertEqual(result.returncode, 2, output(result))
                self.assertEqual(document["decision"], "error")
                self.assertIn("checks.legacy-tests.lisp.suite", result.stderr)
                self.assertIn("expected", result.stderr)
                self.assertIn("got", result.stderr)

    def test_measuring_an_identical_helper_keeps_the_stage_separate(self) -> None:
        """Measure and probe a copy of the driver that its suite loads, counts with and runs ERT beside."""
        helper = (GATE / "quality_gate/elisp/qg-elisp-child.el").read_text(encoding="utf-8")
        self.add_file("lib/qg-elisp-child.el", helper)
        self.add_file("tests/suite.el", "(require 'ert)\n(require 'qg-elisp-child)\n"
                      "(ert-deftest helper-counts ()\n"
                      "  (put 'sample 'edebug-freq-count (vector 0))\n"
                      "  (put 'sample 'qg-elisp-child-entry (list nil))\n"
                      "  (pcase-let ((`(,enter ,before ,_after) (qg-elisp-child--hooks)))\n"
                      "    (should (= (funcall enter 'sample nil (lambda () (funcall before 0))) 0)))\n"
                      "  (should (equal (get 'sample 'edebug-freq-count) [1])))\n"
                      "(ert-deftest helper-is-the-copy ()\n"
                      "  (should-not qg-elisp-child--shard)\n"
                      "  (should (string-suffix-p \"lib/qg-elisp-child.el\"\n"
                      "                           (symbol-file 'qg-elisp-child--hooks 'defun))))\n"
                      "(ert-deftest helper-beside-nested-ert ()\n"
                      "  (should (ert-test-passed-p (ert-run-test (make-ert-test :body #'ignore)))))\n"
                      "(ert-run-tests-batch-and-exit t)\n")
        self.write_config(config('load_path = ["lib"]'))
        self.use_workers(2)
        _result, check = self.assert_outcome("pass")
        entered = [str(row["symbol"]) for row in report_rows(check, "definitions") if row["entered"]]
        self.assertEqual(
            [name for name in entered if name.startswith("qg-elisp-")], ["qg-elisp-child--hooks"],
        )
        directory = self.base / "probe"
        directory.mkdir()
        names = ("helper-counts", "helper-is-the-copy", "helper-beside-nested-ert")
        replay = collector.probe_suite(
            self.repo, collector.ElispTestsSpec("tests/suite.el", ("lib",), 60), directory,
            dict.fromkeys(names, "tests/suite.el"),
        )
        self.assertEqual(replay.collection_errors, {})
        self.assertEqual(replay.outcomes, dict.fromkeys(names, "passed"))

    def test_children_load_the_tracked_driver_and_take_their_shard_as_arguments(self) -> None:
        written: list[Path] = []
        self.use_workers(2, edit_reports=lambda directory: written.extend(directory.rglob("*.el")))
        driver = json.dumps(str(GATE / "quality_gate/elisp/qg-elisp-child.el"))
        body = (
            f"(progn (should (equal (cadr (member \"-l\" command-line-args)) {driver})) "
            "(should (equal (seq-take (cadr (nth 5 (read (car (last command-line-args))))) 2) '(%d 2))))"
        )
        names = ["case-one", "case-two"]
        self.add_shard_suite(names, bodies={name: body % index for index, name in enumerate(names)})
        self.assert_outcome("pass")
        self.assertEqual(written, [])

    def test_elisp_tests_policy_refuses_the_emacs_key(self) -> None:
        self._assert_configuration_error(config('emacs = "emacs"'), "emacs")

    def _assert_configuration_error(self, text: str, *messages: str) -> None:
        self.write_config(text)
        result, document = self.run_json()
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(document["decision"], "error")
        self.assertIn("checks.legacy-tests", result.stderr)
        for message in messages:
            self.assertIn(message, result.stderr)

    def test_bad_configuration_names_check_key_and_expected_actual(self) -> None:
        cases = [
            (config("bogus = 1"), "bogus"),
            (config().replace('suite = "tests/suite.el"', ''), "suite"),
            (config().replace('suite = "tests/suite.el"', 'suite = 42'), "suite"),
            (config().replace('suite = "tests/suite.el"', 'suite = "missing.el"'), "suite"),
            (config().replace('suite = "tests/suite.el"', 'suite = "src"'), "suite"),
            (config().replace('suite = "tests/suite.el"', 'suite = "../outside.el"'), "suite"),
            (config('load_path = "lib"'), "load_path"),
            (config('load_path = [42]'), "load_path[0]"),
            (config('load_path = ["missing"]'), "load_path[0]"),
            (config('load_path = ["src/core.el"]'), "load_path[0]"),
            (config('load_path = ["../outside"]'), "load_path[0]"),
            (config('emacs = 1'), "emacs"),
            (config('emacs = ""'), "emacs"),
            (config('budget_seconds = "1"'), "budget_seconds"),
            (config('budget_seconds = 0'), "budget_seconds"),
        ]
        for text, key in cases:
            with self.subTest(key=key, text=text):
                self._assert_configuration_error(text, key, "expected", "got")


class ElispShardSupervisionTests(FixtureCase):
    """Run the shard command on stand-in workers that record their pid, then wait to be stopped."""

    def setUp(self) -> None:
        super().setUp()
        self.directory = self.base / "shards"
        self.temporary = self.base / "temporary"
        self.directory.mkdir()
        self.temporary.mkdir()

    def worker(self, index: int) -> list[str]:
        ready = self.directory / "workers.json"
        publish = f"mv {shlex.quote(f'{ready}.tmp')} {shlex.quote(str(ready))}; " if index == 0 else ""
        pid = shlex.quote(str(self.base / f"pid-{index}"))
        return ["sh", "-c", (
            f"echo $$ > {pid}.tmp; mv {pid}.tmp {pid}; echo 2 > {shlex.quote(f'{ready}.tmp')}; "
            f"{publish}exec sleep 30"
        )]

    def start(self, commands: list[list[str]]) -> subprocess.Popen[bytes]:
        script = str(Path(collector.__file__).with_name("elisp_shards.py"))
        request = json.dumps([str(self.directory), str(self.temporary), commands])
        stdin = self.base / "request.json"
        stdin.write_text(request, encoding="utf-8")
        with stdin.open("rb") as source, (self.base / "stderr").open("wb") as errors:
            process = subprocess.Popen(
                [*self.python_prefix(), script], stdin=source, stderr=errors, start_new_session=True,
                preexec_fn=interruptible,
            )
        self.addCleanup(self.stop_leftovers, process)
        return process

    def finish(self, process: subprocess.Popen[bytes]) -> tuple[int, str]:
        status = process.wait()
        return status, (self.base / "stderr").read_text(encoding="utf-8")

    def stop_leftovers(self, process: subprocess.Popen[bytes]) -> None:
        with process:
            self.assertIsNone(gate_runner._signal_group(process.pid, signal.SIGKILL))

    def worker_pid(self, process: subprocess.Popen[bytes], index: int) -> int:
        path = self.base / f"pid-{index}"
        wait_until(lambda: path.exists() or process.poll() is not None)
        return int(path.read_text(encoding="utf-8"))

    def assert_gone(self, pid: int) -> None:
        with self.assertRaises(ProcessLookupError, msg=f"worker {pid} outlived its supervisor"):
            os.kill(pid, 0)

    def test_interrupted_emacs_batch_stops_and_reaps_running_workers(self) -> None:
        process = self.start([self.worker(0), self.worker(1)])
        pids = [self.worker_pid(process, index) for index in range(2)]
        process.send_signal(signal.SIGINT)
        status, stderr = self.finish(process)
        self.assertEqual(status, -signal.SIGINT, stderr)
        self.assertIn("KeyboardInterrupt", stderr)
        for pid in pids:
            self.assert_gone(pid)

    def test_failed_emacs_worker_launch_stops_the_earlier_worker(self) -> None:
        process = self.start([self.worker(0), ["sh\0"]])
        pid = self.worker_pid(process, 0)
        status, stderr = self.finish(process)
        self.assertEqual(status, 1, stderr)
        self.assertIn("embedded null byte", stderr)
        self.assert_gone(pid)

    def test_invalid_shard_request_is_refused(self) -> None:
        script = str(Path(collector.__file__).with_name("elisp_shards.py"))
        requests = (
            ("{}", "invalid Elisp shard supervisor request"),
            (json.dumps([str(self.directory), str(self.temporary), [1]]),
             "invalid Elisp shard supervisor request"),
            (json.dumps([str(self.directory), str(self.temporary), [["sh", 1]]]),
             "invalid Elisp shard supervisor request"),
        )
        for request, message in requests:
            with self.subTest(message=message):
                stdin = self.base / "invalid-request.json"
                stdin.write_text(request + "\n", encoding="utf-8")
                with stdin.open("rb") as source:
                    result = subprocess.run(
                        [*self.python_prefix(), script], stdin=source, capture_output=True,
                    )
                self.assertEqual(result.returncode, 1, result.stderr.decode())
                self.assertIn(message, result.stderr.decode())
