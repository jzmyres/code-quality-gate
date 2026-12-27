"""Exercise the common suite judge with translated records."""
import contextlib
import io
import json
import os
import subprocess
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

from support import GATE, FixtureCase, fixture_context
from support_python_tests import tests_config

from quality_gate import adapters, elisp_tests, resources, runner, suites, test_results
from quality_gate.gate_result import CheckResult, CheckRun, CoverageEvidence
from quality_gate.json_input import JsonValue
from quality_gate.policy import CheckDef
from quality_gate.run_state import Failure, FailureKind
from quality_gate.runner import RunResult
from quality_gate.thresholds import FindingResult
from quality_gate.test_results import Outcome, TestRecord

__all__ = ()


class SuiteResultsTests(unittest.TestCase):
    def judge(self, records: list[TestRecord]) -> CheckResult:
        check = CheckDef(
            id="tests", adapter="tests", metric_version="test-count/1", evidence=("tests",),
            spec=elisp_tests.ElispTestsSpec("suite.el", (), 60), threshold=None,
        )
        child = RunResult(argv=(), execution="completed", returncode=0)
        read = test_results.SuiteRead(records=records, location="suite.el", leaks_measured=False)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return test_results._finish_suite(CheckRun(check, "check: tests"), child, read)

    def test_zero_and_all_skipped_use_the_same_rule(self) -> None:
        skipped = TestRecord("skipped", Outcome.SKIPPED, 0.1, None, "native-skip", 0, expected=True)
        for records, total in (([], 0), ([skipped], 1)):
            with self.subTest(total=total):
                result = self.judge(records)
                self.assertEqual(result.outcome, "fail")
                self.assertEqual(
                    result.reason,
                    f"no test executed: {total} ran, {total} skipped; zero tests is not a pass",
                )
                self.assertEqual(result.measurement, {"tests": 0})
                self.assertEqual((result.tests_ran, result.tests_skipped), (total, total))
                self.assertEqual(result.findings, [])

    def test_passed_test_without_assertions_fails_with_a_finding(self) -> None:
        record = TestRecord(
            "free", Outcome.PASSED, 0.1, None, "native-pass", 0, expected=True, assertions=0,
        )
        again = TestRecord(
            "free", Outcome.PASSED, 0.2, None, "native-pass", 1, expected=True, assertions=0,
        )
        result = self.judge([record, again])
        self.assertEqual(result.outcome, "fail")
        self.assertEqual(result.reason, "test executed no assertion: free")
        self.assertEqual(
            [(item.subject, item.measurement) for item in result.findings
             if isinstance(item, FindingResult)],
            [("free", {"failure": "test executed no assertion", "outcome": "native-pass", "assertions": 0})],
        )

    def test_passed_test_without_assertion_evidence_is_reported_unmeasured(self) -> None:
        record = TestRecord("passing", Outcome.PASSED, 0.1, None, "native-pass", 0, expected=True)
        result = self.judge([record])
        self.assertEqual(result.outcome, "pass")
        self.assertEqual(result.measurement, {"tests": 1})
        self.assertEqual(result.reader_gaps, (("lisp", "test assertions"), ("lisp", "test leaks")))

    def test_a_leaking_test_fails_with_the_leak_rule_and_its_changed_entries(self) -> None:
        record = TestRecord(
            "leaker", Outcome.FAILED, 0.1, "sys.path: added ['/leaked-path']", "leak", 0,
        )
        result = self.judge([record])
        self.assertEqual(result.outcome, "fail")
        (finding,) = result.findings
        assert isinstance(finding, FindingResult)
        self.assertEqual((finding.subject, finding.rule), ("leaker", "tests/leak"))
        self.assertEqual(finding.measurement, {
            "failure": "sys.path: added ['/leaked-path']", "outcome": "leak",
        })

    def test_python_leak_evidence_is_named_only_for_an_unmeasured_passing_suite(self) -> None:
        check = adapters.load_config(GATE).checks["tests"]
        passed = TestRecord("passing", Outcome.PASSED, 0.1, None, "passed", 0, assertions=1)
        failed = replace(
            passed, outcome=Outcome.FAILED, failure_text="failed", native_outcome="failed",
        )

        def gaps(driver: str, record: TestRecord | None) -> tuple[tuple[str, str], ...]:
            child = RunResult(
                argv=(), execution="completed",
                returncode=record is not None and record.outcome is not Outcome.PASSED,
            )
            read = test_results.SuiteRead(
                records=None if record is None else [record],
                location=driver,
                report=Path(f"{driver}-results.json"),
                summary=test_results.SuiteSummary(1, 0),
                leaks_measured=driver == "unittest" and record is not None,
            )
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                result = test_results._finish_suite(
                    CheckRun(check, "check: tests"), child, read,
                )
            return result.reader_gaps

        self.assertEqual(gaps("unittest", passed), ())
        self.assertEqual(gaps("pytest", passed), (("python", "test leaks"),))
        self.assertEqual(gaps("pytest", failed), ())
        self.assertEqual(gaps("unittest", None), (("python", "test assertions"), ("python", "test leaks")))

    def test_assertion_free_passing_test_keeps_an_existing_failure_reason(self) -> None:
        failing = TestRecord(
            "failing", Outcome.FAILED, 0.1, "assertion failed: 1 != 2", "ert-test-failed", 0,
            expected=False, assertions=1,
        )
        free = TestRecord(
            "free", Outcome.PASSED, 0.1, None, "native-pass", 1, expected=True, assertions=0,
        )
        result = self.judge([failing, free])
        self.assertEqual(result.outcome, "fail")
        self.assertEqual(result.reason, "unexpected test results: failing: assertion failed: 1 != 2")
        self.assertEqual(
            [item.subject for item in result.findings if isinstance(item, FindingResult)],
            ["failing", "free"],
        )

    def test_failed_test_finding_carries_its_failure_text(self) -> None:
        records = [
            TestRecord("failing", Outcome.FAILED, 0.1, "assertion failed: 1 != 2", "ert-test-failed", 0),
            TestRecord("failing", Outcome.ERRORED, 0.2, "later error", "ert-test-quit", 1),
            TestRecord("textless", Outcome.FAILED, 0.1, None, "ert-test-passed", 2),
        ]
        first, textless = self.judge(records).to_json()["findings"]
        self.assertEqual(first["measurement"], {
            "failure": "assertion failed: 1 != 2", "outcome": "ert-test-failed",
        })
        self.assertEqual(textless["measurement"], {"failure": None, "outcome": "ert-test-passed"})

    def test_failure_and_error_have_findings_and_native_rows(self) -> None:
        records = [
            TestRecord(
                "z-failure", Outcome.FAILED, 0.15, "assertion failed", "native-failure", 0, expected=False
            ),
            TestRecord("a-error", Outcome.ERRORED, 0.2, "interrupted", "native-error", 1, expected=False),
        ]
        result = self.judge(records)
        self.assertEqual(result.outcome, "fail")
        self.assertEqual(result.reason,
                         "unexpected test results: z-failure: assertion failed; a-error: interrupted")
        self.assertEqual(result.measurement, {"tests": 2})
        self.assertEqual(
            [(item.subject, item.value, item.location, item.blocking) for item in result.findings
             if isinstance(item, FindingResult)],
            [("a-error", 1, "suite.el", True), ("z-failure", 1, "suite.el", True)],
        )
        unmeasured = dict(worker_pid=None, started_at=None, ended_at=None, peak_rss_mib=None,
                          samples=0, memory_reason="test boundary unavailable")
        self.assertEqual(result.report_fields["test_results"], [
            {**unmeasured, "position": 0, "id": "z-failure", "outcome": "native-failure",
             "duration_seconds": 0.15, "expected": False, "condition": "assertion failed"},
            {**unmeasured, "position": 1, "id": "a-error", "outcome": "native-error", "duration_seconds": 0.2,
             "expected": False, "condition": "interrupted"},
        ])

    def measured(self, result: CheckResult) -> tuple[str, str]:
        check = adapters.load_config(GATE).checks["tests"]
        stdout = io.StringIO()
        stderr = io.StringIO()
        with tempfile.TemporaryDirectory() as evidence:
            context = fixture_context(root=Path(evidence), check=check, prefix="check: tests")
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                test_results._report_resources(context, result, resources.Sampler())
        return stdout.getvalue(), stderr.getvalue()

    def test_failed_suite_without_failing_test_keeps_its_output_tail(self) -> None:
        check = adapters.load_config(GATE).checks["tests"]
        for outcome in ("fail", "unsupported"):
            with self.subTest(outcome=outcome):
                result = CheckRun(check, "check: tests").result(
                    outcome, reason="command exited 1",
                    diagnostics=runner.Diagnostics(
                        argv=["python"], output_tail="boom: Wrong type argument", output_bytes=40,
                    ),
                )
                stdout, stderr = self.measured(result)
                self.assertEqual((stdout, stderr), ("", ""))
                self.assertEqual(result.diagnostics.output_tail, "boom: Wrong type argument")
                self.assertEqual(result.diagnostics.output_bytes, 40)

    def test_empty_output_tail_keeps_no_tail_lines(self) -> None:
        check = adapters.load_config(GATE).checks["tests"]
        result = CheckRun(check, "check: tests").result(
            "fail", reason="command exited 1",
            diagnostics=runner.Diagnostics(
                argv=["python"], output_tail="", output_bytes=0,
            ),
        )
        self.assertEqual(self.measured(result), ("", ""))
        self.assertEqual(result.diagnostics.output_tail, "")

    def test_failing_test_with_its_condition_keeps_the_finding(self) -> None:
        failing = TestRecord(
            "failing", Outcome.FAILED, 0.1, "assertion failed: 1 != 2", "ert-test-failed", 0, expected=False,
        )
        result = self.judge([failing])
        self.assertEqual(self.measured(result), ("", ""))
        self.assertEqual(result.outcome, "fail")
        finding, = result.finding_documents()
        self.assertEqual(finding["measurement"], {
            "failure": "assertion failed: 1 != 2", "outcome": "ert-test-failed",
        })
        self.assertEqual(result.diagnostics.output_tail, "")

    def test_passing_suite_records_summary_and_resources_without_printing(self) -> None:
        passed = TestRecord("passing", Outcome.PASSED, 0.1, None, "native-pass", 0, expected=True)
        result = self.judge([passed])
        self.assertEqual(self.measured(result), ("", ""))
        self.assertEqual((result.outcome, result.summary), ("pass", "1 tests"))
        self.assertEqual(len(result.resource_lines), 2)
        self.assertTrue(result.resource_lines[0].startswith("slowest tests: "))
        self.assertTrue(result.resource_lines[1].startswith("highest-memory tests: "))

    def test_finish_python_joins_child_records_and_coverage_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "quality-gate.toml").write_text(tests_config(), encoding="utf-8")
            (root / "tests").mkdir()
            (root / "tests/test_sample.py").write_text(
                "import pathlib, tempfile, unittest\n"
                "class Sample(unittest.TestCase):\n"
                "    def test_case(self):\n"
                "        item = pathlib.Path(tempfile.gettempdir()) / 'left files'\n"
                "        item.touch()\n"
                "        self.assertTrue(item.exists())\n", encoding="utf-8",
            )
            config = adapters.load_config(root)
            context = fixture_context(root=root, check=config.checks["tests"], config=config)
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                littered = suites._run_tests(context)
        self.assertEqual(littered.outcome, "fail")
        self.assertEqual(littered.reason, "1 entry (1 path) left in the suite's TMPDIR: left files")
        self.assertEqual(
            [(item.subject, item.rule) for item in littered.findings if isinstance(item, FindingResult)],
            [("left files", "tests/leak")],
        )
        self.assertIsNone(littered.adapter_data)

        check = adapters.load_config(GATE).checks["tests"]
        check_run = CheckRun(check, "check: tests")
        coverage = CoverageEvidence(Path("coverage.data"), Path("coverage.ini"), "settings")

        def finish(
            outcome: Outcome, returncode: int, *, assertions: int = 1,
        ) -> CheckResult:
            record = TestRecord(
                "test_case", outcome, 0.1, None, outcome.value, 0, expected=outcome is Outcome.PASSED,
                assertions=assertions, source=("tests/test_sample.py", 1),
            )
            read = test_results.SuiteRead(
                records=[record], location="unittest", report=Path("report.json"),
                coverage=lambda: coverage, leaks_measured=True,
            )
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                return test_results._finish_suite(
                    check_run, RunResult(argv=(), execution="completed", returncode=returncode), read,
                )

        passed = finish(Outcome.PASSED, 0)
        self.assertEqual((passed.outcome, passed.tests_ran, passed.findings), ("pass", 1, []))
        self.assertEqual(passed.test_sources, frozenset({"tests/test_sample.py"}))
        self.assertIs(passed.adapter_data, coverage)
        self.assertEqual(passed.evidence_path, coverage.path)
        failed = finish(Outcome.FAILED, 1)
        self.assertEqual((failed.outcome, failed.reason), ("fail", "command exited 1"))
        (finding,) = failed.findings
        assert isinstance(finding, FindingResult)
        self.assertEqual(finding.subject, "test_case")
        self.assertIsNone(failed.adapter_data)
        contradictory = finish(Outcome.FAILED, 0)
        self.assertEqual(contradictory.outcome, "fail")
        self.assertIn(
            "command exited 0 with failing unittest evidence: test_case", contradictory.reason or "",
        )
        self.assertIsNone(contradictory.adapter_data)
        unasserted = finish(Outcome.PASSED, 0, assertions=0)
        self.assertEqual(
            (unasserted.outcome, unasserted.reason), ("fail", "test executed no assertion: test_case"),
        )

    def test_suite_failures_parses_rows_and_refuses_malformed_evidence(self) -> None:
        document: dict[str, JsonValue] = {"failures": {"case": [
            ["assertion", None, None],
            ["other", None, None],
            ["missing_definition", "helper", ["pkg/a.py"]],
            ["missing_definition", "gone", None],
        ]}}
        self.assertEqual(
            test_results._suite_failures(document, "failures"),
            {"case": (
                Failure(FailureKind.ASSERTION),
                Failure(FailureKind.OTHER),
                Failure(FailureKind.MISSING_DEFINITION, "helper", ("pkg/a.py",)),
                Failure(FailureKind.MISSING_DEFINITION, "gone"),
            )},
        )
        with self.assertRaisesRegex(ValueError, "failures: expected an object keyed by test ID or source"):
            test_results._suite_failures({"failures": []}, "failures")
        with self.assertRaisesRegex(ValueError, "failures: expected failures for case"):
            test_results._suite_failures({"failures": {"case": []}}, "failures")
        with self.assertRaisesRegex(ValueError, "invalid suite failure"):
            test_results._suite_failures({"failures": {"case": [["bad"]]}}, "failures")


class CrossLanguageSuiteVerdictTests(FixtureCase):
    def python_report(self, case: str, directory: Path) -> RunResult:
        name = "sample.test_case"
        native = {"failed": "failure", "skipped": "skipped"}.get(case, "passed")
        record = [
            0, name, native, [[name, native, "failure" if case == "failed" else ""]],
            0.0, None, os.getpid(), 0.0, 0.0, 0.0, "tests/test_sample.py", 1,
        ]
        report = directory / "data/unittest-results.json"
        count = int(case != "none")
        if case == "unfinished":
            report = directory / "data/pytest-results.json"
            document = json.dumps([{
                "id": name, "outcome": "not run", "duration_seconds": None, "cpu_seconds": None,
                "condition": None, "assertions": None, "xdist_worker": None,
            }, {
                "id": "sample.completed", "outcome": "passed", "duration_seconds": 0.0, "cpu_seconds": 0.0,
                "condition": None, "assertions": 1, "xdist_worker": None, "worker_pid": os.getpid(),
                "started_at": 0.0, "ended_at": 0.0, "path": "tests/test_sample.py", "line": 1,
            }])
        else:
            document = json.dumps({
                "ids": [name] * count, "records": [] if case == "missing" else [record] * count,
                "fixtures": [],
            })
        report.write_text(document, encoding="utf-8")
        summary = f"Ran {count} tests in 0.1s\n"
        return RunResult((), "completed", int(case == "failed"), stdout=summary.encode())

    def lisp_report(self, case: str, directory: Path, temporary: Path) -> RunResult:
        child = directory / "child-0"
        child.mkdir()
        (directory / "workers.json").write_text("1", encoding="utf-8")
        (child / "exit.json").write_text("-9" if case == "signal" else "0", encoding="utf-8")
        if case == "signal":
            return RunResult((), "completed", 0)
        temporary.mkdir()
        if case == "leftover":
            (temporary / "left-file").touch()
        count = int(case != "none")
        row = {
            "position": 0, "id": "sample", "expected": case != "failed",
            "outcome": {"failed": "ert-test-failed", "skipped": "ert-test-skipped",
                        "unfinished": "ert-test-quit"}.get(case, "ert-test-passed"),
            "duration_seconds": 0.0, "file": "tests/suite.el", "worker_pid": os.getpid(),
            "started_at": 0.0, "ended_at": 0.0, "assertions": 1,
        }
        if case == "failed":
            row["condition"] = "failure"
        selected = ["sample"] * count
        rows = [] if case == "missing" else [row] * count
        if case == "unfinished":
            selected.append("completed")
            rows.append({**row, "position": 1, "id": "completed", "outcome": "ert-test-passed"})
        document = {
            "emacs_version": "30.1", "selected": len(selected),
            "passed": int(case in ("leftover", "missing", "unfinished")), "failed": int(case == "failed"),
            "skipped": int(case == "skipped"), "selected_ids": selected,
            "test_results": rows, "definitions": [],
        }
        (child / "result.json").write_text(json.dumps(document), encoding="utf-8")
        return RunResult((), "completed", 0)

    def verdict(self, language: str, case: str) -> tuple[str, str, int | None, list[str]]:
        from quality_gate.elisp_shards import child_temporary

        directory = self.base / f"{language}-{case}"
        directory.mkdir()
        config = adapters.load_config(self.repo)
        check = config.checks["pytest" if language == "python" and case == "unfinished" else language]
        context = replace(fixture_context(root=self.repo, check=check, config=config), evidence_dir=directory)
        descriptor = adapters.check_descriptor(check)
        assert descriptor.run is not None
        spawn = runner._spawn

        def launch(
            argv: tuple[str, ...], cwd: Path | None, env: dict[str, str] | None,
            stdin: bytes | None, timing: tuple[float, float],
        ) -> tuple[subprocess.Popen[bytes] | None, RunResult | None]:
            if cwd != self.repo:
                return spawn(argv, cwd, env, stdin, timing)
            if case == "cannot_start":
                return None, RunResult(argv, "error", None, error="cannot start")
            if language == "lisp" and stdin is None:
                return None, RunResult(argv, "completed", 0, stdout=b"30.1")
            if case == "timeout":
                return None, RunResult(argv, "budget", -15, timed_out=True)
            if stdin is not None:
                temporary = child_temporary(Path(json.loads(stdin)[1]), 0)
                return None, self.lisp_report(case, directory, temporary)
            if case == "signal":
                return None, RunResult(argv, "signal", -9)
            if case == "leftover":
                assert isinstance(env, dict)
                (Path(env["TMPDIR"]) / "left-file").touch()
            return None, self.python_report(case, directory)

        with (
            mock.patch.object(runner, "_spawn", side_effect=launch),
            mock.patch.object(runner.Workers, "default", return_value=1),
            contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()),
        ):
            result = descriptor.run(context)
        rules = [item.rule for item in result.findings if isinstance(item, FindingResult) and item.blocking]
        count = None if result.measurement is None else result.measurement["tests"]
        assert count is None or isinstance(count, int)
        return result.outcome, result.execution, count, rules

    def test_each_outcome_has_the_same_verdict_in_every_suite_language(self) -> None:
        self.add_file("tests/suite.el", "(require 'ert)\n")
        self.write_config(tests_config().replace("checks.tests", "checks.python") + """
[checks.pytest]
adapter = "tests"
[checks.pytest.python]
run = ["{python}", "-m", "pytest"]
tests_pattern = '^Ran ([0-9]+) tests? in'
[checks.lisp]
adapter = "tests"
[checks.lisp.lisp]
suite = "tests/suite.el"
""")
        cases = {
            "failed": ("fail", "completed", 1, ["tests/failure"]),
            "skipped": ("fail", "completed", 0, []),
            "unfinished": ("fail", "completed", 1, []),
            "missing": ("fail", "completed", None, []),
            "none": ("fail", "completed", 0, []),
            "leftover": ("fail", "completed", 1, ["tests/leak"]),
            "timeout": ("fail", "budget", None, []),
            "signal": ("fail", "signal", None, []),
            "cannot_start": ("error", "error", None, []),
        }
        languages = [name for name, driver in adapters.language_drivers().items() if driver.suite]
        self.assertTrue(languages)
        for case, expected in cases.items():
            for language in languages:
                with self.subTest(case=case, language=language):
                    self.assertEqual(self.verdict(language, case), expected)
