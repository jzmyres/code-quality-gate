"""Exercise the common suite judge with translated records."""
import contextlib
import io
import json
import os
import tempfile
import unittest
from collections.abc import Callable, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Unpack
from unittest import mock

from support import GATE, FixtureCase, RunOptions, caller_environment, fixture_context
from support_python_tests import tests_config

from quality_gate import adapters, elisp_tests, python_tests, resources, runner, test_results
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

    def test_counts_every_outcome(self) -> None:
        records = [TestRecord(outcome.value, outcome, 0.1, None, "native") for outcome in Outcome]
        self.assertEqual(test_results._count_outcomes(records), dict.fromkeys(Outcome, 1))
        self.assertEqual(test_results.ert_native_counts(records), {"passed": 1, "failed": 1, "skipped": 1})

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
                require_failure_exit=True,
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

    def printed(self, result: CheckResult) -> tuple[str, str]:
        check = adapters.load_config(GATE).checks["tests"]
        stdout = io.StringIO()
        stderr = io.StringIO()
        with tempfile.TemporaryDirectory() as evidence:
            context = fixture_context(root=Path(evidence), check=check, prefix="check: tests")
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                test_results._report_resources(context, result, resources.Sampler())
        return stdout.getvalue(), stderr.getvalue()

    def test_failed_suite_without_failing_test_prints_its_output_tail(self) -> None:
        check = adapters.load_config(GATE).checks["tests"]
        for outcome in ("fail", "unsupported"):
            with self.subTest(outcome=outcome):
                result = CheckRun(check, "check: tests").result(
                    outcome, reason="command exited 1",
                    diagnostics=runner.Diagnostics(output_tail="boom: Wrong type argument", output_bytes=40),
                )
                _, stderr = self.printed(result)
                self.assertIn("check: tests: output tail (last 25 of 40 bytes):\n", stderr)
                self.assertIn("check: tests: | boom: Wrong type argument\n", stderr)

    def test_empty_output_tail_is_reported_as_empty(self) -> None:
        check = adapters.load_config(GATE).checks["tests"]
        result = CheckRun(check, "check: tests").result(
            "fail", reason="command exited 1",
            diagnostics=runner.Diagnostics(output_tail="", output_bytes=0),
        )
        _, stderr = self.printed(result)
        self.assertIn("check: tests: output tail: empty\n", stderr)
        self.assertNotIn("output tail (last", stderr)

    def test_failing_test_with_its_condition_prints_no_tail(self) -> None:
        failing = TestRecord(
            "failing", Outcome.FAILED, 0.1, "assertion failed: 1 != 2", "ert-test-failed", 0, expected=False,
        )
        _, stderr = self.printed(self.judge([failing]))
        self.assertIn("check: tests: failed (", stderr)
        self.assertNotIn("output tail", stderr)

    def test_passing_suite_prints_only_its_summary_lines(self) -> None:
        passed = TestRecord("passing", Outcome.PASSED, 0.1, None, "native-pass", 0, expected=True)
        stdout, stderr = self.printed(self.judge([passed]))
        lines = stdout.splitlines()
        self.assertEqual(len(lines), 3, stdout)
        self.assertTrue(lines[0].startswith("check: tests: passed ("), stdout)
        self.assertTrue(lines[1].startswith("check: tests: slowest tests: "), stdout)
        self.assertTrue(lines[2].startswith("check: tests: highest-memory tests: "), stdout)
        self.assertEqual(stderr, "")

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
            driver = adapters.language_drivers()["python"].suite
            assert driver is not None
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                littered = driver.run(context)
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
                require_failure_exit=True, coverage=lambda: coverage, leaks_measured=True,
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
    _CASES = ("failed", "skipped", "missing", "none", "leftover", "timeout", "signal", "cannot_start")

    def setUp(self) -> None:
        super().setUp()
        self.default_tool_env()

    def policy(self, cases: tuple[str, ...]) -> str:
        lines = ["schema = 2"]
        settings = (
            "budget_seconds = 1",
            'reasons.budget_seconds = "exercise the configured timeout"',
        ) if "timeout" in cases else ()
        for case in cases:
            py_command = ["missing-runner"] if case == "cannot_start" else [
                "{python}", "-m", "unittest", "discover", "-s", f"tests/{case}",
            ]
            python = f"checks.py-{case}"
            lines.extend([
                f"[{python}]", 'adapter = "tests"', f"[{python}.python]",
                f"run = {json.dumps(py_command)}", 'tests_pattern = "^Ran (\\\\d+) tests? in"',
                *(settings if case == "timeout" else ()),
            ])
            lisp = f"checks.lisp-{case}"
            lines.extend([
                f"[{lisp}]", 'adapter = "tests"',
                f"[{lisp}.lisp]", f'suite = "tests/{case}/suite.el"',
                *(settings if case == "timeout" else ()),
            ])
        return "\n".join(lines) + "\n"

    @staticmethod
    def verdict_key(verdict: dict[str, object]) -> tuple[object, ...]:
        rules = verdict["rules"]
        assert isinstance(rules, list)
        return (verdict["outcome"], verdict["execution"], verdict["tests"], tuple(rules))

    @staticmethod
    def verdict(result: CheckResult) -> dict[str, object]:
        measurement = result.measurement or {}
        rules = sorted(
            str(item.rule) for item in result.findings
            if isinstance(item, FindingResult) and item.blocking
        )
        return {
            "outcome": result.outcome,
            "execution": result.execution,
            "tests": measurement.get("tests"),
            "rules": rules,
            "reason": result.reason,
        }

    @staticmethod
    def python_document(case: str) -> tuple[dict[str, object], int, bytes]:
        name = "case.Sample.test_case"
        source = f"tests/{case}/test_case.py"
        native = {"failed": "failure", "skipped": "skipped"}.get(case, "passed")
        text = "assertion failed" if case == "failed" else ""
        assertions = 0 if case == "skipped" else 1
        record = [
            0, name, native, [[name, native, text]], 0.0, None, os.getpid(),
            0.0, 0.0, 0.0, source, assertions,
        ]
        document: dict[str, object] = {
            "ids": [name], "records": [record], "fixtures": [],
        }
        if case == "none":
            document = {"ids": [], "records": [], "fixtures": []}
        returncode = {"failed": 1, "skipped": 0, "none": 5}.get(case, 0)
        if case == "none":
            output = b"Ran 0 tests in 0.000s\n\nNO TESTS RAN\n"
        elif case == "skipped":
            output = b"Ran 1 test in 0.00s\n\nOK (skipped=1)\n"
        elif case == "failed":
            output = b"Ran 1 test in 0.00s\n\nFAILED (failures=1)\n"
        else:
            output = b"Ran 1 test in 0.00s\n\nOK\n"
        return document, returncode, output

    @staticmethod
    def lisp_document(case: str) -> dict[str, object]:
        name = "case-test"
        native = {"failed": "ert-test-failed", "skipped": "ert-test-skipped"}.get(
            case, "ert-test-passed",
        )
        row: dict[str, object] = {
            "position": 0, "id": name, "outcome": native, "expected": native != "ert-test-failed",
            "duration_seconds": 0.0, "file": f"tests/{case}/suite.el",
            "worker_pid": os.getpid(), "started_at": 0.0, "ended_at": 0.0,
            "assertions": 0 if native == "ert-test-skipped" else 1,
        }
        if native == "ert-test-failed":
            row["condition"] = "assertion failed"
        if case == "none":
            return {
                "emacs_version": "30.1", "selected": 0, "passed": 0, "failed": 0, "skipped": 0,
                "selected_ids": [], "test_results": [], "definitions": [],
            }
        return {
            "emacs_version": "30.1", "selected": 1,
            "passed": int(native == "ert-test-passed"),
            "failed": int(native == "ert-test-failed"),
            "skipped": int(native == "ert-test-skipped"),
            "selected_ids": [name], "test_results": [row], "definitions": [],
        }

    def fake_worker(self) -> tuple[list[str], Callable[..., RunResult]]:
        current = ["python", "failed"]

        def fake_run(argv: Sequence[str], **options: Unpack[RunOptions]) -> RunResult:
            language, case = current
            command = tuple(str(argument) for argument in argv)
            if case == "cannot_start":
                return RunResult(
                    argv=command, execution=runner.ExecutionOutcome.RUN_ERROR, returncode=None,
                    error="cannot run command: [Errno 2] No such file or directory: 'runner'",
                )
            if language == "lisp":
                if "(princ emacs-version)" in command:
                    return RunResult(
                        argv=command, execution=runner.ExecutionOutcome.COMPLETED,
                        returncode=0, stdout=b"30.1",
                    )
                if case == "timeout":
                    return RunResult(
                        argv=command, execution=runner.ExecutionOutcome.BUDGET,
                        returncode=-15, timed_out=True,
                    )
                stdin = options.get("stdin")
                assert stdin is not None
                directory, temporary, _commands = json.loads(stdin)
                workdir = Path(directory) / "child-0"
                workdir.mkdir(parents=True)
                (Path(directory) / "workers.json").write_text("1", encoding="utf-8")
                if case == "signal":
                    (workdir / "exit.json").write_text("-9", encoding="utf-8")
                    return RunResult(
                        argv=command, execution=runner.ExecutionOutcome.COMPLETED, returncode=0,
                    )
                (workdir / "exit.json").write_text("0", encoding="utf-8")
                if case == "missing":
                    (workdir / "result.json").write_text("broken json", encoding="utf-8")
                else:
                    (workdir / "result.json").write_text(
                        json.dumps(self.lisp_document(case)), encoding="utf-8",
                    )
                if case == "leftover":
                    child_temp = Path(temporary) / "qg-t-0"
                    child_temp.mkdir()
                    (child_temp / "left-file").write_text("left", encoding="utf-8")
                return RunResult(
                    argv=command, execution=runner.ExecutionOutcome.COMPLETED, returncode=0,
                )
            if case == "timeout":
                return RunResult(
                    argv=command, execution=runner.ExecutionOutcome.BUDGET,
                    returncode=-15, timed_out=True,
                )
            if case == "signal":
                return RunResult(
                    argv=command, execution=runner.ExecutionOutcome.SIGNAL, returncode=-9,
                )
            if case == "missing":
                return RunResult(
                    argv=command, execution=runner.ExecutionOutcome.COMPLETED, returncode=1,
                )
            report_index = command.index("--_qg-unittest-run")
            document, returncode, output = self.python_document(case)
            Path(command[report_index + 1]).write_text(json.dumps(document), encoding="utf-8")
            if case == "leftover":
                environment = options.get("env")
                assert environment is not None
                Path(environment["TMPDIR"]).joinpath("left-file").write_text("left", encoding="utf-8")
            return RunResult(
                argv=command, execution=runner.ExecutionOutcome.COMPLETED,
                returncode=returncode, stdout=output, output_bytes=len(output),
            )

        return current, fake_run

    def verdicts(self, repo: Path, cases: tuple[str, ...]) -> dict[str, dict[str, dict[str, object]]]:
        config = adapters.load_config(repo)
        drivers = adapters.language_drivers()
        current, fake_run = self.fake_worker()
        patchers = [
            mock.patch.object(python_tests, "run", side_effect=fake_run),
            mock.patch.object(elisp_tests, "run", side_effect=fake_run),
        ]
        try:
            patchers.append(mock.patch.object(test_results, "run", side_effect=fake_run))
        except AttributeError:
            pass
        results: dict[str, dict[str, dict[str, object]]] = {}
        with (
            contextlib.ExitStack() as stack,
            caller_environment(self.env()),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            for patcher in patchers:
                stack.enter_context(patcher)
            for case in cases:
                results[case] = {}
                for language, prefix in (("python", "py"), ("lisp", "lisp")):
                    current[:] = [language, case]
                    check_id = f"{prefix}-{case}"
                    check = config.checks[check_id]
                    driver = drivers[language].suite
                    assert driver is not None
                    evidence = repo.parent / "evidence" / check_id
                    evidence.mkdir(parents=True, exist_ok=True)
                    context = replace(
                        fixture_context(root=repo, check=check, config=config, prefix=f"check: {check_id}"),
                        evidence_dir=evidence,
                    )
                    results[case][language] = self.verdict(driver.run(context))
        return results

    def test_each_outcome_has_the_same_verdict_in_every_suite_language(self) -> None:
        languages = sorted(
            name for name, record in adapters.language_drivers().items() if record.suite is not None
        )
        self.assertEqual(languages, ["lisp", "python"])
        root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="qg-cross-", dir=self.base)))
        repo = root / "repo"
        repo.mkdir()
        for case in self._CASES:
            suite = repo / "tests" / case / "suite.el"
            suite.parent.mkdir(parents=True)
            suite.write_text("(require 'ert)\\n", encoding="utf-8")
        (repo / "quality-gate.toml").write_text(self.policy(self._CASES), encoding="utf-8")
        verdicts = self.verdicts(repo, self._CASES)
        mismatches = []
        for case in self._CASES:
            keys: set[tuple[object, ...]] = {
                self.verdict_key(verdict) for verdict in verdicts[case].values()
            }
            if len(keys) != 1:
                mismatches.append((case, verdicts[case]))
        self.assertEqual(mismatches, [])
