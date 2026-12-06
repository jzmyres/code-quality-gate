"""Exercise the common suite judge with translated records."""
import contextlib
import io
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

from quality_gate import elisp_tests, test_results
from quality_gate.gate_result import CheckResult
from quality_gate.policy import CheckDef
from quality_gate.runner import RunResult
from quality_gate.ratchet import FindingResult
from quality_gate.test_results import Outcome, TestRecord

__all__ = ()


class SuiteResultsTests(unittest.TestCase):
    def judge(self, records: list[TestRecord]) -> CheckResult:
        check = CheckDef(
            id="tests", adapter="elisp_tests", tier=1, enforcement="enforced",
            metric_version="test-count/1", evidence=("tests",),
            spec=elisp_tests.ElispTestsSpec("suite.el", (), 60), threshold=None, baseline=None,
        )
        context = SimpleNamespace(check=check, prefix="check: tests")
        run = RunResult(argv=(), execution="completed", returncode=0)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return test_results.finish_ert(
                context,
                time.monotonic(),
                run,
                evidence=test_results.ErtEvidence(
                    records=records,
                    evidence=Path("result.json"),
                    definitions=[],
                    version="30.1",
                    temporary_reason=None,
                ),
            )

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

    def test_passed_and_not_run_have_distinct_verdicts(self) -> None:
        passed = TestRecord("passing", Outcome.PASSED, 0.1, None, "native-pass", 0, expected=True)
        unfinished = TestRecord("unfinished", Outcome.NOT_RUN, 0.2, None, "native-quit", 1, expected=True)
        self.assertEqual(self.judge([passed]).outcome, "pass")
        result = self.judge([passed, unfinished])
        self.assertEqual(result.outcome, "fail")
        self.assertEqual(result.reason, "ERT did not complete all selected tests")
        self.assertEqual(result.findings, [])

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
