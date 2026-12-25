"""Language mutation runners keep their evidence, deadline and score contracts."""
from __future__ import annotations

import inspect
import unittest
from pathlib import Path
from unittest import mock

from support import mutation_attempt, shape_function

from quality_gate import output_patterns, python_lang, python_tests
from quality_gate.policy import GateError
from quality_gate.runner import RunResult

__all__ = ()


class DriverEvidenceUnitTests(unittest.TestCase):
    def pytest_session(self, remaining: float, *, cut: bool = False) -> python_lang._PytestSession:
        return python_lang._PytestSession(
            source_root=Path("."), copy_root=Path("."), seconds=4,
            tools_dir=Path("/tools"), total_budget_cut=cut, import_roots=(),
            remaining=lambda: remaining,
        )

    def test_completed_pytest_child_past_the_deadline_is_over_budget(self) -> None:
        report = Path("missing-report.json")
        result = RunResult((), "completed", 0)
        cut = python_lang._pytest_result(
            result, report, "mutation: pytest mutant run for pkg/app.py:flag",
            self.pytest_session(0.0),
        )
        self.assertFalse(cut.completed)
        self.assertTrue(cut.over_budget)
        with self.assertRaisesRegex(GateError, "could not be verified"):
            python_lang._pytest_result(
                result, report, "mutation: pytest mutant run for pkg/app.py:flag",
                self.pytest_session(5.0),
            )

    def test_pytest_verification_that_expires_reports_budget(self) -> None:
        times = iter((1.0, 0.0))
        session = self.pytest_session(1.0)
        with mock.patch.object(
            python_lang._PytestSession, "over_budget", side_effect=lambda: next(times) <= 0,
        ):
            result = python_lang._pytest_result(
                RunResult((), "completed", 0), Path("missing-report.json"), "pytest", session,
            )
        self.assertTrue(result.over_budget)

    def test_verified_pytest_evidence_cannot_outlive_the_deadline(self) -> None:
        times = iter((False, True))
        with (
            mock.patch.object(python_lang._PytestSession, "over_budget", side_effect=times),
            mock.patch.object(python_lang, "_verify_pytest_report"),
        ):
            result = python_lang._pytest_result(
                RunResult((), "completed", 0), Path("receipt.json"), "pytest", self.pytest_session(1.0),
            )
        self.assertTrue(result.over_budget)

    def test_required_unittest_evidence_refuses_before_the_deadline(self) -> None:
        spec = python_tests.parse_spec(
            {"run": ["{python}", "-m", "unittest"], "tests_pattern": r"^Ran (\d+) tests?"},
            Path("quality-gate.toml"), "checks.unit",
        )
        result = RunResult((), "completed", 0)
        self.assertEqual(
            python_lang._required_unittest_reason(spec, result, 0.0),
            "budget exhausted before evidence verification",
        )

    def test_pytest_execution_refusal_names_each_execution_kind(self) -> None:
        session = self.pytest_session(5.0)
        self.assertIsNone(python_lang._pytest_execution_refusal(
            RunResult((), "completed", 0), session, "pytest subject",
        ))
        with self.assertRaisesRegex(GateError, "terminated by signal 9"):
            python_lang._pytest_execution_refusal(
                RunResult((), "signal", -9), session, "pytest subject",
            )
        cut = python_lang._pytest_execution_refusal(
            RunResult((), "budget", None, timed_out=True),
            self.pytest_session(5.0, cut=True), "pytest subject",
        )
        assert cut is not None
        self.assertTrue(cut.over_budget)
        with self.assertRaisesRegex(GateError, "timed out after 4 s"):
            python_lang._pytest_execution_refusal(
                RunResult((), "budget", None, timed_out=True), session, "pytest subject",
            )
        with self.assertRaisesRegex(GateError, "could not complete: boom"):
            python_lang._pytest_execution_refusal(
                RunResult((), "error", None, error="boom"), session, "pytest subject",
            )

    def test_required_reason_names_match_and_ambiguity_refusals(self) -> None:
        spec = python_tests.parse_spec(
            {"run": ["{python}", "-m", "unittest"], "tests_pattern": r"^Ran (\d+) tests?"},
            Path("quality-gate.toml"), "checks.unit",
        )
        result = RunResult((), "completed", 0, stderr=b"Ran 1 tests in 0.1s\nRan 2 tests in 0.2s\n")
        with mock.patch.object(
            output_patterns, "pattern_matches", return_value=(None, None),
        ):
            self.assertEqual(
                python_lang._required_unittest_reason(spec, result, 5.0),
                "could not match the configured test summary: no matching result",
            )
        reason = python_lang._required_unittest_reason(spec, result, 5.0)
        assert reason is not None
        self.assertIn("ambiguous test summary", reason)
        self.assertIn("matched 2 times", reason)

    def test_configured_summary_cannot_substitute_for_native_completed_cases(self) -> None:
        configured = python_tests.parse_spec(
            {
                "run": ["{python}", "-m", "unittest"],
                "tests_pattern": r"^Ran (\d+) tests?",
                "skipped_pattern": r"custom-skipped=(\d+)",
            },
            Path("quality-gate.toml"), "checks.unit",
        )
        counted = RunResult(
            (), "completed", 0, stderr=b"Ran 1 test in 0.1s\nOK (skipped=1)\ncustom-skipped=0\n",
        )
        self.assertEqual(
            python_lang._required_unittest_reason(configured, counted, 5.0),
            "1 of 1 tests skipped",
        )

    def test_custom_summary_alone_cannot_prove_native_cases(self) -> None:
        configured = python_tests.parse_spec(
            {"run": ["{python}", "-m", "unittest"], "tests_pattern": r"^custom=(\d+)$"},
            Path("quality-gate.toml"), "checks.unit",
        )
        result = RunResult((), "completed", 0, stdout=b"custom=1\n")
        self.assertIn(
            "no native unittest summary",
            python_lang._required_unittest_reason(configured, result, 5.0) or "",
        )

    def test_required_unittest_summary_recovers_the_retained_tail(self) -> None:
        configured = python_tests.parse_spec(
            {"run": ["{python}", "-m", "unittest"], "tests_pattern": r"^Ran (\d+) tests?"},
            Path("quality-gate.toml"), "checks.unit",
        )
        result = RunResult(
            (), "completed", 0, stdout=b"verbose head\n", output_bytes=1000,
            output_truncated=True, output_tail=b"verbose tail\nRan 1 test in 0.1s\nOK\n",
        )
        self.assertIsNone(python_lang._required_unittest_reason(configured, result, 5.0))
        self.assertNotIn(
            "must_match", inspect.signature(output_patterns.match_summary).parameters,
        )



class DriverHelperTests(unittest.TestCase):
    def test_unittest_file_outcomes(self) -> None:
        function = shape_function("def flag():\n    return True\n")
        attempt = mutation_attempt(function, ("tests/test_app.py",))
        with mock.patch.object(
            python_lang, "run", return_value=RunResult((), "signal", -15),
        ), self.assertRaisesRegex(GateError, "mutant run for pkg/app.py:flag terminated by signal 15"):
            python_lang._unittest_file(attempt, "tests/test_app.py", 1e18, None)
        with mock.patch.object(
            python_lang, "run",
            return_value=RunResult((), "budget", None, timed_out=True),
        ):
            outcome, failure, counts = python_lang._unittest_file(
                attempt, "tests/test_app.py", 1e18, None,
            )
        assert outcome is not None
        self.assertTrue(outcome.over_budget)
        self.assertEqual(outcome.error, "budget")
        self.assertIsNone(failure)
        self.assertIsNone(counts)
        failed = RunResult(
            (), "completed", 1, stderr=b"Ran 2 tests in 0.1s\n\nFAILED (failures=1, skipped=1)\n",
        )
        with mock.patch.object(python_lang, "run", return_value=failed):
            outcome, failure, counts = python_lang._unittest_file(
                attempt, "tests/test_app.py", 1e18, None,
            )
        self.assertIsNone(outcome)
        self.assertIs(failure, failed)
        self.assertEqual(counts, (2, 1))

    def test_unittest_result_scoring(self) -> None:
        passed = python_lang._unittest_result(None, 2, 1, None)
        self.assertTrue(passed.completed)
        self.assertFalse(passed.failed)
        self.assertIsNone(passed.reason)
        self.assertIsNone(passed.error)
        skipped = python_lang._unittest_result(None, 1, 1, None)
        self.assertEqual(skipped.reason, "1 of 1 tests skipped")
        unmatched = python_lang._unittest_result(None, 2, 0, "summary missing")
        self.assertEqual(unmatched.reason, "summary missing")
        stderr_failure = RunResult((), "completed", 1, stdout=b"note\n", stderr=b"boom\n")
        self.assertEqual(python_lang._unittest_result(stderr_failure, 1, 0, None).error, "boom")
        stdout_failure = RunResult((), "completed", 1, stdout=b"note\n")
        self.assertEqual(python_lang._unittest_result(stdout_failure, 1, 0, None).error, "note")

    def test_run_unittest_remaining_and_unmatched_branches(self) -> None:
        function = shape_function("def flag():\n    return True\n")
        remaining_values = iter([5.0, 5.0, 0.0])
        attempt = mutation_attempt(
            function, ("tests/test_a.py", "tests/test_b.py"), stage="original tests",
            remaining=lambda: next(remaining_values),
        )
        completed = RunResult((), "completed", 0, stderr=b"Ran 1 tests in 0.1s\n\nOK\n")
        with mock.patch.object(python_lang, "run", return_value=completed) as run_test:
            cut = python_lang._run_unittest(attempt)
        self.assertTrue(cut.over_budget)
        self.assertFalse(cut.completed)
        run_test.assert_called_once()
        silent = mutation_attempt(function, ("tests/test_a.py",), stage="original tests")
        with mock.patch.object(
            python_lang, "run", return_value=RunResult((), "completed", 0),
        ):
            result = python_lang._run_unittest(silent)
        self.assertFalse(result.completed)
        self.assertEqual(
            result.reason, "pattern did not match: no native unittest summary in test output",
        )

    def test_completed_unittest_cohort_is_over_budget_after_its_final_file(self) -> None:
        times = iter((1.0, 1.0, 0.0))
        attempt = mutation_attempt(
            shape_function("def flag():\n    return True\n"), ("tests/test_app.py",),
            remaining=lambda: next(times),
        )
        completed = RunResult((), "completed", 0, stderr=b"Ran 1 test in 0.1s\n\nOK\n")
        with mock.patch.object(python_lang, "run", return_value=completed):
            self.assertTrue(python_lang._run_unittest(attempt).over_budget)



