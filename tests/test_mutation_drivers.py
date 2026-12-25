"""Mutation must run through each language driver's own test capability."""
from __future__ import annotations

import inspect
import signal
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

from support import (
    BASE_CONFIG, fixture_check, output, report_object, report_rows, report_text,
    report_value, shape_function,
)
from support_mutation import MutationCase, mutation_attempt, mutation_config

from quality_gate import adapters, languages, output_patterns, python_lang, python_tests
from quality_gate import mutation as engine
from quality_gate.files import DiffBase, DiffBaseOverride, MeasurementUnavailableError
from quality_gate.policy import ConfigError, GateError, PolicyTable, RawTable
from quality_gate.runner import RunResult

__all__ = ()

STRONG = (
    "import unittest\n"
    "from pkg.app import flag\n\n"
    "class FlagTests(unittest.TestCase):\n"
    "    def test_flag(self):\n"
    "        self.assertTrue(flag())\n"
)

SKIPPED = (
    "import unittest\n\n"
    "class FlagTests(unittest.TestCase):\n"
    "    @unittest.skip('later')\n"
    "    def test_flag(self):\n"
    "        self.fail('skipped test ran')\n"
)

SKIPPED_CLASS = (
    "import unittest\n"
    "from pkg.app import flag\n\n"
    "class SkippedTests(unittest.TestCase):\n"
    "    @classmethod\n"
    "    def setUpClass(cls):\n"
    "        raise unittest.SkipTest('whole class')\n"
    "    def test_flag(self):\n"
    "        self.assertTrue(flag())\n"
)

KILL_ON_FALSY = (
    "import os\nimport signal\nimport unittest\n"
    "from pkg.app import flag\n\n"
    "class FlagTests(unittest.TestCase):\n"
    "    def test_flag(self):\n"
    "        if not flag():\n"
    "            os.kill(os.getpid(), signal.SIGTERM)\n"
    "        self.assertTrue(flag())\n"
)


class RequiredSuiteDriverTests(MutationCase):
    """A required Python suite measures mutants in its isolated copy (decisions 1-3)."""

    def assert_suite_kills(self, test_files: dict[str, str], source: str = "src/pkg/app.py") -> None:
        self.base_commit({
            source: "def flag():\n    return False\n",
            **test_files,
        })
        self.commit({source: "def flag():\n    return True\n"})
        _result, _document, check = self.run_mutation()
        self.assertEqual(check["outcome"], "pass", check)
        outcomes = {row["outcome"] for row in self.mutants(check)}
        self.assertIn("killed", outcomes)
        self.assertNotIn("survived", outcomes)

    def test_passing_mutation_runs_report_each_temporary_entry(self) -> None:
        self.base_commit({
            "pkg/app.py": "def flag():\n    return False\n",
            "tests/test_app.py": STRONG.replace(
                "        self.assertTrue(flag())",
                "        import tempfile, pathlib\n"
                "        directory = pathlib.Path(tempfile.gettempdir())\n"
                "        self.assertFalse(list(directory.iterdir()))\n"
                "        (directory / 'mutation.log').touch()\n"
                "        self.assertTrue(flag())",
            ),
        })
        self.commit({"pkg/app.py": "def flag():\n    return True\n"})
        result, _, check = self.run_mutation()
        self.assertEqual(result.returncode, 1, output(result))
        findings = report_rows(check, "findings")
        self.assertEqual([row["subject"] for row in findings], ["mutation.log"])
        self.assertEqual(findings[0]["rule"], "mutation/leftover")
        self.assertIn("original tests", result.stderr)
        self.assertIn("pkg/app.py:flag", result.stderr)

    def test_required_suite_kills_a_mutant_with_src_imports(self) -> None:
        self.write_config('python_import_roots = ["src"]\n' + mutation_config(requires="tests"))
        suite = "from pathlib import Path\nfrom pkg import app\n" + STRONG.replace(
            "        self.assertTrue(flag())",
            "        self.assertEqual(Path(app.__file__).resolve(), Path.cwd() / 'src/pkg/app.py')\n"
            "        self.assertTrue(flag())",
        )
        self.assert_suite_kills({"tests/test_app.py": suite})

    def required_shard_config(self) -> str:
        shard_runner = (
            Path(__file__).resolve().parents[1] / "quality_gate" / "test_shards.py"
        ).as_posix()
        return 'python_import_roots = ["src"]\n' + mutation_config(requires="tests").replace(
            'run = ["{python}", "-m", "unittest", "discover", "-s", "tests"]',
            f'run = ["{{python}}", "{shard_runner}", "-s", "tests"]',
        )

    def test_required_shard_suite_kills_a_mutant_with_src_imports(self) -> None:
        self.write_config(self.required_shard_config())
        self.assert_suite_kills({"tests/test_app.py": STRONG})

    def test_required_shard_kill_beside_a_skipped_class(self) -> None:
        self.write_config(self.required_shard_config())
        self.assert_suite_kills({
            "tests/test_strong.py": STRONG,
            "tests/test_skipped.py": SKIPPED_CLASS,
        })

    def test_required_script_suite_kills_a_mutant_with_src_imports(self) -> None:
        runner = (
            "import unittest\n"
            "suite = unittest.TestLoader().discover('tests')\n"
            "result = unittest.TextTestRunner(verbosity=2).run(suite)\n"
            "raise SystemExit(0 if result.wasSuccessful() else 1)\n"
        )
        config = mutation_config(requires="tests").replace(
            'run = ["{python}", "-m", "unittest", "discover", "-s", "tests"]',
            'run = ["{python}", "run_suite.py"]',
        )
        self.write_config('python_import_roots = ["src"]\n' + config)
        self.assert_suite_kills({
            "run_suite.py": runner,
            "tests/test_app.py": STRONG,
        })

    def assert_original_unmeasured(self, tests: str, reason: str) -> None:
        self.base_commit({
            "pkg/app.py": "def flag():\n    return False\n",
            "tests/test_app.py": tests,
        })
        self.commit({"pkg/app.py": "def flag():\n    return True\n"})
        _result, _document, check = self.run_mutation()
        self.assertEqual(check["outcome"], "unsupported", check)
        self.assertIn(f"no completed tests in the original suite for pkg/app.py:flag: {reason}",
                      report_text(check, "reason"))

    def test_required_suite_of_only_skipped_tests_is_not_measured(self) -> None:
        self.write_config(mutation_config(requires="tests"))
        self.assert_original_unmeasured(SKIPPED, "1 of 1 tests skipped")

    def test_unittest_count_without_terminal_outcome_is_not_measured(self) -> None:
        self.write_config(mutation_config(requires="tests"))
        self.assert_original_unmeasured(
            'from pkg.app import flag\nprint("Ran 1 test in 0.001s", flush=True)\n'
            'import os\nos._exit(0)\n',
            "pattern did not match: no native unittest summary",
        )

    def test_required_mutant_cannot_use_a_successful_suite_as_a_kill(self) -> None:
        config = mutation_config(requires="tests").replace(
            'run = ["{python}", "-m", "unittest", "discover", "-s", "tests"]',
            'run = ["{python}", "run_suite.py"]',
        )
        self.write_config(config)
        self.base_commit({
            "pkg/app.py": "def flag():\n    return False\n",
            "run_suite.py": (
                'import unittest\nfrom pkg.app import flag\n'
                'unittest.TextTestRunner().run(unittest.defaultTestLoader.discover("tests"))\n'
                'raise SystemExit(int(not flag()))\n'
            ),
            "tests/test_app.py": STRONG.replace("self.assertTrue(flag())", "self.assertTrue(callable(flag))"),
        })
        self.commit({"pkg/app.py": "def flag():\n    return True\n"})
        _result, _document, check = self.run_mutation()
        self.assertEqual(check["outcome"], "error", check)
        self.assertIn("exit status 1 disagrees with unittest outcome OK", report_text(check, "reason"))

    def test_language_without_a_mutation_site_driver_is_excluded(self) -> None:
        self.write_config(BASE_CONFIG + """
[checks.mutation]
adapter = "mutation"
""")
        self.base_commit()
        self.add_file("tool.js", "export const flag = true;\n")
        result, document, check = self.run_mutation()
        self.assertEqual(check["outcome"], "pass", output(result))
        self.assertEqual(report_value(check, "measurement", "mutants"), [])
        self.assertNotIn("missing_readers", report_object(check.get("measurement", {})))
        self.assertEqual(
            [row for row in report_rows(document, "ledger") if row["check"] == "mutation"],
            [
                {
                    "check": "mutation", "rule": "mutation", "language": "javascript",
                    "status": "excluded", "reason": "the check leaves out class javascript",
                    "paths": ["tool.js"],
                },
                {
                    "check": "mutation", "rule": "mutation", "language": "python",
                    "status": "measured", "reason": "read by checks.mutation",
                    "paths": ["a.py"],
                },
            ],
        )

    def test_discovery_helper_with_no_cases_cannot_cancel_a_kill(self) -> None:
        self.assert_suite_kills({
            "tests/test_a_strong.py": STRONG,
            "tests/test_b_helper.py": "from pkg.app import flag\n",
        }, "pkg/app.py")

    def test_only_a_skipped_class_is_not_measured(self) -> None:
        self.assert_original_unmeasured(SKIPPED_CLASS, "0 tests ran")

    def test_discovery_with_only_a_skipped_subtest_is_not_measured(self) -> None:
        self.assert_original_unmeasured(
            STRONG.replace(
                "        self.assertTrue(flag())",
                "        with self.subTest(value=flag()):\n            self.skipTest('later')",
            ),
            "1 of 1 tests skipped",
        )

    def test_required_only_a_skipped_class_is_not_measured(self) -> None:
        self.write_config(mutation_config(requires="tests"))
        skipped_class = SKIPPED_CLASS.replace("from pkg.app import flag\n", "").replace(
            "self.assertTrue(flag())", "self.fail('skipped test ran')",
        )
        self.assert_original_unmeasured(skipped_class, "0 tests ran")

    def test_configured_summary_of_only_skipped_cases_is_refused(self) -> None:
        self.write_config(mutation_config(requires="tests").replace(
            'tests_pattern = "^Ran ([0-9]+) tests? in"',
            'tests_pattern = "^Ran ([0-9]+) tests? in"\n'
            'skipped_pattern = "^pending=([0-9]+)$"',
        ))
        self.assert_original_unmeasured('print("pending=1")\n' + STRONG, "1 of 1 tests skipped")

    def test_required_mutant_that_skips_its_only_case_is_not_measured(self) -> None:
        self.write_config(mutation_config(requires="tests"))
        self.base_commit({
            "pkg/app.py": "def flag():\n    return False\n",
            "tests/test_app.py": STRONG.replace(
                "        self.assertTrue(flag())",
                "        if not flag():\n            self.skipTest('later')",
            ),
        })
        self.commit({"pkg/app.py": "def flag():\n    return True\n"})
        _result, _document, check = self.run_mutation()
        self.assertEqual(check["outcome"], "unsupported", check)
        self.assertIn("mutant run for pkg/app.py:flag: 1 of 1 tests skipped", report_text(check, "reason"))


class SignalDriverTests(MutationCase):
    """A signal-terminated test process is a check error, never a kill (decision 4)."""

    def assert_signal_error(self, stage: str) -> dict[str, object]:
        check = self.assert_check_error()
        reason = report_text(check, "reason")
        self.assertIn("pkg/app.py:flag", reason)
        self.assertIn(stage, reason)
        self.assertIn("terminated by signal", reason)
        self.assertIn(str(int(signal.SIGTERM)), reason)
        return check

    def test_mutant_signal_in_the_first_file_is_a_check_error(self) -> None:
        self.base_commit({
            "pkg/app.py": "def flag():\n    return False\n",
            "tests/test_app.py": KILL_ON_FALSY,
        })
        self.commit({"pkg/app.py": "def flag():\n    return True\n"})
        self.assert_signal_error("mutant run")

    def test_mutant_signal_after_an_earlier_file_completed_is_a_check_error(self) -> None:
        passing = (
            "import unittest\n"
            "from pkg.app import flag\n\n"
            "class SeenTests(unittest.TestCase):\n"
            "    def test_seen(self):\n"
            "        self.assertTrue(callable(flag))\n"
        )
        self.base_commit({
            "pkg/app.py": "def flag():\n    return False\n",
            "tests/test_a_pass.py": passing,
            "tests/test_b_kill.py": KILL_ON_FALSY,
        })
        self.commit({"pkg/app.py": "def flag():\n    return True\n"})
        self.assert_signal_error("mutant run")

    def test_original_signal_is_a_check_error(self) -> None:
        killing = KILL_ON_FALSY.replace(
            "        if not flag():\n            os.kill(os.getpid(), signal.SIGTERM)\n",
            "        os.kill(os.getpid(), signal.SIGTERM)\n",
        )
        self.base_commit({
            "pkg/app.py": "def flag():\n    return False\n",
            "tests/test_app.py": killing,
        })
        self.commit({"pkg/app.py": "def flag():\n    return True\n"})
        self.assert_signal_error("original tests")

    def test_required_suite_mutant_signal_is_a_check_error(self) -> None:
        self.write_config(mutation_config(requires="tests"))
        self.base_commit({
            "pkg/app.py": "def flag():\n    return False\n",
            "tests/test_app.py": KILL_ON_FALSY,
        })
        self.commit({"pkg/app.py": "def flag():\n    return True\n"})
        self.assert_signal_error("mutant run")

    def test_required_shard_worker_signal_is_a_check_error(self) -> None:
        shard_runner = (Path(__file__).resolve().parents[1] / "quality_gate" / "test_shards.py").as_posix()
        config = mutation_config(requires="tests").replace(
            '"-m", "unittest", "discover"', f'"{shard_runner}"',
        )
        self.write_config(config)
        killing = KILL_ON_FALSY.replace(
            "            os.kill(os.getpid(), signal.SIGTERM)",
            "            print('Ran 1 test in 0.001s\\n\\nFAILED (failures=1)', flush=True)\n"
            "            os.kill(os.getpid(), signal.SIGTERM)",
        )
        self.base_commit({
            "pkg/app.py": "def flag():\n    return False\n",
            "tests/test_first.py": STRONG.replace(
                "self.assertTrue(flag())", "self.assertTrue(callable(flag))",
            ),
            "tests/test_app.py": killing,
        })
        self.commit({"pkg/app.py": "def flag():\n    return True\n"})
        self.assert_signal_error("mutant run")

    def test_required_suite_original_signal_is_a_check_error(self) -> None:
        self.write_config(mutation_config(requires="tests"))
        killing = KILL_ON_FALSY.replace(
            "        if not flag():\n            os.kill(os.getpid(), signal.SIGTERM)\n",
            "        os.kill(os.getpid(), signal.SIGTERM)\n",
        )
        self.base_commit({
            "pkg/app.py": "def flag():\n    return False\n",
            "tests/test_app.py": killing,
        })
        self.commit({"pkg/app.py": "def flag():\n    return True\n"})
        self.assert_signal_error("original tests")


class DriverDeclarationTests(MutationCase):
    """Driver declarations govern modes at parse and execution time (decision 6)."""

    def test_requires_and_test_runner_together_are_refused_naming_both(self) -> None:
        self.write_config(mutation_config(requires="tests", test_runner="pytest"))
        with self.assertRaisesRegex(ConfigError, r"\.requires and .*\.test_runner"):
            adapters.load_config(self.repo)

    def test_policy_refuses_a_mode_missing_from_the_registered_runner(self) -> None:
        self.write_config(mutation_config(test_runner="unittest"))
        record = replace(
            adapters.language_drivers()["python"],
            mutation_runner=languages.MutationRunner(modes=("fixture",)),
        )
        registry = {**adapters.ADAPTERS, "mutation": engine.bind({"python": record})}
        with mock.patch.object(adapters, "ADAPTERS", registry), self.assertRaisesRegex(
            ConfigError, r"test_runner: expected one of fixture; got 'unittest'",
        ):
            adapters.load_config(self.repo)

    def test_unknown_test_runner_is_refused_at_execution(self) -> None:
        from support import fixture_check, fixture_context

        self.base_commit()
        spec = engine._MutationSpec(10, 20, 10, "bogus")
        check = fixture_check("mutation", "mutation", spec)
        context = replace(
            fixture_context(root=self.repo, check=check),
            base_override=DiffBaseOverride(base=DiffBase("HEAD", "--diff-base")),
        )
        result = engine._run_mutation(context)
        self.assertEqual(result.outcome, "error")
        reason = result.reason or ""
        self.assertIn("test_runner", reason)
        self.assertIn("'bogus'", reason)
        self.assertIn("unittest", reason)
        self.assertIn("pytest", reason)


class DriverEvidenceUnitTests(unittest.TestCase):
    """Deadline, evidence-refusal and signal wording at the driver boundary (decisions 4-5)."""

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

    def test_signal_without_a_returncode_still_names_the_execution(self) -> None:
        function = shape_function("def work():\n    return 1\n")
        with self.assertRaisesRegex(GateError, "terminated by signal"):
            engine._outcome(RunResult((), "signal", None), function)
        with self.assertRaisesRegex(GateError, "terminated by signal"):
            engine._baseline_passed(
                function, RunResult((), "signal", None), 1, 10,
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
    """Each extracted refusal and selection helper names its own evidence branches."""

    def test_baseline_failure_refusals(self) -> None:
        function = shape_function("def work():\n    return 1\n")
        with self.assertRaisesRegex(GateError, "could not run in the allowlisted"):
            engine._baseline_failure(
                function, languages.CohortResult(completed=False, error="boom"), 5,
            )
        engine._baseline_failure(
            function, languages.CohortResult(completed=True, error="boom"), 5,
        )
        with self.assertRaisesRegex(GateError, "do not pass.*boom"):
            engine._baseline_failure(
                function, languages.CohortResult(completed=True, failed=True, error="boom"), 5,
            )
        with self.assertRaisesRegex(GateError, "do not pass"):
            engine._baseline_failure(
                function, languages.CohortResult(completed=True, failed=True), 5,
            )
        engine._baseline_failure(function, languages.CohortResult(completed=True), 5)

    def test_over_budget_and_cohort_baseline_outcomes(self) -> None:
        function = shape_function("def work():\n    return 1\n")
        self.assertIsNone(engine._baseline_cohort(
            function, languages.CohortResult(completed=False, over_budget=True), 5, 10,
        ))
        with self.assertRaisesRegex(GateError, "over budget"):
            engine._over_budget_baseline(
                function, languages.CohortResult(completed=False, over_budget=True), 10, 10,
            )
        with self.assertRaisesRegex(MeasurementUnavailableError, "no completed tests in the original suite"):
            engine._baseline_cohort(
                function, languages.CohortResult(completed=False, reason="0 tests ran"), 10, 10,
            )
        for evidence in (None, python_lang._PytestEvidence((), (), ())):
            passed = languages.CohortResult(completed=True, evidence=evidence)
            with self.subTest(evidence=evidence):
                self.assertIs(engine._baseline_cohort(function, passed, 10, 10), passed)

    def test_unrun_error_refusal_branches(self) -> None:
        function = shape_function("def work():\n    return 1\n")
        with self.assertRaisesRegex(GateError, "the mutant run for .* failed: boom"):
            engine._unrun_error(
                function, languages.CohortResult(completed=False, error="boom"),
                "the mutant run", "failed",
            )
        engine._unrun_error(
            function, languages.CohortResult(completed=True, error="boom"),
            "the mutant run", "failed",
        )
        engine._unrun_error(
            function, languages.CohortResult(completed=False, failed=True, error="boom"),
            "the mutant run", "failed",
        )
        engine._unrun_error(
            function, languages.CohortResult(completed=False), "the mutant run", "failed",
        )
        self.assertEqual(
            engine._cohort_outcome(function, languages.CohortResult(completed=False, over_budget=True)),
            "timed out",
        )
        with self.assertRaisesRegex(MeasurementUnavailableError, "all skipped"):
            engine._cohort_outcome(function, languages.CohortResult(completed=False, reason="all skipped"))
        with self.assertRaisesRegex(GateError, "no summary"):
            engine._cohort_outcome(
                function, languages.CohortResult(completed=False, failed=True, reason="no summary"),
            )

    def test_an_unrun_file_after_an_earlier_failure_names_its_error(self) -> None:
        function = shape_function("def work():\n    return 1\n")
        with self.assertRaisesRegex(GateError, "mutant run for .*: could not start"):
            engine._cohort_outcome(
                function, languages.CohortResult(completed=False, failed=True, error="could not start"),
            )

    def test_required_outcome_reports_each_result_kind(self) -> None:
        function = shape_function("def work():\n    return 1\n")

        def no_reason(_result: RunResult, _remaining: float) -> str | None:
            return None

        def refused(_result: RunResult, _remaining: float) -> str | None:
            return "pattern did not match"

        suite = languages.MutationSuite((), (), verify=no_reason)
        self.assertEqual(
            engine._required_outcome(suite, function, RunResult((), "completed", 1), lambda: 5.0),
            "killed",
        )
        self.assertEqual(
            engine._required_outcome(suite, function, RunResult((), "completed", 0), lambda: 5.0),
            "survived",
        )
        self.assertEqual(
            engine._required_outcome(suite, function, RunResult((), "completed", 0), lambda: 0.0),
            "timed out",
        )
        self.assertEqual(
            engine._required_outcome(
                suite, function, RunResult((), "budget", None, timed_out=True), lambda: 5.0,
            ),
            "timed out",
        )
        refusing = languages.MutationSuite((), (), verify=refused)
        with self.assertRaisesRegex(GateError, "pattern did not match: ERR text"):
            engine._required_outcome(
                refusing, function,
                RunResult((), "completed", 1, stderr=b"ERR text"), lambda: 5.0,
            )
        with self.assertRaisesRegex(GateError, "pattern did not match: OUT text"):
            engine._required_outcome(
                refusing, function,
                RunResult((), "completed", 1, stdout=b"OUT text"), lambda: 5.0,
            )
        with self.assertRaisesRegex(MeasurementUnavailableError, "mutant run for"):
            engine._required_outcome(
                refusing, function, RunResult((), "completed", 0), lambda: 5.0,
            )

    def test_timed_out_reference_probe_cannot_supply_a_marker(self) -> None:
        function = shape_function("def work():\n    return 1\n")
        with mock.patch.object(Path, "is_file", return_value=True):
            with self.assertRaisesRegex(GateError, "could not check test references.*budget"):
                engine._reach_evidence(function, RunResult((), "budget", None), Path("marker"))

    def test_required_suite_verification_that_expires_reports_budget(self) -> None:
        function = shape_function("def work():\n    return 1\n")
        verifier = mock.Mock(return_value="pattern did not match")
        suite = languages.MutationSuite((), (), verify=verifier)
        times = iter((1.0, 0.0))
        result = RunResult((), "completed", 0)
        self.assertEqual(
            engine._required_outcome(suite, function, result, lambda: next(times)), "timed out",
        )
        verifier.assert_called_once_with(result, 1.0)

    def test_baseline_refusal_execution_kinds(self) -> None:
        function = shape_function("def work():\n    return 1\n")
        with self.assertRaisesRegex(GateError, "could not run in the allowlisted.*boom"):
            engine._baseline_refusal(
                function, RunResult((), "error", None, error="boom"),
            )
        engine._baseline_refusal(function, RunResult((), "completed", 0))

    def test_parse_runner_helpers(self) -> None:
        def table(fields: RawTable) -> PolicyTable:
            return PolicyTable(fields, Path("quality-gate.toml"), "checks.mutation")

        self.assertEqual(engine._parse_runner(table({}), ()), ("", None))
        self.assertEqual(
            engine._parse_runner(table({"requires": "tests"}), ("unittest",)),
            ("unittest", "tests"),
        )
        self.assertEqual(
            engine._parse_runner(table({"test_runner": "pytest"}), ("unittest", "pytest")),
            ("pytest", None),
        )

    def test_discovery_runner_filter_and_language_functions(self) -> None:
        discovery = languages.MutationRunner(
            test_files=lambda _context, _mode: [],
            cohorts=lambda _context, _functions, _files, _mode, _read: ({}, {}),
        )
        drivers = engine._SuiteDrivers(
            suites={"python": languages.MutationSuite((), ())},
            runners={
                "python": discovery,
                "other": discovery,
                "files-only": languages.MutationRunner(test_files=lambda _context, _mode: []),
                "bare": languages.MutationRunner(),
            },
        )
        self.assertEqual(set(engine._discovery_runners(drivers)), {"other"})
        source = "def work():\n    return 1\n"
        first = shape_function(source, path="pkg/app.py")
        second = shape_function(source, path="src/value.lisp")
        changed = engine._ChangedFunctions(
            functions=[first, second], drivers={},
            languages={"pkg/app.py": "python", "src/value.lisp": "lisp"}, referenced=set(),
        )
        self.assertEqual(engine._language_functions(changed, "python"), [first])
        self.assertEqual(engine._language_functions(changed, "lisp"), [second])
        self.assertEqual(engine._language_functions(changed, "bash"), [])

    def test_discovery_refuses_a_mode_the_selected_language_does_not_declare(self) -> None:
        from support import fixture_context

        function = shape_function("def work():\n    return 1\n")
        changed = engine._ChangedFunctions(
            [function], {}, {function.path: "first"}, set(),
        )
        discover = languages.MutationRunner(
            modes=("custom",), test_files=lambda _context, _mode: [],
            cohorts=lambda _context, _functions, _paths, _mode, _read: ({}, {}),
        )
        drivers = engine._SuiteDrivers(suites={}, runners={"empty": discover, "first": discover})
        spec = engine._MutationSpec(10, 20, 10, "other")
        with self.assertRaisesRegex(MeasurementUnavailableError, "first: test_runner 'other'.*custom"):
            engine._discovery_cohorts(fixture_context(), spec, changed, drivers, engine._SelectedSources())

    def test_elisp_driver_refuses_a_required_suite_for_another_language(self) -> None:
        from support import fixture_context

        spec = python_tests.parse_spec(
            {"run": ["{python}", "-m", "unittest"], "tests_pattern": r"^Ran (\d+) tests?"},
            Path("quality-gate.toml"), "checks.unit",
        )
        check = fixture_check("unit", "tests", spec)
        runner = adapters.language_drivers()["lisp"].mutation_runner
        assert runner is not None
        drivers = engine._SuiteDrivers(suites={}, runners={"lisp": runner})
        with self.assertRaisesRegex(
            GateError, "Emacs Lisp mutation requires a tests check with a lisp runner",
        ):
            engine._suite_for_language(fixture_context(), "lisp", (check,), drivers)

    def test_bash_reports_a_required_suite_from_an_unsupported_producer(self) -> None:
        from support import fixture_context

        check = fixture_check("unit", "tests")
        runner = adapters.language_drivers()["bash"].mutation_runner
        assert runner is not None
        drivers = engine._SuiteDrivers(suites={}, runners={"bash": runner})
        with self.assertRaisesRegex(MeasurementUnavailableError, "bash: no supported test runner"):
            engine._suite_for_language(fixture_context(), "bash", (check,), drivers)

    def test_explicit_required_suite_cannot_fall_through_to_python_discovery(self) -> None:
        from support import fixture_context

        check = fixture_check("unit", "tests")
        runner = adapters.language_drivers()["python"].mutation_runner
        assert runner is not None
        drivers = engine._SuiteDrivers(suites={}, runners={"python": runner})
        with self.assertRaisesRegex(MeasurementUnavailableError, "python: no supported test runner"):
            engine._suite_for_language(fixture_context(), "python", (check,), drivers)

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
