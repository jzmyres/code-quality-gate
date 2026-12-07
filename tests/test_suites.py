"""Policy and execution tests for the shared test-suite rule."""
from __future__ import annotations

from support import PYTHON_TEST_HEADER, FixtureCase, output, report_rows
from support_elisp_tests import MODULE, SUITE, config as elisp_config
from support_python_tests import tests_config

from quality_gate import adapters, policy


class SuitesTests(FixtureCase):
    """Exercise the suite rule through policy loading and check execution."""

    def test_tests_adapter_runs_the_runner_its_sub_table_names(self) -> None:
        """Collect native result IDs from each runner selected by policy."""
        (self.repo / "a.py").unlink()
        python_source = PYTHON_TEST_HEADER + """
class Sample(unittest.TestCase):
    def test_passes(self):
        self.assertEqual(2 + 2, 4)
"""
        cases = (
            ("python", tests_config(), "tests", "test_sample.Sample.test_passes",
             {"tests/test_sample.py": python_source}),
            ("lisp", elisp_config(), "legacy-tests", "sample-one",
             {"src/core.el": MODULE, "tests/suite.el": SUITE}),
        )
        for language, config, check_id, test_id, files in cases:
            with self.subTest(language=language):
                self.write_config(config)
                for filename, source in files.items():
                    self.add_file(filename, source)
                try:
                    result, document = self.run_json("--only", check_id, env=self.default_tool_env())
                finally:
                    for filename in files:
                        (self.repo / filename).unlink()
                self.assertEqual(result.returncode, 0, output(result))
                check = self.check_by_id(document, check_id)
                self.assertEqual(check["adapter"], "tests")
                self.assertEqual(check["outcome"], "pass")
                self.assertIn(test_id, [row["id"] for row in report_rows(check, "test_results")])

    def test_tests_check_needs_exactly_one_known_runner(self) -> None:
        """Reject an absent, ambiguous or unsupported runner table."""

        header, runner = tests_config().split("\n[checks.tests.python]\n", 1)
        runner, rules = runner.split("\n[[rule]]", 1)
        python = "[checks.tests.python]\n" + runner
        lisp = '[checks.tests.lisp]\nsuite = "tests/suite.el"\n'
        for tables in ("", python + lisp, "[checks.tests.bash]\n"):
            with self.subTest(tables=tables):
                self.write_config(f"{header}\n{tables}\n[[rule]]{rules}")
                with self.assertRaisesRegex(
                    policy.ConfigError,
                    r"checks\.tests: expected exactly one suite runner table \(lisp, python\)",
                ):
                    adapters.load_config(self.repo)

    def test_tests_check_reports_unknown_scalar_keys(self) -> None:
        """Report an unknown check-level scalar before choosing the runner table."""
        config = tests_config()
        heading = "[checks.tests.python]\n"
        header, runner = config.split(heading, 1)
        _, rules = runner.split("\n[[rule]]", 1)
        for key, invalid in (
            ("thresold", config.replace(heading, f"thresold = 7\n{heading}")),
            ("python", f'{header}python = "unittest"\n\n[[rule]]{rules}'),
        ):
            with self.subTest(key=key):
                self.write_config(invalid)
                with self.assertRaisesRegex(policy.ConfigError, rf"checks\.tests\.{key}: unknown key"):
                    adapters.load_config(self.repo)

    def test_coverage_requirement_names_the_missing_evidence(self) -> None:
        """Refuse a suite that cannot provide the requested coverage language."""
        self.add_file("src/core.el", MODULE)
        self.add_file("tests/suite.el", SUITE)
        for language in ("python", "bash"):
            with self.subTest(language=language):
                self.write_config(elisp_config() + f"""
[checks.crap]
adapter = "crap"
tier = 1
enforcement = "enforced"
requires = "legacy-tests"
[checks.crap.{language}]
""")
                with self.assertRaisesRegex(
                    policy.ConfigError,
                    rf"checks\.crap\.requires: 'legacy-tests' runs lisp; "
                    rf"{language} coverage needs a tests check with a python runner",
                ):
                    adapters.load_config(self.repo)

    def test_retired_suite_adapters_report_an_unknown_adapter(self) -> None:
        """Report retired runner names with the standard unknown-adapter error."""
        config = tests_config()
        for adapter in ("python_tests", "elisp_tests"):
            with self.subTest(adapter=adapter):
                old_policy = config.replace('adapter = "tests"', f'adapter = "{adapter}"')
                self.write_config(old_policy.replace("[checks.tests.python]\n", ""))
                with self.assertRaises(policy.ConfigError) as error:
                    adapters.load_config(self.repo)
                message = str(error.exception)
                self.assertNotIn("sub-table", message)
                self.assertRegex(
                    message,
                    rf"checks\.tests\.adapter: expected one of .*\btests\b.*, got str {adapter!r}$",
                )
