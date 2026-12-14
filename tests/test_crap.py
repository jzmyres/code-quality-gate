"""Test the shared CRAP score and finding conversion."""
import unittest

from support import BASE_CONFIG, PYTHON_TEST_HEADER, FixtureCase, output, report_rows
from support_elisp_tests import MODULE

from quality_gate import crap
from quality_gate.ratchet import Finding, Location

from quality_gate.adapter_core import Measurement, Reporting

__all__ = ()


CRAP_CHECK = """
[checks.crap]
adapter = "crap"
enforcement = "enforced"
requires = "python-tests"
"""


class CrapCheckTests(FixtureCase):
    def test_crap_check_measures_the_language_its_sub_table_names(self) -> None:
        self.add_file("a.py", "def increment(value):\n    return value + 1\n")
        self.add_file(
            "tests/test_increment.py",
            PYTHON_TEST_HEADER
            + "from a import increment\n\n"
            + "class IncrementTests(unittest.TestCase):\n"
            + "    def test_increment(self):\n        self.assertEqual(increment(1), 2)\n",
        )
        self.add_file("src/core.el", MODULE)
        self.add_file(
            "tests/suite.el",
            "(require 'ert)\n"
            "(ert-deftest sample-one () (should (= (sample-used 1) 2)))\n"
            "(ert-deftest sample-two () (should (= (sample-unused 1) 3)))\n"
            "(ert-run-tests-batch-and-exit t)\n",
        )
        self.write_config(BASE_CONFIG.replace(
            'checks = ["smoke"]', 'checks = ["python-tests", "crap"]',
        ).replace(
            'pattern = "*.py"', 'pattern = "a.py"',
        ) + r"""
[checks.python-tests]
adapter = "tests"
enforcement = "enforced"
[checks.python-tests.python]
run = ["{python}", "-m", "unittest", "discover", "-s", "tests"]
tests_pattern = '^Ran (\d+) tests? in'

[checks.lisp-tests]
adapter = "tests"
enforcement = "enforced"
[checks.lisp-tests.lisp]
suite = "tests/suite.el"

[classes.lisp]
code = true
description = "Lisp source"
checks = ["lisp-tests", "lisp-crap"]
[classes.suite]
code = true
description = "Test suites"
checks = ["smoke"]
[[rule]]
pattern = "src/*.el"
class = "lisp"
reason = "Lisp source"
[[rule]]
pattern = "tests/*"
class = "suite"
reason = "Test suites"
""" + CRAP_CHECK + """
[checks.crap.python]

[checks.lisp-crap]
adapter = "crap"
enforcement = "enforced"
requires = "lisp-tests"
[checks.lisp-crap.lisp]
""")
        result, document = self.run_json("--only", "crap", "lisp-crap", env=self.default_tool_env())
        self.assertEqual(result.returncode, 0, output(result))
        for check, expected in (
            ("crap", {"a.py:<module>", "a.py:increment"}),
            ("lisp-crap", {
                "src/core.el:sample-used",
                "src/core.el:sample-unused",
                'src/core.el:["sample-used",[null,1]]',
            }),
        ):
            with self.subTest(check=check):
                rows = report_rows(self.check_by_id(document, check), "findings")
                self.assertEqual({row["subject"] for row in rows}, expected)

    def test_crap_check_needs_exactly_one_known_language(self) -> None:
        from quality_gate.adapters import load_config
        from quality_gate.policy import ConfigError

        for tables in ("", "[checks.crap.python]\n[checks.crap.lisp]\n", "[checks.crap.toml]\n"):
            with self.subTest(tables=tables):
                self.write_config(BASE_CONFIG + CRAP_CHECK + tables)
                with self.assertRaisesRegex(
                    ConfigError,
                    r"checks\.crap: expected exactly one CRAP language table \(bash, lisp, python\)",
                ):
                    load_config(self.repo)

    def test_crap_check_reports_an_unknown_scalar_key(self) -> None:
        from quality_gate.adapters import load_config
        from quality_gate.policy import ConfigError

        self.write_config(BASE_CONFIG + CRAP_CHECK + "thresold = 7\n[checks.crap.python]\n")
        with self.assertRaisesRegex(ConfigError, r"checks\.crap\.thresold: unknown key"):
            load_config(self.repo)

    def test_retired_crap_adapters_report_an_unknown_adapter(self) -> None:
        from quality_gate.adapters import load_config
        from quality_gate.policy import ConfigError

        for adapter in ("python_crap", "elisp_crap", "shell_crap"):
            with self.subTest(adapter=adapter):
                old_check = CRAP_CHECK.replace('adapter = "crap"', f'adapter = "{adapter}"')
                self.write_config(BASE_CONFIG + old_check)
                with self.assertRaises(ConfigError) as error:
                    load_config(self.repo)
                message = str(error.exception)
                self.assertNotIn("sub-table", message)
                self.assertRegex(
                    message,
                    rf"checks\.crap\.adapter: expected one of .*\bcrap\b.*, got str {adapter!r}$",
                )


class CrapTests(unittest.TestCase):
    def test_scores_preserve_measurements_at_coverage_boundaries(self) -> None:
        for hits, value in ((0, 20.0), (1, 6.0), (2, 4.0)):
            with self.subTest(hits=hits):
                record = Measurement(
                    "example.py:f", "example.py", 2, 7, 4, 2, hits,
                    Reporting("statements", "executed", "no coverage statements in the measured span"),
                    {"excluded_lines": [5]},
                )
                scored = crap.score([record])
                self.assertEqual(scored.failures, [])
                self.assertEqual(scored.findings, [
                    Finding("example.py:f", value, "example.py:2-7",
                            {"cc": 4, "statements": 2, "executed": hits, "excluded_lines": [5]},
                            (Location("example.py", 2, 7),),
                            threshold=0.0 if hits == 0 else None),
                ])

    def test_zero_points_never_produce_a_finding(self) -> None:
        records = [
            Measurement(
                "example.py:f", "example.py", 2, 7, 4, 0, 0,
                Reporting("statements", "executed", "no coverage statements in the measured span"),
            ),
            Measurement(
                "example.el:f", "example.el", 2, 7, 4, 0, 0,
                Reporting("points", "hits", "no Edebug stop point in this definition", line_only=True),
            ),
        ]
        scored = crap.score(records)
        self.assertEqual(scored.findings, [])
        self.assertEqual(scored.failures, [
            "example.py:f: unmeasured (no coverage statements in the measured span at example.py:2-7)",
            "example.el:f: unmeasured (no Edebug stop point in this definition at example.el:2)",
        ])
