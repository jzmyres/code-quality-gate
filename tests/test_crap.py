"""Test the shared CRAP score and finding conversion."""
import contextlib
import importlib
import io
import unittest
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from unittest import mock

from support import (
    PARTIAL_EXIT,
    BASE_CONFIG, PYTHON_TEST_HEADER, FixtureCase, fixture_check, fixture_config, output, report_rows,
)
from support_crap import crap_descriptor
from support_elisp_tests import MODULE

from quality_gate import adapter_core, adapters, crap, elisp_tests, policy
from quality_gate.crap_evidence import CrapDriver, CrapFacts, CrapUnmeasured
from quality_gate.gate_result import CheckResult, CheckRun
from quality_gate.languages import Language
from quality_gate.thresholds import FindingResult, Location

from quality_gate.adapter_core import Measurement, Reporting

__all__ = ()


CRAP_CHECK = """
[checks.crap]
adapter = "crap"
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
        self.write_config(BASE_CONFIG + r"""
[checks.python-tests]
adapter = "tests"
[checks.python-tests.python]
run = ["{python}", "-m", "unittest", "discover", "-s", "tests"]

[checks.lisp-tests]
adapter = "tests"
[checks.lisp-tests.lisp]
suite = "tests/suite.el"

""" + CRAP_CHECK + """
[checks.crap.python]

[checks.lisp-crap]
adapter = "crap"
[checks.lisp-crap.lisp]
""")
        result, document = self.run_json("--only", "crap", "lisp-crap", env=self.default_tool_env())
        self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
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

        for tables in ("", "[checks.crap.python]\n[checks.crap.lisp]\n"):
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

        for key, value in (("thresold", "7"), ("threshold", "{}"), ("toml", "{}")):
            with self.subTest(key=key):
                self.write_config(BASE_CONFIG + CRAP_CHECK + f"{key} = {value}\n[checks.crap.python]\n")
                with self.assertRaisesRegex(
                    ConfigError,
                    rf"checks\.crap\.{key}: unknown key; .*"
                    "allowed keys: adapter, bash, lisp, python, reasons",
                ):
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


class CrapLanguageStepTests(unittest.TestCase):
    def _check(self, language: str, threshold: int = 6) -> object:
        return replace(
            fixture_check("crap", "crap"), id=f"crap-{language}", threshold=threshold,
            required=("tests",), descriptor=crap_descriptor(language),
        )

    def _context(
        self, language: str, prior: dict[str, CheckResult],
        drivers: Mapping[str, Language], *, threshold: int = 6,
    ) -> adapter_core.AdapterContext:
        path, class_name = {
            "python": ("sample.py", "python"),
            "lisp": ("sample.el", "lisp"),
            "bash": ("sample.sh", "bash"),
        }[language]
        tests = fixture_check("tests", "tests")
        check = self._check(language, threshold)
        assert isinstance(check, policy.CheckDef)
        config = fixture_config(Path("."), checks={"tests": tests, check.id: check})
        return adapters.AdapterContext(
            Path("."), config, check, [path], {path: class_name}, "check: crap",
            prior, Path("."), language_drivers=drivers, inventory_files=[path],
        )

    def _passing_prior(self) -> dict[str, CheckResult]:
        tests = fixture_check("tests", "tests")
        return {"tests": CheckRun(tests, "check: tests").result("pass")}

    def test_each_registered_language_runs_each_crap_step(self) -> None:
        drivers = dict(adapters.language_drivers())
        registered = {
            name: record.crap for name, record in drivers.items() if record.crap is not None
        }
        self.assertCountEqual(registered, ["bash", "lisp", "python"])
        samples = {
            "python": ("sample.py", "python"),
            "lisp": ("sample.el", "lisp"),
            "bash": ("sample.sh", "bash"),
        }
        for language in registered:
            with self.subTest(step="suites", language=language):
                with mock.patch.object(
                    elisp_tests, "run", side_effect=AssertionError("Emacs ran before the suites step"),
                ):
                    result = crap._run(self._context(language, {}, drivers))
                self.assertEqual(result.outcome, "unsupported")
                self.assertEqual(result.reason, "coverage unreliable: tests did not pass")
            with self.subTest(step="instrumented", language=language):
                with mock.patch.object(crap, "selection_classes", return_value=[]):
                    result = crap._run(
                        self._context(language, self._passing_prior(), drivers),
                    )
                path = samples[language][0]
                self.assertEqual(result.outcome, "error")
                self.assertIn(
                    f"{path} must also be instrumented by required check tests", result.reason or "",
                )
        driver_type = vars(crap).get("CrapDriver")
        facts_type = vars(crap).get("CrapFacts")
        for step in ("duplicates", "unmeasured", "no subjects", "score", "verdict"):
            with self.subTest(step=step):
                self.assertIsNotNone(driver_type)
                self.assertIsNotNone(facts_type)
                assert driver_type is not None and facts_type is not None
                for language in registered:
                    path = samples[language][0]
                    facts: dict[str, object] = {}
                    if step == "duplicates":
                        records = [
                            Measurement(
                                f"{path}:same", path, line, line + 1, 1, 1, 1,
                                Reporting("statements", "executed", "no coverage"),
                            )
                            for line in (1, 3)
                        ]
                    elif step == "unmeasured":
                        records = [
                            Measurement(
                                f"{path}:empty", path, 2, 4, 1, 0, 0,
                                Reporting("points", "hits", "no points"),
                            ),
                        ]
                    elif step == "no subjects":
                        records = []
                        evidence = importlib.import_module("quality_gate.crap_evidence")
                        facts["unmeasured_files"] = (evidence.CrapUnmeasured(path, "no trace"),)
                    else:
                        records = [
                            Measurement(
                                f"{path}:scored", path, 2, 4, 3, 2, 1,
                                Reporting("statements", "executed", "no coverage"),
                            ),
                        ]
                        facts["excluded_lines"] = {path: (3,)}
                    fake_record = replace(
                        drivers[language],
                        crap=driver_type(
                            measure=lambda _context, _selected, _facts=facts,
                            _records=records, _type=facts_type: _type(_records, **_facts),
                            check_id=f"crap-{language}", metric_version="fixture/1",
                        ),
                    )
                    effective = dict(drivers)
                    effective[language] = fake_record
                    result = crap._run(self._context(
                        language, self._passing_prior(), effective,
                        threshold=4 if step == "verdict" else 6,
                    ))
                    with self.subTest(language=language):
                        if step == "duplicates":
                            self.assertEqual(result.outcome, "fail")
                            self.assertIn(
                                f"duplicate function identity {path}:same: "
                                f"{path}:1 and {path}:3",
                                result.reason or "",
                            )
                        elif step == "unmeasured":
                            self.assertEqual(result.outcome, "fail")
                            self.assertEqual(
                                result.reason,
                                f"{path}:empty: unmeasured (no points at {path}:2-4)",
                            )
                            self.assertEqual(result.findings, [])
                        elif step == "no subjects":
                            self.assertEqual(result.outcome, "unsupported")
                            self.assertEqual(result.reason, "no subjects measured by the required suite")
                            self.assertEqual(result.partial_evidence, {language: f"{path}: no trace"})
                        elif step == "score":
                            self.assertEqual(result.outcome, "pass")
                            finding, = result.findings
                            assert isinstance(finding, FindingResult)
                            self.assertAlmostEqual(finding.value, 4.125)
                            self.assertEqual(result.excluded_lines, {path: (3,)})
                        else:
                            self.assertEqual(result.outcome, "fail")
                            finding, = result.findings
                            assert isinstance(finding, FindingResult)
                            self.assertTrue(finding.blocking)
                            self.assertAlmostEqual(finding.value, 4.125)

    def test_partial_coverage_names_open_functions_and_unmeasured_files(self) -> None:
        reporting = Reporting("statements", "executed", "no coverage")
        rows = {
            "unexecuted": (2, 2, 0), "short": (3, 2, 1), "covered": (6, 2, 2), "partly": (5, 2, 1),
        }
        facts = CrapFacts(
            [
                Measurement(f"sample.py:{name}", "sample.py", 2, 4, *counts, reporting)
                for name, counts in rows.items()
            ],
            (CrapUnmeasured("sample.py", "no trace"),),
        )
        drivers = dict(adapters.language_drivers())
        drivers["python"] = replace(drivers["python"], crap=CrapDriver(
            measure=lambda _context, _selected: facts, check_id="crap-python", metric_version="fixture/1",
        ))
        context = self._context("python", self._passing_prior(), drivers)
        result = crap._run(replace(context, partial_coverage=True))
        self.assertEqual(result.outcome, "pass")
        self.assertEqual(
            [finding.subject for finding in result.findings if isinstance(finding, FindingResult)],
            ["sample.py:covered", "sample.py:short"],
        )
        incomplete = "no verdict yet: incomplete coverage: remaining tests have not run"
        self.assertEqual(
            [
                (row["subject"], row["reason"], row["language"], row["paths"], row["detail"])
                for row in result.ledger if row.get("kind") == "pending"
            ],
            [
                (subject, reason, "python", ["sample.py"],
                 {"location": location, "remedy": "python3 -I qg.py check --full"})
                for subject, reason, location in (
                    ("sample.py:unexecuted", incomplete, "sample.py:2-4"),
                    ("sample.py:partly", incomplete, "sample.py:2-4"),
                    ("sample.py", "no verdict yet: no trace", "sample.py"),
                )
            ],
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
                self.assertEqual([vars(finding) for finding in scored.findings], [{
                    "subject": "example.py:f", "value": value, "location": "example.py:2-7",
                    "measurement": {"cc": 4, "statements": 2, "executed": hits, "excluded_lines": [5]},
                    "locations": (Location("example.py", 2, 7),), "kind": "metric",
                    "threshold": 0.0 if hits == 0 else None, "rule": "crap/score",
                    "message": "",
                }])

    def test_a_subject_without_points_fails_the_check_and_keeps_its_measurement(self) -> None:
        record = Measurement("a.sh:empty", "a.sh", 1, 3, 1, 0, 0, Reporting("points", "hits", "no commands"))
        run = CheckRun(replace(fixture_check("crap", "crap"), threshold=6), "check: crap")
        stderr, stdout = io.StringIO(), io.StringIO()
        with contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(stdout):
            failed = crap.judge_scores(run, crap.score([record]), ("subjects", "subject"), {"functions": 0})
            scores = crap.score([replace(record, points=2, hits=2)])
            passed = crap.judge_scores(run, scores, ("subjects", "subject"), {"functions": 1})
        failure = "a.sh:empty: unmeasured (no commands at a.sh:1-3)"
        self.assertEqual(
            (failed.outcome, failed.reason, failed.measurement), ("fail", failure, {"functions": 0}),
        )
        self.assertEqual((stderr.getvalue(), stdout.getvalue()), ("", ""))
        self.assertEqual((passed.outcome, passed.measurement), ("pass", {"functions": 1}))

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
