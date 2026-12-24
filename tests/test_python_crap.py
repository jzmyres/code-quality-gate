"""Tests for Python CRAP measurement, its complexity table and its ratchet."""
from __future__ import annotations

import ast
import configparser
import importlib
import io
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from typing import NotRequired, TypedDict, TypeGuard
from unittest import mock

from support import report_field, report_rows, report_text, report_value
from support import (
    GATE,
    PYTHON_TEST_HEADER,
    DrivenClock,
    FixtureCase,
    copy_tree_writable,
    output,
)
from support_crap import crap_config
from quality_gate import adapters
from quality_gate.policy import CheckDef

__all__ = ()

sys.path.insert(0, str(GATE))
python_crap = importlib.import_module("quality_gate.python_crap")
gate_result = importlib.import_module("quality_gate.gate_result")


class _CrapMeasurement(TypedDict):
    cc: int
    executed: int
    statements: int
    excluded_lines: list[int]


class _CrapFinding(TypedDict):
    subject: str
    value: float
    threshold: float | None
    blocking: bool
    measurement: NotRequired[_CrapMeasurement]


def _crap_measurement(value: object) -> TypeGuard[_CrapMeasurement]:
    return (
        isinstance(value, dict)
        and all(isinstance(value.get(key), int) for key in ("cc", "executed", "statements"))
        and isinstance(lines := value.get("excluded_lines"), list)
        and all(isinstance(line, int) for line in lines)
    )


def _crap_finding(value: object) -> TypeGuard[_CrapFinding]:
    return (
        isinstance(value, dict)
        and isinstance(value.get("subject"), str)
        and isinstance(value.get("value"), (int, float))
        and isinstance(value.get("blocking"), bool)
        and ("measurement" not in value or _crap_measurement(value["measurement"]))
    )


class PythonCrapTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        (self.repo / "a.py").unlink()
        self.add_file("pkg/__init__.py", "")
        self.write_config(crap_config())

    def add_tests(self, body: str, name: str = "test_sample") -> None:
        self.add_file(
            f"tests/{name}.py",
            PYTHON_TEST_HEADER + "\nclass Sample(unittest.TestCase):\n" + body,
        )

    def add_default_test(self) -> None:
        self.add_tests(
            "    def test_ok(self):\n        self.assertTrue(True)\n"
        )



    def run_crap(
        self, *, env: dict[str, str] | None = None
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object], dict[str, object]]:
        result, document = self.run_json(
            env=env or self.default_tool_env()
        )
        return result, document, self.check_by_id(document, "crap")

    def findings(self, check: dict[str, object]) -> dict[str, _CrapFinding]:
        rows = check["findings"]
        assert isinstance(rows, list)
        findings = {}
        for row in rows:
            assert _crap_finding(row), row
            findings[row["subject"]] = row
        return findings

    def public_rows(self, check: dict[str, object]) -> dict[object, object]:
        return {
            row["subject"]: row.get("public")
            for row in report_rows(check, "measurement", "function_measurements")
        }

    def assert_only_unexecuted(self, check: dict[str, object], expected: str) -> None:
        findings = self.findings(check)
        self.assertEqual(
            [subject for subject, row in findings.items() if row["blocking"]],
            [expected],
        )
        finding = findings[expected]
        self.assertEqual(finding["value"], 2.0)
        self.assertEqual(finding["threshold"], 0.0)
        self.assertEqual(finding["measurement"]["executed"], 0)
        self.assertGreater(finding["measurement"]["statements"], 0)

    def test_crap_uses_the_smaller_of_line_and_branch_coverage(self) -> None:
        self.add_file(
            "pkg/choice.py",
            "def choose(flag):\n    if flag:\n        flag = True\n    return int(flag)\n\n\n"
            "def early(flag):\n    if flag:\n        return 1\n"
            "    x = 2\n    y = 3\n    return x + y\n",
        )
        self.add_tests(
            "    def test_choice(self):\n"
            "        from pkg.choice import choose, early\n"
            "        self.assertEqual(choose(True), 1)\n"
            "        self.assertEqual(early(True), 1)\n"
        )
        config = crap_config(threshold=2)
        expected = {
            "line": ("python-lines/1", 2.0, 2.864),
            "branch": ("python-lines-branches/1", 2.5, 2.864),
        }
        for mode, (metric_version, choose, early) in expected.items():
            with self.subTest(mode=mode):
                self.write_config(config.replace(
                    "[checks.tests.python]", f'[checks.tests.python]\ncoverage = "{mode}"',
                ))
                result, document, crap = self.run_crap()
                tests = self.check_by_id(document, "tests")
                self.assertEqual(tests["outcome"], "pass", output(result))
                self.assertEqual(report_value(tests, "measurement", "coverage_mode"), mode)
                self.assertEqual(report_value(crap, "measurement", "coverage_mode"), mode)
                self.assertEqual(crap["metric_version"], metric_version)
                findings = self.findings(crap)
                self.assertAlmostEqual(findings["pkg/choice.py:choose"]["value"], choose)
                self.assertAlmostEqual(findings["pkg/choice.py:early"]["value"], early)
                measurement = findings["pkg/choice.py:choose"].get("measurement", {})
                self.assertEqual("branches" in measurement, mode == "branch")

    def test_branch_scoring_ignores_the_no_branch_pragma(self) -> None:
        self.add_file(
            "pkg/choice.py",
            "def choose(flag):\n    if flag:  # pragma: no branch\n        flag = 2\n    return flag\n",
        )
        self.add_tests(
            "    def test_choice(self):\n"
            "        from pkg.choice import choose\n"
            "        self.assertEqual(choose(True), 2)\n"
        )
        config = crap_config(threshold=2)
        self.write_config(config.replace(
            "[checks.tests.python]", '[checks.tests.python]\ncoverage = "branch"',
        ))
        result, _document, crap = self.run_crap()
        measurement = self.findings(crap)["pkg/choice.py:choose"].get("measurement", {})
        self.assertEqual(measurement.get("branches"), 2, output(result))
        self.assertEqual(measurement.get("covered_branches"), 1, output(result))

    def test_fractional_excess_over_the_mark_is_printed_exactly(self) -> None:
        self.write_config(crap_config(threshold=6))
        total, cut = 10000, 4980
        head = [
            "def split(stop):", "    if stop < 0:", "        return -1",
            "    if stop < 1:", "        return 0",
        ]
        body = [f"    part{index} = {index}" for index in range(total)]
        source = "\n".join([
            *head, *body[:cut], "    if stop == 5000:", f"        return part{cut - 1}",
            *body[cut:], f"    return part{total - 1}",
        ]) + "\n"
        self.add_file("pkg/split.py", source)
        self.add_tests(
            "    def test_split(self):\n"
            "        from pkg.split import split\n"
            f"        self.assertEqual(split(5000), {cut - 1})\n"
        )
        result, _document, check = self.run_crap()
        self.assertEqual(result.returncode, 1, output(result))
        finding, = [
            row for row in report_rows(check, "findings") if row["subject"] == "pkg/split.py:split"
        ]
        value = report_field(finding, float, "value")
        self.assertEqual(f"{value:.1f}", "6.0")
        self.assertGreater(value, 6.0)
        self.assertIn(f"value {value!r} exceeds threshold 6.0", result.stderr)


    def test_branch_mode_without_arcs_is_an_error(self) -> None:
        from quality_gate.coverage_tool import CoverageMode, coverage_config_text, import_coverage
        from quality_gate.policy import GateError

        source = self.add_file("pkg/one.py", "def one():\n    return 1\n")
        evidence = self.base / "combined" / ".coverage"
        evidence.parent.mkdir()
        line_data = import_coverage().CoverageData(str(evidence))
        line_data.add_lines({str(source): [1, 2]})
        line_data.write()
        with self.assertRaises(GateError) as raised:
            python_crap._measure_records(
                self.repo, ["pkg/one.py"], evidence, coverage_config_text(self.repo, CoverageMode.BRANCH),
            )
        message = str(raised.exception)
        self.assertIn(str(evidence), message)
        self.assertIn("no arcs", message)
        records, failures = python_crap._measure_records(
            self.repo, ["pkg/one.py"], evidence, coverage_config_text(self.repo, CoverageMode.LINE),
        )
        self.assertEqual(failures, [])
        self.assertIn("pkg/one.py:one", [record.identity for record in records])

    def test_unexecuted_coverage_scores_every_line_as_missed(self) -> None:
        from quality_gate import coverage_tool
        from quality_gate.policy import GateError

        source = self.add_file("pkg/one.py", "def one():\n    return 1\n")
        for mode in coverage_tool.CoverageMode:
            with self.subTest(mode=mode):
                settings = coverage_tool.coverage_config_text(self.repo, mode)
                with self.assertRaisesRegex(Exception, "cannot write coverage data at") as refused:
                    coverage_tool.write_unexecuted_coverage(source / ".coverage", settings, [str(source)])
                self.assertIsInstance(refused.exception, GateError)
                evidence = self.base / mode / ".coverage"
                coverage_tool.write_unexecuted_coverage(evidence, settings, [str(source)])
                self.assertTrue(evidence.is_file())
                records, failures = python_crap._measure_records(
                    self.repo, ["pkg/one.py"], evidence, settings,
                )
                self.assertEqual(failures, [])
                measured = {record.identity: (record.points, record.hits) for record in records}
                self.assertEqual(measured["pkg/one.py:one"], (1, 0))

    def test_unusable_coverage_evidence_is_refused_on_load(self) -> None:
        from quality_gate.coverage_tool import (
            CoverageMode, coverage_config_data, coverage_config_text, import_coverage,
        )
        from quality_gate.policy import GateError

        source = self.add_file("pkg/one.py", "def one():\n    return 1\n")
        coverage = import_coverage()

        def missing(evidence: Path) -> None:
            pass

        def empty(evidence: Path) -> None:
            written = coverage.CoverageData(str(evidence))
            written.add_lines({})
            written.write()

        def line_data(evidence: Path) -> None:
            written = coverage.CoverageData(str(evidence))
            written.add_lines({str(source): [1, 2]})
            written.write()

        cases = (
            ("missing file", missing, CoverageMode.LINE, "expected at least one measured file"),
            ("empty data", empty, CoverageMode.LINE, "expected at least one measured file"),
            ("line data in branch mode", line_data, CoverageMode.BRANCH, "no arcs"),
        )
        for name, write, mode, expected in cases:
            with self.subTest(case=name):
                evidence = self.base / name / ".coverage"
                evidence.parent.mkdir()
                write(evidence)
                settings = coverage_config_text(self.repo, mode)
                cover = coverage.Coverage(config_file=coverage_config_data(settings, evidence))
                with self.assertRaises(GateError) as raised:
                    python_crap._load_usable_evidence(cover, evidence, branch=mode is CoverageMode.BRANCH)
                self.assertIn(str(evidence), str(raised.exception))
                self.assertIn(expected, str(raised.exception))

    def test_evidence_is_removed_with_the_run_directory(self) -> None:
        self.add_file("pkg/one.py", "def one():\n    return 1\n")
        self.add_tests("    def test_one(self):\n        from pkg.one import one\n"
                       "        self.assertEqual(one(), 1)\n")
        _result, document = self.run_evidence_check()
        self.assertEqual(self.check_by_id(document, "tests")["outcome"], "pass")
        crap = self.check_by_id(document, "crap")
        self.assertEqual(crap["outcome"], "pass")
        measurement = self.findings(crap)["pkg/one.py:one"]["measurement"]
        self.assertGreater(measurement["executed"], 0)
        self.assertEqual(measurement["executed"], measurement["statements"])

    def test_function_measurements_report_public_names(self) -> None:
        self.add_tests(
            "    def test_api(self):\n"
            "        import pkg.api\n"
            "        self.assertEqual(pkg.api.run(), 1)\n"
            "        self.assertEqual(pkg.api._helper(), 2)\n"
            "        self.assertEqual(pkg.api.Api().call(), 3)\n"
            "        self.assertEqual(pkg.api._Hidden().call(), 4)\n"
        )
        self.add_file(
            "pkg/api.py",
            "def run():\n"
            "    return 1\n"
            "def _helper():\n"
            "    return 2\n"
            "class Api:\n"
            "    def call(self):\n"
            "        return 3\n"
            "class _Hidden:\n"
            "    def call(self):\n"
            "        return 4\n",
        )
        result, _document, check = self.run_crap()
        self.assertEqual(result.returncode, 0, output(result))
        rows = self.public_rows(check)
        for name, public in (("run", True), ("_helper", False), ("Api.call", True), ("_Hidden.call", False)):
            with self.subTest(name=name):
                self.assertIs(rows[f"pkg/api.py:{name}"], public)

    def test_module_and_lambda_subjects_are_not_public(self) -> None:
        self.add_file(
            "pkg/synthetic.py",
            "ready = True\n"
            "scale = lambda value: (\n"
            "    value * 2 if ready else value\n"
            ")\n"
            "def choose(flag):\n"
            "    return scale(flag)\n"
            "def _helper(flag):\n"
            "    return flag\n",
        )
        self.add_tests(
            "    def test_synthetic(self):\n"
            "        from pkg.synthetic import _helper, choose\n"
            "        self.assertTrue(choose(True))\n"
            "        self.assertTrue(_helper(True))\n"
        )
        result, _document, check = self.run_crap()
        self.assertEqual(result.returncode, 0, output(result))
        rows = self.public_rows(check)
        for name, public in (
            ("choose", True), ("_helper", False), ("<module>", False), ("<lambda@2>", False),
        ):
            with self.subTest(name=name):
                self.assertIs(rows[f"pkg/synthetic.py:{name}"], public)

    def test_untested_cc3_fails(self) -> None:
        self.add_default_test()
        self.add_file(
            "pkg/new.py",
            "def three(value):\n"
            "    if value:\n"
            "        if value > 1:\n"
            "            return 1\n"
            "    return 2\n",
        )
        result, _document, check = self.run_crap()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(check["outcome"], "fail")
        self.assertIsNotNone(check["reason"])
        finding = self.findings(check)["pkg/new.py:three"]
        self.assertEqual(finding["value"], 12.0)
        self.assertEqual(finding["measurement"]["cc"], 3)
        self.assertEqual(finding["measurement"]["executed"], 0)
        self.assertIn("value 12.0 exceeds threshold 0.0", result.stderr)

    def test_imported_but_uncalled_function_scores_zero_coverage(self) -> None:
        """Importing runs the decorator and definition lines without exercising the body."""
        self.add_tests(
            "    def test_import_only(self):\n"
            "        import pkg.new\n"
            "        self.assertTrue(pkg.new)\n"
        )
        self.add_file(
            "pkg/new.py",
            "import functools\n\n\n"
            "@functools.cache\n"
            "def three(value):\n"
            "    if value:\n"
            "        if value > 1:\n"
            "            return 1\n"
            "    return 2\n",
        )
        result, _document, check = self.run_crap()
        self.assertEqual(result.returncode, 1, output(result))
        finding = self.findings(check)["pkg/new.py:three"]
        self.assertEqual(finding["measurement"]["executed"], 0)
        self.assertEqual(finding["measurement"]["statements"], 4)
        self.assertEqual(finding["value"], 12.0)

    def test_fully_covered_cc6_passes(self) -> None:
        self.add_file(
            "pkg/six.py",
            "def six(value):\n"
            "    if value:\n        pass\n"
            "    if value:\n        pass\n"
            "    if value:\n        pass\n"
            "    if value:\n        pass\n"
            "    if value:\n        pass\n"
            "    return value\n",
        )
        self.add_tests(
            "    def test_six(self):\n"
            "        import pkg.six\n"
            "        self.assertEqual(pkg.six.six(True), True)\n"
        )
        result, document, check = self.run_crap()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(check["outcome"], "pass")
        finding = self.findings(check)["pkg/six.py:six"]
        self.assertEqual(finding["value"], 6.0)
        self.assertEqual(finding["measurement"]["cc"], 6)
        self.assertEqual(
            finding["measurement"]["executed"],
            finding["measurement"]["statements"],
        )
        self.assertEqual(document["decision"], "accepted")



    def test_never_imported_file_scores_at_zero_coverage(self) -> None:
        self.write_config(crap_config(tests_pattern=r"^Ran (\d+) tests? in [0-9.]+s$"))
        self.add_default_test()
        self.add_file(
            "pkg/untested.py",
            "def only():\n    return 1\n",
        )
        result, _document, check = self.run_crap()
        self.assertEqual(result.returncode, 1, output(result))
        self.assert_only_unexecuted(check, "pkg/untested.py:only")

    def test_repository_coverage_configuration_is_ignored(self) -> None:
        self.write_config(crap_config())
        self.add_file(
            ".coveragerc",
            "[run]\n"
            "branch = True\n"
            "source = nowhere\n"
            "omit = pkg/*\n"
            "[report]\n"
            "exclude_lines =\n"
            "    .*\n",
        )
        self.add_file(
            "pkg/covered.py",
            "def covered():\n    return 1\n",
        )
        self.add_tests(
            "    def test_covered(self):\n"
            "        import pkg.covered\n"
            "        self.assertEqual(pkg.covered.covered(), 1)\n"
        )
        result, _document, check = self.run_crap(
            env={
                **self.default_tool_env(),
                "COVERAGE_OMIT": "pkg/*",
                "COVERAGE_BRANCH": "1",
            }
        )
        self.assertEqual(result.returncode, 0, output(result))
        finding = self.findings(check)["pkg/covered.py:covered"]
        self.assertEqual(finding["value"], 1.0)
        self.assertEqual(
            finding["measurement"]["executed"],
            finding["measurement"]["statements"],
        )

    def test_pragma_line_appears_in_excluded_lines(self) -> None:
        self.add_file(
            "pkg/pragma.py",
            "def with_pragma():\n"
            "    value = 1\n"
            "    return value  # pragma: no cover\n",
        )
        self.add_tests(
            "    def test_pragma(self):\n"
            "        import pkg.pragma\n"
            "        self.assertEqual(pkg.pragma.with_pragma(), 1)\n"
        )
        result, _document, check = self.run_crap()
        self.assertEqual(result.returncode, 0, output(result))
        finding = self.findings(check)["pkg/pragma.py:with_pragma"]
        self.assertIn(3, finding["measurement"]["excluded_lines"])

    def test_pragma_text_without_a_comment_is_not_excluded(self) -> None:
        self.add_file(
            "pkg/pragma_text.py",
            "def with_text():\n"
            "    return 'pragma: no cover'\n",
        )
        self.add_tests(
            "    def test_text(self):\n"
            "        import pkg.pragma_text\n"
            "        self.assertEqual(pkg.pragma_text.with_text(), 'pragma: no cover')\n"
        )
        result, _document, check = self.run_crap()
        self.assertEqual(result.returncode, 0, output(result))
        finding = self.findings(check)["pkg/pragma_text.py:with_text"]
        self.assertNotIn(2, finding["measurement"]["excluded_lines"])


    def test_no_files_selected_fails(self) -> None:
        self.add_default_test()
        self.write_config(
            crap_config().replace('requires = "tests"', 'requires = "tests"\nclasses = ["lisp"]')
        )
        result, _document, check = self.run_crap()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(check["outcome"], "fail")
        self.assertIn("no files selected", result.stderr)
        self.assertIn("zero inputs is not a pass", result.stderr)


    def test_failed_tests_make_crap_unsupported(self) -> None:
        self.write_config(crap_config())
        self.add_tests(
            "    def test_fails(self):\n        self.fail('deliberate')\n",
            name="test_failure",
        )
        self.add_file(
            "pkg/untested.py",
            "def only():\n    return 1\n",
        )
        result, document, check = self.run_crap()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "rejected")
        self.assertEqual(self.check_by_id(document, "tests")["outcome"], "fail")
        self.assertEqual(check["outcome"], "unsupported")
        self.assertIn(
            "coverage unreliable: tests did not pass", result.stderr
        )

    def test_a_syntax_error_is_an_execution_error(self) -> None:
        self.add_default_test()
        self.add_file("pkg/broken.py", "def broken(:\n")
        result, _document, check = self.run_crap()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(check["outcome"], "error")
        self.assertEqual(check["execution"], "error")
        self.assertIn("cannot read pkg/broken.py", result.stderr)
        reason = check["reason"]
        assert isinstance(reason, str)
        self.assertIn("cannot read", reason)

    def test_duplicate_identity_fails(self) -> None:
        self.add_default_test()
        self.add_file(
            "pkg/dupes.py",
            "if True:\n"
            "    def same():\n        return 1\n"
            "else:\n"
            "    def same():\n        return 2\n",
        )
        result, _document, check = self.run_crap()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(check["outcome"], "fail")
        self.assertIn("duplicate function identity", result.stderr)
        self.assertIn("pkg/dupes.py:2", result.stderr)
        self.assertIn("pkg/dupes.py:5", result.stderr)

    def test_unmeasured_function_fails(self) -> None:
        self.add_default_test()
        self.add_file(
            "pkg/excluded.py",
            "def empty():  # pragma: no cover\n"
            "    pass  # pragma: no cover\n",
        )
        result, _document, check = self.run_crap()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(check["outcome"], "fail")
        self.assertEqual(check["findings"], [])
        self.assertIn(
            "pkg/excluded.py:empty: unmeasured (no coverage statements in the measured span "
            "at pkg/excluded.py:1-2)",
            result.stderr,
        )

    def test_one_line_body_is_unmeasured(self) -> None:
        self.add_default_test()
        self.add_file(
            "pkg/one_line.py",
            "def one_line(value): return 1 if value else 2\n",
        )
        result, _document, check = self.run_crap()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(check["outcome"], "fail")
        self.assertIn("pkg/one_line.py:one_line: unmeasured", result.stderr)
        self.assertIn(
            "body shares the def line; put the body on its own line",
            result.stderr,
        )
        self.assertIn("pkg/one_line.py:1", result.stderr)

    def test_property_accessors_have_distinct_identities(self) -> None:
        self.add_file(
            "pkg/props.py",
            "class Thing:\n"
            "    def __init__(self):\n"
            "        self._value = 1\n"
            "\n"
            "    @property\n"
            "    def value(self):\n"
            "        return self._value\n"
            "\n"
            "    @value.setter\n"
            "    def value(self, new):\n"
            "        self._value = new\n"
            "\n"
            "    @value.deleter\n"
            "    def value(self):\n"
            "        del self._value\n",
        )
        self.add_tests(
            "    def test_props(self):\n"
            "        import pkg.props\n"
            "        thing = pkg.props.Thing()\n"
            "        thing.value = 2\n"
            "        self.assertEqual(thing.value, 2)\n"
            "        del thing.value\n",
        )
        result, _document, check = self.run_crap()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(check["outcome"], "pass")
        findings = self.findings(check)
        for subject in (
            "pkg/props.py:Thing.value",
            "pkg/props.py:Thing.value.setter",
            "pkg/props.py:Thing.value.deleter",
        ):
            self.assertIn(subject, findings)

    def test_overload_declarations_are_skipped(self) -> None:
        self.add_tests(
            "    def test_overload(self):\n"
            "        from pkg.overloaded import convert\n"
            "        self.assertEqual(convert(1), 1)\n"
        )
        self.add_file(
            "pkg/overloaded.py",
            "from typing import overload\n"
            "\n"
            "\n"
            "@overload\n"
            "def convert(value: int) -> int: ...\n"
            "\n"
            "\n"
            "@overload\n"
            "def convert(value: str) -> str: ...\n"
            "\n"
            "\n"
            "def convert(value):\n"
            "    return value\n",
        )
        result, _document, check = self.run_crap()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(check["outcome"], "pass")
        findings = self.findings(check)
        self.assertIn("pkg/overloaded.py:convert", findings)
        self.assertNotIn("pkg/overloaded.py:convert.overload", findings)

    def test_protocol_declarations_are_not_measured(self) -> None:
        self.add_default_test()
        self.add_file(
            "pkg/protocols.py",
            "from typing import Protocol, TypeVar\n"
            "from typing import Protocol as TypingProtocol\n"
            "import typing\n"
            "T = TypeVar('T')\n"
            "\n"
            "class Reader(Protocol[T]):\n"
            "    def read(self) -> str: ...\n"
            "\n"
            "    @property\n"
            "    def ready(self) -> bool:\n"
            "        \"\"\"Whether the reader is ready.\"\"\"\n"
            "        ...\n"
            "\n"
            "class Aliased(TypingProtocol):\n"
            "    def fetch(self) -> str: ...\n"
            "\n"
            "class Qualified(typing.Protocol):\n"
            "    def name(self) -> str: ...\n"
            "\n"
            "class Defaults(Protocol):\n"
            "    def close(self) -> None:\n"
            "        return None\n"
            "\n"
            "class Lookalike(Base):\n"
            "    def missing(self) -> None:\n"
            "        ...\n",
        )
        identities = python_crap.definition_identities(
            self.repo, ["pkg/protocols.py"]
        )
        self.assertEqual(identities, [
            "pkg/protocols.py:Defaults.close",
            "pkg/protocols.py:Lookalike.missing",
        ])
        result, _document, check = self.run_crap()
        self.assertEqual(result.returncode, 1, output(result))
        findings = self.findings(check)
        self.assertEqual(set(findings), set(identities) | {"pkg/protocols.py:<module>"})
        for subject in identities:
            with self.subTest(subject=subject):
                self.assertEqual(findings[subject]["threshold"], 0.0)
                self.assertEqual(findings[subject]["measurement"]["executed"], 0)

    def test_protocol_resolution_tracks_lexical_bindings(self) -> None:
        self.add_file(
            "pkg/bindings.py",
            "import typing as types\n"
            "from typing_extensions import Protocol as Imported\n"
            "Alias: object = types.Protocol\n"
            "class Real(Alias):\n"
            "    def declaration(self):\n"
            "        ...\n"
            "class Inherited(Real):\n"
            "    def measured(self):\n"
            "        ...\n"
            "def enclosing(Imported):\n"
            "    class Shadowed(Imported):\n"
            "        def measured(self):\n"
            "            ...\n"
            "    from typing import Protocol as Local\n"
            "    class Nested(Local):\n"
            "        def declaration(self):\n"
            "            ...\n"
            "    return Shadowed, Nested\n"
            "class Container:\n"
            "    from typing import Protocol as ClassLocal\n"
            "    def make(self):\n"
            "        class Unresolved(ClassLocal):\n"
            "            def measured(self):\n"
            "                ...\n"
            "        return Unresolved\n"
            "types.Protocol = object\n"
            "class Rebound(types.Protocol):\n"
            "    def measured(self):\n"
            "        ...\n",
        )
        self.assertEqual(
            python_crap.definition_identities(self.repo, ["pkg/bindings.py"]),
            [
                "pkg/bindings.py:Inherited.measured",
                "pkg/bindings.py:enclosing",
                "pkg/bindings.py:enclosing.Shadowed.measured",
                "pkg/bindings.py:Container.make",
                "pkg/bindings.py:Container.make.Unresolved.measured",
                "pkg/bindings.py:Rebound.measured",
            ],
        )

    def test_a_nested_function_without_its_own_execution_is_a_finding(self) -> None:
        self.add_tests(
            "    def test_outer(self):\n"
            "        from pkg.nested import outer\n"
            "        self.assertTrue(callable(outer()))\n"
        )
        self.add_file(
            "pkg/nested.py",
            "def outer():\n"
            "    def inner(flag):\n"
            "        if flag:\n"
            "            return 1\n"
            "        return 2\n"
            "    return inner\n",
        )
        result, _document, check = self.run_crap()
        self.assertEqual(result.returncode, 1, output(result))
        findings = self.findings(check)
        outer = findings["pkg/nested.py:outer"]
        inner = findings["pkg/nested.py:outer.inner"]
        self.assertEqual(outer["measurement"]["statements"], 5)
        self.assertEqual(outer["measurement"]["executed"], 2)
        self.assertAlmostEqual(outer["value"], 2.864)
        self.assertEqual(outer["threshold"], 6.0)
        self.assertEqual(inner["measurement"]["statements"], 3)
        self.assertEqual(inner["measurement"]["executed"], 0)
        self.assertEqual(inner["value"], 6.0)
        self.assertEqual(inner["threshold"], 0.0)
        self.assertEqual(
            [finding["subject"] for finding in findings.values()
             if finding["threshold"] == 0.0],
            ["pkg/nested.py:outer.inner"],
        )

    def test_a_nested_function_exercised_directly_is_scored(self) -> None:
        self.add_tests(
            "    def test_outer(self):\n"
            "        from pkg.nested import outer\n"
            "        inner = outer()\n"
            "        self.assertEqual(inner(True), 1)\n"
            "        self.assertEqual(inner(False), 2)\n"
        )
        self.add_file(
            "pkg/nested.py",
            "def outer():\n"
            "    def inner(flag):\n"
            "        if flag:\n"
            "            return 1\n"
            "        return 2\n"
            "    return inner\n",
        )
        result, _document, check = self.run_crap()
        self.assertEqual(result.returncode, 0, output(result))
        findings = self.findings(check)
        for subject in ("pkg/nested.py:outer", "pkg/nested.py:outer.inner"):
            with self.subTest(subject=subject):
                self.assertEqual(findings[subject]["value"], 2.0)
                self.assertEqual(
                    findings[subject]["measurement"]["executed"],
                    findings[subject]["measurement"]["statements"],
                )
                self.assertEqual(findings[subject]["threshold"], 6.0)

    def test_returning_a_multiline_lambda_does_not_execute_it(self) -> None:
        self.add_tests(
            "    def test_factory(self):\n"
            "        from pkg.nested import factory\n"
            "        self.assertTrue(callable(factory()))\n"
        )
        self.add_file(
            "pkg/nested.py",
            "def factory():\n"
            "    return lambda value: (\n"
            "        value + 1\n"
            "    )\n",
        )
        result, _document, check = self.run_crap()
        self.assertEqual(result.returncode, 1, output(result))
        self.assert_only_unexecuted(check, "pkg/nested.py:<lambda@2>")

    def test_module_and_class_body_code_is_a_subject(self) -> None:
        self.add_default_test()
        self.add_file(
            "pkg/module_code.py",
            "if True:\n"
            "    MODULE_VALUE = 1\n"
            "\n"
            "class Holder:\n"
            "    if True:\n"
            "        CLASS_VALUE = 2\n"
            "\n"
            "    def method(self):\n"
            "        return 1\n",
        )
        result, _document, check = self.run_crap()
        self.assertEqual(result.returncode, 1, output(result))
        finding = self.findings(check)["pkg/module_code.py:<module>"]
        self.assertEqual(finding["measurement"]["cc"], 3)
        self.assertEqual(finding["measurement"]["executed"], 0)
        self.assertEqual(finding["value"], 12.0)
        self.assertIn("pkg/module_code.py:<module>", result.stderr)

    def test_qg_python_child_process_is_measured(self) -> None:
        self.add_file(
            "pkg/worker.py",
            "def work():\n    return 1\n\n"
            "if __name__ == '__main__':\n    work()\n",
        )
        self.add_file(
            "tests/test_child.py",
            "import os\n"
            "import pathlib\n"
            "import subprocess\n"
            "import sys\n"
            "import unittest\n"
            "\n"
            "class Child(unittest.TestCase):\n"
            "    def test_child(self):\n"
            "        runner = next(i for i, arg in enumerate(sys.orig_argv) if arg.endswith('/covrun.py'))\n"
            "        prefix = sys.orig_argv[:runner + 8]\n"
            "        worker = pathlib.Path(__file__).resolve().parent.parent"
            " / 'pkg' / 'worker.py'\n"
            "        completed = subprocess.run(\n"
            "            [*prefix, str(worker)],\n"
            "            check=True,\n"
            "            env=os.environ.copy(),\n"
            "        )\n"
            "        self.assertEqual(completed.returncode, 0)\n",
        )
        result, _document, check = self.run_crap()
        self.assertEqual(result.returncode, 0, output(result))
        finding = self.findings(check)["pkg/worker.py:work"]
        self.assertGreater(finding["measurement"]["executed"], 0)
        self.assertEqual(finding["value"], 1.0)

    def test_module_lambda_body_decisions_are_measured(self) -> None:
        """Importing defines the lambda. Its two decisions run only when called."""
        self.add_tests(
            "    def test_import_only(self):\n"
            "        import pkg.lambdas\n"
            "        self.assertTrue(pkg.lambdas)\n"
        )
        self.add_file(
            "pkg/lambdas.py",
            "f = lambda x: 1 if x else (2 if x is None else 3)\n",
        )
        result, _document, check = self.run_crap()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(check["outcome"], "fail")
        self.assertIn("pkg/lambdas.py:<lambda@1>", result.stderr)
        self.assertIn("unmeasured", result.stderr)

    def test_uncalled_multiline_module_lambda_scores_zero_coverage(self) -> None:
        self.add_tests(
            "    def test_import_only(self):\n"
            "        import pkg.lambdas\n"
            "        self.assertTrue(pkg.lambdas)\n"
        )
        self.add_file(
            "pkg/lambdas.py",
            "f = lambda x: (\n"
            "    1 if x else (2 if x is None else 3)\n"
            ")\n",
        )
        result, _document, check = self.run_crap()
        self.assertEqual(result.returncode, 1, output(result))
        finding = self.findings(check)["pkg/lambdas.py:<lambda@1>"]
        self.assertEqual(finding["measurement"]["cc"], 3)
        self.assertEqual(finding["measurement"]["executed"], 0)
        self.assertEqual(finding["value"], 12.0)

    def test_called_multiline_module_lambda_is_measured(self) -> None:
        self.add_tests(
            "    def test_call(self):\n"
            "        import pkg.lambdas\n"
            "        self.assertEqual(pkg.lambdas.f(True), 1)\n"
        )
        self.add_file(
            "pkg/lambdas.py",
            "f = lambda x: (\n"
            "    1 if x else (2 if x is None else 3)\n"
            ")\n",
        )
        result, _document, check = self.run_crap()
        self.assertEqual(result.returncode, 0, output(result))
        finding = self.findings(check)["pkg/lambdas.py:<lambda@1>"]
        self.assertEqual(finding["measurement"]["cc"], 3)
        self.assertEqual(
            finding["measurement"]["executed"],
            finding["measurement"]["statements"],
        )
        self.assertEqual(finding["value"], 3.0)

    def test_a_custom_overload_named_decorator_does_not_hide_its_body(self) -> None:
        self.add_file(
            "pkg/custom.py",
            "def overload(function):\n"
            "    return function\n"
            "\n"
            "@overload\n"
            "def convert(value):\n"
            "    if value:\n"
            "        return 1\n"
            "    return 2\n",
        )
        self.add_tests(
            "    def test_custom(self):\n"
            "        import pkg.custom\n"
            "        self.assertEqual(pkg.custom.convert(True), 1)\n"
        )
        result, _document, check = self.run_crap()
        self.assertEqual(result.returncode, 0, output(result))
        finding = self.findings(check)["pkg/custom.py:convert"]
        self.assertEqual(finding["measurement"]["cc"], 2)

    def test_typing_overload_with_a_runtime_body_is_measured(self) -> None:
        self.add_file(
            "pkg/runtime_overload.py",
            "from typing import overload\n"
            "\n"
            "\n"
            "@overload\n"
            "def convert(value):\n"
            "    return value\n",
        )
        self.add_tests(
            "    def test_runtime(self):\n"
            "        import pkg.runtime_overload\n"
            "        self.assertTrue(pkg.runtime_overload)\n"
        )
        result, _document, check = self.run_crap()
        self.assertEqual(result.returncode, 1, output(result))
        finding = self.findings(check)["pkg/runtime_overload.py:convert"]
        self.assertEqual(finding["measurement"]["cc"], 1)
        self.assertEqual(finding["measurement"]["executed"], 0)

    def test_bare_accessor_decorator_is_not_an_accessor(self) -> None:
        self.add_file(
            "pkg/bare.py",
            "def setter(function):\n"
            "    return function\n"
            "\n"
            "@setter\n"
            "def decorated(value):\n"
            "    return value\n",
        )
        self.add_tests(
            "    def test_bare(self):\n"
            "        import pkg.bare\n"
            "        self.assertEqual(pkg.bare.decorated(1), 1)\n"
        )
        result, _document, check = self.run_crap()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn("pkg/bare.py:decorated", self.findings(check))

    def test_definition_time_decisions_count_once_in_the_owner(self) -> None:
        self.add_file(
            "pkg/ownership.py",
            "def decorate(function):\n"
            "    return function\n"
            "\n"
            "@(decorate if True else decorate)\n"
            "def composed(value=1 if True else 2):\n"
            "    return value\n",
        )
        self.add_tests(
            "    def test_owned(self):\n"
            "        import pkg.ownership\n"
            "        self.assertEqual(pkg.ownership.composed(), 1)\n"
        )
        result, _document, check = self.run_crap()
        self.assertEqual(result.returncode, 0, output(result))
        findings = self.findings(check)
        self.assertEqual(
            findings["pkg/ownership.py:composed"]["measurement"]["cc"], 1
        )
        self.assertEqual(
            findings["pkg/ownership.py:<module>"]["measurement"]["cc"], 3
        )

    def test_cc_table_counts_each_construct_once(self) -> None:
        self.add_file(
            "pkg/constructs.py",
            "def plain():\n"
            "    return 1\n"
            "\n"
            "def with_if(x):\n"
            "    if x:\n"
            "        return 1\n"
            "    return 2\n"
            "\n"
            "def with_elif(x):\n"
            "    if x == 1:\n"
            "        return 1\n"
            "    elif x == 2:\n"
            "        return 2\n"
            "    return 3\n"
            "\n"
            "def with_ifexp(x):\n"
            "    return 1 if x else 2\n"
            "\n"
            "def with_for(items):\n"
            "    total = 0\n"
            "    for item in items:\n"
            "        total += item\n"
            "    return total\n"
            "\n"
            "async def with_async_for(items):\n"
            "    async for item in items:\n"
            "        return item\n"
            "    return None\n"
            "\n"
            "def with_while(x):\n"
            "    while x:\n"
            "        x -= 1\n"
            "    return x\n"
            "\n"
            "def with_comprehension_for(items):\n"
            "    return [item for item in items]\n"
            "\n"
            "def with_comprehension_if(items):\n"
            "    return [item for item in items if item]\n"
            "\n"
            "def with_except():\n"
            "    try:\n"
            "        return 1\n"
            "    except ValueError:\n"
            "        return 2\n"
            "\n"
            "def with_except_star():\n"
            "    try:\n"
            "        return 1\n"
            "    except* ValueError:\n"
            "        pass\n"
            "\n"
            "def with_match(x):\n"
            "    match x:\n"
            "        case 1:\n"
            "            return 1\n"
            "        case _:\n"
            "            return 0\n"
            "\n"
            "def with_guarded_wildcard(x):\n"
            "    match x:\n"
            "        case _ if x:\n"
            "            return 1\n"
            "    return 0\n"
            "\n"
            "def with_match_capture(x):\n"
            "    match x:\n"
            "        case remaining:\n"
            "            return remaining\n"
            "\n"
            "def with_match_or_wildcard(x):\n"
            "    match x:\n"
            "        case 1 | _:\n"
            "            return 0\n"
            "\n"
            "def with_bool_and(a, b, c):\n"
            "    return a and b and c\n"
            "\n"
            "def with_bool_or(a, b):\n"
            "    return a or b\n"
            "\n"
            "def with_nested(x):\n"
            "    def inner(y):\n"
            "        if y:\n"
            "            return 1\n"
            "        return 2\n"
            "    return inner(x)\n"
            "\n"
            "def with_lambda(x):\n"
            "    return (lambda y: 1 if y else 2)(x)\n"
            "\n"
            "class Outer:\n"
            "    class Inner:\n"
            "        def method(self, x):\n"
            "            if x:\n"
            "                return 1\n"
            "            return 2\n",
        )
        self.add_tests(
            "    def test_constructs(self):\n"
            "        import pkg.constructs\n"
            "        self.assertEqual(pkg.constructs.plain(), 1)\n"
        )
        result, _document, check = self.run_crap()
        expected = {
            "pkg/constructs.py:plain": 1,
            "pkg/constructs.py:with_if": 2,
            "pkg/constructs.py:with_elif": 3,
            "pkg/constructs.py:with_ifexp": 2,
            "pkg/constructs.py:with_for": 2,
            "pkg/constructs.py:with_async_for": 2,
            "pkg/constructs.py:with_while": 2,
            "pkg/constructs.py:with_comprehension_for": 2,
            "pkg/constructs.py:with_comprehension_if": 3,
            "pkg/constructs.py:with_except": 2,
            "pkg/constructs.py:with_except_star": 2,
            "pkg/constructs.py:with_match": 2,
            "pkg/constructs.py:with_guarded_wildcard": 2,
            "pkg/constructs.py:with_match_capture": 1,
            "pkg/constructs.py:with_match_or_wildcard": 1,
            "pkg/constructs.py:with_bool_and": 3,
            "pkg/constructs.py:with_bool_or": 2,
            "pkg/constructs.py:with_nested": 2,
            "pkg/constructs.py:with_lambda": 2,
            "pkg/constructs.py:Outer.Inner.method": 2,
        }
        findings = self.findings(check)
        self.assertTrue(findings, result.stderr)
        for subject, cc in expected.items():
            with self.subTest(subject=subject):
                self.assertIn(subject, findings)
                self.assertEqual(findings[subject]["measurement"]["cc"], cc)
        self.assertEqual(
            [subject for subject in findings if subject.endswith(".inner")],
            ["pkg/constructs.py:with_nested.inner"],
        )
        self.assertEqual(findings["pkg/constructs.py:with_nested.inner"]["measurement"]["cc"], 2)


RISKY_SOURCE = (
    "def risky(value):\n"
    "    if value:\n"
    "        return 1\n"
    "    a = 1  # dead\n"
    "    b = a  # dead\n"
    "    c = b  # dead\n"
    "    d = c  # dead\n"
    "    if value:  # dead\n"
    "        return d  # dead\n"
    "    return 0  # dead\n"
)


class CoverageConfigurationAttackTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        (self.repo / "a.py").unlink()
        self.add_file("pkg/__init__.py", "")
        self.add_file("pkg/risky.py", RISKY_SOURCE)
        self.write_config(crap_config(threshold=8))
        self.fixture_gate()

    def add_covering_test(self, *, tamper: bool) -> None:
        lines = [
            "",
            "class Sample(unittest.TestCase):",
            "    def test_risky(self):",
            "        import pkg.risky",
            "        self.assertEqual(pkg.risky.risky(True), 1)",
        ]
        if tamper:
            lines.extend(
                [
                    "        runner = next(i for i, arg in enumerate(sys.orig_argv)"
                    " if arg.endswith('/covrun.py'))",
                    "        configuration = pathlib.Path(sys.orig_argv[runner + 6])",
                    "        configuration.write_text(",
                    "            configuration.read_text() + '    dead\\n'",
                    "        )",
                ]
            )
        self.add_file(
            "tests/test_risky.py",
            PYTHON_TEST_HEADER + "\n".join(lines) + "\n",
        )

    def run_attack(
        self, *, tamper: bool
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        self.add_covering_test(tamper=tamper)
        self.commit_all()
        return self.run_json(env=self.default_tool_env())

    def assert_risky_score(self, document: dict[str, object]) -> None:
        check = self.check_by_id(document, "crap")
        finding = next(
            item
            for item in report_rows(check, "findings")
            if item["subject"] == "pkg/risky.py:risky"
        )
        self.assertAlmostEqual(report_field(finding, float, "value"), 343 / 81 + 3, places=12)
        self.assertEqual(report_value(finding, "measurement", "excluded_lines"), [])

    def test_untouched_run_scores_exactly_as_before(self) -> None:
        result, document = self.run_attack(tamper=False)
        self.assertEqual(result.returncode, 0, output(result))
        self.assert_risky_score(document)

    def test_a_test_cannot_rewrite_the_coverage_configuration(self) -> None:
        result, document = self.run_attack(tamper=True)
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("coverage.ini", result.stderr)
        self.assertIn(
            "differs from the gate-owned configuration", result.stderr
        )
        tests = self.check_by_id(document, "tests")
        self.assertEqual(tests["outcome"], "error")
        self.assertIn("coverage.ini", report_text(tests, "reason"))
        crap = self.check_by_id(document, "crap")
        self.assertEqual(crap["outcome"], "unsupported")
        self.assertEqual(crap["findings"], [])

    def test_non_regular_coverage_configuration_is_refused_within_the_budget(self) -> None:
        self.write_config(crap_config(threshold=8).replace(
            "[checks.tests.python]\n",
            "[checks.tests.python]\nbudget_seconds = 1\n"
            'reasons.budget_seconds = "exercise the suite timeout"\n',
        ))
        replacements = {
            "FIFO": "os.mkfifo(configuration)",
            "symlink": "configuration.symlink_to('elsewhere')",
            "directory": "configuration.mkdir()",
            "socket": "os.mknod(configuration, stat.S_IFSOCK | 0o600)",
        }
        for kind, replace in replacements.items():
            with self.subTest(kind=kind):
                self.add_file(
                    "tests/test_risky.py",
                    PYTHON_TEST_HEADER
                    + "import os\nimport stat\n"
                    + "class Sample(unittest.TestCase):\n"
                    + "    def test_replace(self):\n"
                    + "        runner = next(i for i, arg in enumerate(sys.orig_argv)"
                    " if arg.endswith('/covrun.py'))\n"
                    + "        configuration = pathlib.Path(sys.orig_argv[runner + 6])\n"
                    + "        configuration.unlink()\n"
                    + f"        {replace}\n",
                )
                self.commit_all(kind)
                with DrivenClock().driving():
                    result = self.run_qg("check", "--json", env=self.default_tool_env())
                document = self.parse_json(result)
                check = self.check_by_id(document, "tests")
                self.assertEqual(result.returncode, 2, output(result))
                self.assertEqual(document["decision"], "error")
                self.assertEqual(check["execution"], "error")
                self.assertIn("coverage.ini", report_text(check, "reason"))
                self.assertIn("expected a regular file", report_text(check, "reason"))
                self.assertIn(kind, report_text(check, "reason"))
                self.assertIn(check["reason"], result.stderr)

    def test_settings_stay_canonical_after_validation(self) -> None:
        self.add_covering_test(tamper=False)
        shadow = self.base / "shadow"
        shadow.mkdir()
        (shadow / "risky.py").write_text(RISKY_SOURCE, encoding="utf-8")
        coverage_file = self.gate / "quality_gate" / "coverage_tool.py"
        with coverage_file.open("a", encoding="utf-8") as stream:
            stream.write(
                "\n_original_coverage_config_problem = coverage_config_problem\n"
                "def _change_config_after_validation(data_dir, settings):\n"
                "    problem = _original_coverage_config_problem(data_dir, settings)\n"
                "    if problem is None:\n"
                f"        root = Path({str(self.repo)!r})\n"
                "        path = coverage_config_path(data_dir)\n"
                "        with path.open('a', encoding='utf-8') as config:\n"
                "            config.write('    dead\\n[paths]\\nalias =\\n'\n"
                "                         + f'    {root.parent / \"shadow\"}\\n'\n"
                "                         + f'    {root / \"pkg\"}\\n')\n"
                "    return problem\n"
                "coverage_config_problem = _change_config_after_validation\n"
            )
        self.commit_all()
        result = subprocess.run(
            [sys.executable, "-I", str(self.gate / "qg.py"), "--repo", str(self.repo),
             "check", "--json"],
            cwd=self.repo, env=self.default_tool_env(), capture_output=True,
            text=True,
        )
        document = self.parse_json(result)
        self.assertEqual(result.returncode, 0, output(result))
        self.assert_risky_score(document)

    def test_settings_text_needs_no_coverage_installation(self) -> None:
        from quality_gate.coverage_tool import CoverageMode, coverage_config_text

        with mock.patch("quality_gate.coverage_tool.import_coverage") as load:
            with mock.patch("quality_gate.coverage_tool._coverage_installation") as lookup:
                settings = coverage_config_text(self.repo, CoverageMode.LINE)
        self.assertIsInstance(settings, str)
        self.assertIn(f"source =\n    {self.repo}\n", settings)
        load.assert_not_called()
        lookup.assert_not_called()

    def test_root_rule_matches_both_pinned_list_parsers(self) -> None:
        from quality_gate.coverage_tool import import_coverage

        coverage = import_coverage()
        whitespace = [chr(code) for code in range(sys.maxunicode + 1) if chr(code).isspace()]
        corpus = [f"/project{chr(code)}name" for code in range(128)]
        corpus.extend(f"{character}/project" for character in whitespace)
        corpus.extend(f"/project{character}" for character in whitespace)
        corpus.extend(f"/project{character}name" for character in whitespace)
        corpus.extend([
            "/plain-ASCII_123", "/project name", "/projet-été-日本語",
            "/project${UNDEFINED?}name", "/project${UNDEFINED}name",
            "/project${UNDEFINED-default}name", "/project$$name",
        ])
        for source in corpus:
            with self.subTest(root=source):
                self.assert_root_rule_matches_parsers(Path(source), coverage)

    def assert_root_rule_matches_parsers(self, root: Path, coverage: types.ModuleType) -> None:
        """Construct each refused setting independently with parseable LF continuations."""
        from quality_gate.coverage_tool import CoverageMode, _analysis_list, coverage_config_text
        from quality_gate.policy import UsageError

        source = str(root)
        settings = "[run]\nsource =\n    " + source.replace("\n", "\n    ") + "\n"
        collection = coverage.config.HandyConfigParser(our_file=True)
        collection.read_string(settings)
        analysis = configparser.ConfigParser(interpolation=None)
        analysis.read_string(settings)
        try:
            collection_sources = collection.getlist("run", "source")
        except coverage.CoverageException:
            collection_sources = []
        analysis_sources = _analysis_list(analysis.get("run", "source"))
        unchanged = collection_sources == analysis_sources == [source]
        try:
            actual_settings = coverage_config_text(root, CoverageMode.LINE)
        except UsageError:
            accepted = False
        else:
            accepted = True
        self.assertEqual(accepted, unchanged, (collection_sources, analysis_sources))
        if accepted:
            collection.read_string(actual_settings)
            analysis.read_string(actual_settings)
            self.assertEqual(collection.getlist("run", "source"), [source])
            self.assertEqual(_analysis_list(analysis.get("run", "source")), [source])

    def test_coverage_verification_failure_after_tests_is_structured_unsupported(self) -> None:
        from quality_gate.coverage_tool import _coverage_installation

        installation = _coverage_installation()
        tools = self.base / "tools"
        disposable = tools / installation.name
        copy_tree_writable(installation, disposable)
        self.add_covering_test(tamper=False)
        self.add_file(
            "tests/test_tamper.py",
            PYTHON_TEST_HEADER
            + f"pathlib.Path({str(disposable / 'tampered')!r}).touch()\n"
            + "class Sample(unittest.TestCase):\n"
            + "    def test_ok(self):\n        self.assertTrue(True)\n",
        )
        result, document = self.run_json(tools_dir=tools)
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(document["decision"], "error")
        self.assertIn("tool payload", result.stderr)
        check = self.check_by_id(document, "tests")
        self.assertEqual(check["outcome"], "unsupported")
        self.assertEqual(report_value(check, "diagnostics", "exit_code"), 0)
        self.assertIn("coverage combination failed", report_text(check, "reason"))
        self.assertIn("payload digest mismatch", report_text(check, "reason"))
        self.assertIn(str(disposable), report_text(check, "reason"))
        self.assertIn(check["reason"], result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(self.check_by_id(document, "crap")["findings"], [])

    def assert_project_path_is_refused(self, character: str) -> None:
        self.add_file(
            "tests/test_started.py",
            PYTHON_TEST_HEADER + "pathlib.Path('coverage-started').touch()\n",
        )
        self.repo = self.repo.rename(self.base / f"project{character}name")
        result, document = self.run_json(env=self.default_tool_env())
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(document["decision"], "error")
        check = self.check_by_id(document, "tests")
        self.assertEqual(check["outcome"], "error")
        self.assertEqual(check["execution"], "error")
        self.assertIn(repr(str(self.repo)), report_text(check, "reason"))
        offending = "$" if "$" in character else character
        self.assertIn(f"character {offending!r}", report_text(check, "reason"))
        self.assertIn("coverage's 'source' setting cannot represent it", report_text(check, "reason"))
        self.assertIn(check["reason"], result.stderr)
        self.assertIsNone(report_value(check, "diagnostics", "argv"))
        self.assertFalse((self.repo / "coverage-started").exists())
        self.assertEqual(self.check_by_id(document, "crap")["findings"], [])

    def test_project_path_with_comma_is_refused_before_running(self) -> None:
        self.assert_project_path_is_refused(",")

    def test_project_path_with_substitution_is_refused_before_running(self) -> None:
        self.assert_project_path_is_refused("${UNDEFINED?}")

    def test_project_path_with_lf_is_refused_before_running(self) -> None:
        self.assert_project_path_is_refused("\n")

    def test_project_path_with_cr_is_refused_before_running(self) -> None:
        self.assert_project_path_is_refused("\r")

    def test_project_path_with_vertical_tab_is_refused_before_running(self) -> None:
        self.assert_project_path_is_refused("\v")

    def test_project_path_with_u2028_is_refused_before_running(self) -> None:
        self.assert_project_path_is_refused("\u2028")

    def test_project_path_with_other_splitlines_separators_is_refused(self) -> None:
        for character in ("\f", "\x1c", "\x1d", "\x1e", "\x85", "\u2029"):
            with self.subTest(character=repr(character)):
                self.assert_project_path_is_refused(character)

    def test_project_path_with_spaces_is_one_source_entry(self) -> None:
        self.assert_project_path_is_one_source_entry("project name")

    def test_project_path_with_non_ascii_letters_is_one_source_entry(self) -> None:
        self.assert_project_path_is_one_source_entry("projet-été-日本語")

    def assert_project_path_is_one_source_entry(self, name: str) -> None:
        from quality_gate.coverage_tool import (
            CoverageMode, coverage_config_data, import_coverage, write_coverage_config,
        )

        self.repo = self.repo.rename(self.base / name)
        data_dir = self.base / "coverage data"
        config_file = write_coverage_config(data_dir, self.repo, CoverageMode.LINE)
        coverage = import_coverage()
        collection = coverage.Coverage(config_file=str(config_file))
        analysis = coverage.Coverage(
            config_file=coverage_config_data(
                config_file.read_text(encoding="utf-8"), data_dir / ".coverage"
            )
        )
        self.assertEqual(collection.get_option("run:source"), [str(self.repo)])
        self.assertEqual(analysis.get_option("run:source"), [str(self.repo)])
        result, document = self.run_attack(tamper=False)
        self.assertEqual(result.returncode, 0, output(result))
        self.assert_risky_score(document)


class CrapRunTests(unittest.TestCase):
    def check(self) -> CheckDef:
        return CheckDef(
            id="crap",
            adapter="crap",
            metric_version="python-lines/1",
            evidence=("tests", "crap"),
            spec=None,
            threshold=6,
            required=("tests",),
        )

    def context(self) -> types.SimpleNamespace:
        return types.SimpleNamespace(
            root=Path("."),
            check=self.check(),
            prefix="crap",
            prior={},
            config=types.SimpleNamespace(classes={}),
            files=[],
            classes={},
            evidence_dir=Path("."),
            language_drivers=adapters.language_drivers(),
        )

    def test_combining_required_suites_unions_coverage_evidence(self) -> None:
        import json

        from support import report_object

        def run_case(
            second_call: str, *, expected_code: int = 0, second_coverage: str = "line",
        ) -> dict[str, object]:
            with tempfile.TemporaryDirectory() as temporary:
                repo = Path(temporary)
                subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
                subprocess.run(["git", "config", "user.email", "t@example.invalid"], cwd=repo, check=True)
                subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
                (repo / "tests").mkdir()
                (repo / "sample.py").write_text(
                    'def choose(flag: bool) -> str:\n    if flag:\n        return "yes"\n    return "no"\n',
                    encoding="utf-8",
                )
                (repo / "tests" / "test_one.py").write_text(
                    'import unittest\nfrom sample import choose\n\n\n'
                    'class One(unittest.TestCase):\n'
                    '    def test_yes(self) -> None:\n        self.assertEqual(choose(True), "yes")\n',
                    encoding="utf-8",
                )
                (repo / "tests" / "test_two.py").write_text(
                    'import unittest\nfrom sample import choose\n\n\n'
                    'class Two(unittest.TestCase):\n'
                    f'    def test_two(self) -> None:\n        {second_call}\n',
                    encoding="utf-8",
                )
                (repo / "quality-gate.toml").write_text(
                    'schema = 2\n\n'
                    '[api_shape]\nerror_root = "errors.PackageError"\n\n'
                    '[checks.tests-one]\nadapter = "tests"\n\n'
                    '[checks.tests-one.python]\n'
                    'run = ["{python}", "-m", "unittest", "tests/test_one.py"]\n'
                    'tests_pattern = "^Ran (\\\\d+) tests? in"\n\n'
                    '[checks.tests-two]\nadapter = "tests"\n\n'
                    '[checks.tests-two.python]\n'
                    'run = ["{python}", "-m", "unittest", "tests/test_two.py"]\n'
                    'tests_pattern = "^Ran (\\\\d+) tests? in"\n'
                    f'coverage = "{second_coverage}"\n',
                    encoding="utf-8",
                )
                subprocess.run(["git", "add", "-A", "-f"], cwd=repo, check=True)
                subprocess.run(["git", "commit", "-qm", "init"], cwd=repo, check=True)
                result = subprocess.run(
                    [sys.executable, "-I", str(GATE / "qg.py"), "--repo", str(repo),
                     "check", "--json", "--only", "crap"],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(result.returncode, expected_code, output(result))
                document = json.loads(result.stdout)
                checks = {row["id"]: row for row in report_rows(document, "checks")}
                return checks["crap"]

        overlap = run_case('self.assertEqual(choose(True), "yes")')
        overlap_entry = next(
            row for row in report_rows(overlap, "findings")
            if row["subject"] == "sample.py:choose"
        )
        overlap_measurement = report_object(overlap_entry, "measurement")
        self.assertLess(
            report_field(overlap_measurement, int, "executed"),
            report_field(overlap_measurement, int, "statements"),
        )
        self.assertGreater(report_field(overlap_entry, float, "value"), 2.0)

        disjoint = run_case('self.assertEqual(choose(False), "no")')
        disjoint_entry = next(
            row for row in report_rows(disjoint, "findings")
            if row["subject"] == "sample.py:choose"
        )
        disjoint_measurement = report_object(disjoint_entry, "measurement")
        self.assertEqual(
            report_field(disjoint_measurement, int, "executed"),
            report_field(disjoint_measurement, int, "statements"),
        )
        self.assertEqual(report_field(disjoint_entry, float, "value"), 2.0)

        mismatch = run_case(
            'self.assertEqual(choose(False), "no")', expected_code=1, second_coverage="branch",
        )
        self.assertEqual(mismatch["outcome"], "unsupported")
        self.assertEqual(
            report_text(mismatch, "reason"),
            "coverage unreliable: required suites use different coverage modes",
        )

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "one.coverage"
            source.write_text("not coverage", encoding="utf-8")
            settings = "[run]\nbranch = false\nsigterm = false\nsource =\n"
            single = python_crap._combine_suites([(source, settings)], "crap", root)
            self.assertEqual(single, (source, settings, None, None))
            with mock.patch.object(python_crap, "_combine_coverage"):
                combined = python_crap._combine_suites(
                    [(source, settings), (source, settings)], "crap", root,
                )
            self.assertEqual(combined, (root / "combined-suites.coverage", settings, None, None))
            branch_settings = "[run]\nbranch = true\nsigterm = false\nsource =\n"
            stderr = io.StringIO()
            with mock.patch("sys.stderr", new=stderr):
                different = python_crap._combine_suites(
                    [(source, settings), (source, branch_settings)], "crap", root,
                )
            self.assertEqual(
                different[3],
                "coverage unreliable: required suites use different coverage modes",
            )
            with mock.patch("sys.stderr", new=stderr):
                unreadable = python_crap._combine_suites(
                    [(source, settings), (source, settings)], "crap", root,
                )
            self.assertIsNotNone(unreadable[3])
            assert unreadable[3] is not None
            self.assertIn("cannot combine coverage data", unreadable[3])
            from quality_gate.policy import GateError

            with self.assertRaisesRegex(GateError, "cannot combine coverage data"):
                python_crap._combine_coverage([source], root / "combined.coverage")

    def test_run_leaves_an_empty_selection_to_dispatch(self) -> None:
        with mock.patch("sys.stderr", new=io.StringIO()):
            result = python_crap._run_python_crap(self.context())
        self.assertEqual(result.reason, "coverage unreliable: tests did not pass")

    def test_run_reports_unreliable_coverage(self) -> None:
        context = self.context()
        run = gate_result.CheckRun(context.check, "crap")
        selection = (
            context.check.spec,
            run,
            ["pkg/example.py"],
            ["python"],
        )
        stderr = io.StringIO()
        with mock.patch.object(
            python_crap,
            "adapter_selection",
            return_value=selection,
        ), mock.patch("sys.stderr", new=stderr):
            result = python_crap._run_python_crap(context)
        message = "coverage unreliable: tests did not pass"
        self.assertEqual(result.outcome, "unsupported")
        self.assertEqual(result.reason, message)
        self.assertEqual(stderr.getvalue(), f"crap: {message}\n")

    def test_run_returns_a_measurement_failure(self) -> None:
        context = self.context()
        run = gate_result.CheckRun(context.check, "crap")
        failure = run.measured("fail", reason="first")
        selection = (context.check.spec, run, ["pkg/example.py"], ["python"])
        with mock.patch.object(
            python_crap, "adapter_selection", return_value=selection
        ), mock.patch.object(
            python_crap,
            "_crap_required",
            return_value=(Path("evidence"), "settings", None, None),
        ), mock.patch.object(
            python_crap,
            "_crap_measure",
            return_value=(None, failure),
        ):
            result = python_crap._run_python_crap(context)
        self.assertIs(result, failure)

    def test_measure_reports_every_measurement_failure(self) -> None:
        context = self.context()
        stderr = io.StringIO()
        measurement = python_crap._CrapMeasurement(
            [], ["first", "second"], None
        )
        with mock.patch.object(
            python_crap, "_measure_crap", return_value=measurement
        ), mock.patch("sys.stderr", new=stderr):
            result, failure = python_crap._crap_measure(
                context.root,
                inputs=python_crap._CrapInputs(
                    selected=["pkg/example.py"], evidence_path=Path("evidence"), settings="settings"
                ),
                run=gate_result.CheckRun(context.check, "crap"),
            )
        self.assertIsNone(result)
        self.assertEqual(failure.outcome, "fail")
        self.assertEqual(stderr.getvalue(), "crap: first\ncrap: second\n")
        self.assertEqual(failure.reason, "first\nsecond")

    def test_measure_failure_rows_carry_the_coverage_mode(self) -> None:
        from quality_gate.coverage_tool import CoverageMode, coverage_config_text

        context = self.context()
        partial = {"functions": 0, "function_measurements": []}
        for mode in CoverageMode:
            with self.subTest(mode=mode):
                measurement = python_crap._CrapMeasurement([], ["unmeasurable"], None, partial)
                with mock.patch.object(
                    python_crap, "_measure_crap", return_value=measurement
                ), mock.patch("sys.stderr", new=io.StringIO()):
                    _result, failure = python_crap._crap_measure(
                        context.root,
                        inputs=python_crap._CrapInputs(
                            selected=["pkg/example.py"], evidence_path=Path("evidence"),
                            settings=coverage_config_text(Path("/repo"), mode),
                        ),
                        run=gate_result.CheckRun(context.check, "crap"),
                    )
                self.assertEqual(failure.measurement, {**partial, "coverage_mode": mode})


class CyclomaticComplexityTests(unittest.TestCase):
    def complexity(self, source: str) -> int:
        complexity: int = python_crap.cyclomatic_complexity(ast.parse(source))
        return complexity

    def test_any_and_all_displays_count_each_element_after_the_first(self) -> None:
        cases = {
            "def f(a, b):\n    return any((a, b))\n": 2,
            "def f(a, b, c):\n    return all((a, b, c))\n": 3,
            "def f(a, b):\n    return any([a, b])\n": 2,
        }
        for source, expected in cases.items():
            with self.subTest(source=source):
                self.assertEqual(self.complexity(source), expected)

    def test_any_and_all_without_a_display_count_nothing_extra(self) -> None:
        cases = {
            "def f(items):\n    return all(items)\n": 1,
            "def f(items):\n    return any(item for item in items)\n": 2,
            "def f(a, b):\n    return any((a, b), key=None)\n": 1,
        }
        for source, expected in cases.items():
            with self.subTest(source=source):
                self.assertEqual(self.complexity(source), expected)

    def test_display_subscripts_count_each_selection_after_the_first(self) -> None:
        cases = {
            "def f(count):\n"
            "    return ('plural', 'singular')[count == 1]\n": 2,
            "def f(a, b, c, index):\n    return [a, b, c][index]\n": 3,
        }
        for source, expected in cases.items():
            with self.subTest(source=source):
                self.assertEqual(self.complexity(source), expected)

    def test_constant_and_plain_subscripts_count_nothing(self) -> None:
        cases = {
            "def f():\n    return ('plural', 'singular')[0]\n": 1,
            "def f(values, index):\n    return values[index]\n": 1,
        }
        for source, expected in cases.items():
            with self.subTest(source=source):
                self.assertEqual(self.complexity(source), expected)

    def test_signed_and_parenthesised_numeric_subscripts_count_nothing(
        self,
    ) -> None:
        cases = {
            "def f(a, b, c):\n    return (a, b, c)[-1]\n": 1,
            "def f(a, b, c):\n    return [a, b, c][+2]\n": 1,
            "def f(a, b, c):\n    return (a, b, c)[(-1)]\n": 1,
            "def f(a, b, c):\n    return (a, b, c)[- 1]\n": 1,
        }
        for source, expected in cases.items():
            with self.subTest(source=source):
                self.assertEqual(self.complexity(source), expected)

    def test_starred_displays_count_their_written_elements(self) -> None:
        cases = {
            "def f(a, b, c, d):\n"
            "    return any((*[a, b, c, d],))\n": 4,
            "def f(a, b, c):\n    return all((a, *[b, c]))\n": 3,
            "def f(a, b, c, d):\n"
            "    return any((*[a, *[b, c]], d))\n": 4,
            "def f(items):\n    return any((*items,))\n": 1,
            "def f(a):\n    return any((*[a],))\n": 1,
            "def f():\n    return any(())\n": 1,
            "def f(a):\n    return any((a,))\n": 1,
            "def f(a, b, c):\n    return (*[a, b, c],)[0]\n": 1,
            "def f(a, b, c, index):\n"
            "    return (*[a, b, c],)[index]\n": 3,
            "def f(items, index):\n    return (*items,)[index]\n": 1,
        }
        for source, expected in cases.items():
            with self.subTest(source=source):
                self.assertEqual(self.complexity(source), expected)

    def test_starred_displays_expand_to_their_written_elements(self) -> None:
        cases = {
            "def f(a, b):\n    return any((a, *[], b))\n": 2,
            "def f(a, b, c):\n    return any((a, *[b], c))\n": 3,
            "def f(a, b, c, d, e):\n"
            "    return any((a, *[b, c, d], e))\n": 5,
            "def f(a, b, c):\n    return any((a, *[*[], b], c))\n": 3,
            "def f(items, a, b):\n    return any((a, *items, b))\n": 3,
            "def f(a, b, c, d, e, g):\n"
            "    return any((a, *[], b, c, d, e, g))\n": 6,
            "def f(a, b):\n    return all((a, *[], b))\n": 2,
            "def f(a, b, c):\n    return all((a, *[b], c))\n": 3,
            "def f(a, b, c, d, e):\n"
            "    return all((a, *[b, c, d], e))\n": 5,
            "def f(a, b, c):\n    return all((a, *[*[], b], c))\n": 3,
            "def f(items, a, b):\n    return all((a, *items, b))\n": 3,
            "def f(a, b, index):\n    return (a, *[], b)[index]\n": 2,
            "def f(a, b, c, index):\n    return (a, *[b], c)[index]\n": 3,
            "def f(a, b, c, d, e, index):\n"
            "    return (a, *[b, c, d], e)[index]\n": 5,
            "def f(a, b, c, index):\n"
            "    return (a, *[*[], b], c)[index]\n": 3,
            "def f(items, a, b, index):\n"
            "    return (a, *items, b)[index]\n": 3,
        }
        for source, expected in cases.items():
            with self.subTest(source=source):
                self.assertEqual(self.complexity(source), expected)

    def test_dict_display_selection_counts_keys_and_get_default(self) -> None:
        cases = {
            "def f(x, name):\n"
            "    return {'a': x}.get(name)\n": 1,
            "def f(x, y, name):\n"
            "    return {'a': x, 'b': y}.get(name)\n": 2,
            "def f(x, name, fallback):\n"
            "    return {'a': x}.get(name, fallback)\n": 2,
            "def f(x, y, name, fallback):\n"
            "    return {'a': x, 'b': y}.get(name, fallback)\n": 3,
            "def f(x, y, z, name, fallback):\n"
            "    return {'a': x, 'b': y, 'c': z}.get(name, fallback)\n": 4,
            "def f(x, y, name):\n"
            "    return {'a': x, 'b': y}[name]\n": 2,
            "def f(x, y, name):\n"
            "    return {'a': x, 'b': y}['a']\n": 1,
            "def f(x, y, name):\n"
            "    values = {'a': x, 'b': y}\n"
            "    return values[name]\n": 1,
            "def f(x, y, name, fallback):\n"
            "    values = {'a': x, 'b': y}\n"
            "    return values.get(name, fallback)\n": 1,
            "def f(name):\n    return {}[name]\n": 1,
            "def f(x, name):\n    return {'a': x}[name]\n": 1,
            "def f(x, values, name):\n"
            "    return {'a': x, **values}.get(name)\n": 2,
            "def f(x, values, name, fallback):\n"
            "    return {'a': x, **values}.get(name, fallback)\n": 3,
            "def f(x, values, name):\n"
            "    return {'a': x, **values}[name]\n": 2,
            "def f(x, values, name):\n"
            "    return {**values, 'a': x, 'b': x}[name]\n": 3,
        }
        for source, expected in cases.items():
            with self.subTest(source=source):
                self.assertEqual(self.complexity(source), expected)

    def test_next_with_a_default_counts_a_branch(self) -> None:
        cases = {
            "def f(items):\n    return next(items)\n": 1,
            "def f(items, fallback):\n    return next(items, fallback)\n": 2,
            "def f(items, fallback):\n"
            "    return next(iter(items), fallback)\n": 2,
        }
        for source, expected in cases.items():
            with self.subTest(source=source):
                self.assertEqual(self.complexity(source), expected)

    def test_repetition_by_a_nonconstant_counts_a_branch(self) -> None:
        cases = {
            "def f(rows):\n    return '-' * bool(rows)\n": 2,
            "def f(rows):\n    return bool(rows) * '-'\n": 2,
            "def f(rows):\n    return ['-'] * bool(rows)\n": 2,
            "def f(rows):\n    return bool(rows) * ['-']\n": 2,
            "def f(rows):\n    return ('-',) * bool(rows)\n": 2,
            "def f():\n    return '-' * 3\n": 1,
            "def f():\n    return ['-'] * 3\n": 1,
            "def f():\n    return 3 * '-'\n": 1,
            "def f():\n    return 3 * ['-']\n": 1,
            "def f(rows):\n    return '-' + str(rows)\n": 1,
            "def f(rows, columns):\n    return rows * columns\n": 1,
        }
        for source, expected in cases.items():
            with self.subTest(source=source):
                self.assertEqual(self.complexity(source), expected)

    def test_three_argument_getattr_counts_a_branch(self) -> None:
        cases = {
            "def f(value):\n    return getattr(value, 'name', None)\n": 2,
            "def f(value):\n    return getattr(value, 'name')\n": 1,
        }
        for source, expected in cases.items():
            with self.subTest(source=source):
                self.assertEqual(self.complexity(source), expected)

    def test_map_and_filter_family_calls_count_loops_and_conditions(self) -> None:
        cases = {
            "def f(items):\n    return map(str, items)\n": 2,
            "def f(items):\n    return filter(None, items)\n": 3,
            "def f(items):\n    return itertools.filterfalse(None, items)\n": 3,
            "def f(items):\n    return itertools.dropwhile(bool, items)\n": 3,
            "def f(items):\n    return items.takewhile(bool)\n": 3,
        }
        for source, expected in cases.items():
            with self.subTest(source=source):
                self.assertEqual(self.complexity(source), expected)

    def test_calls_are_recognised_by_name_even_for_a_user_function(self) -> None:
        source = (
            "def choose(pred, items):\n"
            "    def filter(pred, items):\n"
            "        return items\n"
            "    return filter(pred, items)\n"
        )
        tree = ast.parse(source)
        self.assertEqual(python_crap.cyclomatic_complexity(tree.body[0]), 3)

    def test_call_counters_recognise_their_nodes(self) -> None:
        def call(source: str) -> ast.Call:
            expression = ast.parse(source, mode="eval").body
            assert isinstance(expression, ast.Call)
            return expression

        self.assertEqual(
            python_crap._any_all_operands(call("any((a, b))")), 1
        )
        self.assertEqual(
            python_crap._display_selection(
                ast.parse("('a', 'b')[index]", mode="eval").body
            ),
            1,
        )
        self.assertEqual(
            python_crap._getattr_default(
                call("getattr(value, 'name', None)")
            ),
            1,
        )
        self.assertEqual(
            python_crap._loop_call(call("map(str, values)")), 1
        )
        self.assertEqual(
            python_crap.literal_flags(
                ast.parse("'-'", mode="eval").body
            ),
            (True, True),
        )
        self.assertEqual(
            python_crap._dict_get(
                call("{'a': 1, 'b': 2}.get(name, fallback)")
            ),
            2,
        )
        self.assertEqual(
            python_crap._next_default(call("next(items, None)")), 1
        )
        self.assertEqual(
            python_crap._repetition(
                ast.parse("'-' * bool(rows)", mode="eval").body
            ),
            1,
        )

    def test_nested_lambdas_add_to_their_enclosing_function(self) -> None:
        cases = {
            "def f(items):\n"
            "    return map(lambda item: any((item.left, item.right)), items)\n": 3,
            "def f(items):\n"
            "    return filter(lambda item: item if item else 0, items)\n": 4,
        }
        for source, expected in cases.items():
            with self.subTest(source=source):
                self.assertEqual(self.complexity(source), expected)


class BooleanTableTests(unittest.TestCase):
    """A named table keyed by booleans is a decision, exactly like a display."""

    def complexity(self, source: str, name: str) -> int:
        found = {
            item.name: item.cc
            for item in python_crap._collect_all_functions(
                "pkg/example.py", source
            )
        }
        complexity: int = found[name]
        return complexity

    def test_a_module_table_keyed_by_booleans_counts_each_key_after_the_first(self) -> None:
        cases = {
            "TABLE = {True: 1, False: 2}\n"
            "def choose(flag):\n"
            "    return TABLE[flag]\n": 2,
            "TABLE = {True: 1, False: 2, (True, False): 3, (False, False): 4}\n"
            "def choose(flag):\n"
            "    return TABLE[flag]\n": 4,
        }
        for source, expected in cases.items():
            with self.subTest(source=source):
                self.assertEqual(self.complexity(source, "choose"), expected)

    def test_a_function_local_table_keyed_by_booleans_counts_the_same(self) -> None:
        cases = {
            "def choose(flag):\n"
            "    table = {True: 1, False: 2}\n"
            "    return table[flag]\n": 2,
            "def choose(flag):\n"
            "    table = {True: 1, False: 2, (True, True): 3, (False, True): 4}\n"
            "    return table[flag]\n": 4,
        }
        for source, expected in cases.items():
            with self.subTest(source=source):
                self.assertEqual(self.complexity(source, "choose"), expected)

    def test_mixed_tuple_keys_count_their_boolean_positions(self) -> None:
        cases = {
            "TABLE = {(True, 'a'): 1, (False, 'b'): 2}\n"
            "def choose(key):\n"
            "    return TABLE[key]\n": 2,
            "TABLE = {(True, True, 'a'): 1, (False, False, 'b'): 2}\n"
            "def choose(key):\n"
            "    return TABLE[key]\n": 3,
            "TABLE = {('a', 'b'): 1, ('c', 'd'): 2}\n"
            "def choose(key):\n"
            "    return TABLE[key]\n": 1,
            "TABLE = {(True, 'a'): 1, (False, 'b', 'c'): 2}\n"
            "def choose(key):\n"
            "    return TABLE[key]\n": 1,
            "def choose(key):\n"
            "    return {(True, 'a'): 1, (False, 'b'): 2}[key]\n": 2,
            "def choose(key):\n"
            "    return {(True, True, 'a'): 1, (False, False, 'b'): 2}[key]\n": 3,
            "def choose(key):\n"
            "    return {('a', 'b'): 1, ('c', 'd'): 2}[key]\n": 1,
        }
        for source, expected in cases.items():
            with self.subTest(source=source):
                self.assertEqual(self.complexity(source, "choose"), expected)

    def test_mixed_tuple_keys_count_with_get_and_a_default(self) -> None:
        cases = {
            "TABLE = {(True, 'a'): 1, (False, 'b'): 2}\n"
            "def choose(key):\n"
            "    return TABLE.get(key)\n": 2,
            "TABLE = {(True, 'a'): 1, (False, 'b'): 2}\n"
            "def choose(key, fallback):\n"
            "    return TABLE.get(key, fallback)\n": 3,
            "def choose(key):\n"
            "    return {(True, True, 'a'): 1, (False, False, 'b'): 2}"
            ".get(key)\n": 3,
            "def choose(key, fallback):\n"
            "    return {(True, True, 'a'): 1, (False, False, 'b'): 2}"
            ".get(key, fallback)\n": 4,
            "def choose(key):\n"
            "    return {('a', 'b'): 1, ('c', 'd'): 2}.get(key)\n": 1,
            "def choose(key, fallback):\n"
            "    return {('a', 'b'): 1, ('c', 'd'): 2}"
            ".get(key, fallback)\n": 2,
        }
        for source, expected in cases.items():
            with self.subTest(source=source):
                self.assertEqual(self.complexity(source, "choose"), expected)

    def test_a_named_table_read_with_get_counts_its_keys_and_a_default(self) -> None:
        source = "TABLE = {True: 1, False: 2}\n"
        cases = {
            "def choose(flag):\n    return TABLE.get(flag)\n": 2,
            "def choose(flag):\n    return TABLE.get(flag, 0)\n": 3,
        }
        for body, expected in cases.items():
            with self.subTest(body=body):
                self.assertEqual(self.complexity(source + body, "choose"), expected)

    def test_a_constant_key_adds_nothing(self) -> None:
        source = (
            "TABLE = {True: 1, False: 2}\n"
            "def choose():\n"
            "    return TABLE[True]\n"
        )
        self.assertEqual(self.complexity(source, "choose"), 1)

    def test_a_string_keyed_named_table_adds_nothing(self) -> None:
        source = (
            'NAMES = {"alpha": 1, "beta": 2}\n'
            "def choose(name):\n"
            "    return NAMES[name]\n"
        )
        self.assertEqual(self.complexity(source, "choose"), 1)

    def test_assignment_targets_cover_each_binding_form(self) -> None:
        tree = ast.parse("a = 1\nb: int = 2\nc: int\nd += 1\n")
        self.assertEqual(
            [name.id for name in python_crap._assignment_targets(tree.body[0])],
            ["a"],
        )
        self.assertEqual(
            [name.id for name in python_crap._assignment_targets(tree.body[1])],
            ["b"],
        )
        declaration = tree.body[2]
        assert isinstance(declaration, ast.AnnAssign)
        self.assertEqual(python_crap._assignment_targets(declaration), [declaration.target])
        self.assertEqual(python_crap._assignment_targets(tree.body[3]), [])

    def test_boolean_keys_accept_booleans_and_tuples_of_them_only(self) -> None:
        for source in ("True", "False", "(True, False)", "(False, False, True)"):
            with self.subTest(source=source):
                self.assertTrue(
                    python_crap._boolean_key(ast.parse(source, mode="eval").body)
                )
        for source in ("1", '"True"', "()", "(True, 1)", "[]"):
            with self.subTest(source=source):
                self.assertFalse(
                    python_crap._boolean_key(ast.parse(source, mode="eval").body)
                )

    def test_an_annotation_without_a_value_is_not_a_boolean_table(self) -> None:
        source = (
            "TABLE: dict\n"
            "def choose(flag):\n"
            "    return TABLE[flag]\n"
        )
        self.assertEqual(self.complexity(source, "choose"), 1)

    def test_the_named_selection_counters_read_the_name_table(self) -> None:
        tables = {"table": 3}
        selection = ast.parse("table[key]", mode="eval").body
        call = ast.parse("table.get(key, 0)", mode="eval").body
        self.assertEqual(
            python_crap._named_selection(selection, tables), 2
        )
        self.assertEqual(python_crap._named_get(call, tables), 3)

    def test_a_local_in_another_function_does_not_hide_the_module_table(self) -> None:
        selections = ", ".join(["TABLE[flag]"] * 6)
        source = (
            "TABLE = {True: 1, False: 2}\n"
            "def unrelated():\n"
            "    TABLE = {}\n"
            "    return TABLE\n"
            "def choose(flag):\n"
            f"    return ({selections})\n"
        )
        self.assertEqual(self.complexity(source, "choose"), 7)

    def test_a_parameter_reusing_the_module_table_name_counts_it(self) -> None:
        selections = ", ".join(["TABLE[flag]"] * 6)
        source = (
            "TABLE = {True: 1, False: 2}\n"
            "def choose(TABLE, flag):\n"
            f"    return ({selections})\n"
        )
        self.assertEqual(self.complexity(source, "choose"), 7)

    def test_a_comprehension_target_counts_the_module_table(self) -> None:
        selections = ", ".join(["TABLE[flag]"] * 6)
        source = (
            "TABLE = {True: 1, False: 2}\n"
            "def choose(flag, rows):\n"
            "    values = [TABLE[flag] for TABLE in rows]\n"
            f"    return ({selections})\n"
        )
        self.assertEqual(self.complexity(source, "choose"), 9)

    def test_a_comprehension_first_iterable_counts_the_module_table(self) -> None:
        selections = ", ".join(["TABLE[flag]"] * 5)
        source = (
            "TABLE = {True: 1, False: 2}\n"
            "def choose(flag, rows):\n"
            "    values = [item for TABLE in TABLE[flag]]\n"
            f"    return ({selections})\n"
        )
        self.assertEqual(self.complexity(source, "choose"), 8)

    def test_a_lambda_parameter_reusing_the_module_table_name_counts_it(self) -> None:
        selections = ", ".join(["TABLE[flag]"] * 6)
        source = (
            "TABLE = {True: 1, False: 2}\n"
            "def choose(flag, rows):\n"
            f"    return (lambda TABLE: ({selections}))(rows)\n"
        )
        self.assertEqual(self.complexity(source, "choose"), 7)

    def test_a_lambda_default_counts_the_module_table(self) -> None:
        selections = ", ".join(["TABLE[flag]"] * 6)
        source = (
            "TABLE = {True: 1, False: 2}\n"
            "def choose(flag):\n"
            f"    return (lambda TABLE=({selections}): 0)()\n"
        )
        self.assertEqual(self.complexity(source, "choose"), 7)

    def test_a_nested_function_default_counts_the_module_table(self) -> None:
        selections = ", ".join(["TABLE[flag]"] * 6)
        source = (
            "TABLE = {True: 1, False: 2}\n"
            "def choose(flag):\n"
            f"    def inner(TABLE=({selections})):\n"
            "        return 0\n"
            "    return inner\n"
        )
        self.assertEqual(self.complexity(source, "choose"), 7)

    def test_two_lambdas_on_one_line_each_count_the_module_table(self) -> None:
        source = (
            "TABLE = {True: 1, False: 2}\n"
            "def choose(flag):\n"
            "    return (lambda TABLE: TABLE[flag])(flag), (lambda: TABLE[flag])()\n"
        )
        self.assertEqual(self.complexity(source, "choose"), 3)

    def test_two_lambdas_on_one_line_with_defaults_count_the_module_table(self) -> None:
        source = (
            "TABLE = {True: 1, False: 2}\n"
            "def choose(flag):\n"
            "    return (lambda TABLE=TABLE: TABLE[flag])(), "
            "(lambda TABLE=TABLE: TABLE[flag])()\n"
        )
        self.assertEqual(self.complexity(source, "choose"), 3)

    def test_a_global_declaration_reads_the_module_table(self) -> None:
        source = (
            "TABLE = {True: 1, False: 2}\n"
            "def choose(flag):\n"
            "    global TABLE\n"
            "    return TABLE[flag]\n"
        )
        self.assertEqual(self.complexity(source, "choose"), 2)

    def test_a_nonlocal_table_counts_by_name(self) -> None:
        source = (
            "TABLE = {True: 1, False: 2}\n"
            "def outer():\n"
            "    TABLE = {True: 1, False: 2, (True, False): 3}\n"
            "    def inner(flag):\n"
            "        nonlocal TABLE\n"
            "        return TABLE[flag]\n"
            "    return inner\n"
        )
        self.assertEqual(self.complexity(source, "outer"), 3)

    def test_a_class_body_table_is_not_a_module_table(self) -> None:
        source = (
            "TABLE = {True: 1, False: 2}\n"
            "class Table:\n"
            "    TABLE = {True: 1, False: 2, (True, False): 3}\n"
            "    value = TABLE[flag]\n"
            "def choose(flag):\n"
            "    return TABLE[flag]\n"
        )
        self.assertEqual(self.complexity(source, "<module>"), 2)
        self.assertEqual(self.complexity(source, "choose"), 2)

    def test_a_nested_function_binding_counts_in_its_enclosing_function(self) -> None:
        source = (
            "TABLE = {True: 1, False: 2}\n"
            "def outer(flag):\n"
            "    def inner():\n"
            "        TABLE = {True: 3, False: 4, (True, False): 5}\n"
            "        return TABLE[flag]\n"
            "    return TABLE[flag]\n"
            "def shadowed(flag):\n"
            "    def hidden():\n"
            "        TABLE = {}\n"
            "        return TABLE[flag]\n"
            "    return TABLE[flag]\n"
        )
        self.assertEqual(self.complexity(source, "outer"), 5)
        self.assertEqual(self.complexity(source, "shadowed"), 3)

    def test_a_binding_never_lowers_the_module_table(self) -> None:
        selections = ", ".join(["TABLE[flag]"] * 6)
        reads = ", ".join(["TABLE.get(flag)"] * 6)
        cases = {
            "nested empty": (
                "TABLE = {True: 1, False: 2}\n"
                "def choose(flag):\n"
                "    def hidden():\n"
                "        TABLE = {}\n"
                "        return TABLE\n"
                f"    return ({selections})\n",
                7,
            ),
            "nested smaller": (
                "TABLE = {True: 1, False: 2}\n"
                "def choose(flag):\n"
                "    def hidden():\n"
                "        TABLE = {True: 3}\n"
                "        return TABLE\n"
                f"    return ({selections})\n",
                7,
            ),
            "nested empty get": (
                "TABLE = {True: 1, False: 2}\n"
                "def choose(flag):\n"
                "    def hidden():\n"
                "        TABLE = {}\n"
                "        return TABLE\n"
                f"    return ({reads})\n",
                7,
            ),
            "local empty": (
                "TABLE = {True: 1, False: 2}\n"
                "def choose(flag):\n"
                "    TABLE = {}\n"
                f"    return ({selections})\n",
                7,
            ),
            "local table": (
                "def choose(flag):\n"
                "    TABLE = {True: 1, False: 2, (True, False): 3}\n"
                f"    return ({selections})\n",
                13,
            ),
        }
        for label, (source, expected) in cases.items():
            with self.subTest(label=label):
                self.assertEqual(self.complexity(source, "choose"), expected)

    def test_a_name_rebound_to_something_else_is_not_counted(self) -> None:
        cases = {
            "TABLE = {True: 1, False: 2}\n"
            "TABLE = {}\n"
            "def choose(flag):\n"
            "    return TABLE[flag]\n": 1,
            "TABLE = {True: 1, False: 2}\n"
            "TABLE = load()\n"
            "def choose(flag):\n"
            "    return TABLE[flag]\n": 1,
            "def choose(flag):\n"
            "    table = {True: 1, False: 2}\n"
            "    table = {}\n"
            "    return table[flag]\n": 1,
        }
        for source, expected in cases.items():
            with self.subTest(source=source):
                self.assertEqual(self.complexity(source, "choose"), expected)




class FunctionCollectionTests(unittest.TestCase):
    def test_measured_function_builds_itself_from_a_node(self) -> None:
        node = ast.parse(
            "def one(value):\n    return 1 if value else 2\n"
        ).body[0]
        item = python_crap._MeasuredFunction.from_node(
            node, "pkg/example.py", "Thing."
        )
        self.assertEqual(item.identity, "pkg/example.py:Thing.one")
        self.assertEqual(item.name, "Thing.one")
        self.assertEqual(item.start_line, 1)
        self.assertEqual(item.end_line, 2)
        self.assertEqual(item.cc, 2)

    def test_deep_expression_uses_one_frame_per_nesting_level(self) -> None:
        source = "value = " + " + ".join(["1"] * 600) + "\n"
        found = python_crap._collect_all_functions("pkg/example.py", source)
        self.assertEqual(
            [(item.name, item.cc) for item in found],
            [("<module>", 1)],
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "huge.py").write_text(source, encoding="utf-8")
            parsed, failures = python_crap._parse_selected(
                root, ["huge.py"]
            )
            self.assertEqual(failures, [])
            self.assertEqual(
                [(item.name, item.cc) for item in parsed["huge.py"][1]],
                [("<module>", 1)],
            )


if __name__ == "__main__":
    unittest.main()
