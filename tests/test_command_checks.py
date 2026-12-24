"""Tests for the isolated regex runner subprocess."""
from __future__ import annotations

import contextlib
import importlib
import io
import json
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

from support import GATE, FixtureCase, output

__all__ = ()

sys.path.insert(0, str(GATE))
regexrun = importlib.import_module("quality_gate.regexrun")
output_patterns = importlib.import_module("quality_gate.output_patterns")
runner = importlib.import_module("quality_gate.runner")


class CommandCheckTests(FixtureCase):
    def test_workers_token_inside_a_longer_argument_is_a_usage_error(self) -> None:
        for bad_arg in ("-n{workers}", "--workers={workers}"):
            with self.subTest(bad_arg=bad_arg):
                self.write_config(
                    'schema = 2\n\n[checks.tests]\nadapter = "tests"\n[checks.tests.python]\n'
                    f"run = {json.dumps(['python3', '-c', 'pass', bad_arg])}\n"
                    "tests_pattern = '(1)'\n"
                )
                result, document = self.run_json()
                self.assertEqual(result.returncode, 2, output(result))
                self.assertEqual(document["decision"], "error")
                self.assertIn("standalone {workers}", result.stderr)
                self.assertIn(bad_arg, result.stderr)


class RegexRunnerTests(unittest.TestCase):
    def test_read_job_validates_named_patterns(self) -> None:
        with TemporaryDirectory() as directory:
            path = Path(directory) / "job.json"
            job = {"text": "sample", "patterns": {"one": "(sample)"}}
            path.write_text(json.dumps(job), encoding="utf-8")
            self.assertEqual(regexrun._read_job(path), job)
            path.write_text('{"text": "sample", "patterns": {"one": 1}}', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "job.json: expected text and named regular expressions"):
                regexrun._read_job(path)

    def test_ambiguous_or_non_json_matching_results_are_refused(self) -> None:
        for text in ('{"tests": [], "tests": [["1"]]}', '{"tests": NaN}',
                     '{"tests": Infinity}', '{"tests": -Infinity}'):
            with self.subTest(text=text):
                child = runner.RunResult(argv=(), execution="completed", returncode=0,
                                         stdout=text.encode())
                with mock.patch.object(output_patterns, "run", return_value=child):
                    matches, result = output_patterns.pattern_matches({"tests": "pattern"}, "text", 60)
                self.assertIsNone(matches)
                self.assertIs(result, child)

    def test_evaluate_returns_the_captures_of_every_pattern(self) -> None:
        result = regexrun._evaluate(
            {
                "text": "Ran 2 tests\nskipped=1",
                "patterns": {
                    "tests": r"Ran (\d+) tests",
                    "skipped": r"skipped=(\d+)",
                },
            }
        )
        self.assertEqual(
            result, {"tests": [["2"]], "skipped": [["1"]]}
        )

    def test_evaluate_returns_no_matches(self) -> None:
        result = regexrun._evaluate(
            {"text": "nothing", "patterns": {"tests": r"Ran (\d+)"}}
        )
        self.assertEqual(result, {"tests": []})

    def test_run_prints_the_evaluated_job(self) -> None:
        with TemporaryDirectory() as directory:
            job = Path(directory) / "job.json"
            output_patterns._write_pattern_job(job, {"tests": r"Ran (\d+) tests"}, "Ran 3 tests")
            printed = io.StringIO()
            with contextlib.redirect_stdout(printed):
                status = regexrun._run(["regexrun.py", str(job)])
        self.assertEqual(status, 0)
        self.assertEqual(json.loads(printed.getvalue()), {"tests": [["3"]]})


if __name__ == "__main__":
    unittest.main()
