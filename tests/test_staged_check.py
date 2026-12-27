"""Exercise the first stage, the second stage and their evidence."""
from __future__ import annotations

import json
import subprocess
from unittest import mock

import support_gate_delta
from support import PYTHON_TEST_HEADER, output, report_rows, report_value
from support_gate_delta import CONFIG, CRAP, UNITTEST_COMMAND, suite_policy

from quality_gate import test_cost

__all__ = ()

MARKER_TEST = (
    PYTHON_TEST_HEADER
    + "\nfrom pathlib import Path\n\n\nclass Marker(unittest.TestCase):\n"
    "    def test_marker(self):\n"
)


def _marker(path: str) -> str:
    return MARKER_TEST + (
        f"        marker = Path({path!r})\n"
        "        marker.write_text((marker.read_text() if marker.exists() else '') + 'x')\n"
        "        self.assertTrue(True)\n"
    )


class StageOrderTests(support_gate_delta.GateDeltaCase):
    def _base(self) -> str:
        self.commit_all()
        self.delta.revision = self.git("rev-parse", "HEAD").stdout.strip()
        return self.delta.revision

    def _assert_accepted_marker(
        self, result: subprocess.CompletedProcess[str], document: dict[str, object],
    ) -> None:
        self.assertEqual(
            (result.returncode, document["decision"]), (0, "accepted"), output(result),
        )
        self.assertEqual((self.repo / "marker").read_text(), "x")
        self.assertIn("preflight", document, output(result))

    def test_static_finding_ends_the_run_before_the_rest_of_the_suite(self) -> None:
        self.delta.seed_suite_selection(suite_policy(run=UNITTEST_COMMAND))
        self.add_file("tests/test_marker.py", _marker(str(self.repo / "marker")))
        base = self._base()
        self.add_file("pkg/b.py", "import pkg.a\n# " + chr(27) + "\n")
        result, document = self.delta.run_gate("--full", "--diff-base", base)
        self.assertEqual((result.returncode, document["decision"]), (1, "rejected"), output(result))
        self.assertFalse((self.repo / "marker").exists())
        self.assertEqual(self.check_by_id(document, "chars")["outcome"], "fail")
        suite = self.check_by_id(document, "tests")
        self.assertEqual(suite["outcome"], "pass")
        self.assertIn("remaining tests not run", str(suite["summary"]))
        self.assertIn("remaining tests not run", result.stderr)

    def test_without_a_diff_base_suite_checks_are_named_not_run(self) -> None:
        self.write_config(suite_policy(run=UNITTEST_COMMAND))
        self.add_file("tests/test_marker.py", _marker(str(self.repo / "marker")))
        self.add_file("bad.py", "\x00\n")
        result, document = self.delta.run_gate("--full")
        self.assertEqual((result.returncode, document["decision"]), (1, "rejected"), output(result))
        self.assertFalse((self.repo / "marker").exists())
        row = self.check_by_id(document, "tests")
        self.assertEqual((row["execution"], row["outcome"], row["satisfied"]),
                         ("not_run", "unsupported", False))
        self.assertIn("first stage", str(row["reason"]))
        self.assertIn("check: tests (tests): not run", result.stderr)
        self.assertIn(str(row["reason"]), result.stderr)

    def test_changed_tests_run_first_when_the_graph_cannot_narrow_the_rest(self) -> None:
        self.delta.seed_suite_selection(CONFIG)
        self.add_file("tests/test_marker.py", _marker(str(self.repo / "marker")))
        base = self._base()
        self.add_file(
            "tests/test_changed.py",
            PYTHON_TEST_HEADER + "\nfrom pkg import a\n\n\nclass Changed(unittest.TestCase):\n"
            "    def test_changed(self):\n        self.assertEqual(a.value, 2)\n",
        )
        result, document = self.delta.run_gate("--full", "--diff-base", base)
        self.assertEqual((result.returncode, document["decision"]), (1, "rejected"), output(result))
        self.assertFalse((self.repo / "marker").exists())
        tests = self.check_by_id(document, "tests")
        self.assertEqual(tests["outcome"], "fail")
        self.assertEqual(
            [row["id"] for row in report_rows(tests, "test_results")],
            ["test_changed.Changed.test_changed"],
        )

    def test_changed_test_over_its_cost_ends_the_first_stage(self) -> None:
        self.enterContext(mock.patch.object(test_cost, "STANDARD_CHANGED_CEILING", 1.0))
        policy = suite_policy(run=UNITTEST_COMMAND) + """
[checks.test-cost]
adapter = "test_cost"
"""
        self.delta.seed_suite_selection(policy)
        self.add_file("tests/test_marker.py", _marker(str(self.repo / "marker")))
        base = self._base()
        source = self.read_file("tests/test_cases.py") + (
            "\n    def test_slow(self):\n"
            "        import time\n"
            "        deadline = time.process_time() + 0.12\n"
            "        while time.process_time() < deadline:\n"
            "            pass\n"
            "        self.assertTrue(True)\n"
        )
        self.add_file("tests/test_cases.py", source)
        result, document = self.delta.run_gate("--full", "--diff-base", base)
        self.assertEqual((result.returncode, document["decision"]), (1, "rejected"), output(result))
        self.assertFalse((self.repo / "marker").exists())
        finding, = [
            row for row in report_rows(self.check_by_id(document, "test-cost"), "findings")
            if row["blocking"]
        ]
        self.assertEqual(finding["subject"], "tests:test_cases.Example.test_slow")

    def test_second_stage_runs_only_remaining_tests_and_joins_coverage(self) -> None:
        self.delta.seed_suite_selection(CONFIG + CRAP)
        marker = str(self.repo / "marker")
        self.add_file("pkg/a.py", "value = 1\n\ndef covered():\n    return 1\n")
        self.add_file(
            "tests/test_other.py",
            _marker(marker).replace(
                "        self.assertTrue(True)\n",
                "        a.covered()\n        self.assertTrue(True)\n",
            ).replace(
                "from pathlib import Path\n",
                "from pathlib import Path\nfrom pkg import a\n",
            ),
        )
        base = self._base()
        self.add_file("pkg/a.py", "note = 2\nvalue = 1\n\ndef covered():\n    return 1\n")
        self.add_file("pkg/c.py", "def selected():\n    return 3\n")
        self.delta.write_case(
            "from pathlib import Path\nfrom pkg import c",
            "Path('selected').touch(exist_ok=False)\n        self.assertEqual(c.selected(), 3)",
        )
        result, document = self.delta.run_gate("--full", "--diff-base", base)
        self._assert_accepted_marker(result, document)
        self.assertEqual(report_value(document, "preflight", "selected"), [
            {"id": "tests", "files": ["tests/test_cases.py"]},
        ])
        self.assertEqual(
            report_value(self.check_by_id(document, "tests"), "measurement", "tests"), 3,
        )
        self.assertEqual(self.check_by_id(document, "crap")["outcome"], "pass")
        suite = self.check_by_id(document, "tests")
        self.assertEqual(
            [row["id"] for row in report_rows(suite, "test_results")],
            ["test_cases.Example.test_value", "test_other.Marker.test_marker",
             "test_through.Through.test_through"],
        )

    def test_second_stage_runs_the_tests_that_the_inventory_does_not_list(self) -> None:
        self.delta.seed_suite_selection(suite_policy(run=UNITTEST_COMMAND))
        self.add_file(".gitignore", "test_a_generated.py\n")
        base = self._base()
        self.add_file("tests/test_a_generated.py", PYTHON_TEST_HEADER + (
            "\n\nclass Generated(unittest.TestCase):\n    def test_generated(self):\n        self.fail('x')\n"
        ))
        self.add_file("pkg/a.py", "value = 1\nother = 2\n")
        result, document = self.delta.run_gate("--full", "--diff-base", base)
        self.assertEqual((result.returncode, document["decision"]), (1, "rejected"), output(result))
        rows = report_rows(self.check_by_id(document, "tests"), "test_results")
        self.assertEqual([row["id"] for row in rows], [
            "test_through.Through.test_through",
            "test_a_generated.Generated.test_generated", "test_cases.Example.test_value",
        ])

    def test_progress_reports_the_final_verdict_when_a_remaining_case_fails(self) -> None:
        self.write_config(CONFIG)
        self.delta.write_case("", "self.fail('later failure')")
        base = self._base()
        self.add_file("tests/test_new.py", _marker(str(self.repo / "marker")))
        result, document = self.delta.run_gate("--full", "--progress", "--diff-base", base)
        self.assertEqual((result.returncode, document["decision"]), (1, "rejected"), output(result))
        suite = self.check_by_id(document, "tests")
        self.assertEqual(
            [row["id"] for row in report_rows(suite, "test_results")],
            ["test_new.Marker.test_marker", "test_cases.Example.test_value"],
        )
        events = [json.loads(line.removeprefix("qg-progress ")) for line in result.stderr.splitlines()
                  if line.startswith("qg-progress ")]
        self.assertEqual(
            [(row["event"], row.get("state")) for row in events if row.get("check") == "tests"],
            [("start", None), ("done", "fail")],
        )

    def test_remaining_files_without_cases_preserve_the_first_count_and_coverage(self) -> None:
        self.write_config(suite_policy(run=UNITTEST_COMMAND) + CRAP)
        (self.repo / "pkg/b.py").unlink()
        (self.repo / "pkg/__init__.py").unlink()
        self.add_file("tests/test_support.py", "from pathlib import Path\nPath('loaded').touch()\n")
        base = self._base()
        self.add_file("pkg/a.py", "def selected():\n    return 3\n")
        self.delta.write_case(
            "from pathlib import Path\nfrom pkg import a",
            "self.assertFalse(Path('loaded').exists())\n        self.assertEqual(a.selected(), 3)",
        )
        result, document = self.delta.run_gate("--full", "--diff-base", base)
        self.assertEqual((result.returncode, document["decision"]), (0, "accepted"), output(result))
        self.assertTrue((self.repo / "loaded").exists())
        self.assertEqual(report_value(self.check_by_id(document, "tests"), "measurement", "tests"), 1)
        functions = report_rows(self.check_by_id(document, "crap"), "measurement", "function_measurements")
        self.assertEqual(
            {row["subject"]: report_value(row, "measurement", "coverage") for row in functions},
            {"pkg/a.py:<module>": 1.0, "pkg/a.py:selected": 1.0},
        )

    def test_suite_without_selection_runs_whole_in_the_second_stage(self) -> None:
        script = (
            "import pathlib, sys, unittest\n"
            "sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))\n"
            "result = unittest.main(module=None, argv=['run', 'discover', '-s', 'tests'], exit=False)\n"
            "sys.exit(not result.result.wasSuccessful())\n"
        )
        policy = suite_policy(run='["{python}", "tests/run_suite.py"]')
        self.delta.seed_suite_selection(policy)
        self.add_file("tests/run_suite.py", script)
        self.add_file("tests/test_marker.py", _marker(str(self.repo / "marker")))
        base = self._base()
        self.add_file("pkg/a.py", "value = 1\n# changed\n")
        preview, report = self.delta.run_gate("--preflight", "--diff-base", base)
        self.assertEqual((preview.returncode, report["decision"]), (0, "preflight"), output(preview))
        self.assertFalse((self.repo / "marker").exists())
        result, document = self.delta.run_gate("--full", "--diff-base", base)
        self._assert_accepted_marker(result, document)
        widened, = [
            row for row in report_rows(document, "preflight", "widened") if row["id"] == "tests"
        ]
        self.assertIn("runs whole in the second stage", str(widened["reason"]))
        self.assertEqual(report_rows(report, "preflight", "widened"), [widened])
