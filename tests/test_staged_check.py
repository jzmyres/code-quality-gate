"""Exercise the first stage, the second stage and their evidence."""
from __future__ import annotations

import json
import subprocess
from dataclasses import replace
from unittest import mock

import support
from quality_gate import adapters, checks

import support_gate_delta
from support_adapters import STUB_ADAPTER, chain_adapter
from support import PYTHON_TEST_HEADER, UNITTEST_COMMAND, output, report_rows, report_value
from support_gate_delta import CONFIG, CRAP, suite_policy

__all__ = ()

MARKER_TEST = (
    PYTHON_TEST_HEADER
    + "\nfrom pathlib import Path\n\n\nclass Marker(unittest.TestCase):\n"
    "    def test_marker(self):\n"
)


CONSUMERS = """
[checks.replay]
adapter = "fails_first"
[checks.verification]
adapter = "verification"
[checks.comments]
adapter = "comments"
"""


def _marker(path: str) -> str:
    return MARKER_TEST + (
        f"        marker = Path({path!r})\n"
        "        marker.write_text((marker.read_text() if marker.exists() else '') + 'x')\n"
        "        self.assertTrue(True)\n"
    )


def _progress_events(result: subprocess.CompletedProcess[str]) -> list[dict[str, object]]:
    prefix = "qg-progress "
    return [
        json.loads(line.removeprefix(prefix)) for line in result.stderr.splitlines()
        if line.startswith(prefix)
    ]


class StageOrderTests(support_gate_delta.GateDeltaCase):
    def test_suite_evidence_decisions(self) -> None:
        rows = (
            ((), (), (), (), True),
            (("a",), (), (), (), True),
            (("a",), ("a",), (), (), False),
            (("a",), ("a",), ("a",), (), False),
            (("a",), (), ("a",), (), True),
            (("a",), (), (), ("a",), False),
            (("a", "b"), ("a",), (), ("b",), False),
            (("a", "b"), (), (), ("b",), False),
            (("a", "b"), ("b",), (), (), False),
            (("a", "b"), (), (), (), True),
            (("a",), ("b",), ("b",), ("c",), True),
        )
        for required, pending, uncertain, deferred, settled in rows:
            with self.subTest(required=required, pending=pending, uncertain=uncertain, deferred=deferred):
                plan = checks._ChangedOnly(
                    checks=(), paths=frozenset(), pending=set(pending),
                    uncertain=set(uncertain), deferred=set(deferred),
                )
                self.assertEqual(self._settled(required, plan), settled)
                whole = checks._ChangedOnly(checks=(), paths=frozenset())
                self.assertTrue(self._settled(required, whole))

    def _settled(self, required: tuple[str, ...], plan: checks._ChangedOnly) -> bool:
        check = replace(support.fixture_check(), required=required)
        with mock.patch.object(checks, "empty_class_selection", return_value=([], "")) as selection:
            checks._run_check(
                check, execution=checks._CheckExecution(changed_only=plan),
                workspace=checks._CheckWorkspace(
                    root=self.repo, config=support.fixture_config(), files=[], classes={},
                ),
                destination=checks._CheckDestination(prefix="fixture", evidence_dir=self.repo),
            )
        context = selection.call_args.args[0]
        return not context.partial_coverage

    def test_later_coverage_settles_the_score(self) -> None:
        self.delta.seed_suite_selection(suite_policy() + CRAP)
        self.add_file(
            "tests/test_selected.py",
            PYTHON_TEST_HEADER + "\nfrom pkg import greeting\nclass Selected(unittest.TestCase):\n"
            "    def test_boundary(self):\n        self.assertEqual(greeting.greeting(0), 'Guest 0')\n",
        )
        self.delta.write_case(
            "from unittest import mock",
            "function, _ = mock.patch('pkg.greeting.greeting').get_original()\n"
            "        self.assertEqual((function(1), function(0)), ('Welcome 1!', 'Guest 0'))",
        )
        self._compare_docstring_change(
            "pkg/greeting.py", "crap",
            'def greeting(value):\n    """Original."""\n'
            "    if value and value > 0 and value < 5 and value != 3:\n"
            "        name = str(value)\n        title = name.title()\n"
            "        message = 'Welcome ' + title\n        return message + '!'\n"
            "    name = str(value)\n    title = name.strip()\n"
            "    prefix = 'Guest '\n    return prefix + title\n",
        )

    def test_later_import_accounts_for_a_test_helper(self) -> None:
        self.delta.seed_suite_selection(CONFIG + '\n[checks.verification]\nadapter = "verification"\n')
        self.delta.write_case(
            "import test_helper",
            "self.assertEqual(test_helper.value, 1)",
        )
        self._compare_docstring_change(
            "tests/test_helper.py", "verification",
            '"""Original."""\nvalue = 1\n',
        )

    def _compare_docstring_change(self, path: str, check: str, source: str) -> None:
        self.add_file(path, source)
        base = self._base()
        self.add_file(path, source.replace("Original", "Changed"))
        outcomes = []
        for args in ((), ("--diff-base", base)):
            result, document = self.delta.run_gate("--full", *args)
            self.assertEqual(self.check_by_id(document, check)["outcome"], "pass", output(result))
            self.assertEqual(result.returncode, 0, output(result))
            outcomes.append({row["id"]: row["outcome"] for row in report_rows(document, "checks")})
        self.assertEqual(outcomes[0], outcomes[1])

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
        self.assertEqual(
            (suite["execution"], suite["outcome"], suite["satisfied"], suite["caused_by"]),
            ("not_run", "unsupported", False, ["chars"]),
        )
        self.assertIn(f"check: not run (tests): {suite['reason']}", result.stderr)

    def test_independent_failures_withhold_the_affected_tests_and_their_consumers(self) -> None:
        policy = suite_policy(run=UNITTEST_COMMAND) + CRAP + CONSUMERS
        self.delta.seed_suite_selection(policy + '[hygiene]\nforbidden_paths = ["banned.txt"]\n')
        marker = self.repo / "marker"
        self.add_file("tests/test_marker.py", _marker(str(marker)).replace(
            "from pathlib import Path\n", "from pathlib import Path\nimport pkg.a\n",
        ))
        base = self._base()
        self.add_file("pkg/a.py", "value = 1\n# " + chr(27) + "\n")
        blocked = {"inventory": ("tool.xyz", "#!/usr/bin/env perl\n"), "hygiene": ("banned.txt", "x\n")}
        cases: tuple[tuple[str, ...], ...] = ((), ("inventory",), ("hygiene",), ("inventory", "hygiene"))
        for builtins in cases:
            for name in builtins:
                self.add_file(*blocked[name])
            for mode in ("--preflight", "--full"):
                with self.subTest(mode=mode, builtins=builtins):
                    marker.unlink(missing_ok=True)
                    result, document = self.delta.run_gate(mode, "--diff-base", base)
                    self.assertFalse(marker.exists(), output(result))
                    self.assertEqual(
                        (result.returncode, document["decision"]), (1, "rejected"), output(result),
                    )
                    rows = {str(row["id"]): row for row in report_rows(document, "checks")}
                    withheld = {
                        name: (row["outcome"], row["satisfied"], row["caused_by"])
                        for name, row in rows.items() if row["execution"] == "not_run"
                    }
                    causes = [*builtins, "chars", "comments"]
                    self.assertEqual(withheld, dict.fromkeys(
                        ("tests", "crap", "replay", "verification"), ("unsupported", False, causes),
                    ))
                    self.assertEqual(
                        [name for name, row in rows.items() if row["outcome"] == "fail"], causes,
                    )
                    self.assertEqual(report_value(document, "preflight", "selected"), [])
            for name in builtins:
                (self.repo / blocked[name][0]).unlink()

    def test_a_check_behind_a_suite_prerequisite_waits_for_independent_checks(self) -> None:
        chained = replace(chain_adapter(STUB_ADAPTER), name="chained", keys=("count",))
        self.enterContext(mock.patch.dict(adapters.ADAPTERS, {"chained": chained}))
        self.delta.seed_suite_selection(suite_policy(run=UNITTEST_COMMAND) + "".join(
            f'[checks.{name}]\nadapter = "chained"\ncount = 1\nreasons.count = "one stub case"\n'
            for name in ("direct", "indirect")
        ))
        self.add_file("pkg/a.py", "value = 1\n# " + chr(27) + "\n")
        for mode in ("--preflight", "--full"):
            with self.subTest(mode=mode):
                result, document = self.delta.run_gate(mode, "--diff-base", self.delta.revision)
                self.assertEqual(
                    {
                        name: (row["execution"], row["caused_by"])
                        for name in ("tests", "direct", "indirect")
                        for row in (self.check_by_id(document, name),)
                    },
                    dict.fromkeys(("tests", "direct", "indirect"), ("not_run", ["chars"])),
                    output(result),
                )

    def test_independent_checks_finish_before_the_first_suite_starts(self) -> None:
        self.delta.seed_suite_selection(suite_policy(run=UNITTEST_COMMAND) + CRAP + CONSUMERS)
        self.add_file("pkg/c.py", "value = 5\n")
        self.delta.write_case("from pkg import c", "self.assertEqual(c.value, 5)")
        for mode in ("--preflight", "--full"):
            with self.subTest(mode=mode):
                result, document = self.delta.run_gate(mode, "--progress", "--diff-base", self.delta.revision)
                self.assertEqual(result.returncode, 0, output(result))
                events = _progress_events(result)
                started = [row["check"] for row in events if row["event"] == "start"]
                suite = events.index({"event": "start", "check": "tests"})
                finished = {row["check"] for row in events[:suite] if row["event"] == "done"}
                independent = {"inventory", "hygiene", "lint", "chars", "graph", "comments"}
                self.assertEqual(finished, independent)
                self.assertEqual(set(started[:len(independent)]), independent)
                self.assertEqual(
                    {row["id"] for row in report_rows(document, "checks")},
                    independent | {"tests", "crap", "replay", "verification"},
                )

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
        self.assertIn(f"check: not run (tests): {row['reason']}", result.stderr)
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

    def test_progress_adds_up_the_measured_time_of_both_stages(self) -> None:
        self.delta.seed_suite_selection(suite_policy() + CRAP)
        stages = [self.repo / "first-stage", self.repo / "second-stage"]
        self.add_file("pkg/a.py", "value = 1\n\ndef covered():\n    return 1\n")
        self.add_file("tests/test_other.py", PYTHON_TEST_HEADER + (
            "\nfrom pathlib import Path\nfrom pkg import a\n\n\nclass Other(unittest.TestCase):\n"
            f"    def test_other(self):\n        Path({str(stages[1])!r}).touch()\n"
            "        self.assertEqual(a.covered(), 1)\n"
        ))
        base = self._base()
        self.add_file("pkg/c.py", "def selected():\n    return 3\n")
        self.delta.write_case(
            "from pathlib import Path\nfrom pkg import c",
            f"Path({str(stages[0])!r}).touch()\n        self.assertEqual(c.selected(), 3)",
        )
        with support.DrivenClock((stages[0].exists, 4.0), (stages[1].exists, 8.0)).driving():
            result, document = self.delta.run_gate("--full", "--progress", "--diff-base", base)
        self.assertEqual((result.returncode, document["decision"]), (0, "accepted"), output(result))
        reported = [
            (str(row["check"]), row["seconds"]) for row in _progress_events(result)
            if row["event"] == "done" and row["check"] in {"tests", "crap"}
        ]
        self.assertEqual(reported, [("tests", 12.0), ("crap", 0.0)], output(result))
        self.assertEqual(
            [(name, self.check_by_id(document, name)["duration_seconds"]) for name, _seconds in reported],
            reported,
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
        events = _progress_events(result)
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
        policy = suite_policy(run='["{python}", "-m", "unittest", "tests.test_marker"]')
        self.delta.seed_suite_selection(policy)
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
        self.assertEqual(report_rows(report, "preflight", "widened"), [
            {"id": "lint", "reason": "repository-wide inputs"},
            {"id": "graph", "reason": "repository-wide inputs"},
            widened,
        ])
