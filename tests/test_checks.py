"""Exercise check selection, adapter execution and result assembly."""
from __future__ import annotations

import json
from unittest import mock

from support import report_text
from support import BASE_CONFIG, FixtureCase, output, report_object, report_strings

__all__ = ()


class CheckProgressTests(FixtureCase):
    def test_progress_events_cover_every_planned_check(self) -> None:
        from quality_gate import runner

        checks = ("source-chars", "path-scope")
        config = BASE_CONFIG.replace('checks = ["smoke"]', 'checks = ["smoke", "source-chars", "path-scope"]')
        self.write_config(config + """
[checks.source-chars]
adapter = "source_chars"
tier = 1
enforcement = "enforced"

[checks.path-scope]
adapter = "path_scope"
tier = 1
enforcement = "enforced"
""")
        self.git("add", "a.py")
        for skipped in (False, True):
            with self.subTest(skipped=skipped), mock.patch.object(runner, "CHECK_POOL", 1 if skipped else 2):
                if skipped:
                    self.add_file("unclassified.xyz", "No matching inventory rule\n")
                    self.git("add", "unclassified.xyz")
                result = self.run_qg("check", "--json", "--progress", "--only", *checks)
                self.assertEqual(result.returncode, int(skipped), output(result))
                document = self.parse_json(result)
                prefix = "qg-progress "
                events = [
                    report_object(json.loads(line.removeprefix(prefix)))
                    for line in result.stderr.splitlines() if line.startswith(prefix)
                ]
                self.assertTrue(events, output(result))
                plan = events[0]
                self.assertEqual(plan["event"], "plan")
                planned = report_strings(plan, "checks")
                self.assertEqual(planned, ["inventory", "hygiene", *checks])
                self.assertEqual(plan["total"], len(planned))
                self.assertEqual(events[-1], {"event": "end", "decision": document["decision"]})
                self.assertEqual(len(events), 2 * len(planned) + 2)
                policy_events = [event["event"] for event in events if event.get("check") in checks]
                expected = (
                    ["start", "done", "start", "done"] if skipped else ["start", "start", "done", "done"]
                )
                self.assertEqual(policy_events, expected)
                for identifier in planned:
                    lifecycle = [event for event in events[1:-1] if event.get("check") == identifier]
                    self.assertEqual([event["event"] for event in lifecycle], ["start", "done"])
                    self.assertIsInstance(lifecycle[1]["seconds"], (int, float))
                    if skipped and identifier in checks:
                        self.assertEqual(lifecycle[1]["state"], "not measured")

    def test_inventory_failure_keeps_python_suite_location_coverage(self) -> None:
        from support_python_tests import tests_config

        self.write_config(tests_config())
        self.add_file("unclassified.xyz", "No matching inventory rule\n")
        result, document = self.run_json("--only", "tests")
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(document, "tests")
        self.assertEqual(check["reason"], "skipped because inventory failed")
        self.assertEqual(check["location_coverage"], "partial")

    def test_no_progress_lines_without_the_flag(self) -> None:
        result = self.run_qg("check", "--only", "smoke")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertFalse(any(line.startswith("qg-progress ") for line in result.stderr.splitlines()))


class ModuleDirectoryCheckTests(FixtureCase):
    def test_check_reports_module_placement_as_inventory_failure(self) -> None:
        self.write_config('module_dirs = ["src"]\n' + BASE_CONFIG)
        self.add_file("src/README.md", "# Source\n")
        self.git("add", "src")
        result, document = self.run_json()
        self.assertEqual(result.returncode, 1, output(result))
        inventory = self.check_by_id(document, "inventory")
        self.assertEqual(inventory["outcome"], "fail")
        self.assertIn(
            "a.py: code file outside declared module directories ('src')",
            report_text(inventory, "reason"),
        )
