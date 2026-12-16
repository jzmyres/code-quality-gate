"""Exercise check selection, adapter execution and result assembly."""
from __future__ import annotations

import contextlib
import io
import json
import unittest
from dataclasses import replace
from typing import TYPE_CHECKING
from unittest import mock

if TYPE_CHECKING:
    from quality_gate.languages import Language

from support import report_array, report_rows, report_text
from support import BASE_CONFIG, FixtureCase, output, report_object, report_strings
from support_lint import LINT_CONFIG

__all__ = ()


def _ledger_rows(document: object, check_id: str) -> list[tuple[object, ...]]:
    """Return each ledger row of a check as its language, status, reason and paths."""
    return [
        (row["language"], row["status"], row["reason"], row["paths"])
        for row in report_rows(document, "ledger") if row["check"] == check_id
    ]


def _mocked_lint_drivers() -> tuple[dict[str, Language], mock.Mock]:
    from quality_gate import adapters, languages

    reader = mock.Mock(return_value=[])
    drivers: dict[str, Language] = dict(adapters.language_drivers())
    drivers[languages.PYTHON] = replace(drivers[languages.PYTHON], lint=reader)
    return drivers, reader


class LanguageEvidenceTests(FixtureCase):
    def test_module_depth_reports_a_missing_shape_reader_once(self) -> None:
        config = BASE_CONFIG
        self.write_config(config.replace('"*.el"]', '"*.el", "*.js"]') + """
[[rule]]
pattern = "*.js"
class = "python"
reason = "JavaScript source"

[modules.python]
files = ["a.py"]
entry_points = []
allowed_dependencies = []

[modules.javascript]
files = ["b.js"]
entry_points = []
allowed_dependencies = []

[checks.module-graph]
adapter = "module_graph"
classes = ["python"]

[checks.module-depth]
adapter = "module_depth"
""")
        self.add_file("b.js", "function example() {}\n")
        result, document = self.run_json("--only", "module-depth")

        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(document, "module-depth")
        self.assertEqual((check["outcome"], check["satisfied"]), ("unsupported", False), output(result))
        measurement = report_object(check["measurement"])
        self.assertEqual(measurement.get("missing_readers", []), [
            {"language": "javascript", "driver": "shape_facts", "paths": ["b.js"]},
        ], result.stderr)
        notice = "check: module-depth: javascript: not measured (no shape_facts reader)"
        self.assertEqual(result.stderr.splitlines().count(notice), 1, result.stderr)
        self.assertNotIn("javascript: module depth not measured", result.stderr)
        self.assertEqual(_ledger_rows(document, "module-depth"), [
            ("javascript", "not measured", "no shape_facts reader", ["b.js"]),
            ("python", "measured", "read by checks.module-depth", ["a.py"]),
        ], result.stderr)
        self.assertIn(
            "check: module-depth: ledger module_depth/javascript: not measured (no shape_facts reader)",
            result.stderr.splitlines(),
        )

    def test_fails_first_reads_the_configured_test_runner_language(self) -> None:
        from support import fixture_context
        from support_python_tests import tests_config

        from quality_gate import adapters, fails_first

        (self.repo / "a.py").unlink()
        self.write_config(tests_config().replace('["*.py"]', '["*.py", "*.sh"]')
                           + """

[checks.fails-first]
adapter = "fails_first"

[[rule]]
pattern = "tests/*.sh"
class = "test"
reason = "Shell input to the Python tests"
""")
        self.add_file("tests/input.sh", "#!/bin/bash\nexit 0\n")
        self.add_file("tests/test_input.py", "import unittest\n\n"
                      "class InputTests(unittest.TestCase):\n"
                      "    def test_shell_input(self):\n"
                      "        with open('tests/input.sh') as source:\n"
                      "            self.assertEqual(source.readline().strip(), '#!/bin/bash')\n")
        result, document = self.run_json("--only", "fails-first")

        self.assertEqual(result.returncode, 0, output(result))
        check = self.check_by_id(document, "fails-first")
        self.assertNotIn("missing_readers", report_object(check.get("measurement", {})), result.stderr)
        config = adapters.load_config(self.repo)
        read_languages = fails_first.ADAPTER.read_languages
        assert read_languages is not None
        context = fixture_context(root=self.repo, config=config, check=config.checks["fails-first"])
        self.assertEqual(read_languages(context), {"python": ()})

    def test_a_selected_language_without_the_driver_is_reported_not_measured(self) -> None:
        from support_python_tests import tests_config

        from quality_gate import checks

        (self.repo / "a.py").unlink()
        self.write_config(tests_config().replace('["*.py"]', '["*.py", "*.sh", "*.example"]')
                          + LINT_CONFIG + """
[checks.source-chars]
adapter = "source_chars"

[[rule]]
pattern = "tests/*.sh"
class = "test"
reason = "Shell test inputs"

[[rule]]
pattern = "tests/*.example"
class = "test"
reason = "Test inputs without a detected language"
""")
        self.add_file("tests/test_example.py", "import unittest\n\n"
                      "class Example(unittest.TestCase):\n"
                      "    def test_example(self):\n"
                      "        self.assertTrue(True)\n")
        self.add_file("tests/one.sh", "#!/bin/bash\nexit 0\n")
        self.add_file("tests/two.sh", "#!/bin/bash\nexit 0\n")
        self.add_file("tests/one.example", "first input\n")
        self.add_file("tests/two.example", "second input\n")
        drivers, reader = _mocked_lint_drivers()
        with mock.patch.object(checks, "language_drivers", return_value=drivers):
            result, document = self.run_json(
                "--only", "lint", "tests", "source-chars", env=self.default_tool_env(),
            )

        notice = "bash: not measured (no lint reader)"
        lines = result.stderr.splitlines()
        self.assertEqual(lines.count(f"check: lint: {notice}"), 1, result.stderr)
        self.assertEqual(result.returncode, 1, output(result))
        reader.assert_called_once()
        check = self.check_by_id(document, "lint")
        self.assertEqual((check["outcome"], check["satisfied"]), ("unsupported", False), output(result))
        self.assertEqual(_ledger_rows(document, "lint"), [
            ("bash", "not measured", "no lint reader", ["tests/one.sh", "tests/two.sh"]),
            ("python", "measured", "read by checks.lint", ["tests/test_example.py"]),
            (None, "not measured", "no lint reader for 2 files: tests/one.example, tests/two.example",
             ["tests/one.example", "tests/two.example"]),
        ], result.stderr)
        self.assertEqual(_ledger_rows(document, "source-chars"), [
            ("bash", "measured", "read by checks.source-chars", ["tests/one.sh", "tests/two.sh"]),
            ("python", "measured", "read by checks.source-chars", ["tests/test_example.py"]),
            (None, "measured", "read by checks.source-chars", ["tests/one.example", "tests/two.example"]),
        ], result.stderr)
        unknown_notice = "check: lint: unknown language: not measured"
        expected = f"{unknown_notice} (2 files: tests/one.example, tests/two.example)"
        self.assertEqual(lines.count(expected), 1, result.stderr)
        self.assertEqual(report_array(check, "measurement", "missing_readers"), [
            {"language": "bash", "driver": "lint", "paths": ["tests/one.sh", "tests/two.sh"]},
            {"language": None, "driver": "lint", "paths": ["tests/one.example", "tests/two.example"]},
        ])
        self.assertEqual(report_array(check, "measurement", "not_measured"), [])
        self.assertNotIn("lint not measured", result.stderr)
        self.assertNotIn("not measured (no suite_translation reader)", result.stderr)
        for check_id in ("tests", "source-chars"):
            self.assertNotIn(f"check: {check_id}: unknown language: not measured", result.stderr)
            other = self.check_by_id(document, check_id)
            self.assertNotIn("missing_readers", report_object(other.get("measurement", {})))

        extra_paths = [f"tests/{index:02}.example" for index in range(10)]
        for path in reversed(extra_paths):
            self.add_file(path, "more input\n")
        with mock.patch.object(checks, "language_drivers", return_value=drivers):
            result, document = self.run_json("--only", "lint", env=self.default_tool_env())

        self.assertEqual(result.returncode, 1, output(result))
        self.assertIn(
            f"{unknown_notice} (12 files: {', '.join(extra_paths)} and 2 more)",
            result.stderr.splitlines(),
        )
        check = self.check_by_id(document, "lint")
        self.assertIn({
            "language": None,
            "driver": "lint",
            "paths": [*extra_paths, "tests/one.example", "tests/two.example"],
        }, report_array(check, "measurement", "missing_readers"))

    def test_judged_code_is_found_whatever_the_policy_selects(self) -> None:
        from quality_gate import adapters
        from quality_gate.files import judged_code_files, select_files, validate_inventory

        self.write_config(BASE_CONFIG + LINT_CONFIG + """classes = ["python"]

[classes.shell]
code = true
description = "Shell source"

[[rule]]
pattern = "*.sh"
class = "shell"
reason = "Shell source"
""")
        self.add_file("b.sh", "#!/bin/bash\nexit 0\n")
        config = adapters.load_config(self.repo)
        paths, classes, violations = validate_inventory(self.repo, config)
        self.assertEqual(violations, [])
        check = config.checks["lint"]
        self.assertEqual(select_files(config, check, paths, classes)[0], ["a.py"])
        self.assertEqual(judged_code_files(config, check, paths, classes), ["a.py", "b.sh"])

    def test_a_missing_reader_for_a_code_language_fails_and_names_rule_and_language(self) -> None:
        from quality_gate import checks

        self.write_config(BASE_CONFIG + LINT_CONFIG + """
[classes.javascript]
code = true
description = "JavaScript source"

[[rule]]
pattern = "*.js"
class = "javascript"
reason = "JavaScript source"
""")
        self.add_file("b.js", "function example() {}\n")
        drivers, _reader = _mocked_lint_drivers()
        with mock.patch.object(checks, "language_drivers", return_value=drivers):
            result, document = self.run_json("--only", "lint", env=self.default_tool_env())

        check = self.check_by_id(document, "lint")
        self.assertEqual(
            (result.returncode, check["outcome"], check["satisfied"]),
            (1, "unsupported", False),
            output(result),
        )
        self.assertIn(
            "check: lint: javascript: not measured (no lint reader)", result.stderr.splitlines(),
        )
        self.assertEqual(_ledger_rows(document, "lint"), [
            ("javascript", "not measured", "no lint reader", ["b.js"]),
            ("python", "measured", "read by checks.lint", ["a.py"]),
        ], result.stderr)
        self.assertIn(
            "check: lint: ledger lint/javascript: not measured (no lint reader)", result.stderr.splitlines(),
        )
        self.assertIn("lint: not measured: javascript: no lint reader", result.stderr.splitlines())


class CheckProgressTests(FixtureCase):
    def test_progress_events_cover_every_planned_check(self) -> None:
        from quality_gate import runner

        checks = ("source-chars", "path-scope")
        config = BASE_CONFIG
        self.write_config(config + """
[checks.source-chars]
adapter = "source_chars"

[checks.path-scope]
adapter = "path_scope"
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


class MissingToolGapTests(unittest.TestCase):
    def test_missing_tool_gaps_include_the_language_and_executable(self) -> None:
        from support import fixture_context, stub_check_result

        from quality_gate import adapters, ledger

        context = fixture_context(prefix="check: sample")
        result = stub_check_result(context.check, 60)
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            ledger.record(
                context, adapters.ADAPTERS["command"], result, {"python3.12": "python", "shfmt": "bash"},
            )
        self.assertEqual((result.outcome, result.satisfied), ("unsupported", False))
        self.assertEqual(result.reason, "missing python3.12; missing shfmt")
        self.assertEqual(report_rows({"measurement": result.measurement}, "measurement", "missing_tools"), [
            {"language": "python", "tool": "python3.12"},
            {"language": "bash", "tool": "shfmt"},
        ])
        self.assertEqual(stderr.getvalue().splitlines(), [
            "check: sample: python: not measured (missing python3.12)",
            "check: sample: bash: not measured (missing shfmt)",
        ])
