"""Exercise check selection, adapter execution and result assembly."""
from __future__ import annotations

import contextlib
import io
import json
import signal
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING
from unittest import mock

if TYPE_CHECKING:
    from quality_gate.gate_result import CheckResult
    from quality_gate.languages import Language
    from quality_gate.tools import ResolvedTool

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
    from quality_gate import adapters
    from quality_gate.files import SourceLanguage

    reader = mock.Mock(return_value=[])
    drivers: dict[str, Language] = dict(adapters.language_drivers())
    drivers[SourceLanguage.PYTHON] = replace(drivers[SourceLanguage.PYTHON], lint=reader)
    drivers[SourceLanguage.BASH] = replace(drivers[SourceLanguage.BASH], lint=None)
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


class CheckHelperContractTests(unittest.TestCase):
    def test_gate_identity_refuses_unreadable_gate_file(self) -> None:
        from quality_gate import identity
        from quality_gate.policy import UsageError

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "quality_gate").mkdir()
            (root / "qg.py").write_bytes(b"")
            with mock.patch.object(Path, "read_bytes", side_effect=OSError("denied")):
                with self.assertRaisesRegex(UsageError, r"cannot identify gate file .*denied"):
                    identity._gate_identity(root)

    def test_identity_changes_reports_missing_and_invalid_tool_payloads(self) -> None:
        from quality_gate import identity
        from quality_gate import tools as tool_module
        from quality_gate.tools import ResolvedTool, RunTools, Tool

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            lock = root / "tools.lock"
            lock.write_bytes(b"")
            present = root / "present"
            present.mkdir()
            tool = Tool("ruff", "0.17.0", "https://example.invalid/ruff", "sha", "stored", "ruff")
            run_tools = RunTools(
                lock, "lock-sha", {},
                {
                    "denied": ResolvedTool(tool, present, "stored"),
                    "missing": ResolvedTool(tool, root / "missing", "stored"),
                },
            )
            before = identity._Identity(
                inputs={},
                effective_inputs={f"tool lock {lock.name}": "input"},
                tools={},
                gate={},
            )
            run = identity.RunIdentity(root, [], run_tools, before)
            with (
                mock.patch.object(identity, "_identity_sha256", return_value="input"),
                mock.patch.object(identity, "_gate_identity", return_value={}),
                mock.patch.object(
                    tool_module, "tool_payload_digest", side_effect=OSError("denied"),
                ),
            ):
                message = run.changes()
        self.assertEqual(
            message,
            "tool payload denied changed during the run; tool payload missing changed during the run",
        )

    def test_run_builtins_runs_inventory_and_hygiene_and_collects_results(self) -> None:
        from quality_gate import checks
        from quality_gate.files import Inventory
        from quality_gate.policy import Builtin

        inventory = mock.Mock(id=Builtin.INVENTORY)
        hygiene = mock.Mock(messages=[], summary="hygiene summary", violations=[], error=None)
        config = mock.Mock()
        config.owner_allowances.return_value = []
        progress = mock.Mock()
        results: list[CheckResult] = []
        with (
            mock.patch.object(
                checks, "inventory_check", return_value=(inventory, ["a.py"], {"a.py": "python"}, 0),
            ),
            mock.patch.object(Inventory, "hygiene", return_value=hygiene),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            returned = checks._run_builtins(Path("/repo"), config, results, progress)
        self.assertEqual(returned, (["a.py"], {"a.py": "python"}, 0))
        self.assertEqual([row.id for row in results], [Builtin.INVENTORY, Builtin.HYGIENE])
        self.assertEqual(
            progress.start.call_args_list,
            [mock.call(Builtin.INVENTORY), mock.call(Builtin.HYGIENE)],
        )
        self.assertEqual(
            [call.args[0].id for call in progress.done.call_args_list],
            [Builtin.INVENTORY, Builtin.HYGIENE],
        )

    def test_run_builtins_reports_a_hygiene_failure(self) -> None:
        from quality_gate import checks
        from quality_gate.files import Inventory, _HygieneResult
        from quality_gate.policy import Builtin, GateError
        from quality_gate.runner import ExecutionOutcome

        hygiene = _HygieneResult([], "", GateError("cannot list files"))
        config = mock.Mock()
        config.owner_allowances.return_value = []
        results: list[CheckResult] = []
        stderr = io.StringIO()
        with (
            mock.patch.object(
                checks, "inventory_check", return_value=(mock.Mock(id=Builtin.INVENTORY), [], {}, 1),
            ),
            mock.patch.object(Inventory, "hygiene", return_value=hygiene),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(stderr),
        ):
            returned = checks._run_builtins(Path("/repo"), config, results, mock.Mock())
        self.assertEqual(returned, ([], {}, 1))
        failed = results[1]
        self.assertEqual(
            (failed.id, failed.outcome, failed.execution, failed.satisfied, failed.reason),
            (Builtin.HYGIENE, "fail", ExecutionOutcome.RUN_ERROR, False, "hygiene: cannot list files"),
        )
        self.assertIn("hygiene: cannot list files\n", stderr.getvalue())

    def test_replay_attribution_names_only_a_gate_error_cause_chain(self) -> None:
        from quality_gate import checks, policy

        error = policy.GateError("outer")
        error.__cause__ = ValueError("cause")
        self.assertEqual(
            checks._replay_attribution(error, "second", checks._failure_chain(error)),
            "sequential replay for check second failed differently; cause: ValueError: cause",
        )
        plain = RuntimeError("fresh")
        self.assertEqual(
            checks._replay_attribution(plain, "second", checks._failure_chain(plain)),
            "sequential replay for check second failed differently",
        )
        bare = policy.GateError("outer")
        self.assertEqual(
            checks._replay_attribution(bare, "second", checks._failure_chain(bare)),
            "sequential replay for check second failed differently",
        )

    def test_command_check_publishes_a_document_and_returns_its_code(self) -> None:
        from quality_gate import checks, files
        from quality_gate.identity import RunIdentity

        config = mock.Mock(policy_sha256="sha")
        document: dict[str, object] = {"decision": "accepted", "checks": [], "revision": None}
        identity = mock.Mock()
        identity.finish.return_value = (0, document)
        snapshot: dict[str, object] = {"repository": {"checks": []}}
        with (
            mock.patch.object(RunIdentity, "start", return_value=identity),
            mock.patch.object(checks, "judging_files", return_value=[]),
            mock.patch.object(checks, "load_guidance", return_value=mock.Mock()),
            mock.patch.object(checks, "_run_check_engine", return_value=(0, document)),
            mock.patch.object(checks, "run_guidance", return_value={}),
            mock.patch.object(
                checks.gate_result, "project_repository_map", return_value=snapshot,
            ),
            mock.patch.object(checks.gate_result, "write_repository_map") as write_map,
        ):
            code = checks.command_check(
                Path("/repo"),
                config,
                mock.Mock(),
                options=checks.CheckOptions(
                    scope=files.CheckScope("targeted", "main"), map_path="map.json",
                ),
            )
        self.assertEqual(code, 0)
        write_map.assert_called_once_with("map.json", snapshot)
        identity.finish.assert_called_once()

    def test_command_check_reports_progress_error_and_reraises(self) -> None:
        from quality_gate import checks, files, policy
        from quality_gate.identity import RunIdentity
        from quality_gate.runner import ExecutionOutcome

        with (
            mock.patch.object(checks, "CheckProgress") as progress_type,
            mock.patch.object(checks, "judging_files", return_value=[]),
            mock.patch.object(
                RunIdentity, "start", side_effect=policy.GateError("stopped"),
            ),
            self.assertRaisesRegex(policy.GateError, "stopped"),
        ):
            checks.command_check(
                Path("/repo"),
                mock.Mock(),
                mock.Mock(),
                options=checks.CheckOptions(scope=files.CheckScope("full")),
            )
        progress_type.return_value.end.assert_called_once_with(ExecutionOutcome.RUN_ERROR)

    def test_emit_delivery_merges_worker_tool_resolutions_into_parent(self) -> None:
        from quality_gate import checks
        from quality_gate.gate_result import CheckResult as ResultRecord
        from quality_gate.tools import ResolvedTool as ToolResolution
        from quality_gate.tools import Tool

        resolution = ToolResolution(
            Tool("ruff", "0.17.0", "https://example.invalid/ruff", "sha", "payload", "ruff"),
            Path("/tools/ruff"),
            "payload",
        )
        result = ResultRecord(
            id="smoke", kind="check", adapter="command", evidence=(),
            metric_version="command/1", outcome="pass", execution="completed",
            duration_seconds=0.0, budget_seconds=None,
        )
        delivery = checks._UnitDelivery(
            results=[result],
            output=[],
            resolutions={"ruff": resolution},
            failed_reads=[],
        )
        parent: dict[str, ResolvedTool] = {}
        dispatch = mock.Mock(completed={})
        results: list[CheckResult] = []
        progress = checks.CheckProgress(enabled=False)
        with mock.patch.object(checks, "resolved_tools", return_value=parent):
            checks._emit_delivery(delivery, dispatch, results, progress)
        self.assertIs(parent["ruff"], resolution)
        self.assertEqual(results, [result])

    def test_run_policy_checks_removes_its_run_directory_and_run_limit(self) -> None:
        from quality_gate import checks

        config = mock.Mock()
        config.checks = {}
        workspace = checks.CheckInventory(
            root=Path("/repo"), config=config, files=[], classes={}, inventory_code=0,
        )
        directories: list[Path] = []

        def prepare(directory: Path, **_: object) -> mock.Mock:
            self.assertTrue(directory.is_dir())
            self.assertGreater(signal.getitimer(signal.ITIMER_REAL)[0], 0.0)
            directories.append(directory)
            return mock.Mock(closures={})

        handler = signal.getsignal(signal.SIGALRM)
        with mock.patch.object(checks, "_prepare_dispatch", side_effect=prepare):
            results = checks.run_policy_checks(workspace=workspace)
        self.assertEqual(results, [])
        self.assertEqual([directory.exists() for directory in directories], [False])
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))
        self.assertEqual(signal.getsignal(signal.SIGALRM), handler)
