"""Exercise the command question ledger and in-run answer sharing through the gate."""
from __future__ import annotations

import dataclasses
import os
import subprocess
import time
import unittest
from collections.abc import Callable
from pathlib import Path
from unittest import mock

from support import (
    DrivenClock, FixtureCase, output, report_field, report_object, report_rows, report_strings,
    stub_check_result,
)

from support_adapters import STUB_ADAPTER

from quality_gate import adapters, checks, policy, runner
from quality_gate.adapter_core import AdapterContext
from quality_gate.gate_result import CheckResult
from quality_gate.files import Repository

__all__ = ()

_REAL_MONOTONIC = time.monotonic
_ADAPTER = "command-ledger-fixture"


def _parse(raw: policy.RawTable, _root: Path | None, path: Path, key: str) -> policy.ParsedSpec:
    return policy.ParsedSpec(None, "command-ledger-fixture/1", ("static",), threshold=0)


def _descriptor(execute: Callable[[AdapterContext], CheckResult]) -> adapters.AdapterDescriptor:
    return dataclasses.replace(STUB_ADAPTER, name=_ADAPTER, parse=_parse, run=execute)


def _config(*names: str) -> str:
    return "schema = 2\n\n" + "".join(
        f'[checks.{name}]\nadapter = "{_ADAPTER}"\n' for name in names
    )


class CommandLedgerTests(FixtureCase):
    def _run_at_real_clock(
        self, descriptor: adapters.AdapterDescriptor, *names: str,
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        with (
            mock.patch.dict(adapters.ADAPTERS, {_ADAPTER: descriptor}),
            mock.patch.object(time, "monotonic", _REAL_MONOTONIC),
        ):
            return self.run_json("--only", *names)

    def test_report_lists_repeated_questions_costs_checks_and_the_costliest_ten(self) -> None:
        def run(context: AdapterContext) -> CheckResult:
            if context.check.id == "alpha":
                for index in range(10):
                    command = ["echo", str(index)]
                    for _ in range(2):
                        runner.run(command, limits=runner.RunLimits(budget_seconds=10))
            runner.run(
                ["sleep", "0.02"],
                limits=runner.RunLimits(budget_seconds=10),
            )
            return stub_check_result(context.check, 1)

        self.write_config(_config("alpha", "beta"))
        self.commit_all()
        result, document = self._run_at_real_clock(_descriptor(run), "alpha", "beta")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn("commands", document)
        commands = report_object(document, "commands")
        repeated = report_rows(commands, "repeated")
        self.assertEqual(len(repeated), 10)
        self.assertTrue(all(report_field(row, int, "count") == 2 for row in repeated))
        costs = [report_field(row, float, "seconds") for row in repeated]
        self.assertEqual(costs, sorted(costs, reverse=True))
        self.assertLessEqual(report_field(commands, float, "other_seconds"), min(costs))
        shared, = [
            row for row in repeated
            if report_strings(row, "arguments") == ["0.02"]
        ]
        self.assertEqual(report_strings(shared, "checks"), ["alpha", "beta"])
        self.assertGreater(report_field(shared, float, "seconds"), 0.0)
        self.assertGreater(report_field(commands, float, "question_seconds"), 0.0)
        self.assertGreater(
            report_field(commands, float, "seconds"), report_field(commands, float, "repeated_seconds"),
        )
        self.assertGreater(report_field(commands, float, "other_seconds"), 0.0)
        self.assertAlmostEqual(
            report_field(commands, float, "repeated_seconds"),
            sum(report_field(row, float, "seconds") for row in repeated)
            + report_field(commands, float, "other_seconds"),
            places=5,
        )
        self.assertNotIn("sleep", result.stderr)
        self.assertNotIn("repeated", result.stderr)

    def test_question_identity_distinguishes_input_manifest_tree_and_tool(self) -> None:
        def run(context: AdapterContext) -> CheckResult:
            for text in (b"one", b"two"):
                for _ in range(2):
                    runner.run(
                        ["sh", "-c", "cat"], stdin=text,
                        limits=runner.RunLimits(budget_seconds=10),
                    )
            for content in ("same", "other"):
                for _ in range(2):
                    with runner.Scratch.directory(prefix="qg-manifest-") as directory:
                        manifest = Path(directory) / "files.json"
                        manifest.write_text(content, encoding="utf-8")
                        runner.run(
                            ["sh", "-c", 'cat "$1"', "manifest", str(manifest)],
                            limits=runner.RunLimits(budget_seconds=10),
                        )
            for content in ("same", "other"):
                for _ in range(2):
                    with runner.Scratch.directory(prefix="qg-tree-") as directory:
                        (Path(directory) / "data.txt").write_text(content, encoding="utf-8")
                        runner.run(
                            ["sh", "-c", "cat data.txt"], cwd=directory,
                            limits=runner.RunLimits(budget_seconds=10),
                        )
            for content in ("#!/bin/sh\necho one\n", "#!/bin/sh\necho two\n"):
                with runner.Scratch.directory(prefix="qg-tool-") as directory:
                    tool = Path(directory) / "tool"
                    tool.write_text(content, encoding="utf-8")
                    tool.chmod(0o755)
                    for _ in range(2):
                        runner.run([str(tool)], limits=runner.RunLimits(budget_seconds=10))
            return stub_check_result(context.check, 1)

        self.write_config(_config("identity"))
        self.commit_all()
        with mock.patch.dict(adapters.ADAPTERS, {_ADAPTER: _descriptor(run)}):
            result, document = self.run_json("--only", "identity")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn("commands", document)
        repeated = report_rows(report_object(document, "commands"), "repeated")
        stdin_rows = [
            row for row in repeated if report_strings(row, "arguments") == ["-c", "cat"]
        ]
        self.assertEqual(len(stdin_rows), 2)
        self.assertEqual(len({report_field(row, str, "input") for row in stdin_rows}), 2)
        manifest_rows = [
            row for row in repeated
            if report_strings(row, "arguments")[:2] == ["-c", 'cat "$1"']
        ]
        self.assertEqual(len(manifest_rows), 2)
        self.assertEqual(
            len({
                report_field(report_rows(row, "files")[0], str, "sha256")
                for row in manifest_rows
            }),
            2,
        )
        self.assertTrue(all(
            report_field(report_rows(row, "files")[0], str, "path").startswith(
                "<run>/qg-manifest-*/",
            )
            for row in manifest_rows
        ))
        tree_rows = [
            row for row in repeated
            if report_strings(row, "arguments") == ["-c", "cat data.txt"]
        ]
        self.assertEqual(len(tree_rows), 2)
        self.assertTrue(all(report_field(row, int, "count") == 2 for row in tree_rows))
        self.assertEqual(
            len({
                report_field(report_rows(row, "files")[0], str, "sha256")
                for row in tree_rows
            }),
            2,
        )
        self.assertTrue(all(
            report_field(row, str, "folder").startswith("<run>/qg-tree-*")
            for row in tree_rows
        ))
        tool_rows = [
            row for row in repeated
            if report_field(row, str, "program").startswith("<run>/qg-tool-*/")
            and report_strings(row, "arguments") == []
        ]
        self.assertEqual(len(tool_rows), 2)
        self.assertTrue(all(report_field(row, int, "count") == 2 for row in tool_rows))
        self.assertEqual(
            len({report_field(row, str, "tool_sha256") for row in tool_rows}), 2,
        )
        self.assertEqual(
            {report_field(row, str, "program") for row in tool_rows},
            {report_field(tool_rows[0], str, "program")},
        )

    def test_gate_check_fails_on_its_own_tree_only_above_a_tenth(self) -> None:
        marker = self.base / "tick"

        def run(context: AdapterContext) -> CheckResult:
            for duration in (9.0, repeated):
                with DrivenClock((marker.exists, duration)).driving():
                    runner.run(["touch", str(marker)], limits=runner.RunLimits(budget_seconds=20))
                marker.unlink()
            return stub_check_result(context.check, 1)

        self.write_config(_config("repeat"))
        self.commit_all()
        with mock.patch.dict(adapters.ADAPTERS, {_ADAPTER: _descriptor(run)}):
            repeated = 2.0
            result, consumer = self.run_json("--only", "repeat")
            self.assertEqual(result.returncode, 0, output(result))
            with mock.patch.object(checks, "_GATE_CHECKOUT", self.repo):
                rejected, own = self.run_json("--only", "repeat")
                self.assertEqual(rejected.returncode, 1, output(rejected))
                self.assertEqual((own["decision"], own["state"]), ("rejected", "rejected"))
                self.assertEqual(report_object(consumer, "commands")["repeated_seconds"], repeated)
                self.assertNotIn(str(marker), rejected.stderr)
                repeated = 1.0
                boundary, document = self.run_json("--only", "repeat")
                self.assertEqual(boundary.returncode, 0, output(boundary))
                commands = report_object(document, "commands")
                self.assertEqual((commands["seconds"], commands["repeated_seconds"]), (10, 1))

    def test_shared_git_answer_is_launched_once_and_expires_with_the_run(self) -> None:
        self.commit_all()
        repository = Repository(self.repo)
        with mock.patch.object(runner, "_popen", wraps=runner._popen) as launch:
            with runner.Scratch.run():
                first = repository.commit("HEAD")
                self.assertEqual(repository.commit("HEAD"), first)
                self.assertEqual(launch.call_count, 1)
            self.add_file("another.py", "value = 1\n")
            self.commit_all()
            with runner.Scratch.run():
                self.assertNotEqual(repository.commit("HEAD"), first)
                self.assertEqual(launch.call_count, 2)

    def test_literal_arguments_and_changed_contents_are_distinct_questions(self) -> None:
        def run(context: AdapterContext) -> CheckResult:
            limits = runner.RunLimits(budget_seconds=10)
            with runner.Scratch.directory(prefix="qg-input-") as directory:
                path = Path(directory) / "manifest"
                for value in ("11111111", "22222222"):
                    runner.run(["echo", f"qg-file-{value}"], limits=limits)
                    path.write_text(value, encoding="utf-8")
                    os.utime(path, (1, 1))
                    runner.run(["cat", str(path)], limits=limits)
            return stub_check_result(context.check, 1)

        self.write_config(_config("distinct"))
        result, document = self._run_at_real_clock(_descriptor(run), "distinct")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn("commands", document)
        self.assertEqual(report_rows(report_object(document, "commands"), "repeated"), [])

    def test_changed_script_interpreter_is_a_new_question(self) -> None:
        def run(context: AdapterContext) -> CheckResult:
            interpreter = self.base / "interpreter"
            script = self.base / "script"
            script.write_text(f"#!{interpreter}\n", encoding="utf-8")
            script.chmod(0o755)
            for program in ("/bin/true", "/bin/false"):
                interpreter.symlink_to(program)
                runner.run([str(script)], limits=runner.RunLimits(budget_seconds=10))
                interpreter.unlink()
            return stub_check_result(context.check, 1)

        self.write_config(_config("interpreter"))
        result, document = self._run_at_real_clock(_descriptor(run), "interpreter")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn("commands", document)
        self.assertEqual(report_rows(report_object(document, "commands"), "repeated"), [])

    def test_unreadable_manifest_refuses_to_launch(self) -> None:
        with runner.Scratch.run(), runner.Scratch.directory(prefix="qg-input-") as directory:
            manifest = Path(directory) / "input"
            manifest.write_text("data", encoding="utf-8")
            with mock.patch.object(Path, "read_bytes", side_effect=PermissionError("denied")):
                with self.assertRaisesRegex(policy.UsageError, "cannot identify command inputs.*denied"):
                    runner.run(["true", str(manifest)], limits=runner.RunLimits(budget_seconds=10))

    def test_supervised_workers_contribute_time_without_becoming_repeats(self) -> None:
        def run(context: AdapterContext) -> CheckResult:
            supervisor = runner.ProcessSupervisor
            with supervisor.supervise(supervisor.Mode.INHERITED) as workers:
                for _ in range(2):
                    marker = self.base / "worker"
                    with DrivenClock((marker.exists, 2.0)).driving():
                        child = workers.start(["touch", str(marker)])
                        child.wait()
                    marker.unlink()
            return stub_check_result(context.check, 1)

        self.write_config(_config("workers"))
        with mock.patch.dict(adapters.ADAPTERS, {_ADAPTER: _descriptor(run)}):
            result, document = self.run_json("--only", "workers")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn("commands", document)
        commands = report_object(document, "commands")
        self.assertEqual(commands["seconds"], 4.0)
        self.assertEqual(commands["repeated"], [])

    def test_early_policy_error_keeps_commands_already_started(self) -> None:
        self.write_config("schema = -1\n")
        with mock.patch.object(time, "monotonic", _REAL_MONOTONIC):
            result, document = self.run_json()
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("commands", document)
        self.assertGreater(report_field(report_object(document, "commands"), float, "seconds"), 0.0)


if __name__ == "__main__":
    unittest.main()
