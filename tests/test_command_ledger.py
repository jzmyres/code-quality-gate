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
    PARTIAL_EXIT,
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

    def test_operations_reconcile_with_launches_in_one_ledger_pass(self) -> None:
        def run(context: AdapterContext) -> CheckResult:
            if context.check.id == "busy":
                limits = runner.RunLimits(budget_seconds=10)
                for index in range(4):
                    runner.run(["echo", str(index)], limits=limits)
                with runner.Scratch.changing_state():
                    runner.run(["true"], limits=limits)
                with mock.patch.object(runner, "_popen", side_effect=OSError("denied")):
                    runner.run(["false"], limits=limits)
            return stub_check_result(context.check, 1)

        self.write_config(_config("busy", "idle"))
        self.commit_all()
        with (
            mock.patch.object(runner, "_rows", wraps=runner._rows) as rows,
            mock.patch.object(runner, "_popen", wraps=runner._popen) as launch,
        ):
            result, document = self._run_at_real_clock(_descriptor(run), "busy", "idle")
        self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
        commands = report_object(document, "commands")
        self.assertIn("checks", commands)
        busy = report_object(commands, "checks", "busy")
        self.assertEqual(report_object(commands, "checks", "idle", "operations"), {})
        self.assertEqual(set(report_object(busy, "operations")), {"echo", "true", "false"})
        for program, requests, starts in (("echo", 4, 4), ("true", 1, 1), ("false", 1, 0)):
            cost = report_object(busy, "operations", program)
            self.assertEqual((cost["requests"], cost["starts"]), (requests, starts))
        owners = [
            report_object(commands, group, name)
            for group in ("checks", "phases") for name in report_object(commands, group)
        ]
        for owner in owners:
            for key in ("requests", "starts", "seconds"):
                self.assertEqual(owner[key], sum(
                    report_field(owner, float if key == "seconds" else int, "operations", name, key)
                    for name in report_object(owner, "operations")
                ))
        self.assertEqual(sum(report_field(row, int, "starts") for row in owners), launch.call_count)
        self.assertAlmostEqual(sum(report_field(row, float, "seconds") for row in owners),
                               report_field(commands, float, "seconds"))
        self.assertEqual(rows.call_count, 1)

    def test_git_requests_follow_the_reader_even_when_another_check_started_git(self) -> None:
        def run(context: AdapterContext) -> CheckResult:
            repository = Repository(context.root)
            for revision in ("HEAD", "HEAD~1", "HEAD"):
                repository.run(["-c", "color.ui=false", "show", f"{revision}:a.py"], "read old file")
            return stub_check_result(context.check, 1)

        for order in (("first", "second"), ("second", "first")):
            self.write_config(_config(*order))
            self.commit_all()
            self.add_file("other.txt", order[0])
            self.commit_all()
            result, document = self._run_at_real_clock(_descriptor(run), *order)
            self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
            commands = report_object(document, "commands")
            self.assertIn("checks", commands)
            for name, starts in zip(order, (2, 0), strict=True):
                cost = report_object(commands, "checks", name, "operations", "git show")
                self.assertEqual((cost["requests"], cost["starts"], cost["distinct_objects"]), (3, starts, 1))
            self.assertEqual(commands["repeated_seconds"], 0.0)

    def test_history_and_builtin_work_have_owners(self) -> None:
        self.commit_all()
        result, document = self.run_json("--only", "smoke")
        self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
        commands = report_object(document, "commands")
        self.assertIn("phases", commands)
        history = report_object(commands, "phases", "history", "operations")
        self.assertEqual(report_field(history, int, "git log", "starts"), 1)
        for name in ("inventory", "hygiene"):
            self.assertGreater(report_field(commands, int, "checks", name, "operations", "git ls-files",
                                            "requests"), 0)

    def test_wait_starts_at_last_output_close_and_supervised_wait_is_unknown(self) -> None:
        limits = runner.RunLimits(budget_seconds=20)
        clock = DrivenClock()
        read = runner._read_chunk
        alive = runner._group_alive
        reap = runner._reap

        def receive(descriptor: int) -> bytes | None:
            chunk = read(descriptor)
            if chunk == b"":
                clock.now += 2.0
            return chunk

        def observe_exit(pid: int) -> bool:
            if clock.now == 4.0:
                clock.now += 1.0
            return alive(pid)

        def cleanup(child: subprocess.Popen[bytes]) -> str | None:
            clock.now += 3.0
            return reap(child)

        supervisor = runner.ProcessSupervisor
        with runner.Scratch.run():
            with (
                clock.driving(), mock.patch.object(runner, "_read_chunk", receive),
                mock.patch.object(runner, "_group_alive", observe_exit),
                mock.patch.object(runner, "_reap", cleanup),
            ):
                runner.run(["true"], limits=limits)
            with supervisor.supervise(supervisor.Mode.INHERITED) as workers:
                workers.start(["false"]).wait()
            commands = runner.Scratch.command_report()
        self.assertIn("phases", commands)
        costs = report_object(commands, "phases", "setup", "operations")
        self.assertEqual(report_field(costs, float, "true", "seconds"), 8.0)
        self.assertEqual(report_field(costs, float, "true", "wait_seconds"), 4.0)
        self.assertIsNone(report_object(costs, "false")["wait_seconds"])
        self.assertEqual(report_field(costs, int, "false", "starts"), 1)

    def test_digest_tracks_selected_live_paths_and_bytes_before_commands(self) -> None:
        def run(context: AdapterContext) -> CheckResult:
            self.add_file("a.py", "changed = True\n")
            runner.run(["true"], limits=runner.RunLimits(budget_seconds=10))
            return stub_check_result(context.check, 1)

        def digest() -> str:
            result, document = self._run_at_real_clock(descriptor, "sources")
            self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
            commands = report_object(document, "commands")
            self.assertIn("checks", commands)
            return report_field(commands, str, "checks", "sources", "selection_digest")

        descriptor = dataclasses.replace(_descriptor(run), judges_non_code=False)
        self.write_config(_config("sources"))
        self.commit_all()
        before = digest()
        changed = digest()
        self.assertNotEqual(before, changed)
        self.add_file("README.md", "unrelated\n")
        self.assertEqual(digest(), changed)
        (self.repo / "a.py").rename(self.repo / "renamed.py")
        self.assertNotEqual(digest(), changed)

    def test_comparison_checks_have_unknown_selection(self) -> None:
        self.write_config('schema = 2\n[checks.depth]\nadapter = "module_depth"\n')
        self.commit_all()
        result, document = self.run_json("--only", "depth")
        self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
        commands = report_object(document, "commands")
        self.assertIn("checks", commands)
        self.assertIsNone(report_object(commands, "checks", "depth")["selection_digest"])

    def test_log_ranks_three_pairs_by_starts_and_omits_singletons(self) -> None:
        def run(context: AdapterContext) -> CheckResult:
            for program, count in (("echo", 9), ("true", 8), ("false", 7), ("pwd", 6), ("whoami", 1)):
                for _ in range(count):
                    runner.run([program], limits=runner.RunLimits(budget_seconds=10))
            return stub_check_result(context.check, 1)

        self.write_config(_config("busy"))
        with mock.patch.dict(adapters.ADAPTERS, {_ADAPTER: _descriptor(run)}):
            result, _ = self.run_json("--only", "busy")
        self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
        lines = [line for line in result.stderr.splitlines() if line.startswith("check: commands:")]
        self.assertEqual(lines, [
            f"check: commands: busy: {program} ({count} requests, {count} starts, 0.000s)"
            for program, count in (("echo", 9), ("true", 8), ("false", 7))
        ])

    def test_standard_names_unseen_in_process_work(self) -> None:
        result = self.run_qg("standard")
        self.assertEqual(result.returncode, 0, output(result))
        lines = result.stdout.splitlines()
        self.assertIn("Does not see:", lines)
        self.assertEqual(
            lines[lines.index("Does not see:") + 1],
            "  - Command counts do not see work inside the gate process that starts no program.",
        )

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
        self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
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
        self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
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

    def test_gate_check_reports_repeated_commands_without_rejecting_its_own_tree(self) -> None:
        marker = self.base / "tick"

        def run(context: AdapterContext) -> CheckResult:
            for duration in (9.0, 2.0):
                with DrivenClock((marker.exists, duration)).driving():
                    runner.run(["touch", str(marker)], limits=runner.RunLimits(budget_seconds=20))
                marker.unlink()
            return stub_check_result(context.check, 1)

        self.write_config(_config("repeat"))
        self.commit_all()
        with mock.patch.dict(adapters.ADAPTERS, {_ADAPTER: _descriptor(run)}):
            for checkout in (self.repo, self.base / "other-gate"):
                with self.subTest(checkout=checkout), mock.patch.object(checks, "_GATE_CHECKOUT", checkout):
                    result, document = self.run_json("--only", "repeat")
                    self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
                    self.assertNotIn(document["decision"], ("rejected", "error"))
                    self.assertEqual(report_object(document, "commands")["repeated_seconds"], 2.0)
                    self.assertNotIn(str(marker), result.stderr)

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
        self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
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
        self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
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
        self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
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
