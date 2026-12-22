"""Tests for command checks, tool tokens and execution reporting."""
from __future__ import annotations

import contextlib
import importlib
import io
import json
import os
import shutil
import subprocess
import sys
import unittest
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

from support import (
    BASE_CONFIG,
    GATE,
    DrivenClock,
    FixtureCase,
    _add_check_to_class,
    assert_command_leftover_finding,
    fixture_context,
    output,
    long_temporary_directory,
    process_state,
    report_array,
    report_field,
    report_object,
    report_text,
    report_value,
    unreadable_cgroup,
    written,
)

from quality_gate import adapter_core, adapters, command, tools

__all__ = ()

sys.path.insert(0, str(GATE))
regexrun = importlib.import_module("quality_gate.regexrun")
output_patterns = importlib.import_module("quality_gate.output_patterns")
runner = importlib.import_module("quality_gate.runner")


_STUBBORN_CHILD = (
    "import os, pathlib, signal, sys, time\n"
    "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
    "pathlib.Path(sys.argv[1]).write_text(str(os.getpid()))\n"
    "time.sleep(60)\n"
)


@dataclass(frozen=True, kw_only=True)
class _OutputPatterns:
    must_match: str | None = None
    tests_pattern: str | None = None
    skipped_pattern: str | None = None


_DEFAULT_OUTPUT_PATTERNS = _OutputPatterns()


@dataclass(frozen=True, kw_only=True)
class _CommandSelection:
    classes: tuple[str, ...] = ("python",)


_DEFAULT_COMMAND_SELECTION = _CommandSelection()


def with_command(
    run: str,
    *,
    budget: int | None = None,
    patterns: _OutputPatterns = _DEFAULT_OUTPUT_PATTERNS,
    selection: _CommandSelection = _DEFAULT_COMMAND_SELECTION,
) -> str:
    must_match = patterns.must_match
    tests_pattern = patterns.tests_pattern
    skipped_pattern = patterns.skipped_pattern
    classes = selection.classes
    text = BASE_CONFIG
    lines = [
        "",
        "[checks.lint]",
        'adapter = "command"',
        f"run = {run}",
    ]
    if budget is not None:
        lines.append(f"budget_seconds = {budget}")
        if budget:
            lines.append('reasons.budget_seconds = "exercise the configured timeout"')
    if must_match is not None:
        lines.append(f"must_match = {json.dumps(must_match)}")
    if tests_pattern is not None:
        lines.append(f"tests_pattern = {json.dumps(tests_pattern)}")
    if skipped_pattern is not None:
        lines.append(f"skipped_pattern = {json.dumps(skipped_pattern)}")
    text = text + "\n".join(lines) + "\n"
    for name in classes:
        text = _add_check_to_class(text, name, "lint")
    return text


class CommandCheckTests(FixtureCase):
    def failed_lint(self) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        result, document = self.run_json()
        self.assertEqual(result.returncode, 1, output(result))
        return result, self.check_by_id(document, "lint")

    def run_clocked_lint(
        self, ready: Callable[[], bool],
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        """Run the check with its one-second budget spent once READY holds."""
        with DrivenClock((ready, 1.0)).driving():
            return self.failed_lint()

    def assert_lint_outcome(
        self, document: dict[str, object], outcome: str
    ) -> None:
        check = self.check_by_id(document, "lint")
        self.assertEqual(check["outcome"], outcome)

    def test_command_check_passes(self) -> None:
        self.write_config(
            with_command('["python3", "-c", "print(\'ok\')"]')
        )
        result = self.run_qg("check")
        text = output(result)
        self.assertEqual(result.returncode, 0, text)
        self.assertIn("check: lint (command)", text)
        self.assertIn("check: lint: passed", text)
        self.assertIn("check: passed", text)

    def test_command_check_failure_exits_one(self) -> None:
        self.write_config(
            with_command(
                '["python3", "-c", "import sys; sys.exit(3)"]'
            )
        )
        result = self.run_qg("check")
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        self.assertIn("check: lint: command/exit-status: command exited 3", text)
        self.assertIn("check: failed (lint)", text)

    def test_command_timeout_reports_budget_execution(self) -> None:
        marker = self.base / "command-started"
        self.write_config(
            with_command(
                json.dumps(["python3", "-c", (
                    "import pathlib, time; "
                    f"pathlib.Path({str(marker)!r}).touch(); time.sleep(10)"
                )]),
                budget=1,
            )
        )
        result, check = self.run_clocked_lint(marker.exists)
        self.assertEqual(check["outcome"], "fail")
        self.assertEqual(check["execution"], "budget")
        self.assertEqual(check["budget_seconds"], 1)
        self.assertGreaterEqual(report_field(check, float, "duration_seconds"), 0)
        self.assertIn("exceeded its 1 second budget", result.stderr)

    def test_continuous_output_is_stopped_at_the_check_deadline(self) -> None:
        marker = self.base / "output-started"
        program = (
            "import os, pathlib, signal\n"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            "data = b'x' * 65536\n"
            "for _ in range(17):\n"
            "    os.write(1, data)\n"
            f"pathlib.Path({str(marker)!r}).touch()\n"
            "while True:\n"
            "    os.write(1, data)\n"
        )
        self.write_config(with_command(json.dumps(["python3", "-c", program]), budget=1))
        result, check = self.run_clocked_lint(marker.exists)
        self.assertEqual(check["outcome"], "fail")
        self.assertEqual(check["execution"], "budget")
        self.assertGreater(report_field(check, int, "diagnostics", "output_bytes"), 1024 * 1024)
        self.assertIn("deadline:", report_text(check, "reason"))
        self.assertIn("elapsed:", report_text(check, "reason"))
        self.assertLess(
            report_field(check, float, "duration_seconds"),
            check["budget_seconds"] + runner.DRAIN_AFTER_KILL_SECONDS + runner.CLEANUP_SECONDS,
            result.stderr[-1000:],
        )

    def test_must_match_passes_on_combined_output(self) -> None:
        self.write_config(
            with_command(
                '["python3", "-c", "import sys; '
                "print('needle', file=sys.stderr)\"]",
                patterns=_OutputPatterns(must_match="needle"),
            )
        )
        result = self.run_qg("check")
        self.assertEqual(result.returncode, 0, output(result))

    def test_missing_must_match_fails(self) -> None:
        self.write_config(
            with_command(
                '["python3", "-c", "print(\'haystack\')"]',
                patterns=_OutputPatterns(must_match="needle"),
            )
        )
        result = self.run_qg("check")
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        self.assertIn("did not match must_match", text)
        self.assertIn("needle", text)

    def test_command_with_no_files_selected_is_not_applicable(self) -> None:
        self.write_config(
            with_command(
                '["python3", "-c", "print(\'x\')", "{files}"]',
                selection=_CommandSelection(classes=("bash",)),
            )
        )
        result, document = self.run_json()
        self.assertEqual(result.returncode, 0, output(result))
        check = self.check_by_id(document, "lint")
        self.assertEqual(check["outcome"], "not_applicable")
        self.assertEqual(report_value(check, "measurement", "files"), 0)
        self.assertIn("0 files (no files selected", result.stderr)
        self.assertNotIn("obligation", result.stderr)

    def test_command_adapter_leaves_an_empty_selection_to_dispatch(self) -> None:
        self.write_config(with_command('["python3", "-c", "print(1)", "{files}"]'))
        config = adapters.load_config(self.repo)
        check = config.checks["lint"]
        context = adapter_core.AdapterContext(
            self.repo, config, check, [], {}, "check: lint", {}, self.base,
            language_drivers=adapters.language_drivers(),
            inventory_files=[],
        )
        result = command._run_command(context)
        self.assertEqual(result.outcome, "pass", result.reason)
        self.assertEqual(result.diagnostics.argv, ["python3", "-c", "print(1)"])

    def test_workers_token_expands_in_a_command(self) -> None:
        recorded_path = self.base / "workers.txt"
        script = (
            "import sys; "
            f"open({str(recorded_path)!r}, 'w', encoding='utf-8').write(sys.argv[1])"
        )
        self.write_config(
            with_command(json.dumps(["python3", "-c", script, "{workers}"]))
        )
        result, document = self.run_json()
        self.assertEqual(result.returncode, 0, output(result))
        self.assert_lint_outcome(document, "pass")
        self.assertEqual(
            recorded_path.read_text(encoding="utf-8"),
            str(runner.Workers.default()),
        )

    def test_command_workers_token_reports_an_unreadable_cpu_quota(self) -> None:
        self.write_config(with_command('["missing-command", "{workers}"]'))
        config = adapters.load_config(self.repo)
        check = config.checks["lint"]
        context = fixture_context(root=self.repo, config=config, check=check, prefix="check: lint")
        dispatch = adapters.ADAPTERS[check.adapter].run
        assert dispatch is not None

        with unreadable_cgroup(self.base) as cpu_max:
            result = dispatch(context)

        self.assertEqual(result.outcome, "error")
        self.assertIn(f"{cpu_max}: expected readable CPU quota", result.reason or "")

    def test_workers_token_inside_a_longer_argument_is_a_usage_error(self) -> None:
        for bad_arg in ("-n{workers}", "--workers={workers}"):
            with self.subTest(bad_arg=bad_arg):
                self.write_config(
                    with_command(json.dumps(["python3", "-c", "print('ok')", bad_arg]))
                )
                result, document = self.run_json()
                self.assertEqual(result.returncode, 2, output(result))
                self.assertEqual(document["decision"], "error")
                self.assertIn("standalone {workers}", result.stderr)
                self.assertIn(bad_arg, result.stderr)

    def test_unknown_tool_is_unsupported(self) -> None:
        self.write_config(with_command('["{tool:mystery}"]'))
        result, check = self.failed_lint()
        self.assertEqual(check["outcome"], "unsupported")
        self.assertIn("unknown tool 'mystery'", result.stderr)
        self.assertIn("tools fetch", result.stderr)

    def test_unknown_tool_reason_names_the_lock_and_pinned_tools(self) -> None:
        self.write_config(with_command('["{tool:mystery}"]'))
        result, check = self.failed_lint()
        lock = GATE / 'tools.lock.toml'
        pinned = ', '.join(sorted(tools.load_tools(lock)))
        reason = (
            f"{lock}: unknown tool 'mystery' (pinned tools: {pinned}); "
            "run 'python3 -I qg.py tools fetch'"
        )
        self.assertEqual(check["reason"], reason)
        self.assertIn(reason, result.stderr)

    def test_unfetched_tool_is_unsupported(self) -> None:
        self.write_config(with_command('["{tool:ruff}", "--version"]'))
        self.use_tool_cache(self.base / "empty-tools")
        result, check = self.failed_lint()
        self.assertEqual(check["outcome"], "unsupported")
        self.assertIn("not installed", result.stderr)
        self.assertIn("tools fetch", result.stderr)

    def test_real_ruff_runs_when_it_is_installed(self) -> None:
        """Run the pinned Ruff from the provisioned cache."""
        self.write_config(with_command('["{tool:ruff}", "--version"]'))
        result, document = self.run_json(env=self.default_tool_env())
        self.assertEqual(result.returncode, 0, output(result))
        self.assert_lint_outcome(document, "pass")
        check = self.check_by_id(document, "lint")
        self.assertEqual(check["execution"], "completed")

    def test_real_ruff_rejects_then_accepts_a_fixture(self) -> None:
        self.write_config(
            with_command(
                '["{tool:ruff}", "check", "--isolated", "--no-cache", "{files}"]'
            )
        )
        self.add_file("-x.py", "import os\n")
        self.add_file("space name.py", "import sys\n")
        result, document = self.run_json(env=self.default_tool_env())
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        self.assert_lint_outcome(document, "fail")
        self.assertIn("F401", text)
        self.assertIn("-x.py", text)
        self.assertIn("space name.py", text)
        self.add_file("-x.py", "print('fixed')\n")
        self.add_file("space name.py", "print('fixed')\n")
        result, document = self.run_json(env=self.default_tool_env())
        self.assertEqual(result.returncode, 0, output(result))
        self.assert_lint_outcome(document, "pass")


    def test_command_tests_pattern_counts_executed_tests(self) -> None:
        run = json.dumps(
            ["python3", "-c", "print('Ran 2 tests in 0.10s')"]
        )
        self.write_config(
            with_command(run, patterns=_OutputPatterns(tests_pattern="^Ran (\\d+) tests? in"))
        )
        result, document = self.run_json()
        self.assertEqual(result.returncode, 0, output(result))
        check = self.check_by_id(document, "lint")
        self.assertEqual(check["evidence"], ["tests"])
        self.assertEqual(check["measurement"], {"tests": 2})

    def test_a_test_producing_command_receives_its_own_empty_temporary_directory(self) -> None:
        caller = long_temporary_directory(self)
        marker = self.base / "command-tmpdir"
        script = (
            "import os, pathlib; directory = pathlib.Path(os.environ['TMPDIR']); "
            f"assert directory.is_dir() and not any(directory.iterdir()); "
            f"pathlib.Path({str(marker)!r}).write_text(str(directory)); print('Ran 1 tests')"
        )
        self.write_config(
            with_command(json.dumps(["python3", "-c", script]),
                         patterns=_OutputPatterns(tests_pattern="^Ran (\\d+) tests?"))
        )
        env = self.default_tool_env()
        env["TMPDIR"] = str(caller)
        result, document = self.run_json(env=env)
        self.assertEqual(result.returncode, 0, output(result))
        self.assert_lint_outcome(document, "pass")
        suite_directory = Path(marker.read_text(encoding="utf-8"))
        self.assertNotEqual(suite_directory, caller)
        self.assertTrue(suite_directory.is_relative_to(caller))
        self.assertTrue(suite_directory.name.startswith("qg-t-"))
        self.assertFalse(suite_directory.exists())

    def test_a_leftover_from_a_test_producing_command_is_a_finding(self) -> None:
        script = (
            "import os, pathlib; "
            "(pathlib.Path(os.environ['TMPDIR']) / 'leftover.txt').write_text('left'); "
            "print('Ran 1 tests')"
        )
        self.write_config(
            with_command(json.dumps(["python3", "-c", script]),
                         patterns=_OutputPatterns(tests_pattern="^Ran (\\d+) tests?"))
        )
        result, check = self.failed_lint()
        assert_command_leftover_finding(self, check)
        self.assertEqual(
            report_text(check, "reason"),
            "1 entry (1 path) left in the suite's TMPDIR: leftover.txt",
        )
        self.assertIn("command/leftover", result.stderr)

    def test_a_bash_command_suite_leaving_a_temporary_file_is_a_finding(self) -> None:
        self.add_file(
            "tests/suite.sh",
            "#!/bin/bash\n: > \"$TMPDIR/leftover.txt\"\nprintf 'Ran 1 test in 0.001s\\n'\n",
        )
        self.write_config(
            with_command(json.dumps(["bash", "tests/suite.sh"]),
                         patterns=_OutputPatterns(tests_pattern="^Ran (\\d+) tests? in"))
        )
        result, check = self.failed_lint()
        assert_command_leftover_finding(self, check)
        self.assertIn("command/leftover", result.stderr)

    def test_a_test_command_reports_the_directory_it_cannot_remove(self) -> None:
        self.write_config(with_command(
            json.dumps(["bash", "-ec", 'touch "$TMPDIR/payload"; echo Ran 1 test']),
            patterns=_OutputPatterns(tests_pattern="^Ran (\\d+) test"),
        ))

        def deny_removal(path: str | Path, **_options: object) -> object:
            if (Path(path) / "payload").exists():
                raise PermissionError("removal denied")
            return mock.DEFAULT

        with mock.patch.object(shutil, "rmtree", wraps=shutil.rmtree, side_effect=deny_removal):
            result, document = self.run_json()
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(document["decision"], "error")
        self.assertRegex(
            report_text(document, "error"), "cannot remove the temporary directory .*: removal denied",
        )

    def test_command_with_zero_executed_tests_fails(self) -> None:
        run = json.dumps(
            [
                "python3",
                "-c",
                "print('Ran 1 test in 0.10s'); print('skipped=1')",
            ]
        )
        self.write_config(
            with_command(
                run,
                patterns=_OutputPatterns(
                    tests_pattern="^Ran (\\d+) tests? in", skipped_pattern="skipped=(\\d+)"
                ),
            )
        )
        result, check = self.failed_lint()
        self.assertEqual(check["outcome"], "fail")
        self.assertEqual(check["measurement"], {"tests": 0})
        self.assertIn("no test executed: 1 ran, 1 skipped", result.stderr)

    def test_ambiguous_skipped_summary_is_unsupported(self) -> None:
        run = json.dumps(
            [
                "python3",
                "-c",
                "print('Ran 1 test in 0.1s'); print('skipped=0'); "
                "print('skipped=1')",
            ]
        )
        self.write_config(
            with_command(
                run,
                patterns=_OutputPatterns(
                    tests_pattern="^Ran (\\d+) tests? in", skipped_pattern="skipped=(\\d+)"
                ),
            )
        )
        result, check = self.failed_lint()
        self.assertEqual(check["outcome"], "unsupported")
        self.assertIn("ambiguous skipped summary", result.stderr)

    def test_negative_skipped_count_is_unsupported(self) -> None:
        run = json.dumps(
            [
                "python3",
                "-c",
                "print('Ran 1 test in 0.1s'); print('skipped=-1')",
            ]
        )
        self.write_config(
            with_command(
                run,
                patterns=_OutputPatterns(
                    tests_pattern="^Ran (\\d+) tests? in", skipped_pattern="skipped=(-?\\d+)"
                ),
            )
        )
        result, check = self.failed_lint()
        self.assertEqual(check["outcome"], "unsupported")
        self.assertIn("not a test count", result.stderr)

    def test_failing_command_diagnostics_name_argv_and_exit(self) -> None:
        run = json.dumps(
            ["python3", "-c", "import sys; print('bad output'); sys.exit(7)"]
        )
        self.write_config(with_command(run))
        result, check = self.failed_lint()
        diagnostics = report_object(check, "diagnostics")
        self.assertEqual(diagnostics["exit_code"], 7)
        self.assertIsNone(diagnostics["signal"])
        self.assertEqual(diagnostics["output_tail"], "bad output\n")
        self.assertIn("-c", report_array(diagnostics, "argv"))
        self.assertIn("bad output", report_field(report_array(diagnostics, "argv")[-1], str))
        self.assertEqual(diagnostics["output_bytes"], len(b"bad output\n"))
        self.assertFalse(diagnostics["output_truncated"])

    def test_missing_executable_is_an_execution_error(self) -> None:
        self.write_config(
            with_command('["/nonexistent/qg-command"]')
        )
        result, check = self.failed_lint()
        self.assertEqual(check["outcome"], "error")
        self.assertEqual(check["execution"], "error")
        self.assertIn("cannot run command", result.stderr)
        self.assertIn("cannot run command", report_text(check, "diagnostics", "error"))

    def test_signal_is_reported_as_signal(self) -> None:
        run = json.dumps(
            [
                "python3",
                "-c",
                "import os, signal; os.kill(os.getpid(), signal.SIGTERM)",
            ]
        )
        self.write_config(with_command(run))
        result, check = self.failed_lint()
        self.assertEqual(check["execution"], "signal")
        self.assertIsNone(report_value(check, "diagnostics", "exit_code"))
        self.assertEqual(report_value(check, "diagnostics", "signal"), 15)

    def assert_process_dead(self, pid: int) -> None:
        """Require that the grandchild was dead when the check returned.

        A killed grandchild reparented to PID 1 can stay a zombie in a CI
        container. A zombie is already dead for this assertion.
        """
        state = process_state(pid)
        self.assertIn(
            state,
            (None, "Z", "X"),
            f"grandchild {pid} still running (state {state})",
        )

    def run_budget_kill_script(
        self, name: str, script: str, pid_file: Path, ready: Callable[[], bool],
    ) -> int:
        script_file = self.base / name
        script_file.write_text(script, encoding="utf-8")
        self.write_config(
            with_command(json.dumps(["python3", str(script_file)]), budget=1)
        )
        result, check = self.run_clocked_lint(ready)
        self.assertEqual(check["execution"], "budget")
        self.assertIn("exceeded its 1 second budget", result.stderr)
        return int(pid_file.read_text(encoding="utf-8"))

    def test_budget_kills_the_whole_process_group(self) -> None:
        pid_file = self.base / "child.pid"
        script = (
            "import subprocess, sys, time\n"
            f"child = subprocess.Popen([sys.executable, '-c', {_STUBBORN_CHILD!r}, {str(pid_file)!r}])\n"
            "time.sleep(60)\n"
        )
        child_pid = self.run_budget_kill_script("spawn.py", script, pid_file, lambda: written(pid_file))
        self.assert_process_dead(child_pid)

    def test_budget_kills_a_descendant_after_the_leader_and_pipes_are_gone(self) -> None:
        """Require escalation against the group after the leader exits.

        Redirecting output to a file lets the leader close the pipes before
        the budget expires.
        """
        pid_file = self.base / "grandchild.pid"
        sink_file = self.base / "grandchild.log"
        script = (
            "import subprocess, sys\n"
            f"sink = open({str(sink_file)!r}, 'wb')\n"
            f"command = [sys.executable, '-c', {_STUBBORN_CHILD!r}, {str(pid_file)!r}]\n"
            "child = subprocess.Popen(command, stdout=sink, stderr=sink)\n"
            "sink.close()\n"
        )

        def leader_gone() -> bool:
            """The grandchild runs and this process, the subreaper, has adopted it."""
            adopted = {str(pid) for pid in runner._children(os.getpid())}
            return written(pid_file) and pid_file.read_text(encoding="utf-8") in adopted

        child_pid = self.run_budget_kill_script("spawn_and_exit.py", script, pid_file, leader_gone)
        self.assert_process_dead(child_pid)

    def test_evidence_matching_is_bounded_by_the_budget(self) -> None:
        marker = self.base / "output-matched"
        run = json.dumps(
            ["python3", "-c", (
                "import os, pathlib; print('a' * 64 + '!'); "
                f"pathlib.Path({str(marker)!r}).write_text(str(os.getpid()))"
            )]
        )
        self.write_config(
            with_command(run, budget=1, patterns=_OutputPatterns(must_match="(a+)+$"))
        )

        def matcher_running() -> bool:
            """The command is gone and the runner has another child."""
            return (
                written(marker) and process_state(int(marker.read_text(encoding="utf-8"))) is None
                and bool(runner._children(os.getpid()))
            )

        result, check = self.run_clocked_lint(matcher_running)
        self.assertEqual(check["outcome"], "fail")
        self.assertEqual(check["execution"], "budget")
        self.assertIn("output matching exceeded", result.stderr)

    def test_unsupported_verdict_carries_a_reason(self) -> None:
        self.write_config(with_command('["{tool:mystery}"]'))
        _result, check = self.failed_lint()
        self.assertEqual(check["outcome"], "unsupported")
        self.assertIn("unknown tool 'mystery'", report_text(check, "reason"))

    def test_output_over_one_mib_is_capped_and_counted(self) -> None:
        run = json.dumps(
            [
                "python3",
                "-c",
                "import sys; sys.stdout.write('x' * (1024 * 1024 + 100))",
            ]
        )
        self.write_config(with_command(run))
        result, document = self.run_json()
        self.assertEqual(result.returncode, 0, output(result))
        check = self.check_by_id(document, "lint")
        diagnostics = report_object(check, "diagnostics")
        self.assertGreater(report_field(diagnostics, int, "output_bytes"), 1024 * 1024)
        self.assertTrue(diagnostics["output_truncated"])
        self.assertLessEqual(len(report_text(diagnostics, "output_tail").encode()), 4096)

    def test_output_tail_truncation_is_reported_below_capture_limit(self) -> None:
        stdout = b"start" + b"x" * 7407 + b"end"
        run = json.dumps(
            ["python3", "-c", f"import sys; sys.stdout.buffer.write({stdout!r})"]
        )
        self.write_config(with_command(run))
        result, document = self.run_json()
        self.assertEqual(result.returncode, 0, output(result))
        diagnostics = self.check_by_id(document, "lint")["diagnostics"]
        self.assertEqual(report_value(diagnostics, "output_bytes"), 7415)
        self.assertEqual(report_value(diagnostics, "output_tail"), stdout[-4096:].decode("ascii"))
        self.assertTrue(report_value(diagnostics, "output_truncated"))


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
