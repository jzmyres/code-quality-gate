"""Tests for the machine-readable check result and its decision."""
from __future__ import annotations

import contextlib
import hashlib
import importlib
import io
import json
import os
import subprocess
import sys
import tempfile
import tomllib
import unittest
from dataclasses import replace
from pathlib import Path
from typing import TypedDict, Unpack, override
from unittest import mock

from support import (
    PARTIAL_EXIT,
    BASE_CONFIG,
    GATE,
    PYTHON_TEST_HEADER,
    SHARD_RUNNER,
    FixtureCase,
    RunOptions,
    caller_environment,
    output,
    report_array,
    report_field,
    report_object,
    report_rows,
    report_text,
    report_value,
    sarif_report,
    stub_check_result,
    suite_block,
    with_clones,
)
from support_adapters import STUB_ADAPTER, chain_adapter
from support_crap import crap_config

from quality_gate import python_tests, runner
from quality_gate.adapter_core import AdapterContext
from quality_gate.adapters import load_config
from quality_gate.checks import (
    CheckInventory,
    _CheckDestination,
    _CheckExecution,
    _CheckWorkspace,
    _DispatchDependencies,
)
from quality_gate.gate_result import CheckResult
from quality_gate.json_input import array
from quality_gate.policy import CheckDef, ParsedSpec, RawTable
from quality_gate.runner import RunResult

__all__ = ()

sys.path.insert(0, str(GATE))
adapters = importlib.import_module("quality_gate.adapters")
files = importlib.import_module("quality_gate.files")
cli = importlib.import_module("quality_gate.cli")
policy = importlib.import_module("quality_gate.policy")
checks = importlib.import_module("quality_gate.checks")
gate_result = importlib.import_module("quality_gate.gate_result")


type _Record = dict[str, object]
type _SelectedCheckArgs = tuple[CheckDef, Path, dict[str, CheckResult]]


class _SelectedCheckOptions(TypedDict):
    workspace: CheckInventory
    dependencies: _DispatchDependencies


def _parse_chain(_raw: RawTable, _root: Path, _path: Path, _full_key: str) -> ParsedSpec:
    return ParsedSpec(None, "chain/1", ("static",))


def _run_chain(context: AdapterContext) -> CheckResult:
    result: CheckResult = stub_check_result(context.check, 60)
    required, = context.check.required
    if not context.prior[required].is_satisfied():
        result.reason = f"{required} did not pass"
        result.outcome = "unsupported"
    return result


CHAIN_STUB = replace(STUB_ADAPTER, name="chain-stub", parse=_parse_chain, run=_run_chain)


GRAPH_BASE = BASE_CONFIG


def _policy_with(blocks: list[str]) -> str:
    """BASE_CONFIG with the check tables BLOCKS after its smoke check."""
    return BASE_CONFIG + "\n\n" + "\n\n".join(blocks) + "\n"


def _policy_only(blocks: list[str]) -> str:
    """A policy holding only the check tables BLOCKS."""
    return "schema = 2\n\n" + "\n\n".join(blocks) + "\n"


def _chars_block(identifier: str) -> str:
    return "\n".join([
        f"[checks.{identifier}]",
        'adapter = "source_chars"',
    ])


def _chain_block(identifier: str) -> str:
    return f'[checks.{identifier}]\nadapter = "chain-stub"'


def _parse_test_chain(_raw: RawTable, _root: Path, _path: Path, _full_key: str) -> ParsedSpec:
    return ParsedSpec(None, "chain/1", ("tests",))


TEST_CHAIN_STUB = replace(CHAIN_STUB, name="test-chain-stub", parse=_parse_test_chain)


def _test_chain_block(identifier: str) -> str:
    return f'[checks.{identifier}]\nadapter = "test-chain-stub"'


def _verification_block() -> str:
    return "\n".join([
        "[checks.verification]",
        'adapter = "verification"',
    ])


class ResultTests(FixtureCase):

    def test_full_run_reports_identity_and_check_evidence(self) -> None:
        self.add_file(
            "tests/test_sample.py",
            PYTHON_TEST_HEADER
            + "\nclass Sample(unittest.TestCase):\n"
            "    def test_ok(self):\n        self.assertTrue(True)\n",
        )
        self.write_config(
            "schema = 2\n\n[checks.smoke]\nadapter = \"tests\"\n"
            "[checks.smoke.python]\n"
            'run = ["{python}", "-m", "unittest", "discover", "-s", "tests"]\n'
            'budget_seconds = 600\nreasons.budget_seconds = "exercise the check budget"\n'
        )
        self.commit_all()
        completed, document = self.run_json("--full", env=self.default_tool_env())
        self.assertEqual(completed.returncode, 0, output(completed))
        identity = {
            "schema": 3, "decision": "accepted", "dirty": False,
            "revision": self.git("rev-parse", "HEAD").stdout.strip(),
            "policy_sha256": hashlib.sha256(self.config_path.read_bytes()).hexdigest(),
        }
        self.assertEqual({key: document[key] for key in identity}, identity)
        self.assertTrue(document["gate_version"])
        self.assertNotIn("obligations", document)
        smoke = self.check_by_id(document, "smoke")
        evidence = {
            "id": "smoke", "kind": "check", "adapter": "tests",
            "execution": "completed", "outcome": "pass", "satisfied": True, "reason": None,
            "evidence": ["tests"], "caused_by": None, "budget_seconds": 600, "measurement": {"tests": 1},
        }
        self.assertEqual({key: smoke[key] for key in evidence}, evidence)
        self.assertLessEqual({"metric_version", "findings"}, smoke.keys())
        self.assertNotIn("tier", smoke)
        self.assertIsInstance(smoke["duration_seconds"], float)
        diagnostics = report_object(smoke, "diagnostics")
        self.assertLessEqual({"argv", "output_truncated"}, diagnostics.keys())
        self.assertEqual((diagnostics["exit_code"], diagnostics["signal"]), (0, None))
        self.assertIsInstance(diagnostics["output_bytes"], int)
        self.assertIsInstance(diagnostics["output_tail"], str)
        for name in ("inventory", "hygiene"):
            builtin = self.check_by_id(document, name)
            fields = ("kind", "outcome", "satisfied")
            self.assertEqual(tuple(builtin[field] for field in fields), (name, "pass", True))

    def test_dirty_tracks_a_changed_tree(self) -> None:
        self.commit_all()
        self.add_file("a.py", "print('changed')\n")
        result = self.run_qg("check", "--json")
        self.assertEqual(result.returncode, 0, output(result))
        document = self.parse_json(result)
        self.assertTrue(document["dirty"])

    def test_clone_failure_keeps_its_subject_and_both_source_ranges(self) -> None:
        self.write_config(with_clones())
        self.add_file("b.py", "print('b')\n")
        ranges = [("a.py", 1, 3), ("b.py", 2, 5)]
        report = sarif_report([("fp1", ranges)])
        completed, document = self.run_json(env=self.install_fake_jscpd(report))
        self.assertEqual(completed.returncode, 1, output(completed))
        check = self.check_by_id(document, "clones")
        self.assertEqual((check["outcome"], check["satisfied"]), ("fail", False))
        finding, = report_rows(check, "findings")
        self.assertEqual((finding["subject"], finding["value"], finding["threshold"]), ("fp1", 1, 0))
        self.assertTrue(finding["blocking"])
        self.assertIn("a.py:1-3", report_text(finding, "location"))
        self.assertEqual(report_rows(finding, "locations"), [
            {"path": path, "start_line": start, "end_line": end} for path, start, end in ranges
        ])

    def test_failure_is_rejected_and_exits_one(self) -> None:
        self.write_config(BASE_CONFIG)
        self.add_file("bad.py", "\x00\n")
        result = self.run_qg("check", "--json")
        self.assertEqual(result.returncode, 1, output(result))
        document = self.parse_json(result)
        self.assertEqual(document["decision"], "rejected")
        check = self.check_by_id(document, "smoke")
        self.assertEqual((check["outcome"], check["satisfied"]), ("fail", False))
        self.assertNotIn("check:", result.stdout)

    def test_policy_error_with_json_is_one_error_document(self) -> None:
        self.write_config(BASE_CONFIG.replace("schema = 2\n", ""))
        result = self.run_qg("check", "--json")
        self.assertEqual(result.returncode, 2, output(result))
        document = self.parse_json(result)
        self.assertEqual(document["decision"], "error")
        self.assertEqual(document["checks"], [])
        self.assertIn("schema", report_text(document, "error"))
        self.assertIn("schema", result.stderr)

    def test_unknown_option_with_json_is_one_error_document(self) -> None:
        result = self.run_qg("check", "--json", "--unknown-option")
        self.assertEqual(result.returncode, 2, output(result))
        document = self.parse_json(result)
        self.assertEqual(document["schema"], 3)
        self.assertEqual(document["decision"], "error")
        self.assertEqual(document["checks"], [])
        self.assertIn("unrecognized arguments", report_text(document, "error"))
        self.assertIn("unrecognized arguments", result.stderr)

    def test_check_rejects_removed_ledger_option(self) -> None:
        result = self.run_qg("check", "--ledger", str(self.base / "evidence.jsonl"))
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("unrecognized arguments: --ledger", result.stderr)

    def test_usage_error_before_the_policy_is_read_has_no_digest(self) -> None:
        result = self.run_qg(
            f"--repo={self.repo}",
            "check",
            "--json",
            "--unknown-option",
            include_repo=False,
        )
        self.assertEqual(result.returncode, 2, output(result))
        document = self.parse_json(result)
        self.assertEqual(document["decision"], "error")
        self.assertIsNone(document["policy_sha256"])

    def adapter_configs(self) -> dict[str, str]:
        tests = (
            "\n[checks.tests]\nadapter = \"tests\"\n"
            "[checks.tests.python]\n"
            'run = ["{python}", "-m", "unittest"]\n'
        )
        crap = "\n[checks.crap]\nadapter = \"crap\"\npython = {}\n"
        return {
            "source_chars": BASE_CONFIG,
            "clones": with_clones(),
            "tests": BASE_CONFIG + tests,
            "crap": BASE_CONFIG + tests + crap,
        }

    def test_malformed_tool_lock_is_one_json_error_for_every_adapter(self) -> None:
        lock = self.base / "bad-lock.toml"
        lock.write_text('[jscpd]\nversion = "5.4.1"\n', encoding="utf-8")
        for name, text in self.adapter_configs().items():
            with self.subTest(adapter=name):
                self.write_config(text)
                stdout = io.StringIO()
                with mock.patch.object(
                    cli, "default_lock_path", return_value=lock
                ):
                    with contextlib.redirect_stdout(stdout):
                        code = cli.main(
                            ["--repo", str(self.repo), "check", "--json"]
                        )
                self.assertEqual(code, 2, stdout.getvalue())
                document = json.loads(stdout.getvalue())
                self.assertEqual(document["decision"], "error")
                self.assertEqual(document["checks"], [])
                self.assertIn("bad-lock.toml", document["error"])


class GateLedgerTests(FixtureCase):
    module_policy = """
[checks.module-graph]
adapter = "module_graph"
"""

    def expected_ids(self) -> set[str]:
        declared = tomllib.loads(self.read_file("quality-gate.toml"))["checks"]
        return {"inventory", "hygiene", *declared}

    def assert_result_identity(self, document: _Record) -> None:
        revision = self.git("rev-parse", "HEAD").stdout.strip()
        status = subprocess.run(
            ["git", "--no-optional-locks", "status", "--porcelain"],
            cwd=self.repo, env=self.env(), capture_output=True, text=True, check=True,
        )
        dirty = bool(status.stdout.strip())
        self.assertEqual({"revision": document["revision"], "dirty": document["dirty"]},
                         {"revision": revision, "dirty": dirty})

    def assert_identity_run(self, *args: str) -> _Record:
        result, document = self.run_json(*args)
        self.assertEqual(result.returncode, 0, output(result))
        self.assert_result_identity(document)
        return document

    def test_empty_targeted_diff_keeps_runtime_and_records_real_execution(self) -> None:
        argv = ["{python}", SHARD_RUNNER, "-s", "tests"]
        self.write_config(_policy_with([rf"""
[checks.suite]
adapter = "tests"
[checks.suite.python]
run = {json.dumps(argv)}

[checks.lint]
adapter = "source_chars"
"""]))
        self.add_file("tests/test_discovery.py", PYTHON_TEST_HEADER + """
import time

class Discovery(unittest.TestCase):
    def test_runtime(self):
        time.sleep(0.35)
        self.fail("runtime assertion")
""")
        self.commit_all()
        with mock.patch.object(
            python_tests, "_coverage_prefix", return_value=[sys.executable, "-I", "-B"],
        ):
            result, document = self.run_json("--diff-base", "HEAD", env={"QG_AGENT": "1"})
        self.assertEqual(document["changed_paths"], [])
        self.assertEqual(document["scope"], "targeted")
        self.assertEqual(result.returncode, 1, output(result))
        suite = self.check_by_id(document, "suite")
        row, = report_rows(suite, "test_results")
        self.assertEqual(row["id"], "test_discovery.Discovery.test_runtime")
        self.assertGreaterEqual(report_field(row, float, "duration_seconds"), 0.35)
        self.assertGreater(report_field(row, float, "peak_rss_mib"), 0)
        self.assertGreater(report_field(row, int, "samples"), 0)
        summary = suite["test_resources"]
        self.assertEqual(report_value(summary, "slowest_tests"), [row])
        self.assertEqual(report_value(summary, "highest_memory_tests"), [row])
        self.assertRegex(
            result.stderr, r"check: suite: failed \(1 tests, [\d.]+s, peak \d+ MiB PSS, \d+ processes\)",
        )
        self.assertIn(f'slowest tests: "{row["id"]}"', result.stderr)
        self.assertIn(f'highest-memory tests: "{row["id"]}"', result.stderr)

    def test_git_visible_dirty_inputs_are_ineligible(self) -> None:
        self.commit_all()
        self.git("config", "status.showUntrackedFiles", "no")
        for state in ("staged", "unstaged", "untracked"):
            with self.subTest(state=state):
                path = "untracked.py" if state == "untracked" else "a.py"
                self.add_file(path, "print('changed')\n")
                if state == "staged":
                    self.git("add", path)
                document = self.assert_identity_run("--diff-base", "HEAD")
                self.assertIn(path, array(document["changed_paths"], "changed paths"))
                if state != "untracked":
                    self.git("restore", "--source=HEAD", "--staged", "--worktree", path)
        removed = self.run_qg_process("check", "--base", "HEAD")
        self.assertEqual(removed.returncode, 2, output(removed))
        self.assertIn("unrecognized arguments: --base", removed.stderr)

    def test_submodule_dirt_is_ineligible_with_ignore_all(self) -> None:
        source = self.base / "submodule-source"
        source.mkdir()
        for args in (("init", "-q"), ("commit", "-q", "--allow-empty", "-m", "fixture submodule")):
            subprocess.run(["git", *args], cwd=source, env=self.env(), check=True, capture_output=True)
        self.git("-c", "protocol.file.allow=always", "submodule", "add", "-q", str(source), "vendor")
        self.write_config(BASE_CONFIG + """
""")
        self.commit_all()
        self.git("config", "submodule.vendor.ignore", "all")
        self.add_file("vendor/untracked.py", "print('submodule dirt')\n")
        self.assertEqual(self.git("status", "--porcelain").stdout, "")
        self.assert_identity_run()

    def test_index_flags_make_apparently_clean_inputs_unknown(self) -> None:
        self.commit_all()
        for flag in ("assume-unchanged", "skip-worktree"):
            with self.subTest(flag=flag):
                self.git("update-index", f"--{flag}", "a.py")
                self.add_file("a.py", "print('hidden change')\n")
                self.assertEqual(self.git("status", "--porcelain").stdout, "")
                self.assert_identity_run()
                self.git("update-index", f"--no-{flag}", "a.py")
                self.git("restore", "a.py")

    def test_identity_git_failures_reach_result_and_ledger(self) -> None:
        self.commit_all()
        launch = files.run
        cases = (
            ("result", "rev-parse", "HEAD"),
            ("result", "status", "--porcelain"),
        )
        for phase, command, argument in cases:
            with self.subTest(phase=phase, command=command):
                diagnostic = f"fatal: injected {phase} reading {command}"
                calls = 0

                def fail_identity(
                    argv: list[str], command: str = command, argument: str = argument,
                    diagnostic: str = diagnostic,
                    **kwargs: Unpack[RunOptions],
                ) -> RunResult:
                    nonlocal calls
                    root, *arguments = argv[argv.index("-C") + 1:]
                    matching = root == str(self.repo) and command in arguments and argument in arguments
                    if matching:
                        calls += 1
                        return runner.RunResult(tuple(argv), "completed", 128, stderr=diagnostic.encode())
                    child: RunResult = launch(argv, **kwargs)
                    return child

                with mock.patch.object(files, "run", side_effect=fail_identity):
                    result, report = self.run_json("--full")
                self.assertEqual(result.returncode, 1, output(result))
                self.assertEqual((report["scope"], report["decision"]), ("full", "error"))
                self.assertIn(diagnostic, report_text(report, "error"))
                self.assertIn(diagnostic, result.stderr)
                self.assertEqual(calls, 1)

    def test_status_failure_on_noncommit_head_is_a_gate_error(self) -> None:
        self.commit_all()
        blob = self.git("rev-parse", "HEAD:a.py").stdout.strip()
        self.add_file(".git/HEAD", f"{blob}\n")
        self.assertEqual(self.git("rev-parse", "HEAD").stdout.strip(), blob)
        failed, targeted = self.run_json()
        self.assertNotEqual(failed.returncode, 0, output(failed))
        self.assertEqual(targeted["scope"], "targeted")
        self.assertIn("merge-base failed", report_text(targeted, "error"))
        result, document = self.run_json("--full")
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "error")
        self.assertIn("git status failed", report_text(document, "error"))
        with self.assertRaises(files.GitInspectionError) as refused:
            files.Repository(self.repo, env=self.env()).run(
                ["status", "--porcelain", "--untracked-files=all", "--ignore-submodules=none"], "status",
            )
        status = refused.exception.result
        assert status is not None
        self.assertEqual(status.returncode, 128, status.stderr_text)
        self.assertTrue(status.stderr_text.strip())
        self.assertIn(status.stderr_text.strip(), report_text(document, "error"))

    def test_clean_full_text_and_json_rerun_with_enabled_builtin(self) -> None:
        self.write_config(GRAPH_BASE + self.module_policy)
        self.commit_all()
        text_result = self.run_qg_process("check", "--full")
        result, _ = self.run_json("--full")
        for invocation in (text_result, result):
            self.assertEqual(invocation.returncode, 0, output(invocation))
        self.assertIn("check: passed", text_result.stdout)

    def test_dirty_only_run_records_prerequisites_and_the_policy_bytes_used(self) -> None:
        original = _policy_with([
            _chain_block("first"), _chain_block("last"),
            _chars_block("unselected"),
        ])
        self.write_config(original)
        self.commit_all()
        self.add_file("a.py", "print('dirty')\n")
        execute = checks._run_selected_check

        def replace_policy(
            *args: *_SelectedCheckArgs, **options: Unpack[_SelectedCheckOptions]
        ) -> CheckResult:
            self.write_config(original + "\n# replaced during execution\n")
            result: CheckResult = execute(*args, **options)
            return result

        with (
            mock.patch.dict(adapters.ADAPTERS, {CHAIN_STUB.name: chain_adapter(CHAIN_STUB)}),
            mock.patch.object(checks, "_run_selected_check", side_effect=replace_policy),
        ):
            result, document = self.run_json("--only", "last")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(document["decision"], "error")
        self.assertEqual([row["id"] for row in report_rows(document, "checks")],
                         ["inventory", "hygiene", "smoke", "first", "last"])
        self.assertEqual(document["scope"], "partial")
        self.assertEqual(document["policy_sha256"], hashlib.sha256(original.encode()).hexdigest())

    def test_adapter_and_builtin_findings_retain_available_locations(self) -> None:
        self.write_config(_policy_with(["""
[checks.comments]
adapter = "comments"
"""]) + self.module_policy)
        self.add_file("a.py", "print('a')\n# private comment marker\n")
        self.commit_all()
        result, document = self.run_json()
        self.assertEqual(result.returncode, 1, output(result))
        findings = report_rows(self.check_by_id(document, "comments"), "findings")
        self.assertEqual(
            [finding["locations"] for finding in findings],
            [[{"path": "a.py", "start_line": 2, "end_line": 2}]],
        )
        self.assertIn("at a.py:2\n", result.stderr)

    def test_interruption_keeps_completed_checks_and_times_only_the_active_attempt(self) -> None:
        self.write_config(_policy_with([
            _chars_block("abort"), _chars_block("unreached"),
        ]))
        self.commit_all()
        execute = checks._run_check

        def interrupt(
            check: CheckDef, *, workspace: _CheckWorkspace,
            execution: _CheckExecution, destination: _CheckDestination,
        ) -> CheckResult:
            if check.id == "abort":
                raise policy.GateError("injected interruption")
            result: CheckResult = execute(
                check, workspace=workspace, execution=execution, destination=destination
            )
            return result

        with mock.patch.object(checks, "_run_check", side_effect=interrupt):
            result, document = self.run_json()
        self.assertEqual(document["error"], "injected interruption")
        self.assertEqual(result.returncode, 1, output(result))

    def test_cleanup_failure_preserves_all_results(self) -> None:
        remove_directory = checks._remove_run_directory

        def fail_cleanup(directory: tempfile.TemporaryDirectory[str]) -> None:
            self.addCleanup(directory.cleanup)
            with mock.patch.object(directory, "cleanup", side_effect=OSError("denied")):
                remove_directory(directory)

        with mock.patch.object(checks, "_remove_run_directory", side_effect=fail_cleanup):
            result, document = self.run_json(env={"TMPDIR": str(self.base)})
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("cannot remove the run directory", report_text(document, "error"))

    def test_preflight_refusal_has_no_ledger(self) -> None:
        refused, document = self.run_json("--only", "missing")
        self.assertEqual(refused.returncode, 2, output(refused))
        self.assertIn("unknown check", report_text(document, "error"))
        successful, _ = self.run_json("--only", "smoke")
        self.assertEqual(successful.returncode, PARTIAL_EXIT, output(successful))

    def test_builtin_ids_are_reserved_by_the_policy_loader(self) -> None:
        for identifier in ("inventory", "hygiene"):
            with self.subTest(identifier=identifier):
                self.write_config(_policy_with([_chars_block(identifier)]))
                with self.assertRaises(policy.ConfigError) as raised:
                    load_config(self.repo)
                self.assertIn(f"configured check {identifier!r}", str(raised.exception))
                self.assertIn(f"built-in check {identifier!r}", str(raised.exception))
        self.write_config(GRAPH_BASE + self.module_policy)
        self.commit_all()
        result, _ = self.run_json()
        self.assertEqual(result.returncode, 0, output(result))

    def merged_check(self, *args: str, status: int = 0) -> str:
        argv = self.gate_arguments(("check", *args), repo=None, include_repo=True)
        log = subprocess.run(
            [sys.executable, "-I", "-B", str(self.fixture_runner()), *argv],
            env=self.env(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        self.assertEqual(log.returncode, status, log.stdout)
        return log.stdout

    def test_ledger_precedes_the_verdict_on_success(self) -> None:
        result, document = self.run_json()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(document["decision"], "accepted")
        lines = result.stderr.splitlines()
        self.assertEqual(lines[-1], "check: --json holds every detail this log leaves out")
        self.assertRegex(
            lines[-2],
            r"^check: passed \(3 checks\); \d+ rules ran: inventory/.*, hygiene/.*, "
            r"source_chars/character, .*; \d+ rules not run: ",
        )
        self.assertNotIn("mutation/", lines[-2])

    def test_rejected_verdict_is_last_in_the_merged_log(self) -> None:
        self.write_config(
            "schema = 2\n\n"
            + "\n".join([
                "[checks.reject]",
                'adapter = "source_chars"',
                "",
                "[checks.skipped]",
                'adapter = "path_scope"',
            ])
            + "\n"
        )
        self.add_file("bad.py", "\x00\n")
        self.add_file("path.py", 'VALUE = "/home/fixture/private"\n')
        self.commit_all()
        for args in ((), ("--json",)):
            with self.subTest(args=args):
                log = self.merged_check("--diff-base", "HEAD", *args, status=1)
                self.assertIn("check: skipped: path_scope/path-scope:", log)
                lines = log.splitlines()
                self.assertEqual(lines[-2], "check: failed (reject, skipped)")
                self.assertEqual(lines[-1], "check: --json holds every detail this log leaves out")

    def test_unterminated_tool_output_still_leaves_one_parseable_record(self) -> None:
        self.default_tool_env()
        self.add_file(
            "tests/probe.py",
            "import sys\nimport unittest\n\nclass Probe(unittest.TestCase):\n"
            "    def test_failure(self):\n"
            "        sys.stderr.write('fixture diagnostic\\n')\n"
            "        self.fail('fixture diagnostic')\n",
        )
        self.write_config(_policy_with(["""
[checks.diagnostic]
adapter = "tests"
[checks.diagnostic.python]
run = ["{python}", "-m", "unittest", "discover", "-s", "tests", "-p", "probe.py"]
"""])
        )
        log = self.merged_check(status=1)
        self.assertIn("fixture diagnostic", log)

    def test_no_flag_ignores_former_destination_and_takes_one_sample(self) -> None:
        with mock.patch.object(gate_result, "run_document", wraps=gate_result.run_document) as sample:
            result, document = self.run_json()
        self.assertEqual((result.returncode, document["decision"]), (0, "accepted"), output(result))
        lines = result.stderr.splitlines()
        self.assertEqual(lines[-1], "check: --json holds every detail this log leaves out")
        self.assertRegex(lines[-2], r"^check: passed \(3 checks\); \d+ rules ran: ")
        sample.assert_called_once_with(self.repo, document["policy_sha256"])

    def test_git_inspections_preserve_index_bytes_after_a_tracked_mtime_change(self) -> None:
        self.commit_all()
        tracked = self.repo / "a.py"
        info = tracked.stat()
        os.utime(tracked, ns=(info.st_atime_ns, info.st_mtime_ns - 10_000_000_000))
        git_dir = self.repo / ".git"

        def snapshot() -> dict[str, bytes | None]:
            return {str(path.relative_to(git_dir)): None if path.is_dir() else path.read_bytes()
                    for path in git_dir.rglob("*")}

        before = snapshot()
        with mock.patch.object(files, "run", wraps=files.run) as file_probes:
            result, document = self.run_json()
        self.assertEqual((result.returncode, document["decision"]), (0, "accepted"), output(result))
        self.assertIs(document["dirty"], expr2=False)
        self.assertEqual(snapshot(), before)
        calls = [entry.args[0] for entry in file_probes.call_args_list]
        self.assertTrue(any(argv[-4:] == ["rev-parse", "--verify", "--quiet", "HEAD"] for argv in calls))
        self.assertTrue(any(argv[-2:] == ["status", "--porcelain"] for argv in calls))
        for argv in calls:
            self.assertEqual(argv[:2], ["git", "--no-optional-locks"], argv)
        for check in report_array(document, "checks")[:2]:
            argv = report_value(check, "diagnostics", "argv")
            if argv is not None:
                self.assertIn(argv, calls)
        self.assertEqual(self.git("status", "--porcelain").stdout, "")
        self.assertNotEqual((git_dir / "index").read_bytes(), before["index"], "fixture must force a refresh")

    def test_configured_and_builtin_rows_follow_fixture_order(self) -> None:
        text = _policy_with([
            _chain_block("later"), _chain_block("last"),
            _chars_block("outside"),
            '[checks.comments]\nadapter = "comments"',
        ]) + self.module_policy
        self.write_config(text)
        self.commit_all()
        self.add_file("a.py", "print('a')\n# private fixture marker\n")
        with mock.patch.dict(adapters.ADAPTERS, {CHAIN_STUB.name: chain_adapter(CHAIN_STUB)}):
            result, _ = self.run_json("--diff-base", "HEAD", "--only", "last", "comments", "module-graph")
        self.assertEqual(result.returncode, 1, output(result))

    def test_shared_override_is_taken_from_the_scheduler(self) -> None:
        self.write_config(GRAPH_BASE + self.module_policy)
        self.commit_all()
        result, document = self.run_json("--full", "--diff-base", "HEAD")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(document["scope"], "full")
        self.assertEqual(document["diff_base"], {
            "commit": self.git("rev-parse", "HEAD").stdout.strip(), "source": "--diff-base",
        })

    def test_dispatch_unwind_preserves_the_observed_prefix(self) -> None:
        self.write_config(_policy_with([
            _chars_block("abort"), _chars_block("later"),
        ]))
        observed = []
        execute = checks._run_selected_check

        def interrupt(*args: *_SelectedCheckArgs, **options: Unpack[_SelectedCheckOptions]) -> CheckResult:
            check, _, _ = args
            observed.append(check.id)
            if len(observed) == 2:
                raise policy.GateError("active dispatch")
            result: CheckResult = execute(*args, **options)
            return result

        with mock.patch.object(checks, "_run_selected_check", side_effect=interrupt):
            _, document = self.run_json()
        self.assertEqual(document["error"], "active dispatch")
        self.assertEqual(observed, ["smoke", "abort"])

    def test_policy_drift_is_finalized_before_ordered_publication(self) -> None:
        policy_path = self.repo / "quality-gate.toml"
        decoded = policy_path.read_bytes()
        original = checks._run_selected_check

        def edit_policy(*args: *_SelectedCheckArgs, **options: Unpack[_SelectedCheckOptions]) -> CheckResult:
            policy_path.write_bytes(decoded + b"\n# drift\n")
            result: CheckResult = original(*args, **options)
            return result

        stdout, stderr = io.StringIO(), io.StringIO()
        argv = self.gate_arguments(
            ("check", "--json"),
            None, include_repo=True,
        )
        with (
            caller_environment(self.env()),
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
            mock.patch.object(checks, "_run_selected_check", side_effect=edit_policy),
        ):
            status = cli.main(argv)
        self.assertEqual(status, 2, stderr.getvalue())
        document = json.loads(stdout.getvalue())
        self.assertEqual(document["schema"], 3)
        self.assertEqual(document["decision"], "error")
        lines = stderr.getvalue().splitlines()
        self.assertTrue(lines[-2].startswith("check: error:"))
        self.assertEqual(lines[-1], "check: --json holds every detail this log leaves out")
        self.assertNotIn("check: passed", stderr.getvalue())


class LedgerBoundaryTests(FixtureCase):
    def test_builtin_error_argv_comes_from_the_failed_probe(self) -> None:
        run = files.run
        failed = []

        def refuse_deleted(argv: list[str], **kwargs: Unpack[RunOptions]) -> RunResult:
            if "--deleted" in argv:
                failed.append(argv)
                return runner.RunResult(tuple(argv), "completed", 1, stderr=b"fixture git refusal")
            result: RunResult = run(argv, **kwargs)
            return result

        with mock.patch.object(files, "run", side_effect=refuse_deleted):
            result, document = self.run_json()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(len(failed), 2)
        for identifier, argv in zip(("inventory", "hygiene"), failed, strict=True):
            check = self.check_by_id(document, identifier)
            self.assertEqual(report_value(check, "diagnostics", "argv"), argv)
            self.assertEqual(argv[1], "--no-optional-locks")


class FailureCauseTests(FixtureCase):
    """A rejected check names its root failures and reports consequences apart."""

    @override
    def setUp(self) -> None:
        super().setUp()
        self.default_tool_env()

    def add_passing_test(self) -> None:
        self.add_file(
            "tests/test_sample.py",
            PYTHON_TEST_HEADER
            + "\nclass Sample(unittest.TestCase):\n"
            "    def test_ok(self):\n"
            "        self.assertTrue(True)\n",
        )

    def add_failing_test(self) -> None:
        self.add_file(
            "tests/test_sample.py",
            PYTHON_TEST_HEADER
            + "\nclass Sample(unittest.TestCase):\n"
            "    def test_bad(self):\n"
            "        self.assertTrue(False)\n",
        )

    def run_with_test_chain(self) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        with mock.patch.dict(
            adapters.ADAPTERS, {TEST_CHAIN_STUB.name: chain_adapter(TEST_CHAIN_STUB)}
        ):
            return self.run_json()

    def crap_setup(self) -> None:
        (self.repo / "a.py").unlink()
        self.add_file("pkg/__init__.py", "")
        self.write_config(crap_config())

    def add_crap_failure(self) -> None:
        self.add_file(
            "pkg/three.py",
            "def three(value):\n"
            "    if value:\n"
            "        if value > 1:\n"
            "            return 1\n"
            "    return 2\n",
        )

    def test_a_failing_suite_reports_only_itself_and_crap_as_its_consequence(
        self,
    ) -> None:
        self.crap_setup()
        self.add_failing_test()
        result, document = self.run_json(env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "rejected")
        self.assertIn("check: failed (tests; consequences: crap because tests)\n", result.stderr)
        self.assertIn(
            "check: consequences (crap because tests)\n",
            result.stderr,
        )
        self.assertIsNone(self.check_by_id(document, "tests")["caused_by"])
        self.assertEqual(
            self.check_by_id(document, "crap")["caused_by"], ["tests"]
        )
        self.assertEqual(document["schema"], 3)

    def test_a_failing_crap_with_a_passing_suite_is_a_root(self) -> None:
        self.crap_setup()
        self.add_passing_test()
        self.add_crap_failure()
        result, document = self.run_json(env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "rejected")
        self.assertIn("check: failed (crap)", result.stderr)
        self.assertNotIn("check: consequences", result.stderr)
        self.assertIsNone(self.check_by_id(document, "crap")["caused_by"])
        self.assertIsNone(self.check_by_id(document, "tests")["caused_by"])

    def test_a_two_step_chain_resolves_to_its_root(self) -> None:
        self.add_file("bad.py", "\x00\n")
        self.write_config(_policy_only([
            _chars_block("a"),
            _chain_block("b"),
            _chain_block("c"),
        ]))
        with mock.patch.dict(
            adapters.ADAPTERS, {CHAIN_STUB.name: chain_adapter(CHAIN_STUB)}
        ):
            result, document = self.run_json()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "rejected")
        self.assertIn("check: failed (a; consequences: b because a; c because a)\n", result.stderr)
        self.assertIn(
            "check: consequences (b because a; c because a)", result.stderr
        )
        self.assertIsNone(self.check_by_id(document, "a")["caused_by"])
        self.assertEqual(self.check_by_id(document, "b")["caused_by"], ["a"])
        self.assertEqual(self.check_by_id(document, "c")["caused_by"], ["a"])

    def test_implicit_verification_dependency_is_a_consequence_of_the_suite(
        self,
    ) -> None:
        self.add_failing_test()
        self.write_config(_policy_with([
            suite_block("tests"),
            _verification_block(),
        ]))
        result, document = self.run_json()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "rejected")
        self.assertIn("check: failed (tests; consequences: verification because tests)\n", result.stderr)
        self.assertIn(
            "check: consequences (verification because tests)\n",
            result.stderr,
        )
        self.assertNotIn("check: failed (tests, verification)", result.stderr)
        self.assertEqual(
            self.check_by_id(document, "verification")["caused_by"], ["tests"]
        )

    def test_a_check_with_two_roots_keeps_policy_order(self) -> None:
        self.add_failing_test()
        self.write_config(_policy_with([
            suite_block("z"),
            suite_block("a"),
            _verification_block(),
        ]))
        result, document = self.run_json()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertIn(
            "check: consequences (verification because z, a)\n",
            result.stderr,
        )
        self.assertEqual(
            self.check_by_id(document, "verification")["caused_by"],
            ["z", "a"],
        )

    def test_multiple_roots_are_deduplicated_in_summary_order(self) -> None:
        self.add_failing_test()
        self.add_file("bad.py", "\x00\n")
        self.write_config(_policy_only([
            suite_block("a"),
            _test_chain_block("b"),
            _chars_block("d"),
            _test_chain_block("c"),
            _verification_block(),
        ]))
        result, document = self.run_with_test_chain()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "rejected")
        self.assertIn(
            "check: failed (d; consequences: "
            "a because d; b because d; c because d; verification because d)\n",
            result.stderr,
        )
        self.assertIn(
            "check: consequences (a because d; b because d; c because d; verification because d)\n",
            result.stderr,
        )
        self.assertEqual(self.check_by_id(document, "c")["caused_by"], ["d"])
        for identifier in ("a", "b", "verification"):
            with self.subTest(check=identifier):
                row = self.check_by_id(document, identifier)
                self.assertEqual((row["execution"], row["outcome"], row["satisfied"]),
                                 ("not_run", "unsupported", False))
                self.assertIn("first stage failed", str(row["reason"]))

    def test_stopped_checks_name_only_root_stage_one_failures_as_causes(self) -> None:
        self.add_file("bad.py", "\x00\n")
        self.write_config(_policy_only([
            suite_block("tests"),
            _chars_block("root"),
            _test_chain_block("child"),
        ]))
        result, document = self.run_with_test_chain()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(self.check_by_id(document, "tests")["caused_by"], ["root"])
        self.assertEqual(self.check_by_id(document, "child")["caused_by"], ["root"])
        self.assertIn(
            "check: not run (tests): not started because the first stage failed (root, child)",
            result.stderr,
        )

    def test_verdict_line_names_not_run_root_and_distinguishes_unfinished_checks(self) -> None:
        from quality_gate import gate_result, guidance, report

        advice: dict[str, guidance.AdapterGuidance] = {
            name: {
                "principle": "p", "fixes": ("f",), "refused": ("r",), "limits": ("l",),
            }
            for name in ("source_chars", "hygiene")
        }
        lone = gate_result.CheckResult(
            "only", "check", "source_chars", (), "source_chars/1",
            "unsupported", "not_run", 0.0, None, satisfied=False,
            reason="missing prerequisite tool",
        )
        measured = gate_result.CheckResult(
            "measured", "check", "source_chars", (), "source_chars/1",
            "fail", "completed", 0.0, None, satisfied=False,
            reason="bad character",
        )
        consequence = gate_result.CheckResult(
            "later", "check", "source_chars", (), "source_chars/1",
            "unsupported", "not_run", 0.0, None, satisfied=False,
            caused_by=["measured"], reason="not started because the first stage failed (measured)",
        )
        builtin = gate_result.CheckResult(
            "hygiene", "hygiene", "hygiene", (), "hygiene/1",
            "fail", "completed", 0.0, None, satisfied=False,
            reason="file too large",
        )
        document = gate_result.RunDocument(
            schema=3, gate_version="fixture", revision=None, dirty=None,
            policy_sha256=None, decision="rejected", state="rejected", checks=[],
            scope="full", widening_reasons=[],
            guidance={
                "general": {"order": (), "principles": (), "refused": (), "limits": ()},
                "adapters": advice,
            },
        )
        stream = io.StringIO()
        with contextlib.redirect_stderr(stream):
            report.publish_check(document, [lone], json_output=False, not_run=())
        self.assertIn("check: failed (unfinished: only)", stream.getvalue())
        stream = io.StringIO()
        with contextlib.redirect_stderr(stream):
            report.publish_check(
                document, [builtin, measured, lone, consequence], json_output=False, not_run=(),
            )
        verdict = [line for line in stream.getvalue().splitlines() if line.startswith("check: failed (")]
        self.assertEqual(
            verdict,
            ["check: failed (hygiene, measured; unfinished: only; consequences: later because measured)"],
        )


if __name__ == "__main__":
    unittest.main()
