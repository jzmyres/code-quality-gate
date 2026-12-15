"""Tests for declared inputs, candidate-judged runs and run identity."""
from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import time

from support import BASE_CONFIG, output, report_strings, report_text
from support_inputs import InputsCase, with_inputs
from support_lint import LINT_CONFIG

from quality_gate.adapters import load_config
from quality_gate.policy import ConfigError

__all__ = ()

CHARS_POLICY = BASE_CONFIG.replace(
    'checks = ["smoke"]', 'checks = ["smoke", "chars"]',
) + '\n[checks.chars]\nadapter = "source_chars"\nenforcement = "enforced"\nscope = "all"\n'


class RemovedOptionTests(InputsCase):
    def test_removed_options_are_usage_errors_on_check_and_inventory(self) -> None:
        cases = (
            ("check", "--policy-from", "nowhere"),
            ("check", "--allow-protected", "ruff.toml"),
            ("inventory", "--policy-from", "nowhere"),
            ("inventory", "--allow-protected", "ruff.toml"),
        )
        for args in cases:
            with self.subTest(args=args):
                result = self.run_qg(*args)
                self.assertEqual(result.returncode, 2, output(result))
                self.assertEqual(result.stdout, "")
                self.assertIn(f"unrecognized arguments: {args[1]}", result.stderr)

    def test_removed_option_error_document_lists_default_inputs(self) -> None:
        result = self.run_qg("check", "--json", "--policy-from", "nowhere")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("unrecognized arguments: --policy-from", result.stderr)
        document = self.parse_json(result)
        self.assertEqual(
            (document["schema"], document["decision"], document["inputs"]),
            (4, "error", ["quality-gate.toml", "tools.lock.toml"]),
        )
        self.assertIn("--policy-from", report_text(document, "error"))

    def test_protect_table_is_refused_by_name(self) -> None:
        self.write_config(BASE_CONFIG + '\n[protect]\npaths = ["ruff.toml"]\n')
        with self.assertRaisesRegex(ConfigError, r"\[protect\]"):
            load_config(self.repo)
        result, document = self.run_json()
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(document["decision"], "error")
        self.assertIn("[protect]", report_text(document, "error"))


class CandidateJudgedTests(InputsCase):
    def assert_policy_from_refused(self) -> None:
        result = self.run_qg("check", "--full", "--policy-from", "nowhere")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("unrecognized arguments: --policy-from", result.stderr)

    def assert_accepted(
        self, result: subprocess.CompletedProcess[str], document: dict[str, object],
    ) -> None:
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(document["schema"], 4)
        self.assertEqual(document["decision"], "accepted")

    def test_policy_file_change_is_judged_by_the_candidate(self) -> None:
        policy = with_inputs(BASE_CONFIG, "ruff.toml")
        self.write_config(policy)
        self.add_file("ruff.toml", "line-length = 100\n")
        self.commit_revision()
        self.write_config(policy.replace("print(1)", "print(2)"))
        result, document = self.run_json("--full")
        self.assert_accepted(result, document)
        self.assertIn("quality-gate.toml", report_strings(document, "inputs"))
        self.assert_policy_from_refused()

    def test_ruff_config_change_is_judged_by_the_candidate(self) -> None:
        self.write_config(with_inputs(BASE_CONFIG, "ruff.toml"))
        self.add_file("ruff.toml", "line-length = 100\n")
        self.commit_revision()
        self.add_file("ruff.toml", "line-length = 200\n")
        result, document = self.run_json("--full")
        self.assert_accepted(result, document)
        self.assert_policy_from_refused()

    def test_ruff_config_deletion_is_judged_by_the_candidate(self) -> None:
        self.write_config(with_inputs(BASE_CONFIG, "ruff.toml"))
        self.add_file("ruff.toml", "line-length = 100\n")
        self.commit_revision()
        (self.repo / "ruff.toml").unlink()
        result, document = self.run_json("--full")
        self.assert_accepted(result, document)
        self.assert_policy_from_refused()

    def test_declared_baseline_change_is_judged_by_the_candidate(self) -> None:
        self.write_config(with_inputs(BASE_CONFIG, "review/baseline.toml"))
        self.add_file("review/baseline.toml", "floor = 10\n")
        self.commit_revision()
        self.add_file("review/baseline.toml", "floor = 1\n")
        result, document = self.run_json("--full")
        self.assert_accepted(result, document)
        self.assert_policy_from_refused()

    def test_violation_of_a_stated_rule_is_rejected(self) -> None:
        self.write_config(with_inputs(CHARS_POLICY, "ruff.toml"))
        self.add_file("ruff.toml", "line-length = 100\n")
        self.commit_revision()
        self.add_file("a.py", "value = 1  # " + chr(27) + "\n")
        result, document = self.run_json("--full")
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "rejected")
        self.assertEqual(self.check_by_id(document, "chars")["outcome"], "fail")
        self.assert_policy_from_refused()


class InputsListingTests(InputsCase):
    def test_inputs_lists_declared_paths_policy_and_lock(self) -> None:
        self.write_config(with_inputs(BASE_CONFIG, "ruff.toml", "review/baseline.toml"))
        self.add_file("ruff.toml", "line-length = 100\n")
        self.add_file("review/baseline.toml", "floor = 10\n")
        result, document = self.run_json("--full")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(document["schema"], 4)
        self.assertEqual(document["inputs"], [
            "quality-gate.toml", "review/baseline.toml", "ruff.toml", "tools.lock.toml",
        ])

    def test_inputs_lists_the_lint_ruff_config(self) -> None:
        policy = BASE_CONFIG.replace('checks = ["smoke"]', 'checks = ["smoke", "lint"]')
        policy += LINT_CONFIG + 'ruff_config = "pyproject.toml"\n'
        self.write_config(with_inputs(policy, "ruff.toml"))
        self.add_file("ruff.toml", "[lint]\nselect = []\n")
        self.add_file("pyproject.toml", "[tool.ruff.lint]\nselect = []\n")
        result, document = self.run_json("--full", env=self.default_tool_env())
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(document["inputs"], [
            "pyproject.toml", "quality-gate.toml", "ruff.toml", "tools.lock.toml",
        ])


class IdentityTests(InputsCase):
    def test_identity_problems_detect_only_changed_sections(self) -> None:
        from quality_gate.gate_result import RESULT_SCHEMA

        self.assertEqual(RESULT_SCHEMA, 4)
        spec = importlib.util.find_spec("quality_gate.identity")
        self.assertIsNotNone(spec)
        from quality_gate import identity
        before = identity._Snapshot(
            inputs={"ruff.toml": "old", "same.toml": "x"},
            effective_inputs={"tool lock tools.lock.toml": "same"},
            tools={"ruff": identity._ToolIdentity(version="1", payload_sha256="old")},
            gate_files={"qg.py": "old", "same.py": "x"},
        )
        after = identity._Snapshot(
            inputs={"ruff.toml": "new", "same.toml": "x"},
            effective_inputs={"tool lock tools.lock.toml": "same"},
            tools={"ruff": identity._ToolIdentity(version="1", payload_sha256="new")},
            gate_files={"qg.py": "new", "same.py": "x"},
        )
        self.assertEqual(identity._identity_problems(before, before), [])
        self.assertEqual(identity._identity_problems(before, after), [
            "input ruff.toml changed during the run",
            "tool payload ruff changed during the run",
            "gate file qg.py changed during the run",
        ])

    def test_declared_input_changed_during_the_run_is_error(self) -> None:
        writer = (
            "import pathlib; "
            "pathlib.Path('ruff.toml').write_text('line-length = 200\\n'); "
            "print(1)"
        )
        policy = with_inputs(BASE_CONFIG, "ruff.toml").replace(
            'run = ["python3", "-c", "print(1)"]',
            f'run = [{json.dumps(sys.executable)}, "-c", {json.dumps(writer)}]',
        )
        self.write_config(policy)
        self.add_file("ruff.toml", "line-length = 100\n")
        result, document = self.run_json()
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(document["decision"], "error")
        self.assertIn(
            "input ruff.toml changed during the run", report_text(document, "error"),
        )

    def test_run_never_writes_candidate_inputs(self) -> None:
        self.write_config(with_inputs(BASE_CONFIG, "ruff.toml"))
        ruff = self.add_file("ruff.toml", "line-length = 100\n")
        moment = 946_684_800_000_000_000
        paths = (self.config_path, ruff)
        for path in paths:
            os.utime(path, ns=(moment, moment))
        before = {path: (path.read_bytes(), path.stat().st_mtime_ns) for path in paths}
        result, _document = self.run_json("--full")
        self.assertEqual(result.returncode, 0, output(result))
        for path in paths:
            content, modified = before[path]
            self.assertEqual(path.read_bytes(), content)
            self.assertEqual(path.stat().st_mtime_ns, modified)

    def test_symlink_declared_input_is_refused_before_the_run(self) -> None:
        self.write_config(with_inputs(BASE_CONFIG, "ruff.toml"))
        outside = self.base / "outside.toml"
        outside.write_text("line-length = 200\n", encoding="utf-8")
        (self.repo / "ruff.toml").symlink_to(outside)
        result = self.run_qg("check")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("ruff.toml", result.stderr)
        self.assertIn("a symlink", result.stderr)

    def test_symlinked_parent_declared_input_is_refused_before_the_run(self) -> None:
        self.write_config(with_inputs(BASE_CONFIG, "cfg/ruff.toml"))
        outside = self.base / "outside"
        outside.mkdir()
        (outside / "ruff.toml").write_text("line-length = 200\n", encoding="utf-8")
        (self.repo / "cfg").symlink_to(outside, target_is_directory=True)
        result = self.run_qg("check")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("cfg/ruff.toml", result.stderr)
        self.assertIn("symlinked parent", result.stderr)

    def test_fifo_declared_input_is_refused_without_blocking(self) -> None:
        self.write_config(with_inputs(BASE_CONFIG, "ruff.toml"))
        os.mkfifo(self.repo / "ruff.toml")
        started = time.monotonic()
        result = self.run_qg("check")
        elapsed = time.monotonic() - started
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("ruff.toml", result.stderr)
        self.assertLess(elapsed, 5)
