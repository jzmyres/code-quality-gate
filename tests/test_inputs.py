"""Tests for declared inputs, candidate-judged runs and run identity."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from unittest import mock

from support import BASE_CONFIG, output, report_strings, report_text
from support_inputs import InputsCase, with_inputs
from support_lint import LINT_CONFIG

from quality_gate import policy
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
        with self.assertRaisesRegex(ConfigError, r"quality-gate\.toml: protect: unknown key"):
            load_config(self.repo)
        result, document = self.run_json()
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(document["decision"], "error")
        self.assertIn("protect: unknown key", report_text(document, "error"))


class CandidateJudgedTests(InputsCase):
    def assert_accepted(
        self, result: subprocess.CompletedProcess[str], document: dict[str, object],
    ) -> None:
        self.assertEqual(result.returncode, 0, output(result))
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

    def test_ruff_config_change_is_judged_by_the_candidate(self) -> None:
        self.write_config(with_inputs(BASE_CONFIG, "ruff.toml"))
        self.add_file("ruff.toml", "line-length = 100\n")
        self.commit_revision()
        self.add_file("ruff.toml", "line-length = 200\n")
        result, document = self.run_json("--full")
        self.assert_accepted(result, document)

    def test_ruff_config_deletion_is_judged_by_the_candidate(self) -> None:
        self.write_config(with_inputs(BASE_CONFIG, "ruff.toml"))
        self.add_file("ruff.toml", "line-length = 100\n")
        self.commit_revision()
        (self.repo / "ruff.toml").unlink()
        result, document = self.run_json("--full")
        self.assert_accepted(result, document)

    def test_declared_baseline_change_is_judged_by_the_candidate(self) -> None:
        self.write_config(with_inputs(BASE_CONFIG, "review/baseline.toml"))
        self.add_file("review/baseline.toml", "floor = 10\n")
        self.commit_revision()
        self.add_file("review/baseline.toml", "floor = 1\n")
        result, document = self.run_json("--full")
        self.assert_accepted(result, document)

    def test_violation_of_a_stated_rule_is_rejected(self) -> None:
        self.write_config(with_inputs(CHARS_POLICY, "ruff.toml"))
        self.add_file("ruff.toml", "line-length = 100\n")
        self.commit_revision()
        self.add_file("a.py", "value = 1  # " + chr(27) + "\n")
        result, document = self.run_json("--full")
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "rejected")
        self.assertEqual(self.check_by_id(document, "chars")["outcome"], "fail")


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

    def test_inputs_without_a_declaration_are_the_policy_and_the_lock(self) -> None:
        result, document = self.run_json("--full")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(document.get("inputs"), ["quality-gate.toml", "tools.lock.toml"])

    def test_inputs_lists_the_lint_ruff_config(self) -> None:
        policy = BASE_CONFIG.replace('checks = ["smoke"]', 'checks = ["smoke", "lint"]')
        policy += LINT_CONFIG + 'ruff_config = "pyproject.toml"\n'
        self.write_config(with_inputs(policy, "ruff.toml"))
        self.add_file("ruff.toml", "[lint]\nselect = []\n")
        self.add_file("pyproject.toml", "[tool.ruff.lint]\nselect = []\n")
        result, document = self.run_json("--full", env=self.default_tool_env())
        self.assertEqual(result.returncode, 0, output(result))
        expected = ["pyproject.toml", "quality-gate.toml", "ruff.toml", "tools.lock.toml"]
        self.assertEqual(document["inputs"], expected)
        refused, error = self.run_json("--only", "unknown-check")
        self.assertEqual(refused.returncode, 2, output(refused))
        self.assertEqual(error["inputs"], expected)


class IdentityTests(InputsCase):
    def smoke_running(self, script: str, config: str = BASE_CONFIG) -> str:
        return config.replace(
            'run = ["python3", "-c", "print(1)"]',
            f'run = [{json.dumps(sys.executable)}, "-c", {json.dumps(script)}]',
        )

    def assert_changed_during_run(self, what: str) -> None:
        result, document = self.run_json()
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(document["decision"], "error")
        self.assertEqual(report_text(document, "error"), f"{what} changed during the run")

    def append_to(self, path: Path) -> str:
        return f"open({str(path)!r}, 'a').write('\\n;; changed\\n'); print(1)"

    def test_declared_input_changed_during_the_run_is_error(self) -> None:
        path = self.add_file("ruff.toml", "line-length = 100\n")
        self.write_config(self.smoke_running(self.append_to(path), with_inputs(BASE_CONFIG, "ruff.toml")))
        self.assert_changed_during_run("input ruff.toml")

    def test_declared_input_created_during_the_run_is_error(self) -> None:
        script = "open('generated.txt', 'w').write('x'); print(1)"
        self.write_config(self.smoke_running(script, with_inputs(BASE_CONFIG, "generated.txt")))
        self.assert_changed_during_run("input generated.txt")

    def test_a_policy_replaced_after_it_was_decoded_is_an_error(self) -> None:
        decode = policy.decode_policy

        def replace_after_decode(raw: bytes, label: str) -> policy._DecodedPolicy:
            decoded = decode(raw, label)
            self.config_path.write_bytes(raw + b"\n# changed after decoding\n")
            return decoded

        with mock.patch.object(policy, "decode_policy", side_effect=replace_after_decode):
            self.assert_changed_during_run("input quality-gate.toml")

    def test_a_gate_file_changed_during_the_run_is_an_error(self) -> None:
        helper = "quality_gate/helpers/helper.sh"
        path = self.fixture_gate() / helper
        path.parent.mkdir()
        path.write_text("echo helper\n", encoding="utf-8")
        self.write_config(self.smoke_running(self.append_to(path)))
        with mock.patch.object(self, "fixture_runner", return_value=self.gate / "qg.py"):
            result = self.run_qg_process("check", "--json")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(
            report_text(self.parse_json(result), "error"), f"gate file {helper} changed during the run",
        )

    def test_the_gate_tool_lock_changed_during_the_run_is_an_error(self) -> None:
        lock = self.fixture_gate() / "tools.lock.toml"
        script = f"open({str(lock)!r}, 'a').write('# changed'); print(1)"
        self.write_config(self.smoke_running(script))
        self.assert_changed_during_run("effective input tool lock tools.lock.toml")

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
