"""Tests for declared inputs, candidate-judged runs and run identity."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from collections.abc import Iterable
from pathlib import Path
from unittest import mock

from support import BASE_CONFIG, TOOLS_LOCK, output, report_text
from support_inputs import InputsCase, with_inputs
from support_lint import LINT_CONFIG

from quality_gate import checks, policy
from quality_gate import tools as gate_tools
from quality_gate.adapters import load_config
from quality_gate.guidance import Guidance, load_guidance
from quality_gate.policy import ConfigError

__all__ = ()

CHARS_POLICY = BASE_CONFIG.replace(
    'checks = ["smoke"]', 'checks = ["smoke", "chars"]',
) + '\n[checks.chars]\nadapter = "source_chars"\nenforcement = "enforced"\nscope = "all"\n'
LINT_POLICY = BASE_CONFIG.replace('checks = ["smoke"]', 'checks = ["smoke", "lint"]') + LINT_CONFIG
ESCAPED_SOURCE = "value = 1  # " + chr(27) + "\n"
NESTED_GATE = "code-quality-gate"


def smoke_running(script: str, config: str = BASE_CONFIG) -> str:
    """Make the smoke check of CONFIG run SCRIPT."""
    return config.replace(
        'run = ["python3", "-c", "print(1)"]',
        f'run = [{json.dumps(sys.executable)}, "-c", {json.dumps(script)}]',
    )


BASELINE_SCRIPT = (
    "import tomllib; print(5); "
    "raise SystemExit(5 < tomllib.load(open('review/baseline.toml', 'rb'))['floor'])"
)


class RemovedOptionTests(InputsCase):
    def policy_copy(self) -> str:
        """A separate directory holding the repository's own files."""
        directory = self.base / "policy-copy"
        shutil.copytree(self.repo, directory, ignore=shutil.ignore_patterns(".git"))
        return str(directory)

    def test_removed_options_are_usage_errors_on_check_and_inventory(self) -> None:
        directory = self.policy_copy()
        for options in (
            ("--policy-from", directory),
            ("--policy-from", directory, "--allow-protected", "ruff.toml"),
        ):
            for command in ("check", "inventory"):
                with self.subTest(command=command, options=options):
                    result = self.run_qg(command, *options)
                    self.assertEqual(result.returncode, 2, output(result))
                    self.assertEqual(result.stdout, "")
                    self.assertIn(f"unrecognized arguments: {' '.join(options)}", result.stderr)

    def test_allow_protected_alone_is_an_unrecognized_option(self) -> None:
        self.add_file("ruff.toml", "line-length = 100\n")
        for command in ("check", "inventory"):
            with self.subTest(command=command):
                result = self.run_qg(command, "--allow-protected", "ruff.toml")
                self.assertIn("unrecognized arguments: --allow-protected ruff.toml", result.stderr)
                self.assertEqual(result.returncode, 2, output(result))
                self.assertEqual(result.stdout, "")

    def test_removed_option_error_document_lists_default_inputs(self) -> None:
        result = self.run_qg("check", "--json", "--policy-from", self.policy_copy())
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("unrecognized arguments: --policy-from", result.stderr)
        document = self.parse_json(result)
        self.assertEqual(
            (document["schema"], document["decision"], document["inputs"]),
            (4, "error", ["quality-gate.toml"]),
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
        self.write_config(with_inputs(CHARS_POLICY, "ruff.toml"))
        self.add_file("ruff.toml", "line-length = 100\n")
        self.commit_revision()
        self.write_config(with_inputs(BASE_CONFIG, "ruff.toml"))
        self.add_file("a.py", ESCAPED_SOURCE)
        result, document = self.run_json("--full")
        self.assert_accepted(result, document)

    def test_ruff_config_change_is_judged_by_the_candidate(self) -> None:
        self.write_config(with_inputs(LINT_POLICY, "ruff.toml"))
        self.add_file("ruff.toml", '[lint]\nselect = ["F401"]\n')
        self.commit_revision()
        self.add_file("ruff.toml", '[lint]\nselect = ["F821"]\n')
        self.add_file("a.py", "import os\n")
        result, document = self.run_json("--full", env=self.default_tool_env())
        self.assert_accepted(result, document)
        self.assertEqual(self.check_by_id(document, "lint")["outcome"], "pass")

    def test_ruff_config_deletion_is_judged_by_the_candidate(self) -> None:
        self.write_config(with_inputs(LINT_POLICY, "ruff.toml"))
        self.add_file("ruff.toml", '[lint]\nselect = ["D100"]\n')
        self.commit_revision()
        (self.repo / "ruff.toml").unlink()
        result, document = self.run_json("--full", env=self.default_tool_env())
        self.assert_accepted(result, document)
        self.assertEqual(self.check_by_id(document, "lint")["outcome"], "pass")

    def test_declared_baseline_change_is_judged_by_the_candidate(self) -> None:
        self.write_config(smoke_running(BASELINE_SCRIPT, with_inputs(BASE_CONFIG, "review/baseline.toml")))
        self.add_file("review/baseline.toml", "floor = 10\n")
        self.commit_revision()
        self.add_file("review/baseline.toml", "floor = 1\n")
        result, document = self.run_json("--full")
        self.assert_accepted(result, document)

    def test_violation_of_a_stated_rule_is_rejected(self) -> None:
        self.write_config(with_inputs(CHARS_POLICY, "ruff.toml"))
        self.add_file("ruff.toml", "line-length = 100\n")
        self.commit_revision()
        self.add_file("a.py", ESCAPED_SOURCE)
        result, document = self.run_json("--full")
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "rejected")
        self.assertEqual(self.check_by_id(document, "chars")["outcome"], "fail")

    def test_lint_without_a_config_uses_only_ruffs_built_in_settings(self) -> None:
        self.add_file(".ruff.toml", "[lint]\nselect = []\n")
        self.write_config(LINT_POLICY)
        self.add_file("a.py", "import os\n")
        result, document = self.run_json("--full", env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        self.assertIn("check: lint: a.py:1: F401", result.stderr)
        self.assertEqual(self.check_by_id(document, "lint")["outcome"], "fail")


class InputsListingTests(InputsCase):
    def baseline_run(self, *declared: str) -> dict[str, object]:
        """Accept a tree whose smoke check reads the baseline its policy names beside DECLARED."""
        named = with_inputs(BASE_CONFIG, *declared, "review/baseline.toml")
        self.write_config(smoke_running(BASELINE_SCRIPT, named))
        self.add_file("review/baseline.toml", "floor = 1\n")
        result, document = self.run_json("--full")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(document["schema"], 4)
        return document

    def test_inputs_lists_the_policy_its_baseline_and_its_tool_configuration(self) -> None:
        self.add_file("ruff.toml", "line-length = 100\n")
        self.assertEqual(self.baseline_run("ruff.toml")["inputs"], [
            "quality-gate.toml", "review/baseline.toml", "ruff.toml",
        ])

    def test_inputs_without_a_tool_configuration_are_the_policy_and_its_baseline(self) -> None:
        self.assertEqual(self.baseline_run()["inputs"], ["quality-gate.toml", "review/baseline.toml"])

    def test_a_policy_that_does_not_parse_lists_itself_with_its_digest(self) -> None:
        self.write_config("[invalid\n")
        result, document = self.run_json()
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(document.get("inputs"), ["quality-gate.toml"])
        self.assertEqual(
            document["policy_sha256"], hashlib.sha256(self.config_path.read_bytes()).hexdigest(),
        )

    def test_inputs_lists_the_lint_ruff_config(self) -> None:
        self.write_config(with_inputs(LINT_POLICY + 'ruff_config = "pyproject.toml"\n', "ruff.toml"))
        self.add_file("ruff.toml", "[lint]\nselect = []\n")
        self.add_file("pyproject.toml", "[tool.ruff.lint]\nselect = []\n")
        result, document = self.run_json("--full", env=self.default_tool_env())
        self.assertEqual(result.returncode, 0, output(result))
        expected = ["pyproject.toml", "quality-gate.toml", "ruff.toml"]
        self.assertEqual(document["inputs"], expected)
        refused, error = self.run_json("--only", "unknown-check")
        self.assertEqual(refused.returncode, 2, output(refused))
        self.assertEqual(error["inputs"], expected)

    def test_inputs_lists_the_default_ruff_config_whether_or_not_it_exists(self) -> None:
        self.write_config(LINT_POLICY)
        env = self.default_tool_env()
        expected = ["quality-gate.toml", "ruff.toml"]
        absent, document = self.run_json("--full", env=env)
        self.assertEqual(absent.returncode, 0, output(absent))
        self.assertEqual(document["inputs"], expected)
        self.add_file("ruff.toml", '[lint]\nselect = ["D100"]\n')
        present, document = self.run_json("--full", env=env)
        self.assertEqual(present.returncode, 1, output(present))
        self.assertEqual(document["inputs"], expected)

    def test_the_tools_lock_is_not_an_input(self) -> None:
        """The gate's own lock is not listed, and a candidate path of that name is not inspected."""
        self.add_file(".gitignore", f"__pycache__/\n{NESTED_GATE}/\n")
        (self.repo / "tools.lock.toml").mkdir()
        self.add_file("tools.lock.toml/notes.py", "VALUE = 1\n")
        nested = self.repo / NESTED_GATE
        nested.mkdir()
        shutil.copy2(TOOLS_LOCK, nested)
        for gate in (self.gate, nested):
            with self.subTest(gate=gate.name), mock.patch.object(self, "gate", gate):
                result, document = self.run_json("--full")
                self.assertEqual(result.returncode, 0, output(result))
                self.assertEqual(document.get("inputs"), ["quality-gate.toml"])
                listing = self.run_qg("inventory")
                self.assertEqual(listing.returncode, 0, output(listing))
                for arguments in (("--unknown-option",), ("--only", "unknown-check")):
                    refused, error = self.run_json(*arguments)
                    self.assertEqual(refused.returncode, 2, output(refused))
                    self.assertEqual(error.get("inputs"), ["quality-gate.toml"])


class ProfileRefusalTests(InputsCase):
    enforce_profile = True

    def test_a_profile_refusal_lists_the_parsed_inputs(self) -> None:
        self.write_config(with_inputs(BASE_CONFIG, "ruff.toml"))
        self.add_file("ruff.toml", "line-length = 100\n")
        result, document = self.run_json("--full")
        self.assertEqual(document.get("inputs"), ["quality-gate.toml", "ruff.toml"])
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(document["decision"], "error")
        self.assertIn("standard profile", report_text(document, "error"))
        self.assertEqual(
            document["policy_sha256"], hashlib.sha256(self.config_path.read_bytes()).hexdigest(),
        )


class IdentityTests(InputsCase):
    def assert_changed_during_run(self, what: str) -> None:
        result, document = self.run_json()
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(document["decision"], "error")
        self.assertEqual(report_text(document, "error"), f"{what} changed during the run")

    def append_to(self, path: Path) -> str:
        return f"open({str(path)!r}, 'a').write('\\n;; changed\\n'); print(1)"

    def test_declared_input_changed_during_the_run_is_error(self) -> None:
        path = self.add_file("ruff.toml", "line-length = 100\n")
        self.write_config(smoke_running(self.append_to(path), with_inputs(BASE_CONFIG, "ruff.toml")))
        self.assert_changed_during_run("input ruff.toml")

    def test_declared_input_created_during_the_run_is_error(self) -> None:
        script = "open('generated.txt', 'w').write('x'); print(1)"
        self.write_config(smoke_running(script, with_inputs(BASE_CONFIG, "generated.txt")))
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
        """The message names the helper alone: an interpreter's bytecode cache is not a gate file."""
        helper = "quality_gate/helpers/helper.sh"
        path = self.fixture_gate() / helper
        path.parent.mkdir()
        path.write_text("echo helper\n", encoding="utf-8")
        cache = path.parent / "__pycache__"
        cache.mkdir()
        self.write_config(smoke_running(
            f"open({str(cache / 'cached.pyc')!r}, 'w').close(); {self.append_to(path)}",
        ))
        with mock.patch.object(self, "fixture_runner", return_value=self.gate / "qg.py"):
            result = self.run_qg_process("check", "--json")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(
            report_text(self.parse_json(result), "error"), f"gate file {helper} changed during the run",
        )

    def test_the_gate_tool_lock_changed_during_the_run_is_an_error(self) -> None:
        lock = self.fixture_gate() / "tools.lock.toml"
        script = f"open({str(lock)!r}, 'a').write('# changed'); print(1)"
        self.write_config(smoke_running(script))
        self.assert_changed_during_run("effective input tool lock tools.lock.toml")

    def test_every_tool_resolves_from_the_lock_read_at_run_start(self) -> None:
        lock = self.fixture_gate() / "tools.lock.toml"
        pin = gate_tools.load_tools(lock)["ruff"]
        self.write_config(LINT_POLICY)
        self.add_file("ruff.toml", '[lint]\nselect = ["F401"]\n')
        resolved: list[gate_tools.Tool] = []

        def repin_before_the_checks(adapters: Iterable[str]) -> Guidance:
            self.set_tool_version("ruff", "0.0.0")
            resolved.append(gate_tools._pinned_tool("ruff")[1])
            return load_guidance(adapters)

        with mock.patch.object(checks, "load_guidance", side_effect=repin_before_the_checks):
            result, document = self.run_json(env=self.default_tool_env())
        self.assertEqual(resolved, [pin])
        self.assertEqual(gate_tools.load_tools(lock)["ruff"].version, "0.0.0")
        self.assertEqual(self.check_by_id(document, "lint")["outcome"], "pass", output(result))
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(
            report_text(document, "error"),
            "effective input tool lock tools.lock.toml changed during the run",
        )

    def test_an_input_changed_during_the_inventory_is_an_error_without_output(self) -> None:
        declared = self.add_file("ruff.toml", "line-length = 100\n")
        self.write_config(with_inputs(BASE_CONFIG, "ruff.toml"))
        bin_dir = self.base / "fake-bin"
        bin_dir.mkdir()
        script = bin_dir / "git"
        script.write_text(
            '#!/bin/sh\ncase "$*" in\n'
            '  *" ls-files -s -z") printf "line-length = 120\\n" > "$QG_TEST_INPUT" ;;\n'
            'esac\nexec "$QG_REAL_GIT" "$@"\n',
            encoding="utf-8",
        )
        script.chmod(0o755)
        env = {
            "PATH": f"{bin_dir}:{os.environ['PATH']}",
            "QG_REAL_GIT": str(shutil.which("git")),
            "QG_TEST_INPUT": str(declared),
        }
        for selection in ((), ("--list", "python")):
            with self.subTest(selection=selection):
                declared.write_text("line-length = 100\n", encoding="utf-8")
                result = self.run_qg("inventory", *selection, env=env)
                self.assertEqual(result.returncode, 2, output(result))
                self.assertEqual(result.stdout, "")
                self.assertIn("input ruff.toml changed during the run", result.stderr)


class WriteFreeRunTests(InputsCase):
    def tree_state(self) -> dict[str, tuple[int, int, int, int, bytes | None]]:
        """Identify every path of the candidate tree outside its Git directory."""
        state: dict[str, tuple[int, int, int, int, bytes | None]] = {}
        for path in self.repo.rglob("*"):
            relative = path.relative_to(self.repo)
            if relative.parts[0] == ".git":
                continue
            info = path.lstat()
            content = path.read_bytes() if path.is_file() else None
            state[relative.as_posix()] = (
                info.st_mode, info.st_ino, info.st_mtime_ns, info.st_ctime_ns, content,
            )
        return state

    def test_check_and_inventory_leave_the_candidate_tree_untouched(self) -> None:
        declared = ("ruff.toml", "runner.py", "generated/candidate.txt", "nested/absent.toml")
        policy = with_inputs(BASE_CONFIG, *declared)
        self.write_config(policy)
        self.add_file(".gitignore", "__pycache__/\ngenerated/\n")
        self.add_file("ruff.toml", "line-length = 100\n")
        self.add_file("nested/absent.toml", "value = 1\n")
        runner = self.add_file("runner.py", "#!/usr/bin/env python3\nprint(1)\n")
        runner.chmod(0o755)
        self.commit_revision()
        self.write_config(policy.replace('run = ["python3", "-c", "print(1)"]', 'run = ["./runner.py"]'))
        self.add_file("ruff.toml", "line-length = 200\n")
        self.add_file("generated/candidate.txt", "candidate\n")
        shutil.rmtree(self.repo / "nested")
        moment = 946_684_800_000_000_000
        for path in (self.config_path, *(self.repo / name for name in declared[:-1])):
            os.utime(path, ns=(moment, moment))
        monitor = self.base / "fsmonitor.sh"
        monitor.write_text("#!/bin/sh\nprintf ran > fsmonitor-ran\n", encoding="utf-8")
        monitor.chmod(0o755)
        self.git("config", "core.fsmonitor", str(monitor))
        scratch = self.base / "gate-scratch"
        scratch.mkdir()
        before = self.tree_state()
        self.assertNotIn("nested", before)
        for arguments in (("check", "--full"), ("inventory",), ("inventory", "--list", "python")):
            with self.subTest(arguments=arguments):
                result = self.run_qg(*arguments, env={"TMPDIR": str(scratch)})
                self.assertEqual(result.returncode, 0, output(result))
                self.assertEqual(self.tree_state(), before)
                self.assertEqual(list(scratch.iterdir()), [])


class RefusedInputTests(InputsCase):
    def assert_refused(self, *details: str) -> None:
        """Require check and inventory to refuse the tree alike, promptly and without output."""
        messages = []
        for command in ("check", "inventory"):
            with self.subTest(command=command):
                result = self.run_qg_process(command, timeout=30)
                self.assertEqual(result.returncode, 2, output(result))
                self.assertEqual(result.stdout, "")
                for detail in details:
                    self.assertIn(detail, result.stderr)
                messages.append(result.stderr.splitlines()[-1])
        self.assertEqual(len(set(messages)), 1, messages)

    def replace_with_fifo(self, path: Path) -> None:
        path.unlink(missing_ok=True)
        os.mkfifo(path)

    def replace_with_symlink(self, path: Path) -> None:
        outside = self.base / f"outside-{path.name}"
        outside.write_bytes(path.read_bytes())
        path.unlink()
        path.symlink_to(outside)

    def assert_json_refusal(self, detail: str) -> None:
        """Require a prompt JSON error that never read the refused policy."""
        try:
            result = self.run_qg_process("check", "--full", "--json", timeout=30)
        except subprocess.TimeoutExpired as error:
            raise AssertionError("the gate waited on a refused policy") from error
        self.assertEqual(result.returncode, 2, output(result))
        document = self.parse_json(result)
        self.assertEqual(document["decision"], "error")
        self.assertIn(detail, report_text(document, "error"))
        self.assertIsNone(document["policy_sha256"])
        self.assertEqual(document["inputs"], ["quality-gate.toml"])

    def test_a_symlinked_policy_is_a_json_error_without_its_digest(self) -> None:
        self.replace_with_symlink(self.config_path)
        self.assert_json_refusal("got a symlink")

    def test_a_fifo_policy_is_a_prompt_json_error(self) -> None:
        self.replace_with_fifo(self.config_path)
        self.assert_json_refusal("got a FIFO")

    def test_a_special_policy_is_refused_before_it_is_read(self) -> None:
        self.replace_with_symlink(self.config_path)
        self.assert_refused(str(self.repo.resolve() / "quality-gate.toml"), "got a symlink")
        self.replace_with_fifo(self.config_path)
        self.assert_refused(str(self.repo.resolve() / "quality-gate.toml"), "got a FIFO")

    def test_a_special_tool_lock_is_refused_before_it_is_read(self) -> None:
        lock = self.fixture_gate() / "tools.lock.toml"
        self.replace_with_symlink(lock)
        self.assert_refused(str(lock), "got a symlink")
        self.replace_with_fifo(lock)
        self.assert_refused(str(lock), "got a FIFO")

    def test_a_special_declared_input_is_refused(self) -> None:
        self.write_config(with_inputs(BASE_CONFIG, "ruff.toml"))
        declared = self.add_file("ruff.toml", "line-length = 100\n")
        self.replace_with_symlink(declared)
        self.assert_refused(str(self.repo.resolve() / "ruff.toml"), "got a symlink")
        self.replace_with_fifo(declared)
        self.assert_refused(str(self.repo.resolve() / "ruff.toml"), "got a FIFO")

    def test_a_declared_input_below_a_symlinked_parent_is_refused(self) -> None:
        self.write_config(with_inputs(BASE_CONFIG, "cfg/ruff.toml"))
        outside = self.base / "outside"
        outside.mkdir()
        (outside / "ruff.toml").write_text("line-length = 200\n", encoding="utf-8")
        (self.repo / "cfg").symlink_to(outside, target_is_directory=True)
        self.assert_refused("cfg/ruff.toml", "got a symlinked parent")
