"""Tests for candidate-judged runs, refused inputs and run identity."""
from __future__ import annotations

import contextlib
import errno
import hashlib
import io
import itertools
import os
import shutil
import subprocess
from collections.abc import Mapping
from pathlib import Path
from typing import IO, override
from unittest import mock

from support import (
    PARTIAL_EXIT,
    BASE_CONFIG,
    GATE,
    FixtureCase,
    output,
    report_rows,
    report_text,
)
from support_lint import LINT_CONFIG

from quality_gate import checks, policy, runner
from quality_gate.adapter_core import AdapterDescriptor
from quality_gate import tools as gate_tools
from quality_gate.adapters import load_config
from quality_gate.guidance import Guidance, load_guidance
from quality_gate.policy import ConfigError

__all__ = ()

LINT_POLICY = BASE_CONFIG + LINT_CONFIG
RUFF_POLICY = LINT_POLICY + 'ruff_config = "ruff.toml"\n'
UNDOCUMENTED_IS_REFUSED = (GATE / "ruff.toml").read_text(encoding="utf-8").replace(
    "line-length = 110", "line-length = 10",
)
UNUSED_IMPORT_IS_REFUSED = (GATE / "ruff.toml").read_text(encoding="utf-8")


SMOKE_SUITE = """\
[checks.smoke]
adapter = "tests"
[checks.smoke.python]
run = ["{python}", "-m", "unittest", "discover", "-s", "tests"]
"""


class RemovedOptionTests(FixtureCase):
    def assert_inventory_refused(self) -> None:
        result = self.run_qg("inventory")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("invalid choice: 'inventory'", result.stderr)

    def policy_copy(self) -> str:
        """A separate directory holding the repository's own files."""
        directory = self.base / "policy-copy"
        shutil.copytree(self.repo, directory, ignore=shutil.ignore_patterns(".git"))
        return str(directory)

    def test_removed_options_are_usage_errors_on_check_and_standard(self) -> None:
        directory = self.policy_copy()
        for options in (
            ("--policy-from", directory),
            ("--policy-from", directory, "--allow-protected", "ruff.toml"),
        ):
            for command in ("check", "standard"):
                with self.subTest(command=command, options=options):
                    result = self.run_qg(command, *options)
                    self.assertEqual(result.returncode, 2, output(result))
                    self.assertEqual(result.stdout, "")
                    self.assertIn(f"unrecognized arguments: {' '.join(options)}", result.stderr)
        self.assert_inventory_refused()

    def test_allow_protected_alone_is_an_unrecognized_option(self) -> None:
        self.add_file("ruff.toml", "line-length = 100\n")
        for command in ("check", "standard"):
            with self.subTest(command=command):
                result = self.run_qg(command, "--allow-protected", "ruff.toml")
                self.assertIn("unrecognized arguments: --allow-protected ruff.toml", result.stderr)
                self.assertEqual(result.returncode, 2, output(result))
                self.assertEqual(result.stdout, "")
        self.assert_inventory_refused()

    def test_a_removed_option_writes_one_error_document(self) -> None:
        result = self.run_qg("check", "--json", "--policy-from", self.policy_copy())
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("unrecognized arguments: --policy-from", result.stderr)
        document = self.parse_json(result)
        self.assertEqual((document["schema"], document["decision"]), (3, "error"))
        self.assertIn("--policy-from", report_text(document, "error"))

    def test_protect_table_is_refused_by_name(self) -> None:
        self.write_config(BASE_CONFIG + '\n[protect]\npaths = ["ruff.toml"]\n')
        with self.assertRaisesRegex(ConfigError, r"quality-gate\.toml: protect: unknown key"):
            load_config(self.repo)
        result, document = self.run_json()
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(document["decision"], "error")
        self.assertIn("protect: unknown key", report_text(document, "error"))


JUDGED_POLICY = (
    "schema = 2\n\n"
    + SMOKE_SUITE
    + """
[api_shape]
error_root = "errors.PackageError"
"""
)
JUDGED_TREE = {
    "quality-gate.toml": JUDGED_POLICY,
    "tests/test_probe.py": (
        '"""Check the fixture value against the candidate floor."""\n\n'
        "import tomllib\nimport unittest\n\n\n"
        "class Probe(unittest.TestCase):\n"
        '    """Check the configured floor."""\n\n'
        "    def test_floor(self) -> None:\n"
        '        """Pass when the floor accepts the fixture value."""\n'
        "        with open('review/baseline.toml', 'rb') as source:\n"
        "            floor = tomllib.load(source)['floor']\n"
        "        self.assertTrue(5 >= floor)\n"
    ),
    "tests/test_a.py": (
        '"""Hold a fixture test."""\n\n'
        "import unittest\n\n\n"
        "class Fixture(unittest.TestCase):\n"
        '    """Check the fixture value."""\n\n'
        "    def test_value(self) -> None:\n"
        '        """Pass the fixture check."""\n'
        "        self.assertEqual(1, 1)\n"
    ),
    "ruff.toml": UNUSED_IMPORT_IS_REFUSED,
    "review/baseline.toml": "floor = 1\n",
}

class CandidateJudgedTests(FixtureCase):
    """Judge trees whose policy meets the standard profile, which these runs enforce.

    The Python file is in a test class, so the profile asks for no coverage of it. Each verdict case
    changes one file of the same committed tree and judges the tree as it stands: the committed version
    of a gate input refuses the tree and the candidate's version accepts it.
    """

    enforce_profile = True

    def write_tree(self, changes: dict[str, str]) -> None:
        self.accept_types_of(["tests/test_a.py", "tests/test_probe.py"])
        (self.repo / "a.py").unlink()
        for path, content in {**JUDGED_TREE, **changes}.items():
            self.add_file(path, content)

    def assert_candidate_judged(
        self, name: str, committed: str, candidate: str | None, refused: list[str],
    ) -> None:
        self.write_tree({name: committed})
        self.commit_all()
        if candidate is None:
            (self.repo / name).unlink()
        else:
            self.add_file(name, candidate)
        result, document = self.run_json("--full", env=self.default_tool_env())
        self.assertEqual(
            [
                row["id"] for row in report_rows(document, "checks")
                if not row["satisfied"] and row["execution"] != "not_run"
            ],
            refused, output(result),
        )
        self.assertEqual(document["decision"], "rejected" if refused else "accepted", output(result))
        self.assertEqual(result.returncode, int(bool(refused)), output(result))

    def test_the_candidate_is_judged_with_its_own_policy(self) -> None:
        forbidding_policy = JUDGED_POLICY + '\n[hygiene]\nforbidden_paths = ["tests/test_a.py"]\n'
        self.assert_candidate_judged("quality-gate.toml", forbidding_policy, JUDGED_POLICY, [])

    def test_the_candidate_is_judged_with_its_own_ruff_config(self) -> None:
        self.assert_candidate_judged("ruff.toml", UNDOCUMENTED_IS_REFUSED, UNUSED_IMPORT_IS_REFUSED, [])

    def test_the_candidate_is_judged_without_the_ruff_config_it_deletes(self) -> None:
        self.assert_candidate_judged("ruff.toml", UNDOCUMENTED_IS_REFUSED, None, [])

    def test_the_candidate_is_judged_with_its_own_baseline(self) -> None:
        self.assert_candidate_judged("review/baseline.toml", "floor = 10\n", "floor = 1\n", [])

    def test_the_candidate_is_refused_for_its_own_violation(self) -> None:
        self.assert_candidate_judged(
            "tests/test_a.py", JUDGED_TREE["tests/test_a.py"],
            '"""Hold a fixture test."""\n\n'
            "import os\nimport unittest\n\n\n"
            "class Fixture(unittest.TestCase):\n"
            '    """Check the fixture value."""\n\n'
            "    def test_value(self) -> None:\n"
            '        """Pass the fixture check."""\n'
            "        self.assertEqual(1, 1)\n",
            ["lint"],
        )

    def test_lint_without_a_config_uses_only_ruffs_built_in_settings(self) -> None:
        self.write_tree({".ruff.toml": "[lint]\nselect = []\n", "tests/test_a.py": "import os\n"})
        (self.repo / "ruff.toml").unlink()
        result, document = self.run_json("--full", env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        self.assertRegex(result.stderr, r"check: lint: lint/ruff: .*F401.* at tests/test_a\.py:1")
        self.assertEqual(self.check_by_id(document, "lint")["outcome"], "fail")


class IdentityTests(FixtureCase):
    @override
    def setUp(self) -> None:
        super().setUp()
        self.default_tool_env()

    def smoke_running(self, script: str, config: str = BASE_CONFIG) -> str:
        self.add_file("a.py", '\"\"\"Print the fixture value.\"\"\"\nprint(\'a\')\n')
        body = "\n".join(f"        {line}" for line in script.splitlines())
        self.add_file(
            "tests/test_probe.py",
            '"""Exercise the smoke check."""\n\n'
            "import unittest\n\n\n"
            "class Probe(unittest.TestCase):\n"
            '    """Run the fixture action."""\n\n'
            "    def test_probe(self) -> None:\n"
            '        """Exercise the fixture input."""\n\n'
            + body + "\n        self.assertEqual(1, 1)\n",
        )
        return config.replace('[checks.smoke]\nadapter = "source_chars"\n', SMOKE_SUITE)

    def assert_changed_during_run(self, what: str) -> None:
        result, document = self.run_json()
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(document["decision"], "error")
        self.assertEqual(report_text(document, "error"), f"{what} changed during the run")

    def append_to(self, path: Path) -> str:
        return (
            f"with open({os.path.relpath(path, self.repo)!r}, 'a') as stream:\n"
            "    stream.write('\\n;; changed\\n')\nprint(1)"
        )

    def test_a_ruff_config_changed_during_the_run_is_an_error(self) -> None:
        path = self.add_file("ruff.toml", "line-length = 100\n")
        self.write_config(self.smoke_running(self.append_to(path), LINT_POLICY))
        self.assert_changed_during_run("input ruff.toml")

    def test_a_ruff_config_created_during_the_run_is_an_error(self) -> None:
        script = "open('ruff.toml', 'w').close()\nprint(1)"
        self.write_config(self.smoke_running(script, LINT_POLICY))
        self.assert_changed_during_run("input ruff.toml")

    def test_a_policy_replaced_after_it_was_decoded_stops_the_run_before_any_check(self) -> None:
        """The smoke check would restore the decoded bytes before the final capture."""
        decoded_copy = self.base / "decoded-policy.toml"
        script = f"import shutil; shutil.copy({str(decoded_copy)!r}, {str(self.config_path)!r}); print(1)"
        self.write_config(self.smoke_running(script))
        shutil.copy(self.config_path, decoded_copy)
        decode = policy._decode

        def replace_after_decode(raw: bytes, label: Path) -> policy.RawTable:
            decoded = decode(raw, label)
            self.config_path.write_bytes(raw + b"\n# changed after decoding\n")
            return decoded

        with mock.patch.object(policy, "_decode", side_effect=replace_after_decode):
            result, document = self.run_json()
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(report_text(document, "error"), "input quality-gate.toml changed during the run")
        self.assertEqual(document["checks"], [])
        self.assertNotEqual(self.config_path.read_bytes(), decoded_copy.read_bytes())

    def test_a_gate_file_changed_during_the_run_is_an_error(self) -> None:
        """The message names the helper alone: an interpreter's bytecode cache is not a gate file."""
        helper = "quality_gate/helpers/helper.sh"
        path = self.fixture_gate() / helper
        path.parent.mkdir()
        path.write_text("echo helper\n", encoding="utf-8")
        cache = path.parent / "__pycache__"
        cache.mkdir()
        self.write_config(self.smoke_running(
            f"open({os.path.relpath(cache / 'cached.pyc', self.repo)!r}, 'w').close()\n"
            f"{self.append_to(path)}",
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
        self.write_config(self.smoke_running(script))
        self.assert_changed_during_run("effective input tool lock tools.lock.toml")

    def test_every_tool_resolves_from_the_lock_read_at_run_start(self) -> None:
        lock = self.fixture_gate() / "tools.lock.toml"
        pin = gate_tools.load_tools(lock)["ruff"]
        self.write_config(LINT_POLICY)
        self.add_file("a.py", '"""Print the fixture value."""\nprint(\'a\')\n')
        self.add_file("ruff.toml", '[lint]\nselect = ["F401"]\n')
        resolved: list[gate_tools.Tool] = []

        def repin_before_the_checks(adapters: Mapping[str, AdapterDescriptor]) -> Guidance:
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

class WriteFreeRunTests(FixtureCase):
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

    def test_check_leaves_the_candidate_tree_untouched(self) -> None:
        edited = ("runner.py", "generated/candidate.txt")
        self.write_config(LINT_POLICY)
        self.add_file("a.py", '"""Print the fixture value."""\nprint(\'a\')\n')
        self.add_file(".gitignore", "__pycache__/\ngenerated/\n")
        ruff_config = self.add_file("ruff.toml", "line-length = 100\n")
        self.add_file("nested/absent.toml", "value = 1\n")
        runner = self.add_file(
            "runner.py", '#!/usr/bin/env python3\n"""Print the fixture value."""\nprint(1)\n',
        )
        runner.chmod(0o755)
        self.commit_all()
        self.write_config(LINT_POLICY.replace('run = ["python3", "-c", "print(1)"]', 'run = ["./runner.py"]'))
        ruff_config.unlink()
        self.add_file("generated/candidate.txt", "candidate\n")
        shutil.rmtree(self.repo / "nested")
        moment = 946_684_800_000_000_000
        for path in (self.config_path, *(self.repo / name for name in edited)):
            os.utime(path, ns=(moment, moment))
        monitor = self.base / "fsmonitor.sh"
        monitor.write_text("#!/bin/sh\nprintf ran > fsmonitor-ran\n", encoding="utf-8")
        monitor.chmod(0o755)
        self.git("config", "core.fsmonitor", str(monitor))
        scratch = self.base / "gate-scratch"
        scratch.mkdir()
        tool_env = self.default_tool_env()
        before = self.tree_state()
        self.assertTrue({"nested", "ruff.toml"}.isdisjoint(before))
        for arguments, expected in ((("check", "--full"), 0), (("check", "--only", "smoke"), PARTIAL_EXIT)):
            with self.subTest(arguments=arguments):
                result = self.run_qg(*arguments, env={**tool_env, "TMPDIR": str(scratch)})
                self.assertEqual(result.returncode, expected, output(result))
                self.assertEqual(self.tree_state(), before)
                self.assertEqual(list(scratch.iterdir()), [])
        refused = self.run_qg("inventory")
        self.assertEqual(refused.returncode, 2, output(refused))
        self.assertIn("invalid choice: 'inventory'", refused.stderr)


class UnreadableStream(io.FileIO):
    """Fail every read of a file that opened with the error CODE."""

    def __init__(self, handle: int, code: int) -> None:
        super().__init__(handle, "rb")
        self.code = code

    @override
    def read(self, size: int | None = -1, /) -> bytes:
        raise OSError(self.code, os.strerror(self.code))


def reads_failing(
    path: Path, *, after: int = 0,
) -> contextlib.AbstractContextManager[object]:
    """Let PATH open and fail its reads after the first AFTER good ones in a process."""
    open_stream = os.fdopen
    opened = itertools.count()

    def fdopen(handle: int, mode: str = "r") -> IO[bytes] | IO[str]:
        if os.path.samestat(os.fstat(handle), path.stat()) and next(opened) >= after:
            return UnreadableStream(handle, errno.EIO)
        return open_stream(handle, mode)

    return mock.patch.object(os, "fdopen", fdopen)


class RefusedInputTests(FixtureCase):
    def assert_refused(self, *details: str) -> None:
        """Require check to refuse the tree without output and the removed inventory door to fail."""
        result = self.run_qg_process("check")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(result.stdout, "")
        for detail in details:
            self.assertIn(detail, result.stderr)
        refused = self.run_qg("inventory")
        self.assertEqual(refused.returncode, 2, output(refused))
        self.assertIn("invalid choice: 'inventory'", refused.stderr)

    def replace_with_fifo(self, path: Path) -> None:
        path.unlink(missing_ok=True)
        os.mkfifo(path)

    def replace_with_symlink(self, path: Path) -> None:
        outside = self.base / f"outside-{path.name}"
        outside.write_bytes(path.read_bytes())
        path.unlink()
        path.symlink_to(outside)

    def assert_json_refusal(self, detail: str) -> None:
        """Require a JSON error that never read the refused policy."""
        result = self.run_qg_process("check", "--full", "--json")
        self.assertEqual(result.returncode, 2, output(result))
        document = self.parse_json(result)
        self.assertEqual(document["decision"], "error")
        self.assertIn(detail, report_text(document, "error"))
        self.assertIsNone(document["policy_sha256"])

    def test_a_symlinked_policy_is_a_json_error_without_its_digest(self) -> None:
        self.replace_with_symlink(self.config_path)
        self.assert_json_refusal("got a symlink")

    def test_a_fifo_policy_is_a_prompt_json_error(self) -> None:
        self.replace_with_fifo(self.config_path)
        self.assert_json_refusal("got a FIFO")

    def assert_failed_read(
        self, path: Path, result: subprocess.CompletedProcess[str], document: dict[str, object],
    ) -> None:
        """Require the run's only result to be the error that PATH failed to read."""
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(document["decision"], "error")
        self.assertIn(f"{path.name}: input: expected a readable file, got ", report_text(document, "error"))
        self.assertIn("Input/output error", report_text(document, "error"))

    def test_a_read_error_after_opening_is_a_json_error(self) -> None:
        lock = self.fixture_gate() / "tools.lock.toml"
        policy_sha256 = hashlib.sha256(self.config_path.read_bytes()).hexdigest()
        for path, digest in ((self.config_path, None), (lock, policy_sha256)):
            with self.subTest(path=path.name), reads_failing(path):
                result, document = self.run_json("--full")
                self.assertEqual(result.returncode, 2, output(result))
                self.assertEqual(document["decision"], "error")
                self.assertIn(f"{path}: input: expected a readable file", report_text(document, "error"))
                self.assertIn("Input/output error", report_text(document, "error"))
                self.assertEqual(document["policy_sha256"], digest)

    def test_a_read_error_while_lint_reads_its_config_is_one_json_error(self) -> None:
        """The file reads well before and after lint: for the run identity, inventory, then identity again."""
        self.write_config(RUFF_POLICY)
        ruff_config = self.add_file("ruff.toml", UNUSED_IMPORT_IS_REFUSED)
        with reads_failing(ruff_config, after=2):
            result, document = self.run_json("--only", "lint", env=self.default_tool_env())
        self.assert_failed_read(ruff_config, result, document)

    def test_a_read_error_during_the_inventory_is_one_json_error(self) -> None:
        """Each input reads well for the policy or the run identity before the inventory reads it."""
        self.write_config(LINT_POLICY)
        ruff_config = self.add_file("ruff.toml", UNUSED_IMPORT_IS_REFUSED)
        for path, after in ((self.config_path, 2), (ruff_config, 1)):
            with self.subTest(path=path.name), reads_failing(path, after=after):
                result, document = self.run_json("--full", env=self.default_tool_env())
                self.assert_failed_read(path, result, document)

    def test_a_read_error_a_check_reports_as_its_failure_is_one_json_error(self) -> None:
        """The source reads well for the inventory; each check then reads it, in this process or a worker."""
        identifiers = ("source_chars", "path_scope")
        self.write_config(BASE_CONFIG + "".join(
            f'\n[checks.{name}]\nadapter = "{name}"\n' for name in identifiers
        ))
        source = self.repo / "a.py"
        for pool in (1, 2):
            with (
                self.subTest(pool=pool),
                mock.patch.object(runner, "CHECK_POOL", pool),
                reads_failing(source, after=1),
            ):
                result, document = self.run_json("--full")
                self.assert_failed_read(source, result, document)

    def test_every_failed_read_is_visible_once_beside_the_one_json_error(self) -> None:
        """The character scan loses the source and lint its config, both after the inventory read them."""
        self.write_config(RUFF_POLICY + '\n[checks.chars]\nadapter = "source_chars"\n')
        ruff_config = self.add_file("ruff.toml", UNUSED_IMPORT_IS_REFUSED)
        source = self.repo / "a.py"
        for pool in (1, 2):
            with (
                self.subTest(pool=pool),
                mock.patch.object(runner, "CHECK_POOL", pool),
                reads_failing(ruff_config, after=2), reads_failing(source, after=1),
            ):
                result, document = self.run_json("--full", env=self.default_tool_env())
                self.assert_failed_read(source, result, document)
                refused = [
                    line.split(": input: ")[0] for line in result.stderr.splitlines()
                    if "input: expected a readable file" in line
                ]
                self.assertEqual(refused, [str(source), str(ruff_config)])

    def test_a_read_error_while_the_scope_is_resolved_is_one_json_error(self) -> None:
        self.commit_all()
        self.git("update-index", "--assume-unchanged", "a.py")
        source = self.repo / "a.py"
        with reads_failing(source):
            result, document = self.run_json("--diff-base", "HEAD")
        self.assert_failed_read(source, result, document)

    def test_a_read_error_stops_a_survey_without_a_report(self) -> None:
        self.write_config(BASE_CONFIG)
        self.commit_all()
        report = self.base / "survey.json"
        with self.subTest(command="survey"), reads_failing(self.repo / "a.py"):
            result = self.run_qg("survey", "--map", str(report))
            self.assertEqual(result.returncode, 2, output(result))
            self.assertIn("a.py: input: expected a readable file", result.stderr.splitlines()[-1])
            self.assertFalse(report.exists())

    def test_a_refused_policy_reports_the_digest_of_the_bytes_read(self) -> None:
        invalid = b"[invalid\n"
        self.config_path.write_bytes(invalid)
        decode = policy._decode

        def replace_before_decode(raw: bytes, label: Path) -> policy.RawTable:
            self.config_path.write_bytes(b"# replaced after the read\n")
            return decode(raw, label)

        with mock.patch.object(policy, "_decode", side_effect=replace_before_decode):
            result, document = self.run_json("--full")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("expected valid TOML", report_text(document, "error"))
        self.assertEqual(document["policy_sha256"], hashlib.sha256(invalid).hexdigest())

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

    def test_a_tool_lock_under_a_symlinked_directory_is_refused(self) -> None:
        directory = self.base / "pins" / "nested"
        directory.mkdir(parents=True)
        (directory / "tools.lock.toml").write_text("# pins no tool\n", encoding="utf-8")
        link = self.base / "linked-pins"
        link.symlink_to(self.base / "pins")
        lock = link / "nested" / "tools.lock.toml"
        result = self.run_qg("tools", "fetch", "--check", "--lock", str(lock), include_repo=False)
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(result.stdout, "")
        self.assertIn(f"{lock}: input: expected a regular file", result.stderr)

    def test_a_special_ruff_config_is_refused(self) -> None:
        self.write_config(LINT_POLICY)
        ruff_config = self.add_file("ruff.toml", "line-length = 100\n")
        self.replace_with_symlink(ruff_config)
        self.assert_refused(str(self.repo.resolve() / "ruff.toml"), "got a symlink")
        self.replace_with_fifo(ruff_config)
        self.assert_refused(str(self.repo.resolve() / "ruff.toml"), "got a FIFO")
