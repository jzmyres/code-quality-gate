"""Tests for --policy-from: protected inputs, effective inputs and identity."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from support import (
    BASE_CONFIG,
    GATE,
    PYTHON_TEST_HEADER,
    FixtureCase,
    _add_check_to_class,
    output,
    report_object, report_rows, report_text, report_value,
    with_clones,
)
from support_elisp_tests import MODULE, SUITE, config as elisp_tests_config
from support_crap import crap_config
from support_trust import TrustCase, with_protect

from quality_gate import elisp_tests, tools, trust
from quality_gate.adapters import load_config
from quality_gate.gate_result import TrustIdentity
from quality_gate.policy import UsageError
from quality_gate.trust import prepare_trust

__all__ = ()


def without_protect(config: str) -> str:
    start = config.index("[protect]")
    end = config.index("[code]")
    return config[:start] + config[end:]


class LayerRevisionTests(FixtureCase):




    def test_unavailable_adapter_is_rejected_in_live_and_trusted_policies(self) -> None:
        self.write_config(BASE_CONFIG.replace('adapter = "command"', 'adapter = "unavailable_adapter"'))
        live = self.run_qg("check", "--only", "smoke")
        self.assertEqual(live.returncode, 2, output(live))
        self.assertRegex(live.stderr, "checks.smoke.adapter: expected one of .*unavailable_adapter")

        trusted = self.base / "trusted"
        trusted.mkdir()
        shutil.copyfile(self.config_path, trusted / "quality-gate.toml")
        self.write_config()
        result = self.run_qg("check", "--policy-from", str(trusted))
        self.assertEqual(result.returncode, 2, output(result))
        self.assertRegex(result.stderr, "checks.smoke.adapter: expected one of .*unavailable_adapter")































class EffectiveScopeTrustTests(TrustCase):
    baseline = "review/comments.toml"
    protected_setting = "runtime/settings.toml"
    policy_grant = ("--allow-protected", "quality-gate.toml")

    def declare_effective_scope(self) -> None:
        config = BASE_CONFIG.replace('checks = ["smoke"]', 'checks = ["smoke", "comments"]')
        checks = (
            '\n[checks.comments]\nadapter = "comments"\nenforcement = "enforced"\n'
        )
        self.write_config(with_protect(config + checks, "runtime/*.toml"))

    def write_scope_files(self) -> None:
        self.add_file(self.protected_setting, 'mode = "review"\n')

    def test_only_authorized_policy_contributes_effective_protected_scope(self) -> None:
        revision = self.directory_revision()
        self.declare_effective_scope()
        self.write_scope_files()

        result, document = self.trust_json(revision)
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "blocked")
        self.assertEqual(self.protected(document, "quality-gate.toml")["status"], "blocked")
        protected = report_object(document, 'trust', 'identity_before', 'protected')
        self.assertNotIn(self.baseline, protected)
        self.assertNotIn(self.protected_setting, protected)

    def test_appearing_effective_glob_match_makes_the_identity_stale(self) -> None:
        self.write_scope_files()
        revision = self.directory_revision()
        self.declare_effective_scope()
        prepared = prepare_trust(self.repo, revision, ["quality-gate.toml"])
        self.addCleanup(prepared.close)

        late = "runtime/late.toml"
        self.add_file(late, 'mode = "late"\n')
        code, document = prepared.finish(0, {"decision": "accepted"})
        self.assertEqual((code, document["decision"]), (2, "error"))
        self.assertIn(f"protected input {late} changed during the run", report_text(document, "error"))

    def test_precheck_identity_rejects_changes_since_disposition_was_read(self) -> None:
        self.write_scope_files()
        revision = self.directory_revision()
        self.declare_effective_scope()
        capture = trust._capture_identity

        def add_effective_glob_match(prepared: trust.Trust) -> TrustIdentity:
            self.add_file("runtime/precheck.toml", 'mode = "precheck"\n')
            return capture(prepared)

        with mock.patch.object(trust, "_capture_identity", side_effect=add_effective_glob_match):
            with self.assertRaisesRegex(trust.UsageError, r"protected input runtime/precheck\.toml changed"):
                prepare_trust(self.repo, revision, ["quality-gate.toml"])


class PolicyTrustTests(TrustCase):
    def test_historical_package_lock_remains_usable(self) -> None:
        cache = self.base / "tools"
        binary = cache / "legacy-1/bin/legacy"
        binary.parent.mkdir(parents=True)
        binary.write_text("print(1)\n", encoding="utf-8")
        self.use_tool_cache(cache)
        self.write_config(BASE_CONFIG.replace(
            'run = ["python3", "-c", "print(1)"]', 'run = ["python3", "{tool:legacy}"]',
        ))
        lock = (
            '[legacy]\nversion = "1"\nurl = "file:///unused"\n'
            f'sha256 = "{"0" * 64}"\npayload_sha256 = "{self.payload_digest(binary.parent.parent)}"\n'
            'format = "conda"\nbinary = "bin/legacy"\n'
        )
        self.add_file("tools.lock.toml", lock)
        revision = self.directory_revision()
        _, document = self.trust_json(revision)
        (self.repo / "tools.lock.toml").unlink()
        result, blocked_document = self.trust_json(revision)
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(
            report_value(document, 'trust', 'identity_before', 'tools', 'legacy', 'version'),
            "1",
        )
        document = blocked_document
        self.assertEqual(
            self.protected(document, "tools.lock.toml")["status"], "blocked"
        )
        self.assert_authorized_status(revision, "tools.lock.toml")

    def test_raised_policy_threshold_is_blocked(self) -> None:
        (self.repo / "a.py").unlink()
        self.add_file("pkg/__init__.py", "")
        self.add_file(
            "pkg/new.py",
            "def three(value):\n"
            "    if value:\n"
            "        value += 1\n"
            "    if value:\n"
            "        value += 1\n"
            "    if value:\n"
            "        value += 1\n"
            "    if value:\n"
            "        value += 1\n"
            "    if value:\n"
            "        value += 1\n"
            "    if value:\n"
            "        value += 1\n"
            "    return value\n",
        )
        self.add_file(
            "tests/test_sample.py",
            PYTHON_TEST_HEADER
            + "\nclass Sample(unittest.TestCase):\n"
            "    def test_ok(self):\n"
            "        from pkg.new import three\n"
            "        self.assertEqual(three(0), 0)\n"
            "        self.assertEqual(three(1), 7)\n",
        )
        self.write_config(crap_config())
        revision = self.directory_revision()
        self.write_config(crap_config(threshold=100))
        document = self.assert_policy_edit_blocked(
            revision, self.default_tool_env()
        )
        check = self.check_by_id(document, "crap")
        self.assertEqual(check["outcome"], "fail")
        finding = next(
            item
            for item in report_rows(check, "findings")
            if item["subject"] == "pkg/new.py:three"
        )
        self.assertEqual(finding["threshold"], 6.0)
        authorized_document = self.assert_authorized_status(
            revision, "quality-gate.toml", self.default_tool_env()
        )
        authorized_finding = next(
            item
            for item in report_rows(self.check_by_id(authorized_document, "crap"), "findings")
            if item["subject"] == "pkg/new.py:three"
        )
        self.assertEqual(authorized_finding["threshold"], 100.0)


    def test_authorized_policy_replacement_is_used(self) -> None:
        revision = self.directory_revision()
        self.write_config(
            BASE_CONFIG.replace(
                'run = ["python3", "-c", "print(1)"]',
                'run = ["python3", "-c", "import sys; sys.exit(1)"]',
            )
        )
        result, document = self.trust_json(
            revision, "--allow-protected", "quality-gate.toml"
        )
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "rejected")
        check = self.check_by_id(document, "smoke")
        self.assertEqual(check["outcome"], "fail")
        entry = self.protected(document, "quality-gate.toml")
        self.assertEqual(entry["status"], "authorized")

    def test_protected_symlink_is_refused(self) -> None:
        revision = self.trusted_ruff_directory()
        target = self.base / "outside.toml"
        target.write_text("line-length = 200\n", encoding="utf-8")
        (self.repo / "ruff.toml").unlink()
        (self.repo / "ruff.toml").symlink_to(target)
        result = self.run_qg("check", "--policy-from", revision)
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("ruff.toml", result.stderr)

    def test_protected_fifo_is_refused_without_blocking(self) -> None:
        revision = self.trusted_ruff_directory()
        (self.repo / "ruff.toml").unlink()
        os.mkfifo(self.repo / "ruff.toml")
        started = time.monotonic()
        result = self.run_qg(
            "check", "--policy-from", revision, timeout=5
        )
        elapsed = time.monotonic() - started
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("ruff.toml", result.stderr)
        self.assertLess(elapsed, 5)

    def test_protected_symlinked_parent_is_refused(self) -> None:
        self.write_config(with_protect(BASE_CONFIG, "cfg/ruff.toml"))
        self.add_file("cfg/ruff.toml", "line-length = 100\n")
        revision = self.directory_revision()
        outside = self.base / "outside"
        outside.mkdir()
        (outside / "ruff.toml").write_text(
            "line-length = 200\n", encoding="utf-8"
        )
        (self.repo / "cfg" / "ruff.toml").unlink()
        (self.repo / "cfg").rmdir()
        (self.repo / "cfg").symlink_to(outside)
        result = self.run_qg("check", "--policy-from", revision)
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("cfg/ruff.toml", result.stderr)

    def test_removed_check_is_blocked(self) -> None:
        revision = self.directory_revision()
        self.write_config(
            BASE_CONFIG.replace('checks = ["smoke"]\n', "") + "\n"
        )
        document = self.assert_policy_edit_blocked(revision)
        check = self.check_by_id(document, "smoke")
        self.assertEqual(check["outcome"], "pass")

    def test_authorized_removed_check_is_judged_by_the_candidate_policy(self) -> None:
        revision = self.directory_revision()
        self.write_config(
            BASE_CONFIG.replace('checks = ["smoke"]\n', "") + "\n"
        )
        result, document = self.trust_json(
            revision, "--allow-protected", "quality-gate.toml"
        )
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "rejected")
        entry = self.protected(document, "quality-gate.toml")
        self.assertEqual(entry["status"], "authorized")

    def test_inventory_blocks_an_unapproved_policy_edit(self) -> None:
        revision = self.directory_revision()
        self.write_config(
            BASE_CONFIG.replace('checks = ["smoke"]\n', "") + "\n"
        )
        result = self.run_qg(
            "inventory", "--list", "python", "--policy-from", revision
        )
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(result.stdout, "")
        self.assertIn(
            "check: blocked: protected input changed without "
            "--allow-protected: quality-gate.toml",
            result.stderr,
        )

    def test_unauthorized_protected_change_is_blocked(self) -> None:
        revision = self.trusted_ruff_directory()
        self.change_ruff()
        result, document = self.trust_json(revision)
        self.assert_blocked(result, document)
        self.assertIn("ruff.toml", result.stderr)

    def test_changed_protected_file_blocks_inventory_with_check_report(self) -> None:
        revision = self.trusted_ruff_directory()
        self.change_ruff()
        old = hashlib.sha256(b"line-length = 100\n").hexdigest()
        new = hashlib.sha256(b"line-length = 200\n").hexdigest()
        detail = (
            f"check: protected input ruff.toml: REV file {old}; "
            f"candidate file {new}; blocked"
        )
        self.assert_inventory_block_report(revision, detail)

    def test_inventory_reports_missing_protected_file_sides(self) -> None:
        self.write_config(with_protect(BASE_CONFIG, "ruff.toml", "new.toml"))
        self.add_file("ruff.toml", "trusted\n")
        revision = self.directory_revision()
        (self.repo / "ruff.toml").unlink()
        self.add_file("new.toml", "candidate\n")
        old = hashlib.sha256(b"trusted\n").hexdigest()
        new = hashlib.sha256(b"candidate\n").hexdigest()
        details = [
            f"check: protected input new.toml: REV missing -; candidate file {new}; blocked",
            f"check: protected input ruff.toml: REV file {old}; candidate missing -; blocked",
        ]
        self.assert_inventory_block_report(revision, *details)

    def test_authorized_protected_change_passes(self) -> None:
        revision = self.trusted_ruff_directory()
        self.change_ruff()
        result, document = self.trust_json(
            revision, "--allow-protected", "ruff.toml"
        )
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(document["decision"], "accepted")
        self.assertEqual(
            self.protected(document, "ruff.toml")["status"], "authorized"
        )

    def test_protected_glob_blocks_a_change(self) -> None:
        self.write_config(with_protect(BASE_CONFIG, "*.md"))
        revision = self.directory_revision()
        self.add_file("README.md", "# changed\n")
        result, document = self.trust_json(revision)
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "blocked")
        entry = self.protected(document, "README.md")
        self.assertEqual(entry["status"], "blocked")

    def test_deleted_protect_entry_still_protects(self) -> None:
        revision = self.trusted_ruff_directory()
        self.write_config(
            without_protect(with_protect(BASE_CONFIG, "ruff.toml"))
        )
        self.change_ruff()
        result, document = self.trust_json(revision)
        self.assert_blocked(result, document)


class ProtectedPreservationTrustTests(TrustCase):
    def test_check_full_keeps_bytes_of_an_edited_protected_path(self) -> None:
        directory = self.trusted_ruff_directory()
        self.add_file("ruff.toml", "line-length = 200\n")
        before = (self.repo / "ruff.toml").read_bytes()
        result = self.run_qg("check", "--full", "--policy-from", directory)
        self.assertIn(result.returncode, (0, 1), output(result))
        self.assertEqual((self.repo / "ruff.toml").read_bytes(), before)

    def test_check_full_keeps_bytes_of_an_edited_policy_file(self) -> None:
        directory = self.directory_revision()
        self.write_config(BASE_CONFIG.replace(
            'run = ["python3", "-c", "print(1)"]',
            'run = ["python3", "-c", "print(2)"]',
        ))
        before = self.config_path.read_bytes()
        result = self.run_qg("check", "--full", "--policy-from", directory)
        self.assertIn(result.returncode, (0, 1), output(result))
        self.assertEqual(self.config_path.read_bytes(), before)

    def test_check_full_keeps_a_deleted_protected_path_absent(self) -> None:
        directory = self.trusted_ruff_directory()
        (self.repo / "ruff.toml").unlink()
        result = self.run_qg("check", "--full", "--policy-from", directory)
        self.assertIn(result.returncode, (0, 1), output(result))
        self.assertFalse((self.repo / "ruff.toml").exists())

    def test_inventory_keeps_bytes_of_an_edited_protected_path(self) -> None:
        directory = self.trusted_ruff_directory()
        self.add_file("ruff.toml", "line-length = 200\n")
        before = (self.repo / "ruff.toml").read_bytes()
        result = self.run_qg("inventory", "--policy-from", directory)
        self.assertIn(result.returncode, (0, 1), output(result))
        self.assertEqual((self.repo / "ruff.toml").read_bytes(), before)


class ProtectedMetadataTrustTests(TrustCase):
    def aged_identity(self, path: Path) -> tuple[int, int, int, int]:
        moment = 946_684_800_000_000_000
        os.utime(path, ns=(moment, moment))
        metadata = path.stat()
        return (
            metadata.st_mode,
            metadata.st_ino,
            metadata.st_mtime_ns,
            metadata.st_ctime_ns,
        )

    def assert_identity_unchanged(
        self, path: Path, before: tuple[int, int, int, int]
    ) -> None:
        metadata = path.stat()
        current = (
            metadata.st_mode,
            metadata.st_ino,
            metadata.st_mtime_ns,
            metadata.st_ctime_ns,
        )
        self.assertEqual(current, before)

    def assert_untouched_after_run(self, path: Path, *args: str) -> None:
        before = self.aged_identity(path)
        result = self.run_qg(*args)
        self.assertIn(result.returncode, (0, 1), output(result))
        self.assert_identity_unchanged(path, before)

    def test_check_full_leaves_an_edited_policy_file_untouched(self) -> None:
        directory = self.directory_revision()
        self.write_config(BASE_CONFIG.replace(
            'run = ["python3", "-c", "print(1)"]',
            'run = ["python3", "-c", "print(2)"]',
        ))
        self.assert_untouched_after_run(
            self.config_path, "check", "--full", "--policy-from", directory
        )

    def test_check_full_leaves_an_edited_protected_path_untouched(self) -> None:
        directory = self.trusted_ruff_directory()
        self.add_file("ruff.toml", "line-length = 200\n")
        self.assert_untouched_after_run(
            self.repo / "ruff.toml", "check", "--full", "--policy-from", directory
        )

    def test_inventory_leaves_an_edited_protected_path_untouched(self) -> None:
        directory = self.trusted_ruff_directory()
        self.add_file("ruff.toml", "line-length = 200\n")
        self.assert_untouched_after_run(
            self.repo / "ruff.toml", "inventory", "--policy-from", directory
        )

    def test_check_full_leaves_an_ignored_candidate_protected_file_untouched(
        self,
    ) -> None:
        self.write_config(with_protect(BASE_CONFIG, "generated/*.txt"))
        self.add_file(".gitignore", "__pycache__/\ngenerated/\n")
        directory = self.directory_revision()
        path = self.add_file("generated/candidate.txt", "candidate\n")
        self.assert_untouched_after_run(
            path, "check", "--full", "--policy-from", directory
        )

    def test_check_full_runs_an_unchanged_executable_runner_without_touching_it(
        self,
    ) -> None:
        config = BASE_CONFIG.replace(
            'run = ["python3", "-c", "print(1)"]', 'run = ["./runner.py"]'
        )
        self.write_config(with_protect(config, "runner.py"))
        runner = self.add_file("runner.py", "#!/usr/bin/env python3\nprint(1)\n")
        runner.chmod(0o755)
        self.assertEqual(runner.stat().st_mode & 0o777, 0o755)
        directory = self.directory_revision()
        before = self.aged_identity(runner)
        result, document = self.run_json("--policy-from", directory, "--full")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(document["decision"], "accepted")
        self.assert_identity_unchanged(runner, before)

    def test_check_full_creates_no_directory_for_a_trusted_only_protected_path(
        self,
    ) -> None:
        self.write_config(with_protect(BASE_CONFIG, "nested/protected.toml"))
        self.add_file("nested/protected.toml", "value = 1\n")
        directory = self.directory_revision()
        parent = self.repo / "nested"
        shutil.rmtree(parent)
        result = self.run_qg("check", "--full", "--policy-from", directory)
        self.assertIn(result.returncode, (0, 1), output(result))
        self.assertFalse(parent.exists())
        self.assertFalse((parent / "protected.toml").exists())

    def test_check_full_trusted_run_leaves_no_temporary_file(self) -> None:
        directory = self.directory_revision()
        scratch = self.base / "gate-scratch"
        scratch.mkdir()
        result = self.run_qg(
            "check", "--full", "--policy-from", directory,
            env={"TMPDIR": str(scratch)},
        )
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(list(scratch.iterdir()), [])

    def test_inventory_trusted_run_leaves_no_temporary_file(self) -> None:
        directory = self.directory_revision()
        scratch = self.base / "gate-scratch"
        scratch.mkdir()
        result = self.run_qg(
            "inventory", "--policy-from", directory,
            env={"TMPDIR": str(scratch)},
        )
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(list(scratch.iterdir()), [])


class RenamedSuiteTrustTests(TrustCase):
    """An authorized policy alone validates a renamed elisp_tests suite."""

    OLD_SUITE = "tests/suite.el"
    NEW_SUITE = "tests/renamed.el"

    def setUp(self) -> None:
        super().setUp()
        (self.repo / "a.py").unlink()
        self.add_file("src/core.el", MODULE)
        self.add_file(self.OLD_SUITE, SUITE)
        self.write_config(elisp_tests_config())
        self.directory = self.directory_revision()

    def rename_suite(
        self,
        suite: str = NEW_SUITE,
        *,
        add_suite: bool = True,
        keep_old: bool = False,
    ) -> None:
        if add_suite:
            self.add_file(suite, SUITE)
        if not keep_old:
            (self.repo / self.OLD_SUITE).unlink()
        self.write_config(
            elisp_tests_config().replace(
                f'suite = "{self.OLD_SUITE}"', f'suite = "{suite}"'
            )
        )

    def inventory(
        self, *args: str
    ) -> subprocess.CompletedProcess[str]:
        return self.run_qg(
            "inventory", "--policy-from", self.directory, *args
        )

    def assert_suite_refused(
        self, result: subprocess.CompletedProcess[str], suite: str
    ) -> None:
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(result.stdout, "")
        self.assertIn("checks.legacy-tests.lisp.suite", result.stderr)
        self.assertIn(suite, result.stderr)
        self.assertIn("missing", result.stderr)

    def test_authorized_rename_uses_the_candidate_policy(self) -> None:
        self.rename_suite()
        result = self.inventory("--allow-protected", "quality-gate.toml")
        self.assertEqual(result.returncode, 0, output(result))
        prepared = prepare_trust(
            self.repo, self.directory, ["quality-gate.toml"]
        )
        self.addCleanup(prepared.close)
        spec = prepared.config.checks["legacy-tests"].spec
        assert isinstance(spec, elisp_tests.ElispTestsSpec)
        self.assertEqual(
            spec.suite,
            self.NEW_SUITE,
        )
        entry = next(
            item
            for item in prepared.protected
            if item.path == "quality-gate.toml"
        )
        self.assertEqual(entry.status, "authorized")

    def test_unauthorized_rename_refuses_the_trusted_suite(self) -> None:
        self.rename_suite()
        self.assert_suite_refused(self.inventory(), self.OLD_SUITE)

    def test_unchanged_policy_with_a_missing_suite_still_exits_two(self) -> None:
        (self.repo / self.OLD_SUITE).unlink()
        self.assert_suite_refused(self.inventory(), self.OLD_SUITE)

    def test_authorized_policy_naming_a_missing_suite_exits_two(self) -> None:
        self.rename_suite("tests/missing.el", add_suite=False)
        self.assert_suite_refused(
            self.inventory("--allow-protected", "quality-gate.toml"),
            "tests/missing.el",
        )

    def test_authorized_rename_keeps_the_protected_scope(self) -> None:
        self.rename_suite(keep_old=True)
        present = prepare_trust(
            self.repo, self.directory, ["quality-gate.toml"]
        )
        self.addCleanup(present.close)
        (self.repo / self.OLD_SUITE).unlink()
        removed = prepare_trust(
            self.repo, self.directory, ["quality-gate.toml"]
        )
        self.addCleanup(removed.close)
        self.assertEqual(present.protected, removed.protected)

    def arrange_decision_case(
        self,
        *, policy_changed: bool,
        trusted_suite: bool,
        candidate_suite: bool,
    ) -> None:
        self.write_config(
            elisp_tests_config().replace(
                f'suite = "{self.OLD_SUITE}"',
                f'suite = "{self.NEW_SUITE}"',
            )
            if policy_changed
            else elisp_tests_config()
        )
        suites = [(self.OLD_SUITE, trusted_suite)]
        if policy_changed:
            suites.append((self.NEW_SUITE, candidate_suite))
        for path, present in suites:
            if present:
                self.add_file(path, SUITE)
            elif (self.repo / path).exists():
                (self.repo / path).unlink()
        if not policy_changed and (self.repo / self.NEW_SUITE).exists():
            (self.repo / self.NEW_SUITE).unlink()

    def test_policy_decision_covers_the_whole_input_table(self) -> None:
        cases: list[dict[str, object]] = []
        for authorized in (False, True):
            for suite in (False, True):
                cases.append({
                    "policy": "unchanged",
                    "authorized": authorized,
                    "trusted_suite": suite,
                    "candidate_suite": suite,
                    "exit": 0 if suite else 2,
                    "status": "unchanged" if suite else None,
                    "names": None if suite else self.OLD_SUITE,
                })
        for authorized in (False, True):
            for trusted_suite in (False, True):
                for candidate_suite in (False, True):
                    if not authorized:
                        allowed = trusted_suite
                        status = "blocked" if allowed else None
                        names: str | None = (
                            "quality-gate.toml" if allowed else self.OLD_SUITE
                        )
                    else:
                        allowed = candidate_suite
                        status = "authorized" if allowed else None
                        names = None if allowed else self.NEW_SUITE
                    cases.append({
                        "policy": "changed",
                        "authorized": authorized,
                        "trusted_suite": trusted_suite,
                        "candidate_suite": candidate_suite,
                        "exit": (1 if not authorized else 0) if allowed else 2,
                        "status": status,
                        "names": names,
                    })
        self.assertEqual(len(cases), 12)
        for case in cases:
            with self.subTest(
                policy=case["policy"],
                authorized=case["authorized"],
                trusted_suite=case["trusted_suite"],
                candidate_suite=case["candidate_suite"],
            ):
                self.arrange_decision_case(
                    policy_changed=case["policy"] == "changed",
                    trusted_suite=bool(case["trusted_suite"]),
                    candidate_suite=bool(case["candidate_suite"]),
                )
                authorization = (
                    ("--allow-protected", "quality-gate.toml")
                    if case["authorized"] else ()
                )
                result = self.inventory(*authorization)
                self.assertEqual(result.returncode, case["exit"], output(result))
                if case["status"] is not None:
                    prepared = prepare_trust(
                        self.repo,
                        self.directory,
                        ["quality-gate.toml"] if case["authorized"] else [],
                    )
                    self.addCleanup(prepared.close)
                    entry = next(
                        item
                        for item in prepared.protected
                        if item.path == "quality-gate.toml"
                    )
                    self.assertEqual(entry.status, case["status"])
                if case["names"] is not None:
                    self.assertIn(str(case["names"]), result.stderr)


class DirectoryTrustTests(TrustCase):
    def test_loosened_baseline_is_rejected(self) -> None:
        self.write_config(with_clones())
        self.add_file("b.py", "print('b')\n")
        directory = self.directory_revision()
        env = self.clone_env(count=2)
        result, document = self.trust_json(directory, env=env)
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "rejected")
        self.assertEqual(report_value(document, 'trust', 'path'), directory)
        self.assertRegex(report_text(document, 'trust', 'digest'), r"^[0-9a-f]{64}$")
        repeat, repeat_document = self.trust_json(directory, env=env)
        self.assertEqual(
            report_text(repeat_document, 'trust', 'digest'),
            report_text(document, 'trust', 'digest'),
            output(repeat),
        )

    def test_protected_file_is_blocked_or_authorized(self) -> None:
        directory = self.trusted_ruff_directory()
        self.change_ruff()
        result, document = self.trust_json(directory)
        self.assert_blocked(result, document)
        self.assert_authorized_status(directory, "ruff.toml")

    def test_directory_glob_skips_symlinks_inside_the_copy(self) -> None:
        self.write_config(with_protect(BASE_CONFIG, "*.md"))
        revision = self.commit_revision()
        directory = self.trusted_directory(revision)
        outside = self.base / "outside"
        outside.mkdir()
        (outside / "linked.md").write_text("# outside\n", encoding="utf-8")
        (directory / "linked.md").symlink_to(outside / "linked.md")
        (directory / "linked").symlink_to(outside, target_is_directory=True)
        self.add_file("README.md", "# changed\n")
        result, document = self.trust_json(str(directory))
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "blocked")
        self.assertEqual(
            self.protected(document, "README.md")["status"], "blocked"
        )

    def test_directory_ignores_replaced_objects_in_the_candidate_store(self) -> None:
        revision = self.commit_revision()
        directory = self.trusted_directory(revision)
        failing = BASE_CONFIG.replace(
            'run = ["python3", "-c", "print(1)"]',
            'run = ["python3", "-c", "import sys; sys.exit(1)"]',
        )
        oid = self.git(
            "rev-parse", f"{revision}:quality-gate.toml"
        ).stdout.strip()
        self.forge(oid, "blob", failing.encode("utf-8"))
        result, document = self.trust_json(str(directory))
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(document["decision"], "accepted")
        self.assertEqual(self.check_by_id(document, "smoke")["outcome"], "pass")

    def test_inventory_reads_the_directory(self) -> None:
        revision = self.commit_revision()
        directory = self.trusted_directory(revision)
        result = self.run_qg(
            "inventory", "--list", "python", "--policy-from", str(directory)
        )
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn("a.py", result.stdout.splitlines())

    def test_directory_inside_candidate_is_refused(self) -> None:
        inside = self.repo / "trusted"
        inside.mkdir()
        (inside / "quality-gate.toml").write_text(
            BASE_CONFIG, encoding="utf-8"
        )
        result = self.run_qg("check", "--policy-from", str(inside))
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn(str(inside), result.stderr)
        self.assertIn("candidate root", result.stderr)

    def test_missing_directory_is_refused(self) -> None:
        missing = self.base / "missing-trusted"
        result = self.run_qg("check", "--policy-from", str(missing))
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn(str(missing), result.stderr)
        self.assertIn("expected an existing directory", result.stderr)

    def test_relative_policy_from_is_refused(self) -> None:
        result = self.run_qg("check", "--policy-from", "trusted")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("trusted", result.stderr)
        self.assertIn("absolute trusted directory", result.stderr)

    def test_head_as_policy_from_is_refused(self) -> None:
        result = self.run_qg("check", "--policy-from", "HEAD")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("HEAD", result.stderr)
        self.assertIn("absolute trusted directory", result.stderr)

    def test_commit_id_as_policy_from_is_refused(self) -> None:
        revision = self.commit_revision()
        result = self.run_qg("check", "--policy-from", revision)
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn(revision, result.stderr)
        self.assertIn("absolute trusted directory", result.stderr)

    def test_removed_option_is_unknown(self) -> None:
        option = "--changed" + "-from"
        result = self.run_qg("check", option, "HEAD")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn(option, result.stderr)

    def test_symlink_inside_directory_is_not_followed(self) -> None:
        revision = self.commit_revision()
        directory = self.trusted_directory(revision)
        target = self.base / "outside-policy.toml"
        target.write_text(BASE_CONFIG, encoding="utf-8")
        (directory / "quality-gate.toml").unlink()
        (directory / "quality-gate.toml").symlink_to(target)
        result = self.run_qg("check", "--policy-from", str(directory))
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("quality-gate.toml", result.stderr)
        self.assertIn("missing", result.stderr)


class IdentityDecisionTests(unittest.TestCase):
    def test_trust_identity_comparison_detects_only_changed_gate_and_tool_files(self) -> None:
        before: TrustIdentity = {
            "tools": {"ruff": {"payload_sha256": "old"}},
            "gate": {"files": {"qg.py": "old", "unchanged.py": "same"}},
        }
        after: TrustIdentity = {
            "tools": {"ruff": {"payload_sha256": "new"}},
            "gate": {"files": {"qg.py": "new", "unchanged.py": "same"}},
        }
        self.assertEqual(trust._identity_problems(before, before), [])
        self.assertEqual(
            trust._identity_problems(before, after),
            ["tool payload ruff changed during the run", "gate file qg.py changed during the run"],
        )



class PreparationCleanupTests(TrustCase):
    def test_failed_preparation_removes_its_temporary_directories(self) -> None:
        """Require explicit directory cleanup while the traceback still holds the failed call's locals."""
        revision = self.directory_revision()
        scratch = self.base / "scratch-tmp"
        scratch.mkdir()
        self.addCleanup(setattr, tempfile, "tempdir", tempfile.tempdir)
        tempfile.tempdir = str(scratch)
        with mock.patch.object(trust, "_prepare_source", side_effect=RuntimeError("injected")):
            try:
                prepare_trust(self.repo, revision, [])
            except RuntimeError:
                remaining = sorted(path.name for path in scratch.iterdir())
            else:
                self.fail("preparation did not fail")
        self.assertEqual(remaining, [])


class PreparationRaceTests(TrustCase):
    def assert_preparation_refuses_changed_bytes(
        self, directory: str, path: str, allowed: list[str], *, detail: str | None = None,
    ) -> None:
        target = self.repo / path
        original = target.read_bytes()
        read_candidate = trust._candidate_bytes

        def change_after_read(root: Path, relative: str) -> bytes | None:
            raw = read_candidate(root, relative)
            if relative == path and raw == original:
                target.write_bytes(original + b"\n# Changed after the protected read\n")
            return raw

        with mock.patch.object(trust, "_candidate_bytes", side_effect=change_after_read):
            with self.assertRaises(UsageError) as caught:
                prepare_trust(self.repo, directory, allowed)
        self.assertEqual(
            str(caught.exception), detail or f"{path}: protected input changed during preparation",
        )

    def test_authorized_policy_changed_during_preparation_is_refused(self) -> None:
        lock = "tools.lock.toml"
        raw_lock = (GATE / lock).read_bytes()
        self.add_file(lock, raw_lock)
        directory = self.directory_revision()
        self.write_config(BASE_CONFIG + "\n# Reviewed replacement\n")
        self.assert_preparation_refuses_changed_bytes(directory, "quality-gate.toml", ["quality-gate.toml"])
        self.check_lock_replacement(directory)

    def check_lock_replacement(self, directory: str) -> None:
        path = "tools.lock.toml"
        raw = (self.repo / path).read_bytes()
        self.add_file(path, raw + b"\n# Reviewed lock\n")
        self.assert_preparation_refuses_changed_bytes(
            directory, path, [path],
            detail=f"protected input {path} changed during the run",
        )


class IdentityTrustTests(TrustCase):
    def test_trusted_run_hashes_no_unresolved_tool_payload(self) -> None:
        self.install_fake_jscpd()
        revision = self.directory_revision()
        with (
            mock.patch.object(tools, "tool_payload_digest", wraps=tools.tool_payload_digest) as digest,
            mock.patch.object(trust, "tool_payload_digest", digest, create=True),
        ):
            result, document = self.trust_json(revision, "--full")
        self.assertEqual(result.returncode, 0, output(result))
        digest.assert_not_called()
        for snapshot in ("identity_before", "identity_after"):
            self.assertEqual(report_object(document, "trust", snapshot, "tools"), {})

    def test_trusted_identity_lists_exactly_the_resolved_tools(self) -> None:
        self.write_config(with_clones())
        env = self.install_fake_jscpd()
        tool = tools.load_tools(self.gate / "tools.lock.toml")["jscpd"]
        result, document = self.trust_json(self.directory_revision(), "--full", env=env)
        self.assertEqual(result.returncode, 0, output(result))
        expected = {"jscpd": {"version": tool.version, "payload_sha256": tool.payload_sha256}}
        for snapshot in ("identity_before", "identity_after"):
            self.assertEqual(report_object(document, "trust", snapshot, "tools"), expected)



    def check_gate_identity(self) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        revision = self.directory_revision()
        with mock.patch.object(self, "fixture_runner", return_value=self.gate / "qg.py"):
            result = self.run_qg_process("check", "--json", "--policy-from", revision)
        return result, self.parse_json(result)

    def gate_identity_with_files(
        self, paths: tuple[str, ...], content: bytes
    ) -> dict[str, object]:
        for relative in paths:
            path = self.gate / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        result, document = self.check_gate_identity()
        self.assertEqual(result.returncode, 0, output(result))
        return report_object(document, "trust")

    def test_gate_new_extension_files_appear_in_identity_with_digests(self) -> None:
        content = b"echo helper\n"
        paths = (
            "quality_gate/helpers/helper.sh",
            "quality_gate/helpers/data",
            "quality_gate/helpers/.settings",
            "quality_gate/helpers/__pycache__",
        )
        identity = self.gate_identity_with_files(paths, content)
        for snapshot in ("identity_before", "identity_after"):
            files = report_object(identity, snapshot, 'gate', 'files')
            for relative in paths:
                with self.subTest(snapshot=snapshot, path=relative):
                    self.assertIn(relative, files)
                    self.assertEqual(files[relative], hashlib.sha256(content).hexdigest())

    def test_gate_identity_excludes_bytecode_cache_directories(self) -> None:
        before = trust._gate_identity(self.gate)
        identity = self.gate_identity_with_files((
            "quality_gate/__pycache__/cached.pyc",
            "quality_gate/elisp/__pycache__/nested/cached.py",
            "quality_gate/elisp/__pycache__/helper.sh",
        ), b"interpreter cache\n")
        for snapshot in ("identity_before", "identity_after"):
            with self.subTest(snapshot=snapshot):
                self.assertEqual(report_value(identity, snapshot, 'gate'), before)

    def test_gate_elisp_helper_changed_during_check_is_an_identity_error(self) -> None:
        helper = self.gate / "quality_gate/elisp/qg-elisp-child.el"
        writer = ("import pathlib; "
                  f"p = pathlib.Path({str(helper)!r}); "
                  "p.write_text(p.read_text() + '\\n;; changed\\n'); print(1)")
        self.write_config(BASE_CONFIG.replace(
            'run = ["python3", "-c", "print(1)"]',
            f'run = [{json.dumps(sys.executable)}, "-c", {json.dumps(writer)}]',
        ))
        result, document = self.check_gate_identity()
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(document["decision"], "error")
        self.assertIn("gate file quality_gate/elisp/qg-elisp-child.el", report_text(document, "error"))
        before = report_object(document, 'trust', 'identity_before', 'gate', 'files')
        after = report_object(document, 'trust', 'identity_after', 'gate', 'files')
        self.assertNotEqual(before["quality_gate/elisp/qg-elisp-child.el"],
                            after["quality_gate/elisp/qg-elisp-child.el"])

    def test_temporary_lock_rewrite_cannot_change_tool_pins(self) -> None:
        self.add_file(
            "tools.lock.toml", (self.gate / "tools.lock.toml").read_bytes()
        )
        modify = (
            "import pathlib, tempfile; "
            "path = next(pathlib.Path(tempfile.gettempdir()).glob('qg-merge-*/rev-tools.lock.toml')); "
            "path.with_suffix('.saved').write_bytes(path.read_bytes()); "
            "path.write_text(path.read_text().replace('[ruff]', '[untrusted]')); "
            "print(1)"
        )
        restore = (
            "import pathlib, tempfile; "
            "path = next(pathlib.Path(tempfile.gettempdir()).glob('qg-merge-*/rev-tools.lock.toml')); "
            "path.write_bytes(path.with_suffix('.saved').read_bytes())"
        )
        config = BASE_CONFIG.replace(
            'run = ["python3", "-c", "print(1)"]',
            f'run = [{json.dumps(sys.executable)}, "-c", {json.dumps(modify)}]',
        )
        config += (
            '\n[checks.tool]\nadapter = "command"\n'
            'enforcement = "enforced"\nrun = ["{tool:ruff}", "--version"]\n'
            '\n[checks.restore]\nadapter = "command"\n'
            'enforcement = "enforced"\n'
            f'run = [{json.dumps(sys.executable)}, "-c", {json.dumps(restore)}]\n'
        )
        self.write_config(config)
        revision = self.directory_revision()
        result, document = self.trust_json(revision, env=self.attack_env())
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(self.check_by_id(document, "tool")["outcome"], "pass")
        self.assertEqual(
            report_value(document, 'trust', 'identity_before'),
            report_value(document, 'trust', 'identity_after'),
        )

    def test_effective_tool_lock_changed_during_the_run_is_error(self) -> None:
        self.add_file(
            "tools.lock.toml", (self.gate / "tools.lock.toml").read_bytes()
        )
        writer = (
            "import pathlib, tempfile; "
            "paths = list(pathlib.Path(tempfile.gettempdir()).glob('qg-merge-*/rev-tools.lock.toml')); "
            "assert paths; "
            "paths[0].write_text(paths[0].read_text() + '\\n# changed\\n'); "
            "print(1)"
        )
        self.write_config(
            BASE_CONFIG.replace(
                'run = ["python3", "-c", "print(1)"]',
                f'run = [{json.dumps(sys.executable)}, "-c", {json.dumps(writer)}]',
            )
        )
        revision = self.directory_revision()
        result, document = self.trust_json(revision, env=self.attack_env())
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(document["decision"], "error")
        self.assertIn("effective input tool lock", report_text(document, "error"))
        self.assertIn("tools.lock.toml", report_text(document, "error"))
        before = report_object(document, 'trust', 'identity_before', 'effective_inputs')
        after = report_object(document, 'trust', 'identity_after', 'effective_inputs')
        self.assertNotEqual(
            before["tool lock tools.lock.toml"], after["tool lock tools.lock.toml"]
        )

    def test_protected_file_changed_during_the_run_is_error(self) -> None:
        writer = (
            "import pathlib; "
            "pathlib.Path('ruff.toml').write_text('line-length = 200\\n'); "
            "print(1)"
        )
        self.write_config(
            with_protect(BASE_CONFIG, "ruff.toml").replace(
                'run = ["python3", "-c", "print(1)"]',
                f'run = [{json.dumps(sys.executable)}, "-c", '
                f'{json.dumps(writer)}]',
            )
        )
        self.add_file("ruff.toml", "line-length = 100\n")
        revision = self.directory_revision()
        result, document = self.trust_json(revision)
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(document["decision"], "error")
        self.assertIn("ruff.toml", report_text(document, "error"))
        self.assertIn("changed during the run", report_text(document, "error"))
        trust = report_object(document, "trust")
        self.assertNotEqual(
            report_value(trust, 'identity_before', 'protected', 'ruff.toml', 'candidate_sha256'),
            report_value(trust, 'identity_after', 'protected', 'ruff.toml', 'candidate_sha256'),
        )

    def test_protected_file_created_during_the_run_is_error(self) -> None:
        writer = (
            "import pathlib; "
            "pathlib.Path('generated').mkdir(); "
            "pathlib.Path('generated/new.txt').write_text('x\\n'); "
            "print(1)"
        )
        self.add_file(".gitignore", "__pycache__/\ngenerated/\n")
        self.write_config(
            with_protect(BASE_CONFIG, "generated/*.txt").replace(
                'run = ["python3", "-c", "print(1)"]',
                f'run = [{json.dumps(sys.executable)}, "-c", '
                f'{json.dumps(writer)}]',
            )
        )
        revision = self.directory_revision()
        result, document = self.trust_json(revision)
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(document["decision"], "error")
        self.assertIn("generated/new.txt", report_text(document, "error"))
        trust = report_object(document, "trust")
        self.assertNotIn(
            "generated/new.txt", report_object(trust, 'identity_before', 'protected')
        )
        self.assertIn(
            "generated/new.txt", report_object(trust, 'identity_after', 'protected')
        )

    def test_gate_inside_candidate_is_refused(self) -> None:
        revision = self.directory_revision()
        inside = self.repo / "gatecopy"
        shutil.copytree(self.gate, inside)
        result = subprocess.run(
            [
                sys.executable,
                "-I",
                str(inside / "qg.py"),
                "--repo",
                str(self.repo),
                "check",
                "--policy-from",
                revision,
            ],
            cwd=str(self.repo),
            env=self.env(),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn(str(inside), result.stderr)
        self.assertIn(str(self.repo), result.stderr)

    def test_trust_object_records_identity(self) -> None:
        revision = self.directory_revision()
        result, document = self.trust_json(revision)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(document["schema"], 4)
        trust = report_object(document, "trust")
        self.assertEqual(trust["path"], revision)
        self.assertNotIn("policy_from", trust)
        paths = {item["path"] for item in report_rows(trust, "protected")}
        self.assertIn("quality-gate.toml", paths)
        self.assertIn("tools.lock.toml", paths)
        for item in report_rows(trust, "protected"):
            self.assertTrue(
                {"path", "rev_sha256", "candidate_sha256", "status"}
                <= set(item)
            )
        self.assertEqual(
            trust["identity_before"], trust["identity_after"]
        )
        self.assertEqual(
            report_value(trust, 'identity_before', 'revision'), revision
        )
        self.assertIn("tools", report_object(trust, "identity_before"))
        self.assertIn("gate", report_object(trust, "identity_before"))

    def test_candidate_tools_lock_change_is_blocked(self) -> None:
        lock = (self.gate / "tools.lock.toml").read_text(encoding="utf-8")
        self.add_file("tools.lock.toml", lock)
        revision = self.directory_revision()
        changed = lock.replace(
            "b44982df629d97a4c8fc703ff27f73437e1bc1e683fb11862b56d486e6857ff8",
            "0" * 64,
        )
        self.assertNotEqual(lock, changed)
        self.add_file("tools.lock.toml", changed)
        result, document = self.trust_json(revision)
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "blocked")
        entry = self.protected(document, "tools.lock.toml")
        self.assertEqual(entry["status"], "blocked")
        self.assertIn(
            "check: blocked: protected input changed without "
            "--allow-protected: tools.lock.toml",
            result.stderr,
        )
        self.assert_authorized_status(revision, "tools.lock.toml")

    def test_allow_protected_without_policy_from_exits_two(self) -> None:
        result = self.run_qg("check", "--allow-protected", "ruff.toml")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("--policy-from", result.stderr)


class GitInvocationTests(TrustCase):
    def test_configured_fsmonitor_never_runs(self) -> None:
        revision = self.directory_revision()
        marker = self.base / "fsmonitor-ran"
        program = self.base / "fsmonitor.sh"
        program.write_text(
            "#!/bin/sh\n"
            f"printf ran >> {json.dumps(str(marker))}\n",
            encoding="utf-8",
        )
        program.chmod(0o755)
        self.git("config", "core.fsmonitor", str(program))
        result, _document = self.trust_json(revision)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertFalse(marker.exists(), "configured fsmonitor ran")
        result = self.run_qg("check")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertFalse(marker.exists(), "configured fsmonitor ran")


class RepositoryPolicyTests(TrustCase):
    def repository_config(self) -> str:
        real = load_config(GATE)
        self.assertEqual(real.checks["lint"].adapter, "lint")
        config = BASE_CONFIG.replace('checks = ["smoke"]', 'checks = ["smoke", "lint"]')
        config += '\n[checks.lint]\nadapter = "lint"\nenforcement = "enforced"\n'
        return with_protect(config, *real.protect_paths)

    def test_candidate_ruff_configuration_is_refused(self) -> None:
        real = load_config(GATE)
        self.assertIn("ruff.toml", real.protect_paths)
        ruff_config = (GATE / "ruff.toml").read_text(encoding="utf-8")
        self.add_file("ruff.toml", ruff_config)
        self.add_file("a.py", '"""Trigger the unused-import lint rule."""\nimport os\n')
        self.write_config(self.repository_config())
        revision = self.directory_revision()
        self.add_file("ruff.toml", ruff_config.replace('[lint]\n', '[lint]\nignore = ["F401"]\n', 1))
        result, document = self.trust_json(
            revision, env=self.default_tool_env()
        )
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "blocked")
        self.assertEqual(
            self.protected(document, "ruff.toml")["status"], "blocked"
        )
        self.assertEqual(
            self.check_by_id(document, "lint")["outcome"],
            "pass",
            json.dumps(self.check_by_id(document, "lint"), indent=2),
        )



class TrustedPartialRunTests(TrustCase):
    def two_check_config(self) -> str:
        return BASE_CONFIG.replace(
            'checks = ["smoke"]', 'checks = ["smoke", "extra"]'
        ) + (
            '\n[checks.extra]\n'
            'adapter = "command"\n'
            'enforcement = "enforced"\n'
            'run = ["python3", "-c", "raise SystemExit(1)"]\n'
        )

    def test_trusted_only_run_is_partial_and_uses_the_trusted_policy(self) -> None:
        self.write_config(self.two_check_config())
        revision = self.directory_revision()
        trusted_sha = hashlib.sha256(
            (Path(revision) / "quality-gate.toml").read_bytes()
        ).hexdigest()

        result, document = self.trust_json(revision, "--only", "smoke")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(document["schema"], 4)
        self.assertEqual(document["decision"], "partial")
        self.assertEqual(document["scope"], "partial")
        self.assertEqual(document["selected"], ["smoke"])
        self.assertEqual(document["policy_sha256"], trusted_sha)
        self.assertEqual(report_value(document, "trust", "path"), revision)
        self.assertEqual(
            [row["id"] for row in report_rows(document, "checks")],
            ["inventory", "hygiene", "smoke"],
        )

    def test_trusted_only_run_ignores_a_candidate_policy_that_drops_the_check(self) -> None:
        self.write_config(self.two_check_config())
        revision = self.directory_revision()
        trusted_sha = hashlib.sha256(
            (Path(revision) / "quality-gate.toml").read_bytes()
        ).hexdigest()
        self.write_config(BASE_CONFIG)

        result, document = self.trust_json(revision, "--only", "extra")
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["schema"], 4)
        self.assertEqual(document["decision"], "blocked")
        self.assertEqual(document["scope"], "partial")
        self.assertEqual(document["selected"], ["extra"])
        self.assertEqual(document["policy_sha256"], trusted_sha)
        self.assertEqual(self.protected(document, "quality-gate.toml")["status"], "blocked")
        self.assertEqual(self.check_by_id(document, "extra")["outcome"], "fail")



class ChangedSourceCharsTrustTests(TrustCase):
    def setUp(self) -> None:
        super().setUp()
        config = _add_check_to_class(BASE_CONFIG, "python", "chars")
        config += (
            "\n[checks.chars]\n"
            'adapter = "source_chars"\n'
            'enforcement = "enforced"\n'
            'scope = "changed"\n'
            'base = "HEAD"\n'
        )
        self.write_config(config)
        self.add_file("escaped.py", b"value = 1\x1b\n")
        self.add_file("plain.py", "value = 2\n")
        self.directory = self.directory_revision()

    def run_chars(self) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        return self.trust_json(self.directory, "--full")

    def assert_only_finding(
        self,
        result: subprocess.CompletedProcess[str],
        document: dict[str, object],
        subject: str,
    ) -> None:
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "rejected")
        check = self.check_by_id(document, "chars")
        self.assertEqual(check["outcome"], "fail")
        self.assertEqual(
            [row["subject"] for row in report_rows(check, "findings")],
            [subject],
        )

    def test_a_clean_candidate_has_no_changed_file(self) -> None:
        result, document = self.run_chars()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(document["decision"], "accepted")
        self.assertEqual(self.check_by_id(document, "chars")["outcome"], "pass")

    def test_an_unstaged_escape_is_the_only_changed_file(self) -> None:
        self.add_file("plain.py", b"value = 2\x1b\n")
        result, document = self.run_chars()
        self.assert_only_finding(result, document, "plain.py:U+001B")

    def test_a_staged_new_file_is_the_only_changed_file(self) -> None:
        self.add_file("staged.py", b"value = 3\x1b\n")
        self.git("add", "staged.py")
        result, document = self.run_chars()
        self.assert_only_finding(result, document, "staged.py:U+001B")


class CandidateHeaderTrustTests(TrustCase):
    def test_a_committed_protect_change_keeps_the_candidate_header(self) -> None:
        self.write_config(with_protect(BASE_CONFIG, "ruff.toml"))
        self.add_file("ruff.toml", "line-length = 100\n")
        revision = self.directory_revision()
        self.add_file("ruff.toml", "line-length = 200\n")
        self.commit_all("Change the protected Ruff configuration")
        result, document = self.trust_json(revision, "--full")
        self.assertNotEqual(result.returncode, 2, output(result))
        self.assertEqual(document["repository"], self.repo.name)
        self.assertFalse(document["dirty"])


class RefusedProtectedPathTrustTests(TrustCase):
    def setUp(self) -> None:
        super().setUp()
        self.write_config(with_protect(BASE_CONFIG, "ruff.toml"))
        self.add_file("ruff.toml", "line-length = 100\n")
        self.directory = self.directory_revision()

    def run_check(self) -> subprocess.CompletedProcess[str]:
        return self.run_qg("check", "--policy-from", self.directory)

    def assert_refused_in_candidate(
        self, result: subprocess.CompletedProcess[str]
    ) -> None:
        self.assertEqual(result.returncode, 2, output(result))
        candidate = self.repo.resolve() / "ruff.toml"
        self.assertIn(str(candidate), result.stderr)

    def test_a_fifo_protected_path_is_refused_without_waiting(self) -> None:
        (self.repo / "ruff.toml").unlink()
        os.mkfifo(self.repo / "ruff.toml")
        started = time.monotonic()
        result = self.run_check()
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 5)
        self.assert_refused_in_candidate(result)

    def test_a_symlink_protected_path_is_refused_in_the_candidate(self) -> None:
        outside = self.base / "outside-ruff.toml"
        outside.write_text("line-length = 200\n", encoding="utf-8")
        (self.repo / "ruff.toml").unlink()
        (self.repo / "ruff.toml").symlink_to(outside)
        result = self.run_check()
        self.assert_refused_in_candidate(result)


class SpecialFileTrustTests(TrustCase):
    def setUp(self) -> None:
        super().setUp()
        self.write_config(
            BASE_CONFIG
            + '\n[[rule]]\npattern = "special"\nclass = "doc"\n'
            'reason = "a special file"\n'
        )
        self.add_file("special", "regular\n")
        self.directory = self.directory_revision()

    def assert_inventory_names_type(self, kind: str) -> None:
        result = self.run_qg("inventory", "--policy-from", self.directory)
        self.assertEqual(result.returncode, 1, output(result))
        self.assertIn(f"special: unsupported file type {kind}", output(result))

    def test_a_fifo_keeps_its_type_under_a_trusted_inventory(self) -> None:
        (self.repo / "special").unlink()
        os.mkfifo(self.repo / "special")
        self.assert_inventory_names_type("FIFO")

    def test_a_socket_keeps_its_type_under_a_trusted_inventory(self) -> None:
        (self.repo / "special").unlink()
        os.mknod(self.repo / "special", stat.S_IFSOCK | 0o600)
        self.assert_inventory_names_type("socket")


class CandidateTreeTrustTests(TrustCase):
    def assert_trusted_full_accepted(
        self, directory: str, check_identifier: str
    ) -> dict[str, object]:
        result, document = self.trust_json(directory, "--full")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(document["decision"], "accepted")
        self.assertEqual(self.check_by_id(document, check_identifier)["outcome"], "pass")
        return document

    def test_check_sees_candidate_tree_under_candidate_name_and_permissions(self) -> None:
        record_path = self.base / "candidate-record.txt"
        recording_lines = [
            "import hashlib, json, os, stat",
            "from pathlib import Path",
            "root = Path.cwd()",
            "rows = []",
            "for current, dirnames, filenames in os.walk(root):",
            "    if Path(current) == root:",
            "        dirnames[:] = [name for name in dirnames if name != '.git']",
            "    for name in dirnames + filenames:",
            "        path = Path(current) / name",
            "        relative = path.relative_to(root).as_posix()",
            "        mode = path.lstat().st_mode",
            "        bits = oct(stat.S_IMODE(mode))",
            "        if stat.S_ISLNK(mode):",
            "            rows.append([relative, 'symlink', bits, None, os.readlink(path)])",
            "        elif stat.S_ISDIR(mode):",
            "            rows.append([relative, 'directory', bits, None, None])",
            "        elif stat.S_ISREG(mode):",
            "            digest = hashlib.sha256(path.read_bytes()).hexdigest()",
            "            rows.append([relative, 'file', bits, digest, None])",
            "        else:",
            "            rows.append([relative, 'other', bits, None, None])",
            "rows.sort(key=lambda row: row[0])",
            "record = root.name + '\\n' + ''.join(json.dumps(row) + '\\n' for row in rows)",
            f"Path({str(record_path)!r}).write_text(record, encoding='utf-8')",
            "print(1)",
        ]
        recording_code = "\n".join(recording_lines) + "\n"
        executable = self.add_file(
            "executable.py", "#!/usr/bin/env python3\nprint('executable')\n"
        )
        executable.chmod(0o755)
        self.add_file("locked/inside.py", "value = 1\n")
        (self.repo / "locked").chmod(0o700)
        self.add_file(".gitignore", "__pycache__/\nignored/\n")
        held = self.add_file("ignored/held.txt", "held\n")
        held.chmod(0o600)
        (self.repo / "ignored" / "empty").mkdir()
        (self.repo / "ignored" / "linked-file.txt").symlink_to("held.txt")
        (self.repo / "ignored" / "linked-directory").symlink_to("../locked")
        (self.repo / "ignored" / "dangling").symlink_to("missing-target")
        self.add_file("ruff.toml", "line-length = 100\n")
        config = BASE_CONFIG.replace(
            'run = ["python3", "-c", "print(1)"]',
            f'run = [{json.dumps(sys.executable)}, "-c", {json.dumps(recording_code)}]',
        )
        self.write_config(with_protect(config, "ruff.toml"))
        directory = Path(self.directory_revision())
        trusted_modes = {
            path: stat.S_IMODE(path.lstat().st_mode)
            for path in [directory, *directory.rglob("*")]
        }
        for path, mode in trusted_modes.items():
            path.chmod(mode & ~0o222)

        def restore_trusted_modes() -> None:
            for path, mode in trusted_modes.items():
                path.chmod(mode)

        self.addCleanup(restore_trusted_modes)
        before_run = subprocess.run(
            [sys.executable, "-I", "-c", recording_code],
            cwd=self.repo,
            env=self.env(),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        self.assertEqual(before_run.returncode, 0, output(before_run))
        recorded_before = record_path.read_text(encoding="utf-8")
        self.assertEqual(recorded_before.splitlines()[0], self.repo.name)
        for expected_row in (
            '["executable.py", "file", "0o755"',
            '["locked", "directory", "0o700"',
            '["ignored/held.txt", "file", "0o600"',
            '["ignored/linked-file.txt", "symlink", "0o777", null, "held.txt"]',
            '["ignored/linked-directory", "symlink", "0o777", null, "../locked"]',
            '["ignored/dangling", "symlink", "0o777", null, "missing-target"]',
            '["ignored/empty", "directory"',
            '["ruff.toml", "file"',
            '["quality-gate.toml", "file"',
        ):
            self.assertIn(expected_row, recorded_before)
        document = self.assert_trusted_full_accepted(str(directory), "smoke")
        self.assertEqual(self.check_by_id(document, "inventory")["outcome"], "pass")
        self.assertEqual(record_path.read_text(encoding="utf-8"), recorded_before)

    def test_root_folder_interface_is_found_by_candidate_name(self) -> None:
        (self.repo / "a.py").rename(self.repo / "fixture.py")
        root_module = self.repo.name
        self.add_file(f"{root_module}.py", "value = 1\n")
        self.add_file("pkg/x.py", f"import {root_module}\n")
        policy = BASE_CONFIG.replace(
            'checks = ["smoke"]', 'checks = ["smoke", "module-graph"]'
        ) + (
            '\n[checks.module-graph]\nadapter = "module_graph"\n'
            'classes = ["python"]\nenforcement = "enforced"\n'
        )
        self.write_config(policy)
        directory = self.directory_revision()
        self.assert_trusted_full_accepted(directory, "module-graph")

    def test_symlink_to_directory_under_protected_glob_is_refused(self) -> None:
        self.add_file("real/held.py", "print('held')\n")
        self.write_config(with_protect(BASE_CONFIG, "generated/*"))
        directory = self.directory_revision()
        (self.repo / "generated").mkdir()
        (self.repo / "generated" / "sub").symlink_to("../real")
        result = self.run_qg("check", "--full", "--policy-from", directory)
        self.assertEqual(result.returncode, 2, output(result))
        refused = self.repo.resolve() / "generated" / "sub"
        self.assertIn(str(refused), result.stderr)
        self.assertIn("got a symlink", result.stderr)

    def test_directory_symlink_created_under_protected_glob_is_an_error(self) -> None:
        self.add_file("real/held.py", "print('held')\n")
        writer = (
            "import pathlib; "
            "pathlib.Path('generated').mkdir(); "
            "pathlib.Path('generated/sub').symlink_to('../real'); "
            "print(1)"
        )
        config = with_protect(BASE_CONFIG, "generated/*").replace(
            'run = ["python3", "-c", "print(1)"]',
            f'run = [{json.dumps(sys.executable)}, "-c", {json.dumps(writer)}]',
        )
        self.write_config(config)
        directory = self.directory_revision()
        result, document = self.trust_json(directory, "--full")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(document["decision"], "error")
        self.assertIn(
            "protected input generated/sub changed during the run",
            report_text(document, "error"),
        )

    def test_protected_path_under_a_regular_file_parent_is_accepted(self) -> None:
        self.write_config(with_protect(BASE_CONFIG, "settings.toml/ruff.toml"))
        self.add_file("settings.toml", "value = 1\n")
        directory = self.directory_revision()
        self.assert_trusted_full_accepted(directory, "smoke")


if __name__ == "__main__":
    unittest.main()
