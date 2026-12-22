"""Tests for the hygiene command."""
from __future__ import annotations

import contextlib
import importlib
import io
import stat
import sys
import unittest
from unittest import mock

from support import BASE_CONFIG, GATE, FixtureCase, output
from quality_gate.adapters import load_config
from quality_gate.policy import Config

__all__ = ()

sys.path.insert(0, str(GATE))
files = importlib.import_module("quality_gate.files")
runner = importlib.import_module("quality_gate.runner")


class HygieneTests(FixtureCase):
    def test_invalid_hygiene_paths_are_refused(self) -> None:
        for config, field in (
            (
                '[[hygiene.publication_trees]]\npattern = "reports/*"\nreason = "Published reports"\n',
                "hygiene.publication_trees: unknown key",
            ),
            ('[hygiene]\nforbidden_paths = ["/absolute/*"]\n', "hygiene.forbidden_paths[0]"),
        ):
            with self.subTest(field=field):
                self.write_config(BASE_CONFIG + config)
                result = self.run_qg("hygiene")
                self.assertEqual(result.returncode, 2, output(result))
                self.assertIn(field, result.stderr)

    def test_clean_repository_passes(self) -> None:
        result = self.run_qg("hygiene")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn("hygiene: 4 files within 10485760 bytes", result.stdout)

    def test_tracked_file_matching_ignore_rules_fails(self) -> None:
        self.add_file(".gitignore", "secret.log\n")
        self.add_file("secret.log", "secret\n")
        self.git("add", "-f", "secret.log")
        result = self.run_qg("hygiene")
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        self.assertIn("tracked file matches ignore rules", text)
        self.assertIn("secret.log", text)

    def test_untracked_ignored_file_does_not_fail(self) -> None:
        self.add_file(".gitignore", "secret.log\n")
        self.add_file("secret.log", "secret\n")
        result = self.run_qg("hygiene")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn("hygiene: 4 files within 10485760 bytes", result.stdout)

    def test_file_exceeding_max_bytes_fails(self) -> None:
        self.write_config(
            BASE_CONFIG + "\n[hygiene]\nmax_bytes = 5000\n"
        )
        self.add_file("big.txt", "x" * 5001)
        result = self.run_qg("hygiene")
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        self.assertIn("big.txt", text)
        self.assertIn("5001 bytes exceeds max_bytes 5000", text)

    def test_a_fifo_is_rejected(self) -> None:
        self.track_fifo()
        result = self.run_qg("hygiene")
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        self.assertIn("pipe", text)
        self.assertIn("unsupported file type FIFO", text)

    def test_a_deletion_is_not_measured(self) -> None:
        for staged in (False, True):
            with self.subTest(staged=staged):
                self.add_file("gone.md", "# gone\n")
                self.git("add", "gone.md")
                (self.repo / "gone.md").unlink()
                if staged:
                    self.git("add", "-u", "gone.md")
                result = self.run_qg("hygiene")
                text = output(result)
                self.assertEqual(result.returncode, 0, text)
                self.assertNotIn("gone.md", text)
                self.assertIn(
                    "hygiene: 4 files within 10485760 bytes", result.stdout
                )

    def test_a_missing_worktree_entry_fails_size_measurement(self) -> None:
        violations = files._size_violations(
            self.repo, [files._GitFile("missing.txt", None)], 10485760
        )
        self.assertEqual(len(violations), 1)
        self.assertIn("hygiene/unreadable-file: missing.txt: cannot measure size", str(violations[0]))

    def test_symlink_size_is_not_followed(self) -> None:
        self.write_config(
            BASE_CONFIG + "\n[hygiene]\nmax_bytes = 5000\n"
        )
        target = self.base / "big-outside"
        target.write_text("x" * 6000, encoding="utf-8")
        (self.repo / "link.txt").symlink_to(target)
        result = self.run_qg("hygiene")
        self.assertEqual(result.returncode, 0, output(result))


    def test_ignored_enumeration_failure_fails_hygiene(self) -> None:
        env = self.fake_git_failing_ls_files()
        result = self.run_qg("hygiene", env=env)
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        self.assertIn("hygiene:", text)
        self.assertIn("ignored-file enumeration failed", text)
        self.assertIn("simulated enumeration failure", text)

    def test_file_enumeration_failure_fails_hygiene(self) -> None:
        env = self.fake_git_failing_file_enumeration()
        result = self.run_qg("hygiene", env=env)
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        self.assertIn("hygiene:", text)
        self.assertIn("file enumeration failed", text)
        self.assertIn("simulated file enumeration failure", text)

    def test_default_max_bytes_is_used(self) -> None:
        result = self.run_qg("hygiene")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn("10485760", result.stdout)

    def test_unusable_git_discovery_refuses_the_repository(self) -> None:
        cases = (
            (runner.RunResult(("git",), "error", None, error="unavailable"), "cannot run git: unavailable"),
            (runner.RunResult(("git",), "budget", None), "got git budget"),
            (runner.RunResult(("git",), "completed", 128), "got git rev-parse failed"),
        )
        for outcome, message in cases:
            with self.subTest(execution=outcome.execution):
                with mock.patch.object(files, "run", return_value=outcome):
                    with self.assertRaisesRegex(files.UsageError, message):
                        files.Repository.resolve(str(self.repo))


class CommandHygieneTests(FixtureCase):
    def show(self, config: Config) -> tuple[bool, str, str]:
        """Show the hygiene of the repository, with what it prints on each stream."""
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            passed = files.Inventory(self.repo, config).hygiene().show()
        return passed, stdout.getvalue(), stderr.getvalue()

    def test_command_hygiene_prints_summary_and_reports_violations_or_errors(self) -> None:
        config = load_config(self.repo)
        summary = "hygiene: 4 files within 10485760 bytes\n"
        self.assertEqual(self.show(config), (True, summary, ""))
        self.add_file(".gitignore", "secret.log\n")
        self.add_file("secret.log", "secret\n")
        self.git("add", "-f", "secret.log")
        passed, stdout, stderr = self.show(config)
        self.assertEqual((passed, stdout), (False, ""))
        self.assertIn("tracked file matches ignore rules: secret.log", stderr)
        failure = files.GateError("enumeration failed")
        with mock.patch.object(files.Repository, "records", side_effect=failure):
            passed, stdout, stderr = self.show(config)
        self.assertEqual((passed, stdout), (False, ""))
        self.assertIn("hygiene: enumeration failed", stderr)


class FileTypeTests(unittest.TestCase):
    def test_type_names_cover_regular_symlink_and_special_files(self) -> None:
        self.assertIsNone(files.type_name(stat.S_IFREG))
        self.assertIsNone(files.type_name(stat.S_IFLNK))
        self.assertEqual(files.type_name(stat.S_IFIFO), "FIFO")
        self.assertEqual(files.type_name(stat.S_IFSOCK), "socket")
        self.assertEqual(files.type_name(stat.S_IFCHR), "character device")
        self.assertEqual(files.type_name(stat.S_IFBLK), "block device")


if __name__ == "__main__":
    unittest.main()
