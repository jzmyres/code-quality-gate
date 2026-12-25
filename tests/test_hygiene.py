"""Tests for the hygiene command."""
from __future__ import annotations

import contextlib
import io
import stat
import unittest
from unittest import mock

from support import BASE_CONFIG, FixtureCase, output
from quality_gate import files, runner
from quality_gate.adapters import load_config
from quality_gate.files import _HygieneResult
from quality_gate.policy import Config, GateError, UsageError

__all__ = ()


class HygieneTests(FixtureCase):
    def result(self) -> _HygieneResult:
        from quality_gate.adapters import load_config

        return files.Inventory(self.repo, load_config(self.repo)).hygiene()

    def refused(self) -> None:
        result = self.run_qg("hygiene")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("invalid choice: 'hygiene'", result.stderr)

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
                result = self.run_qg("standard")
                self.assertEqual(result.returncode, 2, output(result))
                self.assertIn(field, result.stderr)
                self.refused()

    def test_clean_repository_passes(self) -> None:
        result = self.result()
        self.assertEqual(result.messages, [])
        self.assertIn("hygiene: 4 files within 10485760 bytes", result.summary)
        self.refused()

    def test_tracked_file_matching_ignore_rules_fails(self) -> None:
        self.add_file(".gitignore", "secret.log\n")
        self.add_file("secret.log", "secret\n")
        self.git("add", "-f", "secret.log")
        result = self.result()
        text = "\n".join(result.messages)
        self.assertIn("tracked file matches ignore rules", text)
        self.assertIn("secret.log", text)
        self.refused()

    def test_untracked_ignored_file_does_not_fail(self) -> None:
        self.add_file(".gitignore", "secret.log\n")
        self.add_file("secret.log", "secret\n")
        result = self.result()
        self.assertEqual(result.messages, [])
        self.assertIn("hygiene: 4 files within 10485760 bytes", result.summary)
        self.refused()

    def test_file_exceeding_max_bytes_fails(self) -> None:
        self.write_config(
            BASE_CONFIG + "\n[hygiene]\nmax_bytes = 5000\n"
        )
        self.add_file("big.txt", "x" * 5001)
        result = self.result()
        text = "\n".join(result.messages)
        self.assertIn("big.txt", text)
        self.assertIn("5001 bytes exceeds max_bytes 5000", text)
        self.refused()

    def test_a_fifo_is_rejected(self) -> None:
        self.track_fifo()
        result = self.result()
        text = "\n".join(result.messages)
        self.assertIn("pipe", text)
        self.assertIn("unsupported file type FIFO", text)
        self.refused()

    def test_a_deletion_is_not_measured(self) -> None:
        for staged in (False, True):
            with self.subTest(staged=staged):
                self.add_file("gone.md", "# gone\n")
                self.git("add", "gone.md")
                (self.repo / "gone.md").unlink()
                if staged:
                    self.git("add", "-u", "gone.md")
                result = self.result()
                text = "\n".join(result.messages)
                self.assertNotIn("gone.md", text)
                self.assertIn("hygiene: 4 files within 10485760 bytes", result.summary)
                self.refused()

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
        result = self.result()
        self.assertEqual(result.messages, [])
        self.refused()

    def test_ignored_enumeration_failure_fails_hygiene(self) -> None:
        env = self.fake_git_failing_ls_files()
        self.assert_enumeration_failure(
            env, "hygiene:", "ignored-file enumeration failed", "simulated enumeration failure",
        )
        self.refused()

    def test_file_enumeration_failure_fails_hygiene(self) -> None:
        env = self.fake_git_failing_file_enumeration()
        self.assert_enumeration_failure(
            env, "hygiene:", "file enumeration failed", "simulated file enumeration failure",
        )
        self.refused()

    def test_default_max_bytes_is_used(self) -> None:
        result = self.result()
        self.assertEqual(result.messages, [])
        self.assertIn("10485760", result.summary)
        self.refused()

    def test_unusable_git_discovery_refuses_the_repository(self) -> None:
        cases = (
            (runner.RunResult(("git",), "error", None, error="unavailable"), "cannot run git: unavailable"),
            (runner.RunResult(("git",), "budget", None), "got git budget"),
            (runner.RunResult(("git",), "completed", 128), "got git rev-parse failed"),
        )
        for outcome, message in cases:
            with self.subTest(execution=outcome.execution):
                with mock.patch.object(files, "run", return_value=outcome):
                    with self.assertRaisesRegex(UsageError, message):
                        files.Repository.resolve(str(self.repo))
        self.refused()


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
        failure = GateError("enumeration failed")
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
