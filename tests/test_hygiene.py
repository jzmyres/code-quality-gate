"""Tests for the hygiene command."""
from __future__ import annotations

import contextlib
import importlib
import io
import os
import stat
import sys
import unittest
from unittest import mock

from support import BASE_CONFIG, GATE, FixtureCase, output
from quality_gate.adapters import load_config

__all__ = ()

sys.path.insert(0, str(GATE))
files = importlib.import_module("quality_gate.files")
runner = importlib.import_module("quality_gate.runner")

PUBLICATION = """
[[hygiene.publication_trees]]
pattern = "reports/[ab]/*"
reason = "Reviewed reports are explicitly published from a local output tree"
"""


class PublicationTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        self.add_file(".gitignore", "/reports/\n")
        self.write_config(BASE_CONFIG + PUBLICATION)

    def publish(self, path: str) -> None:
        self.add_file(path, "fixture\n")
        self.git("add", "-f", path)

    def test_reviewed_report_is_admitted_but_stays_git_ignored(self) -> None:
        path = "reports/a/deep/summary.md"
        self.publish(path)
        self.assertEqual(self.git("check-ignore", "--no-index", path).stdout.strip(), path)
        self.assertEqual(self.git("check-ignore", "reports/a/new.md").stdout.strip(), "reports/a/new.md")
        result = self.run_qg("hygiene")
        self.assertEqual(result.returncode, 0, output(result))

    def test_unlisted_tracked_ignored_file_still_fails(self) -> None:
        self.publish("reports/a/summary.md")
        self.publish("reports/abc/summary.md")
        result = self.run_qg("hygiene")
        self.assertEqual(result.returncode, 1, output(result))
        self.assertIn("tracked file matches ignore rules: reports/abc/summary.md", result.stderr)
        self.assertNotIn("reports/a/summary.md", result.stderr)

    def test_artifacts_and_oversize_are_rejected_inside_publication(self) -> None:
        self.write_config(BASE_CONFIG + '''
[hygiene]
forbidden_paths = ["*.pt", "*.ckpt", "*/artifact/*", "*/training.jsonl", "*.log"]
''' + PUBLICATION)
        artifacts = (
            "reports/a/checkpoint.ckpt", "reports/a/weights.pt",
            "reports/a/artifact/manifest.json", "reports/a/training.jsonl",
            "reports/a/worker.log",
        )
        for path in artifacts:
            self.publish(path)
        self.add_file("ordinary/worker.log", "fixture\n")
        path = "reports/b/oversized.md"
        with self.add_file(path, "").open("wb") as stream:
            stream.truncate(10_485_761)
        self.git("add", "-f", path)
        result = self.run_qg("hygiene")
        self.assertEqual(result.returncode, 1, output(result))
        for path in artifacts:
            self.assertIn(f"forbidden artifact path: {path}", result.stderr)
        self.assertIn("forbidden artifact path: ordinary/worker.log", result.stderr)
        self.assertIn("reports/b/oversized.md: 10485761 bytes exceeds max_bytes 10485760", result.stderr)

    def test_invalid_publication_policy_is_refused(self) -> None:
        for config, field in (
            ('[hygiene]\npublication_trees = "reports/*"\n', "hygiene.publication_trees"),
            (PUBLICATION.split("reason =", 1)[0], ".reason"),
            (PUBLICATION.replace("reports/[ab]/*", "../reports/*"), ".pattern"),
            (PUBLICATION + PUBLICATION, "duplicate"),
            ('[hygiene]\nforbidden_paths = ["/absolute/*"]\n', "hygiene.forbidden_paths[0]"),
        ):
            with self.subTest(field=field):
                self.write_config(BASE_CONFIG + "\n" + config)
                result = self.run_qg("hygiene")
                self.assertEqual(result.returncode, 2, output(result))
                self.assertIn(field, result.stderr)


class HygieneTests(FixtureCase):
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
            BASE_CONFIG.replace(
                "[classes.python]",
                "[hygiene]\nmax_bytes = 5000\n\n[classes.python]",
            )
        )
        self.add_file("big.txt", "x" * 5001)
        result = self.run_qg("hygiene")
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        self.assertIn("big.txt", text)
        self.assertIn("5001 bytes exceeds max_bytes 5000", text)

    def test_a_fifo_is_rejected(self) -> None:
        self.add_file("pipe", "regular\n")
        self.git("add", "pipe")
        (self.repo / "pipe").unlink()
        os.mkfifo(self.repo / "pipe")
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
            BASE_CONFIG.replace(
                "[classes.python]",
                "[hygiene]\nmax_bytes = 5000\n\n[classes.python]",
            )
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
                        files.resolve_repo(str(self.repo))


class CommandHygieneTests(FixtureCase):
    def test_command_hygiene_prints_summary_and_reports_violations_or_errors(self) -> None:
        config = load_config(self.repo)
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status = files.command_hygiene(self.repo, config)
        self.assertEqual(status, 0)
        self.assertEqual(stderr.getvalue(), "")
        self.assertIn("hygiene: 4 files within 10485760 bytes", stdout.getvalue())
        self.add_file(".gitignore", "secret.log\n")
        self.add_file("secret.log", "secret\n")
        self.git("add", "-f", "secret.log")
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status = files.command_hygiene(self.repo, config)
        self.assertEqual(status, 1)
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("tracked file matches ignore rules: secret.log", stderr.getvalue())
        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            mock.patch.object(
                files, "_ignored_tracked_files", side_effect=files.GateError("enumeration failed"),
            ),
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
        ):
            status = files.command_hygiene(self.repo, config)
        self.assertEqual(status, 1)
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("hygiene: enumeration failed", stderr.getvalue())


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
