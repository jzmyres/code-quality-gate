"""Tests for the fixture's in-process gate command."""
from __future__ import annotations

import re
import signal
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

from support import BASE_CONFIG, GATE, FixtureCase, output

sys.path.insert(0, str(GATE))
from quality_gate import cli, tools

__all__ = ()


class InProcessRunQGTests(FixtureCase):
    def capture_state(self) -> tuple[object, ...]:
        return (
            Path.cwd(),
            sys.stdout,
            sys.stderr,
            tools.default_lock_path,
            signal.getsignal(signal.SIGALRM),
        )

    def assert_state_restored(self, before: tuple[object, ...]) -> None:
        self.assertEqual(Path.cwd(), before[0])
        self.assertIs(sys.stdout, before[1])
        self.assertIs(sys.stderr, before[2])
        self.assertIs(tools.default_lock_path, before[3])
        self.assertIs(signal.getsignal(signal.SIGALRM), before[4])

    def test_a_call_restores_the_process_state_it_changes(self) -> None:
        self.fixture_gate()
        before = self.capture_state()
        result = self.run_qg("check")
        self.assertEqual(result.returncode, 0, output(result))
        self.assert_state_restored(before)

    def test_an_unexpected_exception_restores_the_state_and_fails(self) -> None:
        self.fixture_gate()
        before = self.capture_state()
        with mock.patch.object(
            cli, "main", side_effect=RuntimeError("injected failure")
        ):
            result = self.run_qg("check")
        self.assertEqual(result.returncode, 1)
        self.assertIn("RuntimeError: injected failure", result.stderr)
        self.assert_state_restored(before)

    def test_in_process_and_process_runs_agree(self) -> None:
        """Compare in-process execution with a plain process.

        Normalize check timings and the subprocess's startup workers line.
        When the gate measures itself, covrun.py lies
        inside the measured source. Using the coverage wrapper for this
        comparison would add an already-imported warning on stderr.
        """
        self.add_file("bad.py", 'PATH = "/home/user/data"\n')
        failing = BASE_CONFIG + (
            '\n[checks.lint]\nadapter = "path_scope"\n'
        )
        elapsed = re.compile(r", \d+\.\d+s\)")

        def comparable(result: subprocess.CompletedProcess[str]) -> tuple[int, str, str]:
            return (
                result.returncode,
                elapsed.sub(", Ns)", result.stdout),
                elapsed.sub(", Ns)", re.sub(r"(?m)^workers: .*\n", "", result.stderr)),
            )

        for name, text, status in (("passing", BASE_CONFIG, 0), ("failing", failing, 1)):
            with self.subTest(check=name):
                self.write_config(text)
                in_process = self.run_qg("check")
                with mock.patch.object(self, "python_prefix", return_value=[sys.executable, "-I"]):
                    process = self.run_qg_process("check")
                self.assertEqual(in_process.returncode, status, output(in_process))
                self.assertTrue(process.stderr.startswith("workers: "), output(process))
                self.assertEqual(comparable(in_process), comparable(process))


class SampleRepositoryTests(FixtureCase):
    def test_commit_refuses_a_tracked_file_holding_the_checkout_path(self) -> None:
        path = "notes.md"
        self.add_file(path, f"{GATE}\n")
        with self.assertRaises(AssertionError) as raised:
            self.commit_all()
        message = str(raised.exception)
        self.assertIn(path, message)
        self.assertIn(str(GATE), message)

    def test_gate_delta_sample_repository_tracks_no_checkout_path(self) -> None:
        import support_gate_delta

        self.write_config(support_gate_delta.CONFIG)
        self.commit_all()
        checkout = str(GATE).encode()
        for relative in self.git("ls-files", "-z").stdout.split("\0"):
            if relative:
                self.assertNotIn(checkout, (self.repo / relative).read_bytes(), relative)


if __name__ == "__main__":
    unittest.main()
