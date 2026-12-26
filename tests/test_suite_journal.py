"""Read the shared suite journal with supplied test event data."""
from __future__ import annotations

import importlib
import importlib.util
import json
import tempfile
import types
import unittest
from pathlib import Path

__all__ = ()


class SuiteJournalTests(unittest.TestCase):
    def reader(self) -> types.ModuleType:
        spec = importlib.util.find_spec("quality_gate.suite_journal")
        self.assertIsNotNone(spec, "suite journal reader module is missing")
        return importlib.import_module("quality_gate.suite_journal")

    def test_running_tests_keep_their_names_durations_and_split_files(self) -> None:
        module = self.reader()
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / "worker-0.jsonl").write_text(
                "\n".join(
                    json.dumps(frame)
                    for frame in (
                        ["started", "finished", 9.0],
                        ["ended", "finished", 9.5],
                        ["started", "busy", 10.0],
                    )
                ) + "\n",
                encoding="utf-8",
            )
            (directory / "worker-1.jsonl").write_text(
                json.dumps(["started", "waiting", 12.0]) + "\n",
                encoding="utf-8",
            )
            try:
                view = module.read(directory, 15.0)
            except (AttributeError, NotImplementedError) as error:
                self.fail(f"suite journal reader is unavailable: {error}")
        self.assertEqual(
            [(item.id, item.duration_seconds) for item in view.running],
            [("busy", 5.0), ("waiting", 3.0)],
        )
        self.assertEqual(
            view.rows(),
            [
                {"id": "busy", "duration_seconds": 5.0},
                {"id": "waiting", "duration_seconds": 3.0},
            ],
        )
        reason = view.reason()
        self.assertIn("busy for 5.000 seconds", reason)
        self.assertIn("waiting for 3.000 seconds", reason)
        self.assertNotIn("finished", reason)

    def test_missing_starts_and_unsupported_runners_are_reported_without_guessing(self) -> None:
        module = self.reader()
        with tempfile.TemporaryDirectory() as temporary:
            ended_only = Path(temporary) / "journal.jsonl"
            ended_only.write_text(json.dumps(["ended", "guessed", 14.0]) + "\n", encoding="utf-8")
            try:
                started = module.read(Path(temporary), 15.0)
                no_starts = module.read(ended_only, 15.0)
                unsupported = module.read(None, 15.0)
            except (AttributeError, NotImplementedError) as error:
                self.fail(f"suite journal reader is unavailable: {error}")
        self.assertTrue(started.reported)
        self.assertEqual(started.running, ())
        self.assertIn("no running test reported", started.reason())
        self.assertTrue(no_starts.reported)
        self.assertEqual(no_starts.running, ())
        self.assertIn("no running test reported", no_starts.reason())
        self.assertFalse(unsupported.reported)
        self.assertIn("does not report which test is running", unsupported.reason())
        self.assertNotIn("guessed", no_starts.reason())

    def test_malformed_and_incomplete_journal_frames_do_not_name_tests(self) -> None:
        module = self.reader()
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            incomplete = directory / "incomplete.jsonl"
            incomplete.write_text(
                json.dumps(["started", "busy", 1.0]) + "\n" + '["started","partial"',
                encoding="utf-8",
            )
            malformed = directory / "malformed.jsonl"
            malformed.write_text(json.dumps(["unexpected", "guessed", 2.0]) + "\n",
                                 encoding="utf-8")
            invalid_time = directory / "invalid-time.jsonl"
            invalid_time.write_text(json.dumps(["started", "guessed", "soon"]) + "\n",
                                    encoding="utf-8")
            empty_name = directory / "empty-name.jsonl"
            empty_name.write_text(json.dumps(["started", "", 2.0]) + "\n", encoding="utf-8")
            try:
                running = module.read(incomplete, 4.0)
                bad_event = module.read(malformed, 4.0)
                bad_time = module.read(invalid_time, 4.0)
                unnamed = module.read(empty_name, 4.0)
                missing = module.read(directory / "missing", 4.0)
            except (AttributeError, NotImplementedError) as error:
                self.fail(f"suite journal reader is unavailable: {error}")
        self.assertEqual(
            [(item.id, item.duration_seconds) for item in running.running], [("busy", 3.0)],
        )
        self.assertTrue(bad_event.reported)
        self.assertEqual(bad_event.running, ())
        self.assertIn("journal unavailable", bad_event.reason())
        self.assertNotIn("guessed", bad_event.reason())
        self.assertTrue(bad_time.reported)
        self.assertEqual(bad_time.running, ())
        self.assertIn("journal unavailable", bad_time.reason())
        self.assertTrue(unnamed.reported)
        self.assertEqual(unnamed.running, ())
        self.assertIn("journal unavailable", unnamed.reason())
        self.assertFalse(missing.running)
        self.assertEqual(missing.reason(), "no running test reported by the runner")

    def test_every_test_name_a_runner_writes_is_read_back(self) -> None:
        module = self.reader()
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / "raw.jsonl").write_text(
                '["started", "line\u2028break", 1.0]\n', encoding="utf-8",
            )
            try:
                raw = module.read(directory, 4.0)
            except (AttributeError, NotImplementedError) as error:
                self.fail(f"suite journal reader is unavailable: {error}")
            self.assertEqual([item.id for item in raw.running], ["line\u2028break"])
            with module.Journal(directory / "written.jsonl") as journal:
                journal.started("lone\udc80surrogate")
            view = module.read(directory, 4.0)
        self.assertEqual([item.id for item in view.running], ["line\u2028break", "lone\udc80surrogate"])

    def test_worker_plan_keeps_the_journal_directory_and_refuses_other_values(self) -> None:
        shards = importlib.import_module("quality_gate.test_shards")
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "plan.json"
            ids = ["case.one"]
            blocks = [[0]]
            path.write_text(
                json.dumps({"ids": ids, "blocks": blocks, "journal": "/tmp/journal"}),
                encoding="utf-8",
            )
            self.assertEqual(
                shards._read_worker_plan(path),
                {"ids": ids, "blocks": blocks, "journal": "/tmp/journal"},
            )
            path.write_text(
                json.dumps({"ids": ids, "blocks": blocks, "journal": 42}),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "expected a journal path string"):
                shards._read_worker_plan(path)
