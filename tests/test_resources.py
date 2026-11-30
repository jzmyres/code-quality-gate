"""Exercise resource attribution against real Linux process trees."""

import errno
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from quality_gate import resources
from quality_gate.resources import Sampler


_ALLOCATE = "memory = bytearray(64 * 1024**2); time.sleep(0.6)"


class ResourceTests(unittest.TestCase):
    def test_boundary_requires_a_positive_integer_worker_pid(self):
        for value in ("123", True, 0, -1):
            with self.subTest(value=value):
                with self.assertRaises(ValueError) as raised:
                    resources.boundary(value, 1.0, 2.0)
                self.assertIn(f"worker_pid: expected a positive int, got {value!r}", str(raised.exception))

    def test_boundary_requires_a_finite_nonnegative_start(self):
        for value in ("1.0", None, -1.0, float("inf"), float("nan")):
            with self.subTest(value=value):
                with self.assertRaises(ValueError) as raised:
                    resources.boundary(123, value, 2.0)
                self.assertIn(
                    f"started_at: expected a finite time >= 0, got {value!r}", str(raised.exception),
                )

    def test_boundary_requires_a_finite_end_at_or_after_the_start(self):
        for value in ("2.0", None, 0.5, float("inf"), float("nan")):
            with self.subTest(value=value):
                with self.assertRaises(ValueError) as raised:
                    resources.boundary(123, 1.0, value)
                self.assertIn(
                    f"ended_at: expected a finite time >= started_at (1.0), got {value!r}",
                    str(raised.exception),
                )

    def test_boundary_accepts_equal_start_and_end(self):
        interval = resources.boundary(123, 0, 0)
        self.assertEqual(interval, resources.Boundary(123, 0.0, 0.0))
        self.assertIs(type(interval.started_at), float)
        self.assertIs(type(interval.ended_at), float)

    def test_run_and_test_measure_a_real_allocation(self):
        with Sampler() as sampler:
            started = time.time()
            with subprocess.Popen(
                [sys.executable, "-S", "-c", "import time; " + _ALLOCATE], start_new_session=True,
            ) as worker:
                self.assertEqual(worker.wait(), 0)
            ended = time.time()

        run = sampler.summary({worker.pid})
        for metric in ("peak_pss_mib", "peak_rss_mib"):
            self.assertIsNotNone(run[metric], run["memory_reason"])
            self.assertAlmostEqual(run[metric], 64, delta=64 * 0.2)
        self.assertEqual(run["processes_at_peak_pss"], 1)
        test = sampler.test_memory(worker.pid, started, ended)
        self.assertGreaterEqual(test["samples"], 4)
        self.assertAlmostEqual(test["peak_rss_mib"], 64, delta=64 * 0.2)

    def test_worker_includes_memory_of_grandchild(self):
        program = (
            "import subprocess, sys; subprocess.run("
            f"[sys.executable, '-S', '-c', {'import time; ' + _ALLOCATE!r}], check=True)"
        )
        with Sampler() as sampler:
            started = time.time()
            with subprocess.Popen([sys.executable, "-S", "-c", program], start_new_session=True) as worker:
                self.assertEqual(worker.wait(), 0)
            ended = time.time()

        run = sampler.summary({worker.pid})
        self.assertEqual(run["processes_at_peak_rss"], 2, run["memory_reason"])
        self.assertAlmostEqual(run["workers"][0]["peak_rss_mib"], 72, delta=72 * 0.2)
        test = sampler.test_memory(worker.pid, started, ended)
        self.assertAlmostEqual(test["peak_rss_mib"], run["peak_rss_mib"], delta=1)

    def test_unreadable_proc_reports_the_reason_without_a_memory_value(self):
        with tempfile.TemporaryDirectory() as directory:
            with Sampler(Path(directory)) as sampler:
                pass

        run = sampler.summary({123})
        self.assertIsNone(run["peak_pss_mib"])
        self.assertIsNone(run["peak_rss_mib"])
        self.assertIsNone(run["processes_at_peak_rss"])
        self.assertIn("/children", run["memory_reason"])
        self.assertEqual(run["workers"], [{
            "worker_pid": 123, "peak_rss_mib": None, "memory_reason": run["memory_reason"],
        }])
        self.assertEqual(sampler.test_memory(123, 1, 2), {
            "peak_rss_mib": None, "samples": 0, "memory_reason": run["memory_reason"],
        })

    def test_sub_interval_test_has_no_imputed_memory(self):
        self.assertEqual(Sampler().test_memory(123, 1, 1.05), {
            "peak_rss_mib": None, "samples": 0,
            "memory_reason": "test shorter than one sample interval with no sample",
        })

    def test_missing_sample_reasons_distinguish_unavailable_and_unsampled_boundaries(self):
        self.assertEqual(resources._missing_test_sample(None, 2), "test boundary unavailable")
        self.assertEqual(resources._missing_test_sample(1, 2), "no worker sample in the test interval")

    def test_interval_includes_both_boundaries_and_only_the_selected_worker(self):
        sampler = Sampler()
        sampler._samples[123] = [(0.9, 900), (1, 500), (1.5, 600), (2, 700), (2.1, 800)]
        sampler._samples[456] = [(1.5, 1000)]
        self.assertEqual(sampler._interval_rss(123, 1, 2), [500, 600, 700])
        self.assertEqual(sampler._interval_rss(123, 1, None), [])

    def test_live_roots_require_a_session_leader_with_the_original_pid_and_birth(self):
        sampler = Sampler()
        process = resources._Process
        parent = os.getpid()
        initial = {100: process(parent, 100, 1), 101: process(parent, 100, 2)}
        self.assertEqual(sampler._live_roots(initial, {100, 101}), {100})
        later = {100: process(parent, 100, 3), 102: process(101, 102, 4)}
        self.assertEqual(sampler._live_roots(later, {102}), set())

    def test_adopted_processes_belong_to_the_live_group_or_were_seen_with_the_same_birth(self):
        sampler = Sampler()
        sampler._known = {101: 2, 103: 3}
        process = resources._Process
        parent = os.getpid()
        processes = {
            100: process(parent, 100, 1), 101: process(parent, 101, 2),
            102: process(parent, 100, 3), 103: process(parent, 103, 4),
            104: process(101, 100, 5),
        }
        self.assertEqual(sampler._adopted(processes, {100}), {100, 101, 102})

    def test_identify_workers_requires_the_worker_argument_and_a_suite_parent(self):
        with tempfile.TemporaryDirectory() as directory:
            sampler = Sampler(Path(directory))
            sampler.worker_argument = b"--worker"
            processes = {}
            for pid, parent, argument in ((101, 100, b"--worker"), (102, 100, b"--workers"),
                                           (103, 101, b"--worker")):
                path = sampler.proc / str(pid)
                path.mkdir()
                (path / "cmdline").write_bytes(b"python\0" + argument + b"\0")
                processes[pid] = resources._Process(parent, 100, pid)
            sampler._identify_workers(processes, list(processes), {100})
            self.assertEqual(sampler.direct_workers, {101})

    def test_read_memory_omits_processes_that_disappeared_after_the_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            sampler = Sampler(Path(directory))
            path = sampler.proc / "100"
            path.mkdir()
            (path / "smaps_rollup").write_text("Pss: 64 kB\n", encoding="utf-8")
            (path / "status").write_text("VmRSS: 128 kB\n", encoding="utf-8")
            processes = {pid: resources._Process(1, 100, pid) for pid in (100, 101)}
            self.assertEqual(sampler._read_memory(processes, [100, 101]), {100: (64, 128)})

    def test_exited_process_can_lose_its_address_space_before_its_stat_file(self):
        with mock.patch.object(resources, "_kib", side_effect=ProcessLookupError(errno.ESRCH, "exited")):
            self.assertIsNone(resources._memory(Path("/proc/123"), mock.Mock()))

    def test_unreadable_smaps_withholds_rss_as_well_as_pss(self):
        read_kib = resources._kib

        def denied(path, field):
            if path.name == "smaps_rollup":
                raise PermissionError(f"{path}: permission denied")
            return read_kib(path, field)

        with mock.patch.object(resources, "_kib", side_effect=denied), Sampler() as sampler:
            start = time.time()
            with subprocess.Popen(
                [sys.executable, "-S", "-c", "import time; time.sleep(0.35)"], start_new_session=True,
            ) as worker:
                self.assertEqual(worker.wait(), 0)
            end = time.time()

        run = sampler.summary({worker.pid})
        self.assertIn(f"{worker.pid}/smaps_rollup: permission denied", run["memory_reason"])
        self.assertIsNone(run["peak_pss_mib"])
        self.assertIsNone(run["peak_rss_mib"])
        self.assertIsNone(run["workers"][0]["peak_rss_mib"])
        self.assertEqual(sampler.test_memory(worker.pid, start, end), {
            "peak_rss_mib": None, "samples": 0, "memory_reason": run["memory_reason"],
        })
