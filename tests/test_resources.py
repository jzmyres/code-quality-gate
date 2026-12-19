"""Exercise resource attribution against real Linux process trees."""

import errno
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from support import report_field
from pathlib import Path
from unittest import mock

from quality_gate import resources
from quality_gate.resources import Sampler

__all__ = ()


_ALLOCATION_MIB = 64
_ALLOCATE = f"""\
import sys
baseline = bytearray(int(sys.argv[1]) * 1024**2)
print("baseline", flush=True)
sys.stdin.readline()
memory = bytearray({_ALLOCATION_MIB} * 1024**2)
print("allocated", flush=True)
sys.stdin.readline()
"""


class ResourceTests(unittest.TestCase):
    def test_boundary_requires_a_positive_integer_worker_pid(self) -> None:
        for value in ("123", True, 0, -1):
            with self.subTest(value=value):
                with self.assertRaises(ValueError) as raised:
                    resources.boundary(value, 1.0, 2.0)
                self.assertIn(f"worker_pid: expected a positive int, got {value!r}", str(raised.exception))

    def test_boundary_requires_a_finite_nonnegative_start(self) -> None:
        for value in ("1.0", None, -1.0, float("inf"), float("nan")):
            with self.subTest(value=value):
                with self.assertRaises(ValueError) as raised:
                    resources.boundary(123, value, 2.0)
                self.assertIn(
                    f"started_at: expected a finite time >= 0, got {value!r}", str(raised.exception),
                )

    def test_boundary_requires_a_finite_end_at_or_after_the_start(self) -> None:
        for value in ("2.0", None, 0.5, float("inf"), float("nan")):
            with self.subTest(value=value):
                with self.assertRaises(ValueError) as raised:
                    resources.boundary(123, 1.0, value)
                self.assertIn(
                    f"ended_at: expected a finite time >= started_at (1.0), got {value!r}",
                    str(raised.exception),
                )

    def test_boundary_accepts_equal_start_and_end(self) -> None:
        interval = resources.boundary(123, 0, 0)
        self.assertEqual(interval, resources.Boundary(123, 0.0, 0.0))
        self.assertIs(type(interval.started_at), float)
        self.assertIs(type(interval.ended_at), float)

    def test_sample_attributes_one_snapshot_to_the_suite_and_its_worker(self) -> None:
        launcher_pid = os.getpid()
        root_pid, worker_pid, exited_pid = range(launcher_pid + 1, launcher_pid + 4)
        with tempfile.TemporaryDirectory() as directory:
            sampler = Sampler(Path(directory))
            sampler.worker_argument = b"--worker"
            sampler._previous = set()
            worker = sampler.proc / str(worker_pid)
            worker.mkdir()
            (worker / "cmdline").write_bytes(b"python\0--worker\0")
            processes = {
                root_pid: resources._Process(launcher_pid, root_pid, 1),
                worker_pid: resources._Process(root_pid, root_pid, 2),
                exited_pid: resources._Process(root_pid, root_pid, 3),
            }
            memory = {root_pid: (512, 1024), worker_pid: (1024, 2048)}
            with (
                mock.patch.object(sampler, "_children", return_value={root_pid}),
                mock.patch.object(resources, "_processes", return_value=processes),
                mock.patch.object(sampler, "_read_memory", return_value=memory),
                mock.patch.object(resources.time, "time", return_value=2.0),
            ):
                sampler._sample()

        self.assertEqual(sampler.direct_workers, {worker_pid})
        run = sampler.summary()
        self.assertEqual((run["peak_pss_mib"], run["peak_rss_mib"]), (1.5, 3.0))
        self.assertEqual(sampler.test_memory(worker_pid, 1.0, 2.0), {
            "peak_rss_mib": 2.0, "samples": 1, "memory_reason": None,
        })

    def test_worker_reports_peak_rss_or_the_reason_memory_is_unavailable(self) -> None:
        sampler = Sampler()
        sampler._samples[101] = [(1.0, 3072), (2.0, 2048)]
        self.assertEqual(sampler._worker(101), {
            "worker_pid": 101, "peak_rss_mib": 3.0, "memory_reason": None,
        })
        self.assertEqual(sampler._worker(102), {
            "worker_pid": 102, "peak_rss_mib": None, "memory_reason": "no worker sample",
        })
        sampler.error = "sampling failed"
        self.assertEqual(sampler._worker(101), {
            "worker_pid": 101, "peak_rss_mib": None, "memory_reason": sampler.error,
        })

    def test_memory_text_gives_the_peak_or_the_reason_it_is_missing(self) -> None:
        sampler = Sampler()
        self.assertEqual(
            resources.memory_text(sampler.summary()),
            "peak memory not measured (no live suite process was sampled)",
        )
        sampler._peak_pss = (3 * 1024, 2)
        self.assertEqual(resources.memory_text(sampler.summary()), "peak 3 MiB PSS, 2 processes")

    def _sample_phase(self, sampler: Sampler, pid: int) -> resources._TestMemory:
        started = time.time()
        test = sampler.test_memory(pid, started, time.time())
        while test["samples"] < 4 and sampler.error is None:
            thread = sampler._thread
            if thread is None or not thread.is_alive():
                break
            time.sleep(resources.INTERVAL_SECONDS)
            test = sampler.test_memory(pid, started, time.time())
        self.assertGreaterEqual(test["samples"], 4, test["memory_reason"])
        return test

    def _assert_allocation(self, baseline: float, peak: float) -> None:
        self.assertAlmostEqual(peak - baseline, _ALLOCATION_MIB, delta=_ALLOCATION_MIB * 0.2)

    def _measure_allocation(self, *, processes: int, baseline_mib: int = 0) -> None:
        command = [sys.executable, "-S", "-c", _ALLOCATE, str(baseline_mib)]
        if processes == 2:
            command = [
                sys.executable, "-S", "-c", f"import subprocess; subprocess.run({command!r}, check=True)",
            ]
        sampler = Sampler()
        sample = sampler._sample
        ready = threading.Event()

        def sample_ready_tree() -> None:
            if ready.is_set():
                sample()

        with (
            mock.patch.object(sampler, "_sample", new=sample_ready_tree),
            sampler,
            subprocess.Popen(
                command, start_new_session=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
            ) as worker,
        ):
            assert worker.stdin is not None and worker.stdout is not None
            with worker.stdin:
                self.assertEqual(worker.stdout.readline(), "baseline\n")
                ready.set()
                baseline_test = self._sample_phase(sampler, worker.pid)
                baseline = sampler.summary({worker.pid})
                worker.stdin.write("\n")
                worker.stdin.flush()
                self.assertEqual(worker.stdout.readline(), "allocated\n")
                allocated_test = self._sample_phase(sampler, worker.pid)
                allocated = sampler.summary({worker.pid})
            self.assertEqual(worker.wait(), 0)

        for phase in (baseline, allocated):
            self.assertEqual(phase["processes_at_peak_rss"], processes, phase["memory_reason"])
            self.assertEqual(phase["processes_at_peak_pss"], processes, phase["memory_reason"])
        for metric in ("peak_pss_mib", "peak_rss_mib"):
            self._assert_allocation(
                report_field(baseline, float, metric), report_field(allocated, float, metric),
            )
        self._assert_allocation(
            report_field(baseline["workers"][0], float, "peak_rss_mib"),
            report_field(allocated["workers"][0], float, "peak_rss_mib"),
        )
        self._assert_allocation(
            report_field(baseline_test, float, "peak_rss_mib"),
            report_field(allocated_test, float, "peak_rss_mib"),
        )

    def test_run_and_test_measure_a_real_allocation(self) -> None:
        self._measure_allocation(processes=1)

    def test_worker_includes_memory_of_grandchild(self) -> None:
        for baseline_mib in (0, 32):
            with self.subTest(baseline_mib=baseline_mib):
                self._measure_allocation(processes=2, baseline_mib=baseline_mib)

    def test_unreadable_proc_reports_the_reason_without_a_memory_value(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with Sampler(Path(directory)) as sampler:
                pass

        run = sampler.summary({123})
        self.assertIsNone(run["peak_pss_mib"])
        self.assertIsNone(run["peak_rss_mib"])
        self.assertIsNone(run["processes_at_peak_rss"])
        self.assertIn("/children", run["memory_reason"] or "")
        self.assertEqual(run["workers"], [{
            "worker_pid": 123, "peak_rss_mib": None, "memory_reason": run["memory_reason"],
        }])
        self.assertEqual(sampler.test_memory(123, 1, 2), {
            "peak_rss_mib": None, "samples": 0, "memory_reason": run["memory_reason"],
        })

    def test_sub_interval_test_has_no_imputed_memory(self) -> None:
        self.assertEqual(Sampler().test_memory(123, 1, 1.05), {
            "peak_rss_mib": None, "samples": 0,
            "memory_reason": "test shorter than one sample interval with no sample",
        })

    def test_missing_sample_reasons_distinguish_unavailable_and_unsampled_boundaries(self) -> None:
        self.assertEqual(resources._missing_test_sample(None, 2), "test boundary unavailable")
        self.assertEqual(resources._missing_test_sample(1, 2), "no worker sample in the test interval")

    def test_interval_includes_both_boundaries_and_only_the_selected_worker(self) -> None:
        sampler = Sampler()
        sampler._samples[123] = [(0.9, 900), (1, 500), (1.5, 600), (2, 700), (2.1, 800)]
        sampler._samples[456] = [(1.5, 1000)]
        self.assertEqual(sampler._interval_rss(123, 1, 2), [500, 600, 700])
        self.assertEqual(sampler._interval_rss(123, 1, None), [])

    def test_live_roots_require_a_session_leader_with_the_original_pid_and_birth(self) -> None:
        sampler = Sampler()
        process = resources._Process
        parent = os.getpid()
        initial = {100: process(parent, 100, 1), 101: process(parent, 100, 2)}
        self.assertEqual(sampler._live_roots(initial, {100, 101}), {100})
        later = {100: process(parent, 100, 3), 102: process(101, 102, 4)}
        self.assertEqual(sampler._live_roots(later, {102}), set())

    def test_adopted_processes_belong_to_the_live_group_or_were_seen_with_the_same_birth(self) -> None:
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

    def test_identify_workers_requires_the_worker_argument_and_a_suite_parent(self) -> None:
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

    def test_a_process_name_that_is_not_utf8_does_not_stop_memory_reading(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            status = Path(directory) / "status"
            status.write_bytes(b"Name:\t\xff\xfe\nVmRSS:\t 1234 kB\n")
            self.assertEqual(resources._kib(status, "VmRSS:"), 1234)

    def test_read_memory_omits_processes_that_disappeared_after_the_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            sampler = Sampler(Path(directory))
            path = sampler.proc / "100"
            path.mkdir()
            (path / "smaps_rollup").write_text("Pss: 64 kB\n", encoding="utf-8")
            (path / "status").write_text("VmRSS: 128 kB\n", encoding="utf-8")
            processes = {pid: resources._Process(1, 100, pid) for pid in (100, 101)}
            self.assertEqual(sampler._read_memory(processes, [100, 101]), {100: (64, 128)})

    def test_exited_process_can_lose_its_address_space_before_its_stat_file(self) -> None:
        with mock.patch.object(resources, "_kib", side_effect=ProcessLookupError(errno.ESRCH, "exited")):
            self.assertIsNone(resources._memory(Path("/proc/123"), mock.Mock()))

    def test_unreadable_smaps_withholds_rss_as_well_as_pss(self) -> None:
        read_kib = resources._kib

        def denied(path: Path, field: str) -> int:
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
        self.assertIn(f"{worker.pid}/smaps_rollup: permission denied", run["memory_reason"] or "")
        self.assertIsNone(run["peak_pss_mib"])
        self.assertIsNone(run["peak_rss_mib"])
        self.assertIsNone(run["workers"][0]["peak_rss_mib"])
        self.assertEqual(sampler.test_memory(worker.pid, start, end), {
            "peak_rss_mib": None, "samples": 0, "memory_reason": run["memory_reason"],
        })

    def test_lost_address_space_classifies_vanished_and_permission_errors(self) -> None:
        directory = Path("/proc/123")
        process = resources._Process(1, 1, 5)
        self.assertTrue(resources._lost_address_space(
            ProcessLookupError(errno.ESRCH, "gone"), directory, process,
        ))
        self.assertTrue(resources._lost_address_space(
            OSError(errno.ENODATA, "gone"), directory, process,
        ))
        denied = PermissionError(errno.EACCES, "denied")
        self.assertFalse(resources._lost_address_space(denied, directory, process))
        for vanished in (OSError(None, "vanished"), FileNotFoundError(errno.ENOENT, "vanished")):
            for current, lost in ((None, True), (process, False), (resources._Process(1, 1, 6), True)):
                with (
                    self.subTest(errno=vanished.errno, current=current),
                    mock.patch.object(resources, "_process", return_value=current),
                ):
                    self.assertIs(
                        resources._lost_address_space(vanished, directory, process), lost,
                    )
