"""Unit tests for the bounded runner's pipe, reaping and group helpers."""
from __future__ import annotations

import ast
import contextlib
import fcntl
import importlib
import io
import json
import math
import multiprocessing
import os
import selectors
import signal
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from collections import deque
from collections.abc import Callable
from multiprocessing.connection import Connection
from pathlib import Path
from types import SimpleNamespace
from contextlib import AbstractContextManager
from typing import IO, NoReturn, override
from unittest import mock

from support import GATE, DrivenClock, FixtureCase, process_state, wait_until, written
from support_runner import (
    _detached_child_program,
    _kill_and_reap,
    _run_detached,
    interruptible,
    write_siblings,
)

from quality_gate import python_lang
from quality_gate.runner import _Worker

__all__ = ()

sys.path.insert(0, str(GATE))
runner = importlib.import_module("quality_gate.runner")


class MissingToolsTests(unittest.TestCase):
    def test_missing_tools_collects_deduplicated_names_inside_the_block(self) -> None:
        runner.record_missing_tool("bash", "bash")
        with runner.missing_tools({"bash": "bash", "emacs": "lisp"}.get) as missing:
            runner.record_missing_tool("bash", "bash")
            runner.record_missing_tool("bash", "bash")
            runner.record_missing_tool("emacs", "lisp")
            runner.record_missing_tool("git", None)
        self.assertEqual(missing, {"bash": "bash", "emacs": "lisp"})

    def test_failed_launch_records_a_gap_only_when_path_lookup_fails(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            broken = root / "emacs"
            broken.write_text("#!/nonexistent/interpreter\n", encoding="utf-8")
            broken.chmod(0o755)
            cases: tuple[tuple[str, Path, dict[str, str]], ...] = (
                ("bash", root, {"bash": "bash"}),
                ("./scripts/test.sh", root, {}),
                ("emacs", root, {}),
                ("bash", root / "missing-cwd", {}),
            )
            for command, cwd, expected in cases:
                with self.subTest(command=command, cwd=cwd):
                    with runner.missing_tools({"bash": "bash", "emacs": "lisp"}.get) as missing:
                        result = runner.run(
                            [command], cwd=cwd, env={"PATH": "."},
                            limits=runner.RunLimits(budget_seconds=math.inf),
                        )
                    self.assertEqual(result.execution, "error")
                    self.assertEqual(missing, expected)


class CheckPoolTests(unittest.TestCase):
    def test_set_check_pool_sets_and_reports_the_pool(self) -> None:
        self.assertEqual(runner.CHECK_POOL, 1)
        for workers, expected_pool in ((7, 3), (2, 1), (1, 1)):
            with (
                self.subTest(workers=workers),
                mock.patch.object(runner, "CHECK_POOL", 1),
                mock.patch.object(runner.Workers, "default", return_value=workers),
            ):
                line = runner.Workers.set_pool()
                self.assertEqual(runner.CHECK_POOL, expected_pool)
                self.assertEqual(
                    line,
                    f"workers: {workers} logical workers; checks run up to {expected_pool} at once",
                )

    def test_a_lost_worker_is_reported_after_the_work_started_before_it(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            noticed = Path(directory) / "noticed"
            describe = runner._missing_delivery

            def notice(worker: _Worker[str]) -> Exception:
                error: Exception = describe(worker)
                noticed.touch()
                return error

            def execute(name: str) -> str:
                if name == "second":
                    os._exit(17)
                wait_until(noticed.exists)
                return name

            delivered = []
            with (
                mock.patch.object(runner, "_missing_delivery", notice),
                self.assertRaisesRegex(runner.UsageError, "second: worker ended without a delivery"),
                runner.Workers.concurrent(
                    ((name, name) for name in ("first", "second", "third")), execute, limit=2, ordered=False,
                ) as deliveries,
            ):
                delivered.extend(deliveries)
        self.assertEqual(delivered, ["first"])

    def test_workers_in_flight_never_exceed_the_pool(self) -> None:
        pool = 2
        values = ("first", "second", "third", "fourth", "fifth")
        in_flight = []
        start = runner._start_worker

        def track_start(
            workers: deque[_Worker[str]], name: str, work: str, execute: Callable[[str], str],
        ) -> None:
            start(workers, name, work, execute)
            in_flight.append(len(workers))

        with (
            mock.patch.object(runner, "CHECK_POOL", pool),
            mock.patch.object(runner, "_start_worker", side_effect=track_start),
            runner.Workers.concurrent(((value, value) for value in values), str) as deliveries,
        ):
            self.assertEqual(tuple(deliveries), values)
        self.assertEqual(max(in_flight), pool, in_flight)


ORPHAN_PROGRAM = """
import os
import time
from pathlib import Path


def start_grandchildren(release_reader, pid_writer):
    pids = []
    for _ in range(24):
        pid = os.fork()
        if pid == 0:
            os.close(pid_writer)
            os.setsid()
            os.read(release_reader, 1)
            os._exit(0)
        pids.append(pid)
    os.write(pid_writer, " ".join(map(str, pids)).encode())
    os._exit(0)


def process_fields(pid):
    try:
        record = Path(f"/proc/{pid}/stat").read_bytes()
    except (FileNotFoundError, ProcessLookupError):
        return [b"X", b""]
    return record.rpartition(b")")[2].split()


gate_pid = str(os.getppid()).encode()
pid_reader, pid_writer = os.pipe()
release_reader, release_writer = os.pipe()
middle = os.fork()
if middle == 0:
    os.close(pid_reader)
    os.close(release_writer)
    start_grandchildren(release_reader, pid_writer)
os.close(pid_writer)
os.close(release_reader)
try:
    assert os.waitpid(middle, 0) == (middle, 0)
    with os.fdopen(pid_reader) as stream:
        pids = [int(pid) for pid in stream.read().split()]
    assert len(pids) == 24
    assert all(process_fields(pid)[1] == gate_pid for pid in pids)
finally:
    os.close(release_writer)

while any(process_fields(pid)[0] != b"X" for pid in pids):
    time.sleep(0.01)
print("reaped")
"""


class _FakeProcess:
    pid = 4242

    def __init__(self, waits: list[object]) -> None:
        self.waits = iter(waits)

    def poll(self) -> None:
        return None

    def wait(self, timeout: float) -> int:
        outcome = next(self.waits)
        if isinstance(outcome, BaseException):
            raise outcome
        assert isinstance(outcome, int)
        return outcome


def _timeout() -> subprocess.TimeoutExpired:
    return subprocess.TimeoutExpired(["child"], 1.0)


class WorkerCountTests(unittest.TestCase):
    @override
    def setUp(self) -> None:
        self.cgroup_root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.cgroup_membership = self.cgroup_root / "self-cgroup"
        self.cgroup_membership.write_text("0::/user.slice/gate.scope\n", encoding="utf-8")
        self.cpu_max = self.cgroup_root / "user.slice/gate.scope/cpu.max"
        self.cpu_max.parent.mkdir(parents=True)
        self.parent_cpu_max = self.cpu_max.parent.parent / "cpu.max"
        self.enterContext(mock.patch.object(runner, "CGROUP_ROOT", self.cgroup_root, create=True))
        self.enterContext(mock.patch.object(runner, "CGROUP_MEMBERSHIP", self.cgroup_membership, create=True))
        self.enterContext(mock.patch.object(runner.os, "cpu_count", return_value=16))
        self.enterContext(mock.patch.object(runner.os, "sched_getaffinity", return_value=set(range(12))))

    def test_cpu_unit_physical_counts_sibling_groups(self) -> None:
        topology = self.cgroup_root / "cpus"
        write_siblings(topology, {0: b"5\n", 1: b"a\n", 2: b"5\n", 3: b"a\n"})
        with (
            mock.patch.object(runner, "CPU_TOPOLOGY_ROOT", topology, create=True),
            mock.patch.object(runner, "_cpu_unit", None, create=True),
            mock.patch.object(runner.os, "sched_getaffinity", return_value=set(range(4))),
        ):
            self.assertEqual(runner.Workers.default(), 4)
            runner.Workers.set_unit("physical")
            self.assertEqual(runner.Workers.default(), 2)
            runner.Workers.set_unit("physical")
            with self.assertRaisesRegex(runner.UsageError, "physical.*logical"):
                runner.Workers.set_unit("logical")
            with self.assertRaisesRegex(runner.UsageError, "cores.*logical.*physical"):
                runner.Workers.set_unit("cores")
            with mock.patch.object(runner.os, "sched_getaffinity", return_value={0, 2}):
                self.assertEqual(runner.Workers.default(), 1)
            self.cpu_max.write_text("100000 100000\n", encoding="ascii")
            self.assertEqual(runner.Workers.default(), 1)

    def test_inconsistent_topology_is_an_error_naming_the_file(self) -> None:
        topology = self.cgroup_root / "cpus"
        with (
            mock.patch.object(runner, "CPU_TOPOLOGY_ROOT", topology, create=True),
            mock.patch.object(runner, "_cpu_unit", None, create=True),
            mock.patch.object(runner.os, "sched_getaffinity", return_value={0, 1}),
        ):
            runner.Workers.set_unit("physical")
            cpu0 = topology / "cpu0/topology/thread_siblings"
            with self.assertRaises(runner.UsageError) as missing:
                runner.Workers.default()
            self.assertIn(f"{cpu0}: expected a hexadecimal CPU mask", str(missing.exception))
            self.assertIn("content unavailable", str(missing.exception))
            for content in (b"1,3\n", b"2\n"):
                with self.subTest(content=content):
                    write_siblings(topology, {0: content})
                    with self.assertRaises(runner.UsageError) as invalid:
                        runner.Workers.default()
                    self.assertEqual(
                        str(invalid.exception),
                        f"{cpu0}: expected a hexadecimal CPU mask that contains cpu0, got {content!r}",
                    )
            write_siblings(topology, {0: b"5\n", 1: b"6\n"})
            with self.assertRaises(runner.UsageError) as inconsistent:
                runner.Workers.default()
            cpu1 = topology / "cpu1/topology/thread_siblings"
            self.assertIn(
                f"{cpu1}: expected a mask identical to or disjoint from {cpu0}",
                str(inconsistent.exception),
            )
            self.assertIn(repr(b"6\n"), str(inconsistent.exception))

    def test_default_workers_respect_quota_and_affinity(self) -> None:
        for content, expected in (
            ("300000 100000", 3), ("150000 100000", 2), ("max 100000", 12),
            ("10000 100000", 1), ("1300000 100000", 12),
        ):
            with self.subTest(content=content):
                self.cpu_max.write_text(content + "\n", encoding="utf-8")
                self.assertEqual(runner.Workers.default(), expected)

    def test_default_workers_without_cgroup_v2(self) -> None:
        self.cgroup_membership.write_text("2:cpu:/user.slice/gate.scope\n", encoding="utf-8")
        self.cpu_max.write_text("300000 100000\n", encoding="utf-8")
        self.assertEqual(runner.Workers.default(), 12)

    def test_default_workers_without_cpu_max(self) -> None:
        self.assertEqual(runner.Workers.default(), 12)

    def test_default_workers_inherit_parent_quota_without_child_quota(self) -> None:
        self.parent_cpu_max.write_text("300000 100000\n", encoding="utf-8")
        self.assertEqual(runner.Workers.default(), 3)

    def test_default_workers_use_tighter_of_parent_and_child_quotas(self) -> None:
        for parent, child in ((600000, 200000), (200000, 600000)):
            with self.subTest(parent=parent, child=child):
                self.parent_cpu_max.write_text(f"{parent} 100000\n", encoding="utf-8")
                self.cpu_max.write_text(f"{child} 100000\n", encoding="utf-8")
                self.assertEqual(runner.Workers.default(), 2)

    def test_default_workers_walk_to_cgroup_root(self) -> None:
        (self.cgroup_root / "cpu.max").write_text("100000 100000\n", encoding="utf-8")
        self.parent_cpu_max.write_text("max 100000\n", encoding="utf-8")
        self.cpu_max.write_text("200000 100000\n", encoding="utf-8")
        self.assertEqual(runner.Workers.default(), 1)

    def test_default_workers_reject_missing_cgroup_directory(self) -> None:
        self.cgroup_membership.write_text("0::/user.slice/missing.scope\n", encoding="utf-8")
        with self.assertRaises(OSError) as raised:
            runner.Workers.default()
        self.assertIn(str(self.cgroup_root / "user.slice/missing.scope"), str(raised.exception))

    def test_default_workers_reject_invalid_ancestor_cpu_max(self) -> None:
        self.cpu_max.write_text("100000 100000\n", encoding="utf-8")
        content = b"invalid\n"
        self.parent_cpu_max.write_bytes(content)
        with self.assertRaises(OSError) as raised:
            runner.Workers.default()
        self.assertIn(str(self.parent_cpu_max), str(raised.exception))
        self.assertIn(repr(content), str(raised.exception))

    def test_default_workers_reject_unreadable_ancestor_cpu_max(self) -> None:
        self.parent_cpu_max.mkdir()
        with self.assertRaises(OSError) as raised:
            runner.Workers.default()
        self.assertIn(str(self.parent_cpu_max), str(raised.exception))
        self.assertIn("content unavailable", str(raised.exception))

    def test_default_workers_reject_invalid_cpu_max(self) -> None:
        for content in (b"invalid\n", b"300000 0\n", b"max nope\n", b"\xff 100000\n"):
            with self.subTest(content=content):
                self.cpu_max.write_bytes(content)
                with self.assertRaises(OSError) as raised:
                    runner.Workers.default()
                self.assertIn(str(self.cpu_max), str(raised.exception))
                self.assertIn(repr(content), str(raised.exception))

    def test_default_workers_reject_unreadable_cpu_max(self) -> None:
        self.cpu_max.write_text("300000 100000\n", encoding="utf-8")
        with mock.patch.object(Path, "read_bytes", side_effect=PermissionError("permission denied")):
            with self.assertRaises(OSError) as raised:
                runner.Workers.default()
        self.assertIn(str(self.cpu_max), str(raised.exception))
        self.assertIn("content unavailable", str(raised.exception))
        self.assertIn("permission denied", str(raised.exception))


class ReadChunkTests(unittest.TestCase):
    def test_reads_available_bytes(self) -> None:
        read_fd, write_fd = os.pipe()
        try:
            os.write(write_fd, b"hello")
            self.assertEqual(runner._read_chunk(read_fd), b"hello")
        finally:
            os.close(read_fd)
            os.close(write_fd)

    def test_empty_nonblocking_pipe_has_no_chunk(self) -> None:
        read_fd, write_fd = os.pipe()
        os.set_blocking(read_fd, False)
        try:
            self.assertIsNone(runner._read_chunk(read_fd))
        finally:
            os.close(read_fd)
            os.close(write_fd)

    def test_bad_descriptor_is_end_of_file(self) -> None:
        read_fd, write_fd = os.pipe()
        os.close(read_fd)
        try:
            self.assertEqual(runner._read_chunk(read_fd), b"")
        finally:
            os.close(write_fd)

    def test_a_ready_stream_yields_after_one_chunk(self) -> None:
        key = SimpleNamespace(fd=12, data="stdout")
        with mock.patch.object(runner, "_read_chunk", side_effect=[b"x"] * 100 + [None]) as read:
            runner._read_ready([(key, 1)], mock.Mock(), {"stdout": mock.Mock()}, runner._Capture(20))
        self.assertEqual(read.call_count, 1)

    def test_continuous_output_cannot_postpone_the_deadline_or_kill(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            marker, survived = Path(directory) / "output-started", Path(directory) / "termination-survived"
            program = (
                "import os, pathlib, signal\n"
                f"survived = pathlib.Path({str(survived)!r})\n"
                "signal.signal(signal.SIGTERM, lambda *_: survived.touch())\n"
                "data = b'x' * 65536\n"
                "for _ in range(17):\n"
                "    os.write(1, data)\n"
                f"pathlib.Path({str(marker)!r}).touch()\n"
                "while True:\n"
                "    os.write(1, data)\n"
            )
            with DrivenClock((marker.exists, 0.4), (survived.exists, 0.2)).driving():
                result = runner.run(
                    [sys.executable, "-c", program],
                    limits=runner.RunLimits(budget_seconds=0.4, grace_seconds=0.2),
                )
        self.assertEqual(result.execution, "budget")
        self.assertEqual(result.returncode, -signal.SIGKILL)
        self.assertGreater(result.output_bytes, runner.CAPTURE_LIMIT)
        self.assertTrue(result.output_truncated)

    def test_reap_scans_follow_the_poll_interval_during_continuous_output(self) -> None:
        now = 0.0
        ticks = iter((0.03125, 0.0625, 0.125, 0.15625, 0.25, 0.28125, 0.3125, 0.34375, 0.375))
        scan_times = []
        key = SimpleNamespace(fd=12, data="stdout")

        def select(_timeout: float | None) -> list[tuple[SimpleNamespace, int]]:
            nonlocal now
            now = next(ticks)
            return [(key, 1)]

        selector = mock.Mock()
        selector.select.side_effect = select
        selector.get_map.side_effect = lambda: {} if now == 0.375 else {key.fd: key}
        process = mock.Mock(pid=4242)
        process.stdout.fileno.return_value = key.fd
        process.stderr.fileno.return_value = 13
        process.poll.return_value = 0
        process.wait.return_value = 0

        def listdir(path: str) -> list[str]:
            if path == f"/proc/{os.getpid()}/task" and selector.register.called and not selector.close.called:
                scan_times.append(now)
            return []

        runner_os = SimpleNamespace(getpid=os.getpid, listdir=listdir, set_blocking=mock.Mock())
        with (
            mock.patch.object(runner, "os", runner_os),
            mock.patch.object(runner.selectors, "DefaultSelector", return_value=selector),
            mock.patch.object(runner, "time", SimpleNamespace(monotonic=lambda: now)),
            mock.patch.object(runner, "_subreaper_failure", return_value=None),
            mock.patch.object(runner, "_spawn", return_value=(process, None)),
            mock.patch.object(runner, "_group_alive", return_value=False),
            mock.patch.object(runner, "_signal_group", return_value=None),
            mock.patch.object(runner, "_read_chunk", return_value=b"x"),
        ):
            result = runner.run(
                ["stream"], limits=runner.RunLimits(budget_seconds=0.25, grace_seconds=0.5, capture_limit=20),
            )
        self.assertEqual(result.execution, "budget")
        self.assertEqual(result.output_bytes, 9)
        self.assertEqual(result.stdout, b"x" * 9)
        self.assertIn(scan_times, ([], [0.0, 0.125, 0.25, 0.3125]))


class DrainWaitTests(unittest.TestCase):
    @override
    def setUp(self) -> None:
        self.now = 0.0
        self.process = mock.Mock(pid=4242, returncode=None)
        self.process.poll.side_effect = lambda: self.process.returncode
        self.system = SimpleNamespace(set_blocking=mock.Mock(), close=mock.Mock())
        self.selector = mock.Mock()
        self.streams = {12: "stdout", 13: "stderr"}
        self.process.stdout.fileno.return_value = 12
        self.process.stderr.fileno.return_value = 13
        self.selector.get_map.return_value = self.streams
        self.selector.unregister.side_effect = self.streams.pop
        self.selector.select.side_effect = self.select
        self.enterContext(mock.patch.object(runner, "os", self.system))
        self.enterContext(mock.patch.object(runner.selectors, "DefaultSelector", return_value=self.selector))
        self.enterContext(mock.patch.object(runner, "time", SimpleNamespace(monotonic=lambda: self.now)))
        self.enterContext(mock.patch.object(runner, "_read_chunk", return_value=b""))
        self.enterContext(mock.patch.object(runner, "_reap_during_run", return_value=None))
        self.group = self.enterContext(mock.patch.object(runner, "_group_alive", return_value=False))

    def select(self, timeout: float) -> list[tuple[SimpleNamespace, int]]:
        if self.streams:
            self.now = 0.025
            return [(SimpleNamespace(fd=fd, data=name), 1) for fd, name in self.streams.items()]
        self.assertIsNotNone(self.process.returncode, "empty selector while the leader is pending")
        self.assertEqual(self.now, 0.025)
        self.assertGreater(timeout, 0)
        self.now += timeout
        return []

    def drain(self) -> None:
        state = runner._DrainState(1.0, 0.2, "child")
        with runner._Pipes(self.process, None, state.tail) as pipes:
            self.assertEqual(runner._drain(self.process, pipes, state, set()), "completed")

    def test_leader_exit_wakes_drain_before_the_surviving_group_poll(self) -> None:
        self.system.pidfd_open = mock.Mock(return_value=17)
        self.group.side_effect = [True, False]

        def readable(handles: list[int], timeout: float) -> list[int]:
            self.assertEqual(handles, [17])
            self.assertFalse(self.streams)
            self.assertAlmostEqual(timeout, 0.075)
            self.process.returncode = 0
            return handles

        with mock.patch.object(runner, "wait", side_effect=readable):
            self.drain()
        self.system.pidfd_open.assert_called_once_with(self.process.pid)
        self.system.close.assert_called_once_with(17)
        self.assertEqual(self.group.call_count, 2)
        self.assertAlmostEqual(self.now, 0.1)

    def test_no_pidfd_waits_on_child_again_after_a_slice_expires(self) -> None:
        def wait(timeout: float) -> int:
            if self.now < 0.1:
                self.assertAlmostEqual(timeout, 0.075)
                self.now += timeout
                raise _timeout()
            self.assertAlmostEqual(timeout, 0.1)
            self.process.returncode = 0
            return 0

        self.process.wait.side_effect = wait
        self.drain()
        self.assertEqual(self.process.wait.call_count, 2)
        self.assertAlmostEqual(self.now, 0.1)

    def test_pidfd_open_failure_uses_the_bounded_child_wait(self) -> None:
        self.system.pidfd_open = mock.Mock(side_effect=OSError("unavailable"))

        def finish(timeout: float) -> int:
            self.assertAlmostEqual(timeout, 0.075)
            self.process.returncode = 0
            return 0

        self.process.wait.side_effect = finish
        self.drain()
        self.process.wait.assert_called_once()

    def test_interrupt_closes_the_leader_handle(self) -> None:
        self.system.pidfd_open = mock.Mock(return_value=17)
        with (
            mock.patch.object(runner, "wait", side_effect=KeyboardInterrupt),
            self.assertRaises(KeyboardInterrupt),
        ):
            self.drain()
        self.system.close.assert_called_once_with(17)

    def test_last_wait_after_kill_stops_at_the_hard_deadline(self) -> None:
        state = runner._DrainState(0.0, 0.0, "child")
        with mock.patch.object(runner, "_signal_group", return_value=None):
            state.advance(0.0, self.process.pid)
        self.assertAlmostEqual(state.timeout(runner.DRAIN_AFTER_KILL_SECONDS - 0.01), 0.01)


class ReapTests(unittest.TestCase):
    def test_reap_returns_when_the_child_exits(self) -> None:
        process = _FakeProcess([0])
        with mock.patch.object(runner, "_signal_group", return_value=None) as signal_group:
            runner._reap(process)
        signal_group.assert_not_called()

    def test_reap_kills_and_waits_after_the_grace(self) -> None:
        process = _FakeProcess([_timeout(), 0])
        with mock.patch.object(runner, "_signal_group", return_value=None) as signal_group:
            runner._reap(process)
        signal_group.assert_called_once_with(process.pid, signal.SIGKILL)

    def test_reap_stops_after_a_second_timeout(self) -> None:
        process = _FakeProcess([_timeout(), _timeout()])
        with mock.patch.object(runner, "_signal_group", return_value=None) as signal_group:
            runner._reap(process)
        signal_group.assert_called_once_with(process.pid, signal.SIGKILL)


class GroupAliveTests(unittest.TestCase):
    def test_a_zombie_group_is_not_alive(self) -> None:
        process = subprocess.Popen(["sh", "-c", "exit 0"], start_new_session=True)
        self.addCleanup(_kill_and_reap, process)
        os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOWAIT)
        os.killpg(process.pid, 0)
        self.assertFalse(runner._group_alive(process.pid))

    def test_a_running_child_group_is_alive(self) -> None:
        process = subprocess.Popen(["sleep", "30"], start_new_session=True)
        self.addCleanup(_kill_and_reap, process)
        self.assertTrue(runner._group_alive(process.pid))

    def test_an_unreaped_orphan_does_not_hold_the_run_open(self) -> None:
        program = (
            "import ctypes\n"
            "import sys\n"
            "import time\n"
            f"sys.path.insert(0, {str(GATE)!r})\n"
            "from quality_gate import runner\n"
            "ctypes.CDLL(None).prctl(36, 1, 0, 0, 0)\n"
            "time.monotonic = lambda: 0.0\n"
            "limits = runner.RunLimits(budget_seconds=30)\n"
            "result = runner.run(['sh', '-c', 'sleep 0.2 & exit 0'], limits=limits)\n"
            "print(result.execution)\n"
        )
        completed = subprocess.run(
            [sys.executable, "-I", "-c", program],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, "completed\n")

    def test_reaps_exited_adopted_children_during_run(self) -> None:
        result = runner.run(
            [sys.executable, "-I", "-c", ORPHAN_PROGRAM], limits=runner.RunLimits(budget_seconds=math.inf)
        )
        self.assertEqual((result.execution, result.returncode), ("completed", 0), result)
        self.assertEqual(result.stdout_text, "reaped\n")


class ChildProcessTests(unittest.TestCase):
    """The subreaper's reads of /proc and its cleanup decisions."""

    def test_kill_and_reap_reaps_a_child_without_its_own_group(self) -> None:
        process = subprocess.Popen(["sleep", "30"])
        self.addCleanup(process.wait)
        self.addCleanup(process.kill)
        self.assertIsNone(process.poll())
        self.assertNotEqual(process.pid, os.getpgid(process.pid))

        _kill_and_reap(process)
        self.assertEqual(process.returncode, -signal.SIGKILL)
        with self.assertRaises(ChildProcessError):
            os.waitpid(process.pid, os.WNOHANG)

    def test_child_pid_names_only_a_direct_child(self) -> None:
        process = subprocess.Popen(["sleep", "30"])
        self.addCleanup(_kill_and_reap, process)
        self.assertEqual(
            runner._child_pid(str(process.pid), os.getpid()), process.pid
        )
        self.assertIsNone(runner._child_pid(str(process.pid), 0))
        self.assertIsNone(runner._child_pid("missing-process", os.getpid()))

    def test_children_lists_the_direct_children(self) -> None:
        process = subprocess.Popen(["sleep", "30"])
        self.addCleanup(_kill_and_reap, process)
        self.assertIn(process.pid, runner._children(os.getpid()))

    def test_child_names_hold_no_other_process_of_the_host(self) -> None:
        """A command's cost follows the gate's own children, not the processes the host runs."""
        process = subprocess.Popen(["sleep", "30"])
        self.addCleanup(_kill_and_reap, process)
        names = runner._child_names(os.getpid())
        self.assertIn(str(process.pid), names)
        self.assertTrue(names.isdisjoint({str(os.getpid()), str(os.getppid())}), names)

    def test_child_names_survive_a_thread_that_exits_during_the_read(self) -> None:
        process = subprocess.Popen(["sleep", "30"])
        self.addCleanup(_kill_and_reap, process)
        threads = [str(os.getpid()), "exited-thread"]
        with mock.patch.object(runner.os, "listdir", return_value=threads):
            self.assertIn(str(process.pid), runner._child_names(os.getpid()))

    def test_the_child_names_of_an_absent_process_are_an_error(self) -> None:
        process = subprocess.Popen(["true"])
        process.wait()
        with self.assertRaises(FileNotFoundError):
            runner._child_names(process.pid)

    def test_children_of_an_unreadable_proc_is_an_error(self) -> None:
        with mock.patch.object(
            runner.os, "listdir", side_effect=OSError("denied")
        ), self.assertRaises(OSError):
            runner._children(os.getpid())

    def test_reaps_later_adopted_children_after_an_unreadable_record(self) -> None:
        known, unreadable, first, second = ("9000001", "9000002", "9000003", "9000004")
        gate_pid = str(os.getpid())
        direct = ""
        draining = False
        original_popen = runner._popen
        original_close = runner._close
        original_fields = runner._proc_fields
        original_names = runner._child_names

        def popen(
            argv: tuple[str, ...], cwd: os.PathLike[str] | str | None, env: dict[str, str] | Path | None,
            stdin: int,
        ) -> subprocess.Popen[bytes]:
            nonlocal direct, draining
            process: subprocess.Popen[bytes] = original_popen(argv, cwd, env, stdin)
            direct = str(process.pid)
            draining = True
            return process

        def close(selector: selectors.BaseSelector, streams: dict[str, IO[bytes]]) -> None:
            nonlocal draining
            draining = False
            original_close(selector, streams)

        def names(pid: int) -> set[str]:
            return {direct, known, unreadable, first, second} if draining else original_names(pid) | {known}

        def fields(path: str) -> list[str] | None:
            name = Path(path).parent.name
            if name == unreadable:
                raise PermissionError("synthetic unreadable process record")
            if name in (direct, known, first, second):
                return ["Z", gate_pid]
            fields: list[str] | None = original_fields(path)
            return fields

        runner_os = mock.Mock(wraps=os)
        runner_os.WNOHANG = os.WNOHANG
        runner_os.waitpid.side_effect = ChildProcessError
        with (
            mock.patch.object(runner, "os", runner_os),
            mock.patch.object(runner, "_popen", side_effect=popen),
            mock.patch.object(runner, "_close", side_effect=close),
            mock.patch.object(runner, "_proc_fields", side_effect=fields),
            mock.patch.object(runner, "_child_names", side_effect=names),
        ):
            result = runner.run(
                [sys.executable, "-I", "-c", "pass"], limits=runner.RunLimits(budget_seconds=math.inf)
            )
        self.assertEqual((result.execution, result.returncode), ("completed", 0), result)
        expected = {(int(pid), os.WNOHANG) for pid in (first, second)}
        observed = {call.args for call in runner_os.waitpid.call_args_list}
        missing = expected - observed
        self.assertFalse(missing, f"Missing waitpid(pid, WNOHANG) calls: {sorted(missing)}")
        self.assertEqual(observed, expected)

    def test_an_unreadable_process_table_with_a_detached_child_is_an_error(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            pid_file = Path(directory) / "child.pid"
            program = _detached_child_program(pid_file)
            real_listdir = os.listdir

            def listing(path: str) -> list[str]:
                if path == f"/proc/{os.getpid()}/task" and pid_file.exists():
                    raise PermissionError("process table hidden")
                return real_listdir(path)

            result, _pid = _run_detached(
                program, pid_file,
                mock.patch.object(
                    runner.os, "listdir", side_effect=listing
                ),
            )
        self.assertEqual(result.execution, "error", result)
        self.assertIn("process table", result.error or "")
        self.assertIn("PermissionError", result.error or "")

    def test_stop_remaining_names_a_child_or_an_unreadable_table(self) -> None:
        with mock.patch.object(runner, "_children", return_value={99}):
            self.assertEqual(
                runner._stop_remaining(set()), runner.DESCENDANT_ERROR
            )
        with mock.patch.object(runner, "_children", return_value=set()):
            self.assertIsNone(runner._stop_remaining(set()))
        with mock.patch.object(
            runner, "_children", side_effect=PermissionError("denied")
        ):
            reason = runner._stop_remaining(set())
        self.assertIn("process table", reason or "")
        self.assertIn("PermissionError", reason or "")

    def test_execution_fields_maps_each_outcome(self) -> None:
        self.assertEqual(
            runner._execution_fields("completed", 0, None),
            ("completed", None, False),
        )
        self.assertEqual(
            runner._execution_fields("budget", None, None),
            ("budget", None, True),
        )
        self.assertEqual(
            runner._execution_fields("completed", -9, None),
            ("signal", None, False),
        )
        self.assertEqual(
            runner._execution_fields("completed", 0, "broken"),
            ("error", "broken", True),
        )

    def test_every_launch_names_its_program(self) -> None:
        rows = python_lang.measure_surfaces(GATE / "quality_gate", ["runner.py"])
        self.assertEqual({row.literal for row in rows if row.role == "command"}, {"/usr/bin/prlimit"})

    def test_a_command_that_cannot_start_is_an_error(self) -> None:
        result = runner.run(["/no/such/command"], limits=runner.RunLimits(budget_seconds=1))
        self.assertEqual(result.execution, "error")
        self.assertIn("cannot run command", result.error or "")


class ProcGroupMemberTests(unittest.TestCase):
    group = 77

    def test_a_stat_entry_is_a_member_of_its_group(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cases = [
                ("state S", "123 (sh) S 1 77 0 -1 4194560 0", True),
                ("state Z", "123 (sh) Z 1 77 0 -1 4194560 0", False),
                ("state X", "123 (sh) X 1 77 0 -1 4194560 0", False),
                ("another group", "123 (sh) S 1 78 0 -1 4194560 0", False),
                ("short line", "123 (sh) S 1", True),
            ]
            for name, line, expected in cases:
                with self.subTest(case=name):
                    path = root / "stat"
                    path.write_text(line, encoding="utf-8")
                    self.assertIs(runner._proc_group_member(str(path), self.group), expected)
            with self.subTest(case="missing file"):
                missing = root / "missing"
                self.assertFalse(runner._proc_group_member(str(missing), self.group))
            with self.subTest(case="directory"):
                entry = root / "entry"
                entry.mkdir()
                self.assertTrue(runner._proc_group_member(str(entry), self.group))


def _zombie(pid: int) -> bool:
    """Whether PID is an unreaped zombie this process still owns."""
    try:
        state = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    except OSError:
        return False
    return state.rpartition(")")[2].split()[0] == "Z"


def _after_death(pid_file: Path, *jumps: tuple[Callable[[], bool], float]) -> DrivenClock:
    """Pass time on each reading once the recorded process is dead, so only confirming that can expire."""

    def dead() -> bool:
        if not written(pid_file):
            return False
        return process_state(int(pid_file.read_text(encoding="utf-8"))) in (None, "Z", "X")

    return DrivenClock(*jumps, (dead, 0.0), step=0.1)


def _interrupt(pid_file: Path, program: str) -> KeyboardInterrupt:
    """Run PROGRAM until PID_FILE exists, then interrupt it and disarm again."""

    def interrupt_after_pid(_signum: int, _frame: object) -> None:
        if not pid_file.exists():
            signal.setitimer(signal.ITIMER_REAL, 0.01)
            return
        raise KeyboardInterrupt("test timer")

    previous = signal.signal(signal.SIGALRM, interrupt_after_pid)
    try:
        signal.setitimer(signal.ITIMER_REAL, 1.0)
        runner.run(["sh", "-c", program], limits=runner.RunLimits(budget_seconds=math.inf))
    except KeyboardInterrupt as error:
        return error
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0.0)
        signal.signal(signal.SIGALRM, previous)
    raise AssertionError("the interrupt did not end the run")


class RunInterruptTests(unittest.TestCase):
    def test_an_interrupt_kills_the_process_group(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            pid_file = Path(directory) / "pid"
            program = (
                f"sleep 30 & echo $$ > {pid_file}.tmp; "
                f"mv {pid_file}.tmp {pid_file}; wait"
            )
            with DrivenClock().driving():
                _interrupt(pid_file, program)
            self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))
            pid = int(pid_file.read_text(encoding="utf-8"))
            self.assertFalse(runner._group_alive(pid))

    def test_an_interrupt_inside_an_oserror_handler_still_ends_the_run(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            pid_file = Path(directory) / "pid"
            program = (
                f"echo $$ > {pid_file}.tmp; mv {pid_file}.tmp {pid_file}; "
                "sleep 30"
            )
            real_children: Callable[..., set[int]] = runner._children
            slept = False

            def children_then_sleep(pid: int, *, strict: bool = True) -> set[int]:
                nonlocal slept
                if pid_file.exists() and not slept:
                    slept = True
                    time.sleep(2.0)
                return real_children(pid, strict=strict)

            with mock.patch.object(runner, "_children", side_effect=children_then_sleep):
                error = _interrupt(pid_file, program)
        self.assertIsInstance(error, KeyboardInterrupt)


class InterruptCleanupTests(unittest.TestCase):
    """An interrupt returns within the cleanup deadline, whatever liveness says."""

    def _interrupted(self, patch: AbstractContextManager[object]) -> tuple[float, int]:
        """Interrupt one real child under PATCH, and return its time and pid."""
        with tempfile.TemporaryDirectory() as directory:
            pid_file = Path(directory) / "pid"
            program = (
                f"echo $$ > {pid_file}.tmp; mv {pid_file}.tmp {pid_file}; "
                "sleep 30"
            )
            clock = _after_death(pid_file)
            with patch, clock.driving():
                _interrupt(pid_file, program)
            pid = int(pid_file.read_text(encoding="utf-8"))
        return clock.now, pid

    def _assert_bounded_and_reaped(self, patch: AbstractContextManager[object]) -> None:
        elapsed, pid = self._interrupted(patch)
        self.assertLess(elapsed, runner.CLEANUP_SECONDS + 3.0)
        self.assertFalse(_zombie(pid))
        self.assertFalse(runner._group_alive(pid))

    def test_an_unreadable_process_table_still_returns(self) -> None:
        self._assert_bounded_and_reaped(mock.patch.object(
            runner, "_proc_group_running",
            side_effect=OSError("denied"),
        ))

    def test_a_platform_without_a_subreaper_is_an_error_naming_it(self) -> None:
        with mock.patch.object(runner.sys, "platform", "darwin"):
            result = runner.run(
                [sys.executable, "-c", "print(1)"], limits=runner.RunLimits(budget_seconds=1)
            )
        self.assertEqual(result.execution, "error")
        self.assertIn("PR_SET_CHILD_SUBREAPER", result.error or "")
        self.assertIn("darwin", result.error or "")


class UnconfirmedCleanupTests(unittest.TestCase):
    def test_an_interrupted_group_that_never_reads_as_gone_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            pid_file = Path(directory) / "pid"
            program = (
                f"echo $$ > {pid_file}.tmp; mv {pid_file}.tmp {pid_file}; "
                "sleep 30"
            )
            captured = io.StringIO()
            with mock.patch.object(
                runner, "_group_alive", return_value=True
            ), _after_death(pid_file).driving(), contextlib.redirect_stderr(captured):
                error = _interrupt(pid_file, program)
            pid = int(pid_file.read_text(encoding="utf-8"))
        self.assertIn(f"process group {pid}", captured.getvalue())
        self.assertIn(runner.CLEANUP_ERROR, captured.getvalue())
        notes = error.__notes__
        self.assertTrue(
            any(
                f"process group {pid}" in note
                and runner.CLEANUP_ERROR in note
                for note in notes
            ),
            notes,
        )

    def test_a_group_that_survives_sigkill_reports_unconfirmed_cleanup(self) -> None:
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        pid_file = directory / "pid"
        program = (
            "import os, pathlib, time\n"
            f"pathlib.Path({str(pid_file)!r}).write_text(str(os.getpid()))\n"
            "time.sleep(30)\n"
        )
        real_reap = runner._reap
        signals_before_reap: list[signal.Signals] = []

        def reap(process: subprocess.Popen[bytes]) -> str | None:
            signals_before_reap[:] = [
                call.args[1] for call in signal_group.call_args_list if call.args[0] == process.pid
            ]
            reaped: str | None = real_reap(process)
            return reaped

        with (
            _after_death(pid_file, (lambda: written(pid_file), 0.2)).driving(),
            mock.patch.object(runner, "_group_alive", return_value=True),
            mock.patch.object(runner, "_signal_group", wraps=runner._signal_group)
            as signal_group,
            mock.patch.object(runner, "_reap", side_effect=reap),
        ):
            result = runner.run(
                [sys.executable, "-c", program],
                limits=runner.RunLimits(budget_seconds=0.2, grace_seconds=0.2),
            )
        self.assertEqual(result.execution, "error")
        self.assertTrue(result.timed_out)
        self.assertEqual(result.error, runner.CLEANUP_ERROR)
        self.assertIn(signal.SIGTERM, signals_before_reap)
        after_sigterm = signals_before_reap.index(signal.SIGTERM) + 1
        self.assertIn(
            signal.SIGKILL, signals_before_reap[after_sigterm:],
            "Expected the drain to request SIGKILL after SIGTERM before _reap",
        )


class CleanupDiagnosticTests(unittest.TestCase):
    """Cleanup failures are reported, never silently discarded."""

    def test_wait_timeout_is_reported_even_when_the_group_is_gone(self) -> None:
        with mock.patch.object(runner, "_signal_group", return_value=None), mock.patch.object(
            runner, "_group_alive", return_value=False
        ):
            self.assertIsNone(runner._kill_and_wait(_FakeProcess([0])))
            failure = runner._kill_and_wait(_FakeProcess([_timeout()]))
        assert failure is not None
        self.assertIn("cannot wait for process 4242", failure)
        self.assertIn("TimeoutExpired", failure)

    def test_group_absence_after_cleanup_deadline_is_unconfirmed(self) -> None:
        now = 0.0

        def group_alive(_pid: int) -> bool:
            nonlocal now
            now = runner.CLEANUP_SECONDS + 0.1
            return False

        with (
            mock.patch.object(runner.time, "monotonic", side_effect=lambda: now),
            mock.patch.object(runner, "_signal_group", return_value=None),
            mock.patch.object(runner, "_group_alive", side_effect=group_alive),
        ):
            failure = runner._kill_and_wait(_FakeProcess([0]))
        self.assertEqual(failure, runner.CLEANUP_ERROR)

    def test_an_uninspectable_group_names_the_inspection_failure(self) -> None:
        now = 0.0

        def unreadable(_pid: int) -> bool:
            nonlocal now
            now = runner.CLEANUP_SECONDS + 0.1
            raise OSError("denied")

        with (
            mock.patch.object(runner.time, "monotonic", side_effect=lambda: now),
            mock.patch.object(runner.sys, "platform", "linux"),
            mock.patch.object(runner.os, "killpg", return_value=None),
            mock.patch.object(runner, "_signal_group", return_value=None),
            mock.patch.object(runner, "_proc_group_running", side_effect=unreadable),
        ):
            failure = runner._kill_and_wait(_FakeProcess([0]))
        self.assertEqual(
            str(failure), f"{runner.CLEANUP_ERROR}; cannot inspect process group 4242: OSError: denied",
        )

    def test_a_surviving_group_reports_signalling_and_wait_failures(self) -> None:
        signal_failure = "cannot signal process group 4242 with signal 9: PermissionError: denied"
        with mock.patch.object(runner, "_signal_group", return_value=signal_failure), mock.patch.object(
            runner, "_group_alive", return_value=True
        ):
            failure = runner._kill_and_wait(_FakeProcess([_timeout()]))
        assert failure is not None
        self.assertIn(runner.CLEANUP_ERROR, failure)
        self.assertIn(signal_failure, failure)
        self.assertIn("cannot wait for process 4242", failure)

    def test_signal_group_resolves_absence_and_reports_other_errors(self) -> None:
        with mock.patch.object(runner.os, "killpg", side_effect=ProcessLookupError("gone")):
            self.assertIsNone(runner._signal_group(4242, signal.SIGKILL))
        with mock.patch.object(runner.os, "killpg", return_value=None):
            self.assertIsNone(runner._signal_group(4242, signal.SIGKILL))
        with mock.patch.object(runner.os, "killpg", side_effect=PermissionError("denied")):
            failure = runner._signal_group(4242, signal.SIGKILL)
        assert failure is not None
        self.assertIn("cannot signal process group 4242", failure)
        self.assertIn("PermissionError", failure)

    def test_close_reports_all_stream_failures(self) -> None:
        stream = mock.Mock()
        stream.close.side_effect = OSError("stream close failed")
        selector = mock.Mock()
        selector.close.side_effect = OSError("selector close failed")
        failure = runner._close(selector, {"stdout": stream})
        assert failure is not None
        self.assertIn("cannot close the capture selector", failure)
        self.assertIn("cannot close the stdout stream", failure)
        healthy_selector = mock.Mock()
        healthy_stream = mock.Mock()
        self.assertIsNone(runner._close(healthy_selector, {"stdout": healthy_stream}))
        failing_stream = mock.Mock()
        failing_stream.close.side_effect = OSError("broken pipe")
        named_failure = runner._close(healthy_selector, {"stderr": failing_stream})
        assert named_failure is not None
        self.assertIn("cannot close the stderr stream", named_failure)
        self.assertIn("OSError", named_failure)

    def test_kill_adopted_reports_signalling_reaping_and_vanished_children(self) -> None:
        with mock.patch.object(
            runner, "_signal_group", return_value="cannot signal process group 99"
        ), mock.patch.object(runner.os, "kill", return_value=None), mock.patch.object(
            runner, "_wait_adopted", return_value=None
        ):
            self.assertEqual(runner._kill_adopted({99}), "cannot signal process group 99")
        with mock.patch.object(runner, "_signal_group", return_value=None), mock.patch.object(
            runner.os, "kill", side_effect=PermissionError("denied")
        ), mock.patch.object(runner, "_wait_adopted", return_value=None):
            failure = runner._kill_adopted({99})
        assert failure is not None
        self.assertIn("cannot signal adopted child 99", failure)
        with mock.patch.object(runner, "_signal_group", return_value=None), mock.patch.object(
            runner.os, "kill", return_value=None
        ), mock.patch.object(runner, "_wait_adopted", return_value="cannot reap adopted child 99"):
            self.assertEqual(runner._kill_adopted({99}), "cannot reap adopted child 99")
        with mock.patch.object(runner, "_signal_group", return_value=None), mock.patch.object(
            runner.os, "kill", side_effect=ProcessLookupError("gone")
        ), mock.patch.object(runner.os, "waitpid", side_effect=ChildProcessError):
            self.assertIsNone(runner._kill_adopted({99}))

    def test_wait_adopted_resolves_unwaitable_children_and_reports_other_errors(self) -> None:
        with mock.patch.object(runner.os, "waitpid", side_effect=ChildProcessError):
            self.assertIsNone(runner._wait_adopted({99}))
        with mock.patch.object(runner.os, "waitpid", return_value=(99, 0)):
            self.assertIsNone(runner._wait_adopted({99}))
        with mock.patch.object(runner.os, "waitpid", side_effect=OSError("wait failed")):
            failure = runner._wait_adopted({99})
        assert failure is not None
        self.assertIn("cannot reap adopted child 99", failure)
        self.assertIn("OSError", failure)
        with mock.patch.object(runner.os, "waitpid", side_effect=OSError("wait failed")):
            failure = runner._wait_adopted({99, 100})
        assert failure is not None
        self.assertIn("cannot reap adopted child", failure)

    def test_capture_process_notes_a_close_failure_beside_a_drain_failure(self) -> None:
        process = subprocess.Popen(
            [sys.executable, "--version"], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            start_new_session=True,
        )
        self.addCleanup(_kill_and_reap, process)
        self.enterContext(mock.patch.object(runner, "_spawn", return_value=(process, None)))
        limits = runner.RunLimits(budget_seconds=1, capture_limit=1024)
        with mock.patch.object(
            runner, "_drain", side_effect=RuntimeError("drain failed")
        ), mock.patch.object(runner, "_close", return_value="selector close failed"):
            with self.assertRaises(RuntimeError) as raised:
                runner.run([sys.executable, "--version"], limits=limits)
        self.assertIn("selector close failed", raised.exception.__notes__)
        with mock.patch.object(
            runner, "_drain", side_effect=RuntimeError("drain failed")
        ), mock.patch.object(runner, "_close", return_value=None):
            with self.assertRaises(RuntimeError) as raised:
                runner.run([sys.executable, "--version"], limits=limits)
        self.assertNotIn("__notes__", vars(raised.exception))

    def test_stop_adopted_reports_kill_and_remaining_failures_together(self) -> None:
        clock = mock.Mock()
        clock.monotonic.side_effect = [0.0, 2.0]
        with mock.patch.object(runner, "_children", return_value={99}), mock.patch.object(
            runner, "_kill_adopted", return_value="cannot signal adopted child 99"
        ), mock.patch.object(runner, "time", clock), mock.patch.object(
            runner, "_stop_remaining", return_value=runner.DESCENDANT_ERROR
        ):
            failure = runner._stop_adopted(set())
        self.assertEqual(failure, f"cannot signal adopted child 99; {runner.DESCENDANT_ERROR}")
        with mock.patch.object(
            runner, "_children", side_effect=[{99}, set()]
        ), mock.patch.object(
            runner, "_kill_adopted", return_value="cannot signal adopted child 99"
        ), mock.patch.object(runner.time, "sleep", return_value=None):
            self.assertEqual(runner._stop_adopted(set()), "cannot signal adopted child 99")
        enumeration_clock = mock.Mock()
        enumeration_clock.monotonic.side_effect = [0.0, 0.5]
        with mock.patch.object(
            runner, "_children", side_effect=[{99}, PermissionError("denied")]
        ), mock.patch.object(
            runner, "_kill_adopted", return_value="cannot signal adopted child 99"
        ), mock.patch.object(runner, "time", enumeration_clock), mock.patch.object(
            runner.time, "sleep", return_value=None
        ):
            combined = runner._stop_adopted(set())
        assert combined is not None
        self.assertIn("cannot signal adopted child 99", combined)
        self.assertIn("cannot enumerate the process table", combined)

    def test_simultaneous_group_and_adopted_failures_keep_the_group_first(self) -> None:
        group = f"{runner.CLEANUP_ERROR}; cannot signal process group: PermissionError: group denied"
        enumerating = True

        def children(_pid: int, *, strict: bool = True) -> set[int]:
            if not enumerating:
                raise PermissionError("enumeration denied")
            return set()

        def reap(_process: subprocess.Popen[bytes]) -> str:
            nonlocal enumerating
            enumerating = False
            return group

        with mock.patch.object(runner, "_reap", side_effect=reap), mock.patch.object(
            runner, "_children", side_effect=children
        ):
            result = runner.run(
                [sys.executable, "-c", "pass"], limits=runner.RunLimits(budget_seconds=math.inf)
            )
        self.assertEqual((result.execution, result.timed_out), ("error", True))
        assert result.error is not None
        self.assertTrue(result.error.startswith(group), result.error)
        self.assertIn("cannot enumerate the process table", result.error)
        self.assertIn("PermissionError: enumeration denied", result.error)

    def test_collect_root_vanished_is_silent_only_when_absent(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            missing = Path(directory) / "missing"
            present = Path(directory) / "present"
            present.mkdir()
            captured = io.StringIO()
            with mock.patch.object(
                runner, "_collect_root", side_effect=FileNotFoundError("vanished")
            ), contextlib.redirect_stderr(captured):
                self.assertIsNone(runner._collect_root_or_report(missing, 0.0))
                self.assertEqual(captured.getvalue(), "")
                self.assertIsNone(runner._collect_root_or_report(present, 0.0))
            self.assertIn("cannot collect stale scratch root", captured.getvalue())
            self.assertIn("vanished", captured.getvalue())


class _WorkerExitError(Exception):
    """Stands in for os._exit so the test process survives the worker's exit."""


class WorkerEntryTests(unittest.TestCase):
    def enter_worker(self, execute: Callable[[str], str]) -> tuple[list[int], Connection]:
        receiver, sender = multiprocessing.get_context("fork").Pipe(duplex=False)
        parent_copy = Connection(os.dup(receiver.fileno()), readable=True, writable=False)
        self.addCleanup(parent_copy.close)
        self.addCleanup(sender.close)
        mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())
        self.addCleanup(signal.pthread_sigmask, signal.SIG_SETMASK, mask)
        previous_handler = signal.getsignal(signal.SIGTERM)
        self.addCleanup(signal.signal, signal.SIGTERM, previous_handler)
        exits: list[int] = []

        def record_exit(status: int) -> NoReturn:
            exits.append(status)
            raise _WorkerExitError

        with (
            mock.patch.object(os, "_exit", side_effect=record_exit),
            mock.patch("resource.setrlimit"),
            self.assertRaises(_WorkerExitError),
        ):
            runner._worker_entry("work", execute, sender, receiver, mask)
        return exits, parent_copy

    def test_entry_sends_the_delivery_and_exits_zero(self) -> None:
        exits, delivered = self.enter_worker(lambda work: f"{work} delivered")
        self.assertEqual(exits, [0])
        self.assertEqual(delivered.recv(), "work delivered")

    def test_entry_sends_nothing_and_exits_one_when_execute_raises(self) -> None:
        def fail(work: str) -> str:
            raise RuntimeError(f"{work} failed")

        exits, delivered = self.enter_worker(fail)
        self.assertEqual(exits, [1])
        self.assertFalse(delivered.poll(0))


_SCENARIO = """import json, os, signal, subprocess, sys
sys.path.insert(0, {gate!r})
from quality_gate import runner

def present(*children):
    return [os.path.exists(f"/proc/{{child.pid}}") for child in children]

"""


class SupervisedProcessTests(FixtureCase):
    """Run each scenario in a process of its own, which supervises real workers and reports JSON."""

    def scenario(self, body: str, expected: object) -> str:
        script = self.base / "scenario.py"
        program = _SCENARIO.format(gate=str(GATE)) + textwrap.dedent(body)
        script.write_text(program, encoding="utf-8")
        result = subprocess.run(
            [*self.python_prefix(), str(script)], capture_output=True, text=True,
            preexec_fn=interruptible,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), expected)
        return result.stderr

    def test_an_interrupted_batch_stops_and_reaps_every_worker_before_the_caller_sees_it(self) -> None:
        for mode, shared in (("inherited", True), ("independent", False)):
            with self.subTest(mode=mode):
                self.scenario(f"""
                    unrelated = None
                    try:
                        process_mode = runner.ProcessSupervisor.Mode({mode!r})
                        with runner.ProcessSupervisor.supervise(process_mode) as processes:
                            unrelated = subprocess.Popen(["sleep", "30"])
                            workers = [processes.start(["sleep", "30"]) for _ in range(3)]
                            shared = [os.getpgid(child.pid) == os.getpgrp() for child in workers]
                            os.kill(os.getpid(), signal.SIGINT)
                    except KeyboardInterrupt as error:
                        seen = [type(error).__name__, present(*workers), present(unrelated), shared]
                    unrelated.kill()
                    print(json.dumps(seen))
                """, ["KeyboardInterrupt", [False] * 3, [True], [shared] * 3])

    def test_a_cleanup_problem_is_visible_and_keeps_the_interruption(self) -> None:
        body = """
            kill = subprocess.Popen.kill
            def denied(process):
                kill(process)
                raise PermissionError("fixture denies the signal")
            subprocess.Popen.kill = denied
            try:
                with runner.ProcessSupervisor.supervise(runner.ProcessSupervisor.Mode.INHERITED) as processes:
                    processes.start(["sleep", "30"])
                    INTERRUPT
            except BaseException as error:
                seen = [type(error).__name__, str(error), *getattr(error, "__notes__", [])]
            print(json.dumps([part.replace(str(processes.children[0].pid), "PID") for part in seen]))
        """
        problem = "cannot stop child PID: PermissionError: fixture denies the signal"
        errors = self.scenario(
            body.replace("INTERRUPT", 'raise KeyboardInterrupt("original")'),
            ["KeyboardInterrupt", "original", problem],
        )
        self.assertIn("fixture denies the signal", errors)
        self.scenario(body.replace("INTERRUPT", "pass"), ["UsageError", problem])

    def test_a_second_interruption_leaves_the_cleanup_problem_visible(self) -> None:
        errors = self.scenario("""
            kill = subprocess.Popen.kill
            def interrupted_kill(process):
                kill(process)
                os.kill(os.getpid(), signal.SIGINT)
                raise PermissionError("fixture denies the signal")
            subprocess.Popen.kill = interrupted_kill
            try:
                with runner.ProcessSupervisor.supervise(runner.ProcessSupervisor.Mode.INHERITED) as processes:
                    processes.start(["sleep", "30"])
                    raise KeyboardInterrupt("original")
            except KeyboardInterrupt as error:
                print(json.dumps(str(error.__context__ or error)))
        """, "original")
        self.assertIn("fixture denies the signal", errors)

    def test_an_interruption_during_a_launch_cannot_lose_the_child(self) -> None:
        self.scenario("""
            launch = subprocess.Popen
            started = []
            def interrupted_launch(*args, **options):
                started.append(launch(*args, **options))
                os.kill(os.getpid(), signal.SIGINT)
                return started[0]
            subprocess.Popen = interrupted_launch
            try:
                with runner.ProcessSupervisor.supervise(runner.ProcessSupervisor.Mode.INHERITED) as processes:
                    processes.start(["sleep", "30"])
            except KeyboardInterrupt:
                print(json.dumps(present(*started)))
        """, [False])

    def test_a_child_starts_with_the_signal_mask_of_its_caller(self) -> None:
        self.scenario("""
            signal.pthread_sigmask(signal.SIG_SETMASK, [signal.SIGUSR1])
            mask = "import signal; print(list(map(int, signal.pthread_sigmask(signal.SIG_BLOCK, []))))"
            with runner.ProcessSupervisor.supervise(runner.ProcessSupervisor.Mode.INHERITED) as processes:
                processes.start([sys.executable, "-I", "-c", mask]).wait()
        """, [signal.SIGUSR1])

    def test_a_supervisor_stops_only_the_children_it_started(self) -> None:
        self.scenario("""
            with runner.ProcessSupervisor.supervise(runner.ProcessSupervisor.Mode.INDEPENDENT) as outer:
                with runner.ProcessSupervisor.supervise(runner.ProcessSupervisor.Mode.INDEPENDENT) as inner:
                    stopped = inner.start(["sleep", "30"])
                    other = outer.start(["sleep", "30"])
                seen = present(stopped, other)
            print(json.dumps([*seen, *present(other)]))
        """, [False, True, False])

    def test_an_independent_child_that_exits_leaves_no_group_behind(self) -> None:
        self.scenario("""
            with runner.ProcessSupervisor.supervise(runner.ProcessSupervisor.Mode.INDEPENDENT) as processes:
                child = processes.start(["sh", "-c", "sleep 30 &"])
                seen = [child.wait(), runner._group_alive(child.pid)]
            print(json.dumps([*seen, runner._group_alive(child.pid)]))
        """, [0, True, False])

    def test_only_the_runner_launches_processes(self) -> None:
        launchers = {
            "subprocess": ("Popen", "run", "call", "check_", "get"),
            "os": ("system", "popen", "fork", "spawn", "posix_spawn"),
            "pty": ("",), "multiprocessing": ("",),
        }
        self.assertFalse((GATE / "docs").exists())
        offenders: list[str] = []
        sources = {*(GATE / "quality_gate").glob("*.py"), GATE / "qg.py"}
        for path in sorted(sources - {GATE / "quality_gate" / "runner.py"}):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                match node:
                    case ast.Call(func=ast.Attribute(value=ast.Name(id=module), attr=name)):
                        names = [name]
                    case ast.ImportFrom(module=str(module)):
                        names = [alias.name for alias in node.names]
                    case _:
                        continue
                offenders.extend(
                    f"{path.relative_to(GATE)}:{node.lineno}: {module}.{name}"
                    for name in names if name.startswith(launchers.get(module, ()))
                )
        self.assertEqual(offenders, [])


class RunnerHelperContractTests(unittest.TestCase):
    def test_publication_directory_stages_on_the_destination_filesystem(self) -> None:
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        active = directory / "active"
        active.mkdir()
        destination = directory / "destination"
        destination.mkdir()
        token = runner._scratch.set(runner._Scratch(active, -1))
        try:
            with runner.Scratch.publication(prefix="qg-publication-", dir=destination) as staged:
                self.assertEqual(Path(staged).parent, active)
        finally:
            runner._scratch.reset(token)
        other_filesystem = runner._Scratch(Path("/proc"), -1)
        for scratch in (None, other_filesystem):
            token = runner._scratch.set(scratch)
            try:
                with runner.Scratch.publication(prefix="qg-publication-", dir=destination) as staged:
                    self.assertEqual(Path(staged).parent, destination)
            finally:
                runner._scratch.reset(token)

    def test_owned_scratch_locks_and_removes_its_run_directory(self) -> None:
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        with runner._owned_scratch(directory) as scratch:
            self.assertEqual(scratch.directory.parent, directory)
            self.assertTrue(scratch.directory.is_dir())
            path = scratch.directory
            contender = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
            try:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(contender)
        self.assertFalse(path.exists())

    def test_owned_scratch_reports_creation_and_cleanup_failures(self) -> None:
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        with mock.patch.object(runner.Scratch, "directory", side_effect=OSError("denied")):
            with self.assertRaisesRegex(runner.UsageError, "cannot create a run directory"):
                with runner._owned_scratch(directory):
                    pass
        path = directory / "qg-run-fake"
        path.mkdir()
        temporary = mock.Mock()
        temporary.name = str(path)
        temporary.cleanup.side_effect = OSError("denied")
        with mock.patch.object(runner.Scratch, "directory", return_value=temporary):
            with self.assertRaisesRegex(runner.Scratch.CleanupError, "cannot remove the run directory"):
                with runner._owned_scratch(directory):
                    pass
            captured = io.StringIO()
            with contextlib.redirect_stderr(captured), self.assertRaisesRegex(RuntimeError, "body"):
                with runner._owned_scratch(directory):
                    raise RuntimeError("body")
        self.assertIn("cannot remove the run directory", captured.getvalue())

    def test_batch_child_snapshot_requires_subreaper_and_children(self) -> None:
        with (
            mock.patch.object(runner, "_subreaper_failure", return_value=None),
            mock.patch.object(runner, "_children", return_value={11, 12}),
        ):
            self.assertEqual(runner._batch_child_snapshot(), {11, 12})
        with mock.patch.object(runner, "_subreaper_failure", return_value="unavailable"):
            with self.assertRaisesRegex(
                runner.UsageError, "cannot make the batch a child subreaper: unavailable",
            ):
                runner._batch_child_snapshot()
        with (
            mock.patch.object(runner, "_subreaper_failure", return_value=None),
            mock.patch.object(runner, "_children", side_effect=PermissionError("denied")),
        ):
            with self.assertRaisesRegex(runner.UsageError, "cannot enumerate the process table"):
                runner._batch_child_snapshot()

    def test_proc_group_running_selects_live_group_members(self) -> None:
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        member = directory / "101"
        member.mkdir()
        (member / "stat").write_text("123 (sh) S 1 77 0 -1 0\n", encoding="utf-8")
        other = directory / "102"
        other.mkdir()
        (other / "stat").write_text("124 (sh) S 1 78 0 -1 0\n", encoding="utf-8")
        entries = [
            SimpleNamespace(name="101", path=str(member)),
            SimpleNamespace(name="102", path=str(other)),
            SimpleNamespace(name="ignored", path=str(directory)),
        ]
        with mock.patch.object(runner.os, "scandir", return_value=contextlib.nullcontext(entries)):
            self.assertTrue(runner._proc_group_running(77))
            self.assertFalse(runner._proc_group_running(79))
        with mock.patch.object(runner.os, "scandir", side_effect=OSError("denied")):
            with self.assertRaises(OSError):
                runner._proc_group_running(77)

    def test_reap_during_run_excludes_known_and_reports_enumeration_errors(self) -> None:
        with (
            mock.patch.object(runner, "_children", return_value={3, 4}),
            mock.patch.object(runner, "_wait_adopted", return_value=None) as wait_adopted,
            mock.patch.object(runner.os, "getpid", return_value=99),
        ):
            self.assertIsNone(runner._reap_during_run({3}))
            wait_adopted.assert_called_once_with({4})
        with mock.patch.object(runner, "_children", side_effect=OSError("denied")):
            failure = runner._reap_during_run(set())
        assert failure is not None
        self.assertIn("cannot enumerate the process table", failure)
        self.assertIn("denied", failure)

    def test_require_single_thread_refuses_live_threads(self) -> None:
        main = mock.Mock()
        worker = mock.Mock()
        worker.name = "worker"
        with (
            mock.patch.object(runner.threading, "main_thread", return_value=main),
            mock.patch.object(runner.threading, "enumerate", return_value=[main]),
        ):
            self.assertIsNone(runner._require_single_thread())
        with (
            mock.patch.object(runner.threading, "main_thread", return_value=main),
            mock.patch.object(runner.threading, "enumerate", return_value=[main, worker]),
        ):
            with self.assertRaisesRegex(runner.UsageError, "cannot fork with live threads: worker"):
                runner._require_single_thread()

    def test_run_budget_uses_deadline_when_active(self) -> None:
        self.assertEqual(runner._run_budget(30.0, 5.0), (30.0, 5.0))
        with runner.CheckDeadline.scope("check", 10.0, 4.0):
            with mock.patch.object(runner.time, "monotonic", return_value=11.0):
                self.assertEqual(runner._run_budget(30.0, 5.0), (3.0, 0.0))
        with runner.CheckDeadline.scope("check", 10.0, 4.0):
            with mock.patch.object(runner.time, "monotonic", return_value=20.0):
                self.assertEqual(runner._run_budget(30.0, 5.0), (0.0, 0.0))

    def test_scratch_command_wraps_only_emacs_batch_commands(self) -> None:
        directory = Path("/run/scratch")
        active = runner._Scratch(directory, -1)
        emacs = ("emacs", "-Q", "--batch", "--eval", "(princ 1)")
        self.assertEqual(
            runner._scratch_command(emacs, active),
            runner.Scratch.emacs_command(emacs, directory),
        )
        command = ("python3", "-c", "pass")
        self.assertEqual(runner._scratch_command(command, active), command)

    def test_scratch_root_absent_checks_lstat_and_notes_other_errors(self) -> None:
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        missing = directory / "missing"
        error = OSError("vanished")
        self.assertTrue(runner._scratch_root_absent(missing, error))
        self.assertFalse(vars(error).get("__notes__", ()))
        present = directory / "present"
        present.mkdir()
        self.assertFalse(runner._scratch_root_absent(present, OSError("present")))
        unreadable = OSError("denied")
        with mock.patch.object(Path, "lstat", side_effect=PermissionError("denied")):
            self.assertFalse(runner._scratch_root_absent(present, unreadable))
        self.assertEqual(unreadable.__notes__, ["cannot verify scratch root absence: denied"])


if __name__ == "__main__":
    unittest.main()
