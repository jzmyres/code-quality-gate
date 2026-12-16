"""Unit tests for the bounded runner's pipe, reaping and group helpers."""
from __future__ import annotations

import ast
import contextlib
import importlib
import io
import multiprocessing
import os
import selectors
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from collections import deque
from collections.abc import Callable, Iterator
from multiprocessing.connection import Connection
from pathlib import Path
from types import SimpleNamespace
from contextlib import AbstractContextManager
from typing import IO, TYPE_CHECKING, NoReturn
from unittest import mock

from support import GATE
from support_runner import _detached_child_program, _kill_and_reap, _run_detached, write_siblings

from quality_gate.runner import _Worker

if TYPE_CHECKING:
    from quality_gate.runner import ChildProcess, ProcessSupervisor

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
                            [command], cwd=cwd, env={"PATH": "."}, limits=runner.RunLimits(budget_seconds=5),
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
                mock.patch.object(runner, "default_workers", return_value=workers),
            ):
                line = runner.set_check_pool()
                self.assertEqual(runner.CHECK_POOL, expected_pool)
                self.assertEqual(
                    line,
                    f"workers: {workers} logical workers; checks run up to {expected_pool} at once",
                )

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
            runner.concurrent_workers(((value, value) for value in values), str) as deliveries,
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

deadline = time.monotonic() + 3
while any(process_fields(pid)[0] not in (b"X", b"Z") for pid in pids):
    assert time.monotonic() < deadline, "grandchildren did not exit"
    time.sleep(0.01)

deadline = time.monotonic() + 1
while True:
    zombies = [pid for pid in pids if process_fields(pid)[:2] == [b"Z", gate_pid]]
    if not zombies or time.monotonic() >= deadline:
        break
    time.sleep(0.02)
print(len(zombies), *zombies)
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
            self.assertEqual(runner.default_workers(), 4)
            runner.set_cpu_unit("physical")
            self.assertEqual(runner.default_workers(), 2)
            runner.set_cpu_unit("physical")
            with self.assertRaisesRegex(runner.UsageError, "physical.*logical"):
                runner.set_cpu_unit("logical")
            with self.assertRaisesRegex(runner.UsageError, "cores.*logical.*physical"):
                runner.set_cpu_unit("cores")
            with mock.patch.object(runner.os, "sched_getaffinity", return_value={0, 2}):
                self.assertEqual(runner.default_workers(), 1)
            self.cpu_max.write_text("100000 100000\n", encoding="ascii")
            self.assertEqual(runner.default_workers(), 1)

    def test_inconsistent_topology_is_an_error_naming_the_file(self) -> None:
        topology = self.cgroup_root / "cpus"
        with (
            mock.patch.object(runner, "CPU_TOPOLOGY_ROOT", topology, create=True),
            mock.patch.object(runner, "_cpu_unit", None, create=True),
            mock.patch.object(runner.os, "sched_getaffinity", return_value={0, 1}),
        ):
            runner.set_cpu_unit("physical")
            cpu0 = topology / "cpu0/topology/thread_siblings"
            with self.assertRaises(runner.UsageError) as missing:
                runner.default_workers()
            self.assertIn(f"{cpu0}: expected a hexadecimal CPU mask", str(missing.exception))
            self.assertIn("content unavailable", str(missing.exception))
            for content in (b"1,3\n", b"2\n"):
                with self.subTest(content=content):
                    write_siblings(topology, {0: content})
                    with self.assertRaises(runner.UsageError) as invalid:
                        runner.default_workers()
                    self.assertEqual(
                        str(invalid.exception),
                        f"{cpu0}: expected a hexadecimal CPU mask that contains cpu0, got {content!r}",
                    )
            write_siblings(topology, {0: b"5\n", 1: b"6\n"})
            with self.assertRaises(runner.UsageError) as inconsistent:
                runner.default_workers()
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
                self.assertEqual(runner.default_workers(), expected)

    def test_default_workers_without_cgroup_v2(self) -> None:
        self.cgroup_membership.write_text("2:cpu:/user.slice/gate.scope\n", encoding="utf-8")
        self.cpu_max.write_text("300000 100000\n", encoding="utf-8")
        self.assertEqual(runner.default_workers(), 12)

    def test_default_workers_without_cpu_max(self) -> None:
        self.assertEqual(runner.default_workers(), 12)

    def test_default_workers_inherit_parent_quota_without_child_quota(self) -> None:
        self.parent_cpu_max.write_text("300000 100000\n", encoding="utf-8")
        self.assertEqual(runner.default_workers(), 3)

    def test_default_workers_use_tighter_of_parent_and_child_quotas(self) -> None:
        for parent, child in ((600000, 200000), (200000, 600000)):
            with self.subTest(parent=parent, child=child):
                self.parent_cpu_max.write_text(f"{parent} 100000\n", encoding="utf-8")
                self.cpu_max.write_text(f"{child} 100000\n", encoding="utf-8")
                self.assertEqual(runner.default_workers(), 2)

    def test_default_workers_walk_to_cgroup_root(self) -> None:
        (self.cgroup_root / "cpu.max").write_text("100000 100000\n", encoding="utf-8")
        self.parent_cpu_max.write_text("max 100000\n", encoding="utf-8")
        self.cpu_max.write_text("200000 100000\n", encoding="utf-8")
        self.assertEqual(runner.default_workers(), 1)

    def test_default_workers_reject_missing_cgroup_directory(self) -> None:
        self.cgroup_membership.write_text("0::/user.slice/missing.scope\n", encoding="utf-8")
        with self.assertRaises(OSError) as raised:
            runner.default_workers()
        self.assertIn(str(self.cgroup_root / "user.slice/missing.scope"), str(raised.exception))

    def test_default_workers_reject_invalid_ancestor_cpu_max(self) -> None:
        self.cpu_max.write_text("100000 100000\n", encoding="utf-8")
        content = b"invalid\n"
        self.parent_cpu_max.write_bytes(content)
        with self.assertRaises(OSError) as raised:
            runner.default_workers()
        self.assertIn(str(self.parent_cpu_max), str(raised.exception))
        self.assertIn(repr(content), str(raised.exception))

    def test_default_workers_reject_unreadable_ancestor_cpu_max(self) -> None:
        self.parent_cpu_max.mkdir()
        with self.assertRaises(OSError) as raised:
            runner.default_workers()
        self.assertIn(str(self.parent_cpu_max), str(raised.exception))
        self.assertIn("content unavailable", str(raised.exception))

    def test_default_workers_reject_invalid_cpu_max(self) -> None:
        for content in (b"invalid\n", b"300000 0\n", b"max nope\n", b"\xff 100000\n"):
            with self.subTest(content=content):
                self.cpu_max.write_bytes(content)
                with self.assertRaises(OSError) as raised:
                    runner.default_workers()
                self.assertIn(str(self.cpu_max), str(raised.exception))
                self.assertIn(repr(content), str(raised.exception))

    def test_default_workers_reject_unreadable_cpu_max(self) -> None:
        self.cpu_max.write_text("300000 100000\n", encoding="utf-8")
        with mock.patch.object(Path, "read_bytes", side_effect=PermissionError("permission denied")):
            with self.assertRaises(OSError) as raised:
                runner.default_workers()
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
        program = (
            "import os, signal\n"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            "data = b'x' * 65536\n"
            "while True:\n"
            "    os.write(1, data)\n"
        )
        start = time.monotonic()
        result = runner.run(
            [sys.executable, "-c", program],
            limits=runner.RunLimits(budget_seconds=0.4, grace_seconds=0.2),
        )
        self.assertEqual(result.execution, "budget")
        self.assertEqual(result.returncode, -signal.SIGKILL)
        self.assertGreater(result.output_bytes, runner.CAPTURE_LIMIT)
        self.assertTrue(result.output_truncated)
        self.assertLess(time.monotonic() - start, 8.0)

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
            if path == "/proc" and selector.register.called and not selector.close.called:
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
    @staticmethod
    def _state(pid: int) -> str:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
        return stat.rpartition(")")[2].split()[0]

    def test_a_zombie_group_is_not_alive(self) -> None:
        process = subprocess.Popen(["sh", "-c", "exit 0"], start_new_session=True)
        self.addCleanup(_kill_and_reap, process)
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if self._state(process.pid) == "Z":
                break
            time.sleep(0.01)
        else:
            self.fail("child did not become a zombie")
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
            "started = time.monotonic()\n"
            "limits = runner.RunLimits(budget_seconds=30)\n"
            "result = runner.run(['sh', '-c', 'sleep 0.2 & exit 0'], limits=limits)\n"
            "print(result.execution)\n"
            "print(time.monotonic() - started)\n"
        )
        completed = subprocess.run(
            [sys.executable, "-I", "-c", program],
            capture_output=True,
            text=True,
            timeout=40,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        execution, duration = completed.stdout.splitlines()
        self.assertEqual(execution, "completed")
        self.assertLess(float(duration), 5.0)

    def test_reaps_exited_adopted_children_during_run(self) -> None:
        result = runner.run(
            [sys.executable, "-I", "-c", ORPHAN_PROGRAM], limits=runner.RunLimits(budget_seconds=8)
        )
        self.assertEqual((result.execution, result.returncode), ("completed", 0), result)
        count, *pids = result.stdout_text.split()
        self.assertEqual(int(count), len(pids), result.stdout_text)
        self.assertEqual(int(count), 0, f"Retained zombie PIDs: {', '.join(pids)}")


class ChildProcessTests(unittest.TestCase):
    """The subreaper's reads of /proc and its cleanup decisions."""

    def test_kill_and_reap_reaps_a_child_without_its_own_group(self) -> None:
        process = subprocess.Popen(["sleep", "30"])
        self.addCleanup(process.wait)
        self.addCleanup(process.kill)
        self.assertIsNone(process.poll())
        self.assertNotEqual(process.pid, os.getpgid(process.pid))

        start = time.monotonic()
        _kill_and_reap(process)
        self.assertLess(time.monotonic() - start, 1.0)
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

        def popen(
            argv: tuple[str, ...], cwd: os.PathLike[str] | str | None, env: dict[str, str] | None, stdin: int,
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

        def listing(path: str) -> list[str]:
            if draining and path == "/proc":
                return [direct, known, unreadable, first, second]
            return [*os.listdir(path), known] if path == "/proc" else os.listdir(path)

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
        runner_os.listdir.side_effect = listing
        runner_os.waitpid.side_effect = ChildProcessError
        with (
            mock.patch.object(runner, "os", runner_os),
            mock.patch.object(runner, "_popen", side_effect=popen),
            mock.patch.object(runner, "_close", side_effect=close),
            mock.patch.object(runner, "_proc_fields", side_effect=fields),
        ):
            result = runner.run(
                [sys.executable, "-I", "-c", "pass"], limits=runner.RunLimits(budget_seconds=5)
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
                if path == "/proc" and pid_file.exists():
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

    def test_an_interrupted_cleanup_notes_each_failure(self) -> None:
        process = _FakeProcess([_timeout()])
        error = KeyboardInterrupt("primary interruption")
        captured = io.StringIO()
        with (
            mock.patch.object(runner, "_signal_group", return_value=None),
            mock.patch.object(runner, "_group_alive", return_value=False),
            mock.patch.object(runner, "_stop_adopted", return_value=runner.DESCENDANT_ERROR),
            contextlib.redirect_stderr(captured),
        ):
            runner._finish_interrupted(error, process, set())
        self.assertEqual(str(error), "primary interruption")
        self.assertIn("TimeoutExpired", error.__notes__[0])
        self.assertEqual(error.__notes__[1], runner.DESCENDANT_ERROR)
        self.assertIn("TimeoutExpired", captured.getvalue())
        self.assertIn(runner.DESCENDANT_ERROR, captured.getvalue())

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
        runner.run(["sh", "-c", program], limits=runner.RunLimits(budget_seconds=60))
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
            with patch:
                start = time.monotonic()
                _interrupt(pid_file, program)
                elapsed = time.monotonic() - start
            pid = int(pid_file.read_text(encoding="utf-8"))
            deadline = time.monotonic() + 5.0
            while _zombie(pid) and time.monotonic() < deadline:
                time.sleep(0.01)
        return elapsed, pid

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
            ), contextlib.redirect_stderr(captured):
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
        program = "import time; time.sleep(30)"
        real_reap = runner._reap
        signals_before_reap: list[signal.Signals] = []

        def reap(process: subprocess.Popen[bytes]) -> str | None:
            signals_before_reap[:] = [
                call.args[1] for call in signal_group.call_args_list if call.args[0] == process.pid
            ]
            reaped: str | None = real_reap(process)
            return reaped

        with (
            mock.patch.object(runner, "_group_alive", return_value=True),
            mock.patch.object(runner, "_signal_group", wraps=runner._signal_group)
            as signal_group,
            mock.patch.object(runner, "_reap", side_effect=reap),
        ):
            start = time.monotonic()
            result = runner.run(
                [sys.executable, "-c", program],
                limits=runner.RunLimits(budget_seconds=0.2, grace_seconds=0.2),
            )
            elapsed = time.monotonic() - start
        self.assertLess(elapsed, runner.CLEANUP_SECONDS + 8.0)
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
            [sys.executable, "-c", "pass"], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        self.addCleanup(_kill_and_reap, process)
        state = mock.Mock()
        with mock.patch.object(
            runner, "_drain", side_effect=RuntimeError("drain failed")
        ), mock.patch.object(runner, "_close", return_value="selector close failed"):
            with self.assertRaises(RuntimeError) as raised:
                runner._capture_process(process, state, 1024, set())
        self.assertIn("selector close failed", raised.exception.__notes__)
        with mock.patch.object(
            runner, "_drain", side_effect=RuntimeError("drain failed")
        ), mock.patch.object(runner, "_close", return_value=None):
            with self.assertRaises(RuntimeError) as raised:
                runner._capture_process(process, state, 1024, set())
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
            result = runner.run([sys.executable, "-c", "pass"], limits=runner.RunLimits(budget_seconds=5))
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

        with mock.patch.object(os, "_exit", side_effect=record_exit), self.assertRaises(_WorkerExitError):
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


class SupervisedProcessTests(unittest.TestCase):
    @contextlib.contextmanager
    def _supervision(self) -> Iterator[None]:
        try:
            yield
        except (AttributeError, NotImplementedError) as error:
            self.fail(f"runner supervision is not implemented: {error}")

    def assert_reaped(self, pid: int) -> None:
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return
            time.sleep(0.01)
        self.fail(f"process {pid} was not stopped and reaped")

    def start_sleeping(self, processes: ProcessSupervisor) -> ChildProcess:
        return processes.start([sys.executable, "-I", "-c", "import time; time.sleep(30)"])

    def test_an_interrupted_batch_stops_reaps_workers_and_keeps_unrelated_alive(self) -> None:
        with self._supervision():
            unrelated = subprocess.Popen(["sleep", "30"])
            self.addCleanup(_kill_and_reap, unrelated)
            with self.assertRaises(KeyboardInterrupt) as caught:
                with runner.supervised_processes(runner.ProcessMode.INHERITED) as processes:
                    children = [self.start_sleeping(processes) for _ in range(3)]
                    self.assertEqual({os.getpgid(child.pid) for child in children}, {os.getpgrp()})
                    raise KeyboardInterrupt("batch interrupted")
            self.assertEqual(str(caught.exception), "batch interrupted")
            self.assertIsNone(unrelated.poll())
            for child in children:
                self.assert_reaped(child.pid)

    def test_cleanup_failure_keeps_the_interruption_and_is_visible(self) -> None:
        with self._supervision():
            captured = io.StringIO()
            stop: Callable[[ChildProcess], str | None] = runner._stop_child

            def stop_with_failure(child: ChildProcess) -> str:
                self.assertIsNone(stop(child))
                return runner.CLEANUP_ERROR

            with (
                mock.patch.object(runner, "_stop_child", stop_with_failure),
                contextlib.redirect_stderr(captured),
            ):
                with self.assertRaises(KeyboardInterrupt) as caught:
                    with runner.supervised_processes(runner.ProcessMode.INHERITED) as processes:
                        child = self.start_sleeping(processes)
                        pid = child.pid
                        raise KeyboardInterrupt("primary interruption")
            error = caught.exception
            self.assertEqual(str(error), "primary interruption")
            self.assertIn(runner.CLEANUP_ERROR, error.__notes__)
            self.assertIn(runner.CLEANUP_ERROR, captured.getvalue())
            self.assert_reaped(pid)

    def test_cleanup_failure_without_an_interruption_raises_usage_error(self) -> None:
        with self._supervision():
            with mock.patch.object(runner, "_stop_child", return_value=runner.CLEANUP_ERROR):
                with self.assertRaises(runner.UsageError) as raised:
                    with runner.supervised_processes(runner.ProcessMode.INHERITED) as processes:
                        processes.start(["true"]).wait()
            self.assertIn(runner.CLEANUP_ERROR, str(raised.exception))

    def test_poll_wait_and_status_of_an_inherited_child(self) -> None:
        with self._supervision():
            process = mock.Mock(pid=101)
            process.poll.return_value = None
            child = runner.ChildProcess(process, runner.ProcessMode.INHERITED)
            self.assertIsNone(child.poll())
            self.assertFalse(child.settled)
            process.poll.return_value = 0
            self.assertEqual(child.poll(), 0)
            self.assertTrue(child.settled)
            with runner.supervised_processes(runner.ProcessMode.INHERITED) as processes:
                live = processes.start([sys.executable, "-I", "-c", "import time; time.sleep(0.2)"])
                self.assertEqual(live.pid, live.process.pid)
                self.assertIsNone(live.poll())
                self.assertEqual(live.wait(timeout=5), 0)
                self.assertEqual(live.poll(), 0)

    def test_inherited_wait_timeout_propagates_without_killing(self) -> None:
        with self._supervision():
            with runner.supervised_processes(runner.ProcessMode.INHERITED) as processes:
                child = self.start_sleeping(processes)
                pid = child.pid
                with self.assertRaises(subprocess.TimeoutExpired):
                    child.wait(timeout=0.05)
                self.assertIsNone(child.poll())
            self.assert_reaped(pid)

    def test_independent_wait_timeout_kills_and_reaps_its_group(self) -> None:
        with self._supervision():
            with tempfile.TemporaryDirectory() as directory:
                marker = Path(directory) / "descendant"
                code = (
                    "import pathlib, subprocess, sys, time\n"
                    "child = subprocess.Popen([sys.executable, '-I', '-c', 'import time; time.sleep(30)'])\n"
                    f"pathlib.Path({str(marker)!r}).write_text(str(child.pid))\n"
                    "time.sleep(30)\n"
                )
                with runner.supervised_processes(runner.ProcessMode.INDEPENDENT) as processes:
                    child = processes.start([sys.executable, "-I", "-c", code])
                    deadline = time.monotonic() + 5.0
                    while not marker.exists() and time.monotonic() < deadline:
                        time.sleep(0.01)
                    self.assertTrue(marker.exists())
                    descendant = int(marker.read_text(encoding="utf-8"))
                    self.assertEqual(os.getpgid(child.pid), child.pid)
                    self.assertNotEqual(child.pid, os.getpgrp())
                    self.assertEqual(os.getpgid(descendant), child.pid)
                    status = child.wait(timeout=0.1)
                self.assertTrue(child.timed_out)
                self.assertIsNone(child.cleanup_error)
                self.assertEqual(status, -signal.SIGKILL)
                self.assert_reaped(child.pid)
                self.assert_reaped(descendant)

    def test_independent_normal_exit_cleans_surviving_group_members(self) -> None:
        with self._supervision():
            with tempfile.TemporaryDirectory() as directory:
                marker = Path(directory) / "descendant"
                code = (
                    "import pathlib, subprocess, sys\n"
                    "child = subprocess.Popen([sys.executable, '-I', '-c', 'import time; time.sleep(30)'])\n"
                    f"pathlib.Path({str(marker)!r}).write_text(str(child.pid))\n"
                )
                with runner.supervised_processes(runner.ProcessMode.INDEPENDENT) as processes:
                    child = processes.start([sys.executable, "-I", "-c", code])
                    self.assertEqual(child.wait(timeout=5), 0)
                    descendant = int(marker.read_text(encoding="utf-8"))
                self.assert_reaped(child.pid)
                self.assert_reaped(descendant)

    def test_a_failed_launch_stops_previously_started_children(self) -> None:
        with self._supervision():
            with self.assertRaises(FileNotFoundError):
                with runner.supervised_processes(runner.ProcessMode.INHERITED) as processes:
                    first = self.start_sleeping(processes)
                    pid = first.pid
                    processes.start(["/no/such/runner-command"])
            self.assert_reaped(pid)

    def test_cleanup_keeps_another_supervised_worker_alive(self) -> None:
        with self._supervision():
            with runner.supervised_processes(runner.ProcessMode.INHERITED) as outer:
                with runner.supervised_processes(runner.ProcessMode.INHERITED) as inner:
                    stopped = self.start_sleeping(inner)
                    worker = self.start_sleeping(outer)
                self.assert_reaped(stopped.pid)
                self.assertIsNone(worker.poll())
            self.assert_reaped(worker.pid)

    def test_a_child_starts_with_the_signal_mask_of_its_caller(self) -> None:
        program = "import signal; print(*map(int, signal.pthread_sigmask(signal.SIG_BLOCK, [])))"
        expected = {int(number) for number in signal.pthread_sigmask(signal.SIG_BLOCK, [])}
        with self._supervision(), tempfile.TemporaryFile() as stream:
            with runner.supervised_processes(runner.ProcessMode.INHERITED) as processes:
                options = runner.ProcessOptions(stdout=stream)
                child = processes.start([sys.executable, "-I", "-c", program], options=options)
                self.assertEqual(child.wait(timeout=20), 0)
            stream.seek(0)
            self.assertEqual({int(number) for number in stream.read().split()}, expected)

    def test_an_interruption_during_a_launch_cannot_lose_the_child(self) -> None:
        launch = subprocess.Popen
        started: list[int] = []

        def interrupted_launch(
            argv: list[str], *, preexec_fn: Callable[[], object], start_new_session: bool, **_routing: object,
        ) -> subprocess.Popen[bytes]:
            process = launch(argv, preexec_fn=preexec_fn, start_new_session=start_new_session)
            started.append(process.pid)
            signal.raise_signal(signal.SIGINT)
            return process

        with self._supervision():
            with (
                self.assertRaises(KeyboardInterrupt),
                runner.supervised_processes(runner.ProcessMode.INHERITED) as processes,
                mock.patch.object(runner.subprocess, "Popen", interrupted_launch),
            ):
                self.start_sleeping(processes)
            self.assertEqual(len(started), 1)
            self.assert_reaped(started[0])

    def test_only_the_runner_launches_processes(self) -> None:
        launchers = {
            "subprocess": ("Popen", "run", "call", "check_", "get"),
            "os": ("system", "popen", "fork", "spawn", "posix_spawn"),
            "pty": ("",), "multiprocessing": ("",),
        }
        offenders = []
        owner = GATE / "quality_gate" / "runner.py"
        for path in (*sorted((GATE / "quality_gate").glob("*.py")), GATE / "qg.py", GATE / "tests" / "mutate_gate.py"):
            if path == owner:
                continue
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                    module, names = node.value.id, [node.attr]
                elif isinstance(node, ast.ImportFrom):
                    module, names = node.module or "", [alias.name for alias in node.names]
                else:
                    continue
                offenders.extend(
                    f"{path.relative_to(GATE)}:{node.lineno}: {module}.{name}"
                    for name in names if name.startswith(launchers.get(module, ()))
                )
        self.assertEqual(offenders, [])

    def test_inherited_stop_helpers_report_stop_and_wait_failures(self) -> None:
        with self._supervision():
            process = mock.Mock(pid=777)
            process.poll.return_value = 0
            child = runner.ChildProcess(process, runner.ProcessMode.INHERITED)
            self.assertIsNone(runner._stop_inherited(child))
            process.kill.assert_not_called()

            process = mock.Mock(pid=778)
            process.poll.return_value = None
            process.kill.side_effect = ProcessLookupError
            process.wait.return_value = 0
            self.assertIsNone(runner._stop_inherited(
                runner.ChildProcess(process, runner.ProcessMode.INHERITED)
            ))

            process = mock.Mock(pid=779)
            process.poll.return_value = None
            process.kill.side_effect = PermissionError("denied")
            process.wait.return_value = 0
            failure = runner._stop_inherited(runner.ChildProcess(process, runner.ProcessMode.INHERITED))
            assert failure is not None
            self.assertIn("cannot stop child 779", failure)

            process = mock.Mock(pid=780)
            process.poll.return_value = None
            process.wait.side_effect = _timeout()
            failure = runner._stop_inherited(runner.ChildProcess(process, runner.ProcessMode.INHERITED))
            assert failure is not None
            self.assertIn("cleanup did not confirm child 780", failure)

            process = mock.Mock(pid=781)
            process.poll.return_value = None
            process.wait.side_effect = OSError("wait failed")
            failure = runner._stop_inherited(runner.ChildProcess(process, runner.ProcessMode.INHERITED))
            assert failure is not None
            self.assertIn("cannot wait for child 781", failure)

    def test_independent_stop_helpers_report_reap_and_kill_failures(self) -> None:
        with self._supervision():
            settled = runner.ChildProcess(mock.Mock(pid=782), runner.ProcessMode.INDEPENDENT)
            settled.settled = settled.group_checked = True
            self.assertIsNone(runner._stop_independent(settled))

            process = mock.Mock(pid=783)
            child = runner.ChildProcess(process, runner.ProcessMode.INDEPENDENT)
            child.settled = True
            with mock.patch.object(runner, "_reap", return_value="reap failure") as reap:
                self.assertEqual(runner._stop_independent(child), "reap failure")
            reap.assert_called_once_with(process)
            self.assertTrue(child.group_checked)

            process = mock.Mock(pid=784)
            child = runner.ChildProcess(process, runner.ProcessMode.INDEPENDENT)
            with mock.patch.object(runner, "_kill_and_wait", return_value="kill failure") as kill:
                self.assertEqual(runner._stop_independent(child), "kill failure")
            kill.assert_called_once_with(process)
            self.assertTrue(child.settled)
            self.assertTrue(child.group_checked)

            inherited = runner.ChildProcess(mock.Mock(pid=785), runner.ProcessMode.INHERITED)
            with mock.patch.object(runner, "_stop_inherited", return_value="inherited failure"):
                self.assertEqual(runner._stop_child(inherited), "inherited failure")
            independent = runner.ChildProcess(mock.Mock(pid=786), runner.ProcessMode.INDEPENDENT)
            with mock.patch.object(runner, "_stop_independent", return_value="independent failure"):
                self.assertEqual(runner._stop_child(independent), "independent failure")

    def test_independent_timeout_without_a_recorded_returncode_waits_for_the_child(self) -> None:
        with self._supervision():
            process = mock.Mock(pid=787)
            process.returncode = None
            process.wait.side_effect = [_timeout(), 0]
            child = runner.ChildProcess(process, runner.ProcessMode.INDEPENDENT)
            child.cleanup_error = "prior cleanup failure"
            with mock.patch.object(runner, "_kill_and_wait", return_value="cleanup failed") as kill:
                status = child.wait(timeout=1)
            kill.assert_called_once_with(process)
            self.assertEqual(status, 0)
            self.assertTrue(child.timed_out)
            self.assertTrue(child.settled)
            self.assertTrue(child.group_checked)
            self.assertEqual(child.cleanup_error, "prior cleanup failure; cleanup failed")


if __name__ == "__main__":
    unittest.main()
