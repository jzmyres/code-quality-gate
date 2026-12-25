"""Sample a suite's Linux process tree from the launching process."""

from __future__ import annotations

import errno
import math
import os
import sys
import threading
import time as time
from collections import defaultdict
from pathlib import Path
from types import TracebackType
from typing import NamedTuple, TypedDict, TypeGuard

INTERVAL_SECONDS = 0.1
_PROC = Path("/proc")
_NO_SAMPLE = "no live suite process was sampled"


class _TestMemory(TypedDict):
    """Record the process-memory observation for one test case."""
    peak_rss_mib: float | None
    samples: int
    memory_reason: str | None


class _WorkerMemory(TypedDict):
    """Record the memory observation for a single test worker."""
    worker_pid: int
    peak_rss_mib: float | None
    memory_reason: str | None


class _MemorySummary(TypedDict):
    """Record a suite's peak measurements and participating processes."""
    peak_pss_mib: float | None
    peak_rss_mib: float | None
    processes_at_peak_pss: int | None
    processes_at_peak_rss: int | None
    peak_pss_upper_bound: bool | None
    memory_reason: str | None
    workers: list[_WorkerMemory]


def memory_text(summary: _MemorySummary) -> str:
    """Describe the suite's peak memory in a phrase, or why no sample gives it."""
    if summary["peak_pss_mib"] is None:
        return f"peak memory not measured ({summary['memory_reason']})"
    bound = (
        " (upper bound: unreadable processes counted at resident size)"
        if summary["peak_pss_upper_bound"] else ""
    )
    return (
        f"peak {math.ceil(summary['peak_pss_mib'])} MiB PSS{bound}, "
        f"{summary['processes_at_peak_pss']} processes"
    )


class _Process(NamedTuple):
    parent: int
    group: int
    birth: int


class Boundary(NamedTuple):
    """Locate one test's wall-clock interval in the worker whose samples belong to it."""
    worker_pid: int
    started_at: float
    ended_at: float


def worker_pid[Value](pid: Value) -> int:
    """Validate and return the positive process ID of a suite worker."""
    if type(pid) is not int or pid <= 0:
        raise ValueError(f"worker_pid: expected a positive int, got {pid!r}")
    return pid


def _valid_time[Value](value: Value, minimum: float) -> TypeGuard[int | float]:
    return (type(value) is int or type(value) is float) and minimum <= value <= sys.float_info.max


def boundary[PID, Start, End](pid: PID, start: Start, end: End) -> Boundary:
    """Validate a worker PID and the wall-clock interval of an invoked test."""
    validated_pid = worker_pid(pid)
    if not _valid_time(start, 0):
        raise ValueError(f"started_at: expected a finite time >= 0, got {start!r}")
    if not _valid_time(end, start):
        raise ValueError(f"ended_at: expected a finite time >= started_at ({start!r}), got {end!r}")
    return Boundary(validated_pid, float(start), float(end))


def _process(directory: Path) -> _Process | None:
    try:
        fields = (directory / "stat").read_bytes().rsplit(b")", 1)[1].split()
    except (FileNotFoundError, ProcessLookupError):
        return None
    if fields[0] in (b"Z", b"X"):
        return None
    return _Process(int(fields[1]), int(fields[2]), int(fields[19]))


def _processes(proc: Path) -> dict[int, _Process]:
    return {
        int(path.name): process for path in proc.iterdir()
        if path.name.isdecimal() and (process := _process(path)) is not None
    }


def _kib(path: Path, field: str) -> int:
    prefix = field.encode()
    with path.open("rb") as source:
        for line in source:
            if line.startswith(prefix):
                return int(line.split()[1])
    if field == "VmRSS:":
        raise ProcessLookupError(errno.ESRCH, "process has no address space", str(path))
    raise OSError(f"{path}: {field} unavailable")


def _lost_address_space(error: OSError, directory: Path, process: _Process) -> bool:
    if error.errno in (errno.ESRCH, errno.ENODATA):
        return True
    if error.errno not in (None, errno.ENOENT):
        return False
    current = _process(directory)
    return current is None or current.birth != process.birth


class _MemoryUsage(NamedTuple):
    pss: int
    rss: int
    upper_bound: bool


def _resident(directory: Path, process: _Process) -> int | None:
    try:
        return _kib(directory / "status", "VmRSS:")
    except OSError as error:
        if _lost_address_space(error, directory, process):
            return None
        raise


def _memory(directory: Path, process: _Process) -> _MemoryUsage | None:
    rss = _resident(directory, process)
    if rss is None:
        return None
    try:
        pss = _kib(directory / "smaps_rollup", "Pss:")
    except PermissionError:
        return _MemoryUsage(rss, rss, upper_bound=True)
    except OSError as error:
        if _lost_address_space(error, directory, process):
            return None
        raise
    return _MemoryUsage(pss, rss, upper_bound=False)


def _descendants(processes: dict[int, _Process], roots: set[int]) -> list[int]:
    children = defaultdict(list)
    for pid, process in processes.items():
        children[process.parent].append(pid)
    ordered = list(roots)
    seen = roots.copy()
    for pid in ordered:
        new = set(children[pid]) - seen
        ordered.extend(new)
        seen.update(new)
    return ordered


def _totals(
    processes: dict[int, _Process], order: list[int], memory: dict[int, tuple[int, int]],
) -> dict[int, int]:
    rss = {pid: values[1] for pid, values in memory.items()}
    for pid in reversed(order):
        if pid in rss and (parent := processes[pid].parent) in rss:
            rss[parent] += rss[pid]
    return rss


def _mib(kib: int | None) -> float | None:
    return None if kib is None else round(kib / 1024, 3)


def _missing_test_sample(start: float | None, end: float | None) -> str:
    if start is None or end is None:
        return "test boundary unavailable"
    if end - start < INTERVAL_SECONDS:
        return "test shorter than one sample interval with no sample"
    return "no worker sample in the test interval"


class _SamplingThread(threading.Thread):
    def __init__(self, sampler: Sampler) -> None:
        super().__init__(name="qg-resources", daemon=True)
        self.sampler = sampler
        self.stop_requested = threading.Event()

    def run(self) -> None:
        sampler = self.sampler
        try:
            while not self.stop_requested.is_set():
                started = time.monotonic()
                sampler._sample()
                interval = INTERVAL_SECONDS if sampler._roots else 0.01
                self.stop_requested.wait(max(0.0, interval - (time.monotonic() - started)))
        except (OSError, ValueError, IndexError) as error:
            sampler.error = str(error)


class Sampler:
    """Record the session leader launched by this thread and its descendants."""

    def __init__(self, proc: Path = _PROC) -> None:
        self.proc = proc
        self.error: str | None = None
        self._roots: dict[int, int] = {}
        self.worker_argument: bytes | None = None
        self.direct_workers: set[int] = set()
        self._known: dict[int, int] = {}
        self._samples: dict[int | None, list[tuple[float, int]]] = defaultdict(list)
        self._peak_pss = (-1, 0)
        self._peak_rss = (-1, 0)
        self._peak_pss_upper_bound = False
        self._sample_upper_bound = False
        self._thread: _SamplingThread | None = None

    def __enter__(self) -> Sampler:
        self._children_path = (
            self.proc / str(os.getpid()) / "task" / str(threading.get_native_id()) / "children"
        )
        try:
            self._previous = self._children()
        except (OSError, ValueError) as error:
            self.error = str(error)
            return self
        self._thread = _SamplingThread(self)
        try:
            self._thread.start()
        except RuntimeError as error:
            self.error = str(error)
        return self

    def __exit__(
        self, _kind: type[BaseException] | None, _error: BaseException | None,
        _traceback: TracebackType | None,
    ) -> None:
        if self._thread is not None:
            self._thread.stop_requested.set()
            if self._thread.ident is not None:
                self._thread.join()
            self._thread = None

    def _children(self) -> set[int]:
        return set(map(int, self._children_path.read_text().split()))

    def _sample(self) -> None:
        timestamp = time.time()
        launched = self._children() - self._previous
        if not launched and not self._known:
            return
        processes = _processes(self.proc)
        roots = self._live_roots(processes, launched)
        order = _descendants(processes, roots | self._adopted(processes, roots))
        self._known = {pid: processes[pid].birth for pid in order}
        self._identify_workers(processes, order, roots)
        memory = self._read_memory(processes, order)
        if memory:
            self._record(timestamp, memory, _totals(processes, order, memory))

    def _live_roots(self, processes: dict[int, _Process], launched: set[int]) -> set[int]:
        self._roots.update({
            pid: processes[pid].birth for pid in launched & processes.keys()
            if processes[pid].parent == os.getpid() and processes[pid].group == pid
        })
        return {pid for pid, process in processes.items() if self._roots.get(pid) == process.birth}

    def _adopted(self, processes: dict[int, _Process], roots: set[int]) -> set[int]:
        return {
            pid for pid, process in processes.items()
            if process.parent == os.getpid()
            and (self._known.get(pid) == process.birth or process.group in roots)
        }

    def _worker_command(self, pid: int) -> list[bytes]:
        try:
            return (self.proc / str(pid) / "cmdline").read_bytes().split(b"\0")
        except FileNotFoundError:
            return []
        except OSError as error:
            raise OSError(f"cannot read worker {pid} command line: {error}") from error

    def _identify_workers(self, processes: dict[int, _Process], order: list[int], roots: set[int]) -> None:
        for pid in set(order) - self.direct_workers:
            if processes[pid].parent not in roots:
                continue
            if self.worker_argument is not None and self.worker_argument not in self._worker_command(pid):
                continue
            self.direct_workers.add(pid)

    def _read_memory(self, processes: dict[int, _Process], order: list[int]) -> dict[int, tuple[int, int]]:
        memory: dict[int, tuple[int, int]] = {}
        self._sample_upper_bound = False
        for pid in order:
            usage = _memory(self.proc / str(pid), processes[pid])
            if usage is None:
                continue
            memory[pid] = (usage.pss, usage.rss)
            self._sample_upper_bound |= usage.upper_bound
        return memory

    def _record(
        self, timestamp: float, memory: dict[int, tuple[int, int]], rss: dict[int, int],
    ) -> None:
        pss_total = sum(values[0] for values in memory.values())
        rss_total = sum(values[1] for values in memory.values())
        pss_peak = (pss_total, len(memory))
        if pss_peak > self._peak_pss:
            self._peak_pss = pss_peak
            self._peak_pss_upper_bound = self._sample_upper_bound
        rss_peak = (rss_total, len(memory))
        if rss_peak > self._peak_rss:
            self._peak_rss = rss_peak
        for pid, amount in rss.items():
            self._samples[pid].append((timestamp, amount))

    def _interval_rss(self, pid: int | None, start: float | None, end: float | None) -> list[int]:
        if start is None or end is None:
            return []
        return [
            rss for timestamp, rss in self._samples.get(pid, ()) if start <= timestamp <= end
        ]

    def test_memory(
        self, pid: int | None, start: float | None, end: float | None,
    ) -> _TestMemory:
        """Summarize samples that overlap the given worker's test interval."""
        values = self._interval_rss(pid, start, end)
        reason = self.error
        if reason is None and not values:
            reason = _missing_test_sample(start, end)
        return {
            "peak_rss_mib": None if reason else _mib(max(values)),
            "samples": len(values),
            "memory_reason": reason,
        }

    def summary(self, pids: set[int] | None = None) -> _MemorySummary:
        """Aggregate available resource samples for the workers covered by a suite run."""
        pss: int | None
        pss_count: int | None
        rss: int | None
        rss_count: int | None
        pss, pss_count = self._peak_pss
        rss, rss_count = self._peak_rss
        upper_bound: bool | None = self._peak_pss_upper_bound
        reason = None
        if pss < 0 or self.error:
            reason = self.error or _NO_SAMPLE
            pss = pss_count = rss = rss_count = upper_bound = None
        workers = self._roots if pids is None else pids
        return {
            "peak_pss_mib": _mib(pss),
            "peak_rss_mib": _mib(rss),
            "processes_at_peak_pss": pss_count,
            "processes_at_peak_rss": rss_count,
            "peak_pss_upper_bound": upper_bound,
            "memory_reason": reason,
            "workers": [self._worker(pid) for pid in sorted(workers)],
        }

    def _worker(self, pid: int) -> _WorkerMemory:
        samples = self._samples.get(pid, ())
        reason = self.error or ("no worker sample" if not samples else None)
        return {
            "worker_pid": pid,
            "peak_rss_mib": None if reason else _mib(max(rss for _, rss in samples)),
            "memory_reason": reason,
        }
