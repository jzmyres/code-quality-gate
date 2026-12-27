"""The one bounded subprocess runner.

Every subprocess the gate starts goes through this module.  Test workers and
mutation children belong to 'ProcessSupervisor.supervise', which stops and reaps them
when their block ends.  Everything else (repository helpers, tools and
test runs) goes through 'run': the child starts in its own process group, the whole group is
terminated at the budget (SIGTERM, then SIGKILL after a grace period) and
reaped, and output is captured up to a fixed byte limit.  Bytes beyond the
limit are counted and discarded. Rolling tails retain the combined output
and the last error output separately.

Policies and the tools lock name the commands to run.  One fixed program, '_LAUNCHER',
starts and becomes each of them; unlike a shell, it leaves their environment
unchanged.

The run has one wall-clock limit: 'checks._run_policy_checks' arms it with
SIGALRM and the handler raises 'CheckDeadline.TimeoutError'.  A context variable keeps the
current check, its deadline and its step, so the timeout can name the check and
the step that was running and a subprocess can share the check's budget.
"""
from __future__ import annotations

import base64
import contextlib
import contextvars
import ctypes
import errno
import fcntl
import json
import multiprocessing
import os
import re
import resource
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter, deque
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import InitVar, dataclass, field
from enum import StrEnum
from functools import partial
from multiprocessing.connection import Connection, wait
from multiprocessing.process import BaseProcess
from pathlib import Path
from types import FrameType
from typing import IO, ClassVar, Generic, NotRequired, TypedDict, TypeVar

from . import run_ledger
from .json_input import JsonObject, JsonValue, array, field as json_field, load_json, mapping, optional_field
from .policy import UsageError

CGROUP_ROOT = Path("/sys/fs/cgroup")
CGROUP_MEMBERSHIP = Path("/proc/self/cgroup")
CPU_TOPOLOGY_ROOT = Path("/sys/devices/system/cpu")
_cpu_unit: str | None = None
_SIBLING_MASK = re.compile(rb"[0-9a-fA-F]{1,8}(?:,[0-9a-fA-F]{8})*\n?")
CAPTURE_LIMIT = 1024 * 1024
TAIL_LIMIT = 4096
GRACE_SECONDS = 5.0
PROCESS_MEMORY_BOUND = 4 * 1024**3
CHECK_POOL = 1
CLEANUP_SECONDS = 1.0
DRAIN_AFTER_KILL_SECONDS = 1.0
_ADOPTED_CHILD_POLL_INTERVAL_SECONDS = 0.01
_PROCESS_GROUP_POLL_INTERVAL_SECONDS = 0.01
CLEANUP_ERROR = (
    f"cleanup did not confirm the process group gone within {CLEANUP_SECONDS:g} s"
)
DESCENDANT_ERROR = (
    "cleanup did not confirm the adopted descendants gone within "
    f"{CLEANUP_SECONDS:g} s"
)
_PR_SET_CHILD_SUBREAPER = 36
_PIPE_READ = 65536
_LAUNCHER = "/usr/bin/prlimit"
_ENV_LAUNCHER = "/usr/bin/env"
_ENVIRONMENT_TOKEN = "{environment}"
_MUTATION_LANG = "C"
_MUTATION_LC_ALL = "C.UTF-8"
_SINGLE_THREAD_ENVIRONMENT = {"OMP_NUM_THREADS": "1"}
_RUN_PREFIX = "qg-run-"
_STALE_AFTER_SECONDS = 6 * 60 * 60
_DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_READABLE, _EXECUTABLE = os.R_OK, os.X_OK
_OUTPUT_SHAPE = re.compile(r"[\s()]")
_wall_clock = time.time_ns


@dataclass(frozen=True)
class _Scratch:
    directory: Path
    fd: int


_scratch: contextvars.ContextVar[_Scratch | None] = contextvars.ContextVar("scratch", default=None)


class Scratch:
    """Own the run's temporary files, directories and scratch lifecycle."""

    LEFTOVER = "leftover"
    TEMPORARY_PATH_LIMIT = 10

    class CleanupError(UsageError):
        """Signal that the run completed and its scratch could not be removed."""

    @dataclass(frozen=True)
    class RunLeftover:
        """Name the paths left in one test run's temporary directory."""
        label: str
        entries: tuple[tuple[str, int], ...]

        @property
        def summary(self) -> str:
            """Bound the displayed names while counting the whole tree."""
            shown = ", ".join(
                name if count == 1 else f"{name} ({_temporary_count(count, 'path', 'paths')})"
                for name, count in self.entries[:Scratch.TEMPORARY_PATH_LIMIT]
            )
            more = len(self.entries) - Scratch.TEMPORARY_PATH_LIMIT
            if more > 0:
                shown = f"{shown}, and {more} more"
            total = sum(count for _, count in self.entries)
            prefix = f"{self.label}: " if self.label else ""
            return (
                f"{prefix}{_temporary_count(len(self.entries), 'entry', 'entries')} "
                f"({_temporary_count(total, 'path', 'paths')}) "
                f"left in the suite's TMPDIR: {shown}"
            )

        def location(self, reference: str) -> str:
            """Distinguish child runs of a single suite."""
            return f"{reference}: {self.label}" if self.label else reference

        def message(self, reference: str, entry: str) -> str:
            """Identify both the offending entry and the run that left it."""
            return f"{self.location(reference)}: {entry} left in the suite's TMPDIR"

    @staticmethod
    def directory(
        *, prefix: str, dir: Path | None = None,
    ) -> tempfile.TemporaryDirectory[str]:
        """Create scoped scratch with optional placement in an evidence directory."""
        directory = tempfile.TemporaryDirectory(prefix=prefix, dir=dir)
        run_ledger.register_temporary(Path(directory.name), prefix)
        return directory

    @staticmethod
    def test_directory(parent: Path | None = None) -> Path:
        """Create an empty directory for one test run's temporary files."""
        try:
            directory = Path(tempfile.mkdtemp(prefix="qg-t-", dir=parent))
        except OSError as error:
            raise UsageError(f"cannot create the temporary directory: {error}") from error
        run_ledger.register_temporary(directory, "qg-t-")
        return directory

    @staticmethod
    @contextlib.contextmanager
    def suite_directory(parent: Path | None = None) -> Iterator[Path]:
        """Remove the private directory even when execution or validation fails."""
        directory = Scratch.test_directory(parent)
        try:
            yield directory
        finally:
            try:
                if os.path.lexists(directory):
                    Scratch.make_writable(directory)
                    shutil.rmtree(directory)
            except OSError as error:
                raise UsageError(f"cannot remove the temporary directory {directory}: {error}") from error

    @staticmethod
    @contextlib.contextmanager
    def suite_environment(environment: Mapping[str, str]) -> Iterator[dict[str, str]]:
        """Isolate one test invocation under its configured temporary root."""
        with Scratch.suite_directory(Path(environment["TMPDIR"])) as temporary:
            yield {**environment, "TMPDIR": str(temporary)}

    @staticmethod
    def leftovers(directory: Path, label: str) -> tuple[Scratch.RunLeftover, ...]:
        """Inspect a successful run before its private directory is removed."""
        counts: Counter[str] = Counter()

        def fail(error: OSError) -> None:
            raise error

        try:
            for current, directories, files in os.walk(directory, onerror=fail):
                relative = Path(current).relative_to(directory)
                if relative.parts:
                    counts[relative.parts[0]] += len(directories) + len(files)
                else:
                    counts.update(directories)
                    counts.update(files)
        except OSError as error:
            raise UsageError(f"cannot list the temporary directory {directory}: {error}") from error
        if len(counts) > 0:
            return (Scratch.RunLeftover(label, tuple(sorted(counts.items()))),)
        return ()

    @staticmethod
    def file(*, dir: Path | None = None) -> IO[bytes]:
        """Open an unnamed binary scratch file."""
        return tempfile.TemporaryFile(dir=dir)

    @staticmethod
    def publication(*, prefix: str, dir: Path) -> tempfile.TemporaryDirectory[str]:
        """Stage a publication on the filesystem that will perform the rename."""
        active = _scratch.get()
        parent = (
            active.directory
            if active is not None and dir.stat().st_dev == active.directory.stat().st_dev
            else dir
        )
        return Scratch.directory(prefix=prefix, dir=parent)

    @staticmethod
    def make_writable(directory: Path) -> None:
        """Restore the owner's read, write and search bits on a tree's directories."""
        def unlock(path: Path) -> None:
            mode = path.lstat().st_mode
            if stat.S_ISDIR(mode):
                os.chmod(path, stat.S_IMODE(mode) | 0o700)

        unlock(directory)
        for current, directories, _files in os.walk(directory):
            base = Path(current)
            for name in directories:
                unlock(base / name)

    @staticmethod
    def emacs_command(argv: tuple[str, ...], directory: Path) -> tuple[str, ...]:
        """Put native compilation in a run directory before loading caller code."""
        if argv[1:] == ("-Q", "--batch", "--eval", "(princ emacs-version)"):
            return argv
        batch = argv.index("--batch")
        cache = json.dumps(str(directory / "eln"), ensure_ascii=False)
        setup = f"(when (featurep 'native-compile) (startup-redirect-eln-cache {cache}))"
        return (*argv[:batch + 1], "--eval", setup, *argv[batch + 1:])

    @staticmethod
    @contextlib.contextmanager
    def run(parent: Path | None = None) -> Iterator[None]:
        """Own one scratch root for the CLI and the subprocesses it starts."""
        interrupted = {signal.SIGINT, signal.SIGTERM}
        previous_handler = signal.signal(signal.SIGTERM, _terminate_run)
        previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, interrupted)
        previous_tempdir = tempfile.tempdir
        parent = Path(tempfile.gettempdir() if parent is None else parent).resolve()
        try:
            with _owned_scratch(parent) as active:
                token = _scratch.set(active)
                tempfile.tempdir = str(active.directory)
                try:
                    with run_ledger.activate(active.directory):
                        signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
                        cutoff = time.time() - _STALE_AFTER_SECONDS
                        sizes = [
                            size for path in parent.glob(f"{_RUN_PREFIX}*")
                            if (size := _collect_root_or_report(path, cutoff)) is not None
                        ]
                        if sizes:
                            noun = "root" if len(sizes) == 1 else "roots"
                            count = f"{len(sizes)} stale scratch {noun} ({sum(sizes)} bytes)"
                            print(f"check: removed {count}", file=sys.stderr)
                        yield
                finally:
                    signal.pthread_sigmask(signal.SIG_BLOCK, interrupted)
                    _scratch.reset(token)
                    tempfile.tempdir = previous_tempdir
        finally:
            try:
                signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
            finally:
                signal.signal(signal.SIGTERM, previous_handler)


def _temporary_count(count: int, singular: str, plural: str) -> str:
    return f"{count} {singular if count == 1 else plural}"


def _copy_directory(copy_root: Path, name: str) -> Path:
    path = copy_root / name
    path.mkdir(parents=True, exist_ok=True)
    return path


def _inherited_path(source_root: Path, copy_root: Path) -> str:
    """PATH, absolute, with each entry inside SOURCE_ROOT moved into COPY_ROOT."""
    source = Path(os.path.realpath(source_root))
    copy = Path(os.path.realpath(copy_root))
    entries = []
    for entry in os.get_exec_path():
        resolved = Path(os.path.realpath(entry))
        if resolved.is_relative_to(source):
            entries.append(str(copy / resolved.relative_to(source)))
        else:
            entries.append(str(resolved))
    return os.pathsep.join(entries)


def copy_environment(source_root: Path, copy_root: Path) -> dict[str, str]:
    """Build the explicit environment for a test running inside the copy."""
    environment = {
        "PATH": _inherited_path(source_root, copy_root),
        "LANG": _MUTATION_LANG,
        "LC_ALL": _MUTATION_LC_ALL,
        "PYTHONDONTWRITEBYTECODE": "1",
        "PWD": str(copy_root),
        **_SINGLE_THREAD_ENVIRONMENT,
    }
    workspace = copy_root.with_name(f"{copy_root.name}-environment")
    environment["HOME"] = str(_copy_directory(workspace, "home"))
    environment["TMPDIR"] = str(_copy_directory(workspace, "tmp"))
    return environment


def explicit_environment() -> dict[str, str]:
    """Build the explicit environment a child starts with, searching the gate's own executable path."""
    return {
        "PATH": os.pathsep.join(os.get_exec_path()),
        "TMPDIR": tempfile.gettempdir(),
        "LC_CTYPE": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
        **_SINGLE_THREAD_ENVIRONMENT,
    }


def environment_option() -> tuple[str, str]:
    """Ask 'bind_environment' to name the child's environment in its own command."""
    return "--environment", _ENVIRONMENT_TOKEN


def bind_environment(command: Iterable[str], environment: Mapping[str, str]) -> list[str]:
    """Give a child that asks for it the environment it starts with, as JSON."""
    return [json.dumps(environment) if argument == _ENVIRONMENT_TOKEN else argument for argument in command]


def _is_stale_root(directory: Path, cutoff: float) -> bool:
    info = directory.lstat()
    return stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and info.st_mtime < cutoff


def _collect_root(directory: Path, cutoff: float) -> int | None:
    if not _is_stale_root(directory, cutoff):
        return None
    fd = os.open(directory, _DIRECTORY_FLAGS)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return None
        if not os.path.samestat(os.fstat(fd), directory.lstat()):
            return None
        Scratch.make_writable(directory)
        size = os.fstat(fd).st_blocks * 512 + sum(
            path.lstat().st_blocks * 512 for path in directory.rglob("*")
        )
        shutil.rmtree(directory)
        return size
    finally:
        os.close(fd)


def _scratch_root_absent(directory: Path, error: OSError) -> bool:
    try:
        directory.lstat()
    except FileNotFoundError:
        return True
    except OSError as inspection:
        error.add_note(f"cannot verify scratch root absence: {inspection}")
    return False


def _collect_root_or_report(directory: Path, cutoff: float) -> int | None:
    try:
        return _collect_root(directory, cutoff)
    except OSError as error:
        if isinstance(error, FileNotFoundError) and _scratch_root_absent(directory, error):
            return None
        notes = vars(error).get("__notes__", ())
        message = f"check: cannot collect stale scratch root {directory}: {error}"
        print(message, *notes, sep="\n", file=sys.stderr)
    return None


def _terminate_run(signum: int, _frame: FrameType | None) -> None:
    raise SystemExit(128 + signum)


@contextlib.contextmanager
def _owned_scratch(parent: Path) -> Iterator[_Scratch]:
    try:
        temporary = Scratch.directory(prefix=_RUN_PREFIX, dir=parent)
    except OSError as error:
        raise UsageError(f"check: cannot create a run directory in {parent}: {error}") from error
    with contextlib.ExitStack() as lock:
        try:
            directory = Path(temporary.name)
            fd = os.open(directory, _DIRECTORY_FLAGS)
            lock.callback(os.close, fd)
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield _Scratch(directory, fd)
        finally:
            interrupted = sys.exc_info()[0] is not None
            try:
                temporary.cleanup()
            except OSError as error:
                message = f"check: cannot remove the run directory {temporary.name}: {error}"
                if not interrupted:
                    raise Scratch.CleanupError(message) from error
                print(message, file=sys.stderr)


def _child_environment(
    env: dict[str, str] | Path | None,
) -> tuple[dict[str, str] | None, tuple[str, ...]]:
    """Keep inherited and explicit environments separate when assigning scratch."""
    active = _scratch.get()
    if isinstance(env, Path):
        return None, (_ENV_LAUNCHER, f"TMPDIR={env}")
    if active is None:
        return env, ()
    if env is None:
        return None, (_ENV_LAUNCHER, f"TMPDIR={active.directory}")
    environment = env.copy()
    candidate = Path(environment.get("TMPDIR", str(active.directory))).resolve()
    temporary = candidate if candidate.is_relative_to(active.directory) else active.directory
    environment["TMPDIR"] = str(temporary)
    return environment, ()


def _scratch_command(command: tuple[str, ...], active: _Scratch) -> tuple[str, ...]:
    if command[1:3] == ("-Q", "--batch"):
        return Scratch.emacs_command(command, active.directory)
    return command


def read_child(argv: list[str], *, cwd: Path, budget: float) -> bytes:
    """Return complete output from a reader or report its execution failure."""
    result = run(argv, cwd=cwd, limits=RunLimits(budget_seconds=budget, capture_limit=None))
    if (result.execution, result.returncode) != ("completed", 0):
        detail = result.error or result.stderr_text.strip()
        raise OSError(f"{argv[0]}: {result.execution} (exit {result.returncode}): {detail}")
    return result.stdout


def _cpu_max_cores(content: bytes) -> int | None:
    quota, period = content.split()
    if not period.isdigit() or not (period_us := int(period)):
        raise ValueError
    if quota == b"max":
        return None
    if not quota.isdigit():
        raise ValueError
    return (int(quota) + period_us - 1) // period_us


def _cgroup_directory(root: Path, membership: Path) -> Path | None:
    for line in membership.read_text(encoding="utf-8").splitlines():
        if not line.startswith("0::"):
            continue
        relative = Path(line[3:].lstrip("/"))
        directory = root / relative
        if ".." in relative.parts or not directory.is_dir():
            raise OSError(f"{directory}: expected an existing cgroup directory under {root}")
        return directory
    return None


def _read_cpu_max(path: Path) -> int | None:
    try:
        content = path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as error:
        raise OSError(f"{path}: expected readable CPU quota, content unavailable: {error}") from error
    try:
        return _cpu_max_cores(content)
    except ValueError as error:
        raise OSError(f"{path}: expected a CPU quota and positive period, got {content!r}") from error


def _cgroup_ancestors(root: Path, membership: Path) -> Iterator[Path]:
    directory = _cgroup_directory(root, membership)
    if directory is None:
        return
    for ancestor in (directory, *directory.parents):
        yield ancestor
        if ancestor == root:
            break


class Workers:
    """Size, configure and run the gate's concurrent check workers."""
    LOGICAL = "logical"
    PHYSICAL = "physical"
    UNITS = (LOGICAL, PHYSICAL)

    @staticmethod
    def set_unit(unit: str) -> None:
        """Set the process's worker sizing unit before starting checks."""
        global _cpu_unit
        if unit not in Workers.UNITS:
            raise UsageError(f"CPU unit {unit!r} must be one of {', '.join(Workers.UNITS)}")
        if _cpu_unit is None:
            _cpu_unit = unit
        elif _cpu_unit != unit:
            raise UsageError(f"CPU unit is already set to {_cpu_unit!r}, cannot change to {unit!r}")

    @staticmethod
    def default() -> int:
        """Bound test concurrency using CPU affinity and any readable cgroup quota."""
        cpus = os.sched_getaffinity(0)
        affinity = _physical_cores(cpus) if _selected_cpu_unit() == Workers.PHYSICAL else len(cpus)
        quotas = (
            _read_cpu_max(ancestor / "cpu.max")
            for ancestor in _cgroup_ancestors(CGROUP_ROOT, CGROUP_MEMBERSHIP)
        )
        quota = min((value for value in quotas if value is not None), default=None)
        return max(1, min(affinity, quota if quota is not None else affinity))

    @staticmethod
    def set_pool() -> str:
        """Size the check pool from the worker count and return the startup log line."""
        global CHECK_POOL
        workers = Workers.default()
        CHECK_POOL = max(1, workers // 2)
        return f"workers: {workers} {_selected_cpu_unit()} workers; checks run up to {CHECK_POOL} at once"

    @staticmethod
    def pool() -> int:
        """Report the configured concurrent check limit."""
        return CHECK_POOL

    @staticmethod
    @contextlib.contextmanager
    def concurrent(
        jobs: Iterator[tuple[str, _Work]] | Callable[[], tuple[str, _Work] | None],
        execute: Callable[[_Work], _Delivery], *,
        limit: int | None = None, ordered: bool = True,
    ) -> Iterator[Iterator[_Delivery]]:
        """Deliver forked work in job order or completion order and clean up on exit.

        JOBS yields work in order, or supplies the next available work each time it is called.
        Up to LIMIT workers run at once, or the check pool's size without one.
        """
        known = _batch_child_snapshot()
        workers: deque[_Worker[_Delivery]] = deque()
        try:
            yield _worker_deliveries(
                jobs, execute, workers, CHECK_POOL if limit is None else limit, ordered=ordered,
            )
        finally:
            if (detail := _stop_workers(workers, known)) is not None:
                if (error := sys.exception()) is not None:
                    error.add_note(detail)
                else:
                    raise UsageError(detail)


def _thread_siblings(cpu: int) -> tuple[Path, bytes, int]:
    """Read the kernel mask of comma-separated 32-bit words, most significant first."""
    path = CPU_TOPOLOGY_ROOT / f"cpu{cpu}" / "topology" / "thread_siblings"
    expected = f"{path}: expected a hexadecimal CPU mask that contains cpu{cpu}"
    try:
        content = path.read_bytes()
    except OSError as error:
        raise UsageError(f"{expected}, content unavailable: {error}") from error
    if _SIBLING_MASK.fullmatch(content) is None:
        raise UsageError(f"{expected}, got {content!r}")
    mask = int(content.strip().replace(b",", b""), 16)
    if not mask & (1 << cpu):
        raise UsageError(f"{expected}, got {content!r}")
    return path, content, mask


def _physical_cores(cpus: set[int]) -> int:
    """Count distinct, disjoint sibling masks represented in the affinity mask."""
    groups: dict[int, Path] = {}
    for cpu in sorted(cpus):
        path, content, mask = _thread_siblings(cpu)
        if mask in groups:
            continue
        for other_mask, other_path in groups.items():
            if mask & other_mask:
                raise UsageError(
                    f"{path}: expected a mask identical to or disjoint from {other_path} "
                    f"(0x{other_mask:x}), got {content!r}"
                )
        groups[mask] = path
    return len(groups)


def _selected_cpu_unit() -> str:
    return _cpu_unit or Workers.LOGICAL


@dataclass
class CheckDeadline:
    """Track a check's start, allocation and current execution stage for timeout errors."""
    check: str
    started: float
    seconds: float
    step: str = "check setup"
    program: str | None = None
    output_tail: bytearray = field(default_factory=bytearray)

    class TimeoutError(UsageError):
        """The run exceeded the wall-clock limit of its checks' budgets."""

        def __init__(self, limit: float, allowance: float) -> None:
            scope = _check_deadline.get()
            check = scope.check if scope is not None else "unknown"
            step = scope.step if scope is not None else "unknown"
            super().__init__(
                f"the run exceeded its {limit:g} s limit "
                f"(its checks' budgets plus {allowance:g} s) during {check}: {step}"
            )

    @property
    def deadline(self) -> float:
        """Compute the absolute monotonic time at which the check exhausts its allowance."""
        return self.started + self.seconds

    @classmethod
    @contextlib.contextmanager
    def scope(cls, check: str, started: float, seconds: float) -> Iterator["CheckDeadline"]:
        """Set the current check, its deadline and the starting step name."""
        scope = cls(check, started, seconds)
        token = _check_deadline.set(scope)
        try:
            yield scope
        finally:
            _check_deadline.reset(token)

    @staticmethod
    def remaining(seconds: float) -> float:
        """The smaller of SECONDS and the current check's remaining time."""
        scope = _check_deadline.get()
        if scope is None:
            return seconds
        return max(0.0, min(seconds, scope.deadline - time.monotonic()))

    @staticmethod
    def mark(step: str) -> None:
        """Record the active operation so an enforced deadline identifies what it interrupted."""
        scope = _check_deadline.get()
        if scope is not None:
            scope.step = step


_check_deadline: contextvars.ContextVar[CheckDeadline | None] = (
    contextvars.ContextVar("check_deadline", default=None)
)


@dataclass(frozen=True)
class _MissingTools:
    language_for: Callable[[str], str | None]
    gaps: dict[str, str] = field(default_factory=dict)


_MISSING_TOOLS: contextvars.ContextVar[_MissingTools | None] = contextvars.ContextVar(
    "missing_tools", default=None
)


def record_missing_tool(tool: str, language: str | None) -> None:
    """Remember a tool whose lookup failed for the check being measured."""
    missing = _MISSING_TOOLS.get()
    if missing is not None and language is not None:
        missing.gaps[tool] = language


def _record_missing_command(
    command: str, cwd: os.PathLike[str] | str | None, env: dict[str, str] | None,
) -> None:
    """Record a bare command a failed launch could not find by name."""
    missing = _MISSING_TOOLS.get()
    if missing is None:
        return
    directory = Path.cwd() if cwd is None else Path(cwd)
    if directory.is_dir() and not any(
        os.path.lexists(directory / item / command) for item in os.get_exec_path(env)
    ):
        record_missing_tool(command, missing.language_for(command))


@contextlib.contextmanager
def missing_tools(language_for: Callable[[str], str | None]) -> Iterator[dict[str, str]]:
    """Collect failed tool lookups and their languages inside the block."""
    missing = _MissingTools(language_for)
    token = _MISSING_TOOLS.set(missing)
    try:
        yield missing.gaps
    finally:
        _MISSING_TOOLS.reset(token)


class DiagnosticReport(TypedDict):
    """Expose subprocess status and captured output in a check result."""
    argv: list[str] | None
    exit_code: int | None
    signal: int | None
    output_bytes: int
    output_tail: str
    output_truncated: bool
    error: NotRequired[str]


@dataclass
class Diagnostics:
    """Execution facts a JSON consumer can use without parsing stderr."""

    argv: list[str] | None = None
    exit_code: int | None = None
    signal: int | None = None
    output_bytes: int = 0
    output_tail: str = ""
    output_truncated: bool = False
    error: str | None = None

    def to_json(self) -> DiagnosticReport:
        """Serialize subprocess exit and bounded output without requiring the original streams."""
        document = DiagnosticReport(
            argv=self.argv, exit_code=self.exit_code, signal=self.signal,
            output_bytes=self.output_bytes, output_tail=self.output_tail,
            output_truncated=self.output_truncated,
        )
        if self.error is not None:
            document["error"] = self.error
        return document


REJECTED = "rejected"


@dataclass(frozen=True)
class ExecutionOutcome:
    """One value of RunResult.execution and what it means to a caller."""

    COMPLETED: ClassVar[str] = "completed"
    RUN_ERROR: ClassVar[str] = "error"
    BUDGET: ClassVar[str] = "budget"
    SIGNAL: ClassVar[str] = "signal"
    name: str
    completed: bool = False
    error: bool = False
    budget: bool = False
    signal: bool = False

    @classmethod
    def from_execution(cls, execution: str) -> "ExecutionOutcome":
        """The table's record for EXECUTION, or an unknown one with no flags."""
        outcome = _EXECUTION_OUTCOMES.get(execution)
        if outcome is None:
            return cls(execution)
        return outcome

    @classmethod
    def known(cls, execution: str) -> bool:
        """Report whether EXECUTION names a known execution outcome."""
        return execution in _EXECUTION_OUTCOMES


_EXECUTION_OUTCOMES = {
    ExecutionOutcome.COMPLETED: ExecutionOutcome(ExecutionOutcome.COMPLETED, completed=True),
    ExecutionOutcome.RUN_ERROR: ExecutionOutcome(ExecutionOutcome.RUN_ERROR, error=True),
    ExecutionOutcome.BUDGET: ExecutionOutcome(ExecutionOutcome.BUDGET, budget=True),
    ExecutionOutcome.SIGNAL: ExecutionOutcome(ExecutionOutcome.SIGNAL, signal=True),
}


def _memory_limit() -> int:
    """Respect any tighter inherited soft limit, which cannot exceed the hard limit."""
    soft, _hard = resource.getrlimit(resource.RLIMIT_DATA)
    return PROCESS_MEMORY_BOUND if soft == resource.RLIM_INFINITY else min(soft, PROCESS_MEMORY_BOUND)


def _launch_options() -> tuple[str, str]:
    """Set both limits before executing the command, even when its name starts with a dash."""
    return f"--data={_memory_limit()}", "--"


@dataclass
class RunResult:
    """The outcome of one bounded run."""

    argv: tuple[str, ...]
    execution: str
    returncode: int | None
    stdout: bytes = b""
    stderr: bytes = b""
    output_bytes: int = 0
    output_tail: bytes = b""
    output_truncated: bool = False
    duration_seconds: float = 0.0
    error: str | None = None
    timed_out: bool = False
    memory_bytes: int = field(default_factory=_memory_limit)
    stderr_tail: str = ""

    @property
    def memory_bound_text(self) -> str:
        """Render the process memory bound that applied to this run."""
        return RunLimits.memory_text(self.memory_bytes)

    def leftovers(self, environment: Mapping[str, str], label: str) -> tuple[Scratch.RunLeftover, ...]:
        """Inspect a mutation child's directory only after successful completion."""
        if (self.execution, self.returncode) != (ExecutionOutcome.COMPLETED, 0):
            return ()
        return Scratch.leftovers(Path(environment["TMPDIR"]), label)

    @staticmethod
    def _text(output_bytes: bytes) -> str:
        return output_bytes.decode("utf-8", "replace")

    @property
    def stdout_text(self) -> str:
        """Decode captured standard output with a replacement for invalid byte sequences."""
        return self._text(self.stdout)

    @property
    def stderr_text(self) -> str:
        """Decode captured standard error with a replacement for invalid byte sequences."""
        return self._text(self.stderr)

    @property
    def combined(self) -> bytes:
        """Provide captured stdout and stderr together with a separating newline when needed."""
        first = self.stdout
        second = self.stderr
        if first and second and not first.endswith(b"\n"):
            first += b"\n"
        return first + second

    @property
    def combined_text(self) -> str:
        """Decode both captured streams for predicates that inspect command output."""
        return self._text(self.combined)

    def diagnostics(self) -> Diagnostics:
        """Preserve the subprocess status and bounded output details for reporting."""
        exit_code = self.returncode
        signal_number = None
        if exit_code is not None and exit_code < 0:
            signal_number = -exit_code
            exit_code = None
        tail_bytes = self.output_tail[-TAIL_LIMIT:]
        return Diagnostics(
            argv=list(self.argv),
            exit_code=exit_code,
            signal=signal_number,
            output_bytes=self.output_bytes,
            output_tail=self._text(tail_bytes),
            output_truncated=self.output_bytes > len(tail_bytes),
            error=self.error,
        )


def _empty(
    argv: tuple[str, ...], *, error: str, started: float
) -> RunResult:
    return RunResult(
        argv=argv,
        execution=ExecutionOutcome.RUN_ERROR,
        returncode=None,
        error=error,
        duration_seconds=time.monotonic() - started,
    )


def _signal_group(pid: int, number: int) -> str | None:
    """Signal PID's group, or say why not; an absent group needs no signal."""
    try:
        os.killpg(pid, number)
    except ProcessLookupError:
        return None
    except OSError as error:
        return f"cannot signal process group {pid} with signal {int(number)}: {type(error).__name__}: {error}"
    return None


def _proc_fields(path: str) -> list[str] | None:
    """The fields after a process's name in /proc/PID/stat, or None if gone."""
    try:
        with open(path, "rb") as stream:
            record = stream.read()
    except (FileNotFoundError, ProcessLookupError):
        return None
    return record.rpartition(b")")[2].decode("utf-8", "surrogateescape").split()


def _proc_group_member(path: str, group: int) -> bool:
    try:
        fields = _proc_fields(path)
    except OSError:
        return True
    if fields is None:
        return False
    return len(fields) < 3 or (
        fields[2] == str(group) and fields[0] not in ("Z", "X")
    )


def _fields_of(name: str, *, strict: bool = True) -> list[str] | None:
    """Read one process record, skipping unreadable records during a run."""
    try:
        return _proc_fields(f"/proc/{name}/stat")
    except OSError as error:
        if not strict:
            return None
        raise OSError(
            f"cannot read the process record for pid {name}: "
            f"{type(error).__name__}: {error}"
        ) from error


def _child_pid(name: str, pid: int, *, strict: bool = True) -> int | None:
    """The pid NAME names, when its parent is PID."""
    fields = _fields_of(name, strict=strict)
    if fields is None or len(fields) < 2:
        return None
    return int(name) if fields[1] == str(pid) else None


def _enumeration_error(error: OSError) -> str:
    return (
        f"cannot enumerate the process table: "
        f"{type(error).__name__}: {error}"
    )


def _child_names(pid: int) -> set[str]:
    """Name PID's children from the list the kernel keeps for each of its threads.

    The cost is that of PID's own children, whatever else runs on the host. An exiting
    thread leaves its children to the main thread, so the main thread's list is read last,
    and that list must be readable.
    """
    main = str(pid)
    names: set[str] = set()
    for thread in sorted(os.listdir(f"/proc/{pid}/task"), key=main.__eq__):
        try:
            with open(f"/proc/{pid}/task/{thread}/children", encoding="ascii") as stream:
                names.update(stream.read().split())
        except (FileNotFoundError, ProcessLookupError):
            if thread == main:
                raise
    return names


def _children(pid: int, *, strict: bool = True) -> set[int]:
    """The pids whose parent is PID, read from /proc.

    Strict scans raise on unreadable records so cleanup can report an
    unconfirmed result. In-run scans skip unreadable records and retry on
    the next poll. An unreadable or absent process table always raises.
    """
    found: set[int] = set()
    for name in _child_names(pid):
        child = _child_pid(name, pid, strict=strict)
        if child is not None:
            found.add(child)
    return found


def _proc_group_running(pid: int) -> bool:
    with os.scandir("/proc") as entries:
        return any(
            _proc_group_member(f"{entry.path}/stat", pid)
            for entry in entries if entry.name.isdigit()
        )


def _group_alive(pid: int) -> bool:
    """Whether the group may still hold a live member.

    A group that answers the probe but cannot be inspected counts as alive off
    Linux; on Linux an unreadable process table raises OSError, so the caller
    can report why absence is unconfirmed.
    """
    try:
        os.killpg(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True
    return not sys.platform.startswith("linux") or _proc_group_running(pid)


def _group_absence(pid: int) -> tuple[bool, str | None]:
    """Whether the group is confirmed gone, and why it could not be inspected, if so."""
    try:
        return not _group_alive(pid), None
    except OSError as error:
        return False, f"cannot inspect process group {pid}: {type(error).__name__}: {error}"


def _subreaper_failure() -> str | None:
    """Why this process cannot adopt orphaned descendants, or None."""
    if not sys.platform.startswith("linux"):
        return f"PR_SET_CHILD_SUBREAPER is unavailable on {sys.platform}"
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        result = libc.prctl(_PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)
    except (OSError, AttributeError) as error:
        return f"prctl(PR_SET_CHILD_SUBREAPER) is unavailable: {error}"
    if result != 0:
        return (
            "prctl(PR_SET_CHILD_SUBREAPER) failed: "
            f"{os.strerror(ctypes.get_errno())}"
        )
    return None


def _kill_adopted(adopted: set[int]) -> str | None:
    """Stop and non-blockingly reap the children this process adopted, or say why not."""
    failures: list[str | None] = []
    for pid in sorted(adopted):
        group_failure = _signal_group(pid, signal.SIGKILL)
        failure = group_failure
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            failure = group_failure
        except OSError as error:
            detail = f"cannot signal adopted child {pid}: {type(error).__name__}: {error}"
            failure = _combine_cleanup(group_failure, detail)
        failures.append(failure)
    return _combine_cleanup(*failures, _wait_adopted(adopted))


def _wait_adopted(adopted: set[int]) -> str | None:
    """Reap exited adopted children without blocking on live ones, or say why not."""
    failures = []
    for pid in sorted(adopted):
        try:
            os.waitpid(pid, os.WNOHANG)
        except OSError as error:
            if not isinstance(error, ChildProcessError):
                failures.append(f"cannot reap adopted child {pid}: {type(error).__name__}: {error}")
    return _combine_cleanup(*failures)


def _reap_during_run(excluded: set[int]) -> str | None:
    """Reap available adoptees while the check and its pipes are active."""
    try:
        children = _children(os.getpid(), strict=False)
    except OSError as error:
        return _enumeration_error(error)
    return _wait_adopted(children - excluded)


def _stop_remaining(known: set[int]) -> str | None:
    """Tell whether an adopted child remains, or why that cannot be seen."""
    try:
        remaining = _children(os.getpid()) - known
    except OSError as error:
        return _enumeration_error(error)
    if remaining:
        return DESCENDANT_ERROR
    return None


def _stop_adopted(known: set[int]) -> str | None:
    """Kill and reap every adopted child, or return why absence is unconfirmed."""
    deadline = time.monotonic() + CLEANUP_SECONDS
    failures: dict[str, None] = {}
    try:
        while adopted := _children(os.getpid()) - known:
            if failure := _kill_adopted(adopted):
                failures[failure] = None
            if time.monotonic() >= deadline:
                return _combine_cleanup(*failures, _stop_remaining(known))
            time.sleep(_ADOPTED_CHILD_POLL_INTERVAL_SECONDS)
    except OSError as error:
        return _combine_cleanup(*failures, _enumeration_error(error))
    return _combine_cleanup(*failures)


_Work = TypeVar("_Work")
_Delivery = TypeVar("_Delivery")
_WORKER_SIGNALS = {signal.SIGALRM, signal.SIGINT, signal.SIGTERM}


def _worker_entry(
    work: _Work,
    execute: Callable[[_Work], _Delivery],
    sender: Connection,
    receiver: Connection,
    mask: set[int | signal.Signals],
) -> None:
    status = 1
    try:
        limit = _memory_limit()
        resource.setrlimit(resource.RLIMIT_DATA, (limit, limit))
        receiver.close()
        signal.signal(signal.SIGTERM, _terminate_run)
        signal.pthread_sigmask(signal.SIG_SETMASK, mask)
        sender.send(execute(work))
        status = 0
    finally:
        os._exit(status)


@dataclass(frozen=True)
class _Worker(Generic[_Delivery]):
    name: str
    process: BaseProcess
    receiver: Connection

    def close(self) -> None:
        self.process.join()
        self.process.close()
        self.receiver.close()


@contextlib.contextmanager
def _blocked_worker_signals() -> Iterator[set[int | signal.Signals]]:
    previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, _WORKER_SIGNALS)
    try:
        yield previous_mask
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)


def _missing_delivery(worker: _Worker[_Delivery]) -> UsageError:
    worker.process.join()
    return UsageError(
        f"check: {worker.name}: worker ended without a delivery (exit status {worker.process.exitcode}, "
        f"process memory bound {RunLimits.memory_bound()})"
    )


def _receive_worker(worker: _Worker[_Delivery]) -> _Delivery:
    ready = wait((worker.receiver, worker.process.sentinel))
    if worker.receiver not in ready:
        raise _missing_delivery(worker)
    try:
        delivery: _Delivery = worker.receiver.recv()
    except (EOFError, OSError) as error:
        raise _missing_delivery(worker) from error
    return delivery


def _stop_workers(workers: deque[_Worker[_Delivery]], known: set[int]) -> str | None:
    with _blocked_worker_signals():
        for worker in workers:
            worker.process.terminate()
        deadline = time.monotonic() + GRACE_SECONDS
        for worker in workers:
            worker.process.join(max(0.0, deadline - time.monotonic()))
        for worker in workers:
            worker.process.kill()
        for worker in workers:
            worker.close()
        return _stop_adopted(known)


def _start_worker(
    workers: deque[_Worker[_Delivery]], name: str, work: _Work, execute: Callable[[_Work], _Delivery],
) -> None:
    context = multiprocessing.get_context("fork")
    with _blocked_worker_signals() as previous_mask:
        _require_single_thread()
        receiver, sender = context.Pipe(duplex=False)
        try:
            with sender:
                process = context.Process(
                    target=_worker_entry, args=(work, execute, sender, receiver, previous_mask),
                )
                with contextlib.redirect_stdout(None), contextlib.redirect_stderr(None):
                    process.start()
                workers.append(_Worker(name, process, receiver))
        except BaseException:
            receiver.close()
            raise


def _next_scheduled_job(
    jobs: Iterator[tuple[str, _Work]] | Callable[[], tuple[str, _Work] | None],
) -> tuple[str, _Work] | None:
    if callable(jobs):
        return jobs()
    return next(jobs, None)


def _completed_worker(workers: deque[_Worker[_Delivery]]) -> _Worker[_Delivery]:
    ready = wait([worker.receiver for worker in workers])
    receiver = ready[0]
    return next(worker for worker in workers if worker.receiver is receiver)


def _worker_deliveries(
    jobs: Iterator[tuple[str, _Work]] | Callable[[], tuple[str, _Work] | None],
    execute: Callable[[_Work], _Delivery],
    workers: deque[_Worker[_Delivery]],
    limit: int,
    *,
    ordered: bool,
) -> Iterator[_Delivery]:
    while True:
        while len(workers) < limit and (job := _next_scheduled_job(jobs)) is not None:
            _start_worker(workers, *job, execute)
        if not workers:
            return
        worker = workers[0] if ordered else _completed_worker(workers)
        result = _receive_worker(worker)
        worker.process.join()
        with _blocked_worker_signals():
            workers.remove(worker)
            worker.close()
        yield result


def _require_single_thread() -> None:
    threads = set(threading.enumerate()) - {threading.main_thread()}
    if threads:
        names = ", ".join(sorted(thread.name for thread in threads))
        raise UsageError(f"check: cannot fork with live threads: {names}")


def _batch_child_snapshot() -> set[int]:
    if (detail := _subreaper_failure()) is not None:
        raise UsageError(f"check: cannot make the batch a child subreaper: {detail}")
    try:
        return _children(os.getpid())
    except OSError as error:
        raise UsageError(_enumeration_error(error)) from error


def _stop_inherited(process: subprocess.Popen[bytes]) -> str | None:
    """Kill and reap one child of the caller's own group, or say why that is unconfirmed."""
    try:
        process.kill()
        process.wait(timeout=CLEANUP_SECONDS)
    except (OSError, subprocess.TimeoutExpired) as error:
        return f"cannot stop child {process.pid}: {type(error).__name__}: {error}"
    return None


def _stop_independent(process: subprocess.Popen[bytes]) -> str | None:
    """Kill and reap one child and its group, or say why that is unconfirmed."""
    return _kill_and_wait(process) if process.poll() is None else _reap(process)


def _executable_file(program: str, candidates: list[str]) -> str:
    """Return the first of PROGRAM's CANDIDATES that can run, or raise the error a launch would."""
    for path in candidates:
        if os.path.isfile(path) and os.access(path, _EXECUTABLE):
            return path
    code = errno.EACCES if any(map(os.path.lexists, candidates)) else errno.ENOENT
    raise OSError(code, os.strerror(code), program)


def _interpreter(path: str) -> str:
    """Return the interpreter that the script at PATH names, or PATH for any other executable."""
    if not os.access(path, _READABLE):
        return path
    with open(path, "rb") as stream:
        line = stream.readline(_PIPE_READ)
    words = line[2:].split() if line.startswith(b"#!") else []
    return os.fsdecode(words[0]) if words else path


def _require_executable(
    command: Sequence[str], cwd: os.PathLike[str] | str | None, env: dict[str, str] | None,
) -> None:
    """Refuse a COMMAND that cannot start, which '_LAUNCHER' reports only by its exit status.

    'Popen' itself refuses a null byte in any argument.
    """
    directory, program = cwd or "", command[0]
    if "\0" in program:
        return
    entries = [""] if "/" in program else os.get_exec_path(env)
    path = _executable_file(program, [os.path.join(directory, entry, program) for entry in entries])
    interpreter = _interpreter(path)
    _executable_file(interpreter, [os.path.join(directory, interpreter)])


class ProcessSupervisor:
    """Start children in one execution mode, then stop and reap exactly those."""

    class Mode(StrEnum):
        """Select whether workers share the caller's process group or own their group."""
        INHERITED = "inherited"
        INDEPENDENT = "independent"

    @dataclass(frozen=True, kw_only=True)
    class Options:
        """Route one child's working directory, environment and standard streams."""
        cwd: os.PathLike[str] | str | None = None
        env: dict[str, str] | None = None
        stdin: int | IO[bytes] | None = None
        stdout: int | IO[bytes] | None = None
        stderr: int | IO[bytes] | None = None

    def __init__(self, mode: "ProcessSupervisor.Mode") -> None:
        self.mode = mode
        self.children: list[subprocess.Popen[bytes]] = []

    def start(
        self, argv: Sequence[str], *, options: "ProcessSupervisor.Options | None" = None,
    ) -> subprocess.Popen[bytes]:
        """Launch one child in the supervisor's execution mode.

        Signals wait until the child is recorded, so an interruption cannot lose it.
        The child itself starts with the caller's signal mask.
        """
        routing = ProcessSupervisor.Options() if options is None else options
        _require_executable(argv, routing.cwd, routing.env)
        with run_ledger.changing_state():
            question = run_ledger.ask(argv, routing.cwd, routing.env, None)
            started_ns = _wall_clock() if question is not None else 0
            with _blocked_worker_signals() as caller_mask:
                child = subprocess.Popen(
                    [_LAUNCHER, *_launch_options(), *argv],
                    cwd=routing.cwd,
                    env=routing.env,
                    stdin=routing.stdin,
                    stdout=routing.stdout,
                    stderr=routing.stderr,
                    start_new_session=self.mode is ProcessSupervisor.Mode.INDEPENDENT,
                    preexec_fn=partial(signal.pthread_sigmask, signal.SIG_SETMASK, caller_mask),
                )
                self.children.append(child)
            if question is not None:
                scope = _check_deadline.get()
                run_ledger.record(
                    question, scope.check if scope is not None else None, started_ns, 0.0,
                )
        return child

    @staticmethod
    def script_command(script: Path, arguments: Sequence[str], *, prefix: Sequence[str]) -> list[str]:
        """Build a command that runs SCRIPT with ARGUMENTS after PREFIX."""
        return [*prefix, str(script), *arguments]

    def close(self) -> str | None:
        """Stop and reap every child, or say why that is unconfirmed."""
        stop = (
            _stop_independent
            if self.mode is ProcessSupervisor.Mode.INDEPENDENT
            else _stop_inherited
        )
        return _combine_cleanup(*[stop(child) for child in self.children])

    @classmethod
    @contextlib.contextmanager
    def supervise(cls, mode: "ProcessSupervisor.Mode") -> Iterator["ProcessSupervisor"]:
        """Own the children launched inside the block until each is stopped and reaped."""
        supervisor = cls(mode)
        try:
            yield supervisor
        finally:
            with _blocked_worker_signals():
                if (detail := supervisor.close()) is not None:
                    if (error := sys.exception()) is None:
                        raise UsageError(detail)
                    error.add_note(detail)
                    print(detail, file=sys.stderr, flush=True)


@dataclass
class _Capture:
    limit: int
    buffers: dict[str, bytearray] = field(
        default_factory=lambda: {"stdout": bytearray(), "stderr": bytearray()}
    )
    total: int = 0
    captured: int = 0
    close_error: str | None = None
    tail: bytearray = field(default_factory=bytearray)
    stderr_tail: bytearray = field(default_factory=bytearray)

    def add(self, name: str, chunk: bytes) -> None:
        self.total += len(chunk)
        room = self.limit - self.captured
        if room > 0:
            take = min(room, len(chunk))
            self.buffers[name].extend(chunk[:take])
            self.captured += take
        tails = (self.tail, self.stderr_tail) if name == "stderr" else (self.tail,)
        for tail in tails:
            tail.extend(chunk)
            del tail[:-TAIL_LIMIT]

    @property
    def truncated(self) -> bool:
        return self.total > self.captured


@dataclass
class _DrainState:
    deadline: float
    grace_seconds: float
    program: InitVar[str]
    tail: bytearray = field(default_factory=bytearray)
    execution: str = "completed"
    terminated_at: float | None = None
    killed: bool = False
    hard_deadline: float | None = None
    signal_failure: str | None = None
    adopted_failure: str | None = None

    def __post_init__(self, program: str) -> None:
        if scope := _check_deadline.get():
            scope.program = program
            scope.output_tail = self.tail

    def advance(self, now: float, pid: int) -> None:
        if self.terminated_at is None and now >= self.deadline:
            self.execution = "budget"
            self.signal_failure = _combine_cleanup(self.signal_failure, _signal_group(pid, signal.SIGTERM))
            self.terminated_at = now
        if self._grace_expired(now):
            self.signal_failure = _combine_cleanup(self.signal_failure, _signal_group(pid, signal.SIGKILL))
            self.killed = True
            self.hard_deadline = now + DRAIN_AFTER_KILL_SECONDS

    def _grace_expired(self, now: float) -> bool:
        return (
            self.terminated_at is not None
            and not self.killed
            and now >= self.terminated_at + self.grace_seconds
        )

    def past_hard_deadline(self, now: float) -> bool:
        return (
            self.hard_deadline is not None
            and now >= self.hard_deadline
        )

    def poll_interval(self) -> float:
        return 0.1 if self.terminated_at is None else 0.05

    def timeout(self, now: float) -> float:
        interval = self.poll_interval()
        if self.terminated_at is None:
            return max(0.0, min(interval, self.deadline - now))
        if self.killed:
            return interval
        return max(
            0.0,
            min(interval, self.terminated_at + self.grace_seconds - now),
        )


def _read_chunk(fd: int) -> bytes | None:
    try:
        return os.read(fd, _PIPE_READ)
    except BlockingIOError:
        return None
    except OSError:
        return b""


def _read_ready(
    events: list[tuple[selectors.SelectorKey, int]],
    selector: selectors.BaseSelector,
    streams: dict[str, IO[bytes]],
    capture: _Capture,
) -> None:
    for key, _mask in events:
        fd = key.fd
        name: str = key.data
        chunk = _read_chunk(fd)
        if chunk:
            capture.add(name, chunk)
        elif chunk == b"":
            selector.unregister(fd)
            try:
                streams[name].close()
            except OSError as error:
                capture.close_error = _combine_cleanup(
                    capture.close_error, f"cannot close the {name} stream: {type(error).__name__}: {error}",
                )
            else:
                del streams[name]


def _finished(process: subprocess.Popen[bytes], selector: selectors.BaseSelector) -> bool:
    """Whether the leader exited and its group is gone; cleanup reports a group it cannot inspect."""
    if selector.get_map():
        return False
    if process.poll() is None:
        return False
    try:
        return not _group_alive(process.pid)
    except OSError:
        return False


@dataclass(frozen=True)
class _Pipes:
    selector: selectors.BaseSelector
    streams: dict[str, IO[bytes]]



def _drain(
    process: subprocess.Popen[bytes],
    pipes: _Pipes,
    capture: _Capture,
    state: _DrainState,
    excluded: set[int],
) -> str:
    last_reap = float("-inf")
    while True:
        now = time.monotonic()
        state.advance(now, process.pid)
        if _finished(process, pipes.selector):
            break
        if state.past_hard_deadline(now):
            break
        interval = state.poll_interval()
        if now >= last_reap + interval:
            last_reap = now
            state.adopted_failure = _combine_cleanup(state.adopted_failure, _reap_during_run(excluded))
            now = time.monotonic()
        until_reap = max(0.0, last_reap + interval - now)
        events = pipes.selector.select(min(state.timeout(now), until_reap))
        _read_ready(events, pipes.selector, pipes.streams, capture)
    return state.execution


def _close(selector: selectors.BaseSelector, streams: dict[str, IO[bytes]]) -> str | None:
    """Close every capture resource and report each failure in order."""
    failures: list[str] = []
    try:
        selector.close()
    except OSError as error:
        failures.append(f"cannot close the capture selector: {type(error).__name__}: {error}")
    for name, stream in streams.items():
        try:
            stream.close()
        except OSError as error:
            failures.append(f"cannot close the {name} stream: {type(error).__name__}: {error}")
    return "; ".join(failures) if failures else None


def _kill_and_wait(process: subprocess.Popen[bytes]) -> str | None:
    """Kill the group, reporting why its absence is unconfirmed, if it is.

    The leader is polled every turn: an unreaped zombie of the leader is what
    keeps the group looking alive where 'killpg' cannot tell, so reaping it is
    part of showing the group gone. None means the group was confirmed gone
    and the leader was waited for within the deadline.
    """
    now = time.monotonic()
    deadline = now + CLEANUP_SECONDS
    gone = False
    signal_failure: str | None = None
    inspection: str | None = None
    while now < deadline:
        signal_failure = _combine_cleanup(signal_failure, _signal_group(process.pid, signal.SIGKILL))
        process.poll()
        absent, inspection = _group_absence(process.pid)
        now = time.monotonic()
        if absent:
            gone = now <= deadline
            break
        delay = max(0.0, min(_PROCESS_GROUP_POLL_INTERVAL_SECONDS, deadline - now))
        time.sleep(delay)
        now = time.monotonic()
    try:
        process.wait(timeout=max(0.0, deadline - time.monotonic()))
    except (OSError, subprocess.TimeoutExpired) as error:
        failure = _combine_cleanup(signal_failure, inspection)
        return _wait_failure(process.pid, error, gone=gone, signal_failure=failure)
    if not gone:
        failure = _combine_cleanup(signal_failure, inspection)
        return _wait_failure(process.pid, None, gone=gone, signal_failure=failure)
    return signal_failure


def _wait_failure(
    pid: int, error: OSError | subprocess.TimeoutExpired | None, *, gone: bool, signal_failure: str | None,
) -> str:
    """Assemble why cleanup is unconfirmed after a wait or a surviving group."""
    detail = CLEANUP_ERROR
    if signal_failure is not None:
        detail = f"{detail}; {signal_failure}"
    if error is not None:
        detail = f"{detail}; cannot wait for process {pid}: {type(error).__name__}: {error}"
    return detail if not gone else detail.removeprefix(f"{CLEANUP_ERROR}; ")


def _reap(process: subprocess.Popen[bytes]) -> str | None:
    """Wait for the leader, and report why the group was not confirmed gone.

    A group that cannot be inspected goes to _kill_and_wait, which inspects it
    again and reports the failure.
    """
    try:
        process.wait(timeout=CLEANUP_SECONDS)
    except subprocess.TimeoutExpired:
        return _kill_and_wait(process)
    except OSError as error:
        failed = f"cannot wait for process {process.pid}: {type(error).__name__}: {error}"
        return _combine_cleanup(_kill_and_wait(process), failed)
    gone, _uninspected = _group_absence(process.pid)
    return None if gone else _kill_and_wait(process)


def _combine_cleanup(*details: str | None) -> str | None:
    return "; ".join(dict.fromkeys(detail for detail in details if detail)) or None


def _finish_interrupted(
    error: BaseException, process: subprocess.Popen[bytes], known: set[int], prior: str | None = None,
) -> None:
    """Clean up an interrupted run and attach diagnostics to the primary error."""
    group_error = _kill_and_wait(process)
    group = None if group_error is None else f"process group {process.pid}: {group_error}"
    for detail in filter(None, (group, _stop_adopted(known), prior)):
        error.add_note(detail)
        print(detail, file=sys.stderr, flush=True)


def _execution_fields(
    execution: str, returncode: int | None, cleanup_error: str | None,
) -> tuple[str, str | None, bool]:
    """The run's outcome split into execution, error and timeout flag."""
    if cleanup_error is not None:
        return ExecutionOutcome.RUN_ERROR, cleanup_error, True
    if execution != ExecutionOutcome.BUDGET and returncode is not None and returncode < 0:
        return ExecutionOutcome.SIGNAL, None, False
    return execution, None, execution == ExecutionOutcome.BUDGET


def _run_budget(
    budget_seconds: float, grace_seconds: float
) -> tuple[float, float]:
    if _check_deadline.get() is None:
        return budget_seconds, grace_seconds
    return CheckDeadline.remaining(budget_seconds), 0.0


def _popen(
    command: tuple[str, ...],
    cwd: os.PathLike[str] | str | None,
    env: dict[str, str] | Path | None,
    stdin: int,
) -> subprocess.Popen[bytes]:
    active = _scratch.get()
    environment, prefix = _child_environment(env)
    try:
        _require_executable(command, cwd, environment)
        if active is None:
            launched = command
            inherited: tuple[int, ...] = ()
        else:
            launched = _scratch_command(command, active)
            inherited = (active.fd,)
        return subprocess.Popen(
            [_LAUNCHER, *_launch_options(), *prefix, *launched],
            cwd=cwd,
            env=environment,
            stdin=stdin,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            pass_fds=inherited,
        )
    except FileNotFoundError as error:
        if error.filename == command[0]:
            _record_missing_command(command[0], cwd, environment)
        raise


def _spawn(
    argv: tuple[str, ...],
    cwd: os.PathLike[str] | str | None,
    env: dict[str, str] | Path | None,
    stdin: bytes | None,
    timing: tuple[float, float],
) -> tuple[subprocess.Popen[bytes] | None, RunResult | None]:
    started, deadline = timing
    try:
        if stdin is None:
            return _popen(argv, cwd, env, subprocess.DEVNULL), None
        with Scratch.file() as stream:
            stream.write(stdin)
            stream.seek(0)
            if time.monotonic() >= deadline:
                return None, RunResult(
                    argv, ExecutionOutcome.BUDGET, None, timed_out=True,
                    duration_seconds=time.monotonic() - started,
                )
            return _popen(argv, cwd, env, stream.fileno()), None
    except (OSError, subprocess.SubprocessError) as error:
        return None, _empty(
            argv,
            error=f"cannot run command: {error}",
            started=started,
        )


def _capture_process(
    process: subprocess.Popen[bytes], state: _DrainState, capture_limit: int | None, excluded: set[int],
) -> tuple[str, _Capture]:
    assert process.stdout is not None and process.stderr is not None
    limit = 2**63 if capture_limit is None else max(0, capture_limit)
    capture = _Capture(limit=limit, tail=state.tail)
    streams = {"stdout": process.stdout, "stderr": process.stderr}
    selector = selectors.DefaultSelector()
    for name, stream in streams.items():
        os.set_blocking(stream.fileno(), False)
        selector.register(stream.fileno(), selectors.EVENT_READ, name)
    try:
        execution = _drain(process, _Pipes(selector, streams), capture, state, excluded)
    except BaseException as error:
        close_failure = _combine_cleanup(capture.close_error, _close(selector, streams))
        if close_failure is not None:
            error.add_note(close_failure)
        raise
    capture.close_error = _combine_cleanup(capture.close_error, _close(selector, streams))
    return execution, capture


@dataclass(frozen=True)
class _AnswerScope:
    argv: tuple[str, ...]
    cwd: os.PathLike[str] | str | None
    root: Path


@dataclass(frozen=True)
class _CommandRequest:
    argv: tuple[str, ...]
    cwd: os.PathLike[str] | str | None
    env: dict[str, str] | Path | None
    stdin: bytes | None
    limits: "RunLimits"


def _answer_document(result: RunResult, outputs: list[JsonObject]) -> JsonObject:
    return {
        "result": {
            "execution": result.execution,
            "returncode": result.returncode,
            "stdout": base64.b64encode(result.stdout).decode("ascii"),
            "stderr": base64.b64encode(result.stderr).decode("ascii"),
            "output_bytes": result.output_bytes,
            "output_tail": base64.b64encode(result.output_tail).decode("ascii"),
            "output_truncated": result.output_truncated,
            "error": result.error,
            "timed_out": result.timed_out,
            "memory_bytes": result.memory_bytes,
            "stderr_tail": result.stderr_tail,
        },
        "outputs": outputs,
    }


def _decode_answer(document: JsonObject, argv: tuple[str, ...]) -> RunResult:
    def decoded(key: str) -> bytes:
        return base64.b64decode(json_field(document.get(key), str, f"shared answer {key}"))

    return RunResult(
        argv=argv,
        execution=json_field(document.get("execution"), str, "shared answer execution"),
        returncode=optional_field(document.get("returncode"), int, "shared answer returncode"),
        stdout=decoded("stdout"),
        stderr=decoded("stderr"),
        output_bytes=json_field(document.get("output_bytes"), int, "shared answer output_bytes"),
        output_tail=decoded("output_tail"),
        output_truncated=json_field(document.get("output_truncated"), bool, "shared answer output_truncated"),
        duration_seconds=0.0,
        error=optional_field(document.get("error"), str, "shared answer error"),
        timed_out=json_field(document.get("timed_out"), bool, "shared answer timed_out"),
        memory_bytes=json_field(document.get("memory_bytes"), int, "shared answer memory_bytes"),
        stderr_tail=json_field(document.get("stderr_tail"), str, "shared answer stderr_tail"),
    )


def _answer_outputs(value: JsonValue | None) -> list[JsonObject]:
    return [mapping(item, "shared answer output") for item in array(value, "shared answer outputs")]


def _inside_root(path: Path, root: Path) -> bool:
    try:
        return path.resolve(strict=False).is_relative_to(root)
    except (OSError, ValueError):
        return False


def _output_candidates(argument: str) -> list[str]:
    if argument.startswith("-"):
        left, separator, right = argument.partition("=")
        return [right] if separator and right else []
    return [argument]


def _output_candidate_ok(candidate: str) -> bool:
    return bool(candidate) and _OUTPUT_SHAPE.search(candidate) is None


def _output_file(scope: _AnswerScope, candidate: str) -> str | None:
    folder = Path(scope.cwd or Path.cwd())
    path = Path(candidate) if os.path.isabs(candidate) else folder / candidate
    return str(path) if _inside_root(path, scope.root) else None


def _output_path(scope: _AnswerScope, index: int, slot: int) -> str | None:
    if not 0 < index < len(scope.argv):
        return None
    candidates = _output_candidates(scope.argv[index])
    if slot >= len(candidates):
        return None
    candidate = candidates[slot]
    if not _output_candidate_ok(candidate):
        return None
    return _output_file(scope, candidate)


def _stat_optional(path: str, label: str) -> os.stat_result | None:
    try:
        return os.stat(path)
    except FileNotFoundError:
        return None
    except OSError as error:
        raise UsageError(f"{path}: cannot inspect {label}: {error}") from error


def _read_optional(path: str, label: str) -> bytes | None:
    try:
        return Path(path).read_bytes()
    except FileNotFoundError:
        return None
    except OSError as error:
        raise UsageError(f"{path}: cannot read {label}: {error}") from error


def _output_before(path: str) -> tuple[str, tuple[int, int] | None] | None:
    info = _stat_optional(path, "command output before the run")
    if info is None:
        return (path, None)
    if stat.S_ISREG(info.st_mode):
        return (path, (info.st_size, info.st_mtime_ns))
    return None


def _output_snapshot(scope: _AnswerScope) -> dict[tuple[int, int], tuple[str, tuple[int, int] | None]]:
    snapshot: dict[tuple[int, int], tuple[str, tuple[int, int] | None]] = {}
    for index in range(1, len(scope.argv)):
        for slot in range(2):
            path = _output_path(scope, index, slot)
            if path is None:
                continue
            before = _output_before(path)
            if before is not None:
                snapshot[index, slot] = before
    return snapshot


def _output_changed(path: str, before: tuple[int, int] | None) -> bytes | None:
    info = _stat_optional(path, "command output after the run")
    if info is None:
        return None
    if not stat.S_ISREG(info.st_mode):
        return None
    current = (info.st_size, info.st_mtime_ns)
    if before is not None and before == current:
        return None
    return _read_optional(path, "command output after the run")


def _collect_outputs(
    snapshot: dict[tuple[int, int], tuple[str, tuple[int, int] | None]],
) -> list[JsonObject]:
    outputs: list[JsonObject] = []
    for (index, slot), (path, before) in snapshot.items():
        content = _output_changed(path, before)
        if content is not None:
            outputs.append({
                "index": index,
                "slot": slot,
                "content": base64.b64encode(content).decode("ascii"),
            })
    return outputs


def _write_output(scope: _AnswerScope, output: JsonObject) -> None:
    index = json_field(output.get("index"), int, "shared answer output index")
    slot = json_field(output.get("slot"), int, "shared answer output slot")
    content = base64.b64decode(json_field(output.get("content"), str, "shared answer output content"))
    path = _output_path(scope, index, slot)
    if path is None:
        raise UsageError(f"shared answer output argument {index}:{slot} is not inside the run directory")
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    except OSError as error:
        raise UsageError(f"{path}: cannot restore shared answer output: {error}") from error
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(content)


def _read_answer(path: Path, scope: _AnswerScope) -> RunResult | None:
    if not path.is_file():
        return None
    try:
        stored = mapping(load_json(path.read_text(encoding="utf-8")), "shared answer")
        document = mapping(stored.get("result"), "shared answer result")
        outputs = _answer_outputs(stored.get("outputs"))
    except (OSError, ValueError) as error:
        raise UsageError(f"{path}: cannot read shared answer: {error}") from error
    for output in outputs:
        _write_output(scope, output)
    return _decode_answer(document, scope.argv)


def _write_answer(path: Path, result: RunResult, outputs: list[JsonObject]) -> None:
    staged = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    payload = json.dumps(
        _answer_document(result, outputs), ensure_ascii=False, sort_keys=True, separators=(",", ":"),
    )
    try:
        descriptor = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(payload.encode("utf-8"))
        os.replace(staged, path)
    except OSError as error:
        staged.unlink(missing_ok=True)
        raise UsageError(f"{path}: cannot write shared answer: {error}") from error


def _shared_run(question: run_ledger.Question, request: _CommandRequest) -> RunResult:
    key = f"{question.key}:{request.limits.capture_limit}"
    answer, lock = run_ledger.answer_paths(question.root, key)
    try:
        answer.parent.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(lock, os.O_RDWR | os.O_CREAT, 0o600)
    except OSError as error:
        raise UsageError(f"{lock}: cannot open shared answer lock: {error}") from error
    scope = _AnswerScope(request.argv, request.cwd, question.root)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        cached = _read_answer(answer, scope)
        if cached is not None:
            return cached
        snapshot = _output_snapshot(scope)
        result = _run_command(request, question)
        if result.execution == ExecutionOutcome.COMPLETED and result.returncode is not None:
            _write_answer(answer, result, _collect_outputs(snapshot))
        return result
    finally:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
        finally:
            os.close(descriptor)


@dataclass(frozen=True, kw_only=True)
class RunLimits:
    """Set a child's time budget, captured output size and termination grace period."""

    budget_seconds: float
    capture_limit: int | None = CAPTURE_LIMIT
    grace_seconds: float = GRACE_SECONDS

    @staticmethod
    def memory_bound() -> str:
        """Describe the effective data limit for a check's children."""
        return RunLimits.memory_text(_memory_limit())

    @staticmethod
    def memory_failure(bound: str, name: str) -> str:
        """Identify the test whose allocation failed under the process limit."""
        return f"process memory bound {bound} exceeded while running {name}"

    @staticmethod
    def memory_text(limit: int) -> str:
        """Render a process memory bound in the largest whole binary unit."""
        for unit, size in (("GiB", 1024**3), ("MiB", 1024**2), ("KiB", 1024)):
            if limit % size == 0:
                return f"{limit // size} {unit}"
        return f"{limit} bytes"


def run(
    argv: list[str] | tuple[str, ...],
    *,
    cwd: os.PathLike[str] | str | None = None,
    env: dict[str, str] | Path | None = None,
    stdin: bytes | None = None,
    limits: RunLimits,
) -> RunResult:
    """Run ARGV in its own process group with optional bytes on stdin.

    A directory as ENV overrides only TMPDIR in the inherited environment.
    """
    argv_tuple = tuple(argv)
    question = run_ledger.ask(argv_tuple, cwd, env, stdin)
    request = _CommandRequest(argv_tuple, cwd, env, stdin, limits)
    if question is not None and run_ledger.sharing() and not run_ledger.stateful():
        return _shared_run(question, request)
    return _run_command(request, question)


def _record_question(
    question: run_ledger.Question | None, started_ns: int, result: RunResult,
) -> None:
    if question is None:
        return
    scope = _check_deadline.get()
    run_ledger.record(
        question, scope.check if scope is not None else None, started_ns, result.duration_seconds,
    )


def _run_command(
    request: _CommandRequest, question: run_ledger.Question | None,
) -> RunResult:
    argv_tuple, cwd, env, stdin, limits = (
        request.argv, request.cwd, request.env, request.stdin, request.limits,
    )
    started = time.monotonic()
    started_ns = _wall_clock()
    subreaper_failure = _subreaper_failure()
    if subreaper_failure is not None:
        return _empty(
            argv_tuple,
            error=(
                "cannot make the check a child subreaper: "
                f"{subreaper_failure}"
            ),
            started=started,
        )
    try:
        known = _children(os.getpid())
    except OSError as error:
        return _empty(
            argv_tuple,
            error=_enumeration_error(error),
            started=started,
        )
    budget_seconds, grace_seconds = _run_budget(limits.budget_seconds, limits.grace_seconds)
    deadline = started + max(0.0, budget_seconds)
    process, failure = _spawn(argv_tuple, cwd, env, stdin, (started, started + budget_seconds))
    if failure is not None:
        return failure
    assert process is not None
    state = _DrainState(deadline, grace_seconds, argv_tuple[0])
    try:
        execution, capture = _capture_process(process, state, limits.capture_limit, known | {process.pid})
        group_error = _combine_cleanup(_reap(process), state.signal_failure)
        adopted_error = _combine_cleanup(_stop_adopted(known), state.adopted_failure)
        returncode = process.poll()
        cleanup = _combine_cleanup(group_error, adopted_error, capture.close_error)
        execution, cleanup_detail, timed_out = _execution_fields(execution, returncode, cleanup)
        result = RunResult(
            argv=argv_tuple,
            execution=execution,
            returncode=returncode,
            stdout=bytes(capture.buffers["stdout"]),
            stderr=bytes(capture.buffers["stderr"]),
            output_bytes=capture.total,
            output_tail=bytes(capture.tail),
            stderr_tail=capture.stderr_tail.decode("utf-8", "replace"),
            output_truncated=capture.truncated,
            duration_seconds=time.monotonic() - started,
            error=cleanup_detail,
            timed_out=timed_out,
        )
        _record_question(question, started_ns, result)
        return result
    except BaseException as error:
        diagnostics = _combine_cleanup(state.signal_failure, state.adopted_failure)
        _finish_interrupted(error, process, known, diagnostics)
        raise
