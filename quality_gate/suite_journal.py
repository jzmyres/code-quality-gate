"""Record and read which tests a suite was running when its process ended."""
from __future__ import annotations

import contextlib
import json
import math
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from types import TracebackType
from typing import TextIO, TypeGuard

from .json_input import array, field, load_json


_STARTED = "started"
_ENDED = "ended"
_EVENTS = frozenset({_STARTED, _ENDED})


@dataclass(frozen=True)
class _RunningTest:
    id: str
    duration_seconds: float


@dataclass(frozen=True)
class _JournalView:
    """Report the running tests a journal holds, or why none were named."""

    reported: bool
    running: tuple[_RunningTest, ...]
    problem: str | None = None

    def rows(self) -> list[dict[str, str | float]]:
        """Serialize each running test name with its elapsed seconds."""
        return [
            {"id": item.id, "duration_seconds": item.duration_seconds}
            for item in self.running
        ]

    def reason(self) -> str:
        """Describe the running tests, or why the runner reported none."""
        if not self.reported:
            return "runner does not report which test is running"
        if self.problem is not None:
            return f"running test journal unavailable: {self.problem}"
        if not self.running:
            return "no running test reported by the runner"
        details = "; ".join(
            f"{item.id} for {item.duration_seconds:.3f} seconds" for item in self.running
        )
        return f"running test: {details}"


class Journal:
    """Append test start and end events with wall-clock times to one process journal."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._stream: TextIO | None = None

    def open(self) -> None:
        """Create the journal directory and start an empty journal file."""
        self.path.parent.mkdir(exist_ok=True)
        self._stream = self.path.open("w", encoding="utf-8")

    def close(self) -> None:
        """Flush and close the journal file."""
        if self._stream is not None:
            self._stream.close()
            self._stream = None

    def __enter__(self) -> Journal:
        self.open()
        return self

    def __exit__(
        self, _kind: type[BaseException] | None, _error: BaseException | None,
        _traceback: TracebackType | None,
    ) -> None:
        self.close()

    def _event(self, event: str, name: str) -> None:
        if self._stream is None:
            raise ValueError(f"{self.path}: journal is not open")
        print(json.dumps([event, name, time.time()], ensure_ascii=False), file=self._stream, flush=True)

    def started(self, name: str) -> None:
        """Record that NAME started running."""
        self._event(_STARTED, name)

    def ended(self, name: str) -> None:
        """Record that NAME stopped running."""
        self._event(_ENDED, name)


def journal_for(report: Path | None) -> Path | None:
    """Name the journal directory for a result report, when its directory exists."""
    if report is None or not report.parent.is_dir():
        return None
    return report.with_suffix(".journal")


@contextlib.contextmanager
def open_journal(root: Path | None, name: str) -> Iterator[Journal | None]:
    """Open one named journal in ROOT, or yield none when ROOT is unavailable."""
    if root is None:
        yield None
        return
    with Journal(root / name) as journal:
        yield journal


def journal_text(root: Path | None) -> str | None:
    """Name a journal directory as text for a worker plan, or none without one."""
    return None if root is None else str(root)


def _number[Value](value: Value) -> TypeGuard[int | float]:
    if type(value) is int or type(value) is float:
        return math.isfinite(value) and value >= 0
    return False


def _frame(line: str, label: str) -> tuple[str, str, float]:
    event, name, at = array(load_json(line), label)
    kind = field(event, str, label)
    if kind not in _EVENTS:
        raise ValueError(f"{label}: unexpected journal event {kind!r}")
    test_id = field(name, str, label)
    if not test_id:
        raise ValueError(f"{label}: expected a test ID")
    if not _number(at):
        raise ValueError(f"{label}: expected a finite nonnegative time")
    return kind, test_id, float(at)


def _parse_lines(text: str, path: Path) -> tuple[list[tuple[str, str, float]], str | None]:
    frames: list[tuple[str, str, float]] = []
    for number, line in enumerate(text.splitlines(), 1):
        if not line:
            continue
        try:
            frames.append(_frame(line, f"{path}:{number}"))
        except ValueError as error:
            return frames, str(error)
    return frames, None


def _running(frames: list[tuple[str, str, float]], ended_at: float) -> list[_RunningTest]:
    active: dict[str, float] = {}
    for event, name, at in frames:
        if event == _STARTED:
            active[name] = at
        else:
            active.pop(name, None)
    return [
        _RunningTest(name, max(0.0, ended_at - at)) for name, at in active.items()
    ]


def _read_file(path: Path, ended_at: float, running: list[_RunningTest]) -> str | None:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        return f"{path}: {error}"
    if text and not text.endswith("\n"):
        text = text.rpartition("\n")[0]
    frames, problem = _parse_lines(text, path)
    if problem is not None:
        return problem
    running.extend(_running(frames, ended_at))
    return None


def _journal_files(path: Path) -> list[Path]:
    if path.is_dir():
        return sorted(item for item in path.rglob("*.jsonl") if item.is_file())
    return [path] if path.is_file() else []


def read(path: Path | None, ended_at: float) -> _JournalView:
    """Report each test a journal still has running, with its elapsed wall time."""
    if path is None:
        return _JournalView(reported=False, running=())
    try:
        files = _journal_files(path)
    except OSError as error:
        return _JournalView(reported=True, running=(), problem=f"{path}: {error}")
    running: list[_RunningTest] = []
    for file in files:
        problem = _read_file(file, ended_at, running)
        if problem is not None:
            return _JournalView(reported=True, running=(), problem=problem)
    return _JournalView(reported=True, running=tuple(running))
