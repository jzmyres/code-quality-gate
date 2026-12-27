"""Identify command inputs at launch and collect the run's costs across check workers."""
from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import stat
import time
from collections import defaultdict
from collections.abc import Iterator, Sequence
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from typing import TypedDict

from .json_input import JsonObject, field, load_json, mapping, optional_field
from .payload import payload_digest
from .policy import UsageError

_LIMIT = 10


class Ledger:
    """Own the command journal, shared answers and temporary names for one run."""

    def __init__(self, root: Path) -> None:
        self.directory = root / "commands"
        self.directory.mkdir()
        self.names = {str(root): "<run>"}

    def _normalize(self, text: str) -> str:
        for path, label in reversed(self.names.items()):
            text = text.replace(path, label)
        return text

    def _tool(self, path: str) -> tuple[str, str]:
        absolute = os.path.abspath(path)
        name = self._normalize(absolute)
        if name != absolute:
            return name, hashlib.sha256(Path(absolute).read_bytes()).hexdigest()
        info = os.stat(absolute)
        return name, f"{info.st_dev}:{info.st_ino}:{info.st_size}:{info.st_mtime_ns}:{info.st_ctime_ns}"

    def _inputs(self, folder: Path, arguments: Sequence[str]) -> list[JsonObject]:
        paths = dict.fromkeys([folder, *(folder / _operand(arg) for arg in arguments)])
        return [
            _input(path, name) for path in paths
            if (name := self._normalize(str(path))) != str(path) and path.exists()
        ]

    def ask(
        self, argv: Sequence[str], cwd: os.PathLike[str] | str | None, tools: tuple[str, str],
        stdin: bytes | None,
    ) -> Question:
        """Take the question before launching a child or consulting the run's answers."""
        started = time.perf_counter_ns()
        folder = Path("." if cwd is None else cwd).absolute()
        try:
            identities = list(map(self._tool, dict.fromkeys(tools)))
            files = self._inputs(folder, argv[1:])
        except OSError as error:
            raise UsageError(f"{argv[0]}: cannot identify command inputs: {error}") from error
        input_digest, size = (None, 0) if stdin is None else (hashlib.sha256(stdin).hexdigest(), len(stdin))
        record = {
            "program": self._normalize(argv[0]),
            "tool": identities[0][0],
            "tool_sha256": hashlib.sha256(json.dumps(identities).encode()).hexdigest(),
            "arguments": list(map(self._normalize, argv[1:])),
            "folder": self._normalize(str(folder)),
            "input": input_digest,
            "input_bytes": size,
            "files": files,
        }
        question = Question(self.directory, json.dumps(record, separators=(",", ":")), _changing.get())
        _append(self.directory, {"question_ns": time.perf_counter_ns() - started})
        return question


def _operand(argument: str) -> str:
    if argument.startswith("-") and "=" in argument:
        return argument.partition("=")[2]
    return argument


def _input(path: Path, name: str) -> JsonObject:
    if path.is_dir():
        digest = payload_digest(path)
        size = sum(
            info.st_size for item in path.rglob("*") if stat.S_ISREG((info := item.lstat()).st_mode)
        )
        return {"path": name, "kind": "tree", "sha256": digest, "bytes": size}
    if not path.is_file():
        raise UsageError(f"{path}: expected a regular command input or directory")
    content = path.read_bytes()
    return {
        "path": name, "kind": "file", "sha256": hashlib.sha256(content).hexdigest(), "bytes": len(content),
    }


current: ContextVar[Ledger | None] = ContextVar("command_run", default=None)
_sharing: ContextVar[bool] = ContextVar("share_answer", default=False)
_changing: ContextVar[bool] = ContextVar("changing_state", default=False)


def register_temporary(path: Path, prefix: str) -> None:
    """Replace only names actually allocated by this run."""
    if active := current.get():
        active.names[str(path)] = f"{active._normalize(str(path.parent))}/{prefix}*"


@contextlib.contextmanager
def shared() -> Iterator[None]:
    """Reuse completed answers to read-only commands with captured output."""
    token = _sharing.set(True)
    try:
        yield
    finally:
        _sharing.reset(token)


@contextlib.contextmanager
def changing_state() -> Iterator[None]:
    """Count elapsed time but never reuse or group observations of changing state."""
    token = _changing.set(True)
    try:
        yield
    finally:
        _changing.reset(token)


@dataclass(frozen=True)
class Question:
    """Use the reported question itself as the grouping and answer key."""

    directory: Path
    text: str
    changing: bool

    @property
    def share(self) -> bool:
        """Only a stable reader may consume a prior answer."""
        return _sharing.get() and not self.changing

    @contextlib.contextmanager
    def answer(self, capture_limit: int | None) -> Iterator[Path]:
        """Serialize concurrent readers until the first has published its complete answer."""
        key = hashlib.sha256(self.text.encode()).hexdigest()
        path = self.directory / f"{key}-{capture_limit}"
        with path.with_suffix(".lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            yield path

    def record(self, check: str | None, started: float, seconds: float) -> None:
        """Count a launched command once, in start order even when checks finish out of order."""
        _append(self.directory, {
            "question": None if self.changing else self.text,
            "check": check, "started": started, "seconds": seconds,
        })


def _append(directory: Path, row: JsonObject) -> None:
    path = directory / f"{os.getpid()}.jsonl"
    try:
        with path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(row, separators=(",", ":")) + "\n")
    except OSError as error:
        raise UsageError(f"{path}: cannot record command: {error}") from error


@dataclass(frozen=True)
class _Occurrence:
    started: float
    seconds: float
    check: str | None


class _Report(TypedDict):
    seconds: float
    question_seconds: float
    repeated_seconds: float
    repeated: list[JsonObject]
    other_seconds: float


def _rows() -> Iterator[JsonObject]:
    if active := current.get():
        for path in active.directory.glob("*.jsonl"):
            try:
                with path.open(encoding="utf-8") as stream:
                    for line in stream:
                        yield mapping(load_json(line), "command ledger entry")
            except (OSError, ValueError) as error:
                raise UsageError(f"{path}: cannot read command ledger: {error}") from error


@dataclass(frozen=True)
class _Repeat:
    question: JsonObject
    seconds: float
    count: int
    checks: list[str]

    @classmethod
    def measure(cls, text: str, rows: list[_Occurrence]) -> _Repeat:
        rows.sort(key=lambda row: row.started)
        return cls(
            mapping(load_json(text), "command question"), sum(row.seconds for row in rows[1:]),
            len(rows), sorted({row.check for row in rows if row.check is not None}),
        )

    def order(self) -> tuple[float, str, list[str], str]:
        return (
            -self.seconds, field(self.question["program"], str, "program"),
            [field(arg, str, "argument") for arg in field(self.question["arguments"], list, "arguments")],
            field(self.question["folder"], str, "folder"),
        )

    def document(self) -> JsonObject:
        return {**self.question, "seconds": self.seconds, "count": self.count, "checks": list(self.checks)}


class _Totals:
    def __init__(self) -> None:
        self.seconds = 0.0
        self.question_ns = 0
        self.groups: dict[str, list[_Occurrence]] = defaultdict(list)

    def add(self, row: JsonObject) -> None:
        if "question_ns" in row:
            self.question_ns += field(row["question_ns"], int, "question time")
            return
        seconds = field(row["seconds"], float, "command seconds")
        self.seconds += seconds
        if row["question"] is not None:
            self.groups[field(row["question"], str, "command question")].append(_Occurrence(
                field(row["started"], float, "command start"), seconds,
                optional_field(row["check"], str, "command check"),
            ))

    def repeats(self) -> Iterator[_Repeat]:
        for text, rows in self.groups.items():
            if len(rows) > 1:
                yield _Repeat.measure(text, rows)


def report() -> _Report:
    """Summarize all command time and the ten most expensive repeated questions."""
    totals = _Totals()
    for row in _rows():
        totals.add(row)
    repeats = sorted(totals.repeats(), key=_Repeat.order)
    return _Report(
        seconds=totals.seconds, question_seconds=totals.question_ns / 1e9,
        repeated_seconds=sum((item.seconds for item in repeats), 0.0),
        repeated=[item.document() for item in repeats[:_LIMIT]],
        other_seconds=sum((item.seconds for item in repeats[_LIMIT:]), 0.0),
    )
