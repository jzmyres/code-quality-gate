"""Launch and supervise a group of batch Emacs workers."""
from __future__ import annotations

import json
import subprocess
import sys
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import TextIO

if not __package__:
    __package__ = "_qg_elisp_shard_support"
    support = ModuleType(__package__)
    support.__path__ = [str(Path(__file__).resolve().parent)]
    sys.modules[__package__] = support

from .runner import ProcessSupervisor, explicit_environment


_SHARD_POLL_INTERVAL_SECONDS = 0.01


@dataclass(frozen=True)
class _ShardCommands:
    directory: Path
    temporary: Path
    commands: list[list[str]]

    @property
    def ready(self) -> Path:
        return self.directory / "workers.json"

    def workdir(self, index: int) -> Path:
        return self.directory / f"child-{index}"


def lisp_string(value: str | Sequence[str] | None) -> str:
    """Quote a Python value for literal interpolation into a batch Emacs form."""
    if value is None:
        return "nil"
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if not value:
        return "nil"
    return "'(" + " ".join(lisp_string(item) for item in value) + ")"


def _write_status(workdir: Path, status: int | str) -> None:
    staged = workdir / "exit.tmp"
    staged.write_text(json.dumps(status), encoding="utf-8")
    staged.rename(workdir / "exit.json")


def child_temporary(parent: Path, index: int) -> Path:
    """Identify the private directory shared by the launcher and the suite inspector."""
    return parent / f"qg-t-{index}"


def _launch(
    processes: ProcessSupervisor, shards: _ShardCommands, index: int,
) -> subprocess.Popen[bytes] | None:
    workdir = shards.workdir(index)
    workdir.mkdir()
    try:
        temporary = child_temporary(shards.temporary, index)
        temporary.mkdir(mode=0o700)
        return ProcessSupervisor.start(
            processes,
            shards.commands[index],
            options=ProcessSupervisor.Options(
                stdin=subprocess.DEVNULL,
                env=explicit_environment() | {"TMPDIR": str(temporary)},
            ),
        )
    except OSError as error:
        _write_status(workdir, str(error))
        return None


def selected_worker_count(path: Path, limit: int) -> int | None:
    """Read the first worker's chosen count once it has published the plan."""
    try:
        workers = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    match workers:
        case int() as count if type(count) is int and 1 <= count <= limit:
            return count
    raise ValueError(f"expected worker count 1 through {limit}, got {workers!r}")


def _read_request(stream: TextIO) -> _ShardCommands:
    match json.load(stream):
        case [str() as directory, str() as temporary, commands] if (
            isinstance(commands, list) and all(
                isinstance(command, list) and all(isinstance(part, str) for part in command)
                for command in commands
            )
        ):
            return _ShardCommands(Path(directory), Path(temporary), commands)
    raise ValueError("invalid Elisp shard supervisor request")


def _record_exits(shards: _ShardCommands, pending: dict[int, subprocess.Popen[bytes]]) -> None:
    for index, process in list(pending.items()):
        status = process.poll()
        if status is not None:
            _write_status(shards.workdir(index), status)
            del pending[index]


def _launch_followers(
    processes: ProcessSupervisor, shards: _ShardCommands,
    pending: dict[int, subprocess.Popen[bytes]], workers: int,
) -> None:
    for index in range(1, workers):
        child = _launch(processes, shards, index)
        if child is not None:
            pending[index] = child


def _supervise() -> None:
    shards = _read_request(sys.stdin)
    with ProcessSupervisor.supervise(ProcessSupervisor.Mode.INHERITED) as processes:
        first = _launch(processes, shards, 0)
        if first is None:
            return
        pending = {0: first}
        workers = None
        while pending:
            time.sleep(_SHARD_POLL_INTERVAL_SECONDS)
            _record_exits(shards, pending)
            if workers is not None:
                continue
            workers = selected_worker_count(shards.ready, len(shards.commands))
            if workers is not None:
                _launch_followers(processes, shards, pending, workers)


if __name__ == "__main__":
    _supervise()
