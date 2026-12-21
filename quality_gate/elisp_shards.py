"""Launch and supervise a group of batch Emacs workers."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import TextIO

if not __package__:
    __package__ = "_qg_elisp_shard_support"
    support = ModuleType(__package__)
    support.__path__ = [str(Path(__file__).resolve().parent)]
    sys.modules[__package__] = support

from .runner import ProcessSupervisor


STAGE_FILENAME = "stage.el"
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


def lisp_string(value: str) -> str:
    """Quote a Python string for literal interpolation into a batch Emacs form."""
    return json.dumps(value, ensure_ascii=False)


def stage_worker(directory: Path, index: int, workers: int, ready: Path, only: str | None = None) -> None:
    """Write a private copy of the ERT driver with its execution settings."""
    source = Path(__file__).with_name("elisp") / "qg-elisp-child.el"
    stage = directory / STAGE_FILENAME
    text = source.read_text(encoding="utf-8").replace("qg-elisp-child", "qg-elisp-stage")
    text = text.replace("qg-elisp-stage--run (", "qg-elisp-child--run (")
    if workers > 1:
        text += f"\n(setq qg-elisp-stage--shard '({index} {workers} {lisp_string(str(ready))}))\n"
    if only is not None:
        text += f"\n(setq qg-elisp-stage--only {lisp_string(only)})\n"
    stage.write_text(text, encoding="utf-8")


def _write_status(workdir: Path, status: int | str) -> None:
    staged = workdir / "exit.tmp"
    staged.write_text(json.dumps(status), encoding="utf-8")
    staged.rename(workdir / "exit.json")


def _launch(
    processes: ProcessSupervisor, shards: _ShardCommands, index: int, workers: int,
    only: str | None = None,
) -> subprocess.Popen[bytes] | None:
    workdir = shards.workdir(index)
    workdir.mkdir()
    try:
        temporary = shards.temporary / f"qg-t-{index}"
        temporary.mkdir(mode=0o700)
        stage_worker(workdir, index, workers, shards.ready, only)
        return processes.start(
            shards.commands[index],
            options=ProcessSupervisor.Options(
                stdin=subprocess.DEVNULL, env={**os.environ, "TMPDIR": str(temporary)},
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


def _read_request(stream: TextIO) -> tuple[Path, Path, list[list[str]], str | None]:
    match json.load(stream):
        case [str() as directory, str() as temporary, list() as commands, str() | None as only]:
            validated: list[list[str]] = []
            for command in commands:
                if not isinstance(command, list):
                    raise ValueError("invalid Elisp shard command")
                parts: list[str] = []
                for part in command:
                    if not isinstance(part, str):
                        raise ValueError("invalid Elisp shard command")
                    parts.append(part)
                validated.append(parts)
            return Path(directory), Path(temporary), validated, only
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
        child = _launch(processes, shards, index, workers)
        if child is not None:
            pending[index] = child


def _supervise() -> None:
    directory, temporary, commands, only = _read_request(sys.stdin)
    limit = len(commands)
    shards = _ShardCommands(directory, temporary, commands)
    with ProcessSupervisor.supervise(ProcessSupervisor.Mode.INHERITED) as processes:
        first = _launch(processes, shards, 0, limit, only)
        if first is None:
            return
        pending = {0: first}
        workers = None
        while pending:
            time.sleep(_SHARD_POLL_INTERVAL_SECONDS)
            _record_exits(shards, pending)
            if workers is not None:
                continue
            workers = selected_worker_count(shards.ready, limit)
            if workers is not None:
                _launch_followers(processes, shards, pending, workers)


if __name__ == "__main__":
    _supervise()
