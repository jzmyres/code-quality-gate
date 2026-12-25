"""Launch and supervise a group of batch Emacs workers."""
from __future__ import annotations

import json
import subprocess
import sys
import time
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import TextIO

if not __package__:
    __package__ = "_qg_elisp_shard_support"
    support = ModuleType(__package__)
    support.__path__ = [str(Path(__file__).resolve().parent)]
    sys.modules[__package__] = support

from .json_input import array, array_of, field as json_field, load_json, optional_field
from .run_state import RunState
from .runner import ProcessSupervisor, explicit_environment


STAGE_FILENAME = "workers.json"
_SHARD_POLL_INTERVAL_SECONDS = 0.01


@dataclass(frozen=True)
class _ShardCommands:
    directory: Path
    temporary: Path
    root: Path
    files: tuple[str, ...]
    suite: str
    load_path: tuple[str, ...]
    limit: int
    only: str | None

    @property
    def ready(self) -> Path:
        return self.directory / STAGE_FILENAME

    def workdir(self, index: int) -> Path:
        return self.directory / f"child-{index}"


def lisp_string(value: str) -> str:
    """Quote a Python string for literal interpolation into a batch Emacs form."""
    return json.dumps(value, ensure_ascii=False)


def stage_worker(command: str, operands: tuple[str, ...]) -> str:
    """Return COMMAND called with its literal Lisp OPERANDS."""
    return f"({command} {' '.join(operands)})"


def _lisp_strings(values: Iterable[str | Path], base: Path | None = None) -> str:
    return " ".join(
        lisp_string(str(base / value if base is not None else value)) for value in values
    )


def _write_status(workdir: Path, status: int | str) -> None:
    staged = workdir / "exit.tmp"
    staged.write_text(json.dumps(status), encoding="utf-8")
    staged.rename(workdir / "exit.json")


def child_temporary(parent: Path, index: int) -> Path:
    """Identify the private directory shared by the launcher and the suite inspector."""
    return parent / f"qg-t-{index}"


def _launch(
    processes: ProcessSupervisor, shards: _ShardCommands, index: int, workers: int,
    only: str | None = None,
) -> subprocess.Popen[bytes] | None:
    workdir = shards.workdir(index)
    workdir.mkdir()
    try:
        temporary = child_temporary(shards.temporary, index)
        temporary.mkdir(mode=0o700)
        shard_form = "nil" if workers <= 1 else f"'({index} {workers})"
        only_form = "nil" if only is None else lisp_string(only)
        paths = _lisp_strings(shards.files)
        form = stage_worker(
            "qg-elisp-child--run",
            (
                lisp_string(str(shards.root) + "/"), f"'({paths})", lisp_string(shards.suite),
                lisp_string(str(RunState(workdir).result)), shard_form,
                lisp_string(str(shards.ready)), only_form,
            ),
        )
        cache = json.dumps(str(workdir / "eln"), ensure_ascii=False)
        directories = _lisp_strings(shards.load_path, shards.root.resolve())
        setup = (
            f"(progn (when (featurep 'native-compile) "
            f"(startup-redirect-eln-cache {cache})) "
            f"(setq load-path (append '({directories}) load-path)))"
        )
        return ProcessSupervisor.start(
            processes,
            [
                "emacs", "-Q", "--batch", "--eval", setup,
                "-l", "qg-elisp-child.el", "--eval", form,
            ],
            options=ProcessSupervisor.Options(
                cwd=Path(__file__).resolve().parent,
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
    try:
        values = array(load_json(stream.read()), "invalid Elisp shard supervisor request")
        if len(values) != 8:
            raise ValueError("invalid Elisp shard supervisor request")
        directory, temporary, root, files, suite, load_path, limit, only = values
        workers = json_field(limit, int, "limit")
        if type(workers) is not int or workers < 1:
            raise ValueError("invalid Elisp shard supervisor request")
        return _ShardCommands(
            Path(json_field(directory, str, "directory")),
            Path(json_field(temporary, str, "temporary")),
            Path(json_field(root, str, "root")),
            tuple(array_of(files, str, "files")),
            json_field(suite, str, "suite"),
            tuple(array_of(load_path, str, "load_path")),
            workers,
            optional_field(only, str, "only"),
        )
    except (TypeError, ValueError) as error:
        raise ValueError("invalid Elisp shard supervisor request") from error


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
    shards = _read_request(sys.stdin)
    with ProcessSupervisor.supervise(ProcessSupervisor.Mode.INHERITED) as processes:
        first = _launch(processes, shards, 0, shards.limit, shards.only)
        if first is None:
            return
        pending = {0: first}
        workers = None
        while pending:
            time.sleep(_SHARD_POLL_INTERVAL_SECONDS)
            _record_exits(shards, pending)
            if workers is not None:
                continue
            workers = selected_worker_count(shards.ready, shards.limit)
            if workers is not None:
                _launch_followers(processes, shards, pending, workers)


if __name__ == "__main__":
    _supervise()
