"""Process launch and cleanup fixtures for the runner suites."""
from __future__ import annotations

import signal
import subprocess
import sys
from contextlib import AbstractContextManager
from pathlib import Path

from support import DrivenClock

from quality_gate import runner
from quality_gate.runner import RunResult

__all__ = ()


def write_siblings(root: Path, masks: dict[int, bytes]) -> None:
    """Write Linux CPU sibling masks into a fixture topology tree."""
    for cpu, content in masks.items():
        path = root / f"cpu{cpu}" / "topology" / "thread_siblings"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)


def interruptible() -> None:
    """Give a new child the default SIGINT action, which a background caller passes on as ignored."""
    signal.signal(signal.SIGINT, signal.SIG_DFL)


def _kill_and_reap(process: subprocess.Popen[bytes]) -> None:
    with process:
        if process.poll() is None:
            process.kill()


def _detached_child_program(pid_file: Path) -> str:
    return (
        "import subprocess\n"
        "import sys\n"
        "child = subprocess.Popen(\n"
        "    [sys.executable, '-c', 'import time; time.sleep(30)'],\n"
        "    start_new_session=True,\n"
        "    stdin=subprocess.DEVNULL,\n"
        "    stdout=subprocess.DEVNULL,\n"
        "    stderr=subprocess.DEVNULL,\n"
        ")\n"
        f"open({str(pid_file)!r}, 'w', encoding='utf-8').write("
        "str(child.pid))\n"
    )


def _run_detached(
    program: str, pid_file: Path, patch: AbstractContextManager[object],
) -> tuple[RunResult, int]:
    with patch, DrivenClock().driving():
        result = runner.run(
            [sys.executable, "-c", program], limits=runner.RunLimits(budget_seconds=5)
        )
    pid = int(pid_file.read_text(encoding="utf-8"))
    runner._kill_adopted({pid})
    return result, pid
