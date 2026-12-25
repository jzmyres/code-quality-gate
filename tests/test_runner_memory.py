"""Prove every gate launch applies the per-process memory bound to descendants."""
from __future__ import annotations

import math
import resource
import signal
import subprocess
import sys
import unittest
from unittest import mock

from support import GATE

sys.path.insert(0, str(GATE))
from quality_gate import runner

__all__ = ()

_MIB = 1024 * 1024
_SMALL = 32 * _MIB
_PROBE = "import resource; print(*resource.getrlimit(resource.RLIMIT_DATA))"
_TREE = (
    "import resource, subprocess, sys\n"
    "print(*resource.getrlimit(resource.RLIMIT_DATA))\n"
    "try:\n"
    "    bytearray(64 << 20)\n"
    "except MemoryError:\n"
    "    print('limited')\n"
    "else:\n"
    "    print('grew')\n"
    "grandchild = (\n"
    "    'import subprocess, sys\\n'\n"
    "    'result = subprocess.run([sys.executable, \"-I\", \"-c\", \"bytearray(64 << 20)\"])\\n'\n"
    "    'raise SystemExit(result.returncode)\\n'\n"
    ")\n"
    "child = subprocess.run([sys.executable, '-I', '-c', grandchild])\n"
    "print(child.returncode)\n"
)


class MemoryBoundTests(unittest.TestCase):
    def test_a_program_and_its_descendants_cannot_grow_past_the_bound(self) -> None:
        with mock.patch.object(runner, "PROCESS_MEMORY_BOUND", _SMALL, create=True):
            result = runner.run(
                [sys.executable, "-I", "-c", _TREE],
                limits=runner.RunLimits(budget_seconds=math.inf),
            )
        self.assertEqual(result.execution, "completed", result)
        lines = result.stdout_text.splitlines()
        self.assertEqual(lines[0], f"{_SMALL} {_SMALL}")
        self.assertEqual(lines[1], "limited")
        self.assertNotEqual(int(lines[2]), 0, result)

    def test_every_launch_way_applies_the_bound(self) -> None:
        with mock.patch.object(runner, "PROCESS_MEMORY_BOUND", _SMALL, create=True):
            result = runner.run(
                [sys.executable, "-I", "-c", _PROBE],
                limits=runner.RunLimits(budget_seconds=math.inf),
            )
            self.assertEqual(result.execution, "completed", result)
            self.assertEqual(result.stdout_text.strip(), f"{_SMALL} {_SMALL}")
            options = runner.ProcessSupervisor.Options(
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            with runner.ProcessSupervisor.supervise(
                runner.ProcessSupervisor.Mode.INDEPENDENT,
            ) as processes:
                child = processes.start(
                    [sys.executable, "-I", "-c", _PROBE], options=options,
                )
                out, err = child.communicate()
                self.assertEqual(child.returncode, 0, err)
            self.assertEqual(out.decode("utf-8").strip(), f"{_SMALL} {_SMALL}")

    def test_process_supervisor_applies_the_data_limit_before_the_child_runs(self) -> None:
        with (
            mock.patch.object(runner, "PROCESS_MEMORY_BOUND", _SMALL, create=True),
            mock.patch.object(subprocess, "Popen") as popen,
            mock.patch.object(resource, "setrlimit") as setrlimit,
            mock.patch.object(signal, "pthread_sigmask"),
        ):
            supervisor = runner.ProcessSupervisor(runner.ProcessSupervisor.Mode.INHERITED)
            supervisor.start(["true"])
            supervisor.children.clear()
            preexec = popen.call_args.kwargs["preexec_fn"]
            self.assertIsNotNone(preexec)
            preexec()
        setrlimit.assert_called_once_with(resource.RLIMIT_DATA, (_SMALL, _SMALL))


if __name__ == "__main__":
    unittest.main()
