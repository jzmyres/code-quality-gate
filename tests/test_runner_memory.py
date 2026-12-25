"""Prove every gate launch applies the per-process memory bound to descendants."""
from __future__ import annotations

import math
import resource
import subprocess
import sys
import unittest
from unittest import mock

import memory_probe
from support import GATE

sys.path.insert(0, str(GATE))
from quality_gate import runner
from quality_gate.policy import UsageError

__all__ = ()

_SMALL = 32 << 20
_PROBE = [sys.executable, "-I", memory_probe.__file__]
_LIMITS = f"{_SMALL} {_SMALL}"


class MemoryBoundTests(unittest.TestCase):
    def test_a_program_and_its_descendants_cannot_grow_past_the_bound(self) -> None:
        with mock.patch.object(runner, "PROCESS_MEMORY_BOUND", _SMALL, create=True):
            result = runner.run(
                [*_PROBE, "3"], limits=runner.RunLimits(budget_seconds=math.inf),
            )
        self.assertEqual(result.returncode, 0, result)
        self.assertEqual(result.stdout_text.splitlines(), [_LIMITS] * 4)

    def test_every_launch_way_applies_the_bound(self) -> None:
        with mock.patch.object(runner, "PROCESS_MEMORY_BOUND", _SMALL, create=True):
            command = [*_PROBE, "0"]
            result = runner.run(command, limits=runner.RunLimits(budget_seconds=math.inf))
            self.assertEqual(result.returncode, 0, result)
            self.assertEqual(result.stdout_text.strip(), _LIMITS)
            options = runner.ProcessSupervisor.Options(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            for mode in runner.ProcessSupervisor.Mode:
                with self.subTest(mode=mode), runner.ProcessSupervisor.supervise(mode) as processes:
                    child = processes.start(command, options=options)
                    out, err = child.communicate()
                    self.assertEqual(child.returncode, 0, err)
                    self.assertEqual(out.decode().strip(), _LIMITS)
            jobs = iter([("probe", resource.RLIMIT_DATA)])
            with runner.Workers.concurrent(jobs, resource.getrlimit) as results:
                self.assertEqual(list(results), [(_SMALL, _SMALL)])

    def test_a_worker_exhausting_memory_names_its_check_and_bound(self) -> None:
        def allocate(size: int) -> int:
            return len(bytearray(size))

        with (
            mock.patch.object(runner, "PROCESS_MEMORY_BOUND", _SMALL, create=True),
            runner.Workers.concurrent(iter([("hungry", 64 << 20)]), allocate) as results,
            self.assertRaisesRegex(UsageError, "check: hungry: .*process memory bound 32 MiB"),
        ):
            list(results)
