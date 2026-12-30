"""Subprocess tests for the check pool and the data limits a gate child inherits."""
from __future__ import annotations

import resource
import subprocess
import unittest

from support import PARTIAL_EXIT, BASE_CONFIG, GATE, FixtureCase
from support_runner import write_siblings
from typing import override


__all__ = ()

_MIB = 1024 * 1024
_CHILD = (
    "import mmap, resource\n"
    "area = mmap.mmap(-1, 2048 << 20, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)\n"
    "print(len(area), *resource.getrlimit(resource.RLIMIT_DATA))\n"
)


class CheckPoolTests(FixtureCase):
    @override
    def setUp(self) -> None:
        super().setUp()
        self.membership = self.base / "cgroup"
        self.membership.write_text("0::/parent/leaf\n", encoding="ascii")
        self.root = self.base / "cgroups"
        (self.root / "parent" / "leaf").mkdir(parents=True)

    def test_a_child_is_bounded_and_keeps_a_smaller_data_limit_and_reserves_address_space(self) -> None:
        soft, hard = resource.getrlimit(resource.RLIMIT_DATA)
        bound = 4 * 1024**3
        base = [value for value in (soft, hard) if value != resource.RLIM_INFINITY]

        def expected(extra: tuple[int, int] | None) -> tuple[int, int]:
            values = [bound, *base]
            if extra is not None:
                values.extend(value for value in extra if value != resource.RLIM_INFINITY)
            limit = min(values)
            return limit, limit

        inherited_soft = 8192 * _MIB if hard == resource.RLIM_INFINITY else min(8192 * _MIB, hard)
        small_soft = 3 * 1024**3 if hard == resource.RLIM_INFINITY else min(3 * 1024**3, hard)
        for name, inherited, limits in (
            ("nothing inherited", None, expected(None)),
            ("larger inherited soft limit", (inherited_soft, hard), expected((inherited_soft, hard))),
            ("smaller inherited soft limit", (small_soft, hard), expected((small_soft, hard))),
        ):
            with self.subTest(name):
                result = self.run_child(inherited=inherited)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(
                    result.stdout, f"{2048 * _MIB} {limits[0]} {limits[1]}\n", result.stderr,
                )

    def test_one_count_reaches_workers_token_and_pool_line(self) -> None:
        topology = self.base / "cpus"
        write_siblings(topology, {0: b"5\n", 1: b"a\n", 2: b"5\n", 3: b"a\n"})
        self.write_config(BASE_CONFIG.replace(
            '"print(1)"', '"import sys; assert sys.argv[1] == \'2\'; print(1)", "{workers}"',
        ))
        script = self.base / "physical-check.py"
        script.write_text(
            "import runpy, sys\n"
            "from pathlib import Path\n"
            f"sys.path.insert(0, {str(GATE)!r})\n"
            "from quality_gate import runner\n"
            f"runner.CGROUP_ROOT = Path({str(self.root)!r})\n"
            f"runner.CGROUP_MEMBERSHIP = Path({str(self.membership)!r})\n"
            f"runner.CPU_TOPOLOGY_ROOT = Path({str(topology)!r})\n"
            "runner.os.sched_getaffinity = lambda _pid: {0, 1, 2, 3}\n"
            f"runpy.run_path({str(self.fixture_runner())!r}, run_name='__main__')\n",
            encoding="utf-8",
        )
        result = subprocess.run(
            [*self.python_prefix(), str(script), *self.gate_arguments(
                ("check", "--cpu-unit", "physical", "--only", "smoke"), self.repo, include_repo=True,
            )],
            cwd=self.repo, env=self.env(), capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, PARTIAL_EXIT, result.stderr)
        self.assertIn(
            "workers: 2 physical workers; checks run up to 1 at once", result.stderr,
        )

    def run_child(self, *, inherited: tuple[int, int] | None) -> subprocess.CompletedProcess[str]:
        program = (
            "import resource, sys\n"
            "sys.dont_write_bytecode = True\n"
            f"sys.path.insert(0, {str(GATE)!r})\n"
            "from quality_gate import cli, runner\n"
            + (f"resource.setrlimit(resource.RLIMIT_DATA, {inherited!r})\n" if inherited else "")
            + "def run_child(_options):\n"
            f"    result = runner.run([sys.executable, '-I', '-c', {_CHILD!r}],\n"
            "                        limits=runner.RunLimits(budget_seconds=float('inf')))\n"
            "    assert result.execution == 'completed', result\n"
            "    sys.stdout.write(result.stdout_text)\n"
            "    sys.stderr.write(result.stderr_text)\n"
            "    return result.returncode\n"
            "cli._run_tools = run_child\n"
            "sys.argv[1:] = ['tools', 'path', 'unused']\n"
            "raise SystemExit(cli.main())\n"
        )
        script = self.base / "child-limit.py"
        script.write_text(program, encoding="utf-8")
        return subprocess.run(
            [*self.python_prefix(), str(script)],
            capture_output=True, text=True, check=False,
        )


if __name__ == "__main__":
    unittest.main()
