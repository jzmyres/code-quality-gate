"""Fixture and subprocess tests for the gate's inherited memory limit."""
from __future__ import annotations

import json
import os
import resource
import sys
import subprocess
from pathlib import Path
from unittest import mock

from support import BASE_CONFIG, GATE, FixtureCase, _ISOLATE_ADAPTERS, _add_check_to_class

from quality_gate import runner

__all__ = ()

_MIB = 1024 * 1024


class MemoryLimitTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        self.meminfo = self.base / "meminfo"
        self.meminfo.write_text("MemAvailable: 262144 kB\n", encoding="ascii")
        self.membership = self.base / "cgroup"
        self.membership.write_text("0::/parent/leaf\n", encoding="ascii")
        self.root = self.base / "cgroups"
        self.leaf = self.root / "parent" / "leaf"
        self.leaf.mkdir(parents=True)

    def write_cgroup(self, directory: Path, limit: str, current: int) -> None:
        (directory / "memory.max").write_text(limit + "\n", encoding="ascii")
        (directory / "memory.current").write_text(f"{current}\n", encoding="ascii")

    def test_memavailable_is_smaller_than_cgroup_headroom(self) -> None:
        self.write_cgroup(self.leaf, str(512 * _MIB), 64 * _MIB)
        self.assert_memory_log(
            self.run_with_limit("pass", inherited=(128 * _MIB, 128 * _MIB)),
            "memory: 128 MiB per process (256 MiB available / 2 workers)"
            "; checks run one at a time (inherited data limit)",
        )

    def test_tightest_cgroup_ancestor_headroom_wins(self) -> None:
        self.write_cgroup(self.leaf, str(256 * _MIB), 16 * _MIB)
        self.write_cgroup(self.leaf.parent, str(256 * _MIB), 64 * _MIB)
        self.write_cgroup(self.root, str(256 * _MIB), 112 * _MIB)
        self.assert_memory_log(
            self.run_with_limit("pass", inherited=(128 * _MIB, 128 * _MIB)),
            "memory: 72 MiB per process (144 MiB available / 2 workers)"
            "; checks run one at a time (inherited data limit)",
        )

    def test_skips_unlimited_and_unreadable_cgroup_files(self) -> None:
        self.write_cgroup(self.root, "max", 0)
        (self.leaf.parent / "memory.max").mkdir()
        (self.leaf / "memory.max").write_text(str(_MIB), encoding="ascii")
        (self.leaf / "memory.current").mkdir()
        self.assert_memory_log(
            self.run_with_limit("pass", inherited=(128 * _MIB, 128 * _MIB)),
            "memory: 128 MiB per process (256 MiB available / 2 workers)"
            "; checks run one at a time (inherited data limit)",
        )

    def test_missing_memavailable_stops_the_command(self) -> None:
        self.meminfo.write_text("MemFree: 131072 kB\n", encoding="ascii")
        self.assert_meminfo_error()

    def test_unreadable_meminfo_stops_the_command(self) -> None:
        self.meminfo.unlink()
        self.assert_meminfo_error()

    def test_keeps_a_smaller_inherited_limit(self) -> None:
        for hard in (64 * _MIB, 96 * _MIB):
            with self.subTest(hard=hard):
                result = self.run_with_limit(
                    "import resource; print(*resource.getrlimit(resource.RLIMIT_DATA))",
                    inherited=(64 * _MIB, hard),
                )
                self.assert_memory_log(
                    result,
                    "memory: kept inherited limit of 64 MiB per process"
                    "; checks run one at a time (inherited data limit)",
                )
                self.assertEqual(result.stdout, f"{64 * _MIB} {64 * _MIB}\n")

    def test_already_capped_process_needs_no_limit_update(self) -> None:
        inherited = 64 * _MIB
        with (
            mock.patch.object(runner, "MEMINFO", self.meminfo, create=True),
            mock.patch.object(runner, "CGROUP_ROOT", self.root),
            mock.patch.object(runner, "CGROUP_MEMBERSHIP", self.membership),
            mock.patch.object(resource, "getrlimit", return_value=(inherited, inherited)),
            mock.patch.object(resource, "setrlimit") as setrlimit,
        ):
            self.assertEqual(
                runner._apply_memory_limit(2),
                "memory: kept inherited limit of 64 MiB per process"
                "; checks run one at a time (inherited data limit)",
            )
        setrlimit.assert_not_called()

    def write_cpu_topology(self) -> Path:
        cpu_root = self.base / "cpus"
        for cpu, content in ((0, b"5\n"), (1, b"a\n"), (2, b"5\n"), (3, b"a\n")):
            siblings = cpu_root / f"cpu{cpu}" / "topology" / "thread_siblings"
            siblings.parent.mkdir(parents=True, exist_ok=True)
            siblings.write_bytes(content)
        return cpu_root

    def write_worker_policy(self, command: list[str], *, advisory: bool = False) -> None:
        enforcement = 'enforcement = "advisory"\nlayer = "shape"' if advisory else 'enforcement = "enforced"'
        self.write_config(
            'cpu_unit = "physical"\n'
            + _add_check_to_class(BASE_CONFIG, "python", "worker-memory")
            + f"""
[checks.worker-memory]
adapter = "command"
tier = 1
{enforcement}
run = {json.dumps(command)}
"""
        )

    def test_trusted_policy_sets_the_worker_count(self) -> None:
        self.assert_policy_worker_count("check")

    def test_debt_policy_sets_the_worker_count(self) -> None:
        self.assert_policy_worker_count("debt")

    def test_debt_json_emits_error_document_on_memory_budget_failure(self) -> None:
        self.meminfo.unlink()
        self.write_config(BASE_CONFIG)
        result = self.run_cli_with_memory_fixtures("debt", "--json")
        self.assertEqual(result.returncode, 2, result.stderr)
        document = json.loads(result.stdout)
        self.assertEqual(document["decision"], "error")
        self.assertIn(f"{self.meminfo}: expected a MemAvailable line", document["error"])
        self.assertIn(f"{self.meminfo}: expected a MemAvailable line", result.stderr)

    def assert_policy_worker_count(self, command: str) -> None:
        cpu_root = self.write_cpu_topology()
        recorded = self.base / "workers.txt"
        child = f"import sys; from pathlib import Path; Path({str(recorded)!r}).write_text(sys.argv[1])"
        self.write_worker_policy([sys.executable, "-I", "-c", child, "{workers}"], advisory=command == "debt")
        self.commit_all()
        args = (
            ("check", "--full", "--policy-from", str(self.trusted_directory("HEAD")))
            if command == "check" else ("debt",)
        )

        with (
            mock.patch.object(runner, "CGROUP_ROOT", self.root),
            mock.patch.object(runner, "CGROUP_MEMBERSHIP", self.membership),
            mock.patch.object(runner, "CPU_TOPOLOGY_ROOT", cpu_root),
            mock.patch.object(os, "sched_getaffinity", return_value={0, 1, 2, 3}),
        ):
            result = self.run_qg(*args)

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(recorded.read_text(encoding="utf-8"), "2")

    def test_memory_share_uses_the_policy_cpu_unit(self) -> None:
        """Use a 1 GiB fixture budget for the instrumented gate and child process."""
        self.meminfo.write_text("MemAvailable: 1048576 kB\n", encoding="ascii")
        cpu_root = self.write_cpu_topology()
        recorded = self.base / "worker-memory.json"
        child = (
            "import json, resource, sys; from pathlib import Path; "
            f"Path({str(recorded)!r}).write_text("
            "json.dumps([sys.argv[1], *resource.getrlimit(resource.RLIMIT_DATA)]))"
        )
        self.write_worker_policy([sys.executable, "-I", "-c", child, "{workers}"])
        inherited, _ = resource.getrlimit(resource.RLIMIT_DATA)
        result = self.run_cli_with_memory_fixtures(
            "check", "--only", "worker-memory", cpu_root=cpu_root,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        share = 512 * _MIB
        if inherited != resource.RLIM_INFINITY and inherited < share:
            self.assertIn(
                f"memory: kept inherited limit of {inherited // _MIB} MiB per process", result.stderr,
            )
            expected = inherited
        else:
            self.assertIn("memory: 512 MiB per process (1024 MiB available / 2 workers)", result.stderr)
            expected = share
        self.assertEqual(json.loads(recorded.read_text()), ["2", expected, expected])

    def run_cli_with_memory_fixtures(
        self, *args: str, cpu_root: Path | None = None,
    ) -> subprocess.CompletedProcess[str]:
        topology = (
            f"runner.CPU_TOPOLOGY_ROOT = Path({str(cpu_root)!r})\n"
            "os.sched_getaffinity = lambda _pid: {0, 1, 2, 3}\n"
            if cpu_root is not None else ""
        )
        program = (
            "import os, sys\n"
            "from pathlib import Path\n"
            "sys.dont_write_bytecode = True\n"
            f"sys.path.insert(0, {str(GATE)!r})\n"
            + _ISOLATE_ADAPTERS
            + "from quality_gate import cli, runner\n"
            f"runner.MEMINFO = Path({str(self.meminfo)!r})\n"
            f"runner.CGROUP_ROOT = Path({str(self.root)!r})\n"
            f"runner.CGROUP_MEMBERSHIP = Path({str(self.membership)!r})\n"
            + topology
            + f"sys.argv[1:] = {['--repo', str(self.repo), *args]!r}\n"
            "raise SystemExit(cli.main())\n"
        )
        script = self.base / "cli-memory.py"
        script.write_text(program, encoding="utf-8")
        return subprocess.run(
            [*self.python_prefix(), str(script)],
            capture_output=True, text=True, timeout=15, check=False,
        )

    def test_child_can_allocate_below_the_limit(self) -> None:
        result = self.run_with_limit(
            "import resource; print(len(bytearray(1024 * 1024)), "
            "*resource.getrlimit(resource.RLIMIT_DATA))",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, f"{_MIB} {128 * _MIB} {128 * _MIB}\n")

    def test_child_allocation_above_the_limit_fails(self) -> None:
        result = self.run_with_limit("print(len(bytearray(160 * 1024 * 1024)))")
        self.assertGreater(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("MemoryError", result.stderr)

    def test_grandchild_allocation_above_the_limit_fails(self) -> None:
        grandchild = "print(len(bytearray(160 * 1024 * 1024)))"
        result = self.run_with_limit(
            "import subprocess, sys\n"
            f"result = subprocess.run([sys.executable, '-I', '-c', {grandchild!r}], check=False)\n"
            "raise SystemExit(result.returncode)\n",
        )
        self.assertGreater(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("MemoryError", result.stderr)

    def assert_meminfo_error(self) -> None:
        result = self.run_with_limit("print('started')")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertIn(f"{self.meminfo}: expected a MemAvailable line", result.stderr)

    def assert_memory_log(self, result: subprocess.CompletedProcess[str], expected: str) -> None:
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = [line for line in result.stderr.splitlines() if line.startswith("memory: ")]
        self.assertEqual(lines, [expected], result.stderr)

    def run_with_limit(
        self, child: str, *, inherited: tuple[int, int] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        program = (
            "import resource, sys\n"
            "from pathlib import Path\n"
            "sys.dont_write_bytecode = True\n"
            f"sys.path.insert(0, {str(GATE)!r})\n"
            "from quality_gate import cli, runner\n"
            f"runner.MEMINFO = Path({str(self.meminfo)!r})\n"
            f"runner.CGROUP_ROOT = Path({str(self.root)!r})\n"
            f"runner.CGROUP_MEMBERSHIP = Path({str(self.membership)!r})\n"
            "runner.default_workers = lambda _unit=None: 2\n"
            + (f"resource.setrlimit(resource.RLIMIT_DATA, {inherited!r})\n" if inherited else "")
            + "def run_child(_options):\n"
            f"    result = runner.run([sys.executable, '-I', '-c', {child!r}],\n"
            "                        limits=runner.RunLimits(budget_seconds=5))\n"
            "    assert result.execution == 'completed', result\n"
            "    sys.stdout.write(result.stdout_text)\n"
            "    sys.stderr.write(result.stderr_text)\n"
            "    return result.returncode\n"
            "cli._run_tools = run_child\n"
            "sys.argv[1:] = ['tools', 'path', 'unused']\n"
            "raise SystemExit(cli.main())\n"
        )
        script = self.base / "memory-command.py"
        script.write_text(program, encoding="utf-8")
        return subprocess.run(
            [*self.python_prefix(), str(script)],
            capture_output=True, text=True, timeout=15, check=False,
        )
