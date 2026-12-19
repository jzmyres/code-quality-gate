"""Prove that the suite's verdicts do not depend on how fast the host is."""

from __future__ import annotations

import ast
import json
import re
import subprocess
import sys
import unittest
from collections.abc import Iterator

from support import GATE, FixtureCase

from quality_gate import runner
from quality_gate.tools import python_tool_args, tool_cache_dir

__all__ = ()

_CASES = (
    "test_catalog.CatalogFixtureTests.test_an_over_budget_bash_mutation_run_is_flagged",
    "test_pytest_real.PytestRealTests.test_xdist_worker_refuses_an_already_active_coverage_session",
)
_RUN_CASES = """
import json, sys, time, unittest
gate, launch_delay, start_delay, *cases = sys.argv[1:]
sys.path[:0] = [gate + "/tests", gate]
import support_pytest
from quality_gate import runner

launch, create = runner._popen, support_pytest.create_pytest_venv

def slow_launch(*arguments):
    time.sleep(float(launch_delay))
    return launch(*arguments)

def slow_interpreter(destination):
    executable = create(destination)
    paths, = destination.rglob("qg_pinned_pytest.pth")
    with paths.open("a", encoding="utf-8") as stream:
        stream.write(f"import time; time.sleep({start_delay})\\n")
    return executable

runner._popen, support_pytest.create_pytest_venv = slow_launch, slow_interpreter
result = unittest.TestResult()
unittest.defaultTestLoader.loadTestsFromNames(cases).run(result)
problems = [(case.id(), detail) for case, detail in [*result.failures, *result.errors]]
assert result.testsRun == len(cases), problems
print(json.dumps({case: [detail for name, detail in problems if name == case] for case in cases}))
"""
_WAITS = {"run", "communicate", "wait", "join", "call", "check_call", "check_output", "run_qg_process"}
_DEADLINE = re.compile(r"\b(?:monotonic|perf_counter|time\.time)\(\) *\+")


def _wall_clock_limits(source: str) -> Iterator[int]:
    """Yield each line that limits real work by elapsed time: a computed deadline or a timed wait."""
    for number, line in enumerate(source.splitlines(), 1):
        if _DEADLINE.search(line):
            yield number
    for node in ast.walk(ast.parse(source)):
        match node:
            case ast.Call(func=ast.Name(id=name) | ast.Attribute(attr=name)) if name in _WAITS:
                yield from (
                    keyword.value.lineno for keyword in node.keywords
                    if keyword.arg == "timeout" and isinstance(keyword.value, ast.Constant)
                    and keyword.value.value is not None
                )


class FixtureClockTests(FixtureCase):
    def test_a_fixture_child_slower_than_its_budget_completes(self) -> None:
        """Only a test that moves the clock can spend a budget in a fixture."""
        result = runner.run(["sleep", "0.3"], limits=runner.RunLimits(budget_seconds=0.1))
        self.assertEqual((result.execution, result.returncode), ("completed", 0), result)


class HostSpeedTests(unittest.TestCase):
    def verdicts(self, *, launch_delay: float, start_delay: float) -> object:
        """Run the two cases that failed on a loaded host in a child and return the failures of each."""
        result = subprocess.run(
            [
                sys.executable, "-I", *python_tool_args(tool_cache_dir().resolve()), "-c", _RUN_CASES,
                str(GATE), str(launch_delay), str(start_delay), *_CASES,
            ],
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_both_cases_keep_their_verdict_when_every_subprocess_is_slow(self) -> None:
        expected = self.verdicts(launch_delay=0, start_delay=0)
        self.assertEqual(expected, {case: [] for case in _CASES})
        self.assertEqual(self.verdicts(launch_delay=0.2, start_delay=0.5), expected)

    def test_no_test_limits_real_work_by_elapsed_time(self) -> None:
        tests = GATE / "tests"
        self.assertEqual([
            f"{path.name}:{line}"
            for path in sorted([*tests.glob("test_*.py"), *tests.glob("support*.py")])
            for line in _wall_clock_limits(path.read_text(encoding="utf-8"))
        ], [])

    def test_a_deadline_and_a_timed_wait_are_both_found(self) -> None:
        clock = "time.monotonic()"
        source = f"deadline = {clock} + 5\nchild.wait(timeout=20)\nrun(x, timeout=None)\nstart = {clock}\n"
        self.assertEqual(list(_wall_clock_limits(source)), [1, 2])
