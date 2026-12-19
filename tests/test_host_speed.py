"""Prove the gate's suite gives the same verdicts when every subprocess is slow."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from contextlib import AbstractContextManager
from pathlib import Path
from unittest import mock

from support import GATE, FixtureCase, StepClock, output, patched_clocks
from support_pytest import create_pytest_venv, pytest_config

from quality_gate import runner

__all__ = ()

_SUBPROCESS_DELAY_SECONDS = 0.05
_CATALOG_FIXTURE = "mutation-OVER-BUDGET-bash-flag.toml"


class HostSpeedTests(FixtureCase):
    """Run the two timing-sensitive cases with and without slowed subprocesses."""

    pytest_python: Path

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        temporary = tempfile.TemporaryDirectory(prefix="qg-pytest-venv-")
        cls.addClassCleanup(temporary.cleanup)
        cls.pytest_python = create_pytest_venv(Path(temporary.name) / "venv")

    def setUp(self) -> None:
        super().setUp()
        self.default_tool_env()

    def slow_subprocesses(self) -> AbstractContextManager[object]:
        original = runner._popen

        def delayed(
            command: tuple[str, ...],
            directory: os.PathLike[str] | str | None,
            environment: dict[str, str] | None,
            input_fd: int,
        ) -> subprocess.Popen[bytes]:
            time.sleep(_SUBPROCESS_DELAY_SECONDS)
            return original(command, directory, environment, input_fd)

        return mock.patch.object(runner, "_popen", side_effect=delayed)

    def catalog_verdict(self, cases: Path, *, slowed: bool) -> tuple[int, bool]:
        clock = StepClock()
        frozen = StepClock(step=0.0)
        patch = self.slow_subprocesses() if slowed else mock.patch.object(
            runner, "_popen", wraps=runner._popen,
        )
        with (
            patched_clocks(frozen.monotonic, clock.monotonic, frozen.monotonic),
            patch,
        ):
            result = self.run_qg(
                "catalog", "--fixtures", str(cases), env=self.default_tool_env(),
            )
        return result.returncode, "mutation/OVER-BUDGET bash flag flag" in result.stdout

    def xdist_verdict(self, marker: Path, *, slowed: bool) -> tuple[str, bool, bool]:
        stray = self.base / "stray.coverage"
        self.add_file("tests/__init__.py", "")
        self.add_file(
            "tests/active_coverage.py",
            "import pathlib\nimport time\nimport pytest\n\n"
            "@pytest.hookimpl(tryfirst=True)\n"
            "def pytest_configure(config):\n"
            "    if hasattr(config, 'workerinput'):\n"
            f"        if pathlib.Path({str(marker)!r}).exists():\n"
            f"            time.sleep({_SUBPROCESS_DELAY_SECONDS!r})\n"
            "        import coverage\n"
            f"        coverage.Coverage(data_file={str(stray)!r}).start()\n",
        )
        self.add_file("tests/test_worker.py", "def test_worker() -> None:\n    assert True\n")
        self.write_config(pytest_config(run=json.dumps([
            "{python}", "-m", "pytest", "-n", "1", "--max-worker-restart=0",
            "-p", "tests.active_coverage", "-q", "tests",
        ])))
        if slowed:
            marker.touch()
        else:
            marker.unlink(missing_ok=True)
        try:
            patch = self.slow_subprocesses() if slowed else mock.patch.object(
                runner, "_popen", wraps=runner._popen,
            )
            frozen = StepClock(step=0.0)
            with (
                patched_clocks(frozen.monotonic, frozen.monotonic, frozen.monotonic),
                mock.patch.object(sys, "executable", str(self.pytest_python)),
                patch,
            ):
                result = self.run_qg(
                    "check", "--json", "--full", env=self.default_tool_env(),
                )
        finally:
            marker.unlink(missing_ok=True)
        self.assertEqual(result.returncode, 1, output(result))
        document = self.parse_json(result)
        check = self.check_by_id(document, "tests")
        evidence = json.dumps(check)
        return (
            str(check["outcome"]),
            "coverage session already active" in evidence,
            json.dumps(str(stray))[1:-1] in evidence,
        )

    def verdicts(self, cases: Path, marker: Path, *, slowed: bool) -> tuple[object, ...]:
        return self.catalog_verdict(cases, slowed=slowed), self.xdist_verdict(marker, slowed=slowed)

    def test_both_cases_keep_their_verdict_with_slowed_subprocesses(self) -> None:
        cases = self.base / "catalog-cases"
        cases.mkdir()
        (cases / _CATALOG_FIXTURE).write_bytes(
            (GATE / "tests" / "fixtures" / "catalog" / _CATALOG_FIXTURE).read_bytes()
        )
        marker = self.base / "slow-worker"
        unslowed = self.verdicts(cases, marker, slowed=False)
        slowed = self.verdicts(cases, marker, slowed=True)
        self.assertEqual(
            unslowed,
            ((0, True), ("fail", True, True)),
        )
        self.assertEqual(slowed, unslowed)
