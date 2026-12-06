"""Real pytest integration tests using the pinned pytest wheels."""
from __future__ import annotations

import subprocess
import sysconfig
import tempfile
from pathlib import Path
from unittest import mock

from support import FixtureCase, output, report_rows
from support_pytest import PYTEST_RUN, create_pytest_venv, pinned_pytest_directories, pytest_config

__all__ = ()


class PytestRealTests(FixtureCase):
    """Verify gate behaviour with real pytest from tools.lock.toml."""

    pytest_python: Path

    @classmethod
    def setUpClass(cls) -> None:
        """Provision one disposable virtual environment with the pinned pytest wheels."""
        super().setUpClass()
        temporary = tempfile.TemporaryDirectory(prefix="qg-pytest-venv-")
        cls.addClassCleanup(temporary.cleanup)
        cls.pytest_python = create_pytest_venv(Path(temporary.name) / "venv")

    def setUp(self) -> None:
        """Expose the pinned tool cache under the fixture's disposable home."""
        super().setUp()
        self.default_tool_env()

    def python_prefix(self) -> list[str]:
        """Run child gate processes with the disposable pytest virtual environment."""
        prefix = super().python_prefix()
        return [str(self.pytest_python), *prefix[1:]]

    def run_pytest_json(self, *args: str) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        """Run qg.py check --json through the pinned pytest virtual environment."""
        result = self.run_qg_process("check", "--json", *args)
        return result, self.parse_json(result)

    def test_pinned_wheels_are_on_the_new_interpreters_site_path(self) -> None:
        """A distribution-specific default scheme cannot move the venv's .pth file."""
        destination = self.repo / "venv"
        distribution_purelib = destination / "local" / "dist-packages"
        distribution_purelib.mkdir(parents=True)

        def distribution_path(name: str, **options: object) -> object:
            if name == "purelib" and "scheme" not in options:
                return str(distribution_purelib)
            return mock.DEFAULT

        with mock.patch.object(
            sysconfig, "get_path", wraps=sysconfig.get_path, side_effect=distribution_path,
        ):
            interpreter = create_pytest_venv(destination)
        result = subprocess.run(
            [str(interpreter), "-I", "-c",
             "import sysconfig; print(sysconfig.get_path('purelib'), flush=True); "
             "import pytest; print(pytest.__file__)"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 0, output(result))
        purelib, pytest_origin = result.stdout.splitlines()
        self.assertTrue((Path(purelib) / "qg_pinned_pytest.pth").is_file(), output(result))
        self.assertTrue(Path(pytest_origin).is_relative_to(pinned_pytest_directories()[0]), pytest_origin)

    def test_pinned_pytest_runs_a_suite_with_native_outcomes(self) -> None:
        """The pinned pytest wheel runs a real suite and reports native outcomes."""
        self.write_config(pytest_config(run=PYTEST_RUN))
        self.add_file(
            "tests/test_sample.py",
            "from pathlib import Path\n"
            "import pytest\n\n"
            "def test_pinned_origin() -> None:\n"
            "    assert 'pytest-9.0.2' in Path(pytest.__file__).parts\n\n"
            "def test_arithmetic() -> None:\n"
            "    assert 2 + 2 == 4\n",
        )
        result, document = self.run_pytest_json("--full")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(document["decision"], "accepted")
        check = self.check_by_id(document, "tests")
        self.assertEqual(check["outcome"], "pass")
        rows = report_rows(check, "test_results")
        outcomes = {row["id"]: row["outcome"] for row in rows}
        self.assertEqual(
            outcomes,
            {
                "tests/test_sample.py::test_pinned_origin": "passed",
                "tests/test_sample.py::test_arithmetic": "passed",
            },
        )
        for row in rows:
            self.assertIsInstance(row["duration_seconds"], (int, float))
            self.assertIsInstance(row["cpu_seconds"], (int, float))
            self.assertIsInstance(row["worker_pid"], int)
