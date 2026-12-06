"""Real pytest integration tests using the pinned pytest wheels."""
from __future__ import annotations

import subprocess
import sys
import sysconfig
import tempfile
from pathlib import Path
from unittest import mock

from support import FixtureCase, output, report_rows
from support_pytest import PYTEST_RUN, create_pytest_venv, pinned_pytest_directories, pytest_config

from quality_gate import adapters, python_tests
from quality_gate.adapter_core import AdapterContext
from quality_gate.gate_result import CheckResult
from quality_gate.policy import load_config
from quality_gate.test_results import reported_test_rows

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

    def _run_node_alone(self, name: str) -> CheckResult:
        self.write_config(pytest_config(
            run='["{python}", "-m", "pytest", "-n", "2", "--dist=worksteal", "-q", '
                '"--basetemp=pytest-tmp", "tests"]',
        ))
        path = "tests/test_sample.py"
        self.add_file(
            path,
            "from xdist import is_xdist_worker\n\n"
            "def test_selected(request) -> None:\n"
            "    assert is_xdist_worker(request)\n\n"
            "def test_unselected() -> None:\n"
            "    raise AssertionError('sibling test must not run')\n",
        )
        config = load_config(self.repo, adapters=adapters.ADAPTERS)
        evidence_dir = self.base / "alone-evidence"
        evidence_dir.mkdir()
        context = AdapterContext(
            root=self.repo,
            config=config,
            check=config.checks["tests"],
            files=[path],
            classes={path: "test"},
            prefix="check: tests (alone)",
            prior={},
            evidence_dir=evidence_dir,
            inventory_files=[path],
            language_drivers=adapters.LANGUAGE_DRIVERS,
        )
        run_alone = python_tests.ADAPTER.run_alone
        assert run_alone is not None
        with mock.patch.object(sys, "executable", str(self.pytest_python)):
            return run_alone(context, name)

    def test_one_pytest_node_runs_alone(self) -> None:
        """Run a single pytest node on a worker without executing sibling tests."""
        name = "tests/test_sample.py::test_selected"
        result = self._run_node_alone(name)
        self.assertEqual(result.outcome, "pass", result.reason)
        row, = reported_test_rows(result)
        self.assertEqual(row["id"], name)
        self.assertEqual(row["outcome"], "passed")
        self.assertIsInstance(row.get("cpu_seconds"), (int, float))

    def test_unknown_node_is_an_error_naming_it(self) -> None:
        """Reject an unknown node and explain which rows pytest reported."""
        name = "tests/test_sample.py::test_renamed"
        result = self._run_node_alone(name)
        self.assertEqual(result.outcome, "fail", result.reason)
        self.assertEqual(reported_test_rows(result), [])
        reason = result.reason or ""
        self.assertIn(f"expected one executed pytest row for {name!r}", reason)
        self.assertIn("('tests/test_sample.py::test_selected', 'not run')", reason)
        self.assertIn("('tests/test_sample.py::test_unselected', 'not run')", reason)

    def test_failing_pytest_finding_names_its_test_file(self) -> None:
        self.write_config(pytest_config(run='["{python}", "-m", "pytest", "-n", "2", "-q", "tests"]'))
        self.add_file(
            "tests/test_sample.py",
            "def test_good() -> None:\n    assert True\n\n"
            "def test_bad() -> None:\n    assert False\n",
        )
        _, document = self.run_pytest_json("--full")
        check = self.check_by_id(document, "tests")
        failure, = report_rows(check, "findings")
        self.assertEqual(failure["subject"], "tests/test_sample.py::test_bad")
        self.assertEqual(
            failure["locations"],
            [{"path": "tests/test_sample.py", "start_line": 4, "end_line": 4}],
        )
        self.assertEqual(check["location_coverage"], "partial")

    def test_inherited_pytest_failure_points_to_the_defining_file(self) -> None:
        self.write_config(pytest_config(run='["{python}", "-m", "pytest", "--rootdir=tests", "-q", "tests"]'))
        self.add_file(
            "tests/support_cases.py",
            "# Shared test cases\n\n"
            "class SharedCases:\n"
            "    def test_failure(self) -> None:\n"
            "        assert False\n",
        )
        self.add_file(
            "tests/test_sample.py",
            "from support_cases import SharedCases\n\n"
            "class TestInherited(SharedCases):\n"
            "    pass\n",
        )
        _, document = self.run_pytest_json("--full")
        check = self.check_by_id(document, "tests")
        failure, = report_rows(check, "findings")
        self.assertEqual(failure["subject"], "test_sample.py::TestInherited::test_failure")
        self.assertEqual(
            failure["locations"],
            [{"path": "tests/support_cases.py", "start_line": 4, "end_line": 4}],
        )

    def _run_failing_pytest(self, run: str) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        self.write_config(pytest_config(run=run))
        result, document = self.run_pytest_json("--full")
        check = self.check_by_id(document, "tests")
        self.assertEqual(check["outcome"], "fail", output(result))
        self.assertNotIn("invalid pytest result report", str(check.get("reason") or ""))
        return result, check

    def test_external_base_class_failure_points_to_collecting_file(self) -> None:
        outside = self.base / "outside"
        outside.mkdir()
        (outside / "pytest.ini").write_text("[pytest]\n", encoding="utf-8")
        (outside / "external_cases.py").write_text(
            "class ExternalCases:\n"
            "    def test_inherited(self) -> None:\n"
            "        assert False\n",
            encoding="utf-8",
        )
        self.add_file(
            "tests/test_external.py",
            "import sys\n"
            f"sys.path.insert(0, {str(outside)!r})\n"
            "from external_cases import ExternalCases\n\n"
            "class TestExternal(ExternalCases):\n"
            "    pass\n",
        )
        config_path = str(outside / "pytest.ini")
        for label, extra_args, expected_subject in (
            ("default-root", "", "tests/test_external.py::TestExternal::test_inherited"),
            ("external-config", f'"-c", {config_path!r}, ', "test_external.py::TestExternal::test_inherited"),
        ):
            with self.subTest(config=label):
                _, check = self._run_failing_pytest(
                    f'["{{python}}", "-m", "pytest", {extra_args}"-q", "tests"]',
                )
                failure, = report_rows(check, "findings")
                self.assertEqual(failure["subject"], expected_subject)
                self.assertEqual(
                    failure["locations"],
                    [{"path": "tests/test_external.py", "start_line": 1, "end_line": 1}],
                )

    def _run_tmp_path_suite(self, run: str) -> Path:
        """Run one test that uses tmp_path and return the tmp_path it received."""
        marker = self.base / "tmp-path.txt"
        self.write_config(pytest_config(run=run))
        self.add_file(
            "tests/test_sample.py",
            "from pathlib import Path\n\n"
            "def test_tmp_path_user(tmp_path) -> None:\n"
            f"    Path({str(marker)!r}).write_text(str(tmp_path))\n",
        )
        result, document = self.run_pytest_json("--full")
        check = self.check_by_id(document, "tests")
        self.assertEqual(check["outcome"], "pass", output(result))
        return Path(marker.read_text(encoding="utf-8"))

    def test_pytest_tmp_path_leaves_nothing_in_suite_tmpdir(self) -> None:
        """Pytest's default base temporary directory is in the check's data directory, not the suite."""
        tmp_path = self._run_tmp_path_suite('["{python}", "-m", "pytest", "-q", "--", "tests"]')
        self.assertEqual(tmp_path.parent.name, "pytest-basetemp")
        self.assertEqual(tmp_path.parent.parent.name, "data")

    def test_xdist_tmp_path_leaves_nothing_in_suite_tmpdir(self) -> None:
        """An xdist worker's tmp_path is under pytest-basetemp, one level above its worker directory."""
        tmp_path = self._run_tmp_path_suite('["{python}", "-m", "pytest", "-n", "2", "-q", "--", "tests"]')
        self.assertEqual(tmp_path.parent.parent.name, "pytest-basetemp")
        self.assertEqual(tmp_path.parent.parent.parent.name, "data")

    def test_explicit_basetemp_is_kept(self) -> None:
        """An explicit --basetemp before the first -- is the directory pytest writes into."""
        for form, option in (
            ("joined", f'"--basetemp={self.base / "joined"}"'),
            ("separate", f'"--basetemp", "{self.base / "separate"}"'),
        ):
            with self.subTest(form=form):
                run = f'["{{python}}", "-m", "pytest", {option}, "-q", "--", "tests"]'
                tmp_path = self._run_tmp_path_suite(run)
                self.assertEqual(tmp_path.parent, (self.base / form).resolve())
