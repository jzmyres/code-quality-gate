"""Real pytest integration tests using the pinned pytest wheels."""
from __future__ import annotations

import subprocess
import sys
import sysconfig
import tempfile
from dataclasses import replace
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

    def test_one_pytest_node_runs_alone(self) -> None:
        """A single pytest node ID can run alone without executing sibling tests."""
        from quality_gate import adapters, python_tests
        from quality_gate.adapter_core import AdapterContext
        from quality_gate.policy import load_config
        from quality_gate.test_results import reported_test_rows

        self.write_config(pytest_config(run='["{python}", "-m", "pytest", "-n", "2", "-q", "tests"]'))
        self.add_file(
            "tests/test_sample.py",
            "import os\n\n"
            "def test_selected() -> None:\n"
            "    assert 'PYTEST_XDIST_WORKER' not in os.environ\n\n"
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
            files=["tests/test_sample.py"],
            classes={"tests/test_sample.py": "test"},
            prefix="check: tests (alone)",
            prior={},
            evidence_dir=evidence_dir,
            inventory_files=["tests/test_sample.py"],
            language_drivers=adapters.LANGUAGE_DRIVERS,
        )
        run_alone = python_tests.ADAPTER.run_alone
        assert run_alone is not None
        with mock.patch.object(sys, "executable", str(self.pytest_python)):
            result = run_alone(context, "tests/test_sample.py::test_selected")
        self.assertEqual(result.outcome, "pass", result.reason)
        rows = reported_test_rows(result)
        self.assertEqual([row["id"] for row in rows], ["tests/test_sample.py::test_selected"])
        self.assertEqual(rows[0]["outcome"], "passed")
        self.assertIsInstance(rows[0].get("cpu_seconds"), (int, float))

        stale = "tests/test_sample.py::test_renamed"
        stale_evidence = self.base / "stale-evidence"
        stale_evidence.mkdir()
        with mock.patch.object(sys, "executable", str(self.pytest_python)):
            rejected = run_alone(replace(context, evidence_dir=stale_evidence), stale)
        self.assertEqual(rejected.outcome, "fail", rejected.reason)
        self.assertEqual(reported_test_rows(rejected), [])
        self.assertIn(f"--only {stale!r}: expected one row for the selected pytest node ID, got []",
                      rejected.reason or "")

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

    def test_crashed_pytest_worker_leaves_located_findings(self) -> None:
        outside = self.base / "outside"
        outside.mkdir()
        (outside / "pytest.ini").write_text("[pytest]\n", encoding="utf-8")
        self.add_file(
            "tests/test_crash.py",
            "import os\n\ndef test_crash() -> None:\n    os._exit(1)\n\n"
            "def test_interrupted() -> None:\n    assert True\n",
        )
        self.add_file("tests/test_other.py", "def test_other() -> None:\n    assert True\n")
        config_path = str(outside / "pytest.ini")
        for label, root_args in (
            ("rootdir-tests", '"--rootdir=tests", '),
            ("external-config", f'"-c", {config_path!r}, '),
        ):
            with self.subTest(config=label):
                result, check = self._run_failing_pytest(
                    f'["{{python}}", "-m", "pytest", {root_args}"-n", "2", "--dist=loadfile", '
                    '"--max-worker-restart=0", "--basetemp=pytest-tmp", "-q", "tests"]',
                )
                rows = {str(row["id"]): row["outcome"] for row in report_rows(check, "test_results")}
                findings = {
                    str(finding["subject"]): finding["locations"]
                    for finding in report_rows(check, "findings")
                }
                for name in ("test_crash", "test_interrupted"):
                    node = f"test_crash.py::{name}"
                    self.assertEqual(rows.get(node), "not run", output(result))
                    self.assertEqual(
                        findings.get(node),
                        [{"path": "tests/test_crash.py", "start_line": 1, "end_line": 1}],
                        output(result),
                    )

    def test_xdist_default_basetemp_does_not_pollute_suite_tmpdir(self) -> None:
        self.write_config(pytest_config(
            run='["{python}", "-m", "pytest", "-n", "2", "-q", "--", "tests"]',
        ))
        self.add_file(
            "tests/test_worker.py",
            "import os\n\n"
            "def test_worker(tmp_path):\n"
            "    assert os.environ['PYTEST_XDIST_WORKER']\n"
            "    assert tmp_path.is_dir()\n",
        )
        result, document = self.run_pytest_json("--full")
        check = self.check_by_id(document, "tests")
        self.assertEqual(check["outcome"], "pass", output(result))
        row, = report_rows(check, "test_results")
        self.assertEqual(row["outcome"], "passed")

        explicit = self.base / "explicit-basetemp"
        self.write_config(pytest_config(
            run=f'["{{python}}", "-m", "pytest", "-n", "2", "--basetemp={explicit}", "-q", "--", "tests"]',
        ))
        result, document = self.run_pytest_json("--full")
        check = self.check_by_id(document, "tests")
        self.assertEqual(check["outcome"], "pass", output(result))
        self.assertTrue(any(path.name.startswith("popen-gw") for path in explicit.iterdir()))
