"""Real pytest integration tests using the pinned pytest wheels."""
from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import sysconfig
import tempfile
from dataclasses import replace
from pathlib import Path
from unittest import mock

from support import FixtureCase, SHARD_RUNNER, output, report_rows, report_value
from support_crap import crap_config
from support_pytest import PYTEST_RUN, create_pytest_venv, pinned_pytest_directories, pytest_config
from support_python_tests import tests_config

from quality_gate import adapters, runner as gate_runner, test_results
from quality_gate.adapter_core import AdapterContext, SelectedRun
from quality_gate.files import MeasurementUnavailableError
from quality_gate.gate_result import CheckResult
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

    def test_library_below_ignored_root_points_to_collecting_file(self) -> None:
        """Use the collecting file for a pytest definition in an uninventoried ignored library."""
        self.write_config(pytest_config(run=PYTEST_RUN))
        self.add_file(".gitignore", ".venv/\n__pycache__/\n")
        self.add_file(
            ".venv/lib/python3/site-packages/external_cases.py",
            "def assert_equal(left, right):\n"
            "    if left != right:\n"
            "        raise AssertionError\n\n"
            "class ExternalCases:\n"
            "    def test_failure(self) -> None:\n"
            "        assert False\n",
        )
        self.add_file(
            "tests/test_library.py",
            "import pathlib\nimport sys\n"
            "sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "
            "'.venv/lib/python3/site-packages'))\n"
            "from external_cases import ExternalCases, assert_equal\n\n"
            "def test_assert_equal() -> None:\n"
            "    assert_equal(1, 1)\n\n"
            "class TestImported(ExternalCases):\n"
            "    pass\n",
        )
        _, document = self.run_pytest_json("--full")
        check = self.check_by_id(document, "tests")
        findings = report_rows(check, "findings")
        self.assertEqual(
            [finding["subject"] for finding in findings],
            ["tests/test_library.py::TestImported::test_failure"],
        )
        self.assertEqual(
            findings[0]["locations"],
            [{"path": "tests/test_library.py", "start_line": 1, "end_line": 1}],
        )

    def test_pytest_requires_assertions_to_run(self) -> None:
        self.write_config(pytest_config(run=PYTEST_RUN))
        self.add_file(
            "tests/test_assertions.py",
            "import pytest\n"
            "from assertion_helper import check\n"
            "def test_free():\n"
            "    run = False\n"
            "    if run: assert run\n"
            "    pytest.raises(ValueError)\n"
            "def test_helper():\n"
            "    check()\n"
            "def test_context():\n"
            "    with pytest.raises(ValueError):\n"
            "        raise ValueError('checked')\n",
        )
        self.add_file("tests/assertion_helper.py", "def check():\n    assert True\n    return 1\n")
        result, document = self.run_pytest_json("--full")
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(document, "tests")
        self.assertEqual(
            [finding["subject"] for finding in report_rows(check, "findings")],
            ["tests/test_assertions.py::test_free"],
        )
        self.assertEqual(
            [row["outcome"] for row in report_rows(check, "test_results")], ["passed"] * 3,
        )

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
        context = self._tests_context("alone", [path])
        driver = adapters.language_drivers()["python"].suite
        assert driver is not None and driver.run_alone is not None
        with mock.patch.object(sys, "executable", str(self.pytest_python)):
            return driver.run_alone(context, name)

    def _tests_context(self, label: str, files: list[str]) -> AdapterContext:
        config = adapters.load_config(self.repo)
        evidence_dir = self.base / f"{label}-evidence"
        evidence_dir.mkdir()
        return AdapterContext(
            root=self.repo,
            config=config,
            check=config.checks["tests"],
            files=files,
            classes=dict.fromkeys(files, "python-test"),
            prefix=f"check: tests ({label})",
            prior={},
            evidence_dir=evidence_dir,
            inventory_files=files,
            language_drivers=adapters.LANGUAGE_DRIVERS,
        )

    def test_one_pytest_node_runs_alone(self) -> None:
        """Run a single pytest node on a worker without executing sibling tests."""
        name = "tests/test_sample.py::test_selected"
        result = self._run_node_alone(name)
        self.assertEqual(result.outcome, "pass", result.reason)
        row, = reported_test_rows(result)
        self.assertEqual(row["id"], name)
        self.assertEqual(row["outcome"], "passed")
        self.assertIsInstance(row.get("cpu_seconds"), (int, float))

    def _select(self, label: str, files: list[str], reached: set[str]) -> SelectedRun | str:
        context = self._tests_context(label, files)
        run_selection = test_results.run_selection
        assert run_selection is not None
        with mock.patch.object(sys, "executable", str(self.pytest_python)):
            return run_selection(context, frozenset(reached))

    def _assert_ran(self, selection: SelectedRun | str, files: list[str], ids: list[str]) -> None:
        assert isinstance(selection, SelectedRun), selection
        self.assertEqual(selection.files, files)
        self.assertEqual(selection.result.outcome, "pass", selection.result.reason)
        self.assertEqual([row["id"] for row in reported_test_rows(selection.result)], ids)

    def test_pytest_runs_only_the_selected_files(self) -> None:
        """Collect the paths the command names, then run only the tests defined in the selected file."""
        run = '["{python}", "-m", "pytest", "-q", "--basetemp=pytest-tmp", "tests"]'
        self.write_config(pytest_config(run=run))
        selected, other = "tests/test_selected.py", "tests/test_other.py"
        self.add_file(selected, "def test_selected() -> None:\n    assert True\n")
        self.add_file(other, "def test_other() -> None:\n    raise AssertionError('must not run')\n")
        selection = self._select("selection", [other, selected], {selected, "a.py"})
        self._assert_ran(selection, [selected], [f"{selected}::test_selected"])

    def test_pytest_runs_the_tests_outside_the_test_files_in_the_second_stage(self) -> None:
        run = '["{python}", "-m", "pytest", "-q", "--basetemp=pytest-tmp", "tests"]'
        self.write_config(pytest_config(run=run))
        selected, unlisted = "tests/test_selected.py", "tests/test_generated.py"
        self.add_file(selected, "def test_selected() -> None:\n    assert True\n")
        self.add_file(unlisted, "def test_generated() -> None:\n    assert True\n")
        context = replace(
            self._tests_context("rest", [selected, unlisted]),
            classes={selected: "python-test", unlisted: "python"},
        )
        with mock.patch.object(sys, "executable", str(self.pytest_python)):
            first = test_results.run_selection(context, frozenset({selected}))
            self._assert_ran(first, [selected], [f"{selected}::test_selected"])
            self.assertIn("continuations", vars(context))
            result = context.continuations["tests"](context)
        self.assertEqual(result.outcome, "pass", result.reason)
        self.assertEqual(
            [row["id"] for row in reported_test_rows(result)],
            [f"{selected}::test_selected", f"{unlisted}::test_generated"],
        )

    def test_unittest_selection_keeps_the_commands_own_discovery(self) -> None:
        """Select a changed file that the command's own -s and -p discover, whatever its name."""
        self.write_config(tests_config(
            run='["{python}", "-m", "unittest", "discover", "-s", "specs", "-p", "check_*.py"]',
        ))
        selected, other = "specs/check_selected.py", "specs/check_other.py"
        case = "import unittest\n\nclass {name}(unittest.TestCase):\n    def test_it(self):\n        {body}\n"
        self.add_file(selected, case.format(name="Selected", body="self.assertTrue(True)"))
        self.add_file(other, case.format(name="Other", body="self.fail('must not run')"))
        selection = self._select("custom", [other, selected], {selected})
        self._assert_ran(selection, [selected], ["check_selected.Selected.test_it"])

    def test_selection_without_tests_passes_on_every_runner(self) -> None:
        """Pass and say so, without the zero-tests line, when the selected files define no test."""
        self.add_file("tests/helper.py", "value = 1\n")
        self.add_file(
            "tests/test_other.py", "def test_other() -> None:\n    raise AssertionError('must not run')\n",
        )
        for runner, run in (
            ("unittest", '["{python}", "-m", "unittest", "discover", "-s", "tests"]'),
            ("shards", json.dumps(["{python}", SHARD_RUNNER, "-s", "tests"])),
            ("pytest", '["{python}", "-m", "pytest", "-q", "--basetemp=pytest-tmp", "tests"]'),
        ):
            with self.subTest(runner=runner):
                self.write_config(pytest_config(run=run))
                stderr = io.StringIO()
                with contextlib.redirect_stderr(stderr):
                    selection = self._select(
                        runner, ["tests/test_other.py", "tests/helper.py"], {"tests/helper.py"},
                    )
                assert isinstance(selection, SelectedRun), selection
                self.assertEqual(selection.files, ["tests/helper.py"])
                self.assertEqual(selection.result.outcome, "pass", stderr.getvalue())
                self.assertEqual(selection.result.reason, "no test file imports the change: no test ran")
                self.assertNotIn("zero tests is not a pass", stderr.getvalue())

    def test_selection_that_reaches_no_test_file_runs_nothing_and_passes(self) -> None:
        """Pass without starting the runner when the change reaches none of the check's files."""
        self.add_file("tests/test_other.py", "raise AssertionError('must not import')\n")
        self.write_config(tests_config(run='["{python}", "-m", "unittest", "discover", "-s", "tests"]'))
        selection = self._select("empty", ["tests/test_other.py"], {"pkg/a.py"})
        assert isinstance(selection, SelectedRun), selection
        self.assertEqual(selection.files, [])
        self.assertEqual(selection.result.outcome, "pass", selection.result.reason)
        self.assertEqual(selection.result.reason, "no test file imports the change: no test ran")

    def test_unittest_selection_widens_where_loading_by_name_cannot_follow(self) -> None:
        """Name the command, and the package whose load_tests discovery runs, without running a test."""
        self.add_file("tests/__init__.py", "def load_tests(loader, tests, pattern):\n    return tests\n")
        self.add_file("tests/test_a.py", "raise AssertionError('must not import')\n")
        for label, run, reason in (
            ("named target", '["{python}", "-m", "unittest", "tests.test_a"]',
             "the suite command '{python} -m unittest tests.test_a' is not discovery with -s"),
            ("package load_tests", '["{python}", "-m", "unittest", "discover", "-s", "tests", "-t", "."]',
             "-t .' cannot load files by name: package tests/__init__.py defines load_tests"),
        ):
            with self.subTest(case=label):
                self.write_config(tests_config(run=run))
                self.assertIn(reason, str(self._select(label, ["tests/test_a.py"], {"tests/test_a.py"})))

    def test_runners_that_cannot_select_files_name_why(self) -> None:
        """Name the command and kind, or the probe failure, when the command cannot carry a selection."""
        run_selection = test_results.run_selection
        driver = adapters.language_drivers()["python"].suite
        run_alone = driver.run_alone if driver is not None else None
        assert run_selection is not None and run_alone is not None
        for label, run, reason in (
            ("doctest", '["{python}", "-m", "doctest", "a.py"]',
             "the suite command '{python} -m doctest a.py' (doctest) cannot select files"),
            ("opaque", '["{python}", "run_suite.py"]', "the suite command cannot select files: "),
            ("sharder", '["{python}", "quality_gate/test_shards.py", "-s", "tests"]',
             "the suite command cannot select files: expected unittest, test_shards.py, pytest or doctest: "
             "<argv>"),
        ):
            with self.subTest(runner=label):
                self.write_config(pytest_config(run=run))
                (self.repo / SHARD_RUNNER).unlink(missing_ok=True)
                context = self._tests_context(label, ["tests/test_a.py"])
                self.assertIn(
                    reason.replace("<argv>", repr(tuple(json.loads(run)))),
                    str(run_selection(context, frozenset())),
                )
                with self.assertRaises(MeasurementUnavailableError):
                    run_alone(context, "test_a.Case.test_it")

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
            f"    Path({str(marker)!r}).write_text(str(tmp_path))\n"
            "    assert tmp_path.is_dir()\n",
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

    def test_xdist_worker_execution_is_covered(self) -> None:
        (self.repo / "a.py").unlink()
        self.add_file("pkg/__init__.py", "")
        self.add_file("pkg/worker.py", "def worker_only():\n    return 42\n")
        self.add_file(
            "tests/test_worker.py",
            "from xdist import is_xdist_worker\n\n"
            "def test_worker(request) -> None:\n"
            "    assert is_xdist_worker(request)\n"
            "    from pkg.worker import worker_only\n"
            "    assert worker_only() == 42\n",
        )
        self.write_config(crap_config(tests_pattern=r"(\d+) passed").replace(
            '"unittest", "discover", "-s", "tests"', '"pytest", "-n", "2", "--dist=worksteal", "-q", "tests"',
        ))
        result, document = self.run_pytest_json("--full")
        check = self.check_by_id(document, "tests")
        self.assertEqual(check["outcome"], "pass", output(result))
        crap = self.check_by_id(document, "crap")
        worker = next(
            row for row in report_rows(crap, "findings") if row["subject"] == "pkg/worker.py:worker_only"
        )
        self.assertEqual(report_value(worker, "measurement", "executed"), 1)

    def test_xdist_reports_worker_tests_without_coverage(self) -> None:
        (self.repo / "a.py").unlink()
        self.add_file("source.sh", "#!/bin/bash\ntrue\n")
        self.add_file(
            "tests/test_worker.py",
            "from xdist import is_xdist_worker\n\n"
            "def test_worker(request):\n"
            "    assert is_xdist_worker(request)\n",
        )
        policy = tests_config(
            run='["{python}", "-m", "pytest", "-n", "1", "-q", "tests"]',
            tests_pattern=r"(\d+) passed",
        )
        self.write_config(policy)
        self.use_tool_cache(self.base / "empty-tools")
        result, document = self.run_pytest_json("--full")
        check = self.check_by_id(document, "tests")
        self.assertEqual(check["outcome"], "pass", output(result))
        self.assertEqual(
            [row["id"] for row in report_rows(check, "test_results")], ["tests/test_worker.py::test_worker"],
        )

    def test_xdist_unsupported_worker_options_name_the_actual_values(self) -> None:
        """Use an invalid local SSH config so a regression cannot contact a host."""
        self.add_file("tests/test_worker.py", "def test_worker():\n    pass\n")
        remote = f"ssh=fixture//ssh_config={self.base / 'missing-ssh-config'}"
        for option, value in (
            ("--tx", "popen//python=missing-python"),
            ("--tx", remote),
            ("--px", "popen//python=missing-python"),
        ):
            with self.subTest(option=option, value=value):
                self.write_config(pytest_config(run=json.dumps([
                    "{python}", "-m", "pytest", "--dist=load", f"{option}={value}", "-q", "tests",
                ])))
                result, document = self.run_pytest_json("--full")
                check = self.check_by_id(document, "tests")
                self.assertEqual(check["outcome"], "fail", output(result))
                evidence = json.dumps(check)
                self.assertIn(f"cannot measure coverage for {option}", evidence)
                self.assertIn(value, evidence)

    def test_xdist_worker_refuses_an_already_imported_coverage_package(self) -> None:
        self.add_file("tests/__init__.py", "")
        alternate = self.add_file(
            "tests/alternate_coverage.py",
            "import sys\nfrom types import ModuleType\nimport pytest\n\n"
            "@pytest.hookimpl(tryfirst=True)\n"
            "def pytest_configure(config):\n"
            "    if hasattr(config, 'workerinput'):\n"
            "        module = ModuleType('coverage')\n"
            "        module.__file__ = __file__\n"
            "        sys.modules['coverage'] = module\n",
        )
        self.add_file("tests/test_worker.py", "def test_worker():\n    pass\n")
        _, check = self._run_failing_pytest(
            '["{python}", "-m", "pytest", "-n", "1", "--max-worker-restart=0", '
            '"-p", "tests.alternate_coverage", "-q", "tests"]',
        )
        evidence = json.dumps(check)
        self.assertIn("cannot measure coverage for pytest-xdist worker", evidence)
        self.assertIn(json.dumps(f"got {alternate}")[1:-1], evidence)
        self.assertIn(json.dumps(f"coverage{os.sep}__init__.py")[1:-1], evidence)

    def test_xdist_worker_refuses_an_already_active_coverage_session(self) -> None:
        stray_dataset = self.base / "stray.coverage"
        self.add_file("tests/__init__.py", "")
        self.add_file(
            "tests/active_coverage.py",
            "import pytest\n\n"
            "@pytest.hookimpl(tryfirst=True)\n"
            "def pytest_configure(config):\n"
            "    if hasattr(config, 'workerinput'):\n"
            "        import coverage\n"
            f"        coverage.Coverage(data_file={str(stray_dataset)!r}).start()\n",
        )
        self.add_file("tests/test_worker.py", "def test_worker() -> None:\n    assert True\n")
        _, check = self._run_failing_pytest(
            '["{python}", "-m", "pytest", "-n", "1", "--max-worker-restart=0", '
            '"-p", "tests.active_coverage", "-q", "tests"]',
        )
        evidence = json.dumps(check)
        self.assertIn("coverage session already active", evidence)
        self.assertIn(json.dumps(str(stray_dataset))[1:-1], evidence)

    def test_xdist_missing_worker_dataset_is_refused(self) -> None:
        self.add_file("tests/__init__.py", "")
        self.add_file(
            "tests/drop_worker_coverage.py",
            "from pathlib import Path\nimport pytest\n\n"
            "@pytest.hookimpl(trylast=True)\n"
            "def pytest_sessionfinish(session):\n"
            "    workerinput = getattr(session.config, 'workerinput', None)\n"
            "    if workerinput is not None:\n"
            "        data_dir = Path(session.config.getoption('--qg-cost-report')).parent\n"
            "        for dataset in data_dir.glob('.coverage.' + workerinput['workerid']):\n"
            "            dataset.unlink()\n",
        )
        self.add_file(
            "tests/test_worker.py",
            "from xdist import is_xdist_worker\n\n"
            "def test_worker(request) -> None:\n    assert is_xdist_worker(request)\n",
        )
        _, check = self._run_failing_pytest(
            '["{python}", "-m", "pytest", "-n", "1", "-p", "tests.drop_worker_coverage", "-q", "tests"]',
        )
        reason = str(check.get("reason") or "")
        self.assertIn("pytest-xdist worker gw0 saved no coverage dataset in", reason)
        self.assertIn(f"{os.sep}tests{os.sep}data", reason)

    def test_pytest_memory_exhaustion_fails_even_when_expected(self) -> None:
        self.write_config(pytest_config(run=PYTEST_RUN))
        suite = adapters.LANGUAGE_DRIVERS["python"].suite
        assert suite is not None
        cases = (
            (
                "xfail with passing sibling",
                "import pytest\n\n"
                "def test_ok() -> None:\n    assert True\n\n"
                "@pytest.mark.xfail\n"
                "def test_xfail_oom() -> None:\n    assert bytearray(128 << 20)\n",
                "tests/test_mem.py::test_xfail_oom",
            ),
            (
                "xfail alone",
                "import pytest\n\n"
                "@pytest.mark.xfail\n"
                "def test_xfail_oom() -> None:\n    assert bytearray(128 << 20)\n",
                "tests/test_mem.py::test_xfail_oom",
            ),
            (
                "ordinary test",
                "def test_oom() -> None:\n    assert bytearray(128 << 20)\n",
                "tests/test_mem.py::test_oom",
            ),
        )
        for label, source, name in cases:
            with self.subTest(case=label):
                self.add_file("tests/test_mem.py", source)
                context = self._tests_context(label.replace(" ", "-"), ["tests/test_mem.py"])
                stderr = io.StringIO()
                with (
                    mock.patch.object(gate_runner, "PROCESS_MEMORY_BOUND", 64 << 20, create=True),
                    mock.patch.object(sys, "executable", str(self.pytest_python)),
                    contextlib.redirect_stderr(stderr),
                ):
                    result = suite.run(context, test_results.CaseSelection())
                expected = f"process memory bound 64 MiB exceeded while running {name}"
                self.assertEqual(result.outcome, "fail", stderr.getvalue())
                self.assertIn(expected, result.reason or "")
                self.assertEqual(stderr.getvalue(), "")
