"""Real pytest integration tests using the pinned pytest wheels."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import sysconfig
import tempfile
from dataclasses import replace
from pathlib import Path
from unittest import mock

from support import FixtureCase, baseline_text, output, report_object, report_rows, report_value
from support_crap import crap_config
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

    def test_xdist_worker_execution_is_covered(self) -> None:
        (self.repo / "a.py").unlink()
        self.add_file("pkg/__init__.py", "")
        self.add_file("pkg/worker.py", "def worker_only():\n    return 42\n")
        self.add_file(
            "tests/test_worker.py",
            "import os\n\n"
            "def test_worker() -> None:\n"
            "    assert 'PYTEST_XDIST_WORKER' in os.environ\n"
            "    from pkg.worker import worker_only\n"
            "    assert worker_only() == 42\n",
        )
        self.add_file(
            "quality-gate-crap.toml",
            baseline_text([], check="crap", metric_version="python-lines/1"),
        )
        config = crap_config(tests_pattern=r"(\d+) passed").replace(
            '"unittest", "discover", "-s", "tests"',
            '"pytest", "-n", "2", "--dist=worksteal", "-q", "tests"',
        )
        basetemp = json.dumps(f"--basetemp={self.base / 'pytest-temp'}")
        self.write_config(config.replace('"-q", "tests"]', f'"-q", "tests", {basetemp}]'))
        result, document = self.run_pytest_json("--full")
        check = self.check_by_id(document, "tests")
        self.assertEqual(check["outcome"], "pass", output(result))
        crap = self.check_by_id(document, "crap")
        worker = next(row for row in report_rows(crap, "findings")
                      if row["subject"] == "pkg/worker.py:worker_only")
        self.assertEqual(report_value(worker, "measurement", "executed"), 1)

    def test_plain_pytest_subprocess_is_unaffected_by_installed_coverage_pth(self) -> None:
        """A venv with coverage's startup .pth hook does not break plain or xdist pytest runs."""
        from quality_gate import coverage_tool

        interpreter = create_pytest_venv(self.base / "coverage-pth-venv")
        purelib = Path(subprocess.check_output(
            [str(interpreter), "-c", "import sysconfig; print(sysconfig.get_path('purelib'))"],
            text=True,
        ).strip())
        coverage_root = coverage_tool._coverage_installation()
        pth_hook = (coverage_root / "a1_coverage.pth").read_text(encoding="utf-8")
        (purelib / "site_coverage.pth").write_text(f"{coverage_root}\n", encoding="utf-8")
        (purelib / "a1_coverage.pth").write_text(pth_hook, encoding="utf-8")
        self.add_file("a.py", "def f() -> int:\n    return 1\n")
        self.add_file(
            "tests/test_subproc.py",
            "import subprocess\nimport sys\n\n"
            "def test_spawns_python() -> None:\n"
            "    result = subprocess.run([sys.executable, '-c', 'import a; assert a.f() == 1'], check=False)\n"
            "    assert result.returncode == 0\n",
        )
        for run_cmd in (
            '["{python}", "-m", "pytest", "-q", "tests"]',
            '["{python}", "-m", "pytest", "-n", "2", "-q", "tests"]',
        ):
            with self.subTest(run_cmd=run_cmd):
                self.write_config(pytest_config(run=run_cmd))
                with mock.patch.object(self, "pytest_python", interpreter):
                    result, document = self.run_pytest_json("--full")
                check = self.check_by_id(document, "tests")
                self.assertEqual(check["outcome"], "pass", output(result))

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
                self.assertIn(f"cannot measure coverage for {option}", result.stderr)
                self.assertIn(value, result.stderr)

    def test_xdist_worker_refuses_an_already_imported_coverage_package(self) -> None:
        self.add_file("tests/__init__.py", "")
        alternate = self.add_file(
            "tests/alternate_coverage.py",
            "import os\nimport sys\nfrom types import ModuleType\n\n"
            "if os.environ.get('PYTEST_XDIST_WORKER'):\n"
            "    module = ModuleType('coverage')\n"
            "    module.__file__ = __file__\n"
            "    sys.modules['coverage'] = module\n",
        )
        self.add_file("tests/test_worker.py", "def test_worker():\n    pass\n")
        _, check = self._run_failing_pytest(
            '["{python}", "-m", "pytest", "-n", "2", "--max-worker-restart=0", '
            '"-p", "tests.alternate_coverage", "-q", "tests"]',
        )
        reason = str(check.get("reason") or "")
        self.assertIn("cannot measure coverage for pytest xdist: expected", reason)
        self.assertIn(f"got {alternate}", reason)

    def test_xdist_worker_refuses_an_already_active_coverage_session(self) -> None:
        """A worker must never silently reuse an active Coverage session it did not start."""
        from quality_gate import coverage_tool

        coverage_root = coverage_tool._coverage_installation()
        stray_dataset = self.base / "stray.coverage"
        self.add_file("tests/__init__.py", "")
        self.add_file(
            "tests/active_coverage.py",
            "import os\nimport sys\n\n"
            "if os.environ.get('PYTEST_XDIST_WORKER'):\n"
            f"    sys.path.insert(0, {str(coverage_root)!r})\n"
            "    import coverage\n"
            f"    _stray = coverage.Coverage(data_file={str(stray_dataset)!r})\n"
            "    _stray.start()\n",
        )
        self.add_file("tests/test_worker.py", "def test_worker() -> None:\n    assert True\n")
        _, check = self._run_failing_pytest(
            '["{python}", "-m", "pytest", "-n", "2", "--max-worker-restart=0", '
            '"-p", "tests.active_coverage", "-q", "tests"]',
        )
        reason = str(check.get("reason") or "")
        self.assertIn("coverage session already active", reason)
        self.assertIn(str(stray_dataset), reason)

    def test_xdist_missing_worker_dataset_and_registration_is_refused(self) -> None:
        """Combine must fail when a worker ran tests but both its dataset and registration are missing."""
        self.write_config(pytest_config(
            run='["{python}", "-m", "pytest", "-n", "2", "-p", "tests.drop_worker_coverage", "-q", "tests"]',
        ))
        self.add_file("tests/__init__.py", "")
        self.add_file(
            "tests/drop_worker_coverage.py",
            "import json\nimport os\nfrom pathlib import Path\nimport pytest\n\n"
            "@pytest.hookimpl(trylast=True)\n"
            "def pytest_sessionfinish(session):\n"
            "    worker = os.environ.get('PYTEST_XDIST_WORKER')\n"
            "    if not worker:\n"
            "        return\n"
            "    data_dir = Path(session.config.getoption('--qg-cost-report')).parent\n"
            "    reg_dir = data_dir / 'registry'\n"
            "    if not reg_dir.is_dir():\n"
            "        return\n"
            "    for rec in list(reg_dir.glob('*.json')):\n"
            "        doc = json.loads(rec.read_text(encoding='utf-8'))\n"
            "        if doc.get('program') == f'pytest xdist worker {worker}':\n"
            "            (data_dir / doc['dataset']).unlink(missing_ok=True)\n"
            "            rec.unlink(missing_ok=True)\n",
        )
        self.add_file(
            "tests/test_worker.py",
            "import os\n\ndef test_worker() -> None:\n    assert 'PYTEST_XDIST_WORKER' in os.environ\n",
        )
        result, document = self.run_pytest_json("--full")
        check = self.check_by_id(document, "tests")
        self.assertEqual(check["outcome"], "unsupported", output(result))
        reason = str(check.get("reason") or "")
        self.assertIn("missing coverage dataset for pytest xdist worker", reason)

    def write_test_map(self, name: str = "test-map.json") -> dict[str, object]:
        path = self.base / name
        result = self.run_qg_process("check", "--full", "--test-map", str(path))
        self.assertEqual(result.returncode, 0, output(result))
        return report_object(json.loads(path.read_text(encoding="utf-8")))

    def add_map_suite(self, *, duplicate_workers: bool = False) -> None:
        run = '["{python}", "-m", "pytest", "-q", "tests"]'
        if duplicate_workers:
            run = run.replace('"-q"', '"-n", "2", "--dist=each", "-q"')
        self.write_config(pytest_config(run=run))
        self.add_file("a.py", "def shared():\n    return 42\n")
        self.add_file(
            "tests/test_map.py",
            "from a import shared\n\n"
            "def test_first():\n    assert shared() == 42\n\n"
            "def test_second():\n    assert shared() == 42\n",
        )
        self.commit_all()

    def test_full_run_writes_a_per_test_file_map(self) -> None:
        self.add_map_suite()
        self.assertEqual(report_value(self.write_test_map(), "tests"), {
            "tests/test_map.py::test_first": {"a.py": ["shared"], "tests/test_map.py": ["test_first"]},
            "tests/test_map.py::test_second": {"a.py": ["shared"], "tests/test_map.py": ["test_second"]},
        })

    def test_map_names_its_commit_and_policy_digest(self) -> None:
        self.add_map_suite()
        result = self.write_test_map()
        self.assertEqual(result["commit"], self.git("rev-parse", "HEAD").stdout.strip())
        self.assertEqual(result["policy_sha256"], hashlib.sha256(self.config_path.read_bytes()).hexdigest())

    def test_a_shared_function_is_recorded_for_both_test_ids(self) -> None:
        self.add_map_suite()
        self.add_file(
            "a.py",
            "class Helper:\n    @staticmethod\n    def shared():\n        return 42\n\n"
            "shared = Helper.shared\n",
        )
        self.commit_all()
        tests = report_object(self.write_test_map()["tests"])
        for node in ("tests/test_map.py::test_first", "tests/test_map.py::test_second"):
            self.assertEqual(report_value(tests, node, "a.py"), ["Helper.shared"])

    def test_import_time_change_has_static_ownership(self) -> None:
        from quality_gate.graph_evidence import DependencyEvidence, GraphSource
        from quality_gate.policy import RATCHET_BUDGET_SECONDS
        from quality_gate.python_lang import measure_edges

        self.add_map_suite()
        self.add_file("a.py", "def setup_value():\n    return 42\n\nvalue = setup_value()\n")
        owner = "tests/test_map.py"
        self.add_file(owner, "from a import value\n\ndef test_static():\n    assert value > 0\n")
        self.commit_all()
        tests = report_object(self.write_test_map()["tests"])
        self.assertEqual(tests, {f"{owner}::test_static": {owner: ["test_static"]}})
        self.add_file("a.py", "def setup_value():\n    return 43\n\nvalue = setup_value()\n")
        paths = ["a.py", owner]
        graph = GraphSource(
            root=self.repo, modules=paths, paths=dict.fromkeys(paths, "fixture"),
            evidence=DependencyEvidence(), parse_shell=None, evidence_dir=None, budget=RATCHET_BUDGET_SECONDS,
        )
        owners = [edge.source for edge in measure_edges(graph, paths, None) if edge.target == "a.py"]
        self.assertEqual(owners, [owner])

    def test_worker_parts_match_the_single_process_map(self) -> None:
        self.add_map_suite()
        serial = self.write_test_map()
        self.write_config(pytest_config(
            run='["{python}", "-m", "pytest", "-n", "2", "--dist=worksteal", "-q", "tests"]',
        ))
        self.commit_all()
        result = self.write_test_map("xdist.json")
        self.assertEqual(result["tests"], serial["tests"])

    def test_duplicate_worker_node_id_rejects_the_map(self) -> None:
        self.add_map_suite(duplicate_workers=True)
        path = self.base / "duplicates.json"
        result, document = self.run_pytest_json("--full", "--test-map", str(path))
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(document, "tests")
        self.assertEqual(check["outcome"], "error", output(result))
        self.assertEqual(check["execution"], "error", output(result))
        self.assertIn("duplicate test ID 'tests/test_map.py::", str(check.get("reason") or ""))
        self.assertFalse(path.exists())

    def test_failing_advisory_pytest_suite_refuses_to_publish_partial_map(self) -> None:
        from quality_gate import adapters, checks, policy
        from quality_gate.gate_result import CheckResult

        self.add_map_suite()
        config = policy.load_config(self.repo, adapters=adapters.ADAPTERS)
        commit = self.git("rev-parse", "HEAD").stdout.strip()
        path = self.base / "partial.json"
        passing = CheckResult(
            id="tests", kind="check", tier=1, enforcement="enforced", adapter="python_tests",
            evidence=("tests",), metric_version="test-count/1", execution="completed",
            outcome="pass", duration_seconds=0.1, budget_seconds=60,
            test_functions={"tests/test_map.py::test_first": {"a.py": ["shared"]}},
            recorded_test_functions=True,
        )
        advisory_failing = CheckResult(
            id="advisory-tests", kind="check", tier=1, enforcement="advisory", adapter="python_tests",
            evidence=("tests",), metric_version="test-count/1", execution="completed",
            outcome="fail", duration_seconds=0.1, budget_seconds=60,
            test_functions=None,
            recorded_test_functions=True,
        )
        with self.assertRaises(policy.UsageError) as raised:
            checks._publish_test_map(self.repo, config, path, commit, [passing, advisory_failing])
        self.assertIn("advisory-tests (fail)", str(raised.exception))
        self.assertFalse(path.exists())

    def test_test_map_rejects_coincident_map_destination_and_invalid_flag_combinations(self) -> None:
        self.add_map_suite()
        destination = self.base / "shared-map.json"
        for argv, expected in (
            (["check", "--test-map", str(destination)], "--test-map: requires --full"),
            (["check", "--full", "--prune", "tests", "--test-map", str(destination)],
             "--test-map: cannot be combined with --prune"),
            (["check", "--full", "--map", str(destination), "--test-map", str(destination)],
             "--test-map: cannot write to the same destination as --map"),
            (["check", "--full", "--map", str(destination), "--test-map", str(self.base / "." / "shared-map.json")],
             "--test-map: cannot write to the same destination as --map"),
        ):
            with self.subTest(argv=argv):
                result = self.run_qg_process(*argv)
                self.assertEqual(result.returncode, 2, output(result))
                self.assertIn(expected, result.stderr)
                self.assertFalse(destination.exists())

    def test_shared_generator_resumed_by_later_test_is_credited_to_that_test(self) -> None:
        self.write_config(pytest_config(run='["{python}", "-m", "pytest", "-q", "tests"]'))
        self.add_file(
            "a.py",
            "def shared_steps():\n    yield 'first'\n    yield 'second'\n",
        )
        self.add_file(
            "tests/test_gen.py",
            "import pytest\n"
            "from a import shared_steps\n\n"
            "@pytest.fixture(scope='module')\n"
            "def stream():\n"
            "    return shared_steps()\n\n"
            "def test_first(stream) -> None:\n"
            "    assert next(stream) == 'first'\n\n"
            "def test_second(stream) -> None:\n"
            "    assert next(stream) == 'second'\n",
        )
        self.commit_all("initial")
        document = self.write_test_map()
        tests = report_object(document["tests"])
        first = report_object(tests["tests/test_gen.py::test_first"])
        second = report_object(tests["tests/test_gen.py::test_second"])
        self.assertEqual(first.get("a.py"), ["shared_steps"])
        self.assertEqual(second.get("a.py"), ["shared_steps"])
