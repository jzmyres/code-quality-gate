"""Exercise branch scoring, pytest coverage attribution and the trusted export."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import zipfile
from pathlib import Path
from types import ModuleType
from unittest import mock, skipUnless

from quality_gate import coverage_export, covrun, pytest_evidence
from quality_gate.coverage_tool import import_coverage
from quality_gate.gate_result import CoverageEvidence
from support import FixtureCase, output, report_field, report_object, report_rows

__all__ = ()

_NODE = "tests/test_sample.py::test_main[a|b]"
_FIXTURE = """\
from pathlib import Path
from types import ModuleType
import json
import sys
import os
import subprocess

import pytest
from example import choose, opened, closed

@pytest.fixture
def prepared():
    assert opened() == 'open'
    yield
    assert closed() == 'close'

@pytest.mark.parametrize('flag', [True], ids=['a|b'])
def test_main(prepared, flag, request):
    assert choose(flag) == 'yes'
    assert Path("case.toml").read_text() == "value = 1\\n"
    subprocess.run([*json.loads(request.config.getoption("--python-prefix")), "child.py"], check=True)

@pytest.mark.skip(reason="witness for skipped setup")
def test_skipped():
    pass

def test_deselected():
    raise AssertionError("intentionally deselected")
"""


def _config(*, metric: str = "statement", workers: int = 0) -> str:
    command = [
        "{python}", "-m", "pytest", "-k", "not test_deselected", "tests",
        "--python-prefix", "{python-prefix}",
    ]
    command.append("--cov-context=test")
    if workers:
        command.extend(["-n", str(workers)])
    return f"""\
schema = 2
[code]
patterns = ["*.py"]
shebangs = ["python*"]
[levels]
required_tiers = [1]
[classes.source]
code = true
description = "Python source"
checks = ["tests", "crap"]
[classes.test]
code = true
description = "Tests"
checks = ["tests"]
[classes.config]
code = false
description = "Configuration"
[checks.tests]
adapter = "python_tests"
tier = 1
enforcement = "enforced"
coverage = "pytest"
run = {json.dumps(command)}
[checks.crap]
adapter = "python_crap"
tier = 1
enforcement = "enforced"
requires = "tests"
coverage = "{metric}"
threshold = 2.25
[[rule]]
pattern = "example.py"
class = "source"
reason = "Production fixture"
[[rule]]
pattern = "tests/*.py"
class = "test"
reason = "Test fixtures"
[[rule]]
pattern = "child.py"
class = "test"
reason = "Child fixture"
[[rule]]
pattern = "*.toml"
class = "config"
reason = "Configuration"
[[rule]]
pattern = "*.md"
class = "config"
reason = "Fixture documentation"
[[rule]]
pattern = ".gitignore"
class = "config"
reason = "Fixture ignore rules"
"""


@skipUnless(importlib.util.find_spec("pytest") is not None, "pytest is an optional suite dependency")
class PytestCoverageTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        (self.repo / "a.py").unlink()
        self.add_file("example.py", (
            "def choose(flag):\n"
            "    if flag:\n"
            "        return 'yes'\n"
            "    return 'no'\n"
            "\n"
            "def opened():\n"
            "    return 'open'\n"
            "\n"
            "def closed():\n"
            "    return 'close'\n"
        ))
        self.add_file("child.py", (
            "from pathlib import Path\n"
            "value = Path('child.toml').read_text()\n"
            "assert value == 'value = 2\\n'\n"
        ))
        self.add_file("case.toml", "value = 1\n")
        self.add_file("child.toml", "value = 2\n")
        self.add_file("tests/test_sample.py", _FIXTURE)
        self.export = self.base / "coverage.zip"

    def _trusted(self) -> Path:
        self.commit_all()
        return self.trusted_directory("HEAD")

    def _export(self, trusted: Path) -> dict[str, object]:
        exit_result, document = self.run_json(
            "--full", "--policy-from", str(trusted), "--coverage-export", str(self.export),
            env=self.default_tool_env(),
        )
        self.assertEqual(exit_result.returncode, 0, output(exit_result))
        return document

    def _inspect_archive(self, verdict: dict[str, object]) -> None:
        prefix = "checks/tests/"
        with zipfile.ZipFile(self.export) as bundle:
            manifest = json.loads(bundle.read("manifest.json"))
            self.assertEqual(manifest["revision"], self.git("rev-parse", "HEAD").stdout.strip())
            self.assertEqual(manifest["tree"], self.git("rev-parse", "HEAD^{tree}").stdout.strip())
            for name, digest in manifest["files"].items():
                self.assertEqual(hashlib.sha256(bundle.read(name)).hexdigest(), digest)
            report = json.loads(bundle.read(prefix + "pytest.json"))
            self.assertEqual(report["selected"], [_NODE, "tests/test_sample.py::test_skipped"])
            self.assertEqual(report["deselected"], ["tests/test_sample.py::test_deselected"])
            self.assertIn("case.toml", report["reads"][_NODE + "|run"])
            self.assertIn("child.toml", report["reads"][_NODE + "|run"])
            metadata = json.loads(bundle.read(prefix + "sources.json"))
            self.assertEqual(metadata["source_hashes"]["example.py"], self._digest("example.py"))
            self.assertEqual(metadata["read_hashes"]["child.toml"], self._digest("child.toml"))
            self.assertIn(_NODE.encode(), bundle.read(prefix + "junit.xml"))
            self.assertEqual(json.loads(bundle.read("verdict.json")), verdict)
            database = self.base / ".coverage"
            database.write_bytes(bundle.read(prefix + ".coverage"))
        self._check_contexts(database)

    def _digest(self, path: str) -> str:
        return hashlib.sha256((self.repo / path).read_bytes()).hexdigest()

    def _check_contexts(self, database: Path) -> None:
        dataset = import_coverage().CoverageData(str(database))
        dataset.read()
        self.assertTrue(dataset.has_arcs())
        filename = str(self.repo / "example.py")
        lines = dataset.contexts_by_lineno(filename)
        self.assertEqual(lines[7], [_NODE + "|setup"])
        self.assertEqual(lines[3], [_NODE + "|run"])
        self.assertEqual(lines[10], [_NODE + "|teardown"])
        dataset.set_query_context(_NODE + "|run")
        self.assertIn((2, 3), dataset.arcs(filename))
        self.assertNotIn((2, 4), dataset.arcs(filename))
        self.assertIn(3, dataset.lines(str(self.repo / "child.py")))

    def test_serial_contexts_and_trusted_export(self) -> None:
        self.write_config(_config())
        self._inspect_archive(self._export(self._trusted()))

    @skipUnless(importlib.util.find_spec("xdist") is not None, "pytest-xdist is an optional suite dependency")
    def test_xdist_preserves_the_same_contexts(self) -> None:
        self.write_config(_config(workers=2))
        self._inspect_archive(self._export(self._trusted()))

    def test_missing_branch_rejects_when_statement_score_passes(self) -> None:
        self.write_config(_config())
        result, document = self.run_json("--full", env=self.default_tool_env())
        self.assertEqual(result.returncode, 0, output(result))
        measured = report_object(self.check_by_id(document, "crap")["measurement"])
        rows = report_rows(measured, "function_measurements")
        selected = next(row for row in rows if row["subject"] == "example.py:choose")
        self.assertLess(report_field(selected, float, "value"), 2.25)

        self.write_config(_config(metric="branch"))
        result, document = self.run_json("--full", env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        measured = report_object(self.check_by_id(document, "crap")["measurement"])
        rows = report_rows(measured, "function_measurements")
        selected = next(row for row in rows if row["subject"] == "example.py:choose")
        self.assertEqual(selected["value"], 2.5)
        counts = report_object(selected["measurement"])
        self.assertEqual((counts["branches"], counts["covered_branches"]), (2, 1))
        self.assertEqual((counts["statements"], counts["executed"]), (3, 2))

    def test_incomplete_native_report_cannot_publish(self) -> None:
        self.write_config(_config())
        self.add_file("tests/conftest.py", (
            "def pytest_runtestloop(session):\n"
            "    return True\n"
        ))
        result, document = self.run_json(
            "--full", "--policy-from", str(self._trusted()), "--coverage-export", str(self.export),
            env=self.default_tool_env(),
        )
        self.assertEqual(result.returncode, 1, output(result))
        self.assertIn("pytest did not report selected cases", result.stderr)
        self.assertFalse(self.export.exists())
        self.assertEqual(self.check_by_id(document, "tests")["outcome"], "unsupported")

    def test_export_requires_full_trust_and_a_fresh_destination(self) -> None:
        self.write_config(_config())
        trusted = self._trusted()
        for args in (("--full",), ("--policy-from", str(trusted))):
            with self.subTest(args=args):
                result, _ = self.run_json(*args, "--coverage-export", str(self.export))
                self.assertEqual(result.returncode, 2, output(result))
                self.assertIn("requires an explicit trusted --full check", result.stderr)
                self.assertFalse(self.export.exists())
        self.export.write_bytes(b"earlier export")
        result, _ = self.run_json(
            "--full", "--policy-from", str(trusted), "--coverage-export", str(self.export),
        )
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(self.export.read_bytes(), b"earlier export")


class CoverageEvidenceUnitTests(FixtureCase):
    def test_export_stages_and_hashes_binary_and_in_memory_members(self) -> None:
        self.commit_all()
        destination = self.base / "coverage.zip"
        export = coverage_export.prepare_export(self.repo, str(destination), self.base / "staging")
        export.archive.parent.mkdir()
        source = self.base / "sqlite"
        content = b"sample database"
        source.write_bytes(content)
        evidence = CoverageEvidence(source, source, "settings", export=lambda _tracked: {
            "sqlite": source, "metadata": b"sample metadata",
        })
        with zipfile.ZipFile(export.archive, "w") as bundle:
            export._write_file(bundle, "first", source)
            export._write_suite(bundle, "tests", evidence, set())
        self.assertFalse(destination.exists())
        with zipfile.ZipFile(export.archive) as bundle:
            self.assertEqual(bundle.read("checks/tests/sqlite"), content)
            self.assertEqual(bundle.read("checks/tests/metadata"), b"sample metadata")
        self.assertEqual(export.files["first"], hashlib.sha256(content).hexdigest())
        self.assertEqual(export.files["checks/tests/sqlite"], export.files["first"])

    def test_child_reads_use_only_registered_coverage_processes(self) -> None:
        report = self.base / "pytest.json"
        report.write_text(json.dumps({"reads": {_NODE: ["parent.txt"]}, "subprocesses": []}))
        for name in ("registered", "other"):
            observation = {"reads": {_NODE: [name + ".txt"]}, "subprocesses": []}
            (self.base / (name + ".reads.json")).write_text(json.dumps(observation))
        pytest_evidence.merge_child_reads(report, [self.base / "registered"])
        observed = json.loads(report.read_text())
        self.assertEqual(observed["reads"][_NODE], ["parent.txt", "registered.txt"])

    def test_worker_registers_before_starting_the_pinned_collector(self) -> None:
        wheel = self.base / "wheel"
        registry = self.base / "registry"
        config = self.base / "coverage.ini"
        module = ModuleType("coverage")
        module.__file__ = str(wheel / "coverage.py")
        collector = mock.Mock()
        vars(module)["Coverage"] = mock.Mock(return_value=collector)

        def check_registration() -> None:
            receipts = list(registry.glob("*.json"))
            self.assertEqual(len(receipts), 1)
            receipt = json.loads(receipts[0].read_text())
            self.assertEqual(receipt["program"], "pytest xdist worker")

        collector.start.side_effect = check_registration
        prepared = (self.base, self.repo, wheel, config, registry, ["--branch", "worker"])
        prefix = [sys.executable, "-I", str(self.base / "coverage_driver.py"), "--branch"]
        with (
            mock.patch.object(covrun, "_prepared", return_value=prepared) as prepare,
            mock.patch.object(covrun, "import_module", return_value=module),
            mock.patch.object(sys, "path", list(sys.path)),
        ):
            self.assertIs(covrun._start_worker(prefix), collector)
        prepare.assert_called_once_with([*prefix[2:], "worker"])
        collector.start.assert_called_once_with()
