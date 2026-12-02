"""Exercise the test CPU check with synthetic timed suites and trusted baselines."""
from __future__ import annotations

import importlib.util
import json
import tomllib
from unittest import skipUnless

from quality_gate import adapters, cpu_budget, fails_first
from quality_gate.adapter_core import AdapterContext
from quality_gate.pytest_evidence import PytestEvidence
from quality_gate.test_results import Outcome, TestRecord
from support import FixtureCase, baseline_text, output, report_field, report_object, report_rows

__all__ = ()

_NODE = "tests/test_work.py::test_existing"
_DELETED = "tests/test_work.py::test_deleted"
_BASELINE = "cpu.toml"
_SUPPORT = """\
import time
import pytest

def burn(seconds):
    target = time.process_time() + seconds
    while time.process_time() < target:
        pass

"""


@skipUnless(importlib.util.find_spec("pytest") is not None, "pytest is an optional suite dependency")
class CpuBudgetTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        (self.repo / "a.py").unlink()
        self.configure()

    def configure(
        self, *, enforcement: str = "enforced", extra: str = "", total: float = 2,
        bounds: list[tuple[str, float]] | None = None,
    ) -> None:
        self.write_config(f"""\
schema = 2
[code]
patterns = ["*.py"]
shebangs = ["python*"]
[levels]
required_tiers = [1]
[classes.test]
code = true
description = "Synthetic suite"
checks = ["tests"]
[classes.config]
code = false
description = "Fixture inputs"
[checks.tests]
adapter = "python_tests"
tier = 1
enforcement = "enforced"
coverage = "pytest"
run = ["{{python}}", "-m", "pytest", "--cov-context=test", "tests"]
[checks.cpu]
adapter = "test_cpu_budget"
tier = 1
enforcement = "{enforcement}"
requires = "tests"
baseline = "{_BASELINE}"
max_test_cpu_seconds = 0.05
tolerance_seconds = 0.005
{extra}
[[rule]]
pattern = "tests/*.py"
class = "test"
reason = "Synthetic suite"
[[rule]]
pattern = "*.toml"
class = "config"
reason = "Fixture policy"
[[rule]]
pattern = "*.md"
class = "config"
reason = "Fixture documentation"
[[rule]]
pattern = ".gitignore"
class = "config"
reason = "Fixture ignore rules"
""")
        self.baseline([("@total", total), *(bounds or [])])

    def baseline(self, bounds: list[tuple[str, float]]) -> None:
        self.add_file(_BASELINE, baseline_text(
            [{"subject": node, "bound": bound, "reason": "Known fixture cost"} for node, bound in bounds],
            check="cpu", metric_version="test-cpu-seconds/1",
        ))

    def suite(self, body: str) -> None:
        self.add_file("tests/test_work.py", _SUPPORT + body)

    def measurement(self, document: dict[str, object]) -> dict[str, object]:
        return report_object(self.check_by_id(document, "cpu")["measurement"])

    def test_unmeasured_cases_keep_their_native_reason(self) -> None:
        case = TestRecord(_NODE, Outcome.SKIPPED, 0.2, None, "skipped", cpu_seconds=0.01)
        evidence = PytestEvidence(
            [_NODE], [_DELETED], [case],
            {_NODE: "tests/test_work.py", _DELETED: "tests/test_work.py"}, {}, [],
        )
        observed = cpu_budget._Observed.from_suite(evidence)
        self.assertEqual(observed.measured, {})
        self.assertEqual(observed.unmeasured, {_NODE: "skipped", _DELETED: "deselected"})
        self.assertEqual(observed.wall, {_NODE: 0.2})

    def test_baseline_discovery_reads_the_committed_collection(self) -> None:
        self.suite("def test_existing():\n    assert True\n")
        self.commit_all()
        base = self.git("rev-parse", "HEAD").stdout.strip()
        self.suite("def test_new():\n    assert True\n")
        config = adapters.load_config(self.repo)
        context = AdapterContext(
            self.repo, config, config.checks["cpu"], [], {}, "fixture", {}, self.base,
            inventory_files=[], language_drivers=adapters.LANGUAGE_DRIVERS,
        )
        self.assertEqual(fails_first.base_suite_ids(context, base, "tests"), {_NODE})

    def test_rejects_an_unbaselined_test_above_ceiling(self) -> None:
        self.suite("def test_existing():\n    burn(0.08)\n")
        result, document = self.run_json("--full", env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        findings = report_rows(self.check_by_id(document, "cpu"), "findings")
        self.assertTrue(any(row["subject"] == _NODE and row["blocking"] for row in findings))

    def test_rejects_an_existing_test_above_its_tolerated_bound(self) -> None:
        self.configure(bounds=[(_NODE, 0.065)])
        self.suite("def test_existing():\n    burn(0.09)\n")
        result, document = self.run_json("--full", env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        measured = report_rows(self.check_by_id(document, "cpu"), "findings")
        subject = next(row for row in measured if row["subject"] == _NODE)
        self.assertTrue(subject["blocking"])
        self.assertEqual(report_field(subject, float, "measurement", "recorded_bound_seconds"), 0.065)
        self.assertEqual(report_field(subject, float, "measurement", "tolerance_seconds"), 0.005)

    def test_new_case_uses_stricter_ceiling_in_the_diff(self) -> None:
        self.configure(extra="max_new_test_cpu_seconds = 0.01")
        existing = "def test_existing():\n    burn(0.02)\n"
        self.suite(existing)
        self.commit_all()
        base = self.git("rev-parse", "HEAD").stdout.strip()
        self.suite(existing + "def test_new():\n    burn(0.025)\n")
        self.commit_all()
        result, document = self.run_json("--diff-base", base, env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        measurement = self.measurement(document)
        self.assertEqual(measurement["new_tests"], ["tests/test_work.py::test_new"])
        self.assertEqual(measurement["comparison_base"], base)
        findings = report_rows(self.check_by_id(document, "cpu"), "findings")
        blocked = [row["subject"] for row in findings if row["blocking"]]
        self.assertEqual(blocked, ["tests/test_work.py::test_new"])

    def test_prune_removes_stale_and_fast_entries_and_tightens_total(self) -> None:
        self.configure(bounds=[(_NODE, 0.2), (_DELETED, 0.3)])
        self.suite("def test_existing():\n    assert True\n")
        result, document = self.run_json("--prune", "cpu", env=self.default_tool_env())
        self.assertEqual(result.returncode, 0, output(result))
        updated = tomllib.loads((self.repo / _BASELINE).read_text())
        self.assertTrue(report_object(document["prune"])["performed"])
        self.assertEqual([entry["subject"] for entry in updated["entry"]], ["@total"])
        self.assertLess(updated["entry"][0]["bound"], 2)

    def test_trusted_comparison_blocks_looser_bounds_and_additions(self) -> None:
        self.configure(bounds=[(_NODE, 0.2)])
        self.suite("def test_existing():\n    burn(0.08)\n")
        self.commit_all()
        trusted = self.trusted_directory("HEAD")
        proposals = (
            [("@total", 2), (_NODE, 0.4)],
            [("@total", 4), (_NODE, 0.2)],
            [("@total", 2), (_NODE, 0.2), (_DELETED, 0.3)],
        )
        for bounds in proposals:
            with self.subTest(bounds=bounds):
                self.baseline(bounds)
                result, document = self.run_json(
                    "--policy-from", str(trusted), "--full", env=self.default_tool_env(),
                )
                self.assertEqual(result.returncode, 1, output(result))
                self.assertEqual(document["decision"], "blocked")

    def test_sleep_changes_wall_time_without_crossing_the_cpu_budget(self) -> None:
        self.suite("def test_existing():\n    time.sleep(0.25)\n")
        ledger = self.base / "ledger.jsonl"
        result, document = self.run_json("--full", "--ledger", str(ledger), env=self.default_tool_env())
        self.assertEqual(result.returncode, 0, output(result))
        rows = report_rows(self.check_by_id(document, "tests"), "test_results")
        self.assertGreater(report_field(rows[0], float, "duration_seconds"), 0.24)
        self.assertLess(report_field(rows[0], float, "cpu_seconds"), 0.05)
        evidence = json.loads(ledger.read_text())
        tests = next(row for row in evidence["checks"] if row["id"] == "tests")
        self.assertEqual(tests["test_results"], rows)
        modules = report_rows(self.measurement(document), "top_modules")
        self.assertEqual(modules[0]["id"], "tests/test_work.py")

    @skipUnless(importlib.util.find_spec("xdist") is not None, "pytest-xdist is optional")
    def test_xdist_reports_each_workers_cpu_time(self) -> None:
        self.suite("def test_existing():\n    burn(0.01)\n\ndef test_other():\n    burn(0.01)\n")
        policy = self.config_path.read_text()
        self.write_config(policy.replace(
            '"--cov-context=test", "tests"]',
            '"--cov-context=test", "-n", "2", "tests"]',
        ))
        result, document = self.run_json("--full", env=self.default_tool_env())
        self.assertEqual(result.returncode, 0, output(result))
        rows = report_rows(self.check_by_id(document, "tests"), "test_results")
        self.assertEqual(len(rows), 2)
        for row in rows:
            self.assertGreater(report_field(row, float, "cpu_seconds"), 0.009)
        self.assertGreater(report_field(self.measurement(document), float, "total_cpu_seconds"), 0.019)

    def test_skipped_and_deselected_tests_leave_the_total_unmeasured(self) -> None:
        for marker in ("@pytest.mark.skip", "@pytest.mark.filterme"):
            with self.subTest(marker=marker):
                self.suite(
                    "def test_existing():\n    assert True\n\n"
                    f"{marker}\ndef test_other():\n    pass\n"
                )
                if marker.endswith("filterme"):
                    policy = self.config_path.read_text()
                    self.write_config(policy.replace(
                        '"--cov-context=test", "tests"]',
                        '"--cov-context=test", "-m", "not filterme", "tests"]',
                    ))
                result, document = self.run_json("--full", env=self.default_tool_env())
                self.assertEqual(result.returncode, 1, output(result))
                measurement = self.measurement(document)
                self.assertIsNone(measurement["total_cpu_seconds"])
                reason = "skipped" if marker.endswith("skip") else "deselected"
                self.assertEqual(measurement["unmeasured_tests"], {"tests/test_work.py::test_other": reason})

    def test_total_budget_and_advisory_rollout(self) -> None:
        self.suite("def test_existing():\n    burn(0.027)\n\ndef test_other():\n    burn(0.027)\n")
        for mode, code in (("advisory", 0), ("enforced", 1)):
            with self.subTest(mode=mode):
                self.configure(enforcement=mode, total=0.04)
                result, document = self.run_json("--full", env=self.default_tool_env())
                self.assertEqual(result.returncode, code, output(result))
                rows = report_rows(self.check_by_id(document, "cpu"), "findings")
                total = next(row for row in rows if row["subject"] == "@total")
                self.assertGreater(report_field(total, float, "value"), 0.04)
                self.assertEqual(total["blocking"], mode == "enforced")
