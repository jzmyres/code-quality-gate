"""Compare targeted pytest verdicts with explicit full runs on synthetic histories."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import zipfile
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from unittest import mock, skipUnless

from support import FixtureCase, baseline_text, output, report_field, report_object

from quality_gate import impact_anchor, python_impact, python_tests
from quality_gate.adapters import load_config
from quality_gate.files import MeasurementUnavailableError

__all__ = ()

_CHOOSE = """\
def choose(flag):
    if flag:
        return 1
    return 0

def steady():
    return 5
"""
_TRUE = """\
from example import choose

def test_true():
    assert choose(True) in (1, 2)

"""
_FALSE = """\
def test_false():
    assert choose(False) == 0
"""
_CONFIG = """\
schema = 2
[code]
patterns = ["*.py"]
shebangs = ["python*"]
[levels]
required_tiers = [1]
[classes.source]
code = true
description = "Application fixture"
checks = ["tests", "crap"]
[classes.test]
code = true
description = "Test fixtures"
checks = ["tests"]
[classes.config]
code = false
description = "Fixture inputs"
[checks.tests]
adapter = "python_tests"
tier = 1
enforcement = "enforced"
coverage = "pytest"
run = ["{python}", "-m", "pytest", "tests"]
[checks.crap]
adapter = "python_crap"
tier = 1
enforcement = "enforced"
requires = "tests"
coverage = "branch"
threshold = 2.25
[[rule]]
pattern = "example.py"
class = "source"
reason = "Application fixture"
[[rule]]
pattern = "tests/*.py"
class = "test"
reason = "Test fixtures"
[[rule]]
pattern = "*.toml"
class = "config"
reason = "Fixture policy and runtime data"
[[rule]]
pattern = "*.md"
class = "config"
reason = "Documentation"
[[rule]]
pattern = ".gitignore"
class = "config"
reason = "Fixture ignore rules"
"""


@skipUnless(importlib.util.find_spec("pytest") is not None, "pytest is an optional suite dependency")
class PytestImpactTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        (self.repo / "a.py").unlink()
        self.write_config(_CONFIG)
        self.add_file("example.py", _CHOOSE)
        self.add_file("tests/test_choose.py", _TRUE + _FALSE)
        self.add_file("tests/test_steady.py", (
            "from pathlib import Path\n"
            "from example import steady\n"
            "def test_steady():\n"
            "    assert steady() == 5\n"
            "    assert Path('case.toml').read_text().startswith('value')\n"
        ))
        self.add_file("case.toml", "value = 1\n")
        self.archive = self.base / "full.zip"

    def anchor(self) -> Path:
        self.commit_all()
        trusted = self.trusted_directory("HEAD")
        result, _ = self.run_json(
            "--full", "--policy-from", str(trusted), "--coverage-export", str(self.archive),
            env=self.default_tool_env(),
        )
        self.assertEqual(result.returncode, 0, output(result))
        return trusted

    def compare(self, trusted: Path, *, expected: int, archive: Path | None = None) -> dict[str, object]:
        artifact = self.archive if archive is None else archive
        self.git("add", "-A")
        if self.git("status", "--porcelain").stdout:
            self.git("commit", "-qm", "candidate fixture")
        digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
        shared = ("--policy-from", str(trusted), "--test-impact", f"{digest}:{artifact}")
        targeted, focused = self.run_json(*shared, env=self.default_tool_env())
        full, complete = self.run_json("--full", *shared, env=self.default_tool_env())
        self.assertEqual(targeted.returncode, expected, output(targeted))
        self.assertEqual(full.returncode, expected, output(full))
        self.assertEqual(focused["decision"], complete["decision"])
        self.assertNotIn("test_impact", self.check_by_id(complete, "tests"))
        return focused

    def impact(self, verdict: dict[str, object]) -> dict[str, object]:
        return report_object(self.check_by_id(verdict, "tests")["test_impact"])

    def test_removal_accounts_for_tests_that_patch_the_name_without_calling_it(self) -> None:
        self.add_file("example.py", _CHOOSE + "\ndef retired():\n    return 7\n")
        self.add_file("tests/test_observer.py", (
            "def test_patch(monkeypatch):\n"
            "    monkeypatch.setattr('example.retired', lambda: 8)\n"
        ))
        self.add_file("tests/test_bound_observer.py", (
            "import example as source\n"
            "def test_attribute():\n"
            "    assert callable(source.retired)\n"
            "def test_literal_getattr():\n"
            "    assert callable(getattr(source, 'retired'))\n"
        ))
        trusted = self.anchor()
        self.add_file("example.py", _CHOOSE)
        verdict = self.compare(trusted, expected=1)
        evidence = self.impact(verdict)
        self.assertEqual(evidence["mode"], "full")
        reason = str(evidence["widening_reason"])
        self.assertIn("static references to removed definitions", reason)
        self.assertIn("tests/test_observer.py", reason)
        self.assertIn("tests/test_bound_observer.py", reason)

    def test_history_replay_refuses_a_command_without_native_pytest(self) -> None:
        policy = _CONFIG.replace('"-m", "pytest", "tests"', '"-m", "unittest"')
        self.write_config(policy)
        suite = load_config(self.repo).checks["tests"]
        path = "tests/test_choose.py"
        with self.assertRaisesRegex(MeasurementUnavailableError, "requires a native pytest command"):
            python_tests.replay_pytest_failures(self.repo, suite.spec, {f"{path}::test_true": path}, budget=1)

    def test_preflight_replays_only_recorded_failures(self) -> None:
        config = _CONFIG.replace('checks = ["tests", "crap"]', 'checks = ["tests", "crap", "chars"]')
        self.write_config(config + """
[checks.chars]
adapter = "source_chars"
tier = 1
enforcement = "enforced"
""")
        self.add_file("tests/test_retry.py", "def test_retry():\n    assert False\n")
        self.commit_all()
        trusted = self.trusted_directory("HEAD")
        ledger = self.base / "runs.jsonl"
        failed, _ = self.run_json(
            "--full", "--policy-from", str(trusted), "--ledger", str(ledger),
            env=self.default_tool_env(),
        )
        self.assertEqual(failed.returncode, 1, output(failed))
        retry = ("preflight", "--policy-from", str(trusted), "--only", "chars",
                 "--history-ledger", str(ledger), "--json")
        self.add_file("tests/test_unselected.py", "def test_unselected():\n    assert False\n")
        for outcome, status in (("False", 1), ("True", 0)):
            with self.subTest(outcome=outcome):
                self.add_file("tests/test_retry.py", f"def test_retry():\n    assert {outcome}\n")
                result = self.run_qg(*retry, env=self.default_tool_env())
                self.assertEqual(result.returncode, status, output(result))
                proof = report_object(self.parse_json(result)["preflight"])
                replay = report_object(proof["failure_history"])
                expected = "passed" if status == 0 else "failed"
                self.assertEqual(replay["outcomes"], {"tests": {"tests/test_retry.py::test_retry": expected}})
        self.add_file("tests/test_retry.py", "def test_replaced():\n    assert True\n")
        missing = self.run_qg(*retry, env=self.default_tool_env())
        self.assertEqual(missing.returncode, 1, output(missing))
        proof = report_object(self.parse_json(missing)["preflight"])
        self.assertEqual(report_object(proof["failure_history"])["outcomes"],
                         {"tests": {"tests/test_retry.py::test_retry": "not run"}})

    def test_supported_definition_edit_runs_its_covering_cases(self) -> None:
        trusted = self.anchor()
        self.add_file("example.py", _CHOOSE.replace("return 1", "return 2"))
        decision = self.compare(trusted, expected=0)
        impact = self.impact(decision)
        self.assertEqual(impact["mode"], "delta", impact)
        self.assertEqual(set(report_field(impact, list, "executed")), {
            "tests/test_choose.py::test_true", "tests/test_choose.py::test_false",
        })
        self.assertIn("example.py:choose", report_field(impact, list, "touched_definitions"))

    def test_diff_crap_keeps_untouched_baseline_subjects_unmeasured(self) -> None:
        policy = _CONFIG.replace("threshold = 2.25", 'threshold = 2.25\nbaseline = "crap.toml"')
        self.write_config(policy + """
[[rule]]
pattern = "other.py"
class = "source"
reason = "Independent application fixture"
""")
        self.add_file("other.py", "def spare(flag):\n    return 1 if flag else 0\n")
        self.add_file("crap.toml", baseline_text(
            [{"subject": "other.py:spare", "bound": 6, "reason": "Existing fixture debt"}],
            check="crap", metric_version="python-branches/1",
        ))
        trusted = self.anchor()
        self.add_file("example.py", _CHOOSE.replace("return 1", "return 2"))
        report = self.compare(trusted, expected=0)
        crap = self.check_by_id(report, "crap")
        self.assertEqual(report_object(crap, "measurement_scope")["mode"], "changed", self.impact(report))
        self.assertEqual(crap["unmeasured_baseline_entries"], ["other.py:spare"])
        self.assertNotIn("other.py:spare", report_field(crap, list, "resolved_baseline_entries"))
        self.assertEqual(report["decision"], "accepted_with_exceptions")

    def test_preflight_measures_changed_crap_without_acceptance_or_widening(self) -> None:
        trusted = self.anchor()
        digest = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        command = ("preflight", "--policy-from", str(trusted), "--json",
                   "--test-impact", f"{digest}:{self.archive}")
        self.add_file("example.py", _CHOOSE.replace("return 1", "return 2"))
        self.commit_all()
        measured = self.run_qg(*command, env=self.default_tool_env())
        report = self.parse_json(measured)
        self.assertEqual(measured.returncode, 0, output(measured))
        self.assertEqual(report["decision"], "partial")
        self.assertEqual(report["scope"], "preflight")
        self.assertEqual(self.impact(report)["mode"], "delta")
        fields = report_object(report["preflight"])
        self.assertFalse(fields["acceptance"])
        self.assertEqual(report_object(fields["diff_crap"])["status"], "measured")
        self.add_file("example.py", _CHOOSE + "\nnew_value = True\n")
        self.commit_all()
        refused = self.run_qg(*command, env=self.default_tool_env())
        failure = self.parse_json(refused)
        self.assertEqual(refused.returncode, 1, output(refused))
        body = report_object(failure["preflight"])
        self.assertEqual(report_object(body["diff_crap"])["status"], "not measured")
        self.assertEqual(self.check_by_id(failure, "tests")["outcome"], "unsupported")

    def test_preflight_fresh_coverage_measures_an_added_function(self) -> None:
        trusted = self.anchor()
        self.add_file("example.py", _CHOOSE + "\ndef added(value):\n    return value + 1\n")
        self.add_file("tests/test_added.py", (
            "from example import added\n"
            "def test_added():\n"
            "    assert added(1) == 2\n"
            "def test_unrequested():\n"
            "    assert False\n"
        ))
        self.commit_all()
        result = self.run_qg(
            "preflight", "--policy-from", str(trusted), "--json",
            "--test-node", "tests=tests/test_added.py::test_added",
            env=self.default_tool_env(),
        )
        report = self.parse_json(result)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(report["decision"], "partial")
        self.assertEqual(self.impact(report)["selected"], ["tests/test_added.py::test_added"])
        diff = report_object(report, "preflight", "diff_crap")
        self.assertEqual(diff["status"], "measured")
        self.assertEqual(diff["checks"], ["crap"])
        measured = report_object(self.check_by_id(report, "crap")["measurement"])
        self.assertEqual(measured["functions"], 1)

        unrelated = self.run_qg(
            "preflight", "--policy-from", str(trusted), "--json",
            "--test-node", "tests=tests/test_steady.py::test_steady",
            env=self.default_tool_env(),
        )
        report = self.parse_json(unrelated)
        self.assertEqual(unrelated.returncode, 1, output(unrelated))
        self.assertEqual(report_object(report, "preflight", "diff_crap")["status"], "not measured")
        self.assertIn("no test that reached the changed definition", unrelated.stderr)

    def test_missing_selected_result_is_rejected_by_merge(self) -> None:
        self.anchor()
        self.add_file("example.py", _CHOOSE.replace("return 1", "return 2"))
        self.commit_all()
        with zipfile.ZipFile(self.archive) as archive:
            verdict = json.loads(archive.read("verdict.json"))
        trusted = report_object(verdict, "trust", "identity_before")
        digest = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        with impact_anchor.use_impact(self.repo, f"{digest}:{self.archive}", trusted):
            state = impact_anchor.CURRENT_IMPACT.get()
            assert state is not None and state.anchor is not None, state
            self.archive.write_bytes(b"changed after authentication")
            plan = python_impact.plan_suite(state.anchor, "tests", self.base / "extracted")
            self.assertEqual(set(plan.reasons), {
                "tests/test_choose.py::test_true", "tests/test_choose.py::test_false",
            })
            missing = replace(plan.suite, selected=[])
            with self.assertRaisesRegex(MeasurementUnavailableError, "omitted or skipped"):
                python_impact.merge_impact(plan, missing, plan.database)
        self.assertIsNone(impact_anchor.CURRENT_IMPACT.get())

    def test_shape_and_preflight_can_reuse_both_rename_paths_from_the_anchor(self) -> None:
        self.anchor()
        base = self.git("rev-parse", "HEAD").stdout.strip()
        self.git("mv", "case.toml", "renamed.toml")
        self.commit_all()
        with zipfile.ZipFile(self.archive) as archive:
            verdict = json.loads(archive.read("verdict.json"))
        trusted = report_object(verdict, "trust", "identity_before")
        digest = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        with impact_anchor.use_impact(self.repo, f"{digest}:{self.archive}", trusted):
            with mock.patch.object(impact_anchor, "live_diff_paths", side_effect=AssertionError):
                self.assertEqual(
                    impact_anchor.measured_diff_paths(self.repo, base, "fixture", include_deleted=True),
                    ["case.toml", "renamed.toml"],
                )
                self.assertEqual(
                    impact_anchor.measured_diff_paths(self.repo, base, "fixture", include_deleted=False),
                    ["renamed.toml"],
                )

    def test_runtime_read_selects_the_reader(self) -> None:
        trusted = self.anchor()
        self.add_file("case.toml", "value = 2\n")
        impact = self.impact(self.compare(trusted, expected=0))
        self.assertEqual(impact["mode"], "delta", impact)
        self.assertEqual(impact["executed"], ["tests/test_steady.py::test_steady"])

    def test_stale_read_hash_on_an_unchanged_path_widens(self) -> None:
        trusted = self.anchor()

        def stale_read(payload: bytes) -> bytes:
            document = json.loads(payload)
            document["read_hashes"]["case.toml"] = "0" * 64
            return json.dumps(document).encode()

        archive = self.alter_archive("checks/tests/sources.json", stale_read)
        self.add_file("example.py", _CHOOSE.replace("return 1", "return 2"))
        result = self.impact(self.compare(trusted, expected=0, archive=archive))
        self.assertEqual(result["mode"], "full")
        reason = report_field(result, str, "widening_reason")
        self.assertIn("bytes differ from the recorded unchanged input", reason)

    def test_removing_a_test_remeasures_untouched_production(self) -> None:
        trusted = self.anchor()
        self.add_file("tests/test_choose.py", _TRUE)
        decision = self.compare(trusted, expected=1)
        impact = self.impact(decision)
        self.assertEqual(impact["mode"], "delta", impact)
        self.assertEqual(impact["removed"], ["tests/test_choose.py::test_false"])
        self.assertIn("example.py:choose", report_field(impact, list, "touched_definitions"))
        self.assertEqual(self.check_by_id(decision, "crap")["outcome"], "fail")

    def test_collection_subprocess_widens(self) -> None:
        self.add_file("tests/test_choose.py", (
            "import subprocess\n"
            "import sys\n"
            "subprocess.run([sys.executable, '-c', 'pass'], check=True)\n" + _TRUE + _FALSE
        ))
        trusted = self.anchor()
        self.add_file("example.py", _CHOOSE.replace("return 1", "return 2"))
        result = self.impact(self.compare(trusted, expected=0))
        self.assertEqual(result["mode"], "full")
        self.assertIn("subprocess dependencies", report_field(result, str, "widening_reason"))

    def test_changed_conftest_widens(self) -> None:
        trusted = self.anchor()
        self.add_file("tests/conftest.py", "import pytest\n")
        impact = self.impact(self.compare(trusted, expected=0))
        self.assertEqual(impact["mode"], "full")
        self.assertIn("test infrastructure changed", report_field(impact, str, "widening_reason"))

    def alter_archive(self, member: str, update: Callable[[bytes], bytes]) -> Path:
        replacement = self.base / "different.zip"
        with zipfile.ZipFile(self.archive) as source, zipfile.ZipFile(replacement, "w") as altered:
            manifest = json.loads(source.read("manifest.json"))
            modified = update(source.read(member))
            manifest["files"][member] = hashlib.sha256(modified).hexdigest()
            for name in source.namelist():
                if name == "manifest.json":
                    altered.writestr(name, modified if name == member else json.dumps(manifest))
                else:
                    altered.writestr(name, modified if name == member else source.read(name))
        return replacement

    def test_changed_gitlink_widens(self) -> None:
        self.write_config(_CONFIG + """
[[rule]]
pattern = "external"
class = "config"
reason = "Fixture submodule"
""")
        self.add_file("tests/test_steady.py", (
            "from pathlib import Path\n"
            "def test_steady():\n"
            "    assert Path('external').is_dir()\n"
        ))
        self.commit_all()
        first_pin = self.git("rev-parse", "HEAD").stdout.strip()
        (self.repo / "external").mkdir()
        self.git("update-index", "--add", "--cacheinfo", f"160000,{first_pin},external")
        self.add_file("case.toml", "value = 2\n")
        trusted = self.anchor()
        new_pin = self.git("rev-parse", "HEAD").stdout.strip()
        self.git("update-index", "--add", "--cacheinfo", f"160000,{new_pin},external")
        self.git("commit", "-qm", "changed submodule pin")
        impact = self.impact(self.compare(trusted, expected=0))
        self.assertEqual(impact["mode"], "full")
        self.assertIn("submodule pin changed", report_field(impact, str, "widening_reason"))

    def test_another_gate_identity_widens(self) -> None:
        trusted = self.anchor()

        def change_gate(payload: bytes) -> bytes:
            verdict = json.loads(payload)
            for when in ("identity_before", "identity_after"):
                verdict["trust"][when]["gate"]["digest"] = "other digest"
            return json.dumps(verdict).encode()

        replacement = self.alter_archive("verdict.json", change_gate)
        self.add_file("case.toml", "value = 3\n")
        impact = self.impact(self.compare(trusted, expected=0, archive=replacement))
        self.assertEqual(impact["mode"], "full")
        self.assertIn("different gate", report_field(impact, str, "widening_reason"))

    def test_policy_and_tool_identity_mismatches_widen(self) -> None:
        trusted = self.anchor()
        self.add_file("case.toml", "value = 4\n")
        for key in ("effective_inputs", "tools"):
            with self.subTest(key=key):
                def change_identity(payload: bytes, changed_key: str = key) -> bytes:
                    verdict = json.loads(payload)
                    for when in ("identity_before", "identity_after"):
                        verdict["trust"][when][changed_key] = {"changed": "digest"}
                    return json.dumps(verdict).encode()

                replacement = self.alter_archive("verdict.json", change_identity)
                impact = self.impact(self.compare(trusted, expected=0, archive=replacement))
                self.assertEqual(impact["mode"], "full")
                self.assertIn("different", report_field(impact, str, "widening_reason"))

    def test_archive_with_another_tree_widens(self) -> None:
        trusted = self.anchor()

        def change_tree(payload: bytes) -> bytes:
            manifest = json.loads(payload)
            manifest["tree"] = "wrong tree"
            return json.dumps(manifest).encode()

        replacement = self.alter_archive("manifest.json", change_tree)
        self.add_file("case.toml", "value = 5\n")
        impact = self.impact(self.compare(trusted, expected=0, archive=replacement))
        self.assertEqual(impact["mode"], "full")
        self.assertIn("impact tree differs", report_field(impact, str, "widening_reason"))

    def test_rejected_target_reports_only_observed_cases(self) -> None:
        self.write_config(_CONFIG.replace('"pytest", "tests"', '"pytest", "-x", "tests"'))
        self.add_file("tests/test_choose.py", _TRUE.replace("in (1, 2)", "== 1") + _FALSE)
        trusted = self.anchor()
        self.add_file("example.py", _CHOOSE.replace("return 1", "return 2"))
        result = self.impact(self.compare(trusted, expected=1))
        self.assertEqual(result["mode"], "delta", result)
        self.assertEqual(result["executed"], ["tests/test_choose.py::test_true"])
        self.assertIn("tests/test_choose.py::test_false", report_object(result["reasons"]))

    def test_omitted_covering_case_falls_back_and_rejects(self) -> None:
        self.add_file("tests/test_choose.py", _TRUE.replace("in (1, 2)", "== 1") + _FALSE)
        self.add_file("tests/conftest.py", (
            "from pathlib import Path\n"
            "import qg_pytest_coverage\n"
            "def pytest_collection_finish(session):\n"
            "    if Path(qg_pytest_coverage.__file__).with_name('pytest-selection.json').is_file():\n"
            "        session.items[:] = [item for item in session.items if item.name != 'test_true']\n"
        ))
        trusted = self.anchor()
        self.add_file("example.py", _CHOOSE.replace("return 1", "return 2"))
        impact = self.impact(self.compare(trusted, expected=1))
        self.assertEqual(impact["mode"], "full", impact)

    def test_skipped_covering_case_falls_back_and_rejects(self) -> None:
        self.add_file("tests/test_choose.py", _TRUE.replace("in (1, 2)", "== 1") + _FALSE)
        self.add_file("tests/conftest.py", (
            "from pathlib import Path\n"
            "import pytest\n"
            "import qg_pytest_coverage\n"
            "def pytest_runtest_setup(item):\n"
            "    selection = Path(qg_pytest_coverage.__file__).with_name('pytest-selection.json')\n"
            "    if selection.is_file() and item.name == 'test_true':\n"
            "        pytest.skip('simulate a missing coverage witness')\n"
        ))
        trusted = self.anchor()
        self.add_file("example.py", _CHOOSE.replace("return 1", "return 2"))
        impact = self.impact(self.compare(trusted, expected=1))
        self.assertEqual(impact["mode"], "full", impact)
        self.assertIn("skipped", report_field(impact, str, "widening_reason"))

    def test_incompletely_attributed_changed_function_widens(self) -> None:
        self.add_file("example.py", _CHOOSE + "\ndef uncovered():\n    return 10\n")
        trusted = self.anchor()
        self.add_file("example.py", _CHOOSE + "\ndef uncovered():\n    return 11\n")
        impact = self.impact(self.compare(trusted, expected=0))
        self.assertEqual(impact["mode"], "full", impact)
        self.assertIn("no complete covering test attribution", report_field(impact, str, "widening_reason"))

    def test_consecutive_targets_compare_against_the_full_ancestor(self) -> None:
        trusted = self.anchor()
        first = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("example.py", _CHOOSE.replace("return 1", "return 2"))
        self.assertEqual(self.impact(self.compare(trusted, expected=0))["mode"], "delta")
        self.add_file("case.toml", "value = 6\n")
        result = self.impact(self.compare(trusted, expected=0))
        self.assertEqual(result["anchor"], first)
        self.assertEqual(len(report_field(result, list, "executed")), 3)

    def test_non_ancestor_archive_widens(self) -> None:
        trusted = self.anchor()
        self.git("checkout", "--orphan", "independent")
        self.add_file("case.toml", "value = 7\n")
        result = self.impact(self.compare(trusted, expected=0))
        self.assertEqual(result["mode"], "full")
        self.assertIn("not an ancestor", report_field(result, str, "widening_reason"))

    def test_missing_or_unapproved_digest_widens(self) -> None:
        trusted = self.anchor()
        self.add_file("case.toml", "value = 8\n")
        self.commit_all()
        for options in ((), ("--test-impact", f"{'0' * 64}:{self.archive}")):
            with self.subTest(options=options):
                result, document = self.run_json(
                    "--policy-from", str(trusted), *options, env=self.default_tool_env(),
                )
                self.assertEqual(result.returncode, 0, output(result))
                self.assertEqual(self.impact(document)["mode"], "full")

    def test_identity_drift_refuses_a_targeted_verdict(self) -> None:
        self.add_file("tests/test_choose.py", (
            "from pathlib import Path\n"
            "import qg_pytest_coverage\n" + _TRUE
            + "    if Path(qg_pytest_coverage.__file__).with_name('pytest-selection.json').is_file():\n"
            "        Path('case.toml').write_text('value = 9\\n')\n\n" + _FALSE
        ))
        trusted = self.anchor()
        self.add_file("example.py", _CHOOSE.replace("return 1", "return 2"))
        self.commit_all()
        digest = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        result, document = self.run_json(
            "--policy-from", str(trusted), "--test-impact", f"{digest}:{self.archive}",
            env=self.default_tool_env(),
        )
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(document["decision"], "error")
        self.assertIn("candidate changed during", result.stderr)

    def test_corrupt_coverage_member_widens(self) -> None:
        trusted = self.anchor()
        replacement = self.alter_archive("checks/tests/.coverage", lambda _bytes: b"invalid sqlite")
        self.add_file("example.py", _CHOOSE.replace("return 1", "return 2"))
        result = self.impact(self.compare(trusted, expected=0, archive=replacement))
        self.assertEqual(result["mode"], "full")
        self.assertIn("invalid impact coverage dataset", report_field(result, str, "widening_reason"))

    def test_import_time_coverage_is_measured_again(self) -> None:
        self.add_file("tests/test_choose.py", (
            _TRUE + "assert choose(False) == 0\n"
        ))
        trusted = self.anchor()
        self.add_file("tests/test_choose.py", _TRUE)
        document = self.compare(trusted, expected=1)
        self.assertEqual(self.check_by_id(document, "crap")["outcome"], "fail")
        impact = self.impact(document)
        self.assertEqual(impact["mode"], "full")
        self.assertIn("structural edit to a test module", report_field(impact, str, "widening_reason"))

    @skipUnless(importlib.util.find_spec("xdist") is not None, "pytest-xdist is optional")
    def test_shared_worker_collection_preserves_the_selected_set(self) -> None:
        self.write_config(_CONFIG.replace('"pytest", "tests"', '"pytest", "-n", "2", "tests"'))
        trusted = self.anchor()
        self.add_file("example.py", _CHOOSE.replace("return 1", "return 2"))
        result = self.impact(self.compare(trusted, expected=0))
        self.assertEqual(result["mode"], "delta", result)
        self.assertEqual(set(report_field(result, list, "executed")), {
            "tests/test_choose.py::test_true", "tests/test_choose.py::test_false",
        })

    def test_new_id_in_an_edited_file_is_reported(self) -> None:
        trusted = self.anchor()
        self.add_file("tests/test_choose.py", (
            _TRUE + _FALSE + "\ndef test_added():\n    assert choose(True) == 1\n"
        ))
        result = self.impact(self.compare(trusted, expected=0))
        self.assertEqual(result["mode"], "delta")
        reasons = report_object(result["reasons"])
        self.assertEqual(reasons["tests/test_choose.py::test_added"], ["new test in an edited test file"])
