"""Exercise preflight selection, reporting, and verdicts."""
from __future__ import annotations

import ast
import contextlib
import dataclasses
import datetime
import hashlib
import io
import json
import subprocess
import tempfile
import unittest
from collections.abc import Callable, Iterator
from pathlib import Path
from unittest import mock

import support
import support_gate_delta
import support_trust
from support import (
    BASE_CONFIG, GATE, PYTHON_TEST_HEADER, baseline_text, fixture_mapping, output,
    report_rows, report_text, report_value,
)
from support_adapters import FLOOR_STUB
from support_gate_delta import CONFIG, CRAP, SHARD_COMMAND, _CheckRun, _rows, _strings, _text
from support_pytest import PYTEST_RUN, create_pytest_venv, pytest_config

from quality_gate import (
    adapters, comments, files, gate_result, languages, module_graph, policy,
    python_lang, ratchet, source_chars, trust,
)
from quality_gate.affected_scope import PlanInputs, plan_preflight
from quality_gate.graph_evidence import Edge, GraphSource, ReaderRefusal

__all__ = ()


def _assert_single_test_rejected(
    case: support.FixtureCase,
    result: subprocess.CompletedProcess[str],
    document: dict[str, object],
    expected: tuple[str, str],
) -> None:
    records = report_rows(case.check_by_id(document, "tests"), "test_results")
    outcomes = [(row["id"], row["outcome"]) for row in records]
    case.assertEqual((document["decision"], outcomes), ("rejected", [expected]))
    case.assertEqual(result.returncode, 1, output(result))


class PreflightTests(support_gate_delta.GateDeltaFixture):
    def test_preflight_decision_is_preflight_when_every_covered_check_passes(self) -> None:
        self.verify_base()
        self.add_file("pkg/b.py", "import pkg.a\nvalue = 2\n")
        result, document = self.run_gate("--preflight", "--diff-base", self.revision)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(document["scope"], "preflight")
        self.assertEqual(document["decision"], "preflight")
        self.assertEqual(document["state"], "preflight")
        self.assertNotIn("selected", document)
        for obligation in report_rows(document, "obligations"):
            self.assertEqual(obligation["status"], "not_evaluated")
        preflight = fixture_mapping(document["preflight"], "preflight")
        self.assertEqual(preflight["affected_files"], ["pkg/b.py"])
        self.assertFalse(preflight["widened"])
        self.assertIsNone(preflight["widened_reason"])
        self.assertEqual(
            fixture_mapping(preflight["checks"], "preflight.checks")["chars"],
            {"part": "scoped", "measured": "affected"},
        )
        self.assertEqual(
            [row["id"] for row in report_rows(document, "checks")],
            ["inventory", "hygiene", "chars"],
        )
        self.assertEqual(report_rows(document, "preflight", "not_covered"), [
            {"id": "lint", "reason": "runs an external command"},
            {"id": "tests", "reason": "per-test inputs not recorded"},
        ])

    def test_preflight_records_the_gate_commit_and_tool_lock_digest(self) -> None:
        self.verify_base()
        result, document = self.run_gate("--preflight", "--diff-base", self.revision)
        self.assertEqual(result.returncode, 0, output(result))
        preflight = fixture_mapping(document["preflight"], "preflight")
        gate_commit = files.run_git(GATE, ["rev-parse", "HEAD"], "read gate commit").stdout_text.strip()
        self.assertEqual(preflight["gate_commit"], gate_commit)
        self.assertEqual(preflight["gate_commit"], document["gate_version"])
        self.assertNotEqual(preflight["gate_commit"], document["revision"])
        self.assertEqual(
            preflight["tools_lock_sha256"],
            hashlib.sha256((GATE / "tools.lock.toml").read_bytes()).hexdigest(),
        )

    def test_preflight_never_reports_accepted(self) -> None:
        self.verify_base()
        full_result, full_doc = self.run_gate("--full", "--diff-base", self.revision)
        self.assertEqual(full_result.returncode, 0, output(full_result))
        self.assertEqual(full_doc["decision"], "accepted")

        preflight_result, preflight_doc = self.run_gate("--preflight", "--diff-base", self.revision)
        self.assertEqual(preflight_result.returncode, 0, output(preflight_result))
        self.assertEqual(preflight_doc["decision"], "preflight")
        self.assertNotIn(preflight_doc["decision"], {"accepted", "accepted_with_exceptions"})
        self.assertNotIn(preflight_doc["state"], {"accepted", "accepted_with_exceptions"})

    def _run_rejected_pair(self) -> tuple[dict[str, object], dict[str, object]]:
        full_result, full_doc = self.run_gate("--full", "--diff-base", self.revision)
        preflight_result, preflight_doc = self.run_gate("--preflight", "--diff-base", self.revision)
        self.assertEqual((full_result.returncode, full_doc["decision"]), (1, "rejected"), output(full_result))
        self.assertEqual(
            (preflight_result.returncode, preflight_doc["decision"]),
            (1, "rejected"),
            output(preflight_result),
        )
        return full_doc, preflight_doc

    def test_preflight_rejects_a_static_failure_the_full_run_rejects(self) -> None:
        self.verify_base()
        self.add_file("pkg/b.py", "import pkg.a\n# " + chr(27) + "\n")
        full_doc, preflight_doc = self._run_rejected_pair()
        self.assertEqual(
            [row["subject"] for row in report_rows(self.check_by_id(preflight_doc, "chars"), "findings")],
            [row["subject"] for row in report_rows(self.check_by_id(full_doc, "chars"), "findings")],
        )

    def test_preflight_names_every_check_it_did_not_run(self) -> None:
        policy = CONFIG.replace('"lint", "tests", "chars"', '"lint", "tests", "chars", "crap"')
        self.write_config(policy + CRAP)
        self.verify_base()
        result, document = self.run_gate("--preflight", "--diff-base", self.revision)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(
            [row["id"] for row in report_rows(document, "checks")],
            ["inventory", "hygiene", "chars", "tests"],
        )
        not_covered = report_rows(document, "preflight", "not_covered")
        self.assertEqual(not_covered, [
            {"id": "lint", "reason": "runs an external command"},
            {"id": "crap", "reason": "requires suite evidence"},
        ])

    def test_preflight_reports_checks_skipped_by_inventory_failure(self) -> None:
        self.verify_base()
        self.add_file("orphan.unknown", "unclassified\n")
        _full_doc, preflight_doc = self._run_rejected_pair()
        self.assertEqual(self.check_by_id(preflight_doc, "inventory")["outcome"], "fail")
        not_covered = report_rows(preflight_doc, "preflight", "not_covered")
        self.assertEqual(not_covered, [
            {"id": "lint", "reason": "runs an external command"},
            {"id": "chars", "reason": "skipped because inventory failed"},
            {"id": "tests", "reason": "skipped because inventory failed"},
        ])

    def test_failing_test_that_owns_a_dependent_is_run_and_caught(self) -> None:
        self.add_file("pkg/b.py", "from pkg import a\nvalue = a.value\n")
        cases = (
            ("from pkg import b", "self.assertEqual(b.value, 1)"),
            (
                "import importlib",
                'name = "pkg.a"\n'
                "        module = importlib.import_module(name)\n"
                "        self.assertEqual(module.value, 1)",
            ),
        )
        for imports, body in cases:
            with self.subTest(imports=imports):
                self.write_case(imports, body)
                self.verify_base()
                map_path = support_gate_delta.write_synthetic_test_map(
                    self, commit=self.revision, inputs={"test_cases.Example.test_value": {}},
                )
                self.add_file("pkg/a.py", "value = 2\n")
                result, document = self.run_gate(
                    "--preflight", "--diff-base", self.revision, "--test-map", str(map_path),
                )
                self.git("checkout", "--", "pkg/a.py")
                _assert_single_test_rejected(self, result, document, ("test_cases.Example.test_value", "failure"))

    def test_unowned_tests_are_not_run_and_the_count_is_reported(self) -> None:
        self.write_config(CONFIG.replace(
            SHARD_COMMAND, '["{python}", "-m", "unittest", "discover", "-s", "tests"]',
        ))
        self.add_file(
            "tests/test_other.py",
            PYTHON_TEST_HEADER + "\nclass Other(unittest.TestCase):\n"
            "    def test_other(self):\n        self.assertTrue(False)\n",
        )
        self.commit_all()
        revision = self.git("rev-parse", "HEAD").stdout.strip()
        map_path = support_gate_delta.write_synthetic_test_map(
            self,
            commit=revision,
            inputs={
                "test_cases.Example.test_value": {},
                "test_other.Other.test_other": {},
            },
        )
        self.add_file("pkg/a.py", "value = 1\nother = 2\n")
        result, document = self.run_gate(
            "--preflight", "--diff-base", revision, "--test-map", str(map_path),
        )
        self.assertEqual(result.returncode, 0, output(result))
        check = self.check_by_id(document, "tests")
        self.assertEqual(check["tests_unowned"], 1)
        self.assertEqual([row["id"] for row in report_rows(check, "test_results")],
                         ["test_cases.Example.test_value"])
        self.assertEqual(report_value(document, "preflight", "test_ownership"), "static_and_map")
        full, _ = self.run_gate("--full", "--diff-base", revision)
        self.assertEqual(full.returncode, 1, output(full))

    def test_data_change_widens_the_suite_and_catches_its_failure(self) -> None:
        self.add_file("README.md", "ready\n")
        self.write_case(
            "from pathlib import Path", 'self.assertEqual(Path("README.md").read_text(), "ready\\n")',
        )
        self.verify_base()
        self.add_file("README.md", "broken\n")
        result, document = self.run_gate("--preflight", "--diff-base", self.revision)
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "rejected")
        measurement = fixture_mapping(report_value(document, "preflight", "checks", "tests"), "suite scope")
        self.assertEqual(measurement["measured"], "tree")
        self.assertIn("README.md", str(measurement["reason"]))
        self.assertEqual(self.check_by_id(document, "tests")["outcome"], "fail")

    def test_unittest_uses_nonstandard_discovery_for_changed_and_owning_tests(self) -> None:
        config = CONFIG.replace(
            SHARD_COMMAND, '["{python}", "-m", "unittest", "discover", "-s", "pkg", "-p", "*_spec.py"]',
        )
        self.write_config(config)
        path = "pkg/math_spec.py"
        suite = (
            PYTHON_TEST_HEADER + "\nfrom pkg import a\nclass Example(unittest.TestCase):\n"
            "    def test_value(self):\n        self.assertEqual(a.value, 1)\n"
        )
        self.add_file(path, suite)
        self.verify_base()
        map_path = support_gate_delta.write_synthetic_test_map(
            self, commit=self.revision, inputs={"math_spec.Example.test_value": {}},
        )
        changes = {path: suite.replace("a.value, 1", "a.value, 2"), "pkg/a.py": "value = 2\n"}
        for changed, content in changes.items():
            with self.subTest(changed=changed):
                self.add_file(changed, content)
                result, document = self.run_gate(
                    "--preflight", "--diff-base", self.revision, "--test-map", str(map_path),
                )
                self.assertEqual(result.returncode, 1, output(result))
                owning = _strings(report_value(document, "preflight", "affected", "owning_tests"))
                self.assertIn(path, owning)
                records = report_rows(self.check_by_id(document, "tests"), "test_results")
                self.assertEqual([row["id"] for row in records], ["math_spec.Example.test_value"])
                self.git("checkout", "--", changed)

    def test_no_owning_tests_is_not_applicable(self) -> None:
        self.verify_base()
        map_path = support_gate_delta.write_synthetic_test_map(
            self, commit=self.revision, inputs={"test_cases.Example.test_value": {}},
        )
        self.add_file("pkg/unrelated.py", "other = 2\n")
        result, document = self.run_gate(
            "--preflight", "--diff-base", self.revision, "--test-map", str(map_path),
        )
        self.assertEqual(result.returncode, 0, output(result))
        check = self.check_by_id(document, "tests")
        self.assertEqual(check["outcome"], "not_applicable")
        self.assertEqual(report_value(check, "measurement", "tests"), 0)
        self.assertEqual(check["reason"], "no affected tests")
        self.assertEqual(check["tests_unowned"], 1)

    def assert_test_map_stamp(self, *, stale: str) -> None:
        self.verify_base()
        stamp = {
            "commit": self.revision,
            "policy_sha256": hashlib.sha256((self.repo / "quality-gate.toml").read_bytes()).hexdigest(),
        }
        expected = stamp[stale]
        stamp[stale] = "stale-stamp"
        path = self.base / "test-map.json"
        path.write_text(json.dumps({**stamp, "tests": {}}), encoding="utf-8")
        result, document = self.run_gate(
            "--preflight", "--diff-base", self.revision, "--test-map", str(path),
        )
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(document["decision"], "error")
        for fragment in (str(path), stale, expected, "stale-stamp"):
            self.assertIn(fragment, str(document.get("error")))

    def test_stale_test_map_is_an_error_naming_the_path(self) -> None:
        self.assert_test_map_stamp(stale="commit")

    def test_map_with_another_policy_digest_is_an_error(self) -> None:
        self.assert_test_map_stamp(stale="policy_sha256")

    def test_preflight_without_diff_base_is_a_usage_error(self) -> None:
        self.verify_base()
        result = self.run_qg("check", "--preflight")
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertIn("--diff-base", text)
        self.assertNotIn("check: inventory", text)
        json_result, document = self.run_gate("--preflight")
        self.assertEqual(json_result.returncode, 2, output(json_result))
        self.assertEqual(document["decision"], "error")
        self.assertEqual(document["scope"], "preflight")
        self.assertIn("--diff-base", str(document["error"]))
        self.assertNotIn("preflight", document)

    def test_preflight_excludes_base_full_only_prune_and_record(self) -> None:
        self.verify_base()
        cases = (
            ("--base", ("--base", self.revision)),
            ("--full", ("--full",)),
            ("--only", ("--only", "chars")),
            ("--prune", ("--prune", "chars")),
            ("--record", ("--record", "detail", "--reason", "fixture")),
        )
        for flag, extra in cases:
            with self.subTest(flag=flag):
                result = self.run_qg("check", "--preflight", "--diff-base", self.revision, *extra)
                text = output(result)
                self.assertEqual(result.returncode, 2, text)
                self.assertIn("--preflight", text)
                self.assertIn(flag, text)
                self.assertNotIn("check: inventory", text)

    def test_preflight_reports_changed_dependent_and_owning_test_files(self) -> None:
        self.add_file("pkg/c.py", "import pkg.b\n")
        self.add_file("pkg/unrelated.py", "other = 1\n")
        self.add_file(
            "tests/test_other.py",
            PYTHON_TEST_HEADER + "\nfrom pkg import unrelated\n"
            "class Other(unittest.TestCase):\n"
            "    def test_other(self):\n        self.assertEqual(unrelated.other, 1)\n",
        )
        self.verify_base()
        self.add_file("pkg/a.py", "value = 1\nother = 2\n")
        result, document = self.run_gate("--preflight", "--diff-base", self.revision)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(document["decision"], "preflight")
        preflight = fixture_mapping(document["preflight"], "preflight")
        self.assertFalse(preflight["widened"])
        self.assertIsNone(preflight["widened_reason"])
        affected = fixture_mapping(preflight["affected"], "preflight.affected")
        self.assertEqual(affected["changed"], ["pkg/a.py"])
        self.assertEqual(affected["dependent"], ["pkg/b.py", "pkg/c.py"])
        self.assertEqual(affected["owning_tests"], ["tests/test_cases.py"])
        checks_measured = fixture_mapping(preflight["checks"], "preflight.checks")
        self.assertIn("chars", checks_measured)

    def assert_preflight_refused(self, *fragments: str) -> None:
        result, document = self.run_gate("--preflight", "--diff-base", self.revision)
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(document["decision"], "error")
        message = str(document.get("error", ""))
        for fragment in fragments:
            self.assertIn(fragment, message)
        self.assertIn("full gate", message.lower())

    def test_unresolved_import_is_always_affected(self) -> None:
        self.add_file(
            "pkg/loader.py",
            "import importlib\n\ndef load(name):\n    return importlib.import_module(name)\n",
        )
        self.add_file("pkg/loader.sh", '#!/bin/bash\nsource "$path"\n')
        self.add_file("README.md", "Before\n")
        self.verify_base()
        for path, content in (
            (None, ""),
            ("README.md", "After\n"),
            ("pkg/a.py", "value = 1\nother = 2\n"),
            ("pkg/loader.py", "import importlib\n\ndef use(name):\n    return importlib.import_module(name)\n"),
            ("quality-gate.toml", CONFIG + "\n# policy change\n"),
        ):
            with self.subTest(path=path):
                if path is not None:
                    self.add_file(path, content)
                result, document = self.run_gate("--preflight", "--diff-base", self.revision)
                if path is not None:
                    self.git("checkout", "--", path)
                self.assertEqual(result.returncode, 0, output(result))
                preflight = fixture_mapping(document["preflight"], "preflight")
                affected = fixture_mapping(preflight["affected"], "affected")
                if path == "quality-gate.toml":
                    self.assertTrue(preflight["widened"])
                    self.assertFalse(affected["graph_evaluated"])
                    self.assertEqual(report_rows(preflight, "affected", "always_affected"), [])
                    continue
                self.assertTrue(affected["graph_evaluated"])
                affected_files = preflight["affected_files"]
                assert isinstance(affected_files, list)
                self.assertIn("pkg/loader.py", affected_files)
                self.assertIn("pkg/loader.sh", affected_files)
                self.assertEqual(report_rows(preflight, "affected", "always_affected"), [{
                    "file": "pkg/loader.py",
                    "line": 4,
                    "reason": "module name must be a string literal",
                }, {
                    "file": "pkg/loader.sh",
                    "line": 2,
                    "reason": "path word is computed or cannot be verified",
                }])

    def test_changed_file_without_a_graph_reader_refuses_the_preflight(self) -> None:
        self.write_config(
            CONFIG.replace('patterns = ["*.py", "*.sh"]', 'patterns = ["*.py", "*.sh", "*.rb"]')
        )
        self.verify_base()
        self.add_file("pkg/script.rb", "puts 1\n")
        self.assert_preflight_refused("pkg/script.rb")

    def test_policy_change_widens_the_preflight_to_the_whole_tree(self) -> None:
        self.add_file("pkg/unrelated.py", "other = 1  # planted comment\n")
        self.verify_base()
        self.write_config(CONFIG.replace('description = "Sources"', 'description = "Source files"'))
        clean_result, clean_doc = self.run_gate("--preflight", "--diff-base", self.revision)
        self.assertEqual(clean_result.returncode, 0, output(clean_result))
        self.assertEqual(clean_doc["decision"], "preflight")
        clean_preflight = fixture_mapping(clean_doc["preflight"], "preflight")
        self.assertTrue(clean_preflight["widened"])
        self.assertIn("quality-gate.toml", str(clean_preflight["widened_reason"]))

        with_comments = (
            CONFIG.replace('"lint", "tests", "chars"', '"lint", "tests", "chars", "comments"')
            + '\n[checks.comments]\nadapter = "comments"\ntier = 1\nenforcement = "enforced"\n'
        )
        self.write_config(with_comments)
        fail_result, fail_doc = self.run_gate("--preflight", "--diff-base", self.revision)
        self.assertEqual(fail_result.returncode, 1, output(fail_result))
        self.assertEqual(fail_doc["decision"], "rejected")
        fail_preflight = fixture_mapping(fail_doc["preflight"], "preflight")
        self.assertTrue(fail_preflight["widened"])
        self.assertIn("quality-gate.toml", str(fail_preflight["widened_reason"]))
        self.assertEqual(self.check_by_id(fail_doc, "comments")["outcome"], "fail")
        self.assertIn("pkg/unrelated.py", output(fail_result))

    def test_tool_lock_or_gate_code_change_widens_the_preflight_to_the_whole_tree(self) -> None:
        extended = CONFIG + (
            '\n[[rule]]\npattern = "qg.py"\nclass = "source"\nreason = "Gate entry"\n'
            '\n[[rule]]\npattern = "quality_gate/*.py"\nclass = "source"\nreason = "Gate code"\n'
        )
        self.write_config(extended)
        self.add_file("tools.lock.toml", "schema = 1\n")
        self.add_file("qg.py", "version = 1\n")
        self.add_file("quality_gate/sample.py", "flag = 1\n")
        self.verify_base()
        cases = (
            ("tools.lock.toml", "schema = 2\n"),
            ("qg.py", "version = 2\n"),
            ("quality_gate/sample.py", "flag = 2\n"),
        )
        for path, content in cases:
            with self.subTest(path=path):
                self.add_file(path, content)
                try:
                    result, document = self.run_gate("--preflight", "--diff-base", self.revision)
                    self.assertEqual(result.returncode, 0, output(result))
                    self.assertEqual(document["decision"], "preflight")
                    preflight = fixture_mapping(document["preflight"], "preflight")
                    self.assertTrue(preflight["widened"])
                    self.assertIn(path, str(preflight["widened_reason"]))
                finally:
                    self.git("checkout", "--", path)

    def _preflight_ok(self) -> dict[str, object]:
        result, document = self.run_gate("--preflight", "--diff-base", self.revision)
        self.assertEqual((result.returncode, document["decision"]), (0, "preflight"), output(result))
        return fixture_mapping(document["preflight"], "preflight")

    def _preflight_at(self, gate: Path) -> dict[str, object]:
        result, document = self.run_gate_at(gate, "--preflight", "--diff-base", self.revision)
        self.assertEqual((result.returncode, document["decision"]), (0, "preflight"), output(result))
        return fixture_mapping(document["preflight"], "preflight")

    def test_gate_submodule_pin_bump_widens_preflight_and_names_gate_root(self) -> None:
        upstream, submodule = self.add_gate_submodule("tools/gate")
        self.verify_base(run=lambda *args: self.run_gate_at(submodule, *args))
        bumped = self.bump_gate_submodule(upstream, "tools/gate")
        self.assertEqual(self.git("diff", "--name-only", self.revision, "HEAD").stdout.splitlines(), ["tools/gate"])

        preflight = self._preflight_at(submodule)
        self.assertTrue(preflight["widened"])
        reason = str(preflight["widened_reason"])
        self.assertIn("tools/gate", reason)
        self.assertIn("gate's own root", reason)
        self.assertEqual(preflight["gate_commit"], bumped)
        self.assertEqual(
            preflight["tools_lock_sha256"],
            hashlib.sha256((submodule / "tools.lock.toml").read_bytes()).hexdigest(),
        )

    def test_gate_outside_repository_adds_no_protected_path(self) -> None:
        upstream, _submodule = self.add_gate_submodule("tools/gate")
        self.verify_base(run=lambda *args: self.run_gate_at(upstream, *args))
        self.bump_gate_submodule(upstream, "tools/gate")
        self.assertEqual(self.git("diff", "--name-only", self.revision, "HEAD").stdout.splitlines(), ["tools/gate"])

        preflight = self._preflight_at(upstream)
        self.assertEqual((preflight["widened"], preflight["widened_reason"]), (False, None))
        self.assertEqual(trust.changed_protected_inputs(adapters.load_config(self.repo), ["tools/gate"]), [])

    def test_deleted_module_with_importers_is_in_the_affected_set_or_refused(self) -> None:
        self.verify_base()
        (self.repo / "pkg/a.py").unlink()
        self.assert_preflight_refused("pkg/a.py", "pkg/b.py")

    def test_planner_refuses_a_source_it_cannot_read_or_parse(self) -> None:
        from quality_gate import affected_scope

        self.verify_base()
        self.add_file("pkg/a.py", "def value():\n    return 1\n")
        for raw, cause in ((None, "regular file"), (b"def (\n", "invalid syntax")):
            with self.subTest(cause=cause):
                with mock.patch.object(affected_scope, "read_regular", return_value=raw):
                    self.assert_preflight_refused("pkg/a.py", cause)

    def test_deleted_module_with_a_shebang_importer_is_refused(self) -> None:
        self.add_file("pkg/runner", "#!/usr/bin/env python3\nimport pkg.a\n")
        self.add_file("pkg/b.py", "value = 1\n")
        self.write_case("", "self.assertTrue(True)")
        self.verify_base()
        (self.repo / "pkg/a.py").unlink()
        self.assert_preflight_refused("pkg/a.py", "pkg/runner")

    def test_changed_baseline_widens_and_rejects_an_untouched_file(self) -> None:
        self.write_config(CONFIG.replace(
            'scope = "changed"\nbase = "HEAD"', 'scope = "all"\nbaseline = "character-baseline.toml"',
        ))
        subject = "pkg/untouched.py:U+001B"
        self.add_file("pkg/untouched.py", "# " + chr(27) + "\n")
        baseline = "character-baseline.toml"
        self.add_file(baseline, baseline_text(
            [{"subject": subject, "bound": 1, "reason": "fixture entry"}],
            check="chars", metric_version="source-chars/1",
        ))
        self.verify_base()
        self.add_file(baseline, baseline_text([], check="chars", metric_version="source-chars/1"))
        for scope in ("--preflight", "--full"):
            with self.subTest(scope=scope):
                result, document = self.run_gate(scope, "--diff-base", self.revision)
                self.assertEqual(result.returncode, 1, output(result))
                self.assertEqual(document["decision"], "rejected")
                self.assertEqual(
                    [row["subject"] for row in report_rows(self.check_by_id(document, "chars"), "findings")],
                    [subject],
                )
                if scope == "--preflight":
                    preflight = fixture_mapping(document["preflight"], "preflight")
                    self.assertTrue(preflight["widened"])
                    self.assertIn(baseline, str(preflight["widened_reason"]))

    def test_preflight_uses_readers_for_unchanged_languages(self) -> None:
        from quality_gate import affected_scope

        self.write_config(CONFIG.replace('"*.py", "*.sh"', '"*.py", "*.sh", "*.el"'))
        self.add_file("pkg/bridge.el", ";; an edge supplied by the language driver\n")
        self.verify_base()
        config = adapters.load_config(self.repo)
        inventory_files, classes, violations = files.validate_inventory(self.repo, config)
        self.assertEqual(violations, [])

        def bridge_edges(_graph: GraphSource, sources: list[str], _prepared: object) -> Iterator[Edge]:
            return (Edge(source, "pkg/a.py", 1) for source in sources)

        drivers = dict(adapters.language_drivers())
        drivers[languages.LISP] = dataclasses.replace(drivers[languages.LISP], module_edges=bridge_edges)
        inputs = affected_scope.PlanInputs(
            root=self.repo, config=config, inventory_files=inventory_files, classes=classes, drivers=drivers,
        )
        planned = affected_scope.plan_preflight(inputs, ["pkg/a.py"])
        self.assertIn("pkg/bridge.el", planned.dependent)

        def unreadable(graph: GraphSource, sources: list[str], _prepared: object) -> Iterator[Edge]:
            graph.evidence.reader_refusals.extend(
                ReaderRefusal(file=path, line=1, kind="reader-error", stage="reader", message="invalid form")
                for path in sources
            )
            return iter(())

        drivers[languages.LISP] = dataclasses.replace(drivers[languages.LISP], module_edges=unreadable)
        with self.assertRaisesRegex(
            affected_scope._PreflightRefusalError, r"pkg/bridge\.el:1: invalid form; run the full gate",
        ):
            affected_scope.plan_preflight(inputs, ["pkg/a.py"])

    def test_mutation_keeps_matching_relative_imports(self) -> None:
        source = "from .helpers import value\n"
        test_path = "tests/test_imports.py"
        self.add_file(test_path, source)
        node = ast.parse("def value():\n    return 1\n").body[0]
        assert isinstance(node, ast.FunctionDef)
        function = python_lang.ShapeFunction(
            "helpers.py:value", "helpers.py", "value", node, 1, 2, 1, "value",
        )
        imports = module_graph.PythonImports.from_repository(self.repo, (".",))
        identities = imports.identities([function.path])
        selected = python_lang._tests_by_function(self.repo, [function], [test_path], identities)
        self.assertEqual(selected[function.identity], (test_path,))

    def test_plan_preflight_direct_union_and_widening(self) -> None:
        from quality_gate import affected_scope

        self.verify_base()
        config = adapters.load_config(self.repo)
        inventory_files, classes, violations = files.validate_inventory(self.repo, config)
        self.assertEqual(violations, [])
        inputs = affected_scope.PlanInputs(
            root=self.repo,
            config=config,
            inventory_files=inventory_files,
            classes=classes,
            drivers=adapters.language_drivers(),
            protected_changes=trust.changed_protected_inputs,
            collect_tests=lambda: ({"test_cases.Example.test_value": "tests/test_cases.py"}, None),
        )
        planned = affected_scope.plan_preflight(inputs, ["pkg/a.py"])
        self.assertEqual(planned.changed, ("pkg/a.py",))
        self.assertEqual(planned.dependent, ("pkg/b.py",))
        self.assertEqual(planned.owning_tests, ("tests/test_cases.py",))
        self.assertEqual(planned.affected_files(), ("pkg/a.py", "pkg/b.py", "tests/test_cases.py"))
        widened = affected_scope.plan_preflight(inputs, ["quality-gate.toml"])
        self.assertTrue(widened.widened)
        self.assertIn("quality-gate.toml", widened.widened_reason or "")

    def test_gate_submodule_pin_bump_widens_even_when_git_ignores_submodules(self) -> None:
        upstream, submodule = self.add_gate_submodule("tools/gate")
        self.verify_base(run=lambda *args: self.run_gate_at(submodule, *args))
        self.bump_gate_submodule(upstream, "tools/gate")
        self.add_file("pkg/a.py", "value = 1\nother = 2\n")
        self.git("config", "diff.ignoreSubmodules", "all")

        preflight = self._preflight_at(submodule)
        self.assertTrue(preflight["widened"])
        reason = str(preflight["widened_reason"])
        self.assertIn("tools/gate", reason)
        self.assertIn("gate's own root", reason)

    def test_symlink_alias_and_its_importers_are_included_when_target_changes(self) -> None:
        self.add_file("pkg/real.py", "value = 1\n")
        (self.repo / "pkg/alias.py").symlink_to("real.py")
        self.add_file("pkg/consumer.py", "import pkg.alias\n")
        self.verify_base()
        self.add_file("pkg/real.py", "value = 2\n")

        result, document = self.run_gate("--preflight", "--diff-base", self.revision)
        self.assertEqual(result.returncode, 0, output(result))
        affected = fixture_mapping(document["preflight"], "preflight")["affected"]
        assert isinstance(affected, dict)
        self.assertIn("pkg/alias.py", affected["dependent"])
        self.assertIn("pkg/consumer.py", affected["dependent"])

    def test_protected_input_change_widens_before_graph_extraction(self) -> None:
        self.add_file("pkg/broken.py", "def broken(:\n")
        self.verify_base()
        self.write_config(CONFIG + "\n# policy doc edit\n")

        preflight = self._preflight_ok()
        self.assertTrue(preflight["widened"])
        self.assertIn("quality-gate.toml", str(preflight["widened_reason"]))
        affected = fixture_mapping(preflight["affected"], "affected")
        self.assertFalse(affected["graph_evaluated"])

    def test_cross_root_rename_and_relative_shell_deletion_are_handled(self) -> None:
        policy = (
            CONFIG.replace(
                'schema = 2',
                'schema = 2\npython_import_roots = ["src", "lib", "."]',
            )
            + '\n[[rule]]\npattern = "src/mod/*.py"\nclass = "source"\nreason = "Primary root"\n'
            + '\n[[rule]]\npattern = "lib/mod/*.py"\nclass = "source"\nreason = "Secondary root"\n'
        )
        self.write_config(policy)
        self.add_file("src/mod/item.py", "value = 1\n")
        self.add_file("src/mod/use.py", "import mod.item\n")
        self.add_file("lib/mod/other.py", "other = 1\n")
        self.add_file("pkg/lib.sh", "#!/bin/bash\nhelper() { :; }\n")
        self.add_file("pkg/run.sh", "#!/bin/bash\nsource ./lib.sh\n")
        self.verify_base()

        with self.subTest(case="cross-root-rename"):
            (self.repo / "src/mod/item.py").rename(self.repo / "lib/mod/item.py")
            result, document = self.run_gate("--preflight", "--diff-base", self.revision)
            self.assertEqual(result.returncode, 0, output(result))
            self.assertEqual(document["decision"], "preflight")
            (self.repo / "lib/mod/item.py").rename(self.repo / "src/mod/item.py")

        with self.subTest(case="relative-shell-delete"):
            (self.repo / "pkg/lib.sh").unlink()
            self.assert_preflight_refused("pkg/lib.sh", "pkg/run.sh")

    def test_preflight_reuses_planned_graph_cache_for_module_graph_check(self) -> None:
        from quality_gate import checks as checks_module
        from quality_gate import runner

        policy = CONFIG.replace(
            'checks = ["lint", "tests", "chars"]',
            'checks = ["lint", "chars", "graph", "tests"]',
        ).replace(
            'checks = ["tests"]',
            'checks = ["graph", "tests"]',
        ).replace(
            '[checks.tests]',
            '[checks.graph]\n'
            'adapter = "module_graph"\n'
            'tier = 1\n'
            'enforcement = "enforced"\n'
            'classes = ["source", "test"]\n\n'
            '[checks.tests]',
        )
        self.write_config(policy)
        self.verify_base()
        self.add_file("pkg/a.py", "value = 1\nother = 2\n")
        config = adapters.load_config(self.repo)
        scope = files.requested_scope(preflight=True)
        files.resolve_scope(self.repo, scope, None, self.revision)
        with (
            mock.patch.object(
                module_graph, "_dependencies", wraps=module_graph._dependencies,
            ) as deps,
            mock.patch.object(runner, "CHECK_POOL", 1),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            code = checks_module.command_check(
                self.repo,
                config,
                options=checks_module.CheckOptions(scope=scope, json_output=True),
            )
        self.assertEqual(code, 0)
        self.assertEqual(deps.call_count, 1)

    def test_failure_planted_in_a_dependent_of_a_changed_file_is_caught(self) -> None:
        policy = (
            CONFIG.replace('"lint", "tests", "chars"', '"lint", "tests", "chars", "comments"')
            + '\n[checks.comments]\nadapter = "comments"\ntier = 1\nenforcement = "enforced"\n'
        )
        self.write_config(policy)
        self.add_file("pkg/b.py", "import pkg.a  # finding in an untouched importer\n")
        self.add_file(
            "pkg/loader.py",
            "import importlib\n\ndef load(name):\n    return importlib.import_module(name)  # load at runtime\n",
        )
        self.commit_all()
        base = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("pkg/a.py", "value = 1\nother = 2\n")

        result, document = self.run_gate("--preflight", "--diff-base", base)
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "rejected")
        preflight = fixture_mapping(document["preflight"], "preflight")
        self.assertFalse(preflight["widened"])
        affected = fixture_mapping(preflight["affected"], "preflight.affected")
        self.assertEqual(affected["changed"], ["pkg/a.py"])
        self.assertEqual(affected["dependent"], ["pkg/b.py", "pkg/loader.py"])
        measured = fixture_mapping(preflight["checks"], "preflight.checks")
        self.assertEqual(measured["comments"], {"part": "scoped", "measured": "affected"})
        check = self.check_by_id(document, "comments")
        self.assertEqual(check["outcome"], "fail")
        self.assertEqual([self._finding_path(row) for row in self._scoped_findings(check)], ["pkg/b.py", "pkg/loader.py"])

    @staticmethod
    def _finding_path(row: dict[str, object]) -> str:
        if "path" in row:
            return _text(row["path"])
        locations = _rows(row.get("locations", []))
        if locations:
            return _text(locations[0]["path"])
        return _text(row["subject"]).rpartition(":")[0]

    @staticmethod
    def _scoped_findings(check: dict[str, object]) -> list[dict[str, object]]:
        rows = report_rows(check, "findings")
        if rows:
            return rows
        return report_rows(check, "measurement", "findings")

    def test_scoped_findings_equal_full_findings_restricted_to_the_affected_files(self) -> None:
        scoped_adapters = {
            name for name, descriptor in adapters.ADAPTERS.items()
            if descriptor.preflight == "scoped" and not descriptor.runs_suite
        }
        cases = {
            "source_chars": ('scope = "all"\n', '', "value = 1  # \x1b\n"),
            "comments": ("", "", "value = 1  # fixture comment\n"),
            "swallowed_errors": ("", "", "try:\n    value = 1\nexcept Exception:\n    pass\n"),
            "names": ("", '\n[names]\nbanned = ["tmp"]\nmin_length = 2\n', "tmp = 1\n"),
            "untyped_interior": (
                'boundary = []\nsources = ["json.loads"]\n', "",
                'import json\nvalue = json.loads("{}")\n',
            ),
        }
        for adapter_name, (options, policy_suffix, bad_snippet) in cases.items():
            with self.subTest(adapter=adapter_name):
                policy = (
                    CONFIG.replace('"lint", "tests", "chars"', '"lint", "tests", "target"')
                    + f'\n[checks.target]\nadapter = "{adapter_name}"\ntier = 1\nenforcement = "enforced"\n'
                    + options + policy_suffix
                )
                self.write_config(policy)
                self.add_file("pkg/b.py", "import pkg.a\n" + bad_snippet)
                self.add_file("pkg/unrelated.py", bad_snippet)
                self.commit_all()
                base = self.git("rev-parse", "HEAD").stdout.strip()
                self.add_file("pkg/a.py", "value = 2\n" + bad_snippet)

                full_result, full_doc = self.run_gate("--full", "--diff-base", base)
                pre_result, pre_doc = self.run_gate("--preflight", "--diff-base", base)
                self.assertEqual(full_result.returncode, 1, output(full_result))
                self.assertEqual(pre_result.returncode, 1, output(pre_result))
                preflight = fixture_mapping(pre_doc["preflight"], "preflight")
                affected = set(_strings(preflight["affected_files"]))
                full = self._scoped_findings(self.check_by_id(full_doc, "target"))
                preflight_rows = self._scoped_findings(self.check_by_id(pre_doc, "target"))
                self.assertEqual(
                    {self._finding_path(row) for row in full},
                    {"pkg/a.py", "pkg/b.py", "pkg/unrelated.py"},
                )
                self.assertEqual(
                    preflight_rows, [row for row in full if self._finding_path(row) in affected],
                )
        self.write_config(
            CONFIG.replace('"lint", "tests", "chars"', '"lint", "tests", "chars", "environment"')
            + '\n[checks.environment]\nadapter = "env_surface"\ntier = 1\nenforcement = "enforced"\n'
        )
        self.add_file("pkg/a.py", "value = 1\n")
        self.add_file("pkg/assign.sh", '#!/bin/bash\nFIXTURE_ENV_VAR=local\n')
        self.add_file("pkg/read.sh", '#!/bin/bash\nprintf "%s\\n" "$FIXTURE_ENV_VAR"\n')
        self.verify_base()
        self.add_file("pkg/read.sh", '#!/bin/bash\nprintf "%s\\n" "${FIXTURE_ENV_VAR}"\n')
        full_result, full_doc = self.run_gate("--full", "--diff-base", self.revision)
        pre_result, pre_doc = self.run_gate("--preflight", "--diff-base", self.revision)
        self.assertEqual(full_result.returncode, 0, output(full_result))
        self.assertEqual(pre_result.returncode, 0, output(pre_result))
        self.assertEqual(report_value(pre_doc, "preflight", "checks", "environment"), {
            "part": "whole", "measured": "tree",
        })
        self.assertEqual(scoped_adapters, cases.keys(), "case table must cover every scoped adapter")

    def test_changed_checks_share_the_planned_live_set(self) -> None:
        self.write_config(
            CONFIG.replace('"lint", "tests", "chars"', '"lint", "tests", "chars", "chars-again"')
            + '\n[checks.chars-again]\nadapter = "source_chars"\ntier = 1\n'
            + 'enforcement = "enforced"\nscope = "changed"\nbase = "HEAD"\n'
        )
        self.add_file("pkg/untouched.py", "# " + chr(27) + "\n")
        self.verify_base()
        self.add_file("pkg/a.py", "value = 1  # " + chr(27) + "\n")
        with mock.patch.object(files, "_live_diff_paths", side_effect=[
            ["pkg/a.py"], ["pkg/untouched.py"],
        ]) as live_paths:
            result, document = self.run_gate("--full", "--diff-base", self.revision)
        self.assertEqual(result.returncode, 1, output(result))
        for check_id in ("chars", "chars-again"):
            findings = report_rows(self.check_by_id(document, check_id), "findings")
            self.assertEqual([row["subject"] for row in findings], ["pkg/a.py:U+001B"])
        live_paths.assert_called_once()

    def test_scoped_check_reads_only_affected_files(self) -> None:
        policy = (
            CONFIG.replace('scope = "changed"\nbase = "HEAD"', 'scope = "all"')
            .replace('"lint", "tests", "chars"', '"lint", "tests", "chars", "comments"')
            + '\n[checks.comments]\nadapter = "comments"\ntier = 1\nenforcement = "enforced"\n'
        )
        self.write_config(policy)
        self.add_file("pkg/unrelated.py", "other = 1\n")
        self.verify_base()
        self.add_file("pkg/b.py", "import pkg.a\nvalue = 3\n")
        with (
            mock.patch.object(source_chars, "_scan_file", wraps=source_chars._scan_file) as scan,
            mock.patch.object(
                comments, "_python_findings", wraps=comments._python_findings,
            ) as comment_read,
        ):
            result, document = self.run_gate("--preflight", "--diff-base", self.revision)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(document["decision"], "preflight")
        self.assertEqual([call.args[1] for call in scan.call_args_list], ["pkg/b.py"])
        self.assertEqual([call.args[1] for call in comment_read.call_args_list], ["pkg/b.py"])

    def test_preflight_changed_source_chars_uses_the_net_live_diff(self) -> None:
        original = "import pkg.a  # \x1b\n"
        self.add_file("pkg/b.py", original)
        self.commit_all()
        base = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("pkg/b.py", "import pkg.a\n")
        self.commit_all()
        self.add_file("pkg/b.py", original)
        self.git("add", "--", "pkg/b.py")

        full, full_doc = self.run_gate("--full", "--diff-base", base)
        preflight, preflight_doc = self.run_gate("--preflight", "--diff-base", base)
        self.assertEqual(full.returncode, 0, output(full))
        self.assertEqual(preflight.returncode, 0, output(preflight))
        self.assertEqual(report_value(preflight_doc, "preflight", "affected_files"), ["pkg/b.py"])
        for document in (full_doc, preflight_doc):
            self.assertEqual(report_rows(self.check_by_id(document, "chars"), "findings"), [])

    def test_preflight_scoped_baseline_reports_stale_and_keeps_present_unmeasured(self) -> None:
        self.write_config(CONFIG.replace(
            'scope = "changed"\nbase = "HEAD"', 'scope = "all"\nbaseline = "character-baseline.toml"',
        ))
        self.add_file("pkg/untouched.py", "value = 1\n")
        removed = self.add_file("pkg/removed.py", "value = 1\n")
        entries = [
            {"subject": f"pkg/{name}.py:U+001B", "bound": 1, "reason": "fixture entry"}
            for name in ("missing", "removed", "untouched")
        ]
        self.add_file("character-baseline.toml", baseline_text(
            entries, check="chars", metric_version="source-chars/1",
        ))
        self.commit_all()
        base = self.git("rev-parse", "HEAD").stdout.strip()
        removed.unlink()

        full, full_doc = self.run_gate("--full", "--diff-base", base)
        preflight, preflight_doc = self.run_gate("--preflight", "--diff-base", base)
        self.assertEqual(full.returncode, 1, output(full))
        self.assertEqual(preflight.returncode, 1, output(preflight))
        full_check = self.check_by_id(full_doc, "chars")
        scoped_check = self.check_by_id(preflight_doc, "chars")
        self.assertEqual(
            {row["subject"] for row in report_rows(full_check, "findings")},
            {"pkg/missing.py:U+001B", "pkg/removed.py:U+001B"},
        )
        self.assertEqual(
            {row["subject"] for row in report_rows(scoped_check, "findings")},
            {"pkg/missing.py:U+001B", "pkg/removed.py:U+001B"},
        )
        self.assertIn("pkg/untouched.py:U+001B", _strings(scoped_check["unmeasured_baseline_entries"]))

    def test_stale_baseline_entry_outside_affected_files_is_still_caught(self) -> None:
        self.write_config(CONFIG.replace(
            'scope = "changed"\nbase = "HEAD"', 'scope = "all"\nbaseline = "character-baseline.toml"',
        ))
        self.add_file("character-baseline.toml", baseline_text(
            [{"subject": "pkg/missing.py:U+001B", "bound": 1, "reason": "fixture entry"}],
            check="chars", metric_version="source-chars/1",
        ))
        self.commit_all()
        base = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("pkg/a.py", "value = 2\n")

        full, full_doc = self.run_gate("--full", "--diff-base", base)
        preflight, preflight_doc = self.run_gate("--preflight", "--diff-base", base)
        self.assertEqual(full.returncode, 1, output(full))
        self.assertEqual(full_doc["decision"], "rejected")
        self.assertEqual(preflight.returncode, 1, output(preflight))
        self.assertEqual(preflight_doc["decision"], "rejected")
        for document in (full_doc, preflight_doc):
            findings = report_rows(self.check_by_id(document, "chars"), "findings")
            self.assertEqual([row["subject"] for row in findings], ["pkg/missing.py:U+001B"])
            self.assertEqual(findings[0]["error"], "stale baseline entry")

    def test_test_cost_and_fails_first_share_native_test_discovery(self) -> None:
        from quality_gate import checks as checks_module
        from quality_gate import fails_first, runner

        policy = (
            CONFIG.replace('"lint", "tests", "chars"', '"lint", "tests", "chars", "cost", "fails"')
            .replace('checks = ["tests"]', 'checks = ["tests", "cost", "fails"]')
            + '\n[checks.cost]\nadapter = "test_cost"\ntier = 1\nenforcement = "enforced"\n'
            + 'requires = "tests"\nmax_test_cost_medians = 10\n'
            + 'reasons.max_test_cost_medians = "fixture"\n'
            + '\n[checks.fails]\nadapter = "fails_first"\ntier = 1\nenforcement = "enforced"\n'
            + 'test_classes = ["test"]\n'
        )
        self.write_config(policy)
        self.verify_base()
        self.add_file(
            "tests/test_cases.py",
            (self.repo / "tests/test_cases.py").read_text(encoding="utf-8")
            + "\n    def test_extra(self):\n        self.assertEqual(1, 1)\n",
        )
        config = adapters.load_config(self.repo)
        scope = files.requested_scope(full=True)
        files.resolve_scope(self.repo, scope, None, self.revision)
        original = fails_first._Suite.discover
        calls = 0

        def counting(suite_self: fails_first._Suite, root: Path) -> object:
            nonlocal calls
            calls += 1
            return original(suite_self, root)

        with (
            mock.patch.object(fails_first._Suite, "discover", counting),
            mock.patch.object(runner, "CHECK_POOL", 1),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            checks_module.command_check(
                self.repo,
                config,
                options=checks_module.CheckOptions(scope=scope, json_output=True),
            )
        self.assertEqual(calls, 2)

    def test_scoped_comments_check_catches_finding_through_symlink_alias(self) -> None:
        policy = (
            CONFIG
            + '\n[classes.alias]\ncode = true\ndescription = "Alias sources"\nchecks = ["comments", "tests"]\n'
            + '\n[[rule]]\npattern = "aliases/*.py"\nclass = "alias"\nreason = "Tracked symlink alias"\n'
            + '\n[checks.comments]\nadapter = "comments"\ntier = 1\nenforcement = "enforced"\n'
        )
        self.write_config(policy)
        self.add_file("pkg/real.py", "value = 1\n")
        (self.repo / "aliases").mkdir()
        (self.repo / "aliases/alias.py").symlink_to("../pkg/real.py")
        self.verify_base()
        self.add_file("pkg/real.py", "value = 1  # prohibited comment\n")

        _full_doc, preflight_doc = self._run_rejected_pair()
        self.assertEqual(
            [self._finding_path(row) for row in self._scoped_findings(self.check_by_id(preflight_doc, "comments"))],
            ["aliases/alias.py"],
        )

    def test_changed_unittest_load_tests_hook_widens_the_suite(self) -> None:
        self.add_file(
            "pkg/helper.py",
            "import unittest\n\n"
            "class HelperCase(unittest.TestCase):\n"
            "    expected = 1\n"
            "    def test_dynamic(self):\n"
            "        self.assertEqual(self.expected, 1)\n",
        )
        self.add_file(
            "tests/test_loader.py",
            "from pkg import helper\n\n"
            "def load_tests(loader, tests, pattern):\n"
            "    helper.HelperCase.expected = 1\n"
            "    return loader.loadTestsFromTestCase(helper.HelperCase)\n",
        )
        self.verify_base()
        self.add_file(
            "tests/test_loader.py",
            "from pkg import helper\n\n"
            "def load_tests(loader, tests, pattern):\n"
            "    helper.HelperCase.expected = 2\n"
            "    return loader.loadTestsFromTestCase(helper.HelperCase)\n",
        )
        _full_doc, preflight_doc = self._run_rejected_pair()
        suite_scope = fixture_mapping(report_value(preflight_doc, "preflight", "checks", "tests"), "suite scope")
        self.assertEqual(suite_scope["measured"], "tree")

    def test_custom_suite_output_pattern_is_not_claimed_covered(self) -> None:
        self.write_config(CONFIG.replace(
            "tests_pattern = '^Ran (\\d+) tests? in'",
            "tests_pattern = '^Ran (2) tests? in'",
        ))
        self.add_file(
            "tests/test_cases.py",
            PYTHON_TEST_HEADER
            + "from pkg import a\n\n"
            + "class Example(unittest.TestCase):\n"
            + "    def test_one(self):\n"
            + "        self.assertEqual(a.value, 1)\n"
            + "    def test_two(self):\n"
            + "        self.assertEqual(a.value, 1)\n",
        )
        self.verify_base()
        self.add_file(
            "tests/test_cases.py",
            PYTHON_TEST_HEADER
            + "from pkg import a\n\n"
            + "class Example(unittest.TestCase):\n"
            + "    def test_one(self):\n"
            + "        self.assertEqual(a.value, 1)\n",
        )
        full, full_doc = self.run_gate("--full", "--diff-base", self.revision)
        preflight, preflight_doc = self.run_gate("--preflight", "--diff-base", self.revision)
        self.assertEqual(full.returncode, 1, output(full))
        self.assertEqual(full_doc["decision"], "rejected")
        not_covered = {
            row["id"]: row["reason"]
            for row in report_rows(preflight_doc, "preflight", "not_covered")
        }
        self.assertIn("tests", not_covered)
        self.assertIn("pattern", str(not_covered["tests"]))


class TrustedPreflightTests(support_trust.TrustCase):
    def test_trusted_preflight_validates_the_test_map_against_the_effective_policy(self) -> None:
        trusted = self.directory_revision()
        base = self.git("rev-parse", "HEAD").stdout.strip()
        trusted_digest = hashlib.sha256((Path(trusted) / "quality-gate.toml").read_bytes()).hexdigest()
        self.write_config(self.config_path.read_text(encoding="utf-8") + "\n# candidate policy edit\n")
        candidate_digest = hashlib.sha256(self.config_path.read_bytes()).hexdigest()
        self.assertNotEqual(candidate_digest, trusted_digest)

        path = self.base / "trusted-test-map.json"
        arguments = ("--preflight", "--diff-base", base, "--test-map", str(path))
        path.write_text(
            json.dumps({"commit": base, "policy_sha256": candidate_digest, "tests": {}}),
            encoding="utf-8",
        )
        rejected, rejected_doc = self.trust_json(trusted, *arguments)
        self.assertEqual(rejected.returncode, 2, output(rejected))
        self.assertEqual(rejected_doc["decision"], "error")
        self.assertIn("policy_sha256", str(rejected_doc.get("error")))

        path.write_text(
            json.dumps({"commit": base, "policy_sha256": trusted_digest, "tests": {}}),
            encoding="utf-8",
        )
        result, document = self.trust_json(trusted, *arguments)
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "blocked")
        self.assertEqual(document["policy_sha256"], trusted_digest)
        self.assertEqual(report_value(document, "preflight", "test_ownership"), "static_and_map")

    def test_trusted_preflight_uses_the_trusted_policy_when_the_candidate_weakens_it(self) -> None:
        config = BASE_CONFIG.replace(
            'checks = ["smoke"]', 'checks = ["smoke", "chars"]'
        ) + (
            '\n[checks.chars]\n'
            'adapter = "source_chars"\n'
            'tier = 1\n'
            'enforcement = "enforced"\n'
            'scope = "all"\n'
        )
        self.write_config(config)
        revision = self.directory_revision()
        base_sha = self.git("rev-parse", "HEAD").stdout.strip()
        trusted_sha = hashlib.sha256(
            (Path(revision) / "quality-gate.toml").read_bytes()
        ).hexdigest()
        self.add_file("a.py", "value = 1  # " + chr(27) + "\n")
        weakened = config.replace(
            '[checks.chars]\nadapter = "source_chars"\ntier = 1\nenforcement = "enforced"',
            '[checks.chars]\nadapter = "source_chars"\ntier = 1\nenforcement = "advisory"',
        )
        self.write_config(weakened)

        untrusted, untrusted_doc = self.run_json("--preflight", "--diff-base", base_sha)
        self.assertEqual(untrusted.returncode, 0, output(untrusted))
        self.assertEqual(untrusted_doc["decision"], "preflight")
        self.assertEqual(self.check_by_id(untrusted_doc, "chars")["enforcement"], "advisory")

        result, document = self.trust_json(revision, "--preflight", "--diff-base", base_sha)
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["schema"], 4)
        self.assertEqual(document["scope"], "preflight")
        self.assertEqual(document["decision"], "blocked")
        self.assertEqual(document["policy_sha256"], trusted_sha)
        self.assertEqual(self.protected(document, "quality-gate.toml")["status"], "blocked")
        chars_row = self.check_by_id(document, "chars")
        self.assertEqual(chars_row["enforcement"], "enforced")
        self.assertEqual(chars_row["outcome"], "fail")
        self.assertFalse(chars_row["satisfied"])
        not_covered = report_rows(document, "preflight", "not_covered")
        self.assertEqual([row["id"] for row in not_covered], ["smoke"])


class PreflightAdapterTests(unittest.TestCase):
    def test_every_adapter_declares_its_preflight_part(self) -> None:
        from quality_gate import adapter_core

        self.assertTrue(adapters.ADAPTERS)
        for name, descriptor in adapters.ADAPTERS.items():
            with self.subTest(adapter=name):
                self.assertIn(descriptor.preflight, adapter_core.PreflightPart)
                requires_suite = (
                    descriptor.requires_tests
                    or descriptor.requires_adapter is not None
                )
                if requires_suite:
                    self.assertEqual(descriptor.preflight, "not_covered")
        invalid = dataclasses.replace(FLOOR_STUB, name="bad-preflight-fixture")
        object.__setattr__(invalid, "preflight", "invalid")
        with mock.patch.dict(adapters.ADAPTERS):
            with self.assertRaisesRegex(ValueError, "preflight"):
                adapters._register_adapter(invalid)


class TestMapReaderTests(support.FixtureCase):
    """Verify the map reader at the preflight's input boundary."""

    def assert_stamp_rejected(self, *, stale: str) -> None:
        from quality_gate.policy import UsageError
        from quality_gate.test_map import read_test_map

        path, actual_commit, actual_digest = support_gate_delta.write_stamped_test_map(self)
        commit = "another-commit" if stale == "commit" else actual_commit
        digest = "another-digest" if stale == "policy_sha256" else actual_digest
        with self.assertRaises(UsageError) as raised:
            read_test_map(path, commit=commit, policy_sha256=digest)
        actual = actual_commit if stale == "commit" else actual_digest
        expected = commit if stale == "commit" else digest
        message = f"--test-map {path}: {stale}: expected {expected!r}, got {actual!r}"
        self.assertIn(message, str(raised.exception))

    def test_stale_test_map_is_an_error_naming_the_path(self) -> None:
        self.assert_stamp_rejected(stale="commit")

    def test_map_with_another_policy_digest_is_an_error(self) -> None:
        self.assert_stamp_rejected(stale="policy_sha256")

    def test_reader_preserves_function_records(self) -> None:
        from quality_gate.test_map import TestMap, read_test_map

        path, commit, digest = support_gate_delta.write_stamped_test_map(self)
        self.assertEqual(read_test_map(path, commit=commit, policy_sha256=digest), TestMap(
            tests={"tests/test_item.py::test_read": {"a.py": ["Item.read", "read"]}},
            inputs=None,
            suite_inputs=None,
        ))
        recorded: dict[str, dict[str, str | None] | None] = {
            "tests/test_item.py::test_read": {"data.txt": "0" * 64, "missing.txt": None},
            "tests/test_item.py::test_child": None,
        }
        suite_recorded: dict[str, str | None] = {"runtime.txt": "1" * 64}
        path_with_inputs = support_gate_delta.write_synthetic_test_map(
            self,
            commit=commit,
            tests={"tests/test_item.py::test_read": {"a.py": ["Item.read", "read"]}},
            inputs=recorded,
            suite_inputs=suite_recorded,
            name="test-map-inputs.json",
        )
        self.assertEqual(read_test_map(path_with_inputs, commit=commit, policy_sha256=digest), TestMap(
            tests={"tests/test_item.py::test_read": {"a.py": ["Item.read", "read"]}},
            inputs=recorded,
            suite_inputs=suite_recorded,
        ))

    def test_reader_rejects_flat_file_list(self) -> None:
        from quality_gate.policy import UsageError
        from quality_gate.test_map import read_test_map

        path, commit, digest = support_gate_delta.write_stamped_test_map(self)
        path.write_text(json.dumps({
            "commit": commit,
            "policy_sha256": digest,
            "tests": {"tests/test_item.py::test_read": ["a.py"]},
        }), encoding="utf-8")
        with self.assertRaises(UsageError) as raised:
            read_test_map(path, commit=commit, policy_sha256=digest)
        self.assertIn(str(path), str(raised.exception))

    def test_reader_rejects_invalid_input_paths_and_digests(self) -> None:
        from quality_gate.policy import UsageError
        from quality_gate.test_map import read_test_map

        path, commit, digest = support_gate_delta.write_stamped_test_map(self)
        cases = (
            ("absolute", {"/abs/data.txt": "0" * 64}, "expected a repository-relative path"),
            ("parent", {"../escape.txt": "0" * 64}, "expected a repository-relative path"),
            ("uppercase", {"data.txt": "A" * 64}, "expected a lowercase SHA-256 hex digest or null"),
            ("short", {"data.txt": "0" * 16}, "expected a lowercase SHA-256 hex digest or null"),
        )
        for label, bad_inputs, expected in cases:
            with self.subTest(case=label):
                path.write_text(json.dumps({
                    "commit": commit,
                    "policy_sha256": digest,
                    "tests": {},
                    "inputs": {"tests/test_item.py::test_read": bad_inputs},
                    "suite_inputs": {},
                }), encoding="utf-8")
                with self.assertRaises(UsageError) as raised:
                    read_test_map(path, commit=commit, policy_sha256=digest)
                self.assertIn(expected, str(raised.exception))

    def test_load_parts_rejects_missing_inputs_and_duplicate_input_owner(self) -> None:
        from quality_gate.test_map import load_test_map_parts

        parts_path = self.base / "parts.json"
        parts_path.write_text(json.dumps([{"tests": {}}]), encoding="utf-8")
        with self.assertRaises(ValueError) as missing_raised:
            load_test_map_parts(parts_path)
        self.assertIn("expected fields ['inputs', 'suite_inputs', 'tests']", str(missing_raised.exception))

        parts_path.write_text(json.dumps([
            {"tests": {}, "inputs": {"tests/test_a.py::test_one": {}}, "suite_inputs": {}},
            {"tests": {}, "inputs": {"tests/test_a.py::test_one": {}}, "suite_inputs": {}},
        ]), encoding="utf-8")
        with self.assertRaises(ValueError) as dup_raised:
            load_test_map_parts(parts_path)
        self.assertIn("duplicate test ID 'tests/test_a.py::test_one'", str(dup_raised.exception))


class PreflightPytestTests(support.FixtureCase):
    pytest_python: Path

    @classmethod
    def setUpClass(cls) -> None:
        """Provision one pinned pytest interpreter for the class."""
        super().setUpClass()
        root = Path(cls.enterClassContext(tempfile.TemporaryDirectory(prefix="qg-pytest-venv-")))
        cls.pytest_python = create_pytest_venv(root / "venv")

    def setUp(self) -> None:
        super().setUp()
        self.default_tool_env()

    def python_prefix(self) -> list[str]:
        prefix = super().python_prefix()
        return [str(self.pytest_python), *prefix[1:]]

    def run_pytest_json(self, *args: str) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        result = self.run_qg_process("check", "--json", *args)
        return result, self.parse_json(result)

    def test_preflight_runs_only_the_owning_pytest_nodes(self) -> None:
        """Static file ownership and mapped node ownership run together."""
        self.write_config(pytest_config(run=PYTEST_RUN))
        self.add_file("a.py", "value = 1\n")
        self.add_file(
            "tests/test_owner.py",
            "from a import value\n\ndef test_static():\n    assert value == 2\n",
        )
        self.add_file(
            "tests/test_indirect.py",
            "def test_mapped():\n    assert True\n\n"
            "def test_unowned():\n    raise AssertionError('unowned node must not run')\n",
        )
        self.commit_all()
        revision = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("a.py", "value = 2\n")
        args = ("--preflight", "--diff-base", revision)
        result, document = self.run_pytest_json(*args)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(
            report_rows(document, "preflight", "not_covered"),
            [{"id": "tests", "reason": "per-test inputs not recorded"}],
        )

        path = self.base / "test-map.json"
        digest = hashlib.sha256((self.repo / "quality-gate.toml").read_bytes()).hexdigest()
        path.write_text(json.dumps({
            "commit": revision,
            "policy_sha256": digest,
            "tests": {"tests/test_indirect.py::test_mapped": {"a.py": ["value"]}},
        }), encoding="utf-8")
        pre_change, pre_change_doc = self.run_pytest_json(*args, "--test-map", str(path))
        self.assertEqual(pre_change.returncode, 0, output(pre_change))
        self.assertEqual(
            report_rows(pre_change_doc, "preflight", "not_covered"),
            [{"id": "tests", "reason": "per-test inputs not recorded"}],
        )

        path = support_gate_delta.write_synthetic_test_map(
            self,
            commit=revision,
            tests={"tests/test_indirect.py::test_mapped": {"a.py": ["value"]}},
            inputs={
                "tests/test_owner.py::test_static": {},
                "tests/test_indirect.py::test_mapped": {},
                "tests/test_indirect.py::test_unowned": {},
            },
        )
        result, document = self.run_pytest_json(*args, "--test-map", str(path))
        self.assertEqual(result.returncode, 0, output(result))
        check = self.check_by_id(document, "tests")
        self.assertEqual(check["tests_unowned"], 1)
        self.assertEqual({row["id"] for row in report_rows(check, "test_results")},
                         {"tests/test_owner.py::test_static", "tests/test_indirect.py::test_mapped"})
        self.assertEqual(report_value(document, "preflight", "test_ownership"), "static_and_map")

        targeted = self.run_qg_process("check", "--test-map", str(path))
        self.assertEqual(targeted.returncode, 2, output(targeted))
        self.assertIn("--test-map: requires --full or --preflight", output(targeted))

    def test_preflight_selects_only_tests_mapped_by_the_real_writer_and_static_owners(self) -> None:
        """A map from --full --test-map selects its caller and static owners, omitting unlisted tests."""
        self.write_config(pytest_config(run=PYTEST_RUN))
        self.add_file("a.py", "def target():\n    return 1\n")
        self.add_file(
            "tests/conftest.py",
            "import pytest\nfrom a import target\n\n"
            '@pytest.fixture(name="runner")\ndef _provide():\n    return target\n',
        )
        self.add_file(
            "tests/test_mapped.py",
            "def test_uses_target(runner):\n    assert runner() == 1\n\n"
            "def test_unlisted():\n    assert True\n",
        )
        self.add_file(
            "tests/test_static.py",
            "from a import target\n\ndef test_static():\n    assert target() == 1\n",
        )
        self.commit_all()
        revision = self.git("rev-parse", "HEAD").stdout.strip()
        path = self.base / "written-map.json"
        written = self.run_qg_process("check", "--full", "--test-map", str(path))
        self.assertEqual(written.returncode, 0, output(written))
        payload = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(
            report_value(payload, "tests", "tests/test_mapped.py::test_uses_target", "a.py"),
            ["target"],
        )
        self.assertNotIn(
            "a.py",
            fixture_mapping(report_value(payload, "tests", "tests/test_mapped.py::test_unlisted"), "unlisted"),
        )

        self.add_file("a.py", "def target():\n    return 2\n")
        result, document = self.run_pytest_json("--preflight", "--diff-base", revision, "--test-map", str(path))
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "rejected")
        check = self.check_by_id(document, "tests")
        self.assertEqual(check["tests_unowned"], 1)
        self.assertEqual(
            {row["id"] for row in report_rows(check, "test_results")},
            {"tests/test_mapped.py::test_uses_target", "tests/test_static.py::test_static"},
        )
        self.assertEqual(
            _strings(report_value(document, "preflight", "affected", "owning_tests")),
            ["tests/test_static.py"],
        )
        self.assertEqual(report_value(document, "preflight", "test_ownership"), "static_and_map")

    def test_import_ownership_gap_widens_the_suite_even_with_a_test_map(self) -> None:
        """Changing an implicit collection file widens the suite while keeping static checks scoped."""
        config = pytest_config(run=PYTEST_RUN) + (
            '\n[checks.chars]\n'
            'adapter = "source_chars"\n'
            'tier = 1\n'
            'enforcement = "enforced"\n'
            'scope = "all"\n'
        )
        config = config.replace('checks = ["tests"]', 'checks = ["tests", "chars"]')
        self.write_config(config)
        self.add_file("a.py", "def target():\n    return 1\n")
        self.add_file(
            "tests/conftest.py",
            "import pytest\n\n@pytest.fixture\ndef factor():\n    return 1\n",
        )
        self.add_file(
            "tests/test_gap.py",
            "def test_uses_fixture(factor):\n    assert factor == 1\n",
        )
        self.commit_all()
        revision = self.git("rev-parse", "HEAD").stdout.strip()
        path = self.base / "gap-map.json"
        written = self.run_qg_process("check", "--full", "--test-map", str(path))
        self.assertEqual(written.returncode, 0, output(written))

        self.add_file(
            "tests/conftest.py",
            "import pytest\n\n@pytest.fixture\ndef factor():\n    return 2\n",
        )
        result, document = self.run_pytest_json("--preflight", "--diff-base", revision, "--test-map", str(path))
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "rejected")
        suite_scope = fixture_mapping(report_value(document, "preflight", "checks", "tests"), "suite scope")
        self.assertEqual(suite_scope["measured"], "tree")
        self.assertIn("tests/conftest.py", str(suite_scope["reason"]))
        chars_scope = fixture_mapping(report_value(document, "preflight", "checks", "chars"), "chars scope")
        self.assertEqual(chars_scope["measured"], "affected")

    def test_changed_pytest_plugin_widens_the_suite_with_and_without_map(self) -> None:
        """Changing a configured pytest -p plugin widens the suite with and without a test map."""
        self.write_config(pytest_config(run=PYTEST_RUN.replace('"tests"]', '"-p", "a", "tests"]')))
        self.add_file(
            "a.py",
            "import pytest\n\n@pytest.fixture(autouse=True)\ndef guard():\n    return None\n",
        )
        self.add_file("tests/test_plain.py", "def test_plain():\n    assert True\n")
        self.commit_all()
        revision = self.git("rev-parse", "HEAD").stdout.strip()
        path = self.base / "plugin-map.json"
        written = self.run_qg_process("check", "--full", "--test-map", str(path))
        self.assertEqual(written.returncode, 0, output(written))

        self.add_file(
            "a.py",
            "import pytest\n\n@pytest.fixture(autouse=True)\ndef guard():\n    raise RuntimeError('plugin broke')\n",
        )
        for extra in ((), ("--test-map", str(path))):
            with self.subTest(extra=extra):
                result, document = self.run_pytest_json("--preflight", "--diff-base", revision, *extra)
                self.assertEqual(result.returncode, 1, output(result))
                self.assertEqual(document["decision"], "rejected")
                suite_scope = fixture_mapping(
                    report_value(document, "preflight", "checks", "tests"), "suite scope",
                )
                self.assertEqual(suite_scope["measured"], "tree")

    def _assert_runtime_input_rejected(self, revision: str, map_path: Path, node_id: str) -> None:
        result, document = self.run_pytest_json("--preflight", "--diff-base", revision, "--test-map", str(map_path))
        _assert_single_test_rejected(self, result, document, (node_id, "failed"))

    def test_changed_gitignored_runtime_input_with_unrelated_diff_runs_and_fails_the_test(self) -> None:
        """Changing a gitignored file read by an untouched test runs that test even with an unrelated diff."""
        revision = support_gate_delta.setup_ignored_runtime_input_repo(
            self, config=pytest_config(run=PYTEST_RUN),
        )
        path = self.base / "runtime-map.json"
        written = self.run_qg_process("check", "--full", "--test-map", str(path))
        self.assertEqual(written.returncode, 0, output(written))
        self.add_file("runtime.txt", "changed\n")
        self.add_file("a.py", "value = 2\n")
        self._assert_runtime_input_rejected(revision, path, "tests/test_runtime.py::test_reads_ignored_input")
        payload = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(
            report_value(payload, "inputs", "tests/test_runtime.py::test_reads_ignored_input", "runtime.txt"),
            hashlib.sha256(b"ok\n").hexdigest(),
        )

    def test_missing_recorded_input_always_selects_the_test(self) -> None:
        """An input missing at record time is recorded as null and always selected in preflight."""
        self.write_config(pytest_config(run=PYTEST_RUN))
        self.add_file(".gitignore", "__pycache__/\nabsent.txt\n")
        self.add_file("a.py", "value = 1\n")
        self.add_file(
            "tests/test_missing.py",
            "from pathlib import Path\n\n"
            "def test_checks_absent_file():\n"
            "    try:\n"
            "        content = Path('absent.txt').read_text(encoding='utf-8')\n"
            "    except FileNotFoundError:\n"
            "        content = None\n"
            "    assert content is None\n",
        )
        self.commit_all()
        revision = self.git("rev-parse", "HEAD").stdout.strip()
        path = self.base / "missing-map.json"
        written = self.run_qg_process("check", "--full", "--test-map", str(path))
        self.assertEqual(written.returncode, 0, output(written))
        self.add_file("absent.txt", "created later\n")
        self.add_file("a.py", "value = 2\n")
        self._assert_runtime_input_rejected(revision, path, "tests/test_missing.py::test_checks_absent_file")
        payload = json.loads(path.read_text(encoding="utf-8"))
        self.assertIsNone(
            report_value(payload, "inputs", "tests/test_missing.py::test_checks_absent_file", "absent.txt"),
        )

    def _record_runtime_probe(self, ignored: str, files: dict[str, str]) -> tuple[str, Path]:
        revision = support_gate_delta.setup_runtime_probe_repo(
            self,
            config=pytest_config(run=PYTEST_RUN),
            ignored=ignored,
            files=files,
        )
        map_path = self.base / "probe-map.json"
        written = self.run_qg_process("check", "--full", "--test-map", str(map_path))
        self.assertEqual(written.returncode, 0, output(written))
        return revision, map_path

    def _assert_runtime_probe_rejected(
        self, revision: str, map_path: Path, expected_failed_node: str,
    ) -> None:
        self.add_file("a.py", "value = 2\n")
        result, document = self.run_pytest_json("--preflight", "--diff-base", revision, "--test-map", str(map_path))
        tests_check = self.check_by_id(document, "tests")
        failed = [
            row["id"]
            for row in report_rows(tests_check, "test_results")
            if row["outcome"] == "failed"
        ]
        self.assertEqual((document["decision"], failed), ("rejected", [expected_failed_node]), output(result))
        self.assertEqual(result.returncode, 1, output(result))
        self.assertNotIn("tests", [row["id"] for row in report_rows(document, "preflight", "not_covered")])

    def test_p1_collection_time_runtime_input_widens_and_rejects(self) -> None:
        """A file read while importing a test module is recorded as a suite-level input."""
        revision, path = self._record_runtime_probe(
            "runtime.txt\n",
            {
                "runtime.txt": "ok\n",
                "tests/test_collect.py": (
                    "from pathlib import Path\n\n"
                    "EXPECTED = Path('runtime.txt').read_text(encoding='utf-8')\n\n"
                    "def test_value():\n    assert EXPECTED == 'ok\\n'\n"
                ),
            },
        )
        self.add_file("runtime.txt", "changed\n")
        self._assert_runtime_probe_rejected(revision, path, "tests/test_collect.py::test_value")

    def test_p2_session_fixture_runtime_input_widens_and_rejects_second_test(self) -> None:
        """A read during a wider-than-function fixture setup becomes a suite-level input."""
        revision, path = self._record_runtime_probe(
            "runtime.txt\n",
            {
                "runtime.txt": "ok\n",
                "tests/conftest.py": (
                    "import pytest\nfrom pathlib import Path\n\n"
                    "@pytest.fixture(scope='session')\n"
                    "def data():\n    return Path('runtime.txt').read_text(encoding='utf-8')\n"
                ),
                "tests/test_a.py": "def test_a(data):\n    assert data\n",
                "tests/test_b.py": "def test_b(data):\n    assert data == 'ok\\n'\n",
            },
        )
        self.add_file("runtime.txt", "changed\n")
        self._assert_runtime_probe_rejected(revision, path, "tests/test_b.py::test_b")

    def test_p3_subprocess_child_runtime_input_always_selects_and_rejects(self) -> None:
        """Spawning a child process marks that test's inputs incomplete so preflight always selects it."""
        revision, path = self._record_runtime_probe(
            "runtime.txt\n",
            {
                "runtime.txt": "ok\n",
                "tests/test_child.py": (
                    "import subprocess, sys\n\n"
                    "def test_child():\n"
                    "    out = subprocess.run([sys.executable, '-c', \"print(open('runtime.txt').read(), end='')\"],\n"
                    "                         capture_output=True, text=True, check=True).stdout\n"
                    "    assert out == 'ok\\n'\n"
                ),
            },
        )
        self.add_file("runtime.txt", "changed\n")
        self._assert_runtime_probe_rejected(revision, path, "tests/test_child.py::test_child")

    def test_p4b_directory_listing_runtime_input_always_selects_and_rejects(self) -> None:
        """Listing a repository directory marks that test's inputs incomplete so preflight always selects it."""
        revision, path = self._record_runtime_probe(
            "cases/\n",
            {
                "cases/one.txt": "ok\n",
                "tests/test_cases.py": (
                    "from pathlib import Path\n\n"
                    "def test_cases():\n"
                    "    for case in sorted(Path('cases').iterdir()):\n"
                    "        assert case.read_text(encoding='utf-8') == 'ok\\n', case\n"
                ),
            },
        )
        self.add_file("cases/two.txt", "bad\n")
        self._assert_runtime_probe_rejected(revision, path, "tests/test_cases.py::test_cases")

    def test_p5_sqlite_connect_runtime_input_always_selects_and_rejects(self) -> None:
        """Opening a SQLite database marks that test's inputs incomplete so preflight always selects it."""
        support_gate_delta.write_sqlite_value(self.repo / "data.db", 1)
        revision, path = self._record_runtime_probe(
            "data.db\n",
            {
                "tests/test_db.py": (
                    "import sqlite3\n\n"
                    "def test_db():\n"
                    "    connection = sqlite3.connect('data.db')\n"
                    "    try:\n"
                    "        assert connection.execute('select v from t').fetchone()[0] == 1\n"
                    "    finally:\n"
                    "        connection.close()\n"
                ),
            },
        )
        support_gate_delta.write_sqlite_value(self.repo / "data.db", 2)
        self._assert_runtime_probe_rejected(revision, path, "tests/test_db.py::test_db")

    def test_p6_retargeted_ignored_symlink_selects_and_rejects(self) -> None:
        """Retargeting an ignored symlink inside the repository changes its recorded lexical input."""
        (self.repo / "v1.txt").write_text("ok\n", encoding="utf-8")
        (self.repo / "v2.txt").write_text("bad\n", encoding="utf-8")
        (self.repo / "current.txt").symlink_to("v1.txt")
        revision, path = self._record_runtime_probe(
            "current.txt\nv1.txt\nv2.txt\n",
            {
                "tests/test_link.py": (
                    "from pathlib import Path\n\n"
                    "def test_link():\n"
                    "    assert Path('current.txt').read_text(encoding='utf-8') == 'ok\\n'\n"
                ),
            },
        )
        (self.repo / "current.txt").unlink()
        (self.repo / "current.txt").symlink_to("v2.txt")
        self._assert_runtime_probe_rejected(revision, path, "tests/test_link.py::test_link")

    def test_p8_ignored_symlink_outside_repo_selects_and_rejects(self) -> None:
        """A repository symlink pointing outside the repository is recorded by its link path."""
        outside = self.base / "outside-data"
        outside.mkdir()
        (outside / "x.txt").write_text("ok\n", encoding="utf-8")
        (self.repo / "data").symlink_to(outside)
        revision, path = self._record_runtime_probe(
            "data\n",
            {
                "tests/test_outside.py": (
                    "from pathlib import Path\n\n"
                    "def test_outside():\n"
                    "    assert Path('data/x.txt').read_text(encoding='utf-8') == 'ok\\n'\n"
                ),
            },
        )
        (outside / "x.txt").write_text("changed\n", encoding="utf-8")
        self._assert_runtime_probe_rejected(revision, path, "tests/test_outside.py::test_outside")

    def test_preflight_marks_suite_not_covered_when_map_omits_a_discovered_node(self) -> None:
        """A map that omits an unselected discovered node leaves the suite not_covered."""
        self.write_config(pytest_config(run=PYTEST_RUN))
        self.add_file("a.py", "value = 1\n")
        self.add_file(
            "tests/test_owner.py",
            "from a import value\n\ndef test_static():\n    assert value == 2\n",
        )
        self.add_file("tests/test_other.py", "def test_omitted():\n    assert True\n")
        self.commit_all()
        revision = self.git("rev-parse", "HEAD").stdout.strip()
        path = support_gate_delta.write_synthetic_test_map(
            self,
            commit=revision,
            inputs={"tests/test_owner.py::test_static": {}},
        )
        self.add_file("a.py", "value = 2\n")
        result, document = self.run_pytest_json("--preflight", "--diff-base", revision, "--test-map", str(path))
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(
            report_rows(document, "preflight", "not_covered"),
            [{"id": "tests", "reason": "per-test inputs not recorded"}],
        )


EXPECTED_CASES = {
    "coverage-loss-on-untouched-code": ((), ("crap",), ""),
    "new-clone-with-untouched-peer": (("clones",), (), ""),
    "last-caller-deletion": (("shape",), (), ""),
    "new-cycle-through-untouched-nodes": (("graph",), (), ""),
    "runtime-data-reads": (("tests",), ("lint",), "empty diff"),
    "ratchet-expiry": (("chars",), (), "expired baseline"),
    "policy-change": ((), ("lint",), "quality-gate.toml"),
    "newly-resolved-import": (("graph",), (), ""),
    "deletion-of-a-rules-last-match": (("inventory",), (), ""),
    "dependency-sensitive-lint": (("lint",), (), ""),
}

class PreflightDeltaTests(support_gate_delta.GateDeltaFixture):
    def compare_rejected_candidate(
        self, case: str, targeted_result: _CheckRun | None = None, *,
        run: Callable[..., _CheckRun] | None = None,
    ) -> dict[str, object]:
        run_gate = run or self.run_gate
        if targeted_result is None and EXPECTED_CASES[case][1]:
            targeted_result = run_gate("--base", self.revision, "--diff-base", self.revision)
        full_result, full = run_gate("--full", "--diff-base", self.revision)
        self.assertEqual(full_result.returncode, 1, output(full_result))
        result, scoped = run_gate("--preflight", "--diff-base", self.revision)
        self.assert_preflight_answer(case, result, scoped, full)
        if targeted_result is None:
            return scoped
        target, targeted = targeted_result
        self.assertEqual(target.returncode, 1, output(target))
        return targeted

    def assert_preflight_answer(
        self, case: str, result: subprocess.CompletedProcess[str],
        scoped: dict[str, object], full: dict[str, object],
    ) -> None:
        caught, omitted, reason = EXPECTED_CASES[case]
        self.assertTrue(caught or omitted or reason, f"{case}: missing preflight answer")
        self.assertEqual(scoped.get("scope"), "preflight", output(result))
        if reason == "empty diff":
            self.assertEqual(scoped["changed_paths"], [])
        uncovered = {row["id"]: row["reason"] for row in report_rows(scoped, "preflight", "not_covered")}
        full_failing = {
            str(row["id"])
            for row in report_rows(full, "checks")
            if not row["satisfied"]
        }
        scoped_by_id = {str(row["id"]): row for row in report_rows(scoped, "checks")}
        for check in sorted(full_failing):
            if check in uncovered:
                self.assertTrue(uncovered[check], f"{case}: {check}: empty omission reason")
                continue
            self.assertIn(check, scoped_by_id, f"{case}: {check}: missing from preflight and not_covered")
            before = self.check_by_id(full, check)
            current = scoped_by_id[check]
            self.assertFalse(current["satisfied"], f"{case}: {check}: full failed but preflight satisfied")
            self.assertEqual(current["outcome"], before["outcome"])
            before_blocking = [row["subject"] for row in report_rows(before, "findings") if row["blocking"]]
            current_blocking = [row["subject"] for row in report_rows(current, "findings") if row["blocking"]]
            self.assertEqual(current_blocking, before_blocking)
            if not before_blocking:
                self.assertTrue(current.get("reason"), f"{case}: {check}: missing check-level failure reason")
        for check in omitted:
            self.assertFalse(self.check_by_id(full, check)["satisfied"])
            self.assertTrue(uncovered.get(check))
        if reason:
            self.assertIs(report_value(scoped, "preflight", "widened"), expr2=True)
            self.assertIn(reason, report_text(scoped, "preflight", "widened_reason"))
        self.assertEqual(scoped["decision"], "rejected" if caught else "preflight", output(result))
        for check in caught:
            self.assertIn(check, full_failing)
            self.assertNotIn(check, uncovered)

    def test_every_gate_delta_case_is_caught_named_not_covered_widened_or_refused(self) -> None:
        prefix = "owner_case_"
        cases = {name.removeprefix(prefix).replace("_", "-") for name in dir(self) if name.startswith(prefix)}
        self.assertEqual(cases, support_gate_delta.EXPECTED_CASES)
        consumer_cases = cases - {"tool-change", "gate-change"}
        self.assertSetEqual(set(EXPECTED_CASES), consumer_cases)
        self._run_delta_cases(widened=False)

    def test_widened_gate_delta_cases_report_the_reason(self) -> None:
        self._run_delta_cases(widened=True)

    def _run_delta_cases(self, *, widened: bool) -> None:
        for case, (_, _, reason) in EXPECTED_CASES.items():
            if bool(reason) != widened:
                continue
            with self.subTest(case=case):
                method = "owner_case_" + case.replace("-", "_")
                fixture = PreflightDeltaTests()
                try:
                    fixture.setUp()
                    getattr(fixture, method)()
                finally:
                    fixture.doCleanups()

    def test_runtime_data_reads_with_nonempty_diff_without_map_marks_suite_not_covered(self) -> None:
        self.add_file(".gitignore", "__pycache__/\nstate.txt\n")
        self.add_file("state.txt", "ok")
        self.write_case("from pathlib import Path", "self.assertEqual(Path('state.txt').read_text(), 'ok')")
        self.add_file("pkg/unrelated.py", "value = 1\n")
        self.verify_base()
        self.add_file("state.txt", "bad")
        self.add_file("pkg/unrelated.py", "value = 2\n")
        full_result, full_doc = self.run_gate("--full", "--diff-base", self.revision)
        self.assertEqual(full_result.returncode, 1, output(full_result))
        self.assertFalse(self.check_by_id(full_doc, "tests")["satisfied"])
        preflight_result, preflight_doc = self.run_gate("--preflight", "--diff-base", self.revision)
        self.assertEqual(preflight_result.returncode, 0, output(preflight_result))
        uncovered = {
            row["id"]: row["reason"]
            for row in report_rows(preflight_doc, "preflight", "not_covered")
        }
        self.assertEqual(uncovered.get("tests"), "per-test inputs not recorded")

    def test_planner_widens_after_baseline_expiry_even_with_changed_paths(self) -> None:
        self.seed_expiring_ratchet_entry()
        self.commit_all()
        self.add_file("pkg/a.py", "value = 1\n# Unrelated source change.\n")
        config = policy.load_config(self.repo, adapters=adapters.ADAPTERS)
        inventory, classes, violations = files.validate_inventory(self.repo, config)
        self.assertEqual(violations, [])
        inputs = PlanInputs(
            root=self.repo, config=config, inventory_files=inventory, classes=classes,
            drivers=adapters.language_drivers(), baselines=gate_result.baseline_entries(config),
        )
        for day, widened in ((2, False), (3, True)):
            with self.subTest(day=day):
                token = ratchet.RUN_DATE.set(datetime.date(2030, 1, day))
                try:
                    scope = plan_preflight(inputs, ["pkg/a.py"])
                finally:
                    ratchet.RUN_DATE.reset(token)
                self.assertNotIn("pkg/b.py", scope.affected_files())
                self.assertIs(scope.widened, expr2=widened)
                if widened:
                    self.assertEqual(scope.widened_reason, "chars: expired baseline outside affected files")

    def test_expired_baseline_still_widens_when_uncovered_check_baseline_is_invalid(self) -> None:
        self.seed_expiring_ratchet_entry()
        chars_baseline = self.repo / "character-baseline.toml"
        chars_baseline.write_text(
            chars_baseline.read_text(encoding="utf-8").replace("2030-01-02", "2000-01-01"),
            encoding="utf-8",
        )
        policy_text = (
            self.config_path.read_text(encoding="utf-8")
            .replace('"lint", "tests", "chars"', '"lint", "tests", "chars", "crap"')
            + CRAP
            + 'baseline = "crap-baseline.toml"\n'
        )
        self.write_config(policy_text)
        self.add_file("crap-baseline.toml", "not valid toml = [\n")
        self.commit_all()
        base = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("pkg/a.py", "value = 2\n")

        result, document = self.run_gate("--preflight", "--diff-base", base)
        self.assertEqual(result.returncode, 1, output(result))
        preflight = fixture_mapping(document["preflight"], "preflight")
        self.assertTrue(preflight["widened"])
        self.assertIn("chars", str(preflight["widened_reason"]))
        chars_findings = report_rows(self.check_by_id(document, "chars"), "findings")
        self.assertEqual([row["subject"] for row in chars_findings], ["pkg/b.py:U+001B"])

    def test_runtime_data_reads_with_nonempty_diff_and_map_catches_session_fixture_read(self) -> None:
        """With --test-map and a nonempty diff, a changed session-fixture input widens and rejects."""
        venv_root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="qg-delta-pytest-")))
        pytest_python = create_pytest_venv(venv_root / "venv")
        config = (
            pytest_config(run=PYTEST_RUN)
            + '\n[[rule]]\npattern = "pkg/*.py"\nclass = "python"\nreason = "fixture package"\n'
        )
        revision = support_gate_delta.setup_runtime_probe_repo(
            self,
            config=config,
            ignored="runtime.txt\n",
            files={
                "runtime.txt": "ok\n",
                "tests/conftest.py": (
                    "import pytest\nfrom pathlib import Path\n\n"
                    "@pytest.fixture(scope='session')\n"
                    "def data():\n    return Path('runtime.txt').read_text(encoding='utf-8')\n"
                ),
                "tests/test_a.py": "def test_a(data):\n    assert data\n",
                "tests/test_b.py": "def test_b(data):\n    assert data == 'ok\\n'\n",
            },
        )
        map_path = self.base / "delta-session-map.json"
        with mock.patch.object(self, "python_prefix", return_value=[str(pytest_python), "-I"]):
            written = self.run_qg_process("check", "--full", "--test-map", str(map_path))
            self.assertEqual(written.returncode, 0, output(written))
            self.add_file("runtime.txt", "changed\n")
            self.add_file("a.py", "value = 2\n")
            full_result = self.run_qg_process("check", "--full", "--diff-base", revision, "--json")
            full_doc = self.parse_json(full_result)
            preflight_result = self.run_qg_process(
                "check", "--preflight", "--diff-base", revision, "--test-map", str(map_path), "--json",
            )
            preflight_doc = self.parse_json(preflight_result)
        self.assertEqual(full_result.returncode, 1, output(full_result))
        self.assertEqual(preflight_result.returncode, 1, output(preflight_result))
        self.assertEqual(preflight_doc["decision"], "rejected")
        self.assertEqual(report_rows(preflight_doc, "preflight", "not_covered"), [])
        suite_scope = fixture_mapping(report_value(preflight_doc, "preflight", "checks", "tests"), "suite scope")
        self.assertEqual(suite_scope["measured"], "tree")
        full_failed = [
            row["id"] for row in report_rows(self.check_by_id(full_doc, "tests"), "test_results")
            if row["outcome"] == "failed"
        ]
        preflight_failed = [
            row["id"] for row in report_rows(self.check_by_id(preflight_doc, "tests"), "test_results")
            if row["outcome"] == "failed"
        ]
        self.assertEqual(preflight_failed, ["tests/test_b.py::test_b"])
        self.assertEqual(preflight_failed, full_failed)
