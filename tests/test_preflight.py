"""Exercise preflight selection, reporting, and verdicts."""
from __future__ import annotations

import dataclasses
import hashlib
import unittest
from pathlib import Path
from unittest import mock

import support_gate_delta
import support_trust
from support import (
    BASE_CONFIG, GATE, fixture_mapping, output,
    report_rows,
)
from support_adapters import FLOOR_STUB
from support_gate_delta import (
    CONFIG, CRAP,
)

from quality_gate import adapters, files

__all__ = ()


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
        self.assertTrue(preflight["widened"])
        self.assertTrue(preflight["widened_reason"])
        self.assertEqual(
            [row["id"] for row in report_rows(document, "checks")],
            ["inventory", "hygiene", "chars"],
        )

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
            ["inventory", "hygiene", "chars"],
        )
        not_covered = report_rows(document, "preflight", "not_covered")
        self.assertEqual(not_covered, [
            {"id": "lint", "reason": "runs an external command"},
            {"id": "tests", "reason": "runs a test suite"},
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
            {"id": "tests", "reason": "runs a test suite"},
        ])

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


class TrustedPreflightTests(support_trust.TrustCase):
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
                    descriptor.runs_suite
                    or descriptor.requires_tests
                    or descriptor.requires_adapter is not None
                )
                if requires_suite:
                    self.assertEqual(descriptor.preflight, "not_covered")
        invalid = dataclasses.replace(FLOOR_STUB, name="bad-preflight-fixture")
        object.__setattr__(invalid, "preflight", "invalid")
        with mock.patch.dict(adapters.ADAPTERS):
            with self.assertRaisesRegex(ValueError, "preflight"):
                adapters._register_adapter(invalid)
