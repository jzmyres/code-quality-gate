"""Exercise preflight selection, reporting, and verdicts."""
from __future__ import annotations

import hashlib
from pathlib import Path

import support_gate_delta
import support_trust
from support import BASE_CONFIG, output, report_rows
from support_gate_delta import CONFIG, CRAP, _CheckRun

__all__ = ()

COVERED = ["inventory", "hygiene", "chars"]


class PreflightTests(support_gate_delta.GateDeltaCase):
    def _preflight(self) -> _CheckRun:
        return self.delta.run_gate("--preflight", "--diff-base", self.delta.revision)

    def test_preflight_decision_is_preflight_when_every_covered_check_passes(self) -> None:
        self.delta.verify_base()
        self.add_file("pkg/b.py", "import pkg.a\nvalue = 2\n")
        result, document = self._preflight()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn("check: preflight passed", result.stderr)
        self.assertEqual(document["scope"], "preflight")
        self.assertEqual(document["decision"], "preflight")
        self.assertEqual(document["state"], "preflight")
        self.assertEqual(document["changed_paths"], ["pkg/b.py"])
        self.assertNotIn("selected", document)
        obligations = report_rows(document, "obligations")
        self.assertTrue(obligations)
        for obligation in obligations:
            self.assertEqual((obligation["status"], obligation["reason"]), ("not_evaluated", "preflight run"))
        self.assertEqual([row["id"] for row in report_rows(document, "checks")], COVERED)

    def test_preflight_never_reports_accepted(self) -> None:
        full_document = self.delta.verify_base()
        self.assertEqual(full_document["decision"], "accepted")
        result, document = self._preflight()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(document["decision"], "preflight")
        self.assertNotIn(document["decision"], {"accepted", "accepted_with_exceptions"})
        self.assertNotIn(document["state"], {"accepted", "accepted_with_exceptions"})

    def test_preflight_rejects_a_static_failure_the_full_run_rejects(self) -> None:
        self.delta.verify_base()
        self.add_file("pkg/b.py", "import pkg.a\n# " + chr(27) + "\n")
        full, full_document = self.delta.run_gate("--full", "--diff-base", self.delta.revision)
        result, document = self._preflight()
        self.assertEqual((full.returncode, full_document["decision"]), (1, "rejected"), output(full))
        self.assertEqual((result.returncode, document["decision"]), (1, "rejected"), output(result))
        self.assertEqual(
            [row["subject"] for row in report_rows(self.check_by_id(document, "chars"), "findings")],
            [row["subject"] for row in report_rows(self.check_by_id(full_document, "chars"), "findings")],
        )
        self.assertEqual(
            [row["subject"] for row in report_rows(self.check_by_id(document, "chars"), "findings")],
            ["pkg/b.py:U+001B"],
        )

    def test_preflight_names_every_check_it_did_not_run(self) -> None:
        policy = CONFIG.replace('"lint", "tests", "chars"', '"lint", "tests", "chars", "crap"')
        self.write_config(policy + CRAP)
        self.delta.verify_base()
        result, document = self._preflight()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual([row["id"] for row in report_rows(document, "checks")], COVERED)
        self.assertEqual(document["preflight"], {"not_covered": [
            {"id": "lint", "reason": "runs a test suite"},
            {"id": "tests", "reason": "runs a test suite"},
            {"id": "crap", "reason": "requires suite evidence"},
        ]})

    def test_preflight_without_diff_base_is_a_usage_error(self) -> None:
        self.delta.verify_base()
        result = self.run_qg("check", "--preflight")
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertIn("--preflight", text)
        self.assertIn("--diff-base", text)
        self.assertNotIn("check: inventory", text)
        json_result, document = self.delta.run_gate("--preflight")
        self.assertEqual(json_result.returncode, 2, output(json_result))
        self.assertEqual((document["decision"], document["scope"]), ("error", "preflight"))
        self.assertIn("--diff-base", str(document["error"]))
        self.assertNotIn("preflight", document)

    def test_preflight_excludes_base_full_only_prune_and_record(self) -> None:
        self.delta.verify_base()
        cases = (
            ("--base", ("--base", self.delta.revision)),
            ("--full", ("--full",)),
            ("--only", ("--only", "chars")),
            ("--prune", ("--prune", "chars")),
            ("--record", ("--record", "detail", "--reason", "fixture")),
        )
        for flag, extra in cases:
            with self.subTest(flag=flag):
                result = self.run_qg("check", "--preflight", "--diff-base", self.delta.revision, *extra)
                text = output(result)
                self.assertEqual(result.returncode, 2, text)
                self.assertIn(f"--preflight: cannot be combined with {flag}", text)
                self.assertNotIn("check: inventory", text)


class TrustedPreflightTests(support_trust.TrustCase):
    def test_trusted_preflight_uses_the_trusted_policy_when_the_candidate_weakens_it(self) -> None:
        config = BASE_CONFIG.replace('checks = ["smoke"]', 'checks = ["smoke", "chars"]') + (
            '\n[checks.chars]\nadapter = "source_chars"\ntier = 1\nenforcement = "enforced"\nscope = "all"\n'
        )
        self.write_config(config)
        revision = self.directory_revision()
        base_sha = self.git("rev-parse", "HEAD").stdout.strip()
        trusted_sha = hashlib.sha256((Path(revision) / "quality-gate.toml").read_bytes()).hexdigest()
        self.add_file("a.py", "value = 1  # " + chr(27) + "\n")
        enforced = 'enforcement = "enforced"\nscope = "all"'
        self.write_config(config.replace(enforced, 'enforcement = "advisory"\nscope = "all"'))

        untrusted, untrusted_document = self.run_json("--preflight", "--diff-base", base_sha)
        self.assertEqual(untrusted.returncode, 0, output(untrusted))
        self.assertEqual(untrusted_document["decision"], "preflight")
        self.assertEqual(self.check_by_id(untrusted_document, "chars")["enforcement"], "advisory")

        result, document = self.trust_json(revision, "--preflight", "--diff-base", base_sha)
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual((document["schema"], document["scope"]), (4, "preflight"))
        self.assertEqual(document["decision"], "blocked")
        self.assertEqual(document["policy_sha256"], trusted_sha)
        self.assertEqual(self.protected(document, "quality-gate.toml")["status"], "blocked")
        chars = self.check_by_id(document, "chars")
        self.assertEqual(
            (chars["enforcement"], chars["outcome"], chars["satisfied"]), ("enforced", "fail", False),
        )
        self.assertEqual(
            document["preflight"], {"not_covered": [{"id": "smoke", "reason": "runs a test suite"}]},
        )
