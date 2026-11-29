"""Trust the exact parent and candidate across one staged check run."""
from __future__ import annotations

from datetime import date
from unittest import mock

from support import BASE_CONFIG, FixtureCase

from quality_gate import checks, policy, stages, trust


STAGED_POLICY = BASE_CONFIG + '''
[[stages]]
name = "structure"
checks = ["smoke"]
'''
RUN_DATE = date(2030, 3, 1)


class StageEngineTest(FixtureCase):
    def test_trusted_parent_policy_bytes_and_first_parent_existence(self) -> None:
        self.write_config(STAGED_POLICY)
        self.commit_all()
        parent = self.git("rev-parse", "HEAD").stdout.strip()
        snapshot = self.trusted_directory(parent)
        self.add_file("a.py", "print('candidate')\n")
        self.commit_all()
        revision = self.git("rev-parse", "HEAD").stdout.strip()

        prepared = trust.prepare_trust(self.repo, str(snapshot), [])
        with checks._check_trust(prepared):
            self.assertIsNone(prepared.stage_parent_refusal(revision))
            self.assertIn("cannot verify", prepared.stage_parent_refusal(parent))
            missing = trust.ProtectedInput("missing.toml", "baseline", "digest", None, "unchanged")
            self.assertIn("cannot verify", missing.parent_blob_refusal(self.repo, revision))

    def test_one_utc_sample_binds_stage_refusal_and_report(self) -> None:
        self.write_config(STAGED_POLICY)
        self.commit_all()
        snapshot = self.trusted_directory("HEAD")
        self.add_file("a.py", "print('candidate')\n")
        self.commit_all("Fixture target\n\nQuality-Gate-Stage: structure")

        prepared = trust.prepare_trust(self.repo, str(snapshot), [])
        with (
            checks._check_trust(prepared),
            mock.patch.object(stages, "today", return_value=RUN_DATE) as clock,
        ):
            admission = checks.StageAdmission.begin(self.repo, prepared, None)
            refusal = admission.blocked_document(self.repo, prepared.config)
            self.assertEqual(refusal["target_stage"], "structure")
            self.assertIn("no active stage", refusal["blocked_reason"])
            self.assertEqual(refusal["stage_date"], RUN_DATE.isoformat())
            summary = checks._stage_summary(prepared.config, [], admission.day)
            self.assertEqual(summary["stage_date"], RUN_DATE.isoformat())
            clock.assert_called_once_with()

    def test_incomplete_candidate_identity_refuses_staged_trust(self) -> None:
        self.write_config(STAGED_POLICY)
        self.commit_all()
        snapshot = self.trusted_directory("HEAD")
        prepared = trust.prepare_trust(self.repo, str(snapshot), [])
        with checks._check_trust(prepared):
            identity = {"revision": None, "dirty": None}
            with mock.patch("quality_gate.checks.gate_result.consumer_identity", return_value=identity):
                with self.assertRaisesRegex(policy.UsageError, "needs a Git commit"):
                    checks.StageAdmission.begin(self.repo, prepared, None)

    def test_target_rejects_partial_scope_and_unknown_cleanliness(self) -> None:
        cases = (("previous", False), (None, None), (None, True))
        for affected_base, dirty in cases:
            with self.subTest(affected_base=affected_base, dirty=dirty):
                with self.assertRaisesRegex(policy.UsageError, "a full trusted check of a clean commit"):
                    checks.StageAdmission.for_target(
                        None, RUN_DATE, "structure", {"revision": "candidate", "dirty": dirty}, affected_base,
                    )

    def test_admission_refuses_to_bind_another_candidate(self) -> None:
        admission = checks.StageAdmission(RUN_DATE, "structure", "candidate")
        for identity in ({"revision": "different", "dirty": False}, {"revision": "candidate", "dirty": True}):
            with self.subTest(identity=identity):
                with mock.patch("quality_gate.checks.gate_result.consumer_identity", return_value=identity):
                    with self.assertRaisesRegex(policy.UsageError, "targeted candidate changed"):
                        admission.bind_result(self.repo, {})
