"""A staged baseline decrease is a claim requiring candidate evidence."""
from __future__ import annotations

import time
import unittest
from dataclasses import replace

from quality_gate import checks, policy, ratchet, trust
from quality_gate.adapters import evaluate
from quality_gate import gate_result


WITHDRAWN = ratchet.BaselineEntry("source.py:retired", 1, "Previous debt")
REDUCED = ratchet.BaselineEntry("source.py:shortened", 2, "Previous debt")
EFFECTIVE = replace(REDUCED, bound=1)
STAGED = policy.CheckDef(
    id="cleanup", adapter="comments", tier=1, enforcement="advisory", metric_version="comments/1",
    evidence=("static",), spec=None, threshold=0, baseline=None,
    effective_baseline=(EFFECTIVE,), staged_baseline_reductions=(WITHDRAWN, REDUCED),
)


class StageBaselineProofTest(unittest.TestCase):
    def test_reductions_identify_removed_or_lowered_debt(self) -> None:
        settled = ratchet.BaselineEntry("source.py:settled", 0, "At threshold")
        floor = ratchet.BaselineEntry("source.py:floor", 1, "Required measurement", direction="min")
        self.assertEqual(
            trust._staged_reductions(STAGED, [WITHDRAWN, REDUCED, settled, floor], [EFFECTIVE]),
            (WITHDRAWN, REDUCED),
        )

    def test_withdrawn_debt_requires_resolution_and_reduced_debt_requires_measurement(self) -> None:
        effective = checks._staged_check(STAGED)
        self.assertEqual(effective.enforcement, "enforced")
        self.assertEqual(effective.effective_baseline, (EFFECTIVE, replace(WITHDRAWN, bound=0)))
        finding = ratchet.Finding(REDUCED.subject, 1, "source.py:8")
        measured = evaluate(
            [finding], list(effective.effective_baseline), threshold=0, enforcement="enforced",
            prefix="cleanup", adapter=effective.adapter,
            domain=ratchet.Domain.of_subjects([WITHDRAWN.subject]),
        )
        result = gate_result._ratchet_result(effective, time.monotonic(), measured.outcome, ratchet=measured)
        self.assertEqual(checks._unproved_reductions(STAGED, result), [])
        self.assertIs(result.is_satisfied(), True)

    def test_missing_reader_preserves_the_original_error_and_reports_unproved_debt(self) -> None:
        result = gate_result._ratchet_result(
            STAGED, time.monotonic(), "error", reason="source reader refused",
        )
        checks._require_measured_reductions(STAGED, result, "cleanup")
        self.assertFalse(result.is_satisfied())
        self.assertEqual(result.outcome, "error")
        self.assertIn("source reader refused", result.reason)
        self.assertEqual(result.report_fields["unvalidated_baseline_reductions"], [
            WITHDRAWN.subject, REDUCED.subject,
        ])
