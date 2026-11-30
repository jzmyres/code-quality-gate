"""Test the shared CRAP score and finding conversion."""
import unittest

from quality_gate import crap
from quality_gate.ratchet import Finding, Location


class CrapTests(unittest.TestCase):
    def test_scores_preserve_measurements_at_coverage_boundaries(self) -> None:
        for hits, value in ((0, 20.0), (1, 6.0), (2, 4.0)):
            with self.subTest(hits=hits):
                record = crap.Measurement(
                    "example.py:f", "example.py", 2, 7, 4, 2, hits,
                    crap.Reporting("statements", "executed", "no coverage statements in the measured span"),
                    {"excluded_lines": [5]},
                )
                scored = crap.score([record], finding_type=Finding, location_type=Location)
                self.assertEqual(scored.failures, [])
                self.assertEqual(scored.findings, [
                    Finding("example.py:f", value, "example.py:2-7",
                            {"cc": 4, "statements": 2, "executed": hits, "excluded_lines": [5]},
                            (Location("example.py", 2, 7),)),
                ])

    def test_zero_points_never_produce_a_finding(self) -> None:
        records = [
            crap.Measurement(
                "example.py:f", "example.py", 2, 7, 4, 0, 0,
                crap.Reporting("statements", "executed", "no coverage statements in the measured span"),
            ),
            crap.Measurement(
                "example.el:f", "example.el", 2, 7, 4, 0, 0,
                crap.Reporting("points", "hits", "no Edebug stop point in this definition", line_only=True),
            ),
        ]
        scored = crap.score(records, finding_type=Finding, location_type=Location)
        self.assertEqual(scored.findings, [])
        self.assertEqual(scored.failures, [
            "example.py:f: unmeasured (no coverage statements in the measured span at example.py:2-7)",
            "example.el:f: unmeasured (no Edebug stop point in this definition at example.el:2)",
        ])
