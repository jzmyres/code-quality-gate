"""Unit tests for threshold evaluation and numeric decisions."""
from __future__ import annotations

import contextlib
import io
import types
import unittest
from typing import TYPE_CHECKING

from quality_gate import adapters, policy

if TYPE_CHECKING:
    from quality_gate import thresholds as ratchet

__all__ = ()


class ThresholdTests(unittest.TestCase):
    def test_location_string_formats_points_and_ranges(self) -> None:
        from quality_gate import thresholds as ratchet
        point = ratchet.Location("pkg/main.py", 2, 2)
        span = ratchet.Location("pkg/main.py", 2, 4)
        self.assertEqual(point.__str__(), "pkg/main.py:2")
        self.assertEqual(span.__str__(), "pkg/main.py:2-4")

    def decide(
        self,
        findings: list[tuple[str, float]], *,
        threshold: float = 0, adapter: str | adapters.AdapterDescriptor = "metric",
    ) -> tuple[ratchet.ThresholdResult, str]:
        from quality_gate import thresholds as ratchet
        output = io.StringIO()
        errors = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            result = ratchet.evaluate(
                [ratchet.Finding(*item, "file:1", rule="crap/score") for item in findings],
                criteria=ratchet.ThresholdCriteria(
                    threshold=threshold, prefix="check: metric", adapter=adapter,
                    descriptor=None if isinstance(adapter, str) else adapter,
                ),
            )
        self.assertEqual((output.getvalue(), errors.getvalue()), ("", ""))
        return result, output.getvalue() + errors.getvalue()

    def test_subject_above_threshold_without_baseline_fails(self) -> None:
        from quality_gate import thresholds as ratchet
        result, _written = self.decide([("new", 1)])
        self.assertEqual(result.outcome, "fail")
        finding = result.findings[0]
        self.assertTrue(finding.blocking)
        self.assertEqual(finding.subject, "new")
        self.assertEqual(finding.location, "file:1")
        self.assertEqual(finding.threshold, 0)
        self.assertIn("new", " ".join(ratchet.failure_parts(finding, None)))

    def test_an_excess_below_the_display_step_is_exact(self) -> None:
        from quality_gate import thresholds as ratchet
        result, _written = self.decide(
            [("example.py:f", 6.0004)], threshold=6, adapter=adapters.ADAPTERS["crap"],
        )
        _label, detail, _limit = ratchet.failure_parts(result.findings[0], adapters.ADAPTERS["crap"])
        self.assertEqual(detail, "value 6.0004 exceeds threshold 6.0")



























    def evaluate_invalid_value(self, value: object) -> None:
        from quality_gate import thresholds as ratchet
        finding = ratchet.Finding("subject", 1, "file:1", rule="crap/score")
        object.__setattr__(finding, "value", value)
        ratchet.evaluate(
            [finding],
            criteria=ratchet.ThresholdCriteria(
                threshold=0, prefix="check: metric", adapter="metric",
            ),
        )

    def test_non_numeric_measured_value_is_unsupported(self) -> None:
        for value in (True, "1"):
            with self.subTest(value=value):
                with self.assertRaisesRegex(
                    policy.UnsupportedError, "metric: subject: expected a measured number for bound"
                ):
                    self.evaluate_invalid_value(value)

    def test_non_finite_measured_value_is_unsupported(self) -> None:
        for value in (float("inf"), float("-inf"), float("nan")):
            with self.subTest(value=value):
                with self.assertRaises(policy.UnsupportedError):
                    self.evaluate_invalid_value(value)
















if __name__ == "__main__":
    unittest.main()


class BaselineFileTests(unittest.TestCase):
    def test_number_formats_what_it_formatted_before(self) -> None:
        cases = (
            (float("inf"), "inf"),
            (float("-inf"), "-inf"),
            (float("nan"), "nan"),
            (10**400, str(10**400)),
        )
        display = adapters.ADAPTERS["source_chars"].display
        assert isinstance(display, types.FunctionType)
        self.assertEqual(display.__name__, "format_number")
        from quality_gate import thresholds
        for value, expected in cases:
            with self.subTest(value=repr(value)[:20]):
                self.assertEqual(thresholds.format_number(value), expected)
                self.assertEqual(display(value), expected)
