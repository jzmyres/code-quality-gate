"""Unit tests for the generic ratchet's numeric and baseline decisions."""
from __future__ import annotations

import contextlib
import io
import unittest

from quality_gate import adapters, policy, ratchet

__all__ = ()


class RatchetTests(unittest.TestCase):
    def test_location_string_formats_points_and_ranges(self) -> None:
        point = ratchet.Location("pkg/main.py", 2, 2)
        span = ratchet.Location("pkg/main.py", 2, 4)
        self.assertEqual(point.__str__(), "pkg/main.py:2")
        self.assertEqual(span.__str__(), "pkg/main.py:2-4")

    def decide(
        self,
        findings: list[tuple[str, float]], *,
        threshold: float = 0, adapter: str | adapters.AdapterDescriptor = "metric",
    ) -> tuple[ratchet.RatchetResult, str, str]:
        output = io.StringIO()
        errors = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            result = ratchet.evaluate(
                [ratchet.Finding(*item, "file:1") for item in findings],
                criteria=ratchet.RatchetCriteria(
                    threshold=threshold, enforcement="enforced",
                    prefix="check: metric", adapter=adapter,
                    descriptor=None if isinstance(adapter, str) else adapter,
                ),
            )
        return result, output.getvalue(), errors.getvalue()

    def test_subject_above_threshold_without_baseline_fails(self) -> None:
        result, _out, errors = self.decide([("new", 1)])
        self.assertEqual(result.outcome, "fail")
        self.assertTrue(result.findings[0].blocking)
        self.assertIn("new", errors)
        self.assertIn("threshold 0", errors)
        self.assertIn("file:1", errors)

    def test_an_excess_below_the_display_step_is_printed_exactly(self) -> None:
        _result, _out, errors = self.decide(
            [("example.py:f", 6.0004)], threshold=6, adapter=adapters.ADAPTERS["crap"],
        )
        self.assertIn("value 6.0004 exceeds threshold 6.0", errors)



























    def evaluate_invalid_value(self, value: object) -> None:
        finding = ratchet.Finding("subject", 1, "file:1")
        object.__setattr__(finding, "value", value)
        ratchet.evaluate(
            [finding],
            criteria=ratchet.RatchetCriteria(
                threshold=0, enforcement="enforced", prefix="check: metric", adapter="metric",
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
        display = adapters.ADAPTERS["command"].display
        for value, expected in cases:
            with self.subTest(value=repr(value)[:20]):
                self.assertEqual(ratchet.baseline_number(value), expected)
                self.assertEqual(display(value), expected)
