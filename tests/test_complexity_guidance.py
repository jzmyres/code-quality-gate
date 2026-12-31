"""Check the advice on a failing report and compare two extractions."""
from support import PYTHON_TEST_HEADER, FixtureCase, output, report_rows, report_value
from support_crap import crap_config

__all__ = ()

_REPORT = "def report(entries, low, high):\n"
_START = """    totals = {}
    for name, amount in entries:
        if amount < 0:
            raise ValueError(f"negative amount: {name}")
"""
_COUNT = _START + """        if amount > 0 and name in totals:
            totals[name] += amount
        elif amount > 0:
            totals[name] = amount
"""
_FORMAT = """    return [
        f"{name}: high" if total > high else f"{name}: low" if total < low else f"{name}: normal"
        for name, total in sorted(totals.items())
    ]
"""
_HELPER = "def _read_totals(entries):\n"
_CALL = _REPORT + "    totals = _read_totals(entries)\n" + _FORMAT
_SIMPLE = _START + """        if amount > 0:
            totals[name] = totals.get(name, 0) + amount
"""
_TESTS = PYTHON_TEST_HEADER + """import a


class Reports(unittest.TestCase):
    def test_report(self):
        rows = (("b", 2), ("a", 4), ("z", 0), ("a", 3), ("c", 5), ("d", 3))
        self.assertEqual(a.report(rows, 3, 5), ["a: high", "b: low", "c: normal", "d: normal"])
        self.assertEqual(a.report((), 3, 5), [])
        with self.assertRaisesRegex(ValueError, "^negative amount: x$"):
            a.report((("x", -1),), 3, 5)
"""
_DIRECT = """
    def test_totals(self):
        self.assertEqual(a._read_totals((("a", 4), ("a", 3), ("b", 0))), {"a": 7})
"""


class ComplexityGuidanceTests(FixtureCase):
    def _measure(self, source: str, base: str = "") -> tuple[dict[str, object], str]:
        self.add_file("a.py", source)
        self.commit_all("refactor (separate totals)" if base else "before")
        options = ("--diff-base", base) if base else ()
        result, doc = self.run_json("--only", "crap", "shape", *options, env=self.default_tool_env())
        self.assertEqual(self.check_by_id(doc, "tests")["outcome"], "pass", output(result))
        if base:
            self.assertEqual(self.check_by_id(doc, "crap")["outcome"], "pass", output(result))
            shape = self.check_by_id(doc, "shape")
            row, = report_rows(shape, "measurement", "refactor_commits")
            self.assertEqual(row["parent"], base)
            return shape, result.stderr
        self.assertEqual(self.check_by_id(doc, "shape")["outcome"], "pass", output(result))
        return self.check_by_id(doc, "crap"), result.stderr

    def test_guidance_on_a_single_caller_split(self) -> None:
        self.write_config(crap_config() + '\n[checks.shape]\nadapter = "shape"\n')
        self.add_file("tests/test_report.py", _TESTS)
        before, advice = self._measure(_REPORT + _COUNT + _FORMAT)
        self.assertEqual(before["outcome"], "fail")
        finding, = [row for row in report_rows(before, "findings") if row["blocking"]]
        self.assertEqual(finding["subject"], "a.py:report")
        self.assertEqual(report_value(finding, "measurement", "cc"), 9)
        base = self.git("rev-parse", "HEAD").stdout.strip()
        moved, _ = self._measure(_HELPER + _COUNT + "    return totals\n\n" + _CALL, base)
        self.assertEqual(moved["outcome"], "fail")
        rules = {row["rule"] for row in report_rows(moved, "findings") if row["blocking"]}
        self.assertTrue({"shape/CPF", "shape/RC", "shape/GSPLIT"} <= rules, rules)
        self.git("checkout", "--detach", base)
        self.add_file("tests/test_report.py", _TESTS + _DIRECT)
        reduced, _ = self._measure(_HELPER + _SIMPLE + "    return totals\n\n" + _CALL, base)
        self.assertEqual(reduced["outcome"], "pass")
        row, = report_rows(reduced, "measurement", "refactor_commits")
        self.assertEqual((row["status"], row["total_before"], row["total_after"]), ("pass", 9, 8))
        self.assertIn("directly tested contract and lower combined complexity", advice)
        self.assertIn("Disguising independent conditions", advice)
        self.assertNotIn("Move remaining decisions", advice)
