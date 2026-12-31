"""Prove that each redesign the complexity guidance names brings a real function within the limit."""
from __future__ import annotations

import re
from typing import NamedTuple

from support import GATE, PYTHON_TEST_HEADER, FixtureCase, output, report_rows
from support_crap import crap_config

from quality_gate.adapters import ADAPTERS

__all__ = ()


class _Remedy(NamedTuple):
    title: str
    before: str
    after: str
    cases: str

    @property
    def module(self) -> str:
        """Name the example's module after its title."""
        return self.title.lower().replace(" ", "_")


_EXAMPLE = re.compile(r"# ([^\n]+)\n\n" + r"\n".join([r"```python\n(.*?)```\n"] * 3), re.DOTALL)
_REMEDIES = tuple(
    _Remedy(*match.groups()) for match in _EXAMPLE.finditer(
        (GATE / "tests" / "fixtures" / "complexity" / "remedies.md").read_text(encoding="utf-8")
    )
)
_TEST_HEADER = PYTHON_TEST_HEADER.replace(".parent.parent", '.parent.parent / "src"')
_PHASE_TEST = """from separate_the_phases_of_a_function import read_totals


class Phases(unittest.TestCase):
    def test_totals(self):
        self.assertEqual(read_totals((("a", 4), ("a", 3))), {"a": 7})
"""
_SPLIT = """def _check_rest(header, length):
    return header.get("width") != 8 or header.get("sign") != "none" or header.get("length") != length


def accept(header, length):
    if (
        len(header) != 5 or header.get("version") != 2 or header.get("order") != "little"
        or _check_rest(header, length)
    ):
        raise ValueError("header differs")
    return length * header["width"]
"""
_CASE_TEST = """

class Cases(unittest.TestCase):
    def test_cases(self):
        for arguments, expected in CASES:
            with self.subTest(arguments=arguments):
                self.assertEqual(check(*arguments), expected)
"""


class ComplexityGuidanceTests(FixtureCase):
    def commit_examples(
        self, sources: dict[str, str], message: str, *, base: str | None = None,
    ) -> dict[str, list[dict[str, object]]]:
        """Commit examples and report blocking complexity and shape findings."""
        for name, source in sources.items():
            self.add_file(f"src/{name}.py", source)
        self.commit_all(message)
        options = () if base is None else ("--diff-base", base)
        result, document = self.run_json("--only", "crap", "shape", *options, env=self.default_tool_env())
        self.assertEqual(self.check_by_id(document, "tests")["outcome"], "pass", output(result))
        if base is not None:
            shape = self.check_by_id(document, "shape")
            row, = report_rows(shape, "measurement", "refactor_commits")
            self.assertEqual(row["parent"], base)
            self.assertIn(row["status"], {"pass", "fail"})
        return {
            check: [
                row for row in report_rows(self.check_by_id(document, check), "findings") if row["blocking"]
            ]
            for check in ("crap", "shape")
        }

    def prepare_examples(self, remedies: tuple[_Remedy, ...]) -> None:
        """Install the same behavioral cases for each design."""
        self.write_config(crap_config() + '\n[checks.shape]\nadapter = "shape"\n')
        (self.repo / "a.py").unlink()
        for remedy in remedies:
            self.add_file(
                f"tests/test_{remedy.module}.py",
                _TEST_HEADER + f"from {remedy.module} import *\n\n{remedy.cases}{_CASE_TEST}",
            )

    def test_each_named_redesign_brings_its_function_within_the_limit(self) -> None:
        """Run shared cases and judge each redesign against its predecessor."""
        fixes = ADAPTERS["crap"].guidance["fixes"]
        self.assertEqual(
            [remedy.title for remedy in _REMEDIES if not any(fix.startswith(remedy.title) for fix in fixes)],
            [],
        )
        self.commit_all("seed")
        self.assert_single_use_split_rejected()
        self.prepare_examples(_REMEDIES)
        before = self.commit_examples({remedy.module: remedy.before for remedy in _REMEDIES}, "before")
        base = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("tests/test_phases.py", _TEST_HEADER + _PHASE_TEST)
        after = self.commit_examples(
            {remedy.module: remedy.after for remedy in _REMEDIES},
            "refactor (apply complexity remedies)",
            base=base,
        )
        self.assertEqual(
            {remedy.module for remedy in _REMEDIES if any(
                f"src/{remedy.module}.py" in str(row) for row in before["crap"]
            )},
            {remedy.module for remedy in _REMEDIES},
        )
        self.assertEqual(after, {"crap": [], "shape": []})

    def assert_single_use_split_rejected(self) -> None:
        """Reject an untested extraction before checking the actual redesigns."""
        seed = self.git("rev-parse", "HEAD").stdout.strip()
        remedy = next(remedy for remedy in _REMEDIES if remedy.title == "Compare whole records")
        self.prepare_examples((remedy,))
        self.commit_examples({remedy.module: remedy.before}, "before")
        base = self.git("rev-parse", "HEAD").stdout.strip()
        findings = self.commit_examples(
            {remedy.module: _SPLIT}, "refactor (split the record check)", base=base,
        )
        self.assertEqual(findings["crap"], [])
        self.assertTrue(
            any(row["rule"] == "shape/CPF" and "_check_rest" in str(row) for row in findings["shape"]),
            findings["shape"],
        )
        self.assertIn("shape/RC", {row["rule"] for row in findings["shape"]})
        self.git("checkout", "--detach", seed)
