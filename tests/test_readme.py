"""Verify that the check documentation examples follow the supported policy and commands."""
import re
import unittest
from unittest import mock

from support import GATE

__all__ = ()

_MUTATION_DOC = GATE / "docs" / "checks" / "mutation.md"


class ReadmeTests(unittest.TestCase):
    def test_readme_inline_code(self) -> None:
        doc = _MUTATION_DOC.read_text(encoding="utf-8")
        sections = re.findall(r"(?ms)^## Python mutation\n(.*?)(?=^#{1,2} |\Z)", doc)
        self.assertEqual(len(sections), 1, "Expected one Python mutation section in mutation.md")

        clauses = re.split(r"\bLines are split only on\b", sections[0])
        self.assertEqual(len(clauses) - 1, 1, "Expected one LF-split clause in Python mutation")
        self.assertIsNotNone(
            re.match(r"\s+`\\n`,", clauses[1]),
            r"mutation.md Python mutation must show the delimiter as `\n` followed immediately by a comma",
        )

    def test_readme_inline_code_rejects_displaced_comma(self) -> None:
        doc = _MUTATION_DOC.read_text(encoding="utf-8")
        malformed = doc.replace(r"Lines are split only on `\n`,", r"Lines are split only on `\n`junk,", 1)
        with (
            mock.patch.object(type(_MUTATION_DOC), "read_text", return_value=malformed),
            self.assertRaisesRegex(AssertionError, r"mutation\.md Python mutation must show the delimiter"),
        ):
            self.test_readme_inline_code()
