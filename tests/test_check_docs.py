"""Keep the check documentation in sync with the shipped adapters."""
import shutil
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from support import GATE
from support_adapters import CATALOG

from quality_gate.adapters import ADAPTERS

__all__ = ()

_CHECK_DOCS = GATE / "docs" / "checks"
_EXPECTED_DOCS = {f"{adapter}.md" for adapter in CATALOG}


class CheckDocsTests(unittest.TestCase):
    def _assert_check_docs(self, directory: Path, expected: set[str]) -> None:
        self.assertEqual({path.name for path in directory.glob("*")}, expected)

    def _assert_rules_line(self, doc: Path, adapter: str) -> None:
        """Require the one line listing the adapter's rules and languages in catalog order."""
        text = doc.read_text(encoding="utf-8") if doc.is_file() else ""
        lines = [line for line in text.splitlines() if line.startswith("Rules:")]
        rules = [(f"`{adapter}/{rule.id}`", ", ".join(rule.languages)) for rule in CATALOG[adapter]]
        absent = [identifier for identifier, _ in rules if not any(identifier in line for line in lines)]
        self.assertEqual(absent, [], f"{doc.name} omits a rule")
        entries = [f"{identifier} ({languages or 'repository-wide'})" for identifier, languages in rules]
        self.assertEqual(lines, [f"Rules: {'; '.join(entries)}."], doc.name)

    def test_every_adapter_has_its_check_doc(self) -> None:
        self._assert_check_docs(_CHECK_DOCS, _EXPECTED_DOCS)
        for filename in sorted(_EXPECTED_DOCS):
            with self.subTest(filename=filename):
                doc = _CHECK_DOCS / filename
                with doc.open(encoding="utf-8") as stream:
                    self.assertTrue(stream.readline().startswith("# "), filename)

    def test_each_check_doc_states_its_profile_rule(self) -> None:
        for adapter, descriptor in sorted(ADAPTERS.items()):
            with self.subTest(adapter=adapter):
                rule = descriptor.profile_rule
                requirement = "required" if rule.required else "optional"
                threshold = "no threshold" if rule.threshold is None else f"threshold {rule.threshold}"
                parts = [requirement, threshold]
                parts.extend(f"`{key}` at most {value}" for key, value in rule.limits)
                parts.append("judges test files" if descriptor.judges_tests else "skips test files")
                if descriptor.judges_non_code:
                    parts.append("judges files the inventory does not decide are code")
                else:
                    parts.append("skips files the inventory does not decide are code")
                expected = "Standard profile: " + "; ".join(parts) + "."

                doc = _CHECK_DOCS / f"{adapter}.md"
                lines = doc.read_text(encoding="utf-8").splitlines()
                self.assertEqual([line for line in lines if line.startswith("Standard profile:")], [expected])

    def test_each_check_doc_states_its_rules(self) -> None:
        for adapter in sorted(CATALOG):
            with self.subTest(adapter=adapter):
                self._assert_rules_line(_CHECK_DOCS / f"{adapter}.md", adapter)

    def test_a_rule_missing_from_a_check_doc_names_the_document_and_rule(self) -> None:
        with TemporaryDirectory() as temporary:
            doc = Path(temporary) / "shape.md"
            text = (_CHECK_DOCS / doc.name).read_text(encoding="utf-8")
            doc.write_text(text.replace("`shape/SCC` (python, lisp, bash); ", ""), encoding="utf-8")
            with self.assertRaisesRegex(AssertionError, r"(?s)shape/SCC.*shape\.md omits a rule"):
                self._assert_rules_line(doc, "shape")

    def test_no_check_doc_without_an_adapter(self) -> None:
        with TemporaryDirectory() as temporary:
            directory = shutil.copytree(_CHECK_DOCS, Path(temporary) / "checks")
            self._assert_check_docs(directory, _EXPECTED_DOCS)

            extra = directory / "extra.md"
            extra.touch()
            with self.assertRaisesRegex(AssertionError, "extra"):
                self._assert_check_docs(directory, _EXPECTED_DOCS)

            self.assertNotIn("mutation.md", _EXPECTED_DOCS)
            extra.unlink()
            (directory / "shape.md").unlink()
            with self.assertRaisesRegex(AssertionError, "shape"):
                self._assert_check_docs(directory, _EXPECTED_DOCS)
