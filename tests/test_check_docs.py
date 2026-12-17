"""Keep the check documentation in sync with the shipped adapters."""
import shutil
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from support import GATE

from quality_gate.adapters import ADAPTERS

__all__ = ()

_CHECK_DOCS = GATE / "docs" / "checks"
_EXPECTED_DOCS = {f"{adapter}.md" for adapter in ADAPTERS}


class CheckDocsTests(unittest.TestCase):
    def _assert_check_docs(self, directory: Path, expected: set[str]) -> None:
        self.assertEqual({path.name for path in directory.glob("*")}, expected)

    def _assert_rules_line(self, doc: Path, adapter: str, descriptor: object) -> None:
        parts = []
        for rule in descriptor.rules:
            languages = ", ".join(rule.languages) or "repository-wide"
            parts.append(f"`{adapter}/{rule.id}` ({languages})")
        expected = "Rules: " + "; ".join(parts) + "."
        lines = doc.read_text(encoding="utf-8").splitlines()
        found = [line for line in lines if line.startswith("Rules:")]
        if found != [expected]:
            for rule in descriptor.rules:
                self.assertIn(f"`{adapter}/{rule.id}`", found[0] if found else "", f"{doc.name}: {adapter}/{rule.id}")
        self.assertEqual(found, [expected], doc.name)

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
        for adapter, descriptor in sorted(ADAPTERS.items()):
            with self.subTest(adapter=adapter):
                self._assert_rules_line(_CHECK_DOCS / f"{adapter}.md", adapter, descriptor)

    def test_a_missing_rule_from_a_check_doc_names_the_document_and_rule(self) -> None:
        with TemporaryDirectory() as temporary:
            directory = Path(temporary) / "checks"
            shutil.copytree(_CHECK_DOCS, directory)
            doc = directory / "shape.md"
            descriptor = ADAPTERS["shape"]
            missing = f"`shape/{descriptor.rules[0].id}`"
            doc.write_text(doc.read_text(encoding="utf-8").replace(missing, ""), encoding="utf-8")
            with self.assertRaisesRegex(AssertionError, r"shape\.md.*shape/CPF"):
                self._assert_rules_line(doc, "shape", descriptor)

    def test_no_check_doc_without_an_adapter(self) -> None:
        with TemporaryDirectory() as temporary:
            directory = shutil.copytree(_CHECK_DOCS, Path(temporary) / "checks")
            self._assert_check_docs(directory, _EXPECTED_DOCS)

            extra = directory / "extra.md"
            extra.touch()
            with self.assertRaisesRegex(AssertionError, "extra"):
                self._assert_check_docs(directory, _EXPECTED_DOCS)

            extra.unlink()
            (directory / "mutation.md").unlink()
            with self.assertRaisesRegex(AssertionError, "mutation"):
                self._assert_check_docs(directory, _EXPECTED_DOCS)
