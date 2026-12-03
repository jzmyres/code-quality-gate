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

    def test_every_adapter_has_its_check_doc(self) -> None:
        self._assert_check_docs(_CHECK_DOCS, _EXPECTED_DOCS)
        for filename in sorted(_EXPECTED_DOCS):
            with self.subTest(filename=filename):
                doc = _CHECK_DOCS / filename
                with doc.open(encoding="utf-8") as stream:
                    self.assertTrue(stream.readline().startswith("# "), filename)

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
