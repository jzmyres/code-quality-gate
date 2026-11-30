"""CLI tests for the offline repository map command."""
from __future__ import annotations

from support import FixtureCase, output


class RepoMapCliTests(FixtureCase):
    def test_json_flag_spelling_is_a_literal_map_input(self) -> None:
        result = self.run_qg("map", "--", "--json", include_repo=False, cwd=self.base)
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("invalid check result --json", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_invalid_or_missing_document_names_input(self) -> None:
        source = self.base / "invalid result.json"
        for contents in (None, "{", "{}", '{"schema": 3, "schema": 3}', '{"decision": "unknown"}'):
            with self.subTest(contents=contents):
                if contents is not None:
                    source.write_text(contents, encoding="utf-8")
                result = self.run_qg("map", str(source), include_repo=False, cwd=self.base)
                self.assertEqual(result.returncode, 2, output(result))
                self.assertIn(str(source), result.stderr)
                self.assertEqual(result.stdout, "")

    def test_output_error_names_destination(self) -> None:
        self.commit_all()
        checked = self.run_qg("check", "--full", "--json")
        self.assertEqual(checked.returncode, 0, output(checked))
        source = self.add_file("result.json", checked.stdout)
        result = self.run_qg("map", str(source), "--output", str(self.base), include_repo=False)
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn(str(self.base), result.stderr)
        self.assertEqual(result.stdout, "")
