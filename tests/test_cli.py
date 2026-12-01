"""CLI tests for the offline repository map command."""
from __future__ import annotations

import json

from support import FixtureCase, output, report_array

from quality_gate import gate_result

__all__ = ()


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


    def test_codecharta_requires_output_before_reading_input(self) -> None:
        result = self.run_qg("map", "missing.json", "--codecharta", include_repo=False, cwd=self.base)
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("--codecharta requires --output", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_codecharta_writes_only_json_and_reports_omitted_edges(self) -> None:
        document = {**gate_result.error_document(None, "fixture"), "scope": "full",
                    "changed_paths": ["src/hello.ts"]}
        document["history"] = {
            "status": "measured", "files": {}, "functions": [],
            "coupling": [{"left": "src/hello.ts", "right": "old.ts", "shared_revisions": 1, "degree": 50}],
        }
        source = self.add_file("example.json", json.dumps(document))
        destination = self.base / "example.cc.json"
        result = self.run_qg("map", str(source), "--codecharta", "--output", str(destination),
                             include_repo=False, cwd=self.base)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(result.stdout, "")
        self.assertIn("omitted edges (total=1", result.stderr)
        self.assertIn("absent files=1", result.stderr)
        exported = json.loads(destination.read_text(encoding="utf-8"))
        self.assertEqual(set(exported), {"meta", "files", "lenses"})
        self.assertEqual(exported["meta"]["projectName"], "example")
        self.assertEqual(exported["meta"]["apiVersion"], "2.1")
        self.assertEqual(exported["lenses"]["dependency"]["edges"], [])
        self.assertEqual(exported["files"][0]["children"][0]["children"][0]["name"], "hello.ts")

    def test_codecharta_invalid_path_leaves_destination_untouched(self) -> None:
        document = {**gate_result.error_document(None, "fixture"), "scope": "full",
                    "changed_paths": ["src/invalid\udcff.ts"]}
        source = self.add_file("example.json", json.dumps(document))
        destination = self.base / "example.cc.json"
        destination.write_text("previous export", encoding="utf-8")
        result = self.run_qg("map", str(source), "--codecharta", "--output", str(destination),
                             include_repo=False, cwd=self.base)
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(result.stdout, "")
        self.assertIn(repr(report_array(document, "changed_paths")[0]), result.stderr)
        self.assertEqual(destination.read_text(encoding="utf-8"), "previous export")


class RecordCliTests(FixtureCase):
    def test_record_usage_errors(self) -> None:
        request = ("--record", "detail", "--reason", "seed debt")
        cases = (
            (request, "--full"),
            (("--full", "--record", "detail"), "--reason"),
            (("--full", "--record", "detail", "--reason", "  "), "non-empty --reason"),
            (("--full", "--reason", "seed"), "requires --record"),
            (
                ("--full", "--record", "no_debt", "--reason", "seed"),
                "elimination, architecture, interface, shape, detail",
            ),
            (("--full", *request, "--base", "HEAD"), "cannot be combined with --base"),
            (("--full", *request, "--only", "smoke"), "cannot be combined with --only"),
            (("--full", *request, "--policy-from", "/unused"), "cannot be combined with --policy-from"),
            (("--full", *request, "--prune", "all"), "cannot be combined with --prune"),
        )
        for args, diagnostic in cases:
            with self.subTest(args=args):
                result = self.run_qg("check", *args)
                self.assertEqual(result.returncode, 2, output(result))
                self.assertIn(diagnostic, result.stderr)
