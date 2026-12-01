"""CLI tests for the offline repository map command."""
from __future__ import annotations

import json
from hashlib import sha256

from support import FixtureCase, output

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
        for contents in (None, "{", "{}", '{"decision": "unknown"}'):
            with self.subTest(contents=contents):
                if contents is not None:
                    source.write_text(contents, encoding="utf-8")
                result = self.run_qg("map", str(source), include_repo=False, cwd=self.base)
                self.assertEqual(result.returncode, 2, output(result))
                self.assertIn(str(source), result.stderr)
                self.assertEqual(result.stdout, "")

        source.write_text('{"schema": 3, "schema": 3}', encoding="utf-8")
        result = self.run_qg("map", str(source), include_repo=False, cwd=self.base)
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn(str(source), result.stderr)
        self.assertIn("duplicate name 'schema'", result.stderr)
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

    def test_map_preserves_snapshot_and_rejects_codecharta_flag(self) -> None:
        edge = {"source": "src/café.ts", "target": "helper.ts", "line": 1, "kind": "import"}
        check = {
            "execution": "completed", "outcome": "pass", "satisfied": True, "reason": None, "findings": [],
        }
        document = {
            **gate_result.error_document(None, "fixture"),
            "scope": "full",
            "checks": [
                {**check, "id": "module-contracts", "adapter": "module-contracts",
                 "measurement": {"edges": [edge, edge], "modules": ["src/café.ts", "helper.ts"]}},
                {**check, "id": "module-graph", "adapter": "module_graph",
                 "measurement": {"edges": [edge, {**edge, "line": 3}]}},
            ],
        }
        source = self.add_file("result.json", json.dumps(document))
        destination = self.base / "map.json"

        stdout = self.run_qg("map", str(source), include_repo=False, cwd=self.base)
        written = self.run_qg(
            "map", str(source), "--output", str(destination), include_repo=False, cwd=self.base,
        )
        self.assertEqual(stdout.returncode, 0, output(stdout))
        self.assertEqual(written.returncode, 0, output(written))
        self.assertEqual(stdout.stderr, "")
        self.assertEqual(written.stderr, "")
        self.assertEqual(written.stdout, "")
        snapshot = destination.read_bytes()
        self.assertEqual(stdout.stdout.encode("utf-8"), snapshot)
        base_snapshot_sha256 = "522078c42ea739e6ba21378cbb2c00bb36b788a664634b4bd3432f8f3b7006e5"
        self.assertEqual(sha256(snapshot).hexdigest(), base_snapshot_sha256)

        rejected = self.run_qg("map", str(source), "--codecharta", include_repo=False, cwd=self.base)
        self.assertEqual(rejected.returncode, 2, output(rejected))
        self.assertIn("unrecognized arguments: --codecharta", rejected.stderr)
        self.assertEqual(rejected.stdout, "")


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
