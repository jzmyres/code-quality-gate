"""CLI tests for the offline repository map command."""
from __future__ import annotations

import json
import tomllib
from hashlib import sha256
from subprocess import CompletedProcess

from support import FixtureCase, baseline_text, output, report_rows
from test_python_crap import crap_config
from test_speculative_generality import CHECK, CONFIG

from quality_gate import gate_result

__all__ = ()


class StaleBaselineCliTests(FixtureCase):
    def generality_baseline(self, *paths: str) -> list[str]:
        name = "quality-gate-speculative-generality.toml"
        self.write_config(CONFIG.replace(
            f'checks = ["{CHECK}"]', f'checks = ["smoke", "{CHECK}"]',
        ) + f'baseline = "{name}"\n')
        subjects = [f"{path}:speculative-generality/{'a' * 64}" for path in paths]
        self.add_file(name, baseline_text(
            [{"subject": subject, "reason": "existing exception"} for subject in subjects],
            check=CHECK, metric_version="speculative-generality/1",
        ))
        self.commit_all()
        return subjects

    def crap_baseline(self) -> str:
        (self.repo / "a.py").unlink()
        self.add_file("pkg/__init__.py", "")
        self.add_file("tests/test_sample.py", "import unittest\n\n"
                      "class Sample(unittest.TestCase):\n"
                      "    def test_ok(self):\n"
                      "        self.assertEqual(1, 1)\n")
        self.write_config(crap_config())
        subject = "pkg/deleted.py:removed"
        self.add_file("quality-gate-crap.toml", baseline_text(
            [{"subject": subject, "reason": "removed function"}],
            check="crap", metric_version="python-lines/1",
        ))
        self.commit_all()
        return subject

    def test_crap_blocks_on_a_deleted_file(self) -> None:
        subject = self.crap_baseline()
        result, document = self.run_json("--only", "crap", env=self.default_tool_env())
        self.assert_stale(
            result, document, "crap", ("quality-gate-crap.toml", subject),
        )

    def test_generality_blocks_on_a_deleted_file(self) -> None:
        subject, = self.generality_baseline("deleted.py")
        result, document = self.run_json("--only", CHECK)
        self.assert_stale(
            result, document, CHECK, ("quality-gate-speculative-generality.toml", subject),
        )
        subjects = self.generality_baseline("deleted.py", "also-deleted.py")
        record, _ = self.run_json("--full", "--record", "detail", "--reason", "seed detail debt")
        self.assertEqual(record.returncode, 1, output(record))
        diagnostic = next(line for line in record.stderr.splitlines()
                          if line.startswith("check: record detail:"))
        self.assertIn("prune stale baseline entries before recording", diagnostic)
        self.assertIn(f"{CHECK} (", diagnostic)
        self.assertIn("quality-gate-speculative-generality.toml", diagnostic)
        self.assertIn("expected zero stale entries, found 2", diagnostic)
        for subject in subjects:
            self.assertIn(subject, diagnostic)

    def assert_stale(
        self, result: CompletedProcess[str], document: dict[str, object], check_id: str,
        baseline_entry: tuple[str, str],
    ) -> None:
        name, subject = baseline_entry
        stderr = result.stderr
        self.assertEqual(result.returncode, 1, stderr)
        self.assertIn("stale baseline entry", stderr)
        self.assertIn(name, stderr)
        self.assertIn(subject, stderr)
        self.assertIn(f"python3 -I qg.py check --prune {check_id}", stderr)
        check = self.check_by_id(document, check_id)
        self.assertFalse(check["satisfied"])
        finding, = report_rows(check, "findings")
        self.assertEqual(finding["subject"], subject)
        self.assertTrue(finding["blocking"])

    def test_prune_drops_stale_entries(self) -> None:
        self.crap_baseline()
        name = "quality-gate-crap.toml"
        original = self.read_file(name)
        for target in ("crap", "all"):
            with self.subTest(target=target):
                self.add_file(name, original)
                result, document = self.run_json("--prune", target, env=self.default_tool_env())
                self.assertEqual(result.returncode, 0, output(result))
                self.assertNotIn("entry", tomllib.loads(self.read_file(name)))
                self.assertEqual(self.check_by_id(document, "crap")["resolved_baseline_entries"],
                                 ["pkg/deleted.py:removed"])

    def test_existing_unselected_file_stays_unmeasured_after_prune(self) -> None:
        subject, = self.generality_baseline("README.md")
        name = "quality-gate-speculative-generality.toml"
        result, document = self.run_json("--prune", CHECK)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(self.check_by_id(document, CHECK)["unmeasured_baseline_entries"], [subject])
        loaded = tomllib.loads(self.read_file(name))
        self.assertEqual([entry["subject"] for entry in loaded["entry"]], [subject])

    def test_prune_refuses_when_the_check_has_another_failure(self) -> None:
        self.generality_baseline("deleted.py")
        self.add_file("a.py", 'handlers = {"x": print}\nhandlers.get("x")\n')
        name = "quality-gate-speculative-generality.toml"
        original = self.read_file(name)
        result, document = self.run_json("--prune", CHECK)
        self.assertEqual(result.returncode, 1, output(result))
        self.assertFalse(self.check_by_id(document, CHECK)["satisfied"])
        self.assertIn("stale baseline entry", result.stderr)
        self.assertIn("prune refused", result.stderr)
        self.assertEqual(self.read_file(name), original)

    def test_prune_can_remove_the_last_selected_file_entry(self) -> None:
        removed, kept = self.generality_baseline("a.py", "README.md")
        (self.repo / "a.py").unlink()
        config = self.read_file("quality-gate.toml")
        python_class = config[config.index("[classes.python]"):config.index("[classes.doc]")]
        self.write_config(config.replace(python_class, "").replace(
            '[[rule]]\npattern = "[as]*"\nclass = "python"\nreason = "Python source"\n\n', "",
        ))
        result, document = self.run_json("--prune", CHECK)
        self.assertEqual(result.returncode, 0, output(result))
        check = self.check_by_id(document, CHECK)
        self.assertEqual(check["resolved_baseline_entries"], [removed])
        self.assertEqual(check["unmeasured_baseline_entries"], [kept])
        loaded = tomllib.loads(self.read_file("quality-gate-speculative-generality.toml"))
        self.assertEqual([entry["subject"] for entry in loaded["entry"]], [kept])

    def test_advisory_stale_entry_blocks_and_prunes_with_earlier_debt(self) -> None:
        self.generality_baseline("deleted.py", "a.py")
        self.write_config(self.read_file("quality-gate.toml").replace(
            f'adapter = "{CHECK}"\ntier = 1\nenforcement = "enforced"',
            f'adapter = "{CHECK}"\ntier = 1\nenforcement = "advisory"',
        ).replace(
            "tests_pattern = ", 'layer = "architecture"\nbaseline = "earlier.toml"\ntests_pattern = ',
        ))
        self.add_file("earlier.toml", baseline_text(
            [{"subject": "command", "reason": "existing debt"}],
            check="smoke", metric_version="command-exit/1",
        ))
        self.commit_all()

        result, document = self.run_json("--only", CHECK)
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(self.check_by_id(document, CHECK)["enforcement"], "advisory")
        result, document = self.run_json("--prune", CHECK)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn("wait for active layer architecture", result.stderr)
        loaded = tomllib.loads(self.read_file("quality-gate-speculative-generality.toml"))
        self.assertEqual(len(loaded["entry"]), 1)
        self.assertTrue(loaded["entry"][0]["subject"].startswith("a.py:"))
        result, document = self.run_json("--only", CHECK)
        self.assertEqual(result.returncode, 0, output(result))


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
