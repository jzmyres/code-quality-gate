"""Exercise the run-state layout and JSON exchange with batch children."""
from __future__ import annotations

import json
import sys

from support import GATE, FixtureCase

from quality_gate.adapter_core import ElispTestsSpec
from quality_gate.elisp_batch import batch_command
from quality_gate.elisp_tests import probe_suite
from quality_gate.json_input import load_json
from quality_gate.run_state import READ_MANIFEST, RunState, read_result
from quality_gate.runner import read_child
from quality_gate.suite_probe import _ProbeRequest

__all__ = ()


class RunStateTests(FixtureCase):
    """Check persisted inputs and results against their existing readers."""

    def test_source_manifest_round_trip(self) -> None:
        """Read the generated manifest in batch Emacs and retain its missing-file error."""
        state = RunState(self.base)
        files = ["source-é.el"]
        manifest = state.write_source_manifest(files, ensure_ascii=False)
        self.assertEqual(manifest, self.base / "files.json")
        self.assertEqual(manifest.read_text(encoding="utf-8"), '["source-é.el"]')
        form = f"(progn (require 'json) {READ_MANIFEST} (princ (json-encode (qg-reader-manifest))))"
        command = [*batch_command("emacs", None, form), str(manifest)]
        self.assertEqual(json.loads(read_child(command, cwd=self.repo, budget=30)), files)
        manifest.unlink()
        with self.assertRaisesRegex(OSError, r"Opening input file.*files\.json"):
            read_child(command, cwd=self.repo, budget=30)

    def test_request_round_trip(self) -> None:
        """Replay a selection in the Python child and retain its malformed-request error."""
        state = RunState(self.base)
        source = "example.txt"
        self.add_file(source, ">>> 1 + 2\n3\n")
        name = f"{source}::1"
        request = state.write_request({name: source})
        self.assertEqual(request, self.base / "request.json")
        probe = GATE / "quality_gate" / "suite_probe.py"
        command = [sys.executable, "-I", "-B", str(probe), "doctest", str(request), str(state.result), source]
        read_child(command, cwd=self.repo, budget=30)
        self.assertEqual(read_result(state.result, load_json), {
            "tests": {name: source}, "outcomes": {name: "passed"}, "collection_errors": {},
            "definitions": {}, "assertions": {}, "failures": {}, "collection_failures": {},
        })
        request.write_text("{", encoding="utf-8")
        with self.assertRaisesRegex(OSError, r"JSONDecodeError: Expecting property name"):
            read_child(command, cwd=self.repo, budget=30)

    def test_probe_request_parses_discovery_and_replay(self) -> None:
        """Read both supported selection forms from the persisted request."""
        state = RunState(self.base)
        for selection in (None, {"example.txt::1": "example.txt"}):
            with self.subTest(selection=selection):
                request = state.write_request(selection)
                arguments = ["-v", "example.txt"]
                parsed = _ProbeRequest.parse(["doctest", str(request), str(state.result), *arguments])
                self.assertEqual(parsed, _ProbeRequest("doctest", selection, state.result, arguments))

    def test_probe_request_rejects_invalid_selections(self) -> None:
        """Reject malformed requests before a test probe reads the selection."""
        cases = (
            ("[]", ValueError, "expected a test selection"),
            ('{"example.txt::1": 1}', ValueError, "expected a test selection"),
            ("\ufeffnull", json.JSONDecodeError, "Unexpected UTF-8 BOM"),
        )
        for content, error_type, message in cases:
            with self.subTest(content=content):
                request = self.add_file("request.json", content)
                argv = ["doctest", str(request), str(self.base / "result.json"), "example.txt"]
                with self.assertRaisesRegex(error_type, message):
                    _ProbeRequest.parse(argv)

    def test_result_round_trip(self) -> None:
        """Keep the merged report encoding and the readers' JSON validation rules."""
        state = RunState(self.base)
        document = {"selected": 1, "emacs_version": "30.1"}
        report = state.write_merged_result(document)
        self.assertEqual(report, self.base / "result.json")
        self.assertEqual(report.read_text(encoding="utf-8"), '{"emacs_version":"30.1","selected":1}')
        self.assertEqual(read_result(report, load_json), document)
        report.write_text('{"selected":0,"selected":1}', encoding="utf-8")
        with self.assertRaisesRegex(ValueError, r"expected unique JSON object names"):
            read_result(report, load_json)
        self.assertEqual(read_result(report, json.loads), {"selected": 1})

    def test_ert_request_round_trip(self) -> None:
        """Run the selected ERT case while loading the rest of its suite."""
        suite = "tests-a.el"
        other = "tests-z.el"
        self.add_file(suite, (
            f'(load (expand-file-name "{other}"))\n'
            '(ert-deftest picked () (should (ert-test-boundp \'excluded)))\n'
            '(ert-run-tests-batch-and-exit t)\n'
        ))
        self.add_file(other, "(ert-deftest excluded () (should nil))\n")
        spec = ElispTestsSpec(suite=suite, load_path=(), emacs="emacs", budget_seconds=30)
        discovery = probe_suite(self.repo, spec, self.base, None)
        self.assertEqual(discovery.collection_errors, {})
        self.assertEqual(discovery.tests, {"picked": suite, "excluded": other})
        selection = {"picked": suite}
        replay = probe_suite(self.repo, spec, self.base, selection)
        self.assertEqual(replay.collection_errors, {})
        self.assertEqual(replay.outcomes, {"picked": "passed"})
        self.assertEqual(
            json.loads((self.base / "request.json").read_text(encoding="utf-8")),
            {"tests": selection, "excluded": []},
        )

    def test_test_files_round_trip(self) -> None:
        """Validate the run-state defining-file manifest independently of the ERT probe."""
        state = RunState(self.base)
        self.assertEqual(state.read_test_files(strict=False), set())
        state.write_test_files(set())
        self.assertEqual(state.read_test_files(strict=True), set())
        state.write_test_files({"tests/z.el", "tests/a.el"})
        self.assertEqual(state.test_files.read_text(encoding="utf-8"), '["tests/a.el", "tests/z.el"]')
        self.assertEqual(state.read_test_files(strict=True), {"tests/a.el", "tests/z.el"})
        state.test_files.write_text("[1]", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, r"test-files\.json: expected str"):
            state.read_test_files(strict=True)
