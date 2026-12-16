"""Exercise fix guidance through the check command and its repository map."""
from __future__ import annotations

import json
import subprocess
from collections.abc import Iterable
from unittest import mock

from quality_gate import checks, gate_result
from quality_gate.adapters import ADAPTERS
from quality_gate.json_input import load_json, mapping
from quality_gate.policy import STANDALONE_BUILTINS
from support import (
    BASE_CONFIG, FixtureCase, fixture_check, output, report_object, report_rows, stub_check_result,
)

__all__ = ()

_GENERAL = '[general]\norder = ["order"]\nprinciples = ["principles"]\nrefused = ["refused"]\n'
_ADAPTER = 'principle = "principle"\nfixes = ["fix"]\nrefused = ["refused"]\n'


class GuidanceTests(FixtureCase):
    def reject_smoke(self) -> None:
        """Make the fixture's configured command fail."""
        self.write_config(BASE_CONFIG.replace("print(1)", "raise SystemExit(1)"))

    def test_rejected_check_prints_fix_guidance(self) -> None:
        """Print the adapter's principle and refusals before the final verdict."""
        self.reject_smoke()
        argv = self.gate_arguments(("check",), repo=None, include_repo=True)
        result = subprocess.run(
            [*self.python_prefix(), str(self.fixture_runner()), *argv],
            cwd=self.repo, env=self.env(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, timeout=30,
        )
        self.assertEqual(result.returncode, 1, result.stdout)
        lines = result.stdout.splitlines()
        self.assertIn(
            "smoke: Make the command verify a real guarantee and reliably signal success or failure.", lines,
        )
        self.assertEqual(lines.count("Fix order:"), 1)
        self.assertEqual(lines.count("Principles:"), 1)
        self.assertIn(
            "  1. Remove redundant work when another check already proves the same guarantee.", lines,
        )
        self.assertIn("Never:", lines)
        self.assertIn("  Never:", lines)
        self.assertEqual(lines[-1], "check: failed (smoke)")

        from quality_gate.guidance import fix_lines, load_guidance, run_guidance

        catalog = run_guidance(load_guidance(ADAPTERS), ("inventory", "command", "command"))
        self.assertEqual(list(catalog["adapters"]), ["inventory", "command"])
        from dataclasses import replace

        failures = [
            replace(stub_check_result(fixture_check("smoke"), 1, satisfied=False), outcome="fail"),
            stub_check_result(fixture_check("other"), 1),
        ]
        self.assertEqual(fix_lines(catalog, failures), lines[lines.index("Fix order:"):-1])

    def test_failures_rank_by_severity_with_one_command_for_each_unmeasured_check(self) -> None:
        from dataclasses import replace

        from quality_gate.guidance import fix_lines, load_guidance, run_guidance

        def unsatisfied(name: str) -> gate_result.CheckResult:
            return stub_check_result(fixture_check(name), 1, satisfied=False)

        catalog = run_guidance(load_guidance(ADAPTERS), ("command",))
        finding = replace(unsatisfied("finding"), outcome="fail")
        lines = fix_lines(catalog, [
            replace(
                unsatisfied("later"), outcome="unsupported", reason="skipped because first failed",
                caused_by=["first"],
            ),
            finding,
            replace(
                unsatisfied("tool"), outcome="unsupported",
                reason="ruff is not installed; run 'python3 -I qg.py tools fetch'",
            ),
            replace(unsatisfied("reader"), outcome="unsupported", reason="javascript: no lint reader"),
            replace(
                unsatisfied("first"), outcome="error", execution="error", reason="cannot read bad.py: boom",
            ),
        ])
        advice = catalog["adapters"]["command"]
        expected = [
            "first: error: cannot read bad.py: boom",
            "  Command: python3 -I qg.py check --only first",
            "tool: not measured: ruff is not installed; run 'python3 -I qg.py tools fetch'",
            "  Command: python3 -I qg.py tools fetch",
            "reader: not measured: javascript: no lint reader",
            "  Command: python3 -I qg.py check --only reader",
            f"finding: {advice['principle']}",
            *(f"  {index}. {fix}" for index, fix in enumerate(advice["fixes"], 1)),
            "  Never:", *(f"    - {item}" for item in advice["refused"]),
            "later: not measured: skipped because first failed",
            "  Command: python3 -I qg.py check --only later",
        ]
        self.assertEqual(lines[-len(expected):], expected)
        self.assertEqual(finding.gap_lines(), [])
        self.assertEqual(
            replace(finding, execution="error", reason="boom").gap_lines(),
            ["finding: error: boom", "  Command: python3 -I qg.py check --only finding"],
        )

    def test_finding_lines_and_json_name_kind_and_subject(self) -> None:
        from quality_gate.ratchet import Finding, FindingResult, _format_failure

        finding = Finding(subject="pkg/mod.py", value=3.0, location="pkg/mod.py:7", kind="occurrence")
        self.assertEqual(
            _format_failure("check", finding, 0.0, None),
            "check: occurrence: pkg/mod.py: value 3 exceeds threshold 0 at pkg/mod.py:7",
        )
        row = FindingResult(
            subject="pkg/mod.py", value=3.0, threshold=0.0, blocking=True,
            location="pkg/mod.py:7", kind="occurrence",
        ).to_json()
        self.assertEqual(row["kind"], "occurrence")
        self.assertEqual(row["subject"], "pkg/mod.py")

    def assert_report_guidance(self, document: dict[str, object]) -> dict[str, object]:
        """Check that guidance covers every adapter represented in the report."""
        self.assertIn("guidance", document)
        guidance = report_object(document, "guidance")
        general = report_object(guidance, "general")
        self.assertEqual(set(general), {"order", "principles", "refused"})
        self.assertEqual(
            set(report_object(guidance, "adapters")),
            {row["adapter"] for row in report_rows(document, "checks")},
        )
        return guidance

    def test_run_and_snapshot_include_guidance_for_each_check_adapter(self) -> None:
        """Project and validate the run's complete set of adapter guidance."""
        snapshot = self.base / "map.json"
        result, document = self.run_json("--map", str(snapshot))
        self.assertEqual(result.returncode, 0, output(result))
        guidance = self.assert_report_guidance(document)
        projected = report_object(json.loads(snapshot.read_text(encoding="utf-8")))
        self.assertEqual(self.assert_report_guidance(projected), guidance)
        self.assertNotIn("Never:", result.stderr)

        from quality_gate.guidance import validate_field

        saved = {key: value for key, value in document.items() if key != "guidance"}
        error_with_null = {**saved, "decision": "error", "guidance": None}
        with self.assertRaisesRegex(ValueError, "guidance"):
            validate_field(mapping(load_json(json.dumps(error_with_null)), "check result"))

        for malformed, expected in (
            (saved, "guidance"),
            ({**saved, "guidance": {**guidance, "general": {"order": []}}}, "general.order"),
            ({**saved, "guidance": {**guidance, "adapters": {}}}, "adapters."),
        ):
            with self.subTest(expected=expected), self.assertRaisesRegex(ValueError, expected):
                self.project_report(malformed)
        self.assertNotIn("guidance", self.project_report({**saved, "decision": "error"}))

        survey = self.base / "survey.json"
        result = self.run_qg("survey", "--map", str(survey))
        self.assertEqual(result.returncode, 0, output(result))
        self.assert_report_guidance(report_object(json.loads(survey.read_text(encoding="utf-8"))))

    def project_report(self, document: dict[str, object]) -> dict[str, object]:
        """Project a supplied run document through the saved-result boundary."""
        return gate_result.project_repository_map(
            json.dumps(document), checks.DECISION_MESSAGES, adapters=ADAPTERS,
        )

    def assert_guidance_refused(self, contents: str | None, expected: str) -> None:
        """Run the command with a temporary catalog containing the specified defect."""
        path = self.base / ("missing.toml" if contents is None else "guidance.toml")
        if contents is not None:
            path.write_text(contents, encoding="utf-8")

        def read_catalog(adapters: Iterable[str]) -> object:
            from quality_gate.guidance import load_guidance

            return load_guidance(adapters, path=path)

        with mock.patch.object(checks, "load_guidance", side_effect=read_catalog, create=True):
            result, document = self.run_json()
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(document["decision"], "error")
        self.assertNotIn("guidance", document)
        self.assertIn(expected, result.stderr)
        self.assertIn("expected ", result.stderr)
        self.assertIn("got ", result.stderr)

    def adapter_tables(self, *, omit: str = "") -> str:
        """Generate fixture catalog entries from the registered names."""
        return "".join(
            f"\n[adapters.{name}]\n{_ADAPTER}" for name in (*ADAPTERS, *STANDALONE_BUILTINS) if name != omit
        )

    def test_missing_adapter_guidance_is_a_configuration_error(self) -> None:
        """Refuse missing files, tables, and invalid required values."""
        tables = self.adapter_tables()
        for contents, expected in (
            (_GENERAL + self.adapter_tables(omit="command"), "adapters.command"),
            (None, "expected a guidance file, got missing"),
            (tables, "general: expected a table, got missing"),
            (_GENERAL, "adapters: expected a table, got missing"),
            (_GENERAL.replace('order = ["order"]\n', "") + tables, "general.order"),
            (_GENERAL.replace('["order"]', "[]") + tables, "general.order"),
            (_GENERAL.replace('["order"]', '[" "]') + tables, "general.order[0]"),
            (_GENERAL.replace('["order"]', "[1]") + tables, "general.order"),
            (_GENERAL + tables.replace('principle = "principle"', 'principle = ""'), "principle"),
        ):
            with self.subTest(expected=expected):
                self.assert_guidance_refused(contents, expected)

    def test_unknown_guidance_key_or_adapter_is_a_configuration_error(self) -> None:
        """Identify unknown fields and adapter names in the configuration error."""
        text = _GENERAL + self.adapter_tables()
        for defect, expected in (
            ("unexpected = true\n", "adapters.hygiene.unexpected"),
            ("\n[adapters.unregistered]\n", "adapters.unregistered"),
        ):
            with self.subTest(expected=expected):
                self.assert_guidance_refused(text + defect, expected)

    def test_guidance_that_suggests_a_gaming_remedy_is_refused(self) -> None:
        text = _GENERAL + self.adapter_tables()
        for remedy in (
            "Add a baseline entry.", "Raise the threshold.", "Suppress the finding.",
            "Exclude the file.", "Reclassify the input.", "Write a test only to satisfy the rule.",
        ):
            for defect, expected in (
                (text.replace('["order"]', f'["{remedy}"]'), "general"),
                (text.replace('principle = "principle"', f'principle = "{remedy}"'), "adapters."),
            ):
                with self.subTest(remedy=remedy, expected=expected):
                    refusal = f"expected a remedy that fixes the finding, got '{remedy}'"
                    self.assert_guidance_refused(defect, refusal)
