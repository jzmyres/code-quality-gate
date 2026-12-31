"""Check the ledger and the repository map's debt and churn measurements."""
from __future__ import annotations

import dataclasses
import json
from dataclasses import dataclass
from pathlib import Path
from unittest import mock

from support import (
    BASE_CONFIG,
    FixtureCase,
    output,
    report_array,
    report_object,
    report_rows,
)
from support_adapters import STUB_ADAPTER
from typing import override

from quality_gate import adapters, checks, files, gate_result, policy
from quality_gate.adapter_core import AdapterContext
from quality_gate.adapters import load_config
from quality_gate.gate_result import CheckResult, CheckRun, LayerLedger
from quality_gate.thresholds import Finding, Location, ThresholdCriteria, evaluate

__all__ = ()


ALPHA = """def alpha(value):
    if value:
        if value > 1:
            if value > 2:
                return 3
    return 0
"""

BETA = """def beta(value):
    if value:
        if value > 1:
            return 2
    return 0
"""



@dataclass(frozen=True)
class _CeilingSpec:
    subjects: tuple[str, ...]


def _parse_ceiling(
    raw: policy.RawTable, root: Path, path: Path, full_key: str,
) -> policy.ParsedSpec:
    subjects = policy.PolicyTable(raw, path, full_key).string("subjects")
    return policy.ParsedSpec(_CeilingSpec(tuple(subjects.split())), "ceiling/1", ("static",), threshold=2)


def _run_ceiling(context: AdapterContext) -> CheckResult:
    """Measure identical subjects, of which only the accepted one has its own ceiling."""
    spec = context.check.spec
    assert isinstance(spec, _CeilingSpec)
    run = CheckRun(context.check, context.prefix)
    if spec.subjects == ("opaque",):
        return run.result("fail", reason="opaque fixture failure")
    findings = [
        Finding(f"pkg/beta.py:{name}", 5, "pkg/beta.py:1",
                locations=(Location("pkg/beta.py", 1, 1),), threshold=10 if name == "accepted" else None,
                rule="ceiling-stub/character")
        for name in spec.subjects
    ]
    return run.judge(findings, "ceiling fixture measured")


CEILING_ADAPTER = dataclasses.replace(
    STUB_ADAPTER, name="ceiling-stub", keys=("subjects",), parse=_parse_ceiling, run=_run_ceiling,
    layer=policy.Layer.DETAIL,
)


def ceiling_config(subjects: str) -> str:
    return BASE_CONFIG.replace(
        '[checks.smoke]\nadapter = "source_chars"\n',
        f'[checks.ceiling]\nadapter = "ceiling-stub"\nsubjects = "{subjects}"',
    )


class DebtAgreementTests(FixtureCase):
    """The ledger and the map agree on which findings are debt."""

    @override
    def setUp(self) -> None:
        super().setUp()
        self.add_file("pkg/beta.py", BETA)
        registered = mock.patch.dict(adapters.ADAPTERS, {CEILING_ADAPTER.name: CEILING_ADAPTER})
        registered.start()
        self.addCleanup(registered.stop)

    def test_ranked_files_use_one_history_read_across_rename_and_merge(self) -> None:
        self.write_config(ceiling_config("ordinary"))
        (self.repo / "pkg/beta.py").rename(self.repo / "pkg/old.py")
        self.commit_all("original path")
        self.git("mv", "pkg/old.py", "pkg/beta.py")
        self.commit_all("rename")
        self.git("switch", "-c", "side")
        for number in range(2):
            self.add_file("pkg/beta.py", BETA + "\n" * (number + 1))
            self.commit_all("side edit")
        self.git("switch", "-")
        self.git("merge", "--no-ff", "side", "-m", "merge")
        with mock.patch.object(
            files.Repository, "run", autospec=True, side_effect=files.Repository.run,
        ) as git:
            result = self.run_qg(
                "check", "--json", "--map", str(self.base / "plan.json"), env=self.default_tool_env(),
            )
        document = self.parse_json(result)
        item, = report_rows(document, "next_items")
        logs = [call.args[1] for call in git.call_args_list if call.args[1][0] == "log"]
        self.assertEqual(len(logs), 1, logs)
        self.assertEqual(item["churn"], 2, document["history"])
        self.assertNotIn("worklist_churn", document)

    def reports(self, config: str) -> tuple[dict[str, object], list[dict[str, object]]]:
        """Return the check ledger, and the plans of the live and the saved-result map."""
        self.write_config(config)
        self.commit_all("debt policy")
        live = self.base / "live.json"
        checked = self.run_qg("check", "--json", "--map", str(live), env=self.default_tool_env())
        self.assertIn(checked.returncode, (0, 1), output(checked))
        document = self.parse_json(checked)
        self.assertTrue(live.is_file(), output(checked))
        findings: list[dict[str, object]] = []
        for check in report_rows(document, "checks"):
            rows = report_rows(check, "findings")
            if not rows and (check["execution"], check["outcome"]) == ("completed", "fail"):
                rows = [{"subject": "check", "message": check["reason"]}]
            findings.extend(
                {"check": check["id"], **finding}
                for finding in rows
                if finding.get("blocking", check["outcome"] == "fail")
            )
        listed = {
            "layers": document["layers"],
            "active_layer": document["active_layer"],
            "findings": findings,
        }
        saved = gate_result.project_repository_map(
            checked.stdout, checks.DECISION_MESSAGES, adapters=adapters.ADAPTERS,
        )
        plans = [report_object(report_object(json.loads(live.read_text(encoding="utf-8"))), "plan"),
                 report_object(saved, "plan")]
        return listed, plans

    def detail_layer(self, report: dict[str, object]) -> dict[str, object]:
        return next(row for row in report_rows(report, "layers") if row["name"] == "detail")

    def test_an_accepted_ceiling_is_recorded_and_creates_no_work(self) -> None:
        listed, plans = self.reports(ceiling_config("accepted"))
        ledger = self.detail_layer(listed)
        self.assertEqual((ledger.get("accepted"), ledger["debt"]), ({"ceiling": 1}, 0))
        self.assertEqual((listed["findings"], listed["active_layer"]), ([], None))
        for plan in plans:
            self.assertIsNone(plan["active_layer"])
            self.assertEqual([row["checks"] for row in report_rows(plan, "layers")], [[]] * 5)
            self.assertEqual(plan["unlayered_checks"], [])

    def test_only_the_ordinary_entry_beside_an_accepted_one_is_debt(self) -> None:
        listed, plans = self.reports(ceiling_config("accepted ordinary"))
        ledger = self.detail_layer(listed)
        self.assertEqual(
            (ledger.get("accepted"), ledger["findings"], ledger["debt"]),
            ({"ceiling": 1}, {"ceiling": 1}, 1),
        )
        ordinary = ["pkg/beta.py:ordinary"]
        self.assertEqual([row["subject"] for row in report_rows(listed, "findings")], ordinary)
        for plan in plans:
            layer = self.detail_layer(plan)
            check, = report_rows(layer, "checks")
            self.assertEqual(
                check["reasons"], [{"kind": "blocking", "count": 1, "reason": "blocking findings"}],
            )
            self.assertEqual([row["subject"] for row in report_rows(check, "top_items")], ordinary)
            self.assertEqual([row["subject"] for row in report_rows(layer, "worklist")], ordinary)

    def test_the_map_counts_an_opaque_failure_as_the_ledger_does(self) -> None:
        listed, plans = self.reports(ceiling_config("opaque").replace("checks.ceiling", "checks.smoke"))
        self.assertEqual(self.detail_layer(listed)["findings"], {"smoke": 1})
        self.assertEqual(len(report_array(listed, "findings")), 1)
        for plan in plans:
            check, = report_rows(self.detail_layer(plan), "checks")
            reason, = report_rows(check, "reasons")
            self.assertEqual((reason["kind"], reason["count"], check["count"]), ("check failure", 1, 1))
            self.assertNotEqual(reason["reason"], "blocking findings")

    def test_acceptance_starts_above_the_threshold_and_ends_at_the_ceiling(self) -> None:
        values = {"within threshold": 2, "above threshold": 3, "at ceiling": 10, "breached": 11}
        measured = evaluate(
            [Finding(name, value, "a.py:1", threshold=10, rule="crap/score")
             for name, value in values.items()],
            criteria=ThresholdCriteria(
                threshold=2, prefix="check: ceiling",
            ),
        )
        rows = [finding.to_json() for finding in measured.findings]
        self.assertEqual(
            [(row["subject"], row.get("accepted", False), row["blocking"]) for row in rows],
            [("within threshold", False, False), ("above threshold", True, False),
             ("at ceiling", True, False), ("breached", False, True)],
        )

    def test_result_report_and_map_take_the_same_ranked_items(self) -> None:
        self.write_config(ceiling_config("ordinary"))
        self.commit_all("debt policy")
        mapping = self.base / "map.json"
        result = self.run_qg(
            "check", "--json", "--map", str(mapping), env=self.default_tool_env(),
        )
        self.assertEqual(result.returncode, 1, output(result))
        document = self.parse_json(result)
        self.assertIn("next_items", document)
        items = report_rows(document, "next_items")
        self.assertEqual([row["subject"] for row in items], ["pkg/beta.py:ordinary"])
        self.assertEqual(
            (items[0]["check"], items[0]["value"], items[0]["threshold"], items[0]["location"]),
            ("ceiling", 5, 2, "pkg/beta.py:1"),
        )
        self.assertIn(
            "  1. ceiling pkg/beta.py:1: ceiling-stub/character: pkg/beta.py:ordinary: "
            "value 5 exceeds bound 2",
            result.stderr,
        )
        snapshot = report_object(json.loads(mapping.read_text(encoding="utf-8")))
        active = next(
            row for row in report_rows(snapshot, "plan", "layers") if row["status"] == "active"
        )
        worklist, = report_rows(active, "worklist")
        self.assertEqual(
            (worklist["check"], worklist["subject"], worklist["value"], worklist["location"]),
            (items[0]["check"], items[0]["subject"], items[0]["value"], items[0]["location"]),
        )
        self.assertEqual(worklist["churn_x_value"], items[0]["churn_x_value"])

    def test_a_raw_finding_that_does_not_block_is_no_debt(self) -> None:
        self.write_config(ceiling_config("accepted"))
        rows: list[gate_result.FindingDocument] = [
            {"subject": "reported", "blocking": False}, {"subject": "blocking", "blocking": True},
        ]
        config = load_config(self.repo)
        result = CheckRun(config.checks["ceiling"], "check: ceiling").result(
            "fail", findings=rows, reason="fixture failure",
        )
        self.assertEqual(result.remaining_findings(), rows[1:])
        detail = next(row for row in LayerLedger.measure(config, [result]).rows if row.name == "detail")
        self.assertEqual(detail.debt, 1)
