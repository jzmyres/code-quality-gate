"""Unit tests for gate identity and check result reporting."""
from __future__ import annotations

import contextlib
import importlib
import io
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from support import report_array
from support import GATE

from quality_gate.adapter_core import Measurement, Reporting

__all__ = ()

sys.path.insert(0, str(GATE))
gate_result = importlib.import_module("quality_gate.gate_result")
adapters = importlib.import_module("quality_gate.adapters")
checks = importlib.import_module("quality_gate.checks")
crap = importlib.import_module("quality_gate.crap")
runner = importlib.import_module("quality_gate.runner")
files = importlib.import_module("quality_gate.files")
policy = importlib.import_module("quality_gate.policy")
ratchet = importlib.import_module("quality_gate.ratchet")


def _result_file(test: unittest.TestCase, document: dict[str, object]) -> Path:
    temporary = tempfile.TemporaryDirectory()
    test.addCleanup(temporary.cleanup)
    path = Path(temporary.name) / "result.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


class ChangeCostReportingTests(unittest.TestCase):
    def test_change_cost_base_prefers_explicit_then_single_policy_then_scope(self) -> None:
        for override, policy_bases, error, expected in (
            (files.DiffBase("explicit", "cli"), {"main": ("policy", "")}, None, "explicit"),
            (None, {"main": ("policy", ""), "tag": ("policy", "")}, None, "policy"),
            (None, {"main": ("policy", ""), "tag": ("other", "")}, None, "scope"),
            (None, {"main": ("policy", "")}, policy.ConfigError("invalid override"), "scope"),
        ):
            with self.subTest(expected=expected):
                judged = files.DiffBaseOverride(base=override, policy_bases=policy_bases, error=error)
                scope = files.CheckScope("targeted", commit="scope", judged=judged)
                self.assertEqual(gate_result.change_cost_base(scope), expected)

    def test_summary_uses_one_line_with_only_nonzero_measured_fields(self) -> None:
        cost = {"lines_added": 2, "lines_removed": 0,
                "definitions_added": {"status": "not measured", "reason": "reader failed"}}
        self.assertEqual(gate_result.change_cost_line(cost), "check: change cost: lines_added=2")
        self.assertEqual(gate_result.change_cost_line({"lines_added": 0}), "check: change cost:")


class RepoMapProjectionTests(unittest.TestCase):
    def test_worklist_churn_records_each_rankable_path_once(self) -> None:
        check = policy.CheckDef(
            id="detail", adapter="python_crap", tier=1, enforcement="enforced",
            metric_version="fixture/1", evidence=(), spec=None, threshold=2, baseline=None,
        )
        result = gate_result.check_result(check, None, "fail", findings=[
            ratchet.FindingResult("ceiling", 3, 4, 2, "debt", "a.py:1", blocking=False,
                                  covered_by_baseline=True),
            ratchet.FindingResult("violation", 4, None, 2, None, "a.py:2", blocking=True),
            ratchet.FindingResult("measurement", 1, None, 2, None, "b.py:1", blocking=False),
        ])
        with mock.patch.object(gate_result, "worklist_file_churn", return_value=3) as churn:
            evidence = gate_result.measure_worklist_churn(GATE, "revision", [result])
        self.assertEqual(evidence, {"files": {"a.py": 3}, "errors": {}})
        churn.assert_called_once_with(GATE, "a.py", "revision")

    def test_missing_graph_checks_report_outcomes_and_keep_measured_edges(self) -> None:
        document: dict[str, object] = {**gate_result.error_document(None, "fixture"), "scope": "full"}
        skipped = {
            "id": "graph", "adapter": "module_graph", "execution": "not_run", "outcome": "unsupported",
            "satisfied": False, "reason": "driver unavailable", "findings": [],
        }
        finished = {
            "id": "tree", "adapter": "module_tree", "execution": "completed", "outcome": "pass",
            "satisfied": True, "reason": None, "findings": [], "measurement": {"modules": ["a.py"]},
        }
        document["checks"] = [skipped, finished]
        omissions = [
            {"check": "graph", "reason": "no edges measurement (execution not_run, outcome unsupported). "
                                        "driver unavailable"},
            {"check": "tree", "reason": "no edges measurement (execution completed, outcome pass)"},
        ]

        snapshot = gate_result.read_repository_map(
            _result_file(self, document), checks.DECISION_MESSAGES, adapters=adapters.ADAPTERS,
        )
        self.assertEqual(snapshot["not_measured"], omissions)
        self.assertEqual(snapshot["module_graph_edges"], {
            "status": "not measured",
            "reason": ", ".join(f"{row['check']}: {row['reason']}" for row in omissions),
        })

        edge = {"source": "a.py", "target": "b.py", "line": 1, "kind": "import"}
        report_array(document, "checks").append({
            **finished, "id": "module-contracts", "adapter": "module-contracts",
            "outcome": "fail", "satisfied": False, "measurement": {"edges": [edge]},
        })

        snapshot = gate_result.read_repository_map(
            _result_file(self, document), checks.DECISION_MESSAGES, adapters=adapters.ADAPTERS,
        )
        self.assertEqual(snapshot["module_graph_edges"], [
            {"source": "module_graph", "from": "a.py", "to": "b.py", "count": 1},
        ])
        self.assertEqual(snapshot["not_measured"], omissions)

    def test_projection_preserves_error_result_without_completed_checks(self) -> None:
        document = {
            **gate_result.error_document(None, "fixture failed"),
            **files.CheckScope("targeted", "main").report(),
        }
        snapshot = gate_result.read_repository_map(
            _result_file(self, document), checks.DECISION_MESSAGES, adapters=adapters.ADAPTERS,
        )
        self.assertEqual(snapshot["decision"], "error")
        self.assertEqual(snapshot["scope"], "targeted")
        self.assertEqual(snapshot["base"], "main")
        self.assertEqual(snapshot["checks"], [])
        self.assertEqual(snapshot["modules"][0]["files"], [])

    def test_projection_rejects_unknown_scope(self) -> None:
        document = {**gate_result.error_document(None, "fixture failed"), "scope": "unknown"}
        with self.assertRaisesRegex(ValueError, "invalid or missing scope"):
            gate_result.read_repository_map(
                _result_file(self, document), checks.DECISION_MESSAGES, adapters=adapters.ADAPTERS,
            )


class RepoMapHistoryTests(unittest.TestCase):
    def result(self) -> dict[str, object]:
        document: dict[str, object] = {**gate_result.error_document(None, "fixture"), "scope": "full"}
        check = {"execution": "completed", "outcome": "pass", "satisfied": True,
                 "reason": None, "findings": []}
        document["checks"] = [{
            **check, "id": "complexity", "adapter": "python_crap",
            "measurement": {"function_measurements": [{
                "path": "a.py", "subject": "a.py:f", "start_line": 1, "end_line": 3,
                "value": 2, "measurement": {"cc": 2, "coverage": 1},
            }]},
        }]
        return document

    def test_map_projects_history_and_calculates_hotspots(self) -> None:
        document = self.result()
        document["changed_paths"] = ["b.py"]
        churn = {"revisions": 5, "added": 20, "deleted": 7}
        function = {"revisions": 2, "added": 4, "deleted": 1}
        pair = {"left": "a.py", "right": "b.py", "shared_revisions": 5, "degree": 100}
        document["history"] = {
            "status": "measured", "files": {"a.py": churn, "b.py": churn},
            "functions": [{
                "path": "a.py", "subject": "a.py:f", "start_line": 1, "end_line": 3,
                "stopped": None, **function,
            }], "coupling": [pair],
        }

        snapshot = gate_result.read_repository_map(
            _result_file(self, document), checks.DECISION_MESSAGES, adapters=adapters.ADAPTERS,
        )

        first_file, second_file = snapshot["modules"][0]["files"]
        self.assertEqual(first_file["churn"], {"status": "measured", **churn})
        self.assertEqual(first_file["hotspot"], {"status": "measured", "score": 10})
        self.assertEqual(
            first_file["functions"][0]["churn"], {"status": "measured", **function, "stopped": None},
        )
        self.assertEqual(first_file["functions"][0]["hotspot"], {"status": "measured", "score": 4})
        self.assertEqual(second_file["hotspot"]["status"], "not measured")
        self.assertEqual(snapshot["edges"], [{"source": "history", **pair}])
        self.assertEqual(snapshot["hotspot_formula"], {
            "file": "revisions * sum(function complexity)", "function": "revisions * complexity",
        })

    def test_map_skips_history_for_files_absent_from_snapshot(self) -> None:
        churn = {"revisions": 3, "added": 8, "deleted": 2}
        for file_churn, function_rows in (
            ({"deleted.py": churn}, []),
            ({}, [{
                "path": "deleted.py", "subject": "deleted.py:f", "start_line": 1, "end_line": 3,
                "stopped": None, **churn,
            }]),
        ):
            with self.subTest(file_churn=bool(file_churn)):
                document = self.result()
                document["history"] = {
                    "status": "measured", "files": {"a.py": churn} | file_churn,
                    "functions": function_rows, "coupling": [],
                }

                snapshot = gate_result.read_repository_map(
                    _result_file(self, document), checks.DECISION_MESSAGES, adapters=adapters.ADAPTERS,
                )

                nodes = {node["path"]: node for module in snapshot["modules"] for node in module["files"]}
                self.assertEqual(set(nodes), {"a.py"})
                self.assertEqual(nodes["a.py"]["churn"], {"status": "measured", **churn})

    def test_map_rejects_an_invalid_history_status_or_reason(self) -> None:
        for report, field in (([], "report"), ({}, "status"), ({"status": "not measured"}, "reason")):
            with self.subTest(field=field):
                document = self.result()
                document["history"] = report
                with self.assertRaisesRegex(ValueError, f"history {field}"):
                    gate_result.read_repository_map(
                        _result_file(self, document), checks.DECISION_MESSAGES, adapters=adapters.ADAPTERS,
                    )

    def test_unavailable_history_is_explicit_on_files_and_functions(self) -> None:
        for reason in (None, "the policy declares no [history]", "git log: failed"):
            with self.subTest(reason=reason):
                document = self.result()
                unavailable = {
                    "status": "not measured", "reason": reason or "no history measurement in result",
                }
                if reason is None:
                    document.pop("history", None)
                else:
                    document["history"] = {**unavailable, "command": ["git", "log"]}
                snapshot = gate_result.read_repository_map(
                    _result_file(self, document), checks.DECISION_MESSAGES, adapters=adapters.ADAPTERS,
                )
                file, = snapshot["modules"][0]["files"]
                for node in (file, *file["functions"]):
                    self.assertEqual(node["churn"], unavailable)
                    self.assertEqual(node["hotspot"], unavailable)
                self.assertEqual(snapshot["edges"], [])


class NotMeasuredTests(unittest.TestCase):
    def test_not_measured_is_unsatisfied_even_for_an_advisory_check(self) -> None:
        check = policy.CheckDef(
            id="shape", adapter="shape", tier=1, enforcement="advisory",
            metric_version="python-shape/1", evidence=("duplication",), spec=None,
            threshold=0, baseline=None,
        )
        stderr = io.StringIO()
        reason = "fixture has no change to judge"
        with contextlib.redirect_stderr(stderr):
            result = gate_result.not_measured(check, time.monotonic(), "check: shape", reason)

        self.assertEqual(result.execution, "not_run")
        self.assertEqual(result.outcome, "unsupported")
        self.assertFalse(result.is_satisfied())
        self.assertEqual(result.reason, reason)
        self.assertIsNone(result.measurement)
        self.assertEqual(stderr.getvalue(), f"check: shape: not measured ({reason})\n")


class CrapMeasurementTests(unittest.TestCase):
    def test_function_report_keeps_passing_and_failing_scores_for_both_languages(self) -> None:
        rows = []
        for path, points, hits in (
            ("pkg/a.py", "statements", "executed"),
            ("lib/b.el", "points", "hits"),
        ):
            rows.append(Measurement(f"{path}:passes", path, 1, 3, 2, 2, 2,
                                         Reporting(points, hits, "no coverage")))
            rows.append(Measurement(f"{path}:fails", path, 4, 6, 3, 2, 0,
                                         Reporting(points, hits, "no coverage")))
        report = crap.report(crap.score(rows).findings)
        self.assertEqual(report["functions"], 4)
        by_subject = {row["subject"]: row for row in report["function_measurements"]}
        self.assertEqual(by_subject["pkg/a.py:passes"]["measurement"],
                         {"cc": 2, "statements": 2, "executed": 2, "coverage": 1})
        self.assertEqual(by_subject["lib/b.el:fails"], {
            "subject": "lib/b.el:fails", "path": "lib/b.el", "start_line": 4, "end_line": 6, "value": 12,
            "measurement": {"cc": 3, "points": 2, "hits": 0, "coverage": 0},
        })


class LayerDebtTests(unittest.TestCase):
    def test_description_counts_baseline_and_advisory_debt_by_check(self) -> None:
        row = gate_result.LayerDebt(
            "architecture", ("tree", "contracts"), {"tree": 2}, {"tree": 1}, (), (),
        )
        self.assertEqual(row.description(), "architecture (tree: 3, contracts: 0)")

    def test_layer_refusals_name_only_reductions_after_the_active_layer(self) -> None:
        active = gate_result.LayerDebt("architecture", ("tree",), {"tree": 2}, {}, (), ())
        reductions = [
            gate_result._Reduction("tree", "module", "architecture", "bound removed"),
            gate_result._Reduction("crap", "app.py:choose", "detail", "bound removed"),
        ]
        self.assertEqual(gate_result.layer_refusals(reductions, ()), [])
        self.assertEqual(gate_result.layer_refusals(reductions, (active,)), [
            "crap: app.py:choose (detail): bound removed; waits for base layer architecture (tree: 2)",
        ])

    def test_unmeasured_before_uses_the_layer_relevant_to_the_operation(self) -> None:
        rows = (
            gate_result.LayerDebt("elimination", (), {}, {}, (), ()),
            gate_result.LayerDebt("architecture", ("tree",), {}, {}, ("tree",), ()),
            gate_result.LayerDebt("interface", ("clones",), {"clones": 1}, {}, ("clones",), ()),
        )
        reduction = gate_result._Reduction("tree", "module", "architecture", "bound removed")
        self.assertEqual(gate_result.unmeasured_before(rows, [reduction], include_active=False), [])
        self.assertEqual(gate_result.unmeasured_before(rows, [], include_active=True), ["tree", "clones"])

    def test_advisory_findings_count_threshold_excess_and_floor_deficits(self) -> None:
        ceiling = ratchet.FindingResult("too-high", 4, 5, 3, "fixture", "file:1", blocking=False)
        floor = ratchet.FindingResult("too-low", 1, 2, 0, "fixture", "file:2", blocking=True, direction="min")
        check = policy.CheckDef(
            id="detail", adapter="verification", tier=1, enforcement="advisory",
            metric_version="fixture/1", evidence=(), spec=None, threshold=0, baseline=None,
        )
        result = gate_result.check_result(
            check,
            None,
            "pass",
            findings=[
                ceiling,
                floor,
                ratchet.FindingResult("within-threshold", 1, None, 3, None, "file:3", blocking=False),
            ],
        )
        self.assertEqual(gate_result.advisory_findings(result), [ceiling.to_json(), floor.to_json()])


class TestResultReportingTests(unittest.TestCase):
    def test_tier_counts_non_test_evidence_without_an_execution_count(self) -> None:
        check = policy.CheckDef(
            id="properties", adapter="fixture", tier=2, enforcement="enforced",
            metric_version="fixture/1", evidence=("properties",), spec=None,
            threshold=0, baseline=None,
        )
        result = gate_result.check_result(check, None, "pass")
        self.assertTrue(gate_result._counts_for(result, ("properties", "fuzzing")))

    def test_temporary_failure_preserves_the_suite_reason_and_output(self) -> None:
        check = policy.CheckDef(
            id="suite", adapter="elisp_tests", tier=1, enforcement="enforced",
            metric_version="fixture/1", evidence=("tests",), spec=None,
            threshold=0, baseline=None,
        )
        result = gate_result.check_result(check, time.monotonic(), "pass", reason="suite summary")
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            finished = gate_result.finish_test_result(
                result, "temporary files left behind", "check: suite", "child output\n",
            )

        self.assertIs(finished, result)
        self.assertEqual(finished.outcome, "fail")
        self.assertEqual(finished.reason, "suite summary; temporary files left behind")
        self.assertEqual(stderr.getvalue(), f"check: suite: {finished.reason}\nchild output\n")


class GateVersionTests(unittest.TestCase):
    def test_version_propagates_unexpected_git_failure(self) -> None:
        child = runner.RunResult(("git",), "completed", 128, stderr=b"fatal: broken gate HEAD")
        with mock.patch.object(files, "run", return_value=child):
            with self.assertRaisesRegex(files.GitInspectionError, "fatal: broken gate HEAD"):
                gate_result.gate_version()


class CheckedGitTests(unittest.TestCase):
    def test_keeps_git_stderr_on_signal_budget_and_cleanup_failure(self) -> None:
        argv = ("git",)
        diagnostic = "fatal: Git diagnostic before termination"
        cases = (
            ("signal", -15, None, "git signal"),
            ("budget", -9, None, "git budget"),
            ("error", 0, runner.CLEANUP_ERROR, runner.CLEANUP_ERROR),
        )
        for execution, code, error, detail in cases:
            with self.subTest(execution=execution):
                child = runner.RunResult(argv, execution, code, stderr=diagnostic.encode(), error=error)
                with self.assertRaises(files.GitInspectionError) as caught:
                    files.run_git(
                        GATE,
                        ["status"],
                        "status sample",
                        execution=files.GitExecution(execute=mock.Mock(return_value=child)),
                    )
                self.assertIn(detail, str(caught.exception))
                self.assertIn(diagnostic, str(caught.exception))

    def test_reports_launch_failure_budget_and_exit_without_stderr(self) -> None:
        argv = ("git",)
        cases = (
            (runner.RunResult(argv, "error", None, error="fixture launch failed"), "fixture launch failed"),
            (runner.RunResult(argv, "budget", None), "git budget"),
            (runner.RunResult(argv, "completed", 128), "git exited 128"),
        )
        args = ["ls-files", "-v", "-z"]
        for child, diagnostic in cases:
            with self.subTest(diagnostic=diagnostic):
                launch = mock.Mock(return_value=child)
                with self.assertRaises(files.GitInspectionError) as caught:
                    files.run_git(
                        GATE, args, "index inspection", execution=files.GitExecution(execute=launch)
                    )
                self.assertEqual(str(caught.exception), f"index inspection failed: {diagnostic}")
                self.assertEqual(caught.exception.argv, files.git_argv(GATE, *args))


class StrictEndpointTests(unittest.TestCase):
    def test_clean_status_requires_a_readable_index_without_hiding_flags(self) -> None:
        head = "a" * 40
        status = runner.RunResult(("git",), "completed", 0)
        cases = (
            (b"H ordinary\0", False), (b"h assumed\0", None), (b"S sparse\0", None),
            (b"s sparse-assumed\0", None),
        )
        for entries, expected in cases:
            with self.subTest(entries=entries):
                index = runner.RunResult(("git",), "completed", 0, stdout=entries)
                with (
                    mock.patch.object(gate_result, "verified_commit", return_value=(head, "")) as commit,
                    mock.patch.object(gate_result, "run_git", side_effect=(status, index)) as probe,
                ):
                    result = gate_result.consumer_identity(GATE, strict=True)
                self.assertEqual(result, {"revision": head, "dirty": expected})
                commit.assert_called_once_with(GATE, "HEAD")
                self.assertEqual(probe.call_args_list, [
                    mock.call(GATE, [
                        "status", "--porcelain", "--untracked-files=all", "--ignore-submodules=none",
                    ], "git status"),
                    mock.call(GATE, ["ls-files", "-v", "-z"], "git ls-files"),
                ])

    def test_visible_changes_take_precedence_over_index_uncertainty(self) -> None:
        status = runner.RunResult(("git",), "completed", 0, stdout=b" M visible\n")
        with (
            mock.patch.object(gate_result, "verified_commit", return_value=(None, "unknown commit")),
            mock.patch.object(gate_result, "run_git", return_value=status) as probe,
        ):
            result = gate_result.consumer_identity(GATE, strict=True)
        self.assertEqual(result, {"revision": None, "dirty": True})
        probe.assert_called_once()


class LedgerDestinationTests(unittest.TestCase):
    def test_prepare_ledger_validates_without_publishing(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / "evidence.jsonl"
            gate_result.prepare_ledger(path, path.name)
            self.assertEqual(list(root.iterdir()), [])

            dangling = root / "dangling.jsonl"
            dangling.symlink_to(root / "absent.jsonl")
            path.write_bytes(b"partial")
            for invalid, problem in (
                (root / "missing" / path.name, "No such file or directory"),
                (dangling, "No such file or directory"),
                (path, "incomplete record"),
            ):
                with self.subTest(invalid=invalid), self.assertRaisesRegex(policy.UsageError, problem):
                    gate_result.prepare_ledger(invalid, invalid.name)

            self.assertEqual(path.read_bytes(), b"partial")
            path.write_bytes(b"{}\n")
            gate_result.prepare_ledger(path, path.name)
            self.assertEqual(path.read_bytes(), b"{}\n")


class LedgerProjectionTests(unittest.TestCase):
    def test_unwind_record_keeps_unknown_scope_details_and_active_dispatch(self) -> None:
        endpoint = {"revision": "a" * 40, "dirty": None}
        active = {"id": "inventory", "execution": "interrupted", "termination": "RuntimeError"}
        record = gate_result.ledger_record(
            document={},
            identity=gate_result.LedgerIdentity(
                run_id="fixture", start=endpoint, end=endpoint, version="gate", digest="digest"
            ),
            selection=gate_result.LedgerSelection(
                selected=None, scope=files.CheckScope("targeted", "main"), results=[]
            ),
            terminal=gate_result.LedgerTerminal(interrupted=active, status=None, termination="RuntimeError"),
        )
        self.assertEqual(record["checks"], [active])
        self.assertEqual(record["scope"], "targeted")
        self.assertEqual(record["base"], "main")
        self.assertIsNone(record["diff_base"])
        self.assertIsNone(record["attribution_revision"])
        self.assertIsNone(record["exit_status"])
        self.assertFalse(record["complete"])
        self.assertEqual(record["termination"], "RuntimeError")
        self.assertEqual(record["decision"], "error")
        self.assertEqual(record["exemptions"], [])

    def test_structured_finding_evidence_retains_ranges_and_excludes_diagnostics(self) -> None:
        edge = {"source": "a.py", "target": "b.py", "line": 4, "kind": "import", "detail": "hidden"}
        finding = {
            "rule": "module-interface", "edge": edge, "message": "hidden",
            "locations": [{"path": "a.py", "start_line": 4, "end_line": 6, "reason": "hidden"}],
        }
        self.assertEqual(gate_result._ledger_finding(finding), {
            "rule": "module-interface",
            "edge": {"source": "a.py", "target": "b.py", "line": 4, "kind": "import"},
            "locations": [{"path": "a.py", "start_line": 4, "end_line": 6}],
        })
        finding.pop("locations")
        self.assertEqual(
            gate_result._ledger_finding(finding)["locations"],
            [{"path": "a.py", "start_line": 4, "end_line": 4}],
        )

    def test_ratchet_evidence_projects_nested_measurements_and_partial_locations(self) -> None:
        edge = {"source": "a.py", "target": "b.py", "line": 4, "kind": "import"}
        evidence: dict[str, object] = {
            "cycle": [edge | {"argv": ["secret"]}],
            "edge": edge | {"reason": "secret"},
            "limit": {"max_tokens": 40, "reason": "secret"},
        }
        finding = ratchet.FindingResult(
            subject="tracked subject", value=3, bound=2, threshold=1, baseline_reason="secret",
            blocking=True, location="a.py:4-6", error="secret", measurement=evidence,
        )
        projected = gate_result._ledger_finding(finding)
        self.assertEqual(projected["location"], "a.py:4-6")
        self.assertIsNone(projected["locations"])
        self.assertEqual(projected["measurement"], {
            "cycle": [edge], "edge": edge, "limit": {"max_tokens": 40},
        })
        self.assertTrue(projected["blocking"])
        self.assertNotIn("secret", repr(projected))
        evidence["limit"] = 40
        self.assertEqual(gate_result._ledger_finding(finding)["measurement"]["limit"], 40)


if __name__ == "__main__":
    unittest.main()
