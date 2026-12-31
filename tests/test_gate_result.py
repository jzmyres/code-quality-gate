"""Unit tests for gate identity and check result reporting."""
from __future__ import annotations

import contextlib
import importlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from support import fixture_mapping, report_array, report_rows
from support import GATE

from quality_gate.adapter_core import Measurement, Reporting
from quality_gate.gate_result import CheckResult

__all__ = ()

sys.path.insert(0, str(GATE))
gate_result = importlib.import_module("quality_gate.gate_result")
adapters = importlib.import_module("quality_gate.adapters")
checks = importlib.import_module("quality_gate.checks")
cli = importlib.import_module("quality_gate.cli")
crap = importlib.import_module("quality_gate.crap")
runner = importlib.import_module("quality_gate.runner")
files = importlib.import_module("quality_gate.files")
policy = importlib.import_module("quality_gate.policy")
ratchet = importlib.import_module("quality_gate.thresholds")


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
                self.assertEqual(checks._change_cost_base(scope), expected)


class RepoMapProjectionTests(unittest.TestCase):

    def test_missing_graph_checks_report_outcomes_and_keep_measured_edges(self) -> None:
        document: dict[str, object] = {
            **cli._error_document("fixture", None), "scope": "full",
        }
        skipped = {
            "id": "graph", "adapter": "module_graph", "execution": "not_run", "outcome": "unsupported",
            "satisfied": False, "reason": "driver unavailable", "findings": [],
        }
        finished = {
            "id": "tree", "adapter": "module_graph", "execution": "completed", "outcome": "pass",
            "satisfied": True, "reason": None, "findings": [], "measurement": {"modules": ["a.py"]},
        }
        document["checks"] = [skipped, finished]
        omissions = [
            {"check": "graph", "reason": "no edges measurement (execution not_run, outcome unsupported). "
                                        "driver unavailable"},
            {"check": "tree", "reason": "no edges measurement (execution completed, outcome pass)"},
        ]

        snapshot = gate_result.project_repository_map(
            _result_file(self, document).read_text(encoding="utf-8"),
            checks.DECISION_MESSAGES, adapters=adapters.ADAPTERS,
        )
        self.assertEqual(snapshot["not_measured"], omissions)
        self.assertEqual(snapshot["module_graph_edges"], {
            "status": "not measured",
            "reason": ", ".join(f"{row['check']}: {row['reason']}" for row in omissions),
        })

        edge = {"source": "a.py", "target": "b.py", "line": 1, "kind": "import"}
        report_array(document, "checks").append({
            **finished, "id": "module-graph", "adapter": "module_graph",
            "outcome": "fail", "satisfied": False, "measurement": {"edges": [edge]},
        })

        snapshot = gate_result.project_repository_map(
            _result_file(self, document).read_text(encoding="utf-8"),
            checks.DECISION_MESSAGES, adapters=adapters.ADAPTERS,
        )
        self.assertEqual(snapshot["module_graph_edges"], [
            {"source": "module_graph", "from": "a.py", "to": "b.py", "count": 1},
        ])
        self.assertEqual(snapshot["not_measured"], omissions)

    def _error_snapshot(self) -> dict[str, object]:
        document = {
            **cli._error_document("fixture failed", None),
            **files.CheckScope("targeted", "main").report(),
        }
        return fixture_mapping(gate_result.project_repository_map(
            _result_file(self, document).read_text(encoding="utf-8"),
            checks.DECISION_MESSAGES, adapters=adapters.ADAPTERS,
        ), "error snapshot")

    def test_projection_preserves_error_result_without_completed_checks(self) -> None:
        snapshot = self._error_snapshot()
        self.assertEqual(snapshot["decision"], "error")
        self.assertEqual(snapshot["state"], "error")
        self.assertEqual(snapshot["scope"], "targeted")
        self.assertEqual(snapshot["base"], "main")
        self.assertEqual(snapshot["checks"], [])
        self.assertEqual(report_rows(snapshot, "modules")[0]["files"], [])

    def test_modules_carry_no_layer_debt_key(self) -> None:
        modules = report_rows(self._error_snapshot(), "modules")
        self.assertTrue(modules)
        for module in modules:
            self.assertNotIn("layer_debt", module)

    def test_projection_requires_state(self) -> None:
        document: dict[str, object] = {
            **cli._error_document("fixture failed", None), "scope": "full",
        }
        document.pop("state", None)
        with self.assertRaisesRegex(ValueError, "invalid or missing state"):
            gate_result.project_repository_map(
                _result_file(self, document).read_text(encoding="utf-8"),
                checks.DECISION_MESSAGES, adapters=adapters.ADAPTERS,
            )

    def test_projection_rejects_unknown_scope(self) -> None:
        document = {**cli._error_document("fixture failed", None), "scope": "unknown"}
        with self.assertRaisesRegex(ValueError, "invalid or missing scope"):
            gate_result.project_repository_map(
                _result_file(self, document).read_text(encoding="utf-8"),
                checks.DECISION_MESSAGES, adapters=adapters.ADAPTERS,
            )


class RepoMapVerdictTests(unittest.TestCase):
    def test_unknown_decision_and_unusable_state_are_refused(self) -> None:
        cases = (
            ({"decision": "unknown", "state": "accepted"}, "invalid decision"),
            ({"decision": "blocked", "state": "accepted"}, "invalid decision"),
            ({"decision": "accepted"}, "invalid or missing state"),
            ({"decision": "accepted", "state": ["accepted"]}, "invalid or missing state"),
            ({"decision": "accepted", "state": "unknown"}, "invalid or missing state"),
        )
        for document, message in cases:
            with self.subTest(document=document), self.assertRaisesRegex(ValueError, message):
                gate_result._require_verdicts(document, checks.DECISION_MESSAGES)


class RepoMapHistoryTests(unittest.TestCase):
    def result(self) -> dict[str, object]:
        document: dict[str, object] = {
            **cli._error_document("fixture", None), "scope": "full",
        }
        check = {"execution": "completed", "outcome": "pass", "satisfied": True,
                 "reason": None, "findings": []}
        document["checks"] = [{
            **check, "id": "complexity", "adapter": "crap",
            "measurement": {"function_measurements": [{
                "path": "a.py", "subject": "a.py:f", "start_line": 1, "end_line": 3,
                "value": 2, "measurement": {"cc": 2, "coverage": 1},
            }]},
        }]
        return document

    def test_file_outside_the_history_window_has_no_count_or_hotspot(self) -> None:
        document = self.result()
        document["history"] = {"status": "measured", "files": {}, "functions": [], "coupling": []}
        snapshot = gate_result.project_repository_map(
            json.dumps(document), checks.DECISION_MESSAGES, adapters=adapters.ADAPTERS,
        )
        node = snapshot["modules"][0]["files"][0]
        self.assertEqual(node["churn"]["status"], "not measured")
        self.assertEqual(node["hotspot"], node["churn"])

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

        snapshot = gate_result.project_repository_map(
            _result_file(self, document).read_text(encoding="utf-8"),
            checks.DECISION_MESSAGES, adapters=adapters.ADAPTERS,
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

                snapshot = gate_result.project_repository_map(
                    _result_file(self, document).read_text(encoding="utf-8"),
                    checks.DECISION_MESSAGES, adapters=adapters.ADAPTERS,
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
                    gate_result.project_repository_map(
                        _result_file(self, document).read_text(encoding="utf-8"),
                        checks.DECISION_MESSAGES, adapters=adapters.ADAPTERS,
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
                snapshot = gate_result.project_repository_map(
                    _result_file(self, document).read_text(encoding="utf-8"),
                    checks.DECISION_MESSAGES, adapters=adapters.ADAPTERS,
                )
                file, = snapshot["modules"][0]["files"]
                for node in (file, *file["functions"]):
                    self.assertEqual(node["churn"], unavailable)
                    self.assertEqual(node["hotspot"], unavailable)
                self.assertEqual(snapshot["edges"], [])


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
        report = crap.report(crap.score(rows).findings, None)
        self.assertEqual(report["functions"], 4)
        by_subject = {row["subject"]: row for row in report["function_measurements"]}
        self.assertEqual(by_subject["pkg/a.py:passes"]["measurement"],
                         {"cc": 2, "statements": 2, "executed": 2, "coverage": 1})
        self.assertEqual(by_subject["lib/b.el:fails"], {
            "subject": "lib/b.el:fails", "path": "lib/b.el", "start_line": 4, "end_line": 6, "value": 12,
            "measurement": {"cc": 3, "points": 2, "hits": 0, "coverage": 0},
        })


class TestResultReportingTests(unittest.TestCase):
    def test_temporary_failure_preserves_the_suite_reason_and_output(self) -> None:
        check = policy.CheckDef(
            id="suite", adapter="tests", metric_version="fixture/1", evidence=("tests",), spec=None,
            threshold=0,
        )
        run = gate_result.CheckRun(check, "check: suite")
        result = run.result("pass", reason="suite summary")
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            finished = run.finish(result, "temporary files left behind", "child output\n")

        self.assertIs(finished, result)
        self.assertEqual(finished.outcome, "fail")
        self.assertEqual(finished.reason, "suite summary; temporary files left behind")
        self.assertEqual(stderr.getvalue(), "")
        self.assertEqual(finished.report_fields["output"], "child output\n")


class DecisionHelperTests(unittest.TestCase):
    def _result(self, identifier: str, kind: str, outcome: str) -> CheckResult:
        reason = None if outcome == "pass" else "fixture failure"
        return CheckResult(
            identifier, kind, kind, (), f"{kind}/1", outcome, "completed", 0.0, None,
            reason=reason,
        )

    def test_builtins_pass_checks_only_builtin_result_kinds(self) -> None:
        self.assertTrue(gate_result._builtins_pass([]))
        self.assertTrue(gate_result._builtins_pass([
            self._result("inventory", "inventory", "pass"),
            self._result("hygiene", "hygiene", "pass"),
        ]))
        self.assertFalse(gate_result._builtins_pass([
            self._result("inventory", "inventory", "fail"),
        ]))
        self.assertTrue(gate_result._builtins_pass([
            self._result("detail", "check", "fail"),
        ]))

    def test_checks_pass_checks_only_check_result_kind(self) -> None:
        self.assertTrue(gate_result._checks_pass([]))
        self.assertTrue(gate_result._checks_pass([
            self._result("detail", "check", "pass"),
        ]))
        self.assertFalse(gate_result._checks_pass([
            self._result("detail", "check", "fail"),
        ]))
        self.assertTrue(gate_result._checks_pass([
            self._result("inventory", "inventory", "fail"),
        ]))

    def test_measurement_value_normalizes_containers_and_rejects_objects(self) -> None:
        self.assertEqual(gate_result._measurement_value("text"), "text")
        self.assertEqual(gate_result._measurement_value(4), 4)
        self.assertEqual(gate_result._measurement_value(1.5), 1.5)
        self.assertEqual(gate_result._measurement_value({"flag": True}), {"flag": True})
        self.assertIsNone(gate_result._measurement_value(None))
        self.assertEqual(
            gate_result._measurement_value({"left": [1, (2, "x")]}),
            {"left": [1, (2, "x")]},
        )
        with self.assertRaisesRegex(TypeError, "Object of type object is not JSON serializable"):
            gate_result._measurement_value(object())

    def test_location_coverage_is_partial_when_a_finding_has_no_locations(self) -> None:
        found = ratchet.FindingResult(
            "subject", 2.0, 1.0, blocking=True, location="pkg/a.py:1", locations=None,
            rule="shape/CPF",
        )
        verdict = ratchet.ThresholdResult([found], {"subject": 2.0}, "fail", satisfied=False)
        result = CheckResult(
            "shape", "check", "shape", (), "shape/1", "fail", "completed", 0.0, None,
            evaluation=verdict, declared_location_coverage="complete", reason="fixture failure",
        )
        self.assertEqual(result.to_json()["location_coverage"], "partial")
        located = ratchet.FindingResult(
            "subject", 2.0, 1.0, blocking=True, location="pkg/a.py:1",
            locations=(ratchet.Location("pkg/a.py", 1, 1),), rule="shape/CPF",
        )
        complete = ratchet.ThresholdResult([located], {"subject": 2.0}, "fail", satisfied=False)
        result = CheckResult(
            "shape", "check", "shape", (), "shape/1", "fail", "completed", 0.0, None,
            evaluation=complete, declared_location_coverage="complete", reason="fixture failure",
        )
        self.assertEqual(result.to_json()["location_coverage"], "complete")

    def test_check_causes_reports_roots_after_required_failures(self) -> None:
        inventory = policy.CheckDef("inventory", "inventory", "inventory/1", (), None, None)
        tests = policy.CheckDef("tests", "tests", "tests/1", ("tests",), None, None)
        detail = policy.CheckDef(
            "detail", "detail", "detail/1", (), None, None, required=("tests",),
        )
        config = policy.Config(
            path=Path("quality-gate.toml"), root=Path("."),
            max_bytes=1024,
            checks={"inventory": inventory, "tests": tests, "detail": detail},
            policy_sha256="0" * 64,
        )
        passing = [
            gate_result.CheckRun(check, "check: fixture").result("pass")
            for check in (inventory, tests, detail)
        ]
        self.assertEqual(checks._check_causes(config, passing), {
            "inventory": None, "tests": None, "detail": None,
        })
        failed = [
            gate_result.CheckRun(inventory, "check: fixture").result("pass"),
            gate_result.CheckRun(tests, "check: fixture").result("fail", reason="fixture failure"),
            gate_result.CheckRun(detail, "check: fixture").result("fail", reason="fixture failure"),
        ]
        self.assertEqual(checks._check_causes(config, failed), {
            "inventory": None, "tests": None, "detail": ["tests"],
        })
        inventory_failed = [
            gate_result.CheckRun(inventory, "check: fixture").result("fail", reason="fixture failure"),
            gate_result.CheckRun(tests, "check: fixture").result("fail", reason="fixture failure"),
            gate_result.CheckRun(detail, "check: fixture").result("fail", reason="fixture failure"),
        ]
        self.assertEqual(checks._check_causes(config, inventory_failed), {
            "inventory": None, "tests": None, "detail": ["tests"],
        })

    def test_check_causes_resolves_preset_blockers_without_cycles(self) -> None:
        hygiene = policy.CheckDef("hygiene", "hygiene", "hygiene/1", (), None, None)
        stage = policy.CheckDef("stage", "stage", "stage/1", (), None, None)
        stopped = policy.CheckDef("stopped", "stopped", "stopped/1", (), None, None)
        child = policy.CheckDef(
            "child", "child", "child/1", (), None, None, required=("stopped", "stage"),
        )
        skipped = policy.CheckDef("skipped", "skipped", "skipped/1", (), None, None)
        config = policy.Config(
            path=Path("quality-gate.toml"), root=Path("."),
            max_bytes=1024,
            checks={"stage": stage, "stopped": stopped, "child": child, "skipped": skipped},
            policy_sha256="0" * 64,
        )
        hygiene_result = gate_result.CheckRun(hygiene, "check: fixture").result(
            "fail", reason="fixture failure",
        )
        stage_result = gate_result.CheckRun(stage, "check: fixture").result(
            "fail", reason="fixture failure",
        )
        stopped_result = gate_result.CheckRun(stopped, "check: fixture").result(
            "unsupported", execution="not_run", satisfied=False, reason="fixture stopped",
        )
        stopped_result.caused_by = ["hygiene", "stage", "child"]
        child_result = gate_result.CheckRun(child, "check: fixture").result("fail", reason="fixture failure")
        skipped_result = gate_result.CheckRun(skipped, "check: fixture").result("pass")
        skipped_result.caused_by = ["stage"]
        self.assertEqual(
            checks._check_causes(
                config, [hygiene_result, stage_result, stopped_result, child_result, skipped_result],
            ),
            {
                "hygiene": None,
                "stage": None,
                "child": ["stage"],
                "stopped": ["hygiene", "stage"],
                "skipped": None,
            },
        )

    def test_unsatisfied_result_requires_nonblank_cause_and_preserves_signal_and_budget(self) -> None:
        from types import SimpleNamespace

        check = policy.CheckDef(
            "sample", "sample", "sample/1", (), SimpleNamespace(budget_seconds=10), None,
        )
        run = gate_result.CheckRun(check, "check: sample")
        for label, kwargs in (
            ("missing reason", {"outcome": "fail"}),
            ("blank reason", {
                "outcome": "unsupported", "execution": "not_run", "satisfied": False, "reason": "   ",
            }),
        ):
            with self.subTest(case=label):
                with self.assertRaises(policy.GateError):
                    run.result(**kwargs)
        passing = run.result("pass")
        with self.assertRaises(policy.GateError):
            passing.outcome = "fail"
        with self.assertRaises(policy.GateError):
            passing.satisfied = False
        failing = run.result("fail", reason="measured failure")
        with self.assertRaises(policy.GateError):
            failing.reason = "   "
        with self.assertRaises(policy.GateError):
            failing.reason = None
        child = runner.run(
            ["/bin/sh", "-c", "kill -9 $$"], cwd=Path("/"), env={},
            limits=runner.RunLimits(budget_seconds=10),
        )
        signaled = run.stopped(
            "suite terminated", outcome="fail", execution=child.execution, diagnostics=child.diagnostics(),
        )
        self.assertIn("signal 9", str(signaled.reason))
        self.assertIn("signal 9", str(signaled.to_json()["reason"]))
        timed_out = run.stopped("suite ran too long", outcome="fail", execution="budget")
        self.assertIn("deadline:", str(timed_out.reason))
        self.assertIn("deadline:", str(timed_out.to_json()["reason"]))


class GateVersionTests(unittest.TestCase):
    def test_version_propagates_unexpected_git_failure(self) -> None:
        child = runner.RunResult(("git",), "completed", 128, stderr=b"fatal: broken gate HEAD")
        with mock.patch.object(files, "run", return_value=child):
            with self.assertRaisesRegex(files.GitInspectionError, "fatal: broken gate HEAD"):
                gate_result._gate_version()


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
                    files.Repository(GATE, execute=mock.Mock(return_value=child)).run(
                        ["status"], "status sample",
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
                    files.Repository(GATE, execute=launch).run(args, "index inspection")
                self.assertEqual(str(caught.exception), f"index inspection failed: {diagnostic}")
                self.assertEqual(caught.exception.argv, launch.call_args.args[0])
                self.assertEqual(caught.exception.argv[-len(args):], args)


if __name__ == "__main__":
    unittest.main()
