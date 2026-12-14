"""The candidate layer ledger and growth against the judged Git revision."""
import ast
import contextlib
import io
import subprocess
import unittest
from dataclasses import replace
from itertools import pairwise
from unittest import mock

from support import (
    BASE_CONFIG,
    GATE,
    FixtureCase,
    output,
    report_array,
    report_object,
    report_rows,
    report_text,
    report_value,
)

from quality_gate import adapter_core, adapters, checks, files, gate_result, policy, ratchet, static_findings
from quality_gate import command as command_adapter
from quality_gate.policy import BaselineEntry, ConfigError
from quality_gate.trust import RevisionPolicyView, read_revision_config, revision_staging_area

__all__ = ()

ORDER = ("elimination", "architecture", "interface", "shape", "detail")
CHECKS = r"""
[checks.tree]
adapter = "module_graph"
classes = ["python"]
enforcement = "enforced"

[checks.tests]
adapter = "tests"
enforcement = "enforced"
[checks.tests.python]
run = ["{python}", "-m", "unittest", "discover", "-s", "."]
tests_pattern = 'Ran (\d+) tests?'

[checks.crap]
adapter = "crap"
python = {}
enforcement = "enforced"
requires = "tests"
threshold = 6
reasons.threshold = "exercise CRAP at the standard threshold"
"""
ADVISORY = '''
[checks.detail]
adapter = "command"
enforcement = "advisory"
layer = "detail"
run = ["python3", "-c", """
from pathlib import Path
raise SystemExit(Path('README.md').read_text().startswith('Existing'))
"""]
'''


RETIRED_ADAPTER = "_".join(("shared", "files"))
RETIRED_CHECK = f"""
[checks.retired]
adapter = "{RETIRED_ADAPTER}"
enforcement = "enforced"
window = 20
modules = 2
sweep = 3
"""
RETIRED_REASON = f"adapter {RETIRED_ADAPTER} no longer registered"
RETIRED_NOTICE = f"retired ({RETIRED_REASON})"


def baseline(check: str, metric: str, subject: str, bound: int | None) -> str:
    header = f'check = "{check}"\nmetric_version = "{metric}"\n'
    if bound is None:
        return header
    return header + f"\n[[entry]]\nsubject = '{subject}'\nbound = {bound}\nreason = 'Existing debt'\n"


class HistoricalBaselineFieldsTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        self.write_config(BASE_CONFIG + """
[checks.model]
adapter = "speculative_generality"
enforcement = "enforced"
baseline = "model.toml"
layer = "shape"
""")
        self.add_file("model.toml", baseline("model", "speculative-generality/1", "a.py", 2))

    def test_revision_debt_counts_a_baseline_disallowed_by_the_current_descriptor(self) -> None:
        self.commit_all("Store a historical baseline")

        result = self.run_qg("debt", "--json", "--revision", "HEAD")

        self.assertEqual(result.returncode, 0, output(result))
        debt = self.parse_json(result)
        self.assertEqual(debt["debt"], 1)
        self.assertEqual(self.check_by_id(debt, "model")["entries"], 1)

    def test_layer_order_reads_a_baseline_disallowed_by_the_current_descriptor(self) -> None:
        self.commit_all("Store a baseline for layer order")
        view = RevisionPolicyView(candidate_root=self.repo, mode="layer_order")
        with revision_staging_area() as temporary:
            _, historical, _, _ = read_revision_config(self.repo, "HEAD", temporary, view=view)
            entries = gate_result.load_check_baseline(historical.checks["model"])

        self.assertEqual([entry.subject for entry in entries], ["a.py"])

    def test_working_tree_rejects_a_baseline_disallowed_by_the_current_descriptor(self) -> None:
        result = self.run_qg("inventory")

        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("checks.model.baseline: unknown key", result.stderr)


class HistoricalPolicyKeysTests(FixtureCase):
    def test_a_base_policy_key_the_gate_does_not_read_is_ignored(self) -> None:
        retired = (
            BASE_CONFIG.replace("schema = 2\n", "schema = 2\nretired = 1\n", 1)
            .replace("[classes.python]\n", "[classes.python]\nretired = true\n", 1)
            .replace("[checks.smoke]\n", '[checks.smoke]\nretired = "x"\n', 1)
        )
        self.write_config(retired)
        self.commit_all("Store a policy with keys the gate does not read")
        self.write_config()

        result, report = self.run_json("--only", "smoke", "--diff-base", "HEAD")

        self.assertEqual(report_object(report, "layer_order")["status"], "pass")
        self.assertEqual(result.returncode, 0, output(result))


class HistoricalBoundsTests(FixtureCase):
    def test_interface_removal_passes_with_tree_debt_and_a_metric_change(self) -> None:
        interface = ADVISORY.replace("[checks.detail]", "[checks.interface]").replace(
            '"advisory"', '"enforced"',
        ).replace('"detail"', '"interface"')
        advisory = ADVISORY + 'baseline = "detail.toml"\n'
        candidate = BASE_CONFIG + advisory + interface + 'baseline = "interface.toml"\n' + """
[checks.tree]
adapter = "module_graph"
classes = ["python"]
enforcement = "enforced"
baseline = "tree.toml"
"""
        self.write_config(candidate + RETIRED_CHECK)
        self.add_file("tree.toml", baseline("tree", "module-graph/4", "a.py", 2))
        self.add_file("detail.toml", baseline("detail", "command-exit/0", "command", 1))
        self.add_file("interface.toml", baseline("interface", "command-exit/1", "command", 1))
        self.commit_all("Store architecture and interface bounds")

        self.write_config(candidate)
        self.add_file("detail.toml", baseline("detail", "command-exit/1", "command", 2))
        self.add_file("interface.toml", baseline("interface", "command-exit/1", "command", None))
        result, report = self.run_json("--only", "smoke", "--diff-base", "HEAD")
        self.assertEqual(result.returncode, 0, output(result))
        order = report_object(report, "layer_order")
        self.assertEqual(order["status"], "pass")
        self.assertEqual(order["removed_checks"], [RETIRED_NOTICE])
        self.assertEqual(order["metric_changes"], [
            {"id": "detail", "base_version": "command-exit/0", "head_version": "command-exit/1"},
        ])
        self.assertEqual(order["growth"], [])


class HistoricalGraphBoundsTests(FixtureCase):
    config = BASE_CONFIG + """
[checks.graph]
adapter = "module_graph"
enforcement = "enforced"
baseline = "graph.toml"
"""
    graph_classes = 'classes = ["python"]\n'

    def setUp(self) -> None:
        super().setUp()
        self.write_config(self.config)
        self.graph_bound(2)

    def commit_with_retired_check(self, message: str) -> None:
        config = self.read_file("quality-gate.toml")
        self.write_config(config + RETIRED_CHECK)
        self.commit_all(message)
        self.write_config(config)

    def commit_base_and_write_head(self, message: str) -> None:
        self.commit_with_retired_check(message)
        self.write_config(self.config + self.graph_classes)
        self.graph_bound(2)

    def graph_bound(self, bound: int | None, *, metric: str = "module-graph/4") -> None:
        self.add_file("graph.toml", baseline("graph", metric, "a.py", bound))

    def write_graph_policy(self, enforcement: str) -> None:
        self.write_config((self.config + self.graph_classes).replace(
            'enforcement = "enforced"\nbaseline', f'enforcement = "{enforcement}"\nbaseline',
        ))

    def check_after_retirement(self) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        result, document = self.run_json("--only", "smoke", "--diff-base", "HEAD")
        removed = report_array(document, "layer_order", "removed_checks")
        self.assertIn(RETIRED_NOTICE, removed, output(result))
        return result, document

    def test_layer_order_compares_bounds_without_loading_the_enforced_base_spec(self) -> None:
        self.commit_base_and_write_head("Record a bound before the adapter required classes")
        for bound, status, code in ((1, "pass", 0), (3, "fail", 1)):
            with self.subTest(bound=bound):
                self.graph_bound(bound)
                result, document = self.check_after_retirement()
                self.assertEqual(report_value(document, "layer_order", "status"), status, output(result))
                self.assertEqual(result.returncode, code, output(result))
                if bound == 3:
                    self.assertIn("graph: a.py (architecture): baseline bound 2 to 3", result.stderr)

    def test_layer_order_reports_a_metric_version_change_with_raised_bounds(self) -> None:
        for enforcement in ("enforced", "advisory"):
            with self.subTest(enforcement=enforcement):
                self.write_graph_policy(enforcement)
                self.graph_bound(2, metric="module-graph/0")
                self.commit_with_retired_check(
                    f"Record an {enforcement} bound under an earlier metric version",
                )
                self.graph_bound(3)
                result, document = self.check_after_retirement()
                order = report_object(document, "layer_order")
                self.assertEqual(order["status"], "pass", output(result))
                self.assertEqual(result.returncode, 0, output(result))
                self.assertEqual(order["growth"], [])
                self.assertEqual(order["metric_changes"], [
                    {"id": "graph", "base_version": "module-graph/0", "head_version": "module-graph/4"},
                ])

    def test_layer_order_reads_the_stored_version_of_a_base_advisory(self) -> None:
        self.write_graph_policy("advisory")
        self.graph_bound(2, metric="module-graph/0")
        self.commit_with_retired_check("Record an advisory baseline under an earlier metric version")
        self.graph_bound(2)

        view = RevisionPolicyView(candidate_root=self.repo, mode="layer_order")
        with revision_staging_area() as temporary:
            _, historical, _, removed = read_revision_config(self.repo, "HEAD", temporary, view=view)
        self.assertEqual(historical.checks["graph"].metric_version, "module-graph/0")
        self.assertEqual(removed, {"retired": RETIRED_REASON})

        result, document = self.check_after_retirement()
        order = report_object(document, "layer_order")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(order["status"], "pass", output(result))
        self.assertEqual(report_array(order, "metric_changes"), [
            {"id": "graph", "base_version": "module-graph/0", "head_version": "module-graph/4"},
        ])

    def test_layer_order_allows_a_tightened_bound_when_another_metric_changes(self) -> None:
        config = self.config.replace(
            'enforcement = "enforced"\nbaseline', 'enforcement = "advisory"\nbaseline',
        )
        command = ADVISORY.replace('"advisory"', '"enforced"') + 'baseline = "command.toml"\n'
        tree_advisory = ADVISORY.replace("[checks.detail]", "[checks.architecture]").replace(
            '"detail"', '"architecture"',
        )
        unavailable = """
[checks.unavailable]
adapter = "unavailable_adapter"
enforcement = "advisory"
"""
        candidate = config + self.graph_classes + command + tree_advisory
        historical = candidate.replace('checks = ["smoke"]', 'checks = ["smoke", "unavailable", "retired"]')
        self.write_config(historical + unavailable)
        self.add_file("README.md", "Existing tree debt\n")
        self.graph_bound(None, metric="module-graph/0")
        self.add_file("command.toml", baseline("detail", "command-exit/1", "command", 2))
        self.commit_with_retired_check("Record advisory architecture debt and an enforced detail bound")
        self.write_config(candidate)
        self.graph_bound(3)
        self.add_file("command.toml", baseline("detail", "command-exit/1", "command", 1))

        result, document = self.check_after_retirement()
        self.assertEqual(result.returncode, 0, output(result))
        order = report_object(document, "layer_order")
        self.assertEqual(order["status"], "pass", output(result))
        self.assertEqual(order["growth"], [])
        self.assertCountEqual(report_array(order, "removed_checks"), [
            "unavailable (adapter unavailable_adapter no longer registered)", RETIRED_NOTICE,
        ])
        self.assertEqual(report_array(order, "metric_changes"), [
            {"id": "graph", "base_version": "module-graph/0", "head_version": "module-graph/4"},
        ])

    def test_layer_order_refuses_a_raised_bound_with_equal_metric_versions(self) -> None:
        self.commit_base_and_write_head("Record a bound under the current metric version")
        self.graph_bound(3)
        result, document = self.check_after_retirement()
        order = report_object(document, "layer_order")
        self.assertEqual(order["status"], "fail", output(result))
        self.assertEqual(result.returncode, 1, output(result))
        self.assertIn("graph: a.py (architecture): baseline bound 2 to 3", result.stderr)
        self.assertEqual(order.get("metric_changes"), [])
        self.assertEqual(document["active_layer"], "architecture")
        self.assertEqual(report_rows(document, "layers")[1]["baseline_entries"], {"graph": 1})

    def test_layer_order_requires_a_readable_base_baseline_header(self) -> None:
        self.add_file("graph.toml", 'check = "graph"\nmetric_version = [')
        self.commit_base_and_write_head("Record a baseline with an unreadable header")
        result, document = self.check_after_retirement()
        self.assertIn("expected a readable baseline header", report_text(document, "layer_order", "reason"))
        self.assertEqual(report_value(document, "layer_order", "status"), "not_measured")
        self.assertEqual(result.returncode, 1, output(result))

    def test_working_tree_and_trusted_policies_accept_a_graph_without_classes(self) -> None:
        self.commit_all("Record the graph policy without classes for the trusted check")
        trusted = self.trusted_directory("HEAD")
        self.commit_base_and_write_head("Record the old policy before the adapter was removed")
        fixed, document = self.check_after_retirement()
        self.write_config(self.config)
        live = self.run_qg("check", "--only", "smoke", "--diff-base", "HEAD")
        self.assertEqual(live.returncode, 0, output(live))

        self.write_config(self.config + self.graph_classes)
        from_trust = self.run_qg("check", "--policy-from", str(trusted), "--only", "smoke")
        self.assertEqual(from_trust.returncode, 1, output(from_trust))
        self.assertIn("protected input changed", from_trust.stderr)
        self.assertEqual(report_value(document, "layer_order", "status"), "pass", output(fixed))
        self.assertEqual(fixed.returncode, 0, output(fixed))


class LayerOrderTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        self.config = BASE_CONFIG.replace('checks = ["smoke"]', 'checks = ["smoke", "tree", "tests", "crap"]')
        self.config += CHECKS
        self.write_config(self.config)
        self.add_file("app.py", "def choose(flag):\n    return 1 if flag else 2\n")
        self.add_file(
            "test_app.py",
            "import unittest\nfrom app import choose\n\nclass AppTest(unittest.TestCase):\n"
            "    def test_choose(self):\n        self.assertEqual(choose(True), 1)\n",
        )
        self.commit_all("Store architecture and detail debt")

    def store_baselines(self) -> None:
        self.config = self.config.replace(
            "[checks.tree]\n", '[checks.tree]\nbaseline = "tree.toml"\n', 1,
        ).replace(
            "[checks.crap]\n", '[checks.crap]\nbaseline = "crap.toml"\n', 1,
        )
        self.write_config(self.config)
        self.tree(2)
        self.crap(10)
        self.commit_all("Store architecture and detail debt")

    def tree(self, bound: int | None) -> None:
        self.add_file("tree.toml", baseline("tree", "module-graph/4", "tree-subject", bound))

    def crap(self, bound: int | None) -> None:
        self.add_file("crap.toml", baseline("crap", "python-lines/1", "app.py:choose", bound))

    def check(self, code: int, *args: str) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        result = self.run_qg("check", "--json", "--full", *args, env=self.default_tool_env())
        self.assertEqual(result.returncode, code, output(result))
        return result, self.parse_json(result)

    def test_detail_removal_passes_with_earlier_baseline_debt(self) -> None:
        self.store_baselines()
        self.crap(None)
        _, report = self.check(0)
        order = report_object(report, "layer_order")
        self.assertEqual(order["status"], "pass")
        self.assertEqual(set(order), {
            "status", "base", "reason", "growth", "metric_changes", "removed_checks",
        })
        self.assertEqual(report["active_layer"], "architecture")
        self.assertEqual(report_rows(report, "layers")[1]["baseline_entries"], {"tree": 1})

    def test_architecture_reduction_is_accepted(self) -> None:
        self.store_baselines()
        self.tree(1)
        _, report = self.check(0)
        self.assertEqual(report_object(report.get("layer_order", {})).get("status"), "pass")
        self.assertEqual(report["active_layer"], "architecture")
        self.assertEqual(tuple(row["name"] for row in report_rows(report, "layers")), ORDER)

    def test_detail_reduction_is_accepted_when_architecture_was_cleared_at_base(self) -> None:
        self.store_baselines()
        self.tree(None)
        self.commit_all("Land the architecture improvement")
        self.crap(None)
        _, report = self.check(0)
        self.assertEqual(report_object(report.get("layer_order", {})).get("status"), "pass")
        self.assertIsNone(report["active_layer"])

    def test_enforcing_detail_is_allowed_with_earlier_debt(self) -> None:
        self.store_baselines()
        self.write_config(self.config + ADVISORY)
        self.add_file("README.md", "Existing detail finding\n")
        self.commit_all("Record the advisory check at the base")
        self.write_config(self.config + ADVISORY.replace('"advisory"', '"enforced"'))
        self.add_file("README.md", "# fixed\n")
        _, report = self.check(0)
        self.assertEqual(report_value(report, "layer_order", "status"), "pass")
        self.assertEqual(report["active_layer"], "architecture")

    def test_explicit_base_overrides_environment_for_a_committed_candidate(self) -> None:
        self.store_baselines()
        initial = self.git("rev-parse", "HEAD").stdout.strip()
        self.tree(None)
        self.commit_all("Land architecture cleanup")
        self.crap(9)
        self.commit_all("Tighten detail")
        _, across_commits = self.check(0, "--diff-base", initial)
        self.assertEqual(report_value(across_commits, "layer_order", "base", "commit"), initial)
        _, report = self.check(0, "--diff-base", "HEAD^")
        self.assertEqual(report_value(report, "layer_order", "base", "source"), "--diff-base")

    def test_clean_head_has_no_layer_comparison_base(self) -> None:
        self.store_baselines()
        result, report = self.check(0)
        self.assertEqual(report_value(report, "layer_order", "status"), "pass")
        self.assertIsNone(report_value(report, "layer_order", "base"))
        self.assertIn("no change from HEAD", result.stderr)

    def test_layer_comparison_base_reports_missing_inputs_or_returns_revision(self) -> None:
        self.store_baselines()
        config = adapters.load_config(self.repo)
        missing = files.DiffBaseOverride(error=ConfigError("missing revision"))
        unavailable = checks._layer_comparison_base(self.repo, config, {}, missing)
        assert isinstance(unavailable, dict)
        self.assertEqual((unavailable["status"], unavailable["base"], unavailable["reason"]),
                         ("pass", None, "missing revision"))

        no_debt = replace(config, checks={"smoke": config.checks["smoke"]})
        skipped = checks._layer_comparison_base(self.repo, no_debt, {}, missing)
        assert isinstance(skipped, dict)
        self.assertEqual((skipped["status"], skipped["base"], skipped["reason"]), ("pass", None, None))

        base = files.DiffBase("base-commit", "--diff-base")
        choice = files.DiffBaseOverride(base=base)
        invalid = checks._layer_comparison_base(self.repo, config, None, choice)
        assert isinstance(invalid, dict)
        self.assertEqual((invalid["status"], invalid["base"], invalid["reason"]),
                         ("pass", base.measurement(), "candidate baselines are invalid"))
        self.assertIs(checks._layer_comparison_base(self.repo, config, {}, choice), base)

    def test_finish_check_layers_attaches_report_and_updates_decision(self) -> None:
        config = adapters.load_config(self.repo)
        baselines = {"tree": [BaselineEntry("tree-subject", 2, "fixture")]}
        for reason, growth, bad_base, code, expected_code, decision, error, active in (
            ("missing revision", [], True, 2, 2, "error", "existing error", "architecture"),
            ("missing revision", [], True, 0, 2, "error", "missing revision", "architecture"),
            (None, ["baseline bound 2 to 3"], False, 0, 1, "rejected", None, "architecture"),
            ("missing revision", [], False, 0, 0, "accepted", None, "architecture"),
            (None, [], True, 0, 0, "accepted", None, None),
        ):
            with self.subTest(reason=reason, growth=growth, bad_base=bad_base, code=code):
                judged = files.DiffBaseOverride(error=ConfigError("missing revision") if bad_base else None)
                order = checks._order_result(reason=reason, bounds=gate_result.BoundChanges(growth, []))
                selection = checks._FinalizeSelection(
                    prune_ids=[], selected=None, scope=files.CheckScope("full", judged=judged),
                    baselines=baselines if active else None, layer_order=order,
                )
                document = gate_result.RunDocument(
                    decision="error" if code == 2 else "accepted",
                    error="existing error" if code == 2 else None,
                )

                final_code = checks._finish_check_layers(config, [], document, code=code, selection=selection)

                self.assertEqual(final_code, expected_code)
                self.assertEqual(document["decision"], decision)
                self.assertEqual(document["error"], error)
                self.assertIs(document["layer_order"], order)
                self.assertEqual(document["active_layer"], active)
                self.assertEqual(tuple(row["name"] for row in document["layers"]), ORDER)
                self.assertEqual(document["layers"][1]["baseline_entries"], {"tree": 1} if active else {})

    def test_invalid_base_keeps_check_results_and_refuses_prune(self) -> None:
        self.store_baselines()
        original = self.read_file("tree.toml")
        result, report = self.check(2, "--prune", "all", "--diff-base", "unknown")
        self.assertIn("--diff-base 'unknown'", report_text(report, "error"))
        self.assertIn("--diff-base", result.stderr)
        self.assertEqual(report_value(report, "layer_order", "status"), "pass")
        self.check_by_id(report, "tree")
        self.assertFalse(report_value(report, "prune", "performed"))
        self.assertEqual(self.read_file("tree.toml"), original)

    def test_reductions_are_allowed_when_the_base_has_no_policy(self) -> None:
        self.store_baselines()
        self.config_path.unlink()
        self.commit_all("Remove the policy")
        self.write_config(self.config)
        self.tree(1)
        _, report = self.check(0)
        self.assertEqual(report_value(report, "layer_order", "status"), "pass")

    def test_unavailable_base_advisory_findings_do_not_prevent_prune(self) -> None:
        self.store_baselines()
        self.tree(None)
        command = ADVISORY.replace('"detail"', '"architecture"')
        self.write_config(self.config + command.replace('"python3"', '"./missing-command"'))
        self.commit_all("Add an architecture check that cannot run")
        self.write_config(self.config + command)
        _, report = self.check(0, "--prune", "all")
        self.assertEqual(report_value(report, "layer_order", "status"), "pass")
        self.assertTrue(report_value(report, "prune", "performed"))
        self.assertNotIn("[[entry]]", self.read_file("crap.toml"))

    def test_detail_removal_passes_with_earlier_advisory_debt(self) -> None:
        self.store_baselines()
        self.tree(None)
        self.write_config(self.config + ADVISORY.replace('"detail"', '"architecture"'))
        self.add_file("README.md", "Existing finding at base\n")
        self.commit_all()
        self.crap(None)
        _, report = self.check(0)
        self.assertEqual(report_value(report, "layer_order", "status"), "pass")
        self.assertEqual(report["active_layer"], "architecture")
        self.assertEqual(report_value(report_rows(report, "layers")[1], "advisory_findings"), {"detail": 1})

        result = self.run_qg("debt", "--json", "--revision", "HEAD")
        self.assertEqual(result.returncode, 0, output(result))
        debt = self.parse_json(result)
        self.assertEqual(debt["active_layer"], "architecture")
        self.assertEqual(report_value(report_array(debt, "layers")[1], "advisory_findings"), {"detail": 1})

    def worklist_json(self) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        result = self.run_qg("worklist", "--json", env=self.default_tool_env())
        return result, self.parse_json(result)

    def test_default_worklist_covers_only_the_active_layer(self) -> None:
        self.store_baselines()
        result = self.run_qg("worklist", "--json", env=self.default_tool_env())
        self.assertEqual(result.returncode, 0, output(result))
        report = self.parse_json(result)
        self.assertEqual(report["active_layer"], "architecture")
        self.assertEqual({note["check"] for note in report_rows(report, "notes")}, {"tree"})
        self.assertNotIn("check: crap", result.stderr)
        human = self.run_qg("worklist", env=self.default_tool_env())
        self.assertEqual(human.returncode, 0, output(human))
        self.assertIn("Not ranked:", human.stdout)
        self.assertIn("tree: tree-subject: no longer exists", human.stdout)

    def test_default_worklist_includes_advisory_findings_without_a_baseline(self) -> None:
        self.write_config(self.config + ADVISORY.replace('"detail"', '"architecture"'))
        self.add_file("README.md", "Existing finding\n")
        result, report = self.worklist_json()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(report["active_layer"], "architecture")
        self.assertEqual([item["check"] for item in report_rows(report, "advisory_findings")], ["detail"])

    def break_detail_crap(self) -> None:
        branches = "".join(f"    if flag == {number}:\n        return {number}\n" for number in range(2, 10))
        self.add_file(
            "app.py",
            "def choose(flag):\n    if flag == 1:\n        return 1\n" + branches + "    return 2\n",
        )

    def test_check_names_the_first_failing_layer(self) -> None:
        self.add_file("left.py", "import right\n")
        self.add_file("right.py", "import left\n")
        self.break_detail_crap()
        completed, _report = self.check(1)
        self.assertIn(
            "first failing layer architecture; findings in detail wait for architecture",
            completed.stderr,
        )

    def test_default_worklist_selects_only_the_active_layer(self) -> None:
        earlier = ADVISORY.replace("[checks.detail]", "[checks.earlier]").replace(
            'layer = "detail"', 'layer = "architecture"',
        )
        self.write_config(self.config + earlier + ADVISORY)
        self.add_file("README.md", "Existing finding\n")
        completed, report = self.worklist_json()
        self.assertEqual(completed.returncode, 0, output(completed))
        self.assertEqual(report["active_layer"], "architecture")
        self.assertEqual([row["check"] for row in report_rows(report, "advisory_findings")], ["earlier"])
        self.assertNotIn("check: detail", completed.stderr)

    def test_worklist_prints_findings_for_an_explicit_advisory_command(self) -> None:
        self.write_config(self.config + ADVISORY)
        self.add_file("README.md", "Existing finding\n")
        result = self.run_qg("worklist", "detail")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn("detail: check: command exited 1", result.stdout)

    def test_report_pruned_records_write_and_prints_baseline_status(self) -> None:
        config = adapters.load_config(self.repo)
        destination = self.repo / "tree.toml"
        retained = [BaselineEntry("tree-subject", 2, "fixture")]
        for changed, entries, message in (
            (False, retained, "unchanged"),
            (True, retained, "updated"),
            (True, [], "is now empty"),
        ):
            with self.subTest(changed=changed, entries=entries):
                publication = checks._PrunePublication(writes=[], trust=None, entries={})
                stdout = io.StringIO()
                with contextlib.redirect_stdout(stdout):
                    checks._report_pruned(
                        config.checks["tree"], destination, entries, publication, changed=changed,
                    )
                self.assertEqual(publication.writes, [changed])
                self.assertEqual(publication.entries, {"tree": entries})
                self.assertEqual(stdout.getvalue(), f"check: tree: baseline {message} at {destination}\n")

    def test_prune_validates_all_targets_before_writing(self) -> None:
        self.store_baselines()
        config = adapters.load_config(self.repo)
        ratcheted = ratchet.RatchetResult(
            findings=[], resolved=[], unmeasured=[], entries=[], measured={},
            outcome="pass", satisfied=True, exceptions=False,
        )
        tree = gate_result.check_result(config.checks["tree"], None, "pass", ratchet=ratcheted)
        original = self.read_file("tree.toml")
        requested = ["tree", "crap"]
        for execution in ("error", "completed"):
            with self.subTest(execution=execution):
                publication = checks._PrunePublication(writes=[], trust=None, entries={})
                refused = gate_result.check_result(
                    config.checks["crap"], None, "fail", execution=execution,
                )
                with contextlib.redirect_stderr(io.StringIO()) as stderr:
                    report = checks._write_requested_prunes(
                        config, requested, [tree, refused], publication=publication,
                    )
                self.assertEqual(report, {
                    "requested": requested, "performed": False,
                    "reason": "the check did not pass; nothing written",
                })
                self.assertIn("check: crap: prune refused", stderr.getvalue())
                self.assertEqual(publication.writes, [])
                self.assertEqual(self.read_file("tree.toml"), original)

    def test_prune_removes_resolved_detail_entries_with_earlier_debt(self) -> None:
        self.store_baselines()
        tree = self.read_file("tree.toml")
        _, report = self.check(0, "--prune", "crap")
        self.assertTrue(report_value(report, "prune", "performed"))
        self.assertNotIn("deferred", report_object(report, "prune"))
        self.assertEqual(report["active_layer"], "architecture")
        self.assertEqual(self.read_file("tree.toml"), tree)
        self.assertNotIn("[[entry]]", self.read_file("crap.toml"))

    def assert_layer_growth(self, message: str) -> None:
        result, report = self.run_json("--only", "smoke")
        self.assertEqual(result.returncode, 1, output(result))
        order = report_object(report, "layer_order")
        self.assertEqual(order["status"], "fail")
        self.assertEqual(order.get("growth"), [message])

    def test_raising_a_baseline_bound_fails_in_every_layer(self) -> None:
        command = ADVISORY.replace('"advisory"', '"enforced"') + 'baseline = "command.toml"\n'
        for layer in ORDER:
            with self.subTest(layer=layer):
                self.write_config(self.config + command.replace('layer = "detail"', f'layer = "{layer}"'))
                self.add_file("command.toml", baseline("detail", "command-exit/1", "command", 1))
                self.commit_all(f"Store a baseline in {layer}")
                self.add_file("command.toml", baseline("detail", "command-exit/1", "command", 2))
                self.assert_layer_growth(
                    f"detail: command ({layer}): baseline bound 1 to 2; a baseline bound cannot grow",
                )

    def test_changing_a_baseline_direction_fails(self) -> None:
        self.store_baselines()
        self.write_config(self.config.replace(
            'baseline = "crap.toml"', 'baseline = "crap.toml"\ndirection = "min"',
        ))
        self.assert_layer_growth("crap: app.py:choose (detail): baseline direction changed")

    def test_prune_accepts_a_reassigned_command(self) -> None:
        command = ADVISORY.replace('"advisory"', '"enforced"') + 'baseline = "command.toml"\n'
        original = baseline("detail", "command-exit/1", "command", 1)
        self.write_config(self.config + command)
        self.add_file("command.toml", original)
        self.commit_all("Store a command baseline in detail")
        self.write_config(self.config + command.replace('layer = "detail"', 'layer = "architecture"'))
        _, report = self.check(0, "--prune", "detail")
        self.assertTrue(report_value(report, "prune", "performed"))
        self.assertNotIn("[[entry]]", self.read_file("command.toml"))

    def test_growing_a_bound_is_refused_even_in_the_active_layer(self) -> None:
        self.store_baselines()
        self.tree(3)
        result, report = self.check(1)
        self.assertEqual(report_value(report, "layer_order", "status"), "fail")
        self.assertIn("a baseline bound cannot grow", result.stderr)
        self.assertEqual(report_object(report, "layer_order").get("growth"), [
            "tree: tree-subject (architecture): baseline bound 2 to 3; a baseline bound cannot grow",
        ])

    def test_compare_layer_bounds_uses_the_direction_of_a_floor(self) -> None:
        config = adapters.load_config(self.repo)
        floor = BaselineEntry("floor", 2, "fixture", direction="min")
        stored = {"crap": [floor]}
        changes = gate_result.compare_layer_bounds(
            config, stored, config, {"crap": [replace(floor, bound=3)]},
        )
        self.assertEqual(vars(changes), {"growth": [], "metric_changes": []})
        for loosened, expected in (
            (replace(floor, bound=1), "a baseline bound cannot grow"),
            (replace(floor, direction="max"), "baseline direction changed"),
        ):
            with self.subTest(expected=expected):
                changes = gate_result.compare_layer_bounds(
                    config, stored, config, {"crap": [loosened]},
                )
                self.assertIn(expected, changes.growth[0])
        check = replace(
            config.checks["crap"],
            adapter="untyped_interior",
            descriptor=adapters.ADAPTERS["untyped_interior"],
        )
        config = replace(config, checks={**config.checks, "crap": check})
        suffix = f"untyped-interior/{'a' * 64}"
        previous = BaselineEntry(f"app.py:{suffix}", 2, "fixture")
        moved = replace(previous, subject=f"other.py:{suffix}")
        for entries in (
            [moved],
            [replace(moved, bound=1)],
            [moved, replace(moved, subject=f"third.py:{suffix}")],
        ):
            with self.subTest(entries=entries):
                changes = gate_result.compare_layer_bounds(
                    config, {"crap": [previous]}, config, {"crap": entries},
                )
                self.assertEqual(changes.growth, [])
        changes = gate_result.compare_layer_bounds(
            config, {"crap": [previous]}, config, {"crap": [replace(moved, bound=3)]},
        )
        self.assertIn("a baseline bound cannot grow", changes.growth[0])

    def test_layer_summary_names_later_findings_after_first_failure(self) -> None:
        self.store_baselines()
        self.add_file("left.py", "import right\n")
        self.add_file("right.py", "import left\n")
        command = ADVISORY.replace('"advisory"', '"enforced"')
        self.add_file("README.md", "Existing failure\n")
        self.add_file("command.toml", baseline("detail", "command-exit/1", "command", None))
        self.write_config(self.config + command + 'baseline = "command.toml"\n')
        result, _ = self.check(1)
        message = "first failing layer architecture; findings in detail wait for architecture"
        self.assertIn(message, result.stderr)

    def test_command_baseline_requires_a_layer(self) -> None:
        command = ADVISORY.replace('layer = "detail"', 'baseline = "command.toml"')
        self.write_config(self.config + command.replace('"advisory"', '"enforced"'))
        self.add_file("command.toml", baseline("detail", "command-exit/1", "command", 1))
        result, _ = self.check(2)
        self.assertIn("checks.detail.layer", result.stderr)
        self.assertIn("missing", result.stderr)
        for name in ORDER:
            self.assertIn(name, result.stderr)


    def test_command_with_a_layer_can_ratchet_a_measured_failure(self) -> None:
        self.store_baselines()
        self.add_file("README.md", "Existing failure\n")
        command = ADVISORY.replace('"advisory"', '"enforced"')
        self.write_config(self.config + command + 'baseline = "command.toml"\n')
        self.add_file("command.toml", baseline("detail", "command-exit/1", "command", 1))
        _, report = self.check(0)
        finding, = report_rows(self.check_by_id(report, "detail"), "findings")
        self.assertTrue(finding["covered_by_baseline"])
        self.assertEqual(report_rows(report, "layers")[-1]["baseline_entries"], {"crap": 1, "detail": 1})

    def test_command_with_baseline_spec_requires_a_ceiling(self) -> None:
        self.add_file("command.toml", baseline("detail", "command-exit/1", "command", 1))
        raw: dict[str, object] = {"run": ["true"], "baseline": "command.toml"}
        args = self.repo, self.config_path, "checks.detail"
        parsed = command_adapter._command_with_baseline_spec(raw, *args)
        self.assertEqual((parsed.threshold, parsed.baseline), (0, self.repo / "command.toml"))
        with self.assertRaisesRegex(adapters.ConfigError, r"checks\.detail\.direction.*'max'"):
            command_adapter._command_with_baseline_spec(raw | {"direction": "min"}, *args)

    def test_run_command_with_baseline_preserves_launch_failure(self) -> None:
        command = ADVISORY.replace('"advisory"', '"enforced"') + 'baseline = "command.toml"\n'
        self.write_config(self.config + command)
        self.add_file("command.toml", baseline("detail", "command-exit/1", "command", 1))
        config = adapters.load_config(self.repo)
        check = config.checks["detail"]
        context = adapter_core.AdapterContext(
            self.repo, config, check, [], {}, "fixture", {}, self.base,
            language_drivers=adapters.language_drivers(),
            inventory_files=[],
        )
        error = gate_result.check_result(check, None, "error", execution="error", reason="launch failed")
        with mock.patch.object(command_adapter, '_run_command', return_value=error):
            self.assertIs(command_adapter._run_command_with_baseline(context), error)
        self.add_file("command.toml", "invalid TOML")
        with mock.patch.object(command_adapter, '_run_command') as run:
            result = command_adapter._run_command_with_baseline(context)
            run.assert_not_called()
        self.assertTrue(result.configuration_error)


class LayerRegistryTests(FixtureCase):
    def assert_complete(self) -> None:
        self.assertEqual(
            [name for name, descriptor in adapters.ADAPTERS.items() if descriptor.layer
             not in (*ORDER, "no_debt", "configured")],
            [],
        )

    def test_registry_assigns_every_adapter(self) -> None:
        self.assert_complete()
        with mock.patch.dict(adapters.ADAPTERS, clones=replace(adapters.ADAPTERS["clones"], layer=None)):
            with self.assertRaises(AssertionError):
                self.assert_complete()


class RatchetArchitectureTests(unittest.TestCase):
    def test_static_findings_has_one_result_path(self) -> None:
        self.assertFalse("source_diagnostics" in vars(static_findings), "source_diagnostics still exists")

    def test_generic_modules_compare_no_adapter_with_text(self) -> None:
        def adapter_reference(node: ast.AST) -> bool:
            match node:
                case (
                    ast.Attribute(attr="adapter")
                    | ast.Subscript(slice=ast.Constant(value="adapter"))
                    | ast.Subscript(value=ast.Name(id="adapters"))
                ):
                    return True
                case _:
                    return False

        def contains_text(node: ast.AST) -> bool:
            return any(
                isinstance(part, ast.Constant) and isinstance(part.value, str)
                for part in ast.walk(node)
            )

        modules = (
            "policy", "ratchet", "gate_result", "checks", "adapter_core", "profile", "files",
            "test_results", "static_findings", "worklist", "map_derived", "map_rows", "survey",
            "outline", "trust", "languages", "crap",
        )
        comparisons = []
        for module in modules:
            path = GATE / "quality_gate" / f"{module}.py"
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if not isinstance(node, ast.Compare):
                    continue
                operands = [node.left, *node.comparators]
                if any(
                    (adapter_reference(left) and contains_text(right))
                    or (adapter_reference(right) and contains_text(left))
                    for left, right in pairwise(operands)
                ):
                    comparisons.append(f"quality_gate/{module}.py:{node.lineno}: {ast.unparse(node)}")
        self.assertEqual("", "\n".join(sorted(comparisons)))

    def test_no_module_lists_adapter_names(self) -> None:
        self.assertFalse("AdapterName" in vars(policy), "quality_gate.policy defines AdapterName")
        for path in sorted((GATE / "quality_gate").glob("*.py")):
            with self.subTest(module=path.name):
                tree = ast.parse(path.read_text(encoding="utf-8"))
                references = sorted(
                    node.lineno for node in ast.walk(tree)
                    if (isinstance(node, ast.Name) and node.id == "AdapterName")
                    or (isinstance(node, ast.Attribute) and node.attr == "AdapterName")
                    or (isinstance(node, ast.alias) and node.name == "AdapterName")
                )
                self.assertEqual(references, [])
