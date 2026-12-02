"""Fixed burn-down order is evaluated against the judged Git revision."""
import subprocess
from dataclasses import replace
from unittest import mock

from support import (
    BASE_CONFIG,
    FixtureCase,
    output,
    report_array,
    report_object,
    report_rows,
    report_text,
    report_value,
)

from quality_gate import adapter_core, adapters, gate_result
from quality_gate import command as command_adapter
from quality_gate.policy import AdapterName, BaselineEntry
from quality_gate.trust import RevisionPolicyView, read_revision_config, revision_staging_area

__all__ = ()

ORDER = ("elimination", "architecture", "interface", "shape", "detail")
CHECKS = r"""
[checks.tree]
adapter = "module_tree"
tier = 1
enforcement = "enforced"
baseline = "tree.toml"

[checks.tests]
adapter = "python_tests"
tier = 1
enforcement = "enforced"
run = ["{python}", "-m", "unittest", "discover", "-s", "."]
tests_pattern = 'Ran (\d+) tests?'

[checks.crap]
adapter = "python_crap"
tier = 1
enforcement = "enforced"
requires = "tests"
threshold = 6
baseline = "crap.toml"
"""
ADVISORY = '''
[checks.detail]
adapter = "command"
tier = 1
enforcement = "advisory"
layer = "detail"
run = ["python3", "-c", """
from pathlib import Path
raise SystemExit(Path('README.md').read_text().startswith('Existing'))
"""]
'''


def baseline(check: str, metric: str, subject: str, bound: int | None) -> str:
    header = f'check = "{check}"\nmetric_version = "{metric}"\n'
    if bound is None:
        return header
    return header + f"\n[[entry]]\nsubject = '{subject}'\nbound = {bound}\nreason = 'Existing debt'\n"


class HistoricalBoundsTests(FixtureCase):
    config = BASE_CONFIG + """
[checks.shared]
adapter = "shared_files"
tier = 1
enforcement = "enforced"
modules = 2
sweep = 3
baseline = "shared.toml"
"""
    window = "window = 20\n"
    missing_window = "checks.shared.window: expected an integer, got missing"

    def setUp(self) -> None:
        super().setUp()
        self.write_config(self.config)
        self.shared_bound(2)

    def commit_base_and_write_head(self, message: str) -> None:
        self.commit_all(message)
        self.write_config(self.config + self.window)
        self.shared_bound(2)

    def shared_bound(self, bound: int) -> None:
        self.add_file("shared.toml", baseline("shared", "shared-files/1", "a.py", bound))

    def remove_interface_bound(self, *, tree_bound: int | None) -> None:
        interface = ADVISORY.replace("[checks.detail]", "[checks.interface]").replace(
            '"advisory"', '"enforced"',
        ).replace('"detail"', '"interface"')
        self.write_config(self.config + self.window + interface + 'baseline = "interface.toml"\n' + """
[checks.tree]
adapter = "module_tree"
tier = 1
enforcement = "enforced"
baseline = "tree.toml"
""")
        self.add_file("tree.toml", baseline("tree", "module-tree/1", "a.py", tree_bound))
        self.add_file("interface.toml", baseline("interface", "command-exit/1", "command", 1))
        self.commit_all("Store architecture and interface bounds")
        self.add_file("interface.toml", baseline("interface", "command-exit/1", "command", None))

    def test_interface_removal_passes_with_only_history_debt_in_architecture(self) -> None:
        self.remove_interface_bound(tree_bound=None)
        result, report = self.run_json("--only", "smoke", "--diff-base", "HEAD")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(report_value(report, "layer_order", "status"), "pass")
        self.assertEqual(report_value(report, "layer_order", "active_layer"), "interface")
        for command in ("debt", "worklist"):
            with self.subTest(command=command):
                result = self.run_qg(command, "--json")
                self.assertEqual(result.returncode, 0, output(result))
                document = self.parse_json(result)
                architecture = report_rows(document, "layers")[1]
                self.assertEqual(architecture["history_debt"], {"shared": 1})
                self.assertEqual(architecture["debt"], 0)
                self.assertIsNone(document["active_layer"])
                human = self.run_qg(command)
                self.assertEqual(human.returncode, 0, output(human))
                self.assertIn("architecture history debt: shared (1 entries, decaying)", human.stdout)
        result, report = self.run_json("--prune", "shared", "--diff-base", "HEAD")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertTrue(report_value(report, "prune", "performed"))
        self.assertNotIn("[[entry]]", self.read_file("shared.toml"))

    def test_interface_removal_waits_for_tree_debt_in_architecture(self) -> None:
        self.remove_interface_bound(tree_bound=2)
        result, report = self.run_json("--only", "smoke", "--diff-base", "HEAD")
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(report_value(report, "layer_order", "status"), "fail")
        self.assertEqual(report_value(report, "layer_order", "refusals"), [
            "interface: command (interface): baseline bound removed; "
            "waits for base layer architecture (tree: 1)",
        ])

    def test_layer_order_compares_bounds_without_loading_the_enforced_base_spec(self) -> None:
        self.commit_base_and_write_head("Record a bound before the adapter required a window")
        for bound, status, code in ((1, "pass", 0), (3, "fail", 1)):
            with self.subTest(bound=bound):
                self.shared_bound(bound)
                result, document = self.run_json("--only", "smoke", "--diff-base", "HEAD")
                self.assertEqual(report_value(document, "layer_order", "status"), status, output(result))
                self.assertEqual(result.returncode, code, output(result))
                if bound == 3:
                    self.assertIn("shared: a.py (architecture): baseline bound 2 to 3", result.stderr)

    def test_layer_order_reports_a_metric_version_change_with_raised_bounds(self) -> None:
        for enforcement in ("enforced", "advisory"):
            with self.subTest(enforcement=enforcement):
                self.write_config(self.config.replace(
                    'enforcement = "enforced"\nmodules', f'enforcement = "{enforcement}"\nmodules',
                ) + self.window)
                self.add_file("shared.toml", baseline("shared", "shared-files/0", "a.py", 2))
                self.commit_all(f"Record an {enforcement} bound under an earlier metric version")
                self.shared_bound(3)
                result, document = self.run_json("--only", "smoke", "--diff-base", "HEAD")
                order = report_object(document, "layer_order")
                self.assertEqual(order["status"], "pass", output(result))
                self.assertEqual(result.returncode, 0, output(result))
                self.assertEqual(order["refusals"], [])
                self.assertEqual(
                    order["metric_changes"],
                    [{"id": "shared", "base_version": "shared-files/0", "head_version": "shared-files/1"}],
                )

    def test_layer_order_reads_the_stored_version_of_a_base_advisory(self) -> None:
        config = self.config.replace('enforcement = "enforced"\nmodules', 'enforcement = "advisory"\nmodules')
        self.write_config(config + self.window)
        self.add_file("shared.toml", baseline("shared", "shared-files/0", "a.py", 2))
        self.commit_all("Record an advisory baseline under an earlier metric version")
        self.shared_bound(2)

        view = RevisionPolicyView(candidate_root=self.repo, mode="layer_order")
        with revision_staging_area() as temporary:
            _, historical, _, removed = read_revision_config(self.repo, "HEAD", temporary, view=view)
        self.assertEqual(historical.checks["shared"].metric_version, "shared-files/0")
        self.assertEqual(removed, {})

        result, document = self.run_json("--only", "smoke", "--diff-base", "HEAD")
        order = report_object(document, "layer_order")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(order["status"], "pass", output(result))
        self.assertEqual(report_array(order, "metric_changes"), [
            {"id": "shared", "base_version": "shared-files/0", "head_version": "shared-files/1"},
        ])

    def test_layer_order_measures_base_debt_when_only_one_metric_changes(self) -> None:
        config = self.config.replace('enforcement = "enforced"\nmodules', 'enforcement = "advisory"\nmodules')
        command = ADVISORY.replace('"advisory"', '"enforced"') + 'baseline = "command.toml"\n'
        tree_advisory = ADVISORY.replace("[checks.detail]", "[checks.architecture]").replace(
            '"detail"', '"architecture"',
        )
        retired = """
[checks.retired]
adapter = "unavailable_adapter"
tier = 1
enforcement = "advisory"
"""
        candidate = config + self.window + command + tree_advisory
        historical = candidate.replace('checks = ["smoke"]', 'checks = ["smoke", "retired"]')
        self.write_config(historical + retired)
        self.add_file("README.md", "Existing tree debt\n")
        self.add_file("shared.toml", baseline("shared", "shared-files/0", "a.py", 2))
        self.add_file("command.toml", baseline("detail", "command-exit/1", "command", 2))
        self.commit_all("Record advisory architecture debt and an enforced detail bound")
        self.write_config(candidate)
        self.shared_bound(3)
        self.add_file("command.toml", baseline("detail", "command-exit/1", "command", 1))

        result, document = self.run_json("--only", "smoke", "--diff-base", "HEAD")
        order = report_object(document, "layer_order")
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(order["status"], "fail", output(result))
        self.assertEqual(order["active_layer"], "architecture")
        self.assertIn("waits for base layer architecture", result.stderr)
        self.assertEqual(
            order["removed_checks"], ["retired (adapter unavailable_adapter no longer registered)"],
        )
        self.assertEqual(report_array(order, "metric_changes"), [
            {"id": "shared", "base_version": "shared-files/0", "head_version": "shared-files/1"},
        ])

    def test_layer_order_refuses_a_raised_bound_with_equal_metric_versions(self) -> None:
        self.commit_base_and_write_head("Record a bound under the current metric version")
        self.shared_bound(3)
        result, document = self.run_json("--only", "smoke", "--diff-base", "HEAD")
        order = report_object(document, "layer_order")
        self.assertEqual(order["status"], "fail", output(result))
        self.assertEqual(result.returncode, 1, output(result))
        self.assertIn("shared: a.py (architecture): baseline bound 2 to 3", result.stderr)
        self.assertEqual(order.get("metric_changes"), [])
        self.assertIsNone(document["active_layer"])
        self.assertEqual(report_rows(document, "layers")[1]["history_debt"], {"shared": 1})

    def test_layer_order_requires_a_readable_base_baseline_header(self) -> None:
        self.add_file("shared.toml", 'check = "shared"\nmetric_version = [')
        self.commit_base_and_write_head("Record a baseline with an unreadable header")
        result, document = self.run_json("--only", "smoke", "--diff-base", "HEAD")
        self.assertIn("expected a readable baseline header", report_text(document, "layer_order", "reason"))
        self.assertEqual(report_value(document, "layer_order", "status"), "not_measured")
        self.assertEqual(result.returncode, 1, output(result))

    def test_working_tree_and_trusted_policies_still_require_the_missing_key(self) -> None:
        self.commit_base_and_write_head("Record a bound before the adapter required a window")
        trusted = self.trusted_directory("HEAD")
        fixed, document = self.run_json("--only", "smoke", "--diff-base", "HEAD")
        self.write_config(self.config)
        live = self.run_qg("check", "--only", "smoke", "--diff-base", "HEAD")
        self.assertEqual(live.returncode, 2, output(live))
        self.assertIn(self.missing_window, live.stderr)

        self.write_config(self.config + self.window)
        from_trust = self.run_qg("check", "--policy-from", str(trusted))
        self.assertEqual(from_trust.returncode, 2, output(from_trust))
        self.assertIn(self.missing_window, from_trust.stderr)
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
        self.tree(2)
        self.crap(10)
        self.commit_all("Store architecture and detail debt")

    def tree(self, bound: int | None) -> None:
        self.add_file("tree.toml", baseline("tree", "module-tree/1", "tree-subject", bound))

    def crap(self, bound: int | None) -> None:
        self.add_file("crap.toml", baseline("crap", "python-lines/1", "app.py:choose", bound))

    def check(
        self, code: int, *args: str, env: dict[str, str] | None = None
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        environment = self.default_tool_env() | (env or {})
        result = self.run_qg("check", "--json", "--full", *args, env=environment)
        self.assertEqual(result.returncode, code, output(result))
        return result, self.parse_json(result)

    def test_detail_reduction_waits_for_base_architecture_even_if_candidate_clears_it(self) -> None:
        self.tree(None)
        self.crap(9)
        result, report = self.check(1)
        self.assertEqual(report_value(report, "layer_order", "status"), "fail")
        for phrase in ("crap", "app.py:choose", "detail", "architecture", "tree", "1"):
            self.assertIn(phrase, result.stderr)

    def test_architecture_reduction_is_accepted(self) -> None:
        self.tree(1)
        _, report = self.check(0)
        self.assertEqual(report_object(report.get("layer_order", {})).get("status"), "pass")
        self.assertEqual(report["active_layer"], "architecture")
        self.assertEqual(tuple(row["name"] for row in report_rows(report, "layers")), ORDER)

    def test_detail_reduction_is_accepted_when_architecture_was_cleared_at_base(self) -> None:
        self.tree(None)
        self.commit_all("Land the architecture improvement")
        self.crap(None)
        _, report = self.check(0)
        self.assertEqual(report_object(report.get("layer_order", {})).get("status"), "pass")
        self.assertIsNone(report["active_layer"])

    def test_enforcing_detail_waits_for_architecture(self) -> None:
        self.write_config(self.config + ADVISORY)
        self.add_file("README.md", "Existing detail finding\n")
        self.commit_all("Record the advisory check at the base")
        self.write_config(self.config + ADVISORY.replace('"advisory"', '"enforced"'))
        self.add_file("README.md", "# fixed\n")
        result, report = self.check(1)
        self.assertEqual(report_value(report, "layer_order", "status"), "fail")
        self.assertIn("detail: enforcement", result.stderr)
        self.assertIn("architecture", result.stderr)

    def test_explicit_base_overrides_environment_for_a_committed_candidate(self) -> None:
        initial = self.git("rev-parse", "HEAD").stdout.strip()
        self.tree(None)
        self.commit_all("Land architecture cleanup")
        self.crap(9)
        self.commit_all("Tighten detail")
        self.check(1, env={"QG_DIFF_BASE": initial})
        _, report = self.check(0, "--diff-base", "HEAD^", env={"QG_DIFF_BASE": initial})
        self.assertEqual(report_value(report, "layer_order", "base", "source"), "--diff-base")

    def test_clean_head_reports_order_not_measured(self) -> None:
        result, report = self.check(0)
        self.assertEqual(report_value(report, "layer_order", "status"), "not_measured")
        self.assertIn("no change from HEAD", result.stderr)

    def test_invalid_base_keeps_check_results_and_refuses_prune(self) -> None:
        original = self.read_file("tree.toml")
        result, report = self.check(2, "--prune", "all", env={"QG_DIFF_BASE": "unknown"})
        self.assertIn("QG_DIFF_BASE 'unknown'", report_text(report, "error"))
        self.assertIn("QG_DIFF_BASE", result.stderr)
        self.assertEqual(report_value(report, "layer_order", "status"), "not_measured")
        self.check_by_id(report, "tree")
        self.assertFalse(report_value(report, "prune", "performed"))
        self.assertEqual(self.read_file("tree.toml"), original)

    def test_reductions_are_allowed_when_the_base_has_no_policy(self) -> None:
        self.config_path.unlink()
        self.commit_all("Remove the policy")
        self.write_config(self.config)
        self.tree(1)
        _, report = self.check(0)
        self.assertEqual(report_value(report, "layer_order", "status"), "pass")

    def test_unavailable_earlier_advisory_findings_prevent_a_later_prune(self) -> None:
        self.tree(None)
        command = ADVISORY.replace('"detail"', '"architecture"')
        self.write_config(self.config + command.replace('"python3"', '"./missing-command"'))
        self.commit_all("Add an architecture check that cannot run")
        self.write_config(self.config + command)
        result, report = self.check(1, "--prune", "all")
        self.assertEqual(report_value(report, "layer_order", "status"), "not_measured")
        self.assertIn("unavailable for detail", result.stderr)
        self.assertFalse(report_value(report, "prune", "performed"))

    def test_base_advisory_finding_remains_active_after_the_candidate_fixes_it(self) -> None:
        self.tree(None)
        self.write_config(self.config + ADVISORY.replace('"detail"', '"architecture"'))
        self.add_file("README.md", "Existing finding at base\n")
        self.commit_all()
        self.add_file("README.md", "# Fixed candidate\n")
        self.crap(9)
        rejected, report = self.check(1)
        self.assertEqual(report_value(report, "layer_order", "active_layer"), "architecture")
        self.assertEqual(report["active_layer"], "detail")
        self.assertIn("detail: 1", rejected.stderr)

        result = self.run_qg("debt", "--json", "--revision", "HEAD")
        self.assertEqual(result.returncode, 0, output(result))
        debt = self.parse_json(result)
        self.assertEqual(debt["active_layer"], "architecture")
        self.assertEqual(report_value(report_array(debt, "layers")[1], "advisory_findings"), {"detail": 1})

    def test_default_worklist_covers_only_the_active_layer(self) -> None:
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
        self.tree(None)
        self.write_config(self.config + ADVISORY.replace('"detail"', '"architecture"'))
        self.add_file("README.md", "Existing finding\n")
        result = self.run_qg("worklist", "--json", env=self.default_tool_env())
        self.assertEqual(result.returncode, 0, output(result))
        report = self.parse_json(result)
        self.assertEqual(report["active_layer"], "architecture")
        self.assertEqual([item["check"] for item in report_rows(report, "advisory_findings")], ["detail"])

    def test_worklist_prints_findings_for_an_explicit_advisory_command(self) -> None:
        self.write_config(self.config + ADVISORY)
        self.add_file("README.md", "Existing finding\n")
        result = self.run_qg("worklist", "detail")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn("detail: check: command exited 1", result.stdout)

    def test_worklist_respects_agent_restrictions_for_advisory_dependencies(self) -> None:
        self.tree(None)
        self.write_config(self.config.replace(
            'enforcement = "enforced"\nrequires', 'enforcement = "advisory"\nrequires',
        ))
        result = self.run_qg("worklist", "--json", env={"QG_AGENT": "1"})
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("suite checks unavailable with QG_AGENT=1: tests", result.stderr)

    def test_prune_limits_writes_until_the_earlier_improvement_lands(self) -> None:
        before = self.read_file("crap.toml")
        result, report = self.check(1, "--prune", "crap")
        self.assertIn("crap (detail) wait for active layer architecture", result.stderr)
        self.assertFalse(report_value(report, "prune", "performed"))
        self.assertEqual(report_value(report, "prune", "deferred"), [{"check": "crap", "layer": "detail"}])
        result, report = self.check(0, "--prune", "all")
        self.assertTrue(report_value(report, "prune", "performed"))
        self.assertEqual(report_value(report, "prune", "deferred"), [{"check": "crap", "layer": "detail"}])
        self.assertEqual(report["active_layer"], "detail")
        self.assertIn("crap (detail) wait for active layer architecture", result.stderr)
        self.assertEqual(self.read_file("crap.toml"), before)
        self.assertNotIn("[[entry]]", self.read_file("tree.toml"))
        self.commit_all("Land the architecture prune")
        self.check(0, "--prune", "crap")
        self.assertNotIn("[[entry]]", self.read_file("crap.toml"))

    def test_prune_respects_the_base_layer_of_a_reassigned_command(self) -> None:
        command = ADVISORY.replace('"advisory"', '"enforced"') + 'baseline = "command.toml"\n'
        original = baseline("detail", "command-exit/1", "command", 1)
        self.write_config(self.config + command)
        self.add_file("command.toml", original)
        self.commit_all("Store a command baseline in detail")
        self.write_config(self.config + command.replace('layer = "detail"', 'layer = "architecture"'))
        result, report = self.check(1, "--prune", "detail")
        self.assertFalse(report_value(report, "prune", "performed"))
        self.assertIn("detail (detail) wait for active layer architecture", result.stderr)
        self.assertEqual(self.read_file("command.toml"), original)

    def test_growing_a_bound_is_refused_even_in_the_active_layer(self) -> None:
        self.tree(3)
        result, report = self.check(1)
        self.assertEqual(report_value(report, "layer_order", "status"), "fail")
        self.assertIn("a baseline bound cannot grow", result.stderr)

    def test_compare_layer_bounds_uses_the_direction_of_a_floor(self) -> None:
        config = adapters.load_config(self.repo)
        floor = BaselineEntry("floor", 2, "fixture", direction="min")
        stored = {"crap": [floor]}
        changes = gate_result.compare_layer_bounds(
            config, stored, config, {"crap": [replace(floor, bound=3)]},
        )
        self.assertEqual(changes.growth, [])
        self.assertEqual(
            [(change.subject, change.layer) for change in changes.reductions], [("floor", "detail")],
        )
        for loosened, expected in (
            (replace(floor, bound=1), "a baseline bound cannot grow"),
            (replace(floor, direction="max"), "baseline direction changed"),
        ):
            with self.subTest(expected=expected):
                changes = gate_result.compare_layer_bounds(
                    config, stored, config, {"crap": [loosened]},
                )
                self.assertEqual(changes.reductions, [])
                self.assertIn(expected, changes.growth[0])
        check = replace(config.checks["crap"], adapter=AdapterName.UNTYPED_INTERIOR)
        config = replace(config, checks={**config.checks, "crap": check})
        suffix = f"untyped-interior/{'a' * 64}"
        previous = BaselineEntry(f"app.py:{suffix}", 2, "fixture")
        moved = replace(previous, subject=f"other.py:{suffix}")
        for entries, reductions in (
            ([moved], []),
            ([replace(moved, bound=1)], [previous.subject]),
            ([moved, replace(moved, subject=f"third.py:{suffix}")], [previous.subject]),
        ):
            with self.subTest(entries=entries):
                changes = gate_result.compare_layer_bounds(
                    config, {"crap": [previous]}, config, {"crap": entries},
                )
                self.assertEqual([change.subject for change in changes.reductions], reductions)
        changes = gate_result.compare_layer_bounds(
            config, {"crap": [previous]}, config, {"crap": [replace(moved, bound=3)]},
        )
        self.assertIn("a baseline bound cannot grow", changes.growth[0])

    def test_layer_summary_names_later_findings_after_first_failure(self) -> None:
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
