"""Exercise folder interfaces over the gate's extracted dependencies."""
from __future__ import annotations

import json
import subprocess
from unittest import mock

from support import BASE_CONFIG, FixtureCase, output, report_array, report_object, report_rows
from quality_gate import module_graph

__all__ = ()


class FolderRuleTests(FixtureCase):
    """Run the adapter against real dependency edges in temporary repositories."""

    def setUp(self) -> None:
        super().setUp()
        (self.repo / "a.py").rename(self.repo / "fixture.py")
        self.policy = BASE_CONFIG.replace('checks = ["smoke"]', 'checks = ["smoke", "module-graph"]') + """
[checks.module-graph]
adapter = "module_graph"
classes = ["python"]
enforcement = "enforced"
"""
        self.write_config(self.policy)

    def gate_findings(
        self, exit_code: int, *, shell: bool = False, evaluated_rule: str | None = None,
    ) -> list[dict[str, object]]:
        """Run the folder check and return its findings after verifying the exit code."""
        env = self.default_tool_env() if shell else None
        result, document = self.run_json("--only", "module-graph", env=env)
        self.assertEqual(result.returncode, exit_code, output(result))
        check = self.check_by_id(document, "module-graph")
        if evaluated_rule is not None:
            self.assertIn(evaluated_rule, report_array(check, "measurement", "rules"))
        return [row for row in report_rows(check, "findings") if "subject" in row]

    def assert_finding(self, rule: str, *parts: str, shell: bool = False) -> None:
        """Require one finding that names the edge and its expected interface."""
        finding, = self.gate_findings(1, shell=shell)
        measurement = report_object(finding, "measurement")
        self.assertEqual(measurement["rule"], rule)
        for part in parts:
            self.assertIn(part, str(finding["location"]))

    def run_cycle_tree(
        self,
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object], list[dict[str, object]], mock.MagicMock]:
        self.add_file("a/x.py", "import a.y\nimport b.internal.z\n")
        self.add_file("a/y.py", "import a.x\n")
        self.add_file("b/__init__.py", "")
        self.add_file("b/internal/z.py", "")
        with mock.patch.object(module_graph, "_dependencies", wraps=module_graph._dependencies) as extract:
            result, document = self.run_json("--only", "module-graph")
        findings = report_rows(self.check_by_id(document, "module-graph"), "findings")
        return result, document, findings, extract

    def test_module_graph_reports_file_cycles_and_subtree_bypasses_together(self) -> None:
        result, document, findings, extract = self.run_cycle_tree()
        extract.assert_called_once()
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(document, "module-graph")
        self.assertCountEqual(
            [measurement["rule"] for finding in findings
             if "rule" in (measurement := report_object(finding, "measurement"))],
            ["subtree-internal"],
        )
        self.assertEqual(report_object(check, "measurement")["value"], 2)
        self.assertEqual(
            report_array(check, "measurement", "rules"),
            ["ancestor-internal", "cycle", "folder-cycle", "module-cycle",
             "program-dependency", "subtree-internal", "suite-import"],
        )
        self.assertEqual(check["metric_version"], "module-graph/4")

        cycle, = [finding for finding in findings if "cycle" in report_object(finding, "measurement")]
        self.assertEqual(report_array(cycle, "measurement", "component"), ["a/x.py", "a/y.py"])

        baseline = 'check = "module-graph"\nmetric_version = "module-graph/4"\n'
        for finding in findings:
            baseline += (
                f'\n[[entry]]\nsubject = {json.dumps(finding["subject"])}\n'
                'bound = 1\nreason = "Existing fixture finding"\n'
            )
        self.add_file("tree.toml", baseline)
        self.write_config(self.policy + 'baseline = "tree.toml"\n')
        result, document = self.run_json("--only", "module-graph")
        self.assertEqual(result.returncode, 0, output(result))
        check = self.check_by_id(document, "module-graph")
        self.assertEqual(report_object(check, "measurement")["value"], 2)

    def test_python_cannot_bypass_the_outer_folder_interface(self) -> None:
        self.add_file("a/x.py", "import b.internal.z\n")
        self.add_file("b/__init__.py", "")
        self.add_file("b/internal/z.py", "")
        self.assert_finding("subtree-internal", "a/x.py:1", "b/internal/z.py", "b/__init__.py")

    def test_python_can_use_a_sibling_initializer(self) -> None:
        self.add_file("a/x.py", "import b\n")
        self.add_file("b/__init__.py", "")
        self.assertEqual(self.gate_findings(0, evaluated_rule="subtree-internal"), [])

    def test_python_cannot_reach_into_an_ancestor(self) -> None:
        self.add_file("a/__init__.py", "")
        self.add_file("a/child/x.py", "from .. import helper\n")
        self.add_file("a/helper.py", "")
        self.assert_finding("ancestor-internal", "a/child/x.py:1", "a/helper.py", "a/__init__.py")

    def test_python_can_use_an_ancestor_initializer(self) -> None:
        self.add_file("a/__init__.py", "")
        self.add_file("a/child/x.py", "import a\n")
        self.assertEqual(self.gate_findings(0, evaluated_rule="ancestor-internal"), [])

    def test_interfaces_can_form_a_folder_cycle_without_a_file_cycle(self) -> None:
        self.add_file("parent/a/x.py", "import parent.b\n")
        self.add_file("parent/b/x.py", "import parent.a\n")
        self.add_file("parent/a/__init__.py", "")
        self.add_file("parent/b/__init__.py", "")
        self.assert_finding("folder-cycle", "parent/a/x.py:1", "parent/b/x.py:1",
                            "parent/a/__init__.py", "parent/b/__init__.py")

    def test_declaration_replaces_the_conventional_interface(self) -> None:
        self.write_config(self.policy + """
[modules.remaining]
residual = true
entry_points = []
allowed_dependencies = ["public"]

[modules.public]
files = ["b/*.py"]
entry_points = ["b/api.py"]
allowed_dependencies = []
""")
        self.add_file("a/x.py", "import b\nimport b.api\n")
        self.add_file("b/__init__.py", "")
        self.add_file("b/api.py", "")
        self.assert_finding("subtree-internal", "a/x.py:1", "b/__init__.py", "b/api.py")

    def test_a_folder_declaration_can_expose_a_nested_entry_point(self) -> None:
        self.write_config(self.policy + """
[modules.remaining]
residual = true
entry_points = []
allowed_dependencies = ["b"]

[modules.b]
files = ["b/*.py"]
entry_points = ["b/internal/z.py"]
allowed_dependencies = []
""")
        self.add_file("a/x.py", "import b.internal.z\n")
        self.add_file("b/internal/z.py", "")
        self.assertEqual(self.gate_findings(0, evaluated_rule="subtree-internal"), [])

    def test_an_explicitly_closed_folder_rejects_its_initializer(self) -> None:
        self.write_config(self.policy + """
[modules.remaining]
residual = true
entry_points = []
allowed_dependencies = ["b"]

[modules.b]
files = ["b/*.py"]
entry_points = []
allowed_dependencies = []
""")
        self.add_file("a/x.py", "import b\n")
        self.add_file("b/__init__.py", "")
        self.assert_finding("subtree-internal", "a/x.py:1", "b/__init__.py", "no entry points")

    def test_elisp_uses_the_folder_named_interface(self) -> None:
        self.write_config(self.policy + """
[[rule]]
pattern = "*.el"
class = "python"
reason = "Measure Emacs Lisp dependencies"
""")
        self.add_file("a/start.el", "(require 'b)\n(require 'helper)\n")
        self.add_file("b/b.el", "(provide 'b)\n")
        self.add_file("b/helper.el", "(provide 'helper)\n")
        self.assert_finding("subtree-internal", "a/start.el:2", "b/helper.el", "b/b.el")

    def test_shell_uses_the_folder_named_interface(self) -> None:
        self.write_config(self.policy + """
[[rule]]
pattern = "*.sh"
class = "python"
reason = "Measure shell dependencies"
""")
        self.add_file("a/start.sh", ". ../b/b.sh\n. ../b/helper.sh\n")
        self.add_file("b/b.sh", "")
        self.add_file("b/helper.sh", "")
        self.assert_finding("subtree-internal", "a/start.sh:2", "b/helper.sh", "b/b.sh", shell=True)

    def test_tests_can_reach_internals(self) -> None:
        self.add_file("a/test_x.py", "import b.internal.z\n")
        self.add_file("b/internal/z.py", "")
        self.assertEqual(self.gate_findings(0, evaluated_rule="subtree-internal"), [])

    def test_tests_still_contribute_to_folder_cycles(self) -> None:
        self.add_file("a/test_x.py", "import b.helper\n")
        self.add_file("a/a.py", "")
        self.add_file("b/helper.py", "import a.a\n")
        self.assert_finding("folder-cycle", "a/test_x.py:1", "b/helper.py:1")

    def test_cycles_and_subtree_bypasses_are_reported_together(self) -> None:
        result, _document, findings, extract = self.run_cycle_tree()
        extract.assert_called_once()
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(_document, "module-graph")
        rules = [
            report_object(finding, "measurement")["rule"]
            for finding in findings
            if "rule" in report_object(finding, "measurement")
        ]
        self.assertEqual(rules, ["subtree-internal"])
        self.assertEqual(report_object(check, "measurement")["value"], 2)
        cycle, = [row for row in findings if "cycle" in report_object(row, "measurement")]
        self.assertEqual(
            report_array(cycle, "measurement", "component"), ["a/x.py", "a/y.py"],
        )

    def test_baseline_accepts_the_same_edge_after_a_line_move(self) -> None:
        self.add_file("a/x.py", "import b.helper\n")
        self.add_file("b/helper.py", "")
        finding, = self.gate_findings(1)
        self.add_file("edges.toml", (
            'check = "module-graph"\nmetric_version = "module-graph/4"\n'
            f'[[entry]]\nsubject = {json.dumps(finding["subject"])}\n'
            'bound = 1\nreason = "Existing fixture edge"\n'
        ))
        self.write_config(self.policy + 'baseline = "edges.toml"\n')
        self.add_file("a/x.py", "\nimport b.helper\n")
        accepted, = self.gate_findings(0)
        self.assertFalse(accepted["blocking"])
