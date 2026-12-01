"""Exercise folder interfaces over the gate's extracted dependencies."""
from __future__ import annotations

import json

from support import BASE_CONFIG, FixtureCase, output, report_object, report_rows

__all__ = ()


class TreeEdgesTests(FixtureCase):
    """Run the adapter against real dependency edges in temporary repositories."""

    def setUp(self) -> None:
        super().setUp()
        (self.repo / "a.py").rename(self.repo / "fixture.py")
        self.policy = BASE_CONFIG + """
[checks.tree-edges]
adapter = "tree_edges"
tier = 1
enforcement = "enforced"
"""
        self.write_config(self.policy)

    def gate_findings(self, exit_code: int, *, shell: bool = False) -> list[dict[str, object]]:
        """Run the folder check and return its findings after verifying the exit code."""
        env = self.default_tool_env() if shell else None
        result, document = self.run_json("--only", "tree-edges", env=env)
        self.assertEqual(result.returncode, exit_code, output(result))
        return report_rows(self.check_by_id(document, "tree-edges"), "findings")

    def assert_finding(self, rule: str, *parts: str, shell: bool = False) -> None:
        """Require one finding that names the edge and its expected interface."""
        finding, = self.gate_findings(1, shell=shell)
        measurement = report_object(finding, "measurement")
        self.assertEqual(measurement["rule"], rule)
        for part in parts:
            self.assertIn(part, str(finding["location"]))

    def test_python_cannot_bypass_the_outer_folder_interface(self) -> None:
        self.add_file("a/x.py", "import b.internal.z\n")
        self.add_file("b/__init__.py", "")
        self.add_file("b/internal/z.py", "")
        self.assert_finding("subtree-internal", "a/x.py:1", "b/internal/z.py", "b/__init__.py")

    def test_python_can_use_a_sibling_initializer(self) -> None:
        self.add_file("a/x.py", "import b\n")
        self.add_file("b/__init__.py", "")
        self.assertEqual(self.gate_findings(0), [])

    def test_python_cannot_reach_into_an_ancestor(self) -> None:
        self.add_file("a/__init__.py", "")
        self.add_file("a/child/x.py", "from .. import helper\n")
        self.add_file("a/helper.py", "")
        self.assert_finding("ancestor-internal", "a/child/x.py:1", "a/helper.py", "a/__init__.py")

    def test_python_can_use_an_ancestor_initializer(self) -> None:
        self.add_file("a/__init__.py", "")
        self.add_file("a/child/x.py", "import a\n")
        self.assertEqual(self.gate_findings(0), [])

    def test_interfaces_can_form_a_folder_cycle_without_a_file_cycle(self) -> None:
        self.add_file("parent/a/x.py", "import parent.b\n")
        self.add_file("parent/b/x.py", "import parent.a\n")
        self.add_file("parent/a/__init__.py", "")
        self.add_file("parent/b/__init__.py", "")
        self.assert_finding("folder-cycle", "parent/a/x.py:1", "parent/b/x.py:1",
                            "parent/a/__init__.py", "parent/b/__init__.py")

    def test_declaration_replaces_the_conventional_interface(self) -> None:
        self.write_config(self.policy + """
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
[modules.b]
files = ["b/*.py"]
entry_points = ["b/internal/z.py"]
allowed_dependencies = []
""")
        self.add_file("a/x.py", "import b.internal.z\n")
        self.add_file("b/internal/z.py", "")
        self.assertEqual(self.gate_findings(0), [])

    def test_an_explicitly_closed_folder_rejects_its_initializer(self) -> None:
        self.write_config(self.policy + """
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
        self.assertEqual(self.gate_findings(0), [])

    def test_tests_still_contribute_to_folder_cycles(self) -> None:
        self.add_file("a/test_x.py", "import b.helper\n")
        self.add_file("a/a.py", "")
        self.add_file("b/helper.py", "import a.a\n")
        self.assert_finding("folder-cycle", "a/test_x.py:1", "b/helper.py:1")

    def test_baseline_accepts_the_same_edge_after_a_line_move(self) -> None:
        self.add_file("a/x.py", "import b.helper\n")
        self.add_file("b/helper.py", "")
        finding, = self.gate_findings(1)
        self.add_file("edges.toml", (
            'check = "tree-edges"\nmetric_version = "tree-edges/1"\n'
            f'[[entry]]\nsubject = {json.dumps(finding["subject"])}\n'
            'bound = 1\nreason = "Existing fixture edge"\n'
        ))
        self.write_config(self.policy + 'baseline = "edges.toml"\n')
        self.add_file("a/x.py", "\nimport b.helper\n")
        accepted, = self.gate_findings(0)
        self.assertFalse(accepted["blocking"])
