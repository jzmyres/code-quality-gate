"""The candidate layer ledger and growth against the judged Git revision."""
import ast
import subprocess
import tempfile
import unittest
from dataclasses import replace
from itertools import pairwise
from pathlib import Path
from unittest import mock

from support import (
    BASE_CONFIG,
    GATE,
    FixtureCase,
    output,
)
from support_environment_skips import undeclared_skips

from quality_gate import adapters, policy, static_findings

__all__ = ()

ORDER = ("elimination", "architecture", "interface", "shape", "detail")
CHECKS = r"""
[checks.tree]
adapter = "module_graph"

[checks.tests]
adapter = "tests"
[checks.tests.python]
run = ["{python}", "-m", "unittest", "discover", "-s", "."]
tests_pattern = 'Ran (\d+) tests?'

[checks.crap]
adapter = "crap"
python = {}
"""
class LayerOrderTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        self.config = BASE_CONFIG
        self.config += CHECKS
        self.write_config(self.config)
        self.add_file("app.py", "def choose(flag):\n    return 1 if flag else 2\n")
        self.add_file(
            "test_app.py",
            "import unittest\nfrom app import choose\n\nclass AppTest(unittest.TestCase):\n"
            "    def test_choose(self):\n        self.assertEqual(choose(True), 1)\n",
        )
        self.commit_all("Store architecture and detail debt")




    def check(self) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        result = self.run_qg("check", "--json", "--full", env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        return result, self.parse_json(result)

    def break_detail_crap(self) -> None:
        branches = "".join(f"    if flag == {number}:\n        return {number}\n" for number in range(2, 10))
        self.add_file(
            "app.py",
            "def choose(flag):\n    if flag == 1:\n        return 1\n" + branches + "    return 2\n",
        )

    def test_check_names_the_later_layers_and_waits_to_run_again(self) -> None:
        self.add_file("left.py", "import right\n")
        self.add_file("right.py", "import left\n")
        self.break_detail_crap()
        completed, document = self.check()
        self.assertIn(
            "tree left.py:1, right.py:1: module_graph/cycle: Cyclic import "
            "(left.py -> right.py -> left.py), component [left.py, right.py]: value 1 exceeds bound 0",
            completed.stderr,
        )
        self.assertEqual(document["decision"], "rejected")
        suite = self.check_by_id(document, "tests")
        self.assertEqual(suite["outcome"], "pass")
        self.assertIn("remaining tests not run", str(suite["summary"]))
        self.assertIn("remaining tests not run", completed.stderr)
        self.assertEqual(self.check_by_id(document, "crap")["outcome"], "fail")
        self.assertIn("check: crap: failed", completed.stderr)
        self.assertIn("detail 1 finding", completed.stderr)
        self.assertNotIn(adapters.ADAPTERS["crap"].guidance["principle"], completed.stderr)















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


class ArchitectureTests(unittest.TestCase):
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
            "policy", "thresholds", "gate_result", "checks", "adapter_core", "profile", "files",
            "test_results", "static_findings", "map_derived", "map_rows", "survey",
            "identity", "languages", "crap",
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

    def test_no_module_other_than_the_owner_decides_test_ness(self) -> None:
        banned_names = {"is_test_path", "is_native_test_path", "shape_suites"}
        banned_suffixes = ("-test.el", "-tests.el", "_test.sh")
        offenders = []
        for path in sorted((GATE / "quality_gate").glob("*.py")):
            if path.name == "files.py":
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Name) and node.id in banned_names:
                    offenders.append(f"quality_gate/{path.name}:{node.lineno}: {node.id}")
                elif isinstance(node, ast.Attribute) and node.attr in banned_names:
                    offenders.append(f"quality_gate/{path.name}:{node.lineno}: {node.attr}")
                elif isinstance(node, ast.alias) and node.name in banned_names:
                    offenders.append(f"quality_gate/{path.name}:{node.lineno}: {node.name}")
                elif isinstance(node, ast.FunctionDef) and node.name == "is_test":
                    offenders.append(f"quality_gate/{path.name}:{node.lineno}: def is_test")
                elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                    if any(suffix in node.value for suffix in banned_suffixes):
                        offenders.append(f"quality_gate/{path.name}:{node.lineno}: {node.value!r}")
        self.assertEqual("", "\n".join(sorted(offenders)))

    def test_no_test_fixture_writes_a_class_checks_list(self) -> None:
        """Scan the test sources for a class checks list and for a skip without a declared reason."""
        needle = "checks" + " = ["
        offenders = []
        for path in sorted((GATE / "tests").glob("*.py")):
            for number, text in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                index = text.find(needle)
                if index < 0:
                    continue
                rest = text[index + len(needle):].lstrip()
                if not rest or rest[0] not in "\"'{]":
                    continue
                offenders.append(f"tests/{path.name}:{number}: {text.strip()}")
        offenders.extend(
            f"tests/{skip}: declare its reason in _ALLOWED_SKIPS" for skip in undeclared_skips(GATE / "tests")
        )
        self.assertEqual("", "\n".join(sorted(offenders)))
        refused = BASE_CONFIG + "[classes.python]\n" + "checks" + ' = ["smoke"]\n'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "quality-gate.toml").write_text(refused, encoding="utf-8")
            with self.assertRaisesRegex(policy.ConfigError, "classes: unknown key"):
                adapters.load_config(root)
