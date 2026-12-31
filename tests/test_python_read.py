"""Exercise the shared Python source reader and guard the file-parse boundary."""
from __future__ import annotations

import ast
import json
import subprocess
import unittest
from collections.abc import Callable
from typing import ClassVar

from support import BASE_CONFIG, GATE, FixtureCase, output, report_array, report_text

from quality_gate.python_syntax import AstWalker, read_python

__all__ = ()


_FRAGMENTS = {
    ("python_lang.py", "_annotation_expression"): "a quoted annotation expression",
    ("suite_probe.py", "assertion_digests"): "an extracted test definition",
}

_CHECKS = {
    "api-shape": "api_shape",
    "comments": "comments",
    "env_surface": "env_surface",
    "names": "names",
    "surface-owner": "surface_owner",
    "untyped-interior": "untyped_interior",
    "swallowed_errors": "swallowed_errors",
    "compat_shims": "compat_shims",
    "speculative_generality": "speculative_generality",
    "shape": "shape",
    "native-shape": "shape",
    "variant-dispatch": "variant_dispatch",
    "unused": "unused",
}
_OPTIONS = {
    "untyped-interior": 'sources = []\n',
    "variant-dispatch": "",
}
_READER_POLICY = """
[checks.fixture-tests]
adapter = "tests"
[checks.fixture-tests.python]
run = ["{python}", "-m", "unittest"]

[checks.fixture-crap]
adapter = "crap"
[checks.fixture-crap.python]

[api_shape]
error_root = "builtins.Exception"
"""
_BROKEN_PATH = "broken.py"
_TERMS = 200_000


class _ParseCalls(AstWalker):
    def __init__(self) -> None:
        self.function = "<module>"
        self.calls: list[str] = []
        self.modules: set[str] = {"ast"}
        self.parse_names: set[str] = set()
        self.only_ast_names: set[str] = set()

    def collect_aliases(self, tree: ast.AST) -> None:
        """Record every local name bound to the ast module, its parse or its only-AST flag."""
        for node in ast.walk(tree):
            match node:
                case ast.Import(names=aliases):
                    for alias in aliases:
                        if alias.name == "ast":
                            self.modules.add(alias.asname or alias.name)
                case ast.ImportFrom(module="ast", names=aliases):
                    for alias in aliases:
                        if alias.name == "parse":
                            self.parse_names.add(alias.asname or alias.name)
                        elif alias.name == "PyCF_ONLY_AST":
                            self.only_ast_names.add(alias.asname or alias.name)

    def _function_def(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        enclosing, self.function = self.function, node.name
        self._walk_children(node)
        self.function = enclosing

    def _is_parse_call(self, func: ast.expr) -> bool:
        match func:
            case ast.Attribute(value=ast.Name(id=name), attr="parse") if name in self.modules:
                return True
            case ast.Name(id=name) if name in self.parse_names:
                return True
        return False

    def _uses_only_ast(self, node: ast.Call) -> bool:
        candidates = [*node.args, *(keyword.value for keyword in node.keywords)]
        for candidate in candidates:
            for child in ast.walk(candidate):
                match child:
                    case ast.Attribute(value=ast.Name(id=name), attr="PyCF_ONLY_AST") if name in self.modules:
                        return True
                    case ast.Name(id=name) if name in self.only_ast_names:
                        return True
        return False

    def _call(self, node: ast.Call) -> None:
        match node.func:
            case ast.Name(id="compile") if self._uses_only_ast(node):
                self.calls.append(self.function)
            case func if self._is_parse_call(func):
                self.calls.append(self.function)
        self._walk_children(node)

    _handlers: ClassVar[dict[type[ast.AST], Callable[..., None]]] = {
        ast.FunctionDef: _function_def,
        ast.AsyncFunctionDef: _function_def,
        ast.Call: _call,
    }


class ParseBoundaryTests(unittest.TestCase):
    def test_non_python_source_read_error_is_a_read_error(self) -> None:
        from quality_gate.gate_result import CheckRun
        from quality_gate.graph_evidence import SourceReadError
        from support import fixture_check

        result = CheckRun(fixture_check("fixture"), "check: fixture").misconfigured(
            SourceReadError("bad.sh: broken shell"),
        )
        self.assertEqual(result.outcome, "error")
        self.assertEqual(result.diagnostics.error, "cannot read bad.sh: broken shell")
        self.assertFalse(result.configuration_error)

    def test_only_the_reader_and_fragments_call_ast_parse(self) -> None:
        sites: list[tuple[str, str]] = []
        for path in sorted((GATE / "quality_gate").glob("*.py")):
            visitor = _ParseCalls()
            tree = ast.parse(path.read_bytes(), filename=str(path))
            visitor.collect_aliases(tree)
            visitor.walk(tree)
            sites.extend((path.name, function) for function in visitor.calls)
        self.assertCountEqual(sites, [("python_syntax.py", "read_python"), *_FRAGMENTS])


    def test_reader_lifts_blocks_that_always_run_and_keeps_their_tests(self) -> None:
        source = (
            "if True:\n    import first\n    if True:\n        second = 2\n"
            "if True:\n    third = 3\nelse:\n    fourth = 4\nif 0:\n    fifth = 5\n"
        )
        body = read_python("source.py", source).tree.body
        self.assertEqual(
            [(type(statement).__name__, statement.lineno) for statement in body],
            [("If", 1), ("Import", 2), ("If", 3), ("Assign", 4), ("If", 5), ("If", 9)],
        )


class PythonReadTests(FixtureCase):
    def test_readers_share_unchanged_input_and_keep_separate_trees(self) -> None:
        from pathlib import Path
        from unittest.mock import patch

        from quality_gate.files import ReadRecord

        name = "sample.py"
        self.add_file(name, "value = 1\n")
        source = self.repo / name
        with ReadRecord().complete():
            with patch.object(Path, "open", wraps=source.open) as opened:
                read_python(name, source).tree.body.clear()
                second = read_python(name, source)
                self.assertEqual(opened.call_count, 1)
            self.assertEqual(len(second.tree.body), 1)
            self.add_file(name, "value = 20\n")
            self.assertEqual(read_python(name, source).text, "value = 20\n")

    def test_read_only_tree_cache_reuses_unchanged_ast_and_respects_fresh(self) -> None:
        import ast
        from unittest.mock import patch

        from quality_gate import python_syntax
        from quality_gate.files import DynamicEvaluation, ReadRecord

        name = "cached.py"
        self.add_file(name, "value = 1\n")
        source = self.repo / name
        with ReadRecord().complete(), ReadRecord.current().enable_read_only_caches():
            with patch.object(ast, "parse", wraps=ast.parse) as parse:
                first = read_python(name, source)
                second = read_python(name, source)
                self.assertIs(first, second)
                self.assertEqual(parse.call_count, 1)
                fresh = read_python(name, source, fresh=True)
                self.assertIsNot(fresh, first)
                self.assertEqual(parse.call_count, 2)
                ReadRecord.current().clear_caches()
                third = read_python(name, source)
                self.assertIsNot(third, first)
                self.assertEqual(parse.call_count, 3)
            measured = 0

            def count_dynamic(_raw: bytes) -> list[DynamicEvaluation]:
                nonlocal measured
                measured += 1
                return []

            self.assertEqual(python_syntax.cached_dynamic(source, name, count_dynamic), [])
            self.assertEqual(python_syntax.cached_dynamic(source, name, count_dynamic), [])
            self.assertEqual(measured, 1)
            ReadRecord.current().clear_caches()
            self.assertEqual(python_syntax.cached_dynamic(source, name, count_dynamic), [])
            self.assertEqual(measured, 2)

    def configure(self, *checks: str) -> None:
        config = BASE_CONFIG
        tables = [
            f'\n[checks.{check}]\nadapter = "{_CHECKS[check]}"\n'
            + _OPTIONS.get(check, "")
            for check in checks
        ]
        self.write_config(config + "".join(tables) + _READER_POLICY)
        self.commit_all("base")

    def assert_read_error(self, check_id: str) -> str:
        result, report = self.run_json("--only", check_id)
        self.assertEqual(result.returncode, 1, output(result))
        self.assertNotIn("Traceback", result.stderr)
        check = self.check_by_id(report, check_id)
        self.assertEqual(check["outcome"], "error")
        diagnostic = report_text(check, "diagnostics", "error")
        self.assertTrue(diagnostic.startswith(f"cannot read {_BROKEN_PATH}: "), diagnostic)
        return diagnostic

    def test_readers_report_the_same_recursion_error(self) -> None:
        self.configure(*_CHECKS)
        self.add_file(_BROKEN_PATH, "x = " + "1+" * (_TERMS - 1) + "1\n")
        self.git("add", _BROKEN_PATH)
        for check_id in _CHECKS:
            with self.subTest(check=check_id):
                self.assertIn("maximum recursion depth exceeded", self.assert_read_error(check_id))

    def test_parser_memory_error_is_a_source_read_error(self) -> None:
        self.configure("comments")
        self.add_file(_BROKEN_PATH, "x = " + "-" * _TERMS + "1\n")
        self.git("add", _BROKEN_PATH)
        self.assertIn("Parser stack overflowed", self.assert_read_error("comments"))

    def test_python_surface_analysis_does_not_need_the_environment_detector(self) -> None:
        surface_gate = self.fixture_gate()
        (surface_gate / "quality_gate/env_surface.py").rename(
            surface_gate / "quality_gate/environment.py"
        )
        self.add_file("a.py", """from subprocess import run as launch

def caller():
    def nested():
        from os import environ as launch
    launch(["program"])
""")
        surface_probe = self.base / "surface_probe.py"
        surface_probe.write_text(
            "import json\n"
            "import sys\n"
            "from pathlib import Path\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "from quality_gate.python_lang import measure_surfaces\n"
            "records = measure_surfaces(Path(sys.argv[2]), ['a.py'])\n"
            "values = [[item.path, item.line, item.role, item.literal] for item in records]\n"
            "print(json.dumps(values))\n",
            encoding="utf-8",
        )
        surface_run = subprocess.run(
            [*self.python_prefix(), str(surface_probe), str(surface_gate), str(self.repo)],
            cwd=self.repo, env=self.env(), capture_output=True, text=True,
        )
        self.assertEqual(surface_run.returncode, 0, output(surface_run))
        self.assertEqual(json.loads(surface_run.stdout), [["a.py", 6, "command", "program"]])

    def test_definition_names_reads_module_and_class_scopes(self) -> None:
        from quality_gate import python_syntax
        from quality_gate.graph_evidence import SourceReadError

        self.add_file(
            "sample.py",
            "value = 1\n"
            "def run():\n"
            "    local = 2\n"
            "class Box:\n"
            "    field = 3\n"
            "    def method(self):\n"
            "        inner = 4\n",
        )
        self.assertEqual(
            list(python_syntax.definition_names(self.repo, "sample.py")),
            [("value", ""), ("run", ""), ("Box", ""), ("field", "Box"), ("method", "Box")],
        )
        with self.assertRaisesRegex(SourceReadError, r"^missing\.py: "):
            list(python_syntax.definition_names(self.repo, "missing.py"))

    def test_types_refuses_the_file_its_escape_pass_cannot_read(self) -> None:
        self.write_config(
            BASE_CONFIG
            + '\n[checks.types]\nadapter = "types"\n'
        )
        self.commit_all("base")
        self.add_file("a.py", "def a(:\n")
        self.add_file("b.py", "def b(:\n")
        self.git("add", "a.py", "b.py")
        result, report = self.run_json("--only", "types", env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        self.assertNotIn("Traceback", result.stderr)
        check = self.check_by_id(report, "types")
        self.assertEqual(check["outcome"], "error")
        self.assertRegex(report_text(check, "diagnostics", "error"), r"^cannot read (a\.py|b\.py): ")

    def test_one_unreadable_python_file_is_the_same_error_in_graph_and_non_graph_checks(self) -> None:
        self.write_config(BASE_CONFIG + """
[checks.comments]
adapter = "comments"

[checks.module-graph]
adapter = "module_graph"

[checks.module-depth]
adapter = "module_depth"

[checks.lint]
adapter = "lint"

[checks.types]
adapter = "types"

""")
        self.add_file("pkg/good.py", "VALUE = 1\n")
        self.commit_all("base")
        self.add_file("pkg/bad.py", "def broken(:\n")
        self.git("add", "pkg/bad.py")
        checks = ("comments", "module-graph", "module-depth", "lint", "types")
        result, report = self.run_json("--only", *checks, env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        self.assertNotIn("Traceback", result.stderr)
        for check_id in checks:
            with self.subTest(check=check_id):
                check = self.check_by_id(report, check_id)
                self.assertEqual(check["outcome"], "error", output(result))
                self.assertEqual(check["satisfied"], False, output(result))
                entry, = [
                    row for row in report_array(report, "ledger")
                    if isinstance(row, dict) and row.get("check") == check_id
                    and row.get("language") == "python" and "pkg/bad.py" in row["paths"]
                ]
                self.assertEqual(entry["status"], "not measured", entry)
                self.assertIn("cannot read pkg/bad.py", entry["reason"], entry)

    def test_one_unreadable_shell_file_is_the_same_error_in_graph_and_non_graph_checks(self) -> None:
        self.write_config(BASE_CONFIG + """
[checks.comments]
adapter = "comments"

[checks.module-graph]
adapter = "module_graph"
""")
        self.commit_all("base")
        self.add_file("bad.sh", b"if true; then\n\xff\n")
        self.git("add", "bad.sh")
        result, report = self.run_json("--only", "comments", "module-graph", env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        self.assertNotIn("Traceback", result.stderr)
        for check_id in ("comments", "module-graph"):
            with self.subTest(check=check_id):
                check = self.check_by_id(report, check_id)
                self.assertEqual(check["outcome"], "error", output(result))
                entry, = [
                    row for row in report_array(report, "ledger")
                    if isinstance(row, dict) and row.get("check") == check_id
                    and row.get("language") == "bash"
                ]
                self.assertEqual(entry["status"], "not measured", entry)
                self.assertIn("bad.sh", entry["reason"], entry)

    def test_one_unreadable_lisp_file_is_the_same_error_in_every_check(self) -> None:
        checks = ("module-graph", "comments", "lint", "unused", "variant-dispatch")
        tables = "".join(
            f'\n[checks.{check}]\nadapter = "{check.replace("-", "_")}"\n' for check in checks
        )
        self.write_config(BASE_CONFIG + """
""" + tables)
        self.commit_all("base")
        self.add_file("bad.el", "(defun broken (\n")
        self.git("add", "bad.el")
        for check_id in checks:
            with self.subTest(check=check_id):
                result, report = self.run_json("--only", check_id, env=self.default_tool_env())
                self.assertEqual(result.returncode, 1, output(result))
                self.assertNotIn("Traceback", result.stderr)
                check = self.check_by_id(report, check_id)
                self.assertEqual(check["outcome"], "error", output(result))
                self.assertIn("cannot read bad.el", report_text(check, "reason"))
