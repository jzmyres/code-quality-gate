"""Exercise the shared Python source reader and guard the file-parse boundary."""
from __future__ import annotations

import ast
import unittest

from support import BASE_CONFIG, GATE, FixtureCase, output, report_text

__all__ = ()


_FRAGMENTS = {
    ("python_lang.py", "_annotation_expression"): "a quoted annotation expression",
    ("suite_probe.py", "assertion_digests"): "an extracted test definition",
    ("suite_probe.py", "_doctest_assertion"): "one doctest example",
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
    "test-only": "test_only",
}
_SHAPE_OPTIONS = 'scope = "tree"\nbase = "HEAD"\ncrap_check = "fixture-crap"\n'
_OPTIONS = {
    "untyped-interior": 'boundary = []\nsources = []\n',
    "shape": _SHAPE_OPTIONS,
    "native-shape": _SHAPE_OPTIONS,
    "variant-dispatch": 'scope = "tree"\n',
}
_READER_POLICY = """
[checks.fixture-tests]
adapter = "tests"
tier = 1
enforcement = "enforced"
[checks.fixture-tests.python]
run = ["{python}", "-m", "unittest"]
tests_pattern = '^Ran ([0-9]+) tests? in'

[checks.fixture-crap]
adapter = "crap"
tier = 1
enforcement = "enforced"
requires = "fixture-tests"
threshold = 6
reasons.threshold = "Set the shape measurement's CRAP limit"
[checks.fixture-crap.python]

[api_shape]
error_root = "builtins.Exception"

[names]
banned = []
min_length = 1
"""
_BROKEN_PATH = "broken.py"
_TERMS = 200_000


class _ParseCalls(ast.NodeVisitor):
    def __init__(self) -> None:
        self.function = "<module>"
        self.calls: list[str] = []

    def visit_FunctionDef(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        enclosing, self.function = self.function, node.name
        self.generic_visit(node)
        self.function = enclosing

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Call(self, node: ast.Call) -> None:
        match node.func:
            case ast.Attribute(value=ast.Name(id="ast"), attr="parse"):
                self.calls.append(self.function)
        self.generic_visit(node)


class ParseBoundaryTests(unittest.TestCase):
    def test_only_the_reader_and_fragments_call_ast_parse(self) -> None:
        sites: list[tuple[str, str]] = []
        for path in sorted((GATE / "quality_gate").glob("*.py")):
            visitor = _ParseCalls()
            visitor.visit(ast.parse(path.read_bytes(), filename=str(path)))
            sites.extend((path.name, function) for function in visitor.calls)
        self.assertCountEqual(sites, [("python_syntax.py", "read_python"), *_FRAGMENTS])


class PythonReadTests(FixtureCase):
    def configure(self, *checks: str) -> None:
        selected = ", ".join(f'"{check}"' for check in checks)
        config = BASE_CONFIG.replace('checks = ["smoke"]', f'checks = [{selected}]')
        tables = [
            f'\n[checks.{check}]\nadapter = "{_CHECKS[check]}"\ntier = 1\nenforcement = "enforced"\n'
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

    def test_types_refuses_the_file_its_escape_pass_cannot_read(self) -> None:
        self.write_config(
            BASE_CONFIG.replace('checks = ["smoke"]', 'checks = ["types"]')
            + '\n[checks.types]\nadapter = "types"\ntier = 1\nenforcement = "enforced"\n'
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
