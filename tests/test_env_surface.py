"""Exercise the environment inventory through its readers and the gate."""
from __future__ import annotations

import ast
import contextlib
import io
import shutil
import unittest
from pathlib import Path
from typing import TYPE_CHECKING
from collections import Counter
from textwrap import indent
from unittest import mock

from support import (
    PARTIAL_EXIT,
    BASE_CONFIG,
    GATE,
    FixtureCase,
    caller_environment,
    fixture_context,
    only_finding,
    output,
    report_text,
    report_value,
    syntax_node,
)
from support_json import report_object, report_rows

from quality_gate import (
    adapters, env_surface, files, policy, python_syntax, runner, shell_lang, shell_syntax,
)
from quality_gate.adapter_core import language_measurement
from quality_gate.adapters import load_config
from quality_gate.languages import EnvironmentDriver, EnvironmentFinding

if TYPE_CHECKING:
    from quality_gate.python_env import _ProcessReach

__all__ = ()


def measure_env(root: Path, paths: list[str]) -> tuple[list[EnvironmentFinding], list[str]]:
    return env_surface._measure_environment(fixture_context(root=root), paths)


FIXTURES = GATE / "tests" / "fixtures" / "env_surface"


def fixture_source(language: str) -> str:
    lines = (FIXTURES / f"{language}.md").read_text(encoding="utf-8").splitlines(keepends=True)
    return "".join(lines[1:-1])


class EnvSurfaceTests(FixtureCase):
    def configure(self) -> None:
        self.write_config(BASE_CONFIG + '''
[checks.env_surface]
adapter = "env_surface"
''')

    def inventory(self, expected: int) -> dict[str, object]:
        self.git("add", "-A")
        result, report = self.run_json("--only", "env_surface", env=self.default_tool_env())
        self.assertEqual(result.returncode, expected, output(result))
        return self.check_by_id(report, "env_surface")

    def test_violation_without_a_baseline_is_a_finding(self) -> None:
        self.configure()
        self.add_file("a.py", 'import os\nos.getenv("OTHER")\n')
        finding = only_finding(self.inventory(1))
        self.assertEqual(finding["locations"], [{"path": "a.py", "start_line": 2, "end_line": 2}])

    def test_repeated_unapproved_accesses_are_counted_in_one_finding(self) -> None:
        self.configure()
        self.add_file("a.py", 'import os\n' + 'os.getenv("LEGACY_OPTION")\n' * 2)
        completed, document = self.run_json("--only", "env_surface")
        self.assertEqual(completed.returncode, 1, output(completed))
        check = self.check_by_id(document, "env_surface")
        self.assertEqual((check["outcome"], check["satisfied"]), ("fail", False))
        finding, = report_rows(check, "findings")
        self.assertEqual((finding["value"], finding["blocking"]), (2, True))
        detail = report_object(finding, "measurement")
        self.assertEqual((detail["path"], detail["name"]), ("a.py", "LEGACY_OPTION"))
        self.assertIn("at a.py:2", completed.stderr)

    def assert_rows(self, path: str, source: str, expected: list[tuple[int, str | None, str]]) -> None:
        self.add_file(path, source)
        rows, errors = env_surface._measure_environment(fixture_context(root=self.repo), [path])
        self.assertEqual(errors, [])
        self.assertEqual(rows, [
            EnvironmentFinding(name, path, line, access)
            for line, name, access in expected
        ])

    def test_env_surface_reads_every_python_suffix(self) -> None:
        self.assert_rows("a.pyw", 'import os\nos.getenv("HOME")\n', [(2, "HOME", "read")])

    def test_env_surface_fixture_judges_reads_and_measures_child_environment(self) -> None:
        source = fixture_source("python-child")
        expected = [
            (3, "NAMED", "read", True, False),
            (4, None, "computed", True, False),
            (5, "KEY", "read", True, False),
            (6, None, "computed", True, False),
            (7, "CHILD", "write", False, True),
            (8, None, "computed", True, False),
            (9, None, "computed", True, False),
        ]
        self.add_file("child.py", source)
        rows, errors = measure_env(self.repo, ["child.py"])
        self.assertEqual(errors, [])
        self.assertEqual(
            [(row.line, row.name, row.access, row.read, row.child) for row in rows],
            expected,
        )
        self.configure()
        check = self.inventory(1)
        blocking = report_rows(check, "findings")
        self.assertEqual({row["rule"] for row in blocking}, {
            "env_surface/read", "env_surface/computed",
        })
        self.assertNotIn(
            7, {loc["start_line"] for row in blocking for loc in report_rows(row, "locations")},
        )
        self.assertEqual(report_rows(check, "measurement", "findings"), [
            {"name": name, "path": "child.py", "line": line, "access": access}
            for line, name, access, _read, child in expected if not child
        ])
        self.assertEqual(report_rows(check, "measurement", "child_environments"), [
            {"name": "CHILD", "path": "child.py", "line": 7, "access": "write"},
        ])

    def test_env_surface_python_constructs(self) -> None:
        self.assert_rows("a.py", fixture_source("python"), [
            (5, "SUBSCRIPT", "read"),
            (6, "GET", "read"),
            (7, "GETENV", "read"),
            (8, "MEMBER", "read"),
            (9, "ABSENT", "read"),
            (10, "STORE", "write"),
            (11, "DELETE", "write"),
            (12, "POP", "write"),
            (13, "DEFAULT", "write"),
            (14, "UPDATE", "write"),
            (14, "KEYWORD", "write"),
            (15, "PUT", "write"),
            (16, "UNSET", "write"),
            (17, "CHILD", "write"),
            (18, None, "computed"),
            (18, "EXTRA", "write"),
            (19, None, "computed"),
            (20, None, "computed"),
            (21, None, "write"),
            (22, "EXEC", "write"),
            (23, "SPAWN", "write"),
            (24, "EXEC_LIST", "write"),
            (25, None, "computed"),
            (27, None, "computed"),
            (28, None, "computed"),
            (29, None, "write"),
            (30, None, "write"),
            (31, None, "write"),
            (32, "PAIR", "write"),
            (32, None, "write"),
            (33, "KEYWORD_GET", "read"),
            (34, None, "computed"),
        ])

    def test_env_surface_scoped_imports(self) -> None:
        source = """\
import os
def uses_alias():
    from os import environ as env
    return env.get("ALIASED")
async def uses_os():
    return os.getenv("MODULE")
def shadows_os(os):
    return os.getenv("LOCAL")
class Example:
    import os as platform
    value = platform.getenv("CLASS")
"""
        self.assert_rows("a.py", source, [
            (4, "ALIASED", "read"),
            (6, "MODULE", "read"),
            (11, "CLASS", "read"),
        ])

    def test_env_surface_imports_stop_at_scope_boundaries(self) -> None:
        imports = python_syntax.PythonImports([])
        imports.walk(syntax_node(ast.parse("import os, subprocess as sp").body[0], ast.Import))
        imports.walk(
            syntax_node(ast.parse("from os import environ as env").body[0], ast.ImportFrom)
        )
        imports.walk(
            syntax_node(ast.parse("def local(): import os as hidden").body[0], ast.FunctionDef)
        )
        self.assertEqual(imports.names, {"os": "os", "sp": "subprocess", "env": "os.environ"})

    def test_env_surface_function_and_class_headers_use_outer_imports(self) -> None:
        from quality_gate import python_env as env_surface
        tree = ast.parse(
            'import os\n'
            'def example(os=os.getenv("DEFAULT")): os.getenv("SHADOWED")\n'
            'class Example(os.getenv("BASE")): import os; os.getenv("BODY")\n'
        )
        reader = env_surface._PythonReader(tree, "a.py")
        reader.walk(syntax_node(tree.body[1], ast.FunctionDef))
        reader.walk(syntax_node(tree.body[2], ast.ClassDef))
        self.assertEqual([row.name for row in reader.findings], ["DEFAULT", "BASE", "BODY"])

    def test_env_surface_subscript_and_membership_consume_the_mapping(self) -> None:
        from quality_gate import python_env as env_surface
        tree = ast.parse('import os\n"FIRST" in os.environ in values\nos.environ["SECOND"]')
        reader = env_surface._PythonReader(tree, "a.py")
        reader.walk(syntax_node(syntax_node(tree.body[1], ast.Expr).value, ast.Compare))
        reader.walk(syntax_node(syntax_node(tree.body[2], ast.Expr).value, ast.Subscript))
        self.assertEqual([row.name for row in reader.findings], ["FIRST", "SECOND"])

    def test_env_surface_inherited_copy_is_reported_for_child_environment(self) -> None:
        from quality_gate import python_env as env_surface
        tree = ast.parse(
            'import os, subprocess\n'
            'subprocess.run([], env=os.environ.copy())\n'
            'os.environ.copy()\n'
        )
        reader = env_surface._PythonReader(tree, "a.py")
        child, standalone = (
            syntax_node(syntax_node(node, ast.Expr).value, ast.Call) for node in tree.body[1:]
        )
        self.assertTrue(reader.is_copy(standalone))
        self.assertFalse(reader.is_copy(ast.parse('os.environ.copy(1)', mode="eval").body))
        self.assertTrue(reader.inherited(child.keywords[0].value))
        self.assertFalse(reader.inherited(ast.Name(id="other")))
        reader.walk(child)
        reader.environment_method(standalone, syntax_node(standalone.func, ast.Attribute))
        self.assertEqual(reader.findings, [
            EnvironmentFinding(None, "a.py", 2, "computed"),
            EnvironmentFinding(None, "a.py", 3, "computed"),
        ])

    def test_env_surface_mapping_reports_literal_and_computed_keys(self) -> None:
        from quality_gate import python_env as env_surface
        tree = ast.parse(
            'import os\n{**os.environ, "CHILD": "value", key: "value"}\n'
            '[("PAIR", "value"), dynamic_pair]'
        )
        reader = env_surface._PythonReader(tree, "a.py")
        reader.dict_writes(syntax_node(syntax_node(tree.body[1], ast.Expr).value, ast.Dict), inherited=True)
        reader.pair_writes(syntax_node(syntax_node(tree.body[2], ast.Expr).value, ast.List))
        self.assertEqual([(row.name, row.access) for row in reader.findings], [
            (None, "computed"), ("CHILD", "write"), (None, "write"),
            ("PAIR", "write"), (None, "write"),
        ])

    def test_env_surface_reports_adjacent_local_child_environment_overrides(self) -> None:
        from quality_gate import python_env as env_surface
        self.configure()
        source = '''\
import os as system
import subprocess as process
from subprocess import check_output as output
def inline(argv):
    return process.run(argv, env={"EARLY": "before", **system.environ, "LATE": system.getenv("VALUE")})
def local(argv):
    child = {"EARLY": "before", **system.environ, "LATE": system.getenv("VALUE")}
    return process.run(argv, env=child)
def copied(argv):
    child = system.environ.copy()
    output(argv, env=child)
async def constructed(argv):
    from os import environ as inherited
    import subprocess as local_process
    child = dict(inherited, FIRST="initial",
                 SECOND="next")
    result = local_process.Popen(argv, env=child)
    return result
class Worker:
    def launch(self, argv):
        child = {**system.environ, "METHOD": "enabled"}
        return process.run(argv, env=child)
def inline_inheritance(argv):
    process.run(argv, env=system.environ)
    return process.run(argv, env=system.environ.copy())
'''
        self.add_file("a.py", source)
        report = self.inventory(1)
        expected_process = [
            (5, None, "computed"), (5, "VALUE", "read"),
            (7, None, "computed"), (7, "VALUE", "read"),
            (10, None, "computed"), (15, None, "computed"),
            (21, None, "computed"), (24, None, "computed"), (25, None, "computed"),
        ]
        expected_child = [
            (5, "EARLY", "write"), (5, "LATE", "write"),
            (7, "EARLY", "write"), (7, "LATE", "write"),
            (15, "FIRST", "write"), (16, "SECOND", "write"),
            (21, "METHOD", "write"),
        ]
        self.assertEqual(report_rows(report, "measurement", "findings"), [
            {"name": name, "path": "a.py", "line": line, "access": access}
            for line, name, access in expected_process
        ])
        self.assertEqual(report_rows(report, "measurement", "child_environments"), [
            {"name": name, "path": "a.py", "line": line, "access": access}
            for line, name, access in expected_child
        ])

        tree = ast.parse(source)
        local = syntax_node(tree.body[4], ast.FunctionDef)
        assignment, destination = local.body
        value = syntax_node(syntax_node(assignment, ast.Assign).value, ast.Dict)
        imports = python_syntax.PythonImports(tree.body).names
        argument = env_surface._forwarded_argument(destination, imports)
        call = syntax_node(syntax_node(destination, ast.Return).value, ast.Call)
        self.assertIs(argument, call.keywords[0].value)
        self.assertIs(env_surface._literal_inheritance(value, imports), value.values[1])
        self.assertIs(env_surface._forwarded_mapping(value, imports, builtin_dict=True), value.values[1])

        scanner = env_surface._ChildEnvironments(tree)
        reader = env_surface._PythonReader(ast.parse(""), "a.py")
        scanner.function(reader, local, imports.copy())
        self.assertEqual(reader.consumed, {argument})
        self.assertEqual([row.name for row in reader.findings], ["EARLY", "LATE"])

        reader = env_surface._PythonReader(ast.parse(""), "a.py")
        scanner.assignment(reader, assignment, destination, imports, Counter({"child": 3}))
        self.assertEqual(reader.consumed, set())
        reader.child_writes(value)
        self.assertEqual([row.name for row in reader.findings], ["EARLY", "LATE"])

    def assert_child_environment(
        self,
        body: str,
        rows: list[tuple[int, str | None, str]],
        *,
        module: str = "",
        parameters: str = "argv",
    ) -> None:
        header = f"import os\nimport subprocess\n{module}def launch({parameters}):\n"
        source = header + indent(body + "\n", "    ")
        self.assert_rows("a.py", source, [
            (line + header.count("\n"), name, access) for line, name, access in rows
        ])

    def test_env_surface_distinguishes_forwarded_and_computed_child_mappings(self) -> None:
        assignment = 'child = {**os.environ, "MODE": "demo"}'
        invocation = 'subprocess.run(argv, env=child)'
        cases: tuple[tuple[str, list[tuple[int, str | None, str]]], ...] = (
            (
                f"{assignment}\n{invocation}\n{invocation}",
                [(1, None, "computed"), (2, None, "write"), (3, None, "write")],
            ),
            (
                f"{assignment}\ninspect_mapping(child)\n{invocation}",
                [(1, None, "computed"), (3, None, "write")],
            ),
            (
                f"{assignment}\n{invocation}\nreturn child",
                [(1, None, "computed"), (2, None, "write")],
            ),
            (
                f"child = {{}}\n{assignment}\n{invocation}",
                [(2, None, "computed"), (3, None, "write")],
            ),
            (
                f"global child\n{assignment}\n{invocation}",
                [(2, None, "computed"), (3, None, "write")],
            ),
            (
                f"{assignment}\nsubprocess.run(child, env=child)",
                [(1, None, "computed"), (2, None, "write")],
            ),
            (
                f"import another_module as child\n{assignment}\n{invocation}",
                [(2, None, "computed"), (3, None, "write")],
            ),
            (
                f"match argv:\n    case child:\n        pass\n{assignment}\n{invocation}",
                [(4, None, "computed"), (5, None, "write")],
            ),
            (
                f"try:\n    pass\nexcept Exception as child:\n    pass\n{assignment}\n{invocation}",
                [(5, None, "computed"), (6, None, "write")],
            ),
            (
                f"def nested(child): pass\n{assignment}\n{invocation}",
                [(2, None, "computed"), (3, None, "write")],
            ),
        )
        for body, rows in cases:
            with self.subTest(body=body):
                self.assert_child_environment(body, rows)
        unresolved: tuple[tuple[str, list[tuple[int, str | None, str]], dict[str, str]], ...] = (
            (f"{assignment}\nother.run(argv, env=child)", [(1, None, "computed")], {}),
            (
                f"{assignment}\nsubprocess.unknown(argv, env=child)",
                [(1, None, "computed"), (2, None, "write")], {},
            ),
            (
                f"{assignment}\nsubprocess.run(argv, env=child, **opts)",
                [(1, None, "computed"), (2, None, "write")], {},
            ),
            (
                f'child = {{**os.environ, key: "demo"}}\n{invocation}',
                [(1, None, "computed"), (2, None, "write")], {},
            ),
            (
                f"child = {{**os.environ, **extra}}\n{invocation}",
                [(1, None, "computed"), (2, None, "write")], {},
            ),
            (
                f"child = dict(os.environ, **extra)\n{invocation}",
                [(1, None, "computed"), (2, None, "write")], {},
            ),
            (
                f"child = os.environ.copy(extra)\n{invocation}",
                [(1, None, "computed"), (2, None, "write")], {},
            ),
            (f"child = other\n{invocation}", [(2, None, "write")], {}),
            (f"{assignment}\n{invocation}", [(1, None, "computed")], {"parameters": "argv, subprocess"}),
            (f"{assignment}\n{invocation}", [(2, None, "write")], {"parameters": "argv, os"}),
            (
                f'child = dict(os.environ, MODE="demo")\n{invocation}',
                [(1, None, "computed"), (2, None, "write")], {"module": "dict = other\n"},
            ),
            (
                f"{assignment}\n{invocation}",
                [(1, None, "computed"), (2, None, "write")], {"module": "subprocess = other\n"},
            ),
            (
                f"{assignment}\n{invocation}",
                [(1, None, "computed"), (2, None, "write")], {"module": "subprocess.run = other\n"},
            ),
            (
                f"{assignment}\n{invocation}",
                [(1, None, "computed"), (2, None, "write")], {"module": "from extra import *\n"},
            ),
            (f"vars()\n{assignment}\n{invocation}", [(2, None, "computed"), (3, None, "write")], {}),
            (
                f'getattr(subprocess, "__dict__")\n{assignment}\n{invocation}',
                [(2, None, "computed"), (3, None, "write")], {},
            ),
        )
        for body, rows, options in unresolved:
            with self.subTest(body=body, options=options):
                self.assert_child_environment(body, rows, **options)
        self.assert_rows("a.py", '''\
import os, subprocess
def outer():
    child = None
    def launch(argv):
        nonlocal child
        child = {**os.environ, "MODE": "demo"}
        return subprocess.run(argv, env=child)
def local(argv):
    child = {**os.environ, "MODE": "demo"}
    return subprocess.run(argv, env=child)
''', [
            (6, None, "computed"), (7, None, "write"), (9, "MODE", "write"), (9, None, "computed"),
        ])

    def test_env_surface_unrelated_dynamic_names_do_not_block_child_environment(self) -> None:
        assignment = 'child = {**os.environ, "MODE": "demo"}'
        invocation = "subprocess.run(argv, env=child)"

        def allowed(
            body: str, *, line: int = 1, module: str = "", parameters: str = "argv",
        ) -> None:
            header = f"import os\nimport subprocess\n{module}def launch({parameters}):\n"
            source = header + indent(body + "\n", "    ")
            self.assert_rows("a.py", source, [
                (header.count("\n") + line, "MODE", "write"),
                (header.count("\n") + line, None, "computed"),
            ])

        allowed(f"{assignment}\n{invocation}", module="from builtins import setattr as reflect\n")
        allowed(
            f'mock.patch.object(other, "run")\n{assignment}\n{invocation}',
            line=2, module="import mock\n",
        )
        allowed(f"{assignment}\n{invocation}", parameters="argv, patch")
        allowed(
            f'patch.object(other, "run")\n{assignment}\n{invocation}',
            line=2, parameters="argv, patch",
        )
        allowed(f"{assignment}\n{invocation}", module="def probe():\n    return vars()\n")
        self.assert_child_environment(
            f'mock.patch.object(subprocess, "run")\n{assignment}\n{invocation}',
            [(2, None, "computed"), (3, None, "write")], module="import mock\n",
        )
        self.assert_child_environment(
            f'setattr(subprocess, "run", other)\n{assignment}\n{invocation}',
            [(2, None, "computed"), (3, None, "write")],
        )
        self.assert_child_environment(
            f'reflect(subprocess, "run", other)\n{assignment}\n{invocation}',
            [(2, None, "computed"), (3, None, "write")],
            module="from builtins import setattr as reflect\n",
        )
        self.assert_child_environment(
            f"probe = os.__dict__\n{assignment}\n{invocation}",
            [(2, None, "computed"), (3, None, "write")],
        )
        for module in (
            "def stub():\n    subprocess.run = other\n",
            "def stub():\n    del subprocess.run\n",
            "def stub():\n    setattr(subprocess, 'run', other)\n",
            "def stub():\n    globals()['os'] = other\n",
            "def stub():\n    vars(subprocess)['run'] = other\n",
            "from unittest.mock import patch\n@patch('subprocess.run')\ndef stub(run):\n    pass\n",
            "from unittest.mock import patch\ndef stub():\n    patch.object(subprocess, 'run').start()\n",
        ):
            with self.subTest(module=module):
                self.assert_child_environment(
                    f"{assignment}\n{invocation}",
                    [(1, None, "computed"), (2, None, "write")], module=module,
                )

    def test_env_surface_elisp_constructs(self) -> None:
        self.assert_rows("example.el", fixture_source("elisp"), [
            (2, "GET", "read"),
            (3, "SET", "write"),
            (4, None, "computed"),
            (5, "PUSH", "write"),
            (6, None, "write"),
            (7, "ONE", "write"),
            (7, "TWO", "write"),
            (8, "ONE", "read"),
            (9, None, "computed"),
            (11, "ADDED", "write"),
            (12, None, "write"),
            (13, None, "write"),
            (14, "C", "write"),
            (15, "LOCAL", "write"),
            (15, "LOCAL", "read"),
            (16, None, "write"),
            (16, "A", "read"),
            (17, "A", "read"),
            (18, None, "computed"),
            (19, "KNOWN", "write"),
            (19, None, "write"),
        ])

    def test_env_surface_star_os_import_fails_at_import(self) -> None:
        self.configure()
        self.add_file("a.py", '\nfrom os import *\ngetenv("X")\n')
        check = self.inventory(1)
        self.assertEqual(report_rows(check, "measurement", "findings"), [
            {"name": None, "path": "a.py", "line": 2, "access": "computed"},
        ])

    def test_env_surface_local_mapping_alias_preserves_literal_names(self) -> None:
        from quality_gate import python_env as env_surface
        tree = ast.parse(
            'import os as platform\n'
            'def local():\n'
            '    env = platform.environ\n'
            '    alias: dict = env\n'
            '    alias["READ"]\n'
            '    env["WRITE"] = "value"\n'
        )
        reader = env_surface._PythonReader(tree, "a.py")
        body = syntax_node(tree.body[1], ast.FunctionDef).body
        local, alias = body[:2]
        reader.walk(syntax_node(local, ast.Assign))
        reader.walk(syntax_node(alias, ast.AnnAssign))
        self.assertEqual(reader.findings, [])
        for statement in body[2:]:
            reader.walk(statement)
        self.assertEqual(reader.findings, [
            EnvironmentFinding("READ", "a.py", 5, "read"),
            EnvironmentFinding("WRITE", "a.py", 6, "write"),
        ])

    def test_env_surface_star_import_visitor_ignores_non_os_imports(self) -> None:
        from quality_gate import python_env as env_surface
        tree = ast.parse("from pathlib import *\nfrom .os import *\nfrom os import *")
        reader = env_surface._PythonReader(tree, "a.py")
        for node in tree.body:
            reader.walk(syntax_node(node, ast.ImportFrom))
        self.assertEqual(reader.findings, [EnvironmentFinding(None, "a.py", 3, "computed")])

    def test_env_surface_python_shebang(self) -> None:
        self.assert_rows("script", '#!/usr/bin/env -S python3 -I\nimport os\nos.getenv("HOME")\n', [
            (3, "HOME", "read"),
        ])

    def test_env_surface_adapter_applies_parsed_policy_to_selected_classes(self) -> None:
        self.configure()
        self.add_file("a.py", 'import subprocess\nsubprocess.run([], env={"CHILD": "value"})\n')
        config = load_config(self.repo)
        check = config.checks["env_surface"]
        parsed = env_surface._env_surface_spec({}, self.repo, self.config_path, "checks.env_surface")
        self.assertEqual(parsed.spec, check.spec)
        context = adapters.AdapterContext(
            self.repo, config, check, ["a.py", "README.md"],
            {"a.py": "python", "README.md": "doc"}, "check: env_surface", {}, self.base,
            language_drivers=adapters.language_drivers(),
            inventory_files=["a.py", "README.md"],
        )
        result = env_surface._run_env_surface(context)
        self.assertEqual(result.outcome, "pass")
        self.assertEqual(report_value(result.measurement, "findings"), [])
        self.assertEqual(report_value(result.measurement, "child_environments"), [
            {"name": "CHILD", "path": "a.py", "line": 2, "access": "write"},
        ])

    def test_env_surface_reports_a_read_error_with_a_baseline(self) -> None:
        self.configure()
        self.add_file("a.py", 'import os\nos.getenv("LEGACY_OPTION")\n')
        config = load_config(self.repo)
        context = adapters.AdapterContext(
            self.repo, config, config.checks["env_surface"], ["a.py"], {"a.py": "python"},
            "check: env_surface", {}, self.base, language_drivers=adapters.language_drivers(),
            inventory_files=["a.py"],
        )
        (self.repo / "a.py").unlink()
        with contextlib.redirect_stderr(io.StringIO()) as stderr:
            result = env_surface._run_env_surface(context)
        self.assertEqual((result.outcome, result.execution), ("error", "error"))
        self.assertIn("cannot read a.py:", result.diagnostics.error or "")
        self.assertEqual(stderr.getvalue(), "")

    def test_env_surface_unapproved_name_fails(self) -> None:
        self.configure()
        self.add_file("a.py", 'import os\nos.getenv("OTHER")\n')
        check = self.inventory(1)
        self.assertEqual(check["outcome"], "fail")
        self.assertEqual(report_rows(check, "measurement", "findings")[0]["name"], "OTHER")

    def test_env_surface_computed_fails(self) -> None:
        self.configure()
        self.add_file("a.py", "import os\nos.getenv(key)\n")
        check = self.inventory(1)
        self.assertEqual(check["outcome"], "fail")
        self.assertEqual(report_rows(check, "measurement", "findings"), [
            {"name": None, "path": "a.py", "line": 2, "access": "computed"},
        ])

    def test_env_surface_shell_constructs(self) -> None:
        self.configure()
        cases = (
            ("shell-export", [(1, "EXPORTED", "write"), (1, "DECLARED_ONLY", "write")], 1),
            ("shell-declare", [(1, "DECLARED", "write"), (2, "QUOTED_DECLARED", "write")], 1),
            ("shell-typeset", [(1, "TYPESET", "write")], 1),
            ("shell-prefix", [(1, "PREFIXED", "write")], PARTIAL_EXIT),
            ("shell-env-write", [(1, "PREVIOUS", "write"), (1, "CHILD", "write")], PARTIAL_EXIT),
            ("shell-read", [(2, "EXTERNAL", "read")], 1),
            ("shell-printenv", [(1, "EXPLICIT", "read"), (1, "ANOTHER", "read"), (1, "HOME", "read")], 1),
            ("shell-bare-env", [(1, None, "computed")], 1),
            ("shell-bare-printenv", [(1, None, "computed")], 1),
        )
        for name, expected, status in cases:
            with self.subTest(name=name):
                path = f"{name}.sh"
                self.add_file(path, fixture_source(name))
                check = self.inventory(status)
                self.git("rm", "-f", path)
                self.assertEqual(check["outcome"], "fail" if status == 1 else "pass")
                expected_rows = [
                    {"name": variable, "path": path, "line": line, "access": access}
                    for line, variable, access in expected
                ]
                if status == PARTIAL_EXIT:
                    self.assertEqual(report_rows(check, "findings"), [])
                    self.assertEqual(report_rows(check, "measurement", "findings"), [])
                    self.assertEqual(report_rows(check, "measurement", "child_environments"), expected_rows)
                else:
                    self.assertEqual(report_rows(check, "measurement", "findings"), expected_rows)
                    self.assertEqual(report_rows(check, "measurement", "child_environments"), [])

    def test_env_surface_shell_assignments_stay_in_their_file(self) -> None:
        self.configure()
        path = "read.sh"
        self.add_file("assignment.sh", fixture_source("shell-assignment"))
        self.add_file(path, fixture_source("shell-shared-read"))
        self.assertEqual(report_rows(self.inventory(1), "measurement", "findings"), [
            {"name": name, "path": path, "line": 1, "access": "read"}
            for name in ("shared_value", "loop_value", "read_value", "array_value", "REMOTE_VALUE")
        ])

    def test_shell_expansions_require_a_prior_assignment_in_scope(self) -> None:
        self.assert_rows("launch.sh", """\
worker --devices "$LATER"
LATER=1
env DEVICE=1 other
PREFIX=1 other
setup() { DEVICE=2; }
if check; then CONDITIONAL=1; fi
( SUB=1 )
worker "$DEVICE" "$PREFIX" "$CONDITIONAL" "$SUB" "$LATER"
SELF="$SELF"
run() { local OWN=2; worker "$OWN" "$DEVICE" "$LATER"; }
worker "$OWN"
for item in "$item"; do worker "$item"; done
worker "$item"
""", [
            (1, "LATER", "read"), (3, "DEVICE", "write"), (4, "PREFIX", "write"),
            (8, "DEVICE", "read"), (8, "PREFIX", "read"), (8, "CONDITIONAL", "read"),
            (8, "SUB", "read"), (9, "SELF", "read"), (10, "DEVICE", "read"),
            (11, "OWN", "read"), (12, "item", "read"), (13, "item", "read"),
        ])

    def test_named_python_command_preserves_environment_operands(self) -> None:
        self.assert_rows("a.py", """\
import subprocess
command = ["/usr/bin/env", "--unset=OLD", "-C", "work", "-uTEMP", "printenv", "SETTING"]
subprocess.check_output(command, env=dict(ONLY="value"))
""", [
            (3, "OLD", "write"), (3, "TEMP", "write"),
            (3, "SETTING", "read"), (3, "ONLY", "write"),
        ])

    def test_shell_read_in_loop_condition_reaches_just_the_body(self) -> None:
        self.assert_rows("stream.sh", """\
while read -r key value; do
    worker "$key" "$value"
done
worker "$key" "$value"
""", [(4, "key", "read"), (4, "value", "read")])

    def test_local_lisp_binding_does_not_hide_inheritance(self) -> None:
        self.assert_rows("a.el", '(let ((process-environment process-environment)) (process-lines "job"))',
                         [(1, None, "computed")])

    def test_launchers_read_named_and_whole_environments(self) -> None:
        self.configure()
        self.add_file("a.py", """\
from subprocess import check_output as capture
capture(["/usr/bin/printenv", "DEVICE"])
capture(["env"])
capture(["printenv", key])
""")
        self.add_file("b.el", """\
(process-lines "printenv" "DEVICE")
(call-process "env" nil nil nil)
(make-process :command '("printenv" "-0"))
""")
        self.add_file("c.sh", "command printenv DEVICE\nenv -0\nexec /usr/bin/printenv --\n")
        rows = report_rows(self.inventory(1), "measurement", "findings")
        self.assertEqual(rows, [
            {"name": name, "path": path, "line": line, "access": access}
            for path in ("a.py", "b.el", "c.sh")
            for line, name, access in (
                (1 + int(path == "a.py"), "DEVICE", "read"),
                (2 + int(path == "a.py"), None, "computed"),
                (3 + int(path == "a.py"), None, "computed"),
            )
        ])

    def test_child_changes_are_named_across_launchers(self) -> None:
        self.configure()
        self.add_file("a.py", """\
import subprocess
child = {"ONLY": "1"}
subprocess.run(["worker"], env=child)
subprocess.run(["env", "-u", "OLD", "NEW=2", "worker", "IGNORED=3"])
def launch():
    settings = dict(LOCAL="1")
    subprocess.run(["worker"], env=settings)
""")
        self.add_file("b.el", """\
(let ((process-environment '("ONLY=1"))) (process-lines "worker"))
(start-process "job" nil "env" "-u" "OLD" "NEW=2" "worker")
(with-environment-variables (("LOCAL" "1")) (call-process "worker"))
""")
        self.add_file("c.sh", 'ONLY=1 worker\nenv -u OLD "NEW=$1" worker IGNORED=3\n')
        rows = report_rows(self.inventory(PARTIAL_EXIT), "measurement", "child_environments")
        self.assertEqual([(row["path"], row["name"]) for row in rows], [
            (path, name)
            for path in ("a.py", "b.el", "c.sh")
            for name in (["ONLY", "OLD", "NEW"] + ([] if path == "c.sh" else ["LOCAL"]))
        ])

    def test_unresolved_child_operands_are_not_measured(self) -> None:
        self.configure()
        self.add_file("a.py", 'import subprocess\n'
                              'subprocess.run(["env", "-u", key, "worker"], env={key: "v"})\n')
        self.add_file("b.el", '(process-lines "env" "-u" key "worker")\n')
        self.add_file("c.sh", 'read -r key\nenv -u "$key" worker\n')
        check = self.inventory(PARTIAL_EXIT)
        self.assertEqual(report_rows(check, "measurement", "child_environments"), [])
        self.assertEqual([row["path"] for row in report_rows(check, "measurement", "not_measured")],
                         ["a.py", "a.py", "b.el", "c.sh"])

    def test_shell_driver_diagnoses_invalid_assignment_fields(self) -> None:
        broken, valid = "broken.sh", "valid.sh"
        content = b"export EXPORTED=value\n"
        self.add_file(broken, content.decode())
        self.add_file(valid, content.decode())
        valid_tree = shell_syntax.GRAPH_SHELL_PARSER(content, valid)
        broken_tree = shell_syntax.GRAPH_SHELL_PARSER(content, broken)
        statement = report_rows(broken_tree, "Stmts")[0]
        report_rows(statement, "Cmd", "Args")[0]["Naked"] = "false"
        with mock.patch.object(shell_syntax, "parse_shell", side_effect=[broken_tree, valid_tree]):
            rows, errors = shell_lang.measure_env_surface(self.repo, [broken, valid])
        self.assertEqual(rows, [EnvironmentFinding("EXPORTED", valid, 1, "write")])
        self.assertEqual(errors, ["cannot read broken.sh: shfmt JSON field Naked must be bool"])

    def test_env_surface_shell_unparsable_names_the_file(self) -> None:
        self.configure()
        self.add_file("broken.sh", fixture_source("shell-broken"))
        check = self.inventory(1)
        self.assertEqual(check["outcome"], "error")
        self.assertIn("broken.sh", report_text(check, "reason"))
        self.assertIn("shfmt parse failed", report_text(check, "reason"))

    def test_env_surface_shell_schema_error_names_the_field(self) -> None:
        self.configure()
        self.add_file("sample.sh", "echo $EXTERNAL\n")
        config = load_config(self.repo)
        check = config.checks["env_surface"]
        context = adapters.AdapterContext(
            self.repo, config, check, ["sample.sh"], {"sample.sh": "python"},
            "check: env_surface", {}, self.base, language_drivers=adapters.language_drivers(),
            inventory_files=["sample.sh"],
        )
        tree = (
            b'{"Type":"File","Stmts":[{"Cmd":{"Type":"CallExpr","Args":['
            b'{"Pos":{"Offset":0},"End":{"Offset":4},"Parts":[{"Type":"Lit","Value":"echo"}]},'
            b'{"Parts":[{"Type":"ParamExp","Pos":{"Line":1},"Param":{"Value":42}}]}]}}]}'
        )
        result = runner.RunResult((), "completed", 0, stdout=tree)
        with (
            mock.patch.object(shell_syntax, "tool_binary", return_value=self.base / "shfmt"),
            mock.patch.object(shell_syntax, "run", return_value=result),
        ):
            checked = env_surface._run_env_surface(context)
        self.assertEqual(checked.outcome, "error")
        self.assertIn("sample.sh", checked.reason or "")
        self.assertIn("field Param.Value", checked.reason or "")


    def test_env_surface_unread_programming_file_fails_inventory_and_judges_known_file(self) -> None:
        self.configure()
        self.add_file("a.py", 'import os\nos.getenv("OTHER")\n')
        self.add_file("a.js", "export const flag = true;\n")
        self.git("add", "-A")
        result, report = self.run_json("--only", "env_surface", env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        inventory = self.check_by_id(report, "inventory")
        self.assertEqual(inventory["outcome"], "fail")
        self.assertIn(
            "inventory/unclassified-file: a.js: unclassified "
            "(programming language suffix .js has no reader; move or rename it)",
            result.stderr,
        )
        check = self.check_by_id(report, "env_surface")
        self.assertEqual(check["outcome"], "fail")
        self.assertEqual(
            [row["path"] for row in report_rows(check, "measurement", "findings")],
            ["a.py"],
        )
        reader: EnvironmentDriver = language_measurement(
            adapters.language_drivers(), "env_surface", files.SourceLanguage.PYTHON,
        )
        rows, errors = reader(self.repo, ["a.unknown"])
        self.assertEqual(rows, [])
        self.assertRegex(errors[0], r"^cannot read a\.unknown:")

    def test_env_surface_missing_emacs_fails_with_path(self) -> None:
        self.add_file("example.el", '(getenv "HOME")')
        with caller_environment(self.env({"PATH": ""})):
            rows, errors = measure_env(self.repo, ["example.el"])
        self.assertEqual(rows, [])
        self.assertEqual(len(errors), 1)
        self.assertIn("example.el", errors[0])
        self.assertIn("emacs", errors[0])

    def test_env_surface_reader_errors_name_files(self) -> None:
        self.add_file("broken.py", "def incomplete(")
        self.add_file("broken.el", "(getenv")
        self.add_file("valid.el", '(getenv "OK")')
        rows, errors = measure_env(self.repo, ["broken.py", "broken.el", "valid.el"])
        self.assertEqual(rows, [EnvironmentFinding("OK", "valid.el", 1, "read")])
        self.assertEqual(len(errors), 2)
        self.assertIn("broken.py", errors[0])
        self.assertIn("broken.el", errors[1])

    def test_env_surface_refuses_allow_keys_at_policy_load(self) -> None:
        for key, value in (
            ("allow", '[{name = "HOME", owner = "POSIX"}]'),
            ("allow_computed_python", "true"),
        ):
            with self.subTest(key=key):
                self.write_config(BASE_CONFIG + f'''
[checks.env_surface]
adapter = "env_surface"
{key} = {value}
''')
                with self.assertRaisesRegex(policy.GateError, rf"checks\.env_surface\.{key}"):
                    load_config(self.repo)

    def test_env_surface_parser_refuses_allow_keys(self) -> None:
        cases: tuple[tuple[str, policy.RawTable], ...] = (
            ("allow", {"allow": [{"name": "HOME", "owner": "POSIX"}]}),
            ("allow_computed_python", {"allow_computed_python": True}),
        )
        for key, raw in cases:
            with self.subTest(key=key):
                with self.assertRaisesRegex(
                    policy.ConfigError, rf"checks\.environment\.{key}: unknown key",
                ):
                    env_surface._env_surface_spec(raw, self.repo, self.config_path, "checks.environment")

    def test_env_surface_advice_names_child_forms_without_declaration(self) -> None:
        self.configure()
        result = self.run_qg("standard")
        self.assertEqual(result.returncode, 0, output(result))
        lines = result.stdout.splitlines()
        start = lines.index(
            "env_surface: measures env_surface/read, env_surface/write, env_surface/computed; "
            "bound: at most 0"
        ) + 1
        block = lines[start:lines.index("  Does not see:", start)]
        self.assertEqual(len(block), 7, result.stdout)
        advice = "\n".join(block)
        self.assertNotRegex(advice.lower(), r"\b(un)?declar")
        self.assertIn("inherit", advice)
        self.assertIn("explicit environment", advice)
        self.assertIn("env NAME=VALUE COMMAND", advice)
        self.assertIn("env -u NAME COMMAND", advice)

        self.add_file("inherit.py", 'import subprocess\nsubprocess.run(["child"])\n')
        self.add_file("inherit.sh", "#!/usr/bin/env bash\nchild\n")
        self.add_file("explicit.py", 'import subprocess\nsubprocess.run(["child"], env={"REQUIRED": "1"})\n')
        self.add_file("set_child.sh", "#!/usr/bin/env bash\nenv REQUIRED=1 child\n")
        self.add_file("unset_child.sh", "#!/usr/bin/env bash\nenv -u REQUIRED child\n")
        passed = self.inventory(PARTIAL_EXIT)
        self.assertEqual(passed["outcome"], "pass")
        self.assertEqual(report_rows(passed, "findings"), [])
        self.assertEqual(report_rows(passed, "measurement", "findings"), [])
        self.assertEqual(report_rows(passed, "measurement", "child_environments"), [
            {"name": "REQUIRED", "path": "explicit.py", "line": 2, "access": "write"},
            {"name": "REQUIRED", "path": "set_child.sh", "line": 2, "access": "write"},
            {"name": "REQUIRED", "path": "unset_child.sh", "line": 2, "access": "write"},
        ])

        self.add_file("direct.py", 'import os\nos.getenv("REQUIRED")\n')
        self.add_file("computed.py", "import os\nos.getenv(name)\n")
        failed = self.inventory(1)
        self.assertEqual(failed["outcome"], "fail")
        self.assertEqual(
            {row["rule"] for row in report_rows(failed, "findings")},
            {"env_surface/read", "env_surface/computed"},
        )
        self.assertEqual(report_rows(failed, "measurement", "findings"), [
            {"name": None, "path": "computed.py", "line": 2, "access": "computed"},
            {"name": "REQUIRED", "path": "direct.py", "line": 2, "access": "read"},
        ])

    def test_gate_modules_do_not_read_gate_environment_variables(self) -> None:
        files = ["qg.py", *(path.relative_to(GATE).as_posix()
                           for path in (GATE / "quality_gate").rglob("*.py"))]
        rows, errors = measure_env(GATE, files)
        self.assertEqual(errors, [])
        self.assertEqual([row for row in rows if row.read], [])

    def test_self_policy_enforces_elisp_environment_surface(self) -> None:
        self.enforce_profile = True
        classified, _classes, _violations = files.Inventory(GATE, load_config(GATE)).classify()
        elisp_paths = sorted(path for path in classified if path.endswith(".el"))
        self.assertTrue(elisp_paths)

        (self.repo / "a.py").unlink()
        for relative in [*elisp_paths, "quality-gate.toml", "ruff.toml"]:
            destination = self.repo / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            if relative == "quality-gate.toml":
                destination.write_text(
                    (GATE / relative).read_text(encoding="utf-8").replace(
                        'run = ["{python}", "quality_gate/test_shards.py", "-s", "tests"]',
                        'run = ["{python}", "-m", "unittest", "discover", "-s", "tests"]',
                    ),
                    encoding="utf-8",
                )
            else:
                shutil.copy2(GATE / relative, destination, follow_symlinks=False)
        self.git("add", "-A", "-f")

        args = ("check", "--only", "env-surface", "--json")
        env = self.default_tool_env()
        result = self.run_qg_process(*args, env=env)
        self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
        check = self.check_by_id(self.parse_json(result), "env-surface")
        self.assertTrue(check["satisfied"])
        self.assertNotIn("enforcement", check)

        expected = set()
        for relative in elisp_paths:
            path = self.repo / relative
            source = path.read_bytes()
            line = source.count(b"\n") + 2
            path.write_bytes(source + b'\n(getenv "HOME")\n')
            expected.add((relative, line))

        result = self.run_qg_process(*args, env=env)
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(self.parse_json(result), "env-surface")
        self.assertEqual(check["outcome"], "fail")
        actual = {
            (row["path"], row["line"]) for row in report_rows(check, "measurement", "findings")
            if row["name"] == "HOME" and row["access"] == "read"
        }
        self.assertSetEqual(expected, actual)
        for relative, line in expected:
            self.assertIn(f"at {relative}:{line}\n", result.stderr)


if __name__ == "__main__":
    unittest.main()


class ProcessReachTests(unittest.TestCase):
    def reach(self, source: str) -> tuple[_ProcessReach, list[ast.AST]]:
        from quality_gate import python_env
        nodes = list(ast.walk(ast.parse(source)))
        return python_env._ProcessReach(nodes), nodes

    def first_call(self, source: str) -> ast.Call:
        return next(node for node in ast.walk(ast.parse(source)) if isinstance(node, ast.Call))

    def test_namespace_nodes_reach_every_function(self) -> None:
        from quality_gate import python_env as env_surface
        _namespace_node = env_surface._namespace_node
        for source in ("from extra import *", "eval", "x.__dict__", "'f_globals'", "vars(x)"):
            with self.subTest(source=source):
                self.assertTrue(any(map(_namespace_node, ast.walk(ast.parse(source)))))
        for source in ("from extra import name", "evaluate", "x.y", "'text'", "vars()", "probe(x)"):
            with self.subTest(source=source):
                self.assertFalse(any(map(_namespace_node, ast.walk(ast.parse(source)))))

    def test_called_names_collect_every_part_of_the_callee(self) -> None:
        from quality_gate import python_env as env_surface
        call = self.first_call("mock.patch.object(target, 'run')")
        self.assertEqual(env_surface._called_names(call.func), {"mock", "patch", "object"})

    def test_names_process_reads_names_aliases_and_dotted_strings(self) -> None:
        reach, _ = self.reach("import subprocess as sp\nfrom os import environ\n")
        for source in ("f(sp)", "f(environ)", "f(dict)", "f('subprocess.run')", "f('os')"):
            with self.subTest(source=source):
                self.assertTrue(reach.names_process(self.first_call(source)))
        for source in ("f(other)", "f('other.run')", "f(3)"):
            with self.subTest(source=source):
                self.assertFalse(reach.names_process(self.first_call(source)))

    def test_process_store_needs_a_process_root(self) -> None:
        reach, _ = self.reach("import subprocess as sp\n")
        for source, expected in (
            ("sp.run = other", True), ("del subprocess.run", True), ("os.environ = {}", True),
            ("os.environ.run = 1", True), ("self.environ.run = 1", False),
            ("self.run = other", False), ("x = subprocess.run", False), ("subprocess.name = 1", False),
        ):
            with self.subTest(source=source):
                stored = [node for node in ast.walk(ast.parse(source)) if reach.process_store(node)]
                self.assertEqual(bool(stored), expected)

    def test_module_wide_mutations_must_name_a_process_object(self) -> None:
        for source, expected in (
            ("setattr(subprocess, 'run', other)", True),
            ("from builtins import setattr as reflect\nreflect(os, 'environ', {})", True),
            ("mock.patch.object(subprocess, 'run')", True),
            ("patch('os.environ', {})", True),
            ("setattr(other, 'run', fake)", False),
            ("mock.patch.object(other, 'run')", False),
            ("subprocess.run(argv)", False),
        ):
            with self.subTest(source=source):
                reach, nodes = self.reach(source)
                self.assertEqual(any(map(reach.module_wide, nodes)), expected)
