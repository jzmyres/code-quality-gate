"""Exercise the environment inventory through its readers and the gate."""
from __future__ import annotations

import ast
import contextlib
import io
import os
import shutil
import unittest
from collections import Counter
from textwrap import indent
from unittest import mock

from support import (
    BASE_CONFIG,
    GATE,
    FixtureCase,
    only_finding,
    output,
    report_text,
    report_value,
    syntax_node,
)
from support_json import report_object, report_rows

from quality_gate import adapters, env_surface, policy, python_syntax, runner, shell_lang, shell_syntax
from quality_gate.adapters import load_config
from quality_gate.languages import EnvironmentFinding

__all__ = ()


FIXTURES = GATE / "tests" / "fixtures" / "env_surface"


def fixture_source(language: str) -> str:
    lines = (FIXTURES / f"{language}.md").read_text(encoding="utf-8").splitlines(keepends=True)
    return "".join(lines[1:-1])


class EnvSurfaceTests(FixtureCase):
    def configure(self, allow: str = "[]", *, shell: bool = False) -> None:
        self.write_config(BASE_CONFIG + f'''
[checks.env_surface]
adapter = "env_surface"
allow = {allow}
''' + ('''
[[rule]]
pattern = "*.sh"
class = "python"
reason = "selected shell fixture"
''' if shell else ""))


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
        rows, errors = env_surface.measure(self.repo, [path])
        self.assertEqual(errors, [])
        self.assertEqual(rows, [
            EnvironmentFinding(name, path, line, access)
            for line, name, access in expected
        ])

    def test_env_surface_reads_every_python_suffix(self) -> None:
        self.assert_rows("a.pyw", 'import os\nos.getenv("HOME")\n', [(2, "HOME", "read")])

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
            (18, "EXTRA", "write"),
            (21, None, "computed"),
            (22, "EXEC", "write"),
            (23, "SPAWN", "write"),
            (24, "EXEC_LIST", "write"),
            (25, None, "computed"),
            (27, None, "computed"),
            (28, None, "computed"),
            (29, None, "computed"),
            (30, None, "computed"),
            (31, None, "computed"),
            (32, "PAIR", "write"),
            (32, None, "computed"),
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
        imports.visit_Import(syntax_node(ast.parse("import os, subprocess as sp").body[0], ast.Import))
        imports.visit_ImportFrom(
            syntax_node(ast.parse("from os import environ as env").body[0], ast.ImportFrom)
        )
        imports.visit_FunctionDef(
            syntax_node(ast.parse("def local(): import os as hidden").body[0], ast.FunctionDef)
        )
        self.assertEqual(imports.names, {"os": "os", "sp": "subprocess", "env": "os.environ"})

    def test_env_surface_function_and_class_headers_use_outer_imports(self) -> None:
        tree = ast.parse(
            'import os\n'
            'def example(os=os.getenv("DEFAULT")): os.getenv("SHADOWED")\n'
            'class Example(os.getenv("BASE")): import os; os.getenv("BODY")\n'
        )
        reader = env_surface._PythonReader(tree, "a.py")
        reader.visit_FunctionDef(syntax_node(tree.body[1], ast.FunctionDef))
        reader.visit_ClassDef(syntax_node(tree.body[2], ast.ClassDef))
        self.assertEqual([row.name for row in reader.findings], ["DEFAULT", "BASE", "BODY"])

    def test_env_surface_subscript_and_membership_consume_the_mapping(self) -> None:
        tree = ast.parse('import os\n"FIRST" in os.environ in values\nos.environ["SECOND"]')
        reader = env_surface._PythonReader(tree, "a.py")
        reader.visit_Compare(syntax_node(syntax_node(tree.body[1], ast.Expr).value, ast.Compare))
        reader.visit_Subscript(syntax_node(syntax_node(tree.body[2], ast.Expr).value, ast.Subscript))
        self.assertEqual([row.name for row in reader.findings], ["FIRST", "SECOND"])

    def test_env_surface_inherited_copy_is_consumed_only_for_child_environment(self) -> None:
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
        reader.visit_Call(child)
        reader.environment_method(standalone, syntax_node(standalone.func, ast.Attribute))
        self.assertEqual(reader.findings, [EnvironmentFinding(None, "a.py", 3, "computed")])

    def test_env_surface_mapping_reports_literal_and_computed_keys(self) -> None:
        tree = ast.parse(
            'import os\n{**os.environ, "CHILD": "value", key: "value"}\n'
            '[("PAIR", "value"), dynamic_pair]'
        )
        reader = env_surface._PythonReader(tree, "a.py")
        reader.dict_writes(syntax_node(syntax_node(tree.body[1], ast.Expr).value, ast.Dict), inherited=True)
        reader.pair_writes(syntax_node(syntax_node(tree.body[2], ast.Expr).value, ast.List))
        self.assertEqual([(row.name, row.access) for row in reader.findings], [
            ("CHILD", "write"), (None, "computed"), ("PAIR", "write"), (None, "computed"),
        ])

    def test_env_surface_allowlists_adjacent_local_child_environment_overrides(self) -> None:
        names = ("EARLY", "LATE", "VALUE", "FIRST", "SECOND", "METHOD")
        self.configure("[" + ", ".join(f'{{name = "{name}", owner = "fixture"}}' for name in names) + "]")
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
        report = self.inventory(0)
        expected = [(5, "EARLY", "write"), (5, "LATE", "write"), (5, "VALUE", "read"),
                    (7, "EARLY", "write"), (7, "LATE", "write"), (7, "VALUE", "read"),
                    (15, "FIRST", "write"), (16, "SECOND", "write"), (21, "METHOD", "write")]
        self.assertEqual(report_rows(report, "measurement", "findings"), [
            {"name": name, "path": "a.py", "line": line, "access": access} for line, name, access in expected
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
        self.assertEqual(reader.consumed, {argument, value.values[1]})
        self.assertEqual([row.name for row in reader.findings], ["EARLY", "LATE"])

        reader = env_surface._PythonReader(ast.parse(""), "a.py")
        scanner.assignment(reader, assignment, destination, imports, Counter({"child": 3}))
        self.assertEqual(reader.consumed, set())
        reader.child_writes(value)
        self.assertEqual([row.name for row in reader.findings], ["EARLY", "LATE"])

    def assert_computed_child_environment(
        self, body: str, lines: tuple[int, ...], *, module: str = "", parameters: str = "argv",
    ) -> None:
        header = f"import os\nimport subprocess\n{module}def launch({parameters}):\n"
        source = header + indent(body + "\n", "    ")
        self.assert_rows("a.py", source, [(line + header.count("\n"), None, "computed") for line in lines])

    def test_env_surface_distinguishes_forwarded_and_computed_child_mappings(self) -> None:
        assignment = 'child = {**os.environ, "MODE": "demo"}'
        invocation = 'subprocess.run(argv, env=child)'
        cases = (
            (f'{assignment}\n{invocation}\n{invocation}', (1, 2, 3)),
            (f'{assignment}\ninspect_mapping(child)\n{invocation}', (1, 3)),
            (f'{assignment}\n{invocation}\nreturn child', (1, 2)),
            (f'child = {{}}\n{assignment}\n{invocation}', (2, 3)),
            (f'global child\n{assignment}\n{invocation}', (2, 3)),
            (f'{assignment}\nsubprocess.run(child, env=child)', (1, 2)),
            (f'import another_module as child\n{assignment}\n{invocation}', (2, 3)),
            (f'match argv:\n    case child:\n        pass\n{assignment}\n{invocation}', (4, 5)),
            (f'try:\n    pass\nexcept Exception as child:\n    pass\n{assignment}\n{invocation}', (5, 6)),
            (f'def nested(child): pass\n{assignment}\n{invocation}', (2, 3)),
        )
        for body, lines in cases:
            with self.subTest(body=body):
                self.assert_computed_child_environment(body, lines)
        unresolved: tuple[tuple[str, tuple[int, ...], dict[str, str]], ...] = (
            (f'{assignment}\nother.run(argv, env=child)', (1,), {}),
            (f'{assignment}\nsubprocess.unknown(argv, env=child)', (1, 2), {}),
            (f'{assignment}\nsubprocess.run(argv, env=child, **opts)', (1, 2), {}),
            (f'child = {{**os.environ, key: "demo"}}\n{invocation}', (1, 2), {}),
            (f'child = {{**os.environ, **extra}}\n{invocation}', (1, 2), {}),
            (f'child = dict(os.environ, **extra)\n{invocation}', (1, 2), {}),
            (f'child = os.environ.copy(extra)\n{invocation}', (1, 2), {}),
            (f'child = other\n{invocation}', (2,), {}),
            (f'{assignment}\n{invocation}', (1,), {"parameters": "argv, subprocess"}),
            (f'{assignment}\n{invocation}', (2,), {"parameters": "argv, os"}),
            (f'child = dict(os.environ, MODE="demo")\n{invocation}', (1, 2), {"module": "dict = other\n"}),
            (f'{assignment}\n{invocation}', (1, 2), {"module": "subprocess = other\n"}),
            (f'{assignment}\n{invocation}', (1, 2), {"module": "subprocess.run = other\n"}),
            (f'{assignment}\n{invocation}', (1, 2), {"module": "from extra import *\n"}),
            (f'vars()\n{assignment}\n{invocation}', (2, 3), {}),
            (f'getattr(subprocess, "__dict__")\n{assignment}\n{invocation}', (2, 3), {}),
        )
        for body, expected_lines, options in unresolved:
            with self.subTest(body=body, options=options):
                self.assert_computed_child_environment(body, expected_lines, **options)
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
''', [(6, None, "computed"), (7, None, "computed"), (9, "MODE", "write")])

    def test_env_surface_unrelated_dynamic_names_do_not_block_child_environment(self) -> None:
        assignment = 'child = {**os.environ, "MODE": "demo"}'
        invocation = 'subprocess.run(argv, env=child)'

        def allowed(
            body: str, *, line: int = 1, module: str = "", parameters: str = "argv",
        ) -> None:
            header = f"import os\nimport subprocess\n{module}def launch({parameters}):\n"
            source = header + indent(body + "\n", "    ")
            self.assert_rows("a.py", source, [(header.count("\n") + line, "MODE", "write")])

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
        allowed(
            f"{assignment}\n{invocation}",
            module="def probe():\n    return vars()\n",
        )
        self.assert_computed_child_environment(
            f'mock.patch.object(subprocess, "run")\n{assignment}\n{invocation}',
            (2, 3), module="import mock\n",
        )
        self.assert_computed_child_environment(
            f'setattr(subprocess, "run", other)\n{assignment}\n{invocation}', (2, 3),
        )
        self.assert_computed_child_environment(
            f'reflect(subprocess, "run", other)\n{assignment}\n{invocation}',
            (2, 3), module="from builtins import setattr as reflect\n",
        )
        self.assert_computed_child_environment(
            f'probe = os.__dict__\n{assignment}\n{invocation}', (2, 3),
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
                self.assert_computed_child_environment(f"{assignment}\n{invocation}", (1, 2), module=module)

    def test_env_surface_elisp_constructs(self) -> None:
        self.assert_rows("example.el", fixture_source("elisp"), [
            (2, "GET", "read"),
            (3, "SET", "write"),
            (4, None, "computed"),
            (5, "PUSH", "write"),
            (6, None, "computed"),
            (7, "ONE", "write"),
            (7, "TWO", "write"),
            (8, "ONE", "read"),
            (9, None, "computed"),
            (11, "ADDED", "write"),
            (12, None, "computed"),
            (13, None, "computed"),
            (14, "C", "write"),
            (15, "LOCAL", "write"),
            (15, "LOCAL", "read"),
            (16, None, "computed"),
            (16, "A", "read"),
            (17, "A", "read"),
            (18, None, "computed"),
            (19, "KNOWN", "write"),
            (19, None, "computed"),
        ])

    def test_env_surface_star_os_import_fails_at_import(self) -> None:
        self.configure('[{name = "X", owner = "fixture"}]')
        self.add_file("a.py", '\nfrom os import *\ngetenv("X")\n')
        check = self.inventory(1)
        self.assertEqual(report_rows(check, "measurement", "findings"), [
            {"name": None, "path": "a.py", "line": 2, "access": "computed"},
        ])

    def test_env_surface_local_mapping_alias_preserves_literal_names(self) -> None:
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
        reader.visit_Assign(syntax_node(local, ast.Assign))
        reader.visit_AnnAssign(syntax_node(alias, ast.AnnAssign))
        self.assertEqual(reader.findings, [])
        for statement in body[2:]:
            reader.visit(statement)
        self.assertEqual(reader.findings, [
            EnvironmentFinding("READ", "a.py", 5, "read"),
            EnvironmentFinding("WRITE", "a.py", 6, "write"),
        ])

    def test_env_surface_star_import_visitor_ignores_non_os_imports(self) -> None:
        tree = ast.parse("from pathlib import *\nfrom .os import *\nfrom os import *")
        reader = env_surface._PythonReader(tree, "a.py")
        for node in tree.body:
            reader.visit_ImportFrom(syntax_node(node, ast.ImportFrom))
        self.assertEqual(reader.findings, [EnvironmentFinding(None, "a.py", 3, "computed")])

    def test_env_surface_python_shebang(self) -> None:
        self.assert_rows("script", '#!/usr/bin/env -S python3 -I\nimport os\nos.getenv("HOME")\n', [
            (3, "HOME", "read"),
        ])

    def test_env_surface_adapter_applies_parsed_policy_to_selected_classes(self) -> None:
        self.configure('[{name = "HOME", owner = "POSIX"}]')
        self.add_file("a.py", 'import os\nos.getenv("HOME")\n')
        config = load_config(self.repo)
        check = config.checks["env_surface"]
        parsed = env_surface._env_surface_spec(
            {"allow": [{"name": "HOME", "owner": "POSIX"}]},
            self.repo, self.config_path, "checks.env_surface",
        )
        self.assertEqual(parsed.spec, check.spec)
        context = adapters.AdapterContext(
            self.repo, config, check, ["a.py", "README.md"],
            {"a.py": "python", "README.md": "doc"}, "check: env_surface", {}, self.base,
            language_drivers=adapters.language_drivers(),
            inventory_files=["a.py", "README.md"],
        )
        result = env_surface._run_env_surface(context)
        self.assertEqual(result.outcome, "pass")
        self.assertEqual(report_value(result.measurement, "findings"), [
            {"name": "HOME", "path": "a.py", "line": 2, "access": "read"},
        ])

    def test_env_surface_allowed_names_remain_in_report(self) -> None:
        self.configure('[{name = "HOME", owner = "POSIX"}, {prefix = "XDG_", owner = "XDG"}]')
        self.add_file("a.py", 'import os\nos.getenv("HOME")\nos.putenv("XDG_CACHE_HOME", "/cache")\n')
        check = self.inventory(0)
        self.assertEqual(check["outcome"], "pass")
        self.assertEqual(report_rows(check, "measurement", "findings"), [
            {"name": "HOME", "path": "a.py", "line": 2, "access": "read"},
            {"name": "XDG_CACHE_HOME", "path": "a.py", "line": 3, "access": "write"},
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
        self.assertIn(result.diagnostics.error, stderr.getvalue())

    def test_env_surface_unapproved_name_fails(self) -> None:
        self.configure('[{name = "HOME", owner = "POSIX"}]')
        self.add_file("a.py", 'import os\nos.getenv("OTHER")\n')
        check = self.inventory(1)
        self.assertEqual(check["outcome"], "fail")
        self.assertEqual(report_rows(check, "measurement", "findings")[0]["name"], "OTHER")

    def test_env_surface_computed_fails(self) -> None:
        self.configure('[{name = "HOME", owner = "POSIX"}]')
        self.add_file("a.py", "import os\nos.getenv(key)\n")
        check = self.inventory(1)
        self.assertEqual(check["outcome"], "fail")
        self.assertEqual(report_rows(check, "measurement", "findings"), [
            {"name": None, "path": "a.py", "line": 2, "access": "computed"},
        ])

    def test_computed_python_maps_do_not_permit_unresolved_keyed_reads(self) -> None:
        spec = env_surface._EnvSurfaceSpec((), allow_computed_python=True)
        self.assertTrue(spec.permits(EnvironmentFinding(None, "a.py", 1, "computed")))
        self.assertFalse(spec.permits(EnvironmentFinding(None, "a.sh", 1, "computed")))
        self.assertFalse(spec.permits(EnvironmentFinding(None, "a.py", 1, "computed", keyed_read=True)))

    def test_env_surface_shell_constructs(self) -> None:
        self.configure(shell=True)
        cases = (
            ("shell-export", [(1, "EXPORTED", "write"), (1, "DECLARED_ONLY", "write")]),
            ("shell-declare", [(1, "DECLARED", "write"), (2, "QUOTED_DECLARED", "write")]),
            ("shell-typeset", [(1, "TYPESET", "write")]),
            ("shell-prefix", [(1, "PREFIXED", "write")]),
            ("shell-env-write", [(1, "CHILD", "write")]),
            ("shell-read", [(2, "EXTERNAL", "read")]),
            ("shell-printenv", [(1, "EXPLICIT", "read"), (1, "ANOTHER", "read"), (1, "HOME", "read")]),
            ("shell-bare-env", [(1, None, "computed")]),
            ("shell-bare-printenv", [(1, None, "computed")]),
        )
        for name, expected in cases:
            with self.subTest(name=name):
                path = f"{name}.sh"
                self.add_file(path, fixture_source(name))
                check = self.inventory(1)
                self.git("rm", "-f", path)
                self.assertEqual(report_rows(check, "measurement", "findings"), [
                    {"name": variable, "path": path, "line": line, "access": access}
                    for line, variable, access in expected
                ])

    def test_env_surface_shell_assignments_cover_the_measured_set(self) -> None:
        self.configure(shell=True)
        path = "read.sh"
        self.add_file("assignment.sh", fixture_source("shell-assignment"))
        self.add_file(path, fixture_source("shell-shared-read"))
        self.assertEqual(report_rows(self.inventory(1), "measurement", "findings"), [
            {"name": "REMOTE_VALUE", "path": path, "line": 1, "access": "read"},
        ])

    def test_shell_environment_command_operands(self) -> None:
        path = "commands.sh"
        content = (
            b'read -p "prompt" -r INPUT "$dynamic_name"\n'
            b'printenv "$dynamic_name" LITERAL\n'
            b'env "CHILD=$value" command IGNORED=ok\n'
        )
        tree = shell_syntax.GRAPH_SHELL_PARSER(content, path)
        read, printenv, env = [report_object(statement, "Cmd") for statement in report_rows(tree, "Stmts")]
        environment = shell_lang._ShellEnvironment(shell_lang._ShellFields(path, content), set(), [], [])
        environment.read_assignments(report_rows(read, "Args")[1:])
        environment.environment_command(b"printenv", report_rows(printenv, "Args")[1:], printenv)
        environment.environment_command(b"env", report_rows(env, "Args")[1:], env)
        self.assertEqual(environment.assigned, {"INPUT", "CHILD"})
        self.assertEqual(environment.accesses, [
            EnvironmentFinding(None, path, 2, "computed"),
            EnvironmentFinding("LITERAL", path, 2, "read"),
            EnvironmentFinding("CHILD", path, 3, "write"),
        ])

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
        self.configure(shell=True)
        self.add_file("broken.sh", fixture_source("shell-broken"))
        check = self.inventory(1)
        self.assertEqual(check["outcome"], "error")
        self.assertIn("broken.sh", report_text(check, "reason"))
        self.assertIn("shfmt parse failed", report_text(check, "reason"))

    def test_env_surface_shell_schema_error_names_the_field(self) -> None:
        self.configure(shell=True)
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

    def test_env_surface_unknown_files_report_missing_readers(self) -> None:
        self.configure('[{name = "HOME", owner = "POSIX"}]')
        self.write_config(self.config_path.read_text().replace('pattern = "*.py"', 'pattern = "a.*"'))
        self.add_file("a.py", 'import os\nos.getenv("HOME")\n')
        self.add_file("a.unknown", "data\n")
        check = self.inventory(1)
        self.assertEqual(check["outcome"], "unsupported")
        self.assertEqual(report_rows(check, "measurement", "missing_readers"), [
            {"language": None, "driver": "env_surface", "paths": ["a.unknown"]},
        ])
        self.assertEqual(
            env_surface.measure(self.repo, ["a.unknown"]), ([], ["a.unknown: no env_surface driver"]),
        )
        self.assertEqual(report_rows(check, "measurement", "findings")[0]["name"], "HOME")

    def test_env_surface_missing_emacs_fails_with_path(self) -> None:
        self.add_file("example.el", '(getenv "HOME")')
        with mock.patch.dict(os.environ, {"PATH": ""}):
            rows, errors = env_surface.measure(self.repo, ["example.el"])
        self.assertEqual(rows, [])
        self.assertEqual(len(errors), 1)
        self.assertIn("example.el", errors[0])
        self.assertIn("emacs", errors[0])

    def test_env_surface_reader_errors_name_files(self) -> None:
        self.add_file("broken.py", "def incomplete(")
        self.add_file("broken.el", "(getenv")
        self.add_file("valid.el", '(getenv "OK")')
        rows, errors = env_surface.measure(self.repo, ["broken.py", "broken.el", "valid.el"])
        self.assertEqual(rows, [EnvironmentFinding("OK", "valid.el", 1, "read")])
        self.assertEqual(len(errors), 2)
        self.assertIn("broken.py", errors[0])
        self.assertIn("broken.el", errors[1])

    def test_env_surface_rejects_invalid_allow_entries_at_policy_load(self) -> None:
        for entry, error in (
            ('{name = "HOME"}', r"allow\[0\]\.owner"),
            ('{name = "HOME", owner = " "}', r"allow\[0\]\.owner"),
            ('{name = "HOME", prefix = "XDG_", owner = "POSIX"}', r"allow\[0\].*exactly one"),
            ('{owner = "POSIX"}', r"allow\[0\].*exactly one"),
        ):
            with self.subTest(entry=entry):
                self.configure(f"[{entry}]")
                with self.assertRaisesRegex(policy.GateError, error):
                    load_config(self.repo)

    def test_env_surface_parser_reports_the_configured_check_key(self) -> None:
        with self.assertRaisesRegex(policy.ConfigError, r"checks\.environment\.allow_computed_python"):
            env_surface._env_surface_spec(
                {"allow_computed_python": "true"}, self.repo, self.config_path, "checks.environment",
            )
        with self.assertRaisesRegex(
            policy.ConfigError, r"checks\.environment\.allow: expected an array of tables",
        ):
            env_surface._env_surface_spec(
                {"allow": {"name": "HOME"}}, self.repo, self.config_path, "checks.environment",
            )

    def test_env_surface_measures_gate_package_without_policy(self) -> None:
        files = [path.relative_to(GATE).as_posix() for path in (GATE / "quality_gate").rglob("*")
                 if path.suffix in (".py", ".el")]
        rows, errors = env_surface.measure(GATE, files)
        self.assertEqual(errors, [])
        self.assertEqual([row.name for row in rows if row.name and row.name.startswith("QG_")], [])

    def test_gate_modules_do_not_read_gate_environment_variables(self) -> None:
        files = ["qg.py", *(path.relative_to(GATE).as_posix()
                           for path in (GATE / "quality_gate").rglob("*.py"))]
        rows, errors = env_surface.measure(GATE, files)
        self.assertEqual(errors, [])
        reads = [f"{row.path}:{row.line}: {row.name}" for row in rows
                 if row.access == "read" and row.name is not None and row.name.startswith("QG_")]
        self.assertFalse(reads, "\n".join(reads))
        unresolved = [f"{row.path}:{row.line}: unresolved environment key" for row in rows
                      if row.name is None and row.keyed_read]
        self.assertFalse(unresolved, "\n".join(unresolved))

    def test_self_policy_enforces_elisp_environment_surface(self) -> None:
        paths = sorted({
            source.relative_to(GATE).as_posix()
            for rule in load_config(GATE).rules
            for source in GATE.glob(rule.pattern)
            if source.is_file() or source.is_symlink()
        })
        elisp_paths = sorted(path for path in paths if path.endswith(".el"))
        self.assertTrue(elisp_paths)

        (self.repo / "a.py").unlink()
        for relative in paths:
            destination = self.repo / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            if destination.suffix == ".py":
                destination.write_bytes(b"")
            else:
                shutil.copy2(GATE / relative, destination, follow_symlinks=False)
        self.git("add", "-A", "-f")

        args = ("check", "--only", "env_surface", "--json")
        env = self.default_tool_env()
        result = self.run_qg_process(*args, env=env)
        self.assertEqual(result.returncode, 0, output(result))
        check = self.check_by_id(self.parse_json(result), "env_surface")
        self.assertTrue(check["satisfied"])
        self.assertNotIn("enforcement", check)

        allowed_name = "XDG_QG_ENV_SURFACE_TEST"
        allowed = set()
        forbidden = set()
        for relative in elisp_paths:
            path = self.repo / relative
            source = path.read_bytes()
            line = source.count(b"\n") + 2
            path.write_bytes(source + f'\n(getenv "{allowed_name}")\n(getenv "OTHER")\n'.encode())
            allowed.add((relative, line))
            forbidden.add((relative, line + 1))

        result = self.run_qg_process(*args, env=env)
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(self.parse_json(result), "env_surface")
        self.assertEqual(check["outcome"], "fail")
        for name, expected in ((allowed_name, allowed), ("OTHER", forbidden)):
            actual = {
                (row["path"], row["line"]) for row in report_rows(check, "measurement", "findings")
                if row["name"] == name and row["access"] == "read"
            }
            self.assertSetEqual(expected, actual, f"findings for {name}")
        for relative, line in forbidden:
            self.assertIn(f"at {relative}:{line}\n", result.stderr)
        for relative, line in allowed:
            self.assertNotIn(f"at {relative}:{line}\n", result.stderr)


if __name__ == "__main__":
    unittest.main()


class ProcessReachTests(unittest.TestCase):
    def reach(self, source: str) -> tuple[env_surface._ProcessReach, list[ast.AST]]:
        nodes = list(ast.walk(ast.parse(source)))
        return env_surface._ProcessReach(nodes), nodes

    def first_call(self, source: str) -> ast.Call:
        return next(node for node in ast.walk(ast.parse(source)) if isinstance(node, ast.Call))

    def test_namespace_nodes_reach_every_function(self) -> None:
        _namespace_node = env_surface._namespace_node
        for source in ("from extra import *", "eval", "x.__dict__", "'f_globals'", "vars(x)"):
            with self.subTest(source=source):
                self.assertTrue(any(map(_namespace_node, ast.walk(ast.parse(source)))))
        for source in ("from extra import name", "evaluate", "x.y", "'text'", "vars()", "probe(x)"):
            with self.subTest(source=source):
                self.assertFalse(any(map(_namespace_node, ast.walk(ast.parse(source)))))

    def test_called_names_collect_every_part_of_the_callee(self) -> None:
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
