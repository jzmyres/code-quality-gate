"""Run dependency fixtures through the Python, Lisp and shell readers."""
from __future__ import annotations

import ast
import inspect
import json
import os
import subprocess
import sys
import tomllib
from collections import Counter, defaultdict
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager, redirect_stderr
from copy import deepcopy
from dataclasses import dataclass, replace
from inspect import getsource
from io import StringIO
from pathlib import Path, PurePosixPath
from typing import NotRequired, TypedDict, Unpack
from unittest import mock

from support import fixture_mapping
from support import (
    PARTIAL_EXIT,
    BASE_CONFIG,
    GATE,
    FixtureCase,
    caller_environment,
    output,
    report_array,
    report_object,
    report_rows,
    report_strings,
    report_text,
    real_profile,
    report_value,
)

from quality_gate import (
    adapters,
    clones,
    elisp,
    elisp_lang,
    module_graph,
    policy,
    python_lang,
    runner,
    shell_lang,
    shell_syntax,
)
from quality_gate import files as inventory
from quality_gate.adapters import load_config
from quality_gate.gate_result import CheckResult
from quality_gate.json_input import JsonObject, array
from quality_gate.json_input import field as json_field
from quality_gate.thresholds import FindingResult

__all__ = ()


type _Row = Mapping[str, object]
type _EditTree = Callable[[JsonObject], None]
type _TreePath = tuple[str | int, ...]


def _measure_python_graph(
    root: Path, modules: list[str], spec: module_graph._GraphSpec,
) -> tuple[_Row, list[module_graph.Cycle], list[module_graph.Edge], list[module_graph.Edge]]:
    extraction = module_graph._dependencies(
        root, dict.fromkeys(modules, "python"),
        selection=module_graph._DependencyInputs(import_roots=(".",)),
        execution=module_graph.GraphExecution(drivers=adapters.language_drivers()),
    )
    return module_graph._measure_graph(extraction, spec, test_sources=frozenset(), suites=frozenset())[1:]
type _ShellDeclaration = tuple[_TreePath | str | None, str, str, str | None, str | None]


class _RunOptions(TypedDict):
    limits: runner.RunLimits
    cwd: NotRequired[os.PathLike[str] | str | None]
    env: NotRequired[dict[str, str] | None]


def _measurement(result: CheckResult) -> _Row:
    assert result.measurement is not None
    return result.measurement


def _ratchet_rows(result: CheckResult) -> list[FindingResult]:
    rows = [item for item in result.findings if isinstance(item, FindingResult)]
    assert len(rows) == len(result.findings)
    return rows


def _shell_entry(node: object, key: str | int) -> object:
    return array(node, "shell syntax")[key] if isinstance(key, int) else fixture_mapping(node, key)[key]


def edge(source: str, target: str, line: int, kind: str = "import") -> dict[str, str | int]:
    return {"source": source, "target": target, "line": line, "kind": kind}


def shell_literal(value: str) -> dict[str, object]:
    return {"Type": "Lit", "Value": value}


def shell_quote(*parts: str | _Row) -> dict[str, object]:
    return {
        "Type": "DblQuoted",
        "Parts": [shell_literal(part) if isinstance(part, str) else part for part in parts],
    }


def shell_call(
    line: int, *words: str | tuple[str, Sequence[_Row]], script: str,
) -> dict[str, object]:
    lines = script.encode().splitlines(keepends=True)
    offset = sum(map(len, lines[:line - 1]))
    cursor = 0
    args = []
    for word in words:
        spelling, parts = (word, [shell_literal(word)]) if isinstance(word, str) else word
        raw = spelling.encode()
        start = lines[line - 1].index(raw, cursor)
        cursor = start + len(raw)
        args.append({"Parts": parts, "Pos": {"Offset": offset + start}, "End": {"Offset": offset + cursor}})
    return {"Cmd": {"Type": "CallExpr", "Pos": {"Line": line}, "Args": args}}


def shell_tree(*statements: dict[str, object]) -> runner.RunResult:
    return shell_json({"Type": "File", "Stmts": statements})


def shell_dirname(line: int, script: str) -> dict[str, object]:
    zero: dict[str, object] = {"Type": "ParamExp", "Short": True, "Param": {"Value": "0"}}
    call = shell_call(line, "dirname", ('"$0"', [shell_quote(zero)]), script=script)
    return {"Type": "CmdSubst", "Stmts": [call]}


def shell_bash_source() -> dict[str, object]:
    return {"Type": "ParamExp", "Param": {"Value": "BASH_SOURCE"}, "Exp": {
        "Op": "%", "Word": {"Parts": [shell_literal("/*")]},
    }}


def shell_json(tree: _Row) -> runner.RunResult:
    return runner.RunResult((), "completed", 0, stdout=json.dumps(tree).encode())


def edge_order(row: _Row) -> tuple[str, str, int, str]:
    return (report_text(row, "source"), report_text(row, "target"),
            json_field(row["line"], int, "edge line"), report_text(row, "kind"))


def locations(rows: Sequence[_Row]) -> list[dict[str, object]]:
    return [{"path": row["source"], "start_line": row["line"], "end_line": row["line"]} for row in rows]


def reachable(pairs: set[tuple[str, str]], start: str, end: str) -> bool:
    pending = [start]
    visited: set[str] = set()
    while pending:
        node = pending.pop()
        if node == end:
            return True
        if node not in visited:
            visited.add(node)
            pending.extend(target for source, target in pairs if source == node)
    return False


class _GraphFixture(FixtureCase):
    def configure_graph(
        self, options: str = "", *, elisp: bool = False, shell: bool = False, suite: bool = False,
    ) -> None:
        self.write_config(BASE_CONFIG + """
[checks.module-graph]
adapter = "module_graph"
""" + options)

    @contextmanager
    def mock_shell_parser(
        self, trees: dict[str, runner.RunResult], replay: dict[str, runner.RunResult] | None = None,
        *, formatted: dict[str, bytes] | None = None,
    ) -> Iterator[mock.Mock]:
        def run_shfmt(
            argv: list[str], *, stdin: bytes | None = None, **options: Unpack[_RunOptions]
        ) -> runner.RunResult:
            if argv[0] == "emacs":
                return runner.run(argv, stdin=stdin, **options)
            filename = argv[-1]
            if "--to-json" in argv:
                return trees[filename]
            if "--from-json" in argv:
                if replay and filename in replay:
                    return replay[filename]
                stdin = (self.repo / filename).read_bytes()
            if formatted and filename in formatted:
                stdin = formatted[filename]
            assert stdin is not None
            return runner.RunResult((), "completed", 0, stdout=stdin)

        with (
            mock.patch.object(shell_syntax, "tool_binary", return_value=self.repo / "shfmt"),
            mock.patch.object(shell_syntax, "run", side_effect=run_shfmt) as run,
        ):
            yield run

    def assert_edge_rows(
        self, rows: Sequence[_Row], expected: Sequence[_Row], label: str = "file edges",
    ) -> None:
        self.assertCountEqual(
            [json.dumps(row, sort_keys=True) for row in rows],
            [json.dumps(row, sort_keys=True) for row in expected], label,
        )
        if expected:
            ordered = (sorted(expected, key=edge_order) if "source" in expected[0]
                       else sorted(expected, key=lambda row: (report_text(row, "file"),
                                                           json_field(row["line"], int, "line"))))
            self.assertEqual(rows, ordered, label)

    def tree(self, code: int, *args: str, env: dict[str, str] | None = None) -> dict[str, object]:
        result, document = self.run_json("--only", "module-graph", *args, env=env)
        self.assertEqual(result.returncode, code, output(result))
        return self.check_by_id(document, "module-graph")


def _outside_row(path: str, line: int, reason: str) -> _Row:
    return {"file": path, "line": line, "message": f"{reason} is outside the extractor"}


def _labelled_code(path: str, line: int) -> _Row:
    return _outside_row(path, line, "code in shared structure")


_LAUNCH_HELPERS = """import subprocess
def run(argv):
    subprocess.run(argv)
def batch_command(helper, form, directories=()):
    return ["emacs", "--batch", *directories, "-l", str(helper), "--eval", form]
class Supervisor:
    def start(self, argv):
        subprocess.Popen(argv)
    @staticmethod
    def script_command(script, arguments, *, prefix):
        return [*prefix, str(script), *arguments]
"""


class ModuleGraphTests(_GraphFixture):
    def test_module_graph_reports_singleton_self_import(self) -> None:
        self.configure_graph()
        self.add_file("solo.py", "import solo\n")

        result, document = self.run_json("--only", "module-graph")
        self.assertEqual(result.returncode, 1, output(result))
        finding, = report_rows(self.check_by_id(document, "module-graph"), "findings")
        self.assertEqual(finding["subject"], "Cyclic import (solo.py -> solo.py), component [solo.py]")
        self.assertEqual(report_array(finding, "measurement", "component"), ["solo.py"])
        self.assertEqual(report_rows(finding, "measurement", "cycle"), [edge("solo.py", "solo.py", 1)])

    def test_module_graph_lists_folder_rules(self) -> None:
        self.configure_graph()

        measurement = report_object(self.graph(PARTIAL_EXIT), "measurement")
        self.assertTrue({"ancestor-internal", "folder-cycle", "subtree-internal"}.issubset(
            report_array(measurement, "rules")
        ))

    def test_removed_module_tree_adapter_is_refused(self) -> None:
        self.write_config(BASE_CONFIG)
        self.declare_check("retired-tree", "module_tree")

        with self.assertRaisesRegex(policy.ConfigError, r"checks\.retired-tree\.adapter.*module_tree"):
            load_config(self.repo)

    def test_src_layout_absolute_and_relative_imports(self) -> None:
        self.configure_graph()
        self.write_config('python_import_roots = ["src"]\n' + self.config_path.read_text())
        self.add_file("scripts/build.py", "from pkg.runtime import util as helper\n")
        self.add_file("src/pkg/runtime/util.py", "from . import sibling\nfrom ... import unrelated\n")
        self.add_file("src/pkg/runtime/sibling.py", "value = 1\n")
        self.add_file("src/unrelated.py", "value = 2\n")
        self.assertEqual(report_value(self.graph(1), "measurement", "edges"), [
            edge("scripts/build.py", "src/pkg/runtime/util.py", 1),
            edge("src/pkg/runtime/util.py", "src/pkg/runtime/sibling.py", 1),
        ])

    def test_import_follows_two_same_name_reexports(self) -> None:
        self.configure_graph()
        self.add_file("pkg/client.py", "from .first import n\n")
        self.add_file("pkg/first.py", "from .second import n as n\n")
        self.add_file("pkg/second.py", "from .origin import n as n\n")
        self.add_file("pkg/origin.py", "n = 1\n")

        self.assert_edge_rows(report_rows(self.graph(PARTIAL_EXIT), "measurement", "edges"), [
            {**edge("pkg/client.py", "pkg/origin.py", 1), "via": ["pkg/first.py", "pkg/second.py"]},
            {**edge("pkg/first.py", "pkg/origin.py", 1), "via": ["pkg/second.py"]},
            edge("pkg/second.py", "pkg/origin.py", 1),
        ])

    def test_reexport_resolution_keeps_edges_when_it_cannot_prove_a_target(self) -> None:
        from quality_gate import python_graph
        sources = {
            "pkg/first.py": "from .second import n as n\n",
            "pkg/second.py": "from .first import n as n\n",
            "pkg/missing.py": "from .absent import n as n\n",
            "pkg/rebound.py": "from .first import n as n\ndef later():\n    global n\n    n = 2\n",
            "pkg/starred.py": "from .first import n as n\nfrom .second import *\n",
        }
        for path, source in sources.items():
            self.add_file(path, source)
        imports = python_graph.PythonImports(self.repo, (".",))
        discovery = python_lang._PythonDiscovery(imports, python_lang._repository_finder())
        resolver = python_lang._PythonReexports(discovery, {str(self.repo / path): path for path in sources})

        declaration = resolver._lookup("pkg/first.py", "n")
        assert declaration is not None
        self.assertEqual(resolver._reexport_target("pkg/first.py", declaration, "n"), ("pkg/second.py", True))
        for path in ("pkg/rebound.py", "pkg/starred.py"):
            with self.subTest(path=path):
                self.assertIsNone(resolver._lookup(path, "n"))
        for path in ("pkg/first.py", "pkg/missing.py"):
            with self.subTest(path=path):
                self.assertEqual(resolver.follow(path, "n"), (path, ()))

    def test_relative_import_cycle_outside_configured_roots(self) -> None:
        self.configure_graph()
        self.write_config('python_import_roots = ["src"]\n' + self.config_path.read_text())
        first, second = "scripts/pkg/a.py", "scripts/pkg/b.py"
        self.add_file("src/placeholder.py", "")
        self.add_file(first, "from . import b\n")
        self.add_file(second, 'from importlib import import_module\n'
                              'import_module(".a", package=__package__)\n')
        finding, = report_rows(self.graph(1), "findings")
        self.assertEqual(finding["measurement"], {
            "component": [first, second],
            "cycle": [edge(first, second, 1), edge(second, first, 2)],
        })

    def test_graph_rejects_duplicate_module_providers_across_import_roots(self) -> None:
        self.configure_graph()
        self.write_config('python_import_roots = ["src", "vendor"]\n' + self.config_path.read_text())
        self.add_file("src/pkg/api.py", "")
        self.add_file("vendor/pkg/api/__init__.py", "")
        check = self.graph(1)
        self.assertIn("ambiguous Python module 'pkg.api': src/pkg/api.py, vendor/pkg/api/__init__.py",
                      report_text(check, "reason"))

    def test_python_origin_uses_current_checkout(self) -> None:
        caller = "low/pkg/caller.py"
        parent, child, target = "low/pkg/__init__.py", "low/pkg/child.py", "low/pkg/target.py"
        namespace_child = "low/shared/child.py"
        declarations = (
            ("import pkg.child", (child,), ()),
            ("from pkg import child, outside, absent", (child, parent, parent), ()),
            ("from . import child, outside, absent", (child, parent, parent), (child, parent, parent)),
            ("import shared.child", (namespace_child,), (namespace_child,)),
            ("import runpy", (), ()),
            ("runpy.run_path('target.py')", (target,), ()),
        )
        self.add_file(caller, "\n".join(statement for statement, *_ in declarations) + "\n")
        for path in (parent, child, target, namespace_child, "high/shared/marker", "low/pkg/outside.py"):
            self.add_file(path, "")
        high = self.repo / "high"
        stamp = high.stat()

        for state in ("initial", "timestamp restored", "timestamp advanced"):
            with self.subTest(state=state):
                if state == "timestamp restored":
                    self.add_file("high/pkg.py", "")
                    self.add_file("high/runpy.py", "")
                    os.utime(high, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
                    self.assertEqual(high.stat().st_mtime_ns, stamp.st_mtime_ns)
                if state == "timestamp advanced":
                    os.utime(high, ns=(stamp.st_atime_ns, stamp.st_mtime_ns + 2_000_000_000))
                shadowed = state != "initial"
                report = module_graph._dependencies(
                    self.repo,
                    dict.fromkeys((caller, parent, child, target, namespace_child), "python"),
                    selection=module_graph._DependencyInputs(import_roots=("high", "low", ".")),
                    execution=module_graph.GraphExecution(drivers=adapters.language_drivers()),
                ).report()
                expected = [
                    edge(caller, dependency, line, "path-load" if dependency == target else "import")
                    for line, declaration in enumerate(declarations, 1)
                    for dependency in declaration[2 if shadowed else 1]
                ]
                self.assertCountEqual(report_rows(report, "edges"), expected)
                self.assert_unresolved_path_loads(
                    report, (len(declarations),) if shadowed else (), "high/runpy.py", source=caller,
                )

    def test_graph_keeps_literal_import_edges_when_a_dynamic_import_is_unmeasured(self) -> None:
        source, target = "src/pkg/caller.py", "src/pkg/target.py"
        self.add_file(source, 'import importlib\n'
                              'importlib.import_module(".target", package=__package__)\n'
                              'importlib.import_module(".target", "pkg")\n'
                              'importlib.import_module("pkg.target")\n'
                              'importlib.import_module("math")\n'
                              'importlib.import_module(f"pkg.{runtime_name}")\n'
                              'importlib.import_module(42)\n'
                              'importlib.import_module(".target")\n')
        self.add_file(target, "")
        graph = module_graph._dependencies(
            self.repo,
            dict.fromkeys((source, target), "python"),
            selection=module_graph._DependencyInputs(import_roots=("src",)),
            execution=module_graph.GraphExecution(drivers=adapters.language_drivers()),
        ).report()
        self.assertEqual(graph["edges"], [edge(source, target, line) for line in (2, 3, 4)])
        self.assertEqual(
            [(row["file"], row["line"], row["message"]) for row in report_rows(graph, "unresolved")
             if row.get("extraction_finding")],
            [
                (source, 6, "dynamic import not measured: module name must be a string literal"),
                (source, 7, "dynamic import not measured: module name must be a string literal"),
                (source, 8, "dynamic import not measured: relative import requires "
                            "__package__ or a literal package name"),
            ],
        )

    def test_module_graph_dynamic_import_suffix_narrows_a_computed_anchor(self) -> None:
        caller, target, decoy = "pkg/caller.py", "pkg/plugin/sub.py", "other/plugin.py"
        self.add_file(caller, "import importlib\nimportlib.import_module('.plugin.sub', pkg)\n")
        self.add_file(target, "")
        self.add_file(decoy, "")
        graph = module_graph._dependencies(
            self.repo,
            dict.fromkeys((caller, target, decoy), "python"),
            selection=module_graph._DependencyInputs(import_roots=(".",)),
            execution=module_graph.GraphExecution(drivers=adapters.language_drivers()),
        ).report()
        row, = [item for item in report_rows(graph, "unresolved") if item.get("extraction_finding")]
        self.assertEqual(row["possible_targets"], [target])

    def test_a_python_file_with_a_syntax_error_is_a_reader_refusal(self) -> None:
        bad, good, other = "pkg/bad.py", "pkg/good.py", "pkg/other.py"
        self.add_file(bad, "from pkg import other\ndef broken(:")
        self.add_file(good, "from pkg import other\n")
        self.add_file(other, "")
        report = self.dependency_report([bad, good, other])
        self.assertEqual(report["edges"], [edge(good, other, 1)])
        refusal, = report_rows(report, "reader_refusals")
        self.assertEqual((refusal["file"], refusal["line"]), (bad, 2))
        self.assertIn("invalid syntax", report_text(refusal, "message"))

    def test_a_python_file_that_symtable_refuses_is_a_reader_refusal(self) -> None:
        self.add_file("pkg/nested.py", "def f():\n    nonlocal x\n")
        self.add_file("pkg/caller.py", "from pkg import target\n")
        self.add_file("pkg/target.py", "")
        graph = self.dependency_report(["pkg/nested.py", "pkg/caller.py", "pkg/target.py"])
        self.assertEqual(graph["edges"], [edge("pkg/caller.py", "pkg/target.py", 1)])
        refusal, = report_rows(graph, "reader_refusals")
        self.assertEqual(
            (refusal["file"], refusal["line"], refusal["kind"], refusal["stage"]),
            ("pkg/nested.py", 2, "reader-error", "reader"),
        )
        self.assertIn("no binding for nonlocal 'x'", report_text(refusal, "message"))

    def test_missing_python_and_bash_graph_inputs_are_reader_refusals(self) -> None:
        report = module_graph._dependencies(
            self.repo, {"missing.py": "python", "missing.sh": "bash"},
            selection=module_graph._DependencyInputs(import_roots=(".",)),
            execution=module_graph.GraphExecution(drivers=adapters.language_drivers()),
        ).report()
        self.assertEqual(report["edges"], [])
        refusals = report_rows(report, "reader_refusals")
        self.assertEqual([(row["file"], row["line"], row["stage"]) for row in refusals], [
            ("missing.sh", 1, "preparation"), ("missing.py", 1, "preparation"),
        ])
        for row in refusals:
            self.assertIn("No such file", report_text(row, "message"))

    def test_graph_resolves_importlib_aliases_in_their_lexical_scope(self) -> None:
        source, target = "pkg/caller.py", "pkg/target.py"
        self.add_file(source, "import importlib as library\n"
                              "from importlib import import_module as load\n"
                              "library.import_module('pkg.target')\n"
                              "load('pkg.target')\n"
                              "def nested():\n"
                              "    from importlib import import_module as local\n"
                              "    local('pkg.target')\n"
                              "def shadowed(load, library):\n"
                              "    load(runtime_name)\n"
                              "    library.import_module(runtime_name)\n"
                              "def class_parent():\n"
                              "    class Reader:\n"
                              "        def load(self, name):\n"
                              "            return name\n"
                              "        def read(self):\n"
                              "            return load('pkg.target')\n"
                              "load(runtime_name)\n")
        self.add_file(target, "")

        graph = self.dependency_report([source, target])

        self.assertCountEqual(report_rows(graph, "edges"),
                              [edge(source, target, line) for line in (3, 4, 7, 16)])
        self.assertCountEqual(
            [(row["file"], row["line"], row["message"]) for row in report_rows(graph, "unresolved")
             if row.get("extraction_finding")],
            [
                (source, line, "dynamic import not measured: callable binding is unresolved")
                for line in (9, 10)
            ] + [(source, 17, "dynamic import not measured: module name must be a string literal")],
        )

    def test_graph_ignores_named_helpers_but_refuses_unresolved_reexports(self) -> None:
        helper, caller, reexport = "pkg/helpers.py", "pkg/caller.py", "pkg/reexport.py"
        self.add_file(helper, "def import_module(root, name):\n"
                              "    return root / name\n"
                              "import_module(root, name)\n")
        self.add_file(caller, "from helpers import import_module\n"
                              "from reexport import import_module as load\n"
                              "import_module(root, name)\n"
                              "load(name)\n"
                              "def isolated():\n"
                              "    namespace = dict()\n"
                              "    exec(code, namespace)\n"
                              "    exec(code, {})\n")
        self.add_file(reexport, "from importlib import import_module\n")

        graph = self.dependency_report([helper, caller, reexport])

        self.assertCountEqual(report_rows(graph, "edges"),
                              [edge(caller, helper, 1), edge(caller, reexport, 2)])
        self.assertEqual(
            [(row["file"], row["line"], row["message"]) for row in report_rows(graph, "unresolved")
             if row.get("extraction_finding")],
            [(caller, 4, "dynamic import not measured: callable binding is unresolved")],
        )

    def test_graph_refuses_a_loader_alias_with_competing_bindings(self) -> None:
        source, target = "pkg/caller.py", "pkg/target.py"
        self.add_file(source, "if choose_loader:\n"
                              "    from importlib import import_module as load\n"
                              "else:\n"
                              "    from helpers import show as load\n"
                              "load('pkg.target')\n")
        self.add_file(target, "")

        graph = self.dependency_report([source, target])

        self.assertEqual(graph["edges"], [])
        self.assertEqual(
            [(row["file"], row["line"], row["message"]) for row in report_rows(graph, "unresolved")
             if row.get("extraction_finding")],
            [(source, 5, "dynamic import not measured: callable binding is unresolved")],
        )

    def test_graph_refuses_a_helper_with_computed_namespace_access(self) -> None:
        source = "pkg/caller.py"
        helper = "def import_module(name):\n    return name\n"
        diagnostic = "dynamic import not measured: callable binding is unresolved"
        for mutation in (
            "globals()[loader_name] = replacement\n",
            "namespace = None\nexec(code, namespace)\n",
            "exec(*arguments)\n",
            "exec(code)\n",
            "namespace = dict()\nexec((evaluated := code), namespace)\n",
        ):
            with self.subTest(mutation=mutation):
                self.add_file(source, helper + mutation + "import_module(name)\n")
                graph = self.dependency_report([source])
                count = 3 + mutation.count("\n")
                refusals = [(row["file"], row["line"], row["message"])
                            for row in report_rows(graph, "unresolved") if row.get("extraction_finding")]
                self.assertEqual(refusals, [(source, count, diagnostic)])

    def test_dynamic_import_base_reads_a_call_and_refuses_a_refusal(self) -> None:
        from quality_gate import python_graph
        from quality_gate import python_lang

        imports = python_graph.PythonImports(self.repo, (".",))
        source = Path("pkg/caller.py")
        call = ast.parse("import_module('pkg.target', package='pkg')", mode="eval").body
        assert isinstance(call, ast.Call)
        self.assertEqual(
            python_lang._dynamic_import_base(imports, source, python_lang._DynamicImport(call)),
            ("pkg.target", imports.directories(source)),
        )
        refused = python_lang._DynamicImport(call, "callable binding is unresolved")
        with self.assertRaisesRegex(ValueError, "^callable binding is unresolved$"):
            python_lang._dynamic_import_base(imports, source, refused)
        invalid = ast.parse("import_module(name)", mode="eval").body
        assert isinstance(invalid, ast.Call)
        with self.assertRaisesRegex(ValueError, "^module name must be a string literal$"):
            python_lang._dynamic_import_base(imports, source, python_lang._DynamicImport(invalid))

    def test_import_scope_selects_lambda_function_and_module_owners(self) -> None:
        tree = ast.parse(
            "def outer():\n"
            "    value = lambda item: item\n"
            "    return value\n"
            "\n"
            "@decorator\n"
            "def decorated():\n"
            "    pass\n"
        )
        parents = python_lang._syntax_parents(ast.walk(tree))
        lambda_node = next(node for node in ast.walk(tree) if isinstance(node, ast.Lambda))
        self.assertIs(python_lang._import_scope(lambda_node.body, parents), lambda_node)
        decorated = tree.body[1]
        assert isinstance(decorated, ast.FunctionDef)
        self.assertIs(python_lang._import_scope(decorated.decorator_list[0], parents), tree)
        self.assertIs(python_lang._import_scope(tree, parents), tree)

    def test_graph_binding_proof_respects_a_lexical_assignment(self) -> None:
        tree = ast.parse("import importlib as reader\n"
                         "def isolated():\n"
                         "    reader = other\n"
                         "    reader.import_module('target')\n"
                         "reader.import_module('target')\n")
        declaration, isolated, module_call = tree.body
        assert isinstance(declaration, ast.Import)
        assert isinstance(isolated, ast.FunctionDef)
        assert isinstance(module_call, ast.Expr)
        nested = isolated.body[1]
        assert isinstance(nested, ast.Expr)
        assert isinstance(nested.value, ast.Call) and isinstance(module_call.value, ast.Call)
        spelling = ("reader", "import_module")
        evidence = python_lang._ModuleLoaderEvidence(
            {spelling: declaration}, {"reader": {isolated.lineno}},
            python_lang._syntax_parents(list(ast.walk(tree))),
        )
        self.assertIsNone(evidence.prove(nested.value, spelling))
        self.assertIs(evidence.prove(module_call.value, spelling), declaration)

    def test_graph_from_import_requires_an_in_scope_helper_provider(self) -> None:
        from quality_gate import python_graph
        source, helper = "pkg/consumer.py", "pkg/helpers.py"
        contents = "from helpers import import_module\nimport_module(root, name)\n"
        self.add_file(source, contents)
        helper_file = self.add_file(helper, "def import_module(root, name): return root / name\n")
        declaration, statement = ast.parse(contents).body
        assert isinstance(declaration, ast.ImportFrom)
        assert isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call)
        discovery = python_lang._PythonDiscovery(
            python_graph.PythonImports(self.repo, (".",)), python_lang._repository_finder(),
        )
        evidence = python_lang._ModuleLoaderEvidence({}, {}, {})
        scoped = python_lang._ModuleImportResolver(
            discovery, Path(source), {str(helper_file): helper}, evidence, [declaration], local_helper=False,
        )
        self.assertIsNone(scoped.from_import(statement.value, declaration))
        outside = replace(scoped, providers={})
        self.assertEqual(outside.from_import(statement.value, declaration),
                         python_lang._DynamicImport(statement.value, "callable binding is unresolved"))

    def dependency_report(self, paths: list[str]) -> Mapping[str, object]:
        return module_graph._dependencies(
            self.repo, dict.fromkeys(paths, "python"),
            selection=module_graph._DependencyInputs(import_roots=(".",)),
            execution=module_graph.GraphExecution(drivers=adapters.language_drivers()),
        ).report()

    def test_graph_rejects_unusable_import_root(self) -> None:
        self.configure_graph()
        self.write_config('python_import_roots = ["src"]\n' + self.config_path.read_text())
        diagnostic = "python_import_roots: 'src': expected an existing repository directory"
        self.assertIn(diagnostic, report_text(self.graph(1), "reason"))
        self.add_file(".gitignore", "__pycache__/\nsrc\n")
        (self.repo / "src").symlink_to(self.base, target_is_directory=True)
        self.assertIn(diagnostic, report_text(self.graph(1), "reason"))

    def graph(self, exit_code: int) -> dict[str, object]:
        result, document = self.run_json("--only", "module-graph")
        self.assertEqual(result.returncode, exit_code, result.stderr)
        return self.check_by_id(document, "module-graph")

    def test_shell_library_call_to_sourcer_is_a_cycle(self) -> None:
        self.configure_graph(shell=True)
        for loader in ("source", "."):
            with self.subTest(loader=loader):
                self.add_file("main.sh", f"main_answer() {{\n\t:\n}}\n{loader} ./library.sh\n")
                self.add_file("library.sh", "\nmain_answer\n")

                result, document = self.run_json("--only", "module-graph", env=self.default_tool_env())

                self.assertEqual(result.returncode, 1, output(result))
                check = self.check_by_id(document, "module-graph")
                self.assert_sourcer_cycle(check, "library.sh", "main.sh", 2, 1)


    def test_elisp_loader_cycle_keeps_the_require_and_call_witnesses(self) -> None:
        self.configure_graph(elisp=True)
        self.add_file("library.el", "(provide 'library)\n(defun run () (entry))\n")
        forms = (("require", "'library"), ("load", '"library"'), ("load-file", '"library.el"'))
        for loader, operand in forms:
            with self.subTest(loader=loader):
                self.add_file("main.el", f"(defun entry () t)\n({loader} {operand})\n")
                graph = self.graph(1)
                self.assert_sourcer_cycle(graph, "library.el", "main.el", 2, 1)

    def test_elisp_library_ignores_own_and_third_file_functions(self) -> None:
        self.configure_graph(elisp=True)
        self.add_file("main.el", "(defun own () t)\n(defun main-answer () t)\n(require 'library)\n")
        self.add_file("third.el", "(defun third-answer () t)\n(defun ambiguous () t)\n")
        self.add_file("library.el", "(defun own () nil)\n(own)\n(third-answer)\n(ambiguous)\n"
                      "'(main-answer)\n(provide 'library)\n")
        self.add_file("other.el", "(defun ambiguous () nil)\n")
        self.assertEqual(report_rows(self.graph(PARTIAL_EXIT), "findings"), [])

        self.add_file("library.el", self.read_file("library.el") + "(main-answer)\n")
        self.assert_sourcer_cycle(self.graph(1), "library.el", "main.el", 7, 2)

    def assert_sourcer_cycle(
        self, check: _Row, library: str, sourcer: str, call_line: int, definition_line: int,
    ) -> None:
        finding, = report_rows(check, "findings")
        self.assertEqual(report_value(finding, "measurement", "component"), sorted((library, sourcer)))
        self.assertIn({**edge(library, sourcer, call_line, "sourcer-call"), "target_line": definition_line},
                      report_rows(finding, "measurement", "cycle"))
        coordinates = f"{library}:{call_line} -> {sourcer}:{definition_line}"
        self.assertIn(coordinates, report_text(finding, "location"))

    def shell_graph(
        self, exit_code: int, trees: dict[str, runner.RunResult], *,
        replay: dict[str, runner.RunResult] | None = None,
    ) -> dict[str, object]:
        with self.mock_shell_parser(trees, replay):
            return self.graph(exit_code)

    def assert_elisp_outcomes(
        self,
        measurement: _Row,
        expected_edges: Sequence[_Row],
        expected_outside: Sequence[_Row] | None = None,
    ) -> None:
        def counts(edges: Sequence[_Row], outside: Sequence[_Row]) -> Counter[tuple[object, object]]:
            locations = Counter((row["source"], row["line"]) for row in edges)
            locations.update((row["file"], row["line"]) for row in outside)
            return locations

        edges = report_rows(measurement, "edges")
        outside = report_rows(measurement, "outside_extractor") if "outside_extractor" in measurement else []
        expected_outside = expected_outside or []
        self.assertEqual(counts(edges, outside), counts(expected_edges, expected_outside))
        self.assertEqual(edges, expected_edges)
        self.assertEqual(outside, expected_outside)

    def test_module_graph_function_local_cycle(self) -> None:
        self.configure_graph()
        fixture = GATE / "tests/fixtures/module_graph/package.toml"
        for path, source in tomllib.loads(fixture.read_text(encoding="utf-8"))["files"].items():
            self.add_file(path, source)
        check = self.graph(1)
        finding, = report_rows(check, "findings")
        first_path, second_path = "pkg/a.py", "pkg/b.py"
        self.assertIn(
            f"Cyclic import ({first_path} -> {second_path} -> {first_path})", report_text(finding, "subject")
        )
        self.assertEqual(finding["measurement"], {
            "component": [first_path, second_path],
            "cycle": [edge(first_path, second_path, 2), edge(second_path, first_path, 1)],
        })
        self.assertEqual(finding["location"], f"{first_path}:2, {second_path}:1")
        self.add_file(second_path, "")
        self.assertEqual(self.graph(PARTIAL_EXIT)["findings"], [])

    def test_module_graph_component_and_acyclic_chain(self) -> None:
        self.configure_graph()
        for name, content in {
            "a": "import b\n",
            "b": "import c\n",
            "c": "import a\n",
            "d": "import e\n",
            "e": "import f\n",
            "f": "",
        }.items():
            self.add_file(f"{name}.py", content)
        finding, = report_rows(self.graph(1), "findings")
        self.assertEqual(report_value(finding, "measurement", "component"), ["a.py", "b.py", "c.py"])
        self.assertEqual(len(report_rows(finding, "measurement", "cycle")), 3)
        self.add_file("c.py", "import a\nimport b\n")
        finding, = report_rows(self.graph(1), "findings")
        self.assertEqual(
            report_value(finding, "measurement", "cycle"), [edge("b.py", "c.py", 1), edge("c.py", "b.py", 2)]
        )
        self.add_file("b.py", "import c\nimport a\n")
        finding, = report_rows(self.graph(1), "findings")
        self.assertEqual(
            report_value(finding, "measurement", "cycle"), [edge("a.py", "b.py", 1), edge("b.py", "a.py", 2)]
        )

    def test_module_graph_import_resolution(self) -> None:
        self.configure_graph()
        self.add_file("lib/__init__.py", "value = 2\n")
        self.add_file("lib/dep.py", "")
        self.add_file("lib/nested/consumer.py", (
            "from .. import dep\n"
            "from lib import dep, value\n"
            "import math\n"
            "from ... import dep\n"
            "import helper\n"
            "if TYPE_CHECKING:\n"
            "    import lib.dep\n"
        ))
        self.add_file("lib/nested/helper.py", "")
        source = "lib/nested/consumer.py"
        self.assertEqual(report_value(self.graph(1), "measurement", "edges"), [
            edge(source, "lib/__init__.py", 2),
            edge(source, "lib/dep.py", 1),
            edge(source, "lib/dep.py", 2),
            edge(source, "lib/dep.py", 7),
            edge(source, "lib/nested/helper.py", 5),
        ])

    def test_module_graph_resolves_literal_path_loads(self) -> None:
        self.configure_graph()
        fixtures = {
            "module": ("import runpy\nrunpy.run_path('../target.py')", 2),
            "global_read": ("import runpy\ndef f():\n global runpy\n runpy.run_path('../target.py')", 4),
            "method": (
                "import runpy\nclass C:\n other = 1\n def f(self):\n  runpy.run_path('../target.py')", 5,
            ),
            "runpy_keyword": ("import runpy\nrunpy.run_path(path_name='../target.py')", 2),
            "spec_positional": (
                "import importlib.util\n"
                "importlib.util.spec_from_file_location('target', '../target.py')", 2,
            ),
            "spec_keyword": (
                "import importlib.util\n"
                "importlib.util.spec_from_file_location(location='../target.py', name='target')", 2,
            ),
            "same_line": ("import runpy; runpy.run_path('../target.py')", 1),
            "lambda": ("import runpy\nf = lambda: runpy.run_path('../target.py')", 2),
            "argument_default": ("import runpy\ndef f(x: object = runpy.run_path('../target.py')): pass", 2),
            "variable_value": ("import runpy\nvalue: object = runpy.run_path('../target.py')", 2),
        }
        self.add_file("target.py", "")
        for name, (source, _) in fixtures.items():
            self.add_file(f"fixtures/{name}.py", source + "\n")
        measurement = self.graph(1)["measurement"]
        self.assertEqual(report_value(measurement, "edges"), [
            edge(f"fixtures/{name}.py", "target.py", line, "path-load")
            for name, (_, line) in sorted(fixtures.items())
        ])
        self.assertNotIn("outside_extractor", report_object(measurement))

    def test_module_graph_resolves_only_a_literal_name_beside_the_loading_file(self) -> None:
        self.configure_graph()
        self.add_file("pkg/target.py", "")
        self.add_file("pkg/sub/target.py", "")
        self.add_file("pkg/caller.py", (
            "import runpy\nfrom pathlib import Path\n"
            "runpy.run_path(Path(__file__).with_name('target.py'))\n"
            "runpy.run_path(Path(__file__).parent / 'target.py')\n"
            "runpy.run_path(Path(__file__).parent / 'sub/target.py')\n"
            "runpy.run_path(Path(__file__).parent.parent / 'target.py')\n"
            "runpy.run_path(Path(other).with_name('target.py'))\n"
            "runpy.run_path(Path(__file__).with_name(other))\n"
            "path = Path(__file__).with_name('target.py')\n"
            "runpy.run_path(path)\n"
        ))
        context = self.graph_context(["pkg/caller.py", "pkg/target.py", "pkg/sub/target.py"])
        measurement = _measurement(module_graph._run_module_graph(context))
        self.assertEqual(measurement["edges"], [
            edge("pkg/caller.py", "pkg/target.py", line, "path-load") for line in (3, 4)
        ])
        self.assert_unresolved_path_loads(
            measurement, (5, 6, 7, 8, 10), "string literal", source="pkg/caller.py",
        )

    def test_module_graph_resolves_a_sibling_only_through_one_pathlib_import(self) -> None:
        self.configure_graph()
        self.add_file("target.py", "")
        resolved = {
            "member": "from pathlib import Path",
            "module": "import pathlib",
            "renamed": "from pathlib import Path as P",
        }
        refused = {
            "assigned": "from pathlib import Path\nPath = other",
            "defined": "class Path: pass",
            "file_assigned": "from pathlib import Path\n__file__ = other",
            "foreign": "from other import Path",
            "parameter": "from pathlib import Path\ndef f(Path): pass",
            "repeated": "from pathlib import Path\nfrom other import Path",
            "star": "from pathlib import Path\nfrom other import *",
        }
        spellings = {"module": "pathlib.Path", "renamed": "P"}
        for name, imports in (resolved | refused).items():
            self.add_file(f"{name}.py", (
                f"import runpy; {imports}\n"
                f"runpy.run_path({spellings.get(name, 'Path')}(__file__).with_name('target.py'))\n"
            ))
        context = self.graph_context(["target.py", *(f"{name}.py" for name in resolved | refused)])
        measurement = _measurement(module_graph._run_module_graph(context))
        self.assertEqual(
            [row["source"] for row in report_rows(measurement, "edges") if row["kind"] == "path-load"],
            [f"{name}.py" for name in resolved],
        )
        self.assertEqual(
            [row["file"] for row in report_rows(measurement, "outside_extractor")],
            [f"{name}.py" for name in refused],
        )

    def test_module_graph_resolves_a_module_run_by_its_import_name(self) -> None:
        self.configure_graph()
        for path in ("pkg/__init__.py", "pkg/__main__.py", "pkg/target.py", "target.py"):
            self.add_file(path, "")
        self.add_file("caller.py", (
            "import runpy\nrunpy.run_module('pkg.target')\nrunpy.run_module(mod_name='pkg')\n"
            "runpy.run_module('target.py')\n"
        ))
        context = self.graph_context([
            "caller.py", "pkg/__init__.py", "pkg/__main__.py", "pkg/target.py", "target.py",
        ])
        measurement = _measurement(module_graph._run_module_graph(context))
        self.assertEqual(measurement["edges"], [
            edge("caller.py", "pkg/__main__.py", 3, "path-load"),
            edge("caller.py", "pkg/target.py", 2, "path-load"),
        ])
        self.assert_unresolved_path_loads(measurement, (4,), "'target.py' does not resolve")

    def test_module_graph_refuses_other_bindings_anywhere_in_the_file(self) -> None:
        self.configure_graph()
        fixtures = {
            "parameter": "def f(runpy): pass",
            "local": "def f(): runpy = other",
            "delete": "del runpy",
            "closure": "def f(runpy):\n def g(): return runpy",
            "comprehension": "def f():\n return [runpy for runpy in items]",
            "module_comprehension": "[runpy for runpy in items]",
            "generator": "(runpy for runpy in items)",
            "method": "class C:\n def f(self, runpy): pass",
            "class": "class C:\n runpy = other",
            "module_assignment": "runpy = other",
            "global_assignment": "def f():\n global runpy\n runpy = other",
            "global_import": "def f():\n global runpy\n import runpy",
            "global_walrus": "[(runpy := x) for x in items]",
            "local_annotation": "def f():\n runpy: object",
            "type_parameter": "def f[runpy](): pass",
            "type_alias": "type runpy = object",
            "duplicate_import": "import runpy",
            "conditional_import": "try:\n import runpy\nexcept ImportError: pass",
            "local_import": "def f(): import runpy",
            "relative_import": "from . import runpy",
            "lambda_parameter": "lambda runpy: None",
            "pattern": "match other:\n case {'key': runpy}: pass",
            "except_alias": "try: pass\nexcept Error as runpy: pass",
            "inlined_class_comprehension": "class C:\n value = [runpy for runpy in items]",
        }
        self.add_file("target.py", "")
        context = self.graph_context(["caller.py", "target.py"])
        for name, binding in fixtures.items():
            with self.subTest(name=name):
                self.add_file("caller.py", f"import runpy\nrunpy.run_path('target.py')\n{binding}\n")
                measurement = _measurement(module_graph._run_module_graph(context))
                self.assertEqual(measurement["edges"], [])
                self.assert_unresolved_path_loads(measurement, (2,), "binding")

    def test_module_graph_reports_unresolved_loader_references(self) -> None:
        self.configure_graph()
        fixtures = {
            "alias": ("import runpy as r\nr.run_path('target.py')", 2, "canonical"),
            "dotted_alias": (
                "import importlib.util as ilu\nilu.spec_from_file_location('n', 'target.py')", 2, "canonical",
            ),
            "parent_only": (
                "import importlib\nimportlib.util.spec_from_file_location('n', 'target.py')",
                2, "top-level import importlib.util",
            ),
            "parent_and_submodule": (
                "import importlib\nimport importlib.util\n"
                "importlib.util.spec_from_file_location('n', 'target.py')", 3, "binding",
            ),
            "missing": ("runpy.run_path('target.py')", 1, "top-level import runpy"),
            "try_import": (
                "try:\n import runpy\nexcept ImportError: pass\nrunpy.run_path('target.py')",
                4, "top-level import runpy",
            ),
            "early_call": ("runpy.run_path('target.py')\nimport runpy", 1, "before"),
            "early_definition": ("def f():\n runpy.run_path('target.py')\nimport runpy", 2, "before"),
            "star": ("import runpy\nfrom other import *\nrunpy.run_path('target.py')", 3, "star import"),
            "computed": ("import runpy\nrunpy.run_path(path)", 2, "string literal"),
            "outside": ("import runpy\nrunpy.run_path('not_measured.py')", 2, "'not_measured.py'"),
            "unpacked_path": ("import runpy\nrunpy.run_path(*args)", 2, "positional argument unpacking"),
            "unpacked_keyword": (
                "import runpy\nrunpy.run_path('target.py', **kwargs)", 2, "keyword argument unpacking",
            ),
            "duplicate_operand": (
                "import runpy\nrunpy.run_path('target.py', path_name='target.py')", 2, "argument",
            ),
            "duplicate_keyword": (
                "import runpy\nrunpy.run_path(path_name='target.py', run_name='a', run_name='b')",
                2, "repeated keyword argument",
            ),
            "extra_positional": ("import runpy\nrunpy.run_path('target.py', {}, 'n', 0)", 2, "argument"),
            "unknown_keyword": ("import runpy\nrunpy.run_path('qg.py', bogus=True)", 2, "argument"),
            "missing_name": (
                "import importlib.util\nimportlib.util.spec_from_file_location(location='qg.py')",
                2, "argument",
            ),
            "destructured": (
                "import runpy\nload, = (runpy.run_path,)\nload('target.py')", 2, "not called directly",
            ),
            "chained_assignment": (
                "import runpy\nload = other = runpy.run_path\nload('target.py')", 2, "not called directly",
            ),
            "multiline_alias": (
                "import runpy\nrp = (runpy\n .run_path)\nrp('target.py')", 3, "not called directly",
            ),
            "as_argument": ("import runpy\nregister(runpy.run_path)", 2, "not called directly"),
            "complex_receiver": ("factory().run_path('target.py')", 1, "canonical"),
            "local_annotation": (
                "import runpy\ndef f():\n value: runpy.run_path('target.py')", 3, "annotation",
            ),
        }
        self.add_file("qg.py", "")
        self.add_file("target.py", "")
        context = self.graph_context(["caller.py", "qg.py", "target.py"])
        for name, (source, line, reason) in fixtures.items():
            with self.subTest(name=name):
                self.add_file("caller.py", source + "\n")
                measurement = _measurement(module_graph._run_module_graph(context))
                self.assertEqual(measurement["edges"], [])
                self.assert_unresolved_path_loads(measurement, (line,), reason)

    def test_module_graph_reports_loader_imports(self) -> None:
        self.configure_graph()
        self.add_file("qg.py", "")
        context = self.graph_context(["caller.py", "qg.py"])
        fixtures = {
            "class_body": (
                "from runpy import run_path as __module__\nclass C:\n __module__('qg.py')\n",
                ((1, "run_path: a from import"),),
            ),
            "destructured": (
                "from runpy import run_path as rp\na, = (rp,)\na('qg.py')\n",
                ((1, "run_path: a from import"),),
            ),
            "chained_alias": (
                "from runpy import run_path as rp\na = rp; b = a\nb('qg.py')\n",
                ((1, "run_path: a from import"),),
            ),
            "direct_call": (
                "from runpy import run_path\nrun_path('qg.py')\n",
                ((1, "run_path: a from import"), (2, "canonical")),
            ),
            "spec_without_name": (
                "from importlib.util import spec_from_file_location\n"
                "spec_from_file_location(location='qg.py')\n",
                ((1, "spec_from_file_location: a from import"), (2, "canonical")),
            ),
            "spelled_assignment": (
                "from runpy import run_path\nrp = run_path\na = rp; b = a\nb('qg.py')\n",
                ((1, "run_path: a from import"), (2, "not called directly")),
            ),
            "multiple_imports": (
                "from other import run_path as rp, spec_from_file_location, something as run_path\n",
                ((1, "run_path: a from import"), (1, "spec_from_file_location: a from import")),
            ),
        }
        for name, (source, expected) in fixtures.items():
            with self.subTest(name=name):
                self.add_file("caller.py", source)
                measurement = _measurement(module_graph._run_module_graph(context))
                self.assertEqual(measurement["edges"], [])
                lines = tuple(line for line, _ in expected)
                self.assert_unresolved_path_loads(measurement, lines, "unresolved path load")
                for row, (_, reason) in zip(
                    report_rows(measurement, "outside_extractor"), expected, strict=True
                ):
                    self.assertIn(reason, report_text(row, "message"))

    def test_module_graph_reports_postponed_parameter_annotation(self) -> None:
        self.configure_graph()
        self.add_file("qg.py", "")
        self.add_file("caller.py", (
            "from __future__ import annotations\n"
            "import runpy\n"
            "value: runpy.run_path('qg.py')\n"
            "def f(x: runpy.run_path('qg.py')): pass\n"
        ))
        measurement = _measurement(module_graph._run_module_graph(self.graph_context(["caller.py", "qg.py"])))
        self.assertEqual(measurement["edges"], [])
        self.assert_unresolved_path_loads(measurement, (3, 4), "annotation")

    def test_module_graph_reports_loader_references_in_annotations(self) -> None:
        self.configure_graph()
        fixtures = {
            "postponed_return": (
                "from __future__ import annotations\n"
                "import runpy\n"
                "value: runpy.run_path('qg.py')\n"
                "def f() -> runpy.run_path('qg.py'): pass\n",
                (3, 4),
            ),
            "eager": (
                "import runpy\n"
                "value: runpy.run_path('qg.py')\n"
                "def f(arg: runpy.run_path('qg.py')) -> (\n"
                "    runpy.run_path('qg.py')\n"
                "): pass\n",
                (2, 3, 4),
            ),
            "type_alias": ("import runpy\ntype Alias = runpy.run_path('qg.py')\n", (2,)),
            "type_bound": ("import runpy\ndef f[T: runpy.run_path('qg.py')](): pass\n", (2,)),
            "references": (
                "import runpy\nvalue: tuple[\n    runpy.run_path,\n    run_path('qg.py'), run_path,\n]\n",
                (3, 4, 4),
            ),
        }
        if sys.version_info >= (3, 13):
            fixtures["type_defaults"] = (
                "import runpy\n"
                "type Alias[\n"
                "    T = runpy.run_path('qg.py'),\n"
                "    *Ts = *tuple[runpy.run_path('qg.py')],\n"
                "    **P = [runpy.run_path('qg.py')],\n"
                "] = tuple[T, *Ts]\n",
                (3, 4, 5),
            )
        self.add_file("qg.py", "")
        context = self.graph_context(["caller.py", "qg.py"])
        for name, (source, lines) in fixtures.items():
            with self.subTest(name=name):
                self.add_file("caller.py", source)
                measurement = _measurement(module_graph._run_module_graph(context))
                self.assertEqual(measurement["edges"], [])
                self.assert_unresolved_path_loads(measurement, lines, "annotation")

    def assert_unresolved_path_loads(
        self, measurement: _Row, lines: tuple[int, ...], reason: str, *, source: str = "caller.py",
    ) -> None:
        diagnostics = (
            report_rows(measurement, "outside_extractor") if "outside_extractor" in measurement else []
        )
        locations = [(row["file"], row["line"]) for row in diagnostics]
        self.assertEqual(locations, [(source, line) for line in lines])
        for diagnostic in diagnostics:
            self.assertIn("unresolved", report_text(diagnostic, "message"))
            self.assertIn(reason, report_text(diagnostic, "message"))

    def test_module_graph_refuses_repository_loader(self) -> None:
        self.configure_graph()
        self.add_file("target.py", "")
        fixtures = (
            ("runpy", "runpy.run_path('target.py')", "runpy/run_path.py"),
            ("runpy", "runpy.run_path('target.py')", "vendor/runpy.py"),
            ("importlib.util", "importlib.util.spec_from_file_location('target', 'target.py')",
             "vendor/importlib/util.py"),
        )
        for imported, call, shadow in fixtures:
            with self.subTest(shadow=shadow):
                self.add_file(shadow, "")
                self.add_file("caller.py", f"import {imported}\n{call}\n")
                measurement = _measurement(module_graph._run_module_graph(
                    self.graph_context(["caller.py", "target.py", shadow]),
                ))
                self.assertEqual(measurement["edges"], [])
                self.assert_unresolved_path_loads(measurement, (2,), shadow)

    def test_module_graph_keeps_ordinary_import_edge_to_repository_loader(self) -> None:
        self.configure_graph()
        self.add_file("target.py", "")
        self.add_file("importlib/util.py", "")
        self.add_file("caller.py", (
            "import importlib.util\nimportlib.util.spec_from_file_location('n', 'target.py')\n"
        ))
        measurement = _measurement(module_graph._run_module_graph(
            self.graph_context(["caller.py", "target.py", "importlib/util.py"]),
        ))
        self.assertEqual(measurement["edges"], [edge("caller.py", "importlib/util.py", 1)])
        self.assert_unresolved_path_loads(measurement, (2,), "importlib/util.py")

    def test_module_graph_refuses_unmeasured_repository_loader(self) -> None:
        self.configure_graph()
        self.add_file("target.py", "")
        for folder, filename, diagnostic_path in (
            ("namespace", "util.py", "namespace/runpy"),
            ("package", "__init__.py", "package/runpy/__init__.py"),
        ):
            with self.subTest(folder=folder):
                self.add_file(f"{folder}/runpy/{filename}", "")
                source = f"{folder}/caller.py"
                self.add_file(source, "import runpy\nrunpy.run_path('../target.py')\n")
                context = self.graph_context([source, "target.py"])
                measurement = _measurement(module_graph._run_module_graph(context))
                self.assertEqual(measurement["edges"], [])
                self.assert_unresolved_path_loads(measurement, (2,), repr(diagnostic_path), source=source)

    def test_module_graph_path_loads_count_as_program_dependencies(self) -> None:
        self.configure_graph('programs = ["target.py"]\n')
        self.add_file("target.py", "")
        self.add_file("caller.py", "import runpy\nrunpy.run_path('target.py'); runpy.run_path('target.py')\n")
        check = self.graph(1)
        expected = edge("caller.py", "target.py", 2, "path-load")
        self.assertEqual(report_value(check, "measurement", "edges"), [expected, expected])
        finding, = report_rows(check, "findings")
        self.assertEqual(finding["measurement"], {"edge": expected})

    def test_module_graph_python_path_load_reaches_elisp_module(self) -> None:
        self.configure_graph(elisp=True)
        self.add_file("caller.py", "import runpy\nrunpy.run_path('target.el')\n")
        self.add_file("target.el", "")
        measurement = self.graph(PARTIAL_EXIT)["measurement"]
        self.assertEqual(report_value(measurement, "edges"), [edge("caller.py", "target.el", 2, "path-load")])
        self.assertNotIn("outside_extractor", report_object(measurement))

    def test_module_graph_launches_use_the_path_load_resolver(self) -> None:
        self.configure_graph()
        self.add_file("pkg/target.py", "")
        self.add_file("pkg/sub/target.py", "")
        expressions: dict[str, tuple[str, str]] = {
            "literal": ("'target.py'", "pkg/target.py"),
            "sibling": ("Path(__file__).with_name('target.py')", "pkg/target.py"),
            "parent": ("Path(__file__).parent / 'target.py'", "pkg/target.py"),
            "below": ("'sub/target.py'", "pkg/sub/target.py"),
            "chain": ("Path(__file__).parent / 'sub' / 'target.py'", ""),
            "grandparent": ("Path(__file__).parent.parent / 'target.py'", ""),
            "nested_name": ("Path(__file__).parent / 'sub/target.py'", ""),
            "other_file": ("Path(other).with_name('target.py')", ""),
            "bare_path": ("Path(__file__)", ""),
            "wrong_operator": ("Path(__file__).parent + 'target.py'", ""),
            "suffix": ("Path(__file__).with_name('target.py').with_suffix('.py')", ""),
            "stringified": ("str(Path(__file__).with_name('target.py'))", ""),
            "variable": ("path", ""),
            "missing": ("'missing.py'", ""),
        }
        files = ["pkg/target.py", "pkg/sub/target.py"]
        expected = []
        for name, (expression, target) in expressions.items():
            for kind, module, call in (
                ("path-load", "runpy", f"runpy.run_path({expression})"),
                ("launch", "subprocess", f"subprocess.run(['python3', {expression}])"),
            ):
                path = f"pkg/{name}_{module}.py"
                self.add_file(path, f"import {module}\nfrom pathlib import Path\n{call}\n")
                files.append(path)
                if target:
                    expected.append(edge(path, target, 3, kind))
        measurement = _measurement(module_graph._run_module_graph(self.graph_context(files)))
        self.assert_edge_rows(report_rows(measurement, "edges"), expected)
        rows = {row["file"]: row for row in report_rows(measurement, "unresolved")}
        self.assertEqual(set(rows), {
            f"pkg/{name}_{module}.py" for name, (_, target) in expressions.items() if not target
            for module in ("runpy", "subprocess")
        })
        for name, (_, target) in expressions.items():
            if not target:
                load, launch = rows[f"pkg/{name}_runpy.py"], rows[f"pkg/{name}_subprocess.py"]
                self.assertEqual((launch["kind"], launch["possible_targets"]), ("launch", []))
                self.assertEqual((launch["line"], launch["reason"]), (load["line"], load["reason"]))

    def test_module_graph_reads_the_script_of_each_launch_form(self) -> None:
        self.configure_graph()
        self.add_file("target.py", "")
        computed = "the launch command is not a literal argument list"
        operand = "the path argument must be an unambiguous string literal"
        statements: list[tuple[str, str | None]] = [
            ("import asyncio, os, subprocess, sys", None),
            ("import runner", None),
            ("from pathlib import Path", None),
            ("from helpers import batch_command, run", None),
            ("from helpers import Supervisor", None),
            ("script = Path(__file__).with_name('target.py')", None),
            ("flags = command = []", None),
            ("subprocess.run([sys.executable, '-Xutf8', '-W', 'error', '-IB', 'target.py'])", "target.py"),
            ("subprocess.call(args=('/usr/bin/python3.12', 'target.py'))", "target.py"),
            ("subprocess.Popen(['worker', 'target.py'], executable=sys.executable)", "target.py"),
            ("subprocess.run(['./target.py'])", "target.py"),
            ("subprocess.call('./target.py')", "target.py"),
            ("subprocess.Popen(Path(__file__).parent / 'target.py')", "target.py"),
            ("subprocess.run([Path(__file__).with_name('target.py')])", "target.py"),
            ("subprocess.run(['bash', '-eo', 'pipefail', 'target.py'])", "target.py"),
            ("subprocess.run(['dash', '--', 'target.py'])", "target.py"),
            ("subprocess.run(['emacs', '--batch', '--load=target.py'])", "target.py"),
            ("subprocess.run(['emacs', '-x', 'target.py'])", "target.py"),
            ("os.execv('./target.py', ['target.py'])", "target.py"),
            ("os.execv('./target.py', command)", "target.py"),
            ("os.execv('target.py', ['target.py'])", "target.py"),
            ("os.posix_spawn('target.py', ['worker'], {})", "target.py"),
            ("os.execvp('target.py', ['target.py'])", None),
            ("os.posix_spawnp('target.py', ['worker'], {})", None),
            ("os.execle(sys.executable, 'python', {})", None),
            ("os.spawnv(os.P_WAIT, sys.executable, ['python', 'target.py'])", "target.py"),
            ("os.execl(sys.executable, 'python', 'target.py')", "target.py"),
            ("os.posix_spawn(sys.executable, ['python', 'target.py'], {})", "target.py"),
            ("asyncio.create_subprocess_exec(sys.executable, 'target.py')", "target.py"),
            ("asyncio.create_subprocess_exec(program='./target.py')", "target.py"),
            (
                "run(Supervisor.script_command(Path(__file__).with_name('target.py'), [], prefix=()))",
                "target.py",
            ),
            ("batch_command(Path(__file__).with_name('target.py'), 'form')", "target.py"),
            ("runner.run(command)", None),
            ("subprocess.run(['git', 'status', 'target.py'])", None),
            ("subprocess.run([sys.executable, '-Ic', 'target.py'])", None),
            ("subprocess.run([sys.executable, '-m', 'target'])", None),
            ("subprocess.run([sys.executable, '-', 'target.py'])", None),
            ("subprocess.run([sys.executable, '--version'])", None),
            ("subprocess.run(['bash', '-ec', 'target.py'])", None),
            ("subprocess.run(['emacs', '--batch', '--eval', '(target)'])", None),
            ("subprocess.run([sys.executable, script])", operand),
            ("subprocess.run([sys.executable, *flags, 'target.py'])", operand),
            ("subprocess.run([sys.executable, '-X', *flags, 'target.py'])", operand),
            ("subprocess.run([sys.executable, '-c', 'pass', *flags])", None),
            ("subprocess.run(['emacs', *flags])", operand),
            ("subprocess.run(['emacs', '--', '-l', 'target.py'])", None),
            ("subprocess.run(['emacs', '--eval', '-l', 'target.py'])", None),
            ("subprocess.run([script])", operand),
            ("os.execv(sys.executable, command)", operand),
            ("subprocess.run([*command])", computed),
            ("subprocess.run(command)", computed),
            ("subprocess.run('./target.py', shell=True)", computed),
            (
                "subprocess.Popen(['python', 'target.py'], -1, None, None, None, None, None, True, True)",
                computed,
            ),
            ("os.system('./target.py')", computed),
            ("run(command)", computed),
            ("Supervisor.start(script, command)", computed),
        ]
        self.add_file("launches.py", "".join(f"{statement}\n" for statement, _ in statements))
        self.add_file("helpers.py", _LAUNCH_HELPERS)
        measurement = _measurement(module_graph._run_module_graph(
            self.graph_context(["helpers.py", "launches.py", "target.py"]),
        ))
        located = [(line, outcome) for line, (_, outcome) in enumerate(statements, 1) if outcome is not None]
        self.assert_edge_rows(
            report_rows(measurement, "edges"),
            [edge("launches.py", "helpers.py", line) for line in (4, 4, 5)] + [
                edge("launches.py", "target.py", line, "launch")
                for line, outcome in located if outcome == "target.py"
            ],
        )
        unresolved = report_rows(measurement, "unresolved")
        self.assertEqual(
            [(row["file"], row["line"], row["reason"]) for row in unresolved],
            [("helpers.py", 3, computed), ("helpers.py", 8, computed)] + [
                ("launches.py", line, reason) for line, reason in located if reason != "target.py"
            ],
        )
        for row in unresolved:
            self.assertEqual((row["kind"], row["possible_targets"]), ("launch", []))

    def launch_rows(self, files: dict[str, str]) -> tuple[list[tuple[object, ...]], list[tuple[object, ...]]]:
        """List the launch edges to target.py and the launches not known in these files."""
        self.configure_graph()
        for name, content in {**files, "target.py": ""}.items():
            self.add_file(name, content)
        measurement = _measurement(module_graph._run_module_graph(self.graph_context([*files, "target.py"])))
        return (
            [
                (row["source"], row["line"]) for row in report_rows(measurement, "edges")
                if (row["kind"], row["target"]) == ("launch", "target.py")
            ],
            [(row["file"], row["line"]) for row in report_rows(measurement, "unresolved")],
        )

    def test_a_launch_helper_is_read_from_its_own_code(self) -> None:
        launches, unknown = self.launch_rows({
            "tooling.py": (
                "import subprocess, sys\n"
                "SHELL = ('bash', '-e')\n"
                "def python(script, *, flags=()):\n"
                "    subprocess.run([sys.executable, *flags, str(script)])\n"
                "def shell(script):\n"
                "    return [*SHELL, script]\n"
                "def git(command, path):\n"
                "    subprocess.run(['git', command, path])\n"
                "def fixed(name):\n"
                "    subprocess.run([sys.executable, 'target.py', name])\n"
                "def wrapped(argv):\n"
                "    subprocess.run([find_wrapper(), *argv])\n"
                "def rebound(argv):\n"
                "    argv = prepare(argv)\n"
                "    subprocess.run(argv)\n"
                "def pair(first, second):\n"
                "    return [first, second]\n"
            ),
            "caller.py": (
                "from pathlib import Path\n"
                "from tooling import fixed, git, pair, python, rebound, shell, wrapped\n"
                "python('target.py')\n"
                "python(Path(__file__).with_name('target.py'), flags=['-I'])\n"
                "shell(Path(__file__).with_name('target.py'))\n"
                "git('add', 'target.py')\n"
                "fixed('target.py')\n"
                "wrapped(['python', 'target.py'])\n"
                "rebound(['python', 'target.py'])\n"
                "pair(Path(__file__).with_name('target.py'), 'missing.py')\n"
                "python(find_script())\n"
            ),
        })
        self.assertEqual(launches, [
            ("caller.py", 3), ("caller.py", 4), ("caller.py", 5), ("tooling.py", 10),
        ])
        self.assertEqual(unknown, [
            ("caller.py", 11), ("tooling.py", 4), ("tooling.py", 12), ("tooling.py", 15),
        ])

    def test_a_helper_with_a_name_of_the_gate_launches_what_its_code_says(self) -> None:
        self.assertEqual(self.launch_rows({
            "quality_gate/runner.py": (
                "def run(argv):\n    return argv\n"
                "class ProcessSupervisor:\n"
                "    @staticmethod\n"
                "    def script_command(script):\n        return script.name\n"
            ),
            "caller.py": (
                "from quality_gate.runner import ProcessSupervisor, run\n"
                "run(['python', 'target.py'])\n"
                "ProcessSupervisor.script_command('target.py')\n"
            ),
        }), ([], []))

    def test_launches_follow_the_import_in_the_callers_scope(self) -> None:
        self.configure_graph()
        self.add_file("target.py", "")
        self.add_file("caller.py", (
            "from subprocess import run as start\n"
            "def real(): start(['python', 'target.py'])\n"
            "def shadow(start): start(['python', 'target.py'])\n"
            "def local():\n"
            "    import subprocess as child\n"
            "    child.run(['python', 'target.py'])\n"
            "def other(child): child.run(['python', 'target.py'])\n"
            "def unrelated():\n"
            "    from elsewhere import start\n"
            "    start(['python', 'target.py'])\n"
        ))
        self.assert_edge_rows(report_rows(self.graph(PARTIAL_EXIT), "measurement", "edges"), [
            edge("caller.py", "target.py", line, "launch") for line in (2, 6)
        ])

    def test_python_end_of_options_preserves_a_script_named_like_a_flag(self) -> None:
        self.configure_graph()
        self.add_file("-c.py", "")
        self.add_file("caller.py", "import subprocess\nsubprocess.run(['python', '--', '-c.py'])\n")
        self.assertEqual(report_rows(self.graph(PARTIAL_EXIT), "measurement", "edges"), [
            edge("caller.py", "-c.py", 2, "launch"),
        ])

    def test_module_graph_keeps_path_load_and_established_edges_ahead_of_launch(self) -> None:
        for kinds, kept in (
            (("path-load", "launch"), "path-load"),
            (("launch", "path-load"), "path-load"),
            (("launch", "import"), "import"),
            (("import", "launch"), "import"),
            (("launch", "launch"), "launch"),
        ):
            with self.subTest(kinds=kinds):
                edges = [module_graph.Edge("a.py", "b.py", 1, kind) for kind in kinds]
                self.assertEqual([row.kind for row in module_graph._legacy_edges(edges)], [kept])

    def test_module_graph_reports_elisp_process_launches_as_unresolved(self) -> None:
        self.configure_graph(elisp=True)
        self.add_file("target.py", "")
        self.add_file("caller.el", (
            '(call-process "python" nil nil nil "target.py")\n'
            '(defun start () (make-process :name "worker" :command \'("python" "target.py")))\n'
            "(funcall #'process-file \"python\")\n"
            '(shell-command-to-string "./target.py")\n'
            "(cl-flet ((call-process () nil)) (call-process))\n"
        ))
        measurement = self.graph(PARTIAL_EXIT)["measurement"]
        self.assertEqual(report_rows(measurement, "edges"), [])
        self.assertEqual(
            [
                (row["file"], row["line"], row["kind"], row["operand"], row["possible_targets"])
                for row in report_rows(measurement, "unresolved")
            ],
            [
                ("caller.el", line, "launch", operand, []) for line, operand in enumerate(
                    ("call-process", "make-process", "process-file", "shell-command-to-string"), 1,
                )
            ],
        )

    def test_elisp_local_call_cannot_launch_or_call_back_into_its_loader(self) -> None:
        self.configure_graph(elisp=True)
        self.add_file("main.el", "(defun call-process () nil)\n(require 'library)\n")
        self.add_file("library.el", (
            "(provide 'library)\n"
            "(cl-labels ((call-process ()\n"
            "              (start-process \"name\" nil \"program\"))) (call-process))\n"
        ))
        measurement = self.graph(PARTIAL_EXIT)["measurement"]
        self.assertEqual(report_rows(measurement, "edges"), [edge("main.el", "library.el", 2, "require")])
        self.assertEqual(
            [(row["kind"], row["line"]) for row in report_rows(measurement, "unresolved")],
            [("launch", 3)],
        )

    def test_module_graph_measures_the_gates_own_launch_edges(self) -> None:
        commands = [
            elisp.api_command(), elisp.comments_command(), elisp.definitions_command(),
            elisp.graph_command(), elisp.mutation_command(), elisp.names_command(),
            elisp.shape_command(), elisp.complexity_command("(form)"), elisp.env_surface_command("(form)"),
            elisp.generality_command(), elisp.lint_command("(form)", ()), elisp.list_command("(form)"),
            elisp.shims_command(), elisp.suite_command("(form)", ()), elisp.surface_owner_command(),
            elisp.swallowed_command("(form)"), elisp.variant_command("(form)"),
        ]
        helpers = [Path(command[command.index("-l") + 1]).name for command in commands]
        expected = {
            *(("elisp/__init__.py", f"elisp/{helper}") for helper in helpers),
            ("elisp_tests.py", "elisp_shards.py"),
            ("python_lang.py", "pytest_mutation_run.py"),
            ("python_tests.py", "covrun.py"),
            ("python_tests.py", "suite_probe.py"),
            ("python_tests.py", "test_shards.py"),
        }
        sources = {
            path: "lisp" if path.endswith(".el") else "python"
            for pair in expected for path in pair
        }
        sources["runner.py"] = "python"
        for path in sources:
            content = (GATE / "quality_gate" / path).read_bytes()
            self.add_file(f"package/{path}", content.replace(b"from quality_gate", b"from package"))
        extraction = module_graph._dependencies(
            self.repo, {f"package/{path}": language for path, language in sources.items()},
            selection=module_graph._DependencyInputs(import_roots=(".",)),
            execution=module_graph.GraphExecution(drivers=adapters.language_drivers()),
        )
        launches = [row for row in extraction.edges if row.kind == "launch"]
        self.assertEqual(
            {(row.source, row.target) for row in launches},
            {(f"package/{source}", f"package/{target}") for source, target in expected},
        )
        self.assertTrue(all(not row.uses_names for row in launches))

    def test_staged_elisp_worker_launch_has_no_guessed_target(self) -> None:
        launcher, runner = "quality_gate/elisp_shards.py", "quality_gate/runner.py"
        sources = {launcher: "python", runner: "python", "quality_gate/elisp/qg-elisp-child.el": "lisp"}
        extraction = module_graph._dependencies(
            GATE, sources, selection=module_graph._DependencyInputs(import_roots=(".",)),
            execution=module_graph.GraphExecution(drivers=adapters.language_drivers()),
        )
        self.assertEqual([row for row in extraction.edges if row.kind == "launch"], [])
        self.assertEqual(
            {(row["file"], row["operand"], *row["possible_targets"]) for row in extraction.evidence.unresolved
             if row["kind"] == "launch"},
            {(runner, "subprocess.Popen")},
        )

    def test_module_graph_syntax_error(self) -> None:
        self.configure_graph()
        self.add_file("broken.py", "def :\n")
        check = self.graph(1)
        self.assertEqual(check["outcome"], "error")
        refusal, = report_rows(check, "measurement", "reader_refusals")
        self.assertEqual((refusal["file"], refusal["line"], refusal["stage"]), ("broken.py", 1, "reader"))
        self.assertIn("invalid syntax", report_text(refusal, "message"))

    def test_module_graph_shell_literal_paths(self) -> None:
        self.configure_graph(shell=True)
        script = """value=café
source sibling.sh
. ./sibling.sh
source "$(dirname "$0")"/sibling.sh
. "${BASH_SOURCE%/*}"/sibling.sh
bash ./sibling.sh
if true; then sh ./sibling.sh; fi
./sibling.sh
"$(dirname "$0")"/sibling.sh
sh
"""
        self.add_file("scripts/main.sh", script)
        self.add_file("scripts/sibling.sh", "")
        dirname_word = '"$(dirname "$0")"/sibling.sh'
        tail = shell_literal("/sibling.sh")
        source_word = (
            '"${BASH_SOURCE%/*}"/sibling.sh', [shell_quote(shell_bash_source()), tail],
        )
        assignment_end = {"Offset": len("value=café".encode())}
        measurement = self.shell_graph(PARTIAL_EXIT, {
            "scripts/main.sh": shell_tree(
                {"Cmd": {"Type": "CallExpr", "Pos": {"Line": 1}, "End": assignment_end,
                         "Assigns": [{"End": assignment_end}]}},
                shell_call(2, "source", "sibling.sh", script=script),
                shell_call(3, ".", "./sibling.sh", script=script),
                shell_call(4, "source", (dirname_word, [shell_quote(shell_dirname(4, script)), tail]),
                           script=script),
                shell_call(5, ".", source_word, script=script),
                shell_call(6, "bash", "./sibling.sh", script=script),
                {"Cmd": {"Type": "IfClause", "Cond": [shell_call(7, "true", script=script)],
                         "Then": [shell_call(7, "sh", "./sibling.sh", script=script)]}},
                shell_call(8, "./sibling.sh", script=script),
                shell_call(9, (dirname_word, [shell_quote(shell_dirname(9, script)), tail]), script=script),
                shell_call(10, "sh", script=script),
            ),
            "scripts/sibling.sh": shell_tree(),
        })["measurement"]
        self.assertEqual(report_value(measurement, "edges"), [
            edge("scripts/main.sh", "scripts/sibling.sh", line, kind)
            for line, kind in (
                (2, "source"), (3, "source"), (4, "source"), (5, "source"),
                (6, "execute"), (7, "execute"), (8, "execute"), (9, "execute"),
            )
        ])
        self.assertNotIn("outside_extractor", report_object(measurement))

    def shell_fixture_report(
        self, commands: list[str], targets: list[str], edit_tree: _EditTree | None = None,
    ) -> _Row:
        source = "main.sh"
        self.add_file(source, "\n".join(commands) + "\n")
        for target in targets:
            self.add_file(target, "")

        graph_parser = shell_syntax.GRAPH_SHELL_PARSER

        def parse(content: bytes, filename: str) -> JsonObject:
            tree = graph_parser(content, filename)
            if filename == source and edit_tree is not None:
                edit_tree(tree)
            return tree

        with (
            caller_environment(self.default_tool_env()),
            mock.patch.object(shell_syntax, "GRAPH_SHELL_PARSER", side_effect=parse),
        ):
            return module_graph._dependencies(
                self.repo, dict.fromkeys((source, *targets), "bash"),
                selection=module_graph._DependencyInputs(import_roots=(".",)),
                execution=module_graph.GraphExecution(drivers=adapters.language_drivers()),
            ).report()

    def assert_shell_fixture(
        self,
        report: _Row,
        declarations: Sequence[_ShellDeclaration],
        *,
        nested_heads: Sequence[int] | set[int] = (),
        targets: Sequence[str] = (),
    ) -> None:
        from quality_gate.graph_evidence import UnresolvedDiagnostic

        for line, (field, kind, operand, target, reason) in enumerate(declarations, 1):
            with self.subTest(line=line, field=field):
                unresolved: list[UnresolvedDiagnostic] = []
                if reason is not None:
                    references = [(kind, operand)]
                    if line in nested_heads:
                        references.append(("execute", "dirname"))
                    unresolved = [
                        UnresolvedDiagnostic(
                            file="main.sh", line=line, kind=kind, operand=operand, reason=reason,
                            message=f"shell {kind}: target is outside the parser",
                            possible_targets=(
                                [] if reason == "path operand is an option" else sorted({"main.sh", *targets})
                            ),
                        )
                        for kind, operand in references
                    ]
                self.assertEqual(
                    [row for row in report_rows(report, "edges") if row["line"] == line],
                    [edge("main.sh", target, line, kind)] if target else [],
                )
                self.assertCountEqual(
                    [row for row in report_rows(report, "unresolved") if row["line"] == line],
                    unresolved,
                )
        for key in ("edges", "unresolved"):
            self.assertTrue(
                all(
                    1 <= json_field(row["line"], int, "line") <= len(declarations)
                    for row in report_rows(report, key)
                ),
                report[key],
            )

    def test_shell_script_directory_requires_matching_subtree(self) -> None:
        target = "sibling.sh"
        dirname_head = ("Parts", 0, "Stmts", 0, "Cmd", "Args", 0, "Parts", 0, "Value")
        forms = (
            ('"$(dirname "$0")"', (
                (("Dollar",), True),
                (("Parts", 0, "Stmts", 0, "Negated"), True),
                (dirname_head, "printf"),
                (("Parts", 0, "Stmts", 0, "Cmd", "Args", 1, "Parts", 0, "Parts", 0, "Param", "Value"), "1"),
            )),
            ('"${BASH_SOURCE%/*}"', (
                (("Parts", 0, "Param", "Value"), "OTHER_SOURCE"),
                (("Parts", 0, "Index"), shell_literal("0")),
                (("Parts", 0, "Exp", "Op"), "%%"),
                (("Parts", 0, "Exp", "Word", "Parts", 0, "Value"), "/*.sh"),
            )),
        )
        fixtures = [
            (head, kind, f"{prefix}/{target}", field, value)
            for prefix, changes in forms
            for head, kind in (("source ", "source"), ("", "execute"), ("bash ", "execute"))
            for field, value in (*changes, (("tail", "Value"), "/elsewhere.sh"))
        ]
        commands = [head + operand for head, _, operand, _, _ in fixtures]

        def edit_tree(tree: JsonObject) -> None:
            for statement, (head, _, _, field, value) in zip(
                report_rows(tree, "Stmts"), fixtures, strict=True
            ):
                word = report_rows(statement, "Cmd", "Args")[bool(head)]
                quote, tail = report_rows(word, "Parts")
                node, keys = (tail, field[1:]) if field[0] == "tail" else (quote, field)
                target: object = node
                for key in keys[:-1]:
                    target = _shell_entry(target, key)
                last = keys[-1]
                assert isinstance(last, str)
                fixture_mapping(target, last)[last] = value

        positive = self.shell_fixture_report(commands, [target])
        self.assert_shell_fixture(positive, [
            (field, kind, operand, target, None) for _, kind, operand, field, _ in fixtures
        ], targets=[target])
        contradicted = self.shell_fixture_report(commands, [target], edit_tree)
        self.assert_shell_fixture(contradicted, [
            (field, kind, operand, None, "path word is computed or cannot be verified")
            for _, kind, operand, field, _ in fixtures
        ], nested_heads={line for line, fixture in enumerate(fixtures, 1) if fixture[3] == dirname_head},
            targets=[target])

    def test_shell_execute_uses_proved_command_role(self) -> None:
        hyphen, plus, target = "-tools/run.sh", "+tools/run.sh", "sibling.sh"
        computed = "path word is computed or cannot be verified"
        declarations = (
            (hyphen, "execute", hyphen, hyphen, None, None),
            (plus, "execute", plus, plus, None, None),
            (f"bash {hyphen}", "execute", hyphen, None, None, None),
            (f"sh {plus}", "execute", plus, None, None, None),
            (f'source "{hyphen}"', "source", f'"{hyphen}"', None, "path operand is an option", None),
            (f'"bash" ./{target}', "execute", '"bash"', None, computed, None),
            (f's"h" ./{target}', "execute", 's"h"', None, computed, None),
            (f"bash ./{target}", "execute", f"./{target}", target, None, "sh"),
            (f"./{target}", "execute", f"./{target}", target, None, "./elsewhere.sh"),
            (f'sou"rc"e ./{target}', "source", f"./{target}", target, None, None),
        )
        commands = [command for command, *_ in declarations]
        targets = [hyphen, plus, target]

        def edit_tree(tree: JsonObject) -> None:
            for statement, (*_, head) in zip(report_rows(tree, "Stmts"), declarations, strict=True):
                if head is not None:
                    report_rows(report_rows(statement, "Cmd", "Args")[0], "Parts")[0]["Value"] = head

        self.assert_shell_fixture(self.shell_fixture_report(commands, targets), [
            (None, kind, operand, dependency, reason)
            for _, kind, operand, dependency, reason, _ in declarations
        ], targets=targets)
        self.assert_shell_fixture(self.shell_fixture_report(commands, targets, edit_tree), [
            ("head.Value", kind, command.split()[0], None, computed) if head is not None
            else (None, kind, operand, dependency, reason)
            for command, kind, operand, dependency, reason, head in declarations
        ], targets=targets)

    def test_shell_test_command_is_no_computed_path(self) -> None:
        computed = "path word is computed or cannot be verified"
        commands = (
            '[ "$1" = y ] && echo y',
            'if [ -e "$2" ]; then echo y; fi',
            '[ -f "$3" ]',
            '[',
            'foo*',
            'x?',
            '[ab]c',
            '"$@"',
        )
        report = self.shell_fixture_report(list(commands), [])
        self.assertEqual(report_rows(report, "edges"), [])
        self.assertEqual(
            [
                (row["line"], row["kind"], row["operand"], row["reason"])
                for row in report_rows(report, "unresolved")
            ],
            [
                (line, "execute", operand, computed)
                for line, operand in ((5, "foo*"), (6, "x?"), (7, "[ab]c"), (8, '"$@"'))
            ],
        )

    def test_shell_bracket_member_needs_a_separate_closing_bracket(self) -> None:
        unclosed = ["[]", "[!]", "[^]", "[[["]
        patterns = [word + "]" for word in unclosed]
        report = self.shell_fixture_report(unclosed + patterns, [])
        self.assertEqual(report_rows(report, "reader_refusals"), [])
        self.assertEqual(report_rows(report, "edges"), [])
        self.assertEqual([row["operand"] for row in report_rows(report, "unresolved")], patterns)

    def test_module_graph_shell_uses_shared_parser_for_inventory_shell_files(self) -> None:
        self.configure_graph(shell=True)
        content = "#!/bin/sh\n  true\n"
        self.add_file("script.py", content)
        self.add_file("sibling.sh", "")
        trees = {"script.py": shell_tree(shell_call(2, "true", script=content)), "sibling.sh": shell_tree()}
        with self.mock_shell_parser(trees, formatted={"script.py": b"#!/bin/sh\ntrue\n"}) as run:
            check = self.graph(PARTIAL_EXIT)
        self.assertEqual(report_value(check, "measurement", "modules"), ["a.py", "script.py", "sibling.sh"])
        self.assertEqual(report_value(check, "measurement", "edges"), [])
        self.assertEqual(run.call_args_list, [
            mock.call(
                [str(self.repo / "shfmt"), *flags, "-ln=bash", "--filename", path],
                stdin=stdin, limits=runner.RunLimits(budget_seconds=30, capture_limit=None),
            )
            for path, data in (("script.py", content.encode()), ("sibling.sh", b""))
            for flags, stdin in (
                (["--to-json"], data), (["--from-json"], trees[path].stdout), ([], data),
            )
        ])

    def test_module_graph_shell_reports_computed_and_missing_paths(self) -> None:
        self.configure_graph(shell=True)
        script = """source "$dir/sibling.sh"
. "$(printf .)/sibling.sh"
bash ./sib*.sh
./$name
source ../README.md
source ./absent.sh
source ./foo{a,{b}}.sh
bash -e "$dir/sibling.sh"
sh -- ./sibling.sh
source './sibling.sh'
source "$(dirname "$0")/sibling.sh"
. "${BASH_SOURCE[0]%/*}"/sibling.sh
"""
        self.add_file("scripts/main.sh", script)
        self.add_file("scripts/sibling.sh", "")
        self.add_file("scripts/foo{a,{b}}.sh", "")
        directory = {"Type": "ParamExp", "Short": True, "Param": {"Value": "dir"}}
        variable_word = ('"$dir/sibling.sh"', [shell_quote(directory, "/sibling.sh")])
        substitution = {"Type": "CmdSubst"}
        name = {"Type": "ParamExp", "Short": True, "Param": {"Value": "name"}}
        bash_source = {"Type": "ParamExp", "Exp": {"Op": "%"}}
        quoted_suffix = ('"$(dirname "$0")/sibling.sh"', [shell_quote(substitution, "/sibling.sh")])
        measurement = self.shell_graph(PARTIAL_EXIT, {
            "scripts/main.sh": shell_tree(
                shell_call(1, "source", variable_word, script=script),
                shell_call(2, ".", ('"$(printf .)/sibling.sh"', [shell_quote(substitution, "/sibling.sh")]),
                           script=script),
                shell_call(3, "bash", "./sib*.sh", script=script),
                shell_call(4, ("./$name", [shell_literal("./"), name]), script=script),
                shell_call(5, "source", "../README.md", script=script),
                shell_call(6, "source", "./absent.sh", script=script),
                shell_call(7, "source", "./foo{a,{b}}.sh", script=script),
                shell_call(8, "bash", "-e", variable_word, script=script),
                shell_call(9, "sh", "--", "./sibling.sh", script=script),
                shell_call(10, "source", ("'./sibling.sh'", [{"Type": "SglQuoted", "Value": "./sibling.sh"}]),
                           script=script),
                shell_call(11, "source", quoted_suffix, script=script),
                shell_call(12, ".", ('"${BASH_SOURCE[0]%/*}"/sibling.sh',
                           [shell_quote(bash_source), shell_literal("/sibling.sh")]), script=script),
            ),
            "scripts/sibling.sh": shell_tree(),
            "scripts/foo{a,{b}}.sh": shell_tree(),
        })["measurement"]
        self.assertEqual(
            report_value(measurement, "edges"), [
                edge("scripts/main.sh", "scripts/sibling.sh", 9, "execute"),
                edge("scripts/main.sh", "scripts/sibling.sh", 10, "source"),
            ]
        )
        diagnostics = report_value(measurement, "outside_extractor")
        self.assertEqual([(row["file"], row["line"]) for row in report_rows(diagnostics)], [
            ("scripts/main.sh", line) for line in range(1, 13) if line not in (9, 10)
        ])
        for row in (*report_rows(diagnostics)[:4], *report_rows(diagnostics)[6:]):
            self.assertIn("outside the parser", report_text(row, "message"))
        for row, target in zip(report_rows(diagnostics)[4:6], ("../README.md", "./absent.sh"), strict=True):
            self.assertIn("unresolved", report_text(row, "message"))
            self.assertIn(target, report_text(row, "message"))

    def test_module_graph_shell_rejects_tildes_options_and_words_changed_by_parser(self) -> None:
        self.configure_graph("""
""", shell=True)
        self.add_file("scripts/name=~/sibling.sh", "")
        self.add_file("scripts/--", "#!/bin/sh\n")
        self.add_file("scripts/sibling.sh", "")
        directory = {"Type": "ParamExp", "Short": True, "Param": {"Value": "dir"}}
        variable_word = ('"$dir/sibling.sh"', [shell_quote(directory, "/sibling.sh")])
        for words in (
            ("source", "name=~/sibling.sh"),
            ("source", "--", variable_word),
            (".", "--", variable_word),
            ("source", ("./'other-'sibling.sh", [
                shell_literal("./"), {"Type": "SglQuoted"}, shell_literal("sibling.sh"),
            ])),
            ("source", ("./'other-'sibling.sh", [shell_literal("./sibling.sh")])),
        ):
            with self.subTest(words=words):
                script = " ".join(word if isinstance(word, str) else word[0] for word in words) + "\n"
                self.add_file("scripts/main.sh", script)
                measurement = self.shell_graph(PARTIAL_EXIT, {
                    "scripts/main.sh": shell_tree(shell_call(1, *words, script=script)),
                    "scripts/name=~/sibling.sh": shell_tree(),
                    "scripts/--": shell_tree(),
                    "scripts/sibling.sh": shell_tree(),
                })["measurement"]
                self.assertEqual(report_value(measurement, "edges"), [])
                self.assertEqual(report_value(measurement, "outside_extractor"), [{
                    "file": "scripts/main.sh",
                    "line": 1,
                    "message": "shell source: target is outside the parser",
                }])

    def test_module_graph_shell_syntax_error(self) -> None:
        self.configure_graph(shell=True)
        self.add_file("broken.sh", "if then\n")
        failure = runner.RunResult((), "completed", 1, stderr=b"1:1: if must be followed by a statement")
        check = self.shell_graph(1, {"broken.sh": failure})
        self.assertEqual(check["outcome"], "error")
        refusal, = report_rows(check, "measurement", "reader_refusals")
        self.assertEqual((refusal["file"], refusal["line"], refusal["stage"]), ("broken.sh", 1, "reader"))
        self.assertIn("if must be followed by a statement", report_text(refusal, "message"))

    def test_a_truncated_bash_file_is_a_reader_refusal(self) -> None:
        bad, good, other = "bad.sh", "good.sh", "other.sh"
        script = "source ./other.sh\n"
        self.add_file(bad, script + "if true; then")
        self.add_file(good, script)
        self.add_file(other, "")
        trees = {
            bad: runner.RunResult((), "completed", 1, stderr=b"bad.sh:2:10: missing statement list"),
            good: shell_tree(shell_call(1, "source", "./other.sh", script=script)),
            other: shell_tree(),
        }
        with self.mock_shell_parser(trees):
            report = module_graph._dependencies(
                self.repo, dict.fromkeys(trees, "bash"),
                selection=module_graph._DependencyInputs(import_roots=(".",)),
                execution=module_graph.GraphExecution(drivers=adapters.language_drivers()),
            ).report()
        self.assertEqual(report["edges"], [edge(good, other, 1, "source")])
        refusal, = report_rows(report, "reader_refusals")
        self.assertEqual((refusal["file"], refusal["line"]), (bad, 2))
        self.assertIn("shfmt parse failed", report_text(refusal, "message"))

    def test_module_graph_shell_plus_option_words(self) -> None:
        self.configure_graph("""
""", shell=True)
        self.add_file("sibling.sh", "")
        self.add_file("+e", "#!/bin/sh\n")
        for command, kind in (("bash", "execute"), ("sh", "execute"), ("source", "source"), (".", "source")):
            with self.subTest(command=command):
                words = (command, "+e", "./sibling.sh")
                script = " ".join(words) + "\n"
                self.add_file("main.sh", script)
                measurement = self.shell_graph(PARTIAL_EXIT, {
                    "main.sh": shell_tree(shell_call(1, *words, script=script)),
                    "+e": shell_tree(),
                    "sibling.sh": shell_tree(),
                })["measurement"]
                if kind == "execute":
                    self.assertEqual(
                        report_value(measurement, "edges"), [edge("main.sh", "sibling.sh", 1, "execute")],
                    )
                    self.assertNotIn("outside_extractor", fixture_mapping(measurement, "measurement"))
                else:
                    self.assertEqual(report_value(measurement, "edges"), [])
                    outside = [{
                        "file": "main.sh", "line": 1,
                        "message": f"shell {kind}: target is outside the parser",
                    }]
                    self.assertEqual(report_value(measurement, "outside_extractor"), outside)

    def test_interpreter_clusters_and_options_with_arguments(self) -> None:
        self.configure_graph(shell=True)
        self.add_file("file.sh", "")
        commands = (
            "bash -oc errexit ':'", "bash +c ':'", "sh -es ignored",
            "bash --rcfile ignored -O nullglob +o noglob ./file.sh",
            "sh -o errexit -- ./file.sh",
        )
        self.add_file("main.sh", "\n".join(commands) + "\n")
        check = self.tree(PARTIAL_EXIT, env=self.default_tool_env())
        self.assertEqual(report_rows(check, "measurement", "unresolved"), [])
        self.assertEqual(report_rows(check, "measurement", "edges"), [
            edge("main.sh", "file.sh", line, "execute") for line in (4, 5)
        ])

    def test_module_graph_shell_schema_errors_name_file_and_field(self) -> None:
        self.configure_graph(shell=True)
        script = 'source "${BASH_SOURCE%/*}"/sibling.sh\n'
        self.add_file("broken.sh", script)
        statement = shell_call(1, "source", ('"${BASH_SOURCE%/*}"/sibling.sh', [
            shell_quote({"Type": "ParamExp", "Exp": {"Op": "%"}}), shell_literal("/sibling.sh"),
        ]), script=script)
        call = fixture_mapping(statement["Cmd"], "command")
        word, operand = report_rows(call, "Args")
        for args, detail in (
            ([None], "field Args must contain objects"),
            ([{}], "missing field Parts"),
            ([{**word, "Parts": ""}], "field Parts must be list"),
            ([{**word, "Parts": [{}]}], "missing field Type"),
            ([{**word, "Parts": [{"Type": 0}]}], "field Type must be str"),
            ([{**word, "Parts": [{"Type": "Lit"}]}], "missing field Value"),
            ([{**word, "Pos": {}}], "missing field Pos.Offset"),
            ([{**word, "Pos": {"Offset": True}}], "field Pos.Offset must be int"),
            ([{**word, "End": {}}], "missing field End.Offset"),
            ([word, {**operand, "Parts": [shell_quote({})]}], "missing field Type"),
            ([word, {**operand, "Parts": [
                shell_quote({"Type": "ParamExp", "Exp": {}}), shell_literal("/sibling.sh"),
            ]}], "missing field Op"),
        ):
            with self.subTest(detail=detail):
                tree = {key: value for key, value in call.items() if key != "Args"}
                if args is not None:
                    tree["Args"] = args
                result = self.shell_graph(1, {"broken.sh": shell_tree({"Cmd": tree})})
                self.assertEqual(result["outcome"], "error")
                self.assertIn(f"broken.sh: shfmt JSON {detail}", report_text(result, "reason"))

    def test_module_graph_shell_requires_statement_fields(self) -> None:
        self.configure_graph(shell=True)
        script = "source ./sibling.sh\n"
        self.add_file("main.sh", script)
        self.add_file("sibling.sh", "")
        for tree, detail in (
            ({"Type": "File", "Stmts": [{"Cmd": {}}]}, "missing field Type"),
            ({"Type": "File", "Stmts": [{"Cmd": [], "Redirs": []}]}, "field Cmd must be dict"),
            ({"Type": "File", "Stmts": [{"Cmd": {"Type": "Unknown"}}]},
             "unsupported field Type value 'Unknown'"),
        ):
            with self.subTest(detail=detail):
                check = self.shell_graph(1, {"main.sh": shell_json(tree), "sibling.sh": shell_tree()})
                self.assertEqual(check["outcome"], "error")
                self.assertIn(f"main.sh: shfmt JSON {detail}", report_text(check, "reason"))

    def test_module_graph_shell_rejects_trees_that_drop_source_fields(self) -> None:
        self.configure_graph(shell=True)
        self.add_file("sibling.sh", "")
        source = "source ./sibling.sh"
        script = source + "\n"
        statement = shell_call(1, "source", "./sibling.sh", script=script)
        assigned_script = "value=1 " + script
        assigned = shell_call(1, "source", "./sibling.sh", script=assigned_script)
        fixture_mapping(assigned["Cmd"], "command")["Assigns"] = [{"Value": {"Parts": [shell_literal("1")]}}]
        redirected = {**statement, "Redirs": [{"Word": {"Parts": [shell_literal("out")]}}]}
        fixtures = [
            (script, statement, ("Stmts",), b""),
            (script, statement, ("Stmts", 0, "Cmd"), b""),
            (source + " >out\n", redirected, ("Stmts", 0, "Cmd"), b">out\n"),
            (assigned_script, assigned, ("Stmts", 0, "Cmd", "Args"), b"value=1\n"),
        ]
        for prefix, field in (
            ('"$(dirname "$0")"', ("Parts",)),
            ('"${BASH_SOURCE%/*}"', ("Parts", 0, "Exp")),
            ('"${BASH_SOURCE%/*}"', ("Parts", 0, "Exp", "Op")),
        ):
            operand = prefix + "/sibling.sh"
            script = f"source {operand}\n"
            expansion = shell_dirname(1, script) if field == ("Parts",) else shell_bash_source()
            word = operand, [shell_quote(expansion), shell_literal("/sibling.sh")]
            fixtures.append((
                script, shell_call(1, "source", word, script=script),
                ("Stmts", 0, "Cmd", "Args", 1, "Parts", 0, *field), b'source ""/sibling.sh\n',
            ))
        for kind, operand in (("CmdSubst", f'"$({source})"'), ("ProcSubst", f"<({source})")):
            script = f"echo {operand}\n"
            substitution: dict[str, object] = {
                "Type": kind,
                "Stmts": [shell_call(1, "source", "./sibling.sh", script=script)],
            }
            parts = [shell_quote(substitution)] if kind == "CmdSubst" else [substitution]
            path: _TreePath = ("Stmts", 0, "Cmd", "Args", 1, "Parts", 0)
            if kind == "CmdSubst":
                path += ("Parts", 0)
            fixtures.append((
                script, shell_call(1, "echo", (operand, parts), script=script),
                (*path, "Stmts"), script.replace(source, "").encode(),
            ))
        script = "if true; then " + source + "; fi\n"
        fixtures.append((
            script, {"Cmd": {
                "Type": "IfClause", "Cond": [shell_call(1, "true", script=script)],
                "Then": [shell_call(1, "source", "./sibling.sh", script=script)],
            }}, ("Stmts", 0, "Cmd", "Then"), b"if true; then fi\n",
        ))
        valid_trees: dict[str, runner.RunResult] = {"sibling.sh": shell_tree()}
        for index, (script, statement, _, _) in enumerate(fixtures):
            self.add_file(f"case{index}.sh", script)
            valid_trees[f"case{index}.sh"] = shell_json({"Type": "File", "Stmts": [statement]})
        check = self.shell_graph(PARTIAL_EXIT, valid_trees)
        self.assert_edge_rows(report_rows(check, "measurement", "edges"), [
            edge(f"case{index}.sh", "sibling.sh", 1, "source") for index in range(len(fixtures))
        ])
        for script, statement, path, printed in fixtures:
            with self.subTest(script=script.strip(), field=path[-1]):
                self.add_file("main.sh", script)
                damaged = deepcopy({"Type": "File", "Stmts": [statement]})
                node: object = damaged
                for key in path[:-1]:
                    node = _shell_entry(node, key)
                last = path[-1]
                if isinstance(last, int):
                    del array(node, "shell syntax")[last]
                else:
                    del fixture_mapping(node, last)[last]
                check = self.shell_graph(1, {**valid_trees, "main.sh": shell_json(damaged)}, replay={
                    "main.sh": runner.RunResult((), "completed", 0, stdout=printed),
                })
                self.assertEqual(check["outcome"], "error")
                self.assertIn(
                    "main.sh: shfmt parser tree does not reproduce the file", report_text(check, "reason")
                )
                self.assertNotIn("measurement", check)

    def test_module_graph_shell_resolves_source_in_block(self) -> None:
        self.configure_graph(shell=True)
        script = "{ source ./sibling.sh; }\n"
        self.add_file("main.sh", script)
        self.add_file("sibling.sh", "")
        statement = shell_call(1, "source", "./sibling.sh", script=script)
        trees = {
            "main.sh": shell_tree({"Cmd": {"Type": "Block", "Stmts": [statement]}}),
            "sibling.sh": shell_tree(),
        }
        check = self.shell_graph(PARTIAL_EXIT, trees)
        self.assertEqual(
            report_value(check, "measurement", "edges"), [edge("main.sh", "sibling.sh", 1, "source")]
        )
        trees["main.sh"] = shell_tree({"Cmd": {"Type": "Block"}})
        damaged = self.shell_graph(1, trees, replay={
            "main.sh": runner.RunResult((), "completed", 0, stdout=b"{ }\n"),
        })
        self.assertIn("shfmt parser tree does not reproduce the file", report_text(damaged, "reason"))

    def test_module_graph_shell_fails_when_shfmt_cannot_print_json(self) -> None:
        self.configure_graph(shell=True)
        self.add_file("main.sh", "true\n")
        failure = runner.RunResult((), "completed", 2, stderr=b"flag provided but not defined: -from-json")
        check = self.shell_graph(1, {"main.sh": shell_tree()}, replay={"main.sh": failure})
        self.assertEqual(check["outcome"], "error")
        self.assertIn("main.sh: shfmt parser tree does not reproduce the file", report_text(check, "reason"))
        self.assertIn("flag provided but not defined: -from-json", report_text(check, "reason"))

    def test_module_graph_shell_accepts_omitted_empty_fields(self) -> None:
        self.configure_graph(shell=True)
        self.add_file("blank.sh", " \n")
        self.add_file("empty.sh", "")
        self.add_file("header.sh", "#!/bin/bash\n")
        script = ">out\nvalue=1\n"
        self.add_file("main.sh", script)
        out, = report_rows(shell_call(1, "out", script=script), "Cmd", "Args")
        end = {"Offset": len(script.rstrip())}
        measurement = self.shell_graph(PARTIAL_EXIT, {
            "blank.sh": shell_json({"Type": "File"}),
            "empty.sh": shell_json({"Type": "File"}),
            "header.sh": shell_json({"Type": "File"}),
            "main.sh": shell_tree(
                {"Redirs": [{"Word": out}]},
                {"Cmd": {"Type": "CallExpr", "Pos": {"Line": 2}, "End": end, "Assigns": [{"End": end}]}},
            ),
        })["measurement"]
        self.assertEqual(report_value(measurement, "edges"), [])
        self.assertNotIn("outside_extractor", report_object(measurement))

    def test_module_graph_shell_uses_required_field_accessor(self) -> None:
        source = getsource(shell_lang).split("_SHELL_SCHEMA:", 1)[1].split("def measure_edges(", 1)[0]
        self.assertNotIn(".get(", source)

    def test_module_graph_measurement(self) -> None:
        self.configure_graph()
        self.add_file("first.py", "import second\nimport second\n")
        self.add_file("second.py", "")
        self.add_file("note.md", "import first\n")
        report = report_object(self.graph(PARTIAL_EXIT), "measurement")
        measured_edges = [edge("first.py", "second.py", 1), edge("first.py", "second.py", 2)]
        self.assertEqual(report, {
            "modules": ["a.py", "first.py", "second.py"],
            "edges": measured_edges,
            "fan_in": {"first.py": 0, "a.py": 0, "second.py": 1},
            "fan_out": {"first.py": 1, "a.py": 0, "second.py": 0},
            "unresolved": [],
            "reader_refusals": [],
            "providers": [],
            "python_import_roots": [],
            "value": 0,
            "threshold": 0,
            "rules": [
                "ancestor-internal", "cycle", "folder-cycle",
                "program-dependency", "subtree-internal", "suite-import",
            ],
            "tree": {
                "path": ".", "directories": [],
                "files": [{"path": path, "language": "python"} for path in ("a.py", "first.py", "second.py")],
            },
            "directory_rollups": [{
                "depth": 0, "directories": ["."], "cycles": [],
                "edges": [{"source": ".", "target": ".", "edges": measured_edges}],
            }],
        })

    def test_module_graph_elisp_top_level_require(self) -> None:
        self.configure_graph(elisp=True)
        self.add_file("a.el", "\n(require 'b)\n")
        self.add_file("b.el", "(provide 'b)\n")
        self.assert_elisp_outcomes(
            report_object(self.graph(PARTIAL_EXIT), "measurement"), [edge("a.el", "b.el", 2, "require")]
        )

    def test_module_graph_elisp_deferred_require_in_function_body(self) -> None:
        self.configure_graph(elisp=True)
        self.add_file("b.el", "(provide 'b)\n")
        for source, line in (
            ("(defun later ()\n  (require 'b))\n", 2),
            ("(defmacro later ()\n  (let ((value (cond (t (require 'b))))) value))\n", 2),
            ("#'(lambda ()\n    (condition-case nil nil\n      (error `(active ,(require 'b)))))\n", 3),
        ):
            with self.subTest(source=source):
                self.add_file("a.el", source)
                self.assert_elisp_outcomes(report_object(self.graph(PARTIAL_EXIT), "measurement"), [
                    edge("a.el", "b.el", line, "deferred-require"),
                ])

    def test_module_graph_elisp_deferred_require_after_load(self) -> None:
        self.configure_graph(elisp=True)
        self.add_file("a.el", "(with-eval-after-load 'c\n  (require 'b))\n")
        self.add_file("b.el", "(provide 'b)\n")
        self.assert_elisp_outcomes(report_object(self.graph(PARTIAL_EXIT), "measurement"), [
            edge("a.el", "b.el", 2, "deferred-require"),
        ])

    def test_checkout_relative_elisp_load_edges(self) -> None:
        self.configure_graph(elisp=True, suite=True)
        self.add_file("tests/runner.el", (
            "(defconst fixture-root (file-name-directory (or load-file-name buffer-file-name)))\n"
            '(defvar sibling-root (expand-file-name "../fixtures/"\n'
            "                     (file-name-directory (or load-file-name buffer-file-name))))\n"
            "(defun later ()\n"
            '  (load (expand-file-name "init.el" fixture-root) nil t)\n'
            '  (load-file (expand-file-name "setup.el" sibling-root)))\n'
            '(load (expand-file-name "startup" sibling-root))\n'
        ))
        for target in ("tests/init.el", "fixtures/setup.el", "fixtures/startup.el", "init.el"):
            self.add_file(target, "")
        self.assert_elisp_outcomes(report_object(self.graph(PARTIAL_EXIT), "measurement"), [
            edge("tests/runner.el", "fixtures/setup.el", 6, "deferred-path-load"),
            edge("tests/runner.el", "fixtures/startup.el", 7, "path-load"),
            edge("tests/runner.el", "tests/init.el", 5, "deferred-path-load"),
        ])

    def test_elisp_declaration_keeps_the_load_base_of_the_required_definition(self) -> None:
        self.configure_graph(elisp=True)
        self.add_file("fixture-directory.el", (
            "(defconst fixture-root (file-name-directory (or load-file-name buffer-file-name)))\n"
            "(provide 'fixture-directory)\n"
        ))
        self.add_file("loader.el", (
            "(require 'fixture-directory)\n"
            "(defvar fixture-root)\n"
            '(load (expand-file-name "target.el" fixture-root) nil t)\n'
        ))
        self.add_file("target.el", "")
        self.assert_elisp_outcomes(report_object(self.graph(PARTIAL_EXIT), "measurement"), [
            edge("loader.el", "fixture-directory.el", 1, "require"),
            edge("loader.el", "target.el", 3, "path-load"),
        ])

    def test_checkout_relative_elisp_load_selects_only_the_reaching_suite(self) -> None:
        self.configure_graph(elisp=True, suite=True)
        reaching, unrelated = "tests/reaching-suite.el", "tests/unrelated-suite.el"
        self.add_file(reaching, "(require 'fixture-directory)\n(require 'fixture-loader)\n")
        self.add_file(unrelated, "(require 'fixture-directory)\n")
        self.add_file("tests/fixture-directory.el", (
            '(defconst fixture-root (expand-file-name "../startup/"\n'
            "                         (file-name-directory (or load-file-name byte-compile-current-file))))\n"
            "(provide 'fixture-directory)\n"
        ))
        loader = "helpers/nested/loader.el"
        self.add_file(loader, (
            "(require 'fixture-directory)\n"
            "(defun fixture-load ()\n"
            '  (load (expand-file-name "early-init.el" fixture-root) nil t)\n'
            '  (load (expand-file-name "init.el" fixture-root) nil t))\n'
            "(provide 'fixture-loader)\n"
        ))
        self.add_file("startup/early-init.el", "")
        self.add_file("startup/init.el", "(require 'startup-core)\n")
        self.add_file("startup/core.el", "(provide 'startup-core)\n")
        self.add_file("helpers/startup/init.el", "")
        self.commit_all()
        for target in ("startup/early-init.el", "startup/init.el", "startup/core.el"):
            with self.subTest(target=target):
                path = self.repo / target
                original = path.read_text(encoding="utf-8")
                path.write_text(original + "(defconst fixture-answer 2)\n", encoding="utf-8")
                result, document = self.run_json("--only", "module-graph", "--diff-base", "HEAD")
                self.git("restore", "--source=HEAD", "--staged", "--worktree", target)
                self.assertEqual(result.returncode, 1, output(result))
                self.assertEqual(report_strings(document, "changed_paths"), [target])
                rows = report_rows(self.check_by_id(document, "module-graph"), "measurement", "edges")
                pairs = {(report_text(row, "source"), report_text(row, "target")) for row in rows}
                selected = {suite for suite in (reaching, unrelated) if reachable(pairs, suite, target)}
                self.assertEqual(selected, {reaching})
                self.assertIn(edge(loader, "startup/early-init.el", 3, "deferred-path-load"), rows)
                self.assertIn(edge(loader, "startup/init.el", 4, "deferred-path-load"), rows)

    def test_checkout_relative_elisp_load_reports_dynamic_and_missing_targets(self) -> None:
        self.configure_graph(elisp=True)
        self.add_file("runner.el", (
            "(defconst fixture-root (file-name-directory (or load-file-name buffer-file-name)))\n"
            "(defun later (name)\n"
            "  (load (expand-file-name name fixture-root))\n"
            '  (load-file (expand-file-name "missing.el" fixture-root)))\n'
            "(defun shadowed (fixture-root)\n"
            '  (load (expand-file-name "init.el" fixture-root)))\n'
            "(defvar assigned-root (file-name-directory load-file-name))\n"
            '(setq assigned-root (getenv "FIXTURE_DIRECTORY"))\n'
            '(load-file (expand-file-name "init.el" assigned-root))\n'
            "(require 'base-one)\n"
            "(require 'base-two)\n"
            '(load-file (expand-file-name "init.el" conflicting-root))\n'
        ))
        self.add_file("init.el", "")
        for provider in ("base-one", "base-two"):
            self.add_file(f"{provider}.el", (
                "(defconst conflicting-root (file-name-directory load-file-name))\n"
                f"(provide '{provider})\n"
            ))
        report = report_object(self.graph(PARTIAL_EXIT), "measurement")
        self.assertEqual(report_rows(report, "edges"), [
            edge("runner.el", "base-one.el", 10, "require"),
            edge("runner.el", "base-two.el", 11, "require"),
        ])
        dynamic, missing, shadowed, assigned, ambiguous = report_rows(report, "unresolved")
        self.assertEqual(dynamic["line"], 3)
        self.assertIn("computed", report_text(dynamic, "reason"))
        self.assertEqual(missing["line"], 4)
        self.assertIn("no measured target", report_text(missing, "reason"))
        self.assertEqual(shadowed["line"], 6)
        self.assertIn("computed expanded load base", report_text(shadowed, "reason"))
        self.assertEqual(assigned["line"], 9)
        self.assertIn("computed expanded load base", report_text(assigned, "reason"))
        self.assertEqual(ambiguous["line"], 12)
        self.assertIn("ambiguous expanded load base", report_text(ambiguous, "reason"))

    def test_checkout_relative_elisp_load_reports_a_base_outside_the_checkout(self) -> None:
        self.configure_graph(elisp=True)
        self.add_file("init.el", "")
        self.add_file("runner.el", (
            '(defconst fixture-root (expand-file-name "../"\n'
            "                          (file-name-directory (or load-file-name buffer-file-name))))\n"
            "(defun later ()\n"
            '  (load (expand-file-name "init.el" fixture-root) nil t))\n'
            f'(defvar absolute-root "{self.base.as_posix()}/")\n'
            '(load-file (expand-file-name "init.el" absolute-root))\n'
        ))
        report = report_object(self.graph(PARTIAL_EXIT), "measurement")
        self.assertEqual(report_rows(report, "edges"), [])
        outside, absolute = report_rows(report, "unresolved")
        self.assertEqual(outside["line"], 4)
        self.assertIn("base escapes the checkout", report_text(outside, "reason"))
        self.assertEqual(absolute["line"], 6)
        self.assertIn("base is not checkout-relative", report_text(absolute, "reason"))

    def test_module_graph_elisp_deferred_require_cycle(self) -> None:
        self.configure_graph(elisp=True)
        self.add_file("a.el", "(provide 'a)\n(require 'b)\n")
        self.add_file("b.el", "(provide 'b)\n(defun later ()\n  (require 'a))\n")
        finding, = report_rows(self.graph(1), "findings")
        self.assertTrue(report_text(finding, "subject").startswith("Cyclic dependency ("))
        self.assertIn(
            edge("b.el", "a.el", 3, "deferred-require"), report_rows(finding, "measurement", "cycle")
        )

    def test_module_graph_elisp_deferred_body_keeps_other_calls_outside(self) -> None:
        self.configure_graph(elisp=True)
        self.add_file("a.el", (
            "(defun later ()\n"
            "  (provide 'a)\n"
            '  (load "b")\n'
            '  (load-file "b.el")\n'
            "  (require 'b))\n"
        ))
        self.add_file("b.el", "(provide 'b)\n")
        report = self.graph(PARTIAL_EXIT)["measurement"]
        self.assert_elisp_outcomes(report_object(report), [edge("a.el", "b.el", 5, "deferred-require")], [
            {"file": "a.el", "line": line,
             "message": f"{kind} in an unsupported evaluation context is outside the extractor"}
            for line, kind in enumerate(("load", "load-file"), 3)
        ])
        self.assertEqual(report_value(report, "providers"), [{"file": "b.el", "line": 1, "feature": "b"}])

    def test_module_graph_elisp_compile_time_require(self) -> None:
        self.configure_graph(elisp=True)
        self.add_file("a.el", "(eval-when-compile\n  (\n   require 'b))\n")
        self.add_file("b.el", "(provide 'b)\n")
        self.assert_elisp_outcomes(
            report_object(self.graph(PARTIAL_EXIT), "measurement"), [edge("a.el", "b.el", 3, "require")]
        )

    def assert_labels_read(self, source: str, line: int, outside: Sequence[_Row] = ()) -> None:
        self.configure_graph(elisp=True)
        self.add_file("a.el", source)
        self.add_file("b.el", "(provide 'b)\n")
        measurement = report_object(self.graph(PARTIAL_EXIT), "measurement")
        self.assert_elisp_outcomes(measurement, [edge("a.el", "b.el", line, "require")], list(outside))

    def test_module_graph_elisp_compile_time_shared_reader_label(self) -> None:
        self.assert_labels_read((
            "(eval-when-compile\n"
            "  '#1=(alpha beta)\n"
            "  '#1#\n"
            "  (require 'b))\n"
        ), 4)

    def test_module_graph_elisp_shared_require_head(self) -> None:
        self.assert_labelled_require_located(
            "(eval-when-compile\n"
            "  '#1=require\n"
            "  (#1# 'fixture)\n"
            "  (#1# 'fixture))\n",
            [_labelled_code("a.el", 3), _labelled_code("a.el", 4)],
        )

    def test_module_graph_elisp_shared_require_operands(self) -> None:
        self.assert_labelled_require_located(
            "(eval-when-compile\n"
            "  '#1=fixture\n"
            '  \'#2="fixture"\n'
            "  '#3='fixture\n"
            "  (require '#1#)\n"
            "  (require 'fixture #2#)\n"
            "  (require #3#)\n"
            "  '#4=[(require 'fixture) #4#]\n"
            "  '#5=(require 'fixture)\n"
            "  #5#\n"
            '  (require \'fixture "fixture"))\n',
            [
                _outside_row("a.el", 5, "computed require feature"),
                _outside_row("a.el", 6, "computed require filename"), _labelled_code("a.el", 6),
                _outside_row("a.el", 7, "computed require feature"), _labelled_code("a.el", 7),
                _labelled_code("a.el", 10),
            ],
            [edge("a.el", "fixture.el", 11, "require")],
        )

    def assert_labelled_require_located(
        self, source: str, outside: list[_Row], edges: Sequence[_Row] = (),
    ) -> None:
        self.configure_graph(elisp=True)
        self.add_file("a.el", source)
        self.add_file("fixture.el", "(provide 'fixture)\n")
        context = self.graph_context(["a.el", "fixture.el"], ("fixture.el",))
        result = module_graph._run_module_graph(context)
        self.assert_elisp_outcomes(_measurement(result), list(edges), outside)
        self.assertEqual(result.outcome, "fail" if edges else "pass")
        measured = [row.measurement for row in _ratchet_rows(result)]
        self.assertEqual(measured, [{"edge": item} for item in edges])

    def test_module_graph_elisp_compile_time_bare_list_reader_label(self) -> None:
        self.assert_labels_read((
            "(eval-when-compile\n"
            "  #1=(alpha beta)\n"
            "  #1#\n"
            "  (require 'b))\n"
        ), 4, [_labelled_code("a.el", 3)])

    def test_module_graph_elisp_compile_time_symbol_reader_label(self) -> None:
        self.assert_labels_read((
            "(eval-when-compile\n"
            "  #1=alpha\n"
            "  #1#\n"
            "  (require 'b))\n"
        ), 4, [_labelled_code("a.el", 3)])

    def test_module_graph_elisp_compile_time_character_literal(self) -> None:
        self.configure_graph(elisp=True)
        self.add_file("a.el", "(eval-when-compile\n  ?)\n  (require 'b))\n")
        self.add_file("b.el", "(provide 'b)\n")
        self.assert_elisp_outcomes(
            report_object(self.graph(PARTIAL_EXIT), "measurement"), [edge("a.el", "b.el", 3, "require")]
        )

    def test_module_graph_elisp_literal_filename(self) -> None:
        self.configure_graph(elisp=True)
        self.add_file("a.el", '(require \'b "c")\n')
        self.add_file("b.el", "(provide 'b)\n")
        self.add_file("c.el", "(provide 'c)\n")
        self.assert_elisp_outcomes(
            report_object(self.graph(PARTIAL_EXIT), "measurement"), [edge("a.el", "c.el", 1, "require")]
        )

    def test_module_graph_elisp_literal_filename_exact_fallback(self) -> None:
        self.configure_graph(elisp=True)
        self.add_file("a.el", '(require \'b "nested/target.el")\n(require \'b "missing")\n')
        self.add_file("nested/target.el", "")
        self.add_file("b.el", "(provide 'b)\n")
        measurement = self.graph(1)["measurement"]
        self.assert_elisp_outcomes(
            report_object(measurement),
            [edge("a.el", "nested/target.el", 1, "require")],
            [
                {
                    "file": "a.el",
                    "line": 2,
                    "message": ("require filename 'missing' has no measured target"
                                " and is outside the extractor"),
                },
            ],
        )

    def assert_require_outside(self, measurement: _Row, line: int, message: str) -> None:
        self.assert_elisp_outcomes(measurement, [], [
            {"file": "a.el", "line": line, "message": message},
        ])

    def test_module_graph_elisp_require_load_file_name(self) -> None:
        self.configure_graph(elisp=True)
        self.add_file("a.el", "\n(require 'fixture #$)\n")
        self.add_file("fixture.el", "(provide 'fixture)\n")
        context = self.graph_context(["a.el", "fixture.el"])
        result = module_graph._run_module_graph(context)
        self.assert_require_outside(
            _measurement(result), 2, "noncanonical require filename is outside the extractor",
        )

    def test_module_graph_elisp_duplicate_providers(self) -> None:
        self.configure_graph(elisp=True)
        self.add_file("a.el", "\n(require 'fixture)\n")
        self.add_file("fixture.el", "(provide 'fixture)\n")
        self.add_file("other.el", "(provide 'fixture)\n")
        context = self.graph_context(["a.el", "fixture.el", "other.el"])
        result = module_graph._run_module_graph(context)
        self.assert_require_outside(
            _measurement(result), 2,
            "require feature 'fixture' has multiple measured providers and is outside the extractor",
        )

    def test_module_graph_elisp_ambiguous_literal_filename(self) -> None:
        self.configure_graph(elisp=True)
        self.add_file("a.el", "\n(require 'fixture \"fixture.el\")\n")
        self.add_file("fixture.el", "(provide 'fixture)\n")
        self.add_file("fixture.el.el", "")
        context = self.graph_context(["a.el", "fixture.el", "fixture.el.el"])
        stderr = StringIO()
        with redirect_stderr(stderr):
            result = module_graph._run_module_graph(context)
        message = "require filename 'fixture.el' matches multiple measured files and is outside the extractor"
        self.assert_require_outside(_measurement(result), 2, message)
        self.assertEqual(stderr.getvalue(), "")

    def test_module_graph_elisp_file_local_shorthand(self) -> None:
        self.configure_graph(elisp=True)
        self.add_file("a.el", (
            "(require 'f-f)\n"
            "\n"
            ";; Local Variables:\n"
            ';; read-symbol-shorthands: (("f-" . "fixture-"))\n'
            ";; End:\n"
        ))
        self.add_file("fixture-f.el", "(provide 'fixture-f)\n")
        context = self.graph_context(["a.el", "fixture-f.el"], ("fixture-f.el",))
        result = module_graph._run_module_graph(context)
        expected_edge = edge("a.el", "fixture-f.el", 1, "require")
        self.assert_elisp_outcomes(_measurement(result), [expected_edge])
        self.assertEqual(result.outcome, "fail")
        finding, = _ratchet_rows(result)
        self.assertIn("a.el -> fixture-f.el", finding.subject)
        self.assertEqual(finding.location, "a.el:1")
        self.assertEqual(finding.measurement, {"edge": expected_edge})

    def test_module_graph_elisp_feature_identity_survives_serialization(self) -> None:
        self.configure_graph(elisp=True)
        provider = r"caf\351.el"
        self.add_file("a.el", r"(require 'caf\\351)" + "\n")
        self.add_file(provider, r"(provide 'caf\\351)" + "\n")
        self.add_file("decoy.el", b"; -*- coding: raw-text -*-\n(provide 'caf\xe9)\n")
        context = self.graph_context(["a.el", provider, "decoy.el"], (provider,))
        result = module_graph._run_module_graph(context)
        expected_edge = edge("a.el", provider, 1, "require")
        self.assert_elisp_outcomes(_measurement(result), [expected_edge])
        self.assertEqual(result.outcome, "fail")
        finding, = _ratchet_rows(result)
        self.assertIn(f"a.el -> {provider}", finding.subject)
        self.assertEqual(finding.location, "a.el:1")
        self.assertEqual(finding.measurement, {"edge": expected_edge})

    def assert_requires_on_consecutive_lines(self, separator: str) -> None:
        self.configure_graph(elisp=True)
        self.add_file("a.el", f"(require 'fixture){separator}\n(require 'fixture)\n")
        self.add_file("fixture.el", "(provide 'fixture)\n")
        context = self.graph_context(["a.el", "fixture.el"], ("fixture.el",))
        result = module_graph._run_module_graph(context)
        expected_edges = [edge("a.el", "fixture.el", line, "require") for line in (1, 2)]
        self.assert_elisp_outcomes(_measurement(result), expected_edges)
        self.assertEqual(result.outcome, "fail")
        self.assertEqual([finding.location for finding in _ratchet_rows(result)], ["a.el:1", "a.el:2"])
        self.assertEqual(
            [finding.measurement for finding in _ratchet_rows(result)],
            [{"edge": expected_edge} for expected_edge in expected_edges],
        )

    def test_module_graph_elisp_require_after_reader_comment(self) -> None:
        self.assert_requires_on_consecutive_lines(" #! ignored")

    def test_module_graph_elisp_require_after_vertical_tab(self) -> None:
        self.assert_requires_on_consecutive_lines("\v")

    def test_module_graph_elisp_trailing_mixed_line_endings(self) -> None:
        self.configure_graph(elisp=True)
        self.add_file("a.el", b"(require 'fixture-f)\n\r\n")
        self.add_file("fixture-f.el", "(provide 'fixture-f)\n")
        result = module_graph._run_module_graph(self.graph_context(["a.el", "fixture-f.el"]))
        self.assertEqual(result.outcome, "pass", result.diagnostics.error)
        self.assert_elisp_outcomes(_measurement(result), [edge("a.el", "fixture-f.el", 1, "require")])

    def test_module_graph_elisp_mixed_line_endings_before_require(self) -> None:
        self.configure_graph(elisp=True)
        self.add_file("a.el", b"; header\n\r\n(require 'fixture-f)\n")
        self.add_file("fixture-f.el", "(provide 'fixture-f)\n")
        result = module_graph._run_module_graph(self.graph_context(["a.el", "fixture-f.el"]))
        self.assertEqual(result.outcome, "pass", result.diagnostics.error)
        self.assert_elisp_outcomes(_measurement(result), [edge("a.el", "fixture-f.el", 3, "require")])

    def test_module_graph_elisp_require_outcome_invariant(self) -> None:
        self.configure_graph(elisp=True)
        source = "a.el"
        self.add_file(source, (
            "(require 'unique)\n"
            "(eval-when-compile\n"
            "  (\n"
            "   require 'unique nil))\n"
            "(require 'unused \"unique\")\n"
            "(require 'unused \"unique.el\")\n"
            "(require 'unique \"missing\")\n"
            "(require 'unique \"both.el\")\n"
            "(require 'shared)\n"
            "(require (intern \"unique\") (concat \"unique\" \".el\"))\n"
            "(require 'external)\n"
            "(defun later () (require 'unique))\n"
            "`(outer ,(require 'unique))\n"
            "(eval-when-compile (progn (require 'unique)))\n"
            "(load \"unique\")\n"
            "(load-file \"unique.el\")\n"
            "(with-eval-after-load 'external\n"
            "  (require 'external)\n"
            "  (require 'shared)\n"
            '  (require (intern "unique"))\n'
            "  (require '#:unique)\n"
            '  (require \'unused "unique"))\n'
        ))
        targets = {
            "unique.el": "(provide 'unique)\n(progn (provide 'unique))\n",
            "both.el": "(provide 'shared)\n",
            "both.el.el": "(provide 'shared)\n",
        }
        for target, contents in targets.items():
            self.add_file(target, contents)
        result = module_graph._run_module_graph(self.graph_context([source, *targets]))
        expected_edges = [edge(source, "unique.el", line, "require") for line in (1, 4, 5, 6)]
        expected_edges.append(edge(source, "unique.el", 12, "deferred-require"))
        expected_edges.extend(edge(source, "unique.el", line, "path-load") for line in (15, 16))
        expected_edges.append(edge(source, "unique.el", 22, "deferred-require"))
        expected = {
            7: "require filename 'missing' has no measured target and is outside the extractor",
            8: "require filename 'both.el' matches multiple measured files and is outside the extractor",
            9: "require feature 'shared' has multiple measured providers and is outside the extractor",
            10: "require with a computed feature and a computed filename is outside the extractor",
            11: "require feature 'external' has no measured provider and is outside the extractor",
            **dict.fromkeys(
                (13, 14), "require in an unsupported evaluation context is outside the extractor",
            ),
            18: "require feature 'external' has no measured provider and is outside the extractor",
            19: "require feature 'shared' has multiple measured providers and is outside the extractor",
            20: "computed require feature is outside the extractor",
            21: "uninterned require feature is outside the extractor",
        }
        expected_outside = [
            {"file": source, "line": line, "message": message} for line, message in expected.items()
        ]
        self.assert_elisp_outcomes(_measurement(result), expected_edges, expected_outside)
        extra_outside = {"file": source, "line": 1, "message": "require is outside the extractor"}
        with self.assertRaises(AssertionError):
            self.assert_elisp_outcomes(
                {**_measurement(result), "outside_extractor": [extra_outside, *expected_outside]},
                expected_edges, expected_outside,
            )

    def assert_reader_label_refused(
        self, measurement: _Row, source: str, line: int,
        expected_edges: Sequence[_Row],
    ) -> None:
        outside = report_rows(measurement, "outside_extractor") if "outside_extractor" in measurement else []
        self.assertEqual(len(outside), 1, outside)
        message = report_text(outside[0], "message")
        self.assertIn('Invalid read syntax: "#1="', message)
        self.assertTrue(message.endswith("is outside the extractor"), message)
        self.assert_elisp_outcomes(measurement, expected_edges, [
            {"file": source, "line": line, "message": message},
        ])

    def test_module_graph_elisp_file_local_metadata_label_refuses_file(self) -> None:
        self.configure_graph(elisp=True)
        self.add_file("a.el", (
            "(require 'fixture)\n"
            "(provide 'a)\n"
            ";; Local Variables:\n"
            ';; read-symbol-shorthands: #1=(("f-" . "fixture-"))\n'
            ";; End:\n"
        ))
        self.add_file("fixture.el", "(provide 'fixture)\n")
        self.add_file("consumer.el", "(require 'a)\n(require 'fixture)\n")
        context = self.graph_context(["a.el", "consumer.el", "fixture.el"], ("fixture.el",))
        result = module_graph._run_module_graph(context)
        self.assertEqual(result.outcome, "error", result.diagnostics.error)
        expected_edge = edge("consumer.el", "fixture.el", 2, "require")
        outside = report_rows(_measurement(result), "outside_extractor")
        refusal, = report_rows(_measurement(result), "reader_refusals")
        self.assertEqual(outside[1:], [{
            "file": "consumer.el", "line": 1,
            "message": "require feature 'a' has no measured provider and is outside the extractor",
        }])
        self.assert_reader_label_refused(
            {**_measurement(result), "outside_extractor": outside[:1]}, "a.el", 4, [expected_edge],
        )
        self.assertEqual(refusal["line"], 4)
        finding, = _ratchet_rows(result)
        self.assertIn("consumer.el -> fixture.el", finding.subject)
        self.assertEqual(finding.location, "consumer.el:2")
        self.assertEqual(finding.measurement, {"edge": expected_edge})

    def test_module_graph_elisp_truncated_form_refuses_file(self) -> None:
        self.add_file("a.el", "(require 'fixture)\n(provide 'a)\n(")
        self.assert_truncated_elisp_refused(3)

    def assert_truncated_elisp_refused(self, line: int) -> None:
        self.configure_graph(elisp=True)
        self.add_file("fixture.el", "(provide 'fixture)\n")
        self.add_file("consumer.el", "(require 'a)\n")
        context = self.graph_context(["a.el", "consumer.el", "fixture.el"], ("fixture.el",))
        result = module_graph._run_module_graph(context)
        self.assertEqual(result.outcome, "error", result.diagnostics.error)
        self.assertEqual(result.findings, [])
        self.assertEqual(_measurement(result)["edges"], [])
        outside, missing = report_rows(_measurement(result), "outside_extractor")
        refusal, = report_rows(_measurement(result), "reader_refusals")
        self.assertEqual(refusal["line"], line)
        self.assertIn("End of file during parsing", report_text(outside, "message"))
        self.assertTrue(report_text(outside, "message").endswith("is outside the extractor"))
        self.assert_elisp_outcomes(_measurement(result), [], [{
            "file": "a.el", "line": line, "message": outside["message"],
        }, {"file": "consumer.el", "line": 1,
            "message": "require feature 'a' has no measured provider and is outside the extractor"}])
        self.assertEqual(missing["file"], "consumer.el")

    def test_module_graph_elisp_refusal_uses_emacs_signal_line(self) -> None:
        read_signal_line = """
        (with-temp-buffer
          (insert-file-contents "a.el")
          (goto-char (point-min))
          (condition-case nil
              (handler-bind
                  ((end-of-file (lambda (_failure) (princ (line-number-at-pos (point))))))
                (while t (read (current-buffer))))
            (end-of-file nil)))
        """
        for preceding_line in ("", "#! ignored\n"):
            with self.subTest(preceding_line=preceding_line):
                self.add_file("a.el", f"(require 'fixture)\n(provide 'a)\n{preceding_line}(")
                emacs = subprocess.run(
                    ["emacs", "-Q", "--batch", "--eval", read_signal_line],
                    cwd=self.repo, capture_output=True, text=True, check=True,
                )
                self.assert_truncated_elisp_refused(int(emacs.stdout))

    def test_module_graph_elisp_reader_label(self) -> None:
        self.assert_labels_read("(defconst fixture '#1=(alpha beta))\n(require 'b)\n", 2)

    def test_module_graph_elisp_top_level_labelled_require(self) -> None:
        self.assert_labels_read("\n#1=\n(require 'b)\n", 3)

    def test_module_graph_elisp_reader_label_in_char_table(self) -> None:
        table = "#^[#1=alpha nil nil" + " nil" * 65 + "]"
        self.assert_labels_read(f"'{table}\n(require 'b)\n", 2)

    def test_module_graph_elisp_round10_shared_operand_exact(self) -> None:
        self.assert_labelled_provider_located("(progn\n  '#1='fixture\n  (provide #1#))\n")

    def test_module_graph_elisp_round10_char_table_exact(self) -> None:
        table = "#^[nil nil #1#" + " nil" * 65 + "]"
        self.assert_labels_read(f"(eval-when-compile\n  (#1=require 'b)\n  {table})\n", 2)

    def assert_labelled_provider_located(self, decoy_source: str) -> None:
        self.configure_graph(elisp=True)
        self.add_file("a.el", "(require 'fixture)\n")
        self.add_file("fixture.el", "(provide 'fixture)\n")
        self.add_file("decoy.el", decoy_source)
        context = self.graph_context(["a.el", "fixture.el", "decoy.el"], ("fixture.el",))
        result = module_graph._run_module_graph(context)
        expected_edge = edge("a.el", "fixture.el", 1, "require")
        self.assert_elisp_outcomes(
            _measurement(result), [expected_edge], [_labelled_code("decoy.el", 3)],
        )
        self.assertEqual(result.outcome, "fail")
        finding, = _ratchet_rows(result)
        self.assertIn("a.el -> fixture.el", finding.subject)
        self.assertEqual(finding.location, "a.el:1")
        self.assertEqual(finding.measurement, {"edge": expected_edge})

    def test_module_graph_elisp_dotted_literal_filename(self) -> None:
        self.configure_graph(elisp=True)
        self.add_file("a.el", '(require \'dotted-fixture "odd.name")\n')
        self.add_file("odd.name.el", "")
        self.add_file("other.el", "(provide 'dotted-fixture)\n")
        self.assert_elisp_outcomes(
            report_object(self.graph(PARTIAL_EXIT), "measurement"),
            [edge("a.el", "odd.name.el", 1, "require")],
        )

    def test_module_graph_elisp_dotted_literal_filename_with_two_candidates(self) -> None:
        self.configure_graph("""
""", elisp=True)
        self.add_file("a.el", '(require \'dotted-fixture "odd.name")\n')
        self.add_file("odd.name", "#!/usr/bin/env python3\n")
        self.add_file("odd.name.el", "(provide 'dotted-fixture)\n")
        context = self.graph_context(["a.el", "odd.name", "odd.name.el"], ("odd.name.el",))
        result = module_graph._run_module_graph(context)
        self.assert_require_outside(
            _measurement(result), 1,
            "require filename 'odd.name' matches multiple measured files and is outside the extractor",
        )
        self.assertIn("odd.name", array(_measurement(result)["modules"], "modules"))
        self.assertIn("odd.name.el", array(_measurement(result)["modules"], "modules"))
        self.assertEqual(result.outcome, "pass")
        self.assertEqual(result.findings, [])

    def test_module_graph_elisp_noncanonical_literal_filenames(self) -> None:
        self.configure_graph(elisp=True)
        sep = chr(47)
        absolute_operand = sep + "program"
        operands = (
            "", "odd.name" + sep, "program.el" + sep, "a" + sep * 2 + "program",
            absolute_operand, sep.join(("dir", ".")), sep.join(("sub", "dir", "..")),
            sep.join((".", "program")), sep.join(("~", "program")),
            sep.join((chr(36) + "HOME", "program")), sep + ":" + absolute_operand,
        )
        program = "odd.name/.el"
        self.add_file(program, "(provide 'dotted-fixture)\n")
        targets = ["odd.name.el", "program.el", "a/program.el"]
        for path in targets:
            self.add_file(path, "")
        context = self.graph_context(["a.el", program, *targets], (program,))
        self.assert_rejected_require_filenames(context, "dotted-fixture", operands)

    def test_module_graph_elisp_literal_filename_allowlist(self) -> None:
        self.configure_graph(elisp=True)
        rejected = ("hold/~/program", "hold/a:b", "hold/\u212a")
        allowed = "hold/a1.b_c+d-e"
        targets = [f"{operand}.el" for operand in (*rejected, allowed)]
        for target in targets:
            self.add_file(target, "")
        context = self.graph_context(["a.el", *targets])
        self.assert_rejected_require_filenames(context, "fixture", rejected)
        self.add_file("a.el", f'\n(require \'fixture "{allowed}")\n')
        measurement = _measurement(module_graph._run_module_graph(context))
        self.assert_elisp_outcomes(measurement, [edge("a.el", f"{allowed}.el", 2, "require")])
        self.assertNotIn("outside_extractor", measurement)

    def assert_rejected_require_filenames(
        self, context: adapters.AdapterContext, feature: str, operands: tuple[str, ...],
    ) -> None:
        for operand in operands:
            with self.subTest(operand=operand):
                self.add_file("a.el", f'\n(require \'{feature} "{operand}")\n')
                result = module_graph._run_module_graph(context)
                self.assert_require_outside(
                    _measurement(result), 2, "noncanonical require filename is outside the extractor",
                )
                self.assertEqual(result.outcome, "pass")
                self.assertEqual(result.findings, [])

    def test_module_graph_elisp_top_level_progn_provider(self) -> None:
        self.configure_graph(elisp=True)
        self.add_file("a.el", "(require 'b)\n")
        self.add_file("b.el", "(progn (provide 'b) (require 'c))\n")
        self.add_file("c.el", "(provide 'c)\n(progn (progn (provide 'b)))\n")
        self.assert_elisp_outcomes(
            report_object(self.graph(PARTIAL_EXIT), "measurement"),
            [edge("b.el", "c.el", 1, "require")],
            [
                {
                    "file": "a.el",
                    "line": 1,
                    "message": (
                        "require feature 'b' has multiple measured providers and is outside the extractor"
                    ),
                },
            ],
        )

    def test_module_graph_elisp_shared_provide_head(self) -> None:
        self.assert_labelled_provider_located("(progn\n  [#1=provide]\n  (#1# 'fixture))\n")

    def test_module_graph_elisp_uninterned_provider_does_not_hide_edge(self) -> None:
        self.configure_graph(elisp=True)
        self.add_file("a.el", "\n(require 'fixture)\n")
        self.add_file("fixture.el", "(provide 'fixture)\n")
        context = self.graph_context(["a.el", "fixture.el", "decoy.el"], ("fixture.el",))
        expected_edge = edge("a.el", "fixture.el", 2, "require")
        for source in ("\n(\n provide '#:fixture)\n", "(progn\n  (\n   provide '#:fixture))\n"):
            with self.subTest(source=source):
                self.add_file("decoy.el", source)
                result = module_graph._run_module_graph(context)
                self.assert_elisp_outcomes(_measurement(result), [expected_edge], [])
                self.assertEqual(result.outcome, "fail")
                finding, = _ratchet_rows(result)
                self.assertIn("a.el -> fixture.el", finding.subject)
                self.assertEqual(finding.location, "a.el:2")
                self.assertEqual(finding.measurement, {"edge": expected_edge})

    def test_module_graph_elisp_computed_operands(self) -> None:
        self.configure_graph(elisp=True)
        self.add_file("a.el", '(require (intern "b"))\n(require \'b (concat "b" ".el"))\n')
        self.add_file("b.el", "(provide 'b)\n")
        measurement = self.graph(PARTIAL_EXIT)["measurement"]
        self.assert_elisp_outcomes(report_object(measurement), [], [
            {"file": "a.el", "line": 1, "message": "computed require feature is outside the extractor"},
            {"file": "a.el", "line": 2, "message": "computed require filename is outside the extractor"},
        ])

    def test_module_graph_elisp_computed_operands_list_possible_providers(self) -> None:
        self.configure_graph(elisp=True)
        self.add_file("a.el", "(load my-file)\n(require my-feature)\n(require 'defs my-file)\n")
        self.add_file("defs.el", "(provide 'defs)\n")
        measurement = self.graph(PARTIAL_EXIT)["measurement"]
        rows = report_rows(measurement, "unresolved")
        self.assertEqual(
            [(row["line"], row["kind"]) for row in rows],
            [(1, "load"), (2, "require"), (3, "require")],
        )
        self.assertEqual(rows[0]["possible_targets"], ["a.el", "a.py", "defs.el"])
        for row in rows[1:]:
            self.assertEqual(row["possible_targets"], ["defs.el"])

    def test_module_graph_elisp_uninterned_require(self) -> None:
        self.configure_graph(elisp=True)
        self.add_file("a.el", (
            "(require '#:fixture)\n"
            "(eval-when-compile\n"
            "  (\n"
            "   require '#:fixture \"fixture\"))\n"
        ))
        self.add_file("fixture.el", "(provide 'fixture)\n")
        result = module_graph._run_module_graph(self.graph_context(["a.el", "fixture.el"]))
        self.assertEqual(result.outcome, "pass")
        self.assert_elisp_outcomes(_measurement(result), [], [
            {"file": "a.el", "line": line, "message": "uninterned require feature is outside the extractor"}
            for line in (1, 4)
        ])

    def configure_nested_requires_and_loads(self) -> None:
        self.configure_graph(elisp=True)
        self.add_file("a.el", (
            "(defun later () (require 'b))\n"
            "`(outer ,(require 'b))\n"
            "(eval-when-compile (progn (require 'b)))\n"
            '(load "b")\n'
            '(load-file "b.el")\n'
            "(require 'b)\n"
        ))
        self.add_file("b.el", "(provide 'b)\n")

    def assert_nested_requires_and_loads(self, report: _Row) -> None:
        self.assert_elisp_outcomes(report, [
            edge("a.el", "b.el", 1, "deferred-require"),
            edge("a.el", "b.el", 4, "path-load"), edge("a.el", "b.el", 5, "path-load"),
            edge("a.el", "b.el", 6, "require"),
        ], [
            {"file": "a.el", "line": line,
             "message": "require in an unsupported evaluation context is outside the extractor"}
            for line in (2, 3)
        ])

    def test_module_graph_elisp_distinguishes_deferred_and_unsupported_requires(self) -> None:
        self.configure_nested_requires_and_loads()
        self.assert_nested_requires_and_loads(report_object(self.graph(PARTIAL_EXIT), "measurement"))

    def test_module_graph_python_shebang_precedes_elisp_suffix(self) -> None:
        self.configure_graph(elisp=True)
        self.add_file("caller.el", "#!/usr/bin/env python3\nimport dep\n")
        self.add_file("dep.py", "")
        self.add_file("reader.el", "(require 'b)\n")
        self.add_file("b.el", "(provide 'b)\n")
        measurement = self.graph(PARTIAL_EXIT)["measurement"]
        python_edge, *require_edges = report_rows(measurement, "edges")
        self.assertEqual(
            (python_edge["source"], python_edge["target"], python_edge["line"]),
            ("caller.el", "dep.py", 2),
        )
        self.assertEqual(require_edges, [edge("reader.el", "b.el", 1, "require")])
        self.assertEqual(python_edge["kind"], "import")
        self.assert_elisp_outcomes(report_object(measurement), [
            edge("caller.el", "dep.py", 2), edge("reader.el", "b.el", 1, "require"),
        ])

    def test_shell_shebang_controls_graph_and_clone_dispatch(self) -> None:
        self.configure_graph(shell=True)
        comments = '\n[checks.comments]\nadapter = "comments"\n'
        config = self.read_file("quality-gate.toml") + comments + """
[checks.clones]
adapter = "clones"
"""
        (self.repo / "a.py").unlink()
        script = '#!/bin/sh\n""":"\n# shell-only comment\ntrue\n":"""\n'
        self.add_file("polyglot.py", script)
        args_file = self.base / "jscpd-args.txt"
        env = self.install_fake_jscpd(args_file=args_file)

        for commented in (True, False):
            with self.subTest(commented=commented):
                self.write_config(config if commented else config.replace(comments, ""))
                graph = self.shell_graph(
                    PARTIAL_EXIT, {"polyglot.py": shell_tree(shell_call(2, ":", script=script))},
                )
                self.assertEqual(report_value(graph, "measurement", "modules"), ["polyglot.py"])
                loaded = load_config(self.repo)
                _, classes, violations = inventory.Inventory(self.repo, loaded).classify()
                self.assertEqual(violations, [])
                self.assertEqual(classes.languages["polyglot.py"], "bash")
                result, report = self.run_json("--only", "clones", env=env)
                self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
                self.assertEqual(self.check_by_id(report, "clones")["outcome"], "pass")
                arguments = args_file.read_text(encoding="utf-8").splitlines()
                self.assertEqual(arguments[arguments.index("--format") + 1], "bash")
                self.assertEqual(arguments[arguments.index("--") + 1:], ["polyglot.py"])

    def test_clones_keep_language_and_report_path_for_conflicting_basenames(self) -> None:
        shell = "#!/bin/sh\n" + "".join(
            f'printf "value {index} %s\\n" "item {index}"\n' for index in range(20)
        )
        self.add_file("shell/shared.py", shell)
        self.add_file("shared.py", "print(1)\nprint(2)\n" * 20)
        self.add_file("script.sh", shell)
        self.add_file("source-0", "#!/usr/bin/python3\n" + "print('a')\nprint('b')\n" * 20)
        result = clones._measure_clones(
            self.repo,
            {"shell/shared.py": "bash", "shared.py": "python", "script.sh": "bash", "source-0": "python"},
            min_tokens=20,
        )
        self.assertIsNone(result.error)
        self.assertIn(
            {"shell/shared.py", "script.sh"},
            [{location.path for location in finding.locations or ()} for finding in result.findings],
        )

    def graph_context(self, files: list[str], programs: tuple[str, ...] = ()) -> adapters.AdapterContext:
        config = load_config(self.repo)
        check = config.checks["module-graph"]
        if programs:
            spec = check.spec
            assert isinstance(spec, module_graph._GraphSpec)
            check = replace(check, spec=replace(spec, programs=programs))
        classes = dict.fromkeys(files, "python")
        return adapters.AdapterContext(
            self.repo, config, check, files, classes, "check", {}, self.base,
            language_drivers=adapters.language_drivers(),
            inventory_files=files,
        )

    def test_module_graph_selects_configured_classes_from_the_inventory(self) -> None:
        self.configure_graph()
        self.add_file("library.py", "")
        self.add_file("other.py", "")
        context = self.graph_context(["a.py", "library.py", "other.py"])
        context.classes["other.py"] = "doc"
        context = replace(context, files=["a.py"])
        for inventory_files, expected in (
            (context.inventory_files, ["a.py", "library.py"]),
            ([], []),
        ):
            with self.subTest(inventory_files=inventory_files):
                result = module_graph._run_module_graph(replace(context, inventory_files=inventory_files))
                self.assertEqual(_measurement(result)["modules"], expected)

    def test_module_graph_program_dependency(self) -> None:
        self.configure_graph(suite=True)
        self.add_file("library.py", "import guarded\nimport program_cli\n")
        self.add_file("guarded.py", 'if __name__ == "__main__":\n    pass\n')
        self.add_file("program_cli.py", "")
        self.add_file("test_library.py", "import program_cli\n")
        files = ["library.py", "guarded.py", "program_cli.py", "test_library.py"]
        context = self.graph_context(files, ("program_*.py",))
        context.classes["test_library.py"] = "python-test"
        result = module_graph._run_module_graph(context)
        self.assertEqual(result.outcome, "fail")
        finding, = _ratchet_rows(result)
        self.assertIn("library.py -> program_cli.py", finding.subject)
        self.assertEqual(finding.location, "library.py:2")
        self.assertEqual(finding.measurement, {"edge": edge("library.py", "program_cli.py", 2)})

        self.add_file("library.py", "import guarded\n")
        result = module_graph._run_module_graph(context)
        self.assertEqual(result.outcome, "pass")
        self.assertEqual(result.findings, [])
        self.assertEqual(_measurement(result)["edges"], [
            edge("library.py", "guarded.py", 1), edge("test_library.py", "program_cli.py", 1),
        ])

    def test_module_graph_programs_policy(self) -> None:
        self.configure_graph('programs = ["tools/*.py", "cli.py"]\n')
        spec = load_config(self.repo).checks["module-graph"].spec
        assert isinstance(spec, module_graph._GraphSpec)
        self.assertEqual(spec.programs, ("tools/*.py", "cli.py"))
        self.configure_graph('programs = ["cli.py", 1]\n')
        with self.assertRaisesRegex(policy.ConfigError, r"checks\.module-graph\.programs.*expected"):
            load_config(self.repo)

    def test_module_graph_duplicate_require_to_program(self) -> None:
        self.configure_graph(elisp=True)
        self.add_file("a.el", "(require 'b) (require 'b)\n")
        self.add_file("b.el", "(provide 'b)\n")
        context = self.graph_context(["a.el", "b.el"], ("b.el",))
        result = module_graph._run_module_graph(context)
        self.assertEqual(result.outcome, "fail")
        finding, = _ratchet_rows(result)
        expected_edge = edge("a.el", "b.el", 1, "require")
        self.assert_elisp_outcomes(_measurement(result), [expected_edge, expected_edge])
        self.assertEqual(_measurement(result)["value"], 1)
        self.assertEqual(finding.measurement, {"edge": expected_edge})
        self.assertEqual(finding.location, "a.el:1")

    def test_extracted_elisp_lookups_rebind_when_a_provider_appears(self) -> None:
        requests = {
            "caller.el": [{"kind": "feature-lookup", "line": 4, "feature-key": [112], "operand": "p",
                           "description": "require feature 'p'"}],
        }
        missing = elisp_lang._bind_elisp(requests, set(requests))
        self.assertEqual(missing["caller.el"][0]["reason"], "require feature 'p' has no measured provider")
        provider = {"kind": "provider", "line": 1, "feature-key": [112], "feature": "p"}
        current = {**requests, "provider.el": [provider]}
        bound = elisp_lang._bind_elisp(current, set(current))
        self.assertEqual(bound["caller.el"], [{"kind": "require", "line": 4, "target": "provider.el"}])
        self.assertEqual(bound["provider.el"], [{"kind": "provider", "line": 1, "feature": "p"}])

    def test_bounded_report_counts_members_without_losing_diagnostics(self) -> None:
        report: JsonObject = {
            "modules": ["a", "b"], "edges": [edge("a", "b", 1)], "providers": [],
            "fan_in": {"a": 0, "b": 1}, "fan_out": {"a": 1, "b": 0},
            "value": 0, "threshold": 0, "unresolved": [{"file": "b"}],
        }
        self.assertEqual(module_graph.bounded_report(report), {
            "module_count": 2, "edge_count": 1, "provider_count": 0,
            "fan_in_total": 1, "fan_out_total": 1, "value": 0, "threshold": 0,
            "unresolved": [{"file": "b"}],
        })

    def test_module_graph_elisp_launch_failure(self) -> None:
        self.configure_graph(elisp=True)
        self.add_file("a.el", "(provide 'a)\n")
        context = self.graph_context(["a.el"])
        with mock.patch("quality_gate.runner.subprocess.Popen",
                        side_effect=FileNotFoundError("fixture cannot start Emacs")):
            result = module_graph._run_module_graph(context)
        self.assertEqual(result.outcome, "error")
        self.assertEqual(result.diagnostics.error, (
            "cannot read Emacs Lisp module graph for a.el: cannot run command: fixture cannot start Emacs"
        ))

    def test_module_graph_empty_scope(self) -> None:
        self.configure_graph()
        config = load_config(self.repo)
        check = config.checks["module-graph"]
        context = adapters.AdapterContext(
            self.repo, config, check, [], {}, "check", {}, self.base,
            language_drivers=adapters.language_drivers(),
            inventory_files=[],
        )
        result = module_graph._run_module_graph(context)
        self.assertEqual(result.outcome, "pass")
        spec = check.spec
        assert isinstance(spec, module_graph._GraphSpec)
        measurement, cycles, suite_edges, program_edges = _measure_python_graph(self.repo, [], spec)
        self.assertEqual(_measurement(result), {
            **measurement, "tree": {"path": ".", "directories": [], "files": []}, "directory_rollups": [],
            "rules": [
                "ancestor-internal", "cycle", "folder-cycle",
                "program-dependency", "subtree-internal", "suite-import",
            ],
        })
        self.assertEqual((measurement["modules"], cycles, suite_edges), ([], [], []))
        self.assertEqual(program_edges, [])

    def test_repository_module_checks_reject_an_import_cycle(self) -> None:
        name = "module-graph"
        self.write_config(BASE_CONFIG)
        self.declare_check(
            name, "module_graph",
        )
        self.add_file("first.py", "import second\n")
        self.add_file("second.py", "import first\n")
        result, document = self.run_json("--only", name)
        check = self.check_by_id(document, name)
        self.assertEqual(check["outcome"], "fail", output(result))
        self.assertIn("first.py", result.stderr)
        self.assertIn("second.py", result.stderr)
        self.assertEqual(result.returncode, 1, output(result))
        self.assertFalse(check["satisfied"])

    def test_module_graph_measures_this_repository_directly(self) -> None:
        with real_profile():
            spec = load_config(GATE).checks["module-graph"].spec
        assert isinstance(spec, module_graph._GraphSpec)
        self.assertNotIn("suites", spec.__dataclass_fields__)
        self.assertEqual(spec.programs, ())
        self.assertFalse((GATE / "docs").exists())
        pairs = (
            ("tests/test_adapters.py", "tests/support_python_tests.py"),
            ("tests/test_cli.py", "tests/support.py"),
            ("tests/test_speculative_generality.py", "tests/support_speculative_generality.py"),
            ("tests/test_python_mutation.py", "tests/support.py"),
            ("tests/test_shell_crap.py", "tests/support_python_tests.py"),
        )
        modules = list(dict.fromkeys(path for pair in pairs for path in pair))
        measurement, cycles, suite_edges, program_edges = _measure_python_graph(GATE, modules, spec)
        self.assertEqual(cycles, [])
        self.assertEqual(suite_edges, [])
        self.assertEqual(program_edges, [])
        measured_edges = {
            (row["source"], row["target"], row["line"]) for row in report_rows(measurement, "edges")
        }
        for source, target in pairs:
            lines = (GATE / source).read_text(encoding="utf-8").splitlines()
            module = PurePosixPath(target).stem
            prefix = f"from {module} import "
            line, = (index for index, text in enumerate(lines, 1) if text.startswith(prefix))
            self.assertIn((source, target, line), measured_edges)
        self.assertEqual(measurement["value"], 0)

    def declare_check(self, name: str, adapter: str) -> None:
        fixture_policy = self.config_path.read_text(encoding="utf-8")
        table = f"\n[checks.{name}]\n" + f"adapter = {json.dumps(adapter, ensure_ascii=False)}\n"
        self.write_config(fixture_policy + table)

    def assert_continued_python_import(self, statement: str) -> None:
        self.configure_graph(
            'programs = ["pkg/program_test.py"]\n',
            suite=True,
        )
        self.add_file("caller_test.py", statement + "\n\ndef test_fixture():\n    pass\n")
        self.add_file("pkg/__init__.py", "")
        self.add_file("pkg/program_test.py", "import caller_test\n\n\ndef test_fixture():\n    pass\n")
        result, document = self.run_json("--only", "module-graph")
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(document, "module-graph")
        self.assertEqual(check["outcome"], "fail")
        self.assertEqual(report_value(check, "measurement", "value"), 4)
        forward = edge("caller_test.py", "pkg/program_test.py", 1)
        reverse = edge("pkg/program_test.py", "caller_test.py", 1)
        witness = [forward, reverse]
        occurrences = [forward, forward, reverse]
        self.assertEqual(report_value(check, "measurement", "edges"), occurrences)
        direct, *_ = _measure_python_graph(
            self.repo, ["a.py", "caller_test.py", "pkg/__init__.py", "pkg/program_test.py"],
            module_graph._GraphSpec(("pkg/program_test.py",)),
        )
        self.assertEqual(direct["edges"], occurrences)
        expected: list[tuple[str, Sequence[_Row], _Row]] = [
            (
                "Cyclic import (caller_test.py -> pkg/program_test.py -> caller_test.py), "
                "component [caller_test.py, pkg/program_test.py]",
                witness, {"component": ["caller_test.py", "pkg/program_test.py"], "cycle": witness},
            ),
            ("Suite import (caller_test.py -> pkg/program_test.py) at line 1", [forward], {"edge": forward}),
            ("Suite import (pkg/program_test.py -> caller_test.py) at line 1", [reverse], {"edge": reverse}),
        ]
        self.assert_legacy_graph_findings(check, result, expected)

    def assert_legacy_graph_findings(
        self,
        check: _Row,
        result: subprocess.CompletedProcess[str],
        expected: Sequence[tuple[str, Sequence[_Row], _Row]],
    ) -> None:
        findings, diagnostics = [], []
        for name, rows, measurement in expected:
            location = ", ".join(f"{row['source']}:{row['line']}" for row in rows)
            prefix = name.split(" ", 1)[0]
            rule = {
                "Cyclic": "cycle", "Suite": "suite-import", "Dependency": "program-dependency",
            }[prefix]
            findings.append({
                "subject": name, "rule": f"module_graph/{rule}", "kind": "metric",
                "value": 1, "threshold": 0,
                "blocking": True,
                "location": location, "locations": locations(rows), "measurement": measurement,
            })
            diagnostics.append(
                f"check: module-graph: module_graph/{rule}: metric: {name}: "
                f"value 1 exceeds threshold 0 (bound 0) at {location}"
            )
        self.assertEqual([row for row in report_rows(check, "findings")
                          if "rule" not in report_object(row, "measurement")], findings)
        self.assertIn("check: module-graph: failed (", result.stderr)
        finding_lines = [
            line for line in result.stderr.splitlines()
            if line.startswith("check: module-graph: module_graph/") and '["' not in line
        ]
        self.assertEqual(finding_lines, diagnostics)

    def assert_rollups(self, report: Sequence[_Row], leaves: list[str], occurrences: Sequence[_Row]) -> None:
        parts = {name: name.split("/")[:-1] for name in leaves}
        depths = list(range(max(map(len, parts.values())) + 1)) if parts else []
        self.assertEqual([row["depth"] for row in report], depths, "missing or extra rollup levels")
        for depth, row in zip(depths, report, strict=True):
            by_file = {name: "/".join(folders[:depth]) or "." for name, folders in parts.items()}
            directories = set(by_file.values())
            self.assertEqual(row["directories"], sorted(directories), f"directories at depth {depth}")
            groups: defaultdict[tuple[str, str], list[_Row]] = defaultdict(list)
            for item in occurrences:
                groups[by_file[report_text(item, "source")], by_file[report_text(item, "target")]].append(
                    item
                )
            observed = {(group["source"], group["target"]): report_rows(group, "edges")
                        for group in report_rows(row, "edges")}
            self.assertEqual(
                [(group["source"], group["target"]) for group in report_rows(row, "edges")], sorted(groups),
            )
            for pair, expected in groups.items():
                self.assert_edge_rows(observed[pair], expected, f"rollup group {pair} at depth {depth}")
            pairs = {(source, target) for source, target in groups if source != target}
            components = {
                frozenset(other for other in directories
                          if reachable(pairs, node, other) and reachable(pairs, other, node))
                for node in directories
            }
            cyclic = {component for component in components if len(component) > 1}
            self.assertEqual(
                [cycle["component"] for cycle in report_rows(row, "cycles")], sorted(map(sorted, cyclic))
            )
            for cycle in report_rows(row, "cycles"):
                component = {json_field(part, str, "component") for part in report_array(cycle, "component")}
                supporting = [
                    item for source, target in pairs if {source, target} <= component
                    for item in groups[source, target]
                ]
                self.assert_edge_rows(
                    report_rows(cycle, "edges"), supporting, f"cycle {sorted(component)} at depth {depth}",
                )

    def assert_tree_leaves(self, tree: _Row) -> list[str]:
        config = load_config(self.repo)
        files, classes, violations = inventory.Inventory(self.repo, config).classify()
        self.assertEqual(violations, [])
        languages = inventory.source_languages(self.repo, files, classes)
        expected = {(path, kind) for path, kind in languages.items() if kind in {"python", "lisp", "bash"}}
        pending = [tree]
        leaves = []
        directories = []
        while pending:
            directory = pending.pop()
            directories.append(directory["path"])
            for key in ("directories", "files"):
                paths = [report_text(row, "path") for row in report_rows(directory, key)]
                self.assertEqual(paths, sorted(paths), f"{key} in {directory['path']}")
            for child in report_rows(directory, "directories"):
                self.assertEqual(str(PurePosixPath(report_text(child, "path")).parent), directory["path"])
            for leaf in report_rows(directory, "files"):
                self.assertEqual(str(PurePosixPath(report_text(leaf, "path")).parent), directory["path"])
                leaves.append((leaf["path"], leaf["language"]))
            pending.extend(report_rows(directory, "directories"))
        self.assertCountEqual(leaves, expected, "missing or extra inventory leaves")
        self.assertCountEqual(directories, {".", *(
            str(parent) for path, _ in expected for parent in PurePosixPath(path).parents
        )}, "missing or extra inventory directories")
        return sorted(path for path, _ in expected)

    def assert_unbaselined_tree_cycles(
        self, occurrences: Sequence[_Row], unresolved: Sequence[_Row], evidence_label: str,
        *, env: dict[str, str] | None = None,
    ) -> None:
        check = self.tree(1, env=env)
        self.assertEqual(check["outcome"], "fail", check.get("reason"))
        report = check["measurement"]
        self.assert_edge_rows(report_rows(report, "edges"), occurrences)
        self.assert_edge_rows(report_rows(report, "unresolved"), unresolved, evidence_label)
        cycle, = report_rows(check, "findings")
        self.assertEqual(check["metric_version"], "module-graph/4")
        self.assertTrue(cycle["blocking"])
        self.assertTrue(report_rows(cycle, "measurement", "cycle"))

    def cycle_fixture(
        self, shift: int, *, extra: bool = False
    ) -> tuple[dict[str, runner.RunResult], list[dict[str, str | int]]]:
        python, shell, lisp = "apps/start.py", "scripts/link.sh", "lisp/core.el"
        prefix = "\n" * shift
        self.add_file(python, prefix + "import runpy\nrunpy.run_path('../scripts/link.sh')\n")
        script = prefix + ". ../lisp/core.el\n"
        self.add_file(shell, script)
        self.add_file(lisp, prefix + '(load-file "../apps/start.py")\n'
                      "(require 'loop) (require 'loop) (load-file \"core.el\")\n(provide 'loop)\n"
                      + ('(require \'file "apps/start.py")\n' if extra else ""))
        occurrences = [
            edge(python, shell, shift + 2, "path-load"),
            edge(shell, lisp, shift + 1, "source"),
            edge(lisp, python, shift + 1, "path-load"),
            edge(lisp, lisp, shift + 2, "require"),
            edge(lisp, lisp, shift + 2, "require"),
            edge(lisp, lisp, shift + 2, "path-load"),
        ]
        if extra:
            occurrences.append(edge(lisp, python, shift + 4, "require"))
        statement = shell_call(shift + 1, ".", "../lisp/core.el", script=script)
        return {shell: shell_tree(statement)}, occurrences

    def test_module_graph_multiline_from_import_preserves_legacy_findings(self) -> None:
        statement = "from pkg.program_test import (\n    first as one,\n    first as two,\n)\n"
        self.assert_continued_python_import(statement)

    def test_module_graph_backslash_continued_import_preserves_legacy_findings(self) -> None:
        continuation = "\\\n"
        self.assert_continued_python_import(f"import {continuation}    pkg.program_test, pkg.program_test\n")

    def test_module_graph_elisp_reports_nested_requires_and_resolves_loads(self) -> None:
        self.configure_nested_requires_and_loads()
        check = self.graph(PARTIAL_EXIT)
        self.assert_nested_requires_and_loads(report_object(check, "measurement"))
        self.assertIn("folder-cycle", report_array(check, "measurement", "rules"))

    def test_module_graph_elisp_walks_expression_positions(self) -> None:
        self.maxDiff = None
        self.configure_graph(elisp=True)
        declarations: tuple[tuple[str, list[tuple[str, str]]], ...] = (
            ('(let ((load "data")) load)', []),
            ('(defun example (require name) require)', []),
            ('(let* ((load-file (load "init"))) (load-file "body.el"))',
             [("load", "init"), ("load-file", "body.el")]),
            ('(defun later (load name) (load "body") (load "body"))',
             [("load", "body"), ("load", "body")]),
            ('(defmacro later (load-file name) (load-file "macro.el"))', [("load-file", "macro.el")]),
            ('#\'(lambda (require name) (load "lambda"))', [("load", "lambda")]),
            ('(let ((load \'(load "inert"))) \'(load-file "inert.el"))', []),
            ('(condition-case load (load "protected") '
             '((load require) "data") (error (load-file "handler.el") (load "handler")))',
             [("load", "protected"), ("load-file", "handler.el"), ("load", "handler")]),
            ('(cond (load "inert") (require \'(load "quoted")))', []),
            ('(cond ((load "predicate") (load "body")) (t (load-file "fallback.el")))',
             [("load", "predicate"), ("load", "body"), ("load-file", "fallback.el")]),
            ("(progn (progn (provide 'deep)))", [("provide", "deep")]),
            ("(unknown (load \"inert\"))", []),
            ('`(outer `(inner ,(load "inert") ,,(load "active")) ,@(load "splice"))',
             [("load", "active"), ("load", "splice")]),
        )
        self.add_file("caller.el", "\n".join(form for form, _ in declarations) + "\n")
        report = self.graph(PARTIAL_EXIT)["measurement"]
        self.assertEqual(report_value(report, "edges"), [])
        expected = []
        for line, (_, calls) in enumerate(declarations, 1):
            for kind, operand in calls:
                if kind == "provide":
                    continue
                reason = f"{kind} in an unsupported evaluation context"
                expected.append({"file": "caller.el", "line": line, "kind": kind, "operand": operand,
                                 "reason": reason, "message": f"{reason} is outside the extractor",
                                 "possible_targets": []})
        self.assert_edge_rows(report_rows(report, "unresolved"), expected, "Emacs unresolved occurrences")

    def test_module_graph_same_line_kind_collisions_preserve_legacy_findings(self) -> None:
        self.configure_graph(
            'programs = ["program-test.el"]\n', elisp=True, suite=True,
        )
        caller, program = "caller-test.el", "program-test.el"
        self.add_file(
            caller,
            "(load-file \"program-test.el\") (require 'program-test \"program-test.el\")\n"
            "(ert-deftest fixture-caller () t)\n",
        )
        self.add_file(
            program,
            "(require 'caller-test \"caller-test.el\")\n(ert-deftest fixture-program () t)\n",
        )
        result, document = self.run_json("--only", "module-graph")
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(document, "module-graph")
        self.assertEqual(check["outcome"], "fail")
        forward = edge(caller, program, 1, "require")
        reverse = edge(program, caller, 1, "require")
        self.assertEqual(report_value(check, "measurement", "edges"), [
            edge(caller, program, 1, "path-load"), forward, reverse,
        ])
        witness = [forward, reverse]
        self.assertEqual(report_value(check, "measurement", "value"), 3)
        self.assert_legacy_graph_findings(check, result, [
            (
                "Cyclic require (caller-test.el -> program-test.el -> caller-test.el), "
                "component [caller-test.el, program-test.el]",
                witness, {"component": [caller, program], "cycle": witness},
            ),
            ("Suite require (caller-test.el -> program-test.el) at line 1", [forward], {"edge": forward}),
            ("Suite require (program-test.el -> caller-test.el) at line 1", [reverse], {"edge": reverse}),
        ])

    def test_module_graph_dependency_occurrence_coverage(self) -> None:
        self.maxDiff = None
        self.configure_graph(elisp=True, shell=True)
        caller = "client/main.py"
        shell = "scripts/main.sh"
        lisp = "editor/client.el"
        imports = [
            ("import deep.api", ["deep/api.py"]),
            ("from deep import api, exported", ["deep/api.py", "deep/__init__.py"]),
            ("import shadow", ["shadow.py"]),
            ("import nearby", ["client/nearby.py"]),
            ("import unique_origin", []),
            ("from ... import x", []),
            ("runpy.run_path('missing'); runpy.run_path('missing')", []),
        ]
        self.add_file(caller, "\n".join(statement for statement, _ in imports) + "\n")
        for target in ("deep/api.py", "deep/__init__.py", "shadow.py", "client/shadow.py",
                       "client/nearby.py", "deps/lib/unique_origin.py"):
            self.add_file(target, "")
        expected_edges = [
            edge(caller, line_target, line)
            for line, (_, targets) in enumerate(imports, 1)
            for line_target in targets
        ]
        expected_unresolved: list[tuple[str, int, str, str, str, list[str] | None]] = [
            (
                caller, 7, "path-load", "runpy.run_path",
                "requires a direct, unaliased top-level import runpy", [],
            ),
        ] * 2

        destination = "scripts/tool space.sh"
        escaped_path = r"./tool\ space.sh"
        variable = {"Type": "ParamExp", "Short": True, "Param": {"Value": "target"}}
        computed = "path word is computed or cannot be verified"
        shell_declarations = [
            (
                (('sou"rc"e', [shell_literal("sou"), shell_quote("rc"), shell_literal("e")]),
                 ("'./tool space.sh'", [{"Type": "SglQuoted", "Value": "./tool space.sh"}])),
                ("source", destination), None,
            ),
            (("sh", "-e", "--", (escaped_path, [shell_literal(escaped_path)])), None,
             ("execute", escaped_path, computed)),
            (("source", ('"$target"', [shell_quote(variable)])), None,
             ("source", '"$target"', computed)),
            (("sh", "-s", "./tool"), None, None),
            (("sh",), None, None),
            (("sh", "--"), None, None),
            (("sh", "-c", "inline"), None, None),
            (("sh", "-c"), None, None),
            (("source",), None, ("source", None, "path operand is missing")),
            (("sh", "--", ('"$target"', [shell_quote(variable)])), None, ("execute", '"$target"', computed)),
            (("sh", "--unknown", "script.sh"), None, ("execute", "script.sh", "path has no measured target")),
            ((('"$target"', [shell_quote(variable)]),), None, ("execute", '"$target"', computed)),
            (("sh", "./utility.sh"), ("execute", "scripts/utility.sh"), None),
        ]
        script = "".join(
            " ".join(word if isinstance(word, str) else word[0] for word in words) + "\n"
            for words, _, _ in shell_declarations
        )
        self.add_file(shell, script)
        self.add_file(destination, "")
        self.add_file("scripts/utility.sh", "")
        statements = []
        for lineno, (words, resolved, unresolved) in enumerate(shell_declarations, 1):
            statements.append(shell_call(lineno, *words, script=script))
            if resolved:
                kind, target = resolved
                expected_edges.append(edge(shell, target, lineno, kind))
            if unresolved:
                targets: list[str] | None = None if unresolved[2] == computed else []
                expected_unresolved.append((shell, lineno, *unresolved, targets))

        lisp_declarations = [
            ('(load "editor/lib")', "editor/lib.el", None),
            ('(load-file "lib.el")', "editor/lib.el", None),
            ('(eval-when-compile (load-file "../scripts/tool space.sh"))', destination, None),
            ('(load "editor/lib" nil nil t)', None,
             ("load", "editor/lib", "load filename 'editor/lib' has no measured target", [])),
            ('(load "editor/lib.el" nil nil t t)', "editor/lib.el", None),
            ('(load "editor/lib" nil nil flag)', None,
             ("load", "editor/lib", "load with unsupported arguments", ["editor/lib.el"])),
            ('(defun later () (load-file "lib.el"))', None,
             ("load-file", "lib.el", "load-file in an unsupported evaluation context", ["editor/lib.el"])),
            ('\'(load "editor/lib")', None, None),
            ('(load "editor/both.el")', None,
             ("load", "editor/both.el", "load filename 'editor/both.el' matches multiple measured files",
              ["editor/both.el", "editor/both.el.el"])),
            ('(load-file . "lib.el")', None,
             ("load-file", "nil", "load-file with unsupported arguments", None)),
            ('(load "editor/spaced name")', "editor/spaced name.el", None),
            ('(load-file "$HOME/lib.el")', None,
             ("load-file", "$HOME/lib.el", "load-file with an unusable filename", [])),
        ]
        self.add_file(lisp, "\n".join(line for line, _, _ in lisp_declarations) + "\n")
        for name in ("editor/lib.el", "editor/both.el", "editor/both.el.el", "editor/spaced name.el"):
            self.add_file(name, "")
        for lineno, (_, target_path, problem) in enumerate(lisp_declarations, 1):
            if target_path:
                expected_edges.append(edge(lisp, target_path, lineno, "path-load"))
            if problem:
                expected_unresolved.append((lisp, lineno, *problem))
        with self.mock_shell_parser({
            shell: shell_tree(*statements), destination: shell_tree(), "scripts/utility.sh": shell_tree(),
        }):
            measurement = self.graph(1)["measurement"]
        self.assert_edge_rows(report_rows(measurement, "edges"), expected_edges)
        rows = []
        for file, line, kind, operand, reason, targets in expected_unresolved:
            if kind == "path-load":
                message = f"unresolved path load {operand}: {reason}"
            elif kind in {"source", "execute"} and reason == "path has no measured target":
                message = f"shell {kind}: unresolved path {operand!r}"
            elif kind in {"source", "execute"}:
                message = f"shell {kind}: target is outside the parser"
            else:
                conjunction = " and" if " filename '" in reason else ""
                message = f"{reason}{conjunction} is outside the extractor"
            rows.append({"file": file, "line": line, "kind": kind, "operand": operand,
                         "reason": reason, "message": message,
                         "possible_targets": (
                             report_array(measurement, "modules") if targets is None else targets
                         )})
        self.assert_edge_rows(report_rows(measurement, "unresolved"), rows, "unresolved occurrences")
        self.assertEqual(report_value(measurement, "python_import_roots"), [])
        self.assert_edge_rows(report_rows(measurement, "outside_extractor"), [
            {key: row[key] for key in ("file", "line", "message")} for row in rows
        ], "outside extractor diagnostics")

    def test_module_graph_inventory_and_rollups(self) -> None:
        self.configure_graph()
        fixtures = {
            "left/start.py": [("import right.end", "right/end.py")],
            "left/nested/end.py": [],
            "right/end.py": [],
            "right/start.py": [("import left.nested.end", "left/nested/end.py")],
            "deep/unused/directory/lonely.py": [],
            "root_import.py": [("import left.start", "left/start.py"), ("import right.end", "right/end.py")],
        }
        expected: list[_Row] = []
        for source, declarations in fixtures.items():
            self.add_file(source, "\n".join(line for line, _ in declarations) + "\n")
            expected.extend(edge(source, target, line) for line, (_, target) in enumerate(declarations, 1))
        self.commit_all()
        self.add_file("a.py", "print('changed')\n")
        check = self.tree(1, "--diff-base", "HEAD")
        report = check["measurement"]
        leaves = self.assert_tree_leaves(report_object(report, "tree"))
        self.assertEqual(report_value(report, "modules"), leaves)
        self.assertEqual(set(report_object(check, "selection", "selected")), set(leaves))
        self.assertEqual(report_value(check, "selection", "left_out"), {})
        self.assertEqual(check["metric_version"], "module-graph/4")
        self.assertEqual(check["location_coverage"], "complete")
        self.assert_edge_rows(report_rows(report, "edges"), expected)
        self.assertEqual(report_value(report, "unresolved"), [])
        self.assertEqual(report_value(report, "fan_in"), {
            name: len({row["source"] for row in expected if row["target"] == name}) for name in leaves
        })
        self.assertEqual(report_value(report, "fan_out"), {
            name: len({row["target"] for row in expected if row["source"] == name}) for name in leaves
        })
        self.assert_rollups(report_rows(report, "directory_rollups"), leaves, expected)
        self.assertTrue(report_value(report_array(report, "directory_rollups")[1], "cycles"))
        self.assertCountEqual(
            [report_value(row, "measurement", "rule") for row in report_rows(check, "findings")],
            ["folder-cycle"] + ["subtree-internal"] * 4,
        )

    def test_module_graph_and_tree_share_completed_extraction(self) -> None:
        self.write_config(
            BASE_CONFIG + '[checks.module-graph]\nadapter = "module_graph"\n'
            'classes = ["python"]\n'
        )
        with self.assertRaisesRegex(policy.ConfigError, r"checks\.module-graph\.classes: unknown key"):
            load_config(self.repo)
        self.configure_graph(elisp=True)
        self.declare_check("wide-graph", "module_graph")
        self.add_file("a.py", "runpy.run_path('missing'); runpy.run_path('missing')\n")
        self.add_file("provider.el", "(provide 'fixture)\n")
        with mock.patch.object(module_graph, '_dependencies', wraps=module_graph._dependencies) as extract:
            result, document = self.run_json("--only", "wide-graph", "module-graph")
        self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
        extract.assert_called_once()
        self.assertEqual(extract.call_args.args[1], {"a.py": "python", "provider.el": "lisp"})
        graph, tree = [
            self.check_by_id(document, check)["measurement"] for check in ("module-graph", "wide-graph")
        ]
        for field in ("modules", "edges", "unresolved", "outside_extractor", "python_import_roots",
                      "reader_refusals", "providers"):
            self.assertEqual(report_object(graph).get(field), report_object(tree).get(field), field)
        repeated = ["runpy.run_path", "runpy.run_path"]
        self.assertEqual([row["operand"] for row in report_rows(tree, "unresolved")], repeated)
        original_diagnostic = "a.py:1: unresolved path load runpy.run_path"
        self.assertEqual(result.stderr.count(original_diagnostic), 0)
        for identifier in ("module-graph", "wide-graph"):
            row = self.check_by_id(document, identifier)
            self.assertEqual(len(report_rows(row, "measurement", "unresolved")), 2)

    def declare_rewrite_command(self, path: str, replacement: str, status: int = 0) -> None:
        from quality_gate import gate_result, runner

        @dataclass(frozen=True)
        class _RewriteSpec:
            path: str
            replacement: str
            status: int

        def parse(
            raw: policy.RawTable, _root: Path, policy_path: Path, full_key: str,
        ) -> policy.ParsedSpec:
            table = policy.PolicyTable(raw, policy_path, full_key)
            return policy.ParsedSpec(
                _RewriteSpec(table.string("path"), table.string("replacement"), table.integer("status")),
                "rewrite/1", ("static",),
            )

        def run(context: adapters.AdapterContext) -> CheckResult:
            spec = context.check.spec
            assert isinstance(spec, _RewriteSpec)
            (context.root / spec.path).write_text(spec.replacement, encoding="utf-8")
            check_run = gate_result.CheckRun(context.check, context.prefix)
            diagnostics = runner.Diagnostics(exit_code=spec.status)
            if spec.status == 0:
                return check_run.result("pass", diagnostics=diagnostics)
            return check_run.result("fail", diagnostics=diagnostics, reason="rewrite status")

        descriptor = replace(
            adapters.ADAPTERS["source_chars"], name="rewrite-fixture",
            keys=("path", "replacement", "status"), parse=parse, run=run,
        )
        self.enterContext(mock.patch.dict(adapters.ADAPTERS, {descriptor.name: descriptor}))
        reason = 'reasons.status = "exercise a rewrite check"\n'
        self.write_config(self.read_file("quality-gate.toml") + f"""
[checks.rewrite]
adapter = "rewrite-fixture"
path = {json.dumps(path)}
replacement = {json.dumps(replacement)}
status = {status}
{reason}""")

    def test_graph_consumers_reread_sources_after_command_dispatch(self) -> None:
        for status in (0, 7):
            with self.subTest(status=status):
                self.configure_graph()
                self.declare_rewrite_command("driver.py", "import after\n", status)
                self.declare_check(
                    "wide-graph", "module_graph",
                )
                self.add_file("driver.py", "import before\n")
                for name in ("before.py", "after.py"):
                    self.add_file(name, "")
                self.add_file("diagnostic.py", "run_path('missing')\n")
                with mock.patch.object(
                    module_graph, '_dependencies', wraps=module_graph._dependencies,
                ) as extract:
                    result, document = self.run_json("--only", "module-graph", "rewrite", "wide-graph")
                self.assertEqual(result.returncode, PARTIAL_EXIT if status == 0 else 1, output(result))
                self.assertEqual(extract.call_count, 2, result.stderr)
                self.assertEqual(extract.call_args_list[0].args[1], extract.call_args_list[1].args[1])
                rewrite = self.check_by_id(document, "rewrite")
                self.assertEqual(report_value(rewrite, "diagnostics", "exit_code"), status)
                for identifier, target in (("module-graph", "before.py"), ("wide-graph", "after.py")):
                    graph = self.check_by_id(document, identifier)
                    self.assertEqual(
                        report_value(graph, "measurement", "edges"), [edge("driver.py", target, 1)]
                    )
                self.assertEqual(result.stderr.count("diagnostic.py:1: unresolved path load"), 0)
                for identifier in ("module-graph", "wide-graph"):
                    graph = self.check_by_id(document, identifier)
                    self.assertEqual(
                        len(report_rows(graph, "measurement", "unresolved")), 1,
                    )

    def test_measure_tree_preserves_occurrences_in_advisory_cycles(self) -> None:
        forward = module_graph.Edge("left/a.sh", "right/b.py", 1, "source")
        reverse = module_graph.Edge("right/c.py", "left/a.sh", 1, "path-load")
        self_loop = module_graph.Edge("left/a.sh", "left/a.sh", 2, "source")
        edges = [forward, forward, reverse, self_loop]
        languages = {"left/a.sh": "bash", "right/b.py": "python", "right/c.py": "python"}
        extraction = module_graph.Extraction(
            sorted(languages), edges, module_graph.DependencyEvidence(python_import_roots=()),
        )
        self.configure_graph(elisp=True, shell=True)
        for path in languages:
            self.add_file(path, "")
        with mock.patch.object(module_graph, "read_graph", return_value=extraction):
            result = module_graph._run_module_graph(self.graph_context(list(languages)))
        report = _measurement(result)
        cycle, = [finding.measurement["cycle"] for finding in _ratchet_rows(result)
                  if finding.measurement is not None and "cycle" in finding.measurement]
        self.assertEqual(cycle, [self_loop.to_json()])
        self.assertEqual(report["value"], 4)
        occurrences = [item.to_json() for item in edges]
        self.assert_edge_rows(report_rows(report, "edges"), occurrences)
        self.assert_rollups(report_rows(report, "directory_rollups"), sorted(languages), occurrences)

    def test_module_graph_runner_reports_refusals_from_multiple_readers(self) -> None:
        self.configure_graph(elisp=True)
        self.commit_all()
        self.add_file("broken.el", "(provide 'broken)\n(")
        self.add_file("broken.py", "import (\n")
        result, document = self.run_json("--only", "module-graph", "--diff-base", "HEAD")
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(document, "module-graph")
        self.assertEqual(check["outcome"], "error")
        self.assertEqual(check["metric_version"], "module-graph/4")
        refusals = report_rows(check, "measurement", "reader_refusals")
        self.assertEqual([(row["file"], row["line"], row["stage"]) for row in refusals], [
            ("broken.el", 2, "reader"), ("broken.py", 1, "reader"),
        ])
        self.assertEqual(report_value(check, "measurement", "providers"), [])
        for row in refusals:
            self.assertIn(
                f"check: module-graph: {row['file']}:{row['line']}: {row['message']}", result.stderr,
            )

    def test_module_graph_reports_acyclic_private_package_dependencies(self) -> None:
        self.configure_graph(elisp=True)
        self.add_file("pkg/__init__.py", "")
        self.add_file("pkg/_nested/__init__.py", "")
        self.add_file("pkg/_nested/_hidden.py", "")
        self.add_file("a.py", "import pkg._nested._hidden\n")
        self.add_file("outside.el", '(load-file "pkg/_nested/__init__.py")\n')
        self.add_file("pkg/_nested/caller.el", '(load-file "_hidden.py")\n')
        check = self.tree(1)
        report = check["measurement"]
        self.assert_edge_rows(report_rows(report, "edges"), [
            edge("a.py", "pkg/_nested/_hidden.py", 1),
            edge("outside.el", "pkg/_nested/__init__.py", 1, "path-load"),
            edge("pkg/_nested/caller.el", "pkg/_nested/_hidden.py", 1, "path-load"),
        ])
        self.assertEqual(
            [report_value(row, "measurement", "rule") for row in report_rows(check, "findings")],
            ["subtree-internal", "subtree-internal"],
        )
        self.assertEqual(report_value(report, "value"), 2)
        self.assertNotIn("boundary_incomplete", report_object(report))

    def test_module_graph_shell_continued_heads(self) -> None:
        self.configure_graph(shell=True)
        caller, target = "caller.sh", "target.sh"
        continuation = "\\\n"
        continued_operand = f"./tar{continuation}get.sh"
        escaped_head = f'"sou\\{continuation}rce"'
        computed = "path word is computed or cannot be verified"
        directory_word = f'"${{BASH_SOURCE%/*}}{continuation}{os.sep}{target}"'
        declarations = (
            (f"sou{continuation}rce ./target.sh", "source", None),
            (f'"sou{continuation}rce" ./target.sh', "source", None),
            (f'"sou"{continuation}rce ./target.sh', "source", None),
            (f".{continuation} ./target.sh", "source", None),
            (f'"ba{continuation}sh" ./target.sh', "execute", f'"ba{continuation}sh"'),
            (continued_operand, "execute", continued_operand),
            (directory_word, "execute", directory_word),
            (f"'sou{continuation}rce' ./target.sh", "execute", f"'sou{continuation}rce'"),
            (f"{escaped_head} ./target.sh", "execute", escaped_head),
            (f"sou{continuation}rce {continued_operand}", "source", continued_operand),
            (f"ba{continuation}sh -s", "execute", f"ba{continuation}sh"),
        )
        self.add_file(caller, "\n".join(command for command, _, _ in declarations) + "\n")
        self.add_file(target, "source ./caller.sh\n")
        occurrences = [edge(target, caller, 1, "source")]
        unresolved = []
        line = 1
        for command, kind, operand in declarations:
            if operand is not None:
                unresolved.append({
                    "file": caller, "line": line, "kind": kind, "operand": operand,
                    "reason": computed, "message": f"shell {kind}: target is outside the parser",
                    "possible_targets": sorted({"a.py", caller, target}),
                })
            else:
                occurrences.append(edge(caller, target, line, kind))
            line += command.count("\n") + 1

        self.assert_unbaselined_tree_cycles(
            occurrences, unresolved, "shell unresolved occurrences", env=self.default_tool_env(),
        )

    def test_module_graph_shell_non_load_commands_emit_no_dependencies(self) -> None:
        self.configure_graph(shell=True)
        caller = "caller.sh"
        variable_call = f'"$other"{os.sep}{caller}'
        self.add_file(caller, f"""root="${{BASH_SOURCE%/*}}"
other="$(dirname "$0")"
dirname $0
cd "$root"
"${{BASH_SOURCE%/*}}" ./caller.sh
"$(dirname "$0")" ./caller.sh
{variable_call}
./caller.sh
bash ./caller.sh
sh ./caller.sh
""")
        occurrences = [edge(caller, caller, line, "execute") for line in (8, 9, 10)]
        unresolved = [
            {"file": caller, "line": line, "kind": "execute", "operand": operand,
             "reason": "path word is computed or cannot be verified",
             "message": "shell execute: target is outside the parser",
             "possible_targets": ["a.py", caller]}
            for line, operand in enumerate(('"${BASH_SOURCE%/*}"', '"$(dirname "$0")"', variable_call), 5)
        ]
        self.assert_unbaselined_tree_cycles(
            occurrences, unresolved, "shell execution evidence", env=self.default_tool_env(),
        )

    def test_module_graph_shell_unsupported_words_are_evidence(self) -> None:
        self.configure_graph(shell=True, suite=True)
        declarations = (
            (r"$'scripts/has\8.sh'", r"tests/scripts/has\8.sh"),
            (r"$'scripts/has\9.sh'", r"tests/scripts/has\9.sh"),
            (r"$'scripts/has\c\\x.sh'", "tests/scripts/has\x1cx.sh"),
            (r"$'scripts/hex-\x619.sh'", "tests/scripts/hex-a9.sh"),
            (r"scripts/has\ space.sh", "tests/scripts/has space.sh"),
            ('"$script"', "tests/scripts/variable.sh"),
            ("scripts/{x{y}z,foo}.sh", "tests/scripts/{x{y}z,foo}.sh"),
            ("scripts/[]a].sh", "tests/scripts/[]a].sh"),
            ("scripts/[!]]-option.sh", "tests/scripts/[!]]-option.sh"),
        )
        lines: list[str] = []
        edges: list[_Row] = []
        unresolved: list[_Row] = []
        for number, (word, target) in enumerate(declarations, 1):
            self.add_file(target, "")
            head = '"source"' if number % 2 else "'.'"
            lines.append(f"{head} {word}\n{head} '{target.removeprefix('tests/')}'\n")
            edges.append(edge("tests/caller.sh", target, 2 * number, "source"))
            unresolved.append({
                "file": "tests/caller.sh", "line": 2 * number - 1, "kind": "source", "operand": word,
                "reason": "path word is computed or cannot be verified",
                "message": "shell source: target is outside the parser",
                "possible_targets": sorted({
                    *(target for _, target in declarations), "tests/caller.sh", "a.py",
                }),
            })
        self.add_file("tests/caller.sh", "".join(lines))
        check = self.tree(PARTIAL_EXIT, env=self.default_tool_env())
        self.assertEqual(check["outcome"], "pass")
        self.assertEqual(check["findings"], [])
        report = check["measurement"]
        self.assertIn("subtree-internal", report_array(report, "rules"))
        self.assert_edge_rows(report_rows(report, "edges"), edges)
        self.assertEqual(report_value(report, "unresolved"), unresolved)
        self.assertNotIn("boundary_incomplete", report_object(report))

    def test_module_graph_shell_assignment_tilde_requires_proof(self) -> None:
        self.configure_graph(shell=True, suite=True)
        leaf = "leaf.sh"
        declarations = (
            (f"NAME=prefix:~+{os.sep}{leaf}", f"NAME=prefix:'~+'{os.sep}{leaf}"),
            (f"NAME+=prefix:~{os.sep}{leaf}", f"NAME+=prefix:'~'{os.sep}{leaf}"),
        )
        for index, (computed, literal) in enumerate(declarations):
            with self.subTest(computed=computed):
                self.add_file(f"tests/{computed}", "")
                self.add_file("tests/caller.sh", f'"source" {literal}\n')
                result, document = self.run_json("--only", "module-graph", env=self.default_tool_env())
                self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
                report = self.check_by_id(document, "module-graph")["measurement"]
                self.assertIn("subtree-internal", report_array(report, "rules"))
                self.assertEqual(
                    report_value(report, "edges"), [edge("tests/caller.sh", f"tests/{computed}", 1, "source")]
                )
                self.assertEqual(report_value(report, "unresolved"), [])

                self.add_file("tests/caller.sh", f'"source" {computed}\n')
                result, document = self.run_json("--only", "module-graph", env=self.default_tool_env())
                self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
                check = self.check_by_id(document, "module-graph")
                self.assertEqual(check["findings"], [])
                report = check["measurement"]
                self.assertIn("subtree-internal", report_array(report, "rules"))
                self.assertEqual(report_value(report, "edges"), [])
                unresolved, = report_rows(report, "unresolved")
                self.assertEqual(unresolved, {
                    "file": "tests/caller.sh", "line": 1, "kind": "source", "operand": computed,
                    "reason": "path word is computed or cannot be verified",
                    "message": "shell source: target is outside the parser",
                    "possible_targets": sorted(
                        [
                            *(f"tests/{name}" for name, _ in declarations[: index + 1]),
                            "tests/caller.sh", "a.py",
                        ],
                    ),
                })


    def test_cycle_edges_and_rollups_are_measured_in_the_current_tree(self) -> None:
        self.configure_graph(elisp=True, shell=True)
        self.cycle_fixture(0)
        self.commit_all()
        trees, occurrences = self.cycle_fixture(4, extra=True)
        with self.mock_shell_parser(trees):
            check = self.tree(1)
            completed, document = self.run_json("--diff-base", "HEAD",
                                                env=self.default_tool_env())
        self.assertEqual(completed.returncode, 1, output(completed))
        full = report_object(check, "measurement")
        self.assert_edge_rows(report_rows(full, "edges"), occurrences)
        self.assert_rollups(report_rows(full, "directory_rollups"),
                            self.assert_tree_leaves(report_object(full, "tree")), occurrences)
        partial = report_object(self.check_by_id(document, "module-graph"), "measurement")
        self.assertEqual(partial["edge_count"], len(occurrences))
        self.assertNotIn("edges", partial)


    def test_module_graph_provide_evidence_and_require_resolution(self) -> None:
        self.configure_graph(elisp=True, suite=True)
        declarations = {
            "lib/arity.el": "(provide 'arity nil nil)",
            "lib/number.el": "(provide 'number 1)",
            "lib/plain.el": "(provide 'plain) (provide 'plain)",
            "lib/optional.el": "(progn (provide 'optional '(subfeature)))",
            "lib/nil.el": "(provide 'optional-nil nil)",
            "lib/quoted-nil.el": "(provide 'quoted-nil 'nil)",
            "lib/dotted.el": "(provide 'dotted '(one . two))",
            "lib/quoted-atom.el": "(provide 'quoted-atom 'atom)",
            "lib/computed.el": "(provide 'computed (load-file \"../open.el\"))",
            "lib/feature.el": '(provide (load-file "../open.el"))',
            "lib/disputed.el": "(provide 'disputed)",
            "lib/extra.el": "(provide 'extra (load-file \"../open.el\")\n  (load \"open.el\"))",
        }
        for path, form in declarations.items():
            self.add_file(path, form + "\n")
        self.add_file("open.el", "(provide 'disputed nil)\n")
        loads = [f'(load-file "{path}")\n' for path in declarations]
        required = {
            "plain": "lib/plain.el",
            "optional": "lib/optional.el",
            "optional-nil": "lib/nil.el",
            "quoted-nil": "lib/quoted-nil.el",
            "dotted": "lib/dotted.el",
            "quoted-atom": None,
            "arity": None,
            "number": None,
            "computed": None,
            "extra": None,
            "disputed": None,
        }
        caller = "caller-test.el"
        self.add_file(caller, "".join([*loads, *(f"(require '{name})\n" for name in required)]))
        check = self.tree(PARTIAL_EXIT)
        self.assertEqual(check["findings"], [])
        self.assertIn("subtree-internal", report_array(check, "measurement", "rules"))
        occurrences = [
            edge(caller, path, line, "path-load") for line, path in enumerate(declarations, 1)
        ]
        unresolved: list[_Row] = []
        for line, (name, target) in enumerate(required.items(), len(loads) + 1):
            if target:
                occurrences.append(edge(caller, target, line, "require"))
            else:
                failure = (
                    "has multiple measured providers" if name == "disputed" else "has no measured provider"
                )
                reason = f"require feature '{name}' {failure}"
                unresolved.append({
                    "file": caller, "line": line, "kind": "require", "operand": name,
                    "reason": reason, "message": f"{reason} and is outside the extractor",
                    "possible_targets": ["lib/disputed.el", "open.el"] if name == "disputed" else [],
                })
        nested = "load-file in an unsupported evaluation context"
        provider_evidence = [
            ("lib/computed.el", 1, "load-file", "../open.el", ["open.el"]),
            ("lib/feature.el", 1, "load-file", "../open.el", ["open.el"]),
            ("lib/extra.el", 1, "load-file", "../open.el", ["open.el"]),
            ("lib/extra.el", 2, "load", "open.el", ["open.el"]),
        ]
        for file, line, kind, operand, targets in provider_evidence:
            reason = nested if kind == "load-file" else "load in an unsupported evaluation context"
            unresolved.append({
                "file": file, "line": line, "kind": kind, "operand": operand,
                "reason": reason, "message": f"{reason} is outside the extractor",
                "possible_targets": targets,
            })
        report = check["measurement"]
        self.assert_edge_rows(report_rows(report, "edges"), occurrences)
        self.assertEqual(report_value(report, "providers"), [
            {"file": "lib/disputed.el", "line": 1, "feature": "disputed"},
            {"file": "lib/plain.el", "line": 1, "feature": "plain"},
            {"file": "lib/plain.el", "line": 1, "feature": "plain"},
        ])
        self.assert_edge_rows(report_rows(report, "unresolved"), unresolved, "provider and require evidence")

    def test_module_graph_require_noerror_preserves_cycles(self) -> None:
        self.configure_graph(elisp=True)
        caller, target = "caller.el", "target.el"
        self.add_file(caller, (
            "(provide 'caller)\n"
            "(require 'target nil 1)\n"
            "(eval-when-compile (require 'target nil 'anything))\n"
            '(require \'unused "target" "non-nil")\n'
            '(require \'target nil (load-file "target.el"))\n'
            '(require "target" nil (load "target.el") nil)\n'
        ))
        self.add_file(target, "(provide 'target)\n(require 'caller)\n")
        occurrences = [
            *(edge(caller, target, line, "require") for line in (2, 3, 4, 5)),
            edge(target, caller, 2, "require"),
        ]
        unresolved = [
            (5, "load-file", target, "load-file in an unsupported evaluation context", [target]),
            (6, "require", "target", "require with unsupported arguments", [caller, target]),
            (6, "load", target, "load in an unsupported evaluation context", [target]),
        ]
        self.assert_unbaselined_tree_cycles(occurrences, [
            {"file": caller, "line": line, "kind": kind, "operand": operand,
             "reason": reason, "message": f"{reason} is outside the extractor",
             "possible_targets": targets}
            for line, kind, operand, reason, targets in unresolved
        ], "NOERROR argument evidence")

    def test_module_graph_judges_known_files_when_inventory_fails(self) -> None:
        self.configure_graph()
        self.commit_all()
        self.add_file("unclassified.data", "#!/usr/bin/env mystery\n")
        with mock.patch.object(
            module_graph, "_dependencies", wraps=module_graph._dependencies,
        ) as extract:
            result, document = self.run_json("--only", "module-graph", "--diff-base", "HEAD")
        self.assertEqual(result.returncode, 1)
        self.assertIn("unclassified.data", result.stderr)
        check = self.check_by_id(document, "module-graph")
        self.assertEqual(check["outcome"], "pass")
        self.assertEqual(check["metric_version"], "module-graph/4")
        self.assertIn("measurement", check)
        extract.assert_called()

    def test_tree_cycle_grouping_includes_edges_outside_legacy_witness(self) -> None:
        self.configure_graph()
        declarations = {
            "left/a.py": [
                ("import runpy", []),
                ("import left.deep.b, left.deep.b; runpy.run_path('deep/b.py')", [
                    ("left/deep/b.py", "import"), ("left/deep/b.py", "import"),
                    ("left/deep/b.py", "path-load"),
                ]),
            ],
            "left/deep/b.py": [
                ("import left.a, right.c", [("left/a.py", "import"), ("right/c.py", "import")]),
            ],
            "right/c.py": [("import left.a, right.c", [("left/a.py", "import"), ("right/c.py", "import")])],
            "left/sender.py": [("import right.shallow", [("right/shallow.py", "import")])],
            "right/shallow.py": [],
            "right/send.py": [("import left.receiver", [("left/receiver.py", "import")])],
            "left/receiver.py": [],
        }
        expected: list[dict[str, str | int]] = []
        for path, lines in declarations.items():
            self.add_file(path, "".join(f"{code}\n" for code, _ in lines))
            expected.extend(
                edge(path, target, number, kind)
                for number, (_, targets) in enumerate(lines, 1)
                for target, kind in targets
            )
        result, document = self.run_json("--only", "module-graph")
        self.assertEqual(result.returncode, 1, output(result))
        tree = self.check_by_id(document, "module-graph")
        leaves = self.assert_tree_leaves(report_object(tree, "measurement", "tree"))
        self.assert_edge_rows(report_rows(tree, "measurement", "edges"), expected)
        self.assert_rollups(report_rows(tree, "measurement", "directory_rollups"), leaves, expected)
        self.assertEqual(report_value(tree, "measurement", "value"), 11)
        witness, = [finding for finding in report_rows(tree, "findings")
                    if report_object(finding, "measurement").get("component") == [
                        "left/a.py", "left/deep/b.py", "right/c.py",
                    ]]
        self.assertEqual(witness["measurement"], {
            "component": ["left/a.py", "left/deep/b.py", "right/c.py"],
            "cycle": [edge("left/a.py", "left/deep/b.py", 2), edge("left/deep/b.py", "left/a.py", 1)],
        })

    def test_module_graph_reader_protocol_validates_the_entire_report(self) -> None:
        self.configure_graph(elisp=True)
        self.add_file("a.el", "")
        self.add_file("b.el", "")
        refusal = {"kind": "reader-error", "stage": "reader", "line": 1, "message": "fixture refusal"}
        valid = {"kind": "require", "line": 1, "target": "b.el"}
        malformed = [
            {"a.el": [refusal]},
            {"a.el": [refusal], "b.el": [], "extra.el": []},
            {"a.el": "not a row array", "b.el": []},
            {"a.el": [37], "b.el": []},
            {"a.el": [{**refusal, "stage": "walker"}], "b.el": []},
            {"a.el": [{"kind": "provider", "line": 1, "feature": True}], "b.el": []},
            {"a.el": [valid], "b.el": [{"kind": "outside", "line": 1, "message": "no fields"}]},
            {"a.el": [refusal], "b.el": [{**valid, "line": True}]},
            {"a.el": [refusal], "b.el": [{**valid, "line": 0}]},
            {"a.el": [refusal], "b.el": [{**valid, "target": "not-inventory.el"}]},
            {"a.el": [refusal, refusal], "b.el": []},
            {"a.el": [valid, refusal], "b.el": []},
        ]

        def helper(argv: list[str], **_options: object) -> runner.RunResult:
            report = self.repo / argv[-1]
            report.write_text(json.dumps(payload), encoding="utf-8")
            return runner.RunResult((), "completed", 0)

        for payload in malformed:
            with self.subTest(payload=payload), mock.patch.object(elisp_lang, "run", side_effect=helper):
                with mock.patch.object(python_lang, "_python_edges") as extract:
                    check = self.tree(1)
                self.assertEqual(check["outcome"], "error")
                self.assertEqual(check["metric_version"], "module-graph/4")
                self.assertIn("Emacs reader", report_text(check, "reason"))
                self.assertNotIn("measurement", check)
                extract.assert_not_called()

    def test_module_graph_elisp_walker_exception_is_hard(self) -> None:
        self.configure_graph(elisp=True)
        self.add_file("a.el", "(load-file \"a.py\")\n")
        reader = (GATE / "quality_gate" / "elisp" / "qg-graph.el").read_text(encoding="utf-8")
        reader = reader.replace(
            "(defun qg-graph--walk (forms path)",
            '(defun qg-graph--walk (forms path) (error "forced walker failure")',
        )
        patched_reader = self.base / "qg-graph.el"
        patched_reader.write_text(reader, encoding="utf-8")
        def graph_command() -> list[str]:
            return elisp._batch_command(
                patched_reader, "(qg-graph--main)", (str(GATE / "quality_gate" / "elisp"),),
            )
        with mock.patch.object(elisp_lang, "graph_command", side_effect=graph_command):
            check = self.tree(1)
        self.assertEqual(check["outcome"], "error")
        self.assertEqual(check["metric_version"], "module-graph/4")
        self.assertIn("forced walker failure", report_text(check, "reason"))
        self.assertNotIn("measurement", check)

    def test_module_graph_elisp_load_normalizes_names_and_refuses_escape(self) -> None:
        self.configure_graph(elisp=True, suite=True)
        caller = "lisp/nested/caller-test.el"
        target = "lib/space name.py"
        self.add_file(target, "")
        for path in ("lib/choice.el", "lib/choice.el.el", "lib/$DEC0Y.el", "lib/c:drive.el",
                     "lib/control\x1c.el", "lib/back\\slash.el"):
            self.add_file(path, "")
        declarations = [
            ('(load "lib//./gone/../space name.py")', target, None),
            ('(load-file "../../lib//./space name.py")', target, None),
            ('(load-file "../../../lib/space name.py")', None, "with an unusable filename"),
            ('(load "lib/../../lib/space name.py")', None, "with an unusable filename"),
            ('(load "lib/space name.py" nil nil t)', target, None),
            ('(load "lib/space name.py" nil nil nil t)', None, "has no measured target"),
            ('(load "lib/choice.el")', None, "matches multiple measured files"),
            ('(load "lib/choice.el" nil nil t t)', "lib/choice.el", None),
            ('(load "lib/choice" nil nil nil t)', "lib/choice.el", None),
            ('(load "~/lib/choice.el")', None, "with an unusable filename"),
            (f'(load "{os.sep}lib/choice.el")', None, "with an unusable filename"),
            ('(load "lib/$DEC0Y.el")', None, "with an unusable filename"),
            ('(load "lib/c:drive.el")', None, "with an unusable filename"),
            (r'(load "lib/control\034.el")', None, "with an unusable filename"),
            (r'(load "lib/back\\slash.el")', None, "with an unusable filename"),
        ]
        self.add_file(caller, "".join(f"{form}\n" for form, _, _ in declarations))
        report = self.tree(PARTIAL_EXIT)["measurement"]
        self.assertIn("subtree-internal", report_array(report, "rules"))
        self.assert_edge_rows(report_rows(report, "edges"), [
            edge(caller, destination, line, "path-load")
            for line, (_, destination, _) in enumerate(declarations, 1) if destination is not None
        ])
        unresolved = [
            (row["line"], row["kind"], report_text(row, "reason"))
            for row in report_rows(report, "unresolved")
        ]
        rejected = [
            (line, "load-file" if form.startswith("(load-file") else "load", reason)
            for line, (form, _, reason) in enumerate(declarations, 1) if reason
        ]
        self.assertEqual(len(unresolved), len(rejected), unresolved)
        for (line, kind, reason), expected in zip(unresolved, rejected, strict=True):
            wanted_line, wanted_kind, suffix = expected
            self.assertEqual((line, kind), (wanted_line, wanted_kind))
            self.assertTrue(reason.endswith(suffix), reason)

    def test_module_graph_shell_options_expansions_and_mismatched_parts(self) -> None:
        self.configure_graph(shell=True, suite=True)
        caller = "tests/caller.sh"
        computed = "path word is computed or cannot be verified"
        cases = [
            ("tests/-flag.sh", "'-flag.sh'", "path operand is an option"),
            ("tests/+flag.sh", '"+"flag.sh', "path operand is an option"),
            ("tests/vars/$item.sh", "vars/$item.sh", computed),
            ("tests/cmd/$(echo x).sh", "cmd/$(echo x).sh", computed),
            ("tests/wild/*.sh", "wild/*.sh", computed),
            ("tests/brace/{a,b}.sh", "brace/{a,b}.sh", computed),
            ("tests/~/home.sh", "~/home.sh", computed),
            ("tests/name=prefix:~/assignment.sh", "name=prefix:~/assignment.sh", computed),
        ]
        for filename, _, _ in cases:
            self.add_file(filename, "")
        commands = [f"source {operand}" for _, operand, _ in cases]
        commands.extend(
            f"source '{filename.removeprefix('tests/')}'"
            for filename, _, why in cases
            if why == computed
        )
        self.add_file(caller, "\n".join(commands) + "\n")
        report = self.tree(PARTIAL_EXIT, env=self.default_tool_env())["measurement"]
        self.assertIn("subtree-internal", report_array(report, "rules"))
        self.assert_edge_rows(report_rows(report, "edges"), [
            edge(caller, filename, line, "source")
            for line, (filename, _, _) in enumerate(cases[2:], len(cases) + 1)
        ])
        every_source = sorted({"a.py", caller, *(filename for filename, _, _ in cases)})
        self.assert_edge_rows(report_rows(report, "unresolved"), [
            {"file": caller, "line": line, "kind": "source", "operand": operand, "reason": why,
             "message": "shell source: target is outside the parser",
             "possible_targets": every_source if why == computed else []}
            for line, (_, operand, why) in enumerate(cases, 1)
        ])

        decoy = "tests/madeup.sh"
        self.add_file(decoy, "")
        script = 'source "./real".sh\nsource "./madeup".sh\n'
        self.add_file(caller, script)
        parts = [shell_quote("./madeup"), shell_literal(".sh")]
        bad = shell_call(1, "source", ('"./real".sh', parts), script=script)
        good = shell_call(2, "source", ('"./madeup".sh', parts), script=script)
        parsers = {filename: shell_tree() for filename, _, _ in cases}
        parsers.update({decoy: shell_tree(), caller: shell_tree(bad, good)})
        with self.mock_shell_parser(parsers):
            actual = self.tree(PARTIAL_EXIT)["measurement"]
        self.assertEqual(report_value(actual, "edges"), [edge(caller, decoy, 2, "source")])
        self.assertEqual(report_value(actual, "unresolved"), [
            {"file": caller, "line": 1, "kind": "source", "operand": '"./real".sh', "reason": computed,
             "message": "shell source: target is outside the parser",
             "possible_targets": sorted({"a.py", caller, decoy, *(filename for filename, _, _ in cases)})},
        ])

    def test_same_line_shell_kinds_preserve_legacy_occurrence_order(self) -> None:
        self.configure_graph('programs = ["program.sh"]\n', shell=True)
        self.add_file("caller.sh", "source ./program.sh; ./program.sh; . ./program.sh\n")
        self.add_file("program.sh", "")
        result, document = self.run_json("--only", "module-graph", env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(document, "module-graph")
        source = edge("caller.sh", "program.sh", 1, "source")
        self.assertEqual(report_value(check, "measurement", "edges"), [
            edge("caller.sh", "program.sh", 1, "execute"), source, source,
        ])
        self.assert_legacy_graph_findings(check, result, [
            ("Dependency on program (caller.sh -> program.sh) at line 1", [source], {"edge": source}),
        ])


class ModuleGraphOccurrenceTests(_GraphFixture):
    def test_module_graph_dependency_occurrence_coverage(self) -> None:
        self.configure_graph(elisp=True, shell=True)
        self.add_file("client.py", "import a; runpy.run_path('missing'); runpy.run_path('missing')\n")
        self.add_file("client.el", '(load-file "absent.el") (load-file "a.py") (load-file "absent.el")\n')
        script = 'source "$target"\n'
        self.add_file("client.sh", script)
        variable = {"Type": "ParamExp", "Short": True, "Param": {"Value": "target"}}
        statement = shell_call(1, "source", ('"$target"', [shell_quote(variable)]), script=script)
        with self.mock_shell_parser({"client.sh": shell_tree(statement)}):
            check = self.tree(PARTIAL_EXIT)
        loader_reason = "requires a direct, unaliased top-level import runpy"
        expected = [
            {"file": "client.el", "line": 1, "kind": "load-file", "operand": "absent.el",
             "reason": "load-file filename 'absent.el' has no measured target",
             "message": "load-file filename 'absent.el' has no measured target and is outside the extractor",
             "possible_targets": []},
            {"file": "client.py", "line": 1, "kind": "path-load", "operand": "runpy.run_path",
             "reason": loader_reason, "message": f"unresolved path load runpy.run_path: {loader_reason}",
             "possible_targets": []},
        ] * 2 + [
            {"file": "client.sh", "line": 1, "kind": "source", "operand": '"$target"',
             "reason": "path word is computed or cannot be verified",
             "message": "shell source: target is outside the parser",
             "possible_targets": ["a.py", "client.el", "client.py", "client.sh"],
            }
        ]
        self.assertEqual(check["outcome"], "pass")
        self.assertEqual(check["findings"], [])
        self.assertEqual(check["metric_version"], "module-graph/4")
        report = check["measurement"]
        self.assert_edge_rows(report_rows(report, "edges"), [
            edge("client.el", "a.py", 1, "path-load"),
            edge("client.py", "a.py", 1),
        ])
        self.assert_edge_rows(report_rows(report, "unresolved"), expected, "tree unresolved occurrences")
        projected = [{key: row[key] for key in ("file", "line", "message")} for row in expected]
        self.assert_edge_rows(
            report_rows(report, "outside_extractor"), projected, "tree outside-extractor occurrences"
        )

    def test_cycle_path_walks_parent_edges_back_to_the_root_in_order(self) -> None:
        ab, bc = module_graph.Edge("a", "b", 1), module_graph.Edge("b", "c", 2)
        ca = module_graph.Edge("c", "a", 3)
        self.assertEqual(module_graph._cycle_path(ca, {"a": None, "b": ab, "c": bc}), (ab, bc, ca))
        self.assertEqual(module_graph._cycle_path(ab, {"a": None}), (ab,))

    def test_cycle_search_returns_the_shortest_cycle_through_members_back_to_its_start(self) -> None:
        ab, ba = module_graph.Edge("a", "b", 1), module_graph.Edge("b", "a", 2)
        bc, ca = module_graph.Edge("b", "c", 3), module_graph.Edge("c", "a", 4)
        ad, da = module_graph.Edge("a", "d", 5), module_graph.Edge("d", "a", 6)
        outgoing = {"a": {"b": ab, "d": ad}, "b": {"a": ba, "c": bc}, "c": {"a": ca}, "d": {"a": da}}
        members = {"a", "b", "c"}
        self.assertEqual(module_graph._cycle_from("a", members, outgoing), (ab, ba))
        self.assertEqual(module_graph._cycle_from("c", members, outgoing), (ca, ab, bc))
        self.assertEqual(module_graph._cycle_from("a", {"a"}, outgoing), ())
        self.assertEqual(module_graph._cycle_from("start", {"start"}, {"start": {}}), ())


class DefinesTestsTests(FixtureCase):
    def defines_tests(self, path: str, language: str | None) -> bool:
        seam: Callable[..., bool] | None = vars(module_graph).get("_defines_tests")
        self.assertIsNotNone(seam)
        assert seam is not None
        self.assertNotIn("not implemented", inspect.getsource(seam))
        return module_graph._defines_tests(adapters.language_drivers(), self.repo, path, language)

    def test_python_file_defining_a_test_function_is_a_suite(self) -> None:
        self.add_file("suite_sample.py", "def test_value():\n    pass\n")
        self.assertTrue(self.defines_tests("suite_sample.py", "python"))

    def test_python_file_defining_no_test_function_is_not_a_suite(self) -> None:
        self.add_file("helper_sample.py", "class Helper:\n    def run(self):\n        pass\n")
        self.assertFalse(self.defines_tests("helper_sample.py", "python"))

    def test_unparseable_or_missing_python_file_is_a_suite(self) -> None:
        self.add_file("broken_sample.py", "def broken(:\n")
        self.assertTrue(self.defines_tests("broken_sample.py", "python"))
        self.assertTrue(self.defines_tests("absent_sample.py", "python"))

    def test_elisp_file_defining_an_ert_test_is_a_suite(self) -> None:
        self.add_file("suite-sample.el", "(ert-deftest sample () (should t))\n")
        self.assertTrue(self.defines_tests("suite-sample.el", "lisp"))

    def test_elisp_file_without_an_ert_test_is_not_a_suite(self) -> None:
        self.add_file("helper-sample.el", "(defun helper () t)\n")
        self.assertFalse(self.defines_tests("helper-sample.el", "lisp"))
        self.assertTrue(self.defines_tests("absent.el", "lisp"))

    def test_a_unittest_method_without_an_underscore_makes_a_suite(self) -> None:
        from quality_gate import python_facts as module_graph
        source = "class Camel:\n    def testValue(self):\n        pass\n"
        self.add_file("camel_sample.py", source)
        self.assertTrue(self.defines_tests("camel_sample.py", "python"))
        self.assertTrue(module_graph._defines_python_tests(ast.parse(source)))
        self.assertFalse(module_graph._defines_python_tests(ast.parse("def tests_config():\n    pass\n")))

    def test_languages_without_test_definitions_hold_no_suite(self) -> None:
        self.assertFalse(self.defines_tests("sample.sh", "bash"))
        self.assertFalse(self.defines_tests("sample", None))

    def test_python_discovery_and_dynamic_eval_cache_within_a_run(self) -> None:
        from quality_gate import python_syntax
        from quality_gate.files import ReadRecord
        from quality_gate.python_graph import PythonImports

        self.add_file("pkg/mod.py", "model.eval()\n")
        self.add_file("pkg/dyn.py", "eval('1')\n")
        finder = mock.Mock(wraps=python_lang._repository_finder())
        discovery = python_lang._PythonDiscovery(PythonImports(self.repo, (".",)), finder)
        first = discovery.origin("pkg.mod", [str(self.repo)])
        second = discovery.origin("pkg.mod", [str(self.repo)])
        self.assertEqual(first, second)
        self.assertEqual(finder.call_count, 2)
        with ReadRecord().complete():
            with mock.patch.object(python_lang, "read_python", wraps=python_syntax.read_python) as parse:
                self.assertEqual(python_lang.measure_dynamic_evaluations(self.repo, ["pkg/mod.py"]), [])
                self.assertEqual(parse.call_count, 0)
                first_dyn = python_lang.measure_dynamic_evaluations(self.repo, ["pkg/dyn.py"])
                second_dyn = python_lang.measure_dynamic_evaluations(self.repo, ["pkg/dyn.py"])
                self.assertEqual(first_dyn, second_dyn)
                self.assertEqual(len(first_dyn), 1)
                self.assertEqual(parse.call_count, 1)

    def test_read_only_static_checks_reuse_cached_graph_extraction(self) -> None:
        self.write_config(
            'schema = 2\n'
            '[checks.module-graph]\nadapter = "module_graph"\n'
            '[checks.module-depth]\nadapter = "module_depth"\n'
        )
        self.add_file("pkg/a.py", "def helper():\n    return 1\n")
        self.add_file("pkg/b.py", "from pkg.a import helper\ndef run():\n    return helper()\n")
        self.commit_all()
        with (
            mock.patch.object(runner, "CHECK_POOL", 1),
            mock.patch.object(
                module_graph, "_dependencies", wraps=module_graph._dependencies,
            ) as extract,
        ):
            result, _document = self.run_json()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(extract.call_count, 1)
        cache = module_graph.GraphCache()
        clean = module_graph.Extraction(
            ["pkg/a.py"], [], module_graph.DependencyEvidence(python_import_roots=()),
        )
        calls = 0

        def build() -> module_graph.Extraction:
            nonlocal calls
            calls += 1
            return clean

        key = ((("pkg/a.py", "python"),), (), ())
        self.assertIs(cache.cached(key, build), clean)
        self.assertIs(cache.cached(key, build), clean)
        self.assertEqual(calls, 1)
