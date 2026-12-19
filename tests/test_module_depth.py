"""Measure the interface, size and parts of modules through the gate command."""
from __future__ import annotations

import itertools
import subprocess
import tempfile
from collections.abc import Callable, Mapping
from dataclasses import replace
from pathlib import Path
from unittest import mock

from support import (
    BASE_CONFIG, FixtureCase, GATE, only_finding, output, report_array, report_object, report_rows,
    report_text,
)

from quality_gate import adapters, checks, graph_evidence, languages, shell_syntax, tools
from quality_gate.adapters import load_config
from quality_gate.files import SourceLanguage
from quality_gate.policy import ConfigError

__all__ = ()


MODULES = """
[modules.a]
files = ["a.py", "a/*"]
entry_points = []
allowed_dependencies = []

[modules.b]
files = ["b/*"]
entry_points = []
allowed_dependencies = ["a"]
"""

SINGLE_MODULE = """
[modules.a]
files = ["a/*"]
entry_points = []
allowed_dependencies = []
"""

MAIN_RUN_MODULES = """
[modules.a]
files = ["a/*"]
entry_points = []
allowed_dependencies = []

[modules.b]
files = ["b/*"]
entry_points = []
allowed_dependencies = ["a"]
"""


_BOUND_OF_ONE = 'threshold = 1\nreasons.threshold = "make two used names over the bound"\n'


class ModuleDepthTests(FixtureCase):
    """Exercise cross-module calls and references with disposable repositories."""

    def _measure(
        self, files: dict[str, str], modules: str = MODULES, outcome: str = "pass",
        diagnostics: tuple[str, ...] = (), *, verifier_is_test: bool = False,
    ) -> dict[str, object]:
        (self.repo / "a.py").unlink(missing_ok=True)
        for path, content in files.items():
            self.add_file(path, content)
        if not any(path.endswith(".py") for path in files):
            self.add_file("fixture.py", "")
        config = BASE_CONFIG
        if verifier_is_test:
            config = config.replace('pattern = "*.py"', 'pattern = "*/[!v]*.py"')
        for suffix in ("el", "sh", "js"):
            if any(path.endswith(f".{suffix}") for path in files):
                config += f"""
[[rule]]
pattern = "*.{suffix}"
class = "python"
reason = "Native source"
"""
        suite = """
[classes.suite]
code = true
test = true
description = "Test sources"

[[rule]]
pattern = "b/verify_*.py"
class = "suite"
reason = "test sources"
""" if verifier_is_test else ""
        graph_classes = '["python", "suite"]' if verifier_is_test else '["python"]'
        self.write_config(config + """
[checks.suite]
adapter = "tests"

[checks.suite.python]
run = ["{python}", "-m", "unittest", "discover", "-s", "tests"]
tests_pattern = '^Ran ([0-9]+) tests? in'

""" + suite + """

[checks.module-graph]
adapter = "module_graph"
classes = """ + graph_classes + """

[checks.module-depth]
adapter = "module_depth"
""" + modules)
        self.git("add", "-A")
        result = self.run_qg("check", "--only", "module-depth", "--json")
        expected_code = 0 if outcome == "pass" else 1
        self.assertEqual(result.returncode, expected_code, output(result))
        check = self.check_by_id(self.parse_json(result), "module-depth")
        if outcome != "unsupported":
            self.assertIn(f"module-depth: {check['reason']}", output(result))
        for line in diagnostics:
            self.assertIn(f"module-depth: {line}", output(result))
        self.assertEqual(check["outcome"], outcome)
        self.assertNotIn("enforcement", check)
        return check

    def _single_row(self, files: dict[str, str], *, shell: bool = False) -> dict[str, object]:
        if shell:
            pinned_shfmt = tools.tool_binary("shfmt")
            with mock.patch.object(shell_syntax, "tool_binary", return_value=pinned_shfmt):
                check = self._measure(files, modules=SINGLE_MODULE)
        else:
            check = self._measure(files, modules=SINGLE_MODULE)
        row, = report_rows(check, "measurement", "modules")
        return row

    def test_reader_refusal_preserves_measurement_for_other_modules(self) -> None:
        check = self._measure({
            "a/defs.py": "def shared():\n    pass\n",
            "b/user.py": "from a.defs import shared\nshared()\n",
            "b/bad.py": "def broken(:",
        }, diagnostics=("module b not measured: b/bad.py:1:",), outcome="error")
        self.assertEqual(report_rows(check, "measurement", "modules"), [
            {
                "module": "a", "interface": 1, "definitions": 1, "values": 0, "lines": 2, "files": 1,
                "depth": 2, "parts": 1,
            },
            {
                "module": "b", "interface": None, "definitions": None, "lines": None, "files": None,
                "depth": None, "parts": None, "values": None,
            },
        ])

    def test_interface_counts_definitions_used_from_other_modules(self) -> None:
        source = "def shared():\n    pass\n\ndef tested():\n    pass\n\ndef internal():\n    internal()\n"
        files = {
            "a/defs.py": source,
            "b/user.py": "from a.defs import shared\nshared()\n",
            "b/verify_user.py": "from a.defs import tested\n\ndef test_helper():\n    tested()\n",
        }
        producer = {
            "module": "a", "interface": 1, "definitions": 3, "lines": 8, "files": 1, "depth": 8,
            "parts": 1, "values": 0,
        }
        check = self._measure(files, verifier_is_test=True)
        self.assertEqual(report_rows(check, "measurement", "modules"), [
            producer,
            {
                "module": "b", "interface": 0, "definitions": 0, "lines": 2, "files": 1, "depth": None,
                "parts": 1, "values": 0,
            },
        ])

        files["b/unread.js"] = "function unread() {}\n"
        check = self._measure(files, verifier_is_test=True, outcome="unsupported")
        producer_row, consumer_row = report_rows(check, "measurement", "modules")
        self.assertEqual(producer_row, producer)
        self.assertIsNone(consumer_row["interface"])
        self.assertEqual(report_rows(check, "measurement", "missing_readers"), [
            {"language": "javascript", "driver": "shape_facts", "paths": ["b/unread.js"]},
        ])

    def test_a_private_name_reused_in_another_module_is_not_interface(self) -> None:
        own_run = "def _run():\n    pass\n\n_run()\n"
        check = self._measure({
            "a/run.py": own_run + "\ndef f():\n    pass\n",
            "b/run.py": own_run,
            "c/use.py": "from a import run\nrun.f()\n",
        }, modules=MODULES + """
[modules.c]
files = ["c/*"]
entry_points = []
allowed_dependencies = ["a"]
""")
        interface = {row["module"]: row["interface"] for row in report_rows(check, "measurement", "modules")}
        self.assertEqual(interface, {"a": 1, "b": 0, "c": 0})

    def test_a_language_without_a_graph_driver_is_not_measured(self) -> None:
        python = adapters.language_drivers()[SourceLanguage.PYTHON]
        registry = {
            **adapters.language_drivers(), SourceLanguage.PYTHON: replace(python, module_edges=None),
        }
        files = {
            "a/defs.py": "def shared():\n    pass\n",
            "b/user.py": "from a.defs import shared\nshared()\n",
        }
        with mock.patch.object(checks, "language_drivers", return_value=registry):
            check = self._measure(files, outcome="error")
        rows = report_rows(check, "measurement", "modules")
        self.assertEqual([(row["interface"], row["parts"]) for row in rows], [(None, None), (None, None)])

    def test_every_language_reader_is_measured(self) -> None:
        files = {
            "a/__init__.py": "LIMIT = 10\n",
            "a/defs.el": (
                "(defun shared () nil)\n(defun private () nil)\n(defun local-only () nil) (provide 'defs)\n"
            ),
            "b/user.el": "(require 'defs) (setq callback #'shared)\n",
            "b/defs.sh": "shared() { :; }\nprivate() { :; }\nlocal_only() { :; }\n",
            "a/user.sh": "source ../b/defs.sh && shared\n",
        }
        pinned_shfmt = tools.tool_binary("shfmt")
        with mock.patch.object(shell_syntax, "tool_binary", return_value=pinned_shfmt):
            check = self._measure(files)
        self.assertEqual(report_rows(check, "measurement", "modules"), [
            {
                "module": "a", "interface": 1, "definitions": 4, "lines": 5, "files": 3, "depth": 5,
                "parts": 3, "values": 1,
            },
            {
                "module": "b", "interface": 1, "definitions": 3, "lines": 4, "files": 2, "depth": 4,
                "parts": 2, "values": 0,
            },
        ])

    def test_classes_and_module_values_count_as_definitions_and_interface(self) -> None:
        check = self._measure({
            "lib/models.py": (
                "LIMIT = 10\n\nclass Account:\n    def balance(self):\n        return LIMIT\n\n"
                "def helper():\n    return LIMIT\n"
            ),
            "app/main.py": (
                "from lib.models import Account, LIMIT, helper\n\n"
                "print(Account().balance(), LIMIT, helper())\n"
            ),
        }, modules="""
[modules.lib]
files = ["lib/*"]
entry_points = []
allowed_dependencies = []

[modules.app]
files = ["app/*"]
entry_points = []
allowed_dependencies = ["lib"]
""")
        producer, _ = report_rows(check, "measurement", "modules")
        self.assertEqual(producer["module"], "lib")
        self.assertEqual(producer["definitions"], 4)
        self.assertEqual(producer["interface"], 3)
        self.assertEqual(producer["values"], 2)

    def test_elisp_values_are_measured(self) -> None:
        check = self._measure({
            "a/defs.el": (
                "(defvar limit 10)\n(defconst fixed 1)\n(defcustom choice 2 \"Value.\")\n"
                "(cl-defstruct (record (:constructor make-record)))\n"
                "(defclass setting () ())\n(provide 'defs)\n"
            ),
            "b/user.el": "(require 'defs)\n(list limit fixed choice record setting)\n",
        })
        producer = self._module_rows(check)["a"]
        self.assertEqual((producer["definitions"], producer["values"], producer["interface"]), (5, 5, 5))

    def test_module_values_follow_python_assignment_targets_and_scopes(self) -> None:
        check = self._measure({
            "a/defs.py": (
                "if True:\n    limit: int = 10\n"
                "low, *rest = items = (1, 2, 3)\n"
                "class Account:\n    internal = 1\n"
                "def helper():\n    local = 1\n    class Local: pass\n"
                "Account.internal = 2\n"
            ),
            "b/user.py": "from a.defs import limit, rest\nprint(limit, rest)\n",
        })
        producer, _ = report_rows(check, "measurement", "modules")
        self.assertEqual(producer["definitions"], 7)
        self.assertEqual(producer["interface"], 2)
        self.assertEqual(producer["values"], 6)

    def test_a_file_over_the_bound_fails_beside_a_module_without_a_reader(self) -> None:
        names = [f"entry_{index}" for index in range(80)]
        source = "".join(f"def {name}():\n    pass\n" for name in names)
        caller = "from a.defs import *\n" + "".join(f"{name}()\n" for name in names)
        check = self._measure({
            "a/defs.py": source, "b/user.py": caller, "b/unread.js": "function unread() {}\n",
        }, outcome="fail")
        self.assertEqual(only_finding(check)["count"], len(names))
        rows = report_rows(check, "measurement", "modules")
        self.assertEqual(rows[0]["interface"], len(names))
        self.assertEqual(rows[1], {
            "module": "b", "interface": None, "definitions": None,
            "lines": None, "files": None, "depth": None, "parts": None, "values": None,
        })
        self.assertEqual(report_rows(check, "measurement", "missing_readers"), [
            {"language": "javascript", "driver": "shape_facts", "paths": ["b/unread.js"]},
        ])

    def test_files_with_no_dependency_between_them_are_named_as_separate_parts(self) -> None:
        files = {
            "a/one.py": "def one():\n    pass\n",
            "a/two.py": "def two():\n    pass\n",
            "b/user.py": "from a.one import one\nfrom a.two import two\none()\ntwo()\n",
        }
        check = self._measure(files, outcome="fail")
        self.assertEqual(
            check["reason"], "0 files over the bound 18; 1 modules split into parts",
        )
        finding = only_finding(check)
        self.assertEqual(finding["subject"], "a")
        self.assertEqual(finding["parts"], 2)
        message = report_text(finding, "message")
        for expected in (
            "module a has 2 parts with no dependency between them",
            "part 1: a/one.py; part 2: a/two.py",
            "declare each part as its own module, or connect them through a real dependency",
        ):
            self.assertIn(expected, message)
        parts = {row["module"]: row["parts"] for row in report_rows(check, "measurement", "modules")}
        self.assertEqual(parts, {"a": 2, "b": 1})

        files["a/one.py"] = "from a.two import two\n\ndef one():\n    two()\n"
        files["a/two.py"] = "from a.one import one\n\ndef two():\n    one()\n"
        check = self._measure(files)
        self.assertEqual(report_rows(check, "findings"), [])
        parts = {row["module"]: row["parts"] for row in report_rows(check, "measurement", "modules")}
        self.assertEqual(parts, {"a": 1, "b": 1})

    def test_parts_follow_only_production_files_with_the_shared_traversal(self) -> None:
        files = {
            "a/one.py": "def one():\n    pass\n",
            "a/two.py": "def two():\n    pass\n",
            "b/verify_both.py": "import a.one\nimport a.two\n",
            "b/user.py": "from a.one import one\nfrom a.two import two\none()\ntwo()\n",
        }
        with mock.patch.object(
            graph_evidence.DependencyGraph, "reachable", autospec=True,
            wraps=graph_evidence.DependencyGraph.reachable,
        ) as traverse:
            check = self._measure(files, verifier_is_test=True, outcome="fail")
        rows = {row["module"]: row for row in report_rows(check, "measurement", "modules")}
        self.assertEqual(rows["a"]["parts"], 2)
        self.assertEqual(only_finding(check)["subject"], "a")
        self.assertEqual({call.args[2].value for call in traverse.call_args_list}, {"forward", "reverse"})
        (self.repo / "b/verify_both.py").unlink()
        for importer in ("one", "two"):
            with self.subTest(importer=importer):
                files = {
                    "a/one.py": "def one():\n    pass\n",
                    "a/two.py": "def two():\n    pass\n",
                    "b/user.py": "from a.one import one\nfrom a.two import two\none()\ntwo()\n",
                }
                if importer == "one":
                    files["a/one.py"] = "from a.two import two\n\ndef one():\n    two()\n"
                else:
                    files["a/two.py"] = "from a.one import one\n\ndef two():\n    one()\n"
                check = self._measure(files)
                a_row = next(
                    row for row in report_rows(check, "measurement", "modules") if row["module"] == "a"
                )
                self.assertEqual(a_row["parts"], 1)

    def test_a_gap_withholds_only_the_measurements_it_can_affect(self) -> None:
        files = {
            "a/one.py": "from a.two import two\n\ndef one():\n    two()\n",
            "a/two.py": "def two():\n    pass\n",
            "a/three.py": "import importlib\nimportlib.import_module(42)\n\ndef three():\n    pass\n",
            "b/user.py": "from a.one import one\nfrom a.three import three\none()\nthree()\n",
        }
        check = self._measure(files, diagnostics=(
            "module a: unresolved reference a/three.py:2: "
            "dynamic import not measured: module name must be a string literal",
        ))
        self.assertEqual(report_rows(check, "findings"), [])
        self.assertEqual(report_rows(check, "measurement", "modules"), [
            {
                "module": "a", "interface": 2, "definitions": 3, "lines": 11, "files": 3, "depth": 5.5,
                "parts": None, "values": 0,
            },
            {
                "module": "b", "interface": 0, "definitions": 0, "lines": 4, "files": 1, "depth": None,
                "parts": 1, "values": 0,
            },
        ])

        del files["a/three.py"]
        (self.repo / "a/three.py").unlink()
        files["a/one.py"] = "def one():\n    pass\n"
        files["b/user.py"] = (
            "import importlib\nfrom a.one import one\nfrom a.two import two\n"
            "importlib.import_module(42)\none()\ntwo()\n"
        )
        check = self._measure(files, diagnostics=(
            "module b: unresolved reference b/user.py:4: "
            "dynamic import not measured: module name must be a string literal",
        ), outcome="fail")
        self.assertEqual(len(report_rows(check, "findings")), 1)
        self.assertEqual(report_rows(check, "measurement", "modules"), [
            {
                "module": "a", "interface": 2, "definitions": 2, "lines": 4, "files": 2, "depth": 2,
                "parts": 2, "values": 0,
            },
            {
                "module": "b", "interface": 0, "definitions": 0, "lines": 6, "files": 1, "depth": None,
                "parts": 1, "values": 0,
            },
        ])

    def test_a_file_no_reader_can_read_leaves_only_its_module_unmeasured(self) -> None:
        files = {
            "a/one.py": "def one():\n    pass\n",
            "a/bad.el": "(provide 'bad)\n(defun broken (\n",
            "b/user.py": "from a.one import one\none()\n",
        }
        check = self._measure(files, diagnostics=("module a not measured: a/bad.el:",), outcome="error")
        usable, refused = report_rows(check, "measurement", "modules")
        self.assertEqual(usable, {
            "module": "b", "interface": 0, "definitions": 0, "lines": 2, "files": 1,
            "depth": None, "parts": 1, "values": 0,
        })
        self.assertEqual(refused, dict.fromkeys(usable) | {"module": "a"})

    def test_an_unreadable_file_leaves_only_its_module_unmeasured(self) -> None:
        unreadable = self.repo / "a/unreadable.py"
        read_bytes = Path.read_bytes

        def read(path: Path) -> bytes:
            if path == unreadable:
                raise OSError("source read failed")
            return read_bytes(path)

        with mock.patch.object(Path, "read_bytes", read):
            check = self._measure({
                "a/unreadable.py": "def missing():\n    pass\n",
                "b/usable.py": "def usable():\n    pass\n",
            }, diagnostics=("module a not measured: a/unreadable.py: source read failed",), outcome="error")
        measured, refused = report_rows(check, "measurement", "modules")
        self.assertEqual(measured, {
            "module": "b", "interface": 0, "definitions": 1, "lines": 2, "files": 1,
            "depth": None, "parts": 1, "values": 0,
        })
        self.assertEqual(refused, dict.fromkeys(measured) | {"module": "a"})

    def _python_shape_reader(
        self, refuses: Callable[[Mapping[str, bytes | None]], bool],
    ) -> dict[str, languages.Language]:
        python = adapters.language_drivers()[SourceLanguage.PYTHON]
        read = python.shape_facts
        assert read is not None

        def shape_facts(
            sources: languages.ShapeSources,
        ) -> Mapping[str, languages.FileIndex[languages.FunctionShape]]:
            if refuses(sources.contents):
                raise ValueError("refused by the test reader")
            return read(sources)

        return {
            **adapters.language_drivers(), SourceLanguage.PYTHON: replace(python, shape_facts=shape_facts),
        }

    def test_a_file_only_the_shape_reader_refuses_leaves_only_its_module_unmeasured(self) -> None:
        files = {
            "a/one.py": "def one():\n    pass\n",
            "a/odd.py": "def odd():\n    pass\n",
            "b/user.py": "from a.one import one\none()\n",
        }
        registry = self._python_shape_reader(lambda contents: "a/odd.py" in contents)
        with mock.patch.object(checks, "language_drivers", return_value=registry):
            check = self._measure(files, diagnostics=(
                "module a not measured: a/odd.py: refused by the test reader",
            ), outcome="error")
        rows = report_rows(check, "measurement", "modules")
        self.assertEqual({row["module"]: (row["files"], row["interface"]) for row in rows}, {
            "a": (None, None), "b": (1, 0),
        })

    def test_a_split_finding_lists_unused_parts_and_shortens_long_parts(self) -> None:
        chain = [f"a/c{index}.py" for index in range(1, 6)]
        files = {path: "VALUE = 1\n" for path in chain}
        files["a/one.py"] = "".join(f"import a.c{index}\n" for index in range(1, 6))
        files["a/two.py"] = "VALUE = 2\n"
        files["a/three.py"] = "VALUE = 3\n"
        files["b/user.py"] = "import a.one\nimport a.two\n"
        message = report_text(only_finding(self._measure(files, outcome="fail")), "message")
        self.assertIn(
            "module a has 3 parts with no dependency between them: "
            "part 1: a/c1.py, a/c2.py, a/c3.py, a/c4.py, a/c5.py and 1 more; part 2: a/two.py; "
            "unused: a/three.py;",
            message,
        )

        del files["a/two.py"]
        (self.repo / "a/two.py").unlink()
        files["b/user.py"] = "import a.one\n"
        check = self._measure(files)
        self.assertEqual(report_rows(check, "findings"), [])
        self.assertEqual(report_rows(check, "measurement", "modules")[0]["parts"], 2)

    def test_interface_counts_only_module_level_definitions(self) -> None:
        check = self._measure({
            "a/defs.py": (
                "def anchor():\n"
                "    local_value = 1\n"
                "    return local_value\n\n"
                "class Box:\n"
                "    attr_value = 2\n"
                "    def method_value(self):\n"
                "        return self.attr_value\n"
            ),
            "b/user.py": (
                "from a.defs import anchor\n"
                "print(local_value, attr_value)\n"
                "Box().method_value()\n"
            ),
        })
        self.assertEqual(self._module_rows(check)["a"]["interface"], 0)

    def test_a_stdlib_import_does_not_count_against_a_same_named_definition(self) -> None:
        check = self._measure({
            "a/defs.py": "def partial():\n    pass\n\ndef other():\n    pass\n",
            "b/user.py": "from a.defs import other\nfrom functools import partial\npartial()\n",
        })
        self.assertEqual(self._module_rows(check)["a"]["interface"], 0)

    def test_an_attribute_of_a_local_call_is_not_an_imported_use(self) -> None:
        check = self._measure({
            "a/defs.py": "def shared():\n    pass\n",
            "b/user.py": (
                "from a.defs import shared\n"
                "def use(make):\n"
                "    return make().shared()\n"
            ),
        })
        self.assertEqual(self._module_rows(check)["a"]["interface"], 0)

    def test_uses_count_only_against_the_file_they_resolve_to(self) -> None:
        check = self._measure({
            "a/defs.py": "def shared():\n    pass\n\ndef other():\n    pass\n",
            "b/defs.py": "def shared():\n    pass\n",
            "c/use.py": (
                "from a.defs import other\nfrom b.defs import shared\n"
                "shared()\nother()\n"
            ),
            "d/use.py": (
                "from a.defs import other\n"
                "shared = 1\n"
                "print(shared, other())\n"
            ),
        }, modules=MODULES + """
[modules.c]
files = ["c/*"]
entry_points = []
allowed_dependencies = ["a", "b"]

[modules.d]
files = ["d/*"]
entry_points = []
allowed_dependencies = ["a"]
""")
        rows = self._module_rows(check)
        self.assertEqual(rows["a"]["interface"], 1)
        self.assertEqual(rows["b"]["interface"], 1)
        self.assertEqual(rows["c"]["interface"], 0)
        self.assertEqual(rows["d"]["interface"], 0)

    def _assert_interface(self, files: dict[str, str], width: int) -> None:
        self.assertEqual(self._module_rows(self._measure(files))["a"]["interface"], width)

    def test_a_local_that_shadows_an_imported_name_is_not_a_use_of_it(self) -> None:
        for user in (
            "def use(shared):\n    return shared()\n",
            "def use():\n    shared = 1\n    return shared\n",
            "print([shared for shared in (1, 2)])\n",
        ):
            with self.subTest(user=user):
                self._assert_interface({
                    "a/defs.py": "def shared():\n    pass\n",
                    "b/user.py": f"from a.defs import shared\n{user}",
                }, 0)

    def test_a_name_imported_from_the_file_counts_under_its_alias(self) -> None:
        self._assert_interface({
            "a/defs.py": "def partial():\n    pass\n",
            "b/user.py": "from a.defs import partial as bound\nbound()\n",
        }, 1)

    def test_an_explicit_reexport_counts_against_the_defining_file(self) -> None:
        self._assert_interface({
            "a/defs.py": "def shared():\n    pass\n",
            "a/face.py": "from .defs import shared as shared\n",
            "b/user.py": "from a.face import shared as bound\nbound()\n",
        }, 1)

    def test_a_loaded_module_counts_only_the_names_reached_through_it(self) -> None:
        for load in (
            "import runpy\nloaded = runpy.run_path('../a/defs.py')\nloaded.shared()\n",
            "import importlib\nimportlib.import_module('a.defs').shared()\n",
            (
                "import importlib.util\n"
                "def load():\n"
                "    spec = importlib.util.spec_from_file_location('defs', '../a/defs.py')\n"
                "    loaded = importlib.util.module_from_spec(spec)\n"
                "    spec.loader.exec_module(loaded)\n"
                "    return loaded.shared\n"
            ),
        ):
            with self.subTest(load=load):
                self._assert_interface({
                    "a/defs.py": "loader = 1\n\ndef partial():\n    pass\n\ndef shared():\n    pass\n",
                    "b/user.py": f"from functools import partial\n{load}partial()\n",
                }, 1)

    def test_a_moved_function_local_or_class_body_name_does_not_count(self) -> None:
        inner = (
            "def hold():\n    local_value = 2\n    return local_value\n"
            "class Box:\n    attr_value = 2\n    def moved(self): return 2\n"
        )
        check = self._judge_change({
            "a/defs.py": f"def one(): return 1\n{inner}",
            "b/user.py": "from a.defs import one\nprint(one())\n",
        }, {
            "a/defs.py": "def one(): return 1\n",
            "c/moved.py": inner,
            "b/user.py": (
                "from a.defs import one\nimport c.moved\n"
                "print(one(), local_value, attr_value, moved)\n"
            ),
        }, _BOUND_OF_ONE)
        self.assertEqual((check["outcome"], check["findings"]), ("pass", []), check["reason"])

    def _module_rows(self, check: dict[str, object]) -> dict[object, dict[str, object]]:
        return {row["module"]: row for row in report_rows(check, "measurement", "modules")}

    def _assert_gap(self, check: dict[str, object], operand: str, withheld: list[str]) -> dict[str, object]:
        row, = report_rows(check, "measurement", "gaps")
        self.assertEqual((row["operand"], row["withheld"]), (operand, withheld))
        return row

    def test_a_python_definition_and_assignment_to_one_name_count_once(self) -> None:
        check = self._measure({
            "a/defs.py": "def limit():\n    pass\n\nlimit = wrap(limit)\n",
            "b/user.py": "from a.defs import limit\nlimit()\n",
        })
        row = self._module_rows(check)["a"]
        self.assertEqual((row["definitions"], row["values"], row["interface"]), (1, 1, 1))

    def test_an_elisp_function_and_variable_with_one_name_count_twice(self) -> None:
        for use in ("(limit)", "limit"):
            with self.subTest(use=use):
                check = self._measure({
                    "a/defs.el": "(defun limit () 1)\n(defvar limit 2)\n(provide 'defs)\n",
                    "b/user.el": f"(require 'defs)\n{use}\n",
                })
                row = self._module_rows(check)["a"]
                self.assertEqual((row["definitions"], row["values"], row["interface"]), (2, 1, 1))

    def test_a_bash_function_and_variable_with_one_name_count_twice(self) -> None:
        with mock.patch.object(shell_syntax, "tool_binary", return_value=tools.tool_binary("shfmt")):
            check = self._measure({
                "a/defs.sh": "limit() { :; }\nlimit=2\n",
                "b/user.sh": 'source ../a/defs.sh\necho "$limit"\n',
                "b/user.el": '(load "a/defs.sh" nil nil t)\n(funcall \'limit)\n',
            })
        row = self._module_rows(check)["a"]
        self.assertEqual((row["definitions"], row["values"], row["interface"]), (2, 1, 1))

    def test_python_accessors_and_overloads_bind_by_name(self) -> None:
        for source, counts in (
            ("@property\ndef limit(): return 1\n@limit.setter\ndef limit(value): pass\n", (1, 0)),
            (
                "class Account:\n"
                "    @property\n    def size(self): return 1\n"
                "    @size.setter\n    def size(self, value): pass\n"
                "    @size.deleter\n    def size(self): pass\n",
                (2, 1),
            ),
            (
                "from typing import overload\n"
                "@overload\ndef measure(value: int) -> int: ...\n"
                "@overload\ndef measure(value: str) -> str: ...\n"
                "def measure(value): return value\n",
                (1, 0),
            ),
        ):
            with self.subTest(source=source):
                row = self._single_row({"a/defs.py": source})
                self.assertEqual((row["definitions"], row["values"]), counts)

    def test_declarations_without_values_bind_nothing(self) -> None:
        for path, source in (
            ("a/defs.py", "sample: int\n"),
            ("a/defs.sh", "declare sample\nexport also_sample\n"),
        ):
            with self.subTest(path=path):
                row = self._single_row({path: source}, shell=path.endswith(".sh"))
                self.assertEqual((row["definitions"], row["values"], row["interface"]), (0, 0, 0))
                (self.repo / path).unlink()

    def test_bash_assignments_bind_only_in_the_current_shell(self) -> None:
        with mock.patch.object(shell_syntax, "tool_binary", return_value=tools.tool_binary("shfmt")):
            check = self._measure({
                "a/defs.sh": (
                    "KEPT=1\nPIPED=2 | cat\n{ GROUPED=3; } | cat\nBACKGROUND=4 &\n"
                    "( SUBSHELL=5 )\n: \"$(SUBSTITUTED=6)\"\n: <(PROCESS=7)\n"
                    "coproc { COPROCESS=8; }\n{ COMBINED=9; } |& cat\n"
                    "( discarded() { :; } )\n"
                ),
                "b/user.sh": (
                    "source ../a/defs.sh\n"
                    ": \"$KEPT $PIPED $GROUPED $BACKGROUND $SUBSHELL $SUBSTITUTED "
                    "$PROCESS $COPROCESS $COMBINED\"\n"
                ),
            })
        row = self._module_rows(check)["a"]
        self.assertEqual((row["definitions"], row["values"], row["interface"]), (1, 1, 1))

    def test_elisp_special_declaration_does_not_bind_a_value(self) -> None:
        check = self._measure({
            "a/defs.el": "(defvar limit 1)\n(provide 'defs)\n",
            "b/user.el": "(require 'defs)\n(defvar limit)\nlimit\n",
        })
        rows = self._module_rows(check)
        self.assertEqual((rows["a"]["values"], rows["a"]["interface"], rows["b"]["values"]), (1, 1, 0))

    def test_elisp_symbol_classification_follows_the_walk(self) -> None:
        for definition, use, width in (
            ("(defvar limit 1)", "(defun f () (cond (limit 1)))", 1),
            ("(defun limit () 1)", "(pcase x (_ limit))", 0),
            ("(defvar limit 1)", "(funcall 'limit)", 1),
        ):
            with self.subTest(use=use):
                check = self._measure({
                    "a/defs.el": f"{definition}\n(provide 'defs)\n",
                    "b/user.el": f"(require 'defs)\n{use}\n",
                })
                self.assertEqual(self._module_rows(check)["a"]["interface"], width)

    def test_an_elisp_value_use_does_not_reach_a_function_definition(self) -> None:
        check = self._measure({
            "a/defs.el": (
                "(defun shared () 1)\n(defun quoted_fn () 2)\n"
                "(defun funcalled () 3)\n(provide 'defs)\n"
            ),
            "b/user.el": "(require 'defs)\nshared\n#'quoted_fn\n(funcall 'funcalled)\n",
            "dummy.py": "",
        })
        producer, _ = report_rows(check, "measurement", "modules")
        self.assertEqual((producer["definitions"], producer["interface"]), (3, 2))

    def test_interpreter_invocations_leave_no_gap_and_split_their_module(self) -> None:
        pinned_shfmt = tools.tool_binary("shfmt")
        with mock.patch.object(shell_syntax, "tool_binary", return_value=pinned_shfmt):
            check = self._measure({
                "a/main.sh": "bash -c ':'\nbash -x ../b/run.sh\nsource ../b/lib.sh\n",
                "b/run.sh": "runner_value=1\n",
                "b/lib.sh": "library_value=2\n",
                "dummy.py": "",
            }, outcome="fail")
        self.assertNotIn("gaps", report_object(check, "measurement"))
        finding = only_finding(check)
        self.assertEqual((finding["subject"], finding["parts"]), ("b", 2))
        message = report_text(finding, "message")
        self.assertIn("b/run.sh", message)
        self.assertIn("b/lib.sh", message)

    def test_computed_elisp_references_withhold_only_the_target_module_interface(self) -> None:
        for form, operand in (("(load my-file)", "my-file"), ("(require my-feature)", "my-feature"),
                              ("(require 'defs my-file)", "my-file")):
            with self.subTest(form=form):
                check = self._measure({
                    "a/defs.el": "(defvar limit 1)\n(provide 'defs)\n",
                    "b/user.el": f"{form}\nlimit\n",
                })
                row = self._module_rows(check)["a"]
                self.assertIsNone(row["interface"])
                gap = self._assert_gap(check, operand, ["a.depth", "a.interface"])
                self.assertIn("a/defs.el", report_array(gap, "possible_targets"))

    def test_a_computed_python_anchor_preserves_the_full_module_suffix(self) -> None:
        modules = MODULES + """
[modules.c]
files = ["other.py", "other/*"]
entry_points = []
allowed_dependencies = []
"""
        for suffix, target, decoy in (
            (".plugin", "b/plugin.py", "other.py"),
            (".plugin.sub", "b/plugin/sub.py", "other/plugin.py"),
        ):
            with self.subTest(suffix=suffix):
                check = self._measure({
                    "a/user.py": f"import importlib\nimportlib.import_module({suffix!r}, pkg).VALUE\n",
                    target: "VALUE = 1\n",
                    decoy: "VALUE = 2\n",
                }, modules.replace('"b/*"', '"b/**"'))
                rows = self._module_rows(check)
                self.assertIsNone(rows["b"]["interface"])
                self.assertEqual(rows["c"]["interface"], 0)
                gap = self._assert_gap(check, "importlib.import_module", ["b.depth", "b.interface"])
                self.assertEqual(gap["possible_targets"], [target])
                (self.repo / target).unlink()
                (self.repo / decoy).unlink()

    def test_unresolved_path_load_withholds_parts_even_without_a_split(self) -> None:
        check = self._measure({
            "a/load.py": "import runpy\nrunpy.run_path(*args)\n",
            "a/defs.py": "VALUE = 1\n",
        })
        row = self._module_rows(check)["a"]
        self.assertEqual((row["files"], row["definitions"], row["parts"]), (2, 1, None))
        self._assert_gap(check, "runpy.run_path", ["a.parts"])

    def test_sibling_path_loads_resolve_and_count_attribute_uses(self) -> None:
        modules = """
[modules.defs]
files = ["pkg/defs.py"]
entry_points = []
allowed_dependencies = []

[modules.loader]
files = ["pkg/loader.py"]
entry_points = []
allowed_dependencies = ["defs"]
"""
        locations = ('Path(__file__).with_name("defs.py")', 'Path(__file__).parent / "defs.py"')
        loaders = {
            "runpy": "import runpy\ndefs = runpy.run_path({location})\n",
            "importlib": (
                "import importlib.util\n"
                "spec = importlib.util.spec_from_file_location('defs', {location})\n"
                "defs = importlib.util.module_from_spec(spec)\n"
                "spec.loader.exec_module(defs)\n"
            ),
        }
        for location, (loader, load) in itertools.product(locations, loaders.items()):
            with self.subTest(location=location, loader=loader):
                check = self._measure({
                    "pkg/defs.py": "def shared():\n    pass\n\ndef unused():\n    pass\n",
                    "pkg/loader.py": (
                        "from pathlib import Path\n" + load.format(location=location) + "defs.shared()\n"
                    ),
                }, modules=modules)
                self.assertEqual(self._module_rows(check)["defs"]["interface"], 1)
                self.assertNotIn("gaps", report_object(check, "measurement"))

    def test_a_main_run_withholds_only_its_own_parts(self) -> None:
        for operand in ("run_path", "run_module"):
            with self.subTest(operand=operand):
                check = self._measure({
                    "a/defs.py": "def shared():\n    pass\n\ndef leaked():\n    pass\n",
                    "b/run.py": (
                        f"import runpy\nrunpy.{operand}(name, run_name='__main__')\nleaked()\n"
                    ),
                    "b/consumer.py": "from a.defs import shared\nshared()\n",
                    "b/marker.py": "VALUE = 1\n",
                }, modules=MAIN_RUN_MODULES, diagnostics=(
                    f"module b: unresolved reference b/run.py:2: unresolved path load "
                    f"runpy.{operand}: the path argument must be an unambiguous string literal; "
                    "withholds b.parts",
                ))
                rows = self._module_rows(check)
                self.assertEqual((rows["a"]["interface"], rows["a"]["depth"]), (1, 5))
                self.assertEqual(rows["b"]["interface"], 0)
                self.assertIsNone(rows["b"]["parts"])
                self._assert_gap(check, f"runpy.{operand}", ["b.parts"])

    def test_a_resolved_main_run_names_no_definitions(self) -> None:
        check = self._measure({
            "a/defs.py": "def leaked():\n    pass\n",
            "b/run.py": (
                "import runpy\nrunpy.run_path('../a/defs.py', run_name='__main__')\nleaked()\n"
            ),
        }, modules=MAIN_RUN_MODULES)
        row = self._module_rows(check)["a"]
        self.assertEqual((row["interface"], row["depth"]), (0, None))
        self.assertNotIn("gaps", report_object(check, "measurement"))

    def test_a_main_run_through_a_rebound_loader_withholds_the_interface(self) -> None:
        check = self._measure({
            "a/defs.py": "def leaked():\n    pass\n",
            "b/run.py": (
                "import runpy\nrunpy = other\nrunpy.run_module(name, run_name='__main__')\nleaked()\n"
            ),
        }, modules=MAIN_RUN_MODULES)
        self.assertIsNone(self._module_rows(check)["a"]["interface"])
        self._assert_gap(check, "runpy.run_module", ["a.depth", "a.interface"])

    def test_a_gap_covering_only_a_reached_definition_keeps_the_interface(self) -> None:
        check = self._measure({
            "a/defs.py": "def limit(): return 10\n",
            "b/user.py": (
                "import importlib\nfrom a.defs import limit\nlimit()\nimportlib.import_module(name)\n"
            ),
        })
        producer, consumer = report_rows(check, "measurement", "modules")
        self.assertEqual((producer["interface"], producer["depth"]), (1, 1))
        self.assertEqual((consumer["interface"], consumer["definitions"]), (0, 0))
        self._assert_gap(check, "importlib.import_module", [])

    def test_a_rebound_value_name_counts_once(self) -> None:
        row = self._single_row({"a/defs.py": "limit = 10\nlimit = 20\n"})
        self.assertEqual((row["values"], row["definitions"]), (1, 1))
        row = self._single_row({"a/defs.py": "if True:\n    limit = 10\nelse:\n    limit = 20\n"})
        self.assertEqual((row["values"], row["definitions"]), (1, 1))

    def test_python_counts_the_module_and_class_bindings_of_the_same_name(self) -> None:
        row = self._single_row({"a/defs.py": (
            "def limit():\n"
            "    def local(): return 1\n"
            "    return local()\n"
            "class Config:\n"
            "    def limit(self): return 2\n"
        )})
        self.assertEqual((row["definitions"], row["values"]), (3, 1))

    def test_a_gap_withholds_only_the_interface_it_names(self) -> None:
        check = self._measure({
            "a/defs.py": "VALUE = 1\n",
            "b/user.py": "import importlib\nimportlib.import_module(name).VALUE\n",
        })
        rows = self._module_rows(check)
        self.assertEqual((rows["a"]["interface"], rows["a"]["depth"], rows["a"]["parts"]), (None, None, 1))
        self._assert_gap(check, "importlib.import_module", ["a.depth", "a.interface"])

    def test_a_test_file_gap_withholds_nothing(self) -> None:
        check = self._measure({
            "a/defs.py": "VALUE = 1\n",
            "b/verify_gap.py": "import importlib\nimportlib.import_module(name).VALUE\n",
            "b/user.py": "",
        }, verifier_is_test=True)
        rows = self._module_rows(check)
        self.assertEqual((rows["a"]["interface"], rows["b"]["files"]), (0, 1))
        self._assert_gap(check, "importlib.import_module", [])

    def test_an_internal_gap_withholds_parts_and_split_despite_links_from_a_test(self) -> None:
        check = self._measure({
            "b/one.py": "import importlib\nimportlib.import_module(name)\nVALUE = 1\n",
            "b/two.py": "OTHER = 2\n",
            "b/verify_both.py": "import b.one\nimport b.two\n",
            "c/user.py": "from b.one import VALUE\nfrom b.two import OTHER\nprint(VALUE, OTHER)\n",
        }, MODULES + """
[modules.c]
files = ["c/*"]
entry_points = []
allowed_dependencies = ["b"]
""", verifier_is_test=True)
        row = self._module_rows(check)["b"]
        self.assertEqual((row["interface"], row["parts"]), (2, None))
        self.assertEqual(report_rows(check, "findings"), [])
        self._assert_gap(check, "importlib.import_module", ["b.parts", "b.split"])

    def test_an_internal_gap_withholds_a_split_whose_wording_can_change(self) -> None:
        check = self._measure({
            "a/one.py": "def one():\n    pass\n",
            "a/two.py": "def two():\n    pass\n",
            "a/three.py": "import importlib\nimportlib.import_module(name)\n",
            "b/user.py": "from a.one import one\nfrom a.two import two\none()\ntwo()\n",
        })
        row = self._module_rows(check)["a"]
        self.assertEqual((row["interface"], row["parts"]), (2, None))
        self.assertEqual(report_rows(check, "findings"), [])
        self._assert_gap(check, "importlib.import_module", ["a.parts", "a.split"])

    def test_an_invalid_diff_base_is_reported_without_a_bound_verdict(self) -> None:
        self.write_config(BASE_CONFIG + "\n[checks.module-depth]\nadapter = \"module_depth\"\n")
        result = self.run_qg("check", "--only", "module-depth", "--json", "--diff-base", "no-such-revision")
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(self.parse_json(result), "module-depth")
        self.assertEqual(check["outcome"], "error")
        self.assertIn("no-such-revision", str(check["reason"]))

    def test_a_file_at_the_bound_passes_and_one_name_over_fails(self) -> None:
        bound = adapters.ADAPTERS["module_depth"].profile_rule.threshold
        assert bound is not None
        names = [f"entry_{index}" for index in range(bound)]
        source = "".join(f"def {name}():\n    return {index}\n" for index, name in enumerate(names))
        user = "from a.defs import *\n" + "".join(f"{name}()\n" for name in names)
        check = self._measure({"a/defs.py": source, "b/user.py": user}, modules="", outcome="pass")
        self.assertEqual(report_rows(check, "findings"), [])
        over = [*names, "extra_name"]
        source = "".join(f"def {name}():\n    return {index}\n" for index, name in enumerate(over))
        user = "from a.defs import *\n" + "".join(f"{name}()\n" for name in over)
        extra = "from a.defs import extra_name\nextra_name()\n"
        check = self._measure({
            "a/defs.py": source, "b/user.py": user, "c/extra.py": extra,
        }, modules="", outcome="fail")
        finding = only_finding(check)
        self.assertEqual(finding["subject"], "a/defs.py")
        self.assertEqual(finding["rule"], "module_depth/bound")
        self.assertEqual((finding["count"], finding["bound"]), (bound + 1, bound))
        self.assertEqual(
            report_rows(finding, "names")[0],
            {"name": "extra_name", "files": ["b/user.py", "c/extra.py"]},
        )
        message = report_text(finding, "message")
        self.assertIn(
            f"file a/defs.py has {bound + 1} names used by other files, over the bound {bound}",
            message,
        )
        self.assertIn("extra_name (b/user.py, c/extra.py)", message)
        self.assertLess(message.index("extra_name"), message.index("entry_0"))

    def _judge_change(
        self, base: dict[str, str], change: dict[str, str | None], policy: str = "",
    ) -> dict[str, object]:
        """Commit BASE, write CHANGE over it, where None deletes a file, and judge the change."""
        (self.repo / "a.py").unlink(missing_ok=True)
        for path, content in base.items():
            self.add_file(path, content)
        self.write_config(BASE_CONFIG + "\n[checks.module-depth]\nadapter = \"module_depth\"\n" + policy)
        self.commit_all("base")
        for path, changed in change.items():
            if changed is None:
                (self.repo / path).unlink()
            else:
                self.add_file(path, changed)
        self.commit_all("change")
        result = self.run_qg("check", "--only", "module-depth", "--json", "--diff-base", "HEAD^")
        return self.check_by_id(self.parse_json(result), "module-depth")

    def test_moving_used_names_to_a_new_file_still_counts_against_the_base_file(self) -> None:
        bound = adapters.ADAPTERS["module_depth"].profile_rule.threshold
        assert bound is not None
        names = [f"entry_{index}" for index in range(bound)]
        definitions = {name: f"def {name}():\n    return {index}\n" for index, name in enumerate(names)}
        base_defs = "".join(definitions.values())
        base_user = "from a.defs import *\n" + "".join(f"{name}()\n" for name in names)
        moved_names = names[-5:]
        kept = [*names[:-5], "added_name"]
        definitions["added_name"] = "def added_name():\n    return 99\n"
        moved_defs = "".join(definitions[name] for name in moved_names)
        kept_defs = "".join(definitions[name] for name in kept)
        user = (
            f"from a.defs import {', '.join(kept)}\n"
            f"from c.moved import {', '.join(moved_names)}\n"
            + "".join(f"{name}()\n" for name in [*kept, *moved_names])
        )
        finding = only_finding(self._judge_change(
            {"a/defs.py": base_defs, "b/user.py": base_user},
            {"a/defs.py": kept_defs, "c/moved.py": moved_defs, "b/user.py": user},
        ))
        self.assertEqual((finding["subject"], finding["rule"]), ("a/defs.py", "module_depth/move"))
        self.assertEqual((finding["count"], finding["bound"]), (bound + 1, bound))
        self.assertEqual({row["name"] for row in report_rows(finding, "names")}, {*names, "added_name"})

    def test_moving_a_name_into_its_only_users_file_lowers_the_count(self) -> None:
        bound = adapters.ADAPTERS["module_depth"].profile_rule.threshold
        assert bound is not None
        names = [f"entry_{index}" for index in range(bound + 2)]
        definitions = {name: f"def {name}():\n    return {index}\n" for index, name in enumerate(names)}
        moved_name, kept = names[0], names[1:]
        finding = only_finding(self._judge_change(
            {
                "a/defs.py": "".join(definitions.values()),
                "b/user.py": "from a.defs import *\n" + "".join(f"{name}()\n" for name in names),
            },
            {
                "a/defs.py": "".join(definitions[name] for name in kept),
                "b/user.py": (
                    f"{definitions[moved_name]}\ndef local_user():\n    {moved_name}()\n"
                    f"from a.defs import {', '.join(kept)}\n"
                    + "".join(f"{name}()\n" for name in kept)
                ),
            },
        ))
        self.assertEqual((finding["subject"], finding["rule"]), ("a/defs.py", "module_depth/bound"))
        self.assertEqual(finding["count"], bound + 1)
        self.assertNotIn(moved_name, {row["name"] for row in report_rows(finding, "names")})

    def test_a_deleted_file_keeps_the_names_moved_out_of_it(self) -> None:
        check = self._judge_change({
            "a/defs.py": "def one(): return 1\ndef two(): return 2\n",
            "b/user.py": "from a.defs import one, two\none()\ntwo()\n",
        }, {
            "a/defs.py": None,
            "c/first.py": "def one(): return 1\n",
            "c/second.py": "def two(): return 2\n",
            "b/user.py": "from c.first import one\nfrom c.second import two\none()\ntwo()\n",
        }, _BOUND_OF_ONE)
        finding = only_finding(check)
        self.assertEqual((finding["file"], finding["rule"]), ("a/defs.py", "module_depth/move"))
        self.assertIn("2 of them moved out by this change", report_text(finding, "message"))

    def test_a_moved_definition_counts_after_its_body_is_edited(self) -> None:
        check = self._judge_change({
            "a/defs.py": "def one(): return 1\ndef two(): return 2\n",
            "b/user.py": "from a.defs import one, two\none()\ntwo()\n",
        }, {
            "a/defs.py": "def one(): return 1\n",
            "c/moved.py": "def two(): return 1 + 1\n",
            "b/user.py": "from a.defs import one\nfrom c.moved import two\none()\ntwo()\n",
        }, _BOUND_OF_ONE)
        finding = only_finding(check)
        self.assertEqual((finding["file"], finding["count"]), ("a/defs.py", 2))

    def test_a_private_helper_moved_out_is_not_a_name_other_files_use(self) -> None:
        check = self._judge_change({
            "a/defs.py": "def helper(): return 1\ndef one(): return helper()\n",
            "b/user.py": "from a.defs import one\none()\n",
        }, {
            "a/defs.py": "from c.moved import helper\ndef one(): return helper()\n",
            "c/moved.py": "def helper(): return 1\n",
        }, _BOUND_OF_ONE)
        self.assertEqual((check["outcome"], check["findings"]), ("pass", []), check["reason"])

    def test_a_duplicate_deleted_in_favour_of_an_unchanged_file_is_not_a_move(self) -> None:
        check = self._judge_change({
            "a/defs.py": "def one(): return 1\ndef two(): return 2\n",
            "c/kept.py": "def two(): return 2\n",
            "b/user.py": "from a.defs import one, two\none()\ntwo()\n",
        }, {
            "a/defs.py": "def one(): return 1\n",
            "b/user.py": "from a.defs import one\nfrom c.kept import two\none()\ntwo()\n",
        }, _BOUND_OF_ONE)
        self.assertEqual((check["outcome"], check["findings"]), ("pass", []), check["reason"])

    def test_names_moved_out_of_a_deleted_test_file_do_not_count_against_it(self) -> None:
        suite = """
[classes.suite]
code = true
test = true
description = "Test sources"

[[rule]]
pattern = "suite/*"
class = "suite"
reason = "test sources"
"""
        check = self._judge_change({
            "suite/defs": "#!/usr/bin/env python3\ndef one(): return 1\ndef two(): return 2\n",
            "suite/kept": "#!/usr/bin/env python3\n",
        }, {
            "suite/defs": None,
            "c/first.py": "def one(): return 1\n",
            "c/second.py": "def two(): return 2\n",
            "b/user.py": "from c.first import one\nfrom c.second import two\none()\ntwo()\n",
        }, _BOUND_OF_ONE + suite)
        self.assertEqual((check["outcome"], check["findings"]), ("pass", []), check["reason"])

    def test_a_changed_file_without_a_reader_leaves_the_move_rule_measured(self) -> None:
        script = """
[[rule]]
pattern = "*.js"
class = "python"
reason = "Native source"
"""
        check = self._judge_change({
            "a/defs.py": "def one(): return 1\ndef two(): return 2\n",
            "b/user.py": "from a.defs import one, two\none()\ntwo()\n",
            "b/unread.js": "function unread() {}\n",
        }, {
            "a/defs.py": "def one(): return 1\n",
            "c/moved.py": "def two(): return 2\n",
            "b/user.py": "from a.defs import one\nfrom c.moved import two\none()\ntwo()\n",
            "b/unread.js": "function changed() {}\n",
        }, _BOUND_OF_ONE + script)
        self.assertEqual(only_finding(check)["rule"], "module_depth/move")

    def test_a_gap_in_a_file_no_module_owns_withholds_nothing(self) -> None:
        check = self._measure({
            "a/defs.py": "def shared(): pass\n",
            "loose.py": "import importlib\nimportlib.import_module(42)\nshared()\n",
        }, modules=SINGLE_MODULE)
        self.assertIn("gaps", report_object(check, "measurement"))
        gap, = report_rows(check, "measurement", "gaps")
        self.assertEqual((gap["file"], gap["module"], gap["withheld"]), ("loose.py", None, []))

    def test_only_the_gate_tree_may_declare_the_measuring_stage(self) -> None:
        self.write_config(
            BASE_CONFIG + "\n[checks.module-depth]\nadapter = \"module_depth\"\nmeasuring_stage = true\n",
        )
        with self.assertRaisesRegex(ConfigError, "measuring_stage: expected the gate's own tree"):
            load_config(self.repo)


class GateModuleDepthTests(FixtureCase):
    """Judge one module-depth run over every declared module of the gate's own tree."""

    _result: subprocess.CompletedProcess[str]

    @classmethod
    def setUpClass(cls) -> None:
        """Run the command once for the tests that read its report."""
        super().setUpClass()
        with tempfile.TemporaryDirectory(prefix="qg-gate-depth-") as temporary:
            fixture = cls()
            fixture._create_workspace(Path(temporary))
            fixture.default_tool_env()
            cls._result = fixture.run_qg("check", "--only", "module-depth", "--json", cwd=GATE, repo=GATE)

    def _gate_check(self) -> dict[str, object]:
        self.assertEqual(self._result.returncode, 0, output(self._result))
        return self.check_by_id(self.parse_json(self._result), "module-depth")

    def test_the_loader_table_leaves_no_unresolved_reference(self) -> None:
        self.assertEqual([
            row for row in report_rows(self._gate_check(), "measurement", "gaps")
            if row["file"] == "quality_gate/python_lang.py"
        ], [])

    def test_every_declared_module_has_a_measured_interface_and_depth(self) -> None:
        rows = report_rows(self._gate_check(), "measurement", "modules")
        self.assertCountEqual([row["module"] for row in rows], load_config(GATE).module_contracts.modules)
        self.assertEqual([
            row["module"] for row in rows
            if row["interface"] is None or (row["depth"] is None and row["interface"] != 0)
        ], [])

    def test_the_gate_reports_over_bound_files_in_its_measuring_stage(self) -> None:
        check = self._gate_check()
        self.assertEqual(check["outcome"], "pass")
        self.assertIn("measuring stage", str(check["reason"]))
        findings = [
            row for row in report_rows(check, "findings")
            if row["rule"] in ("module_depth/bound", "module_depth/move")
        ]
        bound = adapters.ADAPTERS["module_depth"].profile_rule.threshold
        assert bound is not None
        self.assertTrue(findings)
        for finding in findings:
            count = finding["count"]
            self.assertIsInstance(count, int)
            assert isinstance(count, int)
            self.assertGreater(count, bound)
            self.assertEqual((finding["bound"], finding["blocking"]), (bound, False))
            self.assertIn("names used by other files", str(finding["message"]))
