"""Measure the interface, size and parts of modules through the gate command."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import replace
from pathlib import Path
from unittest import mock

from support import BASE_CONFIG, FixtureCase, only_finding, output, report_rows, report_text

from quality_gate import adapters, checks, languages, shell_syntax, tools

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


class ModuleDepthTests(FixtureCase):
    """Exercise cross-module calls and references with disposable repositories."""

    def _measure(
        self, files: dict[str, str], modules: str = MODULES, outcome: str = "pass",
        diagnostics: tuple[str, ...] = (), *, verifier_is_test: bool = False,
    ) -> dict[str, object]:
        (self.repo / "a.py").unlink(missing_ok=True)
        for path, content in files.items():
            self.add_file(path, content)
        config = BASE_CONFIG.replace('checks = ["smoke"]', 'checks = ["smoke", "module-graph"]')
        if verifier_is_test:
            config = config.replace('pattern = "*.py"', 'pattern = "*/[!v]*.py"')
        if any(path.endswith(".js") for path in files):
            config = config.replace('patterns = ["*.py", "*.sh", "*.el"]',
                                    'patterns = ["*.py", "*.sh", "*.el", "*.js"]')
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
checks = ["suite", "module-graph"]

[[rule]]
pattern = "b/verify_*.py"
class = "suite"
reason = "test sources"
""" if verifier_is_test else ""
        graph_classes = '["python", "suite"]' if verifier_is_test else '["python"]'
        self.write_config(config + """
[checks.suite]
adapter = "tests"
enforcement = "enforced"

[checks.suite.python]
run = ["{python}", "-m", "unittest", "discover", "-s", "tests"]
tests_pattern = '^Ran ([0-9]+) tests? in'

""" + suite + """

[checks.module-graph]
adapter = "module_graph"
enforcement = "enforced"
classes = """ + graph_classes + """

[checks.module-depth]
adapter = "module_depth"
enforcement = "advisory"
""" + modules)
        self.git("add", "-A")
        result = self.run_qg("check", "--only", "module-depth", "--json")
        self.assertEqual(result.returncode, 0, output(result))
        check = self.check_by_id(self.parse_json(result), "module-depth")
        for line in (check["reason"], *diagnostics):
            self.assertIn(f"module-depth: {line}", output(result))
        self.assertEqual(check["outcome"], outcome)
        self.assertEqual(check["enforcement"], "advisory")
        return check

    def test_reader_refusal_preserves_measurement_for_other_modules(self) -> None:
        check = self._measure({
            "a/defs.py": "def shared():\n    pass\n",
            "b/user.py": "from a.defs import shared\nshared()\n",
            "b/bad.py": "def broken(:",
        }, diagnostics=("module b not measured: b/bad.py:1:",))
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
        check = self._measure(files, verifier_is_test=True)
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
        registry = {
            **adapters.language_drivers(),
            languages.PYTHON: replace(adapters.language_drivers()[languages.PYTHON], module_edges=None),
        }
        files = {
            "a/defs.py": "def shared():\n    pass\n",
            "b/user.py": "from a.defs import shared\nshared()\n",
        }
        with mock.patch.object(checks, "language_drivers", return_value=registry):
            check = self._measure(files)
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
                "module": "a", "interface": 1, "definitions": 3, "lines": 5, "files": 3, "depth": 5,
                "parts": 3, "values": None,
            },
            {
                "module": "b", "interface": 1, "definitions": 3, "lines": 4, "files": 2, "depth": 4,
                "parts": 2, "values": None,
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
        self.assertEqual(producer["interface"], 4)
        self.assertEqual(producer["values"], 2)

    def test_a_language_without_value_uses_reports_values_not_measured(self) -> None:
        check = self._measure({
            "a/defs.el": "(defvar limit 10)\n(defun shared () limit)\n",
            "b/verify_user.py": "",
        }, modules="""
[modules.a]
files = ["a/*"]
entry_points = []
allowed_dependencies = []
""", diagnostics=("module a: values not measured: lisp reads no value uses",))
        row, = report_rows(check, "measurement", "modules")
        self.assertIsNone(row["values"])
        self.assertEqual(row["definitions"], 1)
        self.assertEqual(row["interface"], 0)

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
        self.assertEqual(producer["definitions"], 6)
        self.assertEqual(producer["interface"], 2)
        self.assertEqual(producer["values"], 5)

    def test_module_depth_is_advisory_measurement_only(self) -> None:
        names = [f"entry_{index}" for index in range(80)]
        source = "".join(f"def {name}():\n    pass\n" for name in names)
        caller = "from a.defs import *\n" + "".join(f"{name}()\n" for name in names)
        check = self._measure({
            "a/defs.py": source, "b/user.py": caller, "b/unread.js": "function unread() {}\n",
        })
        self.assertEqual(check["reason"], "no limits set; measurement only")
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
        self.assertEqual(check["reason"], "1 modules split into parts")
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

    def test_a_refused_file_leaves_its_module_unmeasured(self) -> None:
        files = {
            "a/one.py": "from a.two import two\n\ndef one():\n    two()\n",
            "a/two.py": "def two():\n    pass\n",
            "a/three.py": "import importlib\nimportlib.import_module(42)\n\ndef three():\n    pass\n",
            "b/user.py": "from a.one import one\nfrom a.three import three\none()\nthree()\n",
        }
        check = self._measure(files, diagnostics=(
            "module a not measured: a/three.py:2: "
            "dynamic import not measured: module name must be a string literal",
        ))
        self.assertEqual(report_rows(check, "findings"), [])
        self.assertEqual(report_rows(check, "measurement", "modules"), [
            {
                "module": "b", "interface": 0, "definitions": 0, "lines": 4, "files": 1, "depth": None,
                "parts": 1, "values": 0,
            },
            {
                "module": "a", "interface": None, "definitions": None, "lines": None, "files": None,
                "depth": None, "parts": None, "values": None,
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
            "module b not measured: b/user.py:4: "
            "dynamic import not measured: module name must be a string literal",
        ))
        self.assertEqual(report_rows(check, "findings"), [])
        self.assertEqual(report_rows(check, "measurement", "modules"), [
            {
                "module": "a", "interface": 0, "definitions": 2, "lines": 4, "files": 2, "depth": None,
                "parts": 2, "values": 0,
            },
            {
                "module": "b", "interface": None, "definitions": None, "lines": None, "files": None,
                "depth": None, "parts": None, "values": None,
            },
        ])

    def test_a_file_no_reader_can_read_leaves_only_its_module_unmeasured(self) -> None:
        files = {
            "a/one.py": "def one():\n    pass\n",
            "a/bad.el": "(provide 'bad)\n(defun broken (\n",
            "b/user.py": "from a.one import one\none()\n",
        }
        check = self._measure(files, diagnostics=("module a not measured: a/bad.el:",))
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
            }, diagnostics=("module a not measured: a/unreadable.py: source read failed",))
        measured, refused = report_rows(check, "measurement", "modules")
        self.assertEqual(measured, {
            "module": "b", "interface": 0, "definitions": 1, "lines": 2, "files": 1,
            "depth": None, "parts": 1, "values": 0,
        })
        self.assertEqual(refused, dict.fromkeys(measured) | {"module": "a"})

    def _python_shape_reader(
        self, refuses: Callable[[Mapping[str, bytes | None]], bool],
    ) -> dict[str, languages.Language]:
        python = adapters.language_drivers()[languages.PYTHON]
        read = python.shape_facts
        assert read is not None

        def shape_facts(
            sources: languages.ShapeSources,
        ) -> Mapping[str, languages.FileIndex[languages.FunctionShape]]:
            if refuses(sources.contents):
                raise ValueError("refused by the test reader")
            return read(sources)

        return {**adapters.language_drivers(), languages.PYTHON: replace(python, shape_facts=shape_facts)}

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
            ))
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
