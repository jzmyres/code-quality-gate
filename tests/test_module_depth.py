"""Measure the interface and size of modules through the gate command."""
from __future__ import annotations

from dataclasses import replace
from unittest import mock

from support import BASE_CONFIG, FixtureCase, output, report_rows

from quality_gate import adapters, checks, languages, shell_syntax, tools

__all__ = ()


class ModuleDepthTests(FixtureCase):
    """Exercise cross-module calls and references with disposable repositories."""

    def _measure(self, files: dict[str, str], modules: str = "") -> dict[str, object]:
        (self.repo / "a.py").unlink(missing_ok=True)
        for path, content in files.items():
            self.add_file(path, content)
        config = BASE_CONFIG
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
        self.write_config(config + """
[checks.suite]
adapter = "tests"
tier = 1
enforcement = "enforced"

[checks.suite.python]
run = ["{python}", "-m", "unittest", "discover", "-s", "b", "-p", "verify*.py"]
tests_pattern = '^Ran ([0-9]+) tests? in'

[modules.a]
files = ["a.py", "a/*"]
entry_points = []
allowed_dependencies = []

[modules.b]
files = ["b/*"]
entry_points = []
allowed_dependencies = ["a"]

[checks.module-graph]
adapter = "module_graph"
tier = 1
enforcement = "enforced"
classes = ["python"]

[checks.module-depth]
adapter = "module_depth"
tier = 1
enforcement = "advisory"
""" + modules)
        self.git("add", "-A")
        result = self.run_qg("check", "--only", "module-depth", "--json")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn("no limits set; measurement only", output(result))
        check = self.check_by_id(self.parse_json(result), "module-depth")
        self.assertEqual(check["outcome"], "pass")
        self.assertEqual(check["enforcement"], "advisory")
        return check

    def test_interface_counts_definitions_used_from_other_modules(self) -> None:
        source = "def shared():\n    pass\n\ndef tested():\n    pass\n\ndef internal():\n    internal()\n"
        files = {
            "a/defs.py": source,
            "b/user.py": "from a.defs import shared\nshared()\n",
            "b/verify_user.py": "from a.defs import tested\n\ndef test_helper():\n    tested()\n",
        }
        producer = {"module": "a", "interface": 1, "definitions": 3, "lines": 8, "files": 1, "depth": 8}
        check = self._measure(files)
        self.assertEqual(report_rows(check, "measurement", "modules"), [
            producer,
            {"module": "b", "interface": 0, "definitions": 0, "lines": 2, "files": 1, "depth": None},
        ])

        files["b/unread.js"] = "function unread() {}\n"
        check = self._measure(files)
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
        }, modules="""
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
        self.assertEqual([row["interface"] for row in report_rows(check, "measurement", "modules")],
                         [None, None])

    def test_every_language_reader_is_measured(self) -> None:
        files = {
            "a/__init__.py": "",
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
            {"module": "a", "interface": 1, "definitions": 3, "lines": 4, "files": 3, "depth": 4},
            {"module": "b", "interface": 1, "definitions": 3, "lines": 4, "files": 2, "depth": 4},
        ])

    def test_module_depth_is_advisory_measurement_only(self) -> None:
        names = [f"entry_{index}" for index in range(80)]
        source = "".join(f"def {name}():\n    pass\n" for name in names)
        caller = "from a.defs import *\n" + "".join(f"{name}()\n" for name in names)
        check = self._measure({
            "a/defs.py": source, "b/user.py": caller, "b/unread.js": "function unread() {}\n",
        })
        rows = report_rows(check, "measurement", "modules")
        self.assertEqual(rows[0]["interface"], len(names))
        self.assertEqual(rows[1], {
            "module": "b", "interface": None, "definitions": None,
            "lines": None, "files": None, "depth": None,
        })
        self.assertEqual(report_rows(check, "measurement", "missing_readers"), [
            {"language": "javascript", "driver": "shape_facts", "paths": ["b/unread.js"]},
        ])
