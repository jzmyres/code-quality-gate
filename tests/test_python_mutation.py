"""Tests for the mutation adapter: operators, selection, budgets and findings."""
from __future__ import annotations

import ast
import inspect
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from dataclasses import replace
from functools import partial
from pathlib import Path
from types import SimpleNamespace, TracebackType
from typing import Unpack
from unittest import mock

from support import (
    FixtureCase,
    RunOptions,
    StepClock,
    TriggerClock,
    _FixtureSources,
    fixture_check,
    fixture_context,
    output,
    patched_clocks,
    report_array,
    report_rows,
    report_text,
    report_value,
    syntax_node,
)
from support_mutation import MutationCase, mutation_attempt, mutation_config
from support_python_tests import tests_config

from quality_gate import adapters, languages, module_graph, mutation, python_lang, runner, shape
from quality_gate import mutation as engine
from quality_gate.coverage_tool import coverage_tool_name
from quality_gate.files import DiffBase
from quality_gate.languages import FunctionShape, Mutation
from quality_gate.policy import Config
from quality_gate.runner import RunResult

__all__ = ()


SAMPLE = """\
def sample(a, b, items, flag):
    if a == b:
        a = 1
    if a != b:
        a = 2
    if a < b:
        a = 3
    if a >= b:
        a = 4
    if a > b:
        a = 5
    if a <= b:
        a = 6
    if a in items:
        a = 7
    if a not in items:
        a = 8
    if a is b:
        a = 9
    if a is not b:
        a = 10
    if flag and a:
        a = 11
    if flag or a:
        a = 12
    value = 1 if flag else 2
    return "text"


def always():
    return True


def never():
    return False
"""


class OperatorTests(MutationCase):
    def test_each_operator_generates_its_mutant(self) -> None:
        functions = [syntax_node(node, ast.FunctionDef) for node in ast.parse(SAMPLE).body]
        generated = {
            record.operator
            for function in functions
            for record in python_lang._mutations(function, SAMPLE, 100)
            if record.rule is None
        }
        self.assertTrue(
            {
                "!=", "==", ">=", "<", "<=", ">", "not in", "in",
                "is not", "is", "or", "and", "not", "return None",
                "return False", "return True", "n+1", "empty string",
                "delete",
            }
            <= generated,
            sorted(generated),
        )

    def test_at_most_function_mutants_generated_in_source_order(self) -> None:
        self.write_config(mutation_config(function_mutants=3))
        self.base_commit()
        self.commit({
            "pkg/app.py": (
                "def many():\n"
                "    return (1, 2, 3, 4, 5)\n"
            ),
            "tests/test_app.py": (
                "import pathlib\n"
                "import sys\n"
                "import unittest\n"
                "sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))\n"
                "from pkg.app import many\n\n"
                "class ManyTests(unittest.TestCase):\n"
                "    def test_many(self):\n"
                "        many()\n"
            ),
        })
        _result, _document, check = self.run_mutation()
        generated = [
            record for record in self.mutants(check)
            if record["outcome"] != "not generated"
        ]
        self.assertEqual(len(generated), 3, generated)
        self.assertEqual([record["line"] for record in generated], [2, 2, 2])


EQUIVALENT = """\
def only(value):
    return value


def returns(value):
    if value:
        return None
    return


def same(value):
    if value == value:
        return 1
    return 2


def documented(value):
    'A docstring.'
    return value


def pass_block(value):
    if value:
        pass
    return 0
"""


EQUIVALENT_TEST = """\
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from pkg.app import documented, only, pass_block, returns, same


class NamingTests(unittest.TestCase):
    def test_names(self):
        only(1)
        returns(1)
        same(1)
        documented(1)
        pass_block(1)
"""


class EquivalenceTests(MutationCase):
    def records_by_function(self, check: dict[str, object]) -> dict[str, list[dict[str, object]]]:
        records: dict[str, list[dict[str, object]]] = {}
        for record in self.mutants(check):
            records.setdefault(report_text(record, "function"), []).append(record)
        return records

    def test_each_equivalence_rule_suppresses_its_mutant(self) -> None:
        self.write_config(mutation_config(function_mutants=100))
        self.base_commit()
        self.commit({
            "pkg/app.py": EQUIVALENT,
            "tests/test_app.py": EQUIVALENT_TEST,
        })
        _result, _document, check = self.run_mutation()
        records = self.records_by_function(check)
        only = records["only"]
        self.assertTrue(any(
            record["operator"] == "delete"
            and record["outcome"] == "not generated"
            and record["rule"] == "only statement"
            for record in only
        ), only)
        same = records["same"]
        self.assertTrue(any(
            record["operator"] == "!="
            and record["outcome"] == "not generated"
            and record["rule"] == "self-comparison"
            for record in same
        ), same)
        returns = records["returns"]
        self.assertTrue(any(
            record["operator"] == "return None"
            and record["outcome"] == "not generated"
            and record["rule"] == "return None"
            for record in returns
        ), returns)
        documented = records["documented"]
        self.assertTrue(any(
            record["operator"] in ("delete", "empty string")
            and record["outcome"] == "not generated"
            and record["rule"] == "docstring"
            for record in documented
        ), documented)
        pass_block = records["pass_block"]
        self.assertTrue(any(
            record["operator"] == "delete"
            and record["outcome"] == "not generated"
            and record["rule"] == "unparsed source unchanged"
            for record in pass_block
        ), pass_block)

CLASSIFY = """\
def classify(value):
    if value > 0:
        return "positive"
    return "other"
"""


WEAK_CLASSIFY = """\
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from pkg.app import classify


class WeakTests(unittest.TestCase):
    def test_classify(self):
        classify(1)
"""


STRONG_CLASSIFY = """\
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from pkg.app import classify


class StrongTests(unittest.TestCase):
    def test_positive(self):
        self.assertEqual(classify(1), "positive")

    def test_other(self):
        self.assertEqual(classify(0), "other")
        self.assertEqual(classify(-1), "other")
"""


CALL_COMPARISON = """\
def calling(it):
    if next(it) == next(it):
        return 1
    return 2
"""

CONSTANT_STATEMENT = """\
def constants():
    0
    "later"
    return 1
"""

FIRST_STRING = """\
def documented():
    "first"
    "later"
    return 1
"""


class EquivalenceAndSelectionTests(MutationCase):
    def records_for(self, source: str) -> list[Mutation]:
        function = syntax_node(ast.parse(source).body[0], ast.FunctionDef)
        return python_lang._mutations(function, source, 100)

    def test_a_call_compared_with_itself_is_generated(self) -> None:
        records = self.records_for(CALL_COMPARISON)
        flips = [record for record in records if record.operator == "!="]
        self.assertEqual(len(flips), 1, records)
        self.assertIsNone(flips[0].rule)
        self.assertEqual(
            flips[0].mutated_line, "if next(it) != next(it):"
        )

    def test_a_plain_name_compared_with_itself_is_suppressed(self) -> None:
        source = "def same(value):\n    if value == value:\n        return 1\n    return 2\n"
        records = self.records_for(source)
        flips = [record for record in records if record.operator == "!="]
        self.assertEqual(
            [record.rule for record in flips], ["self-comparison"], records
        )

    def test_a_bare_constant_statement_is_not_mutated(self) -> None:
        records = self.records_for(CONSTANT_STATEMENT)
        on_statement = [
            record for record in records if record.line == 2
        ]
        self.assertTrue(on_statement, records)
        self.assertEqual(
            {record.rule for record in on_statement},
            {"constant statement"},
            on_statement,
        )
        self.assertFalse(
            [record for record in on_statement if record.rule is None]
        )

    def test_only_the_first_string_statement_is_a_docstring(self) -> None:
        records = self.records_for(FIRST_STRING)
        first = [record for record in records if record.line == 2]
        later = [record for record in records if record.line == 3]
        self.assertTrue(first, records)
        self.assertTrue(later, records)
        self.assertEqual({record.rule for record in first}, {"docstring"})
        self.assertEqual(
            {record.rule for record in later}, {"constant statement"}, later
        )

    def test_each_module_import_form_selects_the_test_file(self) -> None:
        forms = {
            "import pkg.app\n": True,
            "import pkg.app as application\n": True,
            "from pkg import app\n": True,
            "from pkg.app import helper\n": True,
            "from pkg.app import *\n": True,
            "from pkg import other\n": False,
        }
        node = syntax_node(ast.parse("def classify(value):\n    return value\n").body[0], ast.FunctionDef)
        function = python_lang.ShapeFunction(
            "pkg/app.py:classify", "pkg/app.py", "classify", node, 1, 2, 1,
            "classify",
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            imports = module_graph.PythonImports.from_repository(root, (".",))
            module_names = imports.identities([function.path])
            (root / "tests").mkdir()
            for source, selected in forms.items():
                with self.subTest(source=source):
                    relative = "tests/test_form.py"
                    (root / relative).write_text(source, encoding="utf-8")
                    tests = python_lang._tests_by_function(
                        root, [function], [relative], module_names,
                    )
                    self.assertEqual(
                        bool(tests[function.identity]), selected, tests
                    )

    def test_a_from_pkg_import_test_selects_the_function(self) -> None:
        self.base_commit()
        self.commit({
            "pkg/app.py": CLASSIFY + "\nRESULT = classify(1)\n",
            "tests/test_app.py": (
                "import pathlib\n"
                "import sys\n"
                "import unittest\n"
                "sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))\n"
                "from pkg import app\n\n"
                "class ModuleTests(unittest.TestCase):\n"
                "    def test_result(self):\n"
                "        self.assertIn(app.RESULT, ('positive', 'other'))\n"
            ),
        })
        result, _document, check = self.run_mutation()
        self.assert_function_was_mutated(result, check)


class SelectionTests(MutationCase):
    def test_src_layout_aliased_import_selects_the_test(self) -> None:
        self.write_config('python_import_roots = ["src"]\n' + mutation_config())
        self.base_commit()
        self.commit({
            "src/pkg/runtime/util.py": CLASSIFY + "\nRESULT = classify(1)\n",
            "tests/test_src_layout.py": (
                "import pathlib\n"
                "import sys\n"
                "import unittest\n"
                "sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / 'src'))\n"
                "from pkg.runtime import util as helper\n\n"
                "class ModuleTests(unittest.TestCase):\n"
                "    def test_result(self):\n"
                "        self.assertEqual(helper.RESULT, 'positive')\n"
            ),
        })
        result, _document, check = self.run_mutation()
        self.assert_function_was_mutated(result, check)
        self.assertEqual(
            {tuple(report_array(record, "tests")) for record in self.mutants(check)},
            {("tests/test_src_layout.py",)},
        )
        self.assertIn("killed", {record["outcome"] for record in self.mutants(check)})

    def test_mutation_rejects_duplicate_module_providers_across_import_roots(self) -> None:
        self.write_config(
            'python_import_roots = ["src", "vendor"]\n' + mutation_config().replace(
                '\n[[rule]]\npattern = "tests/*.py"\nclass = "test"\nreason = "tests"\n', "",
            )
        )
        MutationCase.base_commit(self, {"vendor/pkg/app.py": "value = 1\n"})
        self.commit({"src/pkg/app.py": CLASSIFY})
        check = self.assert_check_error()
        self.assertIn(
            "ambiguous Python module 'pkg.app': src/pkg/app.py, vendor/pkg/app.py",
            report_text(check, "reason"),
        )

    def assert_discovered_test_file(self, expected: str) -> None:
        result, _document, check = self.run_mutation()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(check["outcome"], "pass")
        self.assertEqual(report_value(check, "measurement", "test_files"), [expected])

    def test_a_weak_test_reports_a_survivor(self) -> None:
        self.base_commit()
        self.commit({
            "pkg/app.py": CLASSIFY,
            "tests/test_app.py": WEAK_CLASSIFY,
        })
        result, document, check = self.run_mutation()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "rejected")
        survived = [
            finding for finding in report_rows(check, "findings")
            if "survives" in report_text(finding, "subject")
        ]
        self.assertTrue(survived, check["findings"])
        subject = survived[0]["subject"]
        self.assertIn("mutation: pkg/app.py:", report_text(subject))
        self.assertIn("classify survives", report_text(subject))
        self.assertIn("tests run: tests/test_app.py", report_text(subject))
        self.assertIn(
            "Add a test that fails on this change, or fix the generation rule "
            "if the mutant cannot change behaviour.",
            report_text(subject),
        )
        self.assertTrue(any(
            record["outcome"] == "survived"
            for record in self.mutants(check)
        ))

    def test_a_strong_test_kills_every_mutant(self) -> None:
        self.base_commit()
        self.commit({
            "pkg/app.py": CLASSIFY,
            "tests/test_app.py": STRONG_CLASSIFY,
        })
        result, _document, check = self.run_mutation()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(check["outcome"], "pass")
        self.assertEqual(check["findings"], [])
        self.assertTrue(any(
            record["outcome"] == "killed"
            for record in self.mutants(check)
        ))

    def test_default_discovery_selects_the_test_and_skips_the_helper(self) -> None:
        self.base_commit()
        self.commit({
            "pkg/app.py": CLASSIFY,
            "tests/support.py": (
                "import pathlib\n"
                "import sys\n"
                "sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))\n"
                "from pkg import app\n"
            ),
            "tests/test_mod.py": STRONG_CLASSIFY,
        })
        self.assert_discovered_test_file("tests/test_mod.py")

    def test_custom_discovery_selects_only_the_configured_pattern(self) -> None:
        self.write_config(mutation_config().replace(
            '"-s", "tests"]', '"-s", "tests", "-p", "check_*.py"]',
        ))
        self.base_commit()
        self.commit({
            "pkg/app.py": CLASSIFY,
            "tests/check_mod.py": STRONG_CLASSIFY,
            "tests/test_mod.py": STRONG_CLASSIFY,
        })
        self.assert_discovered_test_file("tests/check_mod.py")

    def test_a_function_no_test_names_it_reports_that_finding(self) -> None:
        self.base_commit()
        self.commit({
            "pkg/app.py": (
                "def lonely():\n"
                "    return 1\n"
            ),
            "tests/test_app.py": (
                "import pathlib\n"
                "import sys\n"
                "import unittest\n"
                "sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))\n\n"
                "class UnrelatedTests(unittest.TestCase):\n"
                "    def test_unrelated(self):\n"
                "        self.assertTrue(True)\n"
            ),
        })
        result, _document, check = self.run_mutation()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertTrue(any(
            "no test names it" in report_text(finding, "subject")
            for finding in report_rows(check, "findings")
        ), check["findings"])

    def test_an_unchanged_function_is_not_mutated(self) -> None:
        self.base_commit({"pkg/app.py": (
            "def first(value):\n"
            "    return value + 1\n"
            "\n"
            "\n"
            "def second(value):\n"
            "    return value + 2\n"
        )})
        self.commit({
            "pkg/app.py": (
                "def first(value):\n"
                "    return value + 1\n"
                "\n"
                "\n"
                "def second(value):\n"
                "    return value + 3\n"
            ),
            "tests/test_app.py": (
                "import pathlib\n"
                "import sys\n"
                "import unittest\n"
                "sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))\n"
                "from pkg.app import first, second\n\n"
                "class BothTests(unittest.TestCase):\n"
                "    def test_both(self):\n"
                "        self.assertEqual(first(1), 2)\n"
                "        self.assertEqual(second(1), 4)\n"
            ),
        })
        result, _document, check = self.run_mutation()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(
            {record["function"] for record in self.mutants(check)},
            {"second"},
        )

    def test_a_test_that_only_imports_the_module_selects_the_function(self) -> None:
        self.base_commit()
        self.commit({
            "pkg/app.py": CLASSIFY,
            "tests/test_app.py": (
                "import pathlib\n"
                "import sys\n"
                "import unittest\n"
                "sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))\n"
                "import pkg.app\n\n"
                "class ModuleTests(unittest.TestCase):\n"
                "    def test_unrelated(self):\n"
                "        pkg.app.classify(1)\n"
            ),
        })
        result, _document, check = self.run_mutation()
        self.assert_function_was_mutated(result, check)

    def test_a_policy_without_a_tests_check_uses_test_shaped_files(self) -> None:
        self.write_config(mutation_config(tests_check=False))
        self.base_commit()
        self.commit({
            "pkg/app.py": CLASSIFY,
            "tests/support.py": "from pkg import app\n",
            "tests/test_app.py": WEAK_CLASSIFY,
        })
        result, _document, check = self.run_mutation()
        self.assertIn("measurement", check, output(result))
        self.assert_function_was_mutated(result, check)
        self.assertEqual(report_value(check, "measurement", "test_files"), ["tests/test_app.py"])


DELETION_BASE = """\
def process(value):
    total = value + 1
    total = total * 2
    return total
"""

DELETION_CHANGE = """\
def process(value):
    total = value + 1
    return total
"""

PROCESS_TEST = """\
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from pkg.app import process


class ProcessTests(unittest.TestCase):
    def test_process(self):
        self.assertEqual(process(1), 2)
"""

MOVE_BASE = """\
def first(value):
    return value + 1


def second(value):
    return value + 2
"""

MOVE_CHANGE = """\
def second(value):
    return value + 2


def first(value):
    return value + 1
"""

MOVE_TEST = """\
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from pkg.app import first, second


class MoveTests(unittest.TestCase):
    def test_both(self):
        self.assertEqual(first(1), 2)
        self.assertEqual(second(1), 3)
"""

RENAME_BASE = """\
def before(value):
    return value + 1
"""

RENAME_CHANGE = """\
def after(value):
    return value + 1
"""

DECORATOR_BASE = """\
def marker(function):
    return function


def decorated(value):
    return value + 1
"""

DECORATOR_CHANGE = """\
def marker(function):
    return function


@marker
def decorated(value):
    return value + 1
"""

NESTED_BASE = """\
def outer(value):
    def inner(item):
        return item + 1

    return inner(value)
"""

NESTED_CHANGE = """\
def outer(value):
    def inner(item):
        return item + 2

    return inner(value)
"""


class ChangedSelectionTests(MutationCase):
    def selected(self) -> tuple[subprocess.CompletedProcess[str], dict[str, object], dict[str, object]]:
        return self.run_mutation()

    def test_a_deletion_only_change_selects_the_function(self) -> None:
        self.base_commit({
            "pkg/app.py": DELETION_BASE, "tests/test_app.py": PROCESS_TEST,
        })
        self.commit({"pkg/app.py": DELETION_CHANGE})
        result, _document, check = self.selected()
        self.assertEqual(
            {record["function"] for record in self.mutants(check)},
            {"process"},
        )
        self.assert_function_was_mutated(result, check)

    def test_a_moved_unchanged_function_is_not_changed(self) -> None:
        self.base_commit({
            "pkg/app.py": MOVE_BASE, "tests/test_app.py": MOVE_TEST,
        })
        self.commit({"pkg/app.py": MOVE_CHANGE})
        result, _document, check = self.selected()
        self.assertEqual(self.mutants(check), [])
        self.assertEqual(report_value(check, "measurement", "functions"), 0)
        self.assertEqual(result.returncode, 0, output(result))

    def test_a_rename_changes_the_function(self) -> None:
        self.base_commit({"pkg/app.py": RENAME_BASE})
        self.commit({
            "pkg/app.py": RENAME_CHANGE,
            "tests/test_app.py": PROCESS_TEST.replace("process", "after"),
        })
        _result, _document, check = self.selected()
        self.assertEqual(
            {record["function"] for record in self.mutants(check)},
            {"after"},
        )

    def test_a_decorator_change_changes_the_function(self) -> None:
        self.base_commit({"pkg/app.py": DECORATOR_BASE})
        self.commit({
            "pkg/app.py": DECORATOR_CHANGE,
            "tests/test_app.py": PROCESS_TEST.replace("process", "decorated"),
        })
        _result, _document, check = self.selected()
        self.assertEqual(
            {record["function"] for record in self.mutants(check)},
            {"decorated"},
        )

    def test_a_nested_function_change_changes_both_definitions(self) -> None:
        self.base_commit({"pkg/app.py": NESTED_BASE})
        self.commit({
            "pkg/app.py": NESTED_CHANGE,
            "tests/test_app.py": PROCESS_TEST.replace(
                "process", "outer"
            ).replace("(outer(1), 2)", "(outer(1), 3)"),
        })
        _result, _document, check = self.selected()
        self.assertEqual(
            {record["function"] for record in self.mutants(check)},
            {"outer", "outer.inner"},
        )


COUNTDOWN = """\
def countdown(value):
    while value > 0:
        value -= 1
    return value
"""


COUNTDOWN_TEST = """\
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from pkg.app import countdown


class CountdownTests(unittest.TestCase):
    def test_one(self):
        self.assertEqual(countdown(1), 0)

    def test_zero(self):
        self.assertEqual(countdown(0), 0)
"""


class BudgetTests(MutationCase):
    def test_a_hanging_mutant_times_out_and_counts_as_killed(self) -> None:
        marker = self.base / "baseline-finished"
        self.write_config(mutation_config(
            mutant_seconds=1, function_mutants=2,
        ))
        self.base_commit()
        self.commit({
            "pkg/app.py": COUNTDOWN,
            "tests/test_app.py": COUNTDOWN_TEST.replace(
                "import pathlib\nimport sys\nimport unittest\n",
                "import os\nimport pathlib\nimport sys\nimport unittest\n",
            ).replace(
                "        self.assertEqual(countdown(1), 0)\n",
                "        self.assertEqual(countdown(1), 0)\n"
                f"        pathlib.Path({str(marker)!r}).write_text(str(os.getpid()))\n",
            ),
        })

        def baseline_gone() -> bool:
            try:
                pid = int(marker.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return False
            return not Path(f"/proc/{pid}").exists()

        global_clock = StepClock(step=0.0)
        runner_clock = TriggerClock(baseline_gone, step=0.5)
        with patched_clocks(global_clock.monotonic, global_clock.monotonic, runner_clock.monotonic):
            started = time.monotonic()
            result, _document, check = self.run_mutation()
            elapsed = time.monotonic() - started
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(check["outcome"], "pass")
        self.assertLess(elapsed, 6, elapsed)
        self.assertTrue(any(
            record["outcome"] == "timed out"
            for record in self.mutants(check)
        ), self.mutants(check))

    def test_a_run_over_run_seconds_reports_over_budget(self) -> None:
        self.write_config(mutation_config(
            mutant_seconds=5, run_seconds=1, function_mutants=2,
        ))
        self.base_commit()
        self.commit({
            "pkg/app.py": (
                COUNTDOWN
                + "\n\ndef second(value):\n    return value + 1\n"
            ),
            "tests/test_app.py": (
                COUNTDOWN_TEST
                + "\n    def test_second(self):\n"
                "        from pkg.app import second\n"
                "        self.assertEqual(second(1), 2)\n"
            ),
        })
        global_clock = StepClock(step=0.0)
        mutation_clock = TriggerClock(lambda: True, step=1.0)
        with patched_clocks(global_clock.monotonic, mutation_clock.monotonic, global_clock.monotonic):
            started = time.monotonic()
            result, _document, check = self.run_mutation()
            elapsed = time.monotonic() - started
        self.assertLess(elapsed, 6, elapsed)
        self.assertNotEqual(result.returncode, 0, output(result))
        subjects = [
            finding["subject"] for finding in report_rows(check, "findings")
        ]
        self.assertEqual(
            sum("over budget" in report_text(subject) for subject in subjects), 2,
            subjects,
        )

    def test_generation_past_run_seconds_is_over_budget_with_no_mutants(self) -> None:
        self.write_config(mutation_config(run_seconds=1))
        self.base_commit()
        self.commit({
            "pkg/app.py": CLASSIFY,
            "tests/test_app.py": WEAK_CLASSIFY,
        })

        clock = StepClock(step=0.0)

        def slow_generation(
            _function: ast.FunctionDef | ast.AsyncFunctionDef,
            _source: str,
            _limit: int,
            _path: str = "<mutation>",
        ) -> list[Mutation]:
            clock.reading += 1.2
            return []

        with (
            mock.patch.object(engine, "_clock", clock.monotonic),
            mock.patch.object(python_lang, "_mutations", slow_generation),
        ):
            result, _document, check = self.run_mutation()
        self.assertNotEqual(result.returncode, 0, output(result))
        subjects = [finding["subject"] for finding in report_rows(check, "findings")]
        self.assertTrue(
            any("over budget" in report_text(subject) for subject in subjects), subjects
        )

    def test_a_cutoff_records_every_generated_mutant(self) -> None:
        marker = self.base / "slow-started"
        result, _document, check = _slow_cutoff_case(self, marker, function_mutants=20)
        self.assertNotEqual(result.returncode, 0, output(result))
        records = [
            record for record in self.mutants(check)
            if record["outcome"] != "not generated"
        ]
        self.assertEqual(len(records), 8, records)
        self.assertEqual(
            {record["outcome"] for record in records},
            {"not run (over budget)"},
            records,
        )
        self.assertTrue(any(
            "over budget" in report_text(finding, "subject")
            for finding in report_rows(check, "findings")
        ), check["findings"])

    def test_an_invalid_base_is_a_check_error(self) -> None:
        self.write_config(mutation_config(base="no-such-revision"))
        self.base_commit()
        self.commit({
            "pkg/app.py": CLASSIFY,
            "tests/test_app.py": STRONG_CLASSIFY,
        })
        check = self.assert_check_error()
        outcome = check.get("outcome")
        assert isinstance(outcome, str)
        self.assertNotIn("pass", outcome)

    def test_a_delayed_final_descendant_cleanup_is_over_budget(self) -> None:
        self.write_config(mutation_config(
            mutant_seconds=5, run_seconds=1, function_mutants=1,
        ))
        self.base_commit()
        self.commit({
            "pkg/app.py": COUNTDOWN,
            "tests/test_app.py": COUNTDOWN_TEST,
        })
        real_run = engine.run
        calls = 0
        clock = StepClock(step=0.0)

        def delayed(argv: list[str] | tuple[str, ...], **options: Unpack[RunOptions]) -> RunResult:
            nonlocal calls
            calls += 1
            result = real_run(argv, **options)
            if calls == 2:
                clock.reading += 1.2
            return result

        with (
            mock.patch.object(engine, "_clock", clock.monotonic),
            mock.patch.object(python_lang, "run", side_effect=delayed),
        ):
            result, _document, check = self.run_mutation()
        self.assert_over_budget(result, check)

    def test_a_delayed_temporary_directory_removal_is_over_budget(self) -> None:
        self.write_config(mutation_config(
            mutant_seconds=5, run_seconds=1, function_mutants=1,
        ))
        self.base_commit()
        self.commit({
            "pkg/app.py": COUNTDOWN,
            "tests/test_app.py": COUNTDOWN_TEST,
        })
        real = tempfile.TemporaryDirectory
        clock = StepClock(step=0.0)

        class Delayed:
            def __init__(self, suffix: str | None = None, prefix: str | None = None,
                         dir: str | Path | None = None, *, ignore_cleanup_errors: bool = False,
                         delete: bool = True) -> None:
                self.directory = real(
                    suffix, prefix, dir, ignore_cleanup_errors=ignore_cleanup_errors, delete=delete
                )

            def __getattr__(self, name: str) -> object:
                return getattr(self.directory, name)

            def __enter__(self) -> str:
                return self.directory.__enter__()

            def __exit__(
                self, exception_type: type[BaseException] | None, exception: BaseException | None,
                traceback: TracebackType | None,
            ) -> None:
                name = self.directory.name
                try:
                    self.directory.__exit__(exception_type, exception, traceback)
                finally:
                    if Path(name).name.startswith("qg-mutation-"):
                        clock.reading += 1.2

        with (
            mock.patch.object(engine, "_clock", clock.monotonic),
            mock.patch.object(tempfile, "TemporaryDirectory", Delayed),
        ):
            result, _document, check = self.run_mutation()
        self.assert_over_budget(result, check)


class FindingTests(MutationCase):
    def test_the_survivor_message_is_exact(self) -> None:
        self.base_commit()
        self.commit({
            "pkg/app.py": CLASSIFY,
            "tests/test_app.py": WEAK_CLASSIFY,
        })
        _result, _document, check = self.run_mutation()
        expected = (
            "mutation: pkg/app.py:2 classify survives <= "
            "(if value <= 0:); tests run: tests/test_app.py. Add a test that "
            "fails on this change, or fix the generation rule if the mutant "
            "cannot change behaviour."
        )
        self.assertIn(expected, [finding["subject"] for finding in report_rows(check, "findings")])
        finding = next(
            finding for finding in report_rows(check, "findings")
            if finding["subject"] == expected
        )
        self.assertEqual(finding["value"], 1)
        self.assertEqual(finding["threshold"], 0)
        self.assertEqual(report_value(finding, "measurement", "rule"), "SURVIVED")
        self.assertEqual(report_value(finding, "measurement", "subject"), "pkg/app.py:classify")

    def test_the_json_carries_every_mutant_with_its_outcome(self) -> None:
        self.write_config(mutation_config(function_mutants=100))
        self.base_commit()
        self.commit({
            "pkg/app.py": EQUIVALENT,
            "tests/test_app.py": EQUIVALENT_TEST,
        })
        _result, document, check = self.run_mutation()
        records = self.mutants(check)
        self.assertTrue(records)
        outcomes = {record["outcome"] for record in records}
        self.assertIn("survived", outcomes)
        self.assertIn("not generated", outcomes)
        suppressed = [
            record for record in records
            if record["outcome"] == "not generated"
        ]
        self.assertTrue(suppressed)
        for record in suppressed:
            self.assertTrue(record["rule"], record)
        for record in records:
            self.assertEqual(
                set(record),
                {
                    "subject", "file", "function", "operator", "line",
                    "mutated", "outcome", "rule", "tests",
                },
            )
        self.assertEqual(document["decision"], "rejected")

    def test_the_working_tree_is_unchanged_after_the_check(self) -> None:
        self.base_commit()
        self.commit({
            "pkg/app.py": CLASSIFY,
            "tests/test_app.py": WEAK_CLASSIFY,
        })
        before = self.git("status", "--porcelain").stdout
        before_app = self.read_file("pkg/app.py")
        before_tests = self.read_file("tests/test_app.py")
        self.run_mutation()
        self.assertEqual(self.git("status", "--porcelain").stdout, before)
        self.assertEqual(self.read_file("pkg/app.py"), before_app)
        self.assertEqual(self.read_file("tests/test_app.py"), before_tests)

ALLOWLIST_TEST = """\
import os
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from pkg.app import classify


class AllowlistTests(unittest.TestCase):
    def test_the_environment_is_allowlisted(self):
        for name in ("QG_LEXICAL_ESCAPE", "QG_RELATIVE_TRAVERSAL"):
            self.assertNotIn(name, os.environ)
        self.assertEqual(classify(1), "positive")
        self.assertEqual(classify(0), "other")
        self.assertEqual(classify(-1), "other")
"""


UNLISTED_ENVIRONMENT_TEST = """\
import os
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from pkg.app import classify


class UnlistedTests(unittest.TestCase):
    def test_reads_unlisted_variable(self):
        os.environ["QG_FIXTURE_UNLISTED"]
        self.assertEqual(classify(1), "positive")
"""


SUPPRESSED_ONLY = """\
def documented():
    "Only a docstring."
"""


SUPPRESSED_ONLY_TEST = """\
import os
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from pkg.app import documented


class SuppressedTests(unittest.TestCase):
    def test_reads_unlisted_variable(self):
        os.environ["QG_FIXTURE_UNLISTED"]
        documented()
"""


SPIN = """\
def spin(value):
    while value > 0:
        value -= 1
    return value
"""


DETACHED_TEST = """\
import os
import pathlib
import subprocess
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from pkg.app import spin


class DetachedTests(unittest.TestCase):
    def test_a_detached_child(self):
        child = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(60)"],
            start_new_session=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        with open(
            "__PIDS_FILE__", "a", encoding="utf-8"
        ) as stream:
            stream.write(f"{child.pid}\\n")
        self.assertEqual(spin(0), 0)
"""


SOURCE_PATH_TOOL = """\
#!/usr/bin/env python3
import pathlib

(pathlib.Path(__file__).parent / "written").write_text("written")
"""


SOURCE_PATH_TEST = """\
import pathlib
import shutil
import subprocess
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from pkg.app import classify


class SourcePathTests(unittest.TestCase):
    def test_the_source_path_entry_is_the_copy_entry(self):
        tool = shutil.which("source-tool.py")
        self.assertIsNotNone(tool)
        self.assertEqual(pathlib.Path(tool).parent.parent, pathlib.Path.cwd())
        subprocess.run([tool], check=True)
        self.assertTrue(
            (pathlib.Path.cwd() / "source-bin" / "written").exists()
        )
        self.assertEqual(classify(1), "positive")
        self.assertEqual(classify(0), "other")
        self.assertEqual(classify(-1), "other")
"""


def _process_running(pid: int) -> bool:
    try:
        state = Path(f"/proc/{pid}/stat").read_text(
            encoding="utf-8"
        ).rpartition(")")[2].split()[0]
    except (FileNotFoundError, IndexError):
        return False
    return state not in ("Z", "X")


class IsolationTests(MutationCase):
    def assert_mutation_loads_pinned_coverage(
        self, tools_dir: Path, cache_option: str | None = None,
    ) -> None:
        gate = self.fixture_gate()
        installation = tools_dir / f"{coverage_tool_name()}-1.0"
        module = installation / "coverage" / "__init__.py"
        module.parent.mkdir(parents=True)
        module.write_text("VERSION = 'fixture'\n", encoding="utf-8")
        self.set_tool_version(coverage_tool_name(), "1.0")
        self.set_tool_payload(coverage_tool_name(), self.payload_digest(installation))

        self.base_commit()
        self.commit({
            "pkg/app.py": CLASSIFY,
            "tests/test_app.py": STRONG_CLASSIFY + f"""
    def test_mutation_tools_dir_loads_coverage(self):
        sys.path.insert(0, {str(gate)!r})
        from unittest import mock

        from quality_gate import tools as gate_tools
        from quality_gate.coverage_tool import import_coverage

        with mock.patch.object(
            gate_tools, "default_lock_path",
            lambda: pathlib.Path({str(gate / "tools.lock.toml")!r}),
        ):
            self.assertEqual(import_coverage().__file__, {str(module)!r})
""",
        })
        result, document = self.run_json("--only", "mutation", tools_dir=cache_option)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(self.check_by_id(document, "mutation")["outcome"], "pass")

    def test_mutation_tools_dir_defaults_to_the_gate_home(self) -> None:
        self.assert_mutation_loads_pinned_coverage(
            self.home / ".local/share/code-quality-gate/tools"
        )

    def test_mutation_tools_dir_resolves_a_custom_directory(self) -> None:
        self.assert_mutation_loads_pinned_coverage(
            self.base / "custom-tools", "../custom-tools"
        )

    def test_the_mutant_and_baseline_environment_is_allowlisted(self) -> None:
        self.base_commit()
        self.commit({
            "pkg/app.py": CLASSIFY,
            "tests/test_app.py": ALLOWLIST_TEST,
        })
        result, _document, check = self.run_mutation(env={
            "QG_LEXICAL_ESCAPE": (
                f"{self.repo}-sibling/../{self.repo.name}"
            ),
            "QG_RELATIVE_TRAVERSAL": f"../{self.repo.name}",
        })
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(check["outcome"], "pass", output(result))

    def test_a_path_entry_inside_the_source_is_the_copy_entry(self) -> None:
        self.add_file(
            "source-bin/source-tool.py", SOURCE_PATH_TOOL
        ).chmod(0o755)
        self.base_commit()
        self.commit({
            "pkg/app.py": CLASSIFY,
            "tests/test_app.py": SOURCE_PATH_TEST,
        })
        result, _document, check = self.run_mutation(env={
            "PATH": (
                f"{self.repo / 'source-bin'}{os.pathsep}{os.environ['PATH']}"
            ),
        })
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(check["outcome"], "pass", output(result))
        self.assertFalse((self.repo / "source-bin/written").exists())
        self.assertEqual(self.git("status", "--porcelain").stdout, "")

    def test_unittest_imports_the_copy_and_uses_a_separate_fixture_directory(self) -> None:
        self.base_commit()
        self.commit({
            "pkg/app.py": "def ready():\n    return True\n",
            "tests/test_app.py": """\
from pathlib import Path
import tempfile
import unittest
from pkg import app


class CopyTests(unittest.TestCase):
    def test_ready(self):
        self.assertTrue(Path(app.__file__).is_relative_to(Path.cwd()))
        with tempfile.TemporaryDirectory() as fixture:
            self.assertFalse(Path(fixture).is_relative_to(Path.cwd()))
        self.assertTrue(app.ready())
""",
        })
        result, _document, check = self.run_mutation()
        self.assertEqual(result.returncode, 0, output(result))
        generated = [
            row["outcome"] for row in self.mutants(check) if row["outcome"] != "not generated"
        ]
        self.assertEqual(generated, ["killed"])

    def test_an_unlisted_variable_is_an_allowlisted_baseline_error(self) -> None:
        self.assert_unlisted_baseline_error(
            CLASSIFY, UNLISTED_ENVIRONMENT_TEST
        )

    def test_a_detached_child_is_gone_after_the_mutant_times_out(self) -> None:
        pids_file = self.base / "detached-pids.txt"
        self.write_config(mutation_config(
            mutant_seconds=1, function_mutants=2,
        ))
        self.base_commit()
        self.commit({
            "pkg/app.py": SPIN,
            "tests/test_app.py": DETACHED_TEST.replace(
                "__PIDS_FILE__", str(pids_file)
            ),
        })

        def mutant_started() -> bool:
            try:
                return len(pids_file.read_text(encoding="utf-8").splitlines()) >= 2
            except OSError:
                return False

        global_clock = StepClock(step=0.0)
        runner_clock = TriggerClock(mutant_started, step=0.5)
        with patched_clocks(global_clock.monotonic, global_clock.monotonic, runner_clock.monotonic):
            result, _document, check = self.run_mutation()
        self.assertTrue(any(
            record["outcome"] == "timed out" for record in self.mutants(check)
        ), self.mutants(check))
        self.assertTrue(pids_file.exists(), output(result))
        recorded = [
            int(line) for line in pids_file.read_text().split()
        ]
        self.assertTrue(recorded, output(result))
        deadline = time.monotonic() + 3
        while (
            any(_process_running(pid) for pid in recorded)
            and time.monotonic() < deadline
        ):
            time.sleep(0.05)
        self.assertEqual(
            [pid for pid in recorded if _process_running(pid)],
            [], output(result),
        )


DECORATED_NESTED = """\
def outer():
    def plain():
        return 1

    @first
    @second
    def decorated():
        return 2

    return plain() + decorated()
"""


PARENTHESIZED_DECORATOR = """\
def outer():
    @(
        marker
    )
    def decorated():
        return 1

    return decorated()
"""


NONLOCAL = """\
def outer():
    x = 1
    def inner():
        nonlocal x
        return x
    return inner()
"""


NONLOCAL_TEST = """\
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from pkg.app import outer


class NonlocalTests(unittest.TestCase):
    def test_outer(self):
        self.assertEqual(outer(), 1)
"""


MATCH_PATTERN = """\
def matched(value):
    match value:
        case 1:
            return "one"
        case _:
            return "other"
"""


LONG_CONDITION = """\
def long_condition(first, second, third):
    if (
        first == second
        and third
    ):
        return 1
    return 2
"""


DELETE_STATEMENT = """\
def process(value):
    total = value + 1
    total = total * 2
    return total
"""


class GeneratorTests(unittest.TestCase):
    def generated(
        self, source: str, limit: int = 100,
    ) -> tuple[ast.FunctionDef, list[Mutation]]:
        function = syntax_node(ast.parse(source).body[0], ast.FunctionDef)
        records = python_lang._mutations(function, source, limit)
        return function, records

    def test_every_comparison_flips_to_its_complement(self) -> None:
        _function, records = self.generated(SAMPLE)
        expected = {
            2: ("!=", "if a != b:"),
            4: ("==", "if a == b:"),
            6: (">=", "if a >= b:"),
            8: ("<", "if a < b:"),
            10: ("<=", "if a <= b:"),
            12: (">", "if a > b:"),
            14: ("not in", "if a not in items:"),
            16: ("in", "if a in items:"),
            18: ("is not", "if a is not b:"),
            20: ("is", "if a is b:"),
        }
        by_line = {
            record.line: record for record in records
            if record.line in expected
            and record.operator in {text for text, _line in expected.values()}
        }
        self.assertEqual(sorted(by_line), sorted(expected))
        for line, (operator, text) in expected.items():
            record = by_line[line]
            self.assertEqual(record.operator, operator, record)
            self.assertEqual(record.mutated_line, text, record)

    def test_a_changed_match_pattern_shows_the_changed_case(self) -> None:
        _function, records = self.generated(MATCH_PATTERN)
        changed = next(
            record for record in records
            if record.operator == "n+1" and record.line == 3
        )
        self.assertEqual(changed.mutated_line, "case 2:")

    def test_a_comparison_in_a_long_condition_shows_its_expression(
        self,
    ) -> None:
        _function, records = self.generated(LONG_CONDITION)
        changed = next(
            record for record in records
            if record.operator == "!=" and record.line == 3
        )
        self.assertEqual(changed.mutated_line, "first != second")

    def test_a_deleted_statement_shows_its_first_line(self) -> None:
        _function, records = self.generated(DELETE_STATEMENT)
        deleted = next(
            record for record in records
            if record.operator == "delete" and record.line == 3
        )
        self.assertEqual(
            deleted.mutated_line, "deleted: total = total * 2"
        )

    def test_a_changed_constant_shows_its_original_line(self) -> None:
        source = "def constant():\n    value = 1\n    return value\n"
        _function, records = self.generated(source)
        changed = next(
            record for record in records
            if record.operator == "n+1" and record.line == 2
        )
        self.assertEqual(changed.mutated_line, "value = 2")

    def test_a_signed_integer_literal_is_one_constant(self) -> None:
        source = "def signed():\n    return -1\n"
        _function, records = self.generated(source)
        constants = [
            record for record in records if record.operator == "n+1"
        ]
        self.assertEqual(len(constants), 1, records)
        self.assertEqual(constants[0].mutated_line, "return 0")

    def test_the_cap_takes_constants_in_source_order(self) -> None:
        pairs = ", ".join(
            f"{number}: {number + 1}" for number in range(1, 24, 2)
        )
        source = (
            "def mapping():\n"
            f"    value = {{{pairs}}}\n"
            "    return value\n"
        )
        _function, records = self.generated(source, 20)
        generated = [record for record in records if record.rule is None]
        self.assertEqual(len(generated), 20, records)
        constants = [
            int(record.replacement) - 1
            for record in generated if record.operator == "n+1"
        ]
        self.assertEqual(constants, list(range(1, 21)), constants)
        removed = next(record for record in records if record.operator == "delete")
        self.assertEqual(removed.rule, "deletion removes a retained local binding")

    def test_deleting_the_only_referenced_import_does_not_fill_the_sample(self) -> None:
        source = "def select():\n    from os import fspath\n    return fspath('a')\n"
        _function, records = self.generated(source, 1)
        removed, *_ = records
        self.assertEqual(removed.mutated_line, "deleted: from os import fspath")
        self.assertEqual(removed.rule, "deletion removes a retained local binding")
        generated = [record for record in records if record.rule is None]
        self.assertEqual(len(generated), 1, records)
        self.assertIn("return fspath", generated[0].mutated_line)

    def test_deleting_the_last_binding_requires_a_fallback(self) -> None:
        cases = {
            "unbound": ("label", ""),
            "module": ("label", "label = 'fallback'"),
            "import": ("label", "from names import label"),
            "builtin": ("len", ""),
            "star": ("label", "from names import *"),
            "dynamic": ("label", "globals().update(label='fallback')"),
            "module attribute": ("label", "import sys\nsys.modules[__name__].label = 'fallback'"),
            "module alias": ("label", "import this_module as current\ncurrent.label = 'fallback'"),
            "package metadata": ("__path__", ""),
        }
        for key, (name, suffix) in cases.items():
            with self.subTest(key=key):
                source = f"def select():\n    {name} = 'blue'\n    return {name}\n{suffix}\n"
                _function, records = self.generated(source)
                removed = next(record for record in records if record.operator == "delete")
                self.assertEqual(removed.mutated_line, f"deleted: {name} = 'blue'")
                expected = "deletion removes a retained local binding" if key == "unbound" else None
                self.assertEqual(removed.rule, expected)

    def test_method_lookups_use_the_compilers_mangled_name(self) -> None:
        body = "class C:\n    def select(self):\n        __label = 'blue'\n        return __label\n"
        for suffix, expected in (("", "deletion removes a retained local binding"),
                                 ("_C__label = 'fallback'\n", None)):
            with self.subTest(suffix=suffix):
                source = body + suffix
                owner = syntax_node(ast.parse(source).body[0], ast.ClassDef)
                method = syntax_node(owner.body[0], ast.FunctionDef)
                removed, *_ = python_lang._mutations(method, source, 1)
                self.assertEqual(removed.mutated_line, "deleted: __label = 'blue'")
                self.assertEqual(removed.rule, expected)

    def test_deletion_requires_a_retained_read_that_changes_scope(self) -> None:
        cases = {
            "unbound": "def select():\n    label = 'blue'\n    return label\n",
            "other local binding": (
                "def select(active):\n    label = 'blue'\n"
                "    if active:\n        label = 'new'\n    return label\n"
            ),
            "postponed annotation": (
                "from __future__ import annotations\ndef select():\n    label = 'blue'\n"
                "    def inner() -> label:\n        pass\n    return inner\n"
            ),
            "enclosing scope": (
                "def enclosing():\n    label = 'fallback'\n    def select():\n"
                "        label = 'blue'\n        return label\n    return select\n"
            ),
            "type parameter scope": "def select[T]():\n    label = 'blue'\n    return label\n",
        }
        for key, source in cases.items():
            with self.subTest(key=key):
                function = next(
                    node for node in ast.walk(ast.parse(source))
                    if isinstance(node, ast.FunctionDef) and node.name == "select"
                )
                records = python_lang._mutations(function, source, 100)
                deletions = {
                    record.mutated_line: record.rule for record in records
                    if record.mutated_line.startswith("deleted: label =")
                }
                expected = "deletion removes a retained local binding" if key == "unbound" else None
                if key == "other local binding":
                    self.assertIsNone(deletions.pop("deleted: label = 'new'"))
                self.assertEqual(deletions, {"deleted: label = 'blue'": expected})

    def test_deleting_a_decorated_definition_removes_its_decorators(self) -> None:
        _function, records = self.generated(DECORATED_NESTED)
        deletion = next(
            record for record in records
            if record.operator == "delete"
            and (
                record.line == 5
                or "decorated" in DECORATED_NESTED.splitlines()[record.line - 1]
            )
        )
        mutated = deletion.apply(DECORATED_NESTED.encode()).decode()
        self.assertNotIn("@first", mutated)
        self.assertNotIn("@second", mutated)
        self.assertNotIn("def decorated", mutated)
        compile(mutated, "pkg/app.py", "exec")

    def test_a_parenthesized_multi_line_decorator_is_removed_with_its_function(
        self,
    ) -> None:
        function = syntax_node(ast.parse(PARENTHESIZED_DECORATOR).body[0], ast.FunctionDef)
        records = python_lang._mutations(
            function, PARENTHESIZED_DECORATOR, 100
        )
        removed = [
            record for record in records
            if record.operator == "delete"
            and "def decorated" not in record.apply(PARENTHESIZED_DECORATOR.encode()).decode()
        ]
        self.assertTrue(removed, records)
        self.assertNotIn("@(", removed[0].apply(PARENTHESIZED_DECORATOR.encode()).decode())
        self.assertNotIn("marker", removed[0].apply(PARENTHESIZED_DECORATOR.encode()).decode())
        compile(removed[0].apply(PARENTHESIZED_DECORATOR.encode()).decode(), "pkg/app.py", "exec")

    def test_a_mutant_that_does_not_compile_is_not_generated(self) -> None:
        function = syntax_node(ast.parse(NONLOCAL).body[0], ast.FunctionDef)
        records = python_lang._mutations(function, NONLOCAL, 1)
        deletion = next(
            record for record in records if record.operator == "delete"
        )
        self.assertEqual(deletion.rule, "does not compile")
        generated = [record for record in records if record.rule is None]
        self.assertEqual(
            [record.operator for record in generated], ["n+1"], records
        )


class ContractTests(unittest.TestCase):
    """Direct tests of the adapter's helpers, one contract each."""

    def function(self, source: str) -> python_lang.ShapeFunction:
        path = "pkg/app.py"
        node = syntax_node(ast.parse(source).body[0], ast.FunctionDef)
        return python_lang.ShapeFunction(
            f"{path}:{node.name}", path, node.name, node, node.lineno,
            node.end_lineno or node.lineno, 1, node.name,
        )

    def source_tree(self, source: str) -> tuple[Path, Path]:
        source_root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        work_root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (source_root / "pkg").mkdir()
        (source_root / "pkg/app.py").write_text(source, encoding="utf-8")
        return source_root, work_root

    def work_mutation(
        self,
    ) -> tuple[str, python_lang.ShapeFunction, Mutation]:
        source = "def work():\n    return 1\n"
        function = self.function(source)
        mutation = next(
            item for item in python_lang._mutations(
                function.node, source, 10
            ) if item.operator == "n+1"
        )
        return source, function, mutation

    def work_ast_change(self) -> tuple[
        ast.Module, ast.FunctionDef, int, dict[int, tuple[ast.AST, str]], python_lang._Change,
    ]:
        source = "def work():\n    return 1\n"
        module = ast.parse(source)
        function = syntax_node(module.body[0], ast.FunctionDef)
        index = python_lang._function_index(module, function)
        parents = python_lang._parents(function)
        change = next(
            item for item in python_lang._raw_changes(function)
            if item.operator == "n+1"
        )
        return module, function, index, parents, change

    def test_self_comparison_needs_a_plain_name_or_a_constant(self) -> None:
        self.assertTrue(python_lang._self_comparison(
            syntax_node(ast.parse("value", mode="eval").body, ast.Name),
            syntax_node(ast.parse("value", mode="eval").body, ast.Name),
        ))
        self.assertTrue(python_lang._self_comparison(
            ast.Constant(value=1), ast.Constant(value=1)
        ))
        self.assertFalse(python_lang._self_comparison(
            syntax_node(ast.parse("next(it)", mode="eval").body, ast.Call),
            syntax_node(ast.parse("next(it)", mode="eval").body, ast.Call),
        ))

    def test_negation_wraps_the_test(self) -> None:
        change = python_lang._negation(
            syntax_node(ast.parse("flag", mode="eval").body, ast.Name)
        )
        self.assertEqual(change.operator, "not")
        self.assertNotIn("replacement", vars(change))
        self.assertEqual(
            ast.unparse(syntax_node(change.replacement_node, ast.AST)), "not flag"
        )

    def test_signed_constant_and_its_change(self) -> None:
        signed = syntax_node(ast.parse("-1", mode="eval").body, ast.UnaryOp)
        self.assertEqual(python_lang._signed_constant(signed), -1)
        self.assertIsNone(python_lang._signed_constant(
            ast.parse("1", mode="eval").body
        ))
        changes = python_lang._signed_constant_changes(signed)
        self.assertEqual(len(changes), 1)
        self.assertEqual(
            (changes[0].operator, ast.unparse(syntax_node(changes[0].replacement_node, ast.AST))),
            ("n+1", "0"),
        )
        self.assertNotIn("replacement", vars(changes[0]))

    def test_node_changes_adds_a_delete_for_a_statement(self) -> None:
        change = python_lang._node_changes(
            syntax_node(ast.parse("value = 1").body[0], ast.Assign)
        )[0]
        self.assertEqual(change.operator, "delete")
        self.assertTrue(change.delete)

    def test_skip_children_stops_at_definitions_and_signed_literals(self) -> None:
        self.assertTrue(python_lang._skip_children(
            syntax_node(ast.parse("def inner():\n    pass\n").body[0], ast.FunctionDef)
        ))
        self.assertTrue(python_lang._skip_children(
            syntax_node(ast.parse("-1", mode="eval").body, ast.UnaryOp)
        ))
        self.assertFalse(python_lang._skip_children(
            syntax_node(ast.parse("value = 1").body[0], ast.Assign)
        ))

    def test_walk_keeps_source_order_and_skips_a_nested_body(self) -> None:
        source = (
            "def outer():\n"
            "    first = 1\n"
            "    def inner():\n"
            "        hidden = 2\n"
            "    return first\n"
        )
        function = syntax_node(ast.parse(source).body[0], ast.FunctionDef)
        walked = list(python_lang._walk(function))
        self.assertTrue(any(
            isinstance(node, ast.FunctionDef) for node in walked
        ))
        self.assertEqual(
            [node.lineno for node in walked if isinstance(node, ast.Assign)],
            [2],
        )

    def test_raw_changes_follow_source_position(self) -> None:
        source = (
            "def mapping():\n"
            "    value = {1: 2, 3: 4}\n"
            "    return value\n"
        )
        function = syntax_node(ast.parse(source).body[0], ast.FunctionDef)
        positions = [
            (change.target.lineno, change.target.col_offset)
            for change in python_lang._raw_changes(function)
        ]
        self.assertEqual(positions, sorted(positions))

    def test_child_nodes_keeps_ast_children_only(self) -> None:
        names = [ast.Name(id="a"), ast.Name(id="b")]
        self.assertEqual(
            python_lang._child_nodes([*names, "text"]), names
        )
        children = python_lang._child_nodes(ast.Constant(value=1))
        self.assertEqual(len(children), 1)
        self.assertIsInstance(children[0], ast.Constant)
        self.assertEqual(python_lang._child_nodes("text"), [])

    def test_is_function_only_statement_needs_one_statement(self) -> None:
        one = syntax_node(ast.parse("def only(value):\n    return value\n").body[0], ast.FunctionDef)
        self.assertTrue(python_lang._is_function_only_statement(
            one, one.body[0], python_lang._parents(one)
        ))
        two = syntax_node(ast.parse(
            "def pair(value):\n    value = 1\n    return value\n"
        ).body[0], ast.FunctionDef)
        self.assertFalse(python_lang._is_function_only_statement(
            two, two.body[0], python_lang._parents(two)
        ))

    def test_statement_and_docstring_and_constant_statement(self) -> None:
        source = (
            "def documented():\n"
            "    'first'\n"
            "    'later'\n"
            "    return 1\n"
        )
        function = syntax_node(ast.parse(source).body[0], ast.FunctionDef)
        parents = python_lang._parents(function)
        first = syntax_node(function.body[0], ast.Expr)
        later = syntax_node(function.body[1], ast.Expr)
        self.assertIs(python_lang._statement(first, parents), first)
        self.assertIs(python_lang._statement(first.value, parents), first)
        self.assertTrue(
            python_lang._docstring_change(function, first, parents)
        )
        self.assertFalse(
            python_lang._docstring_change(function, later, parents)
        )
        self.assertTrue(
            python_lang._constant_statement_change(later.value, parents)
        )

    def test_suppression_names_each_rule(self) -> None:
        source = "def empty():\n    0\n"
        function = syntax_node(ast.parse(source).body[0], ast.FunctionDef)
        parents = python_lang._parents(function)
        delete = python_lang._node_changes(function.body[0])[0]
        self.assertEqual(
            python_lang._suppression(function, delete, parents),
            "constant statement",
        )
        rule = python_lang._Change(
            "delete", function.body[0], rule="a rule"
        )
        self.assertEqual(
            python_lang._suppression(function, rule, parents), "a rule"
        )
        only = syntax_node(ast.parse("def only():\n    return 1\n").body[0], ast.FunctionDef)
        only_parents = python_lang._parents(only)
        only_delete = python_lang._node_changes(only.body[0])[0]
        self.assertEqual(
            python_lang._suppression(only, only_delete, only_parents),
            "only statement",
        )

    def test_ast_mutated_replaces_the_target(self) -> None:
        source = "def only():\n    return 1\n"
        module = ast.parse(source)
        function = syntax_node(module.body[0], ast.FunctionDef)
        index = python_lang._function_index(module, function)
        self.assertEqual(index, 1)
        change = python_lang._raw_changes(function)[0]
        mutated = python_lang._ast_mutated(module, index, change)
        self.assertEqual(ast.unparse(mutated), "def only():\n    pass")

    def test_generated_rule_names_unchanged_and_uncompilable(self) -> None:
        source = (
            "def block(value):\n"
            "    if value:\n"
            "        pass\n"
            "    return 1\n"
        )
        function = syntax_node(ast.parse(source).body[0], ast.FunctionDef)
        mutants = python_lang._mutations(function, source, 20, "pkg/app.py")
        self.assertIn("unparsed source unchanged", [mutant.rule for mutant in mutants])
        nonlocal_function = syntax_node(ast.parse(NONLOCAL).body[0], ast.FunctionDef)
        mutants = python_lang._mutations(nonlocal_function, NONLOCAL, 20, "pkg/app.py")
        self.assertIn("does not compile", [mutant.rule for mutant in mutants])

    def test_mutation_records_the_line_and_the_rule(self) -> None:
        module, function, index, parents, change = self.work_ast_change()
        mutation = python_lang._mutation(
            function,
            change,
            parents,
            origin=python_lang._MutationLocation(
                module=module,
                function_index=index,
                path="pkg/app.py",
                original=ast.dump(module),
                source=ast.unparse(module),
            ),
        )
        self.assertEqual((mutation.operator, mutation.line), ("n+1", 2))
        self.assertIsNone(mutation.rule)
        self.assertEqual(mutation.mutated_line, "return 2")
        self.assertIn(b"return 2", mutation.apply(ast.unparse(module).encode()))

    def test_test_references_reads_names_and_imports(self) -> None:
        names, modules = python_lang._test_references(
            "tests/test_app.py",
            "from pkg import app\napp.classify()\n",
        )
        self.assertIn("classify", names)
        self.assertIn("pkg.app", modules)

    def test_imported_from_and_imported_modules_build_names(self) -> None:
        self.assertEqual(
            python_lang._imported_from(
                syntax_node(ast.parse("from pkg import app").body[0], ast.ImportFrom)
            ),
            {"pkg", "pkg.app"},
        )
        modules: set[str] = set()
        python_lang._imported_modules(
            syntax_node(ast.parse("import pkg.app").body[0], ast.Import), modules
        )
        self.assertEqual(modules, {"pkg.app"})

    def test_copy_directory_makes_a_directory_inside_the_copy(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = runner._copy_directory(root, "home")
            self.assertEqual(path, root / "home")
            self.assertTrue(path.is_dir())

    def test_mutation_tools_dir_preserves_the_isolated_environment(self) -> None:
        with tempfile.TemporaryDirectory() as source_directory, (
            tempfile.TemporaryDirectory()
        ) as directory:
            source_root = Path(source_directory)
            copy_root = Path(directory) / "checkout"
            copy_root.mkdir()
            (source_root / "bin").mkdir()
            with mock.patch.dict(os.environ, {
                "PATH": f"{source_root / 'bin'}{os.pathsep}/bin",
                "LANG": "C",
                "LC_ALL": "C.UTF-8",
                "PWD": "/src",
                "MY_DIR": "/src/pkg",
                "OTHER": "/tmp",
            }, clear=True):
                environment = runner.copy_environment(
                    source_root, copy_root
                )
            self.assertEqual(set(environment), {
                "PATH", "LANG", "LC_ALL",
                "PYTHONDONTWRITEBYTECODE", "PWD", "HOME", "TMPDIR",
            })
            self.assertEqual(
                environment["PATH"],
                f"{copy_root / 'bin'}{os.pathsep}{os.path.realpath('/bin')}",
            )
            self.assertEqual(environment["PYTHONDONTWRITEBYTECODE"], "1")
            self.assertEqual(environment["PWD"], str(copy_root))
            for name in ("HOME", "TMPDIR"):
                path = Path(environment[name])
                self.assertTrue(path.is_dir(), path)
                self.assertEqual(path.parent.parent, copy_root.parent)
                self.assertNotEqual(path.parent, copy_root)

    def test_changed_functions_uses_the_shared_definition_selection(self) -> None:
        source = (
            "def first():\n    return 1\n\n\ndef second():\n    return 2\n"
        )
        path = "pkg/app.py"
        historical = mock.Mock(paths={path})
        historical.blob.return_value = b"def first():\n    return 1\n"
        diff = shape.Diff(frozenset({path}), {}, frozenset())
        spec = engine._MutationSpec("changed", "HEAD", 10, 20, 10)
        measure = partial(
            engine._changed_functions, fixture_context(), spec, DiffBase("HEAD", "base"),
            drivers=languages.language_records(adapters.language_drivers()),
            selected=engine._SelectedSources(),
        )
        with (
            mock.patch.object(shape, "diff_lines", return_value=diff),
            mock.patch.object(shape, "BaseSources", return_value=historical),
            mock.patch.object(engine, "select_files", return_value=([path], ["python"])),
            mock.patch.object(engine, "source_languages", return_value={path: "python"}),
            mock.patch.object(engine._SelectedSources, "read_bytes", return_value=source.encode()),
        ):
            found = measure()
            registry = dict(adapters.language_drivers())
            registry["python"] = replace(registry["python"], shape_facts=None)
            with self.assertRaisesRegex(engine.GateError, "python: shape facts not measured"):
                measure(drivers=languages.language_records(registry))
        self.assertEqual([function.name for function in found.functions], ["second"])

    def discovery_config(self, *run: str) -> Config:
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "quality-gate.toml").write_text(tests_config(run=json.dumps(run)), encoding="utf-8")
        return adapters.load_config(root)

    def test_test_discovery_pairs_the_directory_and_pattern(self) -> None:
        config = self.discovery_config(
            "python", "-m", "unittest", "discover", "-s", "tests", "-p", "check_*.py",
        )
        context = fixture_context(
            config=replace(config, checks={"other": fixture_check("other"), **config.checks}),
        )
        self.assertEqual(
            python_lang._test_discovery(context), [("tests", "check_*.py")]
        )

    def test_discovery_matches_each_directory_with_its_own_pattern(self) -> None:
        discovery = [("tests", "test*.py"), ("checks", "check*.py")]
        self.assertTrue(python_lang._matches_discovery(
            "checks/nested/check_app.py", discovery
        ))
        self.assertFalse(python_lang._matches_discovery(
            "checks/test_app.py", discovery
        ))
        self.assertFalse(python_lang._matches_discovery(
            "tests/Test_app.py", discovery
        ))

    def test_discovery_without_a_directory_reads_the_test_class_flag(self) -> None:
        context = fixture_context(
            config=self.discovery_config("python", "-m", "unittest", "discover"),
            sources=_FixtureSources(
                files=["pkg/app.py"],
                inventory_files=["pkg/app.py", "specs/test_widget.py", "tests/test_app.py"],
                classes={
                    "pkg/app.py": "python", "specs/test_widget.py": "test", "tests/test_app.py": "python",
                },
            ),
        )
        self.assertEqual(python_lang._test_file_paths(context), ["specs/test_widget.py"])
        self.assertEqual(python_lang._pytest_test_file_paths(context), ["specs/test_widget.py"])

    def test_fallback_uses_the_configured_pattern_without_a_directory(self) -> None:
        config = self.discovery_config(
            "python", "-m", "unittest", "discover", "-p", "check_*.py",
        )
        context = fixture_context(
            config=config,
            sources=_FixtureSources(
                files=["pkg/check_app.py"],
                inventory_files=["pkg/check_app.py", "tests/test_app.py", "tests/check_app.py"],
                classes={
                    "pkg/check_app.py": "python",
                    "tests/test_app.py": "test",
                    "tests/check_app.py": "test",
                },
            ),
        )
        self.assertEqual(
            python_lang._test_file_paths(context), ["tests/check_app.py"]
        )

    def test_test_file_paths_keeps_python_files_sorted(self) -> None:
        config = self.discovery_config("python", "-m", "unittest", "discover", "-s", "checks", "-p", "check*")
        context = fixture_context(
            config=config,
            sources=_FixtureSources(files=["pkg/app.py"], inventory_files=[
                "pkg/app.py", "checks/check_b.py", "checks/check_helper.txt", "checks/check_a.py",
            ]),
        )
        self.assertEqual(
            python_lang._test_file_paths(context),
            ["checks/check_a.py", "checks/check_b.py"],
        )

    def test_module_names_use_each_root_and_include_package_initializers(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "src").mkdir()
            imports = module_graph.PythonImports.from_repository(root, (".", "src"))
            self.assertEqual(
                imports.identities(["pkg/app.py", "src/pkg/__init__.py"]),
                {
                    "pkg/app.py": {"pkg.app"},
                    "src/pkg/__init__.py": {"src.pkg", "src.pkg.__init__", "pkg", "pkg.__init__"},
                },
            )

    def test_discover_argv_runs_one_discovered_file(self) -> None:
        self.assertEqual(
            python_lang._discover_argv("tests/test_app.py", Path("/tools")),
            [
                sys.executable, "-I", "-B", "-X", "qg-tools-dir=/tools",
                "-c", python_lang._unittest_bootstrap((".",)), "discover",
                "-s", "tests", "-p", "test_app.py",
            ],
        )

    def test_budget_result_is_a_timed_out_run(self) -> None:
        result = python_lang._budget_result(["python"])
        self.assertEqual((result.execution, result.timed_out), ("budget", True))
        self.assertIsNone(result.returncode)
        self.assertEqual(result.argv, ("python",))

    def test_mutation_tools_dir_skips_the_runner_after_the_deadline(self) -> None:
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(
            python_lang, "run"
        ) as run_test:
            root = Path(directory)
            attempt = mutation_attempt(
                self.function("def work():\n    return 1\n"), ("tests/test_app.py",),
                stage="original tests", root=root,
            )
            result = python_lang._run_one_test(
                attempt, "tests/test_app.py", time.monotonic() - 1
            )
        run_test.assert_not_called()
        self.assertEqual(result.execution, "budget")
        self.assertEqual(result.argv, tuple(
            python_lang._discover_argv("tests/test_app.py", Path("/tools"))
        ))

    def test_mutation_tools_dir_rejects_an_empty_test_selection(self) -> None:
        attempt = mutation_attempt(
            self.function("def work():\n    return 1\n"), (), stage="original tests",
        )
        with self.assertRaises(AssertionError):
            python_lang._run_unittest(attempt)

    def test_first_failure_keeps_the_earliest_failure(self) -> None:
        passed = RunResult((), execution="completed", returncode=0)
        failed = RunResult((), execution="completed", returncode=1)
        self.assertIsNone(python_lang._first_failure(None, passed))
        self.assertIs(
            python_lang._first_failure(failed, passed), failed
        )
        self.assertIs(python_lang._first_failure(None, failed), failed)

    def test_mutation_tools_dir_baseline_skips_copy_after_budget_cut(self) -> None:
        source = "def work():\n    return 1\n"
        function = self.function(source)
        spec = engine._MutationSpec("changed", "HEAD", 10, 20, 10)
        root, work = self.source_tree(source)
        copies = engine._Copies(work, root)
        with mock.patch.object(
            python_lang, "_run_unittest",
            return_value=languages.CohortResult(completed=True),
        ) as run_unittest:
            start = time.monotonic()
            session = engine._BaselineSession(
                root=root, spec=spec, start=start,
                tools_dir=Path("/tools"), runner=python_lang.MUTATION_RUNNER,
            )
            tests = ("tests/test_app.py",)
            self.assertTrue(engine._baseline(function, tests, copies, 0, session=session))
            self.assertTrue((work / "copy-0000/pkg/app.py").exists())
            self.assertFalse(engine._baseline(
                function,
                tests,
                copies,
                1,
                session=engine._BaselineSession(
                    root=root, spec=spec, start=start - 11, tools_dir=Path("/tools")
                ),
            ))
        run_unittest.assert_called_once()
        self.assertFalse((work / "copy-0001").exists())

    def test_a_slow_baseline_copy_leaves_no_time_for_its_run(self) -> None:
        source = "def work():\n    return 1\n"
        function = self.function(source)
        spec = engine._MutationSpec("changed", "HEAD", 5, 20, 1)
        root, work = self.source_tree(source)
        copies = engine._Copies(work, root)
        real_copy = engine._fresh_copy
        clock = StepClock(step=0.0)

        def slow_copy(source_root: Path, destination: Path, number: int) -> Path:
            copied = real_copy(source_root, destination, number)
            clock.reading += 1.1
            return copied

        with (
            patched_clocks(clock.monotonic, clock.monotonic, clock.monotonic),
            mock.patch.object(engine, "_fresh_copy", side_effect=slow_copy),
            mock.patch.object(
                python_lang,
                "_run_unittest",
                return_value=languages.CohortResult(completed=True),
            ) as run_tests,
        ):
            self.assertFalse(
                engine._baseline(
                    function,
                    ("tests/test_app.py",),
                    copies,
                    0,
                    session=engine._BaselineSession(
                        root=root, spec=spec, start=time.monotonic(), tools_dir=Path("/tools"),
                        runner=python_lang.MUTATION_RUNNER,
                    ),
                )
            )
        run_tests.assert_not_called()

    def test_passed_needs_a_completed_zero_exit(self) -> None:
        self.assertTrue(engine._passed(
            RunResult((), execution="completed", returncode=0)
        ))
        self.assertFalse(engine._passed(
            RunResult((), execution="completed", returncode=1)
        ))
        self.assertFalse(engine._passed(
            RunResult((), execution="budget", returncode=None)
        ))

    def test_baseline_passed_names_a_cut_and_a_failure(self) -> None:
        function = self.function("def work():\n    return 1\n")
        self.assertTrue(engine._baseline_passed(
            function, RunResult((), execution="completed", returncode=0), 1, 10
        ))
        self.assertFalse(engine._baseline_passed(
            function, RunResult((), execution="budget", returncode=None), 1, 10
        ))
        with self.assertRaises(engine.GateError):
            engine._baseline_passed(
                function,
                RunResult((), execution="completed", returncode=1), 1, 10,
            )
        with self.assertRaisesRegex(engine.GateError, "boom"):
            engine._baseline_passed(
                function,
                RunResult((), execution="error", returncode=None, error="boom"),
                1, 10,
            )

    def test_outcome_maps_the_execution_and_failures(self) -> None:
        function = self.function("def work():\n    return 1\n")
        self.assertEqual(engine._outcome(
            RunResult((), execution="budget", returncode=None), function
        ), "timed out")
        self.assertEqual(engine._outcome(
            RunResult((), execution="completed", returncode=0), function
        ), "survived")
        self.assertEqual(engine._outcome(
            RunResult((), execution="completed", returncode=1), function
        ), "killed")
        with self.assertRaises(engine.GateError):
            engine._outcome(
                RunResult((), execution="error", returncode=None, error="x"),
                function,
            )

    def test_the_findings_name_their_rule(self) -> None:
        _source, function, mutation = self.work_mutation()
        survived = engine._survived_finding(
            function, mutation, ("tests/test_app.py",)
        )
        self.assertTrue(
            survived.subject.startswith(
                "mutation: pkg/app.py:2 work survives n+1"
            ),
            survived.subject,
        )
        self.assertIn("no test names it", engine._no_test_finding(
            function
        ).subject)
        over = engine._over_budget_finding(
            function, engine._MutationSpec(
                "changed", "HEAD", 10, 20, 10
            )
        )
        self.assertIn("over budget", over.subject)

    def test_records_split_suppressed_and_generated_mutants(self) -> None:
        source = (
            "def documented():\n"
            "    'first'\n"
            "    return 1\n"
        )
        function = self.function(source)
        mutations = python_lang._mutations(
            function.node, source, 10
        )
        self.assertTrue(engine._suppressed_records(
            function, mutations, ("tests/test_app.py",)
        ))
        self.assertTrue(engine._generated_mutations(mutations))

    def test_run_mutant_copies_and_reports_the_outcome(self) -> None:
        source, function, mutation = self.work_mutation()
        spec = engine._MutationSpec("changed", "HEAD", 10, 20, 10)
        root, work = self.source_tree(source)
        numbers = [0]
        with mock.patch.object(
            python_lang, "_run_unittest",
            return_value=languages.CohortResult(completed=True, failed=True),
        ):
            outcome, over_budget = engine._run_mutant(
                function,
                mutation,
                ("tests/test_app.py",),
                session=engine._MutationSession(
                    spec=spec,
                    start=time.monotonic(),
                    root=root,
                    copies=engine._Copies(work, root),
                    numbers=numbers,
                    tools_dir=Path("/tools"),
                    runner=python_lang.MUTATION_RUNNER,
                ),
            )
        self.assertEqual((outcome, over_budget), ("killed", False))
        self.assertEqual(numbers, [1])

    def test_mutation_tools_dir_mutant_skips_copy_after_budget_cut(self) -> None:
        source, function, mutation = self.work_mutation()
        spec = engine._MutationSpec("changed", "HEAD", 10, 20, 10)
        root, work = self.source_tree(source)
        result = engine._run_mutant(
            function,
            mutation,
            ("tests/test_app.py",),
            session=engine._MutationSession(
                spec=spec,
                start=time.monotonic() - 11,
                root=root,
                copies=engine._Copies(work, root),
                numbers=[0],
                tools_dir=Path("/tools"),
            ),
        )
        self.assertEqual(result, ("not run (over budget)", True))
        self.assertFalse((work / "copy-0000").exists())

    def test_mutation_tools_dir_generated_mutants_stop_at_the_cutoff(self) -> None:
        source, function, mutation = self.work_mutation()
        spec = engine._MutationSpec("changed", "HEAD", 10, 20, 10)
        records: list[engine._MutationRecord] = []
        copies = engine._Copies(Path("."), Path("."))
        with mock.patch.object(
            engine, "_run_mutant",
            return_value=("survived", False),
        ):
            records, findings, finished = engine._run_generated(
                function,
                ("tests/test_app.py",),
                session=engine._MutationSession(
                    spec=spec,
                    start=time.monotonic(),
                    root=Path("."),
                    copies=copies,
                    numbers=[0],
                    tools_dir=Path("/tools"),
                ),
                output=engine._GeneratedMutations(mutations=[mutation], records=records),
            )
        self.assertTrue(finished)
        self.assertEqual(records[0]["outcome"], "survived")
        self.assertEqual(len(findings), 1)
        cut = engine._MutationSpec("changed", "HEAD", 10, 20, 1)
        with mock.patch.object(engine, "_run_mutant") as run_mutant:
            records, findings, finished = engine._run_generated(
                function,
                ("tests/test_app.py",),
                session=engine._MutationSession(
                    spec=cut,
                    start=time.monotonic() - 2,
                    root=Path("."),
                    copies=copies,
                    numbers=[0],
                    tools_dir=Path("/tools"),
                ),
                output=engine._GeneratedMutations(mutations=[mutation], records=[]),
            )
        run_mutant.assert_not_called()
        self.assertFalse(finished)
        self.assertEqual(records[0]["outcome"], "not run (over budget)")
        self.assertEqual(findings, [])

    def mutation_session(self, start: float) -> engine._MutationSession:
        return engine._MutationSession(
            spec=engine._MutationSpec("changed", "HEAD", 10, 20, 10),
            start=start,
            root=Path("."),
            copies=engine._Copies(Path("."), Path(".")),
            numbers=[0],
            tools_dir=Path("/tools"),
        )

    def test_mutation_tools_dir_skips_generation_after_budget_cut(self) -> None:
        source, function, _mutation = self.work_mutation()
        with mock.patch.object(python_lang, "measure_mutants") as generate:
            result = engine._run_function(
                function,
                source.encode(),
                generate=generate,
                session=self.mutation_session(time.monotonic() - 11),
                cohort=engine._SelectionCohort(tests=("tests/test_app.py",)),
            )
        generate.assert_not_called()
        self.assertEqual(result, ([], [], False))

    def test_run_function_without_generated_mutants_runs_the_baseline(
        self,
    ) -> None:
        source = "def empty():\n    0\n"
        function = self.function(source)
        with mock.patch.object(
            engine, "_baseline", return_value=True
        ) as baseline:
            records, findings, finished = engine._run_function(
                function,
                source.encode(),
                generate=python_lang.measure_mutants,
                session=self.mutation_session(time.monotonic()),
                cohort=engine._SelectionCohort(tests=("tests/test_app.py",)),
            )
        baseline.assert_called_once()
        self.assertTrue(finished)
        self.assertTrue(records)
        self.assertEqual(findings, [])

    def test_source_for_reads_once_and_caches(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "pkg").mkdir()
            path = root / "pkg/app.py"
            path.write_text("first", encoding="utf-8")
            sources: dict[str, bytes] = {}
            self.assertEqual(
                engine._source_for(root, "pkg/app.py", sources, snapshot=root),
                b"first",
            )
            path.write_text("second", encoding="utf-8")
            self.assertEqual(
                engine._source_for(root, "pkg/app.py", sources, snapshot=root),
                b"first",
            )

    def test_unfinished_after_cleanup_adds_the_last_function_on_an_overrun(
        self,
    ) -> None:
        function = self.function("def work():\n    return 1\n")
        finished = engine._MutationSpec(
            "changed", "HEAD", 10, 20, 10
        )
        self.assertEqual(engine._unfinished_after_cleanup(
            [function], [], time.monotonic(), finished
        ), [])
        self.assertEqual(engine._unfinished_after_cleanup(
            [], [], time.monotonic(), finished
        ), [])
        unfinished: list[FunctionShape] = [function]
        self.assertIs(engine._unfinished_after_cleanup(
            [function], unfinished, time.monotonic(), finished
        ), unfinished)
        over = engine._MutationSpec("changed", "HEAD", 10, 20, 0)
        self.assertEqual(engine._unfinished_after_cleanup(
            [function], [], time.monotonic(), over
        ), [function])

    def test_unittest_measure_runs_an_original_for_each_function(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            context = fixture_context(root=Path(directory))
            source = "def empty():\n    0\n\ndef other():\n    0\n"
            index = python_lang._file_index("pkg/parallel.py", source)
            functions: list[FunctionShape] = list(index.functions)
            tests: dict[str, tuple[str, ...]] = {
                function.identity: ("tests/test_app.py",) for function in functions
            }
            with (
                mock.patch.object(engine, "_source_for", return_value=source.encode()),
                mock.patch.object(engine, "_baseline", return_value=True) as baseline,
            ):
                records, findings, unfinished = engine._measure(
                    context,
                    engine._MutationSpec("changed", "HEAD", 10, 20, 10),
                    time.monotonic(),
                    selection=engine._MutationInputs(
                        functions=functions, tests=tests, preferred={}, selected={},
                        drivers={"pkg/parallel.py": python_lang.measure_mutants},
                        runners={"python": python_lang.MUTATION_RUNNER},
                        languages={"pkg/parallel.py": "python"},
                    ),
                )
        self.assertEqual(baseline.call_count, 2)
        self.assertTrue(records)
        self.assertEqual(findings, [])
        self.assertEqual(unfinished, [])

    def test_the_entry_point_reports_a_configuration_error(self) -> None:
        spec = engine._MutationSpec("changed", "no-such", 10, 20, 10)
        check = fixture_check("mutation", "mutation", spec)
        context = fixture_context(check=check)
        with mock.patch.object(
            engine, "diff_base",
            side_effect=engine.GateError("no such revision"),
        ):
            result = engine._run_mutation(context)
        self.assertEqual(result.outcome, "error")
        self.assertTrue(result.configuration_error)
        self.assertIn("no such revision", result.reason or "")
        self.assertEqual(result.budget_seconds, spec.run_seconds)

    def test_mutation_result_records_the_run_budget(self) -> None:
        spec = engine._MutationSpec("changed", "HEAD", 10, 20, 10)
        check = fixture_check("mutation", "mutation", spec)
        context = fixture_context(check=check)
        stub = SimpleNamespace(budget_seconds=None)
        with mock.patch(
            "quality_gate.mutation.evaluate_ratchet",
            return_value=(None, "failure"),
        ), mock.patch(
            "quality_gate.mutation.ratchet_result", return_value=stub
        ):
            result = engine._mutation_result(
                context,
                check,
                time.monotonic(),
                measurement=engine._MutationSummary(
                    functions=[],
                    records=[],
                    test_files=[],
                    base=DiffBase("HEAD", "base"),
                    findings=[],
                ),
            )
        self.assertIs(result, stub)
        self.assertEqual(result.budget_seconds, spec.run_seconds)


class SnapshotVerificationTests(unittest.TestCase):
    def test_verify_snapshot_accepts_matching_bytes_and_refuses_changed_source(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "pkg").mkdir()
            source = root / "pkg" / "app.py"
            source.write_bytes(b"original\n")
            engine._verify_snapshot(root, {"pkg/app.py": b"original\n"})
            with self.assertRaisesRegex(
                engine.GateError, "selected source differs from snapshot: pkg/app.py",
            ):
                engine._verify_snapshot(root, {"pkg/app.py": b"changed\n"})


class AdapterUnitTests(FixtureCase):
    def test_a_driver_declared_mode_gets_the_documented_default_budgets(self) -> None:
        registry = {
            "fixture": replace(
                adapters.language_drivers()["python"],
                mutation_runner=languages.MutationRunner(modes=("fixture",)),
            ),
        }
        parse = engine.bind(registry).parse
        assert parse is not None
        parsed = parse(
            {"base": "HEAD", "test_runner": "fixture"}, self.repo, self.repo / "quality-gate.toml",
            "checks.mutation",
        )
        spec = parsed.spec
        assert isinstance(spec, engine._MutationSpec)
        self.assertEqual(spec.scope, "changed")
        self.assertEqual(spec.mutant_seconds, 10)
        self.assertEqual(spec.function_mutants, 20)
        self.assertEqual(spec.run_seconds, 300)
        self.assertEqual(engine._budget(spec), 300)
        self.assertEqual(mutation._mutation_budget(spec), 300)
        self.assertEqual(parsed.threshold, 0)

    def test_the_check_entry_point_is_callable(self) -> None:
        self.assertTrue(callable(engine._run_mutation))

    def test_the_generator_respects_its_limit(self) -> None:
        source = "def many():\n    return (1, 2, 3)\n"
        function = syntax_node(ast.parse(source).body[0], ast.FunctionDef)
        records = python_lang._mutations(function, source, 2)
        generated = [
            record for record in records if record.rule is None
        ]
        self.assertEqual(len(generated), 2)
        self.assertEqual(generated[0].operator, "return None")
        self.assertEqual(generated[1].operator, "n+1")

    def test_the_policy_test_directory_comes_from_discover(self) -> None:
        self.assertEqual(
            python_lang._discover_directory(
                ("python", "-m", "unittest", "discover", "-s", "tests")
            ),
            "tests",
        )
        self.assertEqual(
            python_lang._discover_directory(
                ("python", "-m", "unittest", "discover", "-s", "./tests")
            ),
            "tests",
        )
        self.assertEqual(
            python_lang._discover_directory(("python", "-m", "unittest")),
            "",
        )
        self.assertEqual(
            len(inspect.signature(python_lang._in_test_directory).parameters), 3,
        )
        self.assertTrue(
            python_lang._in_test_directory("tests/test_app.py", "tests", frozenset())
        )
        self.assertFalse(
            python_lang._in_test_directory("pkg/app.py", "tests", frozenset())
        )
        self.assertTrue(
            python_lang._in_test_directory("specs/widget.py", "", frozenset({"specs/widget.py"}))
        )
        self.assertFalse(
            python_lang._in_test_directory("specs/widget.py", "", frozenset())
        )

    def test_each_change_builder_produces_its_operator(self) -> None:
        comparisons = python_lang._comparison_changes(
            syntax_node(ast.parse("a == b", mode="eval").body, ast.Compare)
        )
        self.assertEqual([change.operator for change in comparisons], ["!="])
        booleans = python_lang._boolean_changes(
            syntax_node(ast.parse("a and b", mode="eval").body, ast.BoolOp)
        )
        self.assertEqual([change.operator for change in booleans], ["or"])
        conditions = python_lang._condition_changes(
            syntax_node(ast.parse("if a:\n    pass\n").body[0], ast.If)
        )
        self.assertEqual([change.operator for change in conditions], ["not"])
        comprehensions = python_lang._comprehension_changes(
            syntax_node(ast.parse("[x for x in y if x]", mode="eval").body, ast.ListComp).generators[0]
        )
        self.assertEqual(
            [change.operator for change in comprehensions], ["not"]
        )
        returns = python_lang._return_changes(
            syntax_node(
                syntax_node(ast.parse("def f():\n    return 1\n").body[0], ast.FunctionDef).body[0],
                ast.Return,
            )
        )
        self.assertEqual([change.operator for change in returns], ["return None"])
        constants = python_lang._constant_changes(
            syntax_node(ast.parse("1", mode="eval").body, ast.Constant)
        )
        self.assertEqual([change.operator for change in constants], ["n+1"])

FAILING_TEST = """\
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from pkg.app import classify


class FailingTests(unittest.TestCase):
    def test_fails_on_the_original(self):
        self.fail("the original tests must pass")
"""


SLOW_TEST = """\
import pathlib
import signal
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from pkg.app import countdown


class SlowTests(unittest.TestCase):
    def test_slow(self):
        pathlib.Path("__MARKER__").touch()
        signal.pause()
        self.assertEqual(countdown(1), 0)
"""


def _slow_cutoff_case(
    case: MutationCase, marker: Path, *, function_mutants: int,
) -> tuple[subprocess.CompletedProcess[str], dict[str, object], dict[str, object]]:
    case.write_config(mutation_config(
        mutant_seconds=5, run_seconds=1, function_mutants=function_mutants,
    ))
    case.base_commit()
    case.commit({
        "pkg/app.py": COUNTDOWN,
        "tests/test_app.py": SLOW_TEST.replace("__MARKER__", str(marker)),
    })
    global_clock = StepClock(step=0.0)
    runner_clock = TriggerClock(marker.exists, step=0.5)
    with patched_clocks(global_clock.monotonic, global_clock.monotonic, runner_clock.monotonic):
        return case.run_mutation()


class BaselineTests(MutationCase):
    def test_an_uncompilable_deletion_does_not_fill_the_cap(self) -> None:
        self.write_config(mutation_config(function_mutants=1))
        self.base_commit()
        self.commit({
            "pkg/app.py": NONLOCAL,
            "tests/test_app.py": NONLOCAL_TEST,
        })
        _result, _document, check = self.run_mutation()
        records = [
            record for record in self.mutants(check)
            if record["function"] == "outer"
        ]
        deletion = next(
            record for record in records if record["operator"] == "delete"
        )
        self.assertEqual(deletion["rule"], "does not compile", records)
        generated = [
            record for record in records
            if record["outcome"] != "not generated"
        ]
        self.assertEqual(
            [record["operator"] for record in generated], ["n+1"], records
        )
        self.assertEqual(generated[0]["outcome"], "killed", records)

    def test_failing_original_tests_are_a_check_error(self) -> None:
        self.base_commit()
        self.commit({
            "pkg/app.py": CLASSIFY,
            "tests/test_app.py": FAILING_TEST,
        })
        check = self.assert_check_error()
        self.assertIn("original tests do not pass", report_text(check, "reason"))

    def test_a_suppressed_only_function_still_runs_the_baseline(self) -> None:
        self.assert_unlisted_baseline_error(
            SUPPRESSED_ONLY, SUPPRESSED_ONLY_TEST
        )

    def test_a_baseline_cut_by_run_seconds_is_over_budget(self) -> None:
        marker = self.base / "slow-started"
        result, _document, check = _slow_cutoff_case(self, marker, function_mutants=2)
        self.assert_over_budget(result, check)
