"""Mutation operator and generator contracts kept after the check removal."""
from __future__ import annotations

import ast
import json
import os
import sys
import tempfile
import time
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

from support import (
    DrivenClock,
    _FixtureSources,
    caller_environment,
    fixture_check,
    fixture_context,
    mutation_attempt,
    syntax_node,
)
from support_python_tests import tests_config

from quality_gate import adapters, module_graph, python_lang, runner
from quality_gate.languages import Mutation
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



class OperatorTests(unittest.TestCase):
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


class EquivalenceAndSelectionTests(unittest.TestCase):
    def records_for(self, source: str) -> list[Mutation]:
        function = syntax_node(ast.parse(source).body[0], ast.FunctionDef)
        return python_lang._mutations(function, source, 100)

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


class AdapterUnitTests(unittest.TestCase):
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


class ContractTests(unittest.TestCase):
    """Direct tests of the adapter's helpers, one contract each."""

    def setUp(self) -> None:
        self.enterContext(DrivenClock().driving())

    def function(self, source: str) -> python_lang._PythonFunction:
        path = "pkg/app.py"
        node = syntax_node(ast.parse(source).body[0], ast.FunctionDef)
        return python_lang._PythonFunction(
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
    ) -> tuple[str, python_lang._PythonFunction, Mutation]:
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
            with caller_environment({
                "PATH": f"{source_root / 'bin'}{os.pathsep}/bin",
                "LANG": "C",
                "LC_ALL": "C.UTF-8",
                "PWD": "/src",
                "MY_DIR": "/src/pkg",
                "OTHER": "/tmp",
            }):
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
                    "pkg/app.py": "python", "specs/test_widget.py": "python-test",
                    "tests/test_app.py": "python",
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
                    "tests/test_app.py": "python-test",
                    "tests/check_app.py": "python-test",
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
                str(Path(python_lang.__file__).with_name("unittest_bootstrap.py")),
                "1", ".", "unittest", "discover",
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


