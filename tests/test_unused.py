"""Exercise the unused-definition check through the shared language readers."""
from __future__ import annotations

from support import (
    BASE_CONFIG, FixtureCase, _FixtureSources, fixture_check, fixture_context, output,
    report_rows, report_text, report_value,
)

from quality_gate import shape

__all__ = ()


class UnusedTests(FixtureCase):
    def findings(self, *, native: bool = False, discovery: bool = False) -> list[dict[str, object]]:
        config = self.read_file("quality-gate.toml")
        config = config + """
[checks.unused]
adapter = "unused"

[checks.suite]
adapter = "tests"

[checks.suite.python]
run = ["{python}", "-m", "unittest"]
tests_pattern = '^Ran ([0-9]+) tests? in'
"""
        self.add_file("tests/suite_setup.py", "")
        if discovery:
            config = config.replace(
                '"-m", "unittest"]',
                '"-m", "unittest", "discover", "--start-directory", "cases", "--pattern", "verify*.py"]',
            )
        if native:
            config += """
[checks.ert]
adapter = "tests"

[checks.ert.lisp]
suite = "tests/suite.el"

"""
        self.write_config(config)
        result, document = self.run_json("--only", "unused", env=self.default_tool_env())
        check = self.check_by_id(document, "unused")
        rows = report_rows(check, "findings")
        self.assertEqual(result.returncode, 1 if rows else 0, output(result))
        self.assertEqual(check["execution"], "completed", output(result))
        return rows

    def test_unreachable_statements_are_reported_once_per_block(self) -> None:
        self.add_file("sample.py", """\
def visit(items):
    for item in items:
        if item:
            break
            print(item)
            print(items)
        continue
        print(items)
    if items:
        raise ValueError
        print(items)
    return items
    print(items)

visit([])
""")
        self.add_file("tests/test_sample.py", "visit([])\n")
        rows = self.findings()
        self.assertEqual([report_text(row, "rule") for row in rows], ["unused/unreachable"] * 4)

    def test_dead_statements_and_unused_definitions_share_one_snapshot(self) -> None:
        """A second inspection must see a replacement made after the first inspection."""
        self.add_file("sample.py", "def f():\n    return 1\n    print(2)\n\nf()\n")
        evidence = self.findings()
        self.assertEqual(len(evidence), 1)
        self.assertEqual(report_text(evidence[0], "rule"), "unused/unreachable")
        context = fixture_context(
            root=self.repo, check=fixture_check("unused", "unused"),
            sources=_FixtureSources(files=["sample.py"], classes={"sample.py": "python"}),
        )
        with shape.shared_shapes():
            dead, = shape.unreachable_statements(context)
            self.assertEqual((dead.path, dead.start_line), ("sample.py", 3))
            self.add_file("sample.py", "def lost(): return 2\n")
            self.assertEqual(list(shape.unused_definitions(context)), [])
        result, document = self.run_json("--only", "unused", env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        row, = report_rows(self.check_by_id(document, "unused"), "findings")
        self.assertEqual(report_text(row, "rule"), "unused/definition")

    def test_conditional_exit_and_generator_marker_are_live(self) -> None:
        self.add_file("sample.py", """\
def visit(items):
    if items:
        return
    print(items)
    return
    yield

visit([])
""")
        self.add_file("tests/test_sample.py", "visit([])\n")
        self.assertEqual(self.findings(), [])
        self.add_file("sample.py", self.read_file("sample.py").replace("    yield\n", "    yield 2\n"))
        result, document = self.run_json("--only", "unused", env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        rows = report_rows(self.check_by_id(document, "unused"), "findings")
        self.assertEqual([row["rule"] for row in rows], ["unused/unreachable"])

    def test_a_definition_only_tests_call_is_reported(self) -> None:
        self.add_file("sample.py", "def helper():\n    return 1\n")
        self.add_file("tests/test_sample.py", """\
from sample import helper

def test_helper():
    assert helper() == 1
""")
        findings = self.findings()
        self.assertEqual([report_text(row, "measurement", "name") for row in findings], ["helper"])
        self.assertEqual(report_rows(findings[0], "locations")[0]["path"], "sample.py")
        self.assertEqual(report_text(findings[0], "measurement", "test"), "tests/test_sample.py")

    def test_discovery_distinguishes_tests_from_production_by_runner_selection(self) -> None:
        self.add_file("sample.py", """\
def test_consumer_only():
    return 1

def production_consumer():
    return 2
""")
        self.add_file("cases/verify_callbacks.py", """\
import unittest

from sample import production_consumer, test_consumer_only


class BehaviorTests(unittest.TestCase):
    def test_callbacks(self):
        self.assertEqual(test_consumer_only(), 1)
        self.assertEqual(production_consumer(), 2)
""")
        self.add_file(
            "cases/test_runtime.py", "from sample import production_consumer\nproduction_consumer()\n",
        )
        findings = self.findings(discovery=True)
        self.assertEqual(
            [(report_text(row, "measurement", "name"), report_text(row, "measurement", "test"))
             for row in findings],
            [("test_consumer_only", "cases/verify_callbacks.py")],
        )

    def test_dispatch_registration_counts_as_a_use(self) -> None:
        self.add_file("sample.py", """\
import functools

@dispatcher.register
def decorated(value):
    return value

@dispatcher.register(str)
async def registered(value):
    return value

@functools.cache
def cached():
    return 1

@namespace.dispatcher.register
def other_registration():
    return 1
""")
        self.add_file("tests/test_sample.py", """\
decorated(1)
registered("value")
cached()
other_registration()
""")
        self.assertEqual(
            {report_text(row, "measurement", "name") for row in self.findings()},
            {"cached", "other_registration"},
        )

    def test_class_values_reach_methods_without_a_direct_method_call(self) -> None:
        self.add_file("sample.py", """\
class Plugin:
    def hook(self):
        return 1

class Constructed:
    def run(self):
        return 2

class Receiver:
    def execute(self):
        return 3

class SelfReferenced:
    def allocate(self):
        return [SelfReferenced]

class Registered:
    @classmethod
    def register(cls):
        callback_type = cls
        return callback_type

    def callback(self):
        return 4

plugins = [Plugin]
Constructed()
Receiver.unrelated
""")
        self.add_file("tests/test_sample.py", """\
Plugin().hook()
Constructed().run()
Receiver().execute()
SelfReferenced().allocate()
Registered().callback()
""")
        self.assertEqual(
            {report_text(row, "measurement", "name") for row in self.findings()},
            {
                "Constructed.run", "Receiver.execute", "SelfReferenced.allocate",
                "Registered.register", "Registered.callback",
            },
        )

    def test_external_bases_reach_methods_and_repository_bases_do_not(self) -> None:
        self.add_file(
            "fixtures/local.py", "class LocalBase:\n    def local_method(self):\n        return 1\n",
        )
        self.add_file("sample.py", """\
from unittest import TestLoader
from fixtures.local import LocalBase as Parent

class Loader(Parent, TestLoader):
    def load_by_convention(self):
        return []

class LocalChild(Parent[int]):
    def local_method(self):
        return 2
""")
        self.add_file(
            "tests/test_sample.py", "Loader().load_by_convention()\nLocalChild().local_method()\n",
        )
        self.assertEqual(
            {report_text(row, "measurement", "name") for row in self.findings()},
            {"LocalBase.local_method", "LocalChild.local_method"},
        )

    def test_module_string_does_not_reach_its_definitions(self) -> None:
        self.add_file("fixtures/plugin.py", "def entry():\n    return 3\n")
        self.add_file("main.py", 'plugins = ["--load fixtures.plugin --quiet", "plugin.py"]\n')
        self.add_file("tests/test_sample.py", "entry()\n")
        self.assertEqual([report_text(row, "measurement", "name") for row in self.findings()], ["entry"])

    def test_dynamic_attribute_reaches_only_the_imported_module(self) -> None:
        self.add_file("plugin.py", "def entry(): pass\ndef exit_hook(): pass\n")
        self.add_file("other.py", "def unused_here(): pass\n")
        self.add_file("main.py", """\
import importlib
plugin = importlib.import_module("plugin")
getattr(plugin, key)()
other = importlib.import_module("other")
""")
        self.add_file("tests/test_sample.py", "entry()\n")
        names = [report_text(row, "measurement", "name") for row in self.findings()]
        self.assertEqual(names, ["unused_here"])

    def test_literal_attribute_reaches_only_named_definition(self) -> None:
        self.add_file("plugin.py", "def entry(): pass\ndef stale(): pass\ndef hook(): pass\n")
        self.add_file("main.py", """\
from importlib import import_module
getattr(import_module("plugin"), "entry")()
callback = "plugin.hook"
""")
        self.add_file("tests/test_sample.py", "entry()\n")
        self.assertEqual([report_text(row, "measurement", "name") for row in self.findings()], ["stale"])

    def test_methods_reached_through_instance_arguments_are_not_reported(self) -> None:
        self.add_file("sample.py", """\
class Plugin:
    def hook(self):
        return 1

class OtherPlugin:
    def other_hook(self):
        return 2

def register(plugin):
    return plugin

plugin = Plugin()
register(plugin)
register(OtherPlugin())
""")
        self.add_file("tests/test_sample.py", """\
from sample import OtherPlugin, Plugin

def test_hooks():
    assert Plugin().hook() == 1
    assert OtherPlugin().other_hook() == 2
""")
        self.assertEqual(self.findings(), [])

    def test_production_strings_reference_names_across_languages(self) -> None:
        self.add_file("sample.py", """\
def py_helper():
    return 'py_helper'

command = '(elisp-helper)'
""")
        self.add_file("sample.el", """\
(defun elisp-helper () 1)
(setq command "run shell_helper now")
;; (setq command "comment_only")
""")
        self.add_file("sample.sh", """\
shell_helper() { return 0; }
comment_only() { return 0; }
test_string_only() { return 0; }
printf '%s' "run py_helper with $options"
""")
        self.add_file("tests/test_sample.py", "def test_sample():\n    py_helper()\n")
        self.add_file("tests/suite.el", "(ert-deftest example () (elisp-helper))\n")
        self.add_file("tests/test_sample.sh", """\
shell_helper
comment_only
test_string_only
printf '%s' 'test_string_only'
""")
        self.assertEqual(
            {report_text(row, "measurement", "name") for row in self.findings(native=True)},
            {"comment_only", "test_string_only"},
        )

    def test_a_test_only_chain_and_cycle_are_fully_reported(self) -> None:
        self.add_file("sample.py", """def chain_first():
    Managed().__enter__()
    return chain_second()

def chain_second():
    return 2

def cycle_first():
    return cycle_second()

def cycle_second():
    return cycle_first()

class Managed:
    def __enter__(self):
        return protocol_helper()

def protocol_helper():
    return 3
""")
        self.add_file("tests/test_sample.py", "chain_first()\ncycle_first()\n")
        self.assertEqual(
            {report_text(row, "measurement", "name") for row in self.findings()},
            {"chain_first", "chain_second", "cycle_first", "cycle_second"},
        )

    def test_an_elisp_test_only_chain_and_cycle_are_fully_reported(self) -> None:
        self.add_file("sample.sh", "untouched_helper() { return 0; }\n")
        self.add_file("sample.el", """(defun chain-first () (chain-second))
(defun chain-second () 2)
(defun cycle-first () (cycle-second))
(defun cycle-second () (cycle-first))
""")
        self.add_file("tests/suite.el", "(ert-deftest example () (chain-first) (cycle-first))\n")
        self.add_file("tests/test_sample.sh", "")
        self.assertEqual(
            {report_text(row, "measurement", "name") for row in self.findings(native=True)},
            {"chain-first", "chain-second", "cycle-first", "cycle-second", "untouched_helper"},
        )

    def test_a_shell_test_only_chain_and_cycle_are_fully_reported(self) -> None:
        self.add_file("sample.el", "(defun untouched-helper () 1)\n")
        self.add_file("sample.sh", """chain_first() { chain_second; }
chain_second() { return 2; }
cycle_first() { cycle_second; }
cycle_second() { cycle_first; }
""")
        self.add_file("tests/suite.el", "")
        self.add_file("tests/test_sample.sh", "chain_first\ncycle_first\n")
        self.assertEqual(
            {report_text(row, "measurement", "name") for row in self.findings(native=True)},
            {"chain_first", "chain_second", "cycle_first", "cycle_second", "untouched-helper"},
        )

    def test_elisp_and_shell_definitions_are_measured(self) -> None:
        self.add_file("sample.el", "(defun elisp-helper () 1)\n")
        self.add_file("sample.sh", "shell_helper() { return 0; }\n")
        self.add_file("tests/suite.el", "(ert-deftest example () (should (elisp-helper)))\n")
        self.add_file("tests/test_sample.sh", "shell_helper\n")
        self.assertEqual({
            report_text(row, "measurement", "name"): report_text(row, "measurement", "test")
            for row in self.findings(native=True)
        }, {"elisp-helper": "tests/suite.el", "shell_helper": "tests/test_sample.sh"})

    def test_dead_functions_that_only_call_each_other_are_reported_without_a_test(self) -> None:
        self.add_file("sample.py", """def first():
    return second()

def second():
    return first()
""")
        self.add_file("tests/test_sample.py", "")
        rows = self.findings()
        self.assertEqual(
            {report_text(row, "measurement", "name") for row in rows},
            {"first", "second"},
        )
        self.assertTrue(all("nothing uses it" in report_text(row, "subject") for row in rows))
        self.assertTrue(all(report_value(row, "measurement", "test") is None for row in rows))

    def test_two_definitions_of_one_name_are_each_a_finding(self) -> None:
        self.add_file("sample.py", (
            "try:\n    import fast\nexcept ImportError:\n    def lonely():\n        return 1\n"
            "else:\n    def lonely():\n        return fast\n"
        ))
        self.assertEqual(
            [
                (
                    report_text(row, "subject").partition(" (")[0],
                    report_rows(row, "locations")[0]["start_line"],
                )
                for row in self.findings()
            ],
            [("UNUSED sample.py:lonely@4", 4), ("UNUSED sample.py:lonely@7", 7)],
        )

    def test_a_dead_chain_reached_by_a_test_names_that_test(self) -> None:
        self.add_file("sample.py", """def first():
    return second()

def second():
    return 3

def lonely():
    return 4
""")
        self.add_file("tests/test_sample.py", "from sample import first\nfirst()\n")
        rows = self.findings()
        by_name = {report_text(row, "measurement", "name"): row for row in rows}
        self.assertEqual(set(by_name), {"first", "second", "lonely"})
        self.assertEqual(report_text(by_name["first"], "measurement", "test"), "tests/test_sample.py")
        self.assertEqual(report_text(by_name["second"], "measurement", "test"), "tests/test_sample.py")
        self.assertIn("only tests/test_sample.py reaches it", report_text(by_name["first"], "subject"))
        self.assertIn("only tests/test_sample.py reaches it", report_text(by_name["second"], "subject"))
        self.assertIsNone(report_value(by_name["lonely"], "measurement", "test"))
        self.assertIn("nothing uses it", report_text(by_name["lonely"], "subject"))
        for row in rows:
            self.assertIn(
                "delete the definition and the tests that exist only for it",
                report_text(row, "subject"),
            )

    def test_launched_programs_report_unused_definitions_and_keep_live_ones(self) -> None:
        self.add_file("sample.py", """from ast import NodeVisitor

class Visitor(NodeVisitor):
    def visit_Constant(self, node):
        return helper()

def helper():
    return 1

def launched():
    return 2

if __name__ == "__main__":
    launched()
""")
        self.add_file("script.py", """def main():
    return helper()
main()

def spare():
    return 3

def tested():
    return 4
""")
        self.add_file("tool.el", """\
(defun tool-run () 1)
(defun tool-tested () 2)
(defun tool-spare () 3)
""")
        self.add_file("tool.sh", """\
tool_run() { return 0; }
tool_tested() { return 0; }
tool_spare() { return 0; }
tool_run
""")
        self.add_file("Makefile", """run:
\tpython3 script.py
\t./tool.sh
\temacs -l tool.el -f tool-run
""")
        self.add_file("tests/test_sample.py", "from script import tested\ntested()\n")
        self.add_file("tests/suite.el", "(ert-deftest tool-tested-case () (tool-tested))\n")
        self.add_file("tests/test_sample.sh", "tool_tested\n")
        self.assertEqual(
            {
                (report_text(row, "measurement", "name"), report_value(row, "measurement", "test"))
                for row in self.findings(native=True)
            },
            {
                ("spare", None),
                ("tested", "tests/test_sample.py"),
                ("tool-spare", None),
                ("tool-tested", "tests/suite.el"),
                ("tool_spare", None),
                ("tool_tested", "tests/test_sample.sh"),
            },
        )

    def test_languages_share_the_unused_rule(self) -> None:
        for path, source, test_path in (
            ("sample.el", "(defun lonely-helper () 1)\n", "tests/suite.el"),
            ("sample.sh", "lonely_helper() { return 0; }\n", "tests/test_sample.sh"),
        ):
            with self.subTest(path=path):
                self.add_file(path, source)
                self.add_file(test_path, "")
        self.add_file("tests/suite.el", "(require 'ert)\n")
        rows = self.findings(native=True)
        self.assertEqual(
            {report_text(row, "measurement", "name") for row in rows},
            {"lonely-helper", "lonely_helper"},
        )
        self.assertTrue(all(report_text(row, "rule") == "unused/definition" for row in rows))


PROTOCOL_BASE = """\
from dataclasses import dataclass


@dataclass
class Names:
    value: str

    def label(self):
        return self.value


class Resource:
    def close(self):
        return None


Names("a").label()
Resource().close()
"""


class UnusedReaderTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        self.default_tool_env()
        self.write_config(BASE_CONFIG + '\n[checks.unused]\nadapter = "unused"\n')

    def findings(self) -> list[dict[str, object]]:
        result, document = self.run_json("--only", "unused")
        check = self.check_by_id(document, "unused")
        rows = report_rows(check, "findings")
        self.assertEqual(result.returncode, 1 if rows else 0, output(result))
        self.assertEqual(check["outcome"], "fail" if rows else "pass", output(result))
        return rows

    def names(self) -> set[str]:
        return {report_text(row, "measurement", "name") for row in self.findings()}

    def test_elisp_value_references_keep_definitions_alive(self) -> None:
        self.add_file("src/sample.el", """\
(defun refresh () (message "refresh")) (add-hook 'after-save-hook #'refresh)
(defun finish () (message "finish"))
(add-hook 'after-save-hook 'finish)
(defun sample-identity-p (value) (stringp value))
(pcase record (`(:identity ,(pred sample-identity-p)) t))
(defun sample-port-p (value) (integerp value))
(defconst sample-fields '(("Port" (sample-port-p "an optional integer"))))
(funcall (caadr (assoc "Port" sample-fields)) port)
(defun sample-project (directory) (cons 'transient directory))
(let ((project-find-functions '(sample-project)))
  (project-current))
(defun sample-server-project-p () (file-remote-p default-directory))
(define-key map [server] '(menu-item "Server Terminal" sample-server
                                     :visible (sample-server-project-p)))
""")
        self.add_file("tests/shape-suite.el", "")
        self.assertEqual(self.findings(), [])

    def test_self_and_comment_references_do_not_keep_definitions_alive(self) -> None:
        self.add_file("src/sample.el", """\
(defun sample-forgotten ()
  "Return sample-forgotten as a symbol."
  'sample-forgotten)
;; sample-forgotten
(defun forgotten () nil)
forgotten
""")
        self.add_file("src/sample.py", """\
def self_value():
    return self_value


def self_recursive():
    return self_recursive()
""")
        self.add_file("src/sample.sh", """\
shell_forgotten() { return 0; }
echo "$shell_forgotten"
""")
        self.add_file("tests/shape-suite.el", "")
        self.add_file("tests/shape-suite.sh", "")
        self.assertEqual(
            self.names(),
            {"sample-forgotten", "forgotten", "shell_forgotten", "self_value", "self_recursive"},
        )

    def test_shell_literal_words_keep_definitions_like_quoted_words(self) -> None:
        self.add_file("src/sample.sh", """\
quoted_arg() { :; }
bare_arg() { :; }
quoted_array() { :; }
array_item() { :; }
quoted_assign() { :; }
assigned_value() { :; }
trap_handler() { :; }
other_file() { :; }
self_named() { :; run_step self_named; }
self_array() { :; arr=(self_array); }
self_assign() { :; value=self_assign; }
test_named() { :; }
untouched() { :; }
run_step two "quoted_arg"
run_step one bare_arg
quoted_array_value=("quoted_array")
arr=(array_item)
quoted_assign_value="quoted_assign"
value=assigned_value
trap trap_handler EXIT
""")
        self.add_file("src/other.sh", "run_step bare_other other_file\n")
        self.add_file("tests/shape-suite.sh", "run_step test_named\n")
        self.add_file("tests/shape-suite.el", "")
        self.assertEqual(
            self.names(),
            {"self_named", "self_array", "self_assign", "test_named", "untouched"},
        )

    def test_only_whole_shell_words_in_value_positions_name_definitions(self) -> None:
        self.add_file("src/sample.sh", """\
item() { :; }
prefix() { :; }
slot() { :; }
output() { :; }
items[slot]=item
"$runner" prefix"$suffix" > output
""")
        self.assertEqual(self.names(), {"prefix", "slot", "output"})

    def test_elisp_string_reference_from_production_keeps_definition_alive(self) -> None:
        self.add_file("src/sample.el", "(defun sample-forgotten () 1)\n")
        self.add_file("tests/shape-suite.el", "")
        self.add_file("consumer.py", 'command = "(sample-forgotten)"\n')
        self.assertEqual(self.findings(), [])
        self.add_file("consumer.py", 'command = ""\n')
        self.assertEqual(self.names(), {"sample-forgotten"})

    def test_python_protocol_method_cases(self) -> None:
        cases = {
            "dataclass __post_init__": (
                "clean", PROTOCOL_BASE.replace(
                    "    def label(self):\n",
                    "    def __post_init__(self):\n        self.value.strip()\n\n    def label(self):\n",
                ),
            ),
            "class __enter__": (
                "clean", PROTOCOL_BASE.replace(
                    "    def close(self):\n",
                    "    def __enter__(self):\n        return self\n\n    def close(self):\n",
                ),
            ),
            "unused method": (
                "Resource._helper", PROTOCOL_BASE.replace(
                    "    def close(self):\n",
                    "    def _helper(self):\n        return self\n\n    def close(self):\n",
                ),
            ),
            "external base": (
                "clean", PROTOCOL_BASE + """
from ast import NodeVisitor

class Visitor(NodeVisitor):
    def visit_Constant(self, node):
        return node.value
""",
            ),
            "repository base override": (
                "SpecialResource.release", PROTOCOL_BASE + """
class SpecialResource(Resource):
    def release(self):
        return 1
""",
            ),
            "module-level __x__": (
                "__x__", PROTOCOL_BASE + "\n\ndef __x__():\n    return 1\n",
            ),
        }
        for case, (expected, source) in cases.items():
            with self.subTest(case=case):
                self.add_file("src/sample.py", source)
                self.assertEqual(
                    self.names(), set() if expected == "clean" else {expected},
                )

    def test_python_production_references_keep_definitions_alive(self) -> None:
        self.add_file("sample.py", """\
from functools import singledispatch


def ordered(items):
    return sorted(items, key=by_length)


def by_length(text):
    return len(text)


def _files(kind):
    return kind


TABLE = {"files": _files}


def dispatched():
    return 1


LITERAL_TABLE = {"run": globals()["dispatched"]}


@singledispatch
def render(value):
    return [value]


@render.register
def _render_int(value):
    return "int"


def entry(value):
    return render(value)


def thrown_out(kind):
    return kind


ordered([1])
entry(1)
""")
        self.add_file("driver.py", """\
def dispatch(handler):
    return getattr(handler, "handle")


def outer():
    return inner()


def inner():
    return 1


dispatch(None)
outer()
""")
        self.add_file("sample_classes.py", """\
class Handler:
    def handle(self):
        return 1
""")
        self.add_file("registry.py", """\
from dataclasses import dataclass
from typing import Callable
from sample import render


@dataclass
class Driver:
    callback: Callable[[int], int]


DRIVER = Driver(callback=render)
""")
        self.add_file("tests/test_sample.py", "")
        self.assertEqual(self.names(), {"thrown_out"})

    def test_a_direct_test_does_not_keep_a_dead_definition_alive(self) -> None:
        self.add_file("sample.py", "def lonely():\n    return 1\n")
        self.add_file("tests/test_sample.py", "from sample import lonely\nlonely()\n")
        rows = self.findings()
        self.assertEqual([report_text(row, "measurement", "name") for row in rows], ["lonely"])
        self.assertEqual(report_text(rows[0], "measurement", "test"), "tests/test_sample.py")
