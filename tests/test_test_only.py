"""Exercise the elimination check through the shared language readers."""
from __future__ import annotations

from dataclasses import replace
from unittest import mock

from support import (
    FixtureCase, _FixtureSources, fixture_check, fixture_config, fixture_context,
    output, report_rows, report_text,
)

from quality_gate import python_tests
from quality_gate.adapter_core import SelectedRun
from quality_gate.policy import ClassDef

__all__ = ()


class TestOnlyTests(FixtureCase):
    def findings(self, *, native: bool = False, discovery: bool = False) -> list[dict[str, object]]:
        config = self.read_file("quality-gate.toml")
        config = config.replace('checks = ["smoke"]', 'checks = ["smoke", "test-only"]')
        config = config.replace('pattern = "*.py"', 'pattern = "[!t]*.py"') + """
[checks.test-only]
adapter = "test_only"
enforcement = "advisory"

[classes.suite]
code = true
test = true
description = "Test runner inputs"
checks = ["suite"]

[[rule]]
pattern = "tests/*"
class = "suite"
reason = "Explicit fixture suite class"

[checks.suite]
adapter = "tests"
enforcement = "enforced"

[checks.suite.python]
run = ["{python}", "-m", "unittest"]
tests_pattern = '^Ran ([0-9]+) tests? in'
"""
        self.add_file("tests/suite_setup.py", "")
        if discovery:
            config = config.replace(
                '"-m", "unittest"]',
                '"-m", "unittest", "discover", "--start-directory", "cases", "--pattern", "verify*.py"]',
            ).replace('pattern = "[!t]*.py"', 'pattern = "[!tc]*.py"') + """
[[rule]]
pattern = "cases/verify*.py"
class = "suite"
reason = "Discovered suite files"

[[rule]]
pattern = "cases/test_*.py"
class = "python"
reason = "Production helper beside the discovered suite"
"""
        if native:
            config = config.replace('pattern = "tests/*"', 'pattern = "tests/*.py"')
            config += """
[checks.ert]
adapter = "tests"
enforcement = "enforced"

[checks.ert.lisp]
suite = "suite.el"

[[rule]]
pattern = "sample.el"
class = "python"
reason = "Elisp fixture"

[[rule]]
pattern = "suite.el"
class = "suite"
reason = "The declared ERT suite is a test"

[[rule]]
pattern = "sample.sh"
class = "python"
reason = "Shell fixture"

[[rule]]
pattern = "tests/*.sh"
class = "suite"
reason = "Shell suite companion selected by class"
"""
        self.write_config(config)
        result, document = self.run_json("--only", "test-only", env=self.default_tool_env())
        self.assertEqual(result.returncode, 0, output(result))
        check = self.check_by_id(document, "test-only")
        self.assertEqual(check["execution"], "completed", output(result))
        return report_rows(check, "findings")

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

    def test_affected_runner_uses_the_same_declared_test_files(self) -> None:
        test_path = "tests/verify_sample.py"
        source_path = "sample.py"
        self.add_file(test_path, "")
        inventory = [test_path, source_path]
        spec = python_tests.parse_spec(
            {
                "run": ["{python}", "-m", "unittest", "discover", "-s", "tests"],
                "tests_pattern": "^Ran ([0-9]+) tests? in",
            },
            self.repo / "quality-gate.toml", "checks.suite",
        )
        check = fixture_check("suite", "tests", spec)
        config = replace(fixture_config(self.repo), classes={
            "suite": ClassDef("suite", "Suite inputs", ("suite",), code=True, test=True),
            "python": ClassDef("python", "Production measured by the suite", ("suite",), code=True),
        })
        context = fixture_context(
            root=self.repo, check=check, config=config,
            sources=_FixtureSources(files=inventory, inventory_files=inventory,
                                    classes={test_path: "suite", source_path: "python"}),
        )
        with mock.patch.object(python_tests, "run_python_tests") as run:
            outcome = python_tests.run_selection(context, frozenset(inventory))
            self.assertIsInstance(outcome, SelectedRun)
            assert isinstance(outcome, SelectedRun)
            self.assertEqual(outcome.files, [test_path])
            run.assert_called_once_with(context, selection=("--files", test_path))

        empty = python_tests.run_selection(context, frozenset({source_path}))
        self.assertIsInstance(empty, SelectedRun)
        assert isinstance(empty, SelectedRun)
        self.assertEqual(empty.files, [])

        for command, reason in (
            (("custom-runner",), "expected unittest"),
            (("{python}", "-m", "doctest"), "(doctest) cannot select files"),
            (("{python}", "-m", "unittest"), "is not discovery with -s"),
        ):
            with self.subTest(command=command):
                variant = replace(context, check=replace(check, spec=replace(spec, run=command)))
                diagnostic = python_tests.run_selection(variant, frozenset(inventory))
                self.assertIsInstance(diagnostic, str)
                assert isinstance(diagnostic, str)
                self.assertIn(reason, diagnostic)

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
            {"Constructed.run", "Receiver.execute", "SelfReferenced.allocate"},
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

    def test_module_string_reaches_its_definitions(self) -> None:
        self.add_file("fixtures/plugin.py", "def entry():\n    return 3\n")
        self.add_file("main.py", 'plugins = ["--load fixtures.plugin --quiet"]\n')
        self.add_file("tests/test_sample.py", "entry()\n")
        self.assertEqual(self.findings(), [])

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
        self.add_file("suite.el", "(ert-deftest example () (elisp-helper))\n")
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
        self.add_file("suite.el", "(ert-deftest example () (chain-first) (cycle-first))\n")
        self.add_file("tests/test_sample.sh", "")
        self.assertEqual(
            {report_text(row, "measurement", "name") for row in self.findings(native=True)},
            {"chain-first", "chain-second", "cycle-first", "cycle-second"},
        )

    def test_a_shell_test_only_chain_and_cycle_are_fully_reported(self) -> None:
        self.add_file("sample.el", "(defun untouched-helper () 1)\n")
        self.add_file("sample.sh", """chain_first() { chain_second; }
chain_second() { return 2; }
cycle_first() { cycle_second; }
cycle_second() { cycle_first; }
""")
        self.add_file("suite.el", "")
        self.add_file("tests/test_sample.sh", "chain_first\ncycle_first\n")
        self.assertEqual(
            {report_text(row, "measurement", "name") for row in self.findings(native=True)},
            {"chain_first", "chain_second", "cycle_first", "cycle_second"},
        )

    def test_elisp_and_shell_definitions_are_measured(self) -> None:
        self.add_file("sample.el", "(defun elisp-helper () 1)\n")
        self.add_file("sample.sh", "shell_helper() { return 0; }\n")
        self.add_file("suite.el", "(ert-deftest example () (should (elisp-helper)))\n")
        self.add_file("tests/test_sample.sh", "shell_helper\n")
        self.assertEqual({
            report_text(row, "measurement", "name"): report_text(row, "measurement", "test")
            for row in self.findings(native=True)
        }, {"elisp-helper": "suite.el", "shell_helper": "tests/test_sample.sh"})
