"""Tests for the shape adapter on Python: its five rules, keys, scope and messages.

COMPLEX_BASE has complexity seven from a for, three ifs, an elif and
a while. CPF_FRAGMENT splits it into a complexity-three function and
a helper. QF12_TEST describes the same split with direct tests for
every helper. SINGLE_USE_METHOD_CALLER gives a new method and static
method one caller each in another module and no direct tests.

The PTW fixtures distinguish an untested render_json with one call and
one call site from bodies where no parameter can be forwarded, a call
is only one of two statements, the callee is the wrapper's own
parameter, or only one of two parameters is forwarded. SHIPPED_WRAPPER
adds an untested single-use pass-through wrapper. SHIPPED_FILES covers
every shipped inventory rule.

The LTC fixtures cover alpha-renamed duplicates below 50 tokens,
reverse alphabetical source order, a reported false positive with
30 shared tokens at similarity 0.938, 18 shared tokens at full
similarity below the minimum, 62 shared tokens above the cap covered
by the clone check, and a nested function that duplicates its
enclosing function. TABLE_BASE moves the decisions into one data table.
DECISION_AND_ADAPTER directly tests the decision function and its
thin adapter.

For UNCALLED, DISPATCH_BASE routes three decisions through subscripts
with no named call sites. KEY_BASE passes a function as a keyword
value, TABLE_REGISTERED registers one in a descriptor table, and
DEAD_FUNCTION gives a function with no references. SINGLEDISPATCH_BASE
registers a handler by decorator, GETATTR_BASE names a method only in
an attribute string, and CALLED_BASE includes one direct call and an
edited existing function. Editing an existing function does not make
it an addition.

Each mutant deletes one guard and names both the original fragment
and its replacement. A missing target string proves nothing, so each
mutation test runs the gate against a real fixture twice.
"""
from __future__ import annotations

import ast
import inspect
import io
import subprocess
import tokenize
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from support import (
    BASE_CONFIG,
    GATE,
    FixtureCase,
    _add_check_to_class,
    _FixtureSources,
    assert_base_measurement,
    fixture_check,
    fixture_config,
    fixture_context,
    output,
    report_array,
    report_rows,
    report_text,
    report_value,
    shape_function,
    syntax_node,
)

from quality_gate import files, languages, policy, python_lang, python_syntax, shape
from quality_gate.adapter_core import AdapterContext
from quality_gate.adapters import language_drivers, load_config
from quality_gate.files import _SHEBANG_LIMIT, DiffBase, SourceLanguage
from quality_gate.languages import (
    CallSite,
    FileIndex,
    FunctionShape,
    ShapeSources,
)
from quality_gate.python_lang import (
    _PythonFunction,
    _arguments,
    _body_value,
    _forwarded,
    _inside_test,
    _normalised_tokens,
    _own_names,
    _references,
    _test_functions,
    _token_text,
    _wrapper,
    _wrapper_call,
)
from quality_gate.ratchet import Finding
from quality_gate.shape import (
    Diff,
    _added_functions,
    _added_lines,
    _after_path,
    _base_complexities,
    _chain_edges,
    _clone_finding,
    _clone_pairs,
    _cpf_findings,
    _cpf_targets,
    _crap_limit,
    _findings,
    _hunks,
    _longest_common_run,
    _ltc_findings,
    _ptw_findings,
    _scc_findings,
    _shape_inputs,
    _ShapeIndexes,
    _ShapeInput,
    _ShapeSpec,
    _tree_selection,
    _uncalled_findings,
    _uses,
    diff_lines,
    scoped_paths,
    touched,
)

__all__ = ()


SHAPE_TABLE = (
    "\n[checks.shape]\n"
    'adapter = "shape"\n'
    'scope = "changed"\n'
    'base = "HEAD^"\n'
    'crap_check = "crap"\n'
)

TEST_CHECK = (
    "\n[checks.tests]\n"
    'adapter = "tests"\n'
    "[checks.tests.python]\n"
    'run = ["{python}", "-m", "unittest", "discover", "-s", "tests"]\n'
    'tests_pattern = "^Ran ([0-9]+) tests? in"\n'
)

CRAP_CHECK = (
    "\n[checks.crap]\n"
    'adapter = "crap"\npython = {}\n'
    'requires = "tests"\n'
    "threshold = 6\n"
    'reasons.threshold = "exercise CRAP at the standard threshold"\n'
)


def shape_config(*, extra: str = "", table: str = SHAPE_TABLE) -> str:
    text = BASE_CONFIG + TEST_CHECK + CRAP_CHECK + table + extra
    return _add_check_to_class(text, "python", "shape")


TEST_CLASS = (
    "\n[classes.test]\ncode = true\ntest = true\n"
    'description = "Python tests"\n'
    '\n[[rule]]\npattern = "tests/*.py"\nclass = "test"\nreason = "Python tests"\n'
)


def tested_shape_config(*, extra: str = "") -> str:
    """shape_config with tests/*.py classified as test files; the config needs a tests/ file to match."""
    return shape_config(extra=extra).replace('pattern = "*.py"', 'pattern = "[!t]*.py"') + TEST_CLASS


COMPLEX_BASE = """\
def process(items, flag):
    total = 0
    for item in items:
        if flag:
            if item > 0:
                total += item
            elif item < 0:
                total -= item
            else:
                total += 1
        else:
            if item:
                total += 2
            while total > 100:
                total -= 10
    return total
"""

CPF_FRAGMENT = """\
def process(items, flag):
    total = 0
    if not items:
        return total
    for item in items:
        total += _step(item, flag)
    return total


def _step(item, flag):
    ready = item or item or item or item
    if flag:
        return _signed(item)
    return 2 if item else 0


def _signed(item):
    if item > 0:
        return item
    if item < 0:
        return -item
    return 1
"""

QF12_TEST = """\
import sys
import unittest

sys.path.insert(0, ".")

from pkg.app import _signed, _step


class SplitTests(unittest.TestCase):
    def test_step(self):
        self.assertEqual(_step(1, False), 2)

    def test_signed(self):
        self.assertEqual(_signed(-2), -2)
"""

PTW_BASE = """\
import json


def main(data):
    text = json.dumps(data)
    return text
"""

PTW_WRAPPED = """\
import json


def main(data):
    ready = data or data or data or data or data or data or data
    return render_json(data)

def render_json(data):
    return json.dumps(data, indent=2, sort_keys=True)
"""

PTW_ZERO_PARAMETER = """\
import json


def main():
    ready = 1 or 1 or 1 or 1 or 1 or 1 or 1
    return render_json()


def render_json():
    return json.dumps("value", indent=2, sort_keys=True)


main()
"""

PTW_TEST = """\
import sys
import unittest

sys.path.insert(0, ".")

from pkg.app import render_json


class WrapperTests(unittest.TestCase):
    def test_json(self):
        self.assertEqual(render_json({"a": 1}), '{\\\\n  "a": 1\\\\n}')
"""

PTW_MORE_THAN_ONE_STATEMENT = """\
import json


def main(data):
    ready = data or data or data or data or data or data or data
    return render_json(data)


def render_json(data):
    log(data)
    return json.dumps(data, indent=2, sort_keys=True)
"""

PTW_PARAMETER_CALLEE = """\
def invoke(render):
    return render(render)


invoke(str)
"""

PTW_UNFORWARDED = """\
import json


def main(data, flag):
    ready = data or data or data or data or data or data or data
    return render_json(data, flag)


def render_json(data, flag):
    return json.dumps(data, indent=2)
"""

LTC_DUPLICATE = """\
def chip_class(lane: dict) -> str:
    window = "chip--peak" if lane.get("window") == "peak" else "chip--off"
    fill = "chip--working" if lane.get("working") else "chip--idle"
    return f"chip {window} {fill}"


def lane_class(lane: dict) -> str:
    window = "lane--peak" if lane.get("window") == "peak" else "lane--off"
    fill = " lane--working" if lane.get("working") else " lane--idle"
    return f"lane {window}{fill}"


chip_class({})
lane_class({})
"""

LTC_REVERSED = """\
def lane_class(lane: dict) -> str:
    window = "lane--peak" if lane.get("window") == "peak" else "lane--off"
    fill = "lane--working" if lane.get("working") else "lane--idle"
    return f"lane {window}{fill}"


def chip_class(lane: dict) -> str:
    window = "chip--peak" if lane.get("window") == "peak" else "chip--off"
    fill = "chip--working" if lane.get("working") else "chip--idle"
    return f"chip {window} {fill}"


lane_class({})
chip_class({})
"""

LTC_NEAR_MISS = """\
def _codex_payload(record):
    if not isinstance(record, dict):
        return None
    payload = record.get("payload")
    if not isinstance(payload, dict):
        return None
    return payload


def _top_usage(record):
    if not isinstance(record, dict):
        return None
    payload = record.get("payload")
    if not isinstance(payload, dict):
        return None
    for key in record:
        if key.startswith("usage"):
            return record[key]
    return None


_codex_payload({})
_top_usage({})
"""

LTC_BELOW_MINIMUM = """\
def first_label(lane):
    window = "peak" if lane else "off"
    fill = "working" if lane else "idle"
    return window + fill


def second_label(lane):
    window = "peak" if lane else "off"
    fill = "working" if lane else "idle"
    return window + fill


first_label({})
second_label({})
"""

LTC_ABOVE_CAP = """\
def _first_class(record):
    window = record.get("window")
    fill = record.get("fill")
    if window == "peak":
        window = "chip--peak"
    elif window == "off":
        window = "chip--off"
    else:
        window = "chip--idle"
    if fill == "working":
        fill = "chip--working"
    elif fill == "idle":
        fill = "chip--idle"
    else:
        fill = "chip--off"
    return window + fill


def _second_class(record):
    window = record.get("window")
    fill = record.get("fill")
    if window == "peak":
        window = "lane--peak"
    elif window == "off":
        window = "lane--off"
    else:
        window = "lane--idle"
    if fill == "working":
        fill = "lane--working"
    elif fill == "idle":
        fill = "lane--idle"
    else:
        fill = "lane--off"
    return window + fill


_first_class({})
_second_class({})
"""

LTC_ANCESTOR = """\
def outer(lane):
    def inner(lane):
        window = "chip--peak" if lane.get("window") == "peak" else "chip--off"
        fill = "chip--working" if lane.get("working") else "chip--idle"
        return f"chip {window} {fill}"
    ready = lane or lane or lane
    return inner(lane)


outer({})
"""

TABLE_BASE = """\
def label(kind):
    if kind == "a":
        return "alpha"
    if kind == "b":
        return "beta"
    if kind == "c":
        return "gamma"
    if kind == "d":
        return "delta"
    if kind == "e":
        return "epsilon"
    if kind == "f":
        return "zeta"
    return "unknown"
"""

TABLE_REFACTOR = """\
LABELS = {
    "a": "alpha",
    "b": "beta",
    "c": "gamma",
    "d": "delta",
    "e": "epsilon",
    "f": "zeta",
}


def label(kind):
    return LABELS.get(kind, "unknown")
"""

DECISION_AND_ADAPTER = """\
def decide(kind):
    if kind == "a":
        return 1
    if kind == "b":
        return 2
    if kind == "c":
        return 3
    if kind == "d":
        return 4
    if kind == "e":
        return 5
    if kind == "f":
        return 6
    return 0


def parse(text):
    return decide(text)
"""

DECISION_TEST = """\
import sys
import unittest

sys.path.insert(0, ".")

from pkg.app import decide, parse


class DecisionTests(unittest.TestCase):
    def test_decide(self):
        self.assertEqual(decide("a"), 1)

    def test_parse(self):
        self.assertEqual(parse("a"), 1)
"""


DISPATCH_BASE = """\
def run(kind):
    return kind
"""

DISPATCH_TABLE = """\
def run(kind):
    return TABLE[kind](kind)


def _run_files(kind):
    return ["files", kind]


def _run_tool(kind):
    return ["tool", kind]


def _run_check(kind):
    return ["check", kind]


TABLE = {"files": _run_files, "tool": _run_tool, "check": _run_check}
"""

DISPATCH_TEST = """\
import sys
import unittest

sys.path.insert(0, ".")

from pkg.app import _run_check, _run_files, _run_tool


class DispatchTests(unittest.TestCase):
    def test_each_entry_is_a_callable(self):
        self.assertEqual(
            [_run_files, _run_tool, _run_check],
            [_run_files, _run_tool, _run_check],
        )
"""

KEY_BASE = """\
def ordered(items):
    return sorted(items)
"""

KEY_PASSED = """\
def ordered(items):
    return sorted(items, key=by_length)


def by_length(text):
    return len(text)
"""

KEY_TEST = """\
import sys
import unittest

sys.path.insert(0, ".")

from pkg.app import by_length


class KeyTests(unittest.TestCase):
    def test_the_key_exists(self):
        self.assertIs(by_length, by_length)
"""

TABLE_REGISTERED = """\
def _files(kind):
    return kind


TABLE = {"files": _files}
"""

DEAD_FUNCTION = """\
def lonely(value):
    return 1 if value else 0
"""

DEAD_TEST = """\
import sys
import unittest

sys.path.insert(0, ".")

from pkg.app import lonely


class DeadTests(unittest.TestCase):
    def test_the_dead_function_exists(self):
        self.assertIs(lonely, lonely)
"""

SINGLEDISPATCH_BASE = """\
def entry(value):
    return render(value)
"""

SINGLEDISPATCH = """\
from functools import singledispatch


@singledispatch
def render(value):
    return [value]


@render.register
def _render_int(value):
    return "int"
"""

SINGLEDISPATCH_RENDER_TEST = """\
import sys
import unittest

sys.path.insert(0, ".")

from pkg.app import render


class RenderTests(unittest.TestCase):
    def test_the_renderer_exists(self):
        self.assertIs(render, render)
"""

SINGLEDISPATCH_TEST = """\
import sys
import unittest

sys.path.insert(0, ".")

from pkg.app import _render_int, render


class HandlerTests(unittest.TestCase):
    def test_the_handler_exists(self):
        self.assertIs(_render_int, _render_int)
        self.assertIs(render, render)
"""

GETATTR_BASE = """\
def dispatch(handler):
    return getattr(handler, "handle")
"""

GETATTR_ONLY = """\
class Handler:
    def handle(self):
        return 1
"""

GETATTR_TEST = """\
import sys
import unittest

sys.path.insert(0, ".")

from pkg.app import Handler


class HandlerTests(unittest.TestCase):
    def test_the_handler_exists(self):
        self.assertIs(Handler.handle, Handler.handle)
"""

SINGLE_USE_METHOD_CALLER = """\
from pkg.app import Registry


def use(value):
    registry = Registry()
    return registry.required(value) + Registry.dependency(value)
"""

SINGLE_USE_METHODS = """\
class Registry:
    def required(self, value):
        return value + 1

    @staticmethod
    def dependency(value):
        return value * 2
"""

SINGLE_USE_METHOD_TEST = """\
import sys
import unittest

sys.path.insert(0, ".")

from pkg.app import Registry


class RegistryTests(unittest.TestCase):
    def test_the_methods_exist(self):
        self.assertIs(Registry.required, Registry.required)
        self.assertIs(Registry.dependency, Registry.dependency)
"""

CALLED_BASE = """\
def entry(value):
    return value
"""

CALLED_BY_NAME = """\
def entry(value):
    ready = value or value or value or value or value or value or value
    return helper(value)


def helper(value):
    return value + 1
"""

EDITED_BASE = """\
def edited(value):
    return value
"""

EDITED = """\
def edited(value):
    if value:
        return value + 1
    return value
"""


def chain_module(links: int) -> str:
    """A dispatcher plus LINKS single-caller functions, each with real work."""
    lines = ["def run(value):", "    first = value + 1", "    return _chain_1(first)", ""]
    for index in range(1, links + 1):
        lines.extend([
            "",
            f"def _chain_{index}(value):",
            "    ready = value or value or value or value or value or value or value",
            "    total = value * 2",
            (
                f"    return _chain_{index + 1}(total)"
                if index < links else "    return total"
            ),
        ])
    lines.extend(["", "run(1)"])
    return "\n".join(lines) + "\n"


class ShapeCase(FixtureCase):
    """A fixture repository whose last commit is the change under test."""

    def setUp(self) -> None:
        super().setUp()
        self.write_config(tested_shape_config())
        self.add_file("tests/test_placeholder.py", "")

    def base_commit(self, files: dict[str, str] | None = None) -> None:
        for relative, content in (files or {}).items():
            self.add_file(relative, content)
        self.commit_all("base")

    def commit(self, files: dict[str, str]) -> None:
        for relative, content in files.items():
            self.add_file(relative, content)
        self.commit_all("change")

    def names_test(self, *names: str) -> str:
        """A test module that directly names each given function."""
        checks = "\n".join(
            f"        self.assertIs({name}, {name})" for name in names
        )
        return (
            "import sys\nimport unittest\n\nsys.path.insert(0, \".\")\n\n"
            f"from pkg.app import {', '.join(names)}\n\n\n"
            "class NamingTests(unittest.TestCase):\n"
            "    def test_each_name(self):\n"
            f"{checks}\n"
        )

    def run_shape(
        self, *args: str
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object], dict[str, object]]:
        result, document = self.run_json("--only", "shape", *args)
        return result, document, self.check_by_id(document, "shape")

    def policy_base(self, revision: str = "HEAD^") -> dict[str, str]:
        """The measurement of the base the policy's revision resolves to."""
        return {
            "commit": self.git("rev-parse", revision).stdout.strip(),
            "source": "base",
        }

    def rejected(self) -> dict[str, object]:
        """Run the check and return the single finding it must report."""
        result, document, check = self.run_shape()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "rejected")
        self.assertEqual(len(report_array(check, "findings")), 1, check["findings"])
        findings: object = check["findings"]
        assert isinstance(findings, list) and isinstance(findings[0], dict)
        return findings[0]

    def accepted(self) -> dict[str, object]:
        result, _document, check = self.run_shape()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(check["outcome"], "pass")
        self.assertEqual(check["findings"], [])
        return check

    def errored(
        self, *args: str
    ) -> tuple[dict[str, object], dict[str, object]]:
        result, document, check = self.run_shape(*args)
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(document["decision"], "error")
        self.assertEqual(check["outcome"], "error")
        return document, check


class RuleTests(ShapeCase):
    def test_a_crap_payoff_fragmentation_fails(self) -> None:
        self.base_commit({"pkg/app.py": COMPLEX_BASE})
        self.commit({"pkg/app.py": CPF_FRAGMENT})
        finding = self.rejected()
        self.assertIn("CPF pkg/app.py:process CC 7 -> 3", report_text(finding, "subject"))
        self.assertIn("helper pkg/app.py:_step (1 call site, no direct test", report_text(finding, "subject"))
        self.assertIn("limit 6 CC", report_text(finding, "subject"))
        self.assertEqual(report_value(finding, "measurement", "rule"), "CPF")
        self.assertEqual(report_value(finding, "measurement", "cc_before"), 7)
        self.assertEqual(report_value(finding, "measurement", "cc_after"), 3)
        self.assertEqual(report_value(finding, "measurement", "limit"), 6)
        self.assertEqual(finding["location"], "pkg/app.py:1-7")

    def test_cpf_counts_a_callback_passed_as_a_value(self) -> None:
        self.base_commit({"pkg/app.py": COMPLEX_BASE})
        self.commit({
            "pkg/app.py": CPF_FRAGMENT + "\ncallbacks = []\ncallbacks.append(_step)\n",
        })
        self.accepted()

    def test_the_qf12_split_with_tested_helpers_passes(self) -> None:
        self.base_commit({"pkg/app.py": COMPLEX_BASE})
        self.commit({"pkg/app.py": CPF_FRAGMENT, "tests/test_app.py": QF12_TEST})
        check = self.accepted()
        self.assertEqual(report_value(check, "measurement", "added"), 2)

    def test_a_pass_through_wrapper_with_one_untested_call_site_fails(self) -> None:
        self.base_commit({"pkg/app.py": PTW_BASE})
        self.commit({
            "pkg/app.py": PTW_WRAPPED,
            "tests/test_app.py": self.names_test("main"),
        })
        finding = self.rejected()
        subject = finding["subject"]
        self.assertTrue(
            report_text(subject).startswith("PTW-SU pkg/app.py:render_json -> json.dumps"), subject
        )
        self.assertIn("forwards data, 2 constants, 1 call site, no direct test", report_text(subject))
        self.assertIn("limit 1 call site with no direct test", report_text(subject))
        self.assertEqual(report_value(finding, "measurement", "forwarded"), ["data"])
        self.assertEqual(report_value(finding, "measurement", "constants"), 2)
        self.assertEqual(finding["location"], "pkg/app.py:8-9")

    def test_a_wrapper_also_passed_as_a_value_is_not_single_use(self) -> None:
        self.base_commit({"pkg/app.py": PTW_BASE})
        self.commit({
            "pkg/app.py": PTW_WRAPPED + '\nRENDERERS = {"json": render_json}\n',
            "tests/test_app.py": self.names_test("main"),
        })
        check = self.accepted()
        self.assertEqual(report_value(check, "measurement", "added"), 1)

    def test_a_wrapper_whose_body_is_more_than_one_statement_passes(self) -> None:
        self.base_commit({"pkg/app.py": PTW_BASE})
        self.commit({"pkg/app.py": PTW_MORE_THAN_ONE_STATEMENT})
        check = self.accepted()
        self.assertEqual(report_value(check, "measurement", "added"), 1)

    def test_a_wrapper_whose_callee_is_its_own_parameter_passes(self) -> None:
        self.base_commit({"pkg/app.py": PTW_BASE})
        self.commit({"pkg/app.py": PTW_PARAMETER_CALLEE})
        self.accepted()

    def test_a_wrapper_that_does_not_forward_every_parameter_passes(self) -> None:
        self.base_commit({"pkg/app.py": PTW_BASE})
        self.commit({
            "pkg/app.py": PTW_UNFORWARDED,
            "tests/test_app.py": self.names_test("main"),
        })
        self.accepted()

    def test_a_zero_parameter_function_is_not_a_pass_through_wrapper(self) -> None:
        self.base_commit({"pkg/app.py": PTW_BASE})
        self.commit({"pkg/app.py": PTW_ZERO_PARAMETER})
        self.accepted()

    def test_a_wrapper_with_a_direct_test_passes(self) -> None:
        self.base_commit({"pkg/app.py": PTW_BASE})
        self.commit({"pkg/app.py": PTW_WRAPPED, "tests/test_app.py": PTW_TEST})
        self.accepted()

    def test_a_wrapper_with_a_second_caller_passes(self) -> None:
        self.base_commit({"pkg/app.py": PTW_BASE})
        self.commit({
            "pkg/app.py": PTW_WRAPPED + (
                "\n\ndef other(data):\n    return render_json(data)\n"
            ),
            "tests/test_app.py": self.names_test("other"),
        })
        self.accepted()

    def test_a_chain_deeper_than_the_limit_fails(self) -> None:
        self.base_commit({"pkg/chain.py": "VALUE = 0\n"})
        self.commit({"pkg/chain.py": chain_module(6)})
        finding = self.rejected()
        subject = finding["subject"]
        self.assertTrue(report_text(subject).startswith("SCC chain depth 7: "), subject)
        self.assertIn("pkg/chain.py:run -> pkg/chain.py:_chain_1", report_text(subject))
        self.assertIn("pkg/chain.py:_chain_6", report_text(subject))
        self.assertIn("limit 6; expected at most 6 consecutive single-caller", report_text(subject))
        self.assertEqual(report_value(finding, "measurement", "chain_depth"), 7)
        self.assertEqual(report_value(finding, "measurement", "limit"), 6)
        self.assertEqual(len(report_array(finding, "locations")), 7)

    def test_a_value_reference_breaks_a_single_caller_chain(self) -> None:
        self.base_commit({"pkg/chain.py": "VALUE = 0\n"})
        self.commit({"pkg/chain.py": chain_module(6) + "\nSTEP = _chain_1\n"})
        check = self.accepted()
        self.assertEqual(report_value(check, "measurement", "added"), 7)

    def test_a_chain_at_the_limit_passes(self) -> None:
        self.base_commit({"pkg/chain.py": "VALUE = 0\n"})
        self.commit({"pkg/chain.py": chain_module(5)})
        check = self.accepted()
        self.assertEqual(report_value(check, "measurement", "added"), 6)

    def test_a_shattered_duplicate_fails(self) -> None:
        self.base_commit({"pkg/app.py": "VALUE = 0\n"})
        self.commit({"pkg/app.py": LTC_DUPLICATE})
        finding = self.rejected()
        self.assertIn(
            "LTC pkg/app.py:chip_class <-> pkg/app.py:lane_class", report_text(finding, "subject")
        )
        self.assertIn("34 normalised tokens, similarity 1.00", report_text(finding, "subject"))
        self.assertIn("limit 30-49 tokens at similarity 0.95", report_text(finding, "subject"))
        self.assertEqual(report_value(finding, "measurement", "longest"), 34)
        self.assertEqual(report_value(finding, "measurement", "ratio"), 1.0)
        self.assertEqual(len(report_array(finding, "locations")), 2)

    def test_a_clone_pair_is_reported_in_source_order(self) -> None:
        self.base_commit({"pkg/app.py": "VALUE = 0\n"})
        self.commit({"pkg/app.py": LTC_REVERSED})
        finding = self.rejected()
        self.assertIn(
            "LTC pkg/app.py:lane_class <-> pkg/app.py:chip_class",
            report_text(finding, "subject"),
        )
        self.assertEqual(report_value(finding, "measurement", "first"), "pkg/app.py:lane_class")
        self.assertEqual(report_value(finding, "measurement", "second"), "pkg/app.py:chip_class")

    def test_a_near_duplicate_at_lower_similarity_passes(self) -> None:
        self.base_commit({"pkg/app.py": "VALUE = 0\n"})
        self.commit({"pkg/app.py": LTC_NEAR_MISS})
        check = self.accepted()
        self.assertEqual(report_value(check, "measurement", "added"), 2)

    def test_a_duplicate_below_the_token_minimum_passes(self) -> None:
        self.base_commit({"pkg/app.py": "VALUE = 0\n"})
        self.commit({"pkg/app.py": LTC_BELOW_MINIMUM})
        check = self.accepted()
        self.assertEqual(report_value(check, "measurement", "added"), 2)

    def test_a_duplicate_above_the_token_cap_passes(self) -> None:
        self.base_commit({"pkg/app.py": "VALUE = 0\n"})
        self.commit({"pkg/app.py": LTC_ABOVE_CAP})
        check = self.accepted()
        self.assertEqual(report_value(check, "measurement", "added"), 2)

    def test_a_duplicate_of_its_own_ancestor_passes(self) -> None:
        self.base_commit({"pkg/app.py": "VALUE = 0\n"})
        self.commit({"pkg/app.py": LTC_ANCESTOR})
        check = self.accepted()
        self.assertEqual(report_value(check, "measurement", "added"), 2)

    def test_a_table_driven_refactor_passes(self) -> None:
        self.base_commit({"pkg/app.py": TABLE_BASE})
        self.commit({"pkg/app.py": TABLE_REFACTOR})
        self.accepted()

    def test_a_tested_decision_function_and_tested_adapter_pass(self) -> None:
        self.base_commit()
        self.commit({
            "pkg/app.py": DECISION_AND_ADAPTER,
            "tests/test_app.py": DECISION_TEST,
        })
        check = self.accepted()
        self.assertEqual(report_value(check, "measurement", "added"), 2)

    def test_the_same_split_with_a_second_caller_passes(self) -> None:
        self.base_commit({"pkg/app.py": COMPLEX_BASE})
        self.commit({
            "pkg/app.py": CPF_FRAGMENT + (
                "\n\ndef summary(items, flag):\n    return _step(items, flag)\n"
            ),
            "tests/test_app.py": self.names_test("summary"),
        })
        self.accepted()


def same_file_split(caller_cc: int, *, callers: int = 1) -> str:
    """A module whose callers each call an added CC 2 helper `step`."""
    ready = " or ".join(["value"] * caller_cc)
    blocks = [
        f"def use_{index}(value):\n    ready = {ready}\n    return step(value)\n"
        for index in range(1, callers + 1)
    ]
    calls = "".join(f"use_{index}(1)\n" for index in range(1, callers + 1))
    return (
        "\n\n".join(blocks)
        + "\n\ndef step(value):\n    ready = value or value\n    return value\n\n\n"
        + calls
    )


class SameFileSplitTests(ShapeCase):
    """CPF flags an added same-file helper whose inlining keeps its caller within the limit."""

    def empty_base(self) -> str:
        self.base_commit({"pkg/app.py": "VALUE = 0\n"})
        return self.git("rev-parse", "HEAD").stdout.strip()

    def test_an_untested_same_file_helper_is_flagged(self) -> None:
        self.empty_base()
        self.commit({"pkg/app.py": same_file_split(3)})
        finding = self.rejected()
        self.assertEqual(
            report_text(finding, "subject"),
            "CPF pkg/app.py:step -> pkg/app.py:use_1 (1 call site, no direct test; "
            "caller CC 3, helper CC 2, limit 6 CC; expected inline the helper, or "
            "give it a direct test because it has a meaningful independent contract; "
            "never rename it or move it to another file)",
        )
        self.assertEqual(report_value(finding, "measurement", "caller"), "pkg/app.py:use_1")
        self.assertEqual(report_value(finding, "measurement", "helper"), "pkg/app.py:step")
        self.assertEqual(report_value(finding, "measurement", "caller_cc"), 3)
        self.assertEqual(report_value(finding, "measurement", "helper_cc"), 2)
        self.assertEqual(report_value(finding, "measurement", "limit"), 6)

    def test_a_helper_whose_inlining_breaks_the_limit_is_not_flagged(self) -> None:
        base = self.empty_base()
        self.commit({"pkg/app.py": same_file_split(5)})
        result, _document, check = self.run_shape("--diff-base", base)
        self.assertEqual(result.returncode, 1, output(result))
        self.assertIn("caller CC 5, helper CC 2, limit 6 CC", str(check["findings"]))
        self.commit({"pkg/app.py": same_file_split(6)})
        result, _document, check = self.run_shape("--diff-base", base)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(check["findings"], [])

    def test_a_tested_or_reused_same_file_helper_is_not_flagged(self) -> None:
        base = self.empty_base()
        self.commit({"pkg/app.py": same_file_split(3)})
        result, _document, _check = self.run_shape("--diff-base", base)
        self.assertEqual(result.returncode, 1, output(result))
        self.commit({"tests/test_app.py": self.names_test("step")})
        result, _document, check = self.run_shape("--diff-base", base)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(check["findings"], [])
        self.git("rm", "-q", "tests/test_app.py")
        self.commit({"pkg/app.py": same_file_split(3, callers=2)})
        result, _document, check = self.run_shape("--diff-base", base)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(check["findings"], [])


class SingleUseMethodTests(ShapeCase):
    """An added method with one caller and no direct test is refused."""

    def test_an_added_method_and_static_method_with_one_caller_fail(self) -> None:
        self.base_commit({"pkg/caller.py": SINGLE_USE_METHOD_CALLER})
        self.commit({"pkg/app.py": SINGLE_USE_METHODS})
        result, _document, check = self.run_shape()
        self.assertEqual(result.returncode, 1, output(result))
        subjects = [finding["subject"] for finding in report_rows(check, "findings")]
        self.assertEqual(len(subjects), 2, subjects)
        for name in ("Registry.required", "Registry.dependency"):
            self.assertTrue(
                any(
                    report_text(subject).startswith(f"CPF pkg/app.py:{name} ")
                    for subject in subjects
                ),
                subjects,
            )

    def test_a_direct_test_naming_each_method_passes(self) -> None:
        self.base_commit({"pkg/caller.py": SINGLE_USE_METHOD_CALLER})
        self.commit({
            "pkg/app.py": SINGLE_USE_METHODS,
            "tests/test_app.py": SINGLE_USE_METHOD_TEST,
        })
        self.accepted()


class UncalledTests(ShapeCase):
    """An added or newly orphaned function needs an outside call or direct test."""

    def uncalled_subjects(self, check: dict[str, object]) -> list[str]:
        return [report_text(finding, "subject") for finding in report_rows(check, "findings")]

    def assert_uncalled(self, name: str) -> None:
        result, _document, check = self.run_shape()
        self.assertEqual(result.returncode, 1, output(result))
        subjects = self.uncalled_subjects(check)
        self.assertEqual(len(subjects), 1, subjects)
        self.assertTrue(
            subjects[0].startswith(f"UNCALLED pkg/app.py:{name} "), subjects
        )

    def test_orphan_from_deleted_caller_and_same_file_span(self) -> None:
        notes = "pkg/notes.py"
        archive = "pkg/archive"
        shifted = "pkg/shifted.py"
        removed = "pkg/removed.py"
        deleted_caller = "pkg/legacy"
        policy_caller = "pkg/commands-old"
        surviving_caller = "pkg/commands-still"
        moved_caller = "pkg/commands-moved"
        normalized_caller = "pkg/normalized.py"
        test_path = "tests/test_notes.py"
        definitions = {
            f"{archive}:Archive.archive_note": True,
            f"{notes}:from_policy": True,
            f"{notes}:retained": True,
            f"{notes}:relocated": True,
            f"{notes}:normalized": True,
            f"{notes}:covered": True,
            f"{notes}:already_unused": True,
            f"{shifted}:shifted": True,
            f"{shifted}:recursive_only": True,
            f"{removed}:removed": False,
        }
        self_calls = {f"{shifted}:shifted", f"{shifted}:recursive_only"}
        before = {
            deleted_caller: ("archive_note", "retained", "relocated", "normalized", "covered", "removed"),
            policy_caller: ("from_policy",),
            surviving_caller: ("retained", "relocated"),
            normalized_caller: ("normalized",),
            shifted: ("shifted",),
        }
        deletion_only = {
            path: calls for path, calls in before.items() if path not in (deleted_caller, policy_caller)
        }
        after_move = {
            surviving_caller: ("retained",), moved_caller: ("relocated",),
            normalized_caller: before[normalized_caller],
        }
        direct_tests = {"covered"}
        prior_names = set().union(*before.values())
        expected = []
        for after in (deletion_only, after_move):
            current_names = set().union(*after.values())
            expected.append({
                identity for identity, survives in definitions.items()
                if survives and (name := identity.rsplit(":", 1)[1].rsplit(".", 1)[-1])
                in prior_names and name not in current_names
                and name not in direct_tests
            })

        self.write_config(tested_shape_config(extra="".join(
            f'\n[[rule]]\npattern = "{pattern}"\nclass = "python"\nreason = "suffixless Python"\n'
            for pattern in (f"{deleted_caller}*", "pkg/commands-*", archive)
        )))
        sources: dict[str, str] = {}
        for identity in definitions:
            path, qualified = identity.split(":")
            owner, _, name = qualified.rpartition(".")
            indent = "    " if owner else ""
            header = f"class {owner}:\n" if owner else ""
            value = f"{qualified}()" if identity in self_calls else "None"
            definition = f"{header}{indent}def {name}():\n{indent}    return {value}\n"
            sources[path] = sources.get(path, "") + definition
        script = "#!/usr/bin/env python3\n"
        sources[archive] = script + sources[archive]
        for path, calls in before.items():
            prefix = "" if path.endswith(".py") else script
            spellings = (
                [name.replace("z", "\uff5a") for name in calls] if path == normalized_caller else calls
            )
            sources[path] = prefix + "".join(f"{name}()\n" for name in spellings) + sources.get(path, "")
        sources[test_path] = (
            "def test_covered():\n" + "".join(f"    {name}()\n" for name in sorted(direct_tests))
            + "\narchive_note()\n"
        )
        self.base_commit({**sources, f"{deleted_caller}-stub": "#!/usr/bin/env python3\n"})
        self.git("rm", "--", deleted_caller, policy_caller, removed)
        self.commit_all("remove the legacy caller and an obsolete definition")

        locations = {
            f"{archive}:Archive.archive_note": (archive, 3, 4),
            f"{notes}:from_policy": (notes, 1, 2),
            f"{shifted}:shifted": (shifted, 1, 3),
        }
        for moved, identities in enumerate(expected):
            if moved:
                for path, calls in after_move.items():
                    if calls != deletion_only.get(path):
                        prefix = "" if path.endswith(".py") else script
                        self.add_file(path, prefix + "".join(f"{name}()\n" for name in calls))
                definition = sources[shifted].removeprefix("shifted()\n")
                definition = definition.replace("def recursive_only", "\n\n\ndef recursive_only")
                self.add_file(shifted, definition.replace("    return", "\n    return", 1))
            for override in ((), ("--base", "HEAD", "--diff-base", "HEAD^")):
                with self.subTest(moved=bool(moved), base=override):
                    result, document = self.run_json("--only", "shape", *override)
                    self.assertEqual(result.returncode, 1, output(result))
                    self.assertEqual(document["decision"], "rejected")
                    check = self.check_by_id(document, "shape")
                    actual = [
                        (
                            f"{report_text(item, 'measurement', 'file')}:"
                            f"{report_text(item, 'measurement', 'name')}",
                            item,
                        )
                        for item in report_rows(check, "findings")
                        if report_value(item, "measurement", "rule") == "UNCALLED"
                    ]
                    self.assertCountEqual([identity for identity, _ in actual], identities, output(result))
                    for identity, item in actual:
                        path, start, end = locations[identity]
                        self.assertEqual((item["value"], item["threshold"], item["blocking"]), (1, 0, True))
                        self.assertEqual(item["location"], f"{path}:{start}-{end}")
                        self.assertEqual(
                            item["locations"], [{"path": path, "start_line": start, "end_line": end}],
                        )
                    self.assertEqual(report_value(check, "measurement", "functions"), len(identities))
                    self.assertEqual(report_value(check, "measurement", "added"), 0)
                    base = self.policy_base()
                    if override:
                        base["source"] = "--diff-base"
                    self.assertEqual(report_value(check, "measurement", "base"), base)

    def test_an_orphan_base_blob_without_a_language_is_not_read(self) -> None:
        tool = "pkg/tool"
        self.write_config(shape_config(
            extra=f'\n[[rule]]\npattern = "{tool}"\nclass = "python"\nreason = "suffixless Python"\n',
        ))
        self.base_commit({tool: "helper ( {\n", "pkg/legacy.py": "helper()\n"})
        self.git("rm", "--", "pkg/legacy.py")
        self.commit({tool: "#!/usr/bin/env python3\ndef helper():\n    return None\n"})

        result, document = self.run_json("--only", "shape")

        check = self.check_by_id(document, "shape")
        subjects = self.uncalled_subjects(check)
        self.assertEqual(len(subjects), 1, output(result))
        self.assertTrue(subjects[0].startswith(f"UNCALLED {tool}:helper "), subjects)
        self.assertEqual(report_value(check, "measurement", "added"), 1, output(result))

    def test_a_dispatch_table_with_literal_names_is_accepted(self) -> None:
        self.base_commit({"pkg/app.py": DISPATCH_BASE})
        source = DISPATCH_TABLE
        for name in ("_run_files", "_run_tool", "_run_check"):
            source = source.replace(f": {name}", f': globals()["{name}"]')
        self.commit({"pkg/app.py": source})
        self.accepted()

    def test_a_direct_test_naming_each_table_entry_passes(self) -> None:
        self.base_commit({"pkg/app.py": DISPATCH_BASE})
        self.commit({
            "pkg/app.py": DISPATCH_TABLE, "tests/test_app.py": DISPATCH_TEST,
        })
        check = self.accepted()
        self.assertEqual(report_value(check, "measurement", "added"), 3)

    def test_a_function_called_once_by_name_is_not_uncalled(self) -> None:
        self.base_commit({"pkg/app.py": CALLED_BASE})
        self.commit({"pkg/app.py": CALLED_BY_NAME})
        check = self.accepted()
        self.assertEqual(report_value(check, "measurement", "added"), 1)

    def test_a_function_only_passed_as_a_keyword_is_used(self) -> None:
        self.base_commit({"pkg/app.py": KEY_BASE})
        self.commit({"pkg/app.py": KEY_PASSED})
        self.accepted()

    def test_a_function_only_registered_in_a_table_is_used(self) -> None:
        self.base_commit({"pkg/app.py": "TABLE = {}\n"})
        self.commit({"pkg/app.py": TABLE_REGISTERED})
        self.accepted()

    def test_a_function_bound_in_a_registry_field_is_used(self) -> None:
        self.base_commit({"pkg/registry.py": "from pkg import app\n"})
        self.commit({
            "pkg/app.py": "def callback(value):\n    return value + 1\n",
            "pkg/registry.py": (
                "from dataclasses import dataclass\nfrom typing import Callable\nfrom pkg import app\n"
                "@dataclass\nclass Driver:\n    callback: Callable[[int], int]\n"
                "DRIVER = Driver(callback=app.callback)\n"
            ),
        })
        self.accepted()

    def test_only_an_outside_value_reference_is_a_use(self) -> None:
        self.base_commit()
        self.commit({
            "pkg/app.py": (
                "def used():\n    return 1\n\n"
                "def lonely():\n    return lonely\n"
            ),
            "tests/test_app.py": "from pkg.app import used\nTEST_CALLBACK = used\n",
        })
        self.assert_uncalled("lonely")

    def test_removing_the_last_value_reference_orphans_a_function(self) -> None:
        self.base_commit({
            "pkg/app.py": "def _files(kind):\n    return kind\n",
            "tests/test_app.py": "from pkg.app import _files\nCALLBACK = _files\n",
        })
        self.git("rm", "--", "tests/test_app.py")
        self.commit_all("remove the last callback reference")
        self.assert_uncalled("_files")

    def test_a_dead_function_is_uncalled(self) -> None:
        self.base_commit()
        self.commit({"pkg/app.py": DEAD_FUNCTION})
        self.assert_uncalled("lonely")

    def test_a_direct_test_naming_a_dead_function_passes(self) -> None:
        self.base_commit()
        self.commit({
            "pkg/app.py": DEAD_FUNCTION, "tests/test_app.py": DEAD_TEST,
        })
        self.accepted()

    def test_a_singledispatch_handler_is_reached_by_registration(self) -> None:
        self.base_commit({"pkg/driver.py": SINGLEDISPATCH_BASE})
        self.commit({
            "pkg/app.py": SINGLEDISPATCH,
            "tests/test_app.py": SINGLEDISPATCH_RENDER_TEST,
        })
        self.accepted()

    def test_a_direct_test_naming_a_singledispatch_handler_passes(self) -> None:
        self.base_commit({"pkg/driver.py": SINGLEDISPATCH_BASE})
        self.commit({
            "pkg/app.py": SINGLEDISPATCH,
            "tests/test_app.py": SINGLEDISPATCH_TEST,
        })
        self.accepted()

    def test_a_getattr_string_reaches_the_method(self) -> None:
        self.base_commit({"pkg/driver.py": GETATTR_BASE})
        self.commit({"pkg/app.py": GETATTR_ONLY})
        self.accepted()

    def test_a_direct_test_naming_a_getattr_only_method_passes(self) -> None:
        self.base_commit({"pkg/driver.py": GETATTR_BASE})
        self.commit({
            "pkg/app.py": GETATTR_ONLY, "tests/test_app.py": GETATTR_TEST,
        })
        self.accepted()

    def test_a_direct_test_naming_the_passed_function_passes(self) -> None:
        self.base_commit({"pkg/app.py": KEY_BASE})
        self.commit({
            "pkg/app.py": KEY_PASSED, "tests/test_app.py": KEY_TEST,
        })
        check = self.accepted()
        self.assertEqual(report_value(check, "measurement", "added"), 1)

    def test_an_edited_existing_function_is_not_added(self) -> None:
        self.base_commit({"pkg/app.py": EDITED_BASE})
        self.commit({"pkg/app.py": EDITED})
        check = self.accepted()
        self.assertEqual(report_value(check, "measurement", "added"), 0)

    def test_a_makefile_launched_script_is_not_reported_uncalled(self) -> None:
        self.write_config(tested_shape_config(
            extra='\n[[rule]]\npattern = "Makefile"\nclass = "config"\nreason = "Make commands"\n',
        ))
        self.base_commit()
        self.commit({
            "pkg/__init__.py": "",
            "pkg/defs.py": "shared = 1\n",
            "pkg/face.py": "from .defs import shared as shared\n",
            "script.py": (
                "from pkg.face import shared\n"
                "import importlib\n"
                "import importlib.util\n"
                "import runpy\n"
                "def main():\n"
                '    """Run the documented script."""\n'
                '    runpy.run_path("loaded.py").main(shared)\n'
                '    importlib.import_module("loaded").main(shared)\n'
                '    spec = importlib.util.spec_from_file_location("loaded", "loaded.py")\n'
                "    loaded = importlib.util.module_from_spec(spec)\n"
                "    return loaded.main(shared)\n"
            ),
            "loaded.py": "value = 1\n",
            "Makefile": "run:\n\tpython3 script.py\n",
        })
        check = self.accepted()
        self.assertEqual(report_value(check, "measurement", "added"), 1)


class DiffBaseTests(ShapeCase):
    """--diff-base names the change, and the measurement says which one."""

    def test_base_content_read_error_names_the_check_and_path(self) -> None:
        self.base_commit({"pkg/app.py": PTW_BASE})
        base = self.git("rev-parse", "HEAD").stdout.strip()
        sources = shape.BaseSources(self.repo, base)
        with self.assertRaisesRegex(policy.GateError, r"^python-shape: base content for pkg/missing\.py:"):
            sources.blob("pkg/missing.py")

    def setUp(self) -> None:
        super().setUp()
        self.write_config(shape_config(table=SHAPE_TABLE.replace(
            'base = "HEAD^"', 'base = "HEAD"'
        )))

    def override_base(self) -> str:
        return self.git("rev-parse", "HEAD").stdout.strip()

    def test_the_override_base_judges_a_split_the_policy_base_would_hide(self) -> None:
        self.base_commit({"pkg/app.py": COMPLEX_BASE})
        base = self.override_base()
        self.commit({"pkg/app.py": CPF_FRAGMENT})
        result, _document, check = self.run_shape("--diff-base", base)
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(len(report_array(check, "findings")), 1, check["findings"])
        subject = report_text(report_rows(check, "findings")[0], "subject")
        self.assertIn("CPF pkg/app.py:process CC 7 -> 3", report_text(subject))
        self.assertIn("helper pkg/app.py:_step", report_text(subject))
        assert_base_measurement(self, check, base, "--diff-base")

    def test_hidden_worktree_edits_keep_the_judged_lines(self) -> None:
        self.base_commit({"pkg/app.py": COMPLEX_BASE})
        base = self.override_base()
        self.git("update-index", "--assume-unchanged", "pkg/app.py")
        self.add_file("pkg/app.py", CPF_FRAGMENT)
        hidden = diff_lines(self.repo, base)
        self.git("update-index", "--no-assume-unchanged", "pkg/app.py")
        visible = diff_lines(self.repo, base)
        self.assertTrue(visible.added["pkg/app.py"])
        self.assertEqual(hidden, visible)

    def test_an_explicit_head_judges_no_changed_definitions(self) -> None:
        self.base_commit({"pkg/app.py": COMPLEX_BASE})
        self.commit({"pkg/app.py": CPF_FRAGMENT})
        head = self.override_base()
        result, document = self.run_json("--only", "shape", "--diff-base", "HEAD")
        check = self.check_by_id(document, "shape")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(check["outcome"], "pass")
        self.assertEqual(report_value(check, "measurement", "functions"), 0)
        assert_base_measurement(self, check, head, "--diff-base")
        self.assertIn(f"check: shape: judged {head}: no changed definitions", result.stderr)

    def test_a_dirty_head_judges_the_worktree(self) -> None:
        self.base_commit({"pkg/app.py": COMPLEX_BASE})
        self.git("update-index", "--assume-unchanged", "pkg/app.py")
        self.add_file("pkg/app.py", CPF_FRAGMENT)
        self.assertIn("CPF pkg/app.py:process CC 7 -> 3", report_text(self.rejected(), "subject"))

    def test_a_dirty_head_with_only_a_deleted_document_passes(self) -> None:
        self.add_file("notes.md", "# delete this\n")
        self.base_commit()
        (self.repo / "notes.md").unlink()
        check = self.accepted()
        self.assertEqual(report_value(check, "measurement", "functions"), 0)

    def test_a_shape_check_with_a_policy_alias_for_clean_head_is_unmeasured(self) -> None:
        self.write_config(shape_config(table=SHAPE_TABLE.replace(
            'base = "HEAD^"', 'base = "judged"'
        )))
        self.base_commit()
        self.git("branch", "judged")
        result, document, check = self.run_shape()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "rejected")
        self.assertEqual(check["execution"], "not_run")
        self.assertFalse(check["satisfied"])
        self.assertIn("check: failed (shape)", result.stderr)

    def test_full_check_rejects_an_unmeasured_commit_and_judges_an_explicit_base(self) -> None:
        config = _add_check_to_class(shape_config(table=SHAPE_TABLE.replace(
            'base = "HEAD^"', 'base = "HEAD"'
        )), "python", "crap")
        self.write_config(config)
        self.base_commit({"pkg/app.py": COMPLEX_BASE})
        base = self.override_base()
        self.commit({
            "pkg/app.py": CPF_FRAGMENT,
            "tests/test_app.py": self.names_test("process") + (
                "\n    def test_process(self):\n"
                "        self.assertEqual(process([1, -2, 0], True), 4)\n"
                "        self.assertEqual(process([1, 0], False), 2)\n"
            ),
        })
        self.assertEqual(self.git("status", "--porcelain").stdout, "")
        environment = self.default_tool_env()
        result, document = self.run_json("--full", env=environment)
        check = self.check_by_id(document, "shape")
        self.assertEqual(document["decision"], "rejected", output(result))
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(check["outcome"], "unsupported")
        self.assertEqual(check["execution"], "not_run")
        self.assertFalse(check["satisfied"])
        self.assertEqual(check["reason"], (
            "no change from HEAD to judge on a clean tree; pass --diff-base"
        ))
        self.assertNotIn("measurement", check)

        result, document = self.run_json("--full", "--diff-base", base, env=environment)
        check = self.check_by_id(document, "shape")
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "rejected")
        assert_base_measurement(self, check, base, "--diff-base")
        self.assertIn(
            "CPF pkg/app.py:process CC 7 -> 3", report_text(report_rows(check, "findings")[0], "subject")
        )

    def test_the_same_split_with_a_test_naming_the_helper_passes(self) -> None:
        self.base_commit({"pkg/app.py": COMPLEX_BASE})
        base = self.override_base()
        self.commit({"pkg/app.py": CPF_FRAGMENT, "tests/test_app.py": QF12_TEST})
        result, _document, check = self.run_shape("--diff-base", base)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(check["outcome"], "pass")
        assert_base_measurement(self, check, base, "--diff-base")

    def test_an_empty_value_is_a_configuration_error_naming_it(self) -> None:
        self.base_commit({"pkg/app.py": COMPLEX_BASE})
        self.commit({"pkg/app.py": CPF_FRAGMENT})
        document, _check = self.errored("--diff-base", "")
        self.assertIn("--diff-base", report_text(document, "error"))

    def test_an_unresolvable_value_is_a_configuration_error_naming_it(self) -> None:
        self.base_commit({"pkg/app.py": COMPLEX_BASE})
        self.commit({"pkg/app.py": CPF_FRAGMENT})
        document, _check = self.errored("--diff-base", "no-such-revision")
        self.assertIn("--diff-base", report_text(document, "error"))
        self.assertIn("no-such-revision", report_text(document, "error"))


class ScopeTests(ShapeCase):
    def test_changed_scope_ignores_an_untouched_long_chain(self) -> None:
        self.base_commit({"pkg/chain.py": chain_module(6)})
        self.commit({"notes.md": "# the chain is untouched\n"})
        check = self.accepted()
        self.assertEqual(
            check["measurement"],
            {"functions": 0, "added": 0, "base": self.policy_base()},
        )

    def test_tree_scope_reports_the_untouched_long_chain(self) -> None:
        self.write_config(shape_config(table=SHAPE_TABLE.replace(
            'scope = "changed"', 'scope = "tree"'
        )))
        self.base_commit({"pkg/chain.py": chain_module(6)})
        self.commit({"notes.md": "# the chain is untouched\n"})
        finding = self.rejected()
        self.assertTrue(
            report_text(finding, "subject").startswith("SCC chain depth 7: "),
            finding["subject"],
        )
        self.assertEqual(report_value(finding, "measurement", "chain_depth"), 7)

    def test_a_changed_scope_run_without_a_python_change_passes(self) -> None:
        self.base_commit()
        self.commit({"notes.md": "# change\n"})
        self.accepted()

    def test_changed_scope_measures_the_functions_the_diff_touches(self) -> None:
        self.base_commit({"pkg/app.py": PTW_BASE})
        self.commit({
            "pkg/app.py": PTW_BASE + "\n\ndef extra():\n    return 2\n",
            "tests/test_app.py": self.names_test("extra"),
        })
        check = self.accepted()
        self.assertEqual(
            check["measurement"],
            {"functions": 1, "added": 1, "base": self.policy_base()},
        )

    def test_changed_scope_selects_a_deletion_inside_a_function(self) -> None:
        self.base_commit({
            "pkg/app.py": (
                "def process(value):\n"
                "    total = value + 1\n"
                "    total = total * 2\n"
                "    return total\n"
            ),
            "tests/test_app.py": self.names_test("process"),
        })
        self.commit({"pkg/app.py": (
            "def process(value):\n"
            "    total = value + 1\n"
            "    return total\n"
        )})
        check = self.accepted()
        self.assertEqual(report_value(check, "measurement", "functions"), 1)
        self.assertEqual(report_value(check, "measurement", "added"), 0)

    def test_changed_scope_ignores_a_moved_unchanged_function(self) -> None:
        both = (
            "def first(value):\n"
            "    return value + 1\n"
            "\n\n"
            "def second(value):\n"
            "    return value + 2\n"
        )
        moved = (
            "def second(value):\n"
            "    return value + 2\n"
            "\n\n"
            "def first(value):\n"
            "    return value + 1\n"
        )
        self.base_commit({
            "pkg/app.py": both,
            "tests/test_app.py": self.names_test("first", "second"),
        })
        self.commit({"pkg/app.py": moved})
        check = self.accepted()
        self.assertEqual(
            check["measurement"],
            {"functions": 0, "added": 0, "base": self.policy_base()},
        )

    def test_changed_scope_selects_a_renamed_function(self) -> None:
        self.base_commit({"pkg/app.py": (
            "def before(value):\n"
            "    return value + 1\n"
        )})
        self.commit({
            "pkg/app.py": (
                "def after(value):\n"
                "    return value + 1\n"
            ),
            "tests/test_app.py": self.names_test("after"),
        })
        check = self.accepted()
        self.assertEqual(report_value(check, "measurement", "functions"), 1)
        self.assertEqual(report_value(check, "measurement", "added"), 1)

    def test_changed_scope_selects_a_decorator_change(self) -> None:
        self.base_commit({"pkg/app.py": (
            "def marker(function):\n"
            "    return function\n"
            "\n\n"
            "def decorated(value):\n"
            "    return value + 1\n"
        )})
        self.commit({
            "pkg/app.py": (
                "def marker(function):\n"
                "    return function\n"
                "\n\n"
                "@marker\n"
                "def decorated(value):\n"
                "    return value + 1\n"
            ),
            "tests/test_app.py": self.names_test("decorated"),
        })
        check = self.accepted()
        self.assertEqual(report_value(check, "measurement", "functions"), 1)
        self.assertEqual(report_value(check, "measurement", "added"), 0)

    def test_changed_scope_selects_a_nested_function_change(self) -> None:
        self.base_commit({"pkg/app.py": (
            "def outer(value):\n"
            "    def inner(item):\n"
            "        return item + 1\n"
            "\n"
            "    return inner(value)\n"
        )})
        self.commit({
            "pkg/app.py": (
                "def outer(value):\n"
                "    def inner(item):\n"
                "        return item + 2\n"
                "\n"
                "    return inner(value)\n"
            ),
            "tests/test_app.py": self.names_test("outer"),
        })
        check = self.accepted()
        self.assertEqual(report_value(check, "measurement", "functions"), 2)
        self.assertEqual(report_value(check, "measurement", "added"), 0)

    def test_changed_scope_judges_only_the_added_functions(self) -> None:
        """Change every function in the chain without adding any of them."""
        base = chain_module(6)
        self.base_commit({"pkg/chain.py": base})
        edited = base.replace("first = value + 1", "first = value + 2").replace(
            "total = value * 2", "total = value * 3"
        )
        self.commit({"pkg/chain.py": edited})
        check = self.accepted()
        self.assertEqual(
            check["measurement"],
            {"functions": 7, "added": 0, "base": self.policy_base()},
        )


class CallSiteTests(ShapeCase):
    """A selected Python file counts its call sites whatever its name."""

    HELPER = "VALUE = 0\n"

    def suffixless_config(self) -> None:
        self.write_config(shape_config(extra=(
            "\n[[rule]]\n"
            'pattern = "pkg/helper"\n'
            'class = "python"\n'
            'reason = "a Python program without the suffix"\n'
        )))

    def caller(self) -> str:
        return (
            "#!/usr/bin/env python3\n\n"
            "from pkg.app import render_json\n"
            "# a caller in a selected Python file without the .py suffix\n"
            "print(render_json({}))\n"
        )

    def test_a_caller_without_the_suffix_is_a_second_call_site(self) -> None:
        """The diff touches only pkg/app.py.

        The existing caller contributes only a mention of render_json.
        """
        self.suffixless_config()
        self.base_commit({"pkg/app.py": PTW_BASE, "pkg/helper": self.caller()})
        self.commit({"pkg/app.py": PTW_WRAPPED})
        check = self.accepted()
        self.assertEqual(
            check["measurement"],
            {"functions": 2, "added": 1, "base": self.policy_base()},
        )

    def test_the_helper_without_the_caller_is_single_use(self) -> None:
        self.suffixless_config()
        self.base_commit({"pkg/app.py": PTW_BASE, "pkg/helper": self.HELPER})
        self.commit({"pkg/app.py": PTW_WRAPPED, "pkg/helper": self.HELPER})
        finding = self.rejected()
        self.assertEqual(report_value(finding, "measurement", "call_sites"), 1)
        self.assertEqual(report_value(finding, "measurement", "rule"), "PTW-SU")


class InputTests(ShapeCase):
    def test_a_quoted_diff_path_is_an_error_not_a_skip(self) -> None:
        self.add_file('pkg/odd"name.py', "VALUE = 1\n")
        self.commit_all("base")
        self.add_file('pkg/odd"name.py', "VALUE = 2\n")
        self.commit_all("change")
        document, _check = self.errored()
        self.assertIn("quoted path", report_text(document, "error"))

    def test_an_unparsable_changed_file_is_an_error_not_a_skip(self) -> None:
        self.base_commit()
        self.commit({"pkg/broken.py": "def broken(:\n"})
        result, _document, check = self.run_shape()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(check["outcome"], "error")
        self.assertIn("cannot read pkg/broken.py", report_text(check, "diagnostics", "error"))


class KeyTests(ShapeCase):
    def run_config(self, extra: str = "", table: str = SHAPE_TABLE) -> subprocess.CompletedProcess[str]:
        self.write_config(shape_config(extra=extra, table=table))
        return self.run_qg("check", "--only", "shape")

    def assert_config_error(self, result: subprocess.CompletedProcess[str], needle: str) -> None:
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn(needle, output(result))

    def test_invalid_scope_is_a_configuration_error(self) -> None:
        result = self.run_config(table=SHAPE_TABLE.replace(
            'scope = "changed"', 'scope = "repository"'
        ))
        self.assert_config_error(result, "checks.shape.scope")
        self.assertIn("changed, tree", output(result))

    def test_missing_base_is_a_configuration_error(self) -> None:
        result = self.run_config(table=SHAPE_TABLE.replace('base = "HEAD^"\n', ""))
        self.assert_config_error(result, "checks.shape.base")
        self.assertIn("missing", output(result))

    def test_a_base_that_is_not_a_revision_is_an_error_not_a_skip(self) -> None:
        result = self.run_config(table=SHAPE_TABLE.replace(
            'base = "HEAD^"', 'base = "no-such-revision"'
        ))
        self.assert_config_error(result, "no-such-revision")
        self.assertIn("no such revision", output(result))
        self.assertNotIn("skipped", output(result))

    def test_max_chain_must_be_a_positive_integer(self) -> None:
        for value in ("0", '"seven"', "true", "2.5"):
            with self.subTest(value=value):
                result = self.run_config(extra=f"max_chain = {value}\n")
                self.assert_config_error(result, "checks.shape.max_chain")

    def test_clone_min_tokens_must_be_between_20_and_49(self) -> None:
        for value in ("19", "50", "0", '"thirty"'):
            with self.subTest(value=value):
                result = self.run_config(extra=f"clone_min_tokens = {value}\n")
                self.assert_config_error(result, "checks.shape.clone_min_tokens")

    def test_clone_similarity_must_be_a_finite_number_from_0_5_to_1(self) -> None:
        for value in ("0.49", "1.01", "nan", "inf", '"high"'):
            with self.subTest(value=value):
                result = self.run_config(extra=f"clone_similarity = {value}\n")
                self.assert_config_error(result, "checks.shape.clone_similarity")

    def test_crap_check_must_name_a_declared_check(self) -> None:
        result = self.run_config(table=SHAPE_TABLE.replace(
            'crap_check = "crap"', 'crap_check = "mystery"'
        ))
        self.assert_config_error(result, "crap_check 'mystery'")
        self.assertIn("unknown check", output(result))

    def test_crap_check_must_name_a_crap_check(self) -> None:
        result = self.run_config(table=SHAPE_TABLE.replace(
            'crap_check = "crap"', 'crap_check = "smoke"'
        ))
        self.assert_config_error(result, "crap_check 'smoke'")
        self.assertIn("got command check 'smoke'", output(result))

    def test_an_unknown_key_is_a_configuration_error(self) -> None:
        result = self.run_config(extra="max_chain_length = 3\n")
        self.assert_config_error(result, "checks.shape.max_chain_length")
        self.assertIn("allowed keys", output(result))

    def test_the_policy_keys_are_parsed_with_their_defaults(self) -> None:
        spec = load_config(self.repo).checks["shape"].spec
        assert isinstance(spec, _ShapeSpec)
        self.assertEqual(
            (spec.scope, spec.base, spec.max_chain, spec.clone_min_tokens,
             spec.clone_similarity, spec.crap_check),
            ("changed", "HEAD^", 6, 30, 0.95, "crap"),
        )


def function_node(source: str) -> ast.FunctionDef:
    """The first function definition of a source snippet."""
    return syntax_node(ast.parse(source).body[0], ast.FunctionDef)


SHAPE_SPEC = _ShapeSpec("changed", "HEAD", 6, 30, 0.95, "crap")


CPF_HELPER_SOURCE = {
    False: "def step(value):\n    return value\n",
    True: "class Registry:\n    def step(self, value):\n        return value\n",
}
CPF_CALL = {
    False: "step(value)",
    True: "Registry().step(value)",
}
CPF_IMPORT = {False: "step", True: "Registry"}


class ProductionCallerTests(unittest.TestCase):
    """CPF counts production call sites, not calls made from test files."""

    def helper(self, *, method: bool) -> _PythonFunction:
        source = CPF_HELPER_SOURCE[method]
        return python_lang._file_index("pkg/app.py", source).functions[-1]

    def caller_source(self, *, method: bool, count: int) -> str:
        call = CPF_CALL[method]
        blocks = [
            f"def use_{index}(value):\n    return {call}\n"
            for index in range(1, count + 1)
        ]
        return "\n\n".join(blocks) if blocks else "VALUE = 0\n"

    def direct_test(self, *, method: bool) -> str:
        name = CPF_IMPORT[method]
        reference = f"{name}.step" if method else name
        return (
            "import unittest\n\n"
            f"from pkg.app import {name}\n\n\n"
            "class DirectTests(unittest.TestCase):\n"
            "    def test_name(self):\n"
            f"        self.assertIs({reference}, {reference})\n"
        )

    def indirect_test(self, *, method: bool) -> str:
        name = CPF_IMPORT[method]
        call = CPF_CALL[method].replace("value", "1")
        return (
            "import unittest\n\n"
            f"from pkg.app import {name}\n\n\n"
            "def exercise(value):\n"
            f"    return {call}\n\n\n"
            "class ExerciseTests(unittest.TestCase):\n"
            "    def test_exercise(self):\n"
            "        self.assertTrue(exercise(1))\n"
        )

    def cpf_findings(
        self, *, method: bool, production: int, test_kind: str
    ) -> list[Finding]:
        helper = self.helper(method=method)
        sources = {"pkg/caller.py": self.caller_source(method=method, count=production).encode()}
        if test_kind == "direct":
            sources["tests/test_app.py"] = self.direct_test(method=method).encode()
        elif test_kind == "indirect":
            sources["tests/test_app.py"] = self.indirect_test(method=method).encode()
        indexes = python_lang.measure_shape_facts(
            ShapeSources(Path.cwd(), sources, suites=frozenset({"tests/test_app.py"})),
        )
        uses = _uses(_ShapeIndexes(indexes, ()), {helper.final_name})
        shape = _ShapeInput(
            (helper,), {}, (helper,), (helper,), (), uses, SHAPE_SPEC, 6,
        )
        return _cpf_findings(shape)

    def test_cpf_counts_only_production_callers(self) -> None:
        for method in (False, True):
            for production in range(3):
                for test_kind in ("none", "indirect", "direct"):
                    expected = production == 1 and test_kind != "direct"
                    with self.subTest(
                        method=method,
                        production=production,
                        test_kind=test_kind,
                    ):
                        self.assertEqual(
                            len(self.cpf_findings(
                                method=method, production=production, test_kind=test_kind
                            )),
                            int(expected),
                        )


class HelperTests(unittest.TestCase):
    """Direct tests of the adapter's small parsing steps."""

    def test_literal_and_registration_evidence_keeps_its_owner_and_location(self) -> None:
        function = function_node("@dispatcher.register(str)\ndef callback(value):\n    return value\n")
        literal = ast.Constant(value="callback", lineno=3)
        identity = "sample.py:outer.callback"
        owner = "sample.py:outer"
        sites = python_lang._PythonShapeSites("sample.py", {id(function): identity})

        sites.record_literal_or_registration(function, owner, (owner,))
        sites.record_literal_or_registration(literal, identity, (identity, owner))

        self.assertEqual(sites.references, [
            CallSite("callback", "callback", "sample.py", 1, owner, (owner,), definition=identity),
        ])
        self.assertEqual(sites.strings, [("callback", 3)])

    def test_a_methods_receiver_is_not_an_own_parameter(self) -> None:
        node = function_node("def method(self, data, flag=1):\n    return data\n")
        self.assertEqual(_own_names(node), ["data", "flag"])
        plain = function_node("def plain(value, data):\n    return data\n")
        self.assertEqual(_own_names(plain), ["value", "data"])

    def test_a_body_is_its_one_expression_or_return(self) -> None:
        expression = function_node('def f(a):\n    """Doc."""\n    g(a)\n')
        self.assertIsInstance(_body_value(expression), ast.Call)
        returning = function_node("def f(a):\n    return g(a)\n")
        self.assertIsInstance(_body_value(returning), ast.Call)
        self.assertIsNone(_body_value(function_node("def f(a):\n    pass\n")))
        two = function_node("def f(a):\n    g(a)\n    return a\n")
        self.assertIsNone(_body_value(two))

    def test_a_wrapper_forwards_each_own_parameter_once(self) -> None:
        wrapper = _wrapper(function_node(
            "def f(data, flag):\n    return g(data, flag, 2)\n"
        ))
        assert wrapper is not None
        self.assertEqual(wrapper.callee, "g")
        self.assertEqual(wrapper.forwarded, ("data", "flag"))
        self.assertEqual(wrapper.constants, 1)
        self.assertIsNone(_wrapper(function_node(
            "def f(data, flag):\n    return g(data)\n"
        )))

    def test_forwarded_values_are_the_own_names_and_constants(self) -> None:
        def values(source: str) -> list[ast.AST]:
            return list(syntax_node(ast.parse(source, mode="eval").body, ast.Call).args)

        self.assertEqual(
            _forwarded(values("f(data, flag, 2)"), ["data", "flag"], 1),
            ["data", "flag"],
        )
        self.assertIsNone(
            _forwarded(values("f(data)"), ["data", "flag"], 0)
        )
        self.assertIsNone(_forwarded(values("f(data, data)"), ["data"], 0))
        self.assertIsNone(_forwarded(values("f(data, flag)"), ["data"], 0))

    def test_a_test_class_keeps_a_walk_inside_a_test(self) -> None:
        suite = syntax_node(ast.parse("class SpecialTests:\n    pass\n").body[0], ast.ClassDef)
        other = syntax_node(ast.parse("class Helper:\n    pass\n").body[0], ast.ClassDef)
        function = function_node("def plain(a):\n    return a\n")
        self.assertTrue(_inside_test(suite, in_test=False))
        self.assertTrue(_inside_test(other, in_test=True))
        self.assertFalse(_inside_test(other, in_test=False))
        self.assertFalse(_inside_test(function, in_test=False))

    def test_a_test_function_contributes_the_names_it_mentions(self) -> None:
        tree = ast.parse(
            "def helper():\n    return 1\n\n"
            "class Suite:\n    def test_one(self):\n        helper()\n"
        )
        found: set[str] = set()
        _test_functions(tree.body, in_test=False, found=found)
        self.assertEqual(found, {"helper"})

    def test_referenced_names_include_attributes(self) -> None:
        tree = ast.parse("value = holder.method\nother\n")
        self.assertEqual(
            _references(tree), {"value", "holder", "method", "other"}
        )

    def test_diff_headers_name_their_paths(self) -> None:
        self.assertEqual(_after_path("b/pkg/app.py"), "pkg/app.py")
        self.assertIsNone(_after_path("/dev/null"))
        with self.assertRaises(policy.GateError):
            _after_path('"pkg/odd name.py"')

    def test_hunk_headers_give_added_lines(self) -> None:
        self.assertEqual(list(_added_lines("@@ -1 +2,3 @@")), [2, 3, 4])
        self.assertEqual(list(_added_lines("@@ -0,0 +1 @@")), [1])

    def test_hunks_read_added_lines_and_skip_deleted_paths(self) -> None:
        raw = (
            b"+++ b/pkg/app.py\n@@ -1 +2,2 @@\n+x\n+y\n"
            b"+++ /dev/null\n@@ -4 +0,0 @@\n-x\n"
        )
        self.assertEqual(
            _hunks(raw),
            ({"pkg/app.py"}, {"pkg/app.py": {2, 3}}),
        )

    def test_arguments_include_keyword_values_and_reject_unpacking(self) -> None:
        call = syntax_node(ast.parse("f(data, flag=2)", mode="eval").body, ast.Call)
        values = _arguments(call)
        assert values is not None
        self.assertEqual([ast.unparse(value) for value in values], ["data", "2"])
        self.assertIsNone(
            _arguments(syntax_node(ast.parse("f(data, **options)", mode="eval").body, ast.Call))
        )

    def test_wrapper_call_needs_a_named_callee_and_no_unpacking(self) -> None:
        wrapper = _wrapper_call(
            syntax_node(ast.parse("f(data, 2)", mode="eval").body, ast.Call), ["data"]
        )
        assert wrapper is not None
        self.assertEqual(
            (wrapper.callee, wrapper.forwarded, wrapper.constants),
            ("f", ("data",), 1),
        )
        self.assertIsNone(_wrapper_call(
            syntax_node(ast.parse("f(data, **options)", mode="eval").body, ast.Call), ["data"]
        ))
        self.assertIsNone(_wrapper_call(
            syntax_node(ast.parse("f(data)", mode="eval").body, ast.Call), ["f"]
        ))

    def test_crap_limit_returns_the_named_threshold(self) -> None:
        from support_crap import crap_descriptor

        check = fixture_check("crap", "crap", threshold=4.5)
        crap_languages = sorted(
            name for name, record in languages.Languages(language_drivers()).items()
            if record.crap is not None
        )
        self.assertIn(SourceLanguage.BASH, crap_languages)
        for language in crap_languages:
            with self.subTest(language=language):
                scored = replace(check, descriptor=crap_descriptor(language))
                self.assertEqual(_crap_limit(fixture_config(checks={"crap": scored}), SHAPE_SPEC), 4.5)
        expected = "expected the id of a crap check"
        with self.assertRaises(policy.GateError) as unknown:
            _crap_limit(fixture_config(), SHAPE_SPEC)
        self.assertIn(f"{expected}, got an unknown check", str(unknown.exception))

        other = fixture_check("crap", "command", threshold=4.5)
        with self.assertRaises(policy.GateError) as unsupported:
            _crap_limit(fixture_config(checks={"crap": other}), SHAPE_SPEC)
        self.assertIn(f"{expected}, got command check 'crap'", str(unsupported.exception))

    def test_uses_filters_call_sites_and_collects_test_names(self) -> None:
        site = CallSite(
            "render_json", "pkg.helper.render_json", "pkg/helper.py", 3, "main"
        )
        other = CallSite(
            "other", "other", "pkg/helper.py", 4, "main"
        )
        indexes = _ShapeIndexes[FunctionShape]({
            "pkg/helper.py": FileIndex((), (site, other), frozenset({"render_json"})),
            "tests/test_helper.py": FileIndex((), (), frozenset({"helper"})),
        }, ())
        uses = _uses(indexes, {"render_json"})
        self.assertEqual(uses.calls, {"render_json": (site,)})
        self.assertEqual(uses.tests, frozenset({"render_json", "helper"}))

    def test_measured_paths_keep_production_files_in_scope(self) -> None:
        diff = Diff(frozenset({"pkg/app.py"}), {}, frozenset())
        production = ["pkg/app.py", "pkg/other.py"]
        self.assertEqual(scoped_paths(production, SHAPE_SPEC, diff), ["pkg/app.py"])
        tree_spec = _ShapeSpec("tree", "HEAD", 6, 30, 0.95, "crap")
        self.assertEqual(scoped_paths(production, tree_spec, diff), production)

    def test_touched_compares_tree_whole_files_and_added_lines(self) -> None:
        function = shape_function("def f():\n    return 1\n")
        changed = Diff(
            frozenset({"pkg/app.py"}),
            {"pkg/app.py": frozenset({1})},
            frozenset(),
        )
        self.assertTrue(touched(SHAPE_SPEC, changed, function))
        outside = Diff(
            frozenset({"pkg/app.py"}),
            {"pkg/app.py": frozenset({3})},
            frozenset(),
        )
        self.assertFalse(touched(SHAPE_SPEC, outside, function))
        whole = Diff(frozenset({"pkg/app.py"}), {}, frozenset({"pkg/app.py"}))
        self.assertTrue(touched(SHAPE_SPEC, whole, function))
        tree_spec = _ShapeSpec("tree", "HEAD", 6, 30, 0.95, "crap")
        self.assertTrue(
            touched(tree_spec, Diff(frozenset(), {}, frozenset()), function)
        )

    def test_cpf_targets_need_a_payoff_within_the_limit(self) -> None:
        paid = shape_function("def paid():\n    return 1\n", cc=2)
        still_complex = shape_function(
            "def still_complex():\n    return 2\n", cc=7
        )
        facts = _ShapeInput(
            (paid, still_complex),
            {"pkg/app.py": {paid.identity: 7, still_complex.identity: 7}},
            (), (), (), shape._ShapeUses(), SHAPE_SPEC, 6,
        )
        self.assertEqual(_cpf_targets(facts), {paid.identity: (7, paid)})

    def test_chain_edges_ignore_callers_outside_the_candidates(self) -> None:
        head = shape_function("def head():\n    return 1\n")
        tail = shape_function("def tail():\n    return 2\n")
        outside = shape_function("def outside():\n    return 3\n")
        candidates = (head, tail, outside)
        facts = _ShapeInput(
            candidates, {}, (), candidates, (),
            shape._ShapeUses(calls={
                "tail": (
                    CallSite(
                        "tail", "head.tail", "pkg/other.py", 1, head.identity
                    ),
                ),
                "outside": (
                    CallSite(
                        "outside", "x.outside", "pkg/other.py", 2, "elsewhere"
                    ),
                ),
            }),
            SHAPE_SPEC, 6,
        )
        successors, heads = _chain_edges(
            facts, {item.identity: item for item in candidates}
        )
        self.assertEqual(successors, {head.identity: [tail.identity]})
        self.assertEqual(heads, [head.identity, outside.identity])

    def test_normalised_tokens_drop_the_docstring_and_normalise_values(
        self,
    ) -> None:
        node = function_node(
            'def f(value):\n    """Doc."""\n    return value + 1\n'
        )
        self.assertEqual(
            _normalised_tokens(node), ("return", "ID", "+", "N")
        )

    def test_token_text_keeps_keywords_and_normalises_values(self) -> None:
        tokens = tokenize.generate_tokens(
            io.StringIO('if value: 1\n"text"\n').readline
        )
        rendered = [
            _token_text(token) for token in tokens
            if token.type in (
                tokenize.NAME, tokenize.NUMBER, tokenize.STRING
            )
        ]
        self.assertEqual(rendered, ["if", "ID", "N", "S"])

    def test_longest_common_run_finds_a_discontiguous_run(self) -> None:
        self.assertEqual(
            _longest_common_run(("a", "b", "c", "d"), ("x", "b", "c", "y")),
            2,
        )
        self.assertEqual(_longest_common_run(("a", "b"), ("c", "d")), 0)

    def test_rules_accept_a_directly_tested_small_function(self) -> None:
        function = shape_function("def call(value):\n    return handler(value)\n")
        facts = _ShapeInput(
            (function,), {}, (function,), (function,), (),
            shape._ShapeUses(tests=frozenset({"call"})), SHAPE_SPEC, 6,
        )
        self.assertEqual(_ptw_findings(facts), [])
        self.assertEqual(_scc_findings(facts), [])
        self.assertEqual(_ltc_findings(facts), [])
        self.assertEqual(function.signature_line, 1)

    def test_clone_pairs_follow_source_order(self) -> None:
        functions = (
            shape_function("\n" * 99 + "def late():\n    return 1\n", path="pkg/a.py"),
            shape_function("def early():\n    return 2\n", path="pkg/z.py"),
        )
        tokens: dict[str, tuple[str, ...]] = {function.identity: ("ID", "ID") for function in functions}
        self.assertEqual(
            _clone_pairs(tuple(reversed(functions)), tokens, 2),
            [(functions[0].identity, functions[1].identity)],
        )

    def test_clone_finding_skips_an_empty_shorter_body(self) -> None:
        first = shape_function("def first():\n    return 1\n")
        second = shape_function("def second():\n    return 2\n")
        facts = _ShapeInput(
            (first, second), {}, (), (first, second), (), shape._ShapeUses(), SHAPE_SPEC, 6,
        )
        tokens = {first.identity: ("ID",), second.identity: ()}
        self.assertIsNone(_clone_finding(facts, first, second, tokens))

    def test_uncalled_findings_need_no_call_or_test(self) -> None:
        recursive = shape_function(
            "def recursive():\n    return recursive()\n"
        )
        named = shape_function("def named():\n    return 1\n")
        tested = shape_function("def tested():\n    return 2\n")
        lonely = shape_function("def lonely():\n    return 3\n")
        facts = _ShapeInput(
            (recursive, named, tested, lonely), {}, (),
            (recursive, named, tested, lonely), (lonely,),
            shape._ShapeUses(calls={
                "recursive": (
                    CallSite(
                        "recursive", "recursive", "pkg/app.py", 2,
                        recursive.identity,
                    ),
                ),
                "named": (
                    CallSite("named", "named", "pkg/other.py", 1, "entry"),
                ),
            }, tests=frozenset({"tested"})),
            SHAPE_SPEC, 6,
        )
        findings = _uncalled_findings(facts)
        self.assertEqual(
            [report_value(item.measurement, "name") for item in findings],
            ["recursive", "lonely"],
        )
        self.assertEqual(findings[0].value, 1)

    def test_findings_are_in_subject_order(self) -> None:
        before = SimpleNamespace(subject="b")
        after = SimpleNamespace(subject="a")
        rules = (lambda shape: [before], lambda shape: [after])
        with mock.patch("quality_gate.shape.RULES", rules):
            self.assertEqual(_findings(mock.Mock()), [after, before])


class HelperInputTests(ShapeCase):
    """Direct tests of the adapter's git-backed steps."""

    def test_diff_lines_reports_untracked_files_whole(self) -> None:
        self.base_commit({"pkg/app.py": "VALUE = 0\n"})
        self.add_file("pkg/app.py", "VALUE = 2\n")
        self.add_file("pkg/new.py", "VALUE = 1\n")
        diff = diff_lines(self.repo, "HEAD")
        self.assertEqual(
            diff.paths, frozenset({"pkg/app.py", "pkg/new.py"})
        )
        self.assertEqual(diff.added, {"pkg/app.py": frozenset({1})})
        self.assertEqual(diff.whole, frozenset({"pkg/new.py"}))

    def test_diff_lines_reads_hidden_unchanged_and_new_paths(self) -> None:
        self.base_commit({"pkg/app.py": "VALUE = 0\n"})
        self.add_file("pkg/new.py", "VALUE = 1\n")
        self.git("add", "pkg/new.py")
        self.git("update-index", "--assume-unchanged", "pkg/app.py", "pkg/new.py")
        diff = diff_lines(self.repo, "HEAD")
        self.assertEqual(diff.paths, frozenset({"pkg/new.py"}))
        self.assertEqual(diff.added, {})
        self.assertEqual(diff.whole, frozenset({"pkg/new.py"}))

    def test_before_complexities_reads_the_base_tree(self) -> None:
        self.base_commit({"pkg/app.py": COMPLEX_BASE})
        inputs = shape.BaseSources(self.repo, "HEAD")
        previous = python_lang.measure_shape_facts(
            ShapeSources(self.repo, {"pkg/app.py": inputs.blob("pkg/app.py")}),
        )
        before = _base_complexities(shape.index_definitions(previous, ["pkg/app.py", "pkg/new.py"]))
        self.assertEqual(before["pkg/app.py"], {"pkg/app.py:process": 7})
        self.assertEqual(before["pkg/new.py"], {})

    def test_base_complexities_reduces_the_definitions(self) -> None:
        function = shape_function("def f():\n    return 1\n", cc=7)
        self.assertEqual(
            _base_complexities({"pkg/app.py": {function.identity: function}}),
            {"pkg/app.py": {function.identity: 7}},
        )

    def test_tree_selection_reads_every_and_added_function(self) -> None:
        index = python_lang._file_index(
            "pkg/app.py",
            "def first():\n    return 1\n\n\ndef second():\n    return 2\n",
        )
        diff = Diff(
            frozenset({"pkg/app.py"}),
            {"pkg/app.py": frozenset({1})},
            frozenset(),
        )
        functions, added = _tree_selection({"pkg/app.py": index}, diff)
        self.assertEqual(
            [function.name for function in functions], ["first", "second"]
        )
        self.assertEqual([function.name for function in added], ["first"])

    def test_added_functions_need_a_new_qualified_name(self) -> None:
        first = shape_function("def first():\n    return 1\n")
        second = shape_function("def second():\n    return 2\n")
        added = _added_functions(
            (first, second), {"pkg/app.py": {first.identity: first}}
        )
        self.assertEqual([function.name for function in added], ["second"])

    def test_scan_files_reads_only_files_the_inventory_names(self) -> None:
        self.add_file("pkg/app.py", "VALUE = 0\n")
        self.add_file(
            "pkg/helper", "#!/usr/bin/env python3\nprint(render_json())\n"
        )
        self.add_file("pkg/shell", "#!/bin/sh\nrender_json()\n")
        self.add_file("pkg/command", "render_json()\n")
        context = fixture_context(
            root=self.repo,
            config=load_config(self.repo),
            sources=_FixtureSources(
                inventory_files=["pkg/app.py", "pkg/helper", "pkg/shell", "pkg/command"], classes={}
            ),
        )
        kinds = context.registered_languages(context.inventory_files)
        self.assertEqual(kinds, dict.fromkeys(("pkg/app.py", "pkg/helper"), "python") | {"pkg/shell": "bash"})

    def shape_context(self, paths: list[str]) -> AdapterContext:
        config = load_config(self.repo)
        return fixture_context(
            root=self.repo,
            config=config,
            check=config.checks["shape"],
            sources=_FixtureSources(
                files=paths, inventory_files=paths, classes=dict.fromkeys(paths, "python")
            ),
        )

    def test_shape_inputs_can_have_no_selected_or_historical_source(self) -> None:
        self.base_commit()
        self.commit({"notes.txt": "No code in scope\n"})
        context = self.shape_context([])
        checks = mock.MagicMock(wraps=context.config.checks)
        checks.__getitem__.side_effect = context.config.checks.__getitem__
        result = shape._run_shape(replace(context, config=replace(context.config, checks=checks)))

        self.assertEqual(result.outcome, "pass")
        self.assertEqual(report_value(result.measurement, "functions"), 0)
        checks.__getitem__.assert_not_called()

    def test_orphan_shape_input_reuses_each_revision_index(self) -> None:
        path = "pkg/app.py"
        other = "pkg/other.py"
        first = "def first():\n    return 1\n\n"
        before = first + "first()\n"
        after = first + "def second():\n    return 2\n\nsecond()\n"
        other_source = "def untouched():\n    return 3\n"
        self.base_commit({path: before, other: other_source})
        self.add_file(path, after)
        context = self.shape_context([path, path, other, other])
        base = DiffBase(self.git("rev-parse", "HEAD").stdout.strip(), "base")
        with mock.patch.object(python_lang, "read_python", wraps=python_syntax.read_python) as parse:
            measured, = _shape_inputs(
                context,
                6,
                base,
                driver_for=shape._shape_driver(language_drivers()),
            )
        self.assertCountEqual(
            parse.call_args_list, [
                mock.call(path, before.encode()),
                mock.call(path, self.repo / path),
                mock.call(other, self.repo / other),
            ],
        )
        self.assertEqual(
            [function.name for function in measured.added], ["second"]
        )
        self.assertEqual(
            [function.name for function in measured.candidates], ["second"]
        )
        self.assertEqual([function.name for function in measured.functions], ["second"])
        self.assertEqual([function.name for function in measured.orphans], ["first"])
        self.assertEqual(set(measured.uses.calls), {"second"})
        self.assertEqual(measured.uses.tests, frozenset())

    def test_orphan_invalid_deleted_base_source_names_the_path(self) -> None:
        path = "pkg/broken.py"
        self.base_commit({path: "def invalid(\n"})
        self.git("rm", "--", path)
        base = DiffBase(self.git("rev-parse", "HEAD").stdout.strip(), "base")
        with self.assertRaisesRegex(policy.GateError, r"^pkg/broken\.py:"):
            _shape_inputs(
                self.shape_context([]),
                6,
                base,
                driver_for=shape._shape_driver(language_drivers()),
            )

    def test_orphan_deleted_base_source_exhausts_index_recursion(self) -> None:
        path = "pkg/deep.py"
        source = "+".join(["0"] * 1500) + "\n"
        self.assertIsInstance(ast.parse(source), ast.Module)
        self.base_commit({path: source})
        self.git("rm", "--", path)
        base = DiffBase(self.git("rev-parse", "HEAD").stdout.strip(), "base")
        with self.assertRaisesRegex(policy.GateError, r"pkg/deep\.py.*recursion"):
            _shape_inputs(
                self.shape_context([]),
                6,
                base,
                driver_for=shape._shape_driver(language_drivers()),
            )

    def test_orphan_definition_comparison_recursion_names_the_path(self) -> None:
        path = "pkg/app.py"
        self.base_commit({path: "def first():\n    return 1\n\nfirst()\n"})
        self.add_file(path, "def first():\n    return 2\n")
        base = DiffBase(self.git("rev-parse", "HEAD").stdout.strip(), "base")
        with mock.patch.object(ast, "dump", side_effect=RecursionError("definition recursion")):
            with self.assertRaisesRegex(policy.GateError, r"pkg/app\.py.*recursion"):
                _shape_inputs(
                    self.shape_context([path]),
                    6,
                    base,
                    driver_for=shape._shape_driver(language_drivers()),
                )

    def test_orphan_base_blob_classification_uses_the_bounded_shebang(self) -> None:
        self.write_config(shape_config())

        def classified(relative: str, content: bytes) -> str | None:
            try:
                return files.Source.of_blob(relative, content).language
            except TypeError:
                return "unavailable"

        prefix = b"#!/usr/bin/env "
        self.assertEqual(classified("pkg/legacy", prefix + b"python3\n"), "python")
        padded = prefix + b" " * _SHEBANG_LIMIT + b"python3\n"
        self.assertIsNone(classified("pkg/legacy", padded))
        self.assertEqual(classified("pkg/legacy.py", b""), "python")

    def test_orphan_base_index_classifies_regular_blobs(self) -> None:
        self.write_config(shape_config(extra=(
            '\n[[rule]]\npattern = "pkg/policy"\nclass = "python"\nreason = "suffixless Python"\n'
        )))
        (self.repo / "pkg").mkdir()
        (self.repo / "pkg/link.py").symlink_to("policy")
        self.base_commit({
            "pkg/policy": "policy_call()\n",
            "pkg/legacy": "#!/usr/bin/env python3\nlegacy_call()\n",
            "pkg/shell": '#!/bin/sh\ncase "$1" in\nesac\n',
        })
        sources = shape.BaseSources(self.repo, "HEAD")
        paths = {"pkg/policy", "pkg/legacy", "pkg/shell", "pkg/link.py", "pkg/missing.py"}
        groups = shape._base_inputs(sources, paths)
        indexes = python_lang.measure_shape_facts(ShapeSources(self.repo, groups["python"]))
        self.assertEqual({path: [site.name for site in index.calls] for path, index in indexes.items()},
                         {"pkg/legacy": ["legacy_call"]})
        self.assertEqual(set(groups), {"python", "bash"})
        self.assertEqual(set(groups["bash"]), {"pkg/shell"})


SHIPPED_POLICY = (GATE / "quality-gate.toml").read_text(encoding="utf-8")

SHIPPED_FILES = {
    "qg.py": "VALUE = 1\n",
    "scripts/pre-push": "#!/bin/bash\nexit 0\n",
    "quality_gate/mod.py": "def build(value):\n    return value\n",
    "quality_gate/module_depth.py": "",
    "quality_gate/elisp/helper.el": "(defun helper ()\n  nil)\n(provide 'helper)\n",
    "tests/test_mod.py": (
        "import unittest\n"
        "\n"
        "\n"
        "class ModTests(unittest.TestCase):\n"
        "    def test_nothing(self):\n"
        "        self.assertTrue(True)\n"
    ),
    "tests/elisp/qg-elisp-tests.el": "(require 'ert)\n(require 'helper)\n",
    "Makefile": "check:\n\tpython3 -I qg.py check\n",
    ".github/workflows/check.yml": "name: check\n\non: push\n",
    "README.md": "# fixture\n",
    "docs/usage.md": "# usage\n",
    "plans/change.md": "# change\n",
    "tests/fixtures/input.md": "# test input\n",
    "tests/fixtures/example/input.toml": 'message = "test input"\n',
    "tools.lock.toml": (GATE / "tools.lock.toml").read_text(encoding="utf-8"),
    "LICENSE": "AGPL-3.0\n",
    ".gitignore": "__pycache__/\n",
}
SHIPPED_WRAPPER = """\
def build(value):
    return render(value)


def render(value):
    return _format(value, 2)


def _format(value, indented):
    return value
"""


class ShippedPolicyTests(FixtureCase):
    """The gate's own policy measures shape across the tree."""

    def setUp(self) -> None:
        super().setUp()
        self.write_config(SHIPPED_POLICY)
        (self.repo / "a.py").unlink()
        for relative, content in SHIPPED_FILES.items():
            self.add_file(relative, content)
        self.commit_all("base")

    def test_shipped_lint_covers_every_code_class(self) -> None:
        config = load_config(self.repo)
        check = config.checks["lint"]
        self.assertEqual((check.adapter, check.layer, check.threshold), ("lint", "detail", 0))
        from quality_gate.lint import LintSpec

        spec = check.spec
        assert isinstance(spec, LintSpec)
        self.assertEqual(spec.load_path, ("quality_gate/elisp",))
        inventory_files, classes, _ = files.Inventory(self.repo, config).classify()
        self.assertEqual(len(inspect.signature(files.select_files).parameters), 5)
        selected, _names = files.select_files(
            config, check, inventory_files, classes, language_drivers(),
        )
        self.assertEqual({classes[path] for path in selected},
                         {"entry", "python", "test", "elisp", "elisp-suite", "hooks"})

    def run_shipped_shape(
        self, *args: str
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object], dict[str, object]]:
        result = self.run_qg_process(
            "check", "--json", "--only", "shape", "module-graph", *args, env=self.default_tool_env(),
        )
        document = self.parse_json(result)
        contract = self.check_by_id(document, "module-graph")
        self.assertEqual(contract["outcome"], "pass", output(result))
        self.assertIsNotNone(contract["budget_seconds"])
        self.assertNotIn("history", {check["id"] for check in report_rows(document, "checks")})
        self.assertEqual(report_value(document, "history", "status"), "measured")
        return result, document, self.check_by_id(document, "shape")

    def add_wrapper(self) -> str:
        self.add_file("quality_gate/mod.py", SHIPPED_WRAPPER)
        self.commit_all("add the wrapper")
        return self.git("rev-parse", "HEAD^").stdout.strip()

    def test_the_shipped_policy_fails_an_untested_wrapper_from_its_base(self) -> None:
        base = self.add_wrapper()
        result, _document, check = self.run_shipped_shape(
            "--diff-base", base
        )
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(check["outcome"], "fail")
        self.assertEqual(report_value(check, "measurement", "functions"), 3)
        self.assertEqual(
            [report_text(item["subject"]).split()[:2] for item in report_rows(check, "findings")],
            [
                ["CPF", "quality_gate/mod.py:_format"],
                ["CPF", "quality_gate/mod.py:render"],
                ["PTW-SU", "quality_gate/mod.py:render"],
                ["UNCALLED", "quality_gate/mod.py:build"],
            ],
        )
        self.assertEqual(
            report_value(check, "measurement", "base"), {"commit": base, "source": "--diff-base"}
        )

    def test_the_shipped_policy_finds_an_untested_wrapper_on_a_clean_tree(self) -> None:
        self.add_wrapper()
        self.assertEqual(self.git("status", "--porcelain").stdout, "")
        result, document, check = self.run_shipped_shape()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "rejected")
        self.assertEqual(check["outcome"], "fail")
        self.assertEqual(report_value(check, "measurement", "functions"), 3)
        self.assertIn("PTW-SU quality_gate/mod.py:render ", result.stderr)


MUTATIONS = {
    "CPF payoff": ("before is not None and before > shape.limit >= function.cc", "False"),
    "PTW-SU rule": (
        "            _single_call_site(shape, function) is not None",
        "            False",
    ),
    "SCC depth": ("if depth > shape.spec.max_chain", "if False"),
    "LTC rule": (
        "    if (\n"
        "        not shape.spec.clone_min_tokens <= run <= CLONE_MAX_TOKENS\n"
        "        or ratio < shape.spec.clone_similarity\n"
        "    ):",
        "    if True:",
    ),
    "PTW-SU every parameter forwarded": (
        "forwarding = sorted(named) != sorted(own)",
        "forwarding = False",
    ),
    "PTW-SU zero parameters": (
        "if not named or forwarding or plain:",
        "if forwarding or plain:",
    ),
    "PTW-SU callee is a parameter": (
        "if values is None or callee is None or callee in own:",
        "if values is None or callee is None:",
    ),
    "PTW-SU one statement": (
        "if len(statements) != 1:",
        "if False:",
    ),
    "LTC similarity": (
        "or ratio < shape.spec.clone_similarity",
        "or False",
    ),
    "LTC token cap": (
        "shape.spec.clone_min_tokens <= run <= CLONE_MAX_TOKENS",
        "shape.spec.clone_min_tokens <= run",
    ),
    "LTC ancestor": (
        "        second.name.startswith(first.name + \".\")\n"
        "        or first.name.startswith(second.name + \".\")",
        "        False",
    ),
    "changed scope judges the added": (
        "    return functions, added, added",
        "    return functions, added, functions",
    ),
}


class MutationTests(ShapeCase):
    """Removing one rule's condition lets that rule's failing fixture pass."""

    def mutated_gate(self, rule: str) -> Path:
        gate = self.fixture_gate()
        reader_guards = {
            "PTW-SU every parameter forwarded", "PTW-SU zero parameters",
            "PTW-SU callee is a parameter", "PTW-SU one statement",
        }
        module = gate / "quality_gate" / ("python_lang.py" if rule in reader_guards else "shape.py")
        source = module.read_text(encoding="utf-8")
        old, new = MUTATIONS[rule]
        self.assertEqual(source.count(old), 1, f"{rule}: target is not unique")
        module.write_text(source.replace(old, new), encoding="utf-8")
        return gate

    def run_copy(self, gate: Path) -> subprocess.CompletedProcess[str]:
        if gate == GATE:
            return self.run_qg_process("check", "--only", "shape")
        argv = [*self.python_prefix(), str(gate / "qg.py"), "--repo", str(self.repo)]
        return subprocess.run(
            [*argv, "check", "--only", "shape"],
            cwd=self.repo, env=self.env(), capture_output=True, text=True,
        )

    def assert_rule_dies_without_its_condition(self, rule: str) -> None:
        result = self.run_copy(self.gate)
        self.assertEqual(result.returncode, 1, output(result))
        mutated = self.run_copy(self.mutated_gate(rule))
        self.assertEqual(mutated.returncode, 0, output(mutated))
        self.assertIn("check: partial run passed", mutated.stdout)

    def assert_guard_keeps_its_fixture_passing(self, guard: str) -> None:
        """The fixture passes, and fails once the guard that holds it is gone."""
        result = self.run_copy(self.gate)
        self.assertEqual(result.returncode, 0, output(result))
        mutated = self.run_copy(self.mutated_gate(guard))
        self.assertEqual(mutated.returncode, 1, output(mutated))

    def test_cpf_needs_its_payoff(self) -> None:
        self.base_commit({"pkg/app.py": COMPLEX_BASE})
        self.commit({"pkg/app.py": CPF_FRAGMENT})
        self.assert_rule_dies_without_its_condition("CPF payoff")

    def test_ptw_su_needs_its_rule(self) -> None:
        self.base_commit({"pkg/app.py": PTW_BASE})
        self.commit({
            "pkg/app.py": PTW_WRAPPED,
            "tests/test_app.py": self.names_test("main"),
        })
        self.assert_rule_dies_without_its_condition("PTW-SU rule")

    def test_scc_needs_its_depth_limit(self) -> None:
        self.base_commit({"pkg/chain.py": "VALUE = 0\n"})
        self.commit({"pkg/chain.py": chain_module(6)})
        self.assert_rule_dies_without_its_condition("SCC depth")

    def test_ltc_needs_its_rule(self) -> None:
        self.base_commit({"pkg/app.py": "VALUE = 0\n"})
        self.commit({"pkg/app.py": LTC_DUPLICATE})
        self.assert_rule_dies_without_its_condition("LTC rule")

    def test_ptw_su_needs_every_parameter_forwarded(self) -> None:
        self.base_commit({"pkg/app.py": PTW_BASE})
        self.commit({
            "pkg/app.py": PTW_UNFORWARDED,
            "tests/test_app.py": self.names_test("main"),
        })
        self.assert_guard_keeps_its_fixture_passing(
            "PTW-SU every parameter forwarded"
        )

    def test_ptw_su_needs_a_forwarded_parameter(self) -> None:
        self.base_commit({"pkg/app.py": PTW_BASE})
        self.commit({"pkg/app.py": PTW_ZERO_PARAMETER})
        self.assert_guard_keeps_its_fixture_passing("PTW-SU zero parameters")

    def test_ptw_su_needs_the_callee_not_to_be_a_parameter(self) -> None:
        self.base_commit({"pkg/app.py": PTW_BASE})
        self.commit({"pkg/app.py": PTW_PARAMETER_CALLEE})
        self.assert_guard_keeps_its_fixture_passing(
            "PTW-SU callee is a parameter"
        )

    def test_ptw_su_needs_a_one_statement_body(self) -> None:
        self.base_commit({"pkg/app.py": PTW_BASE})
        self.commit({
            "pkg/app.py": PTW_MORE_THAN_ONE_STATEMENT,
            "tests/test_app.py": self.names_test("main"),
        })
        self.assert_guard_keeps_its_fixture_passing("PTW-SU one statement")

    def test_ltc_needs_its_similarity_bound(self) -> None:
        self.base_commit({"pkg/app.py": "VALUE = 0\n"})
        self.commit({"pkg/app.py": LTC_NEAR_MISS})
        self.assert_guard_keeps_its_fixture_passing("LTC similarity")

    def test_ltc_needs_its_token_cap(self) -> None:
        self.base_commit({"pkg/app.py": "VALUE = 0\n"})
        self.commit({"pkg/app.py": LTC_ABOVE_CAP})
        self.assert_guard_keeps_its_fixture_passing("LTC token cap")

    def test_ltc_needs_its_ancestor_exclusion(self) -> None:
        self.base_commit({"pkg/app.py": "VALUE = 0\n"})
        self.commit({"pkg/app.py": LTC_ANCESTOR})
        self.assert_guard_keeps_its_fixture_passing("LTC ancestor")

    def test_changed_scope_needs_to_judge_only_the_added(self) -> None:
        base = chain_module(6)
        self.base_commit({"pkg/chain.py": base})
        self.commit({"pkg/chain.py": base.replace(
            "first = value + 1", "first = value + 2"
        ).replace("total = value * 2", "total = value * 3")})
        self.assert_guard_keeps_its_fixture_passing(
            "changed scope judges the added"
        )


ORDINARY_CALLS_SOURCE = """\
class Parent:
    def run(self):
        return 1

    @classmethod
    def make(cls):
        return cls()


class Child(Parent):
    def dispatch(self):
        return self.run()


class Grandchild(Child):
    def run(self):
        return 2


def exercise(item: Child):
    return item.run()
"""


class DispatchResolutionTests(ShapeCase):
    def measured(self, sources: dict[str, str]) -> dict[str, FileIndex[_PythonFunction]]:
        for path, source in sources.items():
            self.add_file(path, source)
        return python_lang.measure_shape_facts(
            ShapeSources(self.repo, dict.fromkeys(sources),
                         suites=frozenset(path for path in sources if path.startswith("tests/")))
        )

    def test_super_init_links_to_its_own_base_across_files(self) -> None:
        indexes = self.measured({
            "base.py": "class Parent:\n    def __init__(self): pass\n",
            "unrelated.py": "class Unrelated:\n    def __init__(self): pass\n",
            "child.py": "from base import Parent\nclass Child(Parent):\n"
                        "    def __init__(self): super().__init__()\n",
        })
        sites = [site for site in indexes["child.py"].calls if site.name == "__init__"]
        self.assertEqual([site.definition for site in sites], ["base.py:Parent.__init__"])
        self.assertFalse(sites[0].unresolved)

    def test_constructors_link_to_their_own_init_across_files(self) -> None:
        indexes = self.measured({
            "first.py": "class First:\n    def __init__(self): pass\n",
            "second.py": "class Second:\n    def __init__(self): pass\n",
            "caller.py": "from first import First as Alias\nimport second as mod\n"
                         "import third\n"
                         "Alias()\nmod.Second()\nthird.Child()\n",
            "third.py": "from first import First\nclass Child(First): pass\n",
        })
        self.assertEqual(
            [site.definition for site in indexes["caller.py"].calls],
            ["first.py:First.__init__", "second.py:Second.__init__", "first.py:First.__init__"],
        )

    def test_package_attribute_needs_import_evidence(self) -> None:
        indexes = self.measured({
            "pkg/__init__.py": "",
            "pkg/loaded.py": "class Loaded:\n    def __init__(self): pass\n",
            "pkg/other.py": "class Other:\n    def __init__(self): pass\n",
            "dynamic/__init__.py": "def __getattr__(name): return dynamic_member(name)\n",
            "dynamic/unloaded.py": "class Unknown:\n    def __init__(self): pass\n",
            "caller.py": "import pkg.loaded\nfrom dynamic import unloaded\n"
                         "pkg.loaded.Loaded()\npkg.other.Other()\nunloaded.Unknown()\n",
        })
        self.assertEqual(
            [(site.definition, site.exact) for site in indexes["caller.py"].calls],
            [("pkg/loaded.py:Loaded.__init__", True), (None, False), (None, False)],
        )

    def test_import_cycles_do_not_prove_constructor_bindings(self) -> None:
        indexes = self.measured({
            "first.py": "from second import Target\n",
            "second.py": "from first import Target\n",
            "caller.py": "from first import Target\nTarget()\n",
        })
        site, = indexes["caller.py"].calls
        self.assertEqual((site.definition, site.exact, site.unresolved), (None, False, False))

    def test_captured_names_do_not_link_to_a_global_class(self) -> None:
        indexes = self.measured({"app.py": """\
class Target:
    def __init__(self): pass


def match_value(value):
    match value:
        case {"call": Target}:
            Target()


def catch_value():
    try:
        run()
    except Exception as Target:
        Target()
"""})
        matches = [site for site in indexes["app.py"].calls if site.target == "Target"]
        self.assertEqual([(site.definition, site.exact) for site in matches], [(None, False)] * 2)

    def test_global_rebinding_does_not_link_to_the_original_class(self) -> None:
        indexes = self.measured({"app.py": """\
class Target:
    def __init__(self): pass


def install(replacement):
    global Target
    Target = replacement


def call():
    Target()
"""})
        matches = [site for site in indexes["app.py"].calls if site.target == "Target"]
        self.assertEqual([(site.definition, site.exact) for site in matches], [(None, False)])

    def test_annotation_without_value_does_not_bind_a_construction_hook(self) -> None:
        indexes = self.measured({"app.py": """\
class Parent:
    def __init__(self): pass


class Child(Parent):
    __new__: object


Child()
"""})
        site, = indexes["app.py"].calls
        self.assertEqual((site.definition, site.unresolved), ("app.py:Parent.__init__", False))

    def test_super_uses_the_defining_class_to_mangle_private_names(self) -> None:
        indexes = self.measured({"app.py": """\
class Root:
    def __work(self): pass
    def _Child__work(self): pass


class Child(Root):
    def dispatch(self):
        super().__work()
        super()._Root__work()
"""})
        self.assertEqual(
            [site.definition for site in indexes["app.py"].calls if site.definition],
            ["app.py:Root._Child__work", "app.py:Root.__work"],
        )

    def test_super_does_not_skip_a_nonmethod_class_binding(self) -> None:
        indexes = self.measured({"app.py": """\
class Root:
    def work(self): pass


class Middle(Root):
    work = target


class Child(Middle):
    def dispatch(self):
        super().work()
"""})
        sites = [site for site in indexes["app.py"].calls if site.name == "work"]
        self.assertEqual([(site.definition, site.unresolved) for site in sites], [(None, True)])

    def test_inconsistent_orders_leave_construction_unresolved(self) -> None:
        indexes = self.measured({"app.py": """\
class Root: pass
class Other: pass
class Left(Root, Other): pass
class Right(Other, Root): pass
class Broken(Left, Right):
    def __init__(self): pass


Broken()
"""})
        site, = indexes["app.py"].calls
        self.assertEqual((site.definition, site.unresolved), (None, True))

    def test_super_in_a_diamond_is_reported_as_unresolved(self) -> None:
        self.base_commit({"pkg/app.py": "VALUE = 0\n"})
        self.commit({"pkg/app.py": """\
class Root:
    def work(self):
        return 1


class Left(Root):
    def dispatch(self):
        return super().work()


class Right(Root):
    def work(self):
        return 2


class Leaf(Left, Right):
    pass
"""})
        result, _document, check = self.run_shape()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(report_value(check, "measurement", "unresolved_calls"), [
            {"file": "pkg/app.py", "line": 8, "target": "work"},
        ])
        findings = [report_text(row["subject"]) for row in report_rows(check, "findings")]
        self.assertFalse(any("UNCALLED pkg/app.py:Right.work " in row for row in findings))
        indexes = python_lang.measure_shape_facts(ShapeSources(self.repo, {"pkg/app.py": None}))
        sites = [site for site in indexes["pkg/app.py"].calls if site.name == "work"]
        self.assertEqual([(site.definition, site.unresolved) for site in sites], [(None, True)])

    def test_super_reaches_one_definition_through_single_inheritance(self) -> None:
        indexes = self.measured({"app.py": """\
class Root(object):
    def work(self):
        return 1


class Left(Root):
    def dispatch(self):
        return super().work()


class Leaf(Left):
    pass


class Next(Leaf):
    pass
"""})
        self.assertEqual(
            [site.definition for site in indexes["app.py"].calls if site.name == "work"],
            ["app.py:Root.work"],
        )

    def test_nonstandard_constructors_are_unresolved(self) -> None:
        variants = {
            "new": "class Original:\n    def __new__(cls): return object()\n",
            "inherited new": "class Base:\n    def __new__(cls): return object()\n"
                             "class Original(Base):\n",
            "metaclass": "class Meta(type):\n    def __call__(cls): return object()\n"
                         "class Original(metaclass=Meta):\n",
            "decorator": "@decorate\nclass Original:\n",
            "external base": "from external import Ancestor\nclass Original(Ancestor):\n",
            "dynamic base": "class Original(choose()):\n",
            "subclass hook": "class Base:\n    def __init_subclass__(cls): pass\n"
                             "class Middle(Base): pass\nclass Original(Middle):\n",
            "type parameters": "class Original[T]:\n",
            "class keyword": "class Original(setting=True):\n",
        }
        for label, source in variants.items():
            with self.subTest(label=label):
                indexes = self.measured({
                    "app.py": source + "    def __init__(self): pass\nOriginal()\n",
                })
                sites = [site for site in indexes["app.py"].calls if site.target == "Original"]
                self.assertEqual(
                    [(site.definition, site.unresolved) for site in sites],
                    [(None, True)],
                )

    def test_unknown_descendant_order_makes_super_unresolved(self) -> None:
        indexes = self.measured({"app.py": """\
class Root:
    def work(self): pass


class Left(Root):
    def dispatch(self): super().work()


class Leaf(Left, choose_base()):
    pass
"""})
        sites = [site for site in indexes["app.py"].calls if site.name == "work"]
        self.assertEqual([(site.definition, site.unresolved) for site in sites], [(None, True)])

    def test_super_and_constructor_without_a_source_definition_are_exact(self) -> None:
        indexes = self.measured({"app.py": """\
class Item:
    def run(self):
        super().missing()


Item()
"""})
        sites = [site for site in indexes["app.py"].calls if site.target in ("missing", "Item")]
        self.assertEqual(
            [(site.dispatch_name, site.definition, site.exact, site.unresolved) for site in sites],
            [("missing", None, True, False), ("__init__", None, True, False)],
        )

    def test_ordinary_calls_have_no_exact_link_or_unresolved_report(self) -> None:
        indexes = self.measured({"app.py": ORDINARY_CALLS_SOURCE})
        self.assertEqual(
            [(site.caller, site.target, site.definition, site.exact, site.unresolved)
             for site in indexes["app.py"].calls],
            [
                ("app.py:Parent.make", "cls", None, False, False),
                ("app.py:Child.dispatch", "self.run", None, False, False),
                ("app.py:exercise", "item.run", None, False, False),
            ],
        )

    def test_unresolved_super_is_possible_use_in_production(self) -> None:
        self.base_commit()
        self.commit({"pkg/app.py": """\
class Base:
    def work(self, value):
        return process(value, 1)


class Child(Base, unknown_base()):
    def dispatch(self):
        super().work(2)
"""})
        check = self.run_shape()[2]
        self.assertEqual(report_value(check, "measurement", "unresolved_calls"), [
            {"file": "pkg/app.py", "line": 8, "target": "work"},
        ])
        findings = [report_text(row["subject"]) for row in report_rows(check, "findings")]
        self.assertFalse(any("pkg/app.py:Base.work " in row for row in findings))

    def test_super_class_requires_a_builtin_unbound_instance_method(self) -> None:
        tree = ast.parse("class Child:\n    def run(self):\n        pass\n")
        cls = tree.body[0]
        assert isinstance(cls, ast.ClassDef)
        method = cls.body[0]
        assert isinstance(method, ast.FunctionDef)
        outer = python_lang._GeneralityScope("app.py")
        class_scope = python_lang._GeneralityScope("app.py", outer, cls)
        method_scope = python_lang._GeneralityScope("app.py", class_scope, method)
        self.assertIs(python_lang._shape_super_class(method_scope), cls)
        self.assertIsNone(python_lang._shape_super_class(outer))
        static_tree = ast.parse("class Child:\n    @staticmethod\n    def run(self):\n        pass\n")
        static_cls = static_tree.body[0]
        assert isinstance(static_cls, ast.ClassDef)
        static_method = static_cls.body[0]
        assert isinstance(static_method, ast.FunctionDef)
        static_scope = python_lang._GeneralityScope(
            "app.py", python_lang._GeneralityScope("app.py", outer, static_cls), static_method,
        )
        self.assertIsNone(python_lang._shape_super_class(static_scope))
        no_argument_tree = ast.parse("class Child:\n    def run():\n        pass\n")
        no_argument_cls = no_argument_tree.body[0]
        assert isinstance(no_argument_cls, ast.ClassDef)
        no_argument_method = no_argument_cls.body[0]
        assert isinstance(no_argument_method, ast.FunctionDef)
        no_argument_scope = python_lang._GeneralityScope(
            "app.py",
            python_lang._GeneralityScope("app.py", outer, no_argument_cls),
            no_argument_method,
        )
        self.assertIsNone(python_lang._shape_super_class(no_argument_scope))
        outer.bindings["super"].append(None)
        self.assertIsNone(python_lang._shape_super_class(method_scope))
        del outer.bindings["super"]
        outer.bindings["*"].append(None)
        self.assertIsNone(python_lang._shape_super_class(method_scope))

    def test_exact_super_test_evidence_is_scoped_to_the_reached_definition(self) -> None:
        indexes = self.measured({
            "app.py": "class Base:\n    def work(self): pass\n"
                      "class Unrelated:\n    def work(self): pass\n",
            "tests/test_app.py": "from app import Base\nclass TestCase(Base):\n"
                                 "    def test_work(self): super().work()\n",
        })
        paths = {"tests/test_app.py"}
        consumers = shape._test_consumers(_ShapeIndexes(indexes, ()), paths)
        self.assertEqual(consumers["app.py:Base.work"], paths)
        self.assertNotIn("work", consumers)


if __name__ == "__main__":
    unittest.main()
