"""Tests for the shape adapter on Python: its six rules, keys, scope and messages.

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

The RFB fixtures cover alpha-renamed duplicates from 30 tokens upward,
reverse alphabetical source order, a reported false positive with
30 shared tokens at similarity 0.938, 18 shared tokens at full
similarity below the minimum, a renamed 62-token duplicate that the
clone check does not report, and a nested function that duplicates its
enclosing function. TABLE_BASE moves the decisions into one data table.
DECISION_AND_ADAPTER directly tests the decision function and its
thin adapter.

For the unused rule, DISPATCH_BASE routes three decisions through subscripts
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
import multiprocessing
import re
import resource
import subprocess
import tokenize
import unittest
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import replace
from functools import partial
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from typing import override

from support import (
    PARTIAL_EXIT,
    BASE_CONFIG,
    GATE,
    FixtureCase,
    _FixtureSources,
    assert_base_measurement,
    fixture_context,
    output,
    report_array,
    report_field,
    report_object,
    report_rows,
    report_text,
    report_value,
    shape_function,
    syntax_node,
)

from quality_gate import files, languages, policy, python_lang, runner, shape
from quality_gate.adapter_core import AdapterContext
from quality_gate.adapters import language_drivers, load_config
from quality_gate.files import _SHEBANG_LIMIT, SourceLanguage
from quality_gate.languages import (
    FileIndex,
    FunctionShape,
    ShapeSources,
)
from quality_gate.python_lang import (
    _PythonFunction,
    _inside_test,
    _normalised_tokens,
    _own_names,
    _references,
    _test_functions,
    _token_text,
    _wrapper,
    _wrapper_call,
)
from quality_gate.thresholds import Finding
from quality_gate.shape import (
    _added_lines,
    _after_path,
    _base_complexities,
    _chain_edges,
    _clone_finding,
    _clone_pairs,
    _cpf_findings,
    _cpf_targets,
    _findings,
    _hunks,
    _longest_common_run,
    _rfb_findings,
    _ptw_findings,
    _scc_findings,
    _ShapeIndexes,
    _ShapeInput,
    _ShapeSpec,
    _tree_selection,
    _uses,
)

__all__ = ()

CallSite = partial(languages.CallSite, namespace=SourceLanguage.PYTHON.call_namespace)


SHAPE_TABLE = "\n[checks.shape]\nadapter = \"shape\"\n"

TEST_CHECK = (
    "\n[checks.tests]\n"
    'adapter = "tests"\n'
    "[checks.tests.python]\n"
    'run = ["{python}", "-m", "unittest", "discover", "-s", "tests"]\n'
)

CRAP_CHECK = (
    "\n[checks.crap]\n"
    'adapter = "crap"\n'
    "[checks.crap.python]\n"
)

def shape_config(*, extra: str = "") -> str:
    return BASE_CONFIG + TEST_CHECK + CRAP_CHECK + SHAPE_TABLE + extra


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


process([], False)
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


main({})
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


main({})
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


main({}, True)
"""

RFB_DUPLICATE = """\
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

RFB_REVERSED = """\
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

RFB_NEAR_MISS = """\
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

RFB_BELOW_MINIMUM = """\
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

RFB_ABOVE_CLONE_MINIMUM = """\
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


def _second_class(entry):
    period = entry.get("period")
    mode = entry.get("mode")
    if period == "high":
        period = "lane--high"
    elif period == "low":
        period = "lane--low"
    else:
        period = "lane--quiet"
    if mode == "active":
        mode = "lane--active"
    elif mode == "rest":
        mode = "lane--rest"
    else:
        mode = "lane--ready"
    return period + mode


_first_class({})
_second_class({})
"""

RFB_ANCESTOR = """\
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


label("a")
label("b")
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


run("files")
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


ordered([1])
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


entry(1)
entry(2)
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


dispatch(None)
dispatch(None)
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


use(1)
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


entry(1)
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


edited(1)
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

    @override
    def setUp(self) -> None:
        super().setUp()
        self.write_config(shape_config())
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
        if "--diff-base" not in args:
            args = ("--diff-base", "HEAD^", *args)
        result, document = self.run_json("--only", "shape", *args)
        return result, document, self.check_by_id(document, "shape")

    def policy_base(self, revision: str = "HEAD^") -> dict[str, str]:
        """The measurement of the base the policy's revision resolves to."""
        return {
            "commit": self.git("rev-parse", revision).stdout.strip(),
            "source": "--diff-base",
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
        self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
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
        self.commit({"pkg/app.py": RFB_DUPLICATE})
        finding = self.rejected()
        self.assertIn(
            "RFB pkg/app.py:chip_class <-> pkg/app.py:lane_class", report_text(finding, "subject")
        )
        self.assertIn("34 normalised tokens, similarity 1.00", report_text(finding, "subject"))
        self.assertIn("limit at least 30 tokens at similarity 0.95", report_text(finding, "subject"))
        self.assertIn("expected no repeated function body", report_text(finding, "subject"))
        self.assertEqual(report_value(finding, "measurement", "rule"), "RFB")
        self.assertEqual(report_value(finding, "measurement", "longest"), 34)
        self.assertEqual(report_value(finding, "measurement", "ratio"), 1.0)
        self.assertEqual(report_value(finding, "measurement", "limit"), {
            "min_tokens": 30, "similarity": 0.95,
        })
        self.assertEqual(len(report_array(finding, "locations")), 2)

    def test_a_clone_pair_is_reported_in_source_order(self) -> None:
        self.base_commit({"pkg/app.py": "VALUE = 0\n"})
        self.commit({"pkg/app.py": RFB_REVERSED})
        finding = self.rejected()
        self.assertIn(
            "RFB pkg/app.py:lane_class <-> pkg/app.py:chip_class",
            report_text(finding, "subject"),
        )
        self.assertEqual(report_value(finding, "measurement", "first"), "pkg/app.py:lane_class")
        self.assertEqual(report_value(finding, "measurement", "second"), "pkg/app.py:chip_class")

    def test_a_near_duplicate_at_lower_similarity_passes(self) -> None:
        self.base_commit({"pkg/app.py": "VALUE = 0\n"})
        self.commit({"pkg/app.py": RFB_NEAR_MISS})
        check = self.accepted()
        self.assertEqual(report_value(check, "measurement", "added"), 2)

    def test_a_duplicate_below_the_token_minimum_passes(self) -> None:
        self.base_commit({"pkg/app.py": "VALUE = 0\n"})
        self.commit({"pkg/app.py": RFB_BELOW_MINIMUM})
        check = self.accepted()
        self.assertEqual(report_value(check, "measurement", "added"), 2)

    def test_a_renamed_duplicate_above_the_clone_minimum_fails(self) -> None:
        self.write_config(shape_config() + """
[checks.clones]
adapter = "clones"
""")
        self.base_commit({"pkg/app.py": "VALUE = 0\n"})
        self.commit({"pkg/app.py": RFB_ABOVE_CLONE_MINIMUM})
        result, document = self.run_json(
            "--only", "shape", "clones", "--diff-base", "HEAD^",
            env=self.default_tool_env(),
        )
        self.assertEqual(result.returncode, 1, output(result))
        clones_check = self.check_by_id(document, "clones")
        self.assertEqual(clones_check["outcome"], "pass", output(result))
        self.assertEqual(report_rows(clones_check, "findings"), [])
        shape_check = self.check_by_id(document, "shape")
        findings = report_rows(shape_check, "findings")
        self.assertEqual(len(findings), 1, output(result))
        finding = findings[0]
        self.assertIn(
            "RFB pkg/app.py:_first_class <-> pkg/app.py:_second_class",
            report_text(finding, "subject"),
        )
        self.assertIn("expected no repeated function body", report_text(finding, "subject"))
        self.assertEqual(report_value(finding, "measurement", "rule"), "RFB")
        self.assertGreater(report_field(finding, int, "measurement", "longest"), 50)
        self.assertEqual(report_value(finding, "measurement", "limit"), {
            "min_tokens": 30, "similarity": 0.95,
        })

    def test_a_duplicate_of_its_own_ancestor_passes(self) -> None:
        self.base_commit({"pkg/app.py": "VALUE = 0\n"})
        self.commit({"pkg/app.py": RFB_ANCESTOR})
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
        self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
        self.assertEqual(check["findings"], [])

    def test_a_tested_or_reused_same_file_helper_is_not_flagged(self) -> None:
        base = self.empty_base()
        self.commit({"pkg/app.py": same_file_split(3)})
        result, _document, _check = self.run_shape("--diff-base", base)
        self.assertEqual(result.returncode, 1, output(result))
        self.commit({"tests/test_app.py": self.names_test("step")})
        result, _document, check = self.run_shape("--diff-base", base)
        self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
        self.assertEqual(check["findings"], [])
        self.git("rm", "-q", "tests/test_app.py")
        self.commit({"pkg/app.py": same_file_split(3, callers=2)})
        result, _document, check = self.run_shape("--diff-base", base)
        self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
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


class DiffBaseTests(ShapeCase):
    """--diff-base names the change, and the measurement says which one."""

    @override
    def run_shape(
        self, *args: str
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object], dict[str, object]]:
        if "--diff-base" not in args:
            args = ("--diff-base", "HEAD", *args)
        return super().run_shape(*args)

    def test_base_content_read_error_names_the_check_and_path(self) -> None:
        self.base_commit({"pkg/app.py": PTW_BASE})
        base = self.git("rev-parse", "HEAD").stdout.strip()
        sources = shape.BaseSources(self.repo, base)
        with self.assertRaisesRegex(policy.GateError, r"^python-shape: base content for pkg/missing\.py:"):
            sources.blob("pkg/missing.py")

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
        assert_base_measurement(self, check, base)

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

    def test_the_same_split_with_a_test_naming_the_helper_passes(self) -> None:
        self.base_commit({"pkg/app.py": COMPLEX_BASE})
        base = self.override_base()
        self.commit({"pkg/app.py": CPF_FRAGMENT, "tests/test_app.py": QF12_TEST})
        result, _document, check = self.run_shape("--diff-base", base)
        self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
        self.assertEqual(check["outcome"], "pass")
        assert_base_measurement(self, check, base)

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
    def test_tree_scope_reports_the_untouched_long_chain(self) -> None:
        self.base_commit({"pkg/chain.py": chain_module(6)})
        self.commit({"notes.md": "# the chain is untouched\n"})
        finding = self.rejected()
        self.assertTrue(
            report_text(finding, "subject").startswith("SCC chain depth 7: "),
            finding["subject"],
        )
        self.assertEqual(report_value(finding, "measurement", "chain_depth"), 7)

    def test_tree_facts_report_untouched_findings(self) -> None:
        self.base_commit({
            "pkg/cpf.py": (
                "def helper(value):\n    return value\n\n\n"
                "def caller(value):\n    return helper(value) + 1\n\n\ncaller(1)\n"
            ),
            "pkg/ptw.py": PTW_WRAPPED,
            "pkg/chain.py": chain_module(6),
            "pkg/rfb.py": RFB_DUPLICATE,
        })
        self.commit({"notes.md": "# the tree is untouched\n"})
        result, _document, check = self.run_shape()
        self.assertEqual(result.returncode, 1, output(result))
        rules = {
            report_text(item, "measurement", "rule")
            for item in report_rows(check, "findings")
        }
        self.assertLessEqual({"CPF", "PTW-SU", "SCC", "RFB"}, rules)

    def test_an_untouched_helper_is_reported_with_and_without_a_diff_base(self) -> None:
        self.base_commit({
            "pkg/app.py": (
                "def helper(value):\n    return value\n\n\n"
                "def caller(value):\n    return helper(value) + 1\n\n\ncaller(1)\n"
            ),
        })
        self.commit({"notes.md": "# the helper is untouched\n"})
        for options in ((), ("--diff-base", "HEAD^")):
            with self.subTest(options=options):
                result, document = self.run_json("--only", "shape", *options)
                self.assertEqual(result.returncode, 1, output(result))
                self.assertEqual(document["decision"], "rejected")
                check = self.check_by_id(document, "shape")
                finding, = report_rows(check, "findings")
                self.assertIn("CPF pkg/app.py:helper", report_text(finding, "subject"))

    def test_removing_a_second_caller_rejects_the_untouched_helper(self) -> None:
        self.base_commit({
            "pkg/app.py": "def helper(value):\n    return value\n",
            "pkg/one.py": "from pkg.app import helper\nvalue = helper(1)\n",
            "pkg/two.py": "from pkg.app import helper\nvalue = helper(2)\n",
        })
        self.commit({"pkg/two.py": "from pkg.app import helper\nvalue = 2\n"})
        finding = self.rejected()
        self.assertIn("CPF pkg/app.py:helper", report_text(finding, "subject"))

    def test_deleting_a_caller_file_rejects_the_untouched_helper(self) -> None:
        self.base_commit({
            "pkg/app.py": "def helper(value):\n    return value\n",
            "pkg/one.py": "from pkg.app import helper\nvalue = helper(1)\n",
            "pkg/two.py": "from pkg.app import helper\nvalue = helper(2)\n",
        })
        self.git("rm", "-q", "pkg/two.py")
        self.commit_all("change")
        finding = self.rejected()
        self.assertIn("CPF pkg/app.py:helper", report_text(finding, "subject"))

    def test_removing_a_direct_test_rejects_the_untouched_helper(self) -> None:
        self.base_commit({
            "pkg/app.py": (
                "def helper(value):\n    return value\n\n\n"
                "def caller(value):\n    return helper(value) + 1\n\n\ncaller(1)\n"
            ),
            "tests/test_app.py": self.names_test("helper"),
        })
        self.commit({"tests/test_app.py": "import unittest\n"})
        finding = self.rejected()
        self.assertIn("CPF pkg/app.py:helper", report_text(finding, "subject"))


class CallSiteTests(ShapeCase):
    """A selected Python file counts its call sites whatever its name."""

    HELPER = "#!/usr/bin/env python3\nVALUE = 0\n"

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
        self.write_config(shape_config())
        self.base_commit({"pkg/app.py": PTW_BASE, "pkg/helper": self.caller()})
        self.commit({"pkg/app.py": PTW_WRAPPED})
        check = self.accepted()
        self.assertEqual(
            check["measurement"],
            {"functions": 2, "added": 1, "base": self.policy_base(), "split_helpers": {"python": 0}},
        )

    def test_the_helper_without_the_caller_is_single_use(self) -> None:
        self.write_config(shape_config())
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
    def run_config(self, extra: str = "") -> subprocess.CompletedProcess[str]:
        self.write_config(shape_config(extra=extra))
        return self.run_qg("check", "--only", "shape")

    def assert_config_error(self, result: subprocess.CompletedProcess[str], needle: str) -> None:
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn(needle, output(result))

    def test_an_unknown_key_is_a_configuration_error(self) -> None:
        result = self.run_config(extra="max_chain_length = 3\n")
        self.assert_config_error(result, "checks.shape.max_chain_length")
        self.assertIn("allowed keys", output(result))

    def test_the_policy_keys_are_parsed_with_their_defaults(self) -> None:
        result = self.run_qg("standard")
        self.assertEqual(result.returncode, 0, output(result))
        spec = load_config(self.repo).checks["shape"].spec
        self.assertEqual(spec, shape_spec())


def function_node(source: str) -> ast.FunctionDef:
    """The first function definition of a source snippet."""
    return syntax_node(ast.parse(source).body[0], ast.FunctionDef)


def shape_spec() -> _ShapeSpec:
    return _ShapeSpec(6, 30, 0.95)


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
            ShapeSources(
                Path.cwd(), sources, python_import_roots=(".",),
                suites=frozenset({"tests/test_app.py"}),
            ),
        )
        uses = _uses(_ShapeIndexes(indexes, ()), {helper.final_name})
        shape = _ShapeInput(
            (helper,), {}, (helper,), uses, shape_spec(), 6,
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

    def test_caller_sets_read_each_use_key_once(self) -> None:
        function = shape_function("def serve():\n    return 1\n")
        site = CallSite("serve", "serve", "client.py", 1, "first")
        resolved = replace(site, caller="second", definition=function.identity)
        calls = (site, resolved, replace(site, exact=True), replace(site, caller="third"))
        references = (replace(resolved, caller="fourth"), replace(site, definition="other.serve"))
        uses = shape._ShapeUses(calls={"serve": calls}, references={"serve": references})
        read = mock.Mock(wraps=languages.CallSite.use_key.__get__)
        with mock.patch.object(languages.CallSite, "use_key", property(read)):
            owners = shape._caller_sets(function, uses)
            plain = shape._caller_sets(replace(function, identity="serve"), uses)
        self.assertEqual(owners, ({"first"}, {"second"}, {"third"}, {"fourth"}))
        self.assertEqual(plain, ({"first"}, {"third"}))
        self.assertEqual(read.call_count, len(calls) + len(references))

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

    def test_cpf_targets_need_a_payoff_within_the_limit(self) -> None:
        paid = shape_function(RC_BASE.replace("target", "paid"))
        still_complex = shape_function(RC_SPLIT_BASE.replace("target", "still_complex"))
        facts = _ShapeInput(
            (paid, still_complex),
            {"pkg/app.py": {paid.identity: 7, still_complex.identity: 7}},
            (), shape._ShapeUses(), shape_spec(), 6,
        )
        self.assertEqual(_cpf_targets(facts), {paid.identity: (7, paid)})

    def test_chain_edges_ignore_callers_outside_the_candidates(self) -> None:
        head = shape_function("def head():\n    return 1\n")
        tail = shape_function("def tail():\n    return 2\n")
        outside = shape_function("def outside():\n    return 3\n")
        candidates = (head, tail, outside)
        facts = _ShapeInput(
            candidates, {}, (),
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
            shape_spec(), 6,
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

    def test_longest_common_run_matches_contiguous_suffix_lengths(self) -> None:
        repeated = ("x",) * 250
        for first, second in (
            ((), ()), ((), ("a",)), (("a",), ()), (("a",), ("b",)),
            (("a", "b"), ("a", "b")), (("a",) + repeated, ("b",) + repeated),
        ):
            previous = [0] * (len(second) + 1)
            best = 0
            for left in first:
                previous = [0] + [
                    previous[index] + 1 if left == right else 0
                    for index, right in enumerate(second)
                ]
                best = max(best, max(previous))
            self.assertEqual(_longest_common_run(first, second), best, (first, second))

    def test_longest_common_run_finds_a_discontiguous_run(self) -> None:
        self.assertEqual(
            _longest_common_run(("a", "b", "c", "d"), ("x", "b", "c", "y")),
            2,
        )
        self.assertEqual(_longest_common_run(("a", "b"), ("c", "d")), 0)

    def test_rules_accept_a_directly_tested_small_function(self) -> None:
        function = shape_function("def call(value):\n    return handler(value)\n")
        facts = _ShapeInput(
            (function,), {}, (function,),
            shape._ShapeUses(tests=frozenset({"call"})), shape_spec(), 6,
        )
        self.assertEqual(_ptw_findings(facts), [])
        self.assertEqual(_scc_findings(facts), [])
        self.assertEqual(_rfb_findings(facts), [])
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
            (first, second), {}, (), shape._ShapeUses(), shape_spec(), 6,
        )
        tokens = {first.identity: ("ID",), second.identity: ()}
        self.assertIsNone(_clone_finding(facts, first, second, tokens))

    def test_findings_are_in_subject_order(self) -> None:
        before = SimpleNamespace(subject="b")
        after = SimpleNamespace(subject="a")
        rules = (lambda shape: [before], lambda shape: [after])
        with mock.patch("quality_gate.shape.RULES", rules):
            self.assertEqual(_findings(mock.Mock()), [after, before])


class HelperInputTests(ShapeCase):
    """Direct tests of the adapter's git-backed steps."""

    def test_base_complexities_reduces_the_definitions(self) -> None:
        function = shape_function(RC_SPLIT_BASE)
        self.assertEqual(
            _base_complexities({"pkg/app.py": {function.identity: function}}),
            {"pkg/app.py": {function.identity: 7}},
        )

    def test_tree_selection_reads_every_and_added_function(self) -> None:
        index = python_lang._file_index(
            "pkg/app.py",
            "def first():\n    return 1\n\n\ndef second():\n    return 2\n",
        )
        diff = shape._Diff(
            frozenset({"pkg/app.py"}),
            {"pkg/app.py": frozenset({1})},
            frozenset(),
        )
        functions, added = _tree_selection({"pkg/app.py": index}, diff)
        self.assertEqual(
            [function.name for function in functions], ["first", "second"]
        )
        self.assertEqual([function.name for function in added], ["first"])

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
        self.write_config(shape_config())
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
        indexes = python_lang.measure_shape_facts(
            ShapeSources(self.repo, groups["python"], python_import_roots=(".",)),
        )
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
    "notes/change.md": "# change\n",
    "tests/fixtures/input.md": "# test input\n",
    "tests/fixtures/example/input.toml": 'message = "test input"\n',
    "tools.lock.toml": (GATE / "tools.lock.toml").read_text(encoding="utf-8"),
    "LICENSE": "AGPL-3.0\n",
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

    enforce_profile = True

    @override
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
                         {"python", "python-test", "lisp", "lisp-test", "bash"})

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
        self.assertEqual(report_value(check, "measurement", "functions"), 4)
        self.assertEqual(
            [report_text(item["subject"]).split()[:2] for item in report_rows(check, "findings")],
            [
                ["CPF", "quality_gate/mod.py:_format"],
                ["CPF", "quality_gate/mod.py:render"],
                ["PTW-SU", "quality_gate/mod.py:render"],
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
        self.assertEqual(report_value(check, "measurement", "functions"), 4)
        self.assertIn("PTW-SU quality_gate/mod.py:render ", result.stderr)


MUTATIONS = {
    "CPF payoff": ("before is not None and before > shape.limit >= function.cc", "False"),
    "PTW-SU rule": (
        "            _single_call_site(shape, function) is not None",
        "            False",
    ),
    "SCC depth": ("if depth > shape.spec.max_chain", "if False"),
    "RFB rule": (
        "    if (\n"
        "        run < shape.spec.clone_min_tokens\n"
        "        or ratio < shape.spec.clone_similarity\n"
        "    ):",
        "    if True:",
    ),
    "PTW-SU every parameter forwarded": (
        "forwarding = sorted(named) != sorted(own)",
        "forwarding = False",
    ),
    "PTW-SU zero parameters": (
        "if not named or forwarding:",
        "if forwarding:",
    ),
    "PTW-SU callee is a parameter": (
        "if values is None or callee is None or callee in own:",
        "if values is None or callee is None:",
    ),
    "PTW-SU one statement": (
        "if len(statements) != 1:",
        "if False:",
    ),
    "RFB similarity": (
        "or ratio < shape.spec.clone_similarity",
        "or False",
    ),
    "RFB ancestor": (
        "        second.name.startswith(first.name + \".\")\n"
        "        or first.name.startswith(second.name + \".\")",
        "        False",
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
            return self.run_qg_process("check", "--only", "shape", "--diff-base", "HEAD^")
        argv = [*self.python_prefix(), str(gate / "qg.py"), "--repo", str(self.repo)]
        return subprocess.run(
            [*argv, "check", "--only", "shape", "--diff-base", "HEAD^"],
            cwd=self.repo, env=self.env(), capture_output=True, text=True,
        )

    def assert_rule_dies_without_its_condition(self, rule: str) -> None:
        result = self.run_copy(self.gate)
        self.assertEqual(result.returncode, 1, output(result))
        mutated = self.run_copy(self.mutated_gate(rule))
        self.assertEqual(mutated.returncode, PARTIAL_EXIT, output(mutated))
        self.assertIn("no verdict on the change; run check --preflight --diff-base REV", mutated.stdout)

    def assert_guard_keeps_its_fixture_passing(self, guard: str) -> None:
        """The fixture passes, and fails once the guard that holds it is gone."""
        result = self.run_copy(self.gate)
        self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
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

    def test_rfb_needs_its_rule(self) -> None:
        self.base_commit({"pkg/app.py": "VALUE = 0\n"})
        self.commit({"pkg/app.py": RFB_DUPLICATE})
        self.assert_rule_dies_without_its_condition("RFB rule")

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

    def test_rfb_needs_its_similarity_bound(self) -> None:
        self.base_commit({"pkg/app.py": "VALUE = 0\n"})
        self.commit({"pkg/app.py": RFB_NEAR_MISS})
        self.assert_guard_keeps_its_fixture_passing("RFB similarity")

    def test_rfb_needs_its_ancestor_exclusion(self) -> None:
        self.base_commit({"pkg/app.py": "VALUE = 0\n"})
        self.commit({"pkg/app.py": RFB_ANCESTOR})
        self.assert_guard_keeps_its_fixture_passing("RFB ancestor")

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
            ShapeSources(self.repo, dict.fromkeys(sources), python_import_roots=(".",),
                         suites=frozenset(path for path in sources if path.startswith("tests/")))
        )

    def test_overload_registration_does_not_belong_to_the_implementation(self) -> None:
        index = self.measured({"convert.py": (
            "from typing import overload\n"
            "@overload\n@dispatch.register(int)\ndef convert(value: int = initial()) -> int: ...\n"
            "@overload\ndef convert(value: str) -> str: ...\n"
            "def convert(value):\n    return value\n"
        )})["convert.py"]
        self.assertEqual(
            [(site.target, site.caller) for site in index.calls],
            [("initial", None), ("dispatch.register", None)],
        )
        self.assertEqual([item.identity for item in index.functions], ["convert.py:convert"])

    def test_repeated_factories_link_their_own_constructors(self) -> None:
        index = self.measured({"factory.py": (
            "def make():\n    class Item:\n        def __init__(self): pass\n    return Item()\n"
        ) * 2})["factory.py"]
        self.assertEqual(
            [(site.caller, site.definition) for site in index.calls],
            [
                ("factory.py:make@1", "factory.py:make.Item.__init__@3"),
                ("factory.py:make@5", "factory.py:make.Item.__init__@7"),
            ],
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
        self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
        self.assertEqual(report_value(check, "measurement", "unresolved_calls"), [
            {"file": "pkg/app.py", "line": 8, "target": "work"},
        ])
        self.assertEqual(report_rows(check, "findings"), [])
        self.write_config(shape_config() + '\n[checks.unused]\nadapter = "unused"\n')
        unused_result, unused_document = self.run_json(
            "--only", "unused", env=self.default_tool_env(),
        )
        self.assertEqual(unused_result.returncode, 1, output(unused_result))
        unused = self.check_by_id(unused_document, "unused")
        unused_names = {
            report_text(row, "measurement", "name")
            for row in report_rows(unused, "findings")
        }
        self.assertNotIn("Right.work", unused_names)
        indexes = python_lang.measure_shape_facts(
            ShapeSources(self.repo, {"pkg/app.py": None}, python_import_roots=(".",)),
        )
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


RC_BASE = """\
def target(value):
    if value == 1:
        return 1
    return 0
"""

RC_RISEN = """\
def target(value):
    if value == 1:
        return 1
    if value == 2:
        return 2
    return 0
"""

RC_RENAMED = """\
def target(item):
    if item == 1:
        return 1
    return 0
"""

RC_RISEN_RENAMED = """\
def target(item):
    if item == 1:
        return 1
    if item == 2:
        return 2
    return 0
"""

RC_SPLIT_BASE = """\
def target(value):
    if value == 1:
        return 1
    if value == 2:
        return 2
    if value == 3:
        return 3
    if value == 4:
        return 4
    if value == 5:
        return 5
    if value == 6:
        return 6
    return 0
"""

RC_SPLIT_AFTER = """\
def target(value):
    if value == 1:
        return 1
    if value == 2:
        return 2
    return step(value)


def step(value):
    if value == 3:
        return 3
    if value == 4:
        return 4
    if value == 5:
        return 5
    if value == 6:
        return 6
    return 0
"""

RC_PROGRAM = """\
def moved(value):
    if value == 1:
        return 1
    if value == 2:
        return 2
    return 0
"""

RC_EMBEDDED = f"PROGRAM = {RC_PROGRAM!r}\n"



class SplitTests(ShapeCase):
    path = "pkg/app.py"
    moved = "def step(item):\n    if item:\n        return 2\n    return 0\n"
    caller = "def target(value):\n    return step(value) + step(value)\n"
    original = "def target(value):\n    if value:\n        return 1\n    return 0\n"

    def test_a_tested_split_over_the_limit_still_names_the_commit_and_totals(self) -> None:
        self.base_commit({self.path: RC_SPLIT_BASE})
        self.commit({self.path: RC_SPLIT_AFTER, "tests/test_app.py": self.names_test("step")})
        finding = self.rejected()
        self.assertEqual(finding["rule"], "shape/GSPLIT")
        self.assertEqual(report_value(finding, "measurement", "commit"), self.policy_base("HEAD")["commit"])
        self.assertIn("pkg/app.py:target", report_text(finding, "subject"))
        self.assertIn("pkg/app.py:step", report_text(finding, "subject"))
        self.assertIn("7 -> 8", report_text(finding, "subject"))

    def test_equal_total_fails_for_a_new_split_but_releases_an_old_one(self) -> None:
        self.base_commit({self.path: RC_RISEN})
        self.commit({self.path: self.caller + RC_BASE.replace("target", "step")})
        finding = self.rejected()
        self.assertIn("3 -> 3", report_text(finding, "subject"))
        self.commit({"notes.md": "published\n"})
        self.assertEqual(report_value(self.accepted(), "measurement", "split_helpers"), {"python": 1})

    def test_one_small_renamed_decision_across_a_chain_and_a_file_move(self) -> None:
        self.base_commit({self.path: self.original})
        middle = "def middle(number):\n    return step(number) + step(number)\n"
        self.commit({
            self.path: self.caller.replace("step", "middle") + middle,
            "pkg/util.py": self.moved,
        })
        origin = self.policy_base("HEAD")["commit"]
        self.git("mv", "pkg/util.py", "pkg/new.py")
        self.commit_all("move module")
        renamed = self.moved.replace("item", "quantity").replace("step", "renamed")
        self.commit({"pkg/new.py": renamed, self.path: self.caller.replace("step", "middle")
                     + middle.replace("step", "renamed")})
        finding = self.rejected()
        self.assertEqual(report_value(finding, "measurement", "commit"), origin)
        self.assertEqual(
            report_value(finding, "measurement", "helpers"), ["pkg/app.py:middle", "pkg/util.py:step"],
        )
        self.assertIn("2 -> 4", report_text(finding, "subject"))

    def test_moving_a_helper_out_of_a_surviving_module_keeps_the_split(self) -> None:
        library = "pkg/library.py"
        retained = "def keep():\n    return 7\n"
        self.base_commit({self.path: self.original, library: retained})
        self.commit({self.path: self.caller, library: retained + self.moved})
        origin = self.policy_base("HEAD")["commit"]
        self.commit({library: retained, "pkg/other.py": self.moved})
        self.assertEqual(report_value(self.rejected(), "measurement", "commit"), origin)

    def test_an_old_split_is_released_by_simplification_without_counting_unrelated_helpers(self) -> None:
        unrelated = "def other():\n    return 3\n"
        suffix = "\n    return other() + other()\n"
        self.base_commit({self.path: RC_RISEN.rstrip() + suffix + unrelated})
        caller = self.caller.rstrip() + suffix
        self.commit({self.path: caller + RC_RISEN.replace("target", "step") + unrelated})
        self.commit({"notes.md": "other change\n"})
        self.assertIn("3 -> 4", report_text(self.rejected(), "subject"))
        self.commit({self.path: caller + RC_BASE.replace("target", "step") + unrelated})
        self.assertEqual(report_value(self.accepted(), "measurement", "split_helpers"), {"python": 2})

    def test_an_unreadable_split_parent_names_the_file_instead_of_passing(self) -> None:
        self.base_commit({self.path: "def target(:\n"})
        self.commit({self.path: self.caller + self.moved})
        self.commit({"notes.md": "later\n"})
        result, _document, check = self.run_shape()
        self.assertEqual(check["outcome"], "unsupported", output(result))
        self.assertIn("pkg/app.py: not measured", report_text(check, "reason"))

    def test_reassigning_one_helper_keeps_the_sibling_split_with_its_caller(self) -> None:
        branch = "    if value:\n        return 1\n"
        self.base_commit({self.path: "def target(value):\n" + branch * 2 + "    return 0\n"})
        helpers = self.moved + self.moved.replace("step", "other")
        self.commit({self.path: "def target(value):\n    return step(value) or other(value)\n" + helpers})
        other = self.caller.replace("step", "other").replace("target", "separate")
        self.commit({self.path: self.caller.replace("+", "or") + other + helpers})
        finding = self.rejected()
        self.assertEqual(report_value(finding, "measurement", "helpers"), ["pkg/app.py:step"])

    def test_a_lookup_in_a_module_boolean_table_moves_a_crap_decision(self) -> None:
        table = "TABLE = {True: 1, False: 0}\n"
        original = "def target(value):\n    return TABLE[value]\n"
        helper = "def step(flag):\n    return TABLE[flag]\n"
        self.base_commit({self.path: table + original})
        self.commit({self.path: table + self.caller + helper})
        self.assertIn("2 -> 3", report_text(self.rejected(), "subject"))

    def test_preflight_judges_only_new_splits_even_when_old_callers_change(self) -> None:
        self.write_config('schema = 2\n\n[checks.shape]\nadapter = "shape"\n')
        untouched = self.original.replace("target", "next_target")
        self.base_commit({self.path: self.original + untouched})
        split = self.caller + self.moved
        self.commit({self.path: split + untouched})
        new = split.replace("target", "next_target").replace("step", "other")
        self.commit({self.path: split.replace("+", "-") + new})
        result, document = self.run_json("--preflight", "--diff-base", "HEAD^")
        self.assertEqual(result.returncode, 1, output(result))
        self.assertIn(
            "1 (GSPLIT in a preflight judges only the splits that the change makes)", output(result),
        )
        finding, = report_rows(self.check_by_id(document, "shape"), "findings")
        self.assertEqual(report_value(finding, "measurement", "function"), "pkg/app.py:next_target")

    def test_a_renamed_helper_keeps_its_origin_when_its_caller_also_takes_its_value(self) -> None:
        self.base_commit({self.path: self.original})
        self.commit({self.path: self.caller + self.moved})
        origin = self.policy_base("HEAD")["commit"]
        caller = self.caller.replace("    return", "    callback = step\n    return")
        self.commit({self.path: (caller + self.moved).replace("step", "renamed")})
        self.assertEqual(report_value(self.rejected(), "measurement", "commit"), origin)

    def test_incomplete_history_never_reports_a_clean_split_measurement(self) -> None:
        self.base_commit({self.path: self.original})
        self.commit({self.path: self.caller + self.moved})
        run = files.Repository.run
        for command, reply, reason in (
            ("blame", SimpleNamespace(stdout_text="", output_truncated=True), "incomplete blame"),
            ("blame", files.GitInspectionError("missing object", ["blame"]), "missing object"),
            ("cat-file", SimpleNamespace(stdout_text=""), "incomplete commit header"),
        ):
            inspect = mock.Mock(side_effect=[reply])
            with self.subTest(reason=reason), mock.patch.object(
                files.Repository, "run",
                lambda repo, args, what, expected=(0,), inspect=inspect, command=command: (
                    inspect() if args[0] == command else run(repo, args, what, expected=expected)
                ),
            ):
                result, _document, check = self.run_shape()
                self.assertEqual(check["outcome"], "unsupported", output(result))
                self.assertIn(f"pkg/app.py: not measured ({reason}", report_text(check, "reason"))

    def historical_reads(self) -> tuple[int, int]:
        from weakref import WeakSet
        from quality_gate import python_syntax

        alive: WeakSet[ast.stmt] = WeakSet()
        versions = peak = 0

        def observe(path: str, source: bytes | Path | str) -> python_syntax._PythonSource:
            nonlocal versions, peak
            parsed = python_syntax.read_python(path, source)
            if path == self.path and isinstance(source, bytes):
                versions += 1
                alive.add(parsed.tree.body[0])
                peak = max(peak, len(alive))
            return parsed

        with mock.patch.object(python_lang, "read_python", observe):
            result, _document, check = self.run_shape("--diff-base", "HEAD")
        self.assertGreaterEqual(peak, 2)
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(report_value(report_rows(check, "findings")[0], "rule"), "shape/GSPLIT")
        return versions, peak

    def test_the_same_files_keep_the_same_peak_of_trees_through_signature_edits(self) -> None:
        self.base_commit({self.path: self.original})
        self.commit({self.path: self.caller + self.moved})
        short_reads, short_peak = self.historical_reads()
        for name in ("number", "value", "data"):
            self.commit({self.path: self.caller + self.moved.replace("item", name)})
        long_reads, long_peak = self.historical_reads()
        self.assertGreater(long_reads, short_reads)
        self.assertEqual(long_peak, short_peak)

    def test_unrelated_edits_in_the_same_file_add_no_version_reads(self) -> None:
        self.base_commit({self.path: self.original})
        split = self.caller + self.moved
        self.commit({self.path: split})
        short_reads, _peak = self.historical_reads()
        for number in range(5):
            self.commit({self.path: split + f"OTHER = {number}\n"})
        self.assertEqual(self.historical_reads()[0], short_reads)


class SplitBatchTests(ShapeCase):
    """Many splits in one round of the history, each in its own file beside an edited neighbour."""

    original = SplitTests.original
    caller = SplitTests.caller
    moved = SplitTests.moved
    singles = ("show", "grep")

    def split_commits(self, count: int, neighbour: Callable[[int, int], str] | None = None) -> list[str]:
        edited = neighbour or (lambda number, version: f"def side{number}():\n    return {version}\n")
        numbers = range(count)
        self.base_commit({
            path: content for number in numbers for path, content in (
                (f"pkg/part{number}.py", self.original), (f"pkg/side{number}.py", edited(number, 1)),
            )
        })
        commits = []
        for number in numbers:
            self.commit({
                f"pkg/part{number}.py": (self.caller + self.moved).replace("step", f"step{number}"),
                f"pkg/side{number}.py": edited(number, 2),
            })
            commits.append(self.policy_base("HEAD")["commit"])
        self.commit({"notes.md": f"{count} splits\n"})
        return commits

    def history_starts(self, commits: list[str], workers: int) -> dict[str, int]:
        """Require the finding of every split and return the Git starts that read the history."""
        with mock.patch.object(runner.Workers, "default", return_value=workers):
            result, document, check = self.run_shape("--diff-base", "HEAD")
        self.assertEqual(result.returncode, 1, output(result))
        findings = report_rows(check, "findings")
        self.assertCountEqual(
            [report_value(row, "measurement", "commit") for row in findings], commits, output(result),
        )
        self.assertTrue(all("2 -> 3" in report_text(row, "subject") for row in findings))
        self.assertNotIn("refactor_unmeasured", report_object(check, "measurement"))
        operations = report_object(document, "commands", "checks", "shape", "operations")
        return {
            verb: report_field(operations, int, f"git {verb}", "starts") if f"git {verb}" in operations else 0
            for verb in (*self.singles, "cat-file", "diff", "diff-tree")
        }

    def test_more_commits_in_a_round_start_git_no_more_often(self) -> None:
        few = self.split_commits(3)
        first = self.history_starts(few, 3)
        self.assertEqual([first[verb] for verb in self.singles], [0, 0])
        many = self.split_commits(12)
        self.assertEqual(self.history_starts(many, 3), first)

    def observed_git(
        self, observe: Callable[[list[str], runner.RunResult], None],
    ) -> AbstractContextManager[object]:
        """Let OBSERVE see and change each Git result before the gate receives it."""
        launch = files.run

        def reply(
            argv: list[str], *, stdin: bytes | None = None, env: dict[str, str] | None,
            limits: runner.RunLimits,
        ) -> runner.RunResult:
            result = launch(argv, stdin=stdin, env=env, limits=limits)
            observe(argv, result)
            return result

        return mock.patch.object(files, "run", reply)

    def test_a_suspect_reply_is_discarded_and_only_its_commits_are_read_singly(self) -> None:
        commits = self.split_commits(4)
        whole = self.history_starts(commits, 2)
        self.assertEqual([whole[verb] for verb in self.singles], [0, 0])
        last_pair = re.compile(rb"[0-9a-f]{40}\0(?::[^\0]+\0[^\0]+\0)+\Z")
        damages: dict[str, Callable[[bytes], bytes]] = {
            "malformed": lambda reply: b"?" + reply[1:],
            "swapped": lambda reply: reply[len(reply) // 2:] + reply[:len(reply) // 2],
            "omitted": lambda reply: b"",
            "extra": lambda reply: reply + reply[:1],
            "cut": lambda reply: reply,
            "one pair omitted": partial(last_pair.sub, b""),
        }

        def damage(
            option: str, part: bytes, name: str, argv: list[str], result: runner.RunResult,
        ) -> None:
            if option in argv and part in result.stdout:
                result.stdout = damages[name](result.stdout)
                result.output_truncated = name == "cut"

        every = tuple(damages)[:5]
        for option, part, names, singles in (
            ("--batch-check", b" commit ", every, [8, 4]), ("--batch", b"\nparent ", every, [8, 4]),
            ("diff-tree", b"\0:", every, [8, 4]), ("--batch", b"def step0(", every, [4, 2]),
            ("diff-tree", b"\0:", ("one pair omitted",), [1, 1]),
        ):
            for name in names:
                with self.subTest(option=option, part=part, damage=name), self.observed_git(
                    partial(damage, option, part, name),
                ):
                    starts = self.history_starts(commits, 2)
                    self.assertEqual([starts[verb] for verb in self.singles], singles)

    def test_a_parseable_truncated_single_fallback_is_recorded_without_losing_peers(self) -> None:
        commits = self.split_commits(3)
        target = commits[0]
        target_pair = re.compile(rf"{target}\0(?::[^\0]+\0[^\0]+\0)+".encode("ascii"))

        def damage(
            case: tuple[str, str, bool, bool], argv: list[str], result: runner.RunResult,
        ) -> None:
            verb, marker, cut, strip_nul = case
            if "diff-tree" in argv and target.encode("ascii") in result.stdout:
                result.stdout = target_pair.sub(b"", result.stdout)
            elif verb in argv and any(marker in arg for arg in argv):
                if strip_nul:
                    result.stdout = result.stdout.removesuffix(b"\0")
                if cut:
                    result.output_truncated = True

        for case in (
            ("cat-file", target, True, False),
            ("diff", target, True, False),
            ("diff", target, False, True),
            ("show", f"{target}:pkg/part0.py", True, False),
        ):
            with self.subTest(case=case), self.observed_git(
                partial(damage, case),
            ), mock.patch.object(runner.Workers, "default", return_value=2):
                result, _document, check = self.run_shape("--diff-base", "HEAD")
                findings = report_rows(check, "findings")
                self.assertCountEqual(
                    [report_value(row, "measurement", "commit") for row in findings],
                    commits[1:], output(result),
                )
                unmeasured = report_rows(report_object(check, "measurement"), "refactor_unmeasured")
                self.assertEqual([report_text(row, "commit") for row in unmeasured], [target], output(result))

    def test_the_inherited_memory_limit_bounds_every_reply(self) -> None:
        megabyte = 1024 * 1024
        sizes = (3, 3, 3, 17)
        commits = self.split_commits(
            4, lambda number, version: f"SIDE = {version}\n".ljust(sizes[number] * megabyte, "\n"),
        )
        replies: list[int] = []

        def measure(argv: list[str], result: runner.RunResult) -> None:
            if "--batch" in argv:
                replies.append(len(result.stdout))

        limit = 112 * megabyte
        inherited = mock.patch.object(resource, "getrlimit", return_value=(limit, limit))
        with inherited, self.observed_git(measure):
            starts = self.history_starts(commits, 1)
        self.assertEqual([starts[verb] for verb in self.singles], [0, 1])
        self.assertEqual(len(replies), 3)
        self.assertLess(max(replies), limit // 7)

    def test_independent_files_are_blamed_at_the_same_time(self) -> None:
        commits = self.split_commits(2)
        context = multiprocessing.get_context("fork")
        arrived, met, both = context.Value("i", 0), context.Value("i", 0), context.Semaphore(0)

        def meet(argv: list[str], _result: runner.RunResult) -> None:
            if "blame" not in argv:
                return
            with arrived.get_lock():
                arrived.value += 1
                if arrived.value == 2:
                    both.release()
                    both.release()
            if both.acquire(timeout=10):
                with met.get_lock():
                    met.value += 1

        with self.observed_git(meet):
            self.history_starts(commits, 2)
        self.assertEqual(met.value, 2)


class RefactorComplexityTests(ShapeCase):
    def refactor_commit(
        self, files: dict[str, str | None], message: str = "refactor (change)",
    ) -> str:
        for relative, content in files.items():
            if content is None:
                (self.repo / relative).unlink()
            else:
                self.add_file(relative, content)
        self.commit_all(message)
        return self.git("rev-parse", "HEAD").stdout.strip()

    def rc_findings(self, check: dict[str, object]) -> list[dict[str, object]]:
        return [row for row in report_rows(check, "findings") if row["rule"] == "shape/RC"]

    def assert_rows(self, check: dict[str, object]) -> None:
        self.assertIn("refactor_commits", report_object(check, "measurement"))

    def assert_pass_row(
        self, check: dict[str, object], *, before: int = 3, after: int = 3,
    ) -> dict[str, object]:
        row, = report_rows(check, "measurement", "refactor_commits")
        self.assertEqual(
            (row["status"], row["total_before"], row["total_after"]),
            ("pass", before, after),
        )
        self.assertEqual(self.rc_findings(check), [])
        return row

    def test_refactor_rise_names_commit_totals_and_risen_function(self) -> None:
        self.base_commit({"pkg/app.py": RC_BASE})
        sha = self.refactor_commit({"pkg/app.py": RC_RISEN})
        result, _document, check = self.run_shape()
        self.assert_rows(check)
        self.assertEqual(result.returncode, 1, output(result))
        finding, = self.rc_findings(check)
        subject = report_text(finding, "subject")
        self.assertIn(sha, subject)
        self.assertIn("2 -> 3", subject)
        self.assertIn("rose pkg/app.py:target CC 2 -> 3", subject)
        self.assertEqual(report_value(finding, "measurement", "commit"), sha)
        self.assertEqual(
            (report_value(finding, "measurement", "total_before"),
             report_value(finding, "measurement", "total_after")),
            (2, 3),
        )
        self.assertEqual(
            report_rows(check, "measurement", "refactor_commits")[0]["status"], "fail",
        )

    def test_pure_split_fails_by_one_for_each_added_function(self) -> None:
        self.base_commit({"pkg/app.py": RC_SPLIT_BASE})
        self.refactor_commit({"pkg/app.py": RC_SPLIT_AFTER})
        _result, _document, check = self.run_shape()
        self.assert_rows(check)
        finding, = self.rc_findings(check)
        subject = report_text(finding, "subject")
        self.assertIn("total complexity 7 -> 8 exceeds parent total 7", subject)
        self.assertIn("added pkg/app.py:step CC 5", subject)

    def test_refactor_with_equal_total_passes_and_reports_its_row(self) -> None:
        self.base_commit({"pkg/app.py": RC_BASE})
        sha = self.refactor_commit({"pkg/app.py": RC_RENAMED}, "refactor (rename the parameter)")
        _result, _document, check = self.run_shape()
        self.assert_rows(check)
        self.assertEqual(check["outcome"], "pass", check)
        row = self.assert_pass_row(check, before=2, after=2)
        self.assertEqual(row["commit"], sha)

    def test_each_refactor_commit_is_judged_by_itself_among_other_subjects(self) -> None:
        self.base_commit({"pkg/app.py": RC_BASE})
        base = self.git("rev-parse", "HEAD").stdout.strip()
        first = self.refactor_commit({"pkg/app.py": RC_RISEN}, "refactor (add a branch)")
        second = self.refactor_commit({"pkg/app.py": RC_RISEN_RENAMED}, "refactor (rename it)")
        self.add_file("pkg/app.py", RC_RISEN)
        self.commit_all("fix (restore the branch)")
        _result, _document, check = self.run_shape("--diff-base", base)
        self.assert_rows(check)
        rows = {
            row["commit"]: row
            for row in report_rows(check, "measurement", "refactor_commits")
        }
        self.assertEqual(rows[first]["status"], "fail")
        self.assertEqual((rows[first]["total_before"], rows[first]["total_after"]), (2, 3))
        self.assertEqual(rows[second]["status"], "pass")
        self.assertEqual((rows[second]["total_before"], rows[second]["total_after"]), (3, 3))
        finding, = self.rc_findings(check)
        self.assertIn(first, report_text(finding, "subject"))
        self.assertNotIn(second, report_text(finding, "subject"))

    def test_fix_commits_do_not_trigger_the_refactor_rule(self) -> None:
        self.base_commit({"pkg/app.py": RC_BASE})
        base = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("pkg/app.py", RC_RISEN)
        self.commit_all("fix (add a branch)")
        self.refactor_commit({"pkg/app.py": RC_RISEN_RENAMED}, "refactor (rename it)")
        _result, _document, check = self.run_shape("--diff-base", base)
        self.assert_rows(check)
        self.assertEqual(check["outcome"], "pass", check)
        self.assert_pass_row(check)

    def assert_unmeasured_row(self, check: dict[str, object]) -> dict[str, object]:
        self.assert_rows(check)
        self.assertEqual(check["outcome"], "unsupported", check)
        row, = report_rows(check, "measurement", "refactor_commits")
        self.assertEqual(row["status"], "not measured")
        return row

    def test_dirty_tree_changes_are_not_judged_and_the_check_says_so(self) -> None:
        self.base_commit({"pkg/app.py": RC_BASE})
        base = self.git("rev-parse", "HEAD").stdout.strip()
        self.refactor_commit({"pkg/app.py": RC_RENAMED}, "refactor (rename it)")
        self.add_file("pkg/app.py", RC_RISEN)
        result, _document, check = self.run_shape("--diff-base", base)
        self.assert_rows(check)
        self.assertEqual(check["outcome"], "pass", check)
        self.assert_pass_row(check, before=2, after=2)
        self.assertEqual(report_value(check, "measurement", "working_tree", "judged"), False)
        self.assertIn("1 (working tree changes have no commit subject)", result.stderr)
        self.git("checkout", "--", "pkg/app.py")
        self.git("checkout", "-b", "other")
        other = self.refactor_commit({"pkg/app.py": RC_RISEN}, "fix (other branch)")
        self.git("checkout", "-")
        clean_result, _document, clean_check = self.run_shape("--diff-base", other)
        self.assertNotIn("working_tree", report_object(clean_check, "measurement"))
        self.assertNotIn("not judged by RC", clean_result.stderr)

    def test_moving_a_function_between_files_keeps_the_total(self) -> None:
        self.base_commit({"pkg/a.py": RC_PROGRAM})
        (self.repo / "pkg/a.py").unlink()
        self.add_file("pkg/b.py", RC_PROGRAM)
        self.commit_all("refactor (move the function)")
        _result, _document, check = self.run_shape()
        self.assert_rows(check)
        self.assertEqual(check["outcome"], "pass", check)
        self.assert_pass_row(check)

    def test_moving_from_a_test_into_production_counts_on_both_sides(self) -> None:
        self.base_commit({"tests/test_helper.py": RC_PROGRAM, "pkg/keep.py": "VALUE = 1\n"})
        (self.repo / "tests/test_helper.py").unlink()
        self.add_file("pkg/moved.py", RC_PROGRAM)
        self.commit_all("refactor (promote the helper)")
        _result, _document, check = self.run_shape()
        self.assert_rows(check)
        self.assertEqual(check["outcome"], "pass", check)
        self.assert_pass_row(check)

    def test_moving_production_code_into_a_test_still_counts_on_both_sides(self) -> None:
        self.base_commit({"pkg/app.py": RC_PROGRAM})
        (self.repo / "pkg/app.py").unlink()
        self.add_file("tests/test_moved.py", RC_PROGRAM)
        self.add_file("pkg/new.py", "def fresh():\n    return 1\n")
        self.commit_all("refactor (move the function into a test)")
        _result, _document, check = self.run_shape()
        self.assert_rows(check)
        finding, = self.rc_findings(check)
        subject = report_text(finding, "subject")
        self.assertIn("total complexity 3 -> 4 exceeds parent total 3", subject)
        self.assertIn("added pkg/new.py:fresh CC 1", subject)

    def test_extracting_an_edited_program_is_judged_by_total_alone(self) -> None:
        self.base_commit({"pkg/app.py": RC_EMBEDDED})
        self.refactor_commit({"pkg/app.py": None, "pkg/lib.py": RC_PROGRAM.replace("moved", "new")})
        _result, _document, check = self.run_shape()
        self.assert_pass_row(check)

    def test_hiding_a_growing_function_in_a_string_reports_the_literal(self) -> None:
        self.base_commit({"pkg/app.py": RC_BASE})
        self.refactor_commit({"pkg/app.py": f"VALUE = 1\nCODE = {RC_RISEN!r}\n"})
        _result, _document, check = self.run_shape()
        row, = report_rows(check, "measurement", "refactor_commits")
        self.assertEqual((row["total_before"], row["total_after"]), (2, 3))
        finding, = self.rc_findings(check)
        self.assertEqual(finding["location"], "pkg/app.py:2")

    def test_program_moving_from_a_test_string_into_production_counts(self) -> None:
        self.base_commit({"tests/test_prog.py": RC_EMBEDDED})
        self.refactor_commit({"tests/test_prog.py": None, "pkg/moved.py": RC_PROGRAM})
        _result, _document, check = self.run_shape()
        self.assert_pass_row(check)

    def test_refactor_ignores_a_program_in_an_unused_language(self) -> None:
        self.base_commit({"pkg/app.py": RC_BASE})
        self.refactor_commit({"pkg/app.py": RC_RENAMED + '\nCODE = "(defun answer () 42)"\n'})
        result, document = self.run_json(
            "--only", "shape", "--diff-base", "HEAD^",
            env={"PATH": self.restricted_path("git", "python3")},
        )
        self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
        self.assert_pass_row(self.check_by_id(document, "shape"), before=2, after=2)

    def test_untouched_host_counts_its_other_language_program_in_both_trees(self) -> None:
        self.base_commit({
            "pkg/app.py": RC_BASE,
            "pkg/host.py": (
                'import subprocess\nCODE = "(defun answer () 42)"\n'
                'subprocess.run(["emacs", "--eval", CODE])\n'
            ),
        })
        self.refactor_commit({"pkg/app.py": RC_RENAMED})
        _result, _document, check = self.run_shape()
        self.assert_pass_row(check)

    def test_unreadable_program_in_an_untouched_host_names_both_trees(self) -> None:
        program = "# coding: unknown-encoding\n" + RC_PROGRAM
        self.base_commit({"pkg/app.py": RC_BASE, "pkg/host.py": f"CODE = {program!r}\n"})
        self.refactor_commit({"pkg/app.py": RC_RENAMED})
        _result, _document, check = self.run_shape()
        row = self.assert_unmeasured_row(check)
        refusal, = report_rows(row, "unmeasured")
        self.assertEqual((refusal["path"], refusal["trees"]), ("pkg/host.py", ["parent", "commit"]))

    def test_unencodable_program_reports_its_host(self) -> None:
        self.base_commit({"pkg/host.py": "CODE = ''\n"})
        self.refactor_commit({
            "pkg/host.py": (
                "import subprocess\n"
                """CODE = '(defun answer () "\\ud800")'\n"""
                'subprocess.run(["emacs", "--eval", CODE])\n'
            ),
        })
        _result, _document, check = self.run_shape()
        row = self.assert_unmeasured_row(check)
        self.assertEqual(report_rows(row, "unmeasured")[0]["path"], "pkg/host.py")

    def test_unreadable_program_in_a_test_cannot_supply_move_evidence(self) -> None:
        program = "# coding: unknown-encoding\n" + RC_PROGRAM
        self.base_commit({"tests/test_prog.py": f"CODE = {program!r}\n"})
        self.refactor_commit({"tests/test_prog.py": None, "pkg/moved.py": RC_PROGRAM})
        _result, _document, check = self.run_shape()
        row = self.assert_unmeasured_row(check)
        refusal, = report_rows(row, "unmeasured")
        self.assertEqual((refusal["path"], refusal["trees"]), ("tests/test_prog.py", ["parent"]))

    def test_code_from_an_unreadable_former_place_is_new_code(self) -> None:
        self.base_commit({"old.txt": RC_PROGRAM})
        (self.repo / "old.txt").unlink()
        self.add_file("pkg/app.py", RC_PROGRAM)
        self.commit_all("refactor (extract the function)")
        _result, _document, check = self.run_shape()
        self.assert_rows(check)
        finding, = self.rc_findings(check)
        subject = report_text(finding, "subject")
        self.assertIn("total complexity 0 -> 3 exceeds parent total 0", subject)
        self.assertIn("added pkg/app.py:moved CC 3", subject)

    def test_unmeasurable_production_file_is_reported_not_measured_never_zero(self) -> None:
        self.base_commit({"pkg/app.py": RC_BASE})
        base = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("pkg/app.py", "def target(value):\n    if value:\n")
        self.commit_all("refactor (break it)")
        self.add_file("pkg/app.py", RC_BASE)
        self.commit_all("fix (repair it)")
        result, _document, check = self.run_shape("--diff-base", base)
        self.assert_rows(check)
        self.assertEqual(check["outcome"], "unsupported", check)
        self.assertIn("pkg/app.py: not measured", report_text(check, "reason"))
        row, = report_rows(check, "measurement", "refactor_commits")
        self.assertEqual(row["status"], "not measured")
        self.assertNotIn("total_before", row)
        self.assertNotIn("total_after", row)
        self.assertIn("pkg/app.py: not measured", result.stderr)

    def test_parent_tree_unmeasurable_file_is_reported_not_measured(self) -> None:
        self.base_commit({"pkg/app.py": RC_BASE})
        base = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("pkg/app.py", "def target(value):\n    if value:\n")
        self.commit_all("fix (break it)")
        self.add_file("pkg/app.py", RC_RENAMED)
        self.commit_all("refactor (repair it)")
        _result, _document, check = self.run_shape("--diff-base", base)
        row = self.assert_unmeasured_row(check)
        self.assertEqual(report_rows(row, "unmeasured")[0]["trees"], ["parent"])

    def test_merge_commit_keeps_each_branch_state_separate(self) -> None:
        self.base_commit({
            "pkg/w.py": "def weight(value):\n    return value\n",
            "pkg/a.py": "def alpha(value):\n    return value\n",
            "pkg/b.py": "def beta(value):\n    return value\n",
        })
        base = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file(
            "pkg/w.py",
            "def weight(value):\n    if value == 1:\n        return 1\n"
            "    if value == 2:\n        return 2\n    if value == 3:\n        return 3\n    return 0\n",
        )
        self.commit_all("fix (grow weight on main)")
        branch_a = self.refactor_commit(
            {"pkg/a.py": "def alpha(item):\n    return item\n"},
            "refactor (rename alpha)",
        )
        self.git("checkout", "-b", "side", base)
        self.add_file(
            "pkg/w.py",
            "def weight(value):\n    if value == 1:\n        return 1\n    return 0\n",
        )
        self.commit_all("fix (grow weight on side)")
        branch_b = self.refactor_commit(
            {"pkg/b.py": "def beta(item):\n    return item\n"},
            "refactor (rename beta)",
        )
        self.git("checkout", "-")
        self.git("merge", "--no-ff", "-X", "ours", "-m", "fix (merge side keeping main weight)", "side")
        _result, _document, check = self.run_shape("--diff-base", base)
        self.assert_rows(check)
        rows = {
            row["commit"]: row
            for row in report_rows(check, "measurement", "refactor_commits")
        }
        self.assertEqual(
            (rows[branch_a]["status"], rows[branch_a]["total_before"], rows[branch_a]["total_after"]),
            ("pass", 6, 6),
        )
        self.assertEqual(
            (rows[branch_b]["status"], rows[branch_b]["total_before"], rows[branch_b]["total_after"]),
            ("pass", 4, 4),
        )

    def test_same_name_in_test_and_production_does_not_credit_unrelated_code(self) -> None:
        self.base_commit({
            "tests/test_helper.py": (
                "def helper(value):\n    if value == 1:\n        return 1\n    return 0\n"
            ),
            "pkg/keep.py": "VALUE = 1\n",
        })
        (self.repo / "tests/test_helper.py").unlink()
        self.add_file(
            "pkg/app.py",
            "def helper(flag):\n    if flag:\n        return 9\n    return -1\n",
        )
        self.commit_all("refactor (replace helper)")
        _result, _document, check = self.run_shape()
        self.assert_rows(check)
        finding, = self.rc_findings(check)
        subject = report_text(finding, "subject")
        self.assertIn("total complexity 0 -> 2 exceeds parent total 0", subject)
        self.assertIn("added pkg/app.py:helper CC 2", subject)

    def test_unclassified_code_file_in_refactor_commit_is_reported_not_measured(self) -> None:
        self.base_commit({"pkg/app.py": RC_BASE, "pkg/lib.rs": "fn main() {}\n"})
        base = self.git("rev-parse", "HEAD").stdout.strip()
        self.refactor_commit({"pkg/lib.rs": "fn main() { let x = 1; }\n"}, "refactor (edit rust)")
        self.refactor_commit({"pkg/lib.rs": None}, "fix (remove rust)")
        _result, _document, check = self.run_shape("--diff-base", base)
        self.assert_unmeasured_row(check)
        self.assertIn("pkg/lib.rs: not measured", report_text(check, "reason"))

    def test_embedded_program_read_error_and_refusal_are_not_measured(self) -> None:
        from collections.abc import Mapping
        from quality_gate.comments import ReadError
        from quality_gate.files import DiffBase, DiffBaseOverride

        self.base_commit({"pkg/app.py": RC_EMBEDDED})
        base = self.git("rev-parse", "HEAD").stdout.strip()
        self.refactor_commit({"pkg/app.py": RC_EMBEDDED + "VALUE = 1\n"}, "refactor (touch host)")
        config = load_config(self.repo)
        drivers = dict(language_drivers())
        real_python = drivers["python"]
        real_shape = real_python.shape_facts
        assert real_shape is not None
        base_context = fixture_context(
            root=self.repo, config=config, check=config.checks["shape"],
            sources=_FixtureSources(
                files=["pkg/app.py"], inventory_files=["pkg/app.py"],
                classes={"pkg/app.py": "python"},
            ),
        )
        base_context = replace(
            base_context, base_override=DiffBaseOverride(base=DiffBase(base, "--diff-base")),
        )
        error_drivers = {
            **drivers,
            "python": replace(
                real_python,
                embedded_programs=lambda _src, _paths: (
                    [], [ReadError("pkg/app.py", "pkg/app.py: bad host")],
                ),
            ),
        }
        error_result = shape._run_shape(replace(base_context, language_drivers=error_drivers))
        self.assertEqual(error_result.outcome, "unsupported")
        self.assertIn("bad host", error_result.reason or "")

        def refusing_shapes(request: ShapeSources) -> Mapping[str, FileIndex[FunctionShape]]:
            if any(".__embedded_" in path for path in request.contents):
                raise ValueError("bad embedded program")
            return real_shape(request)

        refusal_drivers = {
            **drivers,
            "python": replace(real_python, shape_facts=refusing_shapes),
        }
        refusal_result = shape._run_shape(replace(base_context, language_drivers=refusal_drivers))
        self.assertEqual(refusal_result.outcome, "unsupported")
        self.assertIn("bad embedded program", refusal_result.reason or "")

    def test_malformed_git_records_raise_gate_error(self) -> None:
        from quality_gate.files import DiffBase, DiffBaseOverride

        self.base_commit({"pkg/app.py": RC_BASE})
        base = self.git("rev-parse", "HEAD").stdout.strip()
        self.refactor_commit({"pkg/app.py": RC_RENAMED}, "refactor (rename)")
        config = load_config(self.repo)
        context = replace(
            fixture_context(
                root=self.repo, config=config, check=config.checks["shape"],
                sources=_FixtureSources(
                    files=["pkg/app.py"], inventory_files=["pkg/app.py"],
                    classes={"pkg/app.py": "python"},
                ),
            ),
            base_override=DiffBaseOverride(base=DiffBase(base, "--diff-base")),
        )
        real_run = files.Repository.run
        truncated = SimpleNamespace(output_truncated=True, stdout_text="")
        with mock.patch.object(
            files.Repository, "run",
            lambda repo, args, what, expected=(0,): (
                truncated if args[0] == "log" else real_run(repo, args, what, expected=expected)
            ),
        ):
            result = shape._run_shape(context)
        self.assertIn("incomplete history", result.reason or "")
        malformed = SimpleNamespace(output_truncated=False, stdout_text="only-one-line")
        with mock.patch.object(
            files.Repository, "run",
            lambda repo, args, what, expected=(0,): (
                malformed if args[0] == "log" else real_run(repo, args, what, expected=expected)
            ),
        ):
            result = shape._run_shape(context)
        self.assertIn("malformed commit record", result.reason or "")
        real_records = files.Repository.records
        with mock.patch.object(
            files.Repository, "records",
            lambda repo, args, what: (
                ["only-header"] if "diff" in args else real_records(repo, args, what)
            ),
        ):
            result = shape._run_shape(context)
        self.assertIn("expected a path", result.reason or "")

    def test_refactor_merge_commit_and_empty_refactor_range_paths(self) -> None:
        self.base_commit({
            "pkg/a.py": "def alpha(value):\n    return value\n",
            "pkg/b.py": "def beta(value):\n    return value\n",
        })
        base = self.git("rev-parse", "HEAD").stdout.strip()
        self.git("checkout", "-b", "side", base)
        side = self.refactor_commit(
            {"pkg/b.py": "def beta(item):\n    return item\n"},
            "refactor (rename beta)",
        )
        self.git("checkout", "-")
        self.add_file("pkg/a.py", "def alpha(item):\n    return item\n")
        self.git("commit", "-am", "fix (rename alpha)")
        self.git("merge", "--no-ff", "--no-edit", "-m", "refactor (merge side)", "side")
        merge = self.git("rev-parse", "HEAD").stdout.strip()
        _result, _document, check = self.run_shape("--diff-base", base)
        self.assert_rows(check)
        rows = {
            row["commit"]: row
            for row in report_rows(check, "measurement", "refactor_commits")
        }
        self.assertEqual(
            (rows[merge]["status"], rows[merge]["total_before"], rows[merge]["total_after"]),
            ("pass", 2, 2),
        )
        self.assertEqual(
            (rows[side]["status"], rows[side]["total_before"], rows[side]["total_after"]),
            ("pass", 2, 2),
        )

if __name__ == "__main__":
    unittest.main()
