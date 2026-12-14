"""Tests for variant_dispatch: the VSD vocabularies and the TRIAL fallback rule."""
from __future__ import annotations

import ast
import subprocess
import unittest
from dataclasses import replace
from functools import partial
from unittest import mock

from support import (
    BASE_CONFIG,
    FixtureCase,
    _add_check_to_class,
    _FixtureSources,
    baseline_text,
    fixture_check,
    fixture_context,
    output,
    report_text,
    report_value,
    stub_check_result,
    syntax_node,
)
from support_json import report_object, report_rows

from quality_gate import adapters, elisp_lang, languages, python_lang, ratchet, shell_lang, variant_dispatch
from quality_gate.adapters import load_config
from quality_gate.files import DiffBase
from quality_gate.gate_result import CheckResult
from quality_gate.graph_evidence import Edge, GraphSource, ImportBinding
from quality_gate.json_input import JsonObject
from quality_gate.languages import shape_suites as _shape_suites
from quality_gate.runner import RunResult
from quality_gate.shape import Diff
from quality_gate.shell_syntax import GRAPH_SHELL_PARSER
from quality_gate.variant_dispatch import _variant_language

__all__ = ()


VARIANT_CHECK = "variant-dispatch"

LANGUAGE_RULE = (
    "\n[[rule]]\n"
    'pattern = "*.{suffix}"\n'
    'class = "python"\n'
    'reason = "additional variant dispatch fixture source"\n'
)


def variant_config(
    *, scope: str = "tree", base: str | None = None, extra: str = ""
) -> str:
    text = _add_check_to_class(BASE_CONFIG, "python", VARIANT_CHECK)
    table = (
        "\n[checks.variant-dispatch]\n"
        'adapter = "variant_dispatch"\n'
        'enforcement = "enforced"\n'
        f'scope = "{scope}"\n'
    )
    if base is not None:
        table += f'base = "{base}"\n'
    return text + table + extra


PY_COMPARE = """\
def first(kind):
    if kind == "alpha":
        return 1
    if kind == "beta":
        return 2
    return 0


def second(kind):
    if kind == "alpha":
        return 3
    if kind == "beta":
        return 4
    return 0
"""

PY_COMPARE_ONE = """\
def first(kind):
    if kind == "alpha":
        return 1
    if kind == "beta":
        return 2
    return 0
"""

PY_COMPARE_ONE_LITERAL = """\
def first(kind):
    if kind == "alpha":
        return 1
    return 0


def second(kind):
    if kind == "alpha":
        return 2
    return 0
"""

PY_LABEL_RESULT = """\
def label_result(kind):
    if kind == "alpha":
        return {"kind": "alpha", "value": 1}
    if kind == "beta":
        return {"kind": "beta", "value": 2}
    raise ValueError(kind)
"""

PY_ASSERT_RESULTS = """\
from app import label_result


def verify_labels():
    observed = label_result("alpha")
    assert observed["value"] == 1
    assert observed["kind"] == "alpha"
    assert "beta" != observed["kind"]
    observed = label_result("beta")
    assert observed["value"] == 2
    assert "beta" == observed["kind"]
    assert observed["kind"] != "alpha"
"""

PY_ASSERT_DISPATCH = """\


def choose_label(kind, make_first, make_second):
    assert {"alpha": make_first, "beta": make_second}[kind]() == "ready"
"""

PY_ASSERT_BRANCH = """\


def choose_label(kind, make_first, make_second, make_default):
    assert (
        make_first if kind == "alpha" else
        make_second if kind == "beta" else make_default
    )() == "ready"
"""

PY_ASSERT_HANDLER = """\


def choose_label(kind, make_first, make_second):
    try:
        assert kind == "alpha"
    except AssertionError:
        assert kind == "beta"
        return make_second()
    return make_first()
"""

PY_ASSERT_AFTER_CATCH = """\


def choose_label(kind, make_first, make_second):
    try:
        assert kind == "alpha"
    except AssertionError:
        pass
    else:
        return make_first()
    assert kind == "beta"
    return make_second()
"""

PY_ASSERT_CONTEXT = """\


def choose_label(kind, manager, make_first, make_second):
    with manager:
        assert kind == "alpha"
        return make_first()
    assert kind == "beta"
    return make_second()
"""

PY_IN = """\
def first(kind):
    if kind in ("alpha", "beta"):
        return 1
    return 0


def second(kind):
    if kind not in ("alpha", "beta"):
        return 2
    return 0
"""

PY_IN_ONE = """\
def first(kind):
    if kind in ("alpha", "beta"):
        return 1
    return 0
"""

PY_MATCH = """\
def first(kind):
    match kind:
        case "alpha":
            return 1
        case "beta":
            return 2
    return 0


def second(kind):
    match kind:
        case "alpha" | "beta":
            return 3
    return 0
"""

PY_MATCH_ONE = """\
def first(kind):
    match kind:
        case "alpha" | "beta":
            return 1
    return 0
"""

PY_DICT = """\
def first(kind):
    return {"alpha": 1, "beta": 2}[kind]


def second(kind):
    return {"alpha": 3, "beta": 4}.get(kind)
"""

PY_DICT_ONE = """\
def first(kind):
    return {"alpha": 1, "beta": 2}[kind]
"""

PY_MIXED_DICT = """\
def first(kind):
    return {"alpha": 1, "beta": 2, 0: 3}[kind]


def second(kind):
    return {"alpha": 3, "beta": 4, 0: 5}.get(kind)
"""

PY_MIXED_DICT_ONE = """\
def first(kind):
    return {"alpha": 1, 0: 2}[kind]


def second(kind):
    return {"alpha": 3, 0: 4}[kind]
"""

PY_CONSTANT_IN_DISPLAY = """\
def first():
    return "alpha" in ("alpha", "beta")


def second():
    return "alpha" in ("alpha", "beta")
"""

PY_CONSTANT_COMPARE = """\
def first():
    return "alpha" == "alpha"


def second():
    return "beta" == "beta"
"""

TABLE_DICT = 'TABLE = {"alpha": 1, "beta": 2}\nOTHER = {"alpha": 3, "beta": 4}\n'
TABLE_TUPLE = 'TABLE = ("alpha", "beta")\nOTHER = ("alpha", "beta")\n'
TABLE_LIST = "TABLE = ['alpha', 'beta']\nOTHER = ['alpha', 'beta']\n"
TABLE_SET = "TABLE = {'alpha', 'beta'}\nOTHER = {'alpha', 'beta'}\n"
TABLE_FROZENSET = (
    'TABLE = frozenset({"alpha", "beta"})\n'
    'OTHER = frozenset({"alpha", "beta"})\n'
)

TABLE_DICT_ONE = 'TABLE = {"alpha": 1, "beta": 2}\n'
TABLE_TUPLE_ONE = 'TABLE = ("alpha", "beta")\n'

TABLE_AND_FUNCTION = """\
TABLE = ("alpha", "beta")


def dispatch(kind):
    if kind == "alpha":
        return 1
    if kind == "beta":
        return 2
    return 0
"""

PY_NUMBERS = """\
def first(kind):
    if kind == 1:
        return 1
    if kind == 2:
        return 2
    return 0


def second(kind):
    if kind == "":
        return 3
    if kind == " ":
        return 4
    return 0
"""

THREE_OWNERS = """\
def first(kind):
    if kind == "alpha":
        return 1
    if kind == "beta":
        return 2
    return 0


def middle(kind):
    if kind == "alpha":
        return 3
    if kind == "beta":
        return 4
    if kind == "gamma":
        return 5
    if kind == "delta":
        return 6
    return 0


def last(kind):
    if kind == "gamma":
        return 7
    if kind == "delta":
        return 8
    return 0
"""


TRIAL_HEADER = """\
FORMATS = ("json", "csv")


def read_json(value) -> str:
    return value


def read_csv(value) -> str:
    return value


"""

TRIAL_OR = TRIAL_HEADER + """\
def load(value):
    return read_json(value) or read_csv(value)
"""
TRIAL_GUARD = TRIAL_HEADER + """\
def load(value):
    result = read_json(value)
    if result is None:
        result = read_csv(value)
    return result
"""
TRIAL_NOT = TRIAL_HEADER + """\
def load(value):
    result = read_json(value)
    if not result:
        result = read_csv(value)
    return result
"""
TRIAL_TRY = TRIAL_HEADER + """\
def load(value):
    try:
        return read_json(value)
    except ValueError:
        return read_csv(value)
"""
TRIAL_GUARD_ELSE = TRIAL_HEADER + """\
def load(value):
    result = read_json(value)
    if result is None:
        result = read_csv(value)
    else:
        result = None
    return result
"""
TRIAL_GUARD_TWO = TRIAL_HEADER + """\
def load(value):
    result = read_json(value)
    if result is None:
        result = read_csv(value)
        result = None
    return result
"""
TRIAL_OVERWRITTEN_TRY = TRIAL_HEADER + """\
def load(value):
    try:
        return read_json(value)
    except ValueError:
        result = read_csv(value)
        result = None
    return result
"""
TRIAL_NOT_CONSECUTIVE = TRIAL_HEADER + """\
def load(value):
    result = read_json(value)
    value = value
    if result is None:
        result = read_csv(value)
    return result
"""
TRIAL_OR_DISCARDED = TRIAL_HEADER + """\
def load(value):
    read_json(value) or read_csv(value)
    return "fixed"
"""
TRIAL_GUARD_DISCARDED = TRIAL_HEADER + """\
def load(value):
    result = read_json(value)
    if result is None:
        result = read_csv(value)
    return "fixed"
"""
TRIAL_TRY_DISCARDED = TRIAL_HEADER + """\
def load(value):
    try:
        read_json(value)
    except ValueError:
        read_csv(value)
    return "fixed"
"""
TRIAL_HARNESS = """\
FORMATS = ("dsh", "codex")


def dsh_run_values(records) -> str:
    return records


def codex_run_values(records) -> str:
    return records


def load(records):
    values = dsh_run_values(records)
    if values is None:
        values = codex_run_values(records)
    return values
"""


class VariantCase(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        self.write_config(variant_config())

    def run_variant(self) -> tuple[subprocess.CompletedProcess[str], dict[str, object], dict[str, object]]:
        result, document = self.run_json("--only", VARIANT_CHECK)
        return result, document, self.check_by_id(document, VARIANT_CHECK)

    def rejected(self) -> list[JsonObject]:
        result, _document, check = self.run_variant()
        self.assertEqual(result.returncode, 1, output(result))
        return report_rows(check, "findings")

    def accepted(self) -> dict[str, object]:
        result, _document, check = self.run_variant()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(check["findings"], [])
        return check

    def assert_vocabulary_literals(
        self, path: str, lines: list[int], table: str, *, owner_path: str | None = None,
    ) -> None:
        findings = self.rejected()
        self.assertEqual(len(findings), len(lines), findings)
        for finding, line in zip(findings, lines, strict=True):
            detail = report_object(finding, "measurement")
            self.assertEqual(detail["code"], "vocabulary-literal")
            self.assertEqual(detail["literal"], "alpha")
            self.assertEqual(detail["owner"], {"path": owner_path or path, "line": 1, "name": table})
            self.assertEqual(finding["location"], f"{path}:{line}")
            self.assertEqual(
                detail["message"],
                f'vocabulary-literal variant-dispatch: {path}:{line} uses "alpha" '
                f'outside its owning table {owner_path or path}:1 {table}. '
                "Read this value through its owning table.",
            )
            self.assertEqual(finding["subject"], detail["message"])

    def assert_check_error(self, needle: str) -> dict[str, object]:
        result, document, check = self.run_variant()
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(document["decision"], "error")
        self.assertEqual(check["outcome"], "error")
        self.assertIn(needle, report_text(document, "error"))
        return document

    def base_commit(self, files: dict[str, str]) -> None:
        for relative, content in files.items():
            self.add_file(relative, content)
        self.commit_all("base")

    def change(self, files: dict[str, str]) -> None:
        for relative, content in files.items():
            self.add_file(relative, content)
        self.commit_all("change")


class ComparisonTests(VariantCase):
    def test_two_functions_that_compare_the_same_literals_are_a_finding(self) -> None:
        self.add_file("pkg/app.py", PY_COMPARE)
        findings = self.rejected()
        self.assertEqual(len(findings), 1, findings)
        self.assertEqual(report_value(findings[0], "measurement", "literals"), ["alpha", "beta"])

    def test_one_function_is_not_a_finding(self) -> None:
        self.add_file("pkg/app.py", PY_COMPARE_ONE)
        self.accepted()

    def test_the_exact_message(self) -> None:
        self.add_file("pkg/app.py", PY_COMPARE)
        finding = self.rejected()[0]
        self.assertEqual(
            finding["subject"],
            'VSD variant-dispatch: "alpha", "beta" are listed in 2 places: '
            "pkg/app.py:1 first (function), pkg/app.py:9 second (function)\n"
            "Declare this vocabulary once, in one table, and read every "
            "per-variant difference through it.",
        )
        self.assertEqual(
            report_value(finding, "measurement", "owners"),
            [
                {
                    "path": "pkg/app.py",
                    "line": 1,
                    "name": "first",
                    "kind": "function",
                    "literals": ["alpha", "beta"],
                },
                {
                    "path": "pkg/app.py",
                    "line": 9,
                    "name": "second",
                    "kind": "function",
                    "literals": ["alpha", "beta"],
                },
            ],
        )

    def test_exactly_one_shared_literal_is_not_a_finding(self) -> None:
        self.add_file("pkg/app.py", PY_COMPARE_ONE_LITERAL)
        self.accepted()


class AssertionTests(VariantCase):
    def test_expected_results_do_not_own_dispatch_literals(self) -> None:
        self.add_file("app.py", PY_LABEL_RESULT)
        self.add_file("test_app.py", PY_ASSERT_RESULTS)
        self.add_file("observer.py", PY_ASSERT_RESULTS.replace(
            '    observed = label_result("alpha")',
            '    try:\n'
            '        observed = label_result("alpha")\n'
            '    except ValueError:\n'
            '        raise',
        ))
        self.accepted()

    def test_nested_and_exception_driven_dispatch_keep_their_literals(self) -> None:
        self.add_file("app.py", PY_LABEL_RESULT)
        for dispatch in (
            PY_ASSERT_DISPATCH, PY_ASSERT_BRANCH, PY_ASSERT_HANDLER,
            PY_ASSERT_AFTER_CATCH, PY_ASSERT_CONTEXT,
        ):
            with self.subTest(dispatch=dispatch):
                self.add_file("test_app.py", PY_ASSERT_RESULTS + dispatch)
                findings = self.rejected()
                self.assertEqual(len(findings), 1)
                measurement = findings[0]["measurement"]
                self.assertEqual(report_value(measurement, "literals"), ["alpha", "beta"])
                self.assertEqual(
                    [owner["name"] for owner in report_rows(measurement, "owners")],
                    ["label_result", "choose_label"],
                )


class InDisplayTests(VariantCase):
    def test_two_functions_that_test_the_same_display_are_a_finding(self) -> None:
        self.add_file("pkg/app.py", PY_IN)
        findings = self.rejected()
        self.assertEqual(report_value(findings[0], "measurement", "literals"), ["alpha", "beta"])

    def test_one_function_is_not_a_finding(self) -> None:
        self.add_file("pkg/app.py", PY_IN_ONE)
        self.accepted()


class MatchTests(VariantCase):
    def test_two_functions_with_case_literals_are_a_finding(self) -> None:
        self.add_file("pkg/app.py", PY_MATCH)
        self.assertEqual(len(self.rejected()), 1)

    def test_one_function_is_not_a_finding(self) -> None:
        self.add_file("pkg/app.py", PY_MATCH_ONE)
        self.accepted()


class InlineDictTests(VariantCase):
    def test_two_functions_with_inline_dicts_are_a_finding(self) -> None:
        self.add_file("pkg/app.py", PY_DICT)
        self.assertEqual(len(self.rejected()), 1)

    def test_one_function_is_not_a_finding(self) -> None:
        self.add_file("pkg/app.py", PY_DICT_ONE)
        self.accepted()

    def test_a_mixed_key_dict_contributes_its_two_string_keys(self) -> None:
        self.add_file("pkg/app.py", PY_MIXED_DICT)
        finding = self.rejected()[0]
        self.assertEqual(
            report_value(finding, "measurement", "literals"), ["alpha", "beta"]
        )

    def test_a_mixed_key_dict_with_one_string_key_contributes_nothing(self) -> None:
        self.add_file("pkg/app.py", PY_MIXED_DICT_ONE)
        self.accepted()


class ConstantSubjectTests(VariantCase):
    def test_a_constant_is_not_a_subject_of_a_membership_display(self) -> None:
        self.add_file("pkg/app.py", PY_CONSTANT_IN_DISPLAY)
        self.accepted()

    def test_a_constant_against_a_constant_is_not_a_subject(self) -> None:
        self.add_file("pkg/app.py", PY_CONSTANT_COMPARE)
        self.accepted()


class DeclaredTableTests(VariantCase):
    def test_two_dict_tables_are_a_finding(self) -> None:
        self.add_file("pkg/app.py", TABLE_DICT)
        self.assertEqual(len(self.rejected()), 1)

    def test_two_tuple_tables_are_a_finding(self) -> None:
        self.add_file("pkg/app.py", TABLE_TUPLE)
        self.assertEqual(len(self.rejected()), 1)

    def test_two_list_tables_are_a_finding(self) -> None:
        self.add_file("pkg/app.py", TABLE_LIST)
        self.assertEqual(len(self.rejected()), 1)

    def test_two_set_tables_are_a_finding(self) -> None:
        self.add_file("pkg/app.py", TABLE_SET)
        self.assertEqual(len(self.rejected()), 1)

    def test_two_frozenset_tables_are_a_finding(self) -> None:
        self.add_file("pkg/app.py", TABLE_FROZENSET)
        self.assertEqual(len(self.rejected()), 1)

    def test_one_dict_table_is_not_a_finding(self) -> None:
        self.add_file("pkg/app.py", TABLE_DICT_ONE)
        self.accepted()

    def test_one_tuple_table_is_not_a_finding(self) -> None:
        self.add_file("pkg/app.py", TABLE_TUPLE_ONE)
        self.accepted()

    def test_a_table_and_a_function_are_a_finding(self) -> None:
        self.add_file("pkg/app.py", TABLE_AND_FUNCTION)
        finding = next(row for row in self.rejected() if report_text(row, "subject").startswith("VSD"))
        kinds = [owner["kind"] for owner in report_rows(finding, "measurement", "owners")]
        self.assertEqual(kinds, ["table", "function"])

    def test_vocabulary_literal_uses_in_python(self) -> None:
        self.add_file("owner.py", 'TABLE = {"alpha": register("alpha"), "beta": 2}\n')
        self.add_file(
            "use.py",
            'import owner\n'
            'def run(kind="alpha"):\n'
            '    mapping = {"alpha": 1}\n'
            '    send(name="alpha")\n'
            '    kind == "alpha"\n'
            '    mapping.get(kind, "alpha")\n'
            '    match kind:\n'
            '        case {"alpha": value}: pass\n'
            '        case "alpha": pass\n'
            '    send(f"unknown alpha: {kind}", "unknown alpha")\n',
        )
        self.add_file("test_use.py", 'send("alpha")\n')
        self.assert_vocabulary_literals("use.py", [2, 3, 4, 5, 6, 8, 9], "TABLE", owner_path="owner.py")

    def test_vocabulary_literal_baseline_counts_uses_and_survives_line_shifts(self) -> None:
        baseline = "quality-gate-variant-dispatch.toml"
        self.write_config(variant_config(extra=f'baseline = "{baseline}"\n'))
        self.add_file(baseline, baseline_text([], check=VARIANT_CHECK, metric_version="variant-dispatch/3"))
        self.add_file("owner.py", TABLE_DICT_ONE)
        self.add_file("use.py", 'import owner\nsend("alpha", "alpha")\nsend("alpha")\n')
        finding, = self.rejected()
        self.assertEqual(finding["value"], 3)
        self.assertEqual(report_text(finding, "measurement", "message").split()[2], "use.py:2")
        entry = {"subject": finding["subject"], "bound": 3, "reason": "fixture exception"}
        self.add_file(
            baseline, baseline_text([entry], check=VARIANT_CHECK, metric_version="variant-dispatch/3"),
        )
        self.add_file("use.py", 'import owner\n\nsend("alpha", "alpha")\nsend("alpha")\n')
        result, _document, check = self.run_variant()
        self.assertEqual(result.returncode, 0, output(result))
        covered, = report_rows(check, "findings")
        self.assertTrue(covered["covered_by_baseline"])
        self.assertEqual(covered["location"], "use.py:3")
        self.add_file("use.py", 'import owner\n\nsend("alpha", "alpha")\nsend("alpha", "alpha")\n')
        result, _document, check = self.run_variant()
        self.assertEqual(result.returncode, 1, output(result))
        blocked, = report_rows(check, "findings")
        self.assertFalse(blocked["covered_by_baseline"])
        self.assertIn('use.py:4 uses "alpha" outside its owning table owner.py:1 TABLE', result.stderr)


class VocabularyLiteralTests(VariantCase):
    def test_repeated_literal_uses_are_counted_with_a_source_witness(self) -> None:
        self.add_file("owner.py", TABLE_DICT_ONE)
        self.add_file("use.py", 'import owner\n\nsend("alpha", "alpha")\nsend("alpha")\n')
        findings = self.rejected()
        self.assertEqual({row["location"]: row["value"] for row in findings}, {"use.py:3": 2, "use.py:4": 1})
        for row in findings:
            witness = report_text(row, "measurement", "message")
            self.assertIn(
                f'{row["location"]} uses "alpha" outside its owning table owner.py:1 TABLE', witness,
            )

    def setUp(self) -> None:
        super().setUp()
        self.write_config(variant_config(extra=LANGUAGE_RULE.format(suffix="el")))
        self.add_file("init.el", ";; Emacs Lisp fixture\n")

    def test_keywords_neither_declare_nor_match_members(self) -> None:
        self.add_file(
            "views.el",
            '(defconst fields \'((:eval . string) (alpha . 1) (beta . 2)))\n'
            '(defconst labels \'(":type" "gamma"))\n'
            '(list ":eval" :type)\n',
        )
        self.assertEqual(report_value(self.accepted(), "measurement", "owners"), 2)

    def test_lisp_truth_and_nil_neither_declare_nor_match_members(self) -> None:
        self.add_file(
            "views.el",
            '(defconst flags \'(t nil alpha beta))\n'
            '(defconst labels \'("nil" "t" "gamma"))\n'
            '(list \'((t . default) (nil . default)))\n',
        )
        self.assertEqual(report_value(self.accepted(), "measurement", "owners"), 2)

    def test_one_character_keys_neither_declare_nor_match_members(self) -> None:
        self.add_file(
            "keys.py",
            'KEYS = {"g": 1, "go": 2}\n'
            'COMMANDS = {"r": 0, "refresh": 1, "exit": 2}\n'
            'bind("g", refresh)\nbind("r", refresh)\n',
        )
        self.assertEqual(report_value(self.accepted(), "measurement", "owners"), 1)

    def test_a_module_without_a_dependency_cannot_copy_the_table(self) -> None:
        self.add_file("packages.el", "(defconst recipes '(vterm straight))\n")
        self.add_file("clipboard.el", "(require 'vterm)\n")
        self.add_file("owner.py", TABLE_DICT_ONE + "import view\n")
        self.add_file("view.py", 'send("alpha")\n')
        self.accepted()

    def test_arguments_to_table_readers_are_accepted(self) -> None:
        self.add_file(
            "transport.el",
            "(defconst transports '((pipe . ssh) (term . terminal)))\n"
            "(defun transport-get (kind) (cdr (assq kind transports)))\n"
            "(provide 'transport)\n",
        )
        self.add_file("session.el", "(require 'transport)\n(transport-get 'pipe)\n")
        self.add_file(
            "owner.py",
            TABLE_DICT_ONE + 'def lookup(kind):\n    return TABLE[kind]\n'
            'def forward(kind):\n    return lookup(kind)\n'
            'lookup("alpha")\n',
        )
        self.add_file("use.py", 'import owner as options\noptions.lookup("alpha")\n')
        self.accepted()
        self.add_file(
            "use.py",
            'from owner import lookup as choose, forward\nchoose("alpha")\nforward("alpha")\n',
        )
        self.assert_vocabulary_literals("use.py", [3], "TABLE", owner_path="owner.py")

    def test_a_dependent_python_comparison_reports_the_reachable_owner(self) -> None:
        self.add_file("owner.py", TABLE_DICT_ONE)
        self.add_file("reader.py", "import owner\n")
        self.add_file("other.py", 'def matches(value):\n    return value == "alpha"\n')
        self.add_file("use.py", 'import reader\n\ndef matches(value):\n    return value == "alpha"\n')
        self.assert_vocabulary_literals("use.py", [4], "TABLE", owner_path="owner.py")

    def test_a_dependent_lisp_comparison_reports_the_reachable_owner(self) -> None:
        self.add_file("owner.el", "(defconst variants '(alpha beta))\n(provide 'owner)\n")
        self.add_file("other.el", "(defun matches (value) (eq value 'alpha))\n")
        self.add_file("use.el", "(require 'owner)\n(defun matches (value) (eq value 'alpha))\n")
        self.assert_vocabulary_literals("use.el", [2], "variants", owner_path="owner.el")


class FixedPythonPositionsTests(VariantCase):
    """Check fixed Python operand roles through the normal adapter."""

    def test_fixed_arguments_preserve_a_dependent_comparison(self) -> None:
        self.add_file("alpha.py", TABLE_DICT_ONE)
        for expression in (
            "import alpha",
            'raise ValueError("alpha")',
            'class BuildFailure(Exception): pass\nBuildFailure("alpha")',
            'print("alpha")',
            'log.warning("alpha")',
            'log.getLogger(__name__).info("alpha")',
            'logger = log.getLogger(__name__)\nlogger.error("alpha")',
            'process.run("alpha")',
            'process.run(args="alpha")',
            'process.run(["alpha"])',
        ):
            with self.subTest(expression=expression):
                self.add_file(
                    "use.py",
                    "import alpha\nimport logging as log\nimport subprocess as process\n"
                    f"{expression}\n"
                    'print(value == "alpha")\n',
                )
                self.assert_vocabulary_literals(
                    "use.py", [5 + expression.count("\n")], "TABLE", owner_path="alpha.py",
                )

    def test_unknown_calls_preserve_literals_even_in_a_raise(self) -> None:
        self.add_file("owner.py", TABLE_DICT_ONE)
        self.add_file(
            "use.py",
            'import owner\nraise factory("alpha")\nclient.info("alpha")\nprint("alpha")\n',
        )
        self.assert_vocabulary_literals("use.py", [2, 3], "TABLE", owner_path="owner.py")


class DriverLanguageTests(VariantCase):
    """Take a language's vocabulary rules from its driver record alone."""

    def run_language(self, record: languages.Language, files: dict[str, str]) -> list[JsonObject]:
        for relative, content in files.items():
            self.add_file(relative, content)
        config = load_config(self.repo)
        paths = sorted(files)
        context = replace(
            fixture_context(
                root=self.repo, config=config, check=config.checks[VARIANT_CHECK],
                sources=_FixtureSources(files=paths),
            ),
            language_drivers={**adapters.language_drivers(), "lua": record},
        )
        with mock.patch("quality_gate.variant_dispatch.select_files", return_value=(paths, [])):
            result = variant_dispatch._run_variant_dispatch(context)
        return report_rows(result.to_json(), "findings")

    def test_a_language_declares_its_fixed_positions_through_its_driver(self) -> None:
        record = replace(
            adapters.language_drivers()[languages.PYTHON], module_edges=None,
            fixed_positions={"message": frozenset({"report"})},
        )
        source = TABLE_DICT_ONE + 'report("alpha")\nprint("alpha")\n'
        findings = self.run_language(record, {"use.lua": source})
        self.assertEqual([report_text(row, "location") for row in findings], ["use.lua:3"])
        undeclared = self.run_language(replace(record, fixed_positions=None), {"use.lua": source})
        self.assertEqual([report_text(row, "location") for row in undeclared], ["use.lua:2", "use.lua:3"])

    def test_a_file_without_bindings_resolves_the_whole_qualified_name(self) -> None:
        reader = 'def lookup(kind):\n    return TABLE[kind]\n'
        self.add_file("use.py", TABLE_DICT_ONE + reader + 'lookup("alpha")\nlookup.other("alpha")\n')
        self.assert_vocabulary_literals("use.py", [5], "TABLE")

    def test_a_sourced_scope_language_resolves_tables_through_its_closure(self) -> None:
        def sourced(_graph: GraphSource, sources: list[str], _prepared: object) -> list[Edge]:
            return [Edge("use.lua", "near.lua", 1, kind="source")] if "use.lua" in sources else []

        files = {
            "far.lua": 'FAR = {"alpha": 1, "beta": 2}\n',
            "near.lua": 'NEAR = {"alpha": 1, "gamma": 2}\n',
            "use.lua": 'send("alpha")\n',
        }
        record = replace(
            adapters.language_drivers()[languages.PYTHON], module_edges=sourced,
            table_scope=languages.TableScope.SOURCED,
        )
        findings = self.run_language(record, files)
        owners = [report_text(row, "measurement", "owner", "path") for row in findings]
        self.assertEqual([report_text(row, "location") for row in findings], ["use.lua:1"])
        self.assertEqual(owners, ["near.lua"])
        repository = replace(record, table_scope=languages.TableScope.REPOSITORY)
        self.assertEqual(self.run_language(repository, files), [])


class VocabularyReferenceTests(unittest.TestCase):
    def test_binding_targets_follow_import_aliases_and_stop_at_a_cycle(self) -> None:
        bindings = [
            ImportBinding("use.py", "api.py", ("options",), ()),
            ImportBinding("api.py", "owner.py", ("choose",), ("lookup",)),
            ImportBinding("api.py", "alias.py", ("loop",), ("loop",)),
            ImportBinding("alias.py", "api.py", ("loop",), ("loop",)),
        ]
        references = variant_dispatch._VocabularyReferences([], bindings, {})
        definition = ("owner.py", "lookup")
        self.assertEqual(
            references._binding_targets("use.py", ("options", "choose"), {definition}), {definition},
        )
        self.assertEqual(references._binding_targets("use.py", ("options", "loop"), {definition}), set())


class LispDispatchTests(VariantCase):
    def setUp(self) -> None:
        super().setUp()
        self.write_config(variant_config(extra=LANGUAGE_RULE.format(suffix="el")))

    def test_repeated_branches(self) -> None:
        self.add_file(
            "dispatch.el",
            "(defun first (kind) (cond ((eq kind 'alpha) 1) ((eq kind 'beta) 2)))\n"
            "(defun second (kind) (pcase kind ('alpha 3) ('beta 4)))\n",
        )
        finding = self.rejected()[0]
        self.assertEqual(report_value(finding, "measurement", "literals"), ["alpha", "beta"])

    def test_environment_binding_names_are_data(self) -> None:
        self.add_file(
            "dispatch.el",
            '(defun my/packages-git (&rest arguments)\n'
            '  (with-environment-variables (("GIT_OPTIONAL_LOCKS" "0"))\n'
            '    (with-temp-buffer\n'
            '      (apply #\'process-file "git" nil \'(t t) nil arguments))))\n',
        )
        self.accepted()

    def test_fixed_arguments_preserve_a_dependent_copy(self) -> None:
        self.add_file("owner.el", "(defconst variants '(alpha beta))\n(provide 'owner)\n")
        lines = ["(require 'owner)"]
        send_lines: list[int] = []
        for expression in (
            '(declare-function install "alpha")',
            "(require 'alpha nil t)",
            "(featurep 'alpha)",
            "(provide 'alpha)",
            '(message "Patching %s" "alpha")',
            '(error "%s failed" "alpha")',
            '(user-error "%s failed" "alpha")',
            '(format "Patching %s" "alpha")',
            '(warn "%s failed" "alpha")',
            '(signal \'patch-error (list "alpha"))',
            '(executable-find "alpha")',
            '(process-file "alpha" nil nil nil)',
            '(apply #\'process-file "alpha" nil \'(t t) nil arguments)',
            '(funcall #\'process-file "alpha" nil nil nil)',
            '(start-process "job" nil "alpha")',
            "(make-process :connection-type 'alpha)",
            "(make-network-process :type 'alpha)",
            "(start-process name buffer program :mode 'alpha)",
            '(setq tabulated-list-format (vector (list "alpha" 1 t)))',
            '(setq tabulated-list-sort-key (cons "alpha" nil))',
        ):
            lines.extend((expression, "(send 'alpha)"))
            send_lines.append(len(lines))
        self.add_file("use.el", "\n".join(lines) + "\n")
        self.assert_vocabulary_literals(
            "use.el", sorted(send_lines, key=str), "variants", owner_path="owner.el",
        )

    def test_fixed_positions_keep_nested_and_adjacent_copies(self) -> None:
        self.add_file("owner.el", "(defconst variants '(alpha beta))\n(provide 'owner)\n")
        self.add_file(
            "use.el",
            "(require 'owner)\n"
            '(message "%s" (equal choice "alpha"))\n'
            '(cond ((eq choice \'alpha) nil))\n'
            '(string= choice "alpha")\n'
            '(member "alpha" choices)\n'
            '(pcase choice (\'alpha nil))\n'
            '(make-process :command (list "alpha"\n'
            '                             "alpha"))\n'
            '(setq tabulated-list-format [("alpha" 1 t)])\n'
            '(setq-local tabulated-list-sort-key \'("alpha" . nil))\n',
        )
        self.assert_vocabulary_literals("use.el", [2, 3, 4, 5, 6, 8], "variants", owner_path="owner.el")

    def test_member_reads_literal_elements_of_the_compared_list(self) -> None:
        self.add_file("owner.el", "(defconst variants '(alpha beta))\n(provide 'owner)\n")
        self.add_file("use.el", '(require \'owner)\n(member choice \'("alpha"))\n')
        self.assert_vocabulary_literals("use.el", [2], "variants", owner_path="owner.el")

    def test_shared_table(self) -> None:
        self.add_file(
            "dispatch.el",
            "(defconst variants '((alpha 1 3) (beta 2 4)))\n"
            "(defun first (kind) (cadr (assq kind variants)))\n"
            "(defun second (kind) (caddr (assq kind variants)))\n",
        )
        self.assertEqual(report_value(self.accepted(), "measurement", "owners"), 1)

    def test_vocabulary_literal_uses_in_lisp(self) -> None:
        self.add_file(
            "dispatch.el",
            '(defconst variants \'(("alpha" . "alpha") ("beta" . 2)))\n'
            '(defcustom supplier "alpha" "Pick alpha or beta.")\n'
            '(defun dispatch (kind)\n'
            '  "alpha"\n'
            '  (list \'(("alpha" . 1)))\n'
            '  (send "alpha")\n'
            '  (equal kind "alpha")\n'
            '  (pcase kind ("alpha" 1))\n'
            '  (message "unknown alpha: %s" kind))\n',
        )
        self.add_file("dispatch-test.el", '(send "alpha")\n')
        self.assert_vocabulary_literals("dispatch.el", [2, 5, 6, 7, 8], "variants")

    def test_cl_case_and_if_when_chain(self) -> None:
        self.add_file(
            "dispatch.el",
            "(defun first (kind)\n"
            "  (cl-case kind (alpha 1) ((beta gamma) 2) (otherwise 0)))\n"
            "(defun second (kind)\n"
            "  (if (equal \"alpha\" kind) 3 (when (eq kind 'beta) 4)))\n",
        )
        finding = self.rejected()[0]
        self.assertEqual(report_value(finding, "measurement", "literals"), ["alpha", "beta"])

    def test_changed_lisp_owner_links_to_python(self) -> None:
        self.write_config(variant_config(
            scope="changed", base="HEAD^", extra=LANGUAGE_RULE.format(suffix="el"),
        ))
        self.base_commit({
            "pkg/app.py": PY_COMPARE_ONE,
            "dispatch.el": "(defun second (kind) kind)\n",
        })
        self.change({
            "dispatch.el": "(defun second (kind)\n  (pcase kind ('alpha 3) ('beta 4)))\n",
        })
        finding = self.rejected()[0]
        self.assertEqual(
            [owner["path"] for owner in report_rows(finding, "measurement", "owners")],
            ["dispatch.el", "pkg/app.py"],
        )

    def test_constant_lisp_subjects_are_ignored(self) -> None:
        self.add_file(
            "dispatch.el",
            "(defun first (kind) (pcase kind ('alpha 1) ('beta 2)))\n"
            "(defun second () (cl-case 'alpha (alpha 3) (beta 4)))\n"
            "(defun third () (cond ((eq '(kind) 'alpha) 5) ((eq '(kind) 'beta) 6)))\n",
        )
        self.assertEqual(report_value(self.accepted(), "measurement", "owners"), 1)

    def test_lisp_reader_failure_is_a_check_error(self) -> None:
        self.add_file("dispatch.el", "(defun broken (kind)")
        self.assert_check_error("dispatch.el")

    def test_lisp_batch_process_failure_is_a_check_error(self) -> None:
        self.add_file("dispatch.el", "(defun first (kind) kind)\n")
        failure = RunResult((), "error", None, error="Emacs could not start")
        with mock.patch.object(elisp_lang, "run", return_value=failure):
            self.assert_check_error("Emacs could not start")


class ShellDispatchTests(VariantCase):
    def setUp(self) -> None:
        super().setUp()
        self.write_config(variant_config(extra=LANGUAGE_RULE.format(suffix="sh")))
        self.default_tool_env()

    def test_shell_branch_readers_group_literals_by_subject(self) -> None:
        source = (
            b'case "$kind" in north|south|west*) :;; esac\n'
            b'case fixed in north|south) :;; esac\n'
            b'if [ "$kind" = east ]; then :; elif test west = "$kind"; then :; '
            b'elif [[ "$other" == north ]]; then :; elif [[ "$other" == "$kind" ]]; then :; fi\n'
        )
        path = "dispatch.sh"
        tree = GRAPH_SHELL_PARSER(source, path)
        variable_case, literal_case, chain = [
            report_object(statement, "Cmd") for statement in report_rows(tree, "Stmts")
        ]
        fields = shell_lang._ShellFields(path, source)
        self.assertEqual(shell_lang._variant_shell_case(variable_case, fields), {"north", "south"})
        self.assertEqual(shell_lang._variant_shell_case(literal_case, fields), set())
        self.assertEqual(shell_lang._variant_shell_if(chain, fields), {"east", "west"})

    def test_fixed_words_preserve_a_dependent_comparison(self) -> None:
        self.add_file("owner.sh", 'declare -A variants=([alpha]=1 [beta]=2)\n')
        for command in (
            "echo alpha", "printf '%s' alpha", "logger alpha", "command alpha", "command -- alpha",
            "exec alpha", "exec -a worker alpha", "alpha",
        ):
            with self.subTest(command=command):
                self.add_file("use.sh", f'source ./owner.sh\n{command}\n[[ "$kind" == alpha ]]\n')
                self.assert_vocabulary_literals("use.sh", [3], "variants", owner_path="owner.sh")

    def test_repeated_branches(self) -> None:
        self.add_file(
            "run.sh",
            'first() { case "$1" in alpha) echo 1;; beta) echo 2;; esac; }\n'
            'second() { if [ "$1" = alpha ]; then echo 3; '
            'elif [[ "$1" == beta ]]; then echo 4; fi; }\n',
        )
        finding = self.rejected()[0]
        self.assertEqual(report_value(finding, "measurement", "literals"), ["alpha", "beta"])

    def test_shared_table(self) -> None:
        self.add_file(
            "run.sh",
            'declare -A variants=([alpha]="1 3" [beta]="2 4")\n'
            'first() { echo "${variants[$1]%% *}"; }\n'
            'second() { echo "${variants[$1]##* }"; }\n'
            'first alpha\n',
        )
        self.add_file("other.sh", 'source ./run.sh\nsecond alpha\n')
        self.assertEqual(report_value(self.accepted(), "measurement", "owners"), 1)
        self.add_file("other.sh", 'source ./run.sh\nsend alpha\n')
        self.assert_vocabulary_literals("other.sh", [2], "variants", owner_path="run.sh")

    def test_vocabulary_literal_uses_in_shell(self) -> None:
        self.add_file(
            "run.sh",
            'declare -A variants=([alpha]=alpha [beta]=2)\n'
            'kind=${supplier:-alpha}\n'
            'declare -A options=([alpha]=1)\n'
            'send alpha\n'
            '[[ "$kind" == alpha ]]\n'
            'case "$kind" in alpha) :;; esac\n'
            'echo "unknown alpha: $kind"\n',
        )
        self.add_file("other.sh", "send alpha\n")
        self.add_file(
            "run_test.sh",
            'declare -A variants=([alpha]=alpha [delta]=2)\n'
            'send alpha\n',
        )
        self.assert_vocabulary_literals("run.sh", [2, 3, 4, 5, 6], "variants")

    def test_shell_tables_with_unkeyed_or_computed_elements_are_ignored(self) -> None:
        self.add_file(
            "run.sh",
            'declare -A unkeyed=([alpha]=1 [beta]=2 value)\n'
            'declare -A computed=([alpha]=1 [beta]=2 ["$key"]=3)\n',
        )
        self.assertEqual(report_value(self.accepted(), "measurement", "owners"), 0)

    def test_shell_patterns_and_unrelated_tests_do_not_form_a_vocabulary(self) -> None:
        self.add_file(
            "run.sh",
            'first() { case "$kind" in alpha|beta) :;; esac; }\n'
            'second() { case "$kind" in alpha*|beta?) :;; esac; }\n'
            'third() { if test "$kind" = alpha; then :; '
            'elif test "$other" = beta; then :; fi; }\n',
        )
        self.assertEqual(report_value(self.accepted(), "measurement", "owners"), 1)

    def test_shell_reader_failure_is_a_check_error(self) -> None:
        self.add_file("run.sh", 'case "$kind" in alpha) :;;')
        self.assert_check_error("run.sh: shfmt parse failed")


class GroupTests(VariantCase):
    def test_three_owners_linked_through_two_pairs_are_one_finding(self) -> None:
        self.add_file("pkg/app.py", THREE_OWNERS)
        findings = self.rejected()
        self.assertEqual(len(findings), 1, findings)
        self.assertEqual(
            report_value(findings[0], "measurement", "literals"),
            ["alpha", "beta", "delta", "gamma"],
        )
        self.assertEqual(len(report_rows(findings[0], "measurement", "owners")), 3)

    def test_numeric_and_empty_string_literals_are_not_a_vocabulary(self) -> None:
        self.add_file("pkg/app.py", PY_NUMBERS)
        self.accepted()


class ChangedScopeTests(VariantCase):
    def setUp(self) -> None:
        super().setUp()
        self.write_config(variant_config(scope="changed", base="HEAD^"))

    def test_changed_vocabulary_literal_use_is_reported(self) -> None:
        self.base_commit({"owner.py": TABLE_DICT_ONE, "use.py": 'import owner\nsend("unknown")\n'})
        self.change({"use.py": 'import owner\nsend("alpha")\n'})
        self.assert_vocabulary_literals("use.py", [2], "TABLE", owner_path="owner.py")

    def test_a_changed_function_owner_reports_the_finding(self) -> None:
        self.base_commit({"pkg/app.py": PY_COMPARE_ONE})
        self.change({"pkg/app.py": PY_COMPARE})
        findings = self.rejected()
        self.assertEqual(len(findings), 1, findings)
        self.assertEqual(len(report_rows(findings[0], "measurement", "owners")), 2)

    def test_a_changed_table_owner_reports_the_finding(self) -> None:
        self.base_commit({"pkg/app.py": TABLE_AND_FUNCTION})
        self.change({
            "pkg/app.py": TABLE_AND_FUNCTION + '\nOTHER = ("alpha", "beta")\n'
        })
        findings = self.rejected()
        names = [
            owner["name"] for owner in report_rows(findings[0], "measurement", "owners")
        ]
        self.assertIn("OTHER", names)

    def test_unchanged_owners_are_not_reported(self) -> None:
        self.base_commit({"pkg/app.py": PY_COMPARE})
        self.change({"notes.md": "# nothing changed\n"})
        self.accepted()

    def test_an_invalid_base_is_a_check_error(self) -> None:
        self.write_config(variant_config(
            scope="changed", base="no-such-revision"
        ))
        self.assert_check_error("no-such-revision")

    def test_the_measurement_names_the_base(self) -> None:
        self.base_commit({"pkg/app.py": PY_COMPARE_ONE})
        self.change({"pkg/app.py": PY_COMPARE})
        _result, _document, check = self.run_variant()
        self.assertEqual(
            report_value(check, "measurement", "base"),
            {
                "commit": self.git("rev-parse", "HEAD^").stdout.strip(),
                "source": "base",
            },
        )


class InputTests(VariantCase):
    def test_an_unparsable_python_file_is_a_check_error(self) -> None:
        self.add_file("pkg/broken.py", "def broken(:\n")
        result, _document, check = self.run_variant()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(check["outcome"], "error")
        self.assertIn("cannot read pkg/broken.py", report_text(check, "diagnostics", "error"))


class SpecTests(VariantCase):
    def test_the_adapter_declares_its_parse_and_run_functions(self) -> None:
        self.assertTrue(callable(variant_dispatch._parse_spec))
        self.assertTrue(callable(variant_dispatch._run_variant_dispatch))

    def test_the_policy_keys_are_parsed_with_their_defaults(self) -> None:
        self.write_config(variant_config().replace('scope = "tree"\n', ''))
        parsed = load_config(self.repo).checks[VARIANT_CHECK]
        self.assertEqual(
            parsed.spec, variant_dispatch._VariantSpec("tree", "HEAD")
        )
        self.assertEqual(parsed.metric_version, "variant-dispatch/3")
        self.assertEqual(parsed.evidence, ("static",))
        self.assertEqual(parsed.threshold, 0)
        self.write_config(variant_config(scope="changed", base="main"))
        changed = load_config(self.repo).checks[VARIANT_CHECK]
        self.assertEqual(
            changed.spec, variant_dispatch._VariantSpec("changed", "main")
        )

    def test_the_run_hook_reports_a_one_finding_fixture(self) -> None:
        self.add_file("pkg/app.py", PY_COMPARE)
        config = load_config(self.repo)
        context = fixture_context(
            root=self.repo, config=config, check=config.checks[VARIANT_CHECK], prefix="pkg",
        )
        with mock.patch(
            "quality_gate.variant_dispatch.select_files",
            return_value=(["pkg/app.py"], []),
        ):
            result = variant_dispatch._run_variant_dispatch(context)
        document = result.to_json()
        self.assertEqual(document["id"], VARIANT_CHECK)
        self.assertEqual(document["adapter"], "variant_dispatch")
        self.assertEqual(document["evidence"], ["static"])
        self.assertEqual(document["metric_version"], "variant-dispatch/3")
        self.assertEqual(document["outcome"], "fail")
        self.assertEqual(document["measurement"], {"owners": 2})
        self.assertEqual(len(report_rows(document, "findings")), 1)
        self.assertIn("VSD variant-dispatch:", report_text(report_rows(document, "findings")[0], "subject"))

    def test_invalid_scope_is_a_configuration_error(self) -> None:
        self.write_config(variant_config(scope="repository"))
        result = self.run_qg("check", "--only", VARIANT_CHECK)
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("checks.variant-dispatch.scope", output(result))
        self.assertIn("changed, tree", output(result))

    def test_changed_scope_refuses_a_baseline(self) -> None:
        self.add_file("variants.toml", 'check = "variant-dispatch"\nmetric_version = "variant-dispatch/3"\n')
        self.write_config(variant_config(scope="changed", extra='baseline = "variants.toml"\n'))
        result = self.run_qg("check", "--only", VARIANT_CHECK)
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("checks.variant-dispatch.baseline: expected scope = 'tree'", result.stderr)

    def test_an_unknown_key_is_a_configuration_error(self) -> None:
        self.write_config(variant_config(extra="min_places = 2\n"))
        result = self.run_qg("check", "--only", VARIANT_CHECK)
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("min_places", output(result))


class FinishTests(unittest.TestCase):
    def measured(self) -> tuple[list[variant_dispatch._Candidate], int, DiffBase]:
        candidates = [
            variant_dispatch._Candidate(
                ratchet.Finding(subject, 1, "a.py:1"), ()
            )
            for subject in ("second", "first")
        ]
        base = DiffBase("abc", "base")
        return candidates, 3, base

    def run_finish(
        self, evaluated: tuple[ratchet.RatchetResult | None, str | None],
    ) -> tuple[CheckResult, CheckResult, mock.MagicMock, mock.MagicMock]:
        candidates, count, base = self.measured()
        result = stub_check_result(fixture_check(), 60)
        with mock.patch(
            "quality_gate.variant_dispatch.evaluate_ratchet",
            return_value=evaluated,
        ) as evaluate, mock.patch(
            "quality_gate.variant_dispatch.ratchet_result", return_value=result
        ) as finish:
            returned = variant_dispatch._finish(
                fixture_context(prefix="pkg"), fixture_check(), 1.0,
                (candidates, count, base),
            )
        return returned, result, evaluate, finish

    def test_finish_sorts_findings_and_reports_the_owner_count(self) -> None:
        result_row = ratchet.RatchetResult([], [], [], [], {}, "pass", satisfied=True, exceptions=False)
        returned, result, evaluate, finish = self.run_finish(
            (result_row, None)
        )
        self.assertIs(returned, result)
        self.assertEqual(
            [finding.subject for finding in evaluate.call_args.args[0]],
            ["first", "second"],
        )
        self.assertEqual(
            finish.call_args.kwargs["evidence"].measurement,
            {
                "owners": 3,
                "base": {"commit": "abc", "source": "base"},
            },
        )
        self.assertEqual(finish.call_args.args[2], "pass")

    def test_finish_returns_the_ratchet_failure_as_the_reason(self) -> None:
        returned, result, _evaluate, finish = self.run_finish(
            (None, "measured reason")
        )
        self.assertIs(returned, result)
        evidence = finish.call_args.kwargs["evidence"]
        self.assertEqual(evidence.reason, "measured reason")
        self.assertIsNone(evidence.ratchet)


class HelperTests(VariantCase):
    def test_an_annotated_and_a_plain_assignment_are_declared_tables(self) -> None:
        tree = ast.parse(
            'TABLE = ("alpha", "beta")\n'
            'OTHER: tuple = ("alpha", "gamma")\n'
            "VALUE = 1\n"
        )
        self.assertEqual(
            python_lang._table_names(tree.body[0]), ["TABLE"]
        )
        self.assertEqual(
            python_lang._table_names(tree.body[1]), ["OTHER"]
        )
        self.assertEqual(python_lang._table_names(tree.body[2]), ["VALUE"])
        self.assertEqual(
            python_lang._declared_literals(syntax_node(tree.body[1], ast.AnnAssign).value),
            frozenset({"alpha", "gamma"}),
        )

    def test_a_dict_with_a_non_string_key_is_not_a_table(self) -> None:
        for source in ('{1: "a", "b": 2}', '{"a": 1}', '{"a": 1, **other}'):
            with self.subTest(source=source):
                self.assertIsNone(
                    python_lang._declared_literals(
                        ast.parse(source, mode="eval").body
                    )
                )

    def test_a_nested_display_contributes_its_string_elements(self) -> None:
        display = syntax_node(
            ast.parse('(("alpha", lambda member: member), ("beta", 1))', mode="eval").body, ast.Tuple
        )
        self.assertEqual(
            python_lang._word_display(display, 2),
            frozenset({"alpha", "beta"}),
        )

    def test_display_words_read_nested_displays_and_strings_only(self) -> None:
        display = syntax_node(
            ast.parse("('alpha', ('beta', [1, {'gamma'}]), b'delta')", mode="eval").body, ast.Tuple
        )
        self.assertEqual(
            python_lang._display_words(display),
            ["alpha", "beta", "gamma"],
        )

    def test_a_display_compared_with_an_expression_is_its_own_set(self) -> None:
        subjects: dict[str, set[str]] = {}
        displays: list[frozenset[str]] = []
        compare = syntax_node(ast.parse('load() in ("alpha", "beta")', mode="eval").body, ast.Compare)
        python_lang._compare_literals(compare, subjects, displays)
        self.assertEqual(subjects, {})
        self.assertEqual(displays, [frozenset({"alpha", "beta"})])
        self.assertEqual(
            python_lang._vocabulary_literals(subjects, displays),
            frozenset({"alpha", "beta"}),
        )

    def test_a_case_pattern_with_an_as_name_keeps_its_literal(self) -> None:
        tree = ast.parse("match kind:\n    case \"alpha\" as name:\n        pass\n")
        pattern = syntax_node(tree.body[0], ast.Match).cases[0].pattern
        self.assertEqual(
            python_lang._pattern_literals(pattern), {"alpha"}
        )

    def test_the_literal_handlers_read_their_node_kinds(self) -> None:
        subjects: dict[str, set[str]] = {}
        displays: list[frozenset[str]] = []
        compare = syntax_node(ast.parse('kind == "alpha"', mode="eval").body, ast.Compare)
        match = syntax_node(ast.parse(
            'match kind:\n    case "beta":\n        pass\n'
        ).body[0], ast.Match)
        selection = syntax_node(ast.parse('{"gamma": 1, "delta": 2}[kind]', mode="eval").body, ast.Subscript)
        python_lang._compare_literals(compare, subjects, displays)
        python_lang._match_into(match, subjects, displays)
        python_lang._selection_into(selection, subjects, displays)
        self.assertEqual(displays[-2:], [frozenset({"beta"}), frozenset({"gamma", "delta"})])


class ReaderHelperTests(VariantCase):
    def test_python_reader_pieces(self) -> None:
        source = (
            'TABLE = ("alpha", "beta")\n'
            "\n"
            "\n"
            "def first(kind):\n"
            '    if kind == "alpha":\n'
            "        return 1\n"
            '    if kind == "beta":\n'
            "        return 2\n"
            "    return 0\n"
        )
        tree = ast.parse(source)
        first = syntax_node(tree.body[1], ast.FunctionDef)
        self.assertEqual(
            python_lang._function_literals(first),
            frozenset({"alpha", "beta"}),
        )
        selection = syntax_node(ast.parse('{"alpha": 1, "beta": 2}[kind]', mode="eval").body, ast.Subscript)
        display, key = python_lang._selection_parts(selection)
        assert display is not None and key is not None
        self.assertEqual(ast.unparse(display), '{\'alpha\': 1, \'beta\': 2}')
        self.assertEqual(ast.unparse(key), "kind")
        call = syntax_node(ast.parse('{"alpha": 1}.get(kind)', mode="eval").body, ast.Call)
        display, key = python_lang._selection_parts(call)
        assert display is not None and key is not None
        self.assertEqual(ast.unparse(display), "{'alpha': 1}")
        self.assertEqual(ast.unparse(key), "kind")
        self.assertEqual(python_lang._selection_parts(ast.Name(id="x")),
                         (None, None))
        compare = syntax_node(ast.parse('kind in ("alpha", "beta")', mode="eval").body, ast.Compare)
        subjects: dict[str, set[str]] = {}
        displays: list[frozenset[str]] = []
        self.assertTrue(python_lang._display_sets(
            compare.left, compare.comparators[0], subjects, displays
        ))
        self.assertEqual(subjects[ast.dump(compare.left)], {"alpha", "beta"})
        pattern = syntax_node(ast.parse(
            'match kind:\n    case "alpha" | "beta":\n        pass\n'
        ).body[0], ast.Match).cases[0].pattern
        self.assertEqual(
            python_lang._or_pattern_literals(pattern),
            {"alpha", "beta"},
        )
        owners = python_lang._python_owners("pkg/app.py", tree, python_lang._declared_tables(tree))
        self.assertEqual(
            [(owner.name, owner.kind) for owner in owners],
            [("TABLE", "table"), ("first", "function")],
        )

    def test_owner_collection_qualifies_functions_through_classes(self) -> None:
        source = (
            "def top(kind):\n"
            '    if kind == "alpha":\n'
            "        return 1\n"
            '    if kind == "beta":\n'
            "        return 2\n"
            "    return 0\n"
            "class Thing:\n"
            "    def method(self):\n"
            "        return 1\n"
            "    class Inner:\n"
            "        def deep(self):\n"
            "            return 2\n"
        )
        owners: list[variant_dispatch.Owner] = []
        python_lang._collect_owners(
            ast.parse(source).body, "", "pkg/app.py", owners
        )
        self.assertEqual(
            [
                (
                    owner.path,
                    owner.name,
                    owner.kind,
                    owner.start_line,
                    owner.end_line,
                )
                for owner in owners
            ],
            [
                ("pkg/app.py", "top", "function", 1, 6),
                ("pkg/app.py", "Thing.method", "function", 8, 9),
                (
                    "pkg/app.py",
                    "Thing.Inner.deep",
                    "function",
                    11,
                    12,
                ),
            ],
        )
        self.assertEqual(owners[0].literals, frozenset({"alpha", "beta"}))


    def test_vocabulary_grouping_and_findings(self) -> None:
        def owner(name: str, literals: set[str]) -> variant_dispatch.Owner:
            return variant_dispatch.Owner(
                "pkg/app.py", name, "function", 1, 2, frozenset(literals)
            )

        owners = [
            owner("first", {"alpha", "beta"}),
            owner("second", {"alpha", "beta"}),
            owner("third", {"gamma", "delta"}),
        ]
        pairs = variant_dispatch._linked_pairs(owners)
        self.assertEqual(pairs, [(0, 1)])
        groups = variant_dispatch._groups(owners)
        self.assertEqual(
            [[item.name for item in group] for group in groups],
            [["first", "second"]],
        )
        self.assertEqual(
            variant_dispatch._shared_literals(groups[0]),
            ["alpha", "beta"],
        )
        finding = variant_dispatch._vsd_finding(groups[0])
        self.assertIn('VSD variant-dispatch: "alpha", "beta"', finding.subject)
        candidates = variant_dispatch._candidate_findings(owners, [])
        self.assertEqual(len(candidates), 1)
        spec = variant_dispatch._VariantSpec("changed", "HEAD")
        with mock.patch.object(variant_dispatch, "touched", return_value=True):
            self.assertEqual(
                len(variant_dispatch._changed_candidates(
                    spec, Diff(frozenset(), {}, frozenset()), candidates
                )),
                1,
            )

    def test_trial_reader_pieces(self) -> None:
        tree = ast.parse(TRIAL_OR)
        functions = python_lang._module_functions(tree)
        self.assertEqual(
            set(functions), {"read_json", "read_csv", "load"}
        )
        self.assertEqual(
            {node.name for node in python_lang._all_functions(tree)},
            {"read_json", "read_csv", "load"},
        )
        self.assertEqual(
            python_lang._format_literals(python_lang._declared_tables(tree)), {"json", "csv"}
        )
        load = functions["load"]
        self.assertEqual(
            len(python_lang._or_chain(
                syntax_node(syntax_node(load.body[0], ast.Return).value, ast.BoolOp), functions
            )),
            1,
        )
        self.assertEqual(
            len(python_lang._chains(load.body, functions)), 1
        )
        self.assertEqual(
            [block[0].lineno for block in python_lang._blocks(load)],
            [13],
        )
        guard_tree = ast.parse(TRIAL_GUARD)
        guard_functions = python_lang._module_functions(guard_tree)
        guard_load = guard_functions["load"]
        guard = syntax_node(guard_load.body[1], ast.If)
        self.assertEqual(
            python_lang._guard_name(guard.test), "result"
        )
        assignment = python_lang._assigned_call(guard_load.body[0], guard_functions)
        assert assignment is not None
        self.assertEqual(assignment[0], "result")
        self.assertEqual(
            len(python_lang._chains(
                guard_load.body, guard_functions
            )),
            1,
        )
        try_tree = ast.parse(TRIAL_TRY)
        try_functions = python_lang._module_functions(try_tree)
        try_load = try_functions["load"]
        self.assertEqual(
            len(python_lang._chains(
                try_load.body, try_functions
            )),
            1,
        )
        span = python_lang._caller_span("pkg/app.py", load)
        self.assertEqual((span.name, span.start_line), ("load", 12))
        first = functions["read_json"]
        second = functions["read_csv"]
        argument = syntax_node(ast.parse("read_json(value)", mode="eval").body, ast.Call).args[0]
        self.assertIsNotNone(python_lang._trial_shape(
            span, first, second, argument, frozenset({"json", "csv"})
        ))
        self.assertIsNone(python_lang._trial_shape(
            span, first, second, argument, frozenset({"alpha", "beta"})
        ))
        self.assertEqual(
            len(python_lang._python_trials("pkg/app.py", tree, frozenset({"json", "csv"}))), 1
        )
        self.assertEqual(
            python_lang._python_trials("pkg/app.py", ast.parse(PY_COMPARE_ONE), frozenset()),
            [],
        )

    def test_trial_flow_helpers(self) -> None:
        tree = ast.parse(
            "def f(flag):\n    if flag:\n        return 1\n    return 0\n"
        )
        function = syntax_node(tree.body[0], ast.FunctionDef)
        self.assertEqual(
            [block[0].lineno for block in python_lang._blocks(function)],
            [2, 3],
        )
        body = syntax_node(function.body[0], ast.If).body
        self.assertIs(python_lang._statement_list(body), body)
        self.assertIsNone(python_lang._statement_list([]))
        self.assertIsNone(
            python_lang._statement_list([ast.Name(id="x")])
        )
        self.assertEqual(
            [
                block[0].lineno
                for block in python_lang._child_blocks(
                    function.body[0]
                )
            ],
            [3],
        )
        self.assertEqual(
            list(python_lang._child_blocks([1, ast.Name(id="x")])),
            [],
        )
        guard_tree = ast.parse(TRIAL_GUARD)
        guard_functions = python_lang._module_functions(guard_tree)
        guard_load = guard_functions["load"]
        self.assertEqual(
            len(python_lang._guard_chain(
                guard_load.body, 0, guard_functions
            )),
            1,
        )
        try_tree = ast.parse(TRIAL_TRY)
        try_functions = python_lang._module_functions(try_tree)
        try_load = try_functions["load"]
        self.assertEqual(
            len(python_lang._try_chain(
                syntax_node(try_load.body[0], ast.Try), try_functions
            )),
            1,
        )
        or_tree = ast.parse(TRIAL_OR)
        or_functions = python_lang._module_functions(or_tree)
        or_load = or_functions["load"]
        chain = python_lang._chains(
            or_load.body, or_functions
        )[0]
        span = python_lang._caller_span("pkg/app.py", or_load)
        seen: set[tuple[tuple[str, str], str]] = set()
        self.assertIsNotNone(python_lang._new_trial(
            seen, span, chain, frozenset({"json", "csv"})
        ))
        self.assertIsNone(python_lang._new_trial(
            seen, span, chain, frozenset({"json", "csv"})
        ))
        first, second, argument = chain
        self.assertTrue(python_lang._same_call(
            first, argument, second, argument
        ))
        self.assertFalse(python_lang._same_call(
            first, argument, first, argument
        ))
        guard_body = python_lang._guard_body(guard_load.body[1])
        self.assertIs(guard_body, syntax_node(guard_load.body[1], ast.If).body[0])
        self.assertIsNone(python_lang._guard_body(
            syntax_node(ast.parse("if flag:\n    pass\nelse:\n    pass\n").body[0], ast.If)
        ))
        self.assertEqual(
            python_lang._guard_assignment(
                guard_load.body, 0, guard_functions
            ),
            python_lang._assigned_call(
                guard_load.body[0], guard_functions
            ),
        )
        self.assertIsNone(python_lang._guard_assignment(
            guard_load.body, 1, guard_functions
        ))
        fallback = python_lang._guard_fallback(
            syntax_node(guard_load.body[1], ast.If).body[0], "result", guard_functions
        )
        assigned = python_lang._assigned_call(
            syntax_node(guard_load.body[1], ast.If).body[0], guard_functions
        )
        assert assigned is not None
        self.assertEqual(fallback, assigned[1])
        self.assertIsNone(python_lang._guard_fallback(
            syntax_node(guard_load.body[1], ast.If).body[0], "other", guard_functions
        ))
        self.assertTrue(python_lang._returns_name(
            guard_load.body[2], "result"
        ))
        self.assertFalse(python_lang._returns_name(
            guard_load.body[2], "other"
        ))
        self.assertIsNone(python_lang._single_return([], try_functions))
        self.assertEqual(
            python_lang._single_return(syntax_node(try_load.body[0], ast.Try).body, try_functions),
            python_lang._module_call(
                syntax_node(
                    syntax_node(syntax_node(try_load.body[0], ast.Try).body[0], ast.Return).value, ast.Call
                ),
                try_functions,
            ),
        )
        bare_return = syntax_node(ast.parse("def load():\n    return\n").body[0], ast.FunctionDef)
        other_statement = syntax_node(ast.parse("def load():\n    pass\n").body[0], ast.FunctionDef)
        self.assertIsNone(
            python_lang._single_return(bare_return.body, try_functions)
        )
        self.assertIsNone(
            python_lang._single_return(
                other_statement.body, try_functions
            )
        )
        self.assertEqual(
            python_lang._matching_calls(
                (first, argument), (second, argument)
            ),
            chain,
        )
        handler = python_lang._single_handler(try_load.body[0])
        self.assertIs(handler, syntax_node(try_load.body[0], ast.Try).handlers[0])
        self.assertIsNone(python_lang._single_handler(
            syntax_node(ast.parse("if flag:\n    pass\n").body[0], ast.If)
        ))


    def test_the_adapter_measure_step(self) -> None:
        self.add_file("pkg/app.py", PY_COMPARE_ONE)
        config = load_config(self.repo)
        context = fixture_context(root=self.repo, check=config.checks[VARIANT_CHECK], config=config)
        with mock.patch(
            "quality_gate.variant_dispatch.select_files",
            return_value=(["pkg/app.py"], []),
        ):
            candidates, count, base = variant_dispatch._measure(
                context, partial(_variant_language, adapters.language_drivers()),
                _shape_suites, variant_dispatch._variant_edges,
            )
        self.assertEqual((candidates, count, base), ([], 1, None))


class TrialTests(VariantCase):
    def assert_trial(
        self,
        source: str,
        argument: str = "value",
        first: str = "read_json",
        second: str = "read_csv",
    ) -> None:
        self.add_file("pkg/app.py", source)
        findings = self.rejected()
        self.assertEqual(len(findings), 1, findings)
        self.assertEqual(
            findings[0]["subject"],
            f"TRIAL variant-dispatch: pkg/app.py:12 load tries {first} then "
            f"{second} on {argument}; select the reader from the table that "
            "names the formats, by the record's declared format, instead of "
            "trying each.",
        )

    def test_f_or_g_is_a_finding(self) -> None:
        self.assert_trial(TRIAL_OR)

    def test_assignment_then_none_guard_is_a_finding(self) -> None:
        self.assert_trial(TRIAL_GUARD)

    def test_assignment_then_not_guard_is_a_finding(self) -> None:
        self.assert_trial(TRIAL_NOT)

    def test_try_then_handler_is_a_finding(self) -> None:
        self.assert_trial(TRIAL_TRY)

    def test_the_harness_guard_shape_is_a_finding(self) -> None:
        self.assert_trial(
            TRIAL_HARNESS,
            argument="records",
            first="dsh_run_values",
            second="codex_run_values",
        )

    def test_a_discarded_or_chain_is_not_a_finding(self) -> None:
        self.add_file("pkg/app.py", TRIAL_OR_DISCARDED)
        self.accepted()

    def test_a_discarded_guard_chain_is_not_a_finding(self) -> None:
        self.add_file("pkg/app.py", TRIAL_GUARD_DISCARDED)
        self.accepted()

    def test_a_discarded_try_chain_is_not_a_finding(self) -> None:
        self.add_file("pkg/app.py", TRIAL_TRY_DISCARDED)
        self.accepted()

    def test_an_overwritten_guard_is_not_a_finding(self) -> None:
        self.add_file("pkg/app.py", TRIAL_GUARD_TWO)
        self.accepted()

    def test_a_guard_body_of_two_statements_is_not_a_finding(self) -> None:
        self.add_file(
            "pkg/app.py",
            TRIAL_HEADER
            + "def load(value):\n"
            "    result = read_json(value)\n"
            "    if result is None:\n"
            "        fallback = read_csv(value)\n"
            "        result = fallback\n"
            "    return result\n",
        )
        self.accepted()

    def test_a_guard_with_an_else_is_not_a_finding(self) -> None:
        self.add_file("pkg/app.py", TRIAL_GUARD_ELSE)
        self.accepted()

    def test_statements_that_are_not_consecutive_are_not_a_finding(self) -> None:
        self.add_file("pkg/app.py", TRIAL_NOT_CONSECUTIVE)
        self.accepted()

    def test_an_overwritten_try_handler_is_not_a_finding(self) -> None:
        self.add_file("pkg/app.py", TRIAL_OVERWRITTEN_TRY)
        self.accepted()

    def test_an_or_chain_of_three_calls_is_not_a_finding(self) -> None:
        self.add_file(
            "pkg/app.py",
            TRIAL_HEADER
            + "def load(value):\n"
            "    return read_json(value) or read_csv(value) or read_json(value)\n",
        )
        self.accepted()

    def test_a_table_without_the_name_token_is_not_a_finding(self) -> None:
        self.add_file(
            "pkg/app.py", TRIAL_OR.replace(
                'FORMATS = ("json", "csv")', 'FORMATS = ("alpha", "beta")'
            ),
        )
        self.accepted()

    def test_different_return_annotations_are_not_a_finding(self) -> None:
        self.add_file(
            "pkg/app.py", TRIAL_OR.replace(
                "def read_csv(value) -> str:", "def read_csv(value) -> int:"
            ),
        )
        self.accepted()

    def test_different_first_arguments_are_not_a_finding(self) -> None:
        self.add_file(
            "pkg/app.py", TRIAL_OR.replace(
                "read_json(value) or read_csv(value)",
                "read_json(value) or read_csv(other)",
            ),
        )
        self.accepted()


if __name__ == "__main__":
    unittest.main()


class VariantSubjectTests(unittest.TestCase):
    def test_vocabulary_baseline_identity_survives_line_shifts(self) -> None:
        def owner(name: str, line: int) -> variant_dispatch.Owner:
            return variant_dispatch.Owner("a.py", name, "function", line, line + 3, frozenset({"one", "two"}))

        def candidate(
            first: variant_dispatch.Owner, second: variant_dispatch.Owner,
        ) -> variant_dispatch._Candidate:
            return variant_dispatch._Candidate(
                variant_dispatch._vsd_finding([first, second]), (first, second)
            )

        original_row = variant_dispatch._variant_occurrence(candidate(owner("read", 4), owner("write", 22)))
        shifted_row = variant_dispatch._variant_occurrence(candidate(owner("read", 10), owner("write", 28)))
        renamed_row = variant_dispatch._variant_occurrence(candidate(owner("read", 10), owner("update", 28)))
        self.assertEqual(original_row.subject("variant"), shifted_row.subject("variant"))
        self.assertNotEqual(original_row.subject("variant"), renamed_row.subject("variant"))

    def test_trial_baseline_domain_groups_equivalent_access_with_distinct_spans(self) -> None:
        def trial(line: int) -> variant_dispatch._Candidate:
            where = ratchet.Location("a.py", line, line + 2)
            detail: dict[str, object] = {
                "caller": "load",
                "first": "load_json",
                "second": "load_yaml",
                "argument": "path",
            }
            finding = ratchet.Finding("human-facing trial", 1, str(where), detail, (where,))
            return variant_dispatch._Candidate(finding, ())

        findings, domain = variant_dispatch._finding_domain([trial(2), trial(12)], tree_baseline=True)
        item, = findings
        self.assertEqual(item.value, 2)
        self.assertEqual(tuple(row.start_line for row in (item.locations or ())), (2, 12))
        self.assertTrue(domain.contains(item.subject))
