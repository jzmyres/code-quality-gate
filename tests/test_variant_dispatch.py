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
    _FixtureSources,
    fixture_check,
    fixture_context,
    output,
    report_text,
    report_value,
    stub_check_result,
    syntax_node,
)
from support_json import report_object, report_rows

from quality_gate import (
    adapters, elisp_lang, languages, python_lang, shell_lang, thresholds as ratchet, variant_dispatch,
)
from quality_gate.adapters import load_config
from quality_gate.files import InventoryClasses, Source, SourceLanguage
from quality_gate.gate_result import CheckResult, CheckRun
from quality_gate.graph_evidence import Edge, GraphSource, ImportBinding
from quality_gate.json_input import JsonObject
from quality_gate.runner import RunResult
from quality_gate.shell_syntax import GRAPH_SHELL_PARSER
from quality_gate.variant_dispatch import _variant_language

__all__ = ()


VARIANT_CHECK = "variant-dispatch"

def variant_config(*, extra: str = "") -> str:
    table = (
        "\n[checks.variant-dispatch]\n"
        'adapter = "variant_dispatch"\n'
    )
    return BASE_CONFIG + table + extra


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
        owner_line: int = 1,
    ) -> None:
        findings = self.rejected()
        self.assertEqual(len(findings), len(lines), findings)
        for finding, line in zip(findings, lines, strict=True):
            detail = report_object(finding, "measurement")
            self.assertEqual(detail["code"], "vocabulary-literal")
            self.assertEqual(detail["literal"], "alpha")
            self.assertEqual(
                detail["owner"],
                {"path": owner_path or path, "line": owner_line, "name": table},
            )
            self.assertEqual(finding["location"], f"{path}:{line}")
            self.assertEqual(
                detail["message"],
                f'vocabulary-literal variant-dispatch: {path}:{line} uses "alpha" '
                f'outside its owning table {owner_path or path}:{owner_line} {table}. '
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

    def assert_read_error(self, needle: str) -> None:
        """Require an unreadable source to reject the run as this check's error."""
        result, document, check = self.run_variant()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "rejected")
        self.assertEqual(check["outcome"], "error")
        self.assertIn(needle, report_text(check, "diagnostics", "error"))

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
        self.add_file("app_checks.py", PY_ASSERT_RESULTS)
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
                self.add_file("app_checks.py", PY_ASSERT_RESULTS + dispatch)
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


ENUM_MODES = """\
from enum import StrEnum


class Mode(StrEnum):
    ALPHA = "alpha"
    BETA = "beta"
"""

ENUM_TABLE = "TABLE = {Mode.ALPHA: 1, Mode.BETA: 2}"
ENUM_PROXY_TABLE = "TABLE = MappingProxyType({Mode.ALPHA: 1, Mode.BETA: 2})"
ENUM_DISPATCH = """\
def dispatch(mode):
    if mode == Mode.ALPHA:
        return 1
    if mode == Mode.BETA:
        return 2
    return 0
"""


class EnumDispatchTests(VariantCase):
    def assert_enum_vsd(
        self, *owners: tuple[str, str], literals: tuple[str, str] = ("alpha", "beta"),
    ) -> None:
        findings = self.rejected()
        vsd = [row for row in findings if report_text(row, "subject").startswith("VSD")]
        self.assertEqual(len(vsd), 1)
        self.assertEqual(report_value(vsd[0], "measurement", "literals"), list(literals))
        self.assertEqual(
            [
                (owner["name"], owner["kind"])
                for owner in report_rows(vsd[0], "measurement", "owners")
            ],
            list(owners),
        )

    def test_an_enum_whose_members_key_a_table_and_a_branch_is_a_finding(self) -> None:
        self.add_file(
            "pkg/app.py",
            ENUM_MODES + f"\n\n{ENUM_TABLE}\n\n\n" + ENUM_DISPATCH,
        )
        self.assert_enum_vsd(("TABLE", "table"), ("dispatch", "function"))

    def test_a_member_used_outside_its_table_names_the_table_place_and_member(self) -> None:
        use_line = "    return mode == Mode.ALPHA"
        source = (
            ENUM_MODES
            + f"\n\n{ENUM_TABLE}\n\n\n"
            "def check(mode):\n"
            + use_line
            + "\n"
            "def pick(mode):\n"
            "    return TABLE[mode]\n"
        )
        self.add_file("pkg/app.py", source)
        lines = source.splitlines()
        self.assert_vocabulary_literals(
            "pkg/app.py", [lines.index(use_line) + 1], "TABLE",
            owner_line=lines.index(ENUM_TABLE) + 1,
        )

    def test_members_and_string_values_form_one_set(self) -> None:
        self.add_file(
            "pkg/app.py",
            ENUM_MODES
            + '\n\nTABLE = {Mode.ALPHA: 1, "beta": 2}\n'
            'OTHER = {"alpha": 3, Mode.BETA: 4}\n',
        )
        self.assert_enum_vsd(("TABLE", "table"), ("OTHER", "table"))

    def test_a_string_table_does_not_own_an_enum_with_matching_values(self) -> None:
        self.add_file("pkg/modes.py", ENUM_MODES)
        self.add_file(
            "pkg/app.py",
            'TABLE = frozenset(("alpha", "beta"))\n'
            "def known(word):\n"
            "    return word in TABLE\n"
            "def dispatch(mode):\n"
            "    from .modes import Mode as Kind\n"
            "    return mode in (Kind.ALPHA.value, Kind.BETA)\n",
        )
        self.accepted()

    def test_a_member_use_is_distinct_from_a_shadowing_parameter(self) -> None:
        self.add_file(
            "pkg/app.py",
            ENUM_MODES + ENUM_TABLE + "\n"
            "def check(mode):\n"
            "    return mode is Mode.ALPHA\n"
            "def other(Mode):\n"
            "    return Mode.ALPHA == 1\n"
            "def pick(mode):\n"
            "    return TABLE[mode]\n",
        )
        self.assert_vocabulary_literals("pkg/app.py", [9], "TABLE", owner_line=7)

    def test_mixed_match_cases_share_only_the_imported_enum_table(self) -> None:
        self.add_file(
            "pkg/modes.py",
            "from enum import Enum\n"
            "class Labels:\n"
            "    FIRST = 'alpha'\n"
            "    SECOND = 'beta'\n"
            "class Mode(Enum):\n"
            "    ALPHA = Labels.FIRST\n"
            "    BETA = Labels.SECOND\n"
            + ENUM_TABLE + "\n",
        )
        self.add_file(
            "pkg/use.py",
            "from .modes import Mode\n"
            'WORDS = ("alpha", "beta")\n'
            "def dispatch(mode):\n"
            "    match mode:\n"
            "        case Mode.ALPHA: return 1\n"
            '        case "beta": return 2\n',
        )
        self.assert_enum_vsd(("TABLE", "table"), ("dispatch", "function"))

    def test_a_typed_comparison_and_match_use_the_enum_owner(self) -> None:
        self.add_file(
            "pkg/app.py",
            ENUM_MODES
            + 'WORDS = ("alpha", "other")\n'
            + ENUM_TABLE + "\n"
            "def check(mode: Mode):\n"
            '    return mode.value == "alpha"\n'
            "def choose(mode: Mode):\n"
            "    match mode:\n"
            '        case "alpha": return True\n'
            "def pick(mode: Mode):\n"
            "    return TABLE[mode]\n"
            "def known(word: str):\n"
            "    return word in WORDS\n",
        )
        self.assert_vocabulary_literals("pkg/app.py", [10, 13], "TABLE", owner_line=8)

    def test_plain_string_table_joins_an_enum_by_lookup(self) -> None:
        self.add_file(
            "pkg/app.py",
            ENUM_MODES
            + 'TABLE = {"alpha": 1, "gamma": 2}\n'
            "def dispatch(mode):\n"
            "    return mode == Mode.ALPHA\n"
            "def pick(mode):\n"
            "    return TABLE[mode]\n"
            "first = TABLE[Mode.ALPHA]\n",
        )
        self.assert_vocabulary_literals("pkg/app.py", [9], "TABLE", owner_line=7)

    def test_lookup_through_a_parameter_does_not_type_a_module_table(self) -> None:
        self.add_file(
            "pkg/app.py",
            ENUM_MODES
            + 'TABLE = {"alpha": 1, "beta": 2}\n'
            "def dispatch(TABLE, mode):\n"
            "    return TABLE.get(Mode.ALPHA) if mode == Mode.BETA else None\n",
        )
        self.accepted()

    def test_aliases_share_a_member_only_within_their_enum(self) -> None:
        self.add_file(
            "pkg/app.py",
            ENUM_MODES
            + '    FIRST = "alpha"\n'
            "class Other(StrEnum):\n"
            '    FIRST = "alpha"\n'
            '    SECOND = "beta"\n'
            + ENUM_TABLE + "\n"
            "ALIASES = (Mode.FIRST, Mode.BETA)\n"
            "UNRELATED = (Other.FIRST, Other.SECOND)\n",
        )
        self.assert_enum_vsd(("TABLE", "table"), ("ALIASES", "table"))

    def test_sequence_enum_tables_keep_true_findings(self) -> None:
        self.add_file(
            "pkg/app.py",
            ENUM_MODES
            + "LEFT = (Mode.ALPHA, Mode.BETA, 1)\n"
            "RIGHT = frozenset((Mode.ALPHA, Mode.BETA))\n"
            'COINCIDENT = {"alpha": 1, "beta": 2}\n'
            "def dispatch(read_mode):\n"
            '    return read_mode() in ("alpha", Mode.BETA)\n',
        )
        self.assert_enum_vsd(
            ("LEFT", "table"), ("RIGHT", "table"), ("dispatch", "function"),
        )

    def test_a_string_proxy_table_is_not_an_enum_table(self) -> None:
        self.add_file(
            "pkg/app.py",
            ENUM_MODES + "import types\n" + ENUM_TABLE + "\n"
            'SECOND = types.MappingProxyType({"alpha": 1, "beta": 2})\n',
        )
        self.accepted()

    def test_members_of_two_enums_are_never_the_same_name(self) -> None:
        self.add_file(
            "pkg/app.py",
            "from enum import StrEnum\n"
            "class Ending(StrEnum):\n"
            '    FAILED = "failed"\n'
            '    DONE = "done"\n'
            "class Outcome(StrEnum):\n"
            '    FAILED = "failed"\n'
            '    DONE = "done"\n'
            "ANSWERS = {Ending.FAILED: 1, Ending.DONE: 2}\n"
            "def pick(ending):\n"
            "    return ANSWERS[ending]\n"
            "def check(outcome):\n"
            "    return outcome == Outcome.FAILED\n",
        )
        self.accepted()

    def test_two_tables_of_different_enums_are_not_one_vocabulary(self) -> None:
        self.add_file(
            "pkg/app.py",
            "from enum import StrEnum\n"
            "class First(StrEnum):\n"
            '    ALPHA = "alpha"\n'
            '    BETA = "beta"\n'
            "class Second(StrEnum):\n"
            '    ALPHA = "alpha"\n'
            '    BETA = "beta"\n'
            "LEFT = {First.ALPHA: 1, First.BETA: 2}\n"
            "RIGHT = {Second.ALPHA: 1, Second.BETA: 2}\n",
        )
        self.accepted()

    def test_a_dispatch_by_member_identity_uses_the_enum_table(self) -> None:
        self.add_file(
            "pkg/app.py",
            "import enum\n"
            "class Mode(enum.StrEnum):\n"
            "    ALPHA = enum.auto()\n"
            "    BETA = enum.auto()\n"
            + ENUM_TABLE + "\n"
            "def dispatch(mode):\n"
            "    return mode is Mode.ALPHA or mode is not Mode.BETA\n",
        )
        self.assert_enum_vsd(("TABLE", "table"), ("dispatch", "function"))

    def test_an_inline_selection_shares_its_enum_with_a_match(self) -> None:
        self.add_file(
            "pkg/app.py",
            ENUM_MODES
            + "def select(mode):\n"
            "    return {Mode.ALPHA: 1, Mode.BETA: 2}[mode]\n"
            "def dispatch(mode):\n"
            "    match mode:\n"
            "        case Mode.ALPHA | Mode.BETA: return True\n",
        )
        self.assert_enum_vsd(("select", "function"), ("dispatch", "function"))

    def test_numeric_enum_dispatch_reports_the_declared_names(self) -> None:
        self.add_file(
            "pkg/modes.py",
            "from enum import IntEnum, auto\n"
            "class Mode(IntEnum):\n"
            "    ALPHA = 1\n"
            "    BETA = auto()\n",
        )
        self.add_file(
            "pkg/app.py",
            "from .modes import *\n" + ENUM_TABLE + "\n" + ENUM_DISPATCH,
        )
        self.assert_enum_vsd(
            ("TABLE", "table"), ("dispatch", "function"),
            literals=("pkg/modes.py:Mode.ALPHA", "pkg/modes.py:Mode.BETA"),
        )

    def test_custom_string_members_with_metadata_are_table_keys(self) -> None:
        self.add_file(
            "pkg/app.py",
            "from enum import Enum\n"
            "class Mode(str, Enum):\n"
            "    def __new__(cls, label, name):\n"
            "        member = str.__new__(cls, name)\n"
            "        member._value_ = name\n"
            "        member.label = label\n"
            "        return member\n"
            "    ALPHA = 'First', 'alpha'\n"
            "    BETA = 'Second', 'beta'\n"
            + ENUM_TABLE + "\n" + ENUM_DISPATCH,
        )
        self.assert_enum_vsd(("TABLE", "table"), ("dispatch", "function"))

    def test_a_mapping_proxy_table_keyed_by_members_is_read(self) -> None:
        self.add_file(
            "pkg/app.py",
            ENUM_MODES
            + "\nfrom types import MappingProxyType\n\n"
            + ENUM_PROXY_TABLE
            + "\n\n"
            + ENUM_DISPATCH,
        )
        self.assert_enum_vsd(("TABLE", "table"), ("dispatch", "function"))

    def test_an_imported_enum_use_is_owned_by_the_imported_table(self) -> None:
        self.add_file("pkg/todo.py", ENUM_MODES)
        self.add_file(
            "pkg/owner.py",
            "from .todo import Mode\n"
            "\n"
            "TABLE = {Mode.ALPHA: 1, Mode.BETA: 2}\n"
            "\n"
            "def pick(mode):\n"
            "    return TABLE[mode]\n",
        )
        self.add_file(
            "pkg/use.py",
            "from .owner import Mode\n"
            "\n"
            "\n"
            "def matches(mode):\n"
            "    return mode == Mode.ALPHA\n",
        )
        self.assert_vocabulary_literals(
            "pkg/use.py", [5], "TABLE", owner_path="pkg/owner.py", owner_line=3,
        )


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
        self.add_file(
            "owner.py",
            'TABLE = {"alpha": register("alpha"), "beta": 2}\n'
            "def pick(kind):\n"
            "    return TABLE[kind]\n",
        )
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
        self.assert_vocabulary_literals("use.py", [3, 5, 8, 9], "TABLE", owner_path="owner.py")



class VocabularyLiteralTests(VariantCase):
    def test_repeated_literal_uses_are_counted_with_a_source_witness(self) -> None:
        self.add_file("owner.py", TABLE_DICT_ONE + "def pick(kind):\n    return TABLE[kind]\n")
        self.add_file(
            "use.py",
            'import owner\n\n("alpha" == first) or ("alpha" == second)\nsend("alpha")\n("alpha" == third)\n',
        )
        findings = self.rejected()
        self.assertEqual({row["location"]: row["value"] for row in findings}, {"use.py:3": 2, "use.py:5": 1})
        for row in findings:
            witness = report_text(row, "measurement", "message")
            self.assertIn(
                f'{row["location"]} uses "alpha" outside its owning table owner.py:1 TABLE', witness,
            )

    def setUp(self) -> None:
        super().setUp()
        self.write_config(variant_config())
        self.add_file("init.el", ";; Emacs Lisp fixture\n")

    def test_keywords_neither_declare_nor_match_members(self) -> None:
        self.add_file(
            "views.el",
            '(defconst fields \'((:eval . string) (alpha . 1) (beta . 2)))\n'
            '(defconst labels \'(":type" "gamma"))\n'
            '(defun pick (key) (assq key fields) (memq key labels))\n'
            '(list ":eval" :type)\n',
        )
        self.assertEqual(report_value(self.accepted(), "measurement", "owners"), 2)

    def test_lisp_truth_and_nil_neither_declare_nor_match_members(self) -> None:
        self.add_file(
            "views.el",
            '(defconst flags \'(t nil alpha beta))\n'
            '(defconst labels \'("nil" "t" "gamma"))\n'
            '(defun pick (key) (memq key flags) (memq key labels))\n'
            '(list \'((t . default) (nil . default)))\n',
        )
        self.assertEqual(report_value(self.accepted(), "measurement", "owners"), 2)

    def test_one_character_keys_neither_declare_nor_match_members(self) -> None:
        self.add_file(
            "keys.py",
            'KEYS = {"g": 1, "go": 2}\n'
            'COMMANDS = {"r": 0, "refresh": 1, "exit": 2}\n'
            'selected = (KEYS[key], COMMANDS[key])\n'
            'bind("g", refresh)\nbind("r", refresh)\n',
        )
        self.assertEqual(report_value(self.accepted(), "measurement", "owners"), 1)

    def test_a_module_without_a_dependency_cannot_copy_the_table(self) -> None:
        self.add_file(
            "packages.el",
            "(defconst recipes '(vterm straight))\n"
            "(defun known-p (name) (memq name recipes))\n",
        )
        self.add_file("clipboard.el", "(require 'vterm)\n")
        self.add_file("owner.py", TABLE_DICT_ONE + "def pick(k):\n    return TABLE[k]\nimport view\n")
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
            'from owner import lookup as choose, forward\n'
            'choose("alpha")\nforward("alpha")\n',
        )
        self.accepted()

    def test_a_dependent_python_comparison_reports_the_direct_owner_only(self) -> None:
        self.add_file("owner.py", TABLE_DICT_ONE + "def pick(kind):\n    return TABLE[kind]\n")
        self.add_file("reader.py", "import owner\n")
        self.add_file("other.py", 'def matches(value):\n    return value == "alpha"\n')
        self.add_file("use.py", 'import reader\n\ndef matches(value):\n    return value == "alpha"\n')
        self.accepted()
        self.add_file("direct.py", 'import owner\n\ndef matches(value):\n    return value == "alpha"\n')
        self.assert_vocabulary_literals("direct.py", [4], "TABLE", owner_path="owner.py")

    def test_a_dependent_lisp_comparison_reports_the_reachable_owner(self) -> None:
        self.add_file(
            "owner.el",
            "(defconst variants '(alpha beta))\n"
            "(defun known-p (value) (memq value variants))\n"
            "(provide 'owner)\n",
        )
        self.add_file("other.el", "(defun matches (value) (eq value 'alpha))\n")
        self.add_file("use.el", "(require 'owner)\n(defun matches (value) (eq value 'alpha))\n")
        self.assert_vocabulary_literals("use.el", [2], "variants", owner_path="owner.el")


class NamingVariantTests(VariantCase):
    def test_python_naming_positions_are_not_dispatch(self) -> None:
        self.add_file(
            "pkg/app.py",
            "from enum import StrEnum\n"
            "class Mode(StrEnum):\n"
            '    ALPHA = "alpha"\n'
            '    BETA = "beta"\n'
            "TABLE = {Mode.ALPHA: 1, Mode.BETA: 2}\n"
            "def pick(mode):\n"
            "    return TABLE[mode]\n"
            "class Config:\n"
            "    mode: Mode = Mode.ALPHA\n"
            "def dispatch(mode: Mode = Mode.ALPHA):\n"
            "    return Mode.BETA\n"
            "def run():\n"
            "    execute(Mode.ALPHA)\n"
            '    send("alpha")\n',
        )
        self.accepted()

    def test_unknown_calls_and_defaults_are_not_dispatch(self) -> None:
        self.add_file("owner.py", TABLE_DICT_ONE + "def pick(k):\n    return TABLE[k]\n")
        self.add_file(
            "use.py",
            'import owner\n'
            'def run(kind="alpha"):\n'
            '    raise factory("alpha")\n'
            '    client.info("alpha")\n'
            '    print("alpha")\n',
        )
        self.accepted()


class ExportListTests(VariantCase):
    def test_exported_names_are_not_a_table_of_variants(self) -> None:
        self.add_file("pkg/program.py", 'COMMANDS = {"run": 1, "build": 2}\n')
        self.add_file(
            "pkg/__init__.py",
            "from .program import COMMANDS\n"
            '__all__ = ("run", "build")\n',
        )
        self.accepted()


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
            classes=InventoryClasses(
                {}, {path: Source("lua") for path in paths}, set(paths), gitlinks=set(),
            ),
            language_drivers={**adapters.language_drivers(), "lua": record},
        )
        with mock.patch("quality_gate.variant_dispatch.select_files", return_value=(paths, [])):
            result = variant_dispatch._run_variant_dispatch(context)
        return report_rows(result.to_json(), "findings")

    def test_a_sourced_scope_language_resolves_tables_through_its_closure(self) -> None:
        def sourced(_graph: GraphSource, sources: list[str], _prepared: object) -> list[Edge]:
            edges = []
            if "use.lua" in sources:
                edges.append(Edge("use.lua", "mid.lua", 1, kind="source"))
            if "mid.lua" in sources:
                edges.append(Edge("mid.lua", "near.lua", 1, kind="source"))
            return edges

        files = {
            "far.lua": 'FAR = {"alpha": 1, "beta": 2}\ndef pick(k):\n    return FAR[k]\n',
            "mid.lua": 'def noop():\n    return 0\n',
            "near.lua": 'NEAR = {"alpha": 1, "gamma": 2}\ndef pick(k):\n    return NEAR[k]\n',
            "use.lua": 'send("alpha")\nvalue == "alpha"\n',
        }
        record = replace(
            adapters.language_drivers()[SourceLanguage.PYTHON], module_edges=sourced,
            sourced_tables=True,
        )
        findings = self.run_language(record, files)
        owners = [report_text(row, "measurement", "owner", "path") for row in findings]
        self.assertEqual([report_text(row, "location") for row in findings], ["use.lua:2"])
        self.assertEqual(owners, ["near.lua"])
        repository = replace(record, sourced_tables=False)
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

    def test_a_call_reads_through_a_table_only_by_a_function_that_reads_it(self) -> None:
        owner = languages.Owner("owner.py", "TABLE", 1, 1, frozenset({"alpha"}), table=True)
        shapes = languages.VariantShapes(
            [owner],
            readers={
                ("owner.py", "lookup"): frozenset({("TABLE",)}),
                ("owner.py", "other"): frozenset({("OTHER",)}),
            },
        )
        production = {"owner.py": False, "use.py": False}
        references = variant_dispatch._VocabularyReferences([Edge("use.py", "owner.py", 1)], [], production)
        self.assertIsNone(variant_dispatch._DeclaredTables(shapes, references).owner("use.py", "alpha"))
        vars(shapes)["selections"] = {("owner.py", ("TABLE",))}
        tables = variant_dispatch._DeclaredTables(shapes, references)
        self.assertIs(tables.owner("use.py", "alpha"), owner)
        for callee, reads in ((("lookup",), True), (("other",), False), (("gone",), False), ((), False)):
            with self.subTest(callee=callee):
                self.assertIs(tables.read_through("use.py", callee, owner), reads)


class LispDispatchTests(VariantCase):
    def setUp(self) -> None:
        super().setUp()
        self.write_config(variant_config())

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
        self.add_file(
            "owner.el",
            "(defconst variants '(alpha beta))\n"
            "(defun known-p (value) (memq value variants))\n"
            "(provide 'owner)\n",
        )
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
        self.add_file(
            "owner.el",
            "(defconst variants '(alpha beta))\n"
            "(defun known-p (value) (memq value variants))\n"
            "(provide 'owner)\n",
        )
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
        self.add_file(
            "owner.el",
            "(defconst variants '(alpha beta))\n"
            "(defun known-p (value) (memq value variants))\n"
            "(provide 'owner)\n",
        )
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
            '  (message "unknown alpha: %s" kind))\n'
            '(defun pick (kind) (cdr (assq kind variants)))\n',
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

    def test_constant_lisp_subjects_are_ignored(self) -> None:
        self.add_file(
            "dispatch.el",
            "(defun first (kind) (pcase kind ('alpha 1) ('beta 2)))\n"
            "(defun second () (cl-case 'alpha (alpha 3) (beta 4)))\n"
            "(defun third () (cond ((eq '(kind) 'alpha) 5) ((eq '(kind) 'beta) 6)))\n",
        )
        self.assertEqual(report_value(self.accepted(), "measurement", "owners"), 1)

    def test_changed_lisp_owner_links_to_python(self) -> None:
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

    def test_lisp_reader_failure_is_a_check_error(self) -> None:
        self.add_file("dispatch.el", "(defun broken (kind)")
        self.assert_read_error("cannot read dispatch.el: ")

    def test_lisp_batch_process_failure_is_a_check_error(self) -> None:
        self.add_file("dispatch.el", "(defun first (kind) kind)\n")
        failure = RunResult((), "error", None, error="Emacs could not start")
        with mock.patch.object(elisp_lang, "run", return_value=failure):
            self.assert_check_error("Emacs could not start")

    def test_a_check_that_stops_the_run_names_its_command(self) -> None:
        self.add_file("dispatch.el", "(defun first (kind) kind)\n")
        failure = RunResult((), "error", None, error="Emacs could not start")
        with mock.patch.object(elisp_lang, "run", return_value=failure):
            result, _document, _check = self.run_variant()
        self.assertEqual(result.stderr.splitlines()[-3:], [
            "variant-dispatch: error: Emacs could not start",
            "  Command: python3 -I qg.py check --only variant-dispatch",
            "check: --json holds every detail this log leaves out",
        ])


class ShellDispatchTests(VariantCase):
    def setUp(self) -> None:
        super().setUp()
        self.write_config(variant_config())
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
        self.add_file(
            "owner.sh",
            'declare -A variants=([alpha]=1 [beta]=2)\n'
            'pick() { echo "${variants[$1]}"; }\n',
        )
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
            'echo "unknown alpha: $kind"\n'
            'pick() { echo "${variants[$1]}"; }\n',
        )
        self.add_file("other.sh", "send alpha\n")
        self.add_file(
            "run_test.sh",
            'declare -A variants=([alpha]=alpha [delta]=2)\n'
            'send alpha\n'
            'pick() { echo "${variants[$1]}"; }\n',
        )
        findings = self.rejected()
        self.assertEqual(
            [finding["location"] for finding in findings],
            [f"run.sh:{line}" for line in (2, 3, 4, 5, 6)] + ["run_test.sh:2"],
            findings,
        )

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
        self.assert_read_error("run.sh: shfmt parse failed")


PY_VARIANT_TABLE = 'TABLE = {"a": first, "b": second}\n\n\n'
PY_VARIANT_DISPATCH = (
    "def dispatch(kind, value):\n"
    "    return TABLE[kind](value)\n\n\n"
    "def direct(value):\n"
    "    return first(value)\n"
)


class VariantTableTests(VariantCase):
    def findings(self, check: dict[str, object], rule: str) -> list[JsonObject]:
        return [
            row for row in report_rows(check, "findings")
            if row["rule"] == f"variant_dispatch/{rule}"
        ]

    def one(self, check: dict[str, object], rule: str) -> JsonObject:
        rows = self.findings(check, rule)
        self.assertEqual(len(rows), 1, rows)
        self.assertTrue(rows[0]["blocking"] is True)
        return rows[0]

    def test_python_direct_variant_use_blocks_and_callback_table_is_ignored(self) -> None:
        self.add_file("pkg/app.py", (
            "def shared(value):\n"
            "    return value\n\n\n"
            "def alpha(value):\n"
            "    return shared(value)\n\n\n"
            "def beta(value):\n"
            "    return shared(value)\n\n\n"
            'KEYMAP = {"a": alpha, "b": beta}\n\n\n'
            "def register(bindings):\n"
            "    return bindings\n\n\n"
            "register(KEYMAP)\n\n\n"
            "def helper(value):\n"
            "    return value\n\n\n"
            "def first(value):\n"
            "    return helper(value)\n\n\n"
            "def second(value):\n"
            "    return value\n\n\n"
            + PY_VARIANT_TABLE + PY_VARIANT_DISPATCH
        ))
        result, _document, check = self.run_variant()
        self.assertEqual(result.returncode, 1, output(result))
        use = self.one(check, "variant-use")
        self.assertIn("first", report_text(use, "subject"))
        self.assertIn("TABLE", report_text(use, "subject"))
        self.assertEqual(
            report_value(use, "measurement", "table"),
            {"path": "pkg/app.py", "line": 35, "name": "TABLE"},
        )
        self.assertEqual(self.findings(check, "shared-steps"), [])

    def test_record_variants_stop_at_the_shared_service(self) -> None:
        self.add_file("service.py", (
            "class Receipt: pass\n"
            "def persist(): return Receipt()\n"
            "def notify(): pass\n"
        ))
        self.add_file("orders.py", (
            "from service import persist, notify\n"
            "def prepare(): return persist()\n"
            "def post(): notify(); return prepare()\n"
            "def mail(): receipt = persist(); notify(); return receipt\n"
            'OPTIONS = {"paper": {"send": post}, "email": {"send": mail}}\n'
            'def send(kind): return OPTIONS[kind]["send"]()\n'
        ))
        result, _document, check = self.run_variant()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(check["outcome"], "fail")
        shared = self.one(check, "shared-steps")
        self.assertEqual(report_value(shared, "measurement", "slot"), "send")
        self.assertEqual(
            [step["name"] for step in report_rows(shared, "measurement", "steps")],
            ["persist", "notify"],
        )

    def test_only_the_invoked_binding_declares_variants(self) -> None:
        self.add_file("app.py", (
            "def first(): pass\n"
            "def second(): pass\n"
            "def open_file(): pass\n"
            "def close_file(): pass\n"
            'CALLBACKS = {"open": open_file, "close": close_file}\n'
            "def register(kind, install):\n"
            "    handler = CALLBACKS[kind]\n"
            "    install(handler)\n"
            "def invoke(handler, first): handler(); first()\n"
            "def preview(): open_file()\n"
            + PY_VARIANT_TABLE
            + "def dispatch(kind):\n"
            "    chosen = TABLE.get(kind)\n"
            "    chosen()\n"
            "BYPASS = [first]\n"
        ))
        use = self.one(self.run_variant()[2], "variant-use")
        self.assertEqual(report_value(use, "measurement", "variant", "name"), "first")
        self.assertEqual(use["location"], "app.py:17")

    def test_local_dispatch_uses_the_called_field(self) -> None:
        self.add_file("app.py", (
            "from typing import NamedTuple\n"
            "class Button(NamedTuple):\n"
            "    callback: object\n"
            "    def register(self): pass\n"
            "def click(): pass\n"
            "def hover(): pass\n"
            "def add(): pass\n"
            "def remove(): pass\n"
            'BUTTONS = {"left": Button(click), "right": Button(hover)}\n'
            "def setup(key): BUTTONS[key].register(); click()\n"
            "def edit(key):\n"
            "    actions = {1: add, 2: remove}\n"
            "    actions[key]()\n"
            "def direct(): add()\n"
        ))
        finding, = self.rejected()
        self.assertEqual(report_value(finding, "measurement", "table", "name"), "edit.actions")
        self.assertEqual(finding["location"], "app.py:14")

    def test_local_variants_compare_only_the_helpers_they_call(self) -> None:
        self.add_file("layouts.py", (
            "def hidden(): pass\n"
            "def render(key):\n"
            "    def paint(): pass\n"
            "    def tall():\n"
            "        def unused(): hidden()\n"
            "        paint()\n"
            "    def wide(): hidden(); paint()\n"
            "    entries = [tall, wide]\n"
            "    entries[key]()\n"
            "    tall()\n"
        ))
        result, _document, check = self.run_variant()
        self.assertEqual(result.returncode, 1, output(result))
        use = self.one(check, "variant-use")
        self.assertEqual(report_value(use, "measurement", "variant", "name"), "render.tall")
        self.assertEqual(self.findings(check, "shared-steps"), [])

    def test_record_rows_name_their_callables_by_field(self) -> None:
        self.add_file("service.py", "def reserve(): pass\ndef confirm(): pass\n")
        self.add_file("parcels.py", (
            "from dataclasses import dataclass\n"
            "from functools import partial\n"
            "from service import confirm, reserve\n"
            "@dataclass\n"
            "class Labels:\n"
            "    render: object\n"
            "@dataclass\n"
            "class Carrier:\n"
            "    book: object\n"
            "    labels: Labels\n"
            "def road(): reserve(); confirm()\n"
            "def air(speed): reserve(); confirm()\n"
            "def paper(): pass\n"
            "def screen(): pass\n"
            "CARRIERS = {\n"
            "    b'road': Carrier(road, labels=Labels(paper)),\n"
            "    b'air': Carrier(partial(air, 2), labels=Labels(screen)),\n"
            "}\n"
            "def book(code):\n"
            "    carrier = CARRIERS[code]\n"
            "    carrier.labels.render()\n"
            "def bypass(): paper()\n"
        ))
        result, _document, check = self.run_variant()
        self.assertEqual(result.returncode, 1, output(result))
        use = self.one(check, "variant-use")
        self.assertEqual(report_value(use, "measurement", "variant", "name"), "paper")
        shared = self.one(check, "shared-steps")
        self.assertEqual(report_value(shared, "measurement", "slot"), "book")
        self.assertIn("b'road':road and b'air':air", report_text(shared, "subject"))

    def test_the_file_of_a_row_may_use_its_own_variant(self) -> None:
        self.add_file("road.py", "def road(): pass\ndef retry(): road()\n")
        self.add_file("air.py", "def air(): pass\n")
        self.add_file("carriers.py", (
            "from types import MappingProxyType\n"
            "from air import air\n"
            "from road import road\n"
            "CARRIERS = MappingProxyType({'road': road, 'rail': road, 'air': air})\n"
            "def book(code): CARRIERS[code]()\n"
            "def bypass(): road()\n"
        ))
        finding, = self.rejected()
        self.assertEqual(finding["location"], "carriers.py:6")

    def test_repeated_direct_calls_on_one_line_are_counted(self) -> None:
        self.add_file("orders.py", (
            "def first(): pass\n"
            "def second(): pass\n"
            + PY_VARIANT_TABLE
            + "def dispatch(kind): TABLE[kind]()\n"
            "def bypass(): first(); first()\n"
        ))
        finding, = self.rejected()
        self.assertEqual(finding["rule"], "variant_dispatch/variant-use")
        self.assertEqual(finding["value"], 2)

    def test_lisp_reader_can_call_an_imported_table(self) -> None:
        self.add_file("foods.el", (
            "(defun bake () (funcall #\'serve))\n"
            "(defun fry () (serve))\n"
            "(defun serve () t)\n"
            "(defconst methods \'((bread . bake) (egg . fry)))\n"
            "(provide \'foods)\n"
        ))
        self.add_file("cook.el", (
            "(require \'foods)\n"
            "(defun cook (food) (let ((recipe (alist-get food methods))) (funcall recipe)))\n"
            "(defun direct (bake) (funcall #\'fry bake))\n"
        ))
        result, _document, check = self.run_variant()
        self.assertEqual(result.returncode, 1, output(result))
        use = self.one(check, "variant-use")
        self.assertIn("fry", report_text(use, "subject"))
        self.assertEqual(self.findings(check, "shared-steps"), [])

    def test_lisp_rows_hold_functions_under_keywords(self) -> None:
        self.add_file("agents.el", (
            "(defun agents-write () t)\n"
            "(defun agents-red () (agents-write))\n"
            "(defun agents-blue () (agents-write))\n"
            "(defconst agents-rows '((red \"red\" (run) :config (\"red.json\" . agents-red))\n"
            "                        (blue \"blue\" (run) :config (\"blue.json\" . agents-blue))))\n"
            "(defconst agents-keys '((\"a\" . agents-open) (\"b\" . agents-close)))\n"
            "(defun agents-open () (agents-write))\n"
            "(defun agents-close () (agents-write))\n"
            "(defun agents-bind (map)\n"
            "  (dolist (row agents-keys) (define-key map (car row) (cdr row))) (agents-open))\n"
            "(defun agents-start (name)\n"
            "  (let* ((row (assq name agents-rows)) (spec (plist-get (nthcdr 3 row) :config)))\n"
            "    (when-let ((config (cdr spec))) (funcall config))))\n"
            "(defun agents-direct () (mapcar #'agents-red nil))\n"
        ))
        check = self.run_variant()[2]
        use = self.one(check, "variant-use")
        self.assertEqual(use["location"], "agents.el:14")
        self.assertEqual(self.findings(check, "shared-steps"), [])

    def test_separate_variant_files_are_reached_through_the_table(self) -> None:
        self.add_file("helper.py", "def helper(value):\n    return value\n")
        self.add_file(
            "first.py", "from helper import helper\n\n\ndef first(value):\n    return helper(value)\n",
        )
        self.add_file(
            "second.py", "from helper import helper\n\n\ndef second(value):\n    return helper(value)\n",
        )
        self.add_file("owner.py", (
            "from first import first\n"
            "from second import second\n"
            + PY_VARIANT_TABLE.rstrip("\n") + "\n"
        ))
        self.add_file("use.py", (
            "from owner import TABLE\n"
            "from first import first\n\n\n" + PY_VARIANT_DISPATCH
        ))
        result, _document, check = self.run_variant()
        self.assertEqual(result.returncode, 1, output(result))
        use = self.one(check, "variant-use")
        self.assertIn("owner.py:3 TABLE", report_text(use, "subject"))
        self.assertEqual(self.findings(check, "shared-steps"), [])

    def test_lisp_direct_use_and_shared_steps_ignore_keymap(self) -> None:
        self.add_file("app.el", (
            "(defun editor-shared (value) value)\n"
            "(defun editor-alpha (value) (editor-shared value))\n"
            "(defun editor-beta (value) (editor-shared value))\n"
            "(defconst editor-keymap \'((click . editor-alpha) (tap . editor-beta)))\n"
            "(defun app-helper (value) value)\n"
            "(defun app-first (value) (app-helper value))\n"
            "(defun app-second (value) (app-helper value))\n"
            "(defconst app-handlers \'((first . app-first) (second . app-second)))\n"
            "(defun app-dispatch (kind value)\n"
            "  (funcall (cdr (assq kind app-handlers)) value))\n"
            "(defun app-direct (value) (app-first value))\n"
            "(provide \'app)\n"
        ))
        result, _document, check = self.run_variant()
        self.assertEqual(result.returncode, 1, output(result))
        use = self.one(check, "variant-use")
        self.assertIn("app-handlers", report_text(use, "subject"))
        self.assertEqual(self.findings(check, "shared-steps"), [])

    def test_shell_calls_only_the_selected_command(self) -> None:
        self.default_tool_env()
        self.add_file("menus.sh", (
            "declare -A callbacks=([click]=start [tap]=stop)\n"
            "commands=(build clean)\n"
            "retry=(start stop)\n"
            "start() { :; }; stop() { :; }\n"
            "build() { :; }\nclean() { :; }\n"
            'install() { local cmd="${callbacks[$1]}"; register "$cmd"; }\n'
            'run() { local cmd="${commands[$1]}"; "$cmd"; }\n'
            'label() { "show-${callbacks[$1]}"; "${retry[@]}"; }\n'
            "start\nbuild\n"
        ))
        finding, = self.rejected()
        self.assertEqual(report_value(finding, "measurement", "table", "name"), "commands")
        self.assertEqual(finding["location"], "menus.sh:11")

    def test_shell_direct_use_and_shared_steps_ignore_callback_table(self) -> None:
        self.default_tool_env()
        self.add_file("app.sh", (
            "declare -A callbacks=([click]=alpha [tap]=beta)\n"
            "declare -A handlers=([first]=app_first [second]=app_second)\n"
            "alpha() { shared \"$1\"; }\n"
            "beta() { shared \"$1\"; }\n"
            "shared() { echo \"$1\"; }\n"
            "register() { :; }\n"
            "register \"${callbacks[$1]}\"\n"
            "app_first() { app_helper \"$1\"; }\n"
            "app_second() { app_helper \"$1\"; }\n"
            "app_helper() { echo \"$1\"; }\n"
            "dispatch() {\n"
            "  local handler=\"${handlers[$1]}\"\n"
            "  \"$handler\" \"$2\"\n"
            "  $handler \"$2\"\n"
            "  \"${handlers[$1]}\" \"$2\"\n"
            "}\n"
            "direct() { app_first \"$1\"; }\n"
        ))
        result, _document, check = self.run_variant()
        self.assertEqual(result.returncode, 1, output(result))
        use = self.one(check, "variant-use")
        self.assertIn("handlers", report_text(use, "subject"))
        self.assertEqual(self.findings(check, "shared-steps"), [])

    def test_three_variants_sharing_a_sequence_are_one_blocking_finding(self) -> None:
        self.add_file("service.py", "def prepare(): pass\ndef save(): pass\n")
        self.add_file("app.py", (
            "from service import prepare, save\n"
            "def alpha(): prepare(); save()\n"
            "def beta(): prepare(); save()\n"
            "def gamma(): prepare(); save()\n"
            'TABLE = {\n'
            '    "a": {"send": alpha, "retry": alpha},\n'
            '    "b": {"send": beta, "retry": alpha},\n'
            '    "c": {"send": gamma, "retry": alpha},\n'
            '}\n'
            'def dispatch(kind): TABLE[kind]["send"]()\n'
        ))
        finding, = self.rejected()
        self.assertEqual(finding["rule"], "variant_dispatch/shared-steps")
        self.assertEqual(finding["threshold"], 0)
        self.assertEqual(finding["value"], 2)
        self.assertTrue(finding["blocking"])
        subject = report_text(finding, "subject")
        for word in (
            "TABLE", "send", "a:alpha", "b:beta", "c:gamma", "prepare", "save",
            "move the sequence to the caller of the table",
        ):
            self.assertIn(word, subject)
        self.assertEqual(report_value(finding, "measurement", "slot"), "send")
        self.assertEqual(
            [row["key"] for row in report_rows(finding, "measurement", "variants")],
            ["a", "b", "c"],
        )
        self.assertEqual(report_value(finding, "measurement", "steps"), [
            {"path": "service.py", "line": 1, "name": "prepare"},
            {"path": "service.py", "line": 2, "name": "save"},
        ])

    def test_good_sharing_is_accepted_in_python(self) -> None:
        self.add_file("service.py", (
            "def prepare(): pass\n"
            "def save(): pass\n"
            "class Receipt:\n"
            "    @classmethod\n"
            "    def empty(cls): return cls()\n"
            "class Failure(Exception): pass\n"
        ))
        self.add_file("app.py", (
            "from service import Failure, Receipt, prepare, save\n"
            "def local_one(): pass\n"
            "def local_two(): pass\n"
            "def single_a(): prepare()\n"
            "def single_b(): prepare()\n"
            "def local_a(): local_one(); local_two()\n"
            "def local_b(): local_one(); local_two()\n"
            "def types_a(): Receipt(); raise Failure()\n"
            "def types_b(): Receipt(); raise Failure()\n"
            "def partial_a(): prepare(); save(); return Receipt.empty()\n"
            "def partial_b(): prepare(); save(); return Receipt.empty()\n"
            "def partial_c(): prepare(); return Receipt.empty()\n"
            'SINGLE = {"a": single_a, "b": single_b}\n'
            'LOCAL = {"a": local_a, "b": local_b}\n'
            'TYPES = {"a": types_a, "b": types_b}\n'
            'PARTIAL = {"a": partial_a, "b": partial_b, "c": partial_c}\n'
            "def run_single(kind): SINGLE[kind]()\n"
            "def run_local(kind): LOCAL[kind]()\n"
            "def run_types(kind): TYPES[kind]()\n"
            "def run_partial(kind): PARTIAL[kind]()\n"
        ))
        self.accepted()

    def test_good_sharing_is_accepted_in_lisp(self) -> None:
        self.add_file("service.el", (
            "(defun service-one (value) value)\n"
            "(defun service-two (value) value)\n"
            "(require 'cl-lib)\n"
            "(cl-defstruct receipt value)\n"
            "(define-error 'failure \"Failure\")\n"
            "(provide 'service)\n"
        ))
        self.add_file("app.el", (
            "(require 'service)\n"
            "(defun local-one (value) value)\n"
            "(defun local-two (value) value)\n"
            "(defun single-a (value) (service-one value))\n"
            "(defun single-b (value) (service-one value))\n"
            "(defun local-a (value) (local-two (local-one value)))\n"
            "(defun local-b (value) (local-two (local-one value)))\n"
            "(defun types-a () (make-receipt :value 1) (signal 'failure nil))\n"
            "(defun types-b () (make-receipt :value 1) (signal 'failure nil))\n"
            "(defun partial-a (value) (service-one value) (service-two value))\n"
            "(defun partial-b (value) (service-one value) (service-two value))\n"
            "(defun partial-c (value) (service-one value))\n"
            "(defconst single-handlers '((a . single-a) (b . single-b)))\n"
            "(defconst local-handlers '((a . local-a) (b . local-b)))\n"
            "(defconst type-handlers '((a . types-a) (b . types-b)))\n"
            "(defconst partial-handlers '((a . partial-a) (b . partial-b) (c . partial-c)))\n"
            "(defun run-single (kind value) (funcall (cdr (assq kind single-handlers)) value))\n"
            "(defun run-local (kind value) (funcall (cdr (assq kind local-handlers)) value))\n"
            "(defun run-types (kind) (funcall (cdr (assq kind type-handlers))))\n"
            "(defun run-partial (kind value) (funcall (cdr (assq kind partial-handlers)) value))\n"
            "(provide 'app)\n"
        ))
        self.accepted()

    def test_good_sharing_is_accepted_in_shell(self) -> None:
        self.default_tool_env()
        self.add_file("service.sh", (
            "service_one() { :; }\n"
            "service_two() { :; }\n"
        ))
        self.add_file("app.sh", (
            "source ./service.sh\n"
            "local_one() { :; }\n"
            "local_two() { :; }\n"
            "single_a() { service_one \"$1\"; }\n"
            "single_b() { service_one \"$1\"; }\n"
            "local_a() { local_one \"$1\"; local_two \"$1\"; }\n"
            "local_b() { local_one \"$1\"; local_two \"$1\"; }\n"
            "error_a() { printf '%s' \"$1\" >&2; return 1; }\n"
            "error_b() { printf '%s' \"$1\" >&2; return 1; }\n"
            "partial_a() { service_one \"$1\"; service_two \"$1\"; }\n"
            "partial_b() { service_one \"$1\"; service_two \"$1\"; }\n"
            "partial_c() { service_one \"$1\"; }\n"
            "declare -A single_handlers=([a]=single_a [b]=single_b)\n"
            "declare -A local_handlers=([a]=local_a [b]=local_b)\n"
            "declare -A error_handlers=([a]=error_a [b]=error_b)\n"
            "declare -A partial_handlers=([a]=partial_a [b]=partial_b [c]=partial_c)\n"
            "run_single() { local handler=\"${single_handlers[$1]}\"; \"$handler\" \"$2\"; }\n"
            "run_local() { local handler=\"${local_handlers[$1]}\"; \"$handler\" \"$2\"; }\n"
            "run_error() { local handler=\"${error_handlers[$1]}\"; \"$handler\" \"$2\"; }\n"
            "run_partial() { local handler=\"${partial_handlers[$1]}\"; \"$handler\" \"$2\"; }\n"
        ))
        self.accepted()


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

    def test_the_policy_keys_are_parsed_with_their_defaults(self) -> None:
        parsed = load_config(self.repo).checks[VARIANT_CHECK]
        self.assertIsNone(parsed.spec)
        self.assertEqual(parsed.metric_version, "variant-dispatch/3")
        self.assertEqual(parsed.evidence, ("static",))
        self.assertEqual(parsed.threshold, 0)

    def test_an_unknown_key_is_a_configuration_error(self) -> None:
        self.write_config(variant_config(extra="min_places = 2\n"))
        result = self.run_qg("check", "--only", VARIANT_CHECK)
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("min_places", output(result))


class FinishTests(unittest.TestCase):
    def measured(self) -> tuple[list[ratchet.Finding], int]:
        candidates = [
            ratchet.Finding(subject, 1, "a.py:1", rule="variant_dispatch/VSD")
            for subject in ("second", "first")
        ]
        return candidates, 3

    def run_finish(
        self, evaluated: tuple[ratchet.ThresholdResult | None, str | None],
    ) -> tuple[CheckResult, CheckResult, mock.MagicMock, mock.MagicMock]:
        candidates, count = self.measured()
        result = stub_check_result(fixture_check(), 60)
        with (
            mock.patch.object(CheckRun, "evaluate", return_value=evaluated) as evaluate,
            mock.patch.object(CheckRun, "measured", return_value=result) as finish,
        ):
            returned = variant_dispatch._finish(
                CheckRun(fixture_check(), "pkg"), (candidates, count),
            )
        return returned, result, evaluate, finish

    def test_finish_sorts_findings_and_reports_the_owner_count(self) -> None:
        result_row = ratchet.ThresholdResult([], {}, "pass", satisfied=True)
        returned, result, evaluate, finish = self.run_finish(
            (result_row, None)
        )
        self.assertIs(returned, result)
        self.assertEqual(
            [finding.subject for finding in evaluate.call_args.args[0]],
            ["first", "second"],
        )
        self.assertEqual(
            finish.call_args.kwargs["measurement"],
            {"owners": 3},
        )
        self.assertEqual(finish.call_args.args[0], "pass")

    def test_finish_returns_the_ratchet_failure_as_the_reason(self) -> None:
        returned, result, _evaluate, finish = self.run_finish(
            (None, "measured reason")
        )
        self.assertIs(returned, result)
        self.assertEqual(finish.call_args.kwargs["reason"], "measured reason")
        self.assertNotIn("ratchet", finish.call_args.kwargs)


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
        owners: list[languages.Owner] = []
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
        def owner(name: str, literals: set[str]) -> languages.Owner:
            return languages.Owner("pkg/app.py", name, 1, 2, frozenset(literals))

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
        candidates = variant_dispatch._candidate_findings(languages.VariantShapes(owners))
        self.assertEqual(len(candidates), 1)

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
        first = functions["read_json"]
        second = functions["read_csv"]
        self.assertTrue(python_lang._probes_one_format(first, second, frozenset({"json", "csv"})))
        self.assertFalse(python_lang._probes_one_format(first, second, frozenset({"alpha", "beta"})))
        shapes = languages.VariantShapes()
        python_lang._add_trials("pkg/app.py", tree, frozenset({"json", "csv"}), shapes)
        trial, = shapes.trials
        owner = trial.owner
        self.assertEqual((owner.path, owner.name, owner.start_line), ("pkg/app.py", "load", 12))
        self.assertEqual((trial.first, trial.second, trial.argument), ("read_json", "read_csv", "value"))
        python_lang._add_trials("pkg/app.py", ast.parse(PY_COMPARE_ONE), frozenset(), shapes)
        self.assertEqual(shapes.trials, [trial])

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
        or_load.body.extend(or_load.body[:])
        self.assertEqual(
            list(python_lang._format_probes(or_load, or_functions, frozenset({"json", "csv"}))),
            [("read_json", "read_csv", "value")],
        )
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
            measured = variant_dispatch._measure(
                context, partial(_variant_language, adapters.language_drivers()),
                variant_dispatch._variant_edges,
            )
        self.assertEqual(measured, ([], 1))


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

    def test_enum_formats_report_a_trial_on_the_original_argument(self) -> None:
        self.add_file(
            "pkg/app.py",
            "from enum import StrEnum\n"
            "class Format(StrEnum):\n"
            '    JSON = "json"\n'
            '    CSV = "csv"\n'
            "FORMATS = (Format.JSON, Format.CSV)\n"
            "def read_json(value) -> str: return value\n"
            "def read_csv(value) -> str: return value\n"
            "def load(value):\n"
            "    return read_json(value == Format.JSON) or read_csv(value == Format.JSON)\n"
            "def known(value):\n"
            "    return value in FORMATS\n",
        )
        findings = self.rejected()
        self.assertEqual(
            findings[0]["measurement"],
            {
                "caller": "load", "first": "read_json", "second": "read_csv",
                "argument": "value == Format.JSON",
            },
        )
        self.assertEqual(report_text(findings[1], "measurement", "literal"), "json")
        self.assertEqual(findings[1]["value"], 2)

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


class VocabularyOwnershipTests(VariantCase):
    def setUp(self) -> None:
        super().setUp()
        self.default_tool_env()

    def _assert_owner(self, loc: str, literal: str, owner_path: str, name: str) -> None:
        rows = [r for r in self.rejected() if report_text(r, "location") == loc]
        self.assertEqual(len(rows), 1, rows)
        self.assertEqual(report_text(rows[0], "measurement", "literal"), literal)
        self.assertEqual(report_text(rows[0], "measurement", "owner", "path"), owner_path)
        self.assertEqual(report_text(rows[0], "measurement", "owner", "name"), name)

    def test_class_comprehension_uses_module_table_not_class_import(self) -> None:
        self.add_file("owner.py", 'MODES = {"alpha": 1, "beta": 2}\n')
        self.add_file("other.py", 'MODES = {"gamma": 1, "delta": 2}\n')
        self.add_file(
            "use.py",
            "from owner import MODES\nclass Holder:\n    from other import MODES\n"
            '    vals = [MODES[k] for k in ["alpha"]]\n'
            'def check(name): return name == "alpha" or name == "gamma"\n',
        )
        self.assert_vocabulary_literals("use.py", [5], "MODES", owner_path="owner.py")
        self.add_file(
            "use.py",
            "from owner import MODES\ndef key(): return ''\nclass Holder:\n"
            "    from other import MODES\n    vals = [k for k in MODES[key()]]\n"
            'def check(name): return name == "alpha" or name == "gamma"\n',
        )
        self._assert_owner("use.py:6", "gamma", "other.py", "MODES")

    def test_unrelated_imports_change_no_finding(self) -> None:
        self.add_file("owner.py", 'MODES = {"alpha": 1, "beta": 2}\ndef helper(): return 0\n')
        self.add_file("other.py", 'MODES = {"gamma": 1, "delta": 2}\n')
        self.add_file("bridge.py", "import owner\ndef greet(): return 'hi'\n")
        py_extras = (
            "import bridge\n", "from owner import helper\n", "from other import MODES as OM\n",
            "def lazy(): import owner\n", "def lb(): from bridge import greet\n",
            "def ls():\n    from other import MODES\n    return len(MODES)\n",
            "class C:\n    from other import MODES\n    n = len(MODES)\n",
        )
        for i, extra in enumerate(py_extras):
            self.add_file(f"u{i}.py", extra + 'def f(k): return k == "alpha"\n')
            self.add_file(
                f"p{i}.py",
                extra + 'from owner import MODES\ndef p(k): return MODES[k]\ndef f(k): return k == "alpha"\n',
            )
        self.add_file("owner.el", "(defconst mt '((l_one . 1) (l_two . 2)))\n(provide 'owner)\n")
        self.add_file("other.el", "(defconst mt '((l_three . 1) (l_four . 2)))\n(provide 'other)\n")
        self.add_file("bridge.el", "(require 'owner)\n(provide 'bridge)\n")
        self.add_file("ob.el", "(require 'other)\n(provide 'ob)\n")
        el_base = "(require 'owner)\n(defun p (k) (cdr (assq k mt)))\n(defun f (k) (eq k 'l_one))\n"
        el_extras = ("(require 'bridge)\n", "(require 'ob)\n", "(defun l () (require 'other))\n")
        for i, extra in enumerate(el_extras):
            self.add_file(f"u{i}.el", extra + "(defun f (k) (eq k 'l_one))\n")
            self.add_file(f"p{i}.el", extra + el_base)
        self.add_file("owner.sh", 'declare -A mt=([sh_a]=1 [sh_b]=2)\ng() { echo "${mt[$1]}"; }\n')
        self.add_file("other.sh", "declare -A ut=([sh_a]=1 [sh_z]=2)\n")
        self.add_file("u0.sh", 'source ./other.sh\n[[ "$kind" == sh_a ]]\n')
        got = {(report_text(r, "location"), report_text(r, "measurement", "owner", "path"))
               for r in self.rejected()}
        exp = (
            {(f"p{i}.py:{3 + e.count(chr(10))}", "owner.py") for i, e in enumerate(py_extras)}
            | {(f"p{i}.el:4", "owner.el") for i in range(3)}
        )
        self.assertEqual(got, exp)

    def test_field_lists_and_non_selections_own_nothing(self) -> None:
        self.add_file(
            "fields.py",
            "from enum import StrEnum\nclass Kind(StrEnum):\n    ALPHA = 'alpha'\n    BETA = 'beta'\n"
            "ATTRS = ('alpha', 'beta')\nKEYS = ('gamma', 'delta')\nREQ = {'epsilon', 'zeta'}\n"
            "DEFS = {'eta': 1, 'theta': 2}\nWRITTEN = {'iota': 0, 'kappa': 0}\n"
            "EC = {'alpha': 1, 'beta': 2}\n"
            "def read(obj, data, k):\n"
            "    out = {a: getattr(obj, a) for a in ATTRS}\n"
            "    for x in KEYS: out[x] = 1\n"
            "    if set(data) != REQ: raise ValueError\n"
            "    WRITTEN[k] = 1\n"
            "    return out, DEFS['eta'], KEYS[:1], DEFS[('eta', 'theta')], EC[Kind.ALPHA]\n",
        )
        self.add_file(
            "use.py",
            "import fields\ndef check(k):\n"
            "    return k == 'gamma', k == 'epsilon', k == 'eta', k == 'iota', k == fields.Kind.ALPHA\n",
        )
        self.add_file(
            "fields.el",
            "(defconst fn '(l_one l_two))\n(defconst da '((l_three . 1) (l_four . 2)))\n"
            "(defconst ls '((l_five . 1) (l_six . 2)))\n"
            "(defun rf (k) (dolist (n fn) n) (assq 'l_three da)\n"
            "  (funcall (lambda (ls) (assq k ls)) nil))\n(provide 'fields)\n",
        )
        self.add_file(
            "use.el", "(require 'fields)\n(defun c (k) (or (eq k 'l_one) (eq k 'l_three) (eq k 'l_five)))\n",
        )
        self.add_file(
            "fields.sh",
            "declare -A fm=([sh_a]=1 [sh_b]=2)\ndeclare -A qm=([sh_c]=1 [sh_d]=2)\n"
            'echo "${fm[0]}" "${fm[sh_a]}"\n[[ -v qm["sh_c"] ]]\n',
        )
        self.add_file("use.sh", 'source ./fields.sh\n[[ "$k" == sh_a || "$k" == sh_c ]]\n')
        self.accepted()

    def test_python_aliases_reexports_star_and_dynamic_imports(self) -> None:
        self.add_file(
            "pkg/owner.py",
            'MODES = {"alpha": 1, "beta": 2}\nCHOICES = ("gamma", "delta")\n'
            "def choose(k): return MODES[k]\ndef valid(k): return k in CHOICES\n",
        )
        self.add_file("pkg/api.py", "from .owner import MODES\nfrom .owner import CHOICES as CHOICES\n")
        self.add_file("pkg/other.py", 'MODES = {"alpha": 1, "omega": 2}\n')
        for src, tbl, lit in (
            ("from . import owner as o\ndef f(k): return k == 'alpha'\n", "MODES", "alpha"),
            ("from .owner import MODES as M\ndef f(k): return k == 'alpha'\n", "MODES", "alpha"),
            ("from .api import MODES as M\ndef f(k): return k == 'alpha'\n", "MODES", "alpha"),
            ("from . import api as a\ndef f(k): return a.MODES[k] if k != 'alpha' else 1\n",
             "MODES", "alpha"),
            ("from .api import CHOICES as C\ndef f(k): return k == 'gamma'\n", "CHOICES", "gamma"),
            ("from .owner import *\ndef f(k): return k == 'alpha'\n", "MODES", "alpha"),
        ):
            with self.subTest(src=src):
                self.add_file("pkg/use.py", src)
                self._assert_owner("pkg/use.py:2", lit, "pkg/owner.py", tbl)
        self.add_file(
            "dyn.py",
            'import importlib\ndef l(): return importlib.import_module("pkg.owner")\n'
            'def f(k): return k == "alpha"\n',
        )
        self.add_file("star_lazy.py", 'def l(): from pkg.owner import *\ndef f(k): return k == "alpha"\n')
        self.add_file("pkg/star_a.py", 'AMBIG = {"eta": 1, "theta": 2}\n')
        self.add_file("pkg/star_b.py", 'AMBIG = {"eta": 1, "iota": 2}\n')
        self.add_file(
            "amb_star.py",
            'from pkg.star_a import *\nfrom pkg.star_b import *\ndef p(k): return AMBIG[k]\n'
            'def f(k): return k == "eta"\n',
        )
        (self.repo / "pkg/use.py").unlink()
        self.accepted()

    def test_python_cross_scope_and_ambiguous_bindings(self) -> None:
        self.add_file("owner.py", 'MODES = {"alpha": 1, "beta": 2}\n')
        self.add_file("other.py", 'MODES = {"gamma": 1, "delta": 2}\n')
        self.add_file(
            "api.py",
            "from owner import MODES\ndef u():\n    from other import MODES\n    return len(MODES)\n",
        )
        cases = (
            ("fn-shadow", "def u():\n    from other import MODES\nfrom owner import MODES\n"
             "def c(k): return MODES[k]\ndef f(k): return k == 'alpha'\n", 5),
            ("deferred-sel", "from other import MODES\ndef c(k):\n    from owner import MODES\n"
             "    return MODES[k]\ndef f(k): return k == 'alpha'\n", 5),
            ("cls-body", "from other import MODES\nclass H:\n    from owner import MODES\n"
             "    v = MODES[len]\ndef f(k): return k == 'alpha'\n", 5),
            ("method-skip-cls", "from owner import MODES\nclass H:\n    from other import MODES\n"
             "    def c(self, k): return MODES[k]\ndef f(k): return k == 'alpha'\n", 5),
            ("alias-shadow", "from api import MODES\ndef c(k):\n    l = MODES\n    return l[k]\n"
             "def u(): from other import MODES\ndef f(k): return k == 'alpha'\n", 6),
            ("kw-comp", "from owner import MODES\ndef w(**kw): return kw\n"
             "def c(ks): return w(**{k: MODES[k] for k in ks})\ndef u(): from other import MODES\n"
             "def f(k): return k == 'alpha'\n", 5),
        )
        for label, src, line in cases:
            with self.subTest(case=label):
                self.add_file("use.py", src)
                self.assert_vocabulary_literals("use.py", [line], "MODES", owner_path="owner.py")
        for amb in (
            "from owner import MODES\ndef c(k): return MODES[k]\nfrom other import MODES\n"
            "def f(k): return k == 'alpha'\n",
            "from owner import MODES\ndef c(k): return MODES[k]\nfrom other import *\n"
            "def f(k): return k == 'alpha' or k == 'gamma'\n",
            "MODES = {'eta': 1, 'theta': 2}\ndef c(k): return MODES[k]\nfrom other import *\n"
            "def f(k): return k == 'eta' or k == 'gamma'\n",
            "from owner import MODES\ndef m():\n    global MODES\n    MODES = {}\n"
            "def c(k): return MODES[k]\ndef f(k): return k == 'alpha'\n",
        ):
            with self.subTest(amb=amb):
                self.add_file("use.py", amb)
                self.accepted()
        self.add_file("other_fn.py", "def MODES(): return 0\n")
        self.add_file(
            "use.py",
            "from owner import MODES\ndef c(k): return MODES[k]\nfrom other_fn import *\n"
            "def f(k): return k == 'alpha'\n",
        )
        self.accepted()
        self.add_file("unrelated.py", "OTHER = 1\n")
        self.add_file(
            "use.py",
            "from owner import MODES\ndef c(k): return MODES[k]\nfrom unrelated import *\n"
            "def f(k): return k == 'alpha'\n",
        )
        self.assert_vocabulary_literals("use.py", [4], "MODES", owner_path="owner.py")
        self.add_file(
            "use.py",
            "from owner import MODES\ndef c(k): return MODES[k]\nfrom owner import *\n"
            "def f(k): return k == 'alpha'\n",
        )
        self.assert_vocabulary_literals("use.py", [4], "MODES", owner_path="owner.py")
        self.add_file("owner_priv.py", '_PRIV = {"p_one": 1, "p_two": 2}\n')
        self.add_file("other_priv.py", '_PRIV = {"p_three": 1, "p_four": 2}\n')
        self.add_file("other_priv_exp.py", '_PRIV = {"p_five": 1, "p_six": 2}\n__all__ = ["_PRIV"]\n')
        self.add_file("other_hid.py", 'MODES = {"h_one": 1, "h_two": 2}\nOTHER = 1\n__all__ = ["OTHER"]\n')
        self.add_file("other_empty.py", 'MODES = {"e_one": 1, "e_two": 2}\n__all__ = []\n')
        self.add_file(
            "other_static.py",
            'MODES = {"s_one": 1, "s_two": 2}\nOTHER = EXTRA = MORE = LAST = 1\n'
            '__all__ = ["OTHER"] + ["PLUS"]\n__all__ += ["EXTRA"]\n'
            '__all__.append("MORE")\n__all__.extend(["LAST"])\n',
        )
        self.add_file("other_exp.py", 'MODES = {"x_one": 1, "x_two": 2}\n__all__ = ["MODES"]\n')
        for mod, name, own_mod, lit in (
            ("other_hid", "MODES", "owner", "alpha"),
            ("other_empty", "MODES", "owner", "alpha"),
            ("other_static", "MODES", "owner", "alpha"),
            ("other_priv", "_PRIV", "owner_priv", "p_one"),
        ):
            with self.subTest(kept=mod):
                self.add_file(
                    "use.py",
                    f"from {own_mod} import {name}\ndef c(k): return {name}[k]\nfrom {mod} import *\n"
                    f"def f(k): return k == '{lit}'\n",
                )
                self._assert_owner("use.py:4", lit, f"{own_mod}.py", name)
        self.add_file(
            "use.py",
            "from other_exp import *\ndef c(k): return MODES[k]\ndef f(k): return k == 'x_one'\n",
        )
        self._assert_owner("use.py:3", "x_one", "other_exp.py", "MODES")
        self.add_file(
            "use.py",
            "from other_priv import *\ndef c(k): return _PRIV[k]\ndef f(k): return k == 'p_three'\n",
        )
        self.accepted()
        self.add_file(
            "use.py",
            "from owner import MODES\ndef c(k): return MODES[k]\nfrom other_exp import *\n"
            "def f(k): return k == 'alpha'\n",
        )
        self.accepted()
        self.add_file(
            "use.py",
            "from owner_priv import _PRIV\ndef c(k): return _PRIV[k]\nfrom other_priv_exp import *\n"
            "def f(k): return k == 'p_one'\n",
        )
        self.accepted()
        for label, body in (
            ("name", "NAMES = ['OTHER']\n__all__ = NAMES\n"),
            ("mixed", "OTHER = 1\n__all__ = ['OTHER', OTHER]\n"),
            ("cond", "OTHER = 1\nif OTHER:\n    __all__ = ['OTHER']\n"),
            ("append", "OTHER = 'OTHER'\n__all__ = ['OTHER']\n__all__.append(OTHER)\n"),
            ("alias", "OTHER = 1\n__all__ = ['OTHER']\nref = __all__\n"),
            ("import", "from other_hid import __all__\n"),
            ("del", "MODES = {'d_one': 1, 'd_two': 2}\n__all__ = ['OTHER']\ndel __all__\n"),
        ):
            with self.subTest(non_static_all=label):
                self.add_file("other_dyn.py", body)
                self.add_file(
                    "use.py",
                    "from owner import MODES\ndef c(k): return MODES[k]\nfrom other_dyn import *\n"
                    "def f(k): return k == 'alpha'\n",
                )
                self.accepted()

    def test_python_wildcard_visibility_exports_and_reexports(self) -> None:
        self.add_file(
            "a.py",
            'MODES = {"alpha": 1, "beta": 2}\nOTHER = 1\n__all__ = ["OTHER"]\n'
            "def pick_a(k): return MODES[k]\n",
        )
        self.add_file("z.py", 'REAL = {"alpha": 1, "gamma": 2}\ndef pick_z(k): return REAL[k]\n')
        self.add_file("use.py", 'from z import REAL\nfrom a import *\ndef f(k): return k == "alpha"\n')
        self._assert_owner("use.py:3", "alpha", "z.py", "REAL")
        self.add_file("use.py", 'from a import *\ndef f(k): return k == "alpha"\n')
        self.accepted()
        self.add_file("b.py", "from a import *\n")
        self.add_file("c.py", "from b import *\n")
        self.add_file("use.py", 'from z import REAL\nfrom c import *\ndef f(k): return k == "alpha"\n')
        self._assert_owner("use.py:3", "alpha", "z.py", "REAL")
        self.add_file("mid.py", 'from z import REAL\n__all__ = ["REAL"]\n')
        self.add_file("api.py", "from mid import *\n")
        self.add_file("top.py", 'from api import *\n__all__ = ["REAL"]\n')
        self.add_file("use.py", 'from top import *\ndef f(k): return k == "alpha"\n')
        self._assert_owner("use.py:2", "alpha", "z.py", "REAL")
        self.add_file(
            "use.py",
            'from top import *\ndef s(k): return REAL[k]\ndef f(k): return k == "alpha"\n',
        )
        self._assert_owner("use.py:3", "alpha", "z.py", "REAL")
        self.add_file("mid_hide.py", 'from z import REAL\nOTHER = 1\n__all__ = ["OTHER"]\n')
        self.add_file("api_hide.py", "from mid_hide import *\n")
        self.add_file("use.py", 'from api_hide import *\ndef f(k): return k == "alpha"\n')
        self.accepted()
        self.add_file("reexport_missing.py", 'from a import *\n__all__ = ["MODES"]\n')
        self.add_file("use.py", 'from reexport_missing import *\ndef f(k): return k == "alpha"\n')
        self.accepted()
        self.add_file("cyc_a.py", "from cyc_b import *\nfrom z import REAL\n")
        self.add_file("cyc_b.py", "from cyc_a import *\n")
        self.add_file("use.py", 'from cyc_b import *\ndef f(k): return k == "alpha"\n')
        self._assert_owner("use.py:2", "alpha", "z.py", "REAL")
        self.add_file("alias_pub.py", "from z import REAL as ALIAS\n")
        self.add_file("alias_priv.py", "from z import REAL as _ALIAS\n")
        self.add_file("use.py", 'from alias_pub import *\ndef f(k): return k == "alpha"\n')
        self._assert_owner("use.py:2", "alpha", "z.py", "REAL")
        self.add_file("use.py", 'from alias_priv import *\ndef f(k): return k == "alpha"\n')
        self.accepted()
        self.add_file(
            "a_dyn.py",
            'MODES = {"alpha": 1, "delta": 2}\n__all__ = MODES\ndef p(k): return MODES[k]\n',
        )
        self.add_file("use.py", 'from z import REAL\nfrom a_dyn import *\ndef f(k): return k == "alpha"\n')
        self.accepted()
        self.add_file("use.py", 'from a_dyn import *\ndef f(k): return k == "alpha"\n')
        self.accepted()
        self.add_file("named_via_star.py", "from api import REAL\n")
        self.add_file("use.py", 'from named_via_star import REAL\ndef f(k): return k == "alpha"\n')
        self._assert_owner("use.py:2", "alpha", "z.py", "REAL")
        self.add_file("named_hide_star.py", "from api_hide import REAL\n")
        self.add_file("use.py", 'from named_hide_star import REAL\ndef f(k): return k == "alpha"\n')
        self.accepted()
        self.add_file(
            "enum_owner.py",
            "from enum import StrEnum\nclass Kind(StrEnum):\n    ONE = 'e_one'\n    TWO = 'e_two'\n"
            "TABLE = {Kind.ONE: 1, Kind.TWO: 2}\n__all__ = ['Kind']\n"
            "def p(k): return TABLE[k]\n",
        )
        self.add_file("use.py", "from enum_owner import *\ndef f(k): return k == Kind.ONE\n")
        self._assert_owner("use.py:2", "e_one", "enum_owner.py", "TABLE")
        self.add_file(
            "enum_owner.py",
            "from enum import StrEnum\nclass Kind(StrEnum):\n    ONE = 'e_one'\n    TWO = 'e_two'\n"
            "OTHER = 1\nTABLE = {Kind.ONE: 1, Kind.TWO: 2}\n__all__ = ['OTHER']\n"
            "def p(k): return TABLE[k]\n",
        )
        self.add_file("use.py", "from enum_owner import *\ndef f(k): return k == Kind.ONE\n")
        self.accepted()
        self.add_file(
            "enum_def.py",
            "from enum import StrEnum\nclass ReKind(StrEnum):\n    ONE = 'r_one'\n    TWO = 'r_two'\n",
        )
        self.add_file(
            "enum_re.py",
            "from enum_def import ReKind\nTABLE = {ReKind.ONE: 1, ReKind.TWO: 2}\n"
            "def p(k): return TABLE[k]\n",
        )
        self.add_file("use.py", "from enum_re import ReKind\ndef f(k): return k == ReKind.ONE\n")
        self._assert_owner("use.py:2", "r_one", "enum_re.py", "TABLE")
        self.add_file("use.py", "from enum_def import ReKind\ndef f(k): return k == ReKind.ONE\n")
        self.accepted()
        self.add_file("a.py", 'MODES = {"alpha": 1, "beta": 2}\nOTHER = 1\ndef pick_a(k): return MODES[k]\n')
        self.add_file("use.py", 'from z import REAL\nfrom a import *\ndef f(k): return k == "alpha"\n')
        self._assert_owner("use.py:3", "alpha", "a.py", "MODES")

    def test_python_dotted_identity(self) -> None:
        table = 'MODES = {"alpha": 1, "beta": 2}\ndef pick(k): return MODES[k]\n'
        self.add_file("z.py", table)
        self.add_file("pkg/util.py", "")
        self.add_file("pkg/parts.py", table)
        self.add_file("legacy.py", table)
        for init, imports, owner in (
            (table, "from z import MODES\nimport pkg.util", "z.py"),
            ("import legacy as parts\n", "import pkg.parts", "pkg/parts.py"),
            ("", "import pkg\nimport pkg.parts", "pkg/parts.py"),
            ("", "import pkg.parts\nimport pkg", "pkg/parts.py"),
        ):
            with self.subTest(imports=imports):
                self.add_file("pkg/__init__.py", init)
                self.add_file("use.py", imports + '\ndef f(k): return k == "alpha"\n')
                self._assert_owner(f"use.py:{len(imports.splitlines()) + 1}", "alpha", owner, "MODES")

    def test_python_visibility_ambiguity_and_module_reexports(self) -> None:
        z_real = 'REAL = {"alpha": 1, "gamma": 2}\ndef pick_z(k): return REAL[k]\n'
        self.add_file("a.py", 'MODES = {"alpha": 1, "beta": 2}\ndef pick_a(k): return MODES[k]\n')
        self.add_file("z.py", 'MODES = {"alpha": 1, "gamma": 2}\ndef pick_z(k): return MODES[k]\n')
        self.add_file("use.py", 'from z import MODES\ndef f(k): return k == "alpha"\n')
        self._assert_owner("use.py:2", "alpha", "z.py", "MODES")
        for use_src in (
            'from a import *\nfrom z import MODES\ndef f(k): return k == "alpha"\n',
            'from a import MODES\nfrom z import MODES\ndef f(k): return k == "alpha"\n',
            'from z import MODES\nMODES = 1\ndef f(k): return k == "alpha"\n',
        ):
            with self.subTest(ambiguous=use_src):
                self.add_file("use.py", use_src)
                self.accepted()
        self.add_file("use.py", 'from z import MODES\nfrom z import *\ndef f(k): return k == "alpha"\n')
        self._assert_owner("use.py:3", "alpha", "z.py", "MODES")
        self.add_file(
            "enum_def.py",
            "from enum import StrEnum\nclass ReKind(StrEnum):\n    ONE = 'r_one'\n    TWO = 'r_two'\n",
        )
        self.add_file(
            "enum_re.py",
            "from enum_def import ReKind\nTABLE = {ReKind.ONE: 1, ReKind.TWO: 2}\n"
            "def p(k): return TABLE[k]\n",
        )
        self.add_file(
            "use.py",
            "from enum_re import ReKind\nfrom enum_def import ReKind\ndef f(k): return k == ReKind.ONE\n",
        )
        self.accepted()
        self.add_file("z.py", z_real)
        self.add_file("mod_api.py", 'import z as tables\n__all__ = ["tables"]\n')
        self.add_file("mod_api_hide.py", 'import z as tables\nOTHER = 1\n__all__ = ["OTHER"]\n')
        self.add_file("mod_api_hop.py", "from mod_api import tables as mod\n")
        self.add_file("mod_api_amb.py", "import z as tables\ntables = 1\n")
        self.add_file("mod_api_alias.py", "import z\ntables = z\n")
        self.add_file("pkg/__init__.py", "")
        self.add_file("pkg/sub.py", 'SUB = {"s_one": 1, "s_two": 2}\ndef pick_s(k): return SUB[k]\n')
        self.add_file("pkg_re.py", "from pkg import sub\n")
        self.add_file(
            "priv_exp.py",
            '_PRIV = {"p_one": 1, "p_two": 2}\n__all__ = ["_PRIV"]\ndef p(k): return _PRIV[k]\n',
        )
        self.add_file("priv_re.py", "from priv_exp import *\n")
        self.add_file("b_only.py", 'MODES = {"alpha": 1, "omega": 2}\nONLY_B = {"b_one": 1, "b_two": 2}\n'
                      "def pb(k): return (MODES[k], ONLY_B[k])\n")
        for use_src, owner_path, owner_name, lit in (
            ('import z as tables\ndef f(k): return k == "alpha"\n', "z.py", "REAL", "alpha"),
            ('from mod_api import tables\ndef f(k): return k == "alpha"\n', "z.py", "REAL", "alpha"),
            ('from mod_api import *\ndef f(k): return k == "alpha"\n', "z.py", "REAL", "alpha"),
            ('from mod_api_hop import mod\ndef f(k): return k == "alpha"\n', "z.py", "REAL", "alpha"),
            ('from mod_api_alias import tables\ndef f(k): return k == "alpha"\n', "z.py", "REAL", "alpha"),
            ('import pkg.sub\ndef f(k): return k == "s_one"\n', "pkg/sub.py", "SUB", "s_one"),
            ('from pkg_re import sub\ndef f(k): return k == "s_one"\n', "pkg/sub.py", "SUB", "s_one"),
            ('from priv_exp import *\ndef f(k): return k == "p_one"\n', "priv_exp.py", "_PRIV", "p_one"),
            ('from a import *\nfrom b_only import *\ndef f(k): return k == "b_one"\n',
             "b_only.py", "ONLY_B", "b_one"),
        ):
            with self.subTest(visible=use_src):
                self.add_file("use.py", use_src)
                loc = "use.py:3" if "b_only" in use_src else "use.py:2"
                self._assert_owner(loc, lit, owner_path, owner_name)
        for use_src in (
            'import z as tables\ntables = 1\ndef f(k): return k == "alpha"\n',
            'from mod_api_hide import *\ndef f(k): return k == "alpha"\n',
            'from mod_api_amb import tables\ndef f(k): return k == "alpha"\n',
            'from mod_api import tables\ntables = 1\ndef f(k): return k == "alpha"\n',
            'import pkg.sub\npkg = 1\ndef f(k): return k == "s_one"\n',
            'import pkg.sub as s\ns = 1\ndef f(k): return k == "s_one"\n',
            'from priv_re import *\ndef f(k): return k == "p_one"\n',
            'from a import *\nfrom b_only import *\ndef f(k): return k == "alpha"\n',
        ):
            with self.subTest(hidden=use_src):
                self.add_file("use.py", use_src)
                self.accepted()

    def test_shell_selection_scope(self) -> None:
        expected = set()
        read = 'echo "${dirs[$1]}"'
        for number, (body, selected) in enumerate((
            ("[[ -v dirs[$1] ]]", True),
            ("[[ -v 'dirs[$1]' ]]", True),
            ("[[ -v dirs['$1'] ]]", True),
            ('[[ -v "dirs[$1]" ]]', True),
            ("[[ -v 'dirs[north]' ]]", False),
            ('local dirs="${dirs[$1]}"', True),
            (f"( local dirs=temp ); {read}", True),
            (f"( local dirs=temp; {read} )", False),
            (f"value=$(local dirs=temp; echo hi); {read}", True),
            (f"while read -r line; do local dirs=$line; done | cat; {read}", True),
            (f"cat |& while read -r line; do local dirs=$line; done; {read}", True),
            (f"local dirs=temp | {read}", True),
            (f"local dirs=temp & {read}", True),
            (f"coproc {{ local dirs=temp; }}; {read}", True),
            (f"declare -p dirs; {read}", True),
            (f"declare -f dirs; {read}", True),
            (f"declare; {read}", True),
            ('local -A other=([left]=1 [right]=2); echo "${other[$1]}"', False),
            (f"local -A dirs=([left]=1 [right]=2); {read}", False),
            *((f"{word} -A dirs=([left]=1 [right]=2)\n"
               f"inner{word}() {{ [[ -v 'dirs[$1]' ]]; }}\n{read}", False)
              for word in ("local", "declare", "typeset")),
        )):
            owner = f"owner{number}.sh"
            use = f"use{number}.sh"
            key = f"north{number}"
            table = f"declare -A dirs=([{key}]=1 [south{number}]=2)"
            self.add_file(owner, f"{table}\nh{number}() {{ {body.replace('north', key)}; }}\n")
            self.add_file(use, f'source ./{owner}\n[[ "$kind" == {key} ]]\n')
            if selected:
                expected.add((f"{use}:2", owner))
        self.assertCountEqual(
            [(report_text(row, "location"), report_text(row, "measurement", "owner", "path"))
             for row in self.rejected()], expected,
        )

    def test_lisp_bash_and_file_order_ownership(self) -> None:
        self.add_file("z_owner.py", 'MODES = {"alpha": 1, "beta": 2}\ndef c(k): return MODES[k]\n')
        self.add_file("use.py", 'import z_owner\ndef f(k): return k == "alpha"\n')
        for other in ("a_other.py", "m_other.py"):
            self.add_file(other, 'OTHER = {"alpha": 1, "gamma": 2}\ndef p(k): return OTHER[k]\n')
            try:
                self.assert_vocabulary_literals("use.py", [2], "MODES", owner_path="z_owner.py")
            finally:
                (self.repo / other).unlink()
        el_o = "(defconst mode-list '(l_one l_two))\n(defun v (k) (memq k mode-list))\n(provide 'owner)\n"
        self.add_file("owner.el", el_o)
        self.add_file("bridge.el", "(require 'owner)\n(provide 'bridge)\n")
        self.add_file("chain.el", "(require 'bridge)\n(defun f (k) (eq k 'l_one))\n")
        self.add_file("use.el", "(require 'owner)\n(defun f (k) (eq k 'l_one))\n")
        self._assert_owner("use.el:2", "l_one", "owner.el", "mode-list")
        self.add_file("owner.sh", 'declare -A mt=([sh_a]=1 [sh_b]=2)\nh() { [[ -v mt[$1] ]]; }\n')
        self.add_file("bridge.sh", "source ./owner.sh\n")
        self.add_file("use.sh", 'source ./bridge.sh\n[[ "$kind" == sh_a ]]\n')
        self._assert_owner("use.sh:2", "sh_a", "owner.sh", "mt")

    def test_parameter_flow_and_local_aliases(self) -> None:
        self.add_file(
            "owner.py",
            'PASSED = {"alpha": 1, "beta": 2}\nALIASED = ("gamma", "delta")\nITER = ("eps", "zeta")\n'
            'DEFAULT = {"eta": 1, "theta": 2}\nUNPACK = {"iota": 1, "kappa": 2}\n'
            'KW_UNPACK = {"nu": 1, "xi": 2}\nAFTER = {"omi": 1, "pi_": 2}\n'
            "class Picker:\n    def get(self, table, key): return table[key]\n"
            "def pick(table, key): return Picker().get(table=table, key=key)\n"
            "def pick_opts(table, key, **opts): return table[key]\n"
            "def pick_kw(first, table, key): return table[key]\n"
            "def pick_var(*args, table, key): return table[key]\n"
            "def by_default(key, table=DEFAULT): return table[key]\n"
            "def walk(items): return [i for i in items]\n"
            "def run(k, rest, opts):\n    loc = ALIASED\n"
            "    return (pick(PASSED, k), pick_opts(UNPACK, k, **opts),\n"
            "            pick_kw(*rest, table=KW_UNPACK, key=k), pick_kw(*rest, AFTER, k),\n"
            "            pick_var(AFTER, *rest, table=KW_UNPACK, key=k), pick(1, 2, 3),\n"
            "            k in loc, walk(ITER))\n",
        )
        use_py = (
            "from owner import PASSED, ALIASED, ITER, DEFAULT, UNPACK, KW_UNPACK, AFTER\n"
            "def c(k): return (k == 'alpha', k == 'gamma', k == 'eps', k == 'eta',\n"
            "                  k == 'iota', k == 'nu', k == 'omi')\n"
        )
        self.add_file("use.py", use_py)
        self.add_file(
            "owner.el",
            "(defconst pm '((l_one . 1) (l_two . 2)))\n(defconst wf '(l_three l_four))\n"
            "(defconst da '((l_five . 1) (l_six . 2)))\n(defconst sh '((l_seven . 1) (l_eight . 2)))\n"
            "(defun lk (k t1) (cdr (assq k t1)))\n(defun wl (xs) (dolist (x xs) x))\n"
            "(defun al (k) (let ((tbl da)) (cdr (assq k tbl))))\n"
            "(defun sd (k) (let ((sh nil)) (cdr (assq k sh))))\n"
            "(defun rm (k) (lk k pm) (wl wf))\n(provide 'owner)\n",
        )
        self.add_file(
            "use.el",
            "(require 'owner)\n"
            "(defun c (k) (or (eq k 'l_one) (eq k 'l_three) (eq k 'l_five) (eq k 'l_seven)))\n",
        )
        got = {(report_text(r, "location"), report_text(r, "measurement", "literal"),
                report_text(r, "measurement", "owner", "name")) for r in self.rejected()}
        exp = {
            ("use.py:2", "alpha", "PASSED"), ("use.py:2", "gamma", "ALIASED"),
            ("use.py:2", "eta", "DEFAULT"), ("use.py:3", "iota", "UNPACK"),
            ("use.py:3", "nu", "KW_UNPACK"), ("use.el:2", "l_one", "pm"), ("use.el:2", "l_five", "da"),
        }
        self.assertEqual(got, exp)

    def test_vsd_pair_rule_per_owner_not_per_file(self) -> None:
        self.add_file("owner.py", 'MODES = {"alpha": 1, "beta": 2}\ndef c(k): return MODES[k]\n')
        self.add_file("bridge.py", "import owner\n")
        self.add_file(
            "use.py", 'import bridge\ndef f(k): return k == "alpha"\ndef g(k): return k == "beta"\n',
        )
        el_o = (
            "(defconst mt '((l_one . 1) (l_two . 2)))\n(defun mg (k) (cdr (assq k mt)))\n(provide 'owner)\n"
        )
        self.add_file("owner.el", el_o)
        self.add_file("bridge.el", "(require 'owner)\n(provide 'bridge)\n")
        el_u = "(require 'bridge)\n(defun f (k) (eq k 'l_one))\n(defun g (k) (eq k 'l_two))\n"
        self.add_file("use.el", el_u)
        self.add_file("owner.sh", 'declare -A mt=([sh_one]=1 [sh_two]=2)\ng() { echo "${mt[$1]}"; }\n')
        self.add_file("use.sh", 'f() { [[ "$1" == sh_one ]]; }\ng() { [[ "$1" == sh_two ]]; }\n')
        self.accepted()
        self.add_file("use.py", 'import bridge\ndef m(k): return k == "alpha" or k == "beta"\n')
        el_m = "(require 'bridge)\n(defun m (k) (cond ((eq k 'l_one) 1) ((eq k 'l_two) 2)))\n"
        self.add_file("use.el", el_m)
        self.add_file("use.sh", 'case "$1" in sh_one) :;; sh_two) :;; esac\n')
        findings = self.rejected()
        self.assertEqual({r["rule"] for r in findings}, {"variant_dispatch/VSD"})
        self.assertEqual(len(findings), 3)


if __name__ == "__main__":
    unittest.main()
