"""Exercise the untyped interior check through repository policy and gate results."""
from __future__ import annotations

import ast
import sys
import tempfile
import unittest
from pathlib import Path

from support import (
    PARTIAL_EXIT,
    BASE_CONFIG, GATE, FixtureCase, output, report_array, report_object, report_rows,
    report_text,
)

sys.path.insert(0, str(GATE))
from quality_gate import python_lang

__all__ = ()


_CHECK = """
[checks.untyped-interior]
adapter = "untyped_interior"
"""
_SOURCES = 'sources = ["json.loads", "argparse.ArgumentParser.parse_args"]\n'
_INPUT = (
    "from collections.abc import Mapping\n"
    "from json import loads as decode\n\n"
    "def read(value: Mapping[str, object]) -> 'list[object]':\n"
    "    result: object = decode(value['payload'])\n"
    "    return [result]\n"
)
_VALIDATED = """\
import builtins
import json

def match_parse(raw: str) -> str:
    value = json.loads(raw)
    match value:
        case str() as text:
            return text
    raise ValueError("expected string")

def guard_parse(raw: str) -> int:
    value = json.loads(raw)
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError("expected integer")
    return value

def positive_parse(raw: str) -> str:
    value = json.loads(raw)
    if isinstance(value, str):
        return value
    raise ValueError("expected string")

def type_parse(raw: str) -> float:
    value = json.loads(raw)
    if type(value) is not float:
        raise ValueError("expected float")
    return value

def typed_guard(raw: str) -> list[str]:
    value = json.loads(raw)
    if not _strings(value):
        raise ValueError("expected strings")
    return value

def _strings(value) -> TypeGuard[list[str]]:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)

def builtin_wrap(raw: str) -> str:
    return str(json.loads(raw))

def annotated(raw: str) -> int:
    value: object = json.loads(raw)
    assert isinstance(value, int) and not isinstance(value, bool)
    return value

def comparison_parse(raw: str) -> int:
    value = json.loads(raw)
    if isinstance(value, int) == True:
        return value
    raise ValueError("expected integer")

def or_pattern_parse(raw: str) -> str | int:
    value = json.loads(raw)
    match value:
        case str() | int():
            return value
    raise ValueError("expected string or integer")

def nested_parse(raw: str) -> int:
    def inner() -> int:
        return 1
    value = json.loads(raw)
    if isinstance(value, int):
        return value + inner()
    raise ValueError("expected integer")

def builtins_parse(raw: str) -> int:
    value = json.loads(raw)
    if builtins.isinstance(value, int):
        return value
    raise ValueError("expected integer")

def try_parse(raw: str) -> int:
    try:
        value = json.loads(raw)
    except ValueError:
        return 0
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError("expected integer")
    return value

def reversed_type_parse(raw: str) -> float:
    value = json.loads(raw)
    if float is not type(value):
        raise ValueError("expected float")
    return value

def short_circuit_and_parse(raw: str) -> int:
    value = json.loads(raw)
    if isinstance(value, int) and value > 0:
        return value
    raise ValueError("expected positive integer")

"""
_UNVALIDATED = """\
import json

def unvalidated_return(raw: str):
    value = json.loads(raw)
    return value

def unvalidated_use(raw: str) -> None:
    value = json.loads(raw)
    print(value)

def unvalidated_wildcard(raw: str) -> int:
    value = json.loads(raw)
    match value:
        case _:
            return 1

def unvalidated_operator(raw: str) -> int:
    value = json.loads(raw)
    return len(value)

def unvalidated_unused(raw: str) -> None:
    value = json.loads(raw)

def unvalidated_condition(raw: str) -> int:
    value = json.loads(raw)
    if value:
        return 1
    return 0

def unvalidated_object(raw: str) -> int:
    value = json.loads(raw)
    if isinstance(value, object):
        return 1
    raise ValueError("expected integer")

def unvalidated_type_object(raw: str) -> int:
    value = json.loads(raw)
    if type(value) is object:
        return 1
    raise ValueError("expected integer")

def unvalidated_attribute(raw: str) -> bool:
    value = json.loads(raw)
    if value.is_integer():
        return True
    return False

def helper(value) -> int:
    return 1

def unvalidated_helper_wrap(raw: str) -> int:
    return helper(json.loads(raw))

class Box:
    content: int

def unvalidated_class_wrap(raw: str) -> Box:
    return Box(json.loads(raw))

def unvalidated_dict_wrap(raw: str) -> dict:
    return dict(json.loads(raw))

def unvalidated_list_wrap(raw: str) -> list:
    return list(json.loads(raw))

def unvalidated_fallthrough(raw: str) -> int:
    value = json.loads(raw)
    if isinstance(value, int):
        pass
    return value

def unvalidated_or_guard(raw: str, guard: bool) -> int:
    value = json.loads(raw)
    if (matched := isinstance(value, int)) or not guard:
        return value
    raise ValueError("expected integer")

def unvalidated_negated_return(raw: str) -> int:
    value = json.loads(raw)
    if not isinstance(value, int):
        return value
    return value

def unvalidated_false_compare(raw: str) -> int:
    value = json.loads(raw)
    if isinstance(value, int) == False:
        return value
    raise ValueError("expected integer")

def unvalidated_match_fallback(raw: str):
    value = json.loads(raw)
    match value:
        case str() as text:
            return text
        case _:
            return value

def unvalidated_match_or_wildcard(raw: str):
    value = json.loads(raw)
    match value:
        case str() | _:
            return value

def unvalidated_match_after(raw: str):
    value = json.loads(raw)
    match value:
        case str() as text:
            return text
    return value

def unvalidated_use_before_guard(raw: str) -> int:
    value = json.loads(raw)
    if value.real and isinstance(value, int):
        return value
    raise ValueError("expected integer")

def unvalidated_while_guard(raw: str) -> int:
    value = json.loads(raw)
    while isinstance(value, int):
        return value
    raise ValueError("expected integer")

def unvalidated_ifexp_guard(raw: str, guard: bool) -> int:
    value = json.loads(raw)
    if guard if isinstance(value, int) else False:
        return value
    raise ValueError("expected integer")

def unvalidated_match_object(raw: str) -> int:
    value = json.loads(raw)
    match value:
        case object():
            return 1
    raise ValueError("expected integer")

def unvalidated_match_star(raw: str) -> int:
    value = json.loads(raw)
    match value:
        case [*rest]:
            return len(rest)
    raise ValueError("expected sequence")

module_value = json.loads("1")
assert isinstance(module_value, int)
"""

_PROVEN_MEMBERS = """\
import json
from collections.abc import Mapping

def _texts(value) -> TypeGuard[list[str]]:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)

def guarded_capture(raw: str) -> list[str]:
    match json.loads(raw):
        case {"names": names} if _texts(names):
            return names
    raise ValueError("expected names")

def guarded_rest(raw: str) -> list[str]:
    match json.loads(raw):
        case [str(), *rest] if _texts(rest):
            return rest
        case other:
            raise ValueError(f"expected names, got {other!r}")

def inline_members(raw: str) -> list[str]:
    value = json.loads(raw)
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError("expected names")
    return value

def inline_table(raw: str) -> dict[str, list[int]]:
    value = json.loads(raw)
    if isinstance(value, dict) and all(
        isinstance(name, str) and isinstance(row, list) and all(isinstance(item, int) for item in row)
        for name, row in value.items()
    ):
        return value
    raise ValueError("expected rows by name")

def typed_member(raw: str) -> str:
    value = json.loads(raw)
    match value:
        case {"name": str(name), "line": int() as line}:
            return name * line
    raise ValueError("expected a named line")

def conditional_parse(raw: str, enabled: bool) -> int:
    if enabled:
        value = json.loads(raw)
        if isinstance(value, int):
            return value
        raise ValueError("expected integer")
    else:
        value = json.loads(raw)
        assert isinstance(value, int)
        return value
"""
_LEAKS = {
    "mapping capture": """\
    match value:
        case {'name': name}:
            return name
""",
    "mapping rest": """\
    match value:
        case {'name': str(), **rest}:
            return rest
""",
    "class capture": """\
    match value:
        case Box(content=content):
            return content
""",
    "bare container pattern": """\
    match value:
        case dict() as table:
            return table
""",
    "wildcard name": """\
    match value:
        case int():
            return value
        case other:
            return other
""",
    "wildcard guard": """\
    match value:
        case other if print(other):
            return 1
        case int():
            return value
""",
    "refutable fallback": """\
    match value:
        case int():
            return value
        case [first, second]:
            return 1
    return value
""",
    "bare list guard": """\
    if not isinstance(value, list):
        raise ValueError
    return value
""",
    "bare dict guard": """\
    if isinstance(value, dict):
        return value['name']
    raise ValueError
""",
    "module-qualified guard": """\
    if isinstance(value, collections.abc.Mapping):
        return value
    raise ValueError
""",
    "members of another value": """\
    if isinstance(value, list) and all(isinstance(item, str) for item in raw):
        return value
    raise ValueError
""",
    "names but not members": """\
    if isinstance(value, dict) and all(isinstance(name, str) for name in value):
        return value
    raise ValueError
""",
    "one member of a pair": """\
    if isinstance(value, dict) and all(isinstance(name, str) for name, row in value.items()):
        return value
    raise ValueError
""",
    "filtered members": """\
    if isinstance(value, list) and all(isinstance(item, str) for item in value if item):
        return value
    raise ValueError
""",
    "members without a container": """\
    if all(isinstance(item, str) for item in value):
        return value
    raise ValueError
""",
    "namespace guard": """\
    if isinstance(value, argparse.Namespace):
        return vars(value)
    raise ValueError
""",
    "guard of another argument": """\
    if _proven(1, value):
        return value
    raise ValueError
""",
}


class UntypedInteriorTests(FixtureCase):
    def configure(self, fields: str = _SOURCES) -> None:
        self.write_config(BASE_CONFIG.replace('["smoke"]', '["smoke", "untyped-interior"]')
                          + _CHECK + fields)

    def measured(self, expected_exit: int) -> dict[str, object]:
        result, document = self.run_json("--only", "untyped-interior")
        self.assertEqual(result.returncode, expected_exit, output(result))
        return self.check_by_id(document, "untyped-interior")

    def test_object_annotations_include_parameters_returns_and_variables(self) -> None:
        self.configure()
        self.add_file("a.py", _INPUT)
        rows = report_rows(self.measured(1), "measurement", "findings")
        actual = {(row["line"], row["expression"]) for row in rows if row["code"] == "object-annotation"}
        self.assertEqual(actual, {(4, "Mapping[str, object]"), (4, "list[object]"), (5, "object")})
        for row in rows:
            if row["code"] == "object-annotation":
                self.assertIn(f"a.py:{row['line']}", report_text(row, "message"))
                self.assertIn("untyped", report_text(row, "message"))

    def test_configured_sources_include_import_aliases_and_parser_methods(self) -> None:
        self.configure()
        self.add_file("a.py", "from json import loads as decode\n"
                      "import argparse as arguments\n"
                      "import tomllib\n"
                      "decode('{}')\n"
                      "arguments.ArgumentParser().parse_args([])\n"
                      "tomllib.loads('')\n")
        rows = report_rows(self.measured(1), "measurement", "findings")
        self.assertEqual({(row["code"], row["line"], row["expression"]) for row in rows}, {
            ("untyped-source", 4, "decode('{}')"),
            ("untyped-source", 5, "arguments.ArgumentParser().parse_args([])"),
        })
        for row in rows:
            message = report_text(row, "message")
            for text in (f"a.py:{row['line']}", str(row["expression"]), "unvalidated", "sources"):
                self.assertIn(text, message)

    def test_python_reader_measures_bare_object_names_in_encoded_source(self) -> None:
        self.configure()
        self.add_file(
            "encoded.py",
            b"# coding: latin-1\n\ncaption = 'caf\xe9'\n"
            b"value: 'dict[str, object]' = {}\nother: domain.object\n"
        )
        finding, = report_rows(self.measured(1), "measurement", "findings")
        self.assertEqual((finding["path"], finding["line"], finding["code"], finding["expression"]),
                         ("encoded.py", 4, "object-annotation", "dict[str, object]"))

    def test_sources_resolve_constructors_and_annotated_receivers(self) -> None:
        self.configure()
        self.add_file("a.py", """\
import argparse
import json

def make_parser() -> argparse.ArgumentParser:
    return argparse.ArgumentParser()

class Command:
    async def run(self, parser: 'argparse.ArgumentParser'):
        parser.parse_args([])
        local = argparse.ArgumentParser()
        local.parse_args([])
        annotated: argparse.ArgumentParser = make_parser()
        annotated.parse_args([])
        make_parser().parse_args([])
        parsed = json.loads('null')
        parsed()
""")
        rows = report_rows(self.measured(1), "measurement", "findings")
        self.assertEqual([row["line"] for row in rows], [9, 11, 13, 14, 15])

    def test_validated_parse_is_accepted(self) -> None:
        self.configure()
        self.add_file("a.py", _VALIDATED)
        self.assertEqual(report_rows(self.measured(PARTIAL_EXIT), "measurement", "findings"), [])

    def test_unvalidated_parse_is_reported(self) -> None:
        self.configure()
        self.add_file("a.py", _UNVALIDATED)
        rows = report_rows(self.measured(1), "measurement", "findings")
        self.assertEqual(
            {(row["code"], row["line"], row["expression"]) for row in rows},
            {
                ("untyped-source", 4, "json.loads(raw)"),
                ("untyped-source", 8, "json.loads(raw)"),
                ("untyped-source", 12, "json.loads(raw)"),
                ("untyped-source", 18, "json.loads(raw)"),
                ("untyped-source", 22, "json.loads(raw)"),
                ("untyped-source", 25, "json.loads(raw)"),
                ("untyped-source", 31, "json.loads(raw)"),
                ("untyped-source", 37, "json.loads(raw)"),
                ("untyped-source", 43, "json.loads(raw)"),
                ("untyped-source", 52, "json.loads(raw)"),
                ("untyped-source", 58, "json.loads(raw)"),
                ("untyped-source", 61, "json.loads(raw)"),
                ("untyped-source", 64, "json.loads(raw)"),
                ("untyped-source", 67, "json.loads(raw)"),
                ("untyped-source", 73, "json.loads(raw)"),
                ("untyped-source", 79, "json.loads(raw)"),
                ("untyped-source", 85, "json.loads(raw)"),
                ("untyped-source", 91, "json.loads(raw)"),
                ("untyped-source", 99, "json.loads(raw)"),
                ("untyped-source", 105, "json.loads(raw)"),
                ("untyped-source", 112, "json.loads(raw)"),
                ("untyped-source", 118, "json.loads(raw)"),
                ("untyped-source", 124, "json.loads(raw)"),
                ("untyped-source", 130, "json.loads(raw)"),
                ("untyped-source", 137, "json.loads(raw)"),
                ("untyped-source", 143, "json.loads('1')"),
            },
        )

    def test_guarded_members_are_accepted(self) -> None:
        self.configure()
        self.add_file("a.py", _PROVEN_MEMBERS)
        self.assertEqual(report_rows(self.measured(PARTIAL_EXIT), "measurement", "findings"), [])

    def test_untyped_members_of_a_guarded_parse_are_reported(self) -> None:
        self.configure()
        source = (
            "import argparse\nimport collections.abc\nimport json\n"
            "def _proven(first, second) -> TypeGuard[int]:\n    return isinstance(first, int)\n"
        )
        lines: dict[str, int] = {}
        for name, body in _LEAKS.items():
            source += f"def read_{len(lines)}(raw):\n"
            lines[name] = source.count("\n") + 1
            source += f"    value = json.loads(raw)\n{body}"
        self.add_file("a.py", source)
        reported = {row["line"] for row in report_rows(self.measured(1), "measurement", "findings")}
        self.assertEqual({name for name, line in lines.items() if line not in reported}, set())
        self.assertEqual(reported, set(lines.values()))

    def test_parser_reference_is_reported(self) -> None:
        self.configure()
        self.add_file("a.py", (
            "import json\nfrom json import loads\n"
            "def read(decode, raw):\n    decode(raw, json.loads)\n    return map(loads, raw)\n"
        ))
        rows = report_rows(self.measured(1), "measurement", "findings")
        self.assertEqual(
            {(row["code"], row["line"], row["expression"]) for row in rows},
            {("untyped-source", 4, "json.loads"), ("untyped-source", 5, "loads")},
        )

    def test_untyped_aliases_and_any_are_reported(self) -> None:
        self.configure()
        self.add_file("a.py", (
            "import builtins\nimport typing\nfrom collections.abc import Callable\n"
            "type Raw = dict[str, object]\n"
            "Handler = Callable[[int], object] | None\n"
            "Named: typing.TypeAlias = list[object]\n"
            "def read(first: typing.Any, second: builtins.object, third: Raw) -> int:\n    return 1\n"
        ))
        rows = report_rows(self.measured(1), "measurement", "findings")
        self.assertEqual(
            {(row["line"], row["expression"]) for row in rows},
            {
                (4, "dict[str, object]"), (5, "Callable[[int], object] | None"), (6, "list[object]"),
                (7, "typing.Any"), (7, "builtins.object"),
            },
        )

    def test_boundary_key_is_refused(self) -> None:
        self.configure('boundary = ["a.py"]\n' + _SOURCES)
        result = self.run_qg("check", "--only", "untyped-interior")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("checks.untyped-interior.boundary", result.stderr)
        self.assertIn("unknown key", result.stderr)

    def test_sources_key_is_required(self) -> None:
        self.assert_missing_key("sources", "")

    def test_policy_rejects_patterns_and_bare_source_names(self) -> None:
        self.assert_missing_key("sources[0]", 'sources = ["loads"]\n')

    def test_emacs_lisp_and_shell_are_excluded(self) -> None:
        self.configure()
        config = self.read_file("quality-gate.toml")
        self.write_config(config + """
""")
        self.add_file("demo.el", "(message \"hi\")\n")
        self.add_file("demo.sh", "#!/bin/sh\nexit 0\n")
        result, document = self.run_json("--only", "untyped-interior")
        self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
        check = self.check_by_id(document, "untyped-interior")
        self.assertEqual((check["outcome"], check["satisfied"]), ("pass", True))
        self.assertEqual(report_array(check, "measurement", "not_measured"), [])
        self.assertNotIn("missing_readers", report_object(check.get("measurement", {})))
        self.assertEqual(
            [row for row in report_rows(document, "ledger")
             if row["check"] == "untyped-interior" and row["language"] in ("bash", "lisp")],
            [
                {
                    "check": "untyped-interior", "rule": "untyped_interior", "language": "bash",
                    "status": "excluded", "reason": "the check leaves out class bash",
                    "paths": ["demo.sh"],
                },
                {
                    "check": "untyped-interior", "rule": "untyped_interior", "language": "lisp",
                    "status": "excluded", "reason": "the check leaves out class lisp",
                    "paths": ["demo.el"],
                },
            ],
        )

    def test_invalid_python_reports_the_file(self) -> None:
        self.configure()
        self.add_file("a.py", "def incomplete(\n")
        check = self.measured(1)
        self.assertEqual(check["execution"], "error")
        self.assertIn("cannot read a.py", report_text(check, "reason"))

    def assert_missing_key(self, key: str, fields: str) -> None:
        self.configure(fields)
        result = self.run_qg("check", "--only", "untyped-interior")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn(f"checks.untyped-interior.{key}", result.stderr)


class ValidationFlowTests(unittest.TestCase):
    def _parse_function(self, source: str) -> tuple[ast.Module, ast.FunctionDef]:
        tree = ast.parse(source)
        function = tree.body[0]
        assert isinstance(function, ast.FunctionDef)
        return tree, function

    def _recorded_call(self, calls: python_lang._UntypedCalls) -> ast.Call:
        node, _ = calls.recorded[0]
        assert isinstance(node, ast.Call)
        return node

    def _measure_source(self, source: str) -> list[tuple[str, int]]:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "a.py").write_text(source, encoding="utf-8")
            return [
                (row.code, row.line)
                for row in python_lang.measure_untyped_interior(
                    root, ["a.py"], frozenset({"json.loads"}),
                )
            ]

    def test_match_constrained_rejects_wildcard_star_object_and_open_sequence(self) -> None:
        self.assertEqual(
            self._measure_source(
                "import json\n"
                "def read(raw: str) -> str:\n"
                "    value = json.loads(raw)\n"
                "    match value:\n"
                "        case [str() as text]:\n"
                "            return text\n"
                "    raise ValueError('bad')\n"
            ),
            [],
        )
        tree = ast.parse(
            "match value:\n"
            "    case _:\n        pass\n"
            "    case object():\n        pass\n"
            "    case [*rest]:\n        pass\n"
            "    case []:\n        pass\n"
            "    case [str() as text]:\n        pass\n"
            "    case str() | int():\n        pass\n"
            "    case str() | _:\n        pass\n"
            "    case 1:\n        pass\n"
        )
        matcher = tree.body[0]
        assert isinstance(matcher, ast.Match)
        self.assertEqual(
            [python_lang._match_constrained(case.pattern, frozenset()) for case in matcher.cases],
            [False, False, False, False, True, True, False, True],
        )
        self.assertTrue(python_lang._is_catchall_case(matcher.cases[0]))
        self.assertFalse(python_lang._is_catchall_case(matcher.cases[7]))
        sequence_case = matcher.cases[4].pattern
        or_case = matcher.cases[6].pattern
        assert isinstance(sequence_case, ast.MatchSequence)
        assert isinstance(or_case, ast.MatchOr)
        self.assertTrue(python_lang._patterns_constrained(sequence_case.patterns, frozenset()))
        self.assertFalse(python_lang._patterns_constrained(or_case.patterns, frozenset()))

    def test_check_assert_requires_positive_guard_without_unvalidated_message(self) -> None:
        self.assertEqual(
            self._measure_source(
                "import json\n"
                "def read(raw: str) -> int:\n"
                "    value = json.loads(raw)\n"
                "    assert isinstance(value, int)\n"
                "    return value\n"
            ),
            [],
        )
        tree = ast.parse(
            "assert isinstance(value, int)\n"
            "assert flag, value\n"
            "assert flag\n"
        )
        first, second, third = tree.body
        assert isinstance(first, ast.Assert)
        assert isinstance(second, ast.Assert)
        assert isinstance(third, ast.Assert)
        self.assertEqual(python_lang._check_assert(first, "value", frozenset()), (True, True))
        self.assertEqual(python_lang._check_assert(second, "value", frozenset()), (False, False))
        self.assertIsNone(python_lang._check_assert(third, "value", frozenset()))

    def test_direct_call_validated_handles_scalar_wraps_and_match_subjects(self) -> None:
        self.assertEqual(
            self._measure_source(
                "import json\n"
                "def read(raw: str) -> str:\n"
                "    match json.loads(raw):\n"
                "        case str() as text:\n"
                "            return text\n"
                "    raise ValueError('bad')\n"
            ),
            [],
        )
        self.assertEqual(
            self._measure_source(
                "import json\n"
                "def read(raw):\n"
                "    match json.loads(raw):\n"
                "        case str() as text:\n"
                "            return text\n"
                "        case other:\n"
                "            return other\n"
                "def wrap(raw):\n"
                "    return str(json.loads(raw), encoding='utf-8')\n"
            ),
            [("untyped-source", 3), ("untyped-source", 9)],
        )

    def test_step_continuations_checks_try_handlers_and_wrappers(self) -> None:
        self.assertEqual(
            self._measure_source(
                "import json\n"
                "def read(raw: str) -> int:\n"
                "    try:\n"
                "        value = json.loads(raw)\n"
                "    except ValueError:\n"
                "        return 0\n"
                "    if isinstance(value, int):\n"
                "        return value\n"
                "    raise ValueError('bad')\n"
            ),
            [],
        )
        _, unsafe_fn = self._parse_function(
            "def read(raw):\n"
            "    try:\n"
            "        value = json.loads(raw)\n"
            "    except ValueError:\n"
            "        return value\n"
        )
        unsafe_try = unsafe_fn.body[0]
        assert isinstance(unsafe_try, ast.Try)
        self.assertEqual(
            python_lang._step_continuations(unsafe_try, unsafe_try.body[0], "value", unsafe_fn),
            (False, []),
        )
        _, loop_fn = self._parse_function(
            "def read(raw):\n"
            "    for item in raw:\n"
            "        value = json.loads(item)\n"
        )
        loop = loop_fn.body[0]
        assert isinstance(loop, ast.For)
        self.assertEqual(
            python_lang._step_continuations(loop, loop.body[0], "value", loop_fn),
            (False, []),
        )
        _, safe_fn = self._parse_function(
            "def read(raw):\n"
            "    try:\n"
            "        value = json.loads(raw)\n"
            "    except ValueError:\n"
            "        return 0\n"
            "    else:\n"
            "        assert isinstance(value, int)\n"
            "    finally:\n"
            "        pass\n"
        )
        safe_try = safe_fn.body[0]
        assert isinstance(safe_try, ast.Try)
        ok, items = python_lang._step_continuations(safe_try, safe_try.body[0], "value", safe_fn)
        self.assertTrue(ok)
        self.assertEqual(len(items), 3)
        self.assertTrue(python_lang._try_handlers_safe(safe_try, "value"))
        self.assertFalse(python_lang._try_handlers_safe(unsafe_try, "value"))
        self.assertEqual(len(python_lang._wrapper_rest(safe_try, safe_try.body[0])), 1)
        self.assertEqual(python_lang._wrapper_rest(loop, loop.body[0]), [])

    def test_validation_flow_if_and_match_helpers(self) -> None:
        self.assertEqual(
            self._measure_source(
                "import json\n"
                "def read(raw: str, flag: bool) -> int:\n"
                "    value = json.loads(raw)\n"
                "    if flag:\n"
                "        assert isinstance(value, int)\n"
                "        return value\n"
                "    return 0\n"
            ),
            [],
        )
        _, if_fn = self._parse_function(
            "def read(raw, flag):\n"
            "    if flag:\n"
            "        assert isinstance(value, int)\n"
            "    else:\n"
            "        return 0\n"
            "    if isinstance(value, str):\n"
            "        return value\n"
            "    else:\n"
            "        raise ValueError('bad')\n"
        )
        flow = python_lang._ValidationFlow("value", frozenset())
        unvalidated = if_fn.body[0]
        positive = if_fn.body[1]
        assert isinstance(unvalidated, ast.If)
        assert isinstance(positive, ast.If)
        self.assertEqual(flow._if_unvalidated(unvalidated, ()), (True, True))
        self.assertEqual(flow._if(unvalidated, (), ()), (True, True))
        self.assertEqual(flow._if_positive(positive, (), ()), (True, True))
        self.assertEqual(flow._if(positive, (), ()), (True, True))

        _, match_fn = self._parse_function(
            "def read(raw, other):\n"
            "    match other:\n"
            "        case 1:\n"
            "            assert isinstance(value, int)\n"
            "        case _:\n"
            "            return 0\n"
            "    match value:\n"
            "        case str() as text:\n"
            "            return text\n"
            "        case _:\n"
            "            raise ValueError('bad')\n"
        )
        other_match = match_fn.body[0]
        value_match = match_fn.body[1]
        assert isinstance(other_match, ast.Match)
        assert isinstance(value_match, ast.Match)
        self.assertEqual(flow._match_other(other_match, ()), (True, True))
        self.assertEqual(flow._match_cases(value_match.cases, ()), (True, True))
        self.assertEqual(flow._match(value_match, (), ()), (True, True))

        bad_match_fn = ast.parse(
            "def read(other):\n"
            "    match other:\n"
            "        case 1:\n"
            "            return value\n"
        ).body[0]
        assert isinstance(bad_match_fn, ast.FunctionDef)
        bad_match = bad_match_fn.body[0]
        assert isinstance(bad_match, ast.Match)
        self.assertEqual(flow._match_other(bad_match, ()), (False, False))

        module_tree = ast.parse(
            "def read(raw):\n"
            "    value = json.loads(raw)\n"
            "    if isinstance(value, int):\n"
            "        return value\n"
            "    raise ValueError('bad')\n"
        )
        calls = python_lang._UntypedCalls("a.py", frozenset({"json.loads"}), module_tree)
        calls.scan(module_tree.body, {})
        self.assertTrue(calls._node_validated(self._recorded_call(calls), frozenset()))

        bad_tree = ast.parse("value = json.loads('1')\n")
        bad_calls = python_lang._UntypedCalls("a.py", frozenset({"json.loads"}), bad_tree)
        bad_calls.scan(bad_tree.body, {})
        self.assertFalse(bad_calls._node_validated(self._recorded_call(bad_calls), frozenset()))

        loop_tree = ast.parse(
            "def read(raw):\n"
            "    for item in raw:\n"
            "        value = json.loads(item)\n"
            "        assert isinstance(value, int)\n"
        )
        loop_calls = python_lang._UntypedCalls("a.py", frozenset({"json.loads"}), loop_tree)
        loop_calls.scan(loop_tree.body, {})
        self.assertFalse(loop_calls._node_validated(self._recorded_call(loop_calls), frozenset()))
