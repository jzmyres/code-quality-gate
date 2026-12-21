"""Exercise the untyped interior check through repository policy and gate results."""
from __future__ import annotations

from support import BASE_CONFIG, FixtureCase, output, report_array, report_rows, report_text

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

def wrapped(raw: str) -> int:
    return _number(json.loads(raw))

def _number(value) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError("expected integer")
    return value

def builtin_wrap(raw: str) -> str:
    return str(json.loads(raw))

def annotated(raw: str) -> int:
    value: object = json.loads(raw)
    assert isinstance(value, int) and not isinstance(value, bool)
    return value

def named_parse(raw: str, guard: bool) -> int:
    value = json.loads(raw)
    if (matched := isinstance(value, int)) or not guard:
        return value
    raise ValueError("expected integer")

def ifexp_parse(raw: str, guard: bool) -> int:
    value = json.loads(raw)
    if guard if isinstance(value, int) else False:
        return value
    raise ValueError("expected integer")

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

class Box:
    content: int

def class_wrap(raw: str) -> Box:
    return Box(json.loads(raw))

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
"""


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
        self.assertEqual(report_rows(self.measured(0), "measurement", "findings"), [])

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

    def test_emacs_lisp_and_shell_report_not_measured(self) -> None:
        self.configure()
        config = self.read_file("quality-gate.toml")
        self.write_config(config + """
[[rule]]
pattern = "*.el"
class = "python"
reason = "Exercise the unsupported reader"
[[rule]]
pattern = "*.sh"
class = "python"
reason = "Exercise the unsupported reader"
""")
        self.add_file("demo.el", "(message \"hi\")\n")
        self.add_file("demo.sh", "#!/bin/sh\nexit 0\n")
        check = self.measured(1)
        self.assertEqual(check["outcome"], "unsupported")
        self.assertEqual(report_array(check, "measurement", "not_measured"), [])
        self.assertEqual(report_array(check, "measurement", "missing_readers"), [
            {"language": "bash", "driver": "untyped_interior", "paths": ["demo.sh"]},
            {"language": "lisp", "driver": "untyped_interior", "paths": ["demo.el"]},
        ])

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
