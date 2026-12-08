"""Exercise the types check with the shipped mypy pin."""
from __future__ import annotations

import ast
import tomllib
import unittest

from support import BASE_CONFIG, TOOLS_LOCK, FixtureCase, output, report_rows, report_text, report_value

from quality_gate import python_types

__all__ = ()


TYPES_POLICY = BASE_CONFIG.replace('checks = ["smoke"]', 'checks = ["smoke", "types"]') + """
[checks.types]
adapter = "types"
enforcement = "enforced"
"""


class TypesTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        self.write_config(TYPES_POLICY)

    def failed_types(self) -> dict[str, object]:
        result, document = self.run_json("--only", "types", env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(document, "types")
        self.assertEqual(check["outcome"], "fail")
        return check

    def test_type_error_names_the_path_line_and_code(self) -> None:
        self.add_file("a.py", 'def number() -> int:\n    return "wrong"\n')
        check = self.failed_types()
        rows = report_rows(check, "measurement", "diagnostics")
        self.assertEqual([(row["path"], row["line"], row["rule"]) for row in rows],
                         [("a.py", 2, "return-value")])
        self.assertTrue(report_value(rows[0], "message"))
        self.assertTrue(report_value(report_rows(check, "findings")[0], "blocking"))

    def test_mypy_reports_a_blocking_syntax_error(self) -> None:
        self.add_file("a.py", "def number() -> int\n    return 1\n")
        rows = report_rows(self.failed_types(), "measurement", "diagnostics")
        self.assertEqual([(row["path"], row["line"], row["rule"]) for row in rows],
                         [("a.py", 1, "syntax")])

    def test_typing_cast_is_a_finding(self) -> None:
        self.add_file("a.py", """import typing
import typing as hints
from typing import cast as assume

def number(value: object) -> int:
    return typing.cast(int, value) + hints.cast(int, value) + assume(int, value)
""")
        self.add_file("b.py", """def cast(value: int) -> int:
    return value

def number() -> int:
    return cast(1)
""")
        check = self.failed_types()
        rows = report_rows(check, "measurement", "diagnostics")
        self.assertEqual([(row["path"], row["line"], row["rule"]) for row in rows],
                         [("a.py", 6, "cast")] * 3)
        self.assertTrue(all(row["blocking"] for row in report_rows(check, "findings")))

    def test_literal_dynamic_attributes_are_findings(self) -> None:
        self.add_file("a.py", """import builtins as core
from builtins import hasattr as has

read = core.getattr

def inspect(value: object, name: str) -> tuple[object, ...]:
    return getattr(value, "name", None), read(value, "name"), has(value, "name"), hasattr(value, "name")

def computed(value: object, name: str) -> object:
    return getattr(value, name, None)
""")
        rows = python_types._escape_diagnostics(self.repo, ["a.py"], [])
        self.assertEqual([(row.path, row.line, row.rule) for row in rows],
                         [("a.py", 7, "dynamic-attribute")] * 4)

    def test_broken_mypy_names_the_tool_and_files(self) -> None:
        tools = self.base / "tools"
        lock = tomllib.loads(TOOLS_LOCK.read_text(encoding="utf-8"))
        self.assertIn("mypy", lock)
        for name in ("mypy_extensions", "pathspec", "typing_extensions"):
            tool = lock[name]
            directory = tools / f"{name}-{tool['version']}"
            binary = directory / tool["binary"]
            binary.parent.mkdir(parents=True)
            binary.write_text("", encoding="utf-8")
            self.set_tool_payload(name, self.payload_digest(directory))
        mypy = tools / f"mypy-{lock['mypy']['version']}"
        binary = mypy / lock["mypy"]["binary"]
        binary.parent.mkdir(parents=True)
        (binary.parent / "__init__.py").write_text("", encoding="utf-8")
        for source in ("raise RuntimeError('cannot start mypy')", "print('invalid mypy report')"):
            with self.subTest(source=source):
                binary.write_text(source + "\n", encoding="utf-8")
                self.set_tool_payload("mypy", self.payload_digest(mypy))
                result, document = self.run_json("--only", "types", tools_dir=tools)
                self.assertEqual(result.returncode, 1, output(result))
                check = self.check_by_id(document, "types")
                self.assertEqual(check["outcome"], "fail")
                self.assertIn("mypy for a.py", report_text(check, "reason"))

    def test_shell_and_elisp_are_not_measured(self) -> None:
        self.write_config(TYPES_POLICY + """
[[rule]]
pattern = "*.sh"
class = "python"
reason = "Mixed measurement fixture"
[[rule]]
pattern = "*.el"
class = "python"
reason = "Mixed measurement fixture"
""")
        self.add_file("sample.sh", "#!/bin/bash\nexit 0\n")
        self.add_file("sample.el", "(message \"hi\")\n")
        result, document = self.run_json("--only", "types", env=self.default_tool_env())
        self.assertEqual(result.returncode, 0, output(result))
        check = self.check_by_id(document, "types")
        self.assertEqual(report_value(check, "measurement", "not_measured"), [])
        self.assertEqual(report_value(check, "measurement", "missing_readers"), [
            {"language": "bash", "driver": "types", "paths": ["sample.sh"]},
            {"language": "lisp", "driver": "types", "paths": ["sample.el"]},
        ])


class ClassHeaderEscapeTests(unittest.TestCase):
    def test_escapes_in_class_bases_and_decorators_are_reported(self) -> None:
        source = (
            "from typing import cast\n"
            "\n"
            "class Holder(cast(type, object)):\n"
            "    pass\n"
            "\n"
            "@cast(object, print)\n"
            "class Decorated:\n"
            "    pass\n"
        )
        escapes = python_types._TypeEscapes("fixture.py", ast.parse(source))
        self.assertEqual(
            [(row.path, row.line, row.rule) for row in escapes.rows],
            [("fixture.py", 3, "cast"), ("fixture.py", 6, "cast")],
        )

