"""Exercise the types check with the shipped mypy pin."""
from __future__ import annotations

import ast
import json
import subprocess
import tomllib
import unittest

from support import (
    PARTIAL_EXIT,
    BASE_CONFIG, TOOLS_LOCK, FixtureCase, output, report_object, report_rows, report_text,
    report_value,
)

from quality_gate import python_types

__all__ = ()


TYPES_POLICY = BASE_CONFIG + """
[checks.types]
adapter = "types"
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

    def test_cast_alias_binding_does_not_need_the_environment_detector(self) -> None:
        gate = self.fixture_gate()
        (gate / "quality_gate/env_surface.py").rename(gate / "quality_gate/environment.py")
        self.add_file("a.py", """from typing import cast as assume

def shadowed(value: object, assume: object) -> int:
    return assume(int, value)

def aliased(value: object) -> int:
    return assume(int, value)
""")
        script = self.base / "types_probe.py"
        script.write_text(
            "import json\n"
            "import sys\n"
            "from pathlib import Path\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "from quality_gate.python_types import _escape_diagnostics\n"
            "rows = _escape_diagnostics(Path(sys.argv[2]), ['a.py'])\n"
            "print(json.dumps([[row.path, row.line, row.rule] for row in rows]))\n",
            encoding="utf-8",
        )
        completed = subprocess.run(
            [*self.python_prefix(), str(script), str(gate), str(self.repo)],
            cwd=self.repo, env=self.env(), capture_output=True, text=True,
        )
        self.assertEqual(completed.returncode, 0, output(completed))
        self.assertEqual(json.loads(completed.stdout), [["a.py", 7, "cast"]])

    def test_literal_dynamic_attributes_are_findings(self) -> None:
        self.add_file("a.py", """import builtins as core
from builtins import hasattr as has

read = core.getattr

def inspect(value: object, name: str) -> tuple[object, ...]:
    return getattr(value, "name", None), read(value, "name"), has(value, "name"), hasattr(value, "name")

def computed(value: object, name: str) -> object:
    return getattr(value, name, None)
""")
        rows = python_types._escape_diagnostics(self.repo, ["a.py"])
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

    def passing_types(self) -> None:
        result, document = self.run_json("--only", "types", env=self.default_tool_env())
        self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
        check = self.check_by_id(document, "types")
        self.assertEqual(check["outcome"], "pass", output(result))
        self.assertEqual(report_value(check, "measurement", "diagnostics"), [])

    def test_duplicate_nested_conftest_modules_are_not_blockers(self) -> None:
        self.add_file("tests/a/conftest.py", "VALUE_A: int = 1\n")
        self.add_file("tests/b/conftest.py", "VALUE_B: int = 2\n")
        self.passing_types()

    def test_a_module_duplicated_across_import_roots_is_one_blocker(self) -> None:
        self.write_config('python_import_roots = ["src", "vendor"]\n' + TYPES_POLICY)
        self.add_file("src/pkg/__init__.py", "")
        self.add_file("src/pkg/mod.py", "VALUE: int = 1\n")
        self.add_file("vendor/pkg/__init__.py", "")
        self.add_file("vendor/pkg/mod.py", "VALUE: int = 2\n")
        result, document = self.run_json("--only", "types", env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(document, "types")
        self.assertEqual(check["outcome"], "fail", output(result))
        self.assertIn("measurement", check, output(result))
        rows = report_rows(check, "measurement", "diagnostics")
        self.assertEqual(
            [(row["path"], row["line"], row["rule"]) for row in rows],
            [("vendor/pkg/__init__.py", 1, "blocker")],
            output(result),
        )
        self.assertIn('Duplicate module named "pkg"', report_text(rows[0], "message"), output(result))

    def test_src_layout_imports_resolve_through_the_configured_roots(self) -> None:
        self.write_config('python_import_roots = ["src"]\n' + TYPES_POLICY)
        self.add_file("src/__init__.py", "")
        self.add_file("src/pkg/__init__.py", "")
        self.add_file("src/pkg/mod.py", "def value() -> int:\n    return 1\n")
        self.add_file(
            "main.py",
            "from pkg.mod import value\n\ndef get() -> int:\n    return value()\n",
        )
        self.passing_types()

    def test_mypy_blockers_keep_errors_without_line_or_code_and_skip_notes(self) -> None:
        def blockers(lines: list[str]) -> list[tuple[str, int, str, str]]:
            try:
                rows = python_types._mypy_blockers(lines, self.repo, "broken")
            except ValueError as error:
                self.fail(f"mypy blocker diagnostics rejected: {error}")
            return [(row.path, row.line, row.rule, row.message) for row in rows]

        duplicate = (
            'tests/b/conftest.py: error: Duplicate module named "conftest" '
            '(also at "tests/a/conftest.py")'
        )
        notes = [
            (
                "tests/b/conftest.py: note: See https://mypy.readthedocs.io/en/stable/"
                "running_mypy.html#missing-imports"
            ),
            "tests/a/conftest.py: note: also here",
        ]
        self.assertEqual(
            blockers([duplicate, *notes]),
            [(
                "tests/b/conftest.py", 1, "blocker",
                'Duplicate module named "conftest" (also at "tests/a/conftest.py")',
            )],
        )
        self.assertEqual(
            blockers([
                "a.py:3: error: bad thing  [misc]", "a.py: note: context",
                "b.py:4: error: other thing",
            ]),
            [("a.py", 3, "misc", "bad thing"), ("b.py", 4, "blocker", "other thing")],
        )
        with self.assertRaisesRegex(ValueError, "exit 2 without diagnostics"):
            python_types._mypy_blockers(["a.py: note: only a note"], self.repo, "broken")
        with self.assertRaisesRegex(ValueError, "exit 2 without diagnostics"):
            python_types._mypy_blockers([], self.repo, "broken")
        with self.assertRaisesRegex(ValueError, "invalid mypy blocker diagnostic"):
            python_types._mypy_blockers(["not a diagnostic"], self.repo, "broken")

    def test_mypy_json_diagnostics_fall_back_to_line_one_and_the_blocker_rule(self) -> None:
        def diagnostic(row: dict[str, object]) -> tuple[str, int, str, str] | None:
            try:
                result = python_types._mypy_diagnostic(json.dumps(row), self.repo)
            except ValueError as error:
                self.fail(f"mypy JSON diagnostic rejected: {error}")
            return None if result is None else (result.path, result.line, result.rule, result.message)

        self.assertEqual(
            diagnostic({"file": "a.py", "severity": "error", "message": "boom"}),
            ("a.py", 1, "blocker", "boom"),
        )
        self.assertEqual(
            diagnostic({"file": "a.py", "line": 0, "severity": "error", "message": "zero", "code": "misc"}),
            ("a.py", 1, "misc", "zero"),
        )
        self.assertEqual(
            diagnostic({"file": "a.py", "line": "3", "severity": "error", "message": "text", "code": 123}),
            ("a.py", 1, "blocker", "text"),
        )
        self.assertEqual(
            diagnostic({"file": "a.py", "line": True, "severity": "error", "message": "bool", "code": ""}),
            ("a.py", 1, "blocker", "bool"),
        )
        self.assertEqual(
            diagnostic({"file": "a.py", "line": 5, "severity": "error", "message": "kept", "code": "misc"}),
            ("a.py", 5, "misc", "kept"),
        )
        self.assertIsNone(
            diagnostic({"file": "a.py", "line": 2, "severity": "note", "message": "context", "code": "misc"})
        )
        with self.assertRaisesRegex(ValueError, "invalid mypy diagnostic"):
            python_types._mypy_diagnostic(
                json.dumps(
                    {"file": "a.py", "line": 2, "severity": "warning", "message": "odd", "code": "misc"}
                ),
                self.repo,
            )

    def test_shell_and_elisp_are_not_measured(self) -> None:
        self.accept_types_of(["a.py"])
        self.add_file("sample.sh", "#!/bin/bash\nexit 0\n")
        self.add_file("sample.el", "(message \"hi\")\n")
        result, document = self.run_json("--only", "types", env=self.default_tool_env())
        self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
        check = self.check_by_id(document, "types")
        self.assertEqual((check["outcome"], check["reason"]), ("pass", None))
        self.assertEqual(report_value(check, "measurement", "not_measured"), [])
        self.assertNotIn("missing_readers", report_object(check, "measurement"))
        ledger = [
            (row["language"], row["status"], row["reason"], row["paths"])
            for row in report_rows(document, "ledger") if row["rule"] == "types"
        ]
        self.assertEqual(ledger, [
            ("bash", "excluded", "the check leaves out class bash", ["sample.sh"]),
            ("lisp", "excluded", "the check leaves out class lisp", ["sample.el"]),
            ("python", "measured", "read by checks.types", ["a.py"]),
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

