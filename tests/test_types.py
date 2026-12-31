"""Exercise the types check with the shipped mypy pin."""
from __future__ import annotations

import ast
import json
import os
import platform
import subprocess
import sys
import sysconfig
import tomllib
import unittest
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from unittest import mock
from typing import override

from support import (
    PARTIAL_EXIT,
    BASE_CONFIG, TOOLS_LOCK, FixtureCase, output, report_object, report_rows, report_text,
    report_value,
)

from quality_gate import python_types
from quality_gate.lint import LintToolError
from quality_gate.tools import tool_cache_dir, tool_cache_override
from quality_gate.type_check import TypesSpec

__all__ = ()


TYPES_POLICY = BASE_CONFIG + """
[checks.types]
adapter = "types"
"""

OPTIONAL_CODE_SAMPLE = """def stop() -> int:
    return 1
    return 2

def check(value: int) -> bool:
    return isinstance(value, int) and value > 0

def maybe(flag: bool) -> int:
    if flag:
        value = 1
    return value

class Base:
    items: list[int] | None = None

    def item(self) -> int:
        return 1

class Child(Base):
    items = None

    def item(self) -> int:
        return 2
"""


class TypesTests(FixtureCase):
    @override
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
        (binary.parent / "errorcodes.py").write_text("error_codes = {}\n", encoding="utf-8")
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

    def test_mypy_enables_warn_unreachable_and_every_optional_code_except_exhaustive_match(self) -> None:
        lock = tomllib.loads(TOOLS_LOCK.read_text(encoding="utf-8"))
        cache = tool_cache_dir().resolve()
        paths = [
            str(cache / f"{name}-{lock[name]['version']}")
            for name in ("mypy", "mypy_extensions", "pathspec", "typing_extensions")
        ]
        probe = subprocess.run(
            [
                sys.executable, "-I", "-B", "-S", "-c",
                "import json, sys; sys.path[:0] = sys.argv[1:]; "
                "from mypy.errorcodes import error_codes; "
                "print(json.dumps([[c, e.default_enabled] for c, e in sorted(error_codes.items())]))",
                *paths,
            ],
            capture_output=True, text=True, check=True,
        )
        entries: list[list[object]] = json.loads(probe.stdout)
        optional = {str(code) for code, default in entries if not default}
        self.assertIn("exhaustive-match", optional)

        wrapper = self.base / "mypy_wrapper"
        package = wrapper / "mypy"
        package.mkdir(parents=True)
        (package / "__init__.py").write_text("", encoding="utf-8")
        recorded = self.base / "mypy_args.json"
        (package / "__main__.py").write_text(
            "import json, sys\n"
            "from pathlib import Path\n"
            f"Path({str(recorded)!r}).write_text(json.dumps(sys.argv[1:]), encoding='utf-8')\n",
            encoding="utf-8",
        )
        self.add_file("a.py", "VALUE: int = 1\n")

        cases = [
            ("pinned", entries, optional - {"exhaustive-match"}),
            (
                "added",
                [
                    ["exhaustive-match", False],
                    ["future-optional-check", False],
                    ["future-default-check", True],
                ],
                {"future-optional-check"},
            ),
        ]
        for label, table, expected in cases:
            with self.subTest(label=label):
                (package / "errorcodes.py").write_text(
                    "from types import SimpleNamespace\n"
                    f"error_codes = {{c: SimpleNamespace(default_enabled=d) for c, d in {table!r}}}\n",
                    encoding="utf-8",
                )
                with mock.patch.object(python_types, "installed_tool", return_value=(None, wrapper)):
                    python_types.measure(self.repo, ["a.py"], TypesSpec(budget_seconds=10))
                args: list[str] = json.loads(recorded.read_text(encoding="utf-8"))
                self.assertIn("--warn-unreachable", args)
                enabled = {
                    arg.removeprefix("--enable-error-code=")
                    for arg in args if arg.startswith("--enable-error-code=")
                }
                self.assertEqual(enabled, expected)
                self.assertNotIn("exhaustive-match", enabled)

    def test_unreachable_and_optional_error_codes_are_reported(self) -> None:
        self.add_file("a.py", OPTIONAL_CODE_SAMPLE + """
from enum import Enum

class Color(Enum):
    RED = 1
    BLUE = 2

def describe(color: Color) -> str:
    match color:
        case Color.RED:
            return "red"
    return "other"
""")
        check = self.failed_types()
        codes = {str(row["rule"]) for row in report_rows(check, "measurement", "diagnostics")}
        self.assertEqual(
            codes,
            {"unreachable", "redundant-expr", "possibly-undefined", "explicit-override", "mutable-override"},
        )
        self.assertNotIn("exhaustive-match", codes)

    def test_repository_mypy_config_cannot_disable_unreachable_or_optional_codes(self) -> None:
        self.add_file("pyproject.toml", """[tool.mypy]
warn_unreachable = false
disable_error_code = ["redundant-expr", "possibly-undefined", "explicit-override", "mutable-override"]
""")
        self.add_file("mypy.ini", """[mypy]
warn_unreachable = False
disable_error_code = redundant-expr, possibly-undefined, explicit-override, mutable-override
""")
        self.add_file("a.py", OPTIONAL_CODE_SAMPLE)
        check = self.failed_types()
        codes = {str(row["rule"]) for row in report_rows(check, "measurement", "diagnostics")}
        self.assertEqual(
            codes,
            {"unreachable", "redundant-expr", "possibly-undefined", "explicit-override", "mutable-override"},
        )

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


class CompiledMypySelectionTests(FixtureCase):
    _COMPATIBLE = (
        (".cpython-312-x86_64-linux-gnu.so", "mypy_cp312"),
        (".cpython-313-x86_64-linux-gnu.so", "mypy_cp313"),
    )

    @override
    def setUp(self) -> None:
        super().setUp()
        self.write_config(TYPES_POLICY)
        self.add_file(
            "a.py",
            "from typing import cast\n"
            "\n"
            "def f(x: int) -> str:\n"
            "    return cast(str, x)\n"
            "    return 'dead'\n"
            "\n"
            "bad: int = 'no'\n",
        )

    @contextmanager
    def _simulated_runtime(self, ext_suffix: str, glibc: str | None = "glibc 2.35") -> Iterator[None]:
        real_config_var = sysconfig.get_config_var
        real_confstr = os.confstr

        def fake_config_var(name: str) -> object:
            return ext_suffix if name == "EXT_SUFFIX" else real_config_var(name)

        def fake_confstr(name: str | int) -> str | None:
            if name != "CS_GNU_LIBC_VERSION":
                return real_confstr(name)
            if glibc is None:
                raise ValueError("unrecognized configuration name")
            return glibc

        with (
            mock.patch.object(sysconfig, "get_config_var", side_effect=fake_config_var),
            mock.patch.object(os, "confstr", side_effect=fake_confstr),
        ):
            yield

    def _linked_cache(self, name: str, pins: tuple[str, ...]) -> Path:
        lock = tomllib.loads(TOOLS_LOCK.read_text(encoding="utf-8"))
        source = tool_cache_dir().resolve()
        cache = self.base / name
        cache.mkdir()
        for pin in pins:
            version = lock.get(pin, lock["mypy"])["version"]
            (cache / f"{pin}-{version}").symlink_to(source / f"{pin}-{version}")
        return cache

    def _corrupt_compiled_cache(self, name: str, pins: tuple[str, ...]) -> Path:
        cache = self._linked_cache(name, ("mypy", "mypy_extensions", "pathspec", "typing_extensions"))
        lock = tomllib.loads(TOOLS_LOCK.read_text(encoding="utf-8"))
        for pin in pins:
            version = lock.get(pin, lock["mypy"])["version"]
            broken = cache / f"{pin}-{version}" / "mypy"
            broken.mkdir(parents=True)
            (broken / "__main__.py").write_text("raise RuntimeError('corrupt')\n", encoding="utf-8")
        return cache

    def test_compiled_and_pure_mypy_produce_identical_diagnostics(self) -> None:
        suffix = str(sysconfig.get_config_var("EXT_SUFFIX"))
        pin = dict(self._COMPATIBLE).get(suffix)
        support = ("mypy_extensions", "pathspec", "typing_extensions")
        spec = TypesSpec(budget_seconds=30)
        with tool_cache_override(self._linked_cache("pure-tools", ("mypy", *support))):
            pure_rows = python_types.measure(self.repo, ["a.py"], spec)
        self.assertTrue(pure_rows)
        libc, version = platform.libc_ver()
        compiled_wheel_runs_here = libc == "glibc" and tuple(map(int, version.split(".")[:2])) >= (2, 17)
        if pin is None or not compiled_wheel_runs_here:
            return
        compiled_cache = self._linked_cache("compiled-tools", (pin, *support))
        packages = [str(path) for path in compiled_cache.iterdir()]
        loaded = subprocess.run(
            [sys.executable, "-I", "-S", "-c",
             "import sys; sys.path[:0] = sys.argv[1:]; import mypy.build; print(mypy.build.__file__)",
             *packages],
            check=True, capture_output=True, text=True,
        ).stdout.strip()
        self.assertTrue(loaded.endswith(suffix), f"mypy.build is not native: {loaded}")
        with tool_cache_override(compiled_cache):
            try:
                compiled_rows = python_types.measure(self.repo, ["a.py"], spec)
            except LintToolError as error:
                self.fail(f"expected compiled {pin} to run cleanly: {error}")
        self.assertEqual(compiled_rows, pure_rows)

    def test_corrupted_compiled_mypy_fails_without_fallback(self) -> None:
        suffix, pin = self._COMPATIBLE[0]
        cache = self._corrupt_compiled_cache("corrupt-tools", (pin,))
        spec = TypesSpec(budget_seconds=30)
        with tool_cache_override(cache), self._simulated_runtime(suffix):
            with self.assertRaisesRegex(LintToolError, pin) as caught:
                python_types.measure(self.repo, ["a.py"], spec)
        self.assertIn("payload digest mismatch", str(caught.exception))
        unreadable = self.base / "not-a-directory"
        unreadable.write_text("", encoding="utf-8")
        with tool_cache_override(unreadable), self._simulated_runtime(suffix):
            with self.assertRaisesRegex(LintToolError, "mypy .* is invalid"):
                python_types.measure(self.repo, ["a.py"], spec)

    def test_incompatible_runtime_uses_pure_mypy(self) -> None:
        pins = tuple(pin for _suffix, pin in self._COMPATIBLE)
        cache = self._corrupt_compiled_cache("fallback-tools", pins)
        spec = TypesSpec(budget_seconds=30)
        self.add_file("ok.py", "VALUE: int = 1\n")
        with tool_cache_override(cache):
            for suffix, pin in self._COMPATIBLE:
                with (
                    self.subTest(compatible=pin),
                    self._simulated_runtime(suffix),
                    self.assertRaisesRegex(LintToolError, pin),
                ):
                    python_types.measure(self.repo, ["ok.py"], spec)
            cases = (
                ("free-threaded-3.13", ".cpython-313t-x86_64-linux-gnu.so", "glibc 2.35"),
                ("musl", ".cpython-312-x86_64-linux-gnu.so", None),
                ("musl-suffix", ".cpython-312-x86_64-linux-musl.so", "glibc 2.35"),
                ("old-glibc", ".cpython-312-x86_64-linux-gnu.so", "glibc 2.16"),
                ("py311", ".cpython-311-x86_64-linux-gnu.so", "glibc 2.35"),
                ("pypy", ".pypy312-pp73-x86_64-linux-gnu.so", "glibc 2.35"),
                ("darwin", ".cpython-312-darwin.so", "glibc 2.35"),
                ("aarch64", ".cpython-312-aarch64-linux-gnu.so", "glibc 2.35"),
            )
            for label, ext_suffix, glibc in cases:
                with self.subTest(case=label), self._simulated_runtime(ext_suffix, glibc):
                    self.assertEqual(python_types.measure(self.repo, ["ok.py"], spec), [])

