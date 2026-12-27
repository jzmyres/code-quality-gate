"""Differential tests for the shared unittest runner."""
from __future__ import annotations

import argparse
import contextlib
import dis
import importlib
import io
import json
import math
import os
import resource
import re
import subprocess
import sys
import tempfile
import tomllib
import types
import unittest
from collections.abc import Callable
from pathlib import Path
from unittest import mock

from support import GATE
from support_python_tests import write_probe_suite
from typing import TYPE_CHECKING, Never

__all__ = ()

if TYPE_CHECKING:
    from quality_gate.runner import ProcessSupervisor

sys.path.insert(0, str(GATE))
shards = importlib.import_module("quality_gate.test_shards")
run_state = importlib.import_module("quality_gate.run_state")
files_module = importlib.import_module("quality_gate.files")
python_tests = importlib.import_module("quality_gate.python_tests")
coverage_tool = importlib.import_module("quality_gate.coverage_tool")
runner = importlib.import_module("quality_gate.runner")

FIXTURE = Path(__file__).parent / "fixtures" / "shards" / "project.toml"
SCRIPT = GATE / "quality_gate" / "test_shards.py"
EXPECTED = {
    "unittest.loader._FailedTest.test_broken": "error",
    "test_output.OutputCase.test_failure": "failure",
    "test_output.OutputCase.test_noisy": "passed",
    "test_parameters.FixtureCase.test_module_state": "passed",
    **{f"test_parameters.ParameterCase.test_square.{n}": "passed" for n in (2, 3, 4)},
    "test_skips.SkipCase.test_skip": "skipped",
    "test_skips.SkipCase.test_runtime_skip": "skipped",
}


class _ShardFixture(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.root = self.temporary / "fixture"
        self.root.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=self.root, check=True, capture_output=True)
        self.inventory = self.root / "repository-files.json"

    def repository_arguments(self) -> list[str]:
        entries = files_module.Repository(self.root).entries()
        self.inventory.write_text(json.dumps([entry.path for entry in entries]), encoding="utf-8")
        return ["--repository-files", str(self.inventory)]


class UnittestSelectionTests(_ShardFixture):
    def setUp(self) -> None:
        super().setUp()
        tests = self.root / "tests"
        tests.mkdir()
        for name in ("test_a", "test_c"):
            (tests / f"{name}.py").write_text(
                "import unittest\n"
                "from pathlib import Path\n"
                "class Other(unittest.TestCase):\n"
                "    def test_other(self):\n"
                "        Path('other-ran').touch()\n",
                encoding="utf-8",
            )
        self.target = tests / "test_b.py"
        self.target.write_text(
            "import unittest\n"
            "class Target(unittest.TestCase):\n"
            "    def test_selected(self):\n"
            "        pass\n",
            encoding="utf-8",
        )
        self.test_id = "test_b.Target.test_selected"
        self.report = self.root / "results.json"

    def run_selection(self, *arguments: str) -> tuple[int, str, int]:
        environment = runner.explicit_environment()
        command = [*arguments[:2], "--environment", json.dumps(environment), *arguments[2:]]
        repository = self.repository_arguments()
        if arguments[0] != "--_qg-unittest-run":
            command.extend(repository)
        with subprocess.Popen(
            [sys.executable, "-B", str(SCRIPT), *command],
            cwd=self.root, env=environment, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        ) as process:
            output, _ = process.communicate()
        return process.returncode, output, process.pid

    def run_shard_selection(self, test_id: str) -> tuple[int, str, int]:
        return self.run_selection(
            "-s", "tests", "-j", "2", "--only", test_id, "--result-report", str(self.report),
        )

    def assert_selected_records(self, pid: int, positions: list[int]) -> None:
        document = json.loads(self.report.read_text(encoding="utf-8"))
        records = document["records"]
        self.assertEqual(
            [record[:3] for record in records],
            [[position, self.test_id, "passed"] for position in positions],
        )
        for record in records:
            self.assertEqual(document["ids"][record[0]], self.test_id)
            self.assertEqual(record[6], pid)
            self.assertIsNotNone(shards.record_cpu(record))
        self.assertFalse((self.root / "other-ran").exists())

    def test_assertion_functions_outside_the_repository_count_by_their_own_name(self) -> None:
        library = Path(self.enterContext(tempfile.TemporaryDirectory())) / "library.py"
        equality = (
            "def assert_equal(left, right):\n"
            "    if left != right:\n"
            "        raise AssertionError\n"
        )
        library.write_text(
            equality
            + "def decorate(function):\n"
            "    def wrapped(value):\n"
            "        return function(value)\n"
            "    return wrapped\n"
            "def ASSERT_TRUE(value): assert value\n"
            "checked = decorate(ASSERT_TRUE)\n"
            "def plain(value): return value\n",
            encoding="utf-8",
        )
        self.target.with_name("library.py").symlink_to(library)
        self.target.with_name("local.py").write_text(
            equality + "def assert_checked(value):\n    assert value\n", encoding="utf-8",
        )
        self.target.write_text(
            "import unittest, library, local\n"
            "from unittest.mock import Mock\n"
            "from library import assert_equal as check, plain as assert_plain\n"
            "class Sample(unittest.TestCase):\n"
            "    def test_alias(self): check(1, 1)\n"
            "    def test_decorated(self): library.checked(True)\n"
            "    def test_local(self): local.assert_equal(1, 1)\n"
            "    def test_mock(self): Mock(spec=['assert_something']).assert_something()\n"
            "    def test_plain(self): assert_plain(True)\n"
            "    def test_repeat(self): library.assert_equal(2, 2)\n"
            "    def test_statement(self): local.assert_checked(True)\n",
            encoding="utf-8",
        )
        status, output, _ = self.run_selection(
            "-s", "tests", "-p", self.target.name, "-j", "1", "--result-report", str(self.report),
        )
        self.assertEqual(status, 0, output)
        records = json.loads(self.report.read_text(encoding="utf-8"))["records"]
        self.assertEqual(
            {row[1]: shards.record_assertions(row) for row in records},
            {
                "test_b.Sample.test_alias": 1,
                "test_b.Sample.test_decorated": 1,
                "test_b.Sample.test_local": 0,
                "test_b.Sample.test_mock": 0,
                "test_b.Sample.test_plain": 0,
                "test_b.Sample.test_repeat": 1,
                "test_b.Sample.test_statement": 1,
            },
        )

    def test_shards_run_only_the_selected_id_in_process(self) -> None:
        status, output, pid = self.run_shard_selection(self.test_id)
        self.assertEqual(status, 0, output)
        self.assertIn("Ran 1 test in", output)
        self.assert_selected_records(pid, [1])

    def enter_runner_process(self) -> io.StringIO:
        self.enterContext(contextlib.chdir(self.root))
        self.enterContext(mock.patch.dict(sys.modules))
        self.enterContext(mock.patch.object(sys, "path", sys.path.copy()))
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        return self.enterContext(contextlib.redirect_stderr(io.StringIO()))

    def test_shards_select_with_no_worker_limit(self) -> None:
        stderr = self.enter_runner_process()
        arguments = [
            "-s", "tests", "--environment", "{}", "--result-report", str(self.report),
            *self.repository_arguments(), "--only",
        ]
        self.assertEqual(shards.main([*arguments, self.test_id]), 0)
        self.assert_selected_records(os.getpid(), [1])
        self.report.unlink()
        self.assertEqual(shards.main([*arguments, "missing.ID"]), 1)
        self.assertIn("expected a discovered test ID, got none among 3", stderr.getvalue())
        self.assertFalse(self.report.exists())

    def test_a_selected_id_with_no_given_environment_runs_in_its_own_process(self) -> None:
        self.enter_runner_process()
        arguments = [
            "-s", "tests", "--result-report", str(self.report), "--only", self.test_id,
            *self.repository_arguments(),
        ]
        self.assertEqual(shards.main(arguments), 0)
        records = json.loads(self.report.read_text(encoding="utf-8"))["records"]
        self.assertEqual([record[:3] for record in records], [[1, self.test_id, "passed"]])
        self.assertNotEqual(records[0][6], os.getpid())
        self.assertFalse((self.root / "other-ran").exists())

    def test_unittest_entry_points_reject_an_unknown_id(self) -> None:
        for command in (
            ("-s", "tests", "-j", "2", "--result-report", str(self.report)),
            ("--_qg-unittest-run", str(self.report), "discover", "-s", "tests"),
        ):
            with self.subTest(entry=command[0]):
                status, output, _ = self.run_selection(*command, "--only", "missing.ID")
                self.assertEqual(status, 1, output)
                self.assertIn(
                    "unittest shards: --only 'missing.ID': expected a discovered test ID, got none among 3",
                    output,
                )
                self.assertFalse(self.report.exists())

    def test_shards_run_both_occurrences_of_the_selected_id(self) -> None:
        with self.target.open("a", encoding="utf-8") as source:
            source.write(
                "\ndef load_tests(loader, tests, pattern):\n"
                "    return unittest.TestSuite([Target('test_selected'), Target('test_selected')])\n",
            )
        status, output, pid = self.run_shard_selection(self.test_id)
        self.assertEqual(status, 0, output)
        self.assertIn("Ran 2 tests in", output)
        self.assert_selected_records(pid, [1, 2])

    def test_unittest_program_runs_only_the_selected_id(self) -> None:
        status, output, pid = self.run_selection(
            "--_qg-unittest-run", str(self.report), "discover", "-s", "tests", "--only", self.test_id,
        )
        self.assertEqual(status, 0, output)
        self.assert_selected_records(pid, [1])

    def test_run_unittest_refuses_invalid_parsed_namespace(self) -> None:
        with (
            mock.patch.object(sys, "path", sys.path.copy()),
            mock.patch.object(
                argparse.ArgumentParser, "parse_args", return_value=argparse.Namespace(only=1, files=[]),
            ),
        ):
            with self.assertRaisesRegex(ValueError, "invalid unittest selection"):
                shards._run_unittest([
                    str(self.report), "--environment", "{}",
                    "discover", "-s", "tests", "--only", self.test_id,
                ])

    def assert_selected_files_ran(self) -> None:
        document = json.loads(self.report.read_text(encoding="utf-8"))
        self.assertEqual(sorted(document["ids"]), ["test_b.Target.test_selected", "test_c.Other.test_other"])
        self.assertEqual(sorted(record[1] for record in document["records"]), sorted(document["ids"]))
        self.report.unlink()

    def test_shards_and_unittest_run_only_the_selected_files(self) -> None:
        files = ("tests/test_b.py", "tests/test_c.py")
        for command in (
            ("-s", "tests", "-j", "2", "--result-report", str(self.report), "--files", *files),
            ("--_qg-unittest-run", str(self.report), "discover", "-s", "tests", "--files", *files),
        ):
            with self.subTest(entry=command[0]):
                status, output, _ = self.run_selection(*command)
                self.assertEqual(status, 0, output)
                self.assert_selected_files_ran()
        with self.subTest(entry="in process"):
            stderr = self.enter_runner_process()
            arguments = ["-s", "tests", "-j", "1", "--environment", "{}",
                         "--result-report", str(self.report), *self.repository_arguments(),
                         "--files", *files]
            self.assertEqual(shards.main(arguments), 0, stderr.getvalue())
            self.assert_selected_files_ran()

    def test_excluded_files_leave_every_other_discovered_test(self) -> None:
        package = self.root / "tests" / "pkg"
        package.mkdir()
        case = "import unittest\n\n\nclass {0}(unittest.TestCase):\n    def test_it(self):\n        pass\n"
        (package / "__init__.py").write_text(case.format("Package"), encoding="utf-8")
        (package / "test_inner.py").write_text(case.format("Inner"), encoding="utf-8")
        excluded = ("--not-files", "tests/test_b.py", "tests/pkg/__init__.py")
        shard = ("-s", "tests", "--result-report", str(self.report))
        program = ("--_qg-unittest-run", str(self.report))
        discovery = ("discover", "-s", "tests", *excluded)

        def in_process(run: Callable[[list[str]], int], *arguments: str) -> Callable[[], str]:
            def execute() -> str:
                try:
                    return f"exit status {run([*arguments])}"
                except SystemExit as error:
                    return f"usage error {error.code}"
            return execute

        repository = self.repository_arguments()
        entries: dict[str, Callable[[], str]] = {
            "shard workers": lambda: self.run_selection(*shard, "-j", "2", *excluded)[1],
            "unittest program": lambda: self.run_selection(*program, *discovery)[1],
            "shards in process": in_process(
                shards.main, *shard, "-j", "1", "--environment", "{}", *repository, *excluded,
            ),
            "unittest in process": in_process(
                shards._run_unittest, str(self.report), "--environment", "{}", *discovery,
            ),
        }
        self.enter_runner_process()
        for entry, execute in entries.items():
            with self.subTest(entry=entry):
                shown = execute()
                self.assertTrue(self.report.exists(), shown)
                ids = json.loads(self.report.read_text(encoding="utf-8"))["ids"]
                self.assertIn("test_c.Other.test_other", ids)
                self.assertIn("pkg.test_inner.Inner.test_it", ids)
                self.assertFalse({"test_b.Target.test_selected", "pkg.Package.test_it"}.intersection(ids))
                self.report.unlink()

    def test_shard_runner_refuses_an_excluded_path_that_is_not_text(self) -> None:
        namespace = argparse.Namespace(
            start="tests", pattern="test*.py", workers=1, only=None, worker=None, files=[], excluded=[1],
            result_report=None, repository_files=None, python_prefix=None, environment=None,
        )
        with mock.patch.object(argparse.ArgumentParser, "parse_args", return_value=namespace):
            with self.assertRaisesRegex(ValueError, "invalid shard options"):
                shards._read_options(argparse.ArgumentParser(), [])

    def selected_ids(self, files: str | tuple[str, ...]) -> dict[str, tuple[int, list[str]]]:
        names = (files,) if isinstance(files, str) else files
        runs = {}
        for command in (
            ("-s", "tests", "-j", "2", "--result-report", str(self.report), "--files", *names),
            ("--_qg-unittest-run", str(self.report), "discover", "-s", "tests", "--files", *names),
        ):
            status, output, _ = self.run_selection(*command)
            document = json.loads(self.report.read_text(encoding="utf-8"))
            self.assertEqual(sorted(record[1] for record in document["records"]), sorted(document["ids"]))
            runs[command[0]] = (status, sorted(document["ids"]))
            self.report.unlink()
        return runs

    def test_selected_files_keep_the_tests_their_module_collects(self) -> None:
        with (self.root / "tests" / "test_c.py").open("a", encoding="utf-8") as stream:
            stream.write("from test_b import Target\n")
        self.assertEqual(self.selected_ids("tests/test_c.py"), dict.fromkeys(
            ("-s", "--_qg-unittest-run"), (0, ["test_b.Target.test_selected", "test_c.Other.test_other"]),
        ))
        self.assertEqual(self.selected_ids("tests/test_b.py"), dict.fromkeys(
            ("-s", "--_qg-unittest-run"), (0, ["test_b.Target.test_selected"]),
        ))

    def test_selected_package_loads_its_tests_and_other_selected_files(self) -> None:
        package = self.root / "tests" / "pkg"
        package.mkdir()
        (package / "__init__.py").write_text(
            "import unittest\n"
            "class Package(unittest.TestCase):\n"
            "    def test_package(self):\n"
            "        self.assertTrue(True)\n",
            encoding="utf-8",
        )
        (package / "test_one.py").write_text(
            "import unittest\n"
            "class One(unittest.TestCase):\n"
            "    def test_one(self):\n"
            "        self.assertTrue(True)\n",
            encoding="utf-8",
        )
        files = ("tests/pkg/__init__.py", "tests/pkg/test_one.py", "tests/test_c.py")
        self.assertEqual(self.selected_ids(files), dict.fromkeys(
            ("-s", "--_qg-unittest-run"),
            (0, ["pkg.Package.test_package", "pkg.test_one.One.test_one", "test_c.Other.test_other"]),
        ))

    def test_selected_files_run_what_their_module_load_tests_adds(self) -> None:
        with (self.root / "tests" / "test_c.py").open("a", encoding="utf-8") as stream:
            stream.write(
                "import test_b\n"
                "def added_function():\n"
                "    raise AssertionError('function added by load_tests')\n"
                "def load_tests(loader, standard, pattern):\n"
                "    standard.addTest(test_b.Target('test_selected'))\n"
                "    standard.addTest(unittest.FunctionTestCase(added_function))\n"
                "    return standard\n",
            )
        self.assertEqual(self.selected_ids("tests/test_c.py"), dict.fromkeys(
            ("-s", "--_qg-unittest-run"),
            (1, ["added_function", "test_b.Target.test_selected", "test_c.Other.test_other"]),
        ))

    def test_selected_files_load_their_module_with_the_discovery_pattern(self) -> None:
        with (self.root / "tests" / "test_c.py").open("a", encoding="utf-8") as stream:
            stream.write(
                "def added_function():\n"
                "    raise AssertionError('function added with the pattern')\n"
                "def load_tests(loader, standard, pattern):\n"
                "    if pattern is not None:\n"
                "        standard.addTest(unittest.FunctionTestCase(added_function))\n"
                "    return standard\n",
            )
        self.assertEqual(self.selected_ids("tests/test_c.py"), dict.fromkeys(
            ("-s", "--_qg-unittest-run"), (1, ["added_function", "test_c.Other.test_other"]),
        ))

    def test_selected_files_outside_the_discovery_contribute_no_test(self) -> None:
        (self.root / "specs").mkdir()
        (self.root / "specs" / "test_d.py").write_text(
            (self.root / "tests" / "test_c.py").read_text(encoding="utf-8"), encoding="utf-8",
        )
        (self.root / "tests" / "check_e.py").write_text(
            (self.root / "tests" / "test_c.py").read_text(encoding="utf-8"), encoding="utf-8",
        )
        for files in ("specs/test_d.py", "tests/check_e.py"):
            with self.subTest(files=files):
                self.assertEqual(self.selected_ids(files), dict.fromkeys(
                    ("-s", "--_qg-unittest-run"), (5, []),
                ))
        self.assertFalse((self.root / "other-ran").exists())

    def test_selected_files_with_a_non_identifier_stem_contribute_no_test(self) -> None:
        (self.root / "tests" / "test_api.extra.py").write_text(
            (self.root / "tests" / "test_c.py").read_text(encoding="utf-8"), encoding="utf-8",
        )
        self.assertEqual(self.selected_ids("tests/test_api.extra.py"), dict.fromkeys(
            ("-s", "--_qg-unittest-run"), (5, []),
        ))
        self.assertFalse((self.root / "other-ran").exists())

    def test_selection_widens_where_loading_by_name_cannot_follow_discovery(self) -> None:
        tests = self.root / "tests"
        files = ["tests/test_b.py"]
        for label, kind, arguments, reason in (
            ("named target", "unittest", ("tests.test_b",), "is not discovery with -s"),
            ("no start", "unittest", ("discover", "tests"), "is not discovery with -s"),
            ("unreadable", "shards", ("-s",), "has unreadable discovery options: "),
        ):
            with self.subTest(case=label):
                self.assertIn(reason, shards.selection_widening(self.root, kind, arguments, files) or "")
        (self.root / "__init__.py").write_text("def load_tests(*_):\n    pass\n", encoding="utf-8")
        (tests / "__init__.py").write_text("value = 1\n", encoding="utf-8")
        self.assertIsNone(shards.selection_widening(self.root, "shards", ("-s", "tests"), files))
        outside = ["specs/test_d.py"]
        commands: tuple[tuple[str, tuple[str, ...]], ...] = (
            ("shards", ("-j", "{workers}", "-s", "tests")),
            ("unittest", ("discover", "-s", "tests", "-t", ".")),
        )
        for label, text, reason in (
            ("load_tests", "from helper import load_tests\n", "package tests/__init__.py defines load_tests"),
            ("unparsable", "def broken(:\n", "package tests/__init__.py does not parse"),
        ):
            (tests / "__init__.py").write_text(text, encoding="utf-8")
            for kind, command in commands:
                with self.subTest(case=label, kind=kind):
                    widening = shards.selection_widening(self.root, kind, command, files)
                    self.assertIn(f"cannot load files by name: {reason}", widening or "")
                    self.assertIsNone(shards.selection_widening(self.root, kind, command, outside))

    def test_selection_widens_on_a_start_or_package_discovery_alone_reads(self) -> None:
        tests = self.root / "tests"
        files = ["tests/test_b.py"]
        outside = Path(self.enterContext(tempfile.TemporaryDirectory()))
        not_under = "that is not a directory under the root"
        for label, command, reason in (
            ("dotted start", ("-s", "tests.unit"), f"has start 'tests.unit' {not_under}"),
            ("outside start", ("-s", str(outside)), f"has start {str(outside)!r} {not_under}"),
        ):
            with self.subTest(case=label):
                self.assertIn(reason, shards.selection_widening(self.root, "shards", command, files) or "")
        (tests / "__init__.py").write_text("value = 1\n", encoding="utf-8")
        with self.subTest(case="selected package"):
            selected = [*files, "tests/__init__.py"]
            self.assertIsNone(shards.selection_widening(self.root, "shards", ("-s", "tests"), selected))
        for label, text, expected in (
            ("latin-1", b"# -*- coding: latin-1 -*-\nvalue = '\xe9'\n", None),
            ("undecodable", b"value = '\xe9'\n", "package tests/__init__.py does not parse"),
        ):
            (tests / "__init__.py").write_bytes(text)
            with self.subTest(case=label):
                widening = shards.selection_widening(self.root, "shards", ("-s", "tests"), files)
                if expected is None:
                    self.assertIsNone(widening)
                else:
                    self.assertIn(expected, widening or "")

    def test_selection_widens_on_a_positional_discovery_argument(self) -> None:
        files = ["tests/test_b.py"]
        for label, command, widens in (
            ("positional start", ("discover", "-s", "tests", "specs"), "specs"),
            ("after the separator", ("discover", "-s", "tests", "--", "specs"), "specs"),
            ("keyword name", ("discover", "-s", "tests", "-k", "name"), None),
            ("verbose flag", ("discover", "-s", "tests", "-v"), None),
        ):
            with self.subTest(case=label):
                widening = shards.selection_widening(self.root, "unittest", command, files)
                if widens is None:
                    self.assertIsNone(widening)
                else:
                    self.assertIn(f"has positional discovery argument {widens!r}", widening or "")

    def test_standalone_shards_require_the_repository_inventory(self) -> None:
        result = subprocess.run(
            [sys.executable, "-I", "-B", str(SCRIPT), "-s", "tests", "-j", "1", "--environment", "{}"],
            cwd=self.root, capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("--repository-files is required", result.stderr)
        self.assertFalse((self.root / "other-ran").exists())

    def test_shard_runner_files_need_a_path(self) -> None:
        status, output, _ = self.run_selection("-s", "tests", "--result-report", str(self.report), "--files")
        self.assertEqual(status, 2, output)
        self.assertIn("--files: expected at least one argument", output)
        self.assertFalse(self.report.exists())

    def test_policy_runs_cannot_select_files(self) -> None:
        for option, run in (
            ("--files", ("{python}", str(SCRIPT), "-s", "tests", "--files", "tests/test_b.py")),
            ("--files", ("{python}", str(SCRIPT), "-s", "tests", "--fi=tests/test_b.py")),
            ("--files", (
                "{python}", "-m", "unittest", "discover", "-s", "tests", "--files", "tests/test_b.py",
            )),
            ("--qg-files", ("{python}", "-m", "pytest", "--qg-files", "tests/test_b.py", "tests")),
            ("--qg-files", ("{python}", "-m", "pytest", "--qg-files=tests/test_b.py", "tests")),
            ("--not-files", ("{python}", str(SCRIPT), "-s", "tests", "--not=tests/test_b.py")),
            ("--qg-not-files", ("{python}", "-m", "pytest", "--qg-not-files=tests/test_b.py", "tests")),
        ):
            with self.subTest(run=run):
                with self.assertRaises(python_tests.UsageError) as caught:
                    python_tests._test_command(self.root, run, self.root / "data")
                self.assertIn(
                    f"{option} 'tests/test_b.py': the adapter supplies the selection", str(caught.exception),
                )


class CoverageRestartTests(unittest.TestCase):
    def test_the_drivers_restarts_never_warn_about_already_imported_files(self) -> None:
        temporary = Path(self.enterContext(tempfile.TemporaryDirectory()))
        root = temporary / "fixture"
        tests = root / "tests"
        tests.mkdir(parents=True)
        inventory = temporary / "repository-files.json"
        inventory.write_text(json.dumps(["tests/test_restart.py"]), encoding="utf-8")
        (tests / "test_restart.py").write_text(
            "import subprocess\n"
            "import unittest\n\n\n"
            "class Restart(unittest.TestCase):\n"
            "    def test_first(self) -> None:\n"
            "        subprocess.run(['true'], check=True)\n\n"
            "    def test_second(self) -> None:\n"
            "        subprocess.run(['true'], check=True)\n\n"
            "    def test_third(self) -> None:\n"
            "        subprocess.run(['true'], check=True)\n",
            encoding="utf-8",
        )
        prefix = python_tests._coverage_prefix(root, temporary / "data")
        environment = runner.explicit_environment()
        result = subprocess.run(
            [
                *prefix, str(SCRIPT), "--_qg-unittest-run", str(temporary / "report.json"),
                "--environment", json.dumps(environment), "discover", "-s", "tests",
            ],
            cwd=root, env=environment, capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Ran 3 tests in", result.stderr)
        self.assertNotIn("already-imported", result.stdout + result.stderr)


class ShardsTests(_ShardFixture):
    maxDiff = None

    def test_unittest_case_in_a_fileless_module_has_no_source(self) -> None:
        module = types.ModuleType("fileless_test_module")
        case = type("FilelessCase", (unittest.TestCase,), {"__module__": module.__name__})
        with mock.patch.dict(sys.modules, {module.__name__: module}):
            self.assertIsNone(shards._case_source(case()))

    def setUp(self) -> None:
        super().setUp()
        self.inventory = self.temporary / "inventory"
        tests = self.root / "tests"
        tests.mkdir(parents=True)
        modules = tomllib.loads(FIXTURE.read_text(encoding="utf-8"))
        for filename, source in modules.items():
            (tests / filename).write_text(source, encoding="utf-8")
        self.script = self.root / "code-quality-gate" / "quality_gate" / SCRIPT.name
        self.script.parent.mkdir(parents=True)
        self.script.symlink_to(SCRIPT)
        self.enterContext(run_state.inventory_scope(GATE, ["tests/test_test_shards.py"]))

    def _covered_run(
        self, name: str, command: list[str], invocations: int,
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, list[int]]]:
        data_dir = self.temporary / name
        prefix = python_tests._coverage_prefix(self.root, data_dir)
        environment = runner.explicit_environment()
        if command[0] == str(self.script):
            command = [
                *command, *self.repository_arguments(),
                "--python-prefix", json.dumps(prefix), "--environment", json.dumps(environment),
            ]
        result = subprocess.run(
            [*prefix, *command], cwd=self.root,
            env=environment, capture_output=True, text=True,
        )
        self.assertEqual(len(coverage_tool._registered_datasets(data_dir)), invocations)
        combined = data_dir / "combined" / ".coverage"
        coverage_tool.combine_coverage(
            data_dir, combined,
            coverage_tool.coverage_config_text(self.root),
        )
        manifest = coverage_tool.import_coverage().CoverageData(str(combined))
        manifest.read()
        lines = {
            Path(path).name: sorted(manifest.lines(path))
            for path in manifest.measured_files() if Path(path).parent == self.root / "tests"
        }
        return result, lines

    def _adapter_counts(self, result: subprocess.CompletedProcess[str]) -> tuple[int | None, int | None]:
        spec = python_tests.parse_spec(
            {
                "run": ["{python}", str(self.script), "-s", "tests"],
                "tests_pattern": r"^Ran (\d+) tests? in",
                "skipped_pattern": r"skipped=(\d+)",
            },
            self.root / "quality-gate.toml", "checks.tests",
        )
        summary = python_tests._tests_summary(
            runner.RunResult(
                argv=tuple(result.args),
                execution=runner.ExecutionOutcome.COMPLETED,
                returncode=result.returncode,
                stdout=result.stdout.encode(),
                stderr=result.stderr.encode(),
            ),
            math.inf,
            spec,
        )
        self.assertIsNone(summary.error)
        self.assertIsNone(summary.failure)
        return summary.ran, summary.skipped

    def test_shards_coverage_and_adapter_counts_equal_serial(self) -> None:
        serial, expected_lines = self._covered_run(
            "serial", ["-m", "unittest", "discover", "-s", "tests"], 1,
        )
        self.assertEqual(serial.returncode, 1, serial.stderr)
        self.assertEqual(set(expected_lines), {"test_broken.py", "test_output.py", "test_parameters.py",
                                               "test_skips.py"})
        for workers in (1, 2, 4):
            with self.subTest(workers=workers):
                result, lines = self._covered_run(
                    f"workers-{workers}", [str(self.script), "-s", "tests", "-j", str(workers)],
                    1 if workers == 1 else workers + 1,
                )
                report = result.stdout + result.stderr
                self.assertEqual(result.returncode, serial.returncode, report)
                self.assertEqual(lines, expected_lines)
                self.assertEqual(self._adapter_counts(result), (9, 2))
                self.assertIn("FAILED (failures=1, errors=1, skipped=2)", report)
                self.assertIn("ERROR: unittest.loader._FailedTest.test_broken", report)
                self.assertIn("ImportError: Failed to import test module: test_broken", report)
                self.assertIn("FAIL: test_output.OutputCase.test_failure", report)
                self.assertIn("AssertionError:", report)
                self.assertNotIn("999", report)

    def test_shards_outcomes_are_equal_per_id(self) -> None:
        self.enterContext(mock.patch.dict(sys.modules))
        self.enterContext(mock.patch.object(sys, "path", sys.path.copy()))
        start = self.root / "tests"
        suite = unittest.TestLoader().discover(str(start))
        ids = []
        start_test = unittest.TextTestResult.startTest

        def record_start(result: unittest.TextTestResult, test: unittest.TestCase) -> None:
            ids.append(test.id())
            start_test(result, test)

        with (
            open(os.devnull, "w", encoding="utf-8") as output,
            shards._quiet(output),
            mock.patch.object(unittest.TextTestResult, "startTest", record_start),
        ):
            serial = unittest.TextTestRunner(stream=io.StringIO()).run(suite)
        self.assertCountEqual(ids, list(EXPECTED))
        self.assertEqual(serial.testsRun, len(EXPECTED))
        self.assertEqual({test.id() for test, _ in serial.failures},
                         {key for key, value in EXPECTED.items() if value == "failure"})
        self.assertEqual({test.id() for test, _ in serial.errors},
                         {key for key, value in EXPECTED.items() if value == "error"})
        self.assertEqual({test.id() for test, _ in serial.skipped},
                         {key for key, value in EXPECTED.items() if value == "skipped"})
        for workers in (1, 2, 4):
            with (
                self.subTest(workers=workers),
                mock.patch.object(shards, "_summary", return_value=1) as summary,
            ):
                argv = ["-s", str(start), "-j", str(workers),
                        "--python-prefix", json.dumps([sys.executable, "-I", "-B"]),
                        *self.repository_arguments()]
                self.assertEqual(shards.main(argv), 1)
                reports, _ = summary.call_args.args
                self.assertEqual(reports[0]["ids"], ids)
                records = [row[:3] for report in reports for row in report["records"]]
                self.assertEqual(sorted(records), [
                    [position, name, EXPECTED[name]] for position, name in enumerate(ids)
                ])

    def test_shards_discovery_difference_names_position_and_ids(self) -> None:
        with self.assertRaisesRegex(ValueError, r"worker 2.*position 2.*'case.b'.*'case.c'"):
            shards._validate_reports(
                ["case.a", "case.b"],
                [{"ids": ["case.a", "case.b"]}, {"ids": ["case.a", "case.c"]}],
            )
        self.assertIn("<end of discovery>", shards._discovery_difference(["case.a"], [], 1))

    def test_shards_main_refuses_a_mismatched_or_incomplete_report(self) -> None:
        expected = unittest.FunctionTestCase(lambda: None).id()
        for actual, diagnostic in ((["wrong.id"], "position 1"), ([expected], "missing")):
            report = {"ids": actual, "records": []}
            with (
                self.subTest(actual=actual),
                mock.patch.object(shards, "_run", return_value=([expected], [report])),
                contextlib.redirect_stderr(io.StringIO()) as error,
                contextlib.redirect_stdout(io.StringIO()) as output,
            ):
                self.assertEqual(shards.main(["-s", "tests", "-j", "2"]), 1)
                self.assertIn(diagnostic, error.getvalue())
                self.assertIn(expected, error.getvalue())
                self.assertEqual(output.getvalue(), "")

    def test_shards_missing_duplicate_and_unexpected_records_name_ids(self) -> None:
        ids = ["case.a", "case.b"]
        records: list[list[object]] = [
            [position, "case.a", "passed", [], 0.0, None, 123, 1.0, 1.0, None, None, 1]
            for position in (0, 0, 2)
        ]
        diagnostic = r"missing position 2.*case.b.*unexpected position 3.*duplicated position 1.*case.a"
        with self.assertRaisesRegex(ValueError, diagnostic):
            shards._validate_reports(ids, [{"ids": ids, "records": records}])

    def test_assertion_source_uses_only_readable_python_under_the_suite_root(self) -> None:
        source = Path(self.enterContext(tempfile.TemporaryDirectory())) / "helper.py"
        source.write_text("def check():\n    assert True\n", encoding="utf-8")
        counter = shards._AssertionCounter(run_state.current_inventory.get())
        self.assertEqual(counter._read_spans(str(source)), ())
        self.assertEqual(counter._read_spans("<memory>"), ())
        inventory = run_state.RepositoryInventory(source.parent, frozenset({"helper.py"}))
        counter = shards._AssertionCounter(inventory)
        self.assertEqual(counter._read_spans(str(source)), (((2, 4), (2, 15)),))
        source.write_text("def broken(:\n", encoding="utf-8")
        self.assertEqual(counter._read_spans(str(source)), ())

    def test_assertion_events_require_an_instruction_in_the_assertion(self) -> None:
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        source = root / "helper.py"
        source.write_text(
            "def check(enabled):\n    if enabled: assert enabled\n"
            "def plain():\n    pass\n", encoding="utf-8",
        )
        module = compile(source.read_text(encoding="utf-8"), str(source), "exec")
        check, plain = [code for code in module.co_consts if isinstance(code, types.CodeType)]
        counter = shards._AssertionCounter(run_state.RepositoryInventory(root, frozenset({"helper.py"})))
        tool = sys.monitoring.DEBUGGER_ID
        counter._tool = tool
        sys.monitoring.use_tool_id(tool, "isolated assertion events")
        self.addCleanup(sys.monitoring.free_tool_id, tool)
        self.addCleanup(sys.monitoring.set_local_events, tool, check, 0)
        events = sys.monitoring.events
        counter._on_entry(plain, 0)
        self.assertEqual(sys.monitoring.get_local_events(tool, plain), 0)
        counter._on_entry(check, 0)
        self.assertEqual(sys.monitoring.get_local_events(tool, check), events.LINE | events.INSTRUCTION)
        self.assertIs(counter._on_line(plain, 4), sys.monitoring.DISABLE)
        self.assertIsNone(counter._on_line(check, 2))
        counter.start()
        self.assertIs(counter._on_instruction(check, 0), sys.monitoring.DISABLE)
        self.assertEqual(counter.stop(), 0)
        counter.start()
        offset = min(counter._offsets_for(check))
        self.assertIsNone(counter._on_instruction(check, offset))
        self.assertEqual(counter.stop(), 1)

    def test_assertion_position_distinguishes_a_condition_from_its_same_line_assert(self) -> None:
        spans = (((2, 16), (2, 28)),)
        for position, expected in (
            (None, False), (dis.Positions(None, None, None, None), False),
            (dis.Positions(2, 2, 7, 14), False), (dis.Positions(2, 2, 23, 28), True),
        ):
            with self.subTest(position=position):
                self.assertEqual(shards._starts_in_assertion(position, spans), expected)

    def test_assertion_measurement_reports_when_both_monitoring_slots_are_occupied(self) -> None:
        counter = shards._AssertionCounter(run_state.current_inventory.get())
        with mock.patch.object(sys.monitoring, "get_tool", return_value="another observer"):
            self.assertIsNone(counter._ensure_tool())
            counter.start()
            self.assertIsNone(counter.stop())

    def test_shards_refuse_terminal_records_without_boundaries(self) -> None:
        ids = ["case.a"]
        record = [0, "case.a", "passed", [["case.a", "passed", ""]], 0.0, None]
        diagnostic = r"position 1 \('case\.a'\): invalid terminal record shape"
        with self.assertRaisesRegex(ValueError, diagnostic):
            shards._validate_reports(ids, [{"ids": ids, "records": [record]}])

    def test_shards_reject_starts_inconsistent_with_terminal_records(self) -> None:
        case = unittest.FunctionTestCase(lambda: None)
        ids = [case.id()]
        report = shards._execute([case], ids)
        for starts, defect in (([], "disagree with measured"), ([0, 0], "unexpected outstanding")):
            with self.subTest(starts=starts):
                with self.assertRaisesRegex(ValueError, f"{defect}.*{re.escape(ids[0])}"):
                    shards.validate_records(
                        report["records"], [],
                        selection=shards.ExpectedOccurrences(ids=ids, expected=range(1), started=starts),
                    )

    def test_ordinary_runner_records_discovery_failure_without_omitting_other_cases(self) -> None:
        failed = shards._failed_test(unittest.loader)("missing", ImportError("missing fixture"))
        regular = unittest.FunctionTestCase(lambda: None)
        tests = [regular, failed]
        ids = [case.id() for case in tests]
        with contextlib.redirect_stdout(io.StringIO()):
            report = shards._execute(tests, ids)
        self.assertEqual([row[:3] for row in report["records"]],
                         [[0, ids[0], "passed"], [1, ids[1], "error"]])

    def test_runner_rejects_the_removed_affected_protocol(self) -> None:
        plan = self.temporary / "discovery.json"
        plan.write_text(json.dumps({"argv": ["-s", "tests", "-j", "2"]}), encoding="utf-8")
        argv = [sys.executable, "-B", str(self.script), "--affected", str(plan)]
        result = subprocess.run(argv, cwd=self.root, text=True, capture_output=True)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("usage:", result.stderr)
        self.assertFalse(plan.with_suffix(".result.jsonl").exists())

    def test_shards_single_block_suite_runs_without_a_worker(self) -> None:
        self.enterContext(mock.patch.dict(sys.modules))
        self.enterContext(mock.patch.object(sys, "path", sys.path.copy()))
        shard_dir = self.temporary / "shards"
        shard_dir.mkdir()
        with (
            mock.patch.object(runner.Scratch, "directory", return_value=contextlib.nullcontext(shard_dir)),
            contextlib.redirect_stdout(io.StringIO()) as output,
        ):
            status = shards.main([
                "-s", str(self.root / "tests"), "-p", "test_parameters.py", "--workers", "4",
                "--environment", "{}", *self.repository_arguments(),
            ])
        self.assertEqual(status, 0, output.getvalue())
        self.assertIn("Ran 4 tests in", output.getvalue())
        self.assertEqual(sorted(path.name for path in shard_dir.glob("worker-*")), [])

    def test_shards_claimed_blocks_keep_modules_and_classes_together(self) -> None:
        self.enterContext(mock.patch.dict(sys.modules))
        self.enterContext(mock.patch.object(sys, "path", sys.path.copy()))
        start = str(self.root / "tests")
        tests = shards._discover(start, "test*.py")
        ids = shards._test_ids(tests)
        modules = [shards._fixture_module(test, name) for test, name in zip(tests, ids, strict=True)]
        classes = [type(test) for test in tests]
        for workers in (2, 4):
            with (
                self.subTest(workers=workers),
                mock.patch.object(shards, "_read_worker", wraps=shards._read_worker) as read_worker,
            ):
                options = shards._options(["-s", start, "-j", str(workers), *self.repository_arguments()])
                shards._parallel(options, tests, ids)
                claimed = [block for call in read_worker.call_args_list for block in call.args[3]]
                self.assertEqual(sorted(pos for block in claimed for pos in block), list(range(len(tests))))
                for group in (modules, classes):
                    for member in set(group):
                        containing = sum(member in {group[pos] for pos in block} for block in claimed)
                        self.assertEqual(containing, 1, member)

    def test_shards_worker_takes_the_next_block_after_finishing(self) -> None:
        modules = {
            "a": """import unittest
from pathlib import Path

def setUpModule():
    Path('module-started').touch(exist_ok=False)

def tearDownModule():
    assert Path('class-finished').exists()
    Path('module-finished').touch(exist_ok=False)

class First(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        assert Path('module-started').exists()
        Path('class-started').touch(exist_ok=False)

    @classmethod
    def tearDownClass(cls):
        Path('class-finished').touch(exist_ok=False)

    def test_one(self): pass
    def test_two(self): pass
    def test_three(self): pass
""",
            "b": """import time
import unittest
from pathlib import Path

class Waiting(unittest.TestCase):
    def test_a_wait(self):
        marker = Path('released')
        while not marker.exists():
            time.sleep(0.05)
        self.assertTrue(marker.exists())

    def test_b_finish(self): pass
""",
            "c": """import unittest
from pathlib import Path

class Releasing(unittest.TestCase):
    def test_release(self):
        self.assertTrue(Path('module-finished').exists())
        Path('released').touch()
""",
        }
        for name, source in modules.items():
            (self.root / "tests" / f"claim_{name}.py").write_text(source, encoding="utf-8")
        result = self._run_fixture("claim_*.py", 2)
        report = result.stdout + result.stderr
        self.assertEqual(result.returncode, 0, report)
        self.assertIn("Ran 6 tests in", report)

    def test_shards_fixture_setup_and_subtest_outcomes(self) -> None:
        class Blocked(unittest.TestCase):
            @classmethod
            def setUpClass(cls) -> Never:
                raise unittest.SkipTest("fixture skip")

            def test_blocked(self) -> None:
                self.fail("fixture setup skipped")

        class Subtests(unittest.TestCase):
            def test_subtests(self) -> None:
                with self.subTest(value=1):
                    self.fail("one")
                with self.subTest(value=2):
                    self.fail("two")

        tests = [Blocked("test_blocked"), Subtests("test_subtests")]
        ids = [test.id() for test in tests]
        report = shards._execute(tests, ids)
        shards._validate_reports(ids, [report])
        with contextlib.redirect_stdout(io.StringIO()) as output:
            status = shards._summary([report], 0)
        self.assertEqual(status, 1)
        self.assertIn("Ran 1 test in 0.000s", output.getvalue())
        self.assertIn("FAILED (failures=2, skipped=1)", output.getvalue())

    def test_shards_store_null_fixture_durations_and_invoked_subtest_evidence(self) -> None:
        class Fixture(unittest.TestCase):
            @classmethod
            def setUpClass(cls) -> Never:
                raise unittest.SkipTest("fixture prevents invocation")

            def test_fixture(self) -> None:
                self.fail("unreachable")

        class Mixed(unittest.TestCase):
            def test_mixed(self) -> None:
                with self.subTest(number=1):
                    pass
                with self.subTest(number=2):
                    self.skipTest("only this subtest")

        cases = [Fixture("test_fixture"), Mixed("test_mixed")]
        ids = [test.id() for test in cases]
        clock = mock.Mock(side_effect=(8.0, 8.375))
        with mock.patch.object(shards.time, "monotonic", clock):
            report = shards._execute(cases, ids)
        shards._validate_reports(ids, [report])
        self.assertEqual(clock.call_count, 2)
        fixture, invoked = report["records"]
        self.assertEqual(fixture[:5], [0, ids[0], "fixture skipped", [], None])
        self.assertEqual(invoked[:3], [1, ids[1], "passed"])
        self.assertEqual(invoked[4], 0.375)
        self.assertEqual(fixture[6:], [os.getpid(), None, None, None, "tests/test_test_shards.py", None])
        self.assertEqual(invoked[6], os.getpid())
        self.assertTrue(0 < invoked[7] <= invoked[8])
        self.assertEqual([(name.removeprefix(ids[1]), outcome) for name, outcome, _ in invoked[3]], [
            (" (number=1)", "passed"), (" (number=2)", "skipped"),
        ])

    def test_result_report_includes_failures_and_fixture_events(self) -> None:
        (self.root / "tests" / "test_report.py").write_text(
            "import unittest\n"
            "class Blocked(unittest.TestCase):\n"
            "    @classmethod\n"
            "    def setUpClass(cls):\n"
            "        raise RuntimeError('fixture error')\n"
            "    def test_blocked(self):\n"
            "        self.fail('must not run')\n"
            "class Cases(unittest.TestCase):\n"
            "    def test_subtests(self):\n"
            "        with self.subTest(value=1):\n"
            "            self.fail('one')\n"
            "        with self.subTest(value=2):\n"
            "            self.fail('two')\n"
            "    @unittest.expectedFailure\n"
            "    def test_unexpected_success(self):\n"
            "        pass\n",
            encoding="utf-8",
        )
        path = self.temporary / "suite report.json"
        for workers in (1, 2):
            with self.subTest(workers=workers):
                result = self._run_fixture("test*.py", workers, "--result-report", str(path))
                self.assertEqual(result.returncode, 1, result.stderr)
                report = json.loads(path.read_text(encoding="utf-8"))
                self.assertEqual({row[1]: row[2] for row in report["records"]}, {
                    **EXPECTED,
                    "test_report.Blocked.test_blocked": "blocked",
                    "test_report.Cases.test_subtests": "failure",
                    "test_report.Cases.test_unexpected_success": "unexpected success",
                })
                self.assertEqual([(name, outcome) for name, outcome, _ in report["fixtures"]], [
                    ("setUpClass (test_report.Blocked)", "error"),
                ])
                self.assertEqual([row[1] for row in report["records"]], report["ids"])
                self.assertIn("failures=3, errors=2, skipped=2, unexpected successes=1", result.stdout)
                path.unlink()

    def _run_local_report_fixture(self, path: Path) -> tuple[int, str, str]:
        self.enterContext(mock.patch.dict(sys.modules))
        self.enterContext(mock.patch.object(sys, "path", sys.path.copy()))
        with (
            contextlib.redirect_stdout(io.StringIO()) as stdout,
            contextlib.redirect_stderr(io.StringIO()) as stderr,
        ):
            status = shards.main([
                "-s", str(self.root / "tests"), "-p", "test_skips.py", "-j", "1",
                "--result-report", str(path), *self.repository_arguments(),
            ])
        assert isinstance(status, int)
        return status, stdout.getvalue(), stderr.getvalue()

    def test_result_report_includes_invoked_skips_on_pass(self) -> None:
        path = self.temporary / "passed.json"
        status, _, error = self._run_local_report_fixture(path)
        self.assertEqual(status, 0, error)
        report = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual([row[2] for row in report["records"]], ["skipped", "skipped"])
        self.assertTrue(all(row[4] >= 0 for row in report["records"]))

    def test_result_report_write_error_names_path(self) -> None:
        path = self.temporary / "missing" / "failed.json"
        status, output, error = self._run_local_report_fixture(path)
        self.assertEqual(status, 1)
        self.assertIn(str(path), error)
        self.assertIn("cannot write", error)
        self.assertIn("OK (skipped=2)", output)

    def test_result_report_discovery_error_names_path(self) -> None:
        path = self.temporary / "failed.json"
        missing = self.root / "missing"
        with (
            contextlib.redirect_stderr(io.StringIO()) as stderr,
            mock.patch.object(sys, "path", list(sys.path)),
        ):
            self.assertEqual(shards.main(["-s", str(missing), "-j", "1", "--result-report", str(path)]), 1)
        self.assertIn(
            f"discovery start {str(missing)!r}: expected an importable test directory", stderr.getvalue(),
        )
        self.assertIn(str(path), stderr.getvalue())
        self.assertFalse(path.exists())

    def test_no_result_report_option_leaves_output_and_status_unchanged(self) -> None:
        path = self.temporary / "failed.json"
        plain = self._run_fixture("test_output.py", 1)
        self.assertEqual(list(self.temporary.rglob("*.json")), [])
        reported = self._run_fixture("test_output.py", 1, "--result-report", str(path))
        self.assertEqual(reported.returncode, plain.returncode)
        self.assertEqual(reported.stderr, plain.stderr)
        self.assertEqual(
            re.sub(r" in \d+\.\d+s", "", reported.stdout),
            re.sub(r" in \d+\.\d+s", "", plain.stdout),
        )

    def test_explicit_workers_are_used(self) -> None:
        self.assertEqual(shards._options(["-s", "tests", "--workers", "8"]).workers, 8)

    def test_standalone_parent_requires_workers(self) -> None:
        result = subprocess.run(
            [sys.executable, "-I", str(self.script), "-s", "tests"],
            cwd=self.root, text=True, capture_output=True,
        )
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("usage:", result.stderr)
        self.assertIn("error: --workers is required", result.stderr)

    def test_shards_success_and_refusals(self) -> None:
        self.enterContext(mock.patch.dict(sys.modules))
        self.enterContext(mock.patch.object(sys, "path", sys.path.copy()))
        argv = [
            "-s", str(self.root / "tests"), "-p", "test_skips.py", "-j", "1",
            *self.repository_arguments(),
        ]
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(shards.main(argv), 0)
        self.assertIn("OK (skipped=2)", output.getvalue())
        with contextlib.redirect_stderr(io.StringIO()) as error:
            self.assertEqual(shards.main(["-s", str(self.root / "missing"), "-j", "1"]), 1)
            with self.assertRaises(SystemExit) as raised:
                shards._options(["-s", "tests", "-j", "0"])
        self.assertEqual(raised.exception.code, 2)
        self.assertIn(
            f"discovery start {str(self.root / 'missing')!r}: expected an importable test directory",
            error.getvalue(),
        )
        self.assertIn("--workers: expected an integer >= 1, got 0", error.getvalue())

    def test_shards_start_from_an_explicit_environment_and_follow_its_changes(self) -> None:
        (self.root / "tests" / "review_environment.py").write_text(
            "import os\n"
            "import unittest\n"
            "from unittest import mock\n\n\n"
            "class EnvironmentCase(unittest.TestCase):\n"
            "    def test_a_restores_every_variable(self):\n"
            "        with mock.patch.dict(os.environ, clear=True):\n"
            "            self.assertNotIn('PATH', os.environ)\n\n"
            "    def test_b_sees_no_undeclared_variable(self):\n"
            "        self.assertNotIn('CALLER_ONLY', os.environ)\n\n"
            "    def test_c_changes_a_variable(self):\n"
            "        os.environ['PATH'] = '/changed'\n"
            "        self.assertIn('PATH', os.environ)\n",
            encoding="utf-8",
        )
        result = subprocess.run(
            [sys.executable, "-I", "-B", str(self.script), "-s", "tests", "-j", "1",
             "-p", "review_environment.py", *self.repository_arguments()],
            cwd=self.root, env={"PATH": os.defpath, "CALLER_ONLY": "1"}, capture_output=True, text=True,
        )
        report = result.stdout + result.stderr
        self.assertIn("Ran 3 tests in", report)
        self.assertIn("FAILED (failures=1)", report)
        self.assertRegex(report, r"os\.environ: changed 'PATH': '.*' -> '/changed'")

    def test_shards_refuse_an_environment_that_is_not_an_object_of_strings(self) -> None:
        for value, reason in (
            ("none", "expected a JSON environment"),
            ('["PATH"]', "expected a JSON object of strings"),
            ('{"PATH": 1}', "expected a JSON object of strings"),
        ):
            with (
                self.subTest(value=value),
                contextlib.redirect_stderr(io.StringIO()) as error,
                self.assertRaises(SystemExit),
            ):
                shards._options(["-s", "tests", "-j", "1", "--environment", value])
            self.assertIn(reason, error.getvalue())

    def test_shards_worker_prefix_rejects_invalid_input(self) -> None:
        for value in ("none", "[]", '["python", 1]'):
            with self.assertRaisesRegex(argparse.ArgumentTypeError, "expected.*got"):
                shards._worker_prefix(value)

    def test_worker_plan_validates_discovery_ids_and_blocks(self) -> None:
        path = self.temporary / "plan.json"
        plan = {"ids": ["case.one", "case.two"], "blocks": [[0], [1]]}
        path.write_text(json.dumps(plan), encoding="utf-8")
        self.assertEqual(shards._read_worker_plan(path), plan)
        bad_plans: tuple[object, ...] = (
            [],
            {"ids": [0], "blocks": [[0]]},
            {"ids": ["case.one"], "blocks": None},
            {"ids": ["case.one"], "blocks": [0]},
            {"ids": ["case.one"], "blocks": [[]]},
            {"ids": ["case.one"], "blocks": [[True]]},
        )
        for bad_plan in bad_plans:
            with self.subTest(plan=bad_plan):
                path.write_text(json.dumps(bad_plan), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "plan.json: expected discovery IDs"):
                    shards._read_worker_plan(path)

    def test_a_worker_runs_its_claimed_blocks_and_writes_its_ids(self) -> None:
        self.enterContext(mock.patch.dict(sys.modules))
        self.enterContext(mock.patch.object(sys, "path", sys.path.copy()))
        suite = self.temporary / "suite"
        suite.mkdir()
        (suite / "test_worker_claimed.py").write_text(
            "import unittest\n\n\n"
            "class WorkerCase(unittest.TestCase):\n"
            "    def test_first(self):\n"
            "        self.assertTrue(True)\n\n"
            "    def test_second(self):\n"
            "        self.assertTrue(True)\n",
            encoding="utf-8",
        )
        ids = [
            "test_worker_claimed.WorkerCase.test_first",
            "test_worker_claimed.WorkerCase.test_second",
        ]
        plan = self.temporary / "plan.json"
        plan.with_name("counter").touch()
        plan.write_text(json.dumps({"ids": ids, "blocks": [[0], [1]]}), encoding="utf-8")
        with (
            io.TextIOWrapper(io.BytesIO(), encoding="utf-8", line_buffering=True) as output,
            contextlib.redirect_stdout(output),
        ):
            self.assertEqual(shards.main(["-s", str(suite), "--worker", str(plan), "0"]), 0)
        self.assertEqual(
            json.loads((self.temporary / "worker-0.json").read_text(encoding="utf-8")),
            ids,
        )
        journal = self.temporary / "worker-0.jsonl"
        self.assertTrue(journal.is_file())
        events = [json.loads(line) for line in journal.read_text(encoding="utf-8").splitlines()]
        self.assertEqual([event[1] for event in events if event[0] == "started"], [0, 1])
        terminal = [event[1] for event in events if event[0] == "terminal"]
        self.assertEqual([record[0] for record in terminal], [0, 1])
        self.assertEqual([record[1] for record in terminal], ids)
        self.assertEqual([record[2] for record in terminal], ["passed", "passed"])

    def test_shards_worker_reports_launch_exit_and_read_failures(self) -> None:
        log = self.temporary / "worker.log"
        path = self.temporary / "worker.json"
        with runner.ProcessSupervisor.supervise(runner.ProcessSupervisor.Mode.INHERITED) as processes:
            with self.assertRaisesRegex(ValueError, "absent-interpreter.*expected to start"):
                shards._spawn_worker(processes, ["absent-interpreter"], log, {})
        log.write_text("worker diagnostic", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, r"worker.json.*expected exit status 0, got 7"):
            shards._read_worker(7, path, ["case.a"], [[0]])
        with self.assertRaisesRegex(ValueError, r"expected a readable JSON report.*worker.json"):
            shards._read_worker(0, path, ["case.a"], [[0]])

    def test_shards_failed_worker_launch_stops_earlier_worker(self) -> None:
        real_start: Callable[..., subprocess.Popen[bytes]] = runner.ProcessSupervisor.start
        started: list[subprocess.Popen[bytes]] = []

        def start(
            self: ProcessSupervisor, argv: list[str], *,
            options: ProcessSupervisor.Options | None = None,
        ) -> subprocess.Popen[bytes]:
            if started:
                raise FileNotFoundError("second interpreter missing")
            child = real_start(self, argv, options=options)
            started.append(child)
            return child

        options = shards._options([
            "-s", "tests", "-j", "2", "--python-prefix", json.dumps(["sh", "-c", "sleep 1"]),
            *self.repository_arguments(),
        ])
        with mock.patch.object(runner.ProcessSupervisor, "start", start):
            with self.assertRaisesRegex(ValueError, "second interpreter missing"):
                shards._parallel(options, [], [], blocks=[[0], [1]])
        self.assertEqual(len(started), 1)
        pid = started[0].pid
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)

    def test_corrupt_worker_journal_preserves_exit_and_names_report(self) -> None:
        log = self.temporary / "worker.log"
        path = self.temporary / "worker.json"
        log.write_text("worker diagnostic", encoding="utf-8")
        journal = path.with_suffix(".jsonl")
        for status, frame in (
            (-15, '["terminal", []]\n'),
            (0, '[]\n'),
            (0, '["started", 0]'),
            (0, '["extra", 0]\n'),
        ):
            with self.subTest(status=status, frame=frame):
                journal.write_text(frame, encoding="utf-8")
                with self.assertRaises(ValueError) as caught:
                    shards._read_worker(status, path, ["case.a"], [[0]])
                self.assertIn("worker.json", str(caught.exception))
                self.assertIn("invalid worker journal", str(caught.exception))
                if status:
                    self.assertIn(f"got {status}", str(caught.exception))

    def _run_fixture(
        self, pattern: str, workers: int | None = None, *report_args: str,
    ) -> subprocess.CompletedProcess[str]:
        argv = [sys.executable, "-I", "-B", "-X", "faulthandler"]
        environment = runner.explicit_environment()
        if workers is None:
            argv.extend(["-m", "unittest", "discover"])
        else:
            argv.extend([
                str(self.script), "-j", str(workers), "--environment", json.dumps(environment),
                *self.repository_arguments(),
            ])
        return subprocess.run(
            [*argv, "-s", "tests", "-p", pattern, *report_args],
            cwd=self.root, env=environment, text=True, capture_output=True,
        )

    def test_shards_inherit_serial_warning_filters(self) -> None:
        self._assert_serial_success("review_warn.py", "Ran 1 test in")

    def test_shards_keep_all_instances_with_the_same_id(self) -> None:
        self._assert_serial_success("review_duplicate.py", "Ran 3 tests in")

    def _assert_serial_success(self, pattern: str, summary: str) -> None:
        for workers in (None, 1, 2):
            with self.subTest(workers=workers):
                result = self._run_fixture(pattern, workers)
                report = result.stdout + result.stderr
                self.assertEqual(result.returncode, 0, report)
                self.assertIn(summary, report)
                self.assertIn("OK", report)

    def test_shards_refuse_suites_with_custom_execution(self) -> None:
        suites = (("review_custom_run", "ResourceSuite"), ("review_custom_call", "CallableSuite"))
        for filename, name in suites:
            pattern = f"{filename}.py"
            serial = self._run_fixture(pattern)
            self.assertEqual(serial.returncode, 0, serial.stderr)
            for workers in (1, 2):
                with self.subTest(filename=filename, workers=workers):
                    result = self._run_fixture(pattern, workers)
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertIn(f"suite {name} in module {filename}", result.stderr)
                    self.assertIn("expected standard unittest suite execution", result.stderr)
                    self.assertNotIn("Ran ", result.stdout)

    def test_shards_import_errors_do_not_merge_unrelated_shares(self) -> None:
        pattern = "review_group_*.py"
        serial, lines = self._covered_run("group-serial", ["-m", "unittest", "discover",
                                                         "-s", "tests", "-p", pattern], 1)
        parallel, parallel_lines = self._covered_run(
            "group-parallel", [str(self.script), "-s", "tests", "-p", pattern, "-j", "4"], 5,
        )
        self.assertEqual(lines, parallel_lines)
        for result in (serial, parallel):
            self.assertEqual(result.returncode, 1, result.stderr)
            report = result.stdout + result.stderr
            self.assertIn("Ran 4 tests in", report)
            self.assertIn("FAILED (errors=2)", report)

    def _run_worker_fixture(self, module: str) -> subprocess.CompletedProcess[str]:
        tests = self.root / "tests"
        (tests / "test_parameters.py").rename(tests / f"{module}_companion.py")
        return self._run_fixture(f"{module}*.py", 2)

    def test_shards_crashes_report_outstanding_tests_and_tail(self) -> None:
        serial = self._run_fixture("review_crash.py")
        inline = self._run_fixture("review_crash.py", 1)
        self.assertLess(serial.returncode, 0, serial.stderr)
        self.assertEqual(inline.returncode, serial.returncode, inline.stderr)
        for result in (serial, inline):
            self.assertIn("Fatal Python error: Segmentation fault", result.stderr)
            self.assertIn("in test_b_crash", result.stderr)
        parallel = self._run_worker_fixture("review_crash")
        self.assertEqual(parallel.returncode, serial.returncode, parallel.stderr)
        self.assertIn(f"expected exit status 0, got {serial.returncode}", parallel.stderr)
        self.assertIn("position 2 ('review_crash.CrashCase.test_b_crash')", parallel.stderr)
        self.assertIn("position 3 ('review_crash.CrashCase.test_c_pending')", parallel.stderr)
        self.assertNotIn("test_a_completed", parallel.stderr)
        self.assertIn("fixture stdout 59", parallel.stderr)
        self.assertIn("fixture stderr before crash", parallel.stderr)
        self.assertIn("fixture Python stdout before crash", parallel.stderr)
        self.assertNotIn("fixture stdout 00", parallel.stderr)
        self.assertIn("Fatal Python error: Segmentation fault", parallel.stderr)

    def test_memory_failures_name_the_bound_and_running_test(self) -> None:
        def memory_failure() -> None:
            raise MemoryError("memory")

        def ordinary_failure() -> None:
            raise AssertionError("ordinary")

        cases = [unittest.FunctionTestCase(memory_failure), unittest.FunctionTestCase(ordinary_failure)]
        ids = [case.id() for case in cases]
        stream = io.StringIO()
        with mock.patch.object(
            resource, "getrlimit", return_value=(32 << 20, resource.RLIM_INFINITY),
        ):
            result = shards._ShardRunner(stream, ids, None).run(shards._ShardSuite(cases, [0, 1]))
            log = self.temporary / "worker.log"
            log.write_text("", encoding="utf-8")
            path = self.temporary / "worker.json"
            path.with_suffix(".jsonl").write_text('["started", 1]\n', encoding="utf-8")
            with self.assertRaises(ValueError) as caught:
                shards._read_worker(-15, path, ["case.a", "case.b"], [[0, 1]])
        self.assertFalse(result.wasSuccessful())
        memory_record, ordinary_record = sorted(result.records, key=lambda record: record[0])
        self.assertEqual(memory_record[1], ids[0])
        memory_detail = memory_record[3][0][2]
        ordinary_detail = ordinary_record[3][0][2]
        self.assertTrue(
            memory_detail.startswith(
                f"process memory bound 32 MiB exceeded while running {ids[0]}\n"
            ),
            memory_detail,
        )
        self.assertNotIn("process memory bound", ordinary_detail)
        self.assertIn("running test: position 2 ('case.b')", str(caught.exception))
        self.assertIn("process memory bound 32 MiB", str(caught.exception))
        try:
            raise AssertionError("direct")
        except AssertionError as error:
            traceback = error.__traceback__
            self.assertIsNotNone(traceback)
            assert traceback is not None
            err = (AssertionError, error, traceback)
        blank = shards._ShardResult(
            io.StringIO(), descriptions=True, verbosity=0, ids=None, observe=None,
        )
        direct = blank._exc_info_to_string(err, cases[1])
        self.assertIn("AssertionError: direct", direct)
        self.assertNotIn("process memory bound", direct)

    def test_shards_missing_worker_record_includes_log(self) -> None:
        result = self._run_worker_fixture("review_missing")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("missing position 1 ('review_missing.MissingCase.test_unreported')", result.stderr)
        self.assertIn("fixture returned without reporting a test", result.stderr)

    def test_shards_empty_discovery_matches_serial(self) -> None:
        self.enterContext(mock.patch.object(sys, "path", sys.path.copy()))
        argv = [
            "-s", str(self.root / "tests"), "-p", "no_matches_*.py", "-j", "1",
            *self.repository_arguments(),
        ]
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(shards.main(argv), 5)
        self.assertTrue(output.getvalue().rstrip().endswith("NO TESTS RAN"))
        for workers in (None, 1, 4):
            with self.subTest(workers=workers):
                result = self._run_fixture("no_matches_*.py", workers)
                report = result.stdout + result.stderr
                self.assertEqual(result.returncode, 5, report)
                self.assertIn("Ran 0 tests in", report)
                self.assertTrue(report.rstrip().endswith("NO TESTS RAN"), report)


class UnittestShardEntryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(mock.patch.object(sys, "path", list(sys.path)))
        self.enterContext(mock.patch.dict(sys.modules))
        self.enterContext(contextlib.chdir(self.root))
        self.request = write_probe_suite(self.root)
        self.enterContext(run_state.inventory_scope(self.root, ["tests/test_probe.py"]))

    def test_probe_main_writes_the_unittest_collection_report(self) -> None:
        report = self.root / "report.json"
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            shards._probe_main([
                "--environment", "{}", "unittest", str(self.request), str(report), "discover", "-s", "tests",
            ])
        tests = json.loads(report.read_text(encoding="utf-8"))["tests"]
        self.assertEqual(tests, {
            "test_probe.PassingTest.test_other": "tests/test_probe.py",
            "test_probe.PassingTest.test_passes": "tests/test_probe.py",
        })

    def test_run_unittest_selection_records_only_the_selected_test(self) -> None:
        report = self.root / "shard.json"
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            status = shards._run_unittest_selection(
                report, ["discover", "-s", "tests"], only="test_probe.PassingTest.test_passes",
            )
        self.assertEqual(status, 0)
        recorded = json.loads(report.read_text(encoding="utf-8"))["records"]
        self.assertEqual([record[1] for record in recorded], ["test_probe.PassingTest.test_passes"])
        self.assertEqual([record[2] for record in recorded], ["passed"])

    def test_run_unittest_selection_runs_the_tests_of_the_selected_files(self) -> None:
        report = self.root / "shard.json"
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            status = shards._run_unittest_selection(
                report, ["discover", "-s", "tests"], files=["tests/test_probe.py"],
            )
        self.assertEqual(status, 0)
        recorded = json.loads(report.read_text(encoding="utf-8"))["records"]
        self.assertEqual(sorted(record[1] for record in recorded), [
            "test_probe.PassingTest.test_other",
            "test_probe.PassingTest.test_passes",
        ])


def _leak_case(change: Callable[[], None]) -> unittest.FunctionTestCase:
    def run() -> None:
        change()

    return unittest.FunctionTestCase(run)


def _leak_record(change: Callable[[], None]) -> tuple[str, str]:
    case = _leak_case(change)
    report = shards._execute([case], [case.id()])
    record = report["records"][0]
    assert isinstance(record, list) and len(record) >= 4
    events = record[3]
    assert isinstance(events, list) and events
    entry = events[-1]
    assert isinstance(entry, tuple) and len(entry) == 3
    outcome, message = record[2], entry[2]
    assert isinstance(outcome, str) and isinstance(message, str)
    return outcome, message


class InterpreterLeakTests(unittest.TestCase):
    def setUp(self) -> None:
        self.enterContext(run_state.inventory_scope(GATE, ["tests/test_test_shards.py"]))

    def assert_list_leak(self, change: Callable[[], None], expected: str) -> None:
        outcome, message = _leak_record(change)
        self.assertEqual(outcome, "leak")
        self.assertIn(expected, message)

    def test_a_case_that_changes_interpreter_state_is_recorded_as_a_leak(self) -> None:
        with mock.patch.object(sys, "path", list(sys.path)):
            self.assert_list_leak(
                lambda: sys.path.append("/leaked-path"), "sys.path: added ['/leaked-path']",
            )

    def test_a_failing_case_that_also_leaks_keeps_its_failure_outcome(self) -> None:
        def change() -> None:
            sys.path.append("/leaked-path")
            raise AssertionError("broken")

        with mock.patch.object(sys, "path", list(sys.path)):
            outcome, message = _leak_record(change)
        self.assertEqual(outcome, "failure")
        self.assertIn("sys.path: added ['/leaked-path']", message)

    def test_the_shard_summary_prints_a_leak_on_its_own_lines(self) -> None:
        case = _leak_case(lambda: sys.path.append("/leaked-path"))
        with mock.patch.object(sys, "path", list(sys.path)):
            report = shards._execute([case], [case.id()])
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(shards._summary([report], 0), 1)
        self.assertIn("sys.path: added ['/leaked-path']\n" + "-" * 70 + "\n", output.getvalue())
        self.assertIn("FAILED (failures=1)", output.getvalue())

    def test_list_changes_name_added_removed_and_replaced_entries(self) -> None:
        cases = (
            (
                ["one"],
                lambda: sys.argv.append("two"),
                "sys.argv: added ['two']",
            ),
            (
                ["one", "two"],
                lambda: sys.argv.remove("two"),
                "sys.argv: removed ['two']",
            ),
            (
                ["before"],
                lambda: sys.argv.__setitem__(0, "after"),
                "sys.argv: replaced ['before'] with ['after']",
            ),
        )
        for initial, change, expected in cases:
            with (
                self.subTest(initial=initial),
                mock.patch.object(sys, "argv", initial),
                mock.patch.object(sys, "path", list(sys.path)),
            ):
                self.assert_list_leak(change, expected)

    def test_environment_changes_name_added_removed_and_changed_entries(self) -> None:
        initial = {"CHANGE_KEY": "before", "REMOVE_KEY": "old", "SAME_KEY": "same"}
        replacement = {"ADD_KEY": "new", "CHANGE_KEY": "after", "SAME_KEY": "same"}

        def change() -> None:
            for key in initial:
                shards._ENVIRONMENT._audit("os.unsetenv", (os.fsencode(key),))
            for key, value in replacement.items():
                shards._ENVIRONMENT._audit("os.putenv", (os.fsencode(key), os.fsencode(value)))

        shards._ENVIRONMENT.begin(initial)
        outcome, message = _leak_record(change)
        self.assertEqual(outcome, "leak")
        self.assertIn("os.environ: ", message)
        self.assertIn("added 'ADD_KEY': 'new'", message)
        self.assertIn("changed 'CHANGE_KEY': 'before' -> 'after'", message)
        self.assertIn("removed 'REMOVE_KEY': 'old'", message)
        self.assertNotIn("SAME_KEY", message)

    def test_interpreter_changes_names_every_changed_variable(self) -> None:
        def change() -> None:
            sys.argv.append("arg")
            sys.path.append("/path")
            shards._ENVIRONMENT._audit("os.putenv", (b"ENV_KEY", b"value"))

        shards._ENVIRONMENT.begin({})
        with (
            mock.patch.object(sys, "argv", []),
            mock.patch.object(sys, "path", list(sys.path)),
        ):
            outcome, message = _leak_record(change)
        self.assertEqual(outcome, "leak")
        self.assertIn("sys.argv: added ['arg']", message)
        self.assertIn("sys.path: added ['/path']", message)
        self.assertIn("os.environ: added 'ENV_KEY': 'value'", message)

    def test_the_shared_result_fails_and_prints_a_leak_failure(self) -> None:
        case = _leak_case(lambda: sys.path.append("/leaked-path"))
        stream = io.StringIO()
        with (
            mock.patch.object(sys, "path", list(sys.path)),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            result = shards._ShardRunner(stream, [case.id()], None).run(
                shards._ShardSuite([case], [0])
            )
        self.assertIsInstance(result, shards._ShardResult)
        assert isinstance(result, shards._ShardResult)
        self.assertFalse(result.wasSuccessful())
        result.printErrors()
        printed = stream.getvalue()
        self.assertIn("FAIL: unittest.case.FunctionTestCase", printed)
        self.assertIn("sys.path: added ['/leaked-path']", printed)


class ShardHelperContractTests(unittest.TestCase):
    def test_discovery_scope_package_hook_finds_load_tests_or_parse_failure(self) -> None:
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        package = root / "tests" / "pkg"
        package.mkdir(parents=True)
        (package / "test_one.py").write_text("import unittest\n", encoding="utf-8")
        (package / "__init__.py").write_text("def load_tests(*_):\n    pass\n", encoding="utf-8")
        scope = shards._scope(root, "tests", None, "test*.py")
        files = ["tests/pkg/test_one.py"]
        self.assertEqual(
            scope.package_hook(files), "package tests/pkg/__init__.py defines load_tests",
        )
        (package / "__init__.py").write_text("def broken(:\n", encoding="utf-8")
        self.assertIn("package tests/pkg/__init__.py does not parse", scope.package_hook(files) or "")
        (package / "__init__.py").unlink()
        self.assertIsNone(scope.package_hook(files))

    def test_record_problem_detail_formats_missing_unexpected_and_duplicated(self) -> None:
        ids = ["case.a", "case.b"]
        records: list[list[object]] = [[position] for position in (0, 0, 1)]
        self.assertEqual(
            shards._record_problem_detail(ids, [0, 1], records),
            "duplicated position 1 ('case.a')",
        )
        records = [[position] for position in (0, 0, 2)]
        self.assertEqual(
            shards._record_problem_detail(ids, [0, 1], records),
            "missing position 2 ('case.b'); unexpected position 3 ('<outside discovery>'); "
            "duplicated position 1 ('case.a')",
        )
        self.assertEqual(shards._record_problem_detail(ids, [0, 1], [[0], [1]]), "")

    def test_unittest_source_names_the_defining_file_and_rejects_unlocatable_case(self) -> None:
        case = unittest.FunctionTestCase(lambda: None)
        with run_state.inventory_scope(GATE, ["tests/test_test_shards.py"]):
            self.assertEqual(shards._unittest_source(case), "tests/test_test_shards.py")
        module = types.ModuleType("fileless_source_test")
        fileless = type("FilelessSourceCase", (unittest.TestCase,), {"__module__": module.__name__})()
        with mock.patch.dict(sys.modules, {module.__name__: module}):
            with self.assertRaisesRegex(ValueError, "no defining source file"):
                shards._unittest_source(fileless)

    def test_discovery_start_reads_start_and_refuses_other_commands(self) -> None:
        self.assertEqual(
            shards.discovery_start("shards", ["-s", "tests", "-p", "verify*.py"]), ("tests", "verify*.py"),
        )
        self.assertEqual(
            shards.discovery_start("unittest", ["discover", "-s", "tests", "-t", "."]), ("tests", "test*.py"),
        )
        self.assertEqual(shards.discovery_start("shards", ["-p", "test*.py"]), (".", "test*.py"))
        self.assertEqual(shards.discovery_start("unittest", ["discover", "tests"]), ("tests", "test*.py"))
        self.assertIsNone(shards.discovery_start("unittest", ["tests.test_b"]))
        self.assertIsNone(shards.discovery_start("shards", ["-s"]))

    def test_run_claimed_blocks_runs_only_unclaimed_blocks_and_records_their_owner(self) -> None:
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        counter = directory / "counter"
        counter.write_bytes(shards._CLAIM.pack(3))
        blocks = [[0], [1], [2]]
        plan = {"ids": ["case.a", "case.b", "case.c"], "blocks": blocks}
        journal = io.StringIO()
        with mock.patch.object(shards, "_run_cases", return_value=None) as run_cases:
            shards._run_claimed_blocks([], plan, counter, 7, journal)
        self.assertEqual([call.args[2] for call in run_cases.call_args_list], [[1], [2]])
        self.assertEqual(shards._claimed_blocks(counter, 7, blocks), [[1], [2]])
        self.assertEqual(shards._claimed_blocks(counter, 3, blocks), [[0]])

    def test_a_split_run_keeps_the_signal_that_ended_its_worker(self) -> None:
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        options = shards._options([
            "-s", "tests", "-j", "1", "--environment", "{}", "--repository-files", str(root / "files.json"),
        ])
        for status, number in ((-9, 9), (7, None)):
            def spawn(*arguments: object, status: int = status) -> types.SimpleNamespace:
                Path(str(arguments[2])).touch()
                return types.SimpleNamespace(wait=lambda: status)

            with (
                self.subTest(status=status),
                mock.patch.object(shards, "_spawn_worker", side_effect=spawn),
                self.assertRaisesRegex(Exception, f"expected exit status 0, got {status}") as caught,
            ):
                shards._parallel(options, [], ["case.a"], blocks=[[0]])
            self.assertEqual(vars(caught.exception).get("number"), number)

    def test_a_worker_of_a_split_suite_journals_each_test_it_runs(self) -> None:
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        counter = directory / "counter"
        counter.touch()
        root = directory / "results.journal"
        seen: list[list[list[object]]] = []

        def frames() -> list[list[object]]:
            return [
                json.loads(line)[:2] for path in root.glob("*.jsonl")
                for line in path.read_text(encoding="utf-8").splitlines()
            ]

        case = unittest.FunctionTestCase(lambda: seen.append(frames()))
        plan = {"ids": ["case.a"], "blocks": [[0]], "journal": str(root)}
        with run_state.inventory_scope(directory, []):
            shards._run_claimed_blocks([case], plan, counter, 3, io.StringIO())
        self.assertEqual(seen, [[["started", "case.a"]]])
        self.assertEqual(frames(), [["started", "case.a"], ["ended", "case.a"]])

    def test_parallel_blocks_returns_none_for_serial_or_single_block(self) -> None:
        tests: list[unittest.TestCase] = []
        ids: list[str] = []
        with mock.patch.object(shards, "_ordered_blocks", return_value=[[0], [1]]) as ordered:
            self.assertEqual(shards._parallel_blocks(tests, ids, 2), [[0], [1]])
            ordered.assert_called_once_with(tests, ids)
        with mock.patch.object(shards, "_ordered_blocks", return_value=[[0]]):
            self.assertIsNone(shards._parallel_blocks(tests, ids, 4))
        with mock.patch.object(shards, "_ordered_blocks") as ordered:
            self.assertIsNone(shards._parallel_blocks(tests, ids, 1))
            ordered.assert_not_called()

    def test_read_worker_rejects_a_report_that_is_not_discovery_ids(self) -> None:
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        path = directory / "worker.json"
        path.with_suffix(".log").write_text("worker diagnostic\n", encoding="utf-8")
        path.write_text(json.dumps({"ids": []}), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "expected a discovery ID list of strings"):
            shards._read_worker(0, path, ["case.a"], [[0]])
