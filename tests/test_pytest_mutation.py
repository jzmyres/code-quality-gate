"""Pytest mutation evidence and binding contracts kept after the check removal."""
from __future__ import annotations

import sys
import tempfile
import unittest
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest import mock

from quality_gate import pytest_mutation_run, python_lang

__all__ = ()


IMPORT = "from pkg.app import flag\n"


class ExactFunctionBindingTests(unittest.TestCase):
    test_path = "tests/test_binding.py"

    def test_path_with_a_selector_separator_cannot_prove_a_function_family(self) -> None:
        source = IMPORT + "def test_direct():\n    assert flag()\n"
        relative = "tests/test_report::diagnostic.py"
        self.assertEqual(python_lang._exact_test_functions(relative, source), {})
        functions = python_lang._exact_test_functions(self.test_path, source)
        self.assertEqual(functions, {"test_direct": {"pkg.app.flag"}})
        files = (self.test_path,)
        wanted = {"pkg.app.flag"}
        self.assertEqual(python_lang._exact_test_cohort(files, {self.test_path: functions}, wanted), ())
        functions["test_other"] = set()
        self.assertEqual(
            python_lang._exact_test_cohort(files, {self.test_path: functions}, wanted),
            (f"{self.test_path}::test_direct",),
        )

    def test_unproved_bindings_keep_the_whole_file(self) -> None:
        before = IMPORT + "from pkg import app\n"
        after = "\ndef test_indirect():\n    assert getattr(app, 'flag')()\n"
        fixtures = (
            "def test_direct(flag=lambda: True):\n    assert flag()\n",
            "def test_direct():\n    flag = lambda: True\n    assert flag()\n",
            "def test_direct():\n    def helper():\n        return flag()\n    assert helper()\n",
            "def test_direct():\n    assert flag is not None\n",
            "def test_direct():\n    assert flag()\ntest_direct = lambda: True\n",
            "def test_direct():\n    assert flag()\ndel test_direct\n",
            "def test_direct():\n    assert flag()\ndef test_direct():\n    assert True\n",
            "@custom_decorator\ndef test_direct():\n    assert flag()\n",
            "def test_direct():\n    assert flag()\nfrom other import *\n",
            "def test_direct():\n    assert flag()\ngetattr(test_direct, '__globals__')\n",
            "def test_direct():\n    global flag\n    assert flag()\n",
            "def test_direct():\n    assert flag()\napp.flag = lambda: True\n",
        )
        for candidate in fixtures:
            with self.subTest(candidate=candidate):
                functions = python_lang._exact_test_functions(self.test_path, before + candidate + after)
                selected = python_lang._exact_test_cohort(
                    (self.test_path,), {self.test_path: functions}, {"pkg.app.flag"},
                )
                self.assertEqual(selected, ())



@dataclass(frozen=True, kw_only=True)
class _HookStatus:
    failed: bool = False
    skipped: bool = False



_DEFAULT_HOOK_STATUS = _HookStatus()


class HookEvidenceTests(unittest.TestCase):
    def test_function_selectors_require_canonical_copied_paths_and_a_function_name(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            copy = root / "copy"
            copy.mkdir()
            (copy / "linked.py").symlink_to(root / "outside.py")
            select = pytest_mutation_run._selected_tests
            path = "tests/test_unique.py"
            chosen = [f"{path}::test_named", f"{path}::test_other"]
            self.assertEqual(select(copy, chosen), ({copy / path}, dict.fromkeys(chosen, copy / path)))
            for invalid in (
                [f"{path}::"], [f"{path}::Class::test_named"], [f"{path}::test_named[x]"],
                [f"./{path}::test_named"], ["README.md::test_named"], ["linked.py::test_named"],
                ["../outside.py::test_named"], ["::test_named"], [f"{copy / path}::test_named"],
                [path, chosen[0]], [chosen[0], chosen[0]],
            ):
                with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                    select(copy, invalid)

    def test_collected_function_family_uses_copied_path_and_top_level_metadata(self) -> None:
        path = Path("/copied/tests/test_unique.py")
        first, second = "tests/test_unique.py::test_a", "tests/test_unique.py::test_b"
        module = SimpleNamespace(obj=SimpleNamespace(__file__=str(path)))
        evidence = pytest_mutation_run._Evidence(
            {path}, object, AssertionError, expected_functions={first: path, second: path},
            test_function=SimpleNamespace,
        )

        def item(family: str, label: str, nodeid: str, **updates: object) -> SimpleNamespace:
            metadata = {"path": path, "parent": module, "name": label, "nodeid": nodeid,
                        "originalname": family, "getparent": lambda _: module}
            return SimpleNamespace(**(metadata | updates))

        first_item = item("test_a", "test_a[a::id]", f"{first}[a::id]")
        second_item = item("test_b", "test_b[b[id]]", f"{second}[b[id]]")
        evidence.pytest_collection_finish(SimpleNamespace(items=[first_item, second_item]))
        self.assertEqual(evidence.errors, set())
        self.assertEqual(evidence.collected, [first_item.nodeid, second_item.nodeid])
        evidence.pytest_deselected([second_item])
        self.assertEqual(
            evidence.errors.pop(), "pytest deselected an instance of a selected copied function family",
        )
        errors = "pytest did not collect exactly the selected copied function families"
        for items in (
            [first_item],
            [first_item, item("test_b", "test_b", second, parent=object())],
            [first_item, item("test_b", "test_b", second, parent=None, getparent=lambda _: None)],
            [first_item, item("test_b", "test_b", "tests/other.py::test_b")],
            [first_item, item("test_b", "test_b", second, path=Path("/outside/test_unique.py"))],
            [first_item, item("test_b", "test_b_suffix", second + "_suffix")],
        ):
            with self.subTest(items=items):
                evidence.pytest_collection_finish(SimpleNamespace(items=items))
                self.assertIn(errors, evidence.errors)
                evidence.errors.clear()

    def report(
        self,
        evidence: pytest_mutation_run._Evidence,
        item: pytest_mutation_run._TestItem,
        when: str,
        exception: BaseException | None,
        *,
        status: _HookStatus = _DEFAULT_HOOK_STATUS,
    ) -> None:
        failed = status.failed
        skipped = status.skipped
        hook = evidence.pytest_runtest_makereport(
            item, SimpleNamespace(excinfo=SimpleNamespace(value=exception)),
        )
        next(hook)
        report = SimpleNamespace(when=when, failed=failed, skipped=skipped)
        with self.assertRaises(StopIteration):
            hook.send(SimpleNamespace(get_result=lambda: report))

    def test_record_item_checks_the_loaded_module_origin(self) -> None:
        test_file = Path("/copied/test_file.py")
        module = ModuleType("test_file")
        module.__file__ = str(test_file)
        item = SimpleNamespace(
            path=test_file, nodeid="test_file.py::test_one",
            getparent=mock.Mock(return_value=SimpleNamespace(obj=module)),
        )
        evidence = pytest_mutation_run._Evidence({test_file}, object, AssertionError)
        evidence._record_item(item)
        self.assertEqual(evidence.collected, [item.nodeid])
        self.assertEqual(evidence.errors, set())

        module.__file__ = "/other/test_file.py"
        item.nodeid = "test_file.py::test_two"
        evidence._record_item(item)
        self.assertEqual(evidence.collected, ["test_file.py::test_one", item.nodeid])
        self.assertEqual(evidence.errors, {
            f"pytest loaded a test module outside its copied file: {item.nodeid}",
        })

    def test_only_assertions_and_explicit_failures_in_the_call_phase_kill(self) -> None:
        evidence = pytest_mutation_run._Evidence(set(), object, LookupError)
        cases = (
            ("call", AssertionError(), True),
            ("call", LookupError(), True),
            ("call", RuntimeError(), False),
            ("call", None, False),
            ("setup", AssertionError(), False),
            ("teardown", LookupError(), False),
        )
        for phase, exception, expected in cases:
            with self.subTest(phase=phase, exception=exception):
                report = SimpleNamespace(when=phase)
                excinfo = None if exception is None else SimpleNamespace(value=exception)
                call = SimpleNamespace(excinfo=excinfo)
                self.assertIs(evidence._is_assertion(report, call), expected)

    def test_hooks_distinguish_assertions_skips_and_fixture_errors(self) -> None:
        test_file = Path("/copied/test_file.py")
        item = SimpleNamespace(
            path=test_file, nodeid="test_file.py::test_one", getparent=lambda _: None,
        )
        evidence = pytest_mutation_run._Evidence({test_file}, object, RuntimeError)
        evidence.pytest_collection_finish(SimpleNamespace(items=[item]))
        self.report(evidence, item, "call", AssertionError(), status=_HookStatus(failed=True))
        self.report(evidence, item, "call", None, status=_HookStatus(skipped=True))
        self.report(evidence, item, "teardown", AssertionError(), status=_HookStatus(failed=True))
        evidence.pytest_collectreport(SimpleNamespace(failed=True, nodeid="another.py"))
        self.assertEqual(evidence.collected, [item.nodeid])
        self.assertEqual(evidence.executed, [item.nodeid])
        self.assertEqual(evidence.assertions, [item.nodeid])
        self.assertEqual(evidence.errors, {
            f"pytest teardown error in {item.nodeid}", "pytest collection error in another.py",
        })

    def test_hooks_require_collection_from_the_selected_copied_paths(self) -> None:
        test_file = Path("/copied/test_file.py")
        item = SimpleNamespace(
            path=test_file, nodeid="test_file.py::test_one",
            getparent=lambda _: SimpleNamespace(obj=SimpleNamespace(__file__="/other/test_file.py")),
        )
        evidence = pytest_mutation_run._Evidence({test_file}, object, AssertionError)
        evidence.pytest_collection_finish(SimpleNamespace(items=[]))
        evidence.pytest_collection_finish(SimpleNamespace(items=[item]))
        evidence.expected_files = {Path("/copied/test_another.py")}
        evidence.pytest_collection_finish(SimpleNamespace(items=[item]))
        self.assertEqual(evidence.errors, {
            "pytest collected zero selected tests",
            "pytest did not collect tests from exactly the selected copied files",
            f"pytest loaded a test module outside its copied file: {item.nodeid}",
        })

    def test_runner_uses_copy_and_writes_provenance(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary).resolve()
            original = directory / "original"
            copy = directory / "copy"
            interpreter = str(directory / "interpreter")
            target = copy / "pkg.py"
            module = ModuleType("pkg")
            module.__file__ = str(target)
            leaked = ModuleType("leaked")
            leaked.__file__ = str(original / "pkg.py")
            report = directory / "report.json"
            pytest = SimpleNamespace(
                Module=object, fail=SimpleNamespace(Exception=AssertionError),
                hookimpl=mock.Mock(return_value=lambda hook: hook),
                main=mock.Mock(return_value=0),
            )
            modules = {"pytest": pytest, "pkg": module, "leaked": leaked, "empty": None}
            with (
                mock.patch.object(pytest_mutation_run.Path, "cwd", return_value=copy),
                mock.patch.object(sys, "path", [str(original), interpreter]),
                mock.patch.dict(sys.modules, modules),
            ):
                code = pytest_mutation_run._main(
                    [str(original), str(report), "pkg.py", '["."]', "test_file.py"],
                )
                self.assertEqual(sys.path, [str(copy), interpreter])
            self.assertEqual(code, 0)
            self.assertEqual(pytest.main.call_args.args[0], [f"--rootdir={copy}", "--", "./test_file.py"])
            self.assertIn("pytest imported from the source checkout", report.read_text(encoding="utf-8"))
            missing = pytest_mutation_run._Evidence(set(), object, AssertionError)
            missing.write(report, original, target)
            self.assertIn("pytest did not import the measured module from the copy", missing.errors.pop())

    def test_import_root_cannot_escape_its_copy(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary).resolve()
            copy = directory / "copy"
            copy.mkdir()
            original = directory / "original"
            original.mkdir()
            (copy / "src").symlink_to(original, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "import root escapes its copy"):
                pytest_mutation_run._import_path(copy, original, ["src"])



