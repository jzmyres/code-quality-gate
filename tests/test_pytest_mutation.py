"""Exercise the opt-in mutation runner with real pytest test functions."""
from __future__ import annotations

from dataclasses import dataclass
import json
import sys
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import TYPE_CHECKING, Unpack
from unittest import mock

from support import report_value
from support import DrivenClock, RunOptions, output, report_text, report_strings, shape_function
from support_mutation import MutationCase, mutation_config
from support_pytest import create_pytest_venv

from quality_gate import languages, pytest_mutation_run, python_lang, mutation as engine
from quality_gate.policy import GateError
from quality_gate.runner import RunResult

from quality_gate.languages import Mutation

if TYPE_CHECKING:
    from quality_gate.languages import CohortResult

__all__ = ()


APP = "def flag():\n    return True\n"
IMPORT = "from pkg.app import flag\n"


class PytestMutationCase(MutationCase):
    pytest_python: Path

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        temporary = tempfile.TemporaryDirectory(prefix="qg-pytest-mutation-venv-")
        cls.addClassCleanup(temporary.cleanup)
        cls.pytest_python = create_pytest_venv(Path(temporary.name) / "venv")

    def setUp(self) -> None:
        super().setUp()
        self.enterContext(mock.patch.object(sys, "executable", str(self.pytest_python)))

    def prepare(self, tests: str, *, app: str = APP, **options: str | int | bool) -> None:
        self.write_config(mutation_config(
            tests_check=True, test_runner="pytest", function_mutants=1, **options,
        ).replace('"unittest", "discover", "-s", "tests"', '"pytest", "tests"'))
        self.base_commit()
        self.commit({
            "pkg/app.py": app,
            "tests/app_test.py": IMPORT + tests,
        })

    def assert_pytest_error(self, stage: str, detail: str) -> None:
        check = self.assert_check_error()
        self.assertIn(f"pytest {stage}", report_text(check, "reason"))
        self.assertIn(detail, report_text(check, "reason"))


class PytestMutationTests(PytestMutationCase):
    def test_assertion_kills_with_plain_pytest_function_and_fixture(self) -> None:
        self.prepare(
            "from pathlib import Path\n"
            "import pytest\n"
            "from pkg import app\n"
            "@pytest.fixture\n"
            "def actual():\n"
            "    return flag()\n"
            "def test_flag(actual):\n"
            "    assert Path(app.__file__).resolve() == Path.cwd() / 'pkg/app.py'\n"
            "    assert actual is True\n"
        )
        result, _document, check = self.run_mutation()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual({row["outcome"] for row in self.mutants(check)}, {
            "not generated", "killed",
        })
        self.assertEqual(self.git("status", "--porcelain").stdout, "")

    def test_only_local_binding_does_not_displace_a_killable_deletion(self) -> None:
        self.prepare(
            "def test_flag():\n    assert flag(True) == 'blue'\n    assert flag(False) == 'disabled'\n",
            app=("def flag(enabled):\n    label = str\n    if enabled:\n"
                 "        return label('blue')\n    return 'disabled'\n"),
        )
        result, _document, check = self.run_mutation()
        self.assertEqual(result.returncode, 0, output(result))
        records = self.mutants(check)
        self.assertEqual([row["outcome"] for row in records], ["not generated", "killed"])
        self.assertEqual(records[0]["rule"], "deletion removes a retained local binding")
        self.assertEqual(records[1]["operator"], "delete")
        self.assertEqual(records[1]["mutated"], "deleted: if enabled:")

    def assert_global_fallback_deletion(self, app: str) -> None:
        self.prepare(
            "def test_flag():\n    assert flag() == 'blue'\n",
            app=app,
        )
        result, _document, check = self.run_mutation()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual([(row["mutated"], row["outcome"]) for row in self.mutants(check)], [
            ("deleted: label = 'blue'", "killed"),
        ])

    def test_reflective_global_fallback_keeps_a_killable_deletion(self) -> None:
        self.assert_global_fallback_deletion(
            "def flag():\n    label = 'blue'\n    return label\n"
            "getattr(flag, '__globals__')['label'] = 'fallback'\n",
        )

    def test_module_dictionary_global_fallback_keeps_a_killable_deletion(self) -> None:
        self.assert_global_fallback_deletion(
            "import sys\n\ndef flag():\n    label = 'blue'\n    return label\n"
            "vars(sys.modules[__name__])['label'] = 'fallback'\n",
        )

    def test_passing_pytest_function_reports_survivor(self) -> None:
        self.prepare("def test_flag():\n    assert isinstance(flag(), bool)\n")
        result, _document, check = self.run_mutation()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual({row["outcome"] for row in self.mutants(check)}, {
            "not generated", "survived",
        })

    def test_zero_collection_invalidates_original(self) -> None:
        self.prepare("print('1 passed')\nflag()\n")
        self.assert_pytest_error("original tests", "collected zero selected tests")

    def test_zero_collection_invalidates_mutant(self) -> None:
        self.prepare("if flag():\n    def test_flag():\n        assert flag()\n")
        self.assert_pytest_error("mutant run", "collected zero selected tests")

    def test_all_skipped_invalidates_original(self) -> None:
        self.prepare(
            "import pytest\n"
            "@pytest.mark.skip\n"
            "def test_flag():\n"
            "    assert flag()\n"
        )
        self.assert_pytest_error("original tests", "executed zero selected tests")

    def test_original_import_failure_is_a_collection_error(self) -> None:
        self.prepare("import missing_fixture_dependency\ndef test_flag():\n    assert flag()\n")
        self.assert_pytest_error("original tests", "collection error in tests/app_test.py")

    def test_mutant_import_failure_is_a_collection_error(self) -> None:
        self.prepare(
            "if not flag():\n"
            "    import missing_fixture_dependency\n"
            "def test_flag():\n"
            "    assert flag()\n"
        )
        self.assert_pytest_error("mutant run", "collection error in tests/app_test.py")

    def test_import_failure_during_mutated_test_is_a_call_error(self) -> None:
        self.prepare(
            "def test_flag():\n"
            "    if not flag():\n"
            "        import missing_fixture_dependency\n"
        )
        self.assert_pytest_error("mutant run", "call error in tests/app_test.py::test_flag")

    def test_fixture_assertion_cannot_kill(self) -> None:
        self.prepare(
            "import pytest\n"
            "@pytest.fixture\n"
            "def positive():\n"
            "    assert flag() is True\n"
            "def test_flag(positive):\n"
            "    assert flag()\n"
        )
        self.assert_pytest_error("mutant run", "setup error in tests/app_test.py::test_flag")

    def test_mutant_with_different_execution_is_invalid(self) -> None:
        self.prepare(
            "import pytest\n"
            "@pytest.mark.skipif(not flag(), reason='fixture changes with mutant')\n"
            "def test_original_only():\n"
            "    assert flag()\n"
            "def test_always():\n"
            "    assert isinstance(flag(), bool)\n"
        )
        self.assert_pytest_error("mutant run", "collected or executed different tests")

    def test_loaded_source_checkout_is_rejected(self) -> None:
        source = str(self.repo / "pkg/app.py")
        self.prepare(
            "import importlib.util\n"
            "import sys\n"
            f"spec = importlib.util.spec_from_file_location('source_app', {source!r})\n"
            "source_app = importlib.util.module_from_spec(spec)\n"
            "sys.modules[spec.name] = source_app\n"
            "spec.loader.exec_module(source_app)\n"
            "def test_flag():\n"
            "    assert flag() and source_app.flag()\n"
        )
        self.assert_pytest_error("original tests", "imported from the source checkout")

    def test_pytest_selects_aliased_imports_from_configured_root(self) -> None:
        self.write_config(
            'python_import_roots = ["src"]\n'
            + mutation_config(test_runner="pytest", function_mutants=1)
        )
        self.base_commit()
        self.commit({
            "src/pkg/app.py": APP + "\nRESULT = flag()\n",
            "conftest.py": "from pkg import app\nfrom root_support import marker\nassert marker\n",
            "root_support.py": "marker = True\n",
            "tests/test_app.py": (
                "from pkg import app as helper\n"
                "def test_result():\n"
                "    assert helper.RESULT is True\n"
            ),
        })
        result, _document, check = self.run_mutation()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(report_value(check, "measurement", "test_files"), ["tests/test_app.py"])
        self.assertEqual(
            [(row["subject"], row["tests"]) for row in self.mutants(check) if row["outcome"] == "killed"],
            [("src/pkg/app.py:flag", ["tests/test_app.py"])],
        )

    def test_mutant_timeout_cannot_kill(self) -> None:
        self.prepare("def test_flag():\n    assert flag()\n", mutant_seconds=2)
        real_run = engine.run

        def time_out_mutant(argv: list[str], **kwargs: Unpack[RunOptions]) -> RunResult:
            cwd = kwargs.get("cwd")
            if isinstance(cwd, Path) and cwd.name == "copy-0001":
                return RunResult(tuple(argv), "budget", None, timed_out=True)
            return real_run(argv, **kwargs)

        with DrivenClock().driving(), mock.patch.object(python_lang, "run", side_effect=time_out_mutant):
            self.assert_pytest_error("mutant run", "timed out after 2 s")


class PreferredCohortTests(PytestMutationCase):
    preferred_file = "tests/app_test.py"
    fallback_file = "tests/test_other.py"

    def stage(
        self, preferred: str, fallback: str, *, app: str = APP,
        original: str = "def flag():\n    return False\n", **options: str | int | bool,
    ) -> None:
        self.write_config(mutation_config(tests_check=True, test_runner="pytest", **options))
        self.base_commit({"pkg/app.py": original, "pkg/other.py": APP})
        self.commit({"pkg/app.py": app, self.preferred_file: preferred, self.fallback_file: fallback})

    def test_direct_bindings_prefer_the_measured_module_over_a_same_name_import(self) -> None:
        forms = (
            ("from pkg.app import flag as target", "target"),
            ("from pkg import app", "app.flag"),
            ("import pkg.app as target", "target.flag"),
            ("import pkg.app", "pkg.app.flag"),
        )
        self.stage("", IMPORT.replace("pkg.app", "pkg.other") + "def test_other():\n    assert flag()\n")
        for declaration, reference in forms:
            with self.subTest(declaration=declaration):
                self.add_file(
                    self.preferred_file, f"{declaration}\ndef test_measured():\n    assert {reference}()\n",
                )
                result, _document, check = self.run_mutation()
                self.assertEqual(result.returncode, 0, output(result))
                self.assertEqual(
                    report_value(check, "measurement", "test_files"),
                    [self.preferred_file, self.fallback_file],
                )
                self.assertEqual(self.evaluated(check), [("killed", [self.preferred_file])])

    def stage_competing_references(self, direct: str, *, other_tests: str = "") -> None:
        app = APP + "\ndef visible():\n    return True\n\ndef writable():\n    return True\n"
        self.stage(
            "from pkg import app\ndef test_visible_and_writable():\n"
            "    assert app.visible() and app.writable()\n" + other_tests,
            "from pkg.app import flag as target\n" + direct,
            app=app, original=app.replace("True", "False"), function_mutants=1,
        )

    def test_exact_aliases_tie_ahead_of_more_changed_siblings(self) -> None:
        qualified = "tests/test_qualified.py"
        self.add_file(qualified, "import pkg.app as target\ndef test_flag():\n    assert target.flag()\n")
        self.stage_competing_references("def test_flag():\n    assert target()\n")
        check, attempts = self.record_passing_attempts()
        precise = [self.fallback_file, qualified]
        self.assertEqual(attempts[:2], [("original tests", precise), ("mutant run", precise)])
        self.assertEqual(self.evaluated(check), [
            ("killed", precise), ("killed", [self.preferred_file]), ("killed", [self.preferred_file]),
        ])

    def test_surviving_exact_witness_runs_the_full_cohort(self) -> None:
        self.stage_competing_references(
            "def test_flag():\n    assert isinstance(target(), bool)\n",
            other_tests="def test_indirect_flag():\n    assert getattr(app, 'flag')()\n",
        )
        check, attempts = self.record_passing_attempts()
        precise = [self.fallback_file]
        full = [self.preferred_file, self.fallback_file]
        self.assertEqual(attempts[:4], [
            ("original tests", precise), ("mutant run", precise),
            ("original tests", full), ("mutant run", full),
        ])
        self.assertEqual(self.evaluated(check)[0], ("killed", full))

    def test_invalid_exact_witness_refuses_before_the_full_cohort(self) -> None:
        self.stage_competing_references(
            "def test_flag():\n    if not target():\n        raise RuntimeError()\n",
            other_tests="def test_indirect_flag():\n    assert getattr(app, 'flag')()\n",
        )
        with mock.patch.object(python_lang, "_run_pytest", wraps=python_lang._run_pytest) as runs:
            self.assert_pytest_error("mutant run", f"call error in {self.fallback_file}::test_flag")
        precise = [self.fallback_file]
        self.assertEqual(self.attempts(runs), [("original tests", precise), ("mutant run", precise)])

    def test_module_entry_point_can_witness_a_changed_helper(self) -> None:
        entry = "\ndef entry():\n    return flag()\n"
        self.stage(
            "from pkg import app\ndef test_entry():\n    assert app.entry()\n",
            "from pkg.other import flag\ndef test_other():\n    assert flag()\n",
            app=APP + entry, original=APP.replace("True", "False") + entry,
        )
        result, _document, check = self.run_mutation()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(self.evaluated(check), [("killed", [self.preferred_file])])

    def test_only_suppressed_mutations_still_require_a_preferred_original(self) -> None:
        self.stage(
            IMPORT + "def test_preferred():\n    assert flag() is None\n",
            "from pkg.other import flag\ndef test_other():\n    assert flag()\n",
            app="def flag():\n    return None\n",
        )
        check, attempts = self.record_passing_attempts()
        preferred = [self.preferred_file]
        self.assertEqual(attempts, [("original tests", preferred)])
        self.assertTrue(self.mutants(check))
        self.assertEqual(
            [(report_text(row, "outcome"), report_strings(row, "tests")) for row in self.mutants(check)],
            [("not generated", preferred)] * len(self.mutants(check)),
        )

    def test_only_preferred_survivors_run_with_the_full_cohort(self) -> None:
        self.stage(
            IMPORT + "def test_result_type():\n    assert isinstance(flag(), int)\n",
            "from pkg import app\ndef test_result():\n    assert getattr(app, 'flag')() == 5\n",
            app="def flag():\n    return 4 + 1\n", function_mutants=3,
        )
        check, attempts = self.record_passing_attempts()
        preferred = [self.preferred_file]
        full = [self.preferred_file, self.fallback_file]
        self.assertEqual(self.evaluated(check), [("killed", preferred), ("killed", full), ("killed", full)])
        self.assertEqual(attempts, [
            ("original tests", preferred), ("mutant run", preferred), ("mutant run", preferred),
            ("original tests", full), ("mutant run", full), ("mutant run", preferred), ("mutant run", full),
        ])

    def test_survival_in_the_full_cohort_rejects(self) -> None:
        self.stage(
            IMPORT + "def test_preferred():\n    assert isinstance(flag(), bool)\n",
            "from pkg import app\ndef test_other():\n    assert isinstance(getattr(app, 'flag')(), bool)\n",
        )
        result, _document, check = self.run_mutation()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(self.evaluated(check), [("survived", [self.preferred_file, self.fallback_file])])

    def test_unusable_mutant_evidence_in_the_full_cohort_rejects(self) -> None:
        self.stage(
            IMPORT + "def test_preferred():\n    assert isinstance(flag(), bool)\n",
            "from pkg import app\ndef test_bad():\n"
            "    if not getattr(app, 'flag')():\n        raise RuntimeError()\n",
        )
        self.assert_pytest_error("mutant run", f"call error in {self.fallback_file}::test_bad")

    def test_invalid_preferred_evidence_does_not_run_the_full_cohort(self) -> None:
        self.stage(
            IMPORT + "def test_preferred():\n    if not flag():\n        raise RuntimeError()\n",
            "from pkg import app\ndef test_other():\n    assert getattr(app, 'flag')()\n",
        )
        with mock.patch.object(python_lang, "_run_pytest", wraps=python_lang._run_pytest) as runs:
            self.assert_pytest_error("mutant run", f"call error in {self.preferred_file}::test_preferred")
        preferred = [self.preferred_file]
        self.assertEqual(self.attempts(runs), [("original tests", preferred), ("mutant run", preferred)])

    def record_passing_attempts(self) -> tuple[dict[str, object], list[tuple[str, list[str]]]]:
        with mock.patch.object(python_lang, "_run_pytest", wraps=python_lang._run_pytest) as runs:
            result, _document, check = self.run_mutation()
        self.assertEqual(result.returncode, 0, output(result))
        return check, self.attempts(runs)

    def evaluated(self, check: dict[str, object]) -> list[tuple[str, list[str]]]:
        return [
            (report_text(row, "outcome"), report_strings(row, "tests"))
            for row in self.mutants(check)
            if row["outcome"] != "not generated"
        ]

    def attempts(self, runs: mock.Mock) -> list[tuple[str, list[str]]]:
        return [(call.kwargs["stage"], list(call.args[0])) for call in runs.call_args_list]


class ExactFunctionCohortTests(PytestMutationCase):
    test_path = "tests/app_test.py"

    def run_and_observe(
        self,
    ) -> tuple[dict[str, object], list[tuple[str, tuple[str, ...], python_lang._PytestEvidence]]]:
        real = python_lang._run_pytest
        attempts: list[tuple[str, tuple[str, ...], python_lang._PytestEvidence]] = []

        def observe(
            tests: tuple[str, ...], target: str, *, stage: str, session: python_lang._PytestSession,
        ) -> CohortResult:
            result = real(tests, target, stage=stage, session=session)
            evidence = result.evidence
            assert isinstance(evidence, python_lang._PytestEvidence)
            attempts.append((stage, tests, evidence))
            return result

        with mock.patch.object(python_lang, "_run_pytest", side_effect=observe):
            result, _document, check = self.run_mutation()
        self.assertEqual(result.returncode, 0, output(result))
        return self.mutants(check)[-1], attempts

    def assert_exact_mutant_error(self, detail: str) -> None:
        with mock.patch.object(python_lang, "_run_pytest", wraps=python_lang._run_pytest) as runs:
            self.assert_pytest_error("mutant run", detail)
        exact = (f"{self.test_path}::test_direct",)
        self.assertEqual([call.args[0] for call in runs.call_args_list], [exact, exact])

    def test_parametrized_function_keeps_exact_ids_and_excludes_its_sibling(self) -> None:
        self.prepare(
            "import pytest\n"
            "@pytest.mark.parametrize('mode', [0, 1], ids=['a::case', 'b[case]'])\n"
            "def test_direct(mode):\n"
            "    from pkg.app import flag as witness\n"
            "    assert witness(mode) is True\n"
            "def test_unrelated():\n"
            "    raise RuntimeError('outside the witness')\n",
            app="def flag(mode):\n    return True\n",
        )
        record, attempts = self.run_and_observe()
        exact = f"{self.test_path}::test_direct"
        self.assertEqual((record["outcome"], record["tests"]), ("killed", [exact]))
        self.assertEqual([(stage, selected) for stage, selected, _ in attempts], [
            ("original tests", (exact,)), ("mutant run", (exact,)),
        ])
        ids = (f"{exact}[a::case]", f"{exact}[b[case]]")
        for _, _, evidence in attempts:
            self.assertEqual(evidence.collected, ids)
            self.assertEqual(evidence.executed, ids)
        self.assertEqual(attempts[-1][-1].assertions, ids)

    def test_tied_indirect_file_still_runs_after_an_exact_survivor(self) -> None:
        self.prepare("def test_direct():\n    assert isinstance(flag(), bool)\n")
        fallback = "tests/test_helper.py"
        self.add_file(
            fallback, IMPORT + "def helper():\n    return flag()\n"
            "def test_indirect():\n    assert helper()\n",
        )
        record, attempts = self.run_and_observe()
        exact = (f"{self.test_path}::test_direct",)
        files = (self.test_path, fallback)
        self.assertEqual([(stage, selected) for stage, selected, _ in attempts], [
            ("original tests", exact), ("mutant run", exact),
            ("original tests", files), ("mutant run", files),
        ])
        self.assertEqual(attempts[1][-1].assertions, ())
        self.assertEqual((record["outcome"], record["tests"]), ("killed", list(files)))

    def test_exact_function_rejects_a_mutant_that_drops_a_parameter(self) -> None:
        self.prepare(
            "import pytest\n"
            "@pytest.mark.parametrize('mode', ['ordinary', 'extra'] if flag() else ['ordinary'])\n"
            "def test_direct(mode):\n    assert flag()\n"
            "def test_other():\n    pass\n",
        )
        self.assert_exact_mutant_error("collected or executed different tests from the original")

    def test_exact_function_rejects_non_assertion_errors(self) -> None:
        self.prepare(
            "def test_direct():\n    if not flag():\n        raise RuntimeError('mutant call')\n"
            "def test_other():\n    pass\n",
        )
        self.assert_exact_mutant_error(f"call error in {self.test_path}::test_direct")

    def test_exact_function_timeout_cannot_kill(self) -> None:
        self.prepare("def test_direct():\n    assert flag()\ndef test_other():\n    pass\n", mutant_seconds=3)
        real_run = engine.run
        selected = []

        def run_or_timeout(argv: list[str], **kwargs: Unpack[RunOptions]) -> RunResult:
            cwd = kwargs.get("cwd")
            if isinstance(cwd, Path) and cwd.name == "copy-0001":
                selected.append(argv[-1])
                return RunResult(tuple(argv), "budget", None, timed_out=True)
            return real_run(argv, **kwargs)

        with DrivenClock().driving(), mock.patch.object(python_lang, "run", side_effect=run_or_timeout):
            self.assert_pytest_error("mutant run", "timed out after 3 s")
        self.assertEqual(selected, [f"{self.test_path}::test_direct"])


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


class OriginalReuseTests(PytestMutationCase):
    def commit_functions(self, changed: dict[str, str]) -> None:
        self.write_config(mutation_config(test_runner="pytest", function_mutants=1))
        self.base_commit()
        self.commit(changed)

    def test_shared_original_is_scoped_to_the_measured_module(self) -> None:
        self.commit_functions({
            "pkg/app.py": APP + "\ndef ready():\n    return True\n",
            "pkg/extra.py": "def active():\n    return True\n",
            "tests/test_apps.py": (
                "from pkg.app import flag, ready\nfrom pkg.extra import active\n"
                "def test_flags():\n    assert flag() and ready() and active()\n"
            ),
        })
        attempts, killed = self.run_and_record_kills()
        cohort = ("tests/test_apps.py",)
        self.assertEqual(attempts, [
            ("original tests", "pkg/app.py", cohort),
            ("mutant run", "pkg/app.py", cohort),
            ("mutant run", "pkg/app.py", cohort),
            ("original tests", "pkg/extra.py", cohort),
            ("mutant run", "pkg/extra.py", cohort),
        ])
        self.assertEqual(killed, ["pkg/app.py:flag", "pkg/app.py:ready", "pkg/extra.py:active"])

    def test_distinct_preferred_cohorts_keep_separate_originals_and_share_fallback(self) -> None:
        self.commit_functions({
            "pkg/app.py": APP + "\ndef ready():\n    return True\n",
            "tests/test_flag.py": IMPORT + "def test_flag():\n    assert isinstance(flag(), bool)\n",
            "tests/test_ready.py": (
                "from pkg.app import ready\ndef test_ready():\n    assert isinstance(ready(), bool)\n"
            ),
            "tests/test_both.py": (
                "from pkg import app\ndef test_both():\n"
                "    assert getattr(app, 'flag')() and getattr(app, 'ready')()\n"
            ),
        })
        attempts, killed = self.run_and_record_kills()
        flag = ("tests/test_flag.py",)
        ready = ("tests/test_ready.py",)
        full = ("tests/test_both.py", *flag, *ready)
        self.assertEqual([(stage, tests) for stage, _, tests in attempts], [
            ("original tests", flag), ("mutant run", flag), ("original tests", full),
            ("mutant run", full), ("original tests", ready), ("mutant run", ready), ("mutant run", full),
        ])
        self.assertEqual(killed, ["pkg/app.py:flag", "pkg/app.py:ready"])

    def run_and_record_kills(self) -> tuple[list[tuple[str, str, tuple[str, ...]]], list[str]]:
        with mock.patch.object(python_lang, "_run_pytest", wraps=python_lang._run_pytest) as runs:
            result, _document, check = self.run_mutation()
        self.assertEqual(result.returncode, 0, output(result))
        copy_roots = [call.kwargs["session"].copy_root for call in runs.call_args_list]
        self.assertEqual(len(copy_roots), len(set(copy_roots)))
        attempts = [(call.kwargs["stage"], call.args[1], call.args[0]) for call in runs.call_args_list]
        killed = [report_text(row, "subject") for row in self.mutants(check) if row["outcome"] == "killed"]
        return attempts, killed


class ReceiptTests(PytestMutationCase):
    def test_completed_original_without_a_report_is_over_budget(self) -> None:
        self.assert_expired_child_is_over_budget("copy-0000")

    def test_completed_mutant_without_a_report_is_over_budget(self) -> None:
        self.assert_expired_child_is_over_budget("copy-0001")

    def test_a_kill_verified_after_the_deadline_has_no_kill_record(self) -> None:
        self.prepare("def test_flag():\n    assert flag()\n")
        node = "tests/app_test.py::test_flag"
        remaining = 5.0
        read_text = Path.read_text

        def complete(argv: list[str], *, cwd: Path, **_kwargs: object) -> RunResult:
            failures = [] if cwd.name == "copy-0000" else [node]
            return self.write_receipt(argv, [node], failures)

        def read_report(path: Path, *, encoding: str) -> str:
            nonlocal remaining
            text = read_text(path, encoding=encoding)
            if path.name == "copy-0001.pytest.json":
                remaining = 0.0
            return text

        with (
            mock.patch.object(python_lang, "run", side_effect=complete),
            mock.patch.object(engine, "run", side_effect=complete),
            mock.patch.object(Path, "read_text", read_report),
            mock.patch.object(engine, "_remaining", side_effect=lambda *_args: remaining),
        ):
            result, _document, check = self.run_mutation()
        self.assert_over_budget(result, check)
        self.assertNotIn("killed", {row["outcome"] for row in self.mutants(check)})

    def assert_expired_child_is_over_budget(self, stage: str) -> None:
        self.prepare("def test_flag():\n    assert flag()\n")
        remaining = 5.0

        def complete(argv: list[str], *, cwd: Path, **_kwargs: object) -> RunResult:
            nonlocal remaining
            if cwd.name == stage:
                remaining = 0.0
                return RunResult(tuple(argv), "completed", 0)
            return self.write_receipt(argv, ["tests/app_test.py::test_flag"], [])

        with (
            mock.patch.object(python_lang, "run", side_effect=complete),
            mock.patch.object(engine, "run", side_effect=complete),
            mock.patch.object(engine, "_remaining", side_effect=lambda *_args: remaining),
        ):
            result, _document, check = self.run_mutation()
        self.assert_over_budget(result, check)
        self.assertEqual(check["outcome"], "fail")

    def test_mutant_does_not_launch_after_copy_exhausts_budget(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            function = shape_function(APP, path="app.py")
            target = root / "app.py"
            target.write_text(APP, encoding="utf-8")
            change = Mutation("fixture", 1, 0, len(APP.encode()), "VALUE = 1\n", "VALUE = 1")
            spec = engine._MutationSpec("changed", "HEAD", 10, 1, 10, "pytest")
            with (
                mock.patch.object(engine, "_remaining", side_effect=[1, 0]),
                mock.patch.object(engine, "_fresh_copy", return_value=root),
                mock.patch.object(python_lang, "_run_pytest") as run_pytest,
            ):
                result = engine._run_mutant(
                    function,
                    change,
                    ("tests/test_app.py",),
                    session=engine._MutationSession(
                        spec=spec,
                        start=0,
                        root=root,
                        copies=engine._Copies(root, root),
                        numbers=[0],
                        tools_dir=root,
                    ),
                )
            self.assertEqual(result, ("not run (over budget)", True))
            run_pytest.assert_not_called()
            self.assertEqual(target.read_bytes(), change.apply(APP.encode()))

    def test_original_receipt_is_reused_for_two_independently_verified_mutants(self) -> None:
        self.prepare(
            "from pkg import app\ndef test_flag():\n"
            "    assert getattr(app, 'flag')() and getattr(app, 'ready')()\n",
            app=APP + "\ndef ready():\n    return True\n",
        )
        node = "tests/app_test.py::test_flag"
        invocations = []

        def complete(argv: list[str], *, cwd: Path, **_kwargs: object) -> RunResult:
            invocations.append(cwd.name)
            assertions = [node] if cwd.name != "copy-0000" else []
            return self.write_receipt(argv, [node], assertions)

        check = self.passing_receipts(complete)
        self.assertEqual(invocations, ["copy-0000", "copy-0001", "copy-0002"])
        kills = [row["subject"] for row in self.mutants(check) if row["outcome"] == "killed"]
        self.assertEqual(kills, ["pkg/app.py:flag", "pkg/app.py:ready"])

    def test_cache_requires_a_successful_original_for_the_exact_order(self) -> None:
        copies = engine._Copies(self.base, self.base / "snapshot")
        spec = engine._MutationSpec("changed", "HEAD", 10, 1, 10, "pytest")
        function = shape_function(APP)
        cohort = ("tests/test_first.py", "tests/test_second.py")
        reverse = cohort[::-1]
        receipt, other = (
            languages.CohortResult(
                completed=True, evidence=python_lang._PytestEvidence((test,), (test,), ()),
            )
            for test in ("one", "two")
        )
        copies_used = [0]

        def original(tests: tuple[str, ...]) -> CohortResult | None:
            return engine._original_baseline(
                function,
                tests,
                copies,
                copies_used,
                session=engine._BaselineSession(
                    root=self.base, spec=spec, start=0, tools_dir=self.base
                ),
            )

        with (
            mock.patch.object(engine, "_remaining", return_value=5),
            mock.patch.object(engine, "_baseline", side_effect=[None, receipt, other]) as runs,
        ):
            self.assertIsNone(original(cohort))
            self.assertIs(original(cohort), receipt)
            self.assertIs(original(cohort), receipt)
            self.assertIs(original(reverse), other)
        self.assertEqual([call.args[1] for call in runs.call_args_list], [cohort, cohort, reverse])
        with mock.patch.object(engine, "_remaining", return_value=0):
            self.assertIsNone(original(cohort))

    def test_changed_measured_source_after_snapshot_rejects(self) -> None:
        self.prepare("def test_flag():\n    assert flag()\n")
        real_copy = engine._copy_tree

        def copy_then_change(source: Path, destination: Path) -> Path:
            copied = real_copy(source, destination)
            (source / "pkg/app.py").write_bytes(APP.replace("\n", "\r\n").encode())
            return copied

        with (
            mock.patch.object(engine, "_copy_tree", side_effect=copy_then_change),
            mock.patch.object(python_lang, "_run_pytest") as run_pytest,
        ):
            check = self.assert_check_error()
        self.assertIn("measured source changed while copying pkg/app.py", report_text(check, "reason"))
        run_pytest.assert_not_called()

    def test_measured_source_changed_before_copy_refuses(self) -> None:
        self.assert_selection_change_refused("pkg/app.py")

    def test_test_source_changed_before_copy_refuses(self) -> None:
        self.assert_selection_change_refused("tests/app_test.py")

    def assert_selection_change_refused(self, relative: str) -> None:
        self.prepare("def test_flag():\n    assert flag()\n")
        real_copy = engine._copy_tree

        def change_then_copy(source: Path, destination: Path) -> Path:
            if destination.name == "original-source":
                path = source / relative
                path.write_bytes(path.read_bytes().replace(b"\n", b"\r\n"))
            return real_copy(source, destination)

        with (
            mock.patch.object(engine, "_copy_tree", side_effect=change_then_copy),
            mock.patch.object(
                python_lang, "_run_pytest", wraps=python_lang._run_pytest,
            ) as run_pytest,
        ):
            check = self.assert_check_error()
        self.assertIn(f"selected source differs from snapshot: {relative}", report_text(check, "reason"))
        run_pytest.assert_not_called()

    def test_verified_receipts_drive_pytest_fallback(self) -> None:
        self.prepare("import pkg.app as app\ndef test_flag():\n    assert isinstance(app.flag(), bool)\n")
        full_only = "tests/test_fallback.py"
        self.add_file(full_only, "from pkg import app\ndef test_flag():\n    assert getattr(app, 'flag')()\n")
        preferred = ["tests/app_test.py"]
        full = [*preferred, full_only]
        invocations = []
        real_baseline = engine._baseline

        def complete(argv: list[str], *, cwd: Path, **_kwargs: object) -> RunResult:
            _source, _report, _target, _roots, *files = self.pytest_child_arguments(argv)
            invocations.append(files)
            nodes = [f"{file}::test_flag" for file in files]
            assertions = [nodes[-1]] if cwd.name == "copy-0003" else []
            return self.write_receipt(argv, nodes, assertions)

        check = self.passing_receipts(complete)
        self.assertEqual(invocations, [preferred, preferred, full, full])
        killed = self.mutants(check)[-1]
        self.assertEqual((killed["outcome"], killed["tests"]), ("killed", full))

        def cutoff(
            function: python_lang._PythonFunction, tests: tuple[str, ...],
            copies: engine._Copies, number: int, *, session: engine._BaselineSession,
        ) -> CohortResult | None:
            if list(tests) != preferred:
                return None
            return real_baseline(function, tests, copies, number, session=session)

        invocations.clear()
        with (
            mock.patch.object(python_lang, "run", side_effect=complete),
            mock.patch.object(engine, "_baseline", side_effect=cutoff),
        ):
            result, _document, check = self.run_mutation()
        self.assert_over_budget(result, check)
        self.assertEqual(invocations, [preferred, preferred])
        self.assertEqual(self.mutants(check)[-1]["tests"], preferred)

    def passing_receipts(self, complete: Callable[..., RunResult]) -> dict[str, object]:
        with mock.patch.object(python_lang, "run", side_effect=complete):
            result, _document, check = self.run_mutation()
        self.assertEqual(result.returncode, 0, output(result))
        return check

    @staticmethod
    def pytest_child_arguments(argv: list[str]) -> list[str]:
        script = next(index for index, argument in enumerate(argv)
                      if Path(argument).name == "pytest_mutation_run.py")
        return argv[script + 1:]

    def pytest_session(self, *, cut: bool = False) -> python_lang._PytestSession:
        return python_lang._PytestSession(
            source_root=self.base, copy_root=self.base, seconds=4,
            tools_dir=self.base, total_budget_cut=cut, import_roots=(),
        )

    def write_receipt(self, argv: list[str], nodes: list[str], assertions: list[str]) -> RunResult:
        _source, report, _target, _roots, *_tests = self.pytest_child_arguments(argv)
        Path(report).write_text(json.dumps({
            "collected": nodes, "executed": nodes, "assertions": assertions, "errors": [],
        }), encoding="utf-8")
        return RunResult(tuple(argv), "completed", int(bool(assertions)))

    def test_receipt_validation_rejects_unsound_results(self) -> None:
        report = self.base / "report.json"
        valid = {"collected": ["selected"], "executed": ["selected"], "assertions": [], "errors": []}
        cases: tuple[tuple[dict[str, object], int, str], ...] = (
            ({"executed": "not a list"}, 0, "invalid executed"),
            ({"executed": [1]}, 0, "invalid executed"),
            ({"collected": ["selected", "selected"]}, 0, "duplicate collected"),
            ({"errors": ["collection error"]}, 0, "collection error"),
            ({"executed": []}, 0, "executed zero"),
            ({"executed": ["another"]}, 0, "inconsistent collection and execution"),
            ({}, 1, "pytest exited 1"),
        )
        for changed, code, message in cases:
            with self.subTest(changed=changed):
                report.write_text(json.dumps(valid | changed), encoding="utf-8")
                result = RunResult((), "completed", code)
                with self.assertRaisesRegex(GateError, message):
                    python_lang._pytest_result(result, report, "pytest", self.pytest_session())
        report.write_text("[]", encoding="utf-8")
        with self.assertRaisesRegex(GateError, "invalid pytest evidence"):
            python_lang._pytest_result(
                RunResult((), "completed", 0), report, "pytest", self.pytest_session()
            )

    def test_pytest_result_separates_budgets_and_runner_failure(self) -> None:
        report = self.base / "report.json"
        timeout = RunResult((), "budget", None, timed_out=True)
        cut = python_lang._pytest_result(timeout, report, "pytest", self.pytest_session(cut=True))
        self.assertFalse(cut.completed)
        self.assertTrue(cut.over_budget)
        with self.assertRaisesRegex(GateError, "timed out"):
            python_lang._pytest_result(timeout, report, "pytest", self.pytest_session())
        with self.assertRaisesRegex(GateError, "terminated by signal 15"):
            python_lang._pytest_result(
                RunResult((), "signal", -15), report, "pytest", self.pytest_session()
            )

    def test_mutant_outcome_requires_identical_cohort(self) -> None:
        function = shape_function(APP)
        collected = ("one", "two")
        executed = ("one",)
        survived = python_lang._PytestEvidence(collected, executed, ())
        baseline = languages.CohortResult(completed=True, evidence=survived)
        killed = python_lang._PytestEvidence(collected, executed, executed)
        self.assertEqual(
            python_lang._pytest_outcome(function, baseline=baseline, evidence=None), "timed out"
        )
        self.assertEqual(
            python_lang._pytest_outcome(function, baseline=baseline, evidence=survived), "survived"
        )
        self.assertEqual(
            python_lang._pytest_outcome(function, baseline=baseline, evidence=killed), "killed"
        )
        changed_cohorts = (
            python_lang._PytestEvidence(("one", "three"), executed, executed),
            python_lang._PytestEvidence(collected, ("two",), ("two",)),
        )
        for other in changed_cohorts:
            with self.subTest(other=other), self.assertRaisesRegex(
                GateError, "collected or executed different tests from the original",
            ):
                python_lang._pytest_outcome(function, baseline=baseline, evidence=other)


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
