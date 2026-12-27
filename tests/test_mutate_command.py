"""The whole-tree mutation command judges functions, budgets, caches and reports."""
from __future__ import annotations

import ast
import json
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import venv
from pathlib import Path
from unittest import mock

from support import BASE_CONFIG, GATE, DrivenClock, FixtureCase, output, search_path, shape_function
from support_pytest import create_pytest_venv, pytest_config

from quality_gate import adapters, mutation, python_lang, runner
from quality_gate.languages import Mutation

__all__ = ()

TEST_CHECK = (
    "\n[checks.tests]\n"
    'adapter = "tests"\n'
    "[checks.tests.python]\n"
    'run = ["{python}", "-m", "unittest", "discover", "-s", "tests"]\n'
    'tests_pattern = "^Ran ([0-9]+) tests? in"\n'
)


class MutationCommandCase(FixtureCase):
    def use_policy(self, extra: str) -> None:
        self.write_config(BASE_CONFIG + extra)

    def mutate(
        self, *args: str, budget: str = "30", env: dict[str, str] | None = None,
        workers: int = 1,
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        with mock.patch.object(runner.Workers, "default", return_value=workers):
            result = self.run_qg(
                "mutate", "--json", "--budget-seconds", budget, *args, env=env,
            )
        return result, self.parse_json(result)

    def mutate_process(
        self, *args: str, budget: str = "30", env: dict[str, str] | None = None,
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        result = self.run_qg_process(
            "mutate", "--json", "--budget-seconds", budget, *args,
            env=env or self.default_tool_env(),
        )
        return result, self.parse_json(result)

    def counts(self, document: dict[str, object]) -> dict[str, int]:
        counts = document.get("counts")
        self.assertIsInstance(counts, dict)
        assert isinstance(counts, dict)
        return {str(key): int(value) for key, value in counts.items() if isinstance(value, int)}

    def assert_blocked(
        self, document: dict[str, object], error: tuple[str, str], not_reached: int,
    ) -> None:
        errors = document.get("errors")
        self.assertIsInstance(errors, list)
        assert isinstance(errors, list)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn(error[0], str(errors[0]))
        self.assertIn(error[1], str(errors[0]))
        self.assertEqual(self.counts(document)["killed"] + self.counts(document)["survived"], 0)
        self.assertEqual(self.counts(document)["not_reached"], not_reached)

    def assert_reused_unchanged(
        self, result: subprocess.CompletedProcess[str], document: dict[str, object], marker: Path,
    ) -> None:
        self.assertNotEqual(result.returncode, 2, output(result))
        self.assertEqual(marker.read_text(encoding="utf-8").splitlines(), ["unchanged"])
        self.assertGreater(
            self.counts(document)["killed"] + self.counts(document)["survived"], 0,
        )


class WholeTreeTests(MutationCommandCase):
    def test_one_command_judges_every_production_function_or_only_the_given_path(self) -> None:
        self.use_policy(TEST_CHECK)
        self.add_file(
            "pkg/app.py",
            "def strong(value):\n    return value >= 1\n\n\n"
            "def weak(value):\n    return value > 0\n",
        )
        self.add_file("pkg/other.py", "def untested(value):\n    return value == 1\n")
        self.add_file(
            "tests/test_app.py",
            "import sys\nimport unittest\nsys.path.insert(0, '.')\n"
            "from pkg.app import strong, weak\n\n"
            "class AppTests(unittest.TestCase):\n"
            "    def test_strong(self):\n"
            "        self.assertTrue(strong(1))\n"
            "        self.assertFalse(strong(0))\n"
            "    def test_weak(self):\n"
            "        self.assertTrue(weak(2))\n",
        )
        self.commit_all()
        result, document = self.mutate()
        self.assertEqual(result.returncode, 1, output(result))
        counts = self.counts(document)
        self.assertGreater(counts["killed"], 0)
        self.assertGreater(counts["survived"], 0)
        self.assertGreater(counts["untested"], 0)
        self.assertIsInstance(document.get("elapsed_seconds"), float)
        survivors = document.get("survivors")
        self.assertIsInstance(survivors, list)
        assert isinstance(survivors, list)
        self.assertTrue(any(
            row["file"] == "pkg/app.py" and isinstance(row["line"], int) and row["line"] > 0
            for row in survivors
            if isinstance(row, dict)
        ))
        selected_result, selected = self.mutate("pkg/app.py")
        self.assertEqual(selected_result.returncode, 1, output(selected_result))
        self.assertEqual(self.counts(selected)["untested"], 0)
        self.assertNotIn("pkg/other.py", json.dumps(selected))

    def test_time_limit_ends_the_run_and_reports_what_it_did_not_reach(self) -> None:
        self.use_policy(TEST_CHECK)
        self.add_file("pkg/app.py", "def slow(value):\n    return value >= 1\n")
        self.add_file(
            "tests/test_app.py",
            "import sys, time, unittest\nsys.path.insert(0, '.')\n"
            "from pkg.app import slow\n\n"
            "class SlowTests(unittest.TestCase):\n"
            "    def test_slow(self):\n"
            "        time.sleep(0.5)\n"
            "        self.assertTrue(slow(1))\n",
        )
        self.commit_all()
        bin_dir = self.base / "slow-git"
        bin_dir.mkdir()
        real_git = shutil.which("git")
        assert real_git is not None
        git = bin_dir / "git"
        git.write_text(
            "#!/bin/bash\n"
            "slow=0\n"
            'for arg in "$@"; do\n'
            '  if [ "$arg" = "-s" ]; then slow=1; fi\n'
            "done\n"
            'if [ "$slow" = 1 ]; then\n'
            "  sleep 0.3\n"
            "fi\n"
            f'exec "{real_git}" "$@"\n',
            encoding="utf-8",
        )
        git.chmod(0o755)
        env = self.default_tool_env()
        env["PATH"] = search_path(bin_dir)
        started = time.monotonic()
        result, document = self.mutate_process(budget="0.2", env=env)
        elapsed = time.monotonic() - started
        self.assertEqual(result.returncode, 1, output(result))
        counts = self.counts(document)
        self.assertEqual(counts["killed"], 0)
        self.assertGreater(counts["not_reached"], 0)
        self.assertLess(elapsed, 4.0)
        self.assertIn("pkg/app.py", json.dumps(document.get("not_reached_functions")))

    def test_budget_expiring_after_completed_baseline_marks_function_not_reached(self) -> None:
        self.use_policy(TEST_CHECK)
        marker = self.base / "baseline-ran"
        self.add_file("pkg/app.py", "def flag(value):\n    return value >= 1\n")
        self.add_file(
            "tests/test_app.py",
            "import pathlib, sys, unittest\nsys.path.insert(0, '.')\n"
            "from pkg.app import flag\n\n"
            "class FlagTests(unittest.TestCase):\n"
            "    def test_flag(self):\n"
            f"        pathlib.Path({str(marker)!r}).write_text('ran')\n"
            "        self.assertTrue(flag(1))\n",
        )
        self.commit_all()
        with DrivenClock().driving(mutation_clock=DrivenClock((marker.exists, 5.0))):
            result, document = self.mutate("pkg/app.py", budget="1")
        self.assertEqual(result.returncode, 1, output(result))
        counts = self.counts(document)
        self.assertEqual(counts["killed"], 0)
        self.assertGreater(counts["not_reached"], 0)
        self.assertIn("pkg/app.py", json.dumps(document.get("not_reached_functions")))
        function = shape_function("def flag(value):\n    return value >= 1\n")
        self.assertEqual(function.definition, ast.dump(function.node))
        source = "def finish(flag):\n    if flag:\n        return\n    return None\n"
        parsed = ast.parse(source)
        parsed_function = parsed.body[0]
        self.assertIsInstance(parsed_function, ast.FunctionDef)
        assert isinstance(parsed_function, ast.FunctionDef)
        records = python_lang._mutations(parsed_function, source)
        returns = [record for record in records if record.operator == "return None"]
        self.assertEqual([record.rule for record in returns], ["return None", "return None"])
        session = python_lang._PytestSession(
            source_root=Path.cwd(), copy_root=Path.cwd(), seconds=1,
            tools_dir=Path("/tools"), total_budget_cut=True, import_roots=(),
        )
        cut = python_lang._pytest_result(
            runner.RunResult((), "budget", None, timed_out=True),
            Path("missing-pytest-report.json"), "pytest subject", session,
        )
        self.assertTrue(cut.over_budget)
        self.assertFalse(cut.completed)

    def test_same_commit_reuses_finished_answers_and_another_commit_does_not(self) -> None:
        self.use_policy(TEST_CHECK)
        counter = self.base / "runs"
        self.add_file("pkg/app.py", "def flag(value):\n    return value >= 1\n")
        self.add_file(
            "tests/test_app.py",
            "import pathlib, sys, unittest\nsys.path.insert(0, '.')\n"
            "from pkg.app import flag\n"
            f"with pathlib.Path({str(counter)!r}).open('a') as stream:\n"
            "    stream.write('run\\n')\n\n"
            "class FlagTests(unittest.TestCase):\n"
            "    def test_flag(self):\n"
            "        self.assertTrue(callable(flag))\n",
        )
        self.commit_all()
        first_result, _first = self.mutate()
        self.assertEqual(first_result.returncode, 1, output(first_result))
        first_runs = len(counter.read_text(encoding="utf-8").splitlines())
        self.assertGreater(first_runs, 0)
        second_result, _second = self.mutate()
        self.assertEqual(second_result.returncode, 1, output(second_result))
        self.assertEqual(len(counter.read_text(encoding="utf-8").splitlines()), first_runs)
        self.git("commit", "--allow-empty", "-q", "-m", "another commit")
        third_result, _third = self.mutate()
        self.assertEqual(third_result.returncode, 1, output(third_result))
        self.assertGreater(len(counter.read_text(encoding="utf-8").splitlines()), first_runs)

    def test_only_tests_reaching_the_function_run(self) -> None:
        self.use_policy(TEST_CHECK)
        marker = self.base / "unrelated-ran"
        self.add_file("pkg/app.py", "def target(value):\n    return value >= 1\n")
        self.add_file(
            "tests/test_target.py",
            "import sys, unittest\nsys.path.insert(0, '.')\n"
            "from pkg.app import target\n\n"
            "class TargetTests(unittest.TestCase):\n"
            "    def test_target(self):\n"
            "        self.assertTrue(target(1))\n",
        )
        self.add_file(
            "tests/test_unrelated.py",
            "import pathlib\n"
            f"pathlib.Path({str(marker)!r}).write_text('ran')\n"
            "import unittest\nclass Other(unittest.TestCase):\n    def test_other(self): pass\n",
        )
        self.commit_all()
        result, document = self.mutate("pkg/app.py")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertGreater(self.counts(document)["killed"], 0)
        self.assertFalse(marker.exists())

    def test_mutants_run_through_the_existing_worker_limit(self) -> None:
        self.use_policy(TEST_CHECK)
        self.add_file("pkg/app.py", "def flag(value):\n    return value >= 1\n")
        self.add_file(
            "tests/test_app.py",
            "import sys, unittest\nsys.path.insert(0, '.')\n"
            "from pkg.app import flag\n\n"
            "class FlagTests(unittest.TestCase):\n"
            "    def test_flag(self):\n"
            "        self.assertTrue(flag(1))\n",
        )
        self.commit_all()
        with mock.patch.object(
            runner.Workers, "concurrent", wraps=runner.Workers.concurrent,
        ) as concurrent:
            result, _document = self.mutate("pkg/app.py", workers=2)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertGreater(concurrent.call_count, 0)
        self.assertEqual(concurrent.call_args.kwargs.get("limit"), 2)


    def test_absolute_and_escaping_paths_are_validated(self) -> None:
        self.use_policy(TEST_CHECK)
        self.add_file("pkg/app.py", "def flag(value):\n    return value >= 1\n")
        self.add_file(
            "tests/test_app.py",
            "import sys, unittest\nsys.path.insert(0, '.')\n"
            "from pkg.app import flag\n\n"
            "class FlagTests(unittest.TestCase):\n"
            "    def test_flag(self):\n"
            "        self.assertTrue(flag(1))\n",
        )
        self.commit_all()
        result, document = self.mutate(str(self.repo / "pkg/app.py"))
        self.assertNotEqual(result.returncode, 2, output(result))
        self.assertEqual(document.get("command"), "mutate")
        outside = self.base / "outside.py"
        outside.write_text("def outside():\n    return 1\n", encoding="utf-8")
        outside_result = self.run_qg("mutate", "--budget-seconds", "30", str(outside))
        self.assertIn("expected a path inside", outside_result.stderr)
        escaping_result = self.run_qg("mutate", "--budget-seconds", "30", "../outside.py")
        self.assertIn("expected a repository-relative path", escaping_result.stderr)

    def test_human_output_reports_counts_survivors_and_time(self) -> None:
        self.use_policy(TEST_CHECK)
        self.add_file("pkg/app.py", "def flag(value):\n    return value > 0\n")
        self.add_file(
            "tests/test_app.py",
            "import sys, unittest\nsys.path.insert(0, '.')\n"
            "from pkg.app import flag\n\n"
            "class FlagTests(unittest.TestCase):\n"
            "    def test_flag(self):\n"
            "        self.assertTrue(flag(2))\n",
        )
        self.commit_all()
        with mock.patch.object(runner.Workers, "default", return_value=1):
            result = self.run_qg(
                "mutate", "--budget-seconds", "30", "pkg/app.py",
            )
        self.assertEqual(result.returncode, 1, output(result))
        self.assertIn("mutate: ", result.stdout)
        self.assertIn(" killed,", result.stdout)
        self.assertIn(" survived,", result.stdout)
        self.assertIn("pkg/app.py:", result.stdout)
        self.assertIn("survivor pkg/app.py:", result.stdout)
        self.assertIn("tests run: tests/test_app.py", result.stdout)
        self.assertIn("elapsed ", result.stdout)


class CoverageAndFairnessTests(MutationCommandCase):
    def test_a_function_error_is_reported_and_the_run_judges_other_functions(self) -> None:
        self.use_policy(TEST_CHECK)
        self.add_file("pkg/first.py", "def broken(value):\n    return value >= 1\n")
        self.add_file("pkg/second.py", "def good(value):\n    return value >= 1\n")
        self.add_file(
            "tests/test_first.py",
            "import sys, unittest\nsys.path.insert(0, '.')\n"
            "from pkg.first import broken\n\n"
            "class FirstTests(unittest.TestCase):\n"
            "    def test_broken(self):\n"
            "        self.fail('fixture baseline cause')\n",
        )
        self.add_file(
            "tests/test_second.py",
            "import sys, unittest\nsys.path.insert(0, '.')\n"
            "from pkg.second import good\n\n"
            "class SecondTests(unittest.TestCase):\n"
            "    def test_good(self):\n"
            "        self.assertTrue(good(1))\n"
            "        self.assertFalse(good(0))\n",
        )
        self.commit_all()
        result, document = self.mutate()
        self.assertEqual(result.returncode, 2, output(result))
        errors = json.dumps(document.get("errors"))
        self.assertIn("pkg/first.py:broken", errors)
        self.assertIn("fixture baseline cause", errors)
        mutants = document.get("mutants")
        self.assertIsInstance(mutants, list)
        assert isinstance(mutants, list)
        outcomes = {
            (row.get("function"), row.get("outcome"))
            for row in mutants if isinstance(row, dict)
        }
        self.assertIn(("good", "killed"), outcomes)
        self.assertIn(("broken", "not reached"), outcomes)
        self.assertGreater(self.counts(document)["not_reached"], 0)

    def test_all_mutants_are_counted_and_unrun_ones_are_not_reached(self) -> None:
        self.use_policy(TEST_CHECK)
        calls = self.base / "mutant-calls"
        body = ["def many(value):", "    total = 0"]
        for number in range(25):
            body.extend((f"    if value == {number}:", "        total += 1"))
        body.append("    return total")
        self.add_file("pkg/app.py", "\n".join(body) + "\n")
        self.add_file(
            "tests/test_many.py",
            "import pathlib, sys, unittest\nsys.path.insert(0, '.')\n"
            "from pkg.app import many\n\n"
            "class ManyTests(unittest.TestCase):\n"
            "    def test_many(self):\n"
            f"        with pathlib.Path({str(calls)!r}).open('a') as stream:\n"
            "            stream.write('run\\n')\n"
            "        self.assertEqual(many(0), 1)\n",
        )
        self.commit_all()

        def twice() -> bool:
            return calls.is_file() and len(calls.read_text(encoding="utf-8").splitlines()) >= 2

        clock = DrivenClock((twice, 5.0))
        with DrivenClock().driving(mutation_clock=clock):
            result, document = self.mutate("pkg/app.py", budget="1")
        self.assertEqual(result.returncode, 1, output(result))
        mutants = document.get("mutants")
        self.assertIsInstance(mutants, list)
        assert isinstance(mutants, list)
        counted = [row for row in mutants if isinstance(row, dict) and row.get("function") == "many"]
        self.assertGreater(len(counted), 20)
        self.assertGreater(self.counts(document)["not_reached"], 20)
        self.assertEqual(self.counts(document)["killed"] + self.counts(document)["survived"], 0)

    def test_many_mutants_do_not_starve_another_function_and_a_later_run_resumes(self) -> None:
        self.use_policy(TEST_CHECK)
        source = (
            "def alpha(value):\n"
            "    if value >= 1:\n        return 1\n"
            "    if value >= 2:\n        return 2\n"
            "    return 0\n\n\n"
            "def beta(value):\n"
            "    if value >= 1:\n        return 1\n"
            "    if value >= 2:\n        return 2\n"
            "    return 0\n"
        )
        self.add_file("pkg/app.py", source)
        self.add_file(
            "tests/test_app.py",
            "import sys, unittest\nsys.path.insert(0, '.')\n"
            "from pkg.app import alpha, beta\n\n"
            "class AppTests(unittest.TestCase):\n"
            "    def test_alpha(self):\n"
            "        self.assertEqual(alpha(1), 1)\n"
            "        self.assertEqual(alpha(0), 0)\n"
            "    def test_beta(self):\n"
            "        self.assertEqual(beta(1), 1)\n"
            "        self.assertEqual(beta(0), 0)\n",
        )
        self.commit_all()
        completed: list[str] = []
        alpha_saved_before_second: list[bool] = []

        def complete_job(job: mutation._Job, *args: object) -> mutation._JobResult:
            del args
            if len(completed) == 1:
                cache_files = list((self.repo / ".git" / "qg-mutation").glob("*.json"))
                saved = False
                if cache_files:
                    saved_document = json.loads(cache_files[0].read_text(encoding="utf-8"))
                    saved_alpha = saved_document.get("functions", {}).get("pkg/app.py:alpha", {})
                    saved = any(
                        row.get("outcome") == mutation.KILLED
                        for row in saved_alpha.get("outcomes", {}).values()
                    )
                alpha_saved_before_second.append(saved)
            completed.append(job.function.name)
            return mutation._JobResult(
                outcome=mutation.KILLED, tests=job.tests, error=None,
            )

        clock = DrivenClock((lambda: len(completed) >= 2, 5.0))
        with mock.patch.object(mutation, "_job_outcome", side_effect=complete_job):
            with DrivenClock().driving(mutation_clock=clock):
                first_result, first = self.mutate(budget="1")
            self.assertEqual(first_result.returncode, 1, output(first_result))
            self.assertEqual(alpha_saved_before_second, [True])
            first_mutants = first.get("mutants")
            self.assertIsInstance(first_mutants, list)
            assert isinstance(first_mutants, list)
            self.assertTrue(any(
                isinstance(row, dict) and row.get("function") == "beta"
                and row.get("outcome") == "killed"
                for row in first_mutants
            ))
            self.assertTrue(any(
                isinstance(row, dict) and row.get("function") == "alpha"
                and row.get("outcome") == "not reached"
                for row in first_mutants
            ))
            total = len(first_mutants)
            self.assertGreater(self.counts(first)["not_reached"], 0)
            self.assertEqual(len(completed), 2)
            completed.clear()
            second_result, second = self.mutate(budget="30")
        self.assertEqual(second_result.returncode, 0, output(second_result))
        second_mutants = second.get("mutants")
        self.assertIsInstance(second_mutants, list)
        assert isinstance(second_mutants, list)
        self.assertEqual(len(second_mutants), total)
        self.assertEqual(self.counts(second)["killed"], total)
        self.assertEqual(self.counts(second)["not_reached"], 0)
        self.assertEqual(len(completed), total - 2)

    def test_missing_pytest_ends_the_run_at_once(self) -> None:
        with tempfile.TemporaryDirectory(prefix="qg-mutate-no-pytest-") as temporary:
            destination = Path(temporary) / "venv"
            builder = venv.EnvBuilder(with_pip=False, symlinks=True)
            context = builder.ensure_directories(destination)
            builder.create(destination)
            self.write_config(pytest_config(
                run='["{python}", "-m", "pytest", "-q", "-p", "no:xdist", "tests"]',
            ))
            self.add_file("pkg/first.py", "def alpha(value):\n    return value >= 1\n")
            self.add_file("pkg/second.py", "def beta(value):\n    return value >= 1\n")
            self.add_file(
                "tests/test_first.py",
                "import sys\nsys.path.insert(0, '.')\n"
                "from pkg.first import alpha\n\n"
                "def test_alpha():\n    assert alpha(1)\n",
            )
            self.add_file(
                "tests/test_second.py",
                "import sys\nsys.path.insert(0, '.')\n"
                "from pkg.second import beta\n\n"
                "def test_beta():\n    assert beta(1)\n",
            )
            self.commit_all()
            with mock.patch.object(sys, "executable", str(context.env_exe)):
                result, document = self.mutate()
        self.assertEqual(result.returncode, 2, output(result))
        errors = document.get("errors")
        self.assertIsInstance(errors, list)
        assert isinstance(errors, list)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("pkg/first.py:alpha", str(errors[0]))
        self.assertIn("pytest is unavailable", str(errors[0]))
        self.assertEqual(self.counts(document)["killed"] + self.counts(document)["survived"], 0)
        self.assertEqual(self.counts(document)["not_reached"], 2)


class FairnessTests(MutationCommandCase):
    def test_baseline_failure_names_the_function_and_cause_without_running_mutants(self) -> None:
        self.use_policy(TEST_CHECK)
        self.add_file("pkg/app.py", "def flag(value):\n    return value >= 1\n")
        self.add_file(
            "tests/test_app.py",
            "import sys, unittest\nsys.path.insert(0, '.')\n"
            "from pkg.app import flag\n\n"
            "class FlagTests(unittest.TestCase):\n"
            "    def test_flag(self):\n"
            "        self.fail('fixture cause marker')\n",
        )
        self.commit_all()
        result, document = self.mutate()
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("errors", document)
        self.assertIn("pkg/app.py:flag", json.dumps(document.get("errors")))
        self.assertIn("fixture cause marker", json.dumps(document.get("errors")))
        self.assertEqual(self.counts(document)["killed"], 0)

    def test_mutant_time_limit_is_derived_from_the_measured_baseline(self) -> None:
        self.use_policy(TEST_CHECK)
        self.add_file(
            "pkg/app.py",
            "import time\n\n"
            "def wait(value):\n"
            "    if value == 1:\n"
            "        return 1\n"
            "    while True:\n"
            "        time.sleep(1)\n",
        )
        self.add_file(
            "tests/test_app.py",
            "import sys, unittest\nsys.path.insert(0, '.')\n"
            "from pkg.app import wait\n\n"
            "class WaitTests(unittest.TestCase):\n"
            "    def test_wait(self):\n"
            "        self.assertEqual(wait(1), 1)\n",
        )
        self.commit_all()
        started = time.monotonic()
        result, document = self.mutate_process("pkg/app.py", budget="20")
        elapsed = time.monotonic() - started
        self.assertEqual(result.returncode, 1, output(result))
        mutants = document.get("mutants")
        self.assertIsInstance(mutants, list)
        assert isinstance(mutants, list)
        hanging = [row for row in mutants if isinstance(row, dict) and row.get("operator") == "!="]
        self.assertEqual([row.get("outcome") for row in hanging], ["not reached"])
        self.assertLess(elapsed, 10.0)


    def test_baseline_unittest_summary_disagreement_names_function_and_cause(self) -> None:
        self.use_policy(TEST_CHECK)
        self.add_file("pkg/app.py", "def flag(value):\n    return value >= 1\n")
        self.add_file(
            "tests/test_app.py",
            "import os, sys, unittest\nsys.path.insert(0, '.')\n"
            "from pkg.app import flag\n\n"
            "class SummaryTests(unittest.TestCase):\n"
            "    def test_summary(self):\n"
            "        print('Ran 1 test in 0.001s\\n\\nOK', flush=True)\n"
            "        os._exit(1)\n",
        )
        self.commit_all()
        result, document = self.mutate("pkg/app.py")
        self.assertEqual(result.returncode, 2, output(result))
        errors = document.get("errors")
        self.assertIsInstance(errors, list)
        joined = json.dumps(errors)
        self.assertIn("pkg/app.py:flag", joined)
        self.assertIn("Ran 1 test in 0.001s", joined)

    def test_mutant_execution_error_aborts_and_names_function_and_cause(self) -> None:
        self.use_policy(TEST_CHECK)
        self.add_file("pkg/app.py", "def flag(value):\n    return value >= 1\n")
        self.add_file(
            "tests/test_app.py",
            "import os, signal, sys, unittest\nsys.path.insert(0, '.')\n"
            "from pkg.app import flag\n\n"
            "class FlagTests(unittest.TestCase):\n"
            "    def test_flag(self):\n"
            "        if not flag(1):\n"
            "            os.kill(os.getpid(), signal.SIGTERM)\n"
            "        self.assertTrue(flag(1))\n",
        )
        self.commit_all()
        result, document = self.mutate("pkg/app.py")
        self.assertEqual(result.returncode, 2, output(result))
        errors = json.dumps(document.get("errors"))
        self.assertIn("pkg/app.py:flag", errors)
        self.assertIn("signal", errors.lower())

    def test_pytest_preferred_survivor_runs_the_fallback_cohort(self) -> None:
        with tempfile.TemporaryDirectory(prefix="qg-mutate-pytest-") as temporary:
            python = create_pytest_venv(Path(temporary) / "venv")
            self.default_tool_env()
            self.write_config(pytest_config(
                run='["{python}", "-m", "pytest", "-q", "-p", "no:xdist", "tests"]',
            ))
            marker = self.base / "fallback-ran"
            self.add_file("pkg/app.py", "def flag():\n    return True\n")
            self.add_file(
                "tests/test_direct.py",
                "import sys\nsys.path.insert(0, '.')\n"
                "from pkg.app import flag\n\n"
                "def test_direct():\n"
                "    assert isinstance(flag(), bool)\n",
            )
            self.add_file(
                "tests/test_other.py",
                "import pathlib, sys\nsys.path.insert(0, '.')\n"
                "from pkg import app\n\n"
                "def test_other():\n"
                f"    pathlib.Path({str(marker)!r}).write_text('ran')\n"
                "    assert isinstance(getattr(app, 'flag')(), bool)\n",
            )
            self.commit_all()
            with mock.patch.object(sys, "executable", str(python)):
                result, document = self.mutate("pkg/app.py")
            self.assertEqual(result.returncode, 1, output(result))
            survivors = document.get("survivors")
            self.assertIsInstance(survivors, list)
            assert isinstance(survivors, list)
            self.assertTrue(survivors)
            self.assertTrue(marker.exists())


class NativeSuiteTests(MutationCommandCase):
    def test_elisp_suite_judges_tested_and_untested_functions(self) -> None:
        self.use_policy(
            '\n[checks.elisp-tests]\nadapter = "tests"\n'
            '[checks.elisp-tests.lisp]\nsuite = "tests/values.el"\nload_path = ["src"]\n',
        )
        self.add_file(
            "src/value.el",
            "(defun value (item)\n  (< item 1))\n\n(defun forgotten ()\n  'idle)\n",
        )
        self.add_file(
            "tests/values.el",
            "(require 'ert)\n(load (expand-file-name \"src/value.el\") nil t)\n"
            "(ert-deftest value-test () (should-not (value 1)))\n"
            "(ert-run-tests-batch-and-exit t)\n",
        )
        self.commit_all()
        self.assert_native_result(*self.mutate(
            "src/value.el", env=self.default_tool_env(),
        ))

    def test_shell_suite_judges_tested_and_untested_functions(self) -> None:
        self.use_policy(TEST_CHECK)
        self.add_file(
            "src/value.sh",
            "value() {\n    test \"$1\" -eq 1\n}\n"
            "forgotten() {\n    exit 0\n}\n",
        )
        self.add_file(
            "tests/test_value.py",
            "import subprocess, unittest\n\n"
            "class ValueTests(unittest.TestCase):\n"
            "    def test_value(self):\n"
            "        result = subprocess.run(['bash', '-c', 'source src/value.sh; value 1'])\n"
            "        self.assertEqual(result.returncode, 0)\n",
        )
        self.commit_all()
        self.assert_native_result(*self.mutate(
            "src/value.sh", env=self.default_tool_env(),
        ))

    def assert_shell_baseline_error(
        self, source: str, expected: str, *, policy: str = TEST_CHECK,
    ) -> None:
        self.use_policy(policy)
        self.add_file("src/value.sh", "value() {\n    test \"$1\" -eq 1\n}\n")
        self.add_file("tests/test_value.py", source)
        self.commit_all()
        result, document = self.mutate("src/value.sh", env=self.default_tool_env())
        self.assertEqual(result.returncode, 2, output(result))
        errors = json.dumps(document.get("errors"))
        self.assertIn("src/value.sh:value", errors)
        self.assertIn(expected, errors)

    def test_suite_baseline_failure_names_function_and_cause(self) -> None:
        self.assert_shell_baseline_error(
            "import unittest\n\nclass BrokenTests(unittest.TestCase):\n"
            "    def test_broken(self):\n        self.fail('suite baseline marker')\n",
            "suite baseline marker",
        )

    def test_elisp_suite_exit_status_disagreement_is_reported(self) -> None:
        self.use_policy(
            '\n[checks.elisp-tests]\nadapter = "tests"\n'
            '[checks.elisp-tests.lisp]\nsuite = "tests/values.el"\nload_path = ["src"]\n',
        )
        self.add_file(
            "src/value.el",
            "(defun value (item)\n  (< item 1))\n",
        )
        self.add_file("tests/values.el", "(kill-emacs 7)\n")
        self.commit_all()
        result, document = self.mutate(
            "src/value.el", env=self.default_tool_env(),
        )
        self.assertEqual(result.returncode, 2, output(result))
        errors = json.dumps(document.get("errors"))
        self.assertIn("src/value.el:value", errors)
        self.assertIn("disagrees with expected 0 or 1", errors)

    def test_suite_baseline_signal_names_function_and_cause(self) -> None:
        self.assert_shell_baseline_error(
            "placeholder = True\n",
            "terminated by signal 15",
            policy=(
                '\n[checks.tests]\nadapter = "tests"\n[checks.tests.python]\n'
                'run = ["{python}", "-c", '
                '"import os, signal; os.kill(os.getpid(), signal.SIGTERM)"]\n'
                'tests_pattern = "^Ran ([0-9]+) tests? in"\n'
            ),
        )

    def assert_native_result(
        self, result: subprocess.CompletedProcess[str], document: dict[str, object],
    ) -> None:
        self.assertEqual(result.returncode, 1, output(result))
        counts = self.counts(document)
        self.assertGreater(counts["killed"], 0)
        self.assertGreater(counts["untested"], 0)


class SharedBaselineTests(MutationCommandCase):
    def test_unchanged_test_file_runs_once_for_every_function_it_reaches(self) -> None:
        self.use_policy(TEST_CHECK)
        marker = self.base / "unchanged"
        spans = self.base / "mutant-spans"
        alpha = "def alpha(value):\n    return value >= 1\n"
        beta = "def beta(value):\n    return value > 0\n"
        self.add_file("pkg/alpha.py", alpha)
        self.add_file("pkg/beta.py", beta)
        self.add_file(
            "tests/test_both.py",
            "import pathlib, sys, time, unittest\n"
            "sys.path.insert(0, '.')\n"
            "from pkg.alpha import alpha\n"
            "from pkg.beta import beta\n"
            f"if (pathlib.Path('pkg/alpha.py').read_text() == {alpha!r} and "
            f"pathlib.Path('pkg/beta.py').read_text() == {beta!r}):\n"
            f"    with pathlib.Path({str(marker)!r}).open('a') as stream:\n"
            "        stream.write('unchanged\\n')\n"
            "else:\n"
            "    started = time.time()\n"
            "    time.sleep(0.3)\n"
            f"    with pathlib.Path({str(spans)!r}).open('a') as stream:\n"
            "        stream.write(f'{started} {time.time()}\\n')\n"
            "class BothTests(unittest.TestCase):\n"
            "    def test_both(self):\n"
            "        self.assertTrue(alpha(1))\n"
            "        self.assertTrue(beta(1))\n",
        )
        self.commit_all()
        result, document = self.mutate(workers=3)
        self.assertNotEqual(result.returncode, 2, output(result))
        self.assertEqual(marker.read_text(encoding="utf-8").splitlines(), ["unchanged"])
        self.assertEqual(self.counts(document)["not_reached"], 0)
        times = [
            tuple(map(float, line.split()))
            for line in spans.read_text(encoding="utf-8").splitlines()
        ]
        self.assertTrue(any(
            first[0] < second[0] < first[1] for first in times for second in times
        ), times)

    def test_a_fully_skipped_test_file_runs_once_and_blocks_no_function(self) -> None:
        self.use_policy(TEST_CHECK)
        marker = self.base / "skipped-ran"
        for name in ("alpha", "beta"):
            self.add_file(f"pkg/{name}.py", f"def {name}(value):\n    return value >= 1\n")
            self.add_file(
                f"tests/test_{name}.py",
                "import sys, unittest\nsys.path.insert(0, '.')\n"
                f"from pkg.{name} import {name}\n"
                "class JudgingTests(unittest.TestCase):\n"
                "    def test_judges(self):\n"
                f"        self.assertEqual([{name}(0), {name}(1)], [False, True])\n",
            )
        self.add_file(
            "tests/test_skipped.py",
            "import pathlib, sys, unittest\nsys.path.insert(0, '.')\n"
            "from pkg.alpha import alpha\nfrom pkg.beta import beta\n"
            "sources = [pathlib.Path(f'pkg/{name}.py').read_text() for name in ('alpha', 'beta')]\n"
            "if all('value >= 1' in source for source in sources):\n"
            f"    with pathlib.Path({str(marker)!r}).open('a') as stream:\n"
            "        stream.write('unchanged\\n')\n"
            "class SkippedTests(unittest.TestCase):\n"
            "    @unittest.skip('its tool is missing')\n"
            "    def test_skipped(self):\n"
            "        self.assertTrue(alpha(1) and beta(1))\n",
        )
        self.commit_all()
        result, document = self.mutate()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertGreater(self.counts(document)["killed"], 0)
        self.assertEqual(marker.read_text(encoding="utf-8").splitlines(), ["unchanged"])

    def test_an_unfinished_unchanged_run_is_reported_once_and_repeated_by_a_later_run(self) -> None:
        self.use_policy(TEST_CHECK)
        ready = self.base / "ready"
        self.add_file("pkg/alpha.py", "def alpha(value):\n    return value >= 1\n")
        self.add_file("pkg/beta.py", "def beta(value):\n    return value >= 1\n")
        self.add_file(
            "tests/test_both.py",
            "import os, pathlib, signal, sys, unittest\nsys.path.insert(0, '.')\n"
            "from pkg.alpha import alpha\nfrom pkg.beta import beta\n"
            f"if not pathlib.Path({str(ready)!r}).exists():\n"
            "    os.kill(os.getpid(), signal.SIGTERM)\n"
            "class BothTests(unittest.TestCase):\n"
            "    def test_both(self):\n"
            "        self.assertEqual([alpha(0), alpha(1)], [False, True])\n"
            "        self.assertEqual([beta(0), beta(1)], [False, True])\n",
        )
        self.commit_all()
        first, blocked = self.mutate()
        self.assertEqual(first.returncode, 2, output(first))
        self.assert_blocked(blocked, ("tests/test_both.py", "signal"), 2)
        ready.touch()
        second, document = self.mutate()
        self.assertEqual(second.returncode, 0, output(second))
        self.assertGreater(self.counts(document)["killed"], 0)

    def test_a_suite_runs_once_unchanged_and_each_function_starts_after_its_own_probe(self) -> None:
        self.use_policy(TEST_CHECK)
        events = self.base / "events"
        self.add_file(
            "src/first.sh",
            "if [ -n \"$BASH_VERSION\" ]; then\n"
            "first() {\n    test \"$1\" -eq 1\n}\n"
            "else\n"
            "first() {\n    test \"$1\" -eq 2\n}\n"
            "fi\n",
        )
        self.add_file("src/second.sh", "second() {\n    test \"$1\" -eq 1\n}\n")
        originals = [(self.repo / f"src/{name}.sh").read_text() for name in ("first", "second")]
        self.add_file(
            "tests/test_shell.py",
            "import pathlib, subprocess, unittest\n"
            "sources = [pathlib.Path(f'src/{name}.sh').read_text() for name in ('first', 'second')]\n"
            f"originals = {originals!r}\n"
            "kind = 'probe' if pathlib.Path('.qg-reach').exists() else 'mutant'\n"
            f"with pathlib.Path({str(events)!r}).open('a') as stream:\n"
            "    stream.write(('unchanged' if sources == originals else kind) + '\\n')\n"
            "class ShellTests(unittest.TestCase):\n"
            "    def test_shell(self):\n"
            "        for name in ('first', 'second'):\n"
            "            script = f'source src/{name}.sh; {name} 1'\n"
            "            self.assertEqual(subprocess.run(['bash', '-c', script]).returncode, 0)\n",
        )
        self.commit_all()
        result, document = self.mutate("src", env=self.default_tool_env())
        self.assertNotEqual(result.returncode, 2, output(result))
        self.assertEqual(self.counts(document)["untested"], 1)
        untested = document.get("untested_functions")
        self.assertIsInstance(untested, list)
        assert isinstance(untested, list)
        self.assertTrue(any(
            isinstance(row, dict)
            and row.get("subject") == "src/first.sh:first@6"
            and row.get("line") == 6
            for row in untested
        ))
        kinds = events.read_text(encoding="utf-8").splitlines()
        self.assertEqual(kinds.count("unchanged"), 1)
        self.assertEqual(kinds[:4], ["unchanged", "probe", "mutant", "probe"])

    def test_slow_mutant_generation_does_not_hold_back_another_function(self) -> None:
        self.use_policy(TEST_CHECK)
        judged = self.base / "fast-judged"
        overlapped = self.base / "overlapped"
        fast = "def fast(value):\n    return value >= 1\n"
        self.add_file("pkg/a_slow.py", "def slow(value):\n    return value >= 1\n")
        self.add_file("pkg/fast.py", fast)
        for module, name in (("a_slow", "slow"), ("fast", "fast")):
            self.add_file(
                f"tests/test_{name}.py",
                "import pathlib, sys, unittest\nsys.path.insert(0, '.')\n"
                f"from pkg.{module} import {name}\n"
                f"if pathlib.Path('pkg/fast.py').read_text() != {fast!r}:\n"
                f"    pathlib.Path({str(judged)!r}).touch()\n"
                "class JudgingTests(unittest.TestCase):\n"
                "    def test_judges(self):\n"
                f"        self.assertEqual([{name}(0), {name}(1)], [False, True])\n",
            )
        self.commit_all()
        generate = python_lang._mutations

        def slow_generation(
            function: ast.FunctionDef | ast.AsyncFunctionDef, source: str, path: str,
        ) -> list[Mutation]:
            if path == "pkg/a_slow.py":
                for _poll in range(200):
                    if judged.exists():
                        overlapped.touch()
                        break
                    time.sleep(0.02)
            return generate(function, source, path)

        with mock.patch.object(python_lang, "_mutations", side_effect=slow_generation):
            result, document = self.mutate("pkg", workers=2)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(self.counts(document)["not_reached"], 0)
        self.assertTrue(overlapped.exists())

    def test_a_function_defined_twice_is_counted_once_with_the_mutants_of_both(self) -> None:
        self.use_policy(TEST_CHECK)
        self.add_file(
            "pkg/app.py",
            "import sys\n"
            "if sys.platform == 'linux':\n"
            "    def flag(value):\n        return value >= 1\n"
            "else:\n"
            "    def flag(value):\n        return value > 0\n",
        )
        self.add_file(
            "tests/test_app.py",
            "import sys, unittest\nsys.path.insert(0, '.')\nfrom pkg.app import flag\n"
            "class FlagTests(unittest.TestCase):\n"
            "    def test_flag(self):\n"
            "        self.assertEqual([flag(0), flag(1)], [False, True])\n",
        )
        self.commit_all()
        for _run in range(2):
            result, document = self.mutate("pkg/app.py")
            self.assertEqual(result.returncode, 1, output(result))
            mutants = document.get("mutants")
            assert isinstance(mutants, list)
            self.assertEqual({row["line"] for row in mutants}, {4, 7})
            self.assertEqual(self.counts(document)["not_reached"], 0)

    def test_files_run_together_and_release_a_function_with_fewer_files(self) -> None:
        self.use_policy(TEST_CHECK)
        events = self.base / "events"
        heavy = "def heavy(value):\n    return value >= 1\n"
        light = "def light(value):\n    return value >= 1\n"
        self.add_file("pkg/heavy.py", heavy)
        self.add_file("pkg/light.py", light)
        names = ("a", "b", "c", "d")
        for name in names:
            self.add_file(
                f"tests/test_heavy_{name}.py",
                "import pathlib, sys, time, unittest\n"
                "sys.path.insert(0, '.')\n"
                "from pkg.heavy import heavy\n"
                f"if pathlib.Path('pkg/heavy.py').read_text() == {heavy!r}:\n"
                f"    with pathlib.Path({str(events)!r}).open('a') as stream:\n"
                f"        stream.write(f'heavy_{name} {{time.time()}}\\n')\n"
                "    time.sleep(0.3)\n"
                f"    with pathlib.Path({str(events)!r}).open('a') as stream:\n"
                f"        stream.write(f'heavy_{name}-end {{time.time()}}\\n')\n"
                f"class Heavy{name.title()}Tests(unittest.TestCase):\n"
                "    def test_heavy(self):\n"
                "        self.assertTrue(heavy(1))\n",
            )
        self.add_file(
            "tests/test_light.py",
            "import pathlib, sys, time, unittest\n"
            "sys.path.insert(0, '.')\n"
            "from pkg.light import light\n"
            f"if pathlib.Path('pkg/light.py').read_text() != {light!r}:\n"
            f"    with pathlib.Path({str(events)!r}).open('a') as stream:\n"
            "        stream.write(f'light-mutant {time.time()}\\n')\n"
            "class LightTests(unittest.TestCase):\n"
            "    def test_light(self):\n"
            "        self.assertTrue(light(1))\n",
        )
        self.commit_all()
        result, _document = self.mutate("pkg/heavy.py", "pkg/light.py", workers=2)
        self.assertNotEqual(result.returncode, 2, output(result))
        times: dict[str, list[float]] = {}
        for line in events.read_text(encoding="utf-8").splitlines():
            label, _, stamp = line.partition(" ")
            times.setdefault(label, []).append(float(stamp))
        starts = {name: times[f"heavy_{name}"][0] for name in names}
        ends = {name: times[f"heavy_{name}-end"][0] for name in names}
        self.assertTrue(any(
            starts[first] < ends[second] and starts[second] < ends[first]
            for index, first in enumerate(names)
            for second in names[index + 1:]
        ))
        self.assertTrue(any(
            starts[name] < stamp < ends[name]
            for name in names
            for stamp in times.get("light-mutant", ())
        ))

    def test_same_commit_reuses_unchanged_answers_before_mutants_finish(self) -> None:
        self.use_policy(TEST_CHECK)
        marker = self.base / "unchanged"
        source = "def flag(value):\n    return value >= 1\n"
        self.add_file("pkg/app.py", source)
        self.add_file(
            "tests/test_app.py",
            "import pathlib, sys, unittest\n"
            "sys.path.insert(0, '.')\n"
            "from pkg.app import flag\n"
            f"if pathlib.Path('pkg/app.py').read_text() == {source!r}:\n"
            f"    with pathlib.Path({str(marker)!r}).open('a') as stream:\n"
            "        stream.write('unchanged\\n')\n"
            "class FlagTests(unittest.TestCase):\n"
            "    def test_flag(self):\n"
            "        self.assertTrue(flag(1))\n",
        )
        self.commit_all()

        def fail_job(job: mutation._Job, *args: object) -> mutation._JobResult:
            del args
            return mutation._JobResult(
                outcome=mutation.NOT_REACHED, tests=job.tests, error="stop marker",
                systemic=True,
            )

        with mock.patch.object(mutation, "_job_outcome", side_effect=fail_job):
            first, _first = self.mutate("pkg/app.py")
        self.assertEqual(first.returncode, 2, output(first))
        second, second_document = self.mutate("pkg/app.py")
        self.assert_reused_unchanged(second, second_document, marker)

    def test_failing_unchanged_test_file_is_reported_once_and_blocks_its_functions(self) -> None:
        self.use_policy(TEST_CHECK)
        self.add_file("pkg/alpha.py", "def alpha(value):\n    return value >= 1\n")
        self.add_file("pkg/beta.py", "def beta(value):\n    return value > 0\n")
        self.add_file(
            "tests/test_bad.py",
            "import sys, unittest\n"
            "sys.path.insert(0, '.')\n"
            "from pkg.alpha import alpha\n"
            "from pkg.beta import beta\n"
            "class BadTests(unittest.TestCase):\n"
            "    def test_bad(self):\n"
            "        self.fail('shared failure marker')\n",
        )
        self.commit_all()
        result, document = self.mutate()
        self.assertEqual(result.returncode, 2, output(result))
        self.assert_blocked(document, ("tests/test_bad.py", "shared failure marker"), 2)

    def test_same_commit_reuses_pytest_unchanged_answers(self) -> None:
        with tempfile.TemporaryDirectory(prefix="qg-mutate-pytest-cache-") as temporary:
            python = create_pytest_venv(Path(temporary) / "venv")
            self.default_tool_env()
            self.write_config(pytest_config(
                run='["{python}", "-m", "pytest", "-q", "-p", "no:xdist", "tests"]',
            ))
            marker = self.base / "unchanged"
            original = "def answer(value):\n    return value >= 2\n"
            self.add_file("pkg/answer.py", original)
            self.add_file(
                "tests/test_answer.py",
                "import pathlib, sys\n"
                "sys.path.insert(0, '.')\n"
                "from pkg.answer import answer\n"
                f"if pathlib.Path('pkg/answer.py').read_text() == {original!r}:\n"
                f"    with pathlib.Path({str(marker)!r}).open('a') as stream:\n"
                "        stream.write('unchanged\\n')\n"
                "def test_answer():\n"
                "    assert answer(2)\n"
                "def test_other():\n"
                "    assert True\n",
            )
            self.add_file(
                "tests/test_skipped.py",
                "import sys\nimport pytest\nsys.path.insert(0, '.')\n"
                "from pkg import answer\n"
                "@pytest.mark.skip(reason='its tool is missing')\n"
                "def test_skipped():\n"
                "    assert answer.answer(2)\n",
            )
            self.commit_all()

            def stop_job(job: mutation._Job, *args: object) -> mutation._JobResult:
                del args
                return mutation._JobResult(
                    outcome=mutation.NOT_REACHED, tests=job.tests, error="stop pytest",
                    systemic=True,
                )

            with mock.patch.object(sys, "executable", str(python)):
                with mock.patch.object(mutation, "_job_outcome", side_effect=stop_job):
                    first, _first = self.mutate("pkg/answer.py")
            self.assertEqual(first.returncode, 2, output(first))
            with mock.patch.object(sys, "executable", str(python)):
                second, second_document = self.mutate("pkg/answer.py")
            self.assert_reused_unchanged(second, second_document, marker)

    def test_overload_declarations_do_not_duplicate_a_function(self) -> None:
        self.use_policy(TEST_CHECK)
        self.add_file(
            "pkg/overloaded.py",
            "from typing import overload\n\n"
            "@overload\ndef convert(value: int) -> int: ...\n\n"
            "@overload\ndef convert(value: str) -> str: ...\n\n"
            "def convert(value: int) -> int:\n    return value + 1\n",
        )
        self.commit_all()
        result, document = self.mutate("pkg/overloaded.py")
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(self.counts(document)["untested"], 1)
        untested = document.get("untested_functions")
        self.assertIsInstance(untested, list)
        assert isinstance(untested, list)
        self.assertEqual(
            [row for row in untested if isinstance(row, dict) and row.get("function") == "convert"],
            [{
                "subject": "pkg/overloaded.py:convert",
                "file": "pkg/overloaded.py",
                "function": "convert",
                "line": 9,
                "operator": "",
                "mutated": "",
                "outcome": "untested",
                "tests": [],
            }],
        )


class RemovedMutationCheckTests(unittest.TestCase):
    def test_the_second_mutation_mechanism_and_its_check_are_gone(self) -> None:
        self.assertNotIn("mutation", adapters.ADAPTERS)
        self.assertFalse((GATE / "tests" / "mutate_gate.py").exists())
        self.assertFalse((GATE / "docs" / "checks" / "mutation.md").exists())
