"""The mutation runner must fail closed on incomplete or unreliable evidence."""

from __future__ import annotations

import contextlib
import inspect
import io
import math
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from support import BASE_CONFIG, GATE, FixtureCase, output, report_rows, report_text, report_value, wait_until

sys.path.insert(0, str(GATE / "tests"))
import mutate_gate as mutation

__all__ = ()


class MutationRunnerTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="mutation-test-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / "sample").mkdir()
        (self.root / "sample" / "__init__.py").write_text("", encoding="utf-8")
        (self.root / "tests").mkdir()

    def source(self, code: str) -> None:
        (self.root / "sample" / "decision.py").write_text(code, encoding="utf-8")

    def write_tests(self, code: str) -> None:
        (self.root / "tests" / "test_sample.py").write_text(code, encoding="utf-8")

    def write_parent_child(self, child: str, assertion: str) -> None:
        self.write_tests(
            "import pathlib, subprocess, sys, unittest\n"
            "class ParentTests(unittest.TestCase):\n"
            "    def test_child(self):\n"
            "        root = str(pathlib.Path(__file__).resolve().parent.parent)\n"
            f"        code = {child!r}\n"
            "        result = subprocess.run([sys.executable, '-I', '-X', "
            "f'qg-mutation-test={self.id()}', '-c', code, root], "
            "capture_output=True, text=True)\n"
            f"        {assertion}\n"
        )

    def write_child_test(self, body: str) -> None:
        child = (
            "import sys, unittest\nsys.path.insert(0, sys.argv[1])\n"
            "from sample.decision import decision\n"
            "class ChildTests(unittest.TestCase):\n"
            "    def test_value(self):\n"
            + "".join(f"        {line}\n" for line in body.splitlines())
            + "unittest.main(argv=[sys.argv[0]])\n"
        )
        self.write_parent_child(child, "self.assertEqual(result.returncode, 0)")

    def write_parent_fixture(self, methods: str) -> None:
        self.write_tests(
            "import unittest\nfrom sample.decision import decision\n"
            "class ParentTests(unittest.TestCase):\n"
            + "".join(f"    {line}\n" for line in methods.splitlines())
        )

    def decision(
        self,
        name: str,
        function: str,
        target: str,
        *,
        operator: str = "comparison",
    ) -> mutation.Decision:
        return mutation.Decision(name, "sample/decision.py", function, operator, target, "fixture decision")

    def run_fixture(self, *decisions: mutation.Decision, timeout: float = math.inf) -> mutation.Report:
        with contextlib.redirect_stdout(io.StringIO()):
            return mutation.run_mutations(self.root, decisions, timeout=timeout, workers=1)

    def assert_child_assertion_kills(self, name: str, body: str) -> None:
        self.write_child_test(body)
        report = self.run_fixture(self.decision(name, "decision", "return True", operator="opposite_return"))
        self.assertTrue(report.passed, str(report))
        self.assertEqual(report.outcomes[0].status, "killed")

    def run_targeted_fixture(self, name: str) -> mutation.Report:
        report = self.run_fixture(
            self.decision(name, "decision", "return True", operator="opposite_return")
        )
        self.assertTrue(report.passed, str(report))
        self.assertEqual(report.outcomes[0].status, "killed")
        self.assertIn("1 selected test", report.outcomes[0].detail)
        self.assertNotIn("full suite", report.outcomes[0].detail)
        return report

    def test_probe_attributes_a_child_process_hit_to_the_parent_test(self) -> None:
        self.source("def decision():\n    return True\n")
        self.write_child_test("self.assertTrue(decision())")
        self.run_targeted_fixture("child_hit")

    def test_targeted_kill_skips_the_full_suite(self) -> None:
        counter = self.root / "full-suite-runs"
        self.source("def decision():\n    return True\n")
        self.write_tests(
            "import pathlib, unittest\nfrom sample.decision import decision\n"
            "class TestDecision(unittest.TestCase):\n"
            "    def test_reach(self):\n        self.assertTrue(decision())\n"
            "    def test_other(self):\n"
            f"        path = pathlib.Path({str(counter)!r})\n"
            "        count = int(path.read_text()) if path.exists() else 0\n"
            "        path.write_text(str(count + 1))\n"
        )
        self.run_targeted_fixture("targeted")
        self.assertEqual(counter.read_text(encoding="utf-8"), "1")

    def test_selected_tests_passing_survives_without_the_full_suite(self) -> None:
        self.source(
            "VALUE = None\n"
            "def decision():\n"
            "    global VALUE\n"
            "    VALUE = 1 >= 1\n"
            "    return VALUE\n"
        )
        self.write_tests(
            "import unittest\nimport sample.decision as sample\n"
            "class TestSelection(unittest.TestCase):\n"
            "    def test_call(self):\n        sample.decision()\n"
            "    def test_other(self):\n        self.assertIs(sample.VALUE, True)\n"
        )
        report = self.run_fixture(self.decision("selection", "decision", "1 >= 1"))
        self.assertFalse(report.passed)
        self.assertEqual(report.outcomes[0].status, "survived")
        self.assertIn("1 selected test", report.outcomes[0].detail)
        self.assertIn("the selected tests passed", report.outcomes[0].detail)
        self.assertNotIn("full suite", report.outcomes[0].detail)

    def test_unreached_mutant_survives_without_a_suite_run(self) -> None:
        self.source("def decision():\n    return True\n")
        self.write_tests(
            "import unittest\nfrom sample.decision import decision\n"
            "class TestImport(unittest.TestCase):\n"
            "    def test_import(self):\n        self.assertIsNotNone(decision)\n"
        )
        decision = self.decision("unreached", "decision", "return True", operator="opposite_return")
        with mock.patch.object(mutation, "_run_suite", wraps=mutation._run_suite) as run:
            report = self.run_fixture(decision)
        self.assertFalse(report.passed)
        self.assertEqual(report.outcomes[0].status, "survived")
        self.assertEqual(report.outcomes[0].detail, "no test reached its target")
        self.assertEqual(run.call_count, 1)

    def test_order_dependent_reaching_test_is_unstable(self) -> None:
        self.source("def decision():\n    return True\n")
        self.write_tests(
            "import unittest\nfrom sample.decision import decision\n"
            "STATE = False\n"
            "class TestOrder(unittest.TestCase):\n"
            "    def test_first(self):\n"
            "        global STATE\n"
            "        STATE = True\n"
            "    def test_second(self):\n"
            "        self.assertTrue(STATE)\n"
            "        self.assertTrue(decision())\n"
        )
        report = self.run_fixture(
            self.decision("order", "decision", "return True", operator="opposite_return")
        )
        self.assertFalse(report.passed)
        self.assertEqual(report.outcomes[0].status, "unstable")
        self.assertIn("failed unmutated", report.outcomes[0].detail)

    def test_tested_decision_is_killed_and_untested_decision_survives(self) -> None:
        source = "def tested(x):\n    return x >= 1\n\ndef untested(x):\n    return x >= 1\n"
        self.source(source)
        self.write_tests(
            "import unittest\nfrom sample.decision import tested\n"
            "class TestDecision(unittest.TestCase):\n"
            "    def test_boundary(self):\n        self.assertTrue(tested(1))\n"
        )
        report = self.run_fixture(
            self.decision("tested", "tested", "x >= 1"), self.decision("untested", "untested", "x >= 1")
        )
        self.assertFalse(report.passed)
        self.assertEqual(report.errors, ())
        self.assertEqual(
            [(item.name, item.status) for item in report.outcomes],
            [("tested", "killed"), ("untested", "survived")],
        )
        self.assertIn("test_boundary", report.outcomes[0].detail)
        self.assertEqual(report.outcomes[1].detail, "no test reached its target")
        self.assertEqual((self.root / "sample" / "decision.py").read_text(encoding="utf-8"), source)

    def test_timed_out_mutant_fails_and_is_not_killed(self) -> None:
        hung = Path(self.enterContext(tempfile.TemporaryDirectory())) / "mutant-hung"
        self.source(
            "import pathlib\ndef decision():\n    if False:\n"
            f"        pathlib.Path({str(hung)!r}).touch()\n"
            "        while True:\n            pass\n    return True\n"
        )
        self.write_tests(
            "import unittest\nfrom sample.decision import decision\n"
            "class TestDecision(unittest.TestCase):\n"
            "    def test_decision(self):\n        self.assertTrue(decision())\n"
        )
        wait = subprocess.Popen.wait

        def wait_from_the_hang(process: subprocess.Popen[str], timeout: float | None = None) -> int:
            wait_until(lambda: hung.exists() or process.poll() is not None)
            return wait(process, timeout)

        with mock.patch.object(subprocess.Popen, "wait", wait_from_the_hang):
            report = self.run_fixture(
                self.decision("hang", "decision", "False", operator="negate"), timeout=0.1,
            )
        self.assertFalse(report.passed)
        self.assertEqual(report.outcomes[0].status, "timed out")
        self.assertIn("exceeded", report.outcomes[0].detail)

    def test_timeout_is_reported_when_the_process_exits_during_group_kill(self) -> None:
        process = mock.Mock(pid=123)
        process.wait.side_effect = [subprocess.TimeoutExpired("suite", 1), 0]
        with (
            mock.patch.object(mutation.subprocess, "Popen", return_value=process),
            mock.patch.object(mutation.os, "killpg", side_effect=ProcessLookupError),
        ):
            status, _result, detail = mutation._run_suite(
                self.root,
                "tests",
                self.root,
                settings=mutation._SuiteInvocation(timeout=1, driver=self.root / "driver.py"),
            )
        self.assertEqual(status, "timed out")
        self.assertIn("exceeded", detail)

    def test_unexpected_success_is_a_suite_failure_not_an_exit_error(self) -> None:
        self.write_tests(
            "import unittest\nclass TestUnexpected(unittest.TestCase):\n"
            "    @unittest.expectedFailure\n"
            "    def test_value(self):\n        pass\n"
        )
        status, result, _detail = mutation._run_suite(
            self.root, "tests", self.root,
            settings=mutation._SuiteInvocation(timeout=math.inf, driver=Path(mutation.__file__).resolve()),
        )
        self.assertEqual(status, "failed")
        self.assertEqual(
            result["unexpected_successes"], ["test_sample.TestUnexpected.test_value"]
        )

    def test_mutant_module_import_failure_is_invalid(self) -> None:
        self.source(
            "def decision():\n    if True:\n        return 'yes'\n"
            "    raise ImportError('broken mutant')\nVALUE = decision()\n"
        )
        self.write_tests(
            "import unittest\nfrom sample.decision import VALUE\n"
            "class TestDecision(unittest.TestCase):\n"
            "    def test_value(self):\n        self.assertTrue(VALUE)\n"
        )
        report = self.run_fixture(self.decision("invalid", "decision", "True", operator="negate"))
        self.assertFalse(report.passed)
        self.assertEqual(report.outcomes[0].status, "invalid")
        self.assertIn("ImportError", report.outcomes[0].detail)

    def test_reaching_test_error_is_a_kill(self) -> None:
        self.source("def decision():\n    return True\n")
        self.write_tests(
            "import unittest\nfrom sample.decision import decision\n"
            "class TestDecision(unittest.TestCase):\n"
            "    def test_error(self):\n"
            "        if not decision():\n"
            "            raise RuntimeError('mutant error')\n"
        )
        report = self.run_fixture(
            self.decision("error", "decision", "return True", operator="opposite_return")
        )
        self.assertTrue(report.passed, str(report))
        self.assertEqual(report.outcomes[0].status, "killed")
        self.assertIn("test_error", report.outcomes[0].detail)

    def test_aborted_suite_without_a_report_is_not_a_kill(self) -> None:
        self.source("import os\ndef decision():\n    if False:\n        os._exit(17)\n    return True\n")
        self.write_tests(
            "import unittest\nfrom sample.decision import decision\n"
            "class TestDecision(unittest.TestCase):\n"
            "    def test_value(self):\n        self.assertTrue(decision())\n"
        )
        report = self.run_fixture(self.decision("aborted", "decision", "False", operator="negate"))
        self.assertFalse(report.passed)
        self.assertEqual(report.outcomes[0].status, "error")
        self.assertIn("suite report", report.outcomes[0].detail)
        self.assertIn("exit 17", report.outcomes[0].detail)

    def test_reaching_assertions_are_kills_in_every_position(self) -> None:
        self.source("def decision():\n    return True\n")
        fixtures = {
            "test body": "def test_value(self):\n    self.assertTrue(decision())",
            "setUp": (
                "def setUp(self):\n    self.assertTrue(decision())\n"
                "def test_value(self):\n    pass"
            ),
            "tearDown": (
                "def test_value(self):\n    pass\n"
                "def tearDown(self):\n    self.assertTrue(decision())"
            ),
            "cleanup": (
                "def setUp(self):\n    self.addCleanup(self.cleanup)\n"
                "def cleanup(self):\n    self.assertTrue(decision())\n"
                "def test_value(self):\n    pass"
            ),
            "subtest": (
                "def test_value(self):\n    with self.subTest():\n        self.assertTrue(decision())"
            ),
        }
        for position, methods in fixtures.items():
            with self.subTest(position=position):
                self.write_parent_fixture(methods)
                report = self.run_fixture(
                    self.decision(position, "decision", "return True", operator="opposite_return")
                )
                self.assertTrue(report.passed, f"{position}: {report}")
                self.assertEqual(report.outcomes[0].status, "killed")
                self.assertIn("1 selected test", report.outcomes[0].detail)
                self.assertNotIn("full suite", report.outcomes[0].detail)
        with self.subTest(position="child process"):
            self.write_parent_child(
                "import sys\nsys.path.insert(0, sys.argv[1])\n"
                "from sample.decision import decision\nassert decision()\n",
                "self.assertEqual(result.returncode, 0, result.stderr)",
            )
            self.run_targeted_fixture("child process")

    def test_child_unittest_assertions_are_kills(self) -> None:
        self.source("def decision():\n    return True\n")
        for name, body in (
            ("test", "self.assertTrue(decision())"),
            ("subtest", "with self.subTest():\n    self.assertTrue(decision())"),
        ):
            with self.subTest(name=name):
                self.assert_child_assertion_kills(name, body)

    def test_parent_test_body_subtest_assertion_is_still_a_kill(self) -> None:
        self.source("def decision():\n    return True\n")
        self.write_parent_fixture(
            "def test_value(self):\n    with self.subTest():\n        self.assertTrue(decision())"
        )
        self.run_targeted_fixture("parent_body_subtest")
        self.check_parent_test_body_assertion_after_cleanups()

    def check_parent_test_body_assertion_after_cleanups(self) -> None:
        self.source("def decision():\n    return True\n")
        self.write_parent_fixture(
            "def setUp(self):\n    self.addCleanup(self.cleanup)\n"
            "def cleanup(self):\n    pass\n"
            "def test_value(self):\n    self.doCleanups()\n    self.assertTrue(decision())"
        )
        self.run_targeted_fixture("parent_doCleanups")

    def test_all_runs_use_the_frozen_source_snapshot(self) -> None:
        self.source("def decision(x):\n    return x >= 1\n")
        original = self.root / "sample" / "decision.py"
        self.write_tests(
            "import pathlib, unittest\nfrom sample.decision import decision\n"
            "class TestDecision(unittest.TestCase):\n"
            "    def test_boundary(self):\n"
            f"        pathlib.Path({str(original)!r}).write_text('def decision(x):\\n    return False\\n')\n"
            "        self.assertTrue(decision(1))\n"
        )
        report = self.run_fixture(self.decision("snapshot", "decision", "x >= 1"))
        self.assertTrue(report.passed, str(report))
        self.assertEqual(report.outcomes[0].status, "killed")
        self.assertIn("return False", original.read_text(encoding="utf-8"))

    def test_every_declared_decision_resolves_in_the_repository(self) -> None:
        prepared = mutation._prepare(GATE, mutation.DECISIONS)
        self.assertEqual([decision for decision, _source in prepared], list(mutation.DECISIONS))
        for decision, mutated in prepared:
            original = (GATE / decision.module).read_text(encoding="utf-8")
            self.assertNotEqual(
                mutated, original, f"{decision.name}: mutation did not change {decision.module}"
            )

    def test_no_mutation_names_the_declared_function(self) -> None:
        self.source("def decision():\n    return 1\n")
        report = self.run_fixture(self.decision("no_mutation", "decision", "return 1"))
        self.assertFalse(report.passed)
        self.assertEqual(report.outcomes, ())
        self.assertIn("no_mutation: decision", report.errors[0])
        self.assertIn("found 0", report.errors[0])

    def test_missing_declared_function_is_rejected(self) -> None:
        self.source("def exists():\n    return 1 < 2\n")
        report = self.run_fixture(self.decision("missing", "does_not_exist", "1 < 2"))
        self.assertFalse(report.passed)
        self.assertEqual(report.outcomes, ())
        self.assertIn("does_not_exist", report.errors[0])
        self.assertIn("does not exist", report.errors[0])

    def test_failed_probe_stops_before_any_mutant(self) -> None:
        self.source("def decision():\n    return 1 < 2\n")
        self.write_tests(
            "import unittest\nclass TestFailure(unittest.TestCase):\n"
            "    def test_failure(self):\n        self.fail('probe failure')\n"
        )
        with mock.patch.object(mutation, "_one", side_effect=AssertionError("mutant ran")):
            report = self.run_fixture(self.decision("decision", "decision", "1 < 2"))
        self.assertFalse(report.passed)
        self.assertEqual(report.outcomes, ())
        self.assertIn("probe suite failed", report.errors[0])

    def test_unmutated_suite_runs_exactly_once(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mutation-counter-") as directory:
            counter = Path(directory) / "runs"
            self.source("def decision():\n    return True\n")
            (self.root / "tests" / "test_counter.py").write_text(
                "import pathlib, unittest\n"
                "def setUpModule():\n"
                f"    with pathlib.Path({str(counter)!r}).open('a', encoding='utf-8') as file:\n"
                "        file.write('run\\n')\n"
                "class TestCounter(unittest.TestCase):\n"
                "    def test_other(self):\n        pass\n",
                encoding="utf-8",
            )
            self.write_tests(
                "import unittest\n"
                "from sample.decision import decision\n"
                "class TestDecision(unittest.TestCase):\n"
                "    def test_value(self):\n        self.assertTrue(decision())\n"
            )
            report = self.run_fixture(
                self.decision("once", "decision", "return True", operator="opposite_return")
            )
            self.assertTrue(report.passed, str(report))
            self.assertEqual(counter.read_text(encoding="utf-8").splitlines(), ["run"])

    def test_unmutated_suite_with_a_skipped_test_fails_closed(self) -> None:
        self.source("def decision():\n    return 1 < 2\n")
        self.write_tests(
            "import unittest\nclass TestSkip(unittest.TestCase):\n"
            "    @unittest.skip('fixture')\n"
            "    def test_skip(self):\n        pass\n"
        )
        report = self.run_fixture(self.decision("decision", "decision", "1 < 2"))
        self.assertFalse(report.passed)
        self.assertEqual(report.outcomes, ())
        self.assertIn("skipped", report.errors[0])

    def test_unattributed_hits_run_the_complete_suite(self) -> None:
        self.source("def decision():\n    return True\nVALUE = decision()\n")
        self.write_tests(
            "import unittest\nfrom sample.decision import VALUE\n"
            "class TestValue(unittest.TestCase):\n"
            "    def test_value(self):\n        self.assertTrue(VALUE)\n"
        )
        with mock.patch.dict(os.environ, {"QG_MUTATION_TEST": "outer.test"}):
            report = self.run_fixture(
                self.decision("unattributed", "decision", "return True", operator="opposite_return")
            )
        self.assertTrue(report.passed, str(report))
        self.assertEqual(report.outcomes[0].status, "killed")
        self.assertIn("full suite (unattributed hits)", report.outcomes[0].detail)
        self.assertIn("test_value", report.outcomes[0].detail)

    def test_default_worker_count_is_two(self) -> None:
        parameters = inspect.signature(mutation.run_mutations).parameters
        self.assertEqual(parameters["workers"].default, 2)

    def test_empty_decisions_fail_closed(self) -> None:
        report = self.run_fixture()
        self.assertFalse(report.passed)
        self.assertIn("zero mutants", report.errors[0])

    def test_ambiguous_target_fails_closed(self) -> None:
        self.source("def decision(x):\n    return (x < 1) or (x < 1)\n")
        report = self.run_fixture(self.decision("ambiguous", "decision", "x < 1"))
        self.assertFalse(report.passed)
        self.assertIn("found 2", report.errors[0])

    def test_opposite_verdict_and_removed_raise_are_specific(self) -> None:
        source = "def decision():\n    if True:\n        raise ValueError('failure')\n    return False\n"
        removed = mutation.mutate(
            source, self.decision("error", "decision", "raise ValueError('failure')", operator="remove_raise")
        )
        opposite = mutation.mutate(
            source, self.decision("verdict", "decision", "return False", operator="opposite_return")
        )
        self.assertIn("        pass\n", removed)
        self.assertIn("    return True\n", opposite)
        self.assertIn("    return False\n", removed)
        self.assertIn("raise ValueError('failure')", opposite)


if __name__ == "__main__":
    unittest.main()


class NativeMutationTests(FixtureCase):
    def check_native(
        self, source_path: str, source: str, test_path: str, suite: str, tests: str,
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        self.add_file(test_path, tests)
        ert_class = f"""
[classes.ert-suite]
code = true
test = true
description = "ERT suite fixture"

[[rule]]
pattern = "{test_path}"
class = "ert-suite"
reason = "Required ERT suite"
""" if test_path.endswith(".el") else ""
        self.write_config(BASE_CONFIG + ert_class + f"""
[classes.native]
code = true
description = "Native mutation fixture"

[[rule]]
pattern = "{source_path}"
class = "native"
reason = "Native production source"

[checks.native-tests]
{suite}

[checks.mutation]
adapter = "mutation"
requires = "native-tests"
base = "HEAD"
function_mutants = 1
reasons.function_mutants = "exercise one mutant per function"
""")
        self.commit_all("base")
        self.add_file(source_path, source)
        result, document = self.run_json("--only", "mutation", env=self.default_tool_env())
        self.assertTrue(document["checks"], output(result))
        return result, self.check_by_id(document, "mutation")

    def check_elisp(
        self, source: str, assertion: str,
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        return self.check_native(
            "src/value.el", source, "tests/values.el",
            'adapter = "tests"\n[checks.native-tests.lisp]\nsuite = "tests/values.el"',
            "(require 'ert)\n(load (expand-file-name \"src/value.el\") nil t)\n"
            f"(ert-deftest value-test () {assertion})\n(ert-run-tests-batch-and-exit t)\n",
        )

    def check_shell(
        self, source: str, assertion: str,
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        return self.check_native(
            "src/value.sh", source, "tests/test_value.py",
            'adapter = "tests"\n[checks.native-tests.python]\n'
            'run = ["{python}", "-m", "unittest", "discover", "-s", "tests"]\n'
            "tests_pattern = '^Ran ([0-9]+) tests? in'",
            "import subprocess\nimport unittest\n\n"
            "class ValueTests(unittest.TestCase):\n"
            "    def test_value(self):\n"
            "        result = subprocess.run(['bash', '-c', 'source src/value.sh; value 1'], "
            "capture_output=True, text=True)\n"
            f"        {assertion}\n",
        )

    def assert_mutant(
        self, check: dict[str, object], operator: str, replacement: str, outcome: str,
    ) -> None:
        mutants = report_rows(check, "measurement", "mutants")
        self.assertEqual(len(mutants), 1, check)
        self.assertEqual(report_value(mutants[0], "operator"), operator)
        self.assertEqual(report_value(mutants[0], "mutated"), replacement)
        self.assertEqual(report_value(mutants[0], "outcome"), outcome)

    def test_elisp_surviving_mutant_names_its_location_operator_and_replacement(self) -> None:
        result, check = self.check_elisp("(defun value (item)\n  (< item 1))\n", "(should (value 0))")
        self.assertEqual(result.returncode, 1, output(result))
        self.assert_mutant(check, "<=", "(<= item 1))", "survived")
        self.assertIn("src/value.el:2 value survives <= ((<= item 1)))", str(check))

    def test_elisp_killed_mutant_has_no_finding(self) -> None:
        result, check = self.check_elisp("(defun value (item)\n  (< item 1))\n", "(should-not (value 1))")
        self.assertEqual(result.returncode, 0, output(result))
        self.assert_mutant(check, "<=", "(<= item 1))", "killed")

    def test_elisp_skipped_original_cannot_supply_mutation_evidence(self) -> None:
        result, check = self.check_elisp("(defun value (item)\n  (< item 1))\n", '(ert-skip "later")')
        self.assertEqual(check["outcome"], "unsupported", output(result))
        self.assertIn("1 of 1 tests skipped", report_text(check, "reason"))

    def test_elisp_function_without_mutants_has_no_finding(self) -> None:
        result, check = self.check_elisp('(defun value () "result")\n', '(should (equal (value) "result"))')
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(report_value(check, "measurement", "mutants"), [])

    def test_shell_surviving_mutant_names_its_location_operator_and_replacement(self) -> None:
        result, check = self.check_shell(
            "value() {\n    test \"$1\" -eq 1\n}\n", "self.assertEqual(result.stdout, '')"
        )
        self.assertEqual(result.returncode, 1, output(result))
        self.assert_mutant(check, "-ne", 'test "$1" -ne 1', "survived")
        self.assertIn('src/value.sh:2 value survives -ne (test "$1" -ne 1)', str(check))

    def test_shell_killed_mutant_has_no_finding(self) -> None:
        result, check = self.check_shell(
            "value() {\n    test \"$1\" -eq 1\n}\n", "self.assertEqual(result.returncode, 0)"
        )
        self.assertEqual(result.returncode, 0, output(result))
        self.assert_mutant(check, "-ne", 'test "$1" -ne 1', "killed")

    def test_shell_mutant_with_only_skipped_ert_cases_is_not_measured(self) -> None:
        result, check = self.check_native(
            "src/value.sh", 'value() {\n    test "$1" -eq 1\n}\n', "tests/values.el",
            'adapter = "tests"\n[checks.native-tests.lisp]\nsuite = "tests/values.el"',
            "(require 'ert)\n"
            '(ert-deftest shell-value ()\n'
            '  (unless (eq 0 (call-process "bash" nil nil nil "-c"\n'
            '                              "source src/value.sh; value 1"))\n'
            '    (ert-skip "unavailable")))\n',
        )
        self.assertEqual(check["outcome"], "unsupported", output(result))
        self.assertIn("mutant run for src/value.sh:value: 1 of 1 tests skipped",
                      report_text(check, "reason"))

    def test_shell_function_without_mutants_has_no_finding(self) -> None:
        result, check = self.check_shell(
            "value() {\n    printf result\n}\n", "self.assertEqual(result.stdout, 'result')"
        )
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(report_value(check, "measurement", "mutants"), [])

    def test_shell_mutants_run_the_required_command_suite(self) -> None:
        result, check = self.check_native(
            "src/value.sh", 'value() { test "$1" -eq 1; }\n',
            "tests/test_value.py",
            'adapter = "command"\nrun = ["python3", "tests/test_value.py"]\n'
            "tests_pattern = '^Ran ([0-9]+) tests?'",
            "import subprocess\n"
            "result = subprocess.run(['bash', '-c', 'source src/value.sh; value 1'])\n"
            "print('Ran 1 test')\n"
            "raise SystemExit(result.returncode)\n",
        )
        self.assertEqual(result.returncode, 0, output(result))
        mutants = report_rows(check, "measurement", "mutants")
        self.assertEqual([report_value(row, "outcome") for row in mutants], ["killed"])

    def test_shell_mutant_cannot_use_a_failed_command_without_test_evidence(self) -> None:
        result, check = self.check_native(
            "src/value.sh", 'value() { test "$1" -eq 1; }\n',
            "tests/test_value.py",
            'adapter = "command"\nrun = ["bash", "-c", "source src/value.sh; value 1 && echo Ran 1 test"]\n'
            "tests_pattern = '^Ran ([0-9]+) tests?'",
            "",
        )
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("did not match", report_text(check, "reason"))

    def test_shell_mutant_must_supply_the_configured_command_marker(self) -> None:
        result, check = self.check_native(
            "src/value.sh", 'value() { test "$1" -eq 1; }\n',
            "tests/test_value.py",
            'adapter = "command"\n'
            'run = ["bash", "-c", "source src/value.sh; echo Ran 1 test; value 1 && echo checked"]\n'
            "tests_pattern = '^Ran ([0-9]+) tests?'\nmust_match = '^checked$'",
            "",
        )
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("must_match '^checked$' did not match", report_text(check, "reason"))

    def test_elisp_reports_only_the_definition_that_no_test_reaches(self) -> None:
        result, check = self.check_elisp(
            "(progn (defun forgotten () 'idle) (defun command () \"Run.\" (interactive) 'ran))\n"
            "(defmacro first-of (items) (list 'quote (car items)))\n"
            "(defun value () (list (call-interactively 'command) (first-of ((ignore) other))))\n",
            "(should (equal (value) '(ran (ignore))))",
        )
        self.assertEqual(result.returncode, 1, output(result))
        subjects = [report_text(row, "subject") for row in report_rows(check, "findings")]
        self.assertEqual(len(subjects), 1, subjects)
        self.assertRegex(subjects[0], r"^mutation: src/value\.el:1 forgotten: no test reaches it")

    def test_shell_function_outside_the_required_suite_is_reported(self) -> None:
        result, check = self.check_shell(
            "value() { printf result; }\nforgotten() { exit 0; }\n",
            "self.assertEqual(result.stdout, 'result')",
        )
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(report_value(check, "measurement", "mutants"), [])
        findings = report_rows(check, "findings")
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("src/value.sh:2 forgotten: no test reaches it", str(findings))
