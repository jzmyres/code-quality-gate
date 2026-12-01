"""Exercise failing-first through the configured adapter in a real Git repository."""

import contextlib
import doctest
import json
import sys
from pathlib import Path
import tomllib
import unittest
from types import SimpleNamespace
from unittest import mock

from quality_gate.files import GitExecution
from quality_gate.runner import RunResult
from support import (
    BASE_CONFIG,
    GATE,
    PYTHON_TEST_HEADER,
    FixtureCase,
    report_field,
    report_rows,
    report_text,
    report_value,
)

__all__ = ()

CHECK = """
[checks.fails-first]
adapter = "fails_first"
tier = 1
enforcement = "enforced"
"""
SHARDS = GATE / "quality_gate" / "test_shards.py"
SUITE = r"""
[checks.unit]
adapter = "python_tests"
tier = 1
enforcement = "enforced"
run = @RUN@
tests_pattern = '^Ran (\d+) tests? in'
""".replace("@RUN@", json.dumps(["{python}", str(SHARDS), "-s", "tests"]))
TEST_FILE = "tests/test_feature.py"
TEST_ID = "test_feature.Feature.test_new"
DOCTEST_FILE = "tests/shell-tests.txt"
DOCTEST_SUITE = r"""
[checks.unit]
adapter = "python_tests"
tier = 1
enforcement = "enforced"
run = @RUN@
tests_pattern = '^([0-9]+) tests? in [0-9]+ items?\.$'
""".replace("@RUN@", json.dumps(["{python}", "-m", "doctest", "-v", DOCTEST_FILE]))

DOCTEST_TEXT_RULE = """
[[rule]]
pattern = "tests/*.txt"
class = "doc"
reason = "Doctest fixtures"
"""
OLD_TEST = """
import a

class Feature(unittest.TestCase):
    def test_old(self):
        a.answer = 2
"""
NEW_TEST = """
    def test_new(self):
        self.assertEqual(a.answer, 2)
"""
GREEN_TEST = NEW_TEST.replace("a.answer, 2", "a.answer, 1")
ERT_SUITE = """
[checks.ert]
adapter = "elisp_tests"
tier = 1
enforcement = "enforced"
suite = "tests/suite.el"

[[rule]]
pattern = "*.el"
class = "python"
reason = "ERT fixture sources"
"""
ERT_LAUNCHER = """\
(require 'ert)
(load (expand-file-name "a.el") nil t)
(load (expand-file-name "tests/cases.el") nil t)
(ert-run-tests-batch-and-exit t)
"""


class FailsFirstTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        self.write_config(BASE_CONFIG.replace('["smoke"]', '["unit", "fails-first"]') + SUITE + CHECK)
        self.add_file("a.py", "answer = 1\n")
        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + OLD_TEST)
        self.commit_all()
        self.base_sha = self.git("rev-parse", "HEAD").stdout.strip()

    def check(self, *, diff: bool = True) -> dict[str, object]:
        arguments = ["--diff-base", self.base_sha] if diff else []
        process, document = self.run_json("--only", "fails-first", *arguments)
        self.assertIn("checks", document, process.stderr)
        return self.check_by_id(document, "fails-first")

    def assert_passes(self, count: int) -> dict[str, object]:
        result = self.check()
        self.assertEqual(result["outcome"], "pass", result)
        self.assertEqual(report_value(result, "measurement", "new_tests"), count)
        self.assertGreater(report_field(result, float, "duration_seconds"), 0)
        return result

    def test_new_test_fails_on_the_base(self) -> None:
        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + OLD_TEST + NEW_TEST)
        self.add_file("a.py", "answer = 2\n")
        result = self.assert_passes(1)
        self.assertEqual(report_value(result, "measurement", "proved_red"), 1)

    def test_doctest_reports_proved_red_and_passed_on_base(self) -> None:
        from quality_gate import suite_probe

        source = DOCTEST_FILE
        self.write_config(
            self.config_path.read_text(encoding="utf-8").replace(SUITE, DOCTEST_SUITE + DOCTEST_TEXT_RULE)
        )
        setup = ">>> from a import answer\n"
        self.add_file(source, setup)
        self.commit_all()
        self.base_sha = self.git("rev-parse", "HEAD").stdout.strip()

        self.add_file("a.py", "answer = 2\n")
        self.add_file(source, setup + ">>> answer\n2\n>>> answer > 0\nTrue\n")
        result = self.check()
        self.assertEqual(result["outcome"], "fail", result)
        self.assertEqual(report_value(result, "measurement", "new_tests"), 2)
        self.assertEqual(report_value(result, "measurement", "proved_red"), 1)
        self.assertEqual(report_value(result, "measurement", "red_tests"), [f"{source}::2"])
        finding, = report_rows(result, "findings")
        self.assertEqual(finding["subject"], f"{source}::3")
        self.assertEqual(finding["file"], source)
        self.assertEqual(finding["status"], "passed_on_base")
        self.assertTrue(finding["blocking"])

        with (contextlib.chdir(self.repo), mock.patch.object(sys, "path", [str(self.repo), *sys.path]),
              mock.patch.dict(sys.modules), mock.patch.object(doctest, "master", None)):
            candidate = doctest.testfile(source, module_relative=False, verbose=False, report=False)
            self.assertEqual(candidate, (0, 3))
            collected = suite_probe._doctest_probe(["-v", source], None)
            selection = collected["tests"]
            self.assertEqual(selection, {f"{source}::{index}": source for index in (1, 2, 3)})
            replayed = suite_probe._doctest_probe(["-v", source], selection)
            self.assertEqual(replayed["outcomes"], dict.fromkeys(selection, "passed"))

    def test_python_doctest_replays_named_example_from_file(self) -> None:
        source = "tests/json.py"
        suite = DOCTEST_SUITE.replace(DOCTEST_FILE, source)
        self.write_config(self.config_path.read_text(encoding="utf-8").replace(SUITE, suite))
        self.add_file("tests/probe_helper.py", "from a import answer\n")
        module = "from probe_helper import answer\n\ndef example():\n"
        self.add_file(source, module + "    pass\n")
        self.commit_all()
        self.base_sha = self.git("rev-parse", "HEAD").stdout.strip()

        self.add_file("a.py", "answer = 2\n")
        self.add_file(source, module + '    """\n    >>> answer\n    2\n    """\n')
        result = self.assert_passes(1)
        self.assertEqual(
            report_value(result, "measurement", "red_tests"),
            [f"{source}::json.example::1"],
        )

    def test_unsupported_python_suite_names_command_and_supported_kinds(self) -> None:
        command = ["sh", "tests/custom-launcher.sh"]
        self.write_config(self.config_path.read_text(encoding="utf-8").replace(
            json.dumps(["{python}", str(SHARDS), "-s", "tests"]), json.dumps(command),
        ))
        result = self.check()
        self.assertEqual((result["execution"], result["outcome"]), ("not_run", "unsupported"))
        reason = report_text(result, "reason")
        self.assertIn(repr(tuple(command)), reason)
        for kind in ("unittest", "test_shards.py", "pytest", "doctest"):
            self.assertIn(kind, reason)

    def test_unittest_module_command_replays_native_ids(self) -> None:
        from quality_gate import test_shards

        run = json.dumps(["{python}", "-I", "-m", "unittest", "discover", "-s", "tests"])
        self.write_config(self.config_path.read_text(encoding="utf-8").replace(
            json.dumps(["{python}", str(SHARDS), "-s", "tests"]), run,
        ))
        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + OLD_TEST + NEW_TEST)
        self.add_file("a.py", "answer = 2\n")
        result = self.assert_passes(1)
        self.assertEqual(report_value(result, "measurement", "red_tests"), [TEST_ID])

        self.add_file("test_unrelated.py", "import absent_module\n")
        self.add_file("test_selected.py", PYTHON_TEST_HEADER + OLD_TEST + NEW_TEST)
        self.add_file("test_missing.py", "import missing_helper\n")
        self.add_file("test_broken.py", 'raise RuntimeError("broken defining file")\n')
        source, name = "test_selected.py", "test_selected.Feature.test_new"
        args = ["test_unrelated", "test_selected.Feature", "test_missing.Feature", "test_broken.Feature"]
        selection = {
            name: source,
            "test_missing.Feature.test_new": "test_missing.py",
            "test_broken.Feature.test_new": "test_broken.py",
        }
        with (contextlib.chdir(self.repo), mock.patch.object(sys, "path", [str(self.repo), *sys.path]),
              mock.patch.dict(sys.modules)):
            replay = test_shards._unittest_probe("unittest", args, selection)
        self.assertEqual(replay["outcomes"], {name: "passed"})
        errors = replay["collection_errors"]
        self.assertEqual(errors.keys(), {"test_missing.py", "test_broken.py"})
        self.assertIn("missing_helper", errors["test_missing.py"])
        self.assertEqual(errors["test_broken.py"], "broken defining file")

    def test_python_suite_probe_collects_then_replays_selected_ids(self) -> None:
        from quality_gate import python_tests

        old = OLD_TEST.replace("a.answer = 2", 'pathlib.Path("old-test-ran").touch()')
        new = NEW_TEST.replace(
            "        self.assertEqual",
            '        pathlib.Path("new-test-ran").touch()\n        self.assertEqual',
        )
        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + old + new)
        raw = tomllib.loads(SUITE)["checks"]["unit"]
        spec = python_tests._parse_spec(raw, self.config_path, "checks.unit")
        directory = self.base / "probe"
        directory.mkdir()

        discovery = python_tests.probe_suite(self.repo, spec, directory, None)
        self.assertEqual(discovery.tests, {TEST_ID: TEST_FILE, "test_feature.Feature.test_old": TEST_FILE})
        self.assertEqual(discovery.outcomes, {})
        self.assertFalse(any(self.repo.glob("*-test-ran")))

        replay = python_tests.probe_suite(self.repo, spec, directory, {TEST_ID: TEST_FILE})
        self.assertEqual(replay.outcomes, {TEST_ID: "failed"})
        self.assertTrue((self.repo / "new-test-ran").is_file())
        self.assertFalse((self.repo / "old-test-ran").exists())

    def test_new_test_passes_on_the_base(self) -> None:
        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + OLD_TEST + GREEN_TEST)
        result = self.check()
        self.assertEqual(result["outcome"], "fail", result)
        self.assertEqual([row["subject"] for row in report_rows(result, "findings")], [TEST_ID])
        self.assertTrue(report_rows(result, "findings")[0]["blocking"])

    def test_characterization_trailer_exempts_one_test(self) -> None:
        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + OLD_TEST + GREEN_TEST)
        self.commit_all(f"Document current behavior\n\nCharacterization-Test: {TEST_ID}")
        commit = self.git("rev-parse", "HEAD").stdout.strip()
        result = self.assert_passes(1)
        finding, = report_rows(result, "findings")
        self.assertEqual((finding["subject"], finding["commit"]), (TEST_ID, commit))
        self.assertEqual(finding["status"], "exempted")
        self.assertFalse(finding["blocking"])
        self.add_file(TEST_FILE, self.read_file(TEST_FILE) + GREEN_TEST.replace("test_new", "test_other"))
        result = self.check()
        self.assertEqual(result["outcome"], "fail")
        self.assertEqual([row["subject"] for row in report_rows(result, "findings") if row["blocking"]],
                         ["test_feature.Feature.test_other"])

    def test_import_of_new_module_is_red(self) -> None:
        self.add_file("new_module.py", "answer = 2\n")
        test = "\nimport new_module\n" + OLD_TEST + NEW_TEST.replace("a.answer", "new_module.answer")
        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + test)
        result = self.assert_passes(1)
        self.assertEqual(report_value(result, "measurement", "proved_red"), 1)

    def add_replay_fixture(self) -> None:
        self.add_file("tests/support.py", "def old_helper():\n    return 1\n")
        self.add_file("tests/test_a.py", "import test_b\n")
        self.add_file("tests/test_b.py", PYTHON_TEST_HEADER + "class Cases(unittest.TestCase):\n"
                      "    def test_old(self):\n        pass\n")
        self.commit_all()
        self.base_sha = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("tests/support.py", "def new_helper():\n    return 2\n")

    def test_replay_collects_only_the_new_tests_defining_file(self) -> None:
        self.add_replay_fixture()
        source = "tests/test_b.py"
        self.add_file(source, self.read_file(source) + "\n    def test_new(self):\n"
                      "        self.assertEqual(new_helper(), 2)\n\nfrom support import new_helper\n")
        result = self.assert_passes(1)
        self.assertEqual(report_value(result, "measurement", "red_tests"), ["test_b.Cases.test_new"])

    def test_defining_file_import_error_marks_each_new_test_red(self) -> None:
        self.add_replay_fixture()
        source = "tests/test_b.py"
        self.add_file(source, self.read_file(source) + "\n    def test_one(self):\n"
                      "        self.assertEqual(new_helper(), 2)\n"
                      "\n    def test_two(self):\n        self.assertEqual(new_helper(), 2)\n"
                      "\nfrom support import new_helper\n")
        result = self.assert_passes(2)
        self.assertEqual(report_value(result, "measurement", "red_tests"),
                         ["test_b.Cases.test_one", "test_b.Cases.test_two"])

    def test_no_diff_base_is_not_measured(self) -> None:
        result = self.check(diff=False)
        self.assertEqual((result["execution"], result["outcome"]), ("not_run", "unsupported"))
        self.assertIn("--diff-base", report_text(result, "reason"))

    def test_base_checkout_failure_is_not_measured(self) -> None:
        from quality_gate import fails_first

        real_git = fails_first.run_git

        def git(root: Path, args: list[str], what: str, *, execution: GitExecution) -> RunResult:
            if "checkout" in args:
                raise fails_first.GateError("base checkout failed")
            return real_git(root, args, what, execution=execution)

        with mock.patch.object(fails_first, "run_git", side_effect=git):
            result = self.check()
        self.assertEqual((result["execution"], result["outcome"]), ("not_run", "unsupported"))
        self.assertIn("base checkout failed", report_text(result, "reason"))

    def test_no_new_tests_passes_without_replaying_old_tests(self) -> None:
        result = self.assert_passes(0)
        self.assertEqual(report_value(result, "measurement", "proved_red"), 0)

    def test_unrelated_collection_error_is_not_measured(self) -> None:
        self.add_file("tests/test_unrelated.py", "import absent_module\n")
        self.commit_all()
        self.base_sha = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("tests/test_unrelated.py", "import unittest\n")
        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + OLD_TEST + NEW_TEST)
        result = self.check()
        self.assertEqual(result["outcome"], "unsupported", result)
        self.assertIn("test_unrelated", report_text(result, "reason"))

    def test_shell_summary_is_reported_as_not_measured(self) -> None:
        self.write_config(BASE_CONFIG + CHECK)
        result = self.check()
        self.assertEqual(result["outcome"], "unsupported", result)
        self.assertEqual(report_value(result, "measurement", "unmeasured_suites"), ["smoke"])

    def use_ert(self) -> None:
        self.write_config(self.config_path.read_text(encoding="utf-8") + ERT_SUITE)
        self.add_file("a.el", "(setq gpw-answer 1)\n")
        self.add_file("tests/suite.el", ERT_LAUNCHER)
        self.add_file("tests/cases.el", "(ert-deftest gpw-old () (should gpw-answer))\n")
        self.commit_all()
        self.base_sha = self.git("rev-parse", "HEAD").stdout.strip()

    def test_ert_suite_probe_collects_then_replays_selected_ids(self) -> None:
        from quality_gate import elisp_tests

        self.use_ert()
        source = "tests/cases.el"
        self.add_file(source, """\
(ert-deftest gpw-old () (with-temp-file "old-test-ran"))
(ert-deftest gpw-new ()
  (with-temp-file "new-test-ran")
  (should (= gpw-answer 2)))
""")
        raw = tomllib.loads(ERT_SUITE)["checks"]["ert"]
        spec = elisp_tests._parse_spec(raw, self.repo, self.config_path, "checks.ert")
        directory = self.base / "probe"
        directory.mkdir()

        discovery = elisp_tests.probe_suite(self.repo, spec, directory, None)
        self.assertEqual(discovery.tests, {"gpw-old": source, "gpw-new": source})
        self.assertEqual(discovery.outcomes, {})
        self.assertFalse(any(self.repo.glob("*-test-ran")))

        replay = elisp_tests.probe_suite(self.repo, spec, directory, {"gpw-new": source})
        self.assertEqual(replay.outcomes, {"gpw-new": "failed"})
        self.assertTrue((self.repo / "new-test-ran").is_file())
        self.assertFalse((self.repo / "old-test-ran").exists())

    def test_ert_replays_a_new_defining_file_even_if_the_base_launcher_did_not_load_it(self) -> None:
        self.use_ert()
        self.add_file("a.el", "(setq gpw-answer 2)\n")
        load_new = '(load (expand-file-name "tests/new.el") nil t)\n'
        self.add_file("tests/suite.el", ERT_LAUNCHER.replace("(ert-run-tests", load_new + "(ert-run-tests"))
        self.add_file("tests/new.el", "(ert-deftest gpw-new () (should (= gpw-answer 2)))\n")
        result = self.assert_passes(1)
        self.assertEqual(report_value(result, "measurement", "red_tests"), ["gpw-new"])

    def test_ert_load_error_in_a_defining_file_is_red(self) -> None:
        self.use_ert()
        self.add_file("new.el", "(setq gpw-new-answer 2)\n")
        old = self.read_file("tests/cases.el")
        self.add_file("tests/cases.el", old + '(load (expand-file-name "new.el") nil t)\n'
                      "(ert-deftest gpw-new () (should (= gpw-new-answer 2)))\n")
        result = self.assert_passes(1)
        self.assertEqual(report_value(result, "measurement", "red_tests"), ["gpw-new"])

    def test_ert_replay_startup_failure_keeps_its_reason(self) -> None:
        self.use_ert()
        self.add_file("tests/old.el", '(load (expand-file-name "tests/cases.el") nil t)\n'
                      "(ert-deftest gpw-other () (should t))\n")
        launcher = ERT_LAUNCHER.replace('(load (expand-file-name "tests/cases.el") nil t)',
                                       '(load (expand-file-name "tests/old.el") nil t)\n'
                                       '(unless (ert-test-boundp \'gpw-old)\n'
                                       '  (load (expand-file-name "tests/cases.el") nil t))')
        launcher = launcher.replace("(ert-run-tests", '(unless (file-exists-p "new.el")\n'
                                    '  (when (boundp \'gpw-replay-started)\n'
                                    '    (error "fixture suite failed to start")))\n(ert-run-tests')
        launcher = launcher.replace("-batch-and-exit t)", "-batch-and-exit '(not (member gpw-other)))")
        self.add_file("tests/suite.el", launcher)
        self.commit_all()
        self.base_sha = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("new.el", "(setq gpw-new-answer 2)\n")
        source = "tests/cases.el"
        self.add_file(source, self.read_file(source) + '(setq gpw-replay-started t)\n'
                      '(load (expand-file-name "new.el") nil t)\n'
                      "(ert-deftest gpw-new () (should (= gpw-new-answer 2)))\n")
        result = self.check()
        self.assertEqual((result["execution"], result["outcome"]), ("not_run", "unsupported"), result)
        self.assertIn("fixture suite failed to start", report_text(result, "reason"))

    def test_native_probe_discovers_and_runs_only_requested_unittest(self) -> None:
        from quality_gate import test_shards

        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + OLD_TEST + NEW_TEST)
        args = ["discover", "-s", "tests"]
        with (contextlib.chdir(self.repo), mock.patch.object(sys, "path", sys.path.copy()),
              mock.patch.dict(sys.modules)):
            program = test_shards._UnittestProgram(module=None, argv=["unittest", *args], exit=False)
            program.runTests()
            replay = test_shards._unittest_probe("unittest", args, {TEST_ID: TEST_FILE})
            self.add_file("tests/test_broken.py", "import absent_module\n")
            discovery = test_shards._unittest_probe("shards", ["-s", "tests"], None)
        self.assertEqual(replay["outcomes"], {TEST_ID: "failed"})
        self.assertIn("tests/test_broken.py", discovery["collection_errors"])
        duplicate: list[list[object]] = [
            [0, TEST_ID, "failure"],
            [1, TEST_ID, "passed"],
            [2, TEST_ID, "error"],
        ]
        self.assertEqual(test_shards._unittest_replay_outcomes(duplicate), {TEST_ID: "passed"})

    def test_python_probe_launch_failure_is_not_a_test_failure(self) -> None:
        missing_python = str(self.repo / "not-installed" / "python")
        run = json.dumps([missing_python, str(SHARDS), "-s", "tests"])
        self.write_config(self.config_path.read_text(encoding="utf-8").replace(
            json.dumps(["{python}", str(SHARDS), "-s", "tests"]), run,
        ))
        result = self.check()
        self.assertEqual((result["execution"], result["outcome"]), ("not_run", "unsupported"))
        self.assertIn("could not start", report_text(result, "reason"))

    def test_pytest_launcher_must_exist_and_uses_its_python(self) -> None:
        from quality_gate import python_tests
        from quality_gate.files import MeasurementUnavailableError

        with self.assertRaisesRegex(MeasurementUnavailableError, "pytest command is missing"):
            python_tests._probe_command(self.repo, ("bin/pytest",))
        launcher = self.add_file("bin/pytest", "#!/bin/sh\n")
        launcher.chmod(0o755)
        self.assertEqual(python_tests._probe_command(self.repo, ("bin/pytest",)),
                         (sys.executable, "pytest", ()))
        python = self.add_file("bin/python", "")
        self.assertEqual(python_tests._probe_command(self.repo, ("bin/pytest",)),
                         (str(python), "pytest", ()))
        with self.assertRaisesRegex(MeasurementUnavailableError, "expected unittest"):
            python_tests._probe_command(self.repo, ("{python}", "-c", "print(1)"))

    def test_fails_first_policy_requires_enforcement(self) -> None:
        from quality_gate.adapters import ConfigError, load_config

        config = self.config_path.read_text(encoding="utf-8")
        check = load_config(self.repo).checks["fails-first"]
        self.assertIsNone(check.layer)
        self.assertIsNone(check.baseline)
        invalid = CHECK.replace('"enforced"', '"advisory"')
        self.write_config(config.replace(CHECK, invalid))
        with self.assertRaisesRegex(ConfigError, r"checks\.fails-first\.enforcement:.*without debt"):
            load_config(self.repo)

    def test_pytest_probe_preserves_parametrized_ids_and_collection_errors(self) -> None:
        from quality_gate import suite_probe

        name = "tests/test_feature.py::test_answer[2]"
        other = "tests/test_feature.py::test_answer[3]"
        source = self.repo / TEST_FILE

        def pytest_main(argv: list[str], *, plugins: list[suite_probe._PytestProbe]) -> int:
            self.assertIn("--continue-on-collection-errors", argv)
            probe, = plugins
            items = [SimpleNamespace(nodeid=item, path=source) for item in (name, other)]
            config = SimpleNamespace(option=SimpleNamespace(), args=["tests"], rootpath=self.repo)
            session = SimpleNamespace(items=items, config=config)
            probe.pytest_sessionstart(session)
            self.assertEqual(config.args, [TEST_FILE])
            with self.assertRaisesRegex(ValueError, "duplicate pytest"):
                probe.pytest_collection_finish(SimpleNamespace(items=[items[0], items[0]]))
            probe.pytest_collection_finish(session)
            self.assertEqual([item.nodeid for item in session.items], [name])
            probe.pytest_collectreport(SimpleNamespace(failed=True, nodeid=TEST_FILE, longreprtext="import"))
            probe.pytest_runtest_logreport(SimpleNamespace(
                nodeid=name, when="setup", failed=False, skipped=False, outcome="passed",
            ))
            probe.pytest_runtest_logreport(SimpleNamespace(
                nodeid=name, when="call", failed=True, skipped=False, outcome="failed",
            ))
            return 1

        pytest_module = SimpleNamespace(main=pytest_main)
        with contextlib.chdir(self.repo), mock.patch.dict(sys.modules, {"pytest": pytest_module}):
            evidence = suite_probe._pytest_probe([], {name: TEST_FILE})
        self.assertEqual(evidence["outcomes"], {name: "failed"})
        self.assertEqual(evidence["collection_errors"], {TEST_FILE: "import"})


if __name__ == "__main__":
    unittest.main()
