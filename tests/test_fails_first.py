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

from quality_gate import fails_first
from quality_gate.adapters import load_config
from quality_gate.files import GitExecution, MeasurementUnavailableError
from quality_gate.runner import RunResult
from support import (
    BASE_CONFIG,
    GATE,
    PYTHON_TEST_HEADER,
    FixtureCase,
    fixture_context,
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
test_classes = ["test"]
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
OLD_TEST_ID = "test_feature.Feature.test_old"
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
[classes.fixture]
code = false
description = "Test inputs"

[[rule]]
pattern = "tests/*.txt"
class = "fixture"
reason = "Doctest fixtures"
"""
TEST_RULE = """
[classes.test]
code = true
description = "Python test sources and support"
checks = ["unit"]

[[rule]]
pattern = "tests/*.py"
class = "test"
reason = "Python test side"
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
TEST_ONLY_REASON = "test-only change: no production file changed, nothing to prove red"
ERT_SUITE = """
[checks.ert]
adapter = "elisp_tests"
tier = 1
enforcement = "enforced"
suite = "tests/suite.el"

[classes.suites]
code = true
description = "ERT suites and runners"
checks = ["ert"]

[[rule]]
pattern = "[!t]*.el"
class = "python"
reason = "ERT fixture sources"

[[rule]]
pattern = "tests/*.el"
class = "suites"
reason = "ERT test side"
"""
ERT_LAUNCHER = """\
(require 'ert)
(load (expand-file-name "a.el") nil t)
(load (expand-file-name "tests/cases.el") nil t)
(ert-run-tests-batch-and-exit t)
"""


def _check_with_classes(*classes: str) -> str:
    return CHECK.replace('["test"]', json.dumps(classes))


class FailsFirstTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        config = BASE_CONFIG.replace('["smoke"]', '["unit", "fails-first"]')
        self.write_config(config.replace('"*.py"\nclass', '"[!t]*.py"\nclass') + SUITE + CHECK + TEST_RULE)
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

    def test_cost_discovers_only_base_test_ids_without_execution(self) -> None:
        marker = self.base / "test-executed"
        historic_test = OLD_TEST.replace(
            "a.answer = 2", f"from pathlib import Path\n        Path({str(marker)!r}).touch()",
        )
        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + historic_test)
        self.commit_all()
        base = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + historic_test + NEW_TEST)
        context = fixture_context(root=self.repo, config=load_config(self.repo))
        known = fails_first.discover_base_ids(context, base, {"python_tests"})
        self.assertEqual(known, {"python_tests": {OLD_TEST_ID}})
        self.assertFalse(marker.exists())

    def test_class_named_tests_can_keep_base_files(self) -> None:
        config = self.read_file("quality-gate.toml").replace("[classes.python]", "[classes.tests]")
        config = config.replace('class = "python"', 'class = "tests"')
        self.write_config(config)
        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + OLD_TEST + NEW_TEST)
        self.add_file("a.py", "answer = 2\n")

        result = self.assert_passes(1)
        self.assertEqual(report_value(result, "measurement", "red_tests"), [TEST_ID])

    def test_harness_class_replays_support_files(self) -> None:
        config = self.read_file("quality-gate.toml").replace(CHECK, _check_with_classes("test", "harness"))
        config = config.replace('pattern = "tests/*.py"', 'pattern = "tests/test_*.py"')
        self.write_config(config + """
[classes.harness]
code = true
description = "Support for the test suite"
checks = ["unit"]

[[rule]]
pattern = "tests/support.py"
class = "harness"
reason = "Test support"
""")
        self.add_file("tests/support.py", "old_helper = 1\n")
        self.commit_all()
        self.base_sha = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("a.py", "answer = 2\n")
        self.add_file("tests/support.py", "new_helper = 2\n")
        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + "\nfrom support import new_helper\n"
                      + OLD_TEST + NEW_TEST.replace("a.answer", "new_helper"))

        result = self.check()
        self.assertEqual(result["outcome"], "fail", result)
        self.assertIs(report_value(result, "measurement", "test_only"), expr2=False)
        finding, = report_rows(result, "findings")
        self.assertEqual((finding["subject"], finding["status"]), (TEST_ID, "passed_on_base"))

    def test_doctest_reports_proved_red_and_passed_on_base(self) -> None:
        from quality_gate import suite_probe

        source = DOCTEST_FILE
        config = self.read_file("quality-gate.toml").replace(CHECK, _check_with_classes("test", "fixture"))
        self.write_config(config.replace(SUITE, DOCTEST_SUITE + DOCTEST_TEXT_RULE))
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

    def test_test_only_change_skips_replay_and_counts_changed_tests(self) -> None:
        from quality_gate import fails_first

        altered = OLD_TEST.replace("a.answer = 2", "self.assertEqual(a.answer, 1)")
        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + altered + GREEN_TEST)
        with mock.patch.object(fails_first._Suite, "replay", autospec=True,
                               side_effect=fails_first._Suite.replay) as replay:
            process, document = self.run_json("--only", "fails-first", "--diff-base", self.base_sha)

        result = self.check_by_id(document, "fails-first")
        self.assertEqual(result["outcome"], "pass", result)
        self.assertEqual(result["reason"], TEST_ONLY_REASON)
        self.assertIn(f"{TEST_ONLY_REASON} (1 new, 1 altered)", process.stderr)
        self.assertIs(report_value(result, "measurement", "test_only"), expr2=True)
        self.assertEqual(report_value(result, "measurement", "new_tests"), 1)
        self.assertEqual(report_value(result, "measurement", "altered_tests"), 1)
        self.assertEqual(report_value(result, "measurement", "proved_red"), 0)
        self.assertEqual(report_rows(result, "findings"), [])
        replay.assert_not_called()

    def test_test_changes_with_unclassified_docs_skip_replay(self) -> None:
        obsolete = self.add_file("docs/obsolete.txt", "Old documentation\n")
        self.commit_all()
        self.base_sha = self.git("rev-parse", "HEAD").stdout.strip()
        obsolete.unlink()
        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + OLD_TEST + GREEN_TEST)
        self.commit_all()

        result = self.assert_passes(1)
        self.assertEqual(result["reason"], TEST_ONLY_REASON)
        self.assertIs(report_value(result, "measurement", "test_only"), expr2=True)

    def test_test_changes_with_one_production_file_get_full_judgement(self) -> None:
        self.add_file("a.py", "answer = 2\n")
        altered = OLD_TEST.replace("a.answer = 2", "self.assertGreater(a.answer, 0)")
        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + altered + NEW_TEST)
        result = self.check()
        self.assertEqual(result["outcome"], "fail", result)
        self.assertEqual(result["reason"], "altered tests passed on the base")
        self.assertEqual(report_value(result, "measurement", "new_tests"), 1)
        self.assertEqual(report_value(result, "measurement", "altered_tests"), 1)
        self.assertEqual(report_value(result, "measurement", "red_tests"), [TEST_ID])
        finding, = report_rows(result, "findings")
        self.assertEqual((finding["subject"], finding["kind"]), (OLD_TEST_ID, "altered"))
        self.assertTrue(finding["blocking"])
        self.assertIs(report_value(result, "measurement", "test_only"), expr2=False)

    def test_added_subtest_assertion_passing_on_base_is_blocking(self) -> None:
        self.add_file("a.py", 'answer = int("1")\n')
        altered = OLD_TEST.replace(
            "        a.answer = 2",
            '        with self.subTest("existing behavior"):\n'
            "            self.assertEqual(a.answer, 1)\n"
            "        a.answer = 2",
        )
        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + altered)

        result = self.check()
        self.assertEqual(result["outcome"], "fail", result)
        self.assertIs(report_value(result, "measurement", "test_only"), expr2=False)
        self.assertEqual(report_value(result, "measurement", "new_tests"), 0)
        self.assertEqual(report_value(result, "measurement", "altered_tests"), 1)
        finding, = report_rows(result, "findings")
        self.assertEqual(finding["subject"], OLD_TEST_ID)
        self.assertEqual(finding["kind"], "altered")
        self.assertEqual(finding["status"], "passed_on_base")
        self.assertEqual(result["reason"], "altered tests passed on the base")

        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + altered + GREEN_TEST)
        result = self.check()
        self.assertEqual(result["reason"], "new and altered tests passed on the base")
        self.assertEqual([(row["subject"], row["kind"]) for row in report_rows(result, "findings")],
                         [(TEST_ID, "new"), (OLD_TEST_ID, "altered")])

        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + altered)
        self.commit_all(f"Document current behavior\n\nCharacterization-Test: {OLD_TEST_ID}")
        result = self.assert_passes(0)
        finding, = report_rows(result, "findings")
        self.assertEqual((finding["kind"], finding["status"]), ("altered", "exempted"))

    def test_altered_shell_doctest_and_new_example_are_reported(self) -> None:
        from quality_gate import suite_probe

        config = self.read_file("quality-gate.toml").replace(CHECK, _check_with_classes("test", "fixture"))
        self.write_config(config.replace(SUITE, DOCTEST_SUITE + DOCTEST_TEXT_RULE))
        setup = ">>> from a import answer\n"
        self.add_file(DOCTEST_FILE, setup + ">>> answer\n1\n")
        self.commit_all()
        self.base_sha = self.git("rev-parse", "HEAD").stdout.strip()

        self.add_file("a.py", "answer = 2\n")
        self.add_file(DOCTEST_FILE, setup + ">>> answer\n2\n>>> answer == 2\nTrue\n")
        result = self.assert_passes(1)
        self.assertEqual(report_value(result, "measurement", "altered_tests"), 1)
        details = report_rows(result, "measurement", "red_test_details")
        self.assertEqual([(row["subject"], row["kind"]) for row in details],
                         [(f"{DOCTEST_FILE}::2", "altered"), (f"{DOCTEST_FILE}::3", "new")])

        name = f"{DOCTEST_FILE}::1"
        source = ">>> True  # doctest: +ELLIPSIS\nTrue\n"
        self.add_file(DOCTEST_FILE, source)
        missing = "tests/missing.txt"
        with contextlib.chdir(self.repo):
            discovery = suite_probe._doctest_probe([DOCTEST_FILE, missing], None)
            replay = suite_probe._doctest_probe([DOCTEST_FILE], {name: DOCTEST_FILE})
        self.assertEqual(discovery["definitions"], {
            name: json.dumps(["True  # doctest: +ELLIPSIS\n", "True\n", None, {doctest.ELLIPSIS: True}]),
        })
        self.assertIn("FileNotFoundError", discovery["collection_errors"][missing])
        self.assertEqual(replay["definitions"], {})
        self.assertEqual(replay["outcomes"], {name: "passed"})

    def test_changed_tests_require_comparable_definitions_for_existing_ids(self) -> None:
        from quality_gate.fails_first import _changed_tests
        from quality_gate.test_results import SuiteEvidence

        files = dict.fromkeys((TEST_ID, OLD_TEST_ID, "unchanged", "seen"), TEST_FILE)
        definitions = {OLD_TEST_ID: "after", "unchanged": "same"}
        known = {OLD_TEST_ID: "before", "unchanged": "same", "seen": None}
        changed = _changed_tests(SuiteEvidence(files, {}, {}, definitions), known, {"seen"})
        self.assertEqual({name: test.kind for name, test in changed.items()},
                         {TEST_ID: "new", OLD_TEST_ID: "altered"})
        for before, after in ((None, definitions), ("before", {})):
            with self.subTest(before=before, after=after), self.assertRaisesRegex(
                MeasurementUnavailableError,
                f"no comparable test definition for {OLD_TEST_ID} in {TEST_FILE}",
            ):
                receipt = SuiteEvidence({OLD_TEST_ID: TEST_FILE}, {}, {}, after)
                _changed_tests(receipt, {OLD_TEST_ID: before}, set())

    def test_replay_evidence_distinguishes_startup_proofs_and_missing_results(self) -> None:
        from quality_gate import fails_first
        from quality_gate.test_results import Outcome, SuiteEvidence

        file, other = TEST_FILE, "tests/test_other.py"
        altered = fails_first._JudgedTest(OLD_TEST_ID, file, "altered")
        new = fails_first._JudgedTest(TEST_ID, other, "new")
        tests = {altered.name: altered, new.name: new}
        files = {altered.name: file, new.name: other}
        outcomes = {altered.name: Outcome.NOT_RUN, new.name: Outcome.FAILED}
        receipt = SuiteEvidence(files, outcomes, {"launcher.py": "startup failed"}, {})
        suite = mock.create_autospec(fails_first._Suite, instance=True)
        suite.name = "unit"
        suite.replay.return_value = receipt

        evidence = fails_first._Evidence()
        evidence.replay(fails_first._Replay(suite, tests, base_started=True), self.repo)
        suite.replay.assert_called_once_with(self.repo, files)
        self.assertEqual(evidence.red, {altered: "launcher.py: startup failed", new: None})
        self.assertEqual(evidence.errors, [])

        evidence = fails_first._Evidence()
        group = fails_first._Replay(suite, tests, base_started=True)
        evidence.record_suite(group, SuiteEvidence({new.name: file}, outcomes, {file: "load failed"}, {}))
        self.assertEqual(evidence.red, {altered: f"{file}: load failed"})
        self.assertEqual(evidence.errors, [f"new test {new.name}: missing result from defining file"])

        suite.replay.return_value = SuiteEvidence(files, {new.name: Outcome.PASSED}, {}, {})
        evidence = fails_first._Evidence()
        evidence.replay(fails_first._Replay(suite, tests, base_started=False), self.repo)
        self.assertEqual((evidence.red, evidence.findings, evidence.errors), ({}, [], []))
        evidence.replay(fails_first._Replay(suite, tests, None), self.repo)
        self.assertEqual(evidence.findings, [fails_first._finding(new)])
        self.assertEqual(evidence.errors, [f"altered test {altered.name}: missing result from defining file"])

    def test_evidence_lines_render_findings_startup_proofs_and_summary(self) -> None:
        from quality_gate import fails_first

        altered = fails_first._JudgedTest("a", TEST_FILE, "altered")
        new = fails_first._JudgedTest("b", TEST_FILE, "new")
        passing = fails_first._JudgedTest("c", TEST_FILE, "new")
        exempted = fails_first._JudgedTest("d", TEST_FILE, "altered")
        evidence = fails_first._Evidence()
        self.assertEqual(evidence.lines("check"), ["check: no new tests (0.000s)"])

        evidence.errors.append("missing receipt")
        evidence.unsupported.append("smoke")
        self.assertEqual(evidence.lines("check"), [
            "check: not measured (missing receipt)",
            "check: suite smoke not measured (no native suite driver)",
        ])

        evidence.counts.update({"new": 2, "altered": 2})
        evidence.findings[:] = [fails_first._finding(exempted, "abc"), fails_first._finding(passing)]
        evidence.red.update({new: 'could not load "café"', altered: None})
        evidence.duration_seconds = 1.25
        self.assertEqual(evidence.lines("check"), [
            "check: new test c passed on the base",
            "check: altered test d exempted by abc",
            "check: not measured (missing receipt)",
            "check: altered test a proved red",
            'check: new test b proved red by overlay startup failure: "could not load \\"café\\""',
            "check: 2 new tests, 2 altered tests, 2 proved red (1.250s)",
            "check: suite smoke not measured (no native suite driver)",
        ])

    def test_characterization_trailer_exempts_one_test(self) -> None:
        self.add_file("a.py", 'answer = int("1")\n')
        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + OLD_TEST + GREEN_TEST)
        self.commit_all(f"Document current behavior\n\nCharacterization-Test: {TEST_ID}")
        commit = self.git("rev-parse", "HEAD").stdout.strip()
        result = self.assert_passes(1)
        self.assertIs(report_value(result, "measurement", "test_only"), expr2=False)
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

    def test_python_replays_candidate_importers_support_and_fixture_deletion(self) -> None:
        config = self.read_file("quality-gate.toml").replace(
            CHECK, _check_with_classes("test", "harness-data"),
        )
        fixture_rule = DOCTEST_TEXT_RULE.replace('"fixture"', '"harness-data"').replace(
            "[classes.fixture]", "[classes.harness-data]",
        )
        self.write_config(config + fixture_rule.replace("*.txt", "obsolete.txt"))
        self.add_file("tests/obsolete.txt", "old fixture\n")
        self.add_file("tests/test_a.py", "from test_b import old_value as value\n")
        source = "tests/test_b.py"
        old_test = PYTHON_TEST_HEADER + (
            "class Cases(unittest.TestCase):\n"
            "    def test_old(self):\n        pass\n"
        )
        self.add_file(source, old_test + "\nold_value = 1\n")
        self.add_file("tests/support.py", "def old_helper():\n    return 1\n")
        self.commit_all()
        self.base_sha = self.git("rev-parse", "HEAD").stdout.strip()
        self.write_config(config + fixture_rule.replace("*.txt", "current.txt"))
        (self.repo / "tests/obsolete.txt").unlink()
        self.add_file("tests/current.txt", "candidate fixture\n")
        self.add_file("tests/test_a.py", "from test_b import new_value as value\n")
        self.add_file("tests/support.py", "def new_helper():\n    return 2\n")
        self.add_file("a.py", "answer = 2\n")
        self.add_file(source, old_test + """
    def test_new(self):
        try:
            from test_a import value
        except ImportError as error:
            self.skipTest(str(error))
        fixture = pathlib.Path("tests/current.txt")
        if not fixture.is_file() or pathlib.Path("tests/obsolete.txt").exists():
            self.skipTest("candidate fixtures were not replayed")
        if not hasattr(support, "new_helper") or value != support.new_helper():
            self.skipTest("candidate test support was not replayed")
        if fixture.read_text().strip() != "candidate fixture":
            self.skipTest("candidate fixture was not replayed")
        self.assertEqual(a.answer, value)

import a
import support
new_value = 2
""")
        for run in (None, ["{python}", "-m", "unittest", "discover", "-s", "tests"]):
            with self.subTest(run=run):
                if run is not None:
                    self.write_config(self.config_path.read_text(encoding="utf-8").replace(
                        json.dumps(["{python}", str(SHARDS), "-s", "tests"]), json.dumps(run),
                    ))
                result = self.assert_passes(1)
                self.assertEqual(report_value(result, "measurement", "red_tests"), ["test_b.Cases.test_new"])
                self.assertEqual(report_value(result, "measurement", "startup_proofs"), {})

    def test_legacy_base_uses_current_rules_for_fixture_deletions(self) -> None:
        config = self.read_file("quality-gate.toml")
        base_config = config.replace('test_classes = ["test"]\n', "")
        self.write_config(base_config + DOCTEST_TEXT_RULE.replace('class = "fixture"', 'class = "doc"'))
        self.add_file("tests/obsolete.txt", "obsolete fixture\n")
        self.commit_all()
        self.base_sha = self.git("rev-parse", "HEAD").stdout.strip()

        self.write_config(config.replace(CHECK, _check_with_classes("test", "fixture")) + DOCTEST_TEXT_RULE)
        (self.repo / "tests/obsolete.txt").unlink()
        self.add_file("tests/current.txt", "current fixture\n")
        self.add_file("a.py", "answer = 2\n")
        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + OLD_TEST + """
    def test_new(self):
        if pathlib.Path("tests/obsolete.txt").exists():
            self.skipTest("obsolete fixture was replayed")
        self.assertEqual(a.answer, 2)
""")

        result = self.assert_passes(1)
        self.assertEqual(report_value(result, "measurement", "red_tests"), [TEST_ID])

    def test_defining_file_import_error_marks_each_new_test_red(self) -> None:
        self.add_replay_fixture()
        self.add_file("new_module.py", "def new_helper():\n    return 2\n")
        source = "tests/test_b.py"
        self.add_file(source, self.read_file(source) + "\n    def test_one(self):\n"
                      "        self.assertEqual(new_helper(), 2)\n"
                      "\n    def test_two(self):\n        self.assertEqual(new_helper(), 2)\n"
                      "\nfrom new_module import new_helper\n")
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
        self.add_file("a.py", "answer = 2\n")
        process, document = self.run_json("--only", "fails-first", "--diff-base", self.base_sha)
        result = self.check_by_id(document, "fails-first")
        self.assertEqual(result["outcome"], "pass", result)
        self.assertIn("no new tests", process.stderr)
        self.assertEqual(report_value(result, "measurement", "new_tests"), 0)
        self.assertEqual(report_value(result, "measurement", "altered_tests"), 0)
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

    def test_base_discovery_retains_successful_suites_and_failed_loads(self) -> None:
        from quality_gate import fails_first, python_tests
        from quality_gate.adapters import load_config
        from quality_gate.languages import SuiteDriver
        from quality_gate.policy import read_policy

        config = load_config(self.repo)
        suite = config.checks["unit"]
        driver = SuiteDriver(suite.adapter, python_tests.probe_suite)
        policy = fails_first._SuitePolicy({suite.adapter: driver})
        raw = read_policy(self.config_path).document
        discovery = policy.discover_base(self.config_path, raw)
        self.assertEqual(discovery.started, {(suite.adapter, "unit"): True})
        definition = "    def test_old(self):\n        a.answer = 2\n"
        self.assertEqual(discovery.seen[suite.adapter], {OLD_TEST_ID: definition})

        self.add_file("tests/test_broken.py", 'raise ImportError("base helper is missing")\n')
        discovery = policy.discover_base(self.config_path, raw)
        self.assertEqual(discovery.started, {(suite.adapter, "unit"): False})
        self.assertEqual(set(discovery.seen[suite.adapter]), {OLD_TEST_ID})
        self.assertIn("base helper is missing", "".join(discovery.errors))

    def test_shell_summary_is_reported_as_not_measured(self) -> None:
        self.write_config(BASE_CONFIG + _check_with_classes("python"))
        result = self.check()
        self.assertEqual(result["outcome"], "unsupported", result)
        self.assertEqual(report_value(result, "measurement", "unmeasured_suites"), ["smoke"])

    def use_ert(self) -> None:
        config = self.read_file("quality-gate.toml").replace(CHECK, _check_with_classes("test", "suites"))
        self.write_config(config + ERT_SUITE)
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

    def test_altered_ert_definition_is_replayed(self) -> None:
        self.use_ert()
        self.add_file("a.el", "(setq gpw-answer 2)\n")
        self.add_file("tests/cases.el", "\n(ert-deftest gpw-old () (should (= gpw-answer 2)))\n")
        result = self.assert_passes(0)
        self.assertEqual(report_value(result, "measurement", "altered_tests"), 1)
        self.assertEqual(report_value(result, "measurement", "red_tests"), ["gpw-old"])

    def test_ert_replays_a_new_defining_file_even_if_the_base_launcher_did_not_load_it(self) -> None:
        self.use_ert()
        self.add_file("a.el", "(setq gpw-answer 2)\n")
        load_new = '(load (expand-file-name "tests/new.el") nil t)\n'
        self.add_file("tests/suite.el", ERT_LAUNCHER.replace("(ert-run-tests", load_new + "(ert-run-tests"))
        self.add_file("tests/new.el", "(ert-deftest gpw-new () (should (= gpw-answer 2)))\n")
        result = self.assert_passes(1)
        self.assertEqual(report_value(result, "measurement", "red_tests"), ["gpw-new"])

    def test_ert_replays_the_renamed_constant_and_suite_runner(self) -> None:
        self.use_ert()
        source = "tests/cases.el"
        previous = "emacs-test-edgui1-views"
        renamed = "emacs-workbench-tests-edgui1-views"
        launcher = ERT_LAUNCHER.replace(
            "(ert-run-tests",
            f'(unless {previous} (error "no views"))\n'
            '(load (expand-file-name "tests/unchanged.el") nil t)\n'
            "(unless (ert-test-boundp 'gpw-unselected) (error \"test support did not load\"))\n"
            "(ert-run-tests",
        )
        self.add_file("tests/suite.el", launcher)
        self.add_file(source, f"(defconst {previous} '(workbench))\n" + self.read_file(source))
        self.add_file("tests/unchanged.el", "(ert-deftest gpw-unselected () (setq gpw-answer 2))\n")
        self.commit_all()
        self.base_sha = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("tests/suite.el", launcher.replace(previous, renamed))
        self.add_file(source, self.read_file(source).replace(previous, renamed)
                      + "(ert-deftest gpw-new () (should (= gpw-answer 2)))\n")
        self.add_file("a.el", "(setq gpw-answer 2)\n")
        result = self.assert_passes(1)
        self.assertEqual(report_value(result, "measurement", "red_tests"), ["gpw-new"])
        self.assertEqual(report_value(result, "measurement", "startup_proofs"), {})

    def test_ert_load_error_in_a_defining_file_is_red(self) -> None:
        self.use_ert()
        self.add_file("new.el", "(setq gpw-new-answer 2)\n")
        old = self.read_file("tests/cases.el")
        self.add_file("tests/cases.el", old + '(load (expand-file-name "new.el") nil t)\n'
                      "(ert-deftest gpw-new () (should (= gpw-new-answer 2)))\n")
        result = self.assert_passes(1)
        self.assertEqual(report_value(result, "measurement", "red_tests"), ["gpw-new"])

    def test_ert_missing_base_production_proves_suite_red(self) -> None:
        self.use_ert()
        self.add_file("new.el", "(setq gpw-new-answer 2)\n")
        source = "tests/cases.el"
        self.add_file(source, self.read_file(source)
                      + "(ert-deftest gpw-new () (should (= gpw-answer 1)))\n"
                      "(ert-deftest gpw-other () (should (= gpw-answer 1)))\n")
        self.add_file("tests/suite.el", ERT_LAUNCHER.replace(
            "(ert-run-tests", '(load (expand-file-name "new.el") nil t)\n(ert-run-tests',
        ))
        process, document = self.run_json("--only", "fails-first", "--diff-base", self.base_sha)
        result = self.check_by_id(document, "fails-first")
        self.assertEqual(result["outcome"], "pass", result)
        self.assertEqual(report_value(result, "measurement", "new_tests"), 2)
        self.assertEqual(report_value(result, "measurement", "red_tests"), ["gpw-new", "gpw-other"])
        for name in ("gpw-new", "gpw-other"):
            with self.subTest(name=name):
                prefix = f"check: fails-first: new test {name} proved red by overlay startup failure: "
                quote = next((line.removeprefix(prefix) for line in process.stderr.splitlines()
                              if line.startswith(prefix)), "")
                self.assertRegex(quote, r'^"<suite startup>: .*new\.el"$')
                self.assertEqual(
                    json.loads(quote), report_text(result, "measurement", "startup_proofs", name),
                )

    def test_ert_base_and_replay_startup_failures_are_both_reported(self) -> None:
        self.use_ert()
        self.add_file("tests/suite.el", '(error "historical suite failed to start")\n')
        self.commit_all()
        self.base_sha = self.git("rev-parse", "HEAD").stdout.strip()

        self.add_file("a.el", "(setq gpw-answer 2)\n")
        self.add_file("tests/suite.el", ERT_LAUNCHER.replace(
            "(ert-run-tests",
            '(unless (= gpw-answer 2) (error "overlay suite failed to start"))\n(ert-run-tests',
        ))
        self.add_file("tests/cases.el", "(ert-deftest gpw-new () (should (= gpw-answer 2)))\n")
        result = self.check()
        self.assertEqual((result["execution"], result["outcome"]), ("not_run", "unsupported"), result)
        reason = report_text(result, "reason")
        self.assertIn("historical suite failed to start", reason)
        self.assertIn("overlay suite failed to start", reason)
        self.assertEqual(report_value(result, "measurement", "proved_red"), 0)

    def test_ert_startup_failure_requires_a_matching_base_suite(self) -> None:
        self.use_ert()
        config = self.config_path.read_text(encoding="utf-8")
        self.write_config(config.replace("[checks.ert]", "[checks.editor]").replace('["ert"]', '["editor"]'))
        self.add_file("tests/cases.el", "(ert-deftest gpw-new () (should t))\n")
        self.add_file("a.el", "(setq gpw-answer 2)\n")
        self.add_file("tests/suite.el", ERT_LAUNCHER.replace(
            "(ert-run-tests",
            '(unless (= gpw-answer 2) (error "requires new production code"))\n(ert-run-tests',
        ))
        result = self.check()
        self.assertEqual((result["execution"], result["outcome"]), ("not_run", "unsupported"), result)
        reason = report_text(result, "reason")
        self.assertIn("no matching suite on the unmodified base", reason)
        self.assertIn("requires new production code", reason)
        self.assertEqual(report_value(result, "measurement", "proved_red"), 0)

        self.add_file("tests/suite.el", ERT_LAUNCHER)
        result = self.check()
        self.assertEqual(result["outcome"], "fail", result)
        finding, = report_rows(result, "findings")
        self.assertEqual((finding["subject"], finding["status"]), ("gpw-new", "passed_on_base"))

    def test_replay_probe_without_a_receipt_is_not_measured(self) -> None:
        from quality_gate import fails_first

        self.add_file("a.py", "answer = 2\n")
        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + OLD_TEST + NEW_TEST)
        with mock.patch.object(fails_first._Suite, "replay", side_effect=OSError("probe timed out")):
            result = self.check()
        self.assertEqual((result["execution"], result["outcome"]), ("not_run", "unsupported"), result)
        self.assertIs(report_value(result, "measurement", "test_only"), expr2=False)
        self.assertIn("suite unit overlay replay: probe timed out", report_text(result, "reason"))
        self.assertEqual(report_value(result, "measurement", "proved_red"), 0)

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
        self.assertEqual(replay["definitions"], {})
        self.assertEqual(discovery["definitions"], {
            OLD_TEST_ID: OLD_TEST[OLD_TEST.index("    def test_old"):], TEST_ID: NEW_TEST.lstrip("\n"),
        })
        self.assertIn("tests/test_broken.py", discovery["collection_errors"])
        duplicate: list[list[object]] = [
            [0, TEST_ID, "failure"],
            [1, TEST_ID, "passed"],
            [2, TEST_ID, "error"],
        ]
        self.assertEqual(test_shards._unittest_replay_outcomes(duplicate), {TEST_ID: "passed"})

    def test_unittest_and_sharder_startup_errors_are_reported(self) -> None:
        from quality_gate import test_shards

        with contextlib.chdir(self.repo):
            launches = (("unittest", ["discover", "-s", "absent"]), ("shards", ["-s", "absent"]))
            for kind, arguments in launches:
                with self.subTest(kind=kind):
                    report = test_shards._unittest_probe(kind, arguments, None)
                    self.assertEqual(report["tests"], {})
                    self.assertIn("absent", report["collection_errors"]["<suite startup>"])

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

    def test_fails_first_policy_validates_test_classes(self) -> None:
        from quality_gate.adapters import ConfigError, load_config
        from quality_gate.fails_first import _FailsFirstSpec

        config = self.read_file("quality-gate.toml")
        cases = (
            ('', "missing"),
            ('test_classes = []', "[]"),
            ('test_classes = "test"', "'test'"),
            ('test_classes = { selected = "test" }', "{'selected': 'test'}"),
            ('test_classes = [42]', "42"),
        )
        for declaration, value in cases:
            with self.subTest(declaration=declaration):
                self.write_config(config.replace('test_classes = ["test"]', declaration))
                with self.assertRaises(ConfigError) as raised:
                    load_config(self.repo)
                self.assertIn("checks.fails-first.test_classes", str(raised.exception))
                self.assertIn(value, str(raised.exception))

        self.write_config(config.replace(CHECK, _check_with_classes("test", "unknown")))
        parsed = load_config(self.repo)
        spec = parsed.checks["fails-first"].spec
        assert isinstance(spec, _FailsFirstSpec)
        expected = (
            "checks.fails-first.test_classes: expected a non-empty list of declared class names, "
            "got unknown classes ['unknown']"
        )
        with self.assertRaises(ConfigError) as raised:
            spec.require_classes(parsed, "fails-first")
        self.assertIn(expected, str(raised.exception))

        result = self.run_qg("check", "--only", "fails-first", "--diff-base", self.base_sha)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn(expected, result.stderr)

    def test_pytest_probe_preserves_parametrized_ids_and_collection_errors(self) -> None:
        from quality_gate import suite_probe

        name = "tests/test_feature.py::test_answer[2]"
        other = "tests/test_feature.py::test_answer[3]"
        source = self.repo / TEST_FILE

        def answer() -> int:
            return 2

        def pytest_main(argv: list[str], *, plugins: list[suite_probe._PytestProbe]) -> int:
            probe, = plugins
            items = [SimpleNamespace(nodeid=item, path=source, function=answer) for item in (name, other)]
            config = SimpleNamespace(option=SimpleNamespace(), args=["tests"], rootpath=self.repo)
            session = SimpleNamespace(items=items, config=config)
            probe.pytest_sessionstart(session)
            if "--collect-only" in argv:
                probe.pytest_collection_finish(session)
                return 0
            self.assertIn("--continue-on-collection-errors", argv)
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
            discovery = suite_probe._pytest_probe([], None)
            evidence = suite_probe._pytest_probe([], {name: TEST_FILE})
        self.assertEqual(discovery["definitions"], dict.fromkeys(
            (name, other), "        def answer() -> int:\n            return 2\n",
        ))
        self.assertEqual(evidence["outcomes"], {name: "failed"})
        self.assertEqual(evidence["collection_errors"], {TEST_FILE: "import"})

    def test_pytest_distinguishes_startup_errors_from_incomplete_runs(self) -> None:
        from quality_gate import suite_probe

        probe = suite_probe._PytestProbe({TEST_ID: TEST_FILE})
        probe.check_completion(4, "  could not load conftest  ")
        self.assertEqual(probe.errors, {"<suite startup>": "could not load conftest"})
        probe.check_completion(2, "interrupted by collection failure")
        self.assertEqual(probe.errors, {"<suite startup>": "could not load conftest"})
        probe.collected = True
        with self.assertRaisesRegex(ValueError, r"could not start or complete \(exit 3\)"):
            probe.check_completion(3, "")


if __name__ == "__main__":
    unittest.main()
