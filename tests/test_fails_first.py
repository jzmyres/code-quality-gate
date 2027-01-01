"""Exercise failing-first through the configured adapter in a real Git repository."""

import contextlib
import json
import subprocess
import sys
import tempfile
from collections.abc import Generator, Sequence
from dataclasses import replace
from pathlib import Path
import tomllib
import unittest
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable, override
from unittest import mock

from support_pytest import create_pytest_venv, pytest_probes_in_process
from support_suite_evidence import judged, named, named_evidence, named_report, selection, suite_evidence

from quality_gate import checks, fails_first
from quality_gate.adapter_core import AdapterContext
from quality_gate.adapters import ADAPTERS, load_config
from quality_gate.files import MeasurementUnavailableError, Repository
from quality_gate.gate_result import project_repository_map, write_repository_map
from quality_gate.runner import RunResult
from quality_gate.test_results import SuiteEvidence
from support import (
    BASE_CONFIG,
    PARTIAL_EXIT,
    _FixtureSources,
    GATE,
    PYTHON_TEST_HEADER,
    SHARD_COMMAND,
    DrivenClock,
    FixtureCase,
    caller_environment,
    fixture_context,
    output,
    report_field,
    report_object,
    report_rows,
    report_text,
    report_value,
)

if TYPE_CHECKING:
    from quality_gate.run_state import Occurrence

__all__ = ()

CHECK = """
[checks.fails-first]
adapter = "fails_first"
"""
SUITE = r"""
[checks.unit]
adapter = "tests"
[checks.unit.python]
run = @RUN@
""".replace("@RUN@", SHARD_COMMAND)
TEST_FILE = "tests/test_feature.py"
TEST_ID = "test_feature.Feature.test_new"
OLD_TEST_ID = "test_feature.Feature.test_old"
OLD_TEST = """
import a

class Feature(unittest.TestCase):
    def setUp(self):
        self.assertTrue(a.answer in (1, 2))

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
adapter = "tests"
[checks.ert.lisp]
suite = "tests/suite.el"

"""
ERT_LAUNCHER = """\
(require 'ert)
(load (expand-file-name "a.el") nil t)
(load (expand-file-name "tests/cases.el") nil t)
(ert-run-tests-batch-and-exit t)
"""
REFACTOR_SUBJECT = "refactor (move the answer)"
FIX_SUBJECT = "fix (adjust the answer)"
PYTEST_FILE = "tests/test_value.py"
PYTEST_TEST_ID = f"{PYTEST_FILE}::test_value"
PYTEST_NEW_ID = f"{PYTEST_FILE}::test_new"
PYTEST_EQUAL = "import a\n\n\ndef test_value() -> None:\n    assert a.value() == 0\n"
PYTEST_AT_LEAST = PYTEST_EQUAL.replace("== 0", ">= 0")
PYTEST_NEW = "import a\n\n\ndef test_new() -> None:\n    assert a.value() == 1\n"
SHARED_CASE = """
import a

NAME = "test_answer#2"

class Shared(unittest.TestCase):
    def __init__(self, name, expected=(1, 2)):
        super().__init__(name)
        self.expected = expected

    def answer(self):
        with open("@RUNS@", "a", encoding="utf-8") as log:
            print(self.expected, file=log)
        self.assertIn(a.answer, self.expected)

setattr(Shared, NAME, Shared.answer)
"""
PHASED_CASES = """
import functools
from unittest import mock
import a

def wrapped(function):
    @functools.wraps(function)
    def call(*args):
        return function(*args)
    return call

class WrappedSetup(unittest.TestCase):
    @wrapped
    def setUp(self):
        self.assertEqual(a.answer, 2)

    @wrapped
    def test_new(self):
        self.assertTrue(a.answer)

class PatchedSetup(unittest.TestCase):
    @mock.patch("os.sep", "/")
    def setUp(self):
        self.assertEqual(a.answer, 2)

    @mock.patch("os.sep", "/")
    def test_new(self):
        self.assertTrue(a.answer)

class WrappedCleanup(unittest.TestCase):
    @wrapped
    def tearDown(self):
        self.assertEqual(a.answer, 2)

    @wrapped
    def test_new(self):
        self.assertTrue(a.answer)

class PatchedCleanup(unittest.TestCase):
    @mock.patch("os.sep", "/")
    def tearDown(self):
        self.assertEqual(a.answer, 2)

    @mock.patch("os.sep", "/")
    def test_new(self):
        self.assertTrue(a.answer)

class AddedCleanup(unittest.TestCase):
    def test_new(self):
        self.addCleanup(self.assertEqual, a.answer, 2)
        self.assertTrue(a.answer)
"""
BODY_CASES = """
import traceback
import a

def check_answer(case):
    case.assertEqual(a.answer, 2)

class Helper(unittest.TestCase):
    def setUp(self):
        names = [frame.name for frame in traceback.extract_stack()]
        self.assertEqual(names[-3:], ["run", "_callSetUp", "setUp"])

    def test_new(self):
        check_answer(self)

class Subtest(unittest.TestCase):
    def test_new(self):
        with self.subTest("answer"):
            self.assertEqual(a.answer, 2)
"""
FAILED_SUBTESTS = """
    def test_new(self):
        with self.subTest("one"):
            self.assertEqual(a.answer, 2, "first line\\nfirst detail")
        with self.subTest("two"):
            self.assertEqual(a.answer, 2, "second line\\nsecond detail")
"""


class FailsFirstTests(FixtureCase):
    def candidate_context(self) -> AdapterContext:
        config = load_config(self.repo)
        files = [entry.path for entry in Repository(self.repo).entries()]
        return fixture_context(
            root=self.repo, config=config, check=config.checks["fails-first"],
            sources=_FixtureSources(inventory_files=files),
        )

    def discovery_scope(self) -> contextlib.AbstractContextManager[None]:
        from quality_gate.run_state import inventory_scope
        return inventory_scope(self.repo, [entry.path for entry in Repository(self.repo).entries()])

    @override
    def setUp(self) -> None:
        super().setUp()
        config = BASE_CONFIG.replace('["smoke"]', '["unit", "fails-first"]')
        self.write_config(config + SUITE + CHECK)
        self.add_file("a.py", "answer = 1\n")
        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + OLD_TEST)
        self.commit_all()
        self.base_sha = self.git("rev-parse", "HEAD").stdout.strip()

    def check(self) -> dict[str, object]:
        process, document = self.run_json("--only", "fails-first", "--diff-base", self.base_sha)
        self.assertIn("checks", document, process.stderr)
        return self.check_by_id(document, "fails-first")

    def assert_passes(self, count: int) -> dict[str, object]:
        with DrivenClock(step=1e-6).driving():
            result = self.check()
        self.assertEqual(result["outcome"], "pass", result)
        self.assertEqual(report_value(result, "measurement", "new_tests"), count)
        self.assertGreater(report_field(result, float, "duration_seconds"), 0)
        return result

    def test_standard_and_findings_state_when_an_existing_test_may_change(self) -> None:
        """Print the rules on existing tests before any change and under a fails-first finding."""
        standard = self.run_qg("standard")
        self.add_file("a.py", 'answer = int("1")\n')
        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + OLD_TEST + GREEN_TEST)
        process, _ = self.run_json("--only", "fails-first", "--diff-base", self.base_sha)
        self.assertIn(f"new test {TEST_ID} passed on the base", process.stderr)
        for printed in (standard.stdout, process.stderr):
            for rule in (
                "An existing test's setup changes only where the change makes that setup invalid input, "
                "and only as far as makes it valid again.",
                "An existing assertion changes only where it states behaviour the change replaces, and the "
                "changed test then fails on the base; every other assertion stays.",
                "A test whose only subject is a removed mechanism is deleted with it.",
            ):
                self.assertIn(rule, printed)

    def judge_commit_kind(
        self, subject: str, *, assertion: str = "passing", ert: bool = False,
        dirty: str | None = None, later_commit: str | None = None,
    ) -> tuple[dict[str, object], str]:
        language = "el" if ert else "py"
        production = f"a.{language}"
        old = "tests/cases.el" if ert else TEST_FILE
        old_test = (
            "(ert-deftest gpw-old () (let ((answer gpw-answer)) (should (memq answer '(1 2)))))\n"
            if ert else PYTHON_TEST_HEADER + OLD_TEST.replace(
                "a.answer = 2", "answer = a.answer\n        self.assertIn(answer, (1, 2))",
            )
        )
        if ert:
            self.use_ert()
        self.add_file(old, old_test)
        self.commit_all()
        self.base_sha = self.git("rev-parse", "HEAD").stdout.strip()

        answer = 2 if assertion == "failing" else 1
        moved = "moved_answer" if assertion == "import" else "_moved_answer"
        source = (
            f"(setq gpw-answer {answer})\n(defun gpw--moved-answer () gpw-answer)\n"
            if ert else f"answer = {answer}\n{moved} = answer\n"
        )
        self.add_file(production, source)
        if assertion == "setup":
            if ert:
                test = old_test.replace("((answer gpw-answer))", "((answer (identity gpw-answer)))")
                test = test.replace("(memq answer '(1 2))", "(memq\n  answer  '(1 2))")
            else:
                test = old_test.replace("answer = a.answer", 'answer = int("1")')
                test = test.replace(
                    "self.assertIn(answer, (1, 2))", "self.assertIn(\n            answer, (1, 2),\n        )",
                )
        else:
            if ert:
                value = "(gpw--moved-answer)" if assertion == "missing" else "gpw-answer"
                test = old_test + f"(ert-deftest gpw-new () (should (= {value} {answer})))\n"
            else:
                value = f"a.{moved}" if assertion == "missing" else "a.answer"
                test = old_test + NEW_TEST.replace("a.answer, 2", f"{value}, {answer}")
                if assertion == "import":
                    test += f"\nfrom a import (\n    answer,\n    {moved} as moved,\n)\n"
                elif assertion == "load_error":
                    test += (f'\nif not hasattr(a, "{moved}"):\n'
                             '    raise ValueError("base setup failed")\n')
        self.add_file(old, test)
        self.commit_all(subject)
        if later_commit:
            self.add_file("b.py", "answer = 3\n")
            self.commit_all(later_commit)
        if dirty == "untracked":
            self.add_file("b.py", "answer = 3\n")
        elif dirty:
            self.add_file(production, source + "\n")
            if dirty == "staged":
                self.git("add", production)
        process, document = self.run_json("--only", "fails-first", "--diff-base", self.base_sha)
        self.assertIn("checks", document, process.stderr)
        return self.check_by_id(document, "fails-first"), process.stderr

    def assert_preserving_pass(self, *, ert: bool = False) -> None:
        result, output = self.judge_commit_kind(REFACTOR_SUBJECT, ert=ert)
        self.assertEqual(result["outcome"], "pass", result)
        self.assertEqual(report_value(result, "measurement", "commit_kind"), "preserving")
        self.assertEqual(report_value(result, "measurement", "proved_red"), 0)
        finding, = report_rows(result, "findings")
        self.assertIn("passed on the base", str(finding.get("diagnostic", "")))
        self.assertNotIn("passed on the base", output)

    def test_passing_replay_reports_its_temporary_entry(self) -> None:
        self.add_file("a.py", 'answer = int("1")\n')
        test = GREEN_TEST + (
            "        import tempfile, pathlib\n"
            "        (pathlib.Path(tempfile.gettempdir()) / 'replay.log').touch()\n"
        )
        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + OLD_TEST + test)
        self.commit_all(REFACTOR_SUBJECT)
        check = self.check()
        self.assertEqual(check["outcome"], "fail", check)
        findings = [row for row in report_rows(check, "findings") if row["blocking"]]
        self.assertEqual([row["subject"] for row in findings], ["replay.log"])
        self.assertEqual(findings[0]["rule"], "fails_first/leftover")
        self.assertIn("unit", report_text(check, "reason"))
        self.assertIn("replay", report_text(check, "reason"))

    def test_refactor_accepts_a_new_test_passing_on_base(self) -> None:
        self.assert_preserving_pass()

    def test_refactor_label_is_owned_by_the_gate(self) -> None:
        from quality_gate.languages import Languages
        from quality_gate.policy import ConfigDocument

        shipped = GATE / "quality-gate.toml"
        declaration = CHECK.replace("checks.fails-first", "checks.label")
        document = ConfigDocument(shipped, shipped.read_bytes() + (SUITE + declaration).encode())
        config = load_config(GATE, document)
        context = fixture_context(root=self.repo, config=config, check=config.checks["label"])
        drivers = Languages(context.language_drivers).suites()
        suites, _ = fails_first._configured_suites(config, drivers)
        self.add_file("a.py", 'answer = int("1")\n')
        self.commit_all(REFACTOR_SUBJECT)
        evidence = fails_first._measure(context, self.base_sha, suites)
        self.assertTrue(evidence.preserving, evidence.errors)

    def test_ert_refactor_accepts_a_new_test_passing_on_base(self) -> None:
        self.assert_preserving_pass(ert=True)

    def assert_hidden_behaviour_change(self, name: str, *, ert: bool = False) -> None:
        result, output = self.judge_commit_kind(REFACTOR_SUBJECT, assertion="failing", ert=ert)
        self.assertEqual(result["outcome"], "fail", result)
        finding, = report_rows(result, "findings")
        self.assertEqual((finding["subject"], finding["status"], finding["blocking"]),
                         (name, "hidden_behaviour_change", True))
        self.assertIn("preserving", output)
        self.assertIn(name, output)

    def test_refactor_refuses_an_assertion_failure_on_base(self) -> None:
        self.assert_hidden_behaviour_change(TEST_ID)

    def test_ert_refactor_refuses_an_assertion_failure_on_base(self) -> None:
        self.assert_hidden_behaviour_change("gpw-new", ert=True)

    def assert_missing_definition(self, name: str, *, ert: bool = False) -> None:
        result, output = self.judge_commit_kind(REFACTOR_SUBJECT, assertion="missing", ert=ert)
        self.assertEqual(result["outcome"], "pass", result)
        self.assertEqual(report_value(result, "measurement", "proved_red"), 0)
        finding, = report_rows(result, "findings")
        self.assertEqual((finding["subject"], finding["status"], finding["blocking"]),
                         (name, "not_runnable_on_base", False))
        self.assertIn(f"{name} not runnable on the base", str(finding.get("diagnostic", "")))
        self.assertNotIn(f"{name} not runnable on the base", output)

    def test_refactor_allows_a_missing_definition_on_base(self) -> None:
        self.assert_missing_definition(TEST_ID)

    def test_ert_refactor_allows_a_missing_definition_on_base(self) -> None:
        self.assert_missing_definition("gpw-new", ert=True)

    def preserve(
        self,
        before: dict[str, str],
        after: dict[str, str],
        modes: dict[str, int] | None = None,
        *,
        tools_dir: Path | None = None,
    ) -> tuple[dict[str, object], str]:
        """Judge a refactor that replaces the files BEFORE with the files AFTER."""
        selected = modes or {}
        for path, source in before.items():
            self.add_file(path, source).chmod(selected.get(path, 0o644))
        self.commit_all()
        self.base_sha = self.git("rev-parse", "HEAD").stdout.strip()
        for path in before.keys() - after.keys():
            (self.repo / path).unlink()
        for path, source in after.items():
            self.add_file(path, source).chmod(selected.get(path, 0o644))
        self.commit_all(REFACTOR_SUBJECT)
        process, document = self.run_json(
            "--only", "fails-first", "--diff-base", self.base_sha, tools_dir=tools_dir,
        )
        return self.check_by_id(document, "fails-first"), process.stderr

    def refactor_sources(
        self, source: str, before: str, after: str, test_file: str, test: str,
    ) -> dict[str, object]:
        result, _ = self.preserve({source: before}, {source: after, test_file: test})
        return result

    def test_refactor_refuses_a_dict_to_dataclass_behaviour_change(self) -> None:
        before = 'def result():\n    return {"field": 1}\n'
        after = ("from dataclasses import dataclass\n\n@dataclass\nclass _Result:\n"
                 "    field: int = 1\n\ndef result():\n    return _Result()\n")
        test = "import unittest\nimport a\n\nclass Feature(unittest.TestCase):\n"
        test += NEW_TEST.replace("a.answer, 2", "a.result().field, 1")
        result = self.refactor_sources("a.py", before, after, TEST_FILE, test)
        self.assertEqual(result["outcome"], "fail", result)
        finding, = report_rows(result, "findings")
        self.assertEqual((finding["subject"], finding["status"]), (TEST_ID, "hidden_behaviour_change"))

    def test_refactor_reports_a_python_definition_read_error(self) -> None:
        test = PYTHON_TEST_HEADER + OLD_TEST + NEW_TEST
        result = self.refactor_sources("broken.py", "value = 1\n", "def broken(:\n", TEST_FILE, test)
        self.assertEqual(result["outcome"], "error", result)
        self.assertIn("cannot read broken.py:", report_text(result, "diagnostics", "error"))

    def test_refactor_blocks_new_python_functions_methods_and_classes(self) -> None:
        before = "class Result:\n    pass\n"
        after = ("class Result:\n    def value(self):\n        return 1\n\n"
                 "def answer():\n    return 1\n\nclass NewResult:\n    value = 1\n")
        test = "import unittest\nimport a\n\nclass Feature(unittest.TestCase):\n"
        test += ("    def test_function(self):\n        self.assertEqual(a.answer(), 1)\n"
                 "    def test_method(self):\n        self.assertEqual(a.Result().value(), 1)\n"
                 "    def test_class(self):\n        self.assertEqual(a.NewResult().value, 1)\n")
        result = self.refactor_sources("a.py", before, after, TEST_FILE, test)
        self.assertEqual(result["outcome"], "fail", result)
        interface, rows = self.interface_findings(result)
        self.assertEqual(interface, {
            "answer": ("a.py", "added"), "Result.value": ("a.py", "added"),
            "NewResult": ("a.py", "added"), "NewResult.value": ("a.py", "added"),
        })
        self.assertEqual({row["subject"]: (row["status"], row.get("missing_definitions"))
                          for row in rows}, {
            "test_feature.Feature.test_class": ("not_runnable_on_base", ["NewResult"]),
            "test_feature.Feature.test_function": ("not_runnable_on_base", ["answer"]),
            "test_feature.Feature.test_method": ("not_runnable_on_base", ["value"]),
        })

    def test_ert_refactor_refuses_a_void_function_that_already_exists_in_source(self) -> None:
        self.use_ert()
        before = "(when nil (defun gpw-value () 1))\n"
        after = "(defun gpw-value () 1)\n"
        test = "(ert-deftest gpw-new () (should (= (gpw-value) 1)))\n"
        result = self.refactor_sources("a.el", before, after, "tests/cases.el", test)
        self.assertEqual((result["execution"], result["outcome"]), ("not_run", "unsupported"), result)
        self.assertIn("gpw-value", report_text(result, "reason"))

    def test_refactor_blocks_emacs_lisp_names_changed_in_either_namespace_but_not_moved(self) -> None:
        moved = "(defun gpw-moved () 1)\n"
        result, _ = self.preserve(
            {"a.el": f"(defvar gpw-mode nil)\n{moved}(defun gpw-old () 1)\n"},
            {"a.el": "(defvar gpw-mode nil)\n(cl-defun gpw-mode () 1)\n(defvar gpw-elsewhere)\n"
                     "(defconst gpw-value 1)\n(defun gpw--kept () 1)\n",
             "b.el": moved},
        )
        self.assertEqual(result["outcome"], "fail", result)
        interface, tests = self.interface_findings(result)
        self.assertEqual(interface, {
            "gpw-mode": ("a.el", "added"), "gpw-value": ("a.el", "added"), "gpw-old": ("a.el", "removed"),
        })
        self.assertEqual(tests, [])

    def interface_findings(
        self, result: dict[str, object],
    ) -> tuple[dict[str, tuple[str, str]], list[dict[str, object]]]:
        """Separate the public names that changed, with their file and direction, from the judged tests."""
        interface, tests = {}, []
        for row in report_rows(result, "findings"):
            if row["kind"] == "interface":
                self.assertEqual((row["status"], row["blocking"]), ("hidden_behaviour_change", True))
                interface[report_text(row, "subject")] = report_text(row, "file"), report_text(row, "change")
            else:
                tests.append(row)
        return interface, tests

    def test_refactor_blocks_renamed_hidden_and_deleted_python_names(self) -> None:
        result, output = self.preserve(
            {"b.py": "LIMIT = 1\n\ndef old():\n    return 1\n\nclass Kept:\n    size = 1\n",
             "c.py": "def gone():\n    return 1\n"},
            {"b.py": "_LIMIT = 1\n\ndef new():\n    inner = 1\n    return inner\n\n"
                     "class Kept:\n    width = 1\n    _size = 1\n"},
        )
        self.assertEqual(result["outcome"], "fail", result)
        interface, tests = self.interface_findings(result)
        self.assertEqual(interface, {
            "LIMIT": ("b.py", "removed"), "old": ("b.py", "removed"), "new": ("b.py", "added"),
            "Kept.size": ("b.py", "removed"), "Kept.width": ("b.py", "added"),
            "gone": ("c.py", "removed"),
        })
        self.assertEqual(tests, [])
        self.assertIn(
            "removed public name gone in c.py: the preserving commit changes the public "
            "interface, so it must be labelled behaviour change", output,
        )

    def test_refactor_reports_code_without_a_public_name_reader_as_not_measured(self) -> None:
        result, _ = self.preserve(
            {"run.sh": "value=1\n", "tool.js": "one\n"}, {"run.sh": "value=2\n", "tool.js": "two\n"},
            tools_dir=self.restricted_tools("shfmt"),
        )
        self.assertEqual((result["execution"], result["outcome"]), ("completed", "pass"), result)

    def test_refactor_compares_bash_bindings_by_file_namespace_and_privacy(self) -> None:
        caller = "#!/usr/bin/env bash\nsource ./a.sh\n. ./b.sh\n"
        result, _ = self.preserve(
            {
                "caller.sh": caller,
                "a.sh": (
                    "shared=1\nold() { echo 1; }\nmoved() { echo 1; }\n"
                    "_helper() { echo 1; }\n_count=1\n"
                ),
                "b.sh": "kept=1\n",
            },
            {
                "caller.sh": caller,
                "a.sh": "shared() { echo 1; }\n_renamed() { echo 1; }\n_total=2\n",
                "b.sh": "kept=1\nmoved() { echo 1; }\n",
            },
            {"caller.sh": 0o755, "a.sh": 0o644, "b.sh": 0o644},
            tools_dir=self.restricted_tools("shfmt"),
        )
        self.assertEqual(result["outcome"], "fail", result)
        rows = [
            (report_text(row, "subject"), report_text(row, "file"), report_text(row, "change"))
            for row in report_rows(result, "findings")
        ]
        self.assertEqual(sorted(rows), [
            ("moved", "a.sh", "removed"),
            ("moved", "b.sh", "added"),
            ("old", "a.sh", "removed"),
            ("shared", "a.sh", "added"),
            ("shared", "a.sh", "removed"),
        ])

    def assert_bash_pass(
        self, before: dict[str, str], after: dict[str, str], modes: dict[str, int],
    ) -> None:
        result, _ = self.preserve(before, after, modes, tools_dir=self.restricted_tools("shfmt"))
        self.assertEqual((result["execution"], result["outcome"]), ("completed", "pass"), result)
        self.assertEqual(report_rows(result, "findings"), [])

    def assert_bash_rename_blocked(
        self, before: dict[str, str], after: dict[str, str], modes: dict[str, int],
    ) -> None:
        result, _ = self.preserve(before, after, modes, tools_dir=self.restricted_tools("shfmt"))
        self.assertEqual(result["outcome"], "fail", result)
        interface, tests = self.interface_findings(result)
        self.assertEqual(interface, {"old": ("lib.sh", "removed"), "new": ("lib.sh", "added")})
        self.assertEqual(tests, [])

    def assert_bash_not_measured(
        self, before: dict[str, str], after: dict[str, str],
        expected: str, modes: dict[str, int] | None = None,
    ) -> None:
        result, _ = self.preserve(before, after, modes, tools_dir=self.restricted_tools("shfmt"))
        self.assertEqual((result["execution"], result["outcome"]), ("not_run", "unsupported"), result)
        reason = report_text(result, "reason")
        self.assertIn("not measured", reason)
        self.assertIn(expected, reason)

    def test_refactor_allows_bash_helper_rename_in_0644_file_run_via_bash(self) -> None:
        entry = "#!/usr/bin/env bash\nbash ./lib.sh\n"
        self.assert_bash_pass(
            {"entry.sh": entry, "lib.sh": "old() { echo 1; }\nold\n"},
            {"entry.sh": entry, "lib.sh": "new() { echo 1; }\nnew\n"},
            {"entry.sh": 0o755, "lib.sh": 0o644},
        )

    def test_refactor_allows_five_executable_bash_scripts_inlining_a_helper(self) -> None:
        names = ("one.sh", "two.sh", "three.sh", "four.sh", "five.sh")
        before = {
            "one.sh": "#!/usr/bin/env bash\nhelper() { echo \"$1\"; }\nhelper ok\n",
            "two.sh": "#!/usr/bin/env bash\nalpha() { echo 2; }\nalpha\n",
            "three.sh": "#!/usr/bin/env bash\nbeta() { echo 3; }\nbeta\n",
            "four.sh": "#!/usr/bin/env bash\ngamma() { echo 4; }\ngamma\n",
            "five.sh": "#!/usr/bin/env bash\ndelta() { echo 5; }\ndelta\n",
        }
        after = {
            "one.sh": "#!/usr/bin/env bash\necho ok\n",
            "two.sh": "#!/usr/bin/env bash\nalpha_two() { echo 2; }\nalpha_two\n",
            "three.sh": "#!/usr/bin/env bash\nbeta_three() { echo 3; }\nbeta_three\n",
            "four.sh": "#!/usr/bin/env bash\ngamma_four() { echo 4; }\ngamma_four\n",
            "five.sh": "#!/usr/bin/env bash\ndelta_five() { echo 5; }\ndelta_five\n",
        }
        self.assert_bash_pass(before, after, dict.fromkeys(names, 0o755))

    def test_refactor_reports_bash_rename_when_sourced_on_parent_only(self) -> None:
        self.assert_bash_rename_blocked(
            {"caller.sh": "#!/usr/bin/env bash\nsource ./lib.sh\n", "lib.sh": "old() { echo 1; }\n"},
            {"caller.sh": "#!/usr/bin/env bash\necho done\n", "lib.sh": "new() { echo 1; }\n"},
            {"caller.sh": 0o755, "lib.sh": 0o644},
        )

    def test_refactor_reports_bash_rename_when_dotted_on_candidate_only(self) -> None:
        self.assert_bash_rename_blocked(
            {
                "caller.sh": "#!/usr/bin/env bash\necho done\n",
                "lib.sh": "#!/usr/bin/env bash\nold() { echo 1; }\n",
            },
            {
                "caller.sh": "#!/usr/bin/env bash\n. ./lib.sh\n",
                "lib.sh": "#!/usr/bin/env bash\nnew() { echo 1; }\n",
            },
            {"caller.sh": 0o644, "lib.sh": 0o755},
        )

    def test_refactor_passes_unchanged_bash_bindings_with_computed_sourcing(self) -> None:
        caller = '#!/usr/bin/env bash\nsource "$target"\n'
        self.assert_bash_pass(
            {"caller.sh": caller, "lib.sh": "value=1\n"},
            {"caller.sh": caller, "lib.sh": "value=2\n"},
            {"caller.sh": 0o755, "lib.sh": 0o644},
        )

    def test_refactor_reports_definite_bash_change_despite_computed_sourcing(self) -> None:
        fixed = "#!/usr/bin/env bash\nsource ./lib.sh\n"
        computed = '#!/usr/bin/env bash\nsource "$target"\n'
        self.assert_bash_rename_blocked(
            {"fixed.sh": fixed, "computed.sh": computed, "lib.sh": "old() { echo 1; }\n"},
            {"fixed.sh": fixed, "computed.sh": computed, "lib.sh": "new() { echo 1; }\n"},
            {"fixed.sh": 0o755, "computed.sh": 0o755, "lib.sh": 0o644},
        )

    def test_refactor_reports_unresolved_bash_sourcing_with_caller_location(self) -> None:
        computed = '#!/usr/bin/env bash\necho ready\nsource "$target"\n'
        self.assert_bash_not_measured(
            {"computed.sh": computed, "lib.sh": "old() { echo 1; }\n"},
            {"computed.sh": computed, "lib.sh": "new() { echo 1; }\n"},
            "computed.sh:3:",
            {"computed.sh": 0o755, "lib.sh": 0o644},
        )

    def test_refactor_reports_bash_read_failure_in_unchanged_caller_as_not_measured(self) -> None:
        self.assert_bash_not_measured(
            {"caller.sh": "if true; then\n", "lib.sh": "value=1\n"},
            {"caller.sh": "if true; then\n", "lib.sh": "value=2\n"},
            "caller.sh:",
        )

    def test_refactor_reports_missing_bash_module_edges_reader_as_not_measured(self) -> None:
        from quality_gate import adapters
        from quality_gate.files import SourceLanguage
        from quality_gate.languages import Languages
        from quality_gate.policy import ConfigDocument

        self.add_file("lib.sh", "value=1\n")
        self.commit_all()
        base_sha = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("lib.sh", "value=2\n")
        self.commit_all(REFACTOR_SUBJECT)
        shipped = GATE / "quality-gate.toml"
        declaration = CHECK.replace("checks.fails-first", "checks.edges")
        document = ConfigDocument(shipped, shipped.read_bytes() + (SUITE + declaration).encode())
        config = load_config(GATE, document)
        bash = replace(adapters.LANGUAGE_DRIVERS[SourceLanguage.BASH], module_edges=None)
        drivers = {**adapters.LANGUAGE_DRIVERS, SourceLanguage.BASH: bash}
        context = replace(
            fixture_context(root=self.repo, config=config, check=config.checks["edges"]),
            language_drivers=drivers,
        )
        suites, _ = fails_first._configured_suites(config, Languages(drivers).suites())
        measured = fails_first._measure(context, base_sha, suites)
        self.assertEqual(measured.result.outcome, "unsupported")
        self.assertIn("bash: module edges not measured", str(measured.result.reason))

    def test_refactor_allows_a_missing_import_during_collection(self) -> None:
        result, output = self.judge_commit_kind(REFACTOR_SUBJECT, assertion="import")
        interface, (finding,) = self.interface_findings(result)
        self.assertEqual(interface, {"moved_answer": ("a.py", "added")})
        self.assertIn(f"{TEST_ID} not runnable on the base", str(finding.get("diagnostic", "")))
        self.assertNotIn(f"{TEST_ID} not runnable on the base", output)
        self.assertEqual(finding["status"], "not_runnable_on_base")
        self.assertEqual(finding["missing_definitions"], ["moved_answer"])

    def test_refactor_keeps_unrelated_collection_errors_unmeasured(self) -> None:
        result, _ = self.judge_commit_kind(REFACTOR_SUBJECT, assertion="load_error")
        self.assertEqual((result["execution"], result["outcome"]), ("not_run", "unsupported"), result)
        self.assertIn("base setup failed", report_text(result, "reason"))
        self.assertEqual(report_rows(result, "findings"), [])

    def assert_setup_changed(self, name: str, *, ert: bool = False) -> None:
        result, output = self.judge_commit_kind(FIX_SUBJECT, assertion="setup", ert=ert)
        self.assertEqual(result["outcome"], "fail", result)
        self.assertEqual(report_value(result, "measurement", "altered_tests"), 0)
        setup, no_red = sorted(report_rows(result, "findings"), key=lambda row: bool(row["blocking"]))
        self.assertEqual((setup["subject"], setup["status"], setup["blocking"]),
                         (name, "setup_changed", False))
        self.assertEqual((no_red["status"], no_red["blocking"]), ("no_red_test", True))
        self.assertIn(f"{name} setup changed", str(setup.get("diagnostic", "")))
        self.assertNotIn(f"{name} setup changed", output)

    def test_fix_reports_setup_only_changes_without_replay(self) -> None:
        self.assert_setup_changed(OLD_TEST_ID)

    def test_ert_fix_reports_setup_only_changes_without_replay(self) -> None:
        self.assert_setup_changed("gpw-old", ert=True)

    def judge_moved_test(self, source: str) -> tuple[dict[str, object], str, str, str]:
        moved_file = "tests/test_moved.py"
        moved_id = "test_moved.Feature.test_old"
        (self.repo / TEST_FILE).unlink()
        self.add_file(moved_file, source)
        self.add_file("a.py", "answer = 2\n")
        process, document = self.run_json("--only", "fails-first", "--diff-base", self.base_sha)
        return self.check_by_id(document, "fails-first"), process.stderr, moved_file, moved_id

    def judge_moved_assertion(self, expected: str) -> tuple[dict[str, object], str, str, str]:
        changed = OLD_TEST.replace(
            "        a.answer = 2", f"        self.assertEqual(a.answer, {expected})",
        )
        return self.judge_moved_test(PYTHON_TEST_HEADER + changed)

    def test_moved_test_is_a_setup_change_with_its_origin_and_without_replay(self) -> None:
        result, output, moved_file, moved_id = self.judge_moved_test(PYTHON_TEST_HEADER + OLD_TEST)
        self.assertEqual(result["outcome"], "fail", result)
        self.assertEqual(report_value(result, "measurement", "new_tests"), 0)
        self.assertEqual(report_value(result, "measurement", "altered_tests"), 0)
        self.assertEqual(report_value(result, "measurement", "proved_red"), 0)
        finding, no_red = sorted(report_rows(result, "findings"), key=lambda row: bool(row["blocking"]))
        self.assertEqual((no_red["status"], no_red["blocking"]), ("no_red_test", True))
        self.assertEqual(
            (finding["subject"], finding["file"], finding["kind"], finding["status"], finding["blocking"]),
            (moved_id, moved_file, "setup", "setup_changed", False),
        )
        self.assertEqual(
            (finding.get("moved_from"), finding.get("moved_from_file")),
            (OLD_TEST_ID, TEST_FILE),
        )
        message = str(finding.get("diagnostic", ""))
        for text in (OLD_TEST_ID, TEST_FILE, moved_id, moved_file, "moved from"):
            self.assertIn(text, message)
            self.assertNotIn(text, output)

    def test_moved_test_with_changed_assertion_is_altered_and_replayed(self) -> None:
        result, output, moved_file, moved_id = self.judge_moved_assertion("2")
        self.assertEqual(result["outcome"], "pass", result)
        self.assertEqual(report_value(result, "measurement", "new_tests"), 0)
        self.assertEqual(report_value(result, "measurement", "altered_tests"), 1)
        self.assertEqual(report_value(result, "measurement", "proved_red"), 1)
        self.assertEqual(report_value(result, "measurement", "red_tests"), [moved_id])
        self.assertEqual(report_rows(result, "measurement", "red_test_details"), [{
            "subject": moved_id, "file": moved_file, "kind": "altered",
            "moved_from": OLD_TEST_ID, "moved_from_file": TEST_FILE,
            "failures": [{
                "kind": "assertion", "phase": "body", "message": "AssertionError: 1 != 2",
                "places": [f"{moved_file}:13"],
            }],
        }])
        self.assertNotIn(f"altered test {moved_id} proved red", output)
        self.assertNotIn(f"moved from {OLD_TEST_ID} ({TEST_FILE})", output)

    def test_moved_test_with_changed_assertion_passing_on_base_is_refused(self) -> None:
        result, output, moved_file, moved_id = self.judge_moved_assertion("1")
        self.assertEqual(result["outcome"], "fail", result)
        self.assertEqual(result["reason"], "altered tests passed on the base")
        self.assertEqual(report_value(result, "measurement", "new_tests"), 0)
        self.assertEqual(report_value(result, "measurement", "altered_tests"), 1)
        finding, = report_rows(result, "findings")
        self.assertEqual(
            (finding["subject"], finding["file"], finding["kind"], finding["status"], finding["blocking"]),
            (moved_id, moved_file, "altered", "passed_on_base", True),
        )
        self.assertEqual(
            (finding.get("moved_from"), finding.get("moved_from_file")),
            (OLD_TEST_ID, TEST_FILE),
        )
        self.assertIn(OLD_TEST_ID, output)
        self.assertIn(moved_id, output)

    def configure_pytest_suite(self, *options: str) -> None:
        self.use_pytest(str(create_pytest_venv(self.base / "pytest-venv")), *options)

    def use_pytest(self, python: str, *options: str) -> None:
        run = json.dumps([python, "-m", "pytest", *options, "--confcutdir=.", "tests"])
        self.write_config(self.read_file("quality-gate.toml").replace(
            SHARD_COMMAND, run,
        ))
        self.repo.joinpath(TEST_FILE).unlink()

    def unit_discovery(self) -> tuple[fails_first._Suite, SuiteEvidence]:
        from quality_gate.languages import Languages

        context = self.candidate_context()
        drivers = Languages(context.language_drivers).suites()
        suites, _ = fails_first._configured_suites(context.config, drivers)
        suite = suites["unit"]
        inventory = fails_first._checkout_inventory(self.repo)
        return suite, fails_first._probe_suite(suite, inventory, None, historical=True)

    def changed_replays(
        self, suite: fails_first._Suite, original: SuiteEvidence,
    ) -> list[fails_first._Replay]:
        historic = fails_first._HistoricDiscovery()
        historic.record(suite, original)
        context = self.candidate_context()
        return fails_first._discover_changed(context, [suite], historic, fails_first._Evidence())

    def test_moved_pytest_param_with_double_colon_keeps_function_and_param(self) -> None:
        self.configure_pytest_suite()
        original = (
            "import a\nimport pytest\n\n"
            "@pytest.mark.parametrize('spec', ['a::x'])\n"
            "def test_parse(spec: str) -> None:\n"
            "    assert a.parse(spec) == 1\n"
        )
        other = (
            "@pytest.mark.parametrize('spec', ['b::x'])\n"
            "def test_other(spec: str) -> None:\n"
            "    assert a.parse(spec) == 1\n"
        )
        self.add_file("a.py", "def parse(spec):\n    return 1\n")
        self.add_file("tests/test_a.py", original)
        self.commit_all()
        self.base_sha = self.git("rev-parse", "HEAD").stdout.strip()
        suite, receipt = self.unit_discovery()
        (self.repo / "tests/test_a.py").unlink()
        self.add_file("tests/test_b.py", "import a\nimport pytest\n\n" + other)
        groups = self.changed_replays(suite, receipt)
        _, candidate = self.unit_discovery()
        key, = (item for item in candidate.tests if item.name == "tests/test_b.py::test_other[b::x]")
        test: Any = fails_first._JudgedTest(key, "new")
        vars(groups[0])["tests"] = named(groups[0].tests)
        self.assertEqual(groups, [fails_first._Replay(suite, {test.name: test}, base_started=True)])
        self.add_file("a.py", "def parse(spec):\n    return 2\n")
        self.add_file("tests/test_b.py", original + "\n" + other)
        result = self.check()
        self.assertEqual(result["outcome"], "fail", result)
        self.assertEqual(result["reason"], "new tests passed on the base")
        self.assertEqual(report_value(result, "measurement", "new_tests"), 1)
        self.assertEqual(report_value(result, "measurement", "altered_tests"), 0)
        findings = {finding["subject"]: finding for finding in report_rows(result, "findings")}
        self.assertEqual(
            (findings["tests/test_b.py::test_other[b::x]"]["kind"],
             findings["tests/test_b.py::test_other[b::x]"]["status"]),
            ("new", "passed_on_base"),
        )
        moved = findings["tests/test_b.py::test_parse[a::x]"]
        self.assertEqual(
            (moved["kind"], moved["status"], moved.get("moved_from"), moved.get("moved_from_file")),
            ("setup", "setup_changed", "tests/test_a.py::test_parse[a::x]", "tests/test_a.py"),
        )

    def assert_strict_failure(self, result: dict[str, object], name: str) -> None:
        self.assertEqual(result["outcome"], "fail", result)
        finding, = report_rows(result, "findings")
        self.assertEqual((finding["subject"], finding["status"], finding["blocking"]),
                         (name, "passed_on_base", True))

    def assert_not_proved_red(self, result: dict[str, object], needle: str) -> None:
        self.assertEqual((result["execution"], result["outcome"]), ("not_run", "unsupported"), result)
        self.assertEqual(report_value(result, "measurement", "proved_red"), 0)
        self.assertIn(needle, report_text(result, "reason"))

    def test_fix_still_refuses_a_new_test_passing_on_base(self) -> None:
        result, _ = self.judge_commit_kind(FIX_SUBJECT)
        self.assert_strict_failure(result, TEST_ID)

    def test_ert_fix_still_refuses_a_new_test_passing_on_base(self) -> None:
        result, _ = self.judge_commit_kind(FIX_SUBJECT, ert=True)
        self.assert_strict_failure(result, "gpw-new")

    def test_mixed_commits_require_the_fix_to_have_its_own_proof(self) -> None:
        result, _ = self.judge_commit_kind(REFACTOR_SUBJECT, later_commit=FIX_SUBJECT)
        self.assert_no_red_test(result, "b.py")

    def test_ert_mixed_commits_require_the_fix_to_have_its_own_proof(self) -> None:
        result, _ = self.judge_commit_kind(REFACTOR_SUBJECT, later_commit=FIX_SUBJECT, ert=True)
        self.assert_no_red_test(result, "b.py")

    def test_unstaged_changes_use_the_strict_rule(self) -> None:
        result, _ = self.judge_commit_kind(REFACTOR_SUBJECT, dirty="unstaged")
        self.assertEqual(result["outcome"], "pass", result)
        self.assertEqual([row["commit_kind"] for row in report_rows(result, "measurement", "commits")],
                         ["preserving", "strict"])

    def test_ert_staged_changes_use_the_strict_rule(self) -> None:
        result, _ = self.judge_commit_kind(REFACTOR_SUBJECT, dirty="staged", ert=True)
        self.assertEqual(result["outcome"], "pass", result)
        self.assertEqual([row["commit_kind"] for row in report_rows(result, "measurement", "commits")],
                         ["preserving", "strict"])

    def test_untracked_changes_use_the_strict_rule(self) -> None:
        result, _ = self.judge_commit_kind(REFACTOR_SUBJECT, dirty="untracked")
        self.assert_no_red_test(result, "b.py")

    def commit_answer(self, subject: str = FIX_SUBJECT) -> str:
        self.add_file("a.py", "answer = 2\ndef value():\n    return answer\n")
        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + OLD_TEST + NEW_TEST)
        self.commit_all(subject)
        return self.git("rev-parse", "HEAD").stdout.strip()

    def change_value(self) -> str:
        self.add_file("a.py", "answer = 2\ndef value():\n    return answer + 1\n")
        changed = NEW_TEST.replace("a.answer, 2", "a.value(), 3")
        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + OLD_TEST + changed)
        self.commit_all(FIX_SUBJECT)
        return self.git("rev-parse", "HEAD").stdout.strip()

    def test_each_revision_of_one_test_fails_on_its_own_parent(self) -> None:
        first = self.commit_answer()
        self.assert_passes(1)
        second = self.change_value()
        original, self.base_sha = self.base_sha, first
        self.assert_passes(0)
        self.base_sha = original
        result = self.assert_passes(1)
        self.assertEqual(report_value(result, "measurement", "red_tests"), [TEST_ID, TEST_ID])
        rows = report_rows(result, "measurement", "commits")
        self.assertEqual([(row["commit"], row["parent"], row["altered_tests"], row["proved_red"])
                          for row in rows], [(first, original, 0, 1), (second, first, 1, 1)])

    def test_refactor_cannot_hide_a_public_name_beside_a_fix(self) -> None:
        self.add_file("extra.py", "def exposed():\n    return 42\n")
        self.commit_all(REFACTOR_SUBJECT)
        refactor = self.git("rev-parse", "HEAD").stdout.strip()
        self.commit_answer()
        result = self.check()
        self.assertEqual(result["outcome"], "fail", result)
        finding, = report_rows(result, "findings")
        self.assertEqual((finding["commit"], finding["status"], finding["subject"]),
                         (refactor, "hidden_behaviour_change", "exposed"))

    def test_another_commits_trailer_cannot_excuse_a_passing_test(self) -> None:
        self.commit_answer(f"{FIX_SUBJECT}\n\nCharacterization-Test: test_feature.Feature.test_again")
        self.add_file("a.py", self.read_file("a.py") + "other = 1\n")
        self.add_file(TEST_FILE, self.read_file(TEST_FILE) + NEW_TEST.replace("test_new", "test_again"))
        self.commit_all(FIX_SUBJECT)
        result = self.check()
        self.assertEqual(result["outcome"], "fail", result)
        finding, = report_rows(result, "findings")
        self.assertEqual((finding["commit"], finding["status"]),
                         (self.git("rev-parse", "HEAD").stdout.strip(), "passed_on_base"))

    def test_a_later_fix_cannot_clear_a_replay_leftover(self) -> None:
        log_test = self.add_file("tests/test_log.py", PYTHON_TEST_HEADER + (
            "import pathlib, tempfile\n"
            "class Logging(unittest.TestCase):\n"
            "    def test_log(self):\n"
            "        path = pathlib.Path(tempfile.gettempdir()) / 'trace.log'\n"
            "        path.touch()\n"
            "        self.assertTrue(path.exists())\n"
        ))
        self.commit_all(REFACTOR_SUBJECT)
        refactor = self.git("rev-parse", "HEAD").stdout.strip()
        log_test.unlink()
        self.commit_answer()
        result = self.check()
        self.assertEqual(result["outcome"], "fail", result)
        leftover, = [row for row in report_rows(result, "findings") if row["blocking"]]
        self.assertEqual((leftover["commit"], leftover["rule"], leftover["subject"]),
                         (refactor, "fails_first/leftover", "trace.log"))

    def test_a_replay_error_keeps_the_other_commits_proof(self) -> None:
        first = self.commit_answer()
        self.add_file("a.py", self.read_file("a.py") + "settings = [1]\n")
        self.add_file(TEST_FILE, self.read_file(TEST_FILE) + "\n    def test_other(self):\n"
                      "        self.assertEqual(a.settings[0], 1)\n")
        self.commit_all(FIX_SUBJECT)
        result = self.check()
        self.assertEqual(result["outcome"], "unsupported", result)
        self.assertEqual(report_value(result, "measurement", "red_tests"), [TEST_ID])
        proved, errored = report_rows(result, "measurement", "commits")
        self.assertEqual((proved["commit"], proved["outcome"], errored["outcome"]),
                         (first, "pass", "unsupported"))
        self.assertIn("test_other", report_text(errored, "reason"))

    def test_a_merge_judges_the_side_branch_and_compares_with_the_first_parent(self) -> None:
        self.git("checkout", "-qb", "side")
        side = self.commit_answer()
        self.git("checkout", "-q", "main")
        self.add_file("notes.md", "main\n")
        self.commit_all()
        main = self.git("rev-parse", "HEAD").stdout.strip()
        self.git("merge", "-q", "--no-ff", "-m", FIX_SUBJECT, "side")
        merge = self.git("rev-parse", "HEAD").stdout.strip()
        result = self.check()
        self.assertEqual(report_value(result, "measurement", "proved_red"), 2)
        rows = report_rows(result, "measurement", "commits")
        self.assertEqual({row["commit"]: row["parent"] for row in rows},
                         {side: self.base_sha, main: self.base_sha, merge: main})

    def test_reverted_interface_still_fails_with_zero_net_cost(self) -> None:
        extra = self.add_file("extra.py", "def exposed():\n    return 42\n")
        self.commit_all(REFACTOR_SUBJECT)
        extra.unlink()
        self.commit_all(REFACTOR_SUBJECT)
        _, document = self.run_json("--full", "--diff-base", self.base_sha)
        self.assertEqual(report_value(document, "change_cost", "definitions_added"), 0)
        self.assertEqual(report_value(document, "change_cost", "definitions_removed"), 0)
        result = self.check_by_id(document, "fails-first")
        self.assertEqual(result["outcome"], "fail", result)
        self.assertEqual([row["change"] for row in report_rows(result, "findings")], ["added", "removed"])

    def test_a_link_to_code_removed_by_the_next_fix_still_needs_proof(self) -> None:
        link = self.repo / "another.py"
        link.symlink_to("a.py")
        self.commit_all(FIX_SUBJECT)
        link.unlink()
        self.commit_answer()
        result = self.check()
        self.assertEqual(result["outcome"], "fail", result)
        finding, = report_rows(result, "findings")
        self.assertEqual((finding["subject"], finding["status"]), ("another.py", "no_red_test"))

    def test_document_range_needs_no_checkout(self) -> None:
        self.add_file("notes.md", "notes\n")
        self.commit_all()
        with mock.patch.object(fails_first, "_checkout", wraps=fails_first._checkout) as checkout:
            self.assert_passes(0)
        checkout.assert_not_called()

    def test_adjacent_comparisons_discover_the_shared_revision_once(self) -> None:
        self.commit_answer()
        self.change_value()
        with mock.patch.object(fails_first, "_probe_suite", wraps=fails_first._probe_suite) as probe:
            result = self.check()
        self.assertEqual(sum(call.args[2] is None for call in probe.call_args_list), 3)
        self.assertEqual(result["outcome"], "pass", result)

    def test_document_commit_between_code_commits_reuses_discovery_and_live_head(self) -> None:
        self.commit_answer()
        self.add_file("notes.md", "notes\n")
        self.commit_all()
        head = self.change_value()
        with (
            mock.patch.object(fails_first, "_probe_suite", wraps=fails_first._probe_suite) as probe,
            mock.patch.object(fails_first, "_checkout", wraps=fails_first._checkout) as checkout,
        ):
            result = self.check()
        self.assertEqual(result["outcome"], "pass", result)
        self.assertEqual(sum(call.args[2] is None for call in probe.call_args_list), 3)
        self.assertNotIn(head, [call.args[1] for call in checkout.call_args_list])

    def test_earlier_commit_passes_when_a_later_commit_adds_a_suite(self) -> None:
        self.add_file("a.py", "answer = 1\n_local = answer\n")
        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + OLD_TEST + GREEN_TEST)
        self.commit_all(REFACTOR_SUBJECT)
        self.write_config(self.read_file("quality-gate.toml") + ERT_SUITE)
        self.add_file("a.el", "(setq gpw-answer 2)\n")
        self.add_file("tests/suite.el", (
            "(require 'ert)\n"
            '(load (expand-file-name "a.el") t t)\n'
            '(load (expand-file-name "tests/cases.el") nil t)\n'
            "(ert-run-tests-batch-and-exit t)\n"
        ))
        self.add_file(
            "tests/cases.el",
            "(ert-deftest gpw-new () (should (equal (and (boundp 'gpw-answer) gpw-answer) 2)))\n",
        )
        self.commit_all(FIX_SUBJECT)
        result = self.check()
        self.assertEqual(result["outcome"], "pass", result)
        self.assertEqual(report_value(result, "measurement", "proved_red"), 1)

    def test_a_suite_is_judged_from_the_commit_that_declares_it(self) -> None:
        self.add_file("a.el", "(setq gpw-answer 2)\n")
        self.add_file("tests/suite.el", ERT_LAUNCHER)
        self.add_file("tests/cases.el", "(ert-deftest gpw-old () (should (equal gpw-answer 2)))\n")
        self.commit_all()
        self.base_sha = self.git("rev-parse", "HEAD").stdout.strip()
        self.commit_answer()
        self.write_config(self.read_file("quality-gate.toml") + ERT_SUITE)
        self.commit_all()
        declaring = self.git("rev-parse", "HEAD").stdout.strip()
        result = self.check()
        self.assertEqual(result["outcome"], "fail", result)
        finding, = report_rows(result, "findings")
        self.assertEqual((finding.get("commit"), finding["status"], finding["subject"]),
                         (declaring, "passed_on_base", "gpw-old"))
        self.assertEqual(report_value(result, "measurement", "red_tests"), [TEST_ID])

    def test_a_commit_without_the_inputs_of_its_declared_suite_is_named_as_not_measured(self) -> None:
        self.git("rm", "-q", TEST_FILE)
        self.commit_all()
        self.base_sha = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("a.py", "answer = 1\nother = 5\n")
        self.commit_all(FIX_SUBJECT)
        without = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("a.py", "answer = 2\nother = 5\n")
        feature = "\nimport a\n\nclass Feature(unittest.TestCase):" + NEW_TEST
        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + feature)
        self.commit_all(FIX_SUBJECT)
        result = self.check()
        self.assertEqual((result["execution"], result["outcome"]), ("not_run", "unsupported"), result)
        unmeasured, proved = report_rows(result, "measurement", "commits")
        self.assertEqual((unmeasured["commit"], unmeasured["status"]), (without, "not measured"))
        self.assertIn("suite unit on the candidate could not collect", report_text(unmeasured, "reason"))
        self.assertEqual((proved["outcome"], proved["red_tests"]), ("pass", [TEST_ID]))

    def test_source_read_error_is_not_downgraded_by_a_later_unmeasured_commit(self) -> None:
        self.add_file("broken.py", "def broken(:\n")
        self.commit_all(REFACTOR_SUBJECT)
        broken = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("a.py", "answer = 1\nsettings = [1]\n")
        self.add_file(TEST_FILE, self.read_file(TEST_FILE) + "\n    def test_other(self):\n"
                      "        self.assertEqual(a.settings[0], 1)\n")
        self.commit_all(FIX_SUBJECT)
        result = self.check()
        self.assertEqual((result["execution"], result["outcome"]), ("error", "error"), result)
        self.assertIn(broken, report_text(result, "reason"))
        self.assertEqual(
            [row["outcome"] for row in report_rows(result, "measurement", "commits")],
            ["error", "unsupported"],
        )

    def test_shallow_boundary_names_the_commit_without_its_parent(self) -> None:
        first = self.commit_answer()
        self.change_value()
        (self.repo / ".git/shallow").write_text(first + "\n", encoding="ascii")
        result = self.check()
        self.assertIn(first, report_text(result, "reason"))
        self.assertEqual(result["outcome"], "unsupported")
        self.assertIn("parent", report_text(result, "reason"))

    def test_each_judgment_has_the_whole_check_budget(self) -> None:
        self.commit_answer()
        self.change_value()
        self.assert_replay_budget(0.75, "pass")

    def progress_run(self) -> subprocess.CompletedProcess[str]:
        return self.run_qg(
            "check", "--only", "fails-first", "--diff-base", self.base_sha, "--progress", "--json",
        )

    def progress_events(
        self, result: subprocess.CompletedProcess[str],
    ) -> list[tuple[int, dict[str, object]]]:
        prefix = "qg-progress "
        return [
            (index, report_object(json.loads(line.removeprefix(prefix))))
            for index, line in enumerate(result.stderr.splitlines())
            if line.startswith(prefix)
        ]

    def commit_events(self, result: subprocess.CompletedProcess[str]) -> list[dict[str, object]]:
        return [
            event for _, event in self.progress_events(result)
            if event.get("event") == "progress" and event.get("check") == "fails-first"
        ]

    def progress_summary(
        self, result: subprocess.CompletedProcess[str],
    ) -> list[tuple[object, object, object]]:
        return [
            (event.get("index"), event.get("total"), event.get("commit"))
            for event in self.commit_events(result)
        ]

    def progress_rows(
        self, result: subprocess.CompletedProcess[str],
    ) -> list[dict[str, object]]:
        return report_rows(
            self.check_by_id(self.parse_json(result), "fails-first"), "measurement", "commits",
        )

    def assert_progress_run(
        self, result: subprocess.CompletedProcess[str],
        expected: list[tuple[object, object, object]],
        summary: list[tuple[int, int, str]],
    ) -> None:
        self.assertEqual(result.returncode, 1, output(result))
        rows = self.progress_rows(result)
        self.assertEqual(
            [(row.get("commit"), row.get("status"), row.get("outcome")) for row in rows],
            expected,
        )
        self.assertEqual(self.progress_summary(result), summary)
        self.assert_durations(rows, self.commit_events(result))

    def assert_durations(self, rows: list[dict[str, object]], events: list[dict[str, object]]) -> None:
        self.assertEqual(len(rows), len(events))
        for row, event in zip(rows, events, strict=True):
            duration = row.get("duration_seconds")
            seconds = event.get("seconds")
            self.assertIsInstance(duration, (int, float), row)
            self.assertIsInstance(seconds, (int, float), event)
            assert isinstance(duration, (int, float))
            assert isinstance(seconds, (int, float))
            self.assertGreaterEqual(duration, 0.0)
            self.assertEqual(seconds, duration)

    def test_progress_and_duration_are_reported_per_commit(self) -> None:
        first = self.commit_answer()
        second = self.change_value()
        result = self.progress_run()
        self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
        document = self.parse_json(result)
        check = self.check_by_id(document, "fails-first")
        rows = report_rows(check, "measurement", "commits")
        self.assertEqual([row.get("commit") for row in rows], [first, second])
        events = self.progress_events(result)
        start = next(
            position for position, event in events
            if event.get("event") == "start" and event.get("check") == "fails-first"
        )
        done = next(
            position for position, event in events
            if event.get("event") == "done" and event.get("check") == "fails-first"
        )
        commit_events = [
            (position, event) for position, event in events
            if event.get("event") == "progress" and event.get("check") == "fails-first"
        ]
        self.assertEqual(self.progress_summary(result), [(1, 2, first), (2, 2, second)])
        self.assertTrue(all(start < position < done for position, _ in commit_events))
        self.assert_durations(rows, [event for _, event in commit_events])
        quiet = self.run_qg("check", "--only", "fails-first", "--diff-base", self.base_sha, "--json")
        self.assertEqual(quiet.returncode, PARTIAL_EXIT, output(quiet))
        self.assertFalse(any(event.get("event") == "progress" for _, event in self.progress_events(quiet)))
        quiet_rows = report_rows(
            self.check_by_id(self.parse_json(quiet), "fails-first"), "measurement", "commits",
        )
        for row in quiet_rows:
            self.assertIsInstance(row.get("duration_seconds"), (int, float), row)

    def test_progress_duration_covers_failure_and_unmeasured_rows(self) -> None:
        (self.repo / TEST_FILE).unlink()
        self.commit_all()
        self.base_sha = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("b.py", "other = 5\n")
        self.commit_all(FIX_SUBJECT)
        without = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("a.py", "answer = 2\n")
        self.add_file(
            TEST_FILE,
            PYTHON_TEST_HEADER + "\nimport a\n\nclass Feature(unittest.TestCase):" + NEW_TEST,
        )
        self.commit_all(FIX_SUBJECT)
        proved = self.git("rev-parse", "HEAD").stdout.strip()
        self.assert_progress_run(
            self.progress_run(),
            [(without, "not measured", "unsupported"), (proved, "measured", "pass")],
            [(1, 2, without), (2, 2, proved)],
        )
        self.base_sha = proved
        first = self.commit_answer()
        self.add_file("a.py", self.read_file("a.py") + "other = 1\n")
        self.add_file(
            TEST_FILE,
            self.read_file(TEST_FILE) + "    def test_green(self):\n        self.assertEqual(a.answer, 2)\n",
        )
        self.commit_all(FIX_SUBJECT)
        failed = self.git("rev-parse", "HEAD").stdout.strip()
        self.assert_progress_run(
            self.progress_run(),
            [(first, "measured", "fail"), (failed, "measured", "fail")],
            [(1, 2, first), (2, 2, failed)],
        )

    def test_progress_reports_worktree_and_empty_range(self) -> None:
        result = self.progress_run()
        check = self.check_by_id(self.parse_json(result), "fails-first")
        self.assertEqual(report_rows(check, "measurement", "commits"), [])
        self.assertFalse(any(
            event.get("event") == "progress" and event.get("check") == "fails-first"
            for _, event in self.progress_events(result)
        ))
        first = self.commit_answer()
        self.add_file("a.py", self.read_file("a.py") + "\n")
        result = self.progress_run()
        self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
        rows = report_rows(self.check_by_id(self.parse_json(result), "fails-first"), "measurement", "commits")
        self.assertEqual([row.get("commit") for row in rows], [first, "worktree"])
        commit_events = self.commit_events(result)
        self.assertEqual(self.progress_summary(result), [(1, 2, first), (2, 2, "worktree")])
        self.assert_durations(rows, commit_events)

    def measure_with_clock(
        self, *, progress: bool,
    ) -> tuple[fails_first._Range, list[str], list[dict[str, str | int | float]], tuple[str, str]]:
        from collections.abc import Mapping
        from quality_gate.files import Inventory, Repository
        from quality_gate.languages import Languages

        first = self.commit_answer()
        second = self.change_value()
        sequence: list[str] = []
        progress_fields: list[dict[str, str | int | float]] = []
        started = [False, False]

        def report(fields: Mapping[str, str | int | float]) -> None:
            sequence.append(f"progress:{fields['commit']}")
            progress_fields.append(dict(fields))

        config = load_config(self.repo)
        files, classes, _ = Inventory(self.repo, config).classify()
        context = fixture_context(
            root=self.repo, config=config, check=config.checks["fails-first"],
            sources=_FixtureSources(files=files, inventory_files=files, classes=classes),
        )
        if progress:
            self.assertIn("progress", AdapterContext.__dataclass_fields__)
            context = replace(context, progress=report)
        suites, _ = fails_first._configured_suites(
            context.config, Languages(context.language_drivers).suites(),
        )
        original_judge = fails_first._Range.judge

        def tracked_judge(
            range_: fails_first._Range, commit: Repository.Commit,
        ) -> fails_first._Evidence:
            sequence.append(f"judge:{commit.sha}")
            started[0 if commit.sha == first else 1] = True
            return original_judge(range_, commit)

        clock = DrivenClock((lambda: started[0], 2.5), (lambda: started[1], 4.0))
        with clock.driving(), mock.patch.object(fails_first._Range, "judge", tracked_judge):
            measured = fails_first._measure(context, self.base_sha, suites)
        return measured, sequence, progress_fields, (first, second)

    def test_measure_emits_progress_before_next_judgment_with_reused_elapsed(self) -> None:
        measured, sequence, progress_fields, (first, second) = self.measure_with_clock(progress=True)
        self.assertEqual(measured.result.outcome, "pass", measured.result)
        self.assertEqual(
            sequence,
            [f"judge:{first}", f"progress:{first}", f"judge:{second}", f"progress:{second}"],
        )
        self.assertEqual(
            [(fields["index"], fields["total"], fields["commit"]) for fields in progress_fields],
            [(1, 2, first), (2, 2, second)],
        )
        self.assertEqual([row["commit"] for row in measured.rows], [first, second])
        self.assertEqual(
            [row.get("duration_seconds") for row in measured.rows],
            [fields["seconds"] for fields in progress_fields],
        )
        self.assertEqual([row.get("duration_seconds") for row in measured.rows], [2.5, 4.0])

    def test_measure_records_duration_without_progress(self) -> None:
        measured, sequence, progress_fields, (first, second) = self.measure_with_clock(progress=False)
        self.assertEqual(measured.result.outcome, "pass", measured.result)
        self.assertEqual(sequence, [f"judge:{first}", f"judge:{second}"])
        self.assertEqual(progress_fields, [])
        self.assertEqual([row["commit"] for row in measured.rows], [first, second])
        self.assertEqual([row.get("duration_seconds") for row in measured.rows], [2.5, 4.0])

    def test_progress_emits_only_between_check_start_and_done(self) -> None:
        import io

        from quality_gate.files import DiffBase, DiffBaseOverride, Inventory

        first = self.commit_answer()
        config = load_config(self.repo)
        files, classes, _ = Inventory(self.repo, config).classify()
        workspace = checks.CheckInventory(
            root=self.repo, config=config, files=files, classes=classes, inventory_code=0,
        )
        selection = checks.CheckSelectionPlan(
            selected_ids=["fails-first"],
            base_override=DiffBaseOverride(base=DiffBase(self.base_sha, "--diff-base")),
        )
        prefix = "qg-progress "
        for planned, expected in (
            (["fails-first"], ["start", "progress", "done"]),
            (["other"], []),
        ):
            progress = checks.CheckProgress(enabled=True)
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                progress.plan(planned)
                checks.run_policy_checks(workspace=workspace, selection=selection, progress=progress)
            events = [
                report_object(json.loads(line.removeprefix(prefix)))
                for line in stderr.getvalue().splitlines()
                if line.startswith(prefix)
            ]
            check_events = [event for event in events if event.get("check") == "fails-first"]
            self.assertEqual([event.get("event") for event in check_events], expected, events)
            if expected:
                self.assertEqual(
                    (
                        check_events[1].get("index"),
                        check_events[1].get("total"),
                        check_events[1].get("commit"),
                    ),
                    (1, 1, first),
                )

    def test_expired_judgment_names_the_commit_and_keeps_the_next_proof(self) -> None:
        first = self.commit_answer()
        self.change_value()
        result = self.assert_replay_budget(1.1, "unsupported")
        self.assertIn(first, report_text(result, "reason"))
        self.assertIn("timeout", report_text(result, "reason"))
        self.assertEqual(report_value(result, "measurement", "proved_red"), 1)

    def assert_replay_budget(self, fraction: float, outcome: str) -> dict[str, object]:
        from quality_gate.policy import CHECK_BUDGET_SECONDS
        from quality_gate.runner import CheckDeadline
        from quality_gate.run_state import RepositoryInventory

        clock = DrivenClock()
        remaining: list[float] = []
        original = fails_first._probe_suite

        def timed(
            suite: fails_first._Suite, inventory: RepositoryInventory,
            tests: "Sequence[Occurrence] | None", *, historical: bool,
        ) -> SuiteEvidence:
            receipt = original(suite, inventory, tests, historical=historical)
            if tests is not None:
                remaining.append(CheckDeadline.remaining(CHECK_BUDGET_SECONDS))
                clock.now += CHECK_BUDGET_SECONDS * (fraction if len(remaining) == 1 else 0.5)
            return receipt

        with clock.driving(), mock.patch.object(fails_first, "_probe_suite", timed):
            result = self.check()
        self.assertEqual(remaining, [CHECK_BUDGET_SECONDS] * 2)
        self.assertEqual(result["outcome"], outcome, result)
        return result

    def test_new_test_fails_on_the_base(self) -> None:
        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + OLD_TEST + NEW_TEST)
        self.add_file("a.py", "answer = 2\n")
        result = self.assert_passes(1)
        self.assertEqual(report_value(result, "measurement", "proved_red"), 1)

    def test_changing_the_suite_adapter_keeps_existing_tests_in_base_discovery(self) -> None:
        """Judge the new test and retain the existing test when the check changes adapters."""
        current = self.read_file("quality-gate.toml")
        previous = current.replace(
            '[checks.unit]\nadapter = "tests"', '[checks.unit]\nadapter = "source_chars"',
        )
        self._prepare_new_python_test_with_base_policy(current, previous)
        result = self.assert_passes(1)
        self.assertEqual(report_value(result, "measurement", "red_tests"), [TEST_ID])

    def _prepare_new_python_test_with_base_policy(self, current: str, previous: str) -> None:
        self.write_config(previous)
        self.commit_all()
        self.base_sha = self.git("rev-parse", "HEAD").stdout.strip()

        self.write_config(current)
        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + OLD_TEST + NEW_TEST)
        self.add_file("a.py", "answer = 2\n")

    def test_command_becoming_ert_suite_discovers_new_tests_when_the_base_has_no_suite_file(self) -> None:
        self.use_ert()
        current = self.read_file("quality-gate.toml")
        previous = current.replace(
            '[checks.ert]\nadapter = "tests"', '[checks.ert]\nadapter = "source_chars"',
        ).replace('[checks.ert.lisp]\nsuite = "tests/suite.el"', "")
        self.write_config(previous)
        (self.repo / "tests/suite.el").unlink()
        self.commit_all()
        self.base_sha = self.git("rev-parse", "HEAD").stdout.strip()

        self.write_config(current)
        self.add_file("tests/suite.el", ERT_LAUNCHER)
        self.add_file("tests/cases.el", "(ert-deftest gpw-new () (should (= gpw-answer 2)))\n")
        self.add_file("a.el", "(setq gpw-answer 2)\n")
        result = self.assert_passes(1)
        self.assertEqual(report_value(result, "measurement", "red_tests"), ["gpw-new"])

    def test_new_ert_load_directory_has_no_base_tests(self) -> None:
        self.use_ert()
        config = self.read_file("quality-gate.toml")
        self.write_config(config.replace(
            'suite = "tests/suite.el"', 'suite = "tests/suite.el"\nload_path = ["tests/helpers"]',
        ))
        self.add_file("tests/helpers/feature.el", "(setq gpw-value 2)\n")
        self.add_file("tests/cases.el", "(ert-deftest gpw-new () (should (= gpw-answer 2)))\n")
        self.add_file("a.el", "(setq gpw-answer 2)\n")
        result = self.assert_passes(1)
        self.assertEqual(report_value(result, "measurement", "red_tests"), ["gpw-new"])

    def test_new_python_discovery_root_has_no_base_tests(self) -> None:
        (self.repo / TEST_FILE).unlink()
        self.commit_all()
        self.base_sha = self.git("rev-parse", "HEAD").stdout.strip()

        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + OLD_TEST + NEW_TEST)
        self.add_file("a.py", "answer = 2\n")
        result = self.check()
        self.assertEqual(result["outcome"], "fail", result)
        self.assertEqual(report_value(result, "measurement", "new_tests"), 2)
        self.assertEqual(report_value(result, "measurement", "red_tests"), [TEST_ID])

    def test_new_positional_unittest_discovery_root_has_no_base_tests(self) -> None:
        (self.repo / TEST_FILE).unlink()
        config = self.read_file("quality-gate.toml").replace(
            SHARD_COMMAND,
            json.dumps(["{python}", "-m", "unittest", "discover", "tests"]),
        )
        self.write_config(config)
        self.commit_all()
        self.base_sha = self.git("rev-parse", "HEAD").stdout.strip()

        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + """
import a

class Feature(unittest.TestCase):
    def test_new(self):
        self.assertEqual(a.answer, 2)
""")
        self.add_file("a.py", "answer = 2\n")
        result = self.assert_passes(1)
        self.assertEqual(report_value(result, "measurement", "red_tests"), [TEST_ID])

    def test_base_discovery_keeps_tests_from_a_named_unittest_module(self) -> None:
        from quality_gate import python_tests

        test_file = "test_feature.py"
        self.add_file(test_file, PYTHON_TEST_HEADER + OLD_TEST)
        run = json.dumps(["{python}", "-m", "unittest", "test_feature"])
        self.write_config(self.read_file("quality-gate.toml").replace(
            SHARD_COMMAND, run,
        ))
        spec = load_config(self.repo).checks["unit"].spec
        (self.base / "repository-files.json").write_text(json.dumps([test_file]), encoding="utf-8")
        evidence = named_evidence(python_tests.probe_suite(
            self.repo, spec, self.base, None, historical=True,
        ))
        self.assertFalse(evidence.input_missing)
        self.assertEqual(evidence.tests, {OLD_TEST_ID: test_file})

    def test_unlisted_module_import_failure_keeps_its_module_name(self) -> None:
        from quality_gate import python_tests

        self.add_file(".gitignore", "tests/test_external.py\n")
        self.add_file("tests/test_external.py", "raise RuntimeError('broken import')\n")
        context = self.candidate_context()
        inventory = self.base / "repository-files.json"
        inventory.write_text(json.dumps(context.inventory_files), encoding="utf-8")
        spec = context.config.checks["unit"].spec
        discovery = python_tests.probe_suite(self.repo, spec, self.base, None)
        self.assertEqual(list(discovery.collection_errors), ["test_external"])

    def test_replay_installs_files_of_test_flagged_classes(self) -> None:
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

    def test_unittest_module_command_replays_native_ids(self) -> None:
        from quality_gate import test_shards
        from quality_gate.run_state import Failure, FailureKind

        run = json.dumps(["{python}", "-I", "-m", "unittest", "discover", "-s", "tests"])
        self.write_config(self.config_path.read_text(encoding="utf-8").replace(
            SHARD_COMMAND, run,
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
        requested = {
            name: source,
            "test_missing.Feature.test_new": "test_missing.py",
            "test_broken.Feature.test_new": "test_broken.py",
        }
        with (contextlib.chdir(self.repo), mock.patch.object(sys, "path", [str(self.repo), *sys.path]),
              mock.patch.dict(sys.modules), self.discovery_scope()):
            discovery = test_shards._unittest_probe("unittest", args, None)
            keys = {row.test.name: row.test for row in discovery.tests}
            selected = [keys.get(test.name, test) for test in selection(requested)]
            replay = named_report(test_shards._unittest_probe("unittest", args, selected))
        self.assertEqual(replay["outcomes"], {name: "passed"})
        errors = replay["collection_errors"]
        self.assertEqual(errors.keys(), {"test_missing.py", "test_broken.py"})
        self.assertIn("missing_helper", errors["test_missing.py"])
        self.assertEqual(errors["test_broken.py"], "broken defining file")
        self.assertEqual(replay["collection_failures"], {
            "test_missing.py": [Failure(FailureKind.MISSING_DEFINITION, "missing_helper")],
            "test_broken.py": [Failure(FailureKind.OTHER)],
        })

    def test_unittest_replay_classifies_a_missing_definition_in_module_setup(self) -> None:
        from quality_gate import test_shards
        from quality_gate.run_state import Failure, FailureKind

        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + OLD_TEST + NEW_TEST + (
            "\ndef setUpModule():\n"
            "    import a\n"
            "    return a.moved_definition\n"
        ))
        with (contextlib.chdir(self.repo), mock.patch.object(sys, "path", sys.path.copy()),
              mock.patch.dict(sys.modules), self.discovery_scope()):
            args = ["discover", "-s", "tests"]
            discovery = test_shards._unittest_probe("unittest", args, None)
            requested = [row.test for row in discovery.tests if row.test.name == TEST_ID]
            report = named_report(test_shards._unittest_probe("unittest", args, requested))
        fixture, = report["collection_errors"]
        self.assertIn("moved_definition", report["collection_errors"][fixture])
        self.assertEqual(report["collection_failures"], {
            fixture: [Failure(FailureKind.MISSING_DEFINITION, "moved_definition", ("a.py:",))],
        })
        self.assertEqual(report["outcomes"], {TEST_ID: "not run"})

    def test_python_suite_probe_collects_then_replays_selected_ids(self) -> None:
        from quality_gate import python_tests

        old = OLD_TEST.replace("a.answer = 2", 'pathlib.Path("old-test-ran").touch()')
        new = NEW_TEST.replace(
            "        self.assertEqual",
            '        pathlib.Path("new-test-ran").touch()\n        self.assertEqual',
        )
        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + old + new)
        raw = tomllib.loads(SUITE)["checks"]["unit"]["python"]
        spec = python_tests.parse_spec(raw, self.config_path, "checks.unit")
        directory = self.base / "probe"
        directory.mkdir()

        (directory / "repository-files.json").write_text(json.dumps([TEST_FILE]), encoding="utf-8")
        collected = python_tests.probe_suite(self.repo, spec, directory, None)
        discovery = named_evidence(collected)
        self.assertEqual(discovery.tests, {TEST_ID: TEST_FILE, "test_feature.Feature.test_old": TEST_FILE})
        self.assertEqual(discovery.outcomes, {})
        self.assertFalse(any(self.repo.glob("*-test-ran")))

        replay = named_evidence(python_tests.probe_suite(
            self.repo, spec, directory, [test for test in collected.tests if test.name == TEST_ID],
        ))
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
        obsolete = self.add_file("docs/obsolete.txt", "#!/usr/bin/env mystery\nOld documentation\n")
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
        result = self.check()
        self.assertEqual(result["outcome"], "fail", result)
        exempted, no_red = sorted(report_rows(result, "findings"), key=lambda row: bool(row["blocking"]))
        self.assertEqual((exempted["kind"], exempted["status"]), ("altered", "exempted"))
        self.assertEqual((no_red["status"], no_red["blocking"]), ("no_red_test", True))

    def test_changed_tests_require_comparable_definitions_for_existing_ids(self) -> None:
        from quality_gate.fails_first import _TestDefinition, _changed_tests

        files = dict.fromkeys((TEST_ID, OLD_TEST_ID, "unchanged"), TEST_FILE)
        definitions = {OLD_TEST_ID: "after", "unchanged": "same"}
        old, unchanged = selection({OLD_TEST_ID: TEST_FILE, "unchanged": TEST_FILE})
        known = {
            old: _TestDefinition("before", "before"),
            unchanged: _TestDefinition("same", "same"),
        }
        evidence = suite_evidence(files, {}, {}, definitions)
        evidence = replace(evidence, assertions=evidence.definitions)
        tests, setup = _changed_tests(evidence, known)
        changed = named(tests)
        self.assertEqual({name: test.kind for name, test in changed.items()},
                         {TEST_ID: "new", OLD_TEST_ID: "altered"})
        self.assertEqual(setup, [])
        for before, after in ((None, definitions), ("before", {})):
            with self.subTest(before=before, after=after), self.assertRaisesRegex(
                MeasurementUnavailableError,
                f"no comparable test definition for {OLD_TEST_ID} in {TEST_FILE}",
            ):
                receipt = suite_evidence({OLD_TEST_ID: TEST_FILE}, {}, {}, after)
                _changed_tests(receipt, {old: _TestDefinition(before, "before")})
        missing_assertions = (
            (_TestDefinition("before", None), _TestDefinition("after", "proof")),
            (_TestDefinition("before", "proof"), _TestDefinition("after", None)),
        )
        for original, candidate in missing_assertions:
            with self.subTest(original=original, candidate=candidate), self.assertRaisesRegex(
                MeasurementUnavailableError,
                f"no comparable test assertions for {OLD_TEST_ID} in {TEST_FILE}",
            ):
                original.change(candidate, judged(OLD_TEST_ID, TEST_FILE, "altered"))

    def test_preserving_verdict_requires_a_failed_assertion_or_a_missing_definition(self) -> None:
        from quality_gate.fails_first import _BaseResult, _DefinitionChanges
        from quality_gate.run_state import Failure, FailureKind, Phase
        from quality_gate.test_results import Outcome

        missing = Failure(FailureKind.MISSING_DEFINITION, "move")
        assertion = Failure(FailureKind.ASSERTION, phase=Phase.BODY)
        other = Failure(FailureKind.OTHER)
        existing = Failure(FailureKind.MISSING_DEFINITION, "existing", ("a.py:",))
        definitions = _DefinitionChanges({"existing": {""}}, {"existing": {""}, "move": {""}})
        cases = (
            (_BaseResult(Outcome.PASSED, executed_assertions=1), "passed_on_base"),
            (_BaseResult(Outcome.SKIPPED, failures=(missing,)), None),
            (_BaseResult(Outcome.FAILED, failures=(assertion,)), "hidden_behaviour_change"),
            (_BaseResult(startup_failure="assertion in setup", failures=(assertion,)), None),
            (_BaseResult(Outcome.ERRORED, failures=(missing,)), "not_runnable_on_base"),
            (_BaseResult(Outcome.ERRORED, failures=(existing,)), "hidden_behaviour_change"),
            (_BaseResult(Outcome.ERRORED, failures=(missing, other)), None),
        )
        for result, status in cases:
            with self.subTest(result=result):
                self.assertEqual(result.preserving_status(definitions), status)

    def test_missing_status_requires_the_attribute_to_belong_to_a_receiver_scope(self) -> None:
        from quality_gate.fails_first import _DefinitionChanges
        from quality_gate.run_state import Failure, FailureKind

        changes = _DefinitionChanges({}, {"render": {"a.py:Base"}})
        for owners, status in (
            (("a.py:Child", "a.py:Base"), "not_runnable_on_base"),
            (("b.py:Base",), "hidden_behaviour_change"),
        ):
            with self.subTest(owners=owners):
                failure = Failure(FailureKind.MISSING_DEFINITION, "render", owners)
                self.assertEqual(changes.missing_status(failure), status)

    def test_missing_replay_status_requires_a_verified_definition_for_every_error(self) -> None:
        from quality_gate.fails_first import _DefinitionChanges
        from quality_gate.run_state import Failure, FailureKind

        changes = _DefinitionChanges({}, {"render": {"a.py:View"}})
        missing = Failure(FailureKind.MISSING_DEFINITION, "render", ("a.py:View",))
        unknown = Failure(FailureKind.MISSING_DEFINITION, "unrelated")
        wrong_receiver = Failure(FailureKind.MISSING_DEFINITION, "render", ("b.py:View",))
        self.assertEqual(changes.missing_replay_status((missing,)), "not_runnable_on_base")
        self.assertIsNone(changes.missing_replay_status((missing, unknown)))
        self.assertEqual(changes.missing_replay_status((missing, wrong_receiver)), "hidden_behaviour_change")

    def test_preserving_finding_includes_the_missing_names_on_the_test(self) -> None:
        from quality_gate.fails_first import _BaseResult, _DefinitionChanges, _preserving_finding
        from quality_gate.run_state import Failure, FailureKind
        from quality_gate.test_results import Outcome

        test = judged(TEST_ID, TEST_FILE, "new")
        definitions = _DefinitionChanges({}, {"render": {"a.py:"}})
        missing = Failure(FailureKind.MISSING_DEFINITION, "render")
        result = _BaseResult(Outcome.ERRORED, failures=(missing, missing))
        self.assertEqual(_preserving_finding(test, result, definitions), {
            "subject": TEST_ID, "file": TEST_FILE, "kind": "new",
            "blocking": False, "status": "not_runnable_on_base", "missing_definitions": ["render"],
            "rule": "fails_first/not_runnable_on_base",
            "diagnostic": f"new test {TEST_ID} not runnable on the base (missing definition)",
        })
        self.assertIsNone(_preserving_finding(test, result, _DefinitionChanges()))

    def test_replay_attributes_startup_failures_only_to_tests_they_prevent(self) -> None:
        from quality_gate.fails_first import _BaseResult, _Replay, _Suite
        from quality_gate.run_state import Failure, FailureKind
        from quality_gate.test_results import Outcome

        moved = judged("moved", TEST_FILE, "new")
        passed = judged("passed", "tests/test_other.py", "new")
        blocked = judged("blocked", passed.file, "new")
        suite = mock.create_autospec(_Suite, instance=True)
        group = _Replay(suite, {test.occurrence: test for test in (moved, passed, blocked)}, None)
        launcher = "launcher.py"
        missing = Failure(FailureKind.MISSING_DEFINITION, "helper")
        other = Failure(FailureKind.OTHER)
        files = {test.name: test.file for test in (moved, passed, blocked)}
        receipt = replace(
            suite_evidence(files, {passed.name: Outcome.PASSED},
                           {launcher: "missing import", moved.file: "broken fixture"}, {}),
            collection_failures={launcher: (missing,), moved.file: (other,)},
        )
        startup = _BaseResult.for_suite(group, receipt)
        self.assertEqual(startup, _BaseResult(startup_failure="launcher.py: missing import; "
                                                            f"{moved.file}: broken fixture",
                                             failures=(missing, other)))
        self.assertEqual(_BaseResult.for_test(blocked, receipt, startup), startup)
        self.assertEqual(_BaseResult.for_test(passed, receipt, startup), _BaseResult(Outcome.PASSED))
        local_error = _BaseResult(
            startup_failure=f"{moved.file}: broken fixture", failures=(other,),
        )
        self.assertEqual(_BaseResult.for_test(moved, receipt, startup), local_error)
        self.assertFalse(group.can_record(receipt, preserving=False))
        self.assertTrue(group.can_record(receipt, preserving=True))

    def test_replay_evidence_requires_assertion_failures_for_red(self) -> None:
        from quality_gate import fails_first
        from quality_gate.run_state import Failure, FailureKind, Phase, RepositoryInventory
        from quality_gate.test_results import Outcome

        file, other = TEST_FILE, "tests/test_other.py"
        altered = judged(OLD_TEST_ID, file, "altered")
        new = judged(TEST_ID, other, "new")
        tests = {altered.occurrence: altered, new.occurrence: new}
        files = {altered.name: file, new.name: other}
        inventory = RepositoryInventory(self.repo, frozenset(files.values()))
        outcomes = {altered.name: Outcome.NOT_RUN, new.name: Outcome.FAILED}
        receipt = replace(
            suite_evidence(files, outcomes, {"launcher.py": "startup failed"}, {}),
            failures={new.occurrence: (Failure(FailureKind.ASSERTION, phase=Phase.BODY),)},
            collection_failures={"launcher.py": (Failure(FailureKind.ASSERTION),)},
        )
        suite = mock.create_autospec(fails_first._Suite, instance=True)
        suite.name = "unit"
        suite.replay.return_value = receipt

        evidence = fails_first._Evidence()
        evidence.replay(fails_first._Replay(suite, tests, base_started=True), inventory)
        suite.replay.assert_called_once_with(inventory, list(tests))
        self.assertEqual(evidence.red, {new})
        self.assertEqual(evidence.errors, [f"altered test {altered.name}: launcher.py: startup failed"])

        evidence = fails_first._Evidence()
        group = fails_first._Replay(suite, tests, base_started=True)
        evidence.record_suite(group, suite_evidence({new.name: file}, outcomes, {file: "load failed"}, {}))
        self.assertEqual(evidence.red, set())
        self.assertEqual(evidence.errors, [
            f"altered test {altered.name}: {file}: load failed",
            f"new test {new.name}: missing result from defining file",
        ])

        suite.replay.return_value = suite_evidence(files, {new.name: Outcome.PASSED}, {}, {})
        evidence = fails_first._Evidence()
        evidence.replay(fails_first._Replay(suite, tests, base_started=False), inventory)
        self.assertEqual((evidence.red, evidence.findings, evidence.errors), (set(), [], []))
        evidence.replay(fails_first._Replay(suite, tests, None), inventory)
        self.assertEqual(evidence.findings, [fails_first._finding(new)])
        self.assertEqual(evidence.errors, [f"altered test {altered.name}: missing result from defining file"])

    def test_strict_record_proves_red_only_on_an_assertion_failure(self) -> None:
        from quality_gate import fails_first
        from quality_gate.run_state import Failure, FailureKind, Phase
        from quality_gate.test_results import Outcome

        assertion = judged("assertion", TEST_FILE, "new")
        missing = judged("missing", TEST_FILE, "new")
        startup = judged("startup", TEST_FILE, "altered")
        other = judged("other", TEST_FILE, "altered")
        skipped = judged("skipped", TEST_FILE, "new")
        passing = judged("passing", TEST_FILE, "new")
        definitions = fails_first._DefinitionChanges()
        evidence = fails_first._Evidence()
        evidence.record(
            assertion,
            fails_first._BaseResult(
                Outcome.FAILED, failures=(Failure(FailureKind.ASSERTION, phase=Phase.BODY),),
            ),
            definitions,
        )
        evidence.record(
            missing,
            fails_first._BaseResult(
                Outcome.ERRORED,
                failures=(Failure(FailureKind.MISSING_DEFINITION, "new_helper"),),
            ),
            definitions,
        )
        evidence.record(
            startup,
            fails_first._BaseResult(
                startup_failure="could not load", failures=(Failure(FailureKind.ASSERTION),),
            ),
            definitions,
        )
        evidence.record(
            other,
            fails_first._BaseResult(Outcome.ERRORED, failures=(Failure(FailureKind.OTHER),)),
            definitions,
        )
        evidence.record(skipped, fails_first._BaseResult(Outcome.SKIPPED), definitions)
        evidence.record(passing, fails_first._BaseResult(Outcome.PASSED), definitions)
        self.assertEqual(evidence.red, {assertion})
        self.assertEqual(evidence.findings, [fails_first._finding(passing)])
        self.assertEqual(evidence.errors, [
            f"new test {missing.name}: errored (missing new_helper)",
            f"altered test {startup.name}: could not load",
            f"altered test {other.name}: errored without an assertion failure",
            f"new test {skipped.name}: skipped",
        ])

    def test_characterization_trailer_exempts_one_test(self) -> None:
        self.add_file("a.py", 'answer = int("1")\n')
        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + OLD_TEST + GREEN_TEST)
        self.commit_all(f"Document current behavior\n\nCharacterization-Test: {TEST_ID}")
        commit = self.git("rev-parse", "HEAD").stdout.strip()
        result = self.check()
        self.assertEqual(result["outcome"], "fail", result)
        self.assertIs(report_value(result, "measurement", "test_only"), expr2=False)
        exempted, no_red = sorted(report_rows(result, "findings"), key=lambda row: bool(row["blocking"]))
        self.assertEqual((exempted["subject"], exempted["commit"]), (TEST_ID, commit))
        self.assertEqual((exempted["status"], exempted["blocking"]), ("exempted", False))
        self.assertEqual((no_red["status"], no_red["blocking"]), ("no_red_test", True))
        self.add_file(TEST_FILE, self.read_file(TEST_FILE) + GREEN_TEST.replace("test_new", "test_other"))
        result = self.check()
        self.assertEqual(result["outcome"], "fail")
        self.assertEqual([row["subject"] for row in report_rows(result, "findings") if row["blocking"]],
                         ["a.py"])

    def test_import_of_new_module_is_not_red(self) -> None:
        self.add_file("new_module.py", "def answer():\n    return 2\n")
        test = "\nimport new_module\n" + OLD_TEST + NEW_TEST.replace("a.answer", "new_module.answer()")
        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + test)
        result = self.check()
        self.assert_not_proved_red(result, f"{TEST_ID}: errored without an assertion failure")

    def test_import_error_inside_a_new_test_is_not_red(self) -> None:
        self.add_file("new_module.py", "def value():\n    return 2\n")
        self.add_file("a.py", "answer = 2\n")
        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + OLD_TEST + """
    def test_new(self):
        from new_module import value
        self.assertEqual(a.answer, value())
""")
        result = self.check()
        self.assert_not_proved_red(result, f"{TEST_ID}: errored without an assertion failure")

    def test_test_red_only_by_a_missing_name_runs_against_its_stub(self) -> None:
        self.add_file("a.py", "answer = 1\n\ndef helper():\n    return 2\n")
        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + OLD_TEST + """
    def test_new(self):
        self.assertTrue(hasattr(a, "helper"))
""")
        self.assert_strict_failure(self.check(), TEST_ID)

    def test_new_method_runs_against_its_stub_on_the_existing_class(self) -> None:
        self.add_file("a.py", "answer = 1\n\nclass Box:\n    pass\n")
        self.commit_all()
        self.base_sha = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("a.py", "answer = 1\n\nclass Box:\n    def size(self):\n        return 2\n")
        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + OLD_TEST + """
    def test_new(self):
        self.assertTrue(callable(a.Box.size))
""")
        self.assert_strict_failure(self.check(), TEST_ID)

    def add_replay_fixture(self) -> None:
        self.add_file("tests/support.py", "def old_helper():\n    return 1\n")
        self.add_file("tests/test_a.py", "import test_b\n")
        self.add_file("tests/test_b.py", PYTHON_TEST_HEADER + "class Cases(unittest.TestCase):\n"
                      "    def test_old(self):\n        pass\n")
        self.commit_all()
        self.base_sha = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("tests/support.py", "def new_helper():\n    return 2\n")

    def test_python_replays_candidate_importers_support_and_fixture_deletion(self) -> None:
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
                        SHARD_COMMAND, json.dumps(run),
                    ))
                result = self.assert_passes(1)
                self.assertEqual(report_value(result, "measurement", "red_tests"), ["test_b.Cases.test_new"])
                self.assertNotIn("startup_proofs", report_object(result, "measurement"))

    def test_defining_file_import_error_does_not_prove_new_tests_red(self) -> None:
        self.add_replay_fixture()
        self.add_file("new_module.py", "def new_helper():\n    return 2\n")
        source = "tests/test_b.py"
        self.add_file(source, self.read_file(source) + "\n    def test_one(self):\n"
                      "        self.assertEqual(new_helper(), 2)\n"
                      "\n    def test_two(self):\n        self.assertEqual(new_helper(), 2)\n"
                      "\nfrom new_module import new_helper\n")
        result = self.check()
        self.assert_not_proved_red(result, "test_b.Cases.test_one: errored without an assertion failure")

    def test_no_diff_base_is_not_applicable(self) -> None:
        process, document = self.run_json(env=self.default_tool_env())
        result = self.check_by_id(document, "fails-first")
        self.assertEqual(result["outcome"], "not_applicable")
        self.assertIs(result["satisfied"], expr2=True)
        self.assertEqual(result["reason"], "no diff base: there is no change to judge")
        self.assertEqual((process.returncode, document["decision"], document["state"]),
                         (0, "accepted", "accepted"), process.stderr)
        source = self.base / "result.json"
        source.write_text(process.stdout, encoding="utf-8")
        projection = project_repository_map(
            source.read_text(encoding="utf-8"), checks.DECISION_MESSAGES, adapters=ADAPTERS,
        )
        destination = self.base / "snapshot.json"
        write_repository_map(str(destination), projection)
        snapshot = report_object(json.loads(destination.read_text(encoding="utf-8")))
        self.assertEqual(snapshot["state"], "accepted")
        self.assertEqual(self.check_by_id(snapshot, "fails-first")["outcome"], "not_applicable")
        self.assertEqual(snapshot["not_measured"], [])

    def test_invalid_diff_base_is_not_measured(self) -> None:
        process, document = self.run_json("--diff-base", "missing-revision", env=self.default_tool_env())
        result = self.check_by_id(document, "fails-first")
        self.assertEqual((result["execution"], result["outcome"]), ("not_run", "unsupported"))
        self.assertIs(result["satisfied"], expr2=False)
        self.assertIn("--diff-base 'missing-revision'", report_text(result, "reason"))
        self.assertEqual((process.returncode, document["decision"]), (1, "rejected"), process.stderr)
        self.assertEqual(document["state"], "accepted")

    def test_fails_first_rejection_keeps_state_accepted(self) -> None:
        identifier = "regression-proof"
        self.write_config(self.read_file("quality-gate.toml").replace("fails-first", identifier))
        self.add_file("a.py", 'answer = int("1")\n')
        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + OLD_TEST + GREEN_TEST)

        process, document = self.run_json("--diff-base", self.base_sha, env=self.default_tool_env())
        self.assert_strict_failure(self.check_by_id(document, identifier), TEST_ID)
        self.assertEqual((process.returncode, document["decision"]), (1, "rejected"), process.stderr)
        self.assertEqual(document["state"], "accepted")

    def test_base_checkout_runs_the_callers_git_with_an_explicit_environment(self) -> None:
        env, log = self.fake_git_recording()
        target = self.base / "checkout"
        with caller_environment(self.env(env)):
            fails_first._checkout(self.repo, self.base_sha, target)
        calls = log.read_text(encoding="utf-8").splitlines()
        self.assertEqual([call.rpartition(" ")[2] for call in calls], ["unset", "unset"])
        self.assertEqual(self.git("-C", str(target), "rev-parse", "HEAD").stdout.strip(), self.base_sha)

    def test_base_checkout_failure_is_not_measured(self) -> None:
        from quality_gate.policy import GateError

        commit = self.commit_answer()
        real_run = Repository.run

        def run(
            repository: Repository, args: list[str], what: str, *, expected: tuple[int, ...] = (0,),
        ) -> RunResult:
            if "checkout" in args:
                raise GateError("base checkout failed")
            return real_run(repository, args, what, expected=expected)

        with mock.patch.object(Repository, "run", run):
            result = self.check()
        self.assertEqual((result["execution"], result["outcome"]), ("not_run", "unsupported"))
        self.assertIn("base checkout failed", report_text(result, "reason"))
        self.assertIn(commit, report_text(result, "reason"))

    def test_pass_line_times_the_entire_fails_first_check(self) -> None:
        with DrivenClock(step=0.01).driving():
            process, document = self.run_json("--only", "fails-first", "--diff-base", self.base_sha)
        result = self.check_by_id(document, "fails-first")
        duration = report_field(result, float, "duration_seconds")
        self.assertGreater(duration, 0)
        self.assertIn(
            f"check: fails-first (fails_first): passed (no new tests, {duration:.3f}s)", process.stderr,
        )

    def assert_no_red_test(self, result: dict[str, object], needle: str) -> None:
        self.assertEqual(result["outcome"], "fail", result)
        self.assertEqual(report_value(result, "measurement", "proved_red"), 0)
        blocking = [row for row in report_rows(result, "findings") if row["blocking"]]
        self.assertEqual(len(blocking), 1, blocking)
        finding = blocking[0]
        self.assertEqual((finding["status"], finding["rule"], finding["kind"]),
                         ("no_red_test", "fails_first/no_red_test", "production"))
        diagnostic = report_text(finding, "diagnostic")
        self.assertIn(needle, diagnostic)
        self.assertIn("fails on the base by an assertion", diagnostic)
        self.assertIn("refactor (", diagnostic)
        self.assertIn("preserving rules", diagnostic)

    def test_production_change_without_new_tests_fails_and_names_both_ways(self) -> None:
        self.add_file("a.py", "answer = 2\n")
        self.commit_all("chore (bump answer)")
        self.assert_no_red_test(self.check(), "a.py")

    def test_production_change_without_red_test_refused_for_dirty_and_structural_edits(self) -> None:
        self.add_file("b.py", "value = 1\n")
        self.commit_all()
        self.base_sha = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("a.py", "answer = 2\n")
        self.assert_no_red_test(self.check(), "a.py")
        self.git("add", "a.py")
        self.assert_no_red_test(self.check(), "a.py")
        self.git("reset", "HEAD", "a.py")
        self.add_file("a.py", "answer = 1\n")
        self.add_file("extra.py", "# comment only new module\n")
        self.assert_no_red_test(self.check(), "extra.py")
        (self.repo / "extra.py").unlink()
        (self.repo / "b.py").unlink()
        self.assert_no_red_test(self.check(), "b.py")
        (self.repo / "b.py").symlink_to("missing.py")
        self.assert_no_red_test(self.check(), "b.py")
        (self.repo / "b.py").unlink()
        self.add_file("b.py", "value = 1\n")
        self.add_file("a.py", 'answer = int("1")\n')
        self.commit_all(REFACTOR_SUBJECT)
        self.assertEqual(self.check()["outcome"], "pass")
        self.add_file("a.py", 'answer = int("1")\nother = 2\n')
        self.assert_no_red_test(self.check(), "a.py")

    def test_ert_production_change_without_red_test_is_refused(self) -> None:
        self.use_ert()
        self.add_file("a.el", "(setq gpw-answer 2)\n")
        self.commit_all("docs (update value)")
        self.assert_no_red_test(self.check(), "a.el")

    def test_replacing_xml_with_python_at_a_shared_suffix_adds_production_code(self) -> None:
        self.add_file("build.spec", "<build/>\n")
        self.commit_all()
        self.base_sha = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("build.spec", "answer = 1\n")
        self.assert_no_red_test(self.check(), "build.spec")

    def test_replacing_an_extensionless_script_with_data_removes_production_code(self) -> None:
        self.add_file("launch", "#!/usr/bin/env python3\nprint('hello')\n")
        self.commit_all()
        self.base_sha = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("launch", "ordinary data\n")
        self.assert_no_red_test(self.check(), "launch")

    def test_lisp_reader_labels_keep_the_binding_that_a_reference_uses(self) -> None:
        self.use_ert()
        self.add_file("a.el", "(defconst gpw-answer '(#1=(a) #2=(b) #1#))\n")
        self.commit_all()
        self.base_sha = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("a.el", "(defconst gpw-answer '(#2=(a) #1=(b) #1#))\n")
        self.assert_no_red_test(self.check(), "a.el")

    def test_lisp_macro_can_distinguish_shared_arguments_from_copies(self) -> None:
        self.use_ert()
        macro = "(defmacro gpw-same (left right) (eq left right))\n"
        self.add_file("a.el", macro + "(setq gpw-answer (if (gpw-same #1=(a) #1#) 1 2))\n")
        self.commit_all()
        self.base_sha = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("a.el", macro + "(setq gpw-answer (if (gpw-same (a) (a)) 1 2))\n")
        self.assert_no_red_test(self.check(), "a.el")

    def test_lisp_definition_inside_a_literal_vector_is_data(self) -> None:
        self.use_ert()
        source = '(setq gpw-answer [(defun sample () "first" 1)])\n'
        self.add_file("a.el", source)
        self.commit_all()
        self.base_sha = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("a.el", source.replace("first", "second"))
        self.assert_no_red_test(self.check(), "a.el")

    def test_non_comment_changes_in_python_lisp_and_bash_require_a_red_test(self) -> None:
        self.use_ert()
        self.add_file("README.md", "# Title\n")
        self.add_file(
            "a.py",
            '"""Old module doc."""\n'
            'def empty():\n    """Old."""\n\n'
            'class Box:\n    """Old class."""\n    def value(self):\n        """Old method."""\n'
            '        x = 1\n        "first"\n        return x\n',
        )
        self.add_file(
            "a.el",
            '(setq gpw-answer 1)\n(defun gpw-value () "Old." gpw-answer)\n(defun gpw-text () "old")\n',
        )
        self.add_file("run.sh", '#!/usr/bin/env bash\n# old\necho "# a"\n')
        self.commit_all()
        self.base_sha = self.git("rev-parse", "HEAD").stdout.strip()
        env = self.default_tool_env()
        self.add_file("README.md", "# Updated title\n")
        self.add_file(
            "a.py",
            '"""New module doc."""\n# moved line\n'
            'def empty():\n    pass\n\n'
            'class Box:\n    """New class."""\n    def value(self):\n'
            '        x = 1\n        "first"\n        return x\n',
        )
        self.add_file(
            "a.el",
            ';; note\n(setq gpw-answer 1)\n(defun gpw-value () "New." gpw-answer)\n'
            '(defun gpw-text () "old")\n',
        )
        self.add_file("run.sh", '#!/usr/bin/env bash\n\n# new\necho   "# a" # inline\n')
        process, document = self.run_json("--only", "fails-first", "--diff-base", self.base_sha, env=env)
        self.assertEqual(self.check_by_id(document, "fails-first")["outcome"], "pass", process.stderr)
        self.assertIn("no new tests", process.stderr)
        cases = (
            ("a.py", 'def value():\n    x = 1\n    "second"\n    return x\n', 0o644),
            ("a.py", 'def value():\n    x = 2\n    "first"\n    return x\n', 0o644),
            ("a.el", '(setq gpw-answer 1)\n(defun gpw-text () "new")\n', 0o644),
            ("run.sh", '#!/usr/bin/env bash\necho "# b"\n', 0o644),
            ("run.sh", '#!/usr/bin/env sh\necho "# a"\n', 0o644),
            ("run.sh", '#!/usr/bin/env bash\necho "# a"\n', 0o755),
        )
        for path, content, mode in cases:
            with self.subTest(path=path, content=content, mode=oct(mode)):
                self.git("checkout", "--", "a.py", "a.el", "run.sh")
                target = self.add_file(path, content)
                target.chmod(mode)
                _, document = self.run_json("--only", "fails-first", "--diff-base", self.base_sha, env=env)
                self.assert_no_red_test(self.check_by_id(document, "fails-first"), path)

    def test_unmeasured_replay_calls_nothing_proved(self) -> None:
        self.add_file("a.py", "answer = 2\n")
        self.add_file(
            TEST_FILE,
            PYTHON_TEST_HEADER + OLD_TEST + NEW_TEST
            + "\n    def test_broken(self):\n        raise RuntimeError('boom')\n",
        )
        process, document = self.run_json("--only", "fails-first", "--diff-base", self.base_sha)
        result = self.check_by_id(document, "fails-first")
        self.assertEqual((result["execution"], result["outcome"]), ("not_run", "unsupported"), result)
        self.assertIs(result["satisfied"], expr2=False)
        self.assertEqual(report_value(result, "measurement", "proved_red"), 0)
        self.assertEqual(report_value(result, "measurement", "red_tests"), [])
        self.assertEqual(report_rows(result, "measurement", "red_test_details"), [])
        self.assertIsNone(result.get("summary"))
        self.assertNotIn("proved red", process.stderr)

    def test_missing_shfmt_for_bash_change_is_not_measured(self) -> None:
        self.add_file("run.sh", "#!/usr/bin/env bash\necho one\n")
        self.commit_all()
        self.base_sha = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("run.sh", "#!/usr/bin/env bash\necho two\n")
        self.assert_not_proved_red(self.check(), "cannot run shfmt")

    def test_unrelated_collection_error_is_not_measured(self) -> None:
        self.add_file("tests/test_unrelated.py", "import absent_module\n")
        self.commit_all()
        self.base_sha = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("tests/test_unrelated.py", "import unittest\n")
        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + OLD_TEST + NEW_TEST)
        result = self.check()
        self.assertEqual(result["outcome"], "unsupported", result)
        self.assertIn("test_unrelated", report_text(result, "reason"))

    def test_base_discovery_uses_the_candidate_runner_even_when_the_base_runner_is_invalid(self) -> None:
        current = self.read_file("quality-gate.toml")
        self._prepare_new_python_test_with_base_policy(
            current, current.replace("[checks.unit.python]", "[checks.unit.bash]"),
        )
        result = self.assert_passes(1)
        self.assertEqual(report_value(result, "measurement", "red_tests"), [TEST_ID])

    def test_base_discovery_retains_successful_suites_and_failed_loads(self) -> None:
        from quality_gate import fails_first
        from quality_gate.adapters import language_drivers, load_config

        config = load_config(self.repo)
        from quality_gate.languages import Languages
        from quality_gate.policy import ConfigDocument

        suite = config.checks["unit"]
        language = suite.suite_language
        assert language is not None
        key = (suite.id, language)
        drivers = Languages(language_drivers()).suites()
        document = ConfigDocument.read(self.config_path)
        suites, _ = fails_first._configured_suites(config, drivers)
        discovery = fails_first._discover_base(self.repo, document, suites)
        vars(discovery)["seen"] = {key: named(discovery.seen[key])}
        self.assertEqual(discovery.started, {key: True})
        self.assertEqual(set(discovery.seen[key]), {OLD_TEST_ID})
        definition = vars(discovery)["seen"][key][OLD_TEST_ID]
        self.assertEqual(
            definition.source,
            "    def test_old(self):\n        a.answer = 2\n",
        )
        self.assertIsNotNone(definition.assertions)

        self.add_file("tests/test_broken.py", 'raise ImportError("base helper is missing")\n')
        discovery = fails_first._discover_base(self.repo, document, suites)
        vars(discovery)["seen"] = {key: named(discovery.seen[key])}
        self.assertEqual(discovery.started, {key: False})
        self.assertEqual(set(discovery.seen[key]), {OLD_TEST_ID})
        self.assertIn("base helper is missing", "".join(discovery.errors))

    def test_shell_summary_is_reported_as_not_measured(self) -> None:
        from quality_gate.policy import ParsedSpec

        descriptor = replace(
            ADAPTERS["source_chars"], name="unsupported-suite", keys=(),
            parse=lambda _raw, _root, _path, _key: ParsedSpec(None, "stub/1", ("tests",)),
        )
        self.write_config(
            "schema = 2\n\n[checks.smoke]\nadapter = \"unsupported-suite\"\n\n" + CHECK
        )
        with mock.patch.dict(ADAPTERS, {descriptor.name: descriptor}):
            result = self.check()
        self.assertEqual(result["outcome"], "unsupported", result)
        self.assertEqual(report_value(result, "measurement", "unmeasured_suites"), ["smoke"])

    def use_ert(self) -> None:
        config = self.read_file("quality-gate.toml")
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
        raw = tomllib.loads(ERT_SUITE)["checks"]["ert"]["lisp"]
        spec = elisp_tests.parse_spec(raw, self.repo, self.config_path, "checks.ert")
        directory = self.base / "probe"
        directory.mkdir()

        discovery = named_evidence(elisp_tests.probe_suite(self.repo, spec, directory, None))
        self.assertEqual(discovery.tests, {"gpw-old": source, "gpw-new": source})
        self.assertEqual(discovery.outcomes, {})
        self.assertFalse(any(self.repo.glob("*-test-ran")))

        replay = named_evidence(elisp_tests.probe_suite(
            self.repo, spec, directory, selection({"gpw-new": source}, collector=spec.suite),
        ))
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
        self.assertNotIn("startup_proofs", report_object(result, "measurement"))

    def test_ert_load_error_in_a_defining_file_is_not_red(self) -> None:
        self.use_ert()
        self.add_file("new.el", "(setq gpw-new-answer 2)\n")
        old = self.read_file("tests/cases.el")
        self.add_file("tests/cases.el", old + '(load (expand-file-name "new.el") nil t)\n'
                      "(ert-deftest gpw-new () (should (= gpw-new-answer 2)))\n")
        result = self.check()
        self.assert_not_proved_red(result, "new.el")

    def test_ert_void_function_is_not_red(self) -> None:
        self.use_ert()
        self.add_file("a.el", "(setq gpw-answer 2)\n(defun gpw-value () 2)\n")
        self.add_file(
            "tests/cases.el",
            self.read_file("tests/cases.el") + "(ert-deftest gpw-new () (should (= (gpw-value) 2)))\n",
        )
        result = self.check()
        self.assert_not_proved_red(result, "gpw-new: failed without an assertion failure")

    def test_ert_test_red_only_by_a_void_function_runs_against_its_stub(self) -> None:
        self.use_ert()
        self.add_file("a.el", "(setq gpw-answer 1)\n(defun gpw\\ value () 2)\n")
        self.add_file(
            "tests/cases.el",
            self.read_file("tests/cases.el") + "(ert-deftest gpw-new () (should (fboundp 'gpw\\ value)))\n",
        )
        self.assert_strict_failure(self.check(), "gpw-new")

    def test_ert_missing_base_production_does_not_prove_suite_red(self) -> None:
        self.use_ert()
        self.add_file("new.el", "(setq gpw-new-answer 2)\n")
        source = "tests/cases.el"
        self.add_file(source, self.read_file(source)
                      + "(ert-deftest gpw-new () (should (= gpw-answer 1)))\n"
                      "(ert-deftest gpw-other () (should (= gpw-answer 1)))\n")
        self.add_file("tests/suite.el", ERT_LAUNCHER.replace(
            "(ert-run-tests", '(load (expand-file-name "new.el") nil t)\n(ert-run-tests',
        ))
        result = self.check()
        self.assertEqual((result["execution"], result["outcome"]), ("not_run", "unsupported"), result)
        self.assertEqual(report_value(result, "measurement", "new_tests"), 2)
        self.assertEqual(report_value(result, "measurement", "proved_red"), 0)
        reason = report_text(result, "reason")
        self.assertIn("<suite startup>", reason)
        self.assertIn("new.el", reason)
        self.assertNotIn("startup_proofs", report_object(result, "measurement"))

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
        self.write_config(config.replace("[checks.ert", "[checks.editor").replace('["ert"]', '["editor"]'))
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

        duplicate = (
            "def load_tests(loader, tests, pattern):\n"
            "    cases = [Feature('test_new') for _ in range(3)]\n"
            "    for case, expected in zip(cases, (2, 1, 'absent'), strict=True):\n"
            "        case.expected = expected\n"
            "    return unittest.TestSuite(cases)\n"
        )
        occurrence = NEW_TEST.replace("a.answer, 2", "a.answer, int(self.expected)")
        result = self.judge_files({TEST_FILE: PYTHON_TEST_HEADER + OLD_TEST + occurrence + duplicate})
        self.assertEqual(report_value(result, "measurement", "new_tests"), 3)
        self.assertIn("2 of 3", report_text(report_rows(result, "findings")[0], "diagnostic"))
        self.assertRegex(report_text(result, "reason"), r"3 of 3, .*: errored without an assertion failure")

        self.add_file("a.py", "answer = 1\n")
        self.add_file(TEST_FILE, PYTHON_TEST_HEADER + OLD_TEST + NEW_TEST)
        self.add_file("tests/test_broken.py", "import absent_module\n")
        args = ["discover", "-s", "tests"]
        with (contextlib.chdir(self.repo), mock.patch.object(sys, "path", sys.path.copy()),
              mock.patch.dict(sys.modules), self.discovery_scope()):
            program = test_shards._UnittestProgram(module=None, argv=["unittest", *args], exit=False)
            program.runTests()
            collected = test_shards._unittest_probe("shards", ["-s", "tests"], None)
            discovery = named_report(collected)
            requested = [row.test for row in collected.tests if row.test.name == TEST_ID]
            replay = named_report(test_shards._unittest_probe("unittest", args, requested))
        self.assertEqual(replay["outcomes"], {TEST_ID: "failed"})
        self.assertEqual(replay["definitions"], {})
        self.assertEqual(discovery["definitions"], {
            OLD_TEST_ID: OLD_TEST[OLD_TEST.index("    def test_old"):], TEST_ID: NEW_TEST.lstrip("\n"),
        })
        self.assertIn("tests/test_broken.py", discovery["collection_errors"])

    def test_unittest_and_sharder_startup_errors_are_reported(self) -> None:
        from quality_gate import test_shards

        with (contextlib.chdir(self.repo), mock.patch.object(sys, "path", list(sys.path)),
              self.discovery_scope()):
            launches = (("unittest", ["discover", "-s", "absent"]), ("shards", ["-s", "absent"]))
            for kind, arguments in launches:
                with self.subTest(kind=kind):
                    report = named_report(test_shards._unittest_probe(kind, arguments, None))
                    self.assertEqual(report["tests"], {})
                    self.assertIn("absent", report["collection_errors"]["<suite startup>"])

    def test_python_probe_launch_failure_is_not_a_test_failure(self) -> None:
        missing_python = str(self.repo / "not-installed" / "python")
        run = json.dumps([missing_python, "-m", "unittest", "discover", "-s", "tests"])
        self.write_config(self.config_path.read_text(encoding="utf-8").replace(
            SHARD_COMMAND, run,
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

    def test_python_assertion_digest_preserves_literals_and_normalizes_formatting(self) -> None:
        from quality_gate.suite_probe import assertion_digests

        source = '''\
    def test_case(self):
        value = make_value()
        assert value == 1
        self.assertEqual("""long
literal""", str(value))
        with pytest.raises(ValueError):
            call(value)
'''
        original = assertion_digests({TEST_ID: source})
        setup = source.replace("make_value()", "make_other_value()").replace("value == 1", "value==1")
        self.assertEqual(assertion_digests({TEST_ID: setup}), original)
        changes = (("value == 1", "value == 2"), ("literal", "string"), ("ValueError", "TypeError"))
        for before, after in changes:
            with self.subTest(assertion=before):
                self.assertNotEqual(assertion_digests({TEST_ID: source.replace(before, after)}), original)

    def test_import_from_reads_the_failed_operand_and_ignores_explicit_import_errors(self) -> None:
        from quality_gate import probe_evidence
        from quality_gate.probe_evidence import _import_from

        def missing_operand() -> None:
            with mock.patch.object(probe_evidence, "describe_failure"):
                del probe_evidence.describe_failure
                from quality_gate.probe_evidence import (
                    _attribute_scope as present, describe_failure as alias,
                )
                self.fail(f"imported {present} and {alias}")

        def explicit_error() -> None:
            raise ImportError("cannot load", name="math")

        for load, name in ((missing_operand, "describe_failure"), (explicit_error, None)):
            with self.subTest(load=load.__name__):
                try:
                    load()
                except ImportError as error:
                    frame = error.__traceback__
                    assert frame is not None
                    self.assertEqual(_import_from(frame), name)
                else:
                    self.fail("expected ImportError")

    def test_pytest_probe_preserves_parametrized_ids_and_collection_errors(self) -> None:
        from quality_gate import suite_probe
        from quality_gate.run_state import Failure, FailureKind

        name = "tests/test_feature.py::test_answer[2]"
        other = "tests/test_feature.py::test_answer[3]"
        source = self.repo / TEST_FILE

        def answer() -> None:
            assert 2 == 2

        class CollectError(Exception):
            pass

        class Failed(BaseException):
            pass

        @runtime_checkable
        class StartupPlugin(Protocol):
            @staticmethod
            def pytest_load_initial_conftests(
                early_config: SimpleNamespace, args: list[str],
            ) -> Generator[None, SimpleNamespace, None]: ...

        def pytest_main(argv: list[str], *, plugins: list[object]) -> int:
            [probe] = plugins
            startup = probe
            assert isinstance(probe, suite_probe._PytestProbe)
            assert isinstance(startup, StartupPlugin)
            self.assertIsInstance(hash(startup), int)

            def run_hook(stage: Generator[None, SimpleNamespace, None], result: SimpleNamespace) -> None:
                next(stage)
                with self.assertRaises(StopIteration):
                    stage.send(result)

            hook = startup.pytest_load_initial_conftests(
                SimpleNamespace(pluginmanager=SimpleNamespace(hasplugin=lambda _: False)), [],
            )
            startup_error = ImportError("conftest import", name="helper")
            run_hook(hook, SimpleNamespace(excinfo=(ImportError, startup_error, None)))
            items = [
                SimpleNamespace(nodeid=item, path=source, location=(TEST_FILE, 0, ""), function=answer)
                for item in ([name] if name in argv else [name, other])
            ]
            config = SimpleNamespace(option=SimpleNamespace(), args=["tests"], rootpath=self.repo)
            session = SimpleNamespace(items=items, config=config)
            probe.pytest_sessionstart(session)
            if "--collect-only" in argv:
                probe.pytest_collection_finish(session)
                return 0
            self.assertIn("--continue-on-collection-errors", argv)
            self.assertEqual(config.args, ["tests"])
            with self.assertRaisesRegex(ValueError, "duplicate pytest"):
                probe.pytest_collection_finish(SimpleNamespace(items=[items[0], items[0]]))
            probe.pytest_collection_finish(session)
            self.assertEqual([item.nodeid for item in session.items], [name])
            probe.pytest_collectreport(SimpleNamespace(failed=True, nodeid=TEST_FILE, longreprtext="import"))
            error = CollectError("could not collect")
            error.__cause__ = ImportError("missing definition")
            probe.pytest_exception_interact(
                SimpleNamespace(nodeid=TEST_FILE),
                SimpleNamespace(when="collect", excinfo=SimpleNamespace(value=error)),
            )
            protocol = probe.pytest_runtest_protocol(items[0])
            next(protocol)
            run_hook(probe.pytest_runtest_setup(items[0]), SimpleNamespace(excinfo=None))
            probe.pytest_runtest_logreport(SimpleNamespace(
                nodeid=name, when="setup", failed=False, skipped=False, outcome="passed",
            ))
            probe.pytest_runtest_logreport(SimpleNamespace(
                nodeid=name, when="call", failed=True, skipped=False, outcome="failed",
            ))
            exception = SimpleNamespace(value=Failed("DID NOT RAISE"))
            probe.pytest_exception_interact(items[0], SimpleNamespace(when="call", excinfo=exception))
            probe.pytest_runtest_logreport(SimpleNamespace(
                nodeid=name, when="teardown", failed=False, skipped=False, outcome="passed",
            ))
            next(protocol, None)
            return 1

        pytest_module = SimpleNamespace(
            raises=self.assertRaises, warns=self.assertWarns,
            main=pytest_main, hookimpl=lambda **_: lambda function: function,
            Collector=SimpleNamespace(CollectError=CollectError), fail=SimpleNamespace(Exception=Failed),
        )
        with (contextlib.chdir(self.repo), mock.patch.dict(sys.modules, {"pytest": pytest_module}),
              self.discovery_scope(), pytest_probes_in_process()):
            self.use_pytest("{python}", name)
            _, requested = self.unit_discovery()
            evidence = named_report(suite_probe._pytest_probe([], requested.tests))
            discovery = named_report(suite_probe._pytest_probe([], None))
        self.assertEqual(discovery["definitions"], dict.fromkeys(
            (name, other), "        def answer() -> None:\n            assert 2 == 2\n",
        ))
        self.assertEqual(set(discovery["assertions"]), {name, other})
        self.assertEqual(discovery["assertions"][name], discovery["assertions"][other])
        self.assertEqual(evidence["outcomes"], {name: "failed"})
        self.assertEqual(evidence["collection_errors"], {TEST_FILE: "import"})
        self.assertEqual(evidence["failures"], {name: [Failure(FailureKind.ASSERTION)]})
        self.assertEqual(evidence["collection_failures"], {
            "<suite startup>": [Failure(FailureKind.MISSING_DEFINITION, "helper")],
            TEST_FILE: [Failure(FailureKind.OTHER)],
        })

    def test_pytest_distinguishes_startup_errors_from_incomplete_runs(self) -> None:
        from quality_gate import suite_probe

        probe = suite_probe._PytestProbe(selection({TEST_ID: TEST_FILE}))
        probe.pytest_exception_interact(
            SimpleNamespace(nodeid=TEST_ID), SimpleNamespace(when="call", excinfo=None),
        )
        self.assertEqual(probe.failures, {})
        probe.check_completion(4, "  could not load conftest  ")
        self.assertEqual(probe.errors, {"<suite startup>": "could not load conftest"})
        probe.check_completion(2, "interrupted by collection failure")
        self.assertEqual(probe.errors, {"<suite startup>": "could not load conftest"})
        probe.collected = True
        with self.assertRaisesRegex(ValueError, r"could not start or complete \(exit 3\)"):
            probe.check_completion(3, "")

    def test_pytest_base_discovery_distinguishes_missing_paths_from_pyargs(self) -> None:
        from quality_gate import suite_probe

        def pytest_main(argv: list[str], *, plugins: list[object]) -> int:
            probe = plugins[0]
            assert isinstance(probe, suite_probe._PytestProbe)
            pyargs = "--pyargs" in argv
            config = SimpleNamespace(
                args=[next(argument for argument in argv if not argument.startswith("-"))],
                option=SimpleNamespace(pyargs=pyargs),
            )
            self.assertIs(probe.pytest_collection(SimpleNamespace(config=config)), None if pyargs else True)
            self.assertIs(probe.input_missing, not pyargs)
            return 5

        pytest_module = SimpleNamespace(
            main=pytest_main, hookimpl=lambda **_: lambda function: function,
        )
        with contextlib.chdir(self.repo), mock.patch.dict(sys.modules, {"pytest": pytest_module}):
            missing = vars(suite_probe._pytest_probe(
                ["tests/absent.py::test_example"], None, historical=True,
            ))
            module = vars(suite_probe._pytest_probe(["--pyargs", "example"], None, historical=True))
        self.assertTrue(missing["input_missing"])
        self.assertEqual(missing["collection_errors"], {})
        self.assertFalse(module["input_missing"])

    def test_pytest_probe_collects_replays_and_reports_startup_errors_with_real_pytest(self) -> None:
        """Exercise collection, replay and startup errors without loading ancestor conftests."""
        from quality_gate import python_tests
        from quality_gate.run_state import Failure, FailureKind
        from quality_gate.test_results import Outcome

        pytest_python = create_pytest_venv(self.base / "pytest-venv")
        sample = "tests/test_sample.py"
        self.add_file(
            sample,
            "def test_passing() -> None:\n"
            "    assert 1 + 1 == 2\n\n"
            "def test_failing() -> None:\n"
            "    assert 1 + 1 == 3\n",
        )
        run_command = json.dumps([str(pytest_python), "-m", "pytest", "--confcutdir=.", sample])
        raw = tomllib.loads(SUITE.replace(
            SHARD_COMMAND,
            run_command,
        ))["checks"]["unit"]["python"]
        spec = python_tests.parse_spec(raw, self.config_path, "checks.unit")
        directory = self.base / "pytest-probe"
        directory.mkdir()

        passing_id = f"{sample}::test_passing"
        failing_id = f"{sample}::test_failing"
        historical = self.base / "historical"
        historical.mkdir()
        inventory = directory / "repository-files.json"
        inventory.write_text("[]", encoding="utf-8")
        missing = named_evidence(python_tests.probe_suite(
            historical, spec, directory, None, historical=True,
        ))
        self.assertTrue(missing.input_missing)
        self.assertEqual(missing.tests, {})
        self.assertEqual(missing.collection_errors, {})

        inventory.write_text(json.dumps([sample]), encoding="utf-8")
        discovery = named_evidence(python_tests.probe_suite(self.repo, spec, directory, None))
        self.assertEqual(discovery.collection_errors, {})
        self.assertEqual(discovery.tests, {passing_id: sample, failing_id: sample})
        self.assertEqual(discovery.outcomes, {})

        replay = named_evidence(python_tests.probe_suite(
            self.repo, spec, directory, selection({failing_id: sample}),
        ))
        self.assertEqual(replay.collection_errors, {})
        self.assertEqual(replay.outcomes, {failing_id: Outcome.FAILED})
        self.assertEqual(replay.failures, {failing_id: (Failure(FailureKind.ASSERTION),)})

        self.add_file("tests/conftest.py", "from missing_startup_helper import value\n")
        startup_failure = named_evidence(python_tests.probe_suite(self.repo, spec, directory, None))
        self.assertIn("<suite startup>", startup_failure.collection_errors)
        self.assertEqual(
            startup_failure.collection_failures,
            {"<suite startup>": (Failure(FailureKind.MISSING_DEFINITION, "missing_startup_helper"),)},
        )

        self.add_file(
            "tests/conftest.py",
            'def pytest_sessionstart(session):\n    raise RuntimeError("sessionstart failed")\n',
        )
        internal = python_tests.probe_suite(self.repo, spec, directory, None)
        self.assertIn("<suite startup>", internal.collection_errors)
        detail = internal.collection_errors["<suite startup>"]
        self.assertIn("INTERNALERROR", detail)
        self.assertIn("sessionstart failed", detail)

    def judge_pytest_change(self, options: tuple[str, ...], *, candidate_tests: str) -> dict[str, object]:
        """Judge value() moving from 0 to 1 under real pytest run with the given options."""
        self.configure_pytest_suite(*options)
        self.add_file("a.py", "def value():\n    return 0\n")
        self.add_file(PYTEST_FILE, PYTEST_EQUAL)
        self.commit_all()
        self.base_sha = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("a.py", "def value():\n    return 1\n")
        self.add_file(PYTEST_FILE, candidate_tests)
        self.commit_all("behaviour change (move the value)")
        return self.check()

    def assert_pytest_weakening_refused(self, options: tuple[str, ...]) -> None:
        result = self.judge_pytest_change(options, candidate_tests=PYTEST_AT_LEAST)
        self.assert_strict_failure(result, PYTEST_TEST_ID)
        self.assertNotIn("startup_proofs", report_object(result, "measurement"))

    def test_pytest_native_n1_refuses_a_weakened_assertion_passing_on_base(self) -> None:
        self.assert_pytest_weakening_refused(("-n", "1"))

    def test_pytest_n0_refuses_a_weakened_assertion_passing_on_base(self) -> None:
        self.assert_pytest_weakening_refused(("-n", "0"))

    def test_pytest_without_xdist_refuses_a_weakened_assertion_passing_on_base(self) -> None:
        self.assert_pytest_weakening_refused(("-p", "no:xdist"))

    def test_pytest_xdist_plugin_n1_refuses_a_weakened_assertion_passing_on_base(self) -> None:
        self.assert_pytest_weakening_refused(
            ("--disable-plugin-autoload", "-p", "xdist.plugin", "-n", "1"),
        )

    def test_pytest_n1_proves_a_new_test_red_by_running_it(self) -> None:
        result = self.judge_pytest_change(("-n", "1"), candidate_tests=PYTEST_NEW)
        self.assertEqual(result["outcome"], "pass", result)
        self.assertEqual(report_value(result, "measurement", "red_tests"), [PYTEST_NEW_ID])
        self.assertNotIn("startup_proofs", report_object(result, "measurement"))

    def judge_files(
        self, files: dict[str, str], production: str = "answer = 2\n", *, subject: str | None = None,
    ) -> dict[str, object]:
        """Judge FILES beside PRODUCTION, committed under SUBJECT or left in the worktree."""
        self.add_file("a.py", production)
        for name, text in files.items():
            self.add_file(name, text)
        if subject is not None:
            self.commit_all(subject)
        return self.check()

    def rebase(self, files: dict[str, str]) -> None:
        for name, text in files.items():
            self.add_file(name, text)
        self.commit_all()
        self.base_sha = self.git("rev-parse", "HEAD").stdout.strip()

    def assert_red(self, result: dict[str, object], *names: str) -> list[dict[str, object]]:
        """Require exactly NAMES as new tests proved red and return their details."""
        self.assertEqual(
            (report_value(result, "measurement", "new_tests"),
             report_value(result, "measurement", "red_tests")),
            (len(names), sorted(names)), result,
        )
        return report_rows(result, "measurement", "red_test_details")

    def raised(self, detail: dict[str, object]) -> list[dict[str, object]]:
        """Read the failures that a proof keeps."""
        self.assertIn("failures", detail)
        return report_rows(detail, "failures")

    def assert_only_the_middle_occurrence_is_judged(self, run: str) -> None:
        name = "support_cases.Shared.test_answer#2"
        runs = self.base / "runs.log"
        self.write_config(self.read_file("quality-gate.toml").replace(SHARD_COMMAND, run))
        collect = PYTHON_TEST_HEADER + "from support_cases import NAME, Shared\n"
        self.rebase({
            "tests/support_cases.py": PYTHON_TEST_HEADER + SHARED_CASE.replace("@RUNS@", str(runs)),
            "tests/test_a.py": collect,
        })
        result = self.judge_files({"tests/test_b.py": collect + (
            "def load_tests(loader, tests, pattern):\n"
            "    return unittest.TestSuite([Shared(NAME, (2,)), Shared(NAME)])\n"
        )})
        detail, = self.assert_red(result, name)
        self.assertEqual(result["outcome"], "pass", result)
        self.assertEqual(
            {key: detail.get(key) for key in ("file", "collected_by", "place", "total")},
            {"file": "tests/support_cases.py", "collected_by": "tests/test_b.py", "place": 1, "total": 2},
        )
        failure, = self.raised(detail)
        self.assertEqual(
            (failure["phase"], failure["message"]), ("body", "AssertionError: 1 not found in (2,)"),
        )
        self.assertEqual(runs.read_text(encoding="utf-8"), "(2,)\n")

    def test_the_sharder_replays_only_the_requested_occurrence_of_a_shared_id(self) -> None:
        self.assert_only_the_middle_occurrence_is_judged(SHARD_COMMAND)

    def test_one_unittest_worker_replays_only_the_requested_occurrence_of_a_shared_id(self) -> None:
        self.assert_only_the_middle_occurrence_is_judged(
            json.dumps(["{python}", "-m", "unittest", "discover", "-s", "tests"]),
        )

    def test_an_occurrence_that_the_base_moves_loses_or_cannot_tell_apart_is_not_measured(self) -> None:
        cases = (
            ("expected.reverse()", "None", "collection changed: expected defined in tests/test_b.py"),
            ("expected.pop(0)", "None", "collection changed: expected defined in tests/test_b.py"),
            ("pass", "lambda: None", "cannot be told apart from another test with this ID"),
            ("pass", "ctypes.pointer(ctypes.c_int())", "cannot be told apart from another test with this ID"),
        )
        for change, held, gap in cases:
            with self.subTest(change=change, held=held):
                result = self.judge_files({"tests/test_b.py": PYTHON_TEST_HEADER + (
                    "import a\nimport ctypes\n"
                    "class Shared(unittest.TestCase):\n"
                    "    def __init__(self, name, expected=(1, 2)):\n"
                    "        super().__init__(name)\n"
                    "        self.expected = expected\n"
                    f"        self.held = {held}\n"
                    "    def test_answer(self):\n"
                    "        self.assertIn(a.answer, self.expected)\n"
                    "def load_tests(loader, tests, pattern):\n"
                    "    expected = [(1, 2), (2,)]\n"
                    "    if a.answer == 1:\n"
                    f"        {change}\n"
                    "    return unittest.TestSuite([Shared('test_answer', item) for item in expected])\n"
                )})
                self.assert_not_proved_red(result, gap)

    def test_a_case_imported_for_collection_is_judged_at_its_defining_file(self) -> None:
        case = "import a\nclass Imported(unittest.TestCase):\n" + NEW_TEST
        result = self.judge_files({
            "tests/support_cases.py": PYTHON_TEST_HEADER + case,
            "tests/test_b.py": PYTHON_TEST_HEADER + "from support_cases import Imported\n",
        })
        detail, = self.assert_red(result, "support_cases.Imported.test_new")
        self.assertEqual(
            (detail["file"], detail.get("collected_by")), ("tests/support_cases.py", "tests/test_b.py"),
        )

    def test_equal_case_state_cannot_identify_reordered_occurrences(self) -> None:
        result = self.judge_files({TEST_FILE: PYTHON_TEST_HEADER + (
            "import a\nexpected = {}\n"
            "class Shared(unittest.TestCase):\n"
            "    def test_answer(self):\n"
            "        self.assertIn(a.answer, expected[id(self)])\n"
            "def load_tests(loader, tests, pattern):\n"
            "    first, second = Shared('test_answer'), Shared('test_answer')\n"
            "    expected[id(first)], expected[id(second)] = (2,), (1, 2)\n"
            "    order = [first, second] if a.answer == 2 else [second, first]\n"
            "    return unittest.TestSuite(order)\n"
        )})
        self.assert_not_proved_red(result, "cannot be told apart")
        self.assertEqual(report_rows(result, "findings"), [])

    def test_a_missing_collector_names_the_gap(self) -> None:
        case = "import a\nclass Imported(unittest.TestCase):\n" + NEW_TEST
        result = self.judge_files({
            "tests/support_cases.py": PYTHON_TEST_HEADER + case,
            "tests/test_b.py": PYTHON_TEST_HEADER + (
                "import a\nif a.answer == 2:\n    from support_cases import Imported\n"
            ),
        })
        self.assert_not_proved_red(result, (
            "support_cases.Imported.test_new: collection changed: expected defined in "
            "tests/support_cases.py, collected by tests/test_b.py, got no test with this ID"
        ))

    def test_pytest_judges_an_imported_parametrized_item_and_names_a_changed_collection(self) -> None:
        self.configure_pytest_suite()
        self.rebase({"a.py": "answer = 1\nvalues = [1]\n"})
        shared = (
            "import pytest\nimport a\n\n"
            "@pytest.mark.parametrize('value', @VALUES@)\n"
            "def test_shared(value):\n"
            "    assert a.answer == value\n"
        )
        collector = "from support_cases import test_shared\n"
        production = "answer = 2\nvalues = [2]\n"
        name = "tests/test_b.py::test_shared[2]"
        result = self.judge_files({
            "tests/support_cases.py": shared.replace("@VALUES@", "[2]"), "tests/test_b.py": collector,
        }, production)
        detail, = self.assert_red(result, name)
        self.assertEqual(
            (detail["file"], detail.get("collected_by")), ("tests/support_cases.py", "tests/test_b.py"),
        )
        result = self.judge_files({
            "tests/support_cases.py": shared.replace("@VALUES@", "a.values"),
        }, production)
        self.assert_not_proved_red(result, (
            f"{name}: collection changed: expected defined in tests/support_cases.py, "
            "collected by tests/test_b.py, got no test with this ID"
        ))

    def test_pytest_locates_an_inherited_parameter_at_its_method_definition(self) -> None:
        self.configure_pytest_suite()
        result = self.judge_files({
            "tests/support_cases.py": (
                "import a\nimport pytest\n\n"
                "class Base:\n"
                "    @pytest.mark.parametrize('value', [2])\n"
                "    def test_shared(self, value):\n"
                "        assert a.answer == value\n"
            ),
            PYTEST_FILE: "import support_cases\n\nclass TestShared(support_cases.Base):\n    pass\n",
        })
        detail, = self.assert_red(result, f"{PYTEST_FILE}::TestShared::test_shared[2]")
        self.assertEqual(
            (detail["file"], detail.get("collected_by")), ("tests/support_cases.py", PYTEST_FILE),
        )

    def test_replay_rejects_a_changed_unittest_instance_with_the_same_id(self) -> None:
        result = self.judge_files({TEST_FILE: PYTHON_TEST_HEADER + (
            "import a\n"
            "class Case(unittest.TestCase):\n"
            "    def test_new(self):\n"
            "        self.assertEqual(self.value, 2)\n"
            "def load_tests(loader, tests, pattern):\n"
            "    case = Case('test_new')\n"
            "    case.value = a.answer\n"
            "    return unittest.TestSuite([case])\n"
        )})
        self.assert_not_proved_red(result, "test_feature.Case.test_new: collection changed")

    def test_replay_rejects_a_changed_pytest_parameter_with_the_same_id(self) -> None:
        self.configure_pytest_suite()
        result = self.judge_files({PYTEST_FILE: (
            "import pytest\nimport a\n"
            "@pytest.mark.parametrize('value', [a.answer], ids=['stable'])\n"
            "def test_new(value):\n"
            "    assert value == 2\n"
        )})
        self.assert_not_proved_red(result, f"{PYTEST_NEW_ID}[stable]: collection changed")

    def test_subtest_in_a_requested_fixture_is_setup_even_during_a_unittest_call(self) -> None:
        self.use_pytest("{python}")
        self.enterContext(pytest_probes_in_process())
        result = self.judge_files({PYTEST_FILE: PYTHON_TEST_HEADER + (
            "import pytest\nimport a\n"
            "class Case(unittest.TestCase):\n"
            "    @pytest.fixture(autouse=True)\n"
            "    def remember(self, request):\n        self.request = request\n"
            "    @pytest.fixture\n"
            "    def before(self):\n"
            "        with self.subTest('before'):\n            self.assertEqual(a.answer, 2)\n"
            "    def test_new(self):\n"
            "        self.request.getfixturevalue('before')\n        self.assertTrue(a.answer)\n"
        )})
        self.assert_phases_named(result, {f"{PYTEST_FILE}::Case::test_new": "setup"})

    def test_replay_cannot_match_an_opaque_pytest_parameter_by_label(self) -> None:
        self.configure_pytest_suite()
        result = self.judge_files({PYTEST_FILE: (
            "import pytest\nimport a\n"
            "@pytest.mark.parametrize('read', [lambda: a.answer], ids=['opaque'])\n"
            "def test_new(read):\n"
            "    assert read() == 2\n"
        )})
        self.assert_not_proved_red(result, f"{PYTEST_NEW_ID}[opaque]: cannot identify collected state")

    def test_pytest_checks_the_parameter_of_the_item_that_started(self) -> None:
        self.configure_pytest_suite()
        result = self.judge_files({
            "tests/conftest.py": (
                "import pytest\nimport a\n"
                "@pytest.hookimpl(wrapper=True)\n"
                "def pytest_collection_finish(session):\n"
                "    yield\n"
                "    for item in session.items:\n"
                "        item.callspec.params['value'] = a.answer\n"
            ),
            PYTEST_FILE: (
                "import pytest\n"
                "@pytest.mark.parametrize('value', [2])\n"
                "def test_new(value):\n"
                "    assert value == 2\n"
            ),
        })
        self.assert_not_proved_red(result, f"unexpected receipt for {PYTEST_NEW_ID}[2]")

    def test_a_cleanup_subtest_cannot_borrow_a_nested_method_call_on_the_same_case(self) -> None:
        result = self.judge_files({TEST_FILE: PYTHON_TEST_HEADER + (
            "import a\n"
            "class Case(unittest.TestCase):\n"
            "    def check(self):\n"
            "        with self.subTest('cleanup'):\n"
            "            self.assertEqual(a.answer, 2)\n"
            "    def test_new(self):\n"
            "        self.addCleanup(self._callTestMethod, self.check)\n"
            "        self.assertTrue(a.answer)\n"
        )})
        self.assert_phases_named(result, {"test_feature.Case.test_new": "cleanup"})

    def test_pytest_refuses_two_results_for_one_item(self) -> None:
        self.configure_pytest_suite()
        result = self.judge_files({
            "tests/conftest.py": (
                "from _pytest.runner import runtestprotocol\n\n"
                "def pytest_runtest_protocol(item, nextitem):\n"
                "    runtestprotocol(item, nextitem=nextitem)\n"
                "    runtestprotocol(item, nextitem=nextitem)\n"
                "    return True\n"
            ),
            PYTEST_FILE: "import a\n\ndef test_new():\n    assert a.answer == 2\n",
        })
        self.assert_not_proved_red(result, f"receipts: more than one row for {PYTEST_NEW_ID}")

    def test_a_pytest_retry_cannot_borrow_an_unreported_attempts_assertion(self) -> None:
        self.configure_pytest_suite()
        result = self.judge_files({
            "tests/conftest.py": (
                "from _pytest.runner import runtestprotocol\n\n"
                "def pytest_runtest_protocol(item, nextitem):\n"
                "    for item.attempt in (1, 2):\n"
                "        runtestprotocol(item, log=item.attempt == 2, nextitem=nextitem)\n"
                "    return True\n"
            ),
            PYTEST_FILE: (
                "import pytest\nimport a\n\n"
                "@pytest.fixture\ndef cleanup(request):\n"
                "    yield\n"
                "    if request.node.attempt == 2 and a.answer == 1:\n"
                "        raise RuntimeError('cleanup failed')\n"
                "def test_new(request, cleanup):\n"
                "    if request.node.attempt == 1:\n"
                "        assert a.answer == 2\n"
            ),
        })
        self.assert_not_proved_red(result, f"pytest starts disagree with results for {PYTEST_NEW_ID}")

    def test_pytest_filters_only_after_the_suite_collects_its_items(self) -> None:
        self.configure_pytest_suite()
        self.rebase({
            "tests/test_other.py": "def test_other():\n    assert True\n",
            "tests/conftest.py": (
                "def pytest_collection_modifyitems(items):\n"
                "    if not any(item.name == 'test_other' for item in items):\n"
                "        items.clear()\n"
            ),
        })
        result = self.judge_files({PYTEST_FILE: "import a\n\ndef test_new():\n    assert a.answer == 2\n"})
        self.assertEqual(report_value(result, "measurement", "red_tests"), [PYTEST_NEW_ID], result)

    def test_pytest_refuses_a_receipt_outside_the_selection(self) -> None:
        self.configure_pytest_suite()
        existing = "def test_old():\n    assert True\n"
        self.rebase({
            PYTEST_FILE: existing,
            "tests/conftest.py": (
                "import pytest\n"
                "@pytest.hookimpl(wrapper=True)\n"
                "def pytest_collection_finish(session):\n"
                "    collected = list(session.items)\n"
                "    yield\n"
                "    session.items[:] = collected\n"
            ),
        })
        result = self.judge_files({
            PYTEST_FILE: existing + "\nimport a\ndef test_new():\n    assert a.answer == 2\n",
        })
        self.assert_not_proved_red(result, f"unexpected receipt for {PYTEST_FILE}::test_old")

    def judge_ert_launcher(self, launcher: str) -> dict[str, object]:
        self.use_ert()
        self.add_file("a.el", "(setq gpw-answer 2)\n")
        self.add_file("tests/cases.el", "(ert-deftest gpw-new () (should (= gpw-answer 2)))\n")
        self.add_file("tests/suite.el", launcher)
        return self.check()

    def test_ert_refuses_a_duplicate_in_the_selection(self) -> None:
        result = self.judge_ert_launcher(ERT_LAUNCHER.replace("exit t", "exit '(member gpw-new gpw-new)"))
        self.assert_not_proved_red(result, "Duplicate selected ERT test gpw-new")

    def test_ert_refuses_a_result_without_a_start(self) -> None:
        result = self.judge_ert_launcher(ERT_LAUNCHER.replace(
            "(ert-run-tests-batch-and-exit",
            "(advice-add 'ert-run-tests-batch :filter-return\n"
            "            (lambda (stats) (aset (ert--stats-test-start-times stats) 0 nil) stats))\n"
            "(ert-run-tests-batch-and-exit",
        ))
        self.assert_not_proved_red(result, "ERT result without a start for gpw-new")

    def test_ert_refuses_a_test_registered_by_two_files(self) -> None:
        self.use_ert()
        self.add_file("a.el", "(setq gpw-answer 2)\n")
        case = "(ert-deftest gpw-new () (should (= gpw-answer 2)))\n"
        self.add_file("tests/cases.el", self.read_file("tests/cases.el") + case)
        self.add_file("tests/more.el", case)
        self.add_file("tests/suite.el", ERT_LAUNCHER.replace(
            "(ert-run-tests",
            '(let ((noninteractive nil)) (load (expand-file-name "tests/more.el") nil t))\n(ert-run-tests',
        ))
        self.assert_not_proved_red(self.check(), (
            "ERT test gpw-new has more than one registration: tests/cases.el, tests/more.el"
        ))

    def assert_phases_named(self, result: dict[str, object], phases: dict[str, str]) -> None:
        self.assertEqual(report_value(result, "measurement", "proved_red"), 0, result)
        self.assertEqual(result["outcome"], "unsupported", result)
        reason = report_text(result, "reason")
        for name, phase in phases.items():
            self.assertRegex(
                reason, rf"{name}: \w+ by an assertion outside the test body \(phase: {phase}\)",
            )

    def assert_only_body_assertions_prove_red(self, test_name: str) -> None:
        phases = {
            test_name.format(f"{case}{phase.title()}"): phase
            for case in ("Wrapped", "Patched") for phase in ("setup", "cleanup")
        }
        phases[test_name.format("AddedCleanup")] = "cleanup"
        source = PYTHON_TEST_HEADER + PHASED_CASES
        self.assert_phases_named(self.judge_files({"tests/test_phases.py": source}), phases)
        result = self.judge_files({"tests/test_phases.py": PYTHON_TEST_HEADER + BODY_CASES})
        details = self.assert_red(result, test_name.format("Helper"), test_name.format("Subtest"))
        self.assertEqual(
            [[row["phase"] for row in self.raised(detail)] for detail in details],
            [["body"], ["body"]],
        )

    def test_unittest_proves_red_only_by_an_assertion_of_the_body(self) -> None:
        self.assert_only_body_assertions_prove_red("test_phases.{}.test_new")

    def assert_nested_case_phase(self, name: str) -> None:
        result = self.judge_files({PYTEST_FILE: PYTHON_TEST_HEADER + (
            "import a\n"
            "class Helper(unittest.TestCase):\n"
            "    def check(self):\n"
            "        self.assertEqual(a.answer, 2)\n"
            "class Outer(unittest.TestCase):\n"
            "    def setUp(self):\n"
            "        with self.subTest('init'):\n"
            "            Helper('check').debug()\n"
            "    def test_new(self):\n"
            "        self.assertTrue(a.answer)\n"
        )})
        self.assert_phases_named(result, {name: "setup"})

    def test_setup_subtest_cannot_borrow_the_body_of_a_nested_case(self) -> None:
        self.assert_nested_case_phase("test_value.Outer.test_new")

    def test_pytest_setup_subtest_cannot_borrow_the_body_of_a_nested_case(self) -> None:
        self.configure_pytest_suite()
        self.assert_nested_case_phase(f"{PYTEST_FILE}::Outer::test_new")

    def test_blocked_cases_report_only_their_own_fixture_failure(self) -> None:
        result = self.judge_files({TEST_FILE: PYTHON_TEST_HEADER + (
            "import a\n"
            "class First(unittest.TestCase):\n"
            "    @classmethod\n"
            "    def setUpClass(cls):\n"
            "        assert a.answer == 2, cls.__name__ + ' blocked'\n"
            "    def test_new(self):\n"
            "        self.assertTrue(a.answer)\n"
            "class Second(First):\n"
            "    pass\n"
        )})
        self.assert_not_proved_red(result, "setup assertion")
        reason = report_text(result, "reason")
        for name in ("First", "Second"):
            self.assertEqual(reason.count(f"{name} blocked"), 1, reason)

    def test_pytest_proves_a_unittest_case_red_only_by_an_assertion_of_the_body(self) -> None:
        self.use_pytest("{python}")
        self.enterContext(pytest_probes_in_process())
        self.assert_only_body_assertions_prove_red("tests/test_phases.py::{}::test_new")

    def test_pytest_cleanup_error_cannot_borrow_an_expected_body_assertion(self) -> None:
        self.configure_pytest_suite()
        result = self.judge_files({PYTEST_FILE: PYTHON_TEST_HEADER + (
            "import pytest\nimport a\n"
            "@pytest.fixture(autouse=True)\ndef cleanup():\n"
            "    yield\n"
            "    if a.answer == 1:\n        raise RuntimeError('cleanup failed')\n"
            "class Case(unittest.TestCase):\n"
            "    @pytest.mark.xfail(raises=AssertionError)\n"
            "    def test_new(self):\n        self.assertEqual(a.answer, 2)\n"
        )})
        self.assert_not_proved_red(result, "cleanup other at")
        self.assertIn("RuntimeError: cleanup failed", report_text(result, "reason"))

    def test_a_pytest_fixture_assertion_is_told_from_the_call(self) -> None:
        self.use_pytest("{python}")
        self.enterContext(pytest_probes_in_process())
        fixtures = (
            "import pytest\nimport a\n\n"
            "@pytest.fixture\ndef before():\n    assert a.answer == 2\n\n"
            "@pytest.fixture\ndef after():\n    yield\n    assert a.answer == 2\n\n"
            "@pytest.fixture\ndef value():\n    return a.answer\n\n"
        )
        result = self.judge_files({PYTEST_FILE: fixtures + (
            "def test_before(before):\n    assert a.answer\n\n"
            "def test_after(after):\n    assert a.answer\n\n"
            "def test_requested(request):\n    request.getfixturevalue('before')\n"
        )})
        self.assert_phases_named(result, {
            f"{PYTEST_FILE}::test_before": "setup", f"{PYTEST_FILE}::test_after": "cleanup",
            f"{PYTEST_FILE}::test_requested": "setup",
        })
        result = self.judge_files({PYTEST_FILE: fixtures + "def test_new(value):\n    assert value == 2\n"})
        detail, = self.assert_red(result, PYTEST_NEW_ID)
        failure, = self.raised(detail)
        self.assertEqual((failure["phase"], failure["places"]), ("body", [f"{PYTEST_FILE}:18"]))

    def test_a_unittest_method_requesting_a_pytest_fixture_keeps_its_setup_phase(self) -> None:
        self.use_pytest("{python}")
        self.enterContext(pytest_probes_in_process())
        result = self.judge_files({PYTEST_FILE: PYTHON_TEST_HEADER + (
            "import pytest\nimport a\n"
            "@pytest.fixture\ndef before():\n    assert a.answer == 2\n"
            "class Case(unittest.TestCase):\n"
            "    @pytest.fixture(autouse=True)\n"
            "    def remember(self, request):\n        self.request = request\n"
            "    def test_new(self):\n        self.request.getfixturevalue('before')\n"
        )})
        self.assert_phases_named(result, {f"{PYTEST_FILE}::Case::test_new": "setup"})

    def test_an_ert_load_error_is_told_from_a_failed_should(self) -> None:
        self.use_ert()
        self.add_file("a.el", "(setq gpw-answer 2)\n")
        old = self.read_file("tests/cases.el")
        case = "(ert-deftest gpw-new () (should (= gpw-answer 2)))\n"
        self.add_file("tests/cases.el", f"{old}(cl-assert (= gpw-answer 2))\n{case}")
        self.assert_not_proved_red(self.check(), "<suite startup>")
        self.add_file("tests/cases.el", old + case)
        detail, = self.assert_red(self.check(), "gpw-new")
        failure, = self.raised(detail)
        self.assertEqual((failure["kind"], failure["phase"]), ("assertion", "body"))
        self.assertIn("(= gpw-answer 2)", str(failure["message"]))

    def assert_subtest_failures_are_kept(self, name: str, source: str, lines: tuple[int, int]) -> None:
        result = self.judge_files({TEST_FILE: source})
        detail, = self.assert_red(result, name)
        self.assertEqual(
            [(row["phase"], row["places"]) for row in self.raised(detail)],
            [("body", [f"{TEST_FILE}:{line}"]) for line in lines],
        )
        messages = [str(row["message"]) for row in self.raised(detail)]
        for label, message in zip(("first", "second"), messages, strict=True):
            self.assertRegex(message, rf"{label} line\n *{label} detail")

    def test_unittest_keeps_each_failed_subtest_with_its_whole_message(self) -> None:
        source = PYTHON_TEST_HEADER + OLD_TEST + FAILED_SUBTESTS
        self.assert_subtest_failures_are_kept(TEST_ID, source, (17, 19))

    def test_pytest_keeps_each_failed_subtest_with_its_whole_message(self) -> None:
        self.configure_pytest_suite()
        self.assert_subtest_failures_are_kept(f"{TEST_FILE}::test_new", (
            "import a\n\ndef test_new(subtests):\n"
            "    with subtests.test('one'):\n"
            "        assert a.answer == 2, 'first line\\nfirst detail'\n"
            "    with subtests.test('two'):\n"
            "        assert a.answer == 2, 'second line\\nsecond detail'\n"
        ), (5, 7))

    def assert_refactor_unconfirmed(self, test_name: str, expected_failure: str) -> None:
        result = self.judge_files({"tests/test_quiet.py": PYTHON_TEST_HEADER + (
            "class Quiet(unittest.TestCase):\n"
            "    def test_empty(self):\n        pass\n"
            "    @unittest.expectedFailure\n"
            "    def test_expected(self):\n        self.assertEqual(1, 2)\n"
            "    def test_skipped(self):\n"
            "        with self.subTest('one'):\n            self.assertEqual(1, 1)\n"
            "        self.skipTest('later')\n"
        )}, "answer = int('1')\n", subject=REFACTOR_SUBJECT)
        self.assertEqual(result["outcome"], "unsupported", result)
        self.assertEqual(report_rows(result, "findings"), [])
        reason = report_text(result, "reason")
        for name, status in (
            ("empty", "passed without a recorded assertion"), ("expected", expected_failure),
            ("skipped", "skipped"),
        ):
            self.assertIn(f"{test_name.format(name)} on the base: {status}", reason)

    def test_a_refactor_is_confirmed_only_by_a_pass_with_an_assertion(self) -> None:
        self.assert_refactor_unconfirmed("test_quiet.Quiet.test_{}", "expected failure")

    def test_a_pytest_refactor_is_confirmed_only_by_a_pass_with_an_assertion(self) -> None:
        self.configure_pytest_suite()
        self.assert_refactor_unconfirmed("tests/test_quiet.py::Quiet::test_{}", "skipped")

    def test_an_ert_refactor_is_confirmed_only_by_a_pass_with_an_assertion(self) -> None:
        self.use_ert()
        self.add_file("a.el", "(setq gpw-answer (identity 1))\n")
        self.add_file("tests/cases.el", self.read_file("tests/cases.el") + (
            "(ert-deftest gpw-empty () (ignore gpw-answer))\n"
            "(ert-deftest gpw-expected () :expected-result :failed (should-not gpw-answer))\n"
        ))
        self.commit_all(REFACTOR_SUBJECT)
        result = self.check()
        self.assertEqual(result["outcome"], "unsupported", result)
        self.assertEqual(report_rows(result, "findings"), [])
        reason = report_text(result, "reason")
        self.assertIn("gpw-empty on the base: passed without a recorded assertion", reason)
        self.assertIn("gpw-expected on the base: expected failure", reason)


class FailsFirstHelperTests(unittest.TestCase):
    def test_test_destination_accepts_relative_and_refuses_escape_or_symlinked_parent(self) -> None:
        from quality_gate import fails_first

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            base = root / "base"
            base.mkdir()
            relative = "tests/test_feature.py"
            self.assertEqual(fails_first._test_destination(base, relative), base / relative)
            for invalid in ("/absolute.py", "", "../escape.py", ".git/config"):
                with (
                    self.subTest(relative=invalid),
                    self.assertRaisesRegex(MeasurementUnavailableError, "invalid test-side file"),
                ):
                    fails_first._test_destination(base, invalid)
            real = root / "real"
            real.mkdir()
            link = root / "link"
            link.symlink_to(real)
            with self.assertRaisesRegex(MeasurementUnavailableError, "symlinked base parent"):
                fails_first._test_destination(link, relative)

    def test_install_test_file_preserves_file_mode_link_and_replaces_destination(self) -> None:
        from quality_gate import fails_first

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            target = root / "target"
            (source / "tests").mkdir(parents=True)
            target.mkdir()
            regular = source / "tests" / "sample.py"
            regular.write_bytes(b"value = 1\n")
            regular.chmod(0o644)
            fails_first._install_test_file(source, target, "tests/sample.py")
            installed = target / "tests" / "sample.py"
            self.assertEqual(installed.read_bytes(), b"value = 1\n")
            self.assertEqual(installed.stat().st_mode & 0o777, 0o644)
            script = source / "tests" / "script.py"
            script.write_bytes(b"#!/bin/sh\n")
            script.chmod(0o755)
            fails_first._install_test_file(source, target, "tests/script.py")
            self.assertEqual((target / "tests" / "script.py").stat().st_mode & 0o777, 0o755)
            link = source / "tests" / "link.py"
            link.symlink_to("sample.py")
            fails_first._install_test_file(source, target, "tests/link.py")
            installed_link = target / "tests" / "link.py"
            self.assertTrue(installed_link.is_symlink())
            self.assertEqual(installed_link.readlink(), Path("sample.py"))
            link.unlink()
            link.write_bytes(b"linked = 3\n")
            fails_first._install_test_file(source, target, "tests/link.py")
            self.assertFalse(installed_link.is_symlink())
            self.assertEqual(installed_link.read_bytes(), b"linked = 3\n")
            self.assertEqual(installed.read_bytes(), b"value = 1\n")
            kept = target / "kept"
            kept.mkdir()
            (target / "tests" / "directory_link.py").symlink_to(kept)
            (source / "tests" / "directory_link.py").write_bytes(b"plain = 4\n")
            fails_first._install_test_file(source, target, "tests/directory_link.py")
            self.assertEqual((target / "tests" / "directory_link.py").read_bytes(), b"plain = 4\n")
            self.assertTrue(kept.is_dir())
            stale = target / "tests" / "stale.py"
            (stale / "nested").mkdir(parents=True)
            (source / "tests" / "stale.py").write_bytes(b"new = 2\n")
            fails_first._install_test_file(source, target, "tests/stale.py")
            self.assertEqual((target / "tests" / "stale.py").read_bytes(), b"new = 2\n")
            with self.assertRaisesRegex(MeasurementUnavailableError, "test-side file is missing"):
                fails_first._install_test_file(source, target, "tests/missing.py")

    def test_discover_changed_translates_candidate_probe_failures(self) -> None:
        from quality_gate import fails_first
        from quality_gate.adapters import language_drivers, load_config
        from quality_gate.languages import Languages
        from quality_gate.test_results import SuiteEvidence

        config = load_config(GATE)
        check = config.checks["tests"]
        language = check.suite_language
        assert language is not None
        drivers = Languages(language_drivers()).suites()
        suite = fails_first._Suite("tests", language, check.spec, drivers[language])
        context = fixture_context(root=Path("/fixture"))
        historic = fails_first._HistoricDiscovery()
        with mock.patch.object(fails_first, "_probe_suite", side_effect=OSError("probe failed")):
            with self.assertRaisesRegex(MeasurementUnavailableError, "suite tests on the candidate"):
                fails_first._discover_changed(context, [suite], historic, fails_first._Evidence())
        malformed = SuiteEvidence([], {}, {"tests/test_feature.py": "bad receipt"}, {})
        with mock.patch.object(fails_first, "_probe_suite", return_value=malformed):
            with self.assertRaisesRegex(MeasurementUnavailableError, "could not collect"):
                fails_first._discover_changed(context, [suite], historic, fails_first._Evidence())
        with mock.patch.object(fails_first, "_probe_suite", return_value=SuiteEvidence([], {}, {}, {})):
            groups = fails_first._discover_changed(context, [suite], historic, fails_first._Evidence())
        self.assertEqual(groups, [fails_first._Replay(suite, {}, None)])


if __name__ == "__main__":
    unittest.main()
