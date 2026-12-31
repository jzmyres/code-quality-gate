"""Exercise preflight selection, reporting, and verdicts."""
from __future__ import annotations

import dataclasses
import json
import os
import random
import string
import subprocess
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path
from unittest import mock

import support_gate_delta
from support import (
    PARTIAL_EXIT,
    PYTHON_TEST_HEADER, UNITTEST_COMMAND, _FixtureSources, cycle_traversal, fixture_check, fixture_context,
    output,
    real_profile, report_array, report_object, report_rows, report_text, report_value, stub_check_result,
)
from support_gate_delta import (
    CONFIG, CRAP, EXPECTED_CASES, _CheckRun, gate_inputs_in, suite_policy,
)
from support_elisp_tests import config as elisp_config

from quality_gate import adapter_core, adapters, checks, graph_evidence, module_graph
from quality_gate import variant_dispatch, verification
from quality_gate.files import SourceLanguage
from quality_gate.graph_evidence import (
    DependencyEvidence, Edge, Extraction, FunctionEvidence, FunctionSite, ReaderRefusal,
    UnresolvedDiagnostic,
)

__all__ = ()

COVERED = ["inventory", "hygiene", "lint", "chars", "tests"]
NO_GRAPH = "the policy has no module graph check that a preflight runs"
ESCAPE = chr(27)
VERIFICATION = '\n[checks.verification]\nadapter = "verification"\n'
SHELL_CRAP = """
[checks.shell-crap]
adapter = "crap"
[checks.shell-crap.bash]
"""
FILE_LOCAL = {
    "secrets": (
        "",
        'token = "ghp_'
        + "".join(random.Random(42).choices(string.ascii_letters + string.digits, k=36))
        + '"\n',
    ),
    "comments": ("", "# note\n"),
    "embedded_programs": ("", 'PROGRAM = "def embedded_check():\\n    return 1\\n"\n'),
    "names": ("", "x = 2\n"),
    "source_chars": ("", f'mark = "{ESCAPE}"\n'),
    "swallowed_errors": ("", "try:\n    pass\nexcept Exception:\n    pass\n"),
    "untyped_interior": (
        'sources = ["json.loads"]\n',
        "def read(item: object) -> int:\n    return 1\n",
    ),
}


class PreflightTests(support_gate_delta.GateDeltaCase):
    def _preflight(self) -> _CheckRun:
        return self.delta.run_gate("--preflight", "--diff-base", self.delta.revision)

    def test_preflight_decision_is_preflight_when_every_covered_check_passes(self) -> None:
        self.delta.verify_base()
        self.add_file("pkg/b.py", "import pkg.a\nvalue = 2\n")
        result, document = self._preflight()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn("check: preflight passed", result.stderr)
        self.assertEqual(document["scope"], "preflight")
        self.assertEqual(document["decision"], "preflight")
        self.assertEqual(document["state"], "preflight")
        self.assertEqual(document["changed_paths"], ["pkg/b.py"])
        self.assertNotIn("selected", document)
        self.assertEqual([row["id"] for row in report_rows(document, "checks")], COVERED)

    def test_preflight_never_reports_accepted(self) -> None:
        full_document = self.delta.verify_base()
        self.assertEqual(full_document["decision"], "accepted")
        result, document = self._preflight()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(document["decision"], "preflight")
        self.assertNotEqual(document["state"], "accepted")

    def test_preflight_warns_of_coverage_loss_in_untouched_definitions(self) -> None:
        run = self.delta.seed_coverage_loss_on_untouched_code()
        result, _ = run("--preflight", "--diff-base", self.delta.revision)
        self.assertIn("can miss coverage loss in untouched definitions", result.stderr)

    def test_preflight_rejects_a_static_failure_the_full_run_rejects(self) -> None:
        self.delta.verify_base()
        self.add_file("pkg/b.py", "import pkg.a\n# " + chr(27) + "\n")
        full, full_document = self.delta.run_gate("--full", "--diff-base", self.delta.revision)
        result, document = self._preflight()
        self.assertEqual((full.returncode, full_document["decision"]), (1, "rejected"), output(full))
        self.assertEqual((result.returncode, document["decision"]), (1, "rejected"), output(result))
        self.assertEqual(
            [row["subject"] for row in report_rows(self.check_by_id(document, "chars"), "findings")],
            [row["subject"] for row in report_rows(self.check_by_id(full_document, "chars"), "findings")],
        )
        self.assertEqual(
            [row["subject"] for row in report_rows(self.check_by_id(document, "chars"), "findings")],
            ["pkg/b.py:U+001B"],
        )

    def test_preflight_runs_every_configured_check(self) -> None:
        policy = CONFIG
        self.write_config(policy + CRAP)
        self.delta.verify_base()
        result, document = self._preflight()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual([row["id"] for row in report_rows(document, "checks")], [*COVERED, "crap"])
        self.assertEqual(document["preflight"], {
            "changed_only": ["chars", "crap"],
            "widened": [
                {"id": "lint", "reason": "repository-wide inputs"},
                {"id": "tests", "reason": NO_GRAPH},
            ],
            "selected": [{"id": "tests", "files": []}],
            "graph": {"incomplete": False, "unresolved": 0},
        })

    def _mixed_python_suite_policy(self) -> str:
        return suite_policy() + (
            '\n[checks.shell-tests]\nadapter = "tests"\n'
            '[checks.shell-tests.python]\n'
            'run = ["{python}", "-m", "unittest", "tests.test_private_display"]\n'
            '[checks.verification]\nadapter = "verification"\n'
        )

    def _seed_mixed_python_suites(self, *, helper: bool = False) -> str:
        self.delta.seed_suite_selection(self._mixed_python_suite_policy())
        self.add_file(
            "tests/test_private_display.py",
            PYTHON_TEST_HEADER + "\nclass PrivateDisplay(unittest.TestCase):\n"
            "    def test_display(self):\n        self.assertTrue(True)\n",
        )
        self.add_file("src/editor.el", '(defun editor-value () "Value." 1)\n(provide \'editor)\n')
        self.add_file(
            "tests/editor-tests.el",
            "(require 'ert)\n(require 'editor)\n"
            "(ert-deftest editor-value () (should (= (editor-value) 1)))\n",
        )
        if helper:
            self.add_file("tests/helper_unrun.py", "from pkg import c\nVALUE = c.value\n")
        self.commit_all()
        return self.git("rev-parse", "HEAD").stdout.strip()

    def _not_run_subjects(self, document: dict[str, object]) -> list[str]:
        return [
            report_text(row, "subject")
            for row in report_rows(self.check_by_id(document, "verification"), "findings")
            if ":not-run:" in report_text(row, "subject")
        ]

    def test_preflight_does_not_report_a_test_file_another_suite_set_aside(self) -> None:
        base = self._seed_mixed_python_suites()
        self.add_file("src/editor.el", '(defun editor-value () "Value." 2)\n(provide \'editor)\n')
        result, document = self.run_json("--preflight", "--diff-base", base)
        self.assertEqual((result.returncode, document["decision"]), (0, "preflight"), output(result))
        verification = self.check_by_id(document, "verification")
        self.assertEqual(verification["outcome"], "pass", output(result))
        self.assertEqual(self._not_run_subjects(document), [], output(result))

    def test_preflight_reports_a_test_file_in_its_selection_that_does_not_run(self) -> None:
        base = self._seed_mixed_python_suites(helper=True)
        self.add_file("pkg/c.py", "value = 3\nother = 4\n")
        result, document = self.run_json("--preflight", "--diff-base", base)
        self.assertEqual((result.returncode, document["decision"]), (1, "rejected"), output(result))
        self.assertEqual(self._not_run_subjects(document), [
            "tests:tests:not-run:tests/helper_unrun.py",
        ], output(result))

    def test_preflight_keeps_the_files_an_unmeasured_suite_set_aside_out_of_the_findings(self) -> None:
        self._seed_mixed_python_suites()
        self.add_file(
            "tests/test_generated.py",
            PYTHON_TEST_HEADER + "\nfrom pkg import d\n\n\nclass Generated(unittest.TestCase):\n"
            "    __module__ = 'unittest'\n\n"
            "    def test_value(self):\n        self.assertEqual(d.value, 4)\n",
        )
        self.commit_all()
        base = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("pkg/d.py", "value = 4\nother = 5\n")
        result, document = self.run_json("--preflight", "--diff-base", base)
        self.assertIn("not measured: 4 (no test source reader)", result.stderr)
        self.assertEqual(
            self._not_run_subjects(document), [],
            output(result),
        )

    def test_preflight_verification_judges_changed_files_and_selected_tests(self) -> None:
        self.delta.seed_suite_selection(suite_policy() + VERIFICATION)
        self.add_file("pkg/c.py", "value = 3\nother = 4\n")
        result, document = self._preflight()
        self.assertEqual((result.returncode, document["decision"]), (0, "preflight"), output(result))
        self.assertIn("verification", report_array(document, "preflight", "changed_only"))
        check = self.check_by_id(document, "verification")
        self.assertEqual(check["outcome"], "pass", output(result))
        self.assertNotIn(
            "tests:tests:not-run:tests/test_through.py",
            [row["subject"] for row in report_rows(check, "findings")],
        )

    def test_preflight_rejects_a_new_test_that_passes_on_the_base(self) -> None:
        policy = suite_policy() + '\n[checks.fails-first]\nadapter = "fails_first"\n'
        self.delta.seed_suite_selection(policy)
        result, document = self._preflight()
        self.assertEqual((result.returncode, document["decision"]), (0, "preflight"), output(result))
        self.add_file("pkg/c.py", "value = 3\nother = 4\n")
        test_source = self.read_file("tests/test_cases.py").replace(
            "        self.assertEqual(c.value, 3)\n",
            "        self.assertEqual(c.value, 3)\n\n"
            "    def test_new(self):\n        self.assertEqual(c.value, 3)\n",
        )
        self.add_file("tests/test_cases.py", test_source)
        result, document = self._preflight()
        self.assertEqual((result.returncode, document["decision"]), (1, "rejected"), output(result))
        self.assertIn("fails-first", report_array(document, "preflight", "changed_only"))
        check = self.check_by_id(document, "fails-first")
        self.assertEqual(check["outcome"], "fail", output(result))
        self.assertEqual(
            [(row["subject"], row["status"]) for row in report_rows(check, "findings")],
            [("test_cases.Example.test_new", "passed_on_base")],
        )

    def test_preflight_rejects_a_changed_function_over_the_crap_limit(self) -> None:
        self.delta.seed_suite_selection(suite_policy() + CRAP)
        result, document = self._preflight()
        self.assertEqual((result.returncode, document["decision"]), (0, "preflight"), output(result))
        self.add_file(
            "pkg/a.py",
            "value = 1\n\ndef branch(first, second):\n"
            "    if first and second:\n        return 1\n    return 0\n",
        )
        result, document = self._preflight()
        self.assertEqual((result.returncode, document["decision"]), (1, "rejected"), output(result))
        self.assertIn("crap", report_array(document, "preflight", "changed_only"))
        check = self.check_by_id(document, "crap")
        self.assertEqual(check["outcome"], "fail", output(result))
        self.assertIn("pkg/a.py:branch", [row["subject"] for row in report_rows(check, "findings")])

    def test_preflight_leaves_untouched_branch_outside_the_score(self) -> None:
        self.delta.seed_suite_selection(suite_policy() + CRAP)
        source = (
            "def tangled(first, second):\n    if first and second:\n        return 1\n    return 0\n\n"
            "def simple():\n    return 1\n\nvalue = 1\nsimple()\n"
        )
        self.add_file("pkg/a.py", source)
        self.commit_all()
        self.delta.revision = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("pkg/a.py", source.replace("return 1\n\nvalue", "return 2\n\nvalue"))
        result, document = self._preflight()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(
            report_value(self.check_by_id(document, "crap"), "measurement", "outside_change"),
            ["pkg/a.py:tangled"],
        )

    def test_preflight_considers_an_unrelated_clone_outside_the_change(self) -> None:
        self.delta.seed_new_clone_with_untouched_peer()
        self.commit_all()
        self.delta.revision = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("c.py", "value = 1\n")
        _, document = self._preflight()
        clones = self.check_by_id(document, "clones")
        self.assertEqual(clones["outcome"], "pass")
        self.assertTrue(report_value(clones, "measurement", "outside_change"))

    def test_preflight_shape_reports_only_findings_the_change_can_alter(self) -> None:
        self.write_config('schema = 2\n\n[checks.shape]\nadapter = "shape"\n')
        self.add_file("pkg/old.py", (
            "def old_helper(value):\n    return value\n\n\n"
            "def old_caller(value):\n    return old_helper(value)\n\n\nold_caller(1)\n"
        ))
        self.add_file("pkg/app.py", (
            "def helper(value):\n    return value\n\n\n"
            "def caller(value):\n    return helper(value)\n\n\ncaller(1)\n"
        ))
        self.add_file("tests/test_app.py", (
            "import unittest\n\nfrom pkg.app import helper, caller\n\n\n"
            "class AppTest(unittest.TestCase):\n"
            "    def test_app(self):\n"
            "        self.assertEqual(helper(1), 1)\n"
            "        self.assertEqual(caller(1), 1)\n"
        ))
        self.commit_all("base")
        base = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("pkg/app.py", (
            "def helper(value):\n    return value + 0\n\n\n"
            "def caller(value):\n    return helper(value) + 1\n\n\ncaller(1)\n"
        ))
        self.add_file("tests/test_app.py", (
            "import unittest\n\n\nclass AppTest(unittest.TestCase):\n"
            "    def test_app(self):\n        self.assertTrue(True)\n"
        ))
        self.commit_all("change")
        result, document = self.delta.run_gate("--preflight", "--diff-base", base)
        self.assertEqual((result.returncode, document["decision"]), (1, "rejected"), output(result))
        self.assertIn("shape", report_array(document, "preflight", "changed_only"))
        shape = self.check_by_id(document, "shape")
        subjects = [report_text(row, "subject") for row in report_rows(shape, "findings")]
        self.assertTrue(any("pkg/app.py:helper" in subject for subject in subjects), subjects)
        self.assertFalse(any("pkg/old.py" in subject for subject in subjects), subjects)

    def test_preflight_finds_helpers_exposed_by_deleted_files(self) -> None:
        self.write_config('schema = 2\n\n[checks.shape]\nadapter = "shape"\n')
        self.add_file("pkg/helpers.py", (
            "def shared(): return 1\ndef tested(): return 2\ndef callback(): return 3\n"
            "def unrelated(): return 4\n"
        ))
        self.add_file("pkg/main.py", (
            "from pkg.helpers import shared, tested, callback, unrelated\n"
            "total = shared() + tested() + callback() + unrelated()\n"
        ))
        self.add_file("pkg/other.py", "from pkg.helpers import shared\nvalue = shared()\n")
        self.add_file("tests/test_direct.py", (
            "from pkg.helpers import tested\ndef test_direct(): assert tested() == 2\n"
        ))
        self.add_file("pkg/launch.sh", 'echo "callback"\n')
        self.commit_all("base")
        self.git("rm", "-q", "pkg/other.py", "tests/test_direct.py", "pkg/launch.sh")
        self.commit_all("remove uses")
        result, document = self.delta.run_gate("--preflight", "--diff-base", "HEAD^")
        findings = report_rows(self.check_by_id(document, "shape"), "findings")
        self.assertEqual(
            {report_text(row, "measurement", "helper_name") for row in findings},
            {"shared", "tested", "callback"}, output(result),
        )
        self.assertEqual(result.returncode, 1)

    def _outcomes(self, document: dict[str, object], *names: str) -> dict[str, object]:
        rows = {str(row["id"]): row["outcome"] for row in report_rows(document, "checks")}
        return {name: rows.get(name) for name in names}

    def test_preflight_crap_has_nothing_to_judge_in_a_test_only_change(self) -> None:
        self.delta.seed_suite_selection(suite_policy() + CRAP + VERIFICATION)
        self.add_file("tests/test_cases.py", self.read_file("tests/test_cases.py") + "\n# note\n")
        result, document = self._preflight()
        self.assertEqual(
            self._outcomes(document, "crap", "verification"),
            {"crap": "not_applicable", "verification": "pass"}, output(result),
        )
        self.assertEqual((result.returncode, document["decision"]), (0, "preflight"), output(result))

    def test_preflight_rejects_a_crap_check_that_selects_no_file_of_the_repository(self) -> None:
        crap = CRAP.replace("python = {}", "bash = {}")
        self.delta.seed_suite_selection(suite_policy() + crap)
        self.add_file("pkg/c.py", "value = 3\nother = 4\n")
        self.add_file("tests/helper.sh", "#!/bin/bash\nexit 0\n")
        result, document = self._preflight()
        self.assertEqual(self._outcomes(document, "crap"), {"crap": "fail"}, output(result))
        self.assertIn("zero inputs is not a pass", report_text(self.check_by_id(document, "crap"), "reason"))

    def test_preflight_scores_a_change_no_test_executes_as_unexecuted(self) -> None:
        self.delta.seed_suite_selection(suite_policy() + CRAP)
        self.add_file("pkg/d.py", "value = 5\n")
        result, document = self._preflight()
        outcomes = self._outcomes(document, "tests", "crap")
        self.assertEqual(outcomes, {"tests": "pass", "crap": "pass"}, output(result))
        self.assertEqual(
            report_value(document, "preflight", "selected"), [{"id": "tests", "files": []}],
        )
        self.assertIn(
            "changed code path pkg/d.py is not reached by any test file",
            _tests_widened_reason(document),
        )
        self.add_file("pkg/d.py", "def unexecuted():\n    return 5\n")
        result, document = self._preflight()
        self.assertEqual(self._outcomes(document, "crap"), {"crap": "fail"}, output(result))
        rows = report_rows(self.check_by_id(document, "crap"), "findings")
        self.assertEqual([row["subject"] for row in rows if row["blocking"]], ["pkg/d.py:unexecuted"])

    def _seed_shell_launch(self) -> None:
        policy = suite_policy() + SHELL_CRAP
        self.add_file("run.sh", "#!/bin/bash\ntrue\n").chmod(0o755)
        self.add_file("tests/other.sh", "#!/bin/bash\ntrue\n").chmod(0o755)
        self.add_file("tests/test_shell.py", (
            "import subprocess\nimport unittest\n\n\nclass Shell(unittest.TestCase):\n"
            "    def test_run(self):\n"
            "        self.assertEqual(subprocess.call(['./other.sh'], cwd='tests'), 0)\n"
        ))
        self.delta.seed_suite_selection(policy)

    def test_preflight_selects_a_test_that_launches_the_changed_script(self) -> None:
        self._seed_shell_launch()
        self.add_file("tests/other.sh", "#!/bin/bash\ntrue\ntrue\n").chmod(0o755)
        result, document = self._preflight()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(report_value(document, "preflight", "selected"), [
            {"id": "tests", "files": ["tests/test_shell.py"]},
        ])

    def test_preflight_leaves_a_script_no_selected_test_starts_unmeasured(self) -> None:
        self._seed_shell_launch()
        self.add_file("run.sh", "#!/bin/bash\ntrue\ntrue\n").chmod(0o755)
        result, document = self._preflight()
        self.assertEqual(self._outcomes(document, "shell-crap"), {"shell-crap": "pass"}, output(result))
        self.assertEqual(
            report_value(self.check_by_id(document, "shell-crap"), "measurement", "unmeasured"),
            [{"path": "run.sh", "reason": "no Bash trace (#!/bin/bash)"}],
        )

    def test_preflight_without_diff_base_is_a_usage_error(self) -> None:
        self.delta.verify_base()
        result = self.run_qg("check", "--preflight")
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertIn("--preflight", text)
        self.assertIn("--diff-base", text)
        self.assertNotIn("check: inventory", text)
        json_result, document = self.delta.run_gate("--preflight")
        self.assertEqual(json_result.returncode, 2, output(json_result))
        self.assertEqual((document["decision"], document["scope"]), ("error", "preflight"))
        self.assertIn("--diff-base", str(document["error"]))
        self.assertNotIn("preflight", document)

    def test_preflight_allows_only_and_excludes_base_and_full(self) -> None:
        self.delta.verify_base()
        selected, document = self.delta.run_gate(
            "--preflight", "--diff-base", self.delta.revision, "--only", "chars",
        )
        self.assertEqual(selected.returncode, PARTIAL_EXIT, output(selected))
        self.assertEqual(document["decision"], "partial")
        self.assertEqual(document["selected"], ["chars"])
        cases = (
            ("--full", ("--full",)),
        )
        for flag, extra in cases:
            with self.subTest(flag=flag):
                result = self.run_qg("check", "--preflight", "--diff-base", self.delta.revision, *extra)
                text = output(result)
                self.assertEqual(result.returncode, 2, text)
                self.assertIn(f"--preflight: cannot be combined with {flag}", text)
                self.assertNotIn("check: inventory", text)
        removed = self.run_qg(
            "check", "--preflight", "--diff-base", self.delta.revision, "--base", self.delta.revision,
        )
        self.assertEqual(removed.returncode, 2, output(removed))
        self.assertIn("unrecognized arguments: --base", removed.stderr)

    def _file_local_policy(self, names: list[str]) -> str:
        policy = CONFIG
        return policy + "".join(
            f'\n[checks.local-{name}]\nadapter = "{name}"\n'
            + FILE_LOCAL[name][0]
            for name in names
        )

    def test_file_local_checks_measure_only_changed_files_in_preflight(self) -> None:
        names = sorted(FILE_LOCAL)
        self.assertTrue(names)
        trigger = "".join(FILE_LOCAL[name][1] for name in names)
        self.write_config(self._file_local_policy(names))
        self.add_file("pkg/a.py", "value = 1\n" + trigger)
        self.commit_all()
        self.delta.revision = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("pkg/b.py", "import pkg.a\n" + trigger)
        full, full_document = self.delta.run_gate("--full", "--diff-base", self.delta.revision)
        result, document = self._preflight()
        self.assertEqual(full.returncode, 1, output(full))
        self.assertEqual(result.returncode, 1, output(result))
        local = [f"local-{name}" for name in names]
        self.assertEqual(report_value(document, "preflight", "changed_only"), ["chars", *local])
        for name in names:
            with self.subTest(adapter=name):
                prefix = "path: '" if name == "secrets" else ""
                check_id = f"local-{name}"
                whole = [row for row in report_rows(self.check_by_id(full_document, check_id), "findings")
                         if str(row["subject"]).startswith(prefix + "pkg/")]
                measured = report_rows(self.check_by_id(document, check_id), "findings")
                self.assertTrue(
                    any(str(row["subject"]).startswith(prefix + "pkg/a.py") for row in whole), output(full),
                )
                self.assertTrue(
                    any(str(row["subject"]).startswith(prefix + "pkg/b.py") for row in whole), output(full),
                )
                self.assertTrue(measured)
                self.assertEqual(
                    measured, [row for row in whole if str(row["subject"]).startswith(prefix + "pkg/b.py")],
                )

    def test_file_local_with_needs_suite_is_refused(self) -> None:
        source = adapters.ADAPTERS["source_chars"]
        cases = (
            dataclasses.replace(source, name="file-local-runs-suite", runs_suite=True),
            dataclasses.replace(source, name="file-local-suite-evidence", suite_evidence=True),
        )
        for descriptor in cases:
            with self.subTest(adapter=descriptor.name):
                with self.assertRaises(ValueError) as caught:
                    adapters._register_adapter(descriptor)
                self.assertIn(descriptor.name, str(caught.exception))
                self.assertIn("file_local", str(caught.exception))
                self.assertNotIn(descriptor.name, adapters.ADAPTERS)


class FileLocalWideningTests(support_gate_delta.GateDeltaCase):
    def test_file_local_check_widens_for_shared_inputs(self) -> None:
        content = {
            "quality-gate.toml": CONFIG,
            "gate/tools.lock.toml": "schema = 1\n",
            "gate/quality_gate/source_chars.py": "value = 1\n",
            "gate/notes.md": "notes\n",
        }
        for path, source in content.items():
            self.add_file(path, source)
        base = self._commit()
        gate = self.repo / "gate"
        input_kinds = ("policy file", "tool lock", "gate source", "gate checkout")
        for kind, path in zip(input_kinds, content, strict=True):
            with self.subTest(path=path):
                self.git("reset", "-q", "--hard", base)
                self.add_file(path, content[path] + "\n")
                with gate_inputs_in(gate, gate / "tools.lock.toml"):
                    completed, document = self.delta.run_gate("--preflight", "--diff-base", base)
                self.assertEqual(completed.returncode, 0, output(completed))
                self.assertNotIn("chars", report_array(document, "preflight", "changed_only"))
                widened = {row["id"]: report_text(row, "reason")
                           for row in report_rows(document, "preflight", "widened")}
                self.assertIn(f"the {kind} {path} changed", widened["chars"])



    def _commit(self) -> str:
        self.commit_all()
        return self.git("rev-parse", "HEAD").stdout.strip()



THROUGH = "test_through.Through.test_through"
UNRESOLVED = "import runpy\n\n\ndef load(name):\n    return runpy.run_path(name)\n\n\nvalue = 1\n"
SUITE_ONLY = f"""
schema = 2

[api_shape]
error_root = "pkg.a.PackageError"

[checks.tests]
adapter = "tests"

[checks.tests.python]
run = {UNITTEST_COMMAND}
"""
LINT_CLEAN_FILES = {
    "pkg/a.py": '"""Hold the changed value."""\n\nvalue = 1\n',
    "pkg/b.py": '"""Reach the changed value."""\n\nimport pkg.a\n\nvalue = pkg.a.value\n',
    "pkg/c.py": '"""Hold a value with its own test."""\n\nvalue = 3\n',
    "pkg/d.py": '"""Hold a value without a test."""\n\nvalue = 4\n',
    "tests/test_cases.py": (
        '"""Read an unchanged value."""\n\nimport unittest\n\nfrom pkg import c\n\n\n'
        'class Example(unittest.TestCase):\n    """Leave the changed module unreached."""\n\n'
        '    def test_value(self) -> None:\n        """Require the original constant."""\n'
        "        self.assertEqual(c.value, 3)\n"
    ),
    "tests/test_through.py": (
        '"""Read the changed module through another one."""\n\nimport unittest\n\nimport pkg.b\n\n\n'
        'class Through(unittest.TestCase):\n    """Reach the changed module."""\n\n'
        '    def test_through(self) -> None:\n        """Require the forwarded constant."""\n'
        "        self.assertEqual(pkg.b.value, 1)\n"
    ),
}
GATE_FILES = {
    "gate/__init__.py": "",
    "gate/tools.lock.toml": "schema = 1\n",
    "gate/quality_gate/__init__.py": "",
    "gate/quality_gate/helper.py": "value = 1\n",
    "tests/test_gate.py": PYTHON_TEST_HEADER + (
        "\nfrom gate.quality_gate import helper\nclass Gate(unittest.TestCase):\n"
        "    def test_helper(self):\n        self.assertEqual(helper.value, 1)\n"
    ),
}


def _tests_widened_reason(document: dict[str, object]) -> str:
    rows = report_rows(document, "preflight", "widened")
    return " ".join(report_text(row, "reason") for row in rows if row["id"] == "tests")


class SuiteSelectionTests(support_gate_delta.GateDeltaCase):
    def _preflight(self) -> _CheckRun:
        return self.delta.run_gate("--preflight", "--diff-base", self.delta.revision)

    def _ran(self, document: dict[str, object]) -> list[str]:
        rows = report_rows(self.check_by_id(document, "tests"), "test_results")
        return sorted(str(row["id"]) for row in rows)

    def _assert_selected(self, document: dict[str, object], path: str, test: str) -> None:
        self.assertEqual(_tests_widened_reason(document), "")
        self.assertEqual(report_value(document, "preflight", "selected"), [{"id": "tests", "files": [path]}])
        self.assertEqual(self.check_by_id(document, "tests")["outcome"], "pass")
        self.assertEqual(self._ran(document), [test])

    def test_joined_read_reaches_importers_and_keeps_every_test(self) -> None:
        self.delta.seed_suite_selection(suite_policy())
        self.add_file("docs/guide.txt", "old")
        self.add_file(
            "pkg/b.py",
            "import pkg.a\nfrom pathlib import Path\ntext = (Path('docs') / 'guide.txt').read_text()\n",
        )
        self.delta.write_case(
            "from pathlib import Path", "self.assertEqual(Path('docs/guide.txt').read_text(), 'old')",
        )
        self.commit_all()
        self.delta.revision = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("docs/guide.txt", "new")
        _, document = self._preflight()
        self.assertEqual(report_value(document, "preflight", "selected"), [
            {"id": "tests", "files": ["tests/test_cases.py", "tests/test_through.py"]},
        ])

    def test_both_stages_select_possible_readers_but_not_mentions(self) -> None:
        self.delta.seed_suite_selection(suite_policy())
        self.add_file("docs/guide.txt", "old")
        self.add_file("pkg/b.py", "import pkg.a\nlabel = 'docs/guide.txt'\n")
        self.delta.write_case(
            "from pathlib import Path",
            "for path in Path('docs').glob('*.txt'):\n            self.assertEqual(path.read_text(), 'old')",
        )
        self.delta.commit_base()
        self.add_file("docs/guide.txt", "new")
        for scope in ("--preflight", "--full"):
            with self.subTest(scope=scope):
                _, document = self.delta.run_gate(scope, "--diff-base", self.delta.revision)
                self.assertEqual(report_value(document, "preflight", "selected"), [
                    {"id": "tests", "files": ["tests/test_cases.py"]},
                ])
                self.assertEqual(self.check_by_id(document, "tests")["outcome"], "fail")

    def test_all_importers_run_when_every_test_reaches_the_module(self) -> None:
        self.delta.seed_suite_selection(suite_policy())
        self.delta.write_case("from pkg import a", "self.assertEqual(a.value, 1)")
        self.delta.commit_base()
        self.add_file("pkg/a.py", "value = 2\n")
        _, document = self._preflight()
        self.assertEqual(report_value(document, "preflight", "selected"), [
            {"id": "tests", "files": ["tests/test_cases.py", "tests/test_through.py"]},
        ])

    def test_moving_an_input_reaches_both_names_and_reports_unmatched_data(self) -> None:
        self.delta.seed_suite_selection(suite_policy())
        self.add_file("old.txt", "old")
        self.add_file("pkg/b.py", "import pkg.a\nvalue = open('old.txt').read()\n")
        self.delta.write_case(
            "from pathlib import Path", "self.assertTrue(Path('new.txt').read_text())",
        )
        self.commit_all()
        self.delta.revision = self.git("rev-parse", "HEAD").stdout.strip()
        self.git("mv", "old.txt", "new.txt")
        self.add_file("note.txt", "info")
        _, document = self._preflight()
        self.assertEqual(document["changed_paths"], ["new.txt", "note.txt", "old.txt"])
        self.assertEqual(
            report_object(document, "preflight").get("reads"),
            {"unresolved": 0, "unsupported": [], "unreached": ["note.txt"]},
        )
        self.assertEqual(report_value(document, "preflight", "selected"), [
            {"id": "tests", "files": ["tests/test_cases.py", "tests/test_through.py"]},
        ])

    def test_unreached_module_keeps_tests_of_a_changed_input(self) -> None:
        self.delta.seed_suite_selection(suite_policy())
        self.add_file("guide.txt", "old")
        self.add_file("pkg/b.py", (
            "import pkg.a\nfrom pathlib import Path\ntext = Path('guide.txt').read_text()\n"
        ))
        self.commit_all()
        self.delta.revision = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("guide.txt", "new")
        self.add_file("pkg/d.py", "value = 5\n")
        _, document = self._preflight()
        self.assertEqual(report_value(document, "preflight", "selected"), [
            {"id": "tests", "files": ["tests/test_through.py"]},
        ])

    def test_unknown_reads_are_counted_without_running_unrelated_tests(self) -> None:
        self.delta.seed_suite_selection(suite_policy())
        self.add_file("pkg/c.py", "def load(path):\n    return open(path).read()\n\nvalue = 3\n")
        self.commit_all()
        self.delta.revision = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("pkg/a.py", "value = 1\nother = 2\n")
        _, document = self._preflight()
        self.assertEqual(
            report_object(document, "preflight").get("reads"),
            {"unresolved": 1, "unsupported": [], "unreached": []},
        )
        self._assert_selected(document, "tests/test_through.py", THROUGH)

    def test_only_keeps_the_selection_graph(self) -> None:
        self.delta.seed_suite_selection(suite_policy())
        self.add_file("pkg/a.py", "value = 1\nother = 2\n")
        result, document = self.delta.run_gate(
            "--preflight", "--diff-base", self.delta.revision, "--only", "tests",
        )
        self.assertEqual(result.returncode, PARTIAL_EXIT, output(result))
        self.assertEqual(document["decision"], "partial")
        self.assertEqual(document["omitted"], ["chars", "lint"])
        self._assert_selected(document, "tests/test_through.py", THROUGH)

    def test_full_graph_without_base_counts_unresolved(self) -> None:
        self.delta.seed_suite_selection(suite_policy())
        self.add_file("pkg/a.py", UNRESOLVED)
        _, document = self.delta.run_gate("--full")
        self.assertEqual(report_value(document, "preflight", "graph"), {"incomplete": True, "unresolved": 1})

    def test_suite_only_policy_runs_the_tests_that_reach_the_change(self) -> None:
        self.delta.seed_suite_selection(SUITE_ONLY)
        for path, content in LINT_CLEAN_FILES.items():
            self.add_file(path, content)
        self.delta.commit_base()
        self.add_file("pkg/a.py", LINT_CLEAN_FILES["pkg/a.py"] + "other = 2\n")
        self.accept_types_of([
            "pkg/__init__.py", "pkg/a.py", "pkg/b.py", "pkg/c.py", "pkg/d.py",
            "tests/test_cases.py", "tests/test_through.py",
        ])
        with real_profile():
            _, document = self._preflight()
        self._assert_selected(document, "tests/test_through.py", THROUGH)

    def test_gate_source_change_runs_the_tests_that_reach_it(self) -> None:
        for relative, content in GATE_FILES.items():
            self.add_file(relative, content)
        self.delta.seed_suite_selection(suite_policy(run=UNITTEST_COMMAND))
        gate = self.repo / "gate"
        self.add_file("gate/quality_gate/helper.py", "value = 1\nother = 2\n")
        with gate_inputs_in(gate, gate / "tools.lock.toml"):
            _, document = self._preflight()
            self._assert_selected(document, "tests/test_gate.py", "test_gate.Gate.test_helper")
            self.add_file("gate/tools.lock.toml", "schema = 1\n\n")
            _, document = self._preflight()
        self.assertEqual(
            report_value(document, "preflight", "selected"),
            [{"id": "tests", "files": ["tests/test_gate.py"]}],
        )
        self.assertEqual(_tests_widened_reason(document), "the tool lock gate/tools.lock.toml changed")
        self.assertEqual(report_value(self.check_by_id(document, "tests"), "measurement", "tests"), 1)

    def test_native_suite_selects_one_file_without_the_coverage_wheel(self) -> None:
        policy = suite_policy(run=UNITTEST_COMMAND)
        self.delta.seed_suite_selection(policy)
        self.delta.write_case("from pkg import c", "self.assertEqual(c.value, -1)")
        passing = self.read_file("tests/test_through.py").replace(
            "import pkg.b", "import pkg.b\nimport sys",
        ).replace(
            "self.assertEqual(pkg.b.pkg.a.value, 1)",
            "self.assertEqual(pkg.b.pkg.a.value, 1)\n"
            "        self.assertTrue(sys.flags.isolated)\n"
            "        self.assertTrue(sys.dont_write_bytecode)\n"
            "        self.assertIn('qg-tools-dir', sys._xoptions)",
        )
        self.add_file("tests/test_through.py", passing)
        self.commit_all()
        base = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("pkg/a.py", "value = 1\nother = 2\n")
        result, document = self.run_json(
            "--preflight", "--diff-base", base, env=self.default_tool_env(),
        )
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(self._ran(document), [THROUGH])
        self.assertEqual(report_value(document, "preflight", "selected"), [
            {"id": "tests", "files": ["tests/test_through.py"]},
        ])

    def test_preflight_runs_only_tests_that_import_the_change(self) -> None:
        self.delta.seed_suite_selection(suite_policy())
        base = self.delta.revision
        for runner, policy in (("shards", suite_policy()), ("unittest", suite_policy(run=UNITTEST_COMMAND))):
            with self.subTest(runner=runner):
                self.git("reset", "-q", "--hard", base)
                self.write_config(policy)
                self.git("commit", "-q", "--allow-empty", "-am", runner)
                self.delta.revision = self.git("rev-parse", "HEAD").stdout.strip()
                self.add_file("pkg/a.py", "value = 1\nother = 2\n")
                result, document = self._preflight()
                self.assertEqual(result.returncode, 0, output(result))
                self.assertEqual(self.check_by_id(document, "tests")["outcome"], "pass")
                self.assertEqual(self._ran(document), [THROUGH])
                self.assertEqual(report_value(document, "preflight", "selected"), [
                    {"id": "tests", "files": ["tests/test_through.py"]},
                ])
                self.assertEqual(report_value(document, "preflight", "widened"), [
                    {"id": "lint", "reason": "repository-wide inputs"},
                    {"id": "graph", "reason": "repository-wide inputs"},
                ])
                self.assertNotIn("not_covered", report_object(document, "preflight"))

    def test_reached_package_file_runs_its_tests_and_other_selected_files(self) -> None:
        self.delta.seed_suite_selection(suite_policy())
        package = self.repo / "tests" / "pipeline"
        package.mkdir(parents=True)
        (package / "__init__.py").write_text(
            "import pathlib\nimport sys\nimport unittest\n"
            "sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent.parent))\n"
            "from pkg import a\n\n\n"
            "class Package(unittest.TestCase):\n"
            "    def test_package(self):\n"
            "        self.assertEqual(a.value, 1)\n",
            encoding="utf-8",
        )
        self.delta.commit_base()
        self.add_file("pkg/a.py", "value = 1\nother = 2\n")
        result, document = self._preflight()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(_tests_widened_reason(document), "")
        self.assertEqual(report_value(document, "preflight", "selected"), [
            {"id": "tests", "files": ["tests/pipeline/__init__.py", "tests/test_through.py"]},
        ])
        self.assertEqual(
            self._ran(document), ["pipeline.Package.test_package", THROUGH],
        )

    def test_tracked_file_with_a_new_time_and_same_content_is_not_changed(self) -> None:
        self.delta.seed_suite_selection(suite_policy())
        base = self.delta.revision
        policy = self.repo / "quality-gate.toml"
        info = policy.stat()
        os.utime(policy, ns=(info.st_atime_ns, info.st_mtime_ns + 2_000_000_000))
        self.add_file("pkg/a.py", "value = 1\nother = 2\n")
        for name, args in (
            ("targeted", ("--diff-base", base)),
            ("partial", ("--only", "chars", "--diff-base", base)),
            ("preflight", ("--preflight", "--diff-base", base)),
        ):
            with self.subTest(run=name):
                result, document = self.delta.run_gate(*args)
                self.assertEqual(result.returncode, PARTIAL_EXIT if name == "partial" else 0, output(result))
                self.assertEqual(document["changed_paths"], ["pkg/a.py"])
                if name != "preflight":
                    continue
                self.assertEqual(_tests_widened_reason(document), "")
                self.assertEqual(report_value(document, "preflight", "selected"), [
                    {"id": "tests", "files": ["tests/test_through.py"]},
                ])
                self.assertEqual(self._ran(document), [THROUGH])

    def test_unresolved_rows_do_not_widen_selection(self) -> None:
        self.delta.seed_suite_selection(suite_policy())
        self.add_file("pkg/a.py", UNRESOLVED)
        result, document = self._preflight()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(self._ran(document), [THROUGH])
        self.assertEqual(_tests_widened_reason(document), "")

    def _unresolved_a(self, extra: str) -> str:
        return f"{UNRESOLVED}\n{extra}\n"

    def test_coverage_finding_on_incomplete_selection_names_unselected_tests(self) -> None:
        self.delta.seed_suite_selection(suite_policy() + CRAP)
        self.add_file("pkg/a.py", self._unresolved_a("def unexecuted():\n    return 1\n\n\nvalue = 1"))
        result, document = self._preflight()
        self.assertEqual((result.returncode, document["decision"]), (1, "rejected"), output(result))
        self.assertEqual(document["scope"], "preflight", output(result))
        self.assertIn(THROUGH, self._ran(document))
        self.assertEqual(report_value(document, "preflight", "graph"), {
            "incomplete": True, "unresolved": 1,
        })
        self.assertIn(
            "pkg/a.py:unexecuted",
            [row["subject"] for row in report_rows(self.check_by_id(document, "crap"), "findings")
             if row["blocking"]],
        )
        full, full_document = self.delta.run_gate("--full", "--diff-base", self.delta.revision)
        self.assertEqual((full.returncode, full_document["decision"]), (1, "rejected"), output(full))
        self.assertIn(
            "pkg/a.py:unexecuted",
            [row["subject"] for row in report_rows(
                self.check_by_id(full_document, "crap"), "findings",
            ) if row["blocking"]],
        )

    def test_preflight_resumes_suite_for_open_function_and_skips_when_covered(self) -> None:
        self.delta.seed_suite_selection(suite_policy() + CRAP)
        self.add_file(
            "tests/test_later.py",
            PYTHON_TEST_HEADER
            + "\nfrom pathlib import Path\nfrom pkg import c\n\n\nclass Later(unittest.TestCase):\n"
            "    def test_later(self):\n"
            "        Path('later-ran').touch()\n"
            "        self.assertEqual(c.value, 3)\n",
        )
        self.add_file("pkg/a.py", self._unresolved_a("value = 1"))
        self.commit_all()
        self.delta.revision = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("pkg/a.py", self._unresolved_a("def covered():\n    return 1\n\nvalue = covered()"))
        result, document = self._preflight()
        self.assertEqual((result.returncode, document["decision"]), (0, "preflight"), output(result))
        self.assertFalse((self.repo / "later-ran").exists())
        self.assertEqual(self._ran(document), [THROUGH])
        self.add_file("pkg/a.py", self._unresolved_a("def uncovered():\n    return 2\n\nvalue = 1"))
        result, document = self._preflight()
        self.assertEqual((result.returncode, document["decision"]), (1, "rejected"), output(result))
        self.assertEqual(document["scope"], "preflight", output(result))
        self.assertTrue((self.repo / "later-ran").exists())
        self.assertIn(
            "pkg/a.py:uncovered",
            [row["subject"] for row in report_rows(self.check_by_id(document, "crap"), "findings")
             if row["blocking"]],
        )

    def test_no_verdict_yet_reports_open_subjects_and_deferred_checks(self) -> None:
        self.delta.seed_suite_selection(
            suite_policy() + CRAP + '[checks.verification]\nadapter = "verification"\n',
        )
        self.add_file("pkg/a.py", self._unresolved_a("def open_fn():\n    return 1\n\nvalue = 1"))
        self.add_file("bad.py", "value = 1  # noqa\n")
        result, document = self._preflight()
        self.assertEqual((result.returncode, document["decision"]), (1, "rejected"), output(result))
        pending = [
            row for row in report_rows(document, "ledger")
            if row.get("kind") == "pending" and row.get("subject") == "pkg/a.py:open_fn"
        ]
        self.assertEqual(len(pending), 1, output(result))
        self.assertIn("no verdict yet", report_text(pending[0], "reason"))
        detail = report_object(pending[0], "detail")
        self.assertTrue(str(detail.get("location", "")).startswith("pkg/a.py:"))
        self.assertTrue(str(detail.get("remedy", "")).strip())
        self.assertIn("no verdict yet", result.stderr)
        self.assertIn("pkg/a.py:open_fn", result.stderr)
        self.assertIn(str(detail["remedy"]), result.stderr)

        (self.repo / "bad.py").unlink()
        self.write_config(
            suite_policy(run='["{python}", "-m", "unittest", "tests.test_through"]') + CRAP,
        )
        self.commit_all()
        self.delta.revision = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("pkg/a.py", "value = 2\n")
        result, document = self._preflight()
        self.assertEqual((result.returncode, document["decision"]), (0, "preflight"), output(result))
        deferred = {
            report_text(row, "subject"): row
            for row in report_rows(document, "ledger")
            if row.get("kind") == "pending"
        }
        self.assertEqual(set(deferred), {"tests", "crap"}, output(result))
        for name, row in deferred.items():
            self.assertIn("no verdict yet", report_text(row, "reason"))
            detail = report_object(row, "detail")
            self.assertTrue(str(detail.get("remedy", "")).strip())
            self.assertIn(name, result.stderr)
        self.assertIn("check: preflight passed", result.stderr)
        self.assertIn("no verdict yet: 2", result.stderr)

    def test_preflight_suite_widens_with_reason(self) -> None:
        self.delta.seed_suite_selection(suite_policy(run=UNITTEST_COMMAND))
        base = self.delta.revision

        def append(relative: str) -> None:
            with (self.repo / relative).open("a", encoding="utf-8") as stream:
                stream.write("\n")

        def repolicy(policy: str, *files: tuple[str, str]) -> Callable[[], None]:
            def change() -> None:
                self.write_config(policy)
                for relative, text in files:
                    self.add_file(relative, text)
                self.commit_all()
                self.delta.revision = self.git("rev-parse", "HEAD").stdout.strip()
                append("pkg/a.py")
            return change

        unselectable = suite_policy(run='["{python}", "-m", "unittest", "tests.test_through"]')
        cases: tuple[tuple[str, Callable[[], object], str], ...] = (
            ("graph ordered after the suite", repolicy(suite_policy(run=UNITTEST_COMMAND, graph_last=True)),
             ""),
            ("runner cannot select", repolicy(unselectable),
             "is not discovery with -s"),
            ("changed code no test reaches", lambda: self.add_file("pkg/d.py", UNRESOLVED),
             "changed code path pkg/d.py is not reached by any test file"),
            ("policy", lambda: append("quality-gate.toml"), "the policy file quality-gate.toml changed"),
        )
        for name, change, reason in cases:
            with self.subTest(condition=name):
                self.git("reset", "-q", "--hard", base)
                self.git("clean", "-q", "-fd")
                self.delta.revision = base
                change()
                result, document = self._preflight()
                self.assertIn("preflight", document, output(result))
                if name == "graph ordered after the suite":
                    self._assert_selected(document, "tests/test_through.py", THROUGH)
                    continue
                if name == "runner cannot select":
                    self.assertNotIn("tests", [row["id"] for row in report_rows(document, "checks")])
                    self.assertIn("runs whole in the second stage", _tests_widened_reason(document))
                    self.assertEqual(report_value(document, "preflight", "selected"), [])
                else:
                    tests = self.check_by_id(document, "tests")
                    self.assertEqual(tests.get("measurement"), {"tests": 0}, output(result))
                    self.assertEqual(
                        report_value(document, "preflight", "selected"), [{"id": "tests", "files": []}],
                    )
                rows = report_rows(document, "preflight", "widened")
                widened, = [row for row in rows if row["id"] == "tests"]
                self.assertIn(reason, report_text(widened, "reason"))
                if name == "changed code no test reaches":
                    self.assertIn("pkg/d.py", _tests_widened_reason(document))

    def _seed_elisp_selection(self, *, extra: str = "") -> str:
        for relative in (
            "pkg/__init__.py", "pkg/a.py", "pkg/b.py", "tests/test_cases.py",
        ):
            (self.repo / relative).unlink()
        policy = elisp_config('load_path = ["src"]\n' + extra).replace(
            "[checks.legacy-tests]",
            '[checks.graph]\nadapter = "module_graph"\n\n'
            "[checks.legacy-tests]",
            1,
        )
        self.write_config(policy)
        self.add_file("src/a.el", '(defun subject () "Subject." 1)\n(provide \'a)\n')
        self.add_file("src/b.el", '(defun other () "Other." 2)\n(provide \'b)\n')
        self.add_file(
            "tests/a-tests.el",
            "(require 'ert)\n(require 'a)\n"
            "(defvar qg-fixture-order nil)\n"
            "(setq qg-fixture-order (append qg-fixture-order '(a)))\n"
            "(ert-deftest fixture-a () (should (and (= (subject) 1) "
            "(equal qg-fixture-order '(a b)) (bound-and-true-p fixture-b-loaded))))\n",
        )
        self.add_file(
            "tests/b-tests.el",
            "(require 'ert)\n(require 'b)\n"
            "(setq qg-fixture-order (append qg-fixture-order '(b)))\n"
            "(setq fixture-b-loaded t)\n"
            "(ert-deftest fixture-b () (should (= (other) 2)))\n",
        )
        self.add_file(
            "tests/suite.el",
            "(require 'ert)\n"
            "(defconst fixture-root (file-name-directory (or load-file-name buffer-file-name)))\n"
            '(load (expand-file-name "a-tests.el" fixture-root) nil t)\n'
            '(load (expand-file-name "b-tests.el" fixture-root) nil t)\n'
            "(ert-run-tests-batch-and-exit t)\n",
        )
        self.commit_all()
        return self.git("rev-parse", "HEAD").stdout.strip()

    def _elisp_preflight(
        self, base: str,
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        result, document = self.run_json("--preflight", "--diff-base", base)
        return result, document

    def _ert_ids(self, check: dict[str, object]) -> list[str]:
        return sorted(str(row["id"]) for row in report_rows(check, "test_results"))

    def _elisp_widened(self, document: dict[str, object]) -> str:
        rows = report_rows(document, "preflight", "widened")
        return " ".join(
            report_text(row, "reason") for row in rows if row["id"] == "legacy-tests"
        )

    def _legacy_check(
        self, result: subprocess.CompletedProcess[str], document: dict[str, object],
    ) -> dict[str, object]:
        self.assertEqual((result.returncode, document["decision"]), (0, "preflight"), output(result))
        return self.check_by_id(document, "legacy-tests")

    def _assert_legacy_run(
        self, result: subprocess.CompletedProcess[str], document: dict[str, object],
    ) -> dict[str, object]:
        check = self._legacy_check(result, document)
        self.assertEqual(check["outcome"], "pass", output(result))
        self.assertEqual(self._ert_ids(check), ["fixture-a"])
        self.assertEqual(self._elisp_widened(document), "")
        return check

    def _assert_legacy_no_selection(
        self, result: subprocess.CompletedProcess[str], document: dict[str, object], files: list[str],
    ) -> dict[str, object]:
        self.assertEqual((result.returncode, document["decision"]), (0, "preflight"), output(result))
        check = self.check_by_id(document, "legacy-tests")
        self.assertEqual(check["outcome"], "pass", output(result))
        self.assertEqual(check.get("reason"), "no test file imports the change: no test ran")
        self.assertEqual(
            report_value(document, "preflight", "selected"),
            [{"id": "legacy-tests", "files": files}],
        )
        return check

    def _elisp_a_selection(
        self, base: str,
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object], dict[str, object]]:
        self.add_file("src/a.el", '(defun subject () "Subject." 1)\n(provide \'a)\n\n')
        result, document = self._elisp_preflight(base)
        check = self._assert_legacy_run(result, document)
        return result, document, check

    def _seed_elisp_coverage(self) -> str:
        return self._seed_elisp_selection(extra=(
            '\n[checks.crap]\nadapter = "crap"\n'
            '[checks.crap.lisp]\n'
            '\n[checks.verification]\nadapter = "verification"\n'
        ))

    def test_full_check_combines_ert_visits_from_both_stages(self) -> None:
        base = self._seed_elisp_coverage()
        self.add_file("src/a.el", self.read_file("src/a.el") + "\n")
        result, document = self.run_json("--full", "--diff-base", base)
        self.assertEqual((result.returncode, document["decision"]), (0, "accepted"), output(result))
        self.assertIn("preflight", document, output(result))
        self.assertEqual(
            report_value(document, "preflight", "selected"),
            [{"id": "legacy-tests", "files": ["tests/a-tests.el", "tests/suite.el"]}],
        )
        suite = self.check_by_id(document, "legacy-tests")
        self.assertEqual(self._ert_ids(suite), ["fixture-a", "fixture-b"])
        functions = report_rows(self.check_by_id(document, "crap"), "measurement", "function_measurements")
        self.assertEqual(
            {row["subject"]: report_value(row, "measurement", "coverage") for row in functions},
            {"src/a.el:subject": 1.0, "src/b.el:other": 1.0},
        )

    def test_preflight_elisp_suite_evidence_judges_the_selected_run(self) -> None:
        base = self._seed_elisp_coverage()
        result, document, _check = self._elisp_a_selection(base)
        crap = self.check_by_id(document, "crap")
        self.assertEqual(crap["outcome"], "pass", output(result))
        functions = report_rows(crap, "measurement", "function_measurements")
        self.assertEqual(functions, [])
        self.assertEqual(report_value(crap, "measurement", "outside_change"), ["src/a.el:subject"])
        verification = self.check_by_id(document, "verification")
        self.assertEqual(verification["outcome"], "pass", output(result))
        self.assertNotIn(
            "tests:legacy-tests:not-run:tests/b-tests.el",
            str(report_rows(verification, "findings")),
        )

    def test_preflight_selects_ert_tests_defined_in_reached_test_files(self) -> None:
        base = self._seed_elisp_selection()
        _result, document, _check = self._elisp_a_selection(base)
        self.assertEqual(self._elisp_widened(document), "")
        self.assertEqual(
            report_value(document, "preflight", "selected"),
            [{"id": "legacy-tests", "files": ["tests/a-tests.el", "tests/suite.el"]}],
        )

    def test_preflight_elisp_entry_point_change_runs_the_suite_whole(self) -> None:
        base = self._seed_elisp_selection()
        with (self.repo / "tests/suite.el").open("a", encoding="utf-8") as stream:
            stream.write("\n")
        result, document = self._elisp_preflight(base)
        self._assert_legacy_no_selection(result, document, ["tests/suite.el"])
        self.assertEqual(self._elisp_widened(document), "the suite's entry point tests/suite.el changed")
        self.write_config(suite_policy(
            run='["{python}", "-m", "unittest", "discover", "-s", ".", "-p", "test_entry.py"]',
        ))
        self.add_file(
            "test_entry.py",
            "import unittest\n\nclass Entry(unittest.TestCase):\n"
            "    def test_ok(self):\n        self.assertTrue(True)\n",
        )
        self.commit_all()
        python_base = self.git("rev-parse", "HEAD").stdout.strip()
        with (self.repo / "test_entry.py").open("a", encoding="utf-8") as stream:
            stream.write("\n")
        result, document = self.run_json("--preflight", "--diff-base", python_base)
        self.assertEqual((result.returncode, document["decision"]), (0, "preflight"), output(result))
        self.assertEqual(_tests_widened_reason(document), "")
        self.assertEqual(
            report_value(document, "preflight", "selected"),
            [{"id": "tests", "files": ["test_entry.py"]}],
        )

    def test_preflight_elisp_unresolved_rows_do_not_widen_the_selection(self) -> None:
        base = self._seed_elisp_selection()
        self.add_file(
            "src/a.el",
            '(defun subject () "Subject." 1)\n(provide \'a)\n'
            '(defun unresolved-loader () "Load a computed name." (load computed))\n',
        )
        result, document = self._elisp_preflight(base)
        self._assert_legacy_run(result, document)
        self.assertEqual(report_value(document, "preflight", "graph", "incomplete"), True)

    def test_preflight_elisp_change_no_test_file_reaches_runs_the_suite_whole(self) -> None:
        base = self._seed_elisp_selection()
        self.add_file("src/c.el", '(defun orphan () "Orphan." 3)\n(provide \'c)\n')
        result, document = self._elisp_preflight(base)
        self._assert_legacy_no_selection(result, document, [])
        self.assertIn(
            "changed code path src/c.el is not reached by any test file",
            self._elisp_widened(document),
        )

    def test_preflight_elisp_selected_files_without_tests_run_nothing(self) -> None:
        self._seed_elisp_selection(extra=(
            '\n[checks.crap]\nadapter = "crap"\n'
            '[checks.crap.lisp]\n'
        ))
        self.add_file("src/helper.el", '(defun helper () "Helper." 4)\n(provide \'helper)\n')
        self.add_file("tests/helper.el", "(require 'helper)\n(provide 'fixture-helper)\n")
        suite = self.read_file("tests/suite.el")
        helper_load = (
            '(load (expand-file-name "helper.el" fixture-root) nil t)\n'
            "(require 'fixture-helper)\n"
        )
        self.add_file("tests/suite.el", suite.replace(
            "(ert-run-tests-batch-and-exit t)\n", helper_load + "(ert-run-tests-batch-and-exit t)\n",
        ))
        self.commit_all()
        base = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("src/helper.el", '(defun helper () "Helper." 5)\n(provide \'helper)\n')
        result, document = self._elisp_preflight(base)
        self.assertEqual((result.returncode, document["decision"]), (1, "rejected"), output(result))
        crap = self.check_by_id(document, "crap")
        self.assertEqual(crap["outcome"], "fail", output(result))
        self.assertEqual(
            [row["subject"] for row in report_rows(crap, "findings") if row["blocking"]],
            ["src/helper.el:helper"],
        )

    def test_preflight_scores_lisp_code_only_a_python_test_reaches(self) -> None:
        self._seed_elisp_selection(extra=(
            '\n[checks.crap]\nadapter = "crap"\n'
            '[checks.crap.lisp]\n'
            f'\n[checks.tests]\nadapter = "tests"\n\n[checks.tests.python]\nrun = {UNITTEST_COMMAND}\n'
        ))
        self.add_file("src/c.el", "(defvar launched 1)\n(provide 'c)\n")
        self.add_file("tests/test_launch.py", PYTHON_TEST_HEADER + (
            "\nimport subprocess\nclass Launch(unittest.TestCase):\n    def test_launch(self):\n"
            "        self.assertEqual(subprocess.call(\n"
            "            ['emacs', '-Q', '--batch', '-l', '../src/c.el'], cwd='tests'), 0)\n"
        ))
        self.commit_all()
        base = self.git("rev-parse", "HEAD").stdout.strip()
        cases: tuple[tuple[str, list[str]], ...] = (
            ("(defvar launched 2)\n(provide 'c)\n", []),
            ("(defun launched () \"Launched.\" 2)\n(provide 'c)\n", ["src/c.el:launched"]),
        )
        for content, blocking in cases:
            with self.subTest(blocking=blocking):
                self.add_file("src/c.el", content)
                result, document = self._elisp_preflight(base)
                self.assertEqual(report_value(document, "preflight", "selected"), [
                    {"id": "legacy-tests", "files": []},
                    {"id": "tests", "files": ["tests/test_launch.py"]},
                ])
                suite = self.check_by_id(document, "legacy-tests")
                if not blocking:
                    self.assertEqual(suite.get("reason"), "no test file imports the change: no test ran")
                crap = self.check_by_id(document, "crap")
                self.assertEqual(crap["outcome"], "fail" if blocking else "pass", output(result))
                rows = report_rows(crap, "findings")
                self.assertEqual([row["subject"] for row in rows if row["blocking"]], blocking)

    def test_preflight_resumes_no_suite_whose_selection_is_complete(self) -> None:
        self._seed_elisp_selection(extra=(
            '\n[checks.later-tests]\nadapter = "tests"\n\n[checks.later-tests.lisp]\n'
            'suite = "tests/later.el"\nload_path = ["src"]\n'
            '\n[checks.crap]\nadapter = "crap"\n[checks.crap.lisp]\n'
        ))
        for name in ("a-tests.el", "b-tests.el"):
            (self.repo / "tests" / name).unlink()
        finish = "(ert-run-tests-batch-and-exit t)\n"
        self.add_file("tests/suite.el", "(ert-deftest fixture-one () (should t))\n" + finish)
        self.add_file(
            "tests/later.el",
            '(ert-deftest fixture-later () (write-region "" nil "later-ran") (should t))\n' + finish,
        )
        self.commit_all()
        base = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("src/c.el", '(defun open-subject () "Open." 2)\n(provide \'c)\n')
        self.add_file("tests/suite.el", "(ert-deftest fixture-one () (should 1))\n" + finish)
        result, document = self._elisp_preflight(base)
        self.assertEqual((result.returncode, document["decision"]), (1, "rejected"), output(result))
        self.assertEqual(report_value(document, "preflight", "graph", "unresolved"), 0)
        self.assertEqual(
            [row["subject"] for row in report_rows(self.check_by_id(document, "crap"), "findings")
             if row["blocking"]],
            ["src/c.el:open-subject"],
        )
        self.assertFalse((self.repo / "later-ran").exists())

    def test_preflight_selected_failure_is_rejected(self) -> None:
        self.delta.seed_suite_selection(suite_policy())
        self.add_file("pkg/a.py", "value = 2\n")
        runs = {scope: self.delta.run_gate(scope, "--diff-base", self.delta.revision)
                for scope in ("--full", "--preflight")}
        for scope, (result, document) in runs.items():
            with self.subTest(scope=scope):
                self.assertEqual((result.returncode, document["decision"]), (1, "rejected"), output(result))
                self.assertEqual(self.check_by_id(document, "tests")["outcome"], "fail")
        self.assertEqual(self._ran(runs["--preflight"][1]), [THROUGH])


def _preflight_answers() -> dict[str, tuple[str, list[str]]]:
    return {
        "coverage-loss-on-untouched-code": ("Not caught", []),
        "new-clone-with-untouched-peer": (
            "Caught", ["clones", "c2b2c51d3926a135", "a.py:1-10; b.py:1-10"],
        ),
        "last-caller-deletion": (
            "Caught", ["unused", "UNUSED pkg/a.py:helper", "unused/definition"],
        ),
        "new-cycle-through-untouched-nodes": (
            "Caught", ["graph", "component [pkg/a.py, pkg/b.py, pkg/c.py]"],
        ),
        "runtime-data-reads": ("Not caught", []),
        "policy-change": ("Caught", ["lint", "path_scope/path-scope"]),
        "tool-change": ("Caught", ["lint", "ruff missing-fixture-version is not installed"]),
        "gate-change": ("Not caught", []),
        "newly-resolved-import": (
            "Caught", ["graph", "component [pkg/b.py, pkg/new_provider.py]"],
        ),
        "dependency-sensitive-lint": (
            "Caught", ["lint", "byte-compile", "src/lint-sample.el:12", "fixture-variable"],
        ),
    }


def _finding_text(row: dict[str, object]) -> str:
    measurement = row.get("measurement")
    fields = [*row.items(), *(measurement.items() if isinstance(measurement, dict) else ())]
    return "\n".join(f"{key}: {json.dumps(value, ensure_ascii=False)}" for key, value in fields)


def _caught(document: dict[str, object], check_id: str, *terms: str) -> bool:
    check = next(row for row in report_rows(document, "checks") if row["id"] == check_id)
    rows = report_rows(check, "findings")
    blocking = [_finding_text(row) for row in rows if row["blocking"]]
    texts = blocking if rows else [report_text(check, "reason")]
    return not check["satisfied"] and any(all(term in text for term in terms) for text in texts)


class DeltaCasePreflightTests(support_gate_delta.GateDeltaCase):
    def _fresh_workspace(self) -> None:
        workspace = tempfile.TemporaryDirectory(prefix="qg-case-")
        self.addCleanup(workspace.cleanup)
        self._create_workspace(Path(workspace.name))
        self._prepare_repo()
        self.use_tool_cache(self.delta.tools_dir)

    def test_every_delta_case_has_a_tested_preflight_answer(self) -> None:
        answers = _preflight_answers()
        self.assertEqual(set(answers), EXPECTED_CASES)
        for case, (kind, names) in sorted(answers.items()):
            with self.subTest(case=case):
                self._fresh_workspace()
                result, document = self.delta.seed(case)("--preflight", "--diff-base", self.delta.revision)
                verdict = (result.returncode, document["scope"], document["decision"])
                if kind == "Not caught":
                    self.assertEqual(verdict, (0, "preflight", "preflight"), output(result))
                    continue
                self.assertEqual(verdict, (1, "preflight", "rejected"), output(result))
                self.assertTrue(_caught(document, *names), f"{case}: no blocking finding {names}")


class GraphReachTests(unittest.TestCase):
    def test_selection_reports_graph_gaps_and_unsupported_read_language(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for relative, content in (
                ("pkg/a.py", "value = 1\n"),
                ("pkg/b.py", "import pkg.a\n"),
                ("tests/test_b.py", "import pkg.b\n"),
                ("tests/test_c.py", "value = 0\n"),
                ("note.txt", "data\n"),
            ):
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")
            classes = {
                "pkg/a.py": "python", "pkg/b.py": "python",
                "tests/test_b.py": "python-test", "tests/test_c.py": "python-test",
                "note.txt": "other",
            }
            edges = [Edge("pkg/b.py", "pkg/a.py", 1), Edge("tests/test_b.py", "pkg/b.py", 1)]
            modules = ["pkg/a.py", "pkg/b.py", "tests/test_b.py", "tests/test_c.py"]

            def select(
                extraction: Extraction | None, paths: frozenset[str], reason: str | None = None,
            ) -> checks._PreflightReport:
                result = dataclasses.replace(stub_check_result(fixture_check("graph"), 1), reason=reason)
                result.graph = extraction
                report = checks._PreflightReport(
                    changed_only=[], widened=[], selected=[],
                    graph=checks._PreflightGraph(incomplete=False, unresolved=0),
                )
                plan = checks._ChangedOnly(
                    checks=(), paths=paths, root=root, suites={"tests": ()},
                    graph="graph", order=("graph", "tests"), report=report,
                )
                plan.select("tests", {"graph": result}, classes)
                return report

            complete = Extraction(modules, edges, DependencyEvidence(python_import_roots=()))
            self.assertEqual(select(complete, frozenset({"pkg/a.py"}))["widened"], [])
            self.assertEqual(select(complete, frozenset())["widened"], [
                {"id": "tests", "reason": "no path changed since the diff base"},
            ])
            self.assertEqual(select(complete, frozenset({"note.txt"}))["widened"], [
                {"id": "tests", "reason": "no known read reaches note.txt"},
            ])
            self.assertEqual(select(None, frozenset(), "parse failed")["widened"], [
                {
                    "id": "tests",
                    "reason": "the module graph check graph did not extract the graph: parse failed",
                },
            ])
            refusal = DependencyEvidence(python_import_roots=(), reader_refusals=[ReaderRefusal(
                file="pkg/c.py", line=1, message="unreadable", kind="reader", stage="reader",
            )])
            self.assertEqual(select(Extraction([], [], refusal), frozenset())["widened"], [
                {"id": "tests", "reason": "the module graph check graph has reader refusals"},
            ])
            unresolved = DependencyEvidence(python_import_roots=(), unresolved=[UnresolvedDiagnostic(
                file="pkg/a.py", line=1, message="unresolved", kind="launch",
                operand=None, reason="computed", possible_targets=[],
            )])
            incomplete = Extraction(modules, edges, unresolved)
            self.assertEqual(select(incomplete, frozenset({"pkg/a.py"}))["widened"], [])
            without_reads = dataclasses.replace(
                adapters.LANGUAGE_DRIVERS[SourceLanguage.PYTHON], file_reads=None,
            )
            drivers = {**adapters.LANGUAGE_DRIVERS, SourceLanguage.PYTHON: without_reads}
            with mock.patch.object(adapters, "LANGUAGE_DRIVERS", drivers):
                unsupported = select(complete, frozenset({"note.txt"}))
            self.assertEqual(
                unsupported.get("reads"),
                {"unresolved": 0, "unsupported": ["python"], "unreached": ["note.txt"]},
            )

    def test_graph_reach_names_unreached_changed_code(self) -> None:
        result = dataclasses.replace(stub_check_result(fixture_check("graph"), 1), reason=None)
        result.graph = Extraction(
            ["pkg/a.py", "pkg/b.py", "pkg/only.py", "tests/test_b.py", "tests/test_c.py"],
            [Edge("pkg/b.py", "pkg/a.py", 1), Edge("tests/test_b.py", "pkg/b.py", 1)],
            DependencyEvidence(python_import_roots=()),
        )
        classes = {
            "pkg/a.py": "python", "pkg/b.py": "python", "pkg/only.py": "python",
            "tests/test_b.py": "python-test", "tests/test_c.py": "python-test",
        }
        complete = checks._GraphReach("graph", {"graph": result})
        self.assertEqual(complete.test_files.__name__, "test_files")
        self.assertEqual(complete.unreached.__name__, "unreached")
        self.assertEqual(complete.test_files(classes), frozenset({"tests/test_b.py", "tests/test_c.py"}))
        self.assertEqual(
            complete.unreached(frozenset({"pkg/a.py", "pkg/only.py", "tests/test_c.py"}), classes),
            ["changed code path pkg/only.py is not reached by any test file"],
        )

    def test_shared_traversal_agrees_forward_and_reverse_on_a_cycle(self) -> None:
        with cycle_traversal() as (paths, extraction, traverse):
            measurement = {
                "modules": paths,
                "edges": [{"source": edge.source, "target": edge.target} for edge in extraction.edges],
            }
            preflight_result = stub_check_result(fixture_check("graph"), 1, measurement=measurement)
            preflight_result.graph = extraction
            reach = checks._GraphReach("graph", {"graph": preflight_result})
            context = fixture_context(
                check=fixture_check("verification"),
                sources=_FixtureSources(files=paths, inventory_files=paths),
            )
            production = {"a.py": False}
            references = variant_dispatch._VocabularyReferences(extraction.edges, [], production)
            self.assertEqual(reach.reached(frozenset({"a.py"})), frozenset({"a.py", "b.py", "importer.py"}))
            self.assertEqual(verification._reached(context, paths, {"a.py"}), {"a.py", "b.py", "leaf.py"})
            self.assertEqual(references.from_path("a.py"), {"a.py", "b.py", "leaf.py"})
        self.assertEqual(traverse.call_count, 3)
        self.assertEqual(
            {call.args[2] for call in traverse.call_args_list},
            {graph_evidence.Direction.FORWARD, graph_evidence.Direction.REVERSE},
        )

    def test_shared_traversal_follows_the_call_of_a_sourced_library_to_its_sourcer(self) -> None:
        paths = ["library.sh", "main.sh", "other.sh", "user.sh"]
        extraction = Extraction(
            paths,
            [Edge("main.sh", "library.sh", 2, "source"), Edge("user.sh", "library.sh", 1, "source")],
            DependencyEvidence(python_import_roots=(), functions={SourceLanguage.BASH: FunctionEvidence(
                calls=[FunctionSite("library.sh", 2, "main_answer")],
                definitions=[FunctionSite("main.sh", 1, "main_answer")],
            )}),
        )
        check = dataclasses.replace(fixture_check("graph"), spec=module_graph._GraphSpec())
        context = fixture_context(check=check, sources=_FixtureSources(files=paths, inventory_files=paths))
        with (
            mock.patch.object(module_graph, "select_files", return_value=(paths, [])),
            mock.patch.object(
                adapter_core.AdapterContext, "registered_languages",
                return_value=dict.fromkeys(paths, SourceLanguage.BASH),
            ),
            mock.patch.object(module_graph, "read_graph", return_value=extraction),
            mock.patch.object(
                graph_evidence.DependencyGraph, "reachable", autospec=True,
                wraps=graph_evidence.DependencyGraph.reachable,
            ) as traverse,
        ):
            result = module_graph._run_module_graph(context)
            reached = checks._GraphReach("graph", {"graph": result}).reached(frozenset({"main.sh"}))
        self.assertEqual(reached, {"main.sh", "library.sh", "user.sh"})
        self.assertEqual(traverse.call_count, 1)
