"""One gate run resolves --diff-base once and shares that commit."""
from __future__ import annotations

import subprocess
import unittest
from pathlib import Path
from unittest import mock

from support import report_value
from support import (
    BASE_CONFIG,
    FixtureCase,
    _add_check_to_class,
    output,
    report_text,
)

from quality_gate import checks, files
from quality_gate.gate_result import CheckResult
from quality_gate.policy import CheckDef

__all__ = ()


SOURCE_CHECK = (
    "\n[checks.source-chars]\n"
    'adapter = "source_chars"\n'
)

SHAPE_CHECKS = (
    "\n[checks.tests]\n"
    'adapter = "tests"\n'
    "[checks.tests.python]\n"
    'run = ["{python}", "-m", "unittest", "discover", "-s", "tests"]\n'
    'tests_pattern = "^Ran (\\\\d+) tests? in"\n'
    "\n[checks.crap]\n"
    'adapter = "crap"\npython = {}\n'
    'requires = "tests"\n'
    "threshold = 6\n"
    'reasons.threshold = "exercise CRAP at the standard threshold"\n'
    "\n[checks.shape]\n"
    'adapter = "shape"\n'
    'crap_check = "crap"\n'
)

BASE_FILES = {
    "pkg/mod.py": "def gone_helper():\n    return 1\n",
    "tests/test_mod.py": "def test_it():\n    gone_helper()\n",
}


def combined_config() -> str:
    text = BASE_CONFIG + SOURCE_CHECK + SHAPE_CHECKS
    for identifier in ("source-chars", "shape"):
        text = _add_check_to_class(text, "python", identifier)
    return text


class OneResolutionTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        self.write_config(combined_config())
        for relative, content in BASE_FILES.items():
            self.add_file(relative, content)
        self.commit_all("base")
        self.base_commit = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file(
            "pkg/mod.py", "VALUE = 1  # \u202e hidden\n"
        )
        self.commit_all("change")

    def run_all(
        self, base: str | None = None
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
        args = () if base is None else ("--diff-base", base)
        return self.run_json("--only", "source-chars", "shape", *args)

    def measurements(self, document: dict[str, object]) -> list[dict[str, str]]:
        measurements = []
        for identifier in ("shape",):
            base: object = report_value(self.check_by_id(document, identifier), "measurement", "base")
            assert isinstance(base, dict) and all(isinstance(value, str) for value in base.values())
            measurements.append(base)
        return measurements

    def test_a_run_with_both_diffing_adapters_resolves_the_variable_once(self) -> None:
        with mock.patch.object(
            files.Repository, "commit", autospec=True, side_effect=files.Repository.commit,
        ) as checked:
            result, document = self.run_all(self.base_commit)
        self.assertEqual(result.returncode, 1, output(result))
        resolved = [call.args[1] for call in checked.call_args_list]
        self.assertEqual(resolved.count(self.base_commit), 1, resolved)
        self.assertEqual(
            {item["commit"] for item in self.measurements(document)},
            {self.base_commit},
        )

    def test_full_diff_base_wins(self) -> None:
        result, document = self.run_json(
            "--full", "--diff-base", self.base_commit,
            env=self.default_tool_env(),
        )
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["scope"], "full")
        self.assertIsNone(document["resolved_base"])
        expected = {"commit": self.base_commit, "source": "--diff-base"}
        self.assertEqual(document["diff_base"], expected)
        self.assertEqual(self.measurements(document), [expected])

    def test_partial_keeps_a_separate_targeted_reference(self) -> None:
        result, document = self.run_json(
            "--only", "source-chars", "--base", "HEAD", "--diff-base", self.base_commit,
        )
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["scope"], "partial")
        self.assertEqual(document["resolved_base"], self.git("rev-parse", "HEAD").stdout.strip())
        self.assertEqual(report_value(document, "diff_base", "commit"), self.base_commit)
        for options in (("--only", "shape"), ("--base", "HEAD")):
            with self.subTest(options=options):
                result, document = self.run_json("--full", *options)
                self.assertEqual(result.returncode, 2, output(result))
                self.assertEqual(document["scope"], "full")
                self.assertIn("cannot be combined", report_text(document, "error"))

    def test_policy_diff_base_is_pinned_before_dispatch(self) -> None:
        head = self.git("rev-parse", "HEAD").stdout.strip()
        dispatch = checks._run_selected_check

        def move_reference(
            check: CheckDef, directory: Path, prior: dict[str, CheckResult], *,
            workspace: checks.CheckInventory, dependencies: checks._DispatchDependencies,
        ) -> CheckResult:
            if check.id == "source-chars":
                files.Repository(workspace.root).run(
                    ["update-ref", "HEAD", self.base_commit], "move fixture's branch",
                )
            return dispatch(check, directory, prior, workspace=workspace, dependencies=dependencies)

        with mock.patch.object(checks, "_run_selected_check", side_effect=move_reference):
            result, document = self.run_all()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["policy_diff_bases"], {"HEAD": head})
        self.assertEqual(self.measurements(document), [{"commit": head, "source": "base"}])

    def test_an_existing_tree_is_not_a_base_commit(self) -> None:
        tree = self.git("rev-parse", "HEAD^{tree}").stdout.strip()
        result, document = self.run_all(tree)
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(document["decision"], "error")
        self.assertIn(
            f"--diff-base {tree!r}: expected an existing commit",
            report_text(document, "error"),
        )

    def test_an_existing_blob_is_not_a_base_commit(self) -> None:
        blob = self.git("rev-parse", "HEAD:pkg/mod.py").stdout.strip()
        result, document = self.run_all(blob)
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(document["decision"], "error")
        self.assertIn(
            f"--diff-base {blob!r}: expected an existing commit",
            report_text(document, "error"),
        )

    def test_a_branch_that_moves_after_resolution_keeps_one_commit(self) -> None:
        self.git("branch", "moving", self.base_commit)
        original = files.Repository.commit

        def verify_then_move(repository: files.Repository, value: str) -> tuple[str | None, str]:
            commit, problem = original(repository, value)
            if value == "moving":
                repository.run(["branch", "-f", "moving", "HEAD"], "move fixture's branch")
            return commit, problem

        with mock.patch.object(files.Repository, "commit", verify_then_move):
            result, document = self.run_all("moving")
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(
            self.measurements(document),
            [{"commit": self.base_commit, "source": "--diff-base"}],
        )


if __name__ == "__main__":
    unittest.main()
