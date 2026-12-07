"""One gate run resolves --diff-base once and shares that commit."""
from __future__ import annotations

import os
import subprocess
import unittest
from pathlib import Path
from unittest import mock

from support import report_rows, report_value
from support import (
    BASE_CONFIG,
    FixtureCase,
    _add_check_to_class,
    baseline_text,
    output,
    report_text,
)

from quality_gate import checks, files
from quality_gate.gate_result import CheckResult
from quality_gate.policy import CheckDef

__all__ = ()


SOURCE_BASELINE = "quality-gate-source-chars.toml"

SOURCE_CHECK = (
    "\n[checks.source-chars]\n"
    'adapter = "source_chars"\n'
    "tier = 1\n"
    'enforcement = "enforced"\n'
    'scope = "changed"\n'
    'base = "HEAD"\n'
    f'baseline = "{SOURCE_BASELINE}"\n'
)

SHAPE_CHECKS = (
    "\n[checks.tests]\n"
    'adapter = "tests"\n'
    "tier = 1\n"
    'enforcement = "enforced"\n'
    "[checks.tests.python]\n"
    'run = ["{python}", "-m", "unittest", "discover", "-s", "tests"]\n'
    'tests_pattern = "^Ran (\\\\d+) tests? in"\n'
    "\n[checks.crap]\n"
    'adapter = "crap"\npython = {}\n'
    "tier = 1\n"
    'enforcement = "enforced"\n'
    'requires = "tests"\n'
    "threshold = 6\n"
    'reasons.threshold = "exercise CRAP at the standard threshold"\n'
    "\n[checks.shape]\n"
    'adapter = "shape"\n'
    "tier = 1\n"
    'enforcement = "enforced"\n'
    'scope = "changed"\n'
    'base = "HEAD"\n'
    'crap_check = "crap"\n'
)

BASE_FILES = {
    "pkg/mod.py": "def gone_helper():\n    return 1\n",
    "tests/test_mod.py": "def test_it():\n    gone_helper()\n",
}


def combined_config() -> str:
    text = BASE_CONFIG
    for identifier in ("source-chars", "shape"):
        text = _add_check_to_class(text, "python", identifier)
    return text + SOURCE_CHECK + SHAPE_CHECKS


class ImplicitCleanHeadTests(FixtureCase):
    def test_only_a_policy_base_at_clean_head_qualifies(self) -> None:
        self.commit_all("base")
        previous = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("a.py", "VALUE = 1\n")
        self.commit_all("change")
        head = self.git("rev-parse", "HEAD").stdout.strip()

        with mock.patch.dict(os.environ, {"QG_DIFF_BASE": head}):
            self.assertIsNone(files.resolve_diff_base(self.repo).base)
        self.assertTrue(files.DiffBase(head, "base").is_implicit_clean_head(self.repo))
        for commit, source in ((previous, "base"), (head, "--diff-base")):
            with self.subTest(commit=commit, source=source):
                base = files.DiffBase(commit, source)
                self.assertFalse(base.is_implicit_clean_head(self.repo))

    def test_a_policy_base_at_head_detects_untracked_and_hidden_changes(self) -> None:
        self.commit_all("base")
        head = self.git("rev-parse", "HEAD").stdout.strip()
        base = files.DiffBase(head, "base")
        untracked = self.add_file("notes.md", "# Untracked\n")
        self.assertFalse(base.is_implicit_clean_head(self.repo))
        untracked.unlink()

        self.git("update-index", "--assume-unchanged", "a.py")
        self.assertTrue(base.is_implicit_clean_head(self.repo))
        self.add_file("a.py", "VALUE = 1\n")
        self.assertEqual(self.git("status", "--porcelain").stdout, "")
        self.assertFalse(base.is_implicit_clean_head(self.repo))


class OneResolutionTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        self.write_config(combined_config())
        self.add_file(
            SOURCE_BASELINE,
            baseline_text(
                [], check="source-chars", metric_version="source-chars/1"
            ),
        )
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
        for identifier in ("source-chars", "shape"):
            base: object = report_value(self.check_by_id(document, identifier), "measurement", "base")
            assert isinstance(base, dict) and all(isinstance(value, str) for value in base.values())
            measurements.append(base)
        return measurements

    def test_a_run_with_both_diffing_adapters_resolves_the_variable_once(self) -> None:
        original = files._verified_commit
        with mock.patch.object(
            files, "_verified_commit", wraps=original
        ) as checked:
            result, document = self.run_all(self.base_commit)
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(checked.call_count, 1)
        self.assertEqual(
            {item["commit"] for item in self.measurements(document)},
            {self.base_commit},
        )

    def test_full_diff_base_wins_and_evaluates_tiers(self) -> None:
        result, document = self.run_json(
            "--full", "--diff-base", self.base_commit,
            env=self.default_tool_env(),
        )
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["scope"], "full")
        self.assertIsNone(document["resolved_base"])
        expected = {"commit": self.base_commit, "source": "--diff-base"}
        self.assertEqual(document["diff_base"], expected)
        self.assertEqual(self.measurements(document), [expected, expected])
        self.assertTrue(document["obligations"])
        self.assertTrue(all(row["status"] != "not_evaluated" for row in report_rows(document, "obligations")))

    def test_partial_keeps_a_separate_targeted_reference(self) -> None:
        result, document = self.run_json(
            "--only", "source-chars", "--base", "HEAD", "--diff-base", self.base_commit,
        )
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["scope"], "partial")
        self.assertEqual(document["resolved_base"], self.git("rev-parse", "HEAD").stdout.strip())
        self.assertEqual(report_value(document, "diff_base", "commit"), self.base_commit)
        self.assertTrue(all(row["status"] == "not_evaluated" for row in report_rows(document, "obligations")))
        for options in (("--only", "shape"), ("--base", "HEAD")):
            with self.subTest(options=options):
                result, document = self.run_json("--full", *options)
                self.assertEqual(result.returncode, 2, output(result))
                self.assertEqual(document["scope"], "full")
                self.assertIn("cannot be combined", report_text(document, "error"))

    def test_policy_diff_base_is_pinned_before_dispatch(self) -> None:
        self.git("branch", "judged", self.base_commit)
        self.write_config(combined_config().replace('base = "HEAD"', 'base = "judged"'))
        dispatch = checks._run_selected_check

        def move_reference(
            check: CheckDef, directory: Path, prior: dict[str, CheckResult], *,
            workspace: checks.CheckInventory, dependencies: checks._DispatchDependencies,
        ) -> CheckResult:
            if check.id == "source-chars":
                files.run_git(
                    workspace.root, ["branch", "-f", "judged", "HEAD"], "move fixture's judged branch"
                )
            return dispatch(check, directory, prior, workspace=workspace, dependencies=dependencies)

        with mock.patch.object(checks, "_run_selected_check", side_effect=move_reference):
            result, document = self.run_all()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["policy_diff_bases"], {"judged": self.base_commit})
        self.assertEqual(self.measurements(document), [
            {"commit": self.base_commit, "source": "base"},
            {"commit": self.base_commit, "source": "base"},
        ])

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
        original = files._verified_commit

        def verify_then_move(root: Path, value: str) -> tuple[str | None, str]:
            commit, problem = original(root, value)
            if value == "moving":
                files.run_git(root, ["branch", "-f", "moving", "HEAD"], "move fixture's branch")
            return commit, problem

        with mock.patch.object(
            files, "_verified_commit", side_effect=verify_then_move
        ):
            result, document = self.run_all("moving")
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(
            self.measurements(document),
            [{"commit": self.base_commit, "source": "--diff-base"}] * 2,
        )


if __name__ == "__main__":
    unittest.main()
