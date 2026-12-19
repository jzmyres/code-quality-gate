"""Exercise affected selection through the gate in a disposable repository."""
from __future__ import annotations

import os
import shlex
import subprocess
import sys
import unittest
from collections.abc import Callable
from pathlib import Path
from types import FrameType
from typing import Unpack
from unittest import mock

import support_gate_delta
from support_gate_delta import CONFIG, EXPECTED_CASES, RUFF_CONFIG, _strings, _text
from support import fixture_mapping
from support import report_array, report_rows, report_text, report_value
from support import (
    RunOptions, SharedRepoCase, UncheckedGitLaunchError, output,
)

from quality_gate import (
    comments, env_surface, files, python_lang, runner, source_chars,
)

__all__ = ()


_CHECKED_GIT_CODE = files.Repository.run.__code__
_TEST_CASE_CODE = unittest.TestCase.run.__code__
_SHARED_REPO_SETUP_CODE = SharedRepoCase.setUpClass.__code__
_GIT_PROGRAM_INDEX = {"subprocess.Popen": 0, "os.posix_spawn": 0, "os.exec": 0, "os.spawn": 1}


def _decode_executable(value: object) -> str:
    if isinstance(value, (str, bytes, os.PathLike)):
        return os.fsdecode(value)
    raise TypeError(f"invalid executable {value!r}")


def _launched_git(event: str, args: tuple[object, ...]) -> bool:
    if event == "os.system":
        arguments = shlex.shlex(_decode_executable(args[0]), posix=True, punctuation_chars=True)
        arguments.commenters = ""
        arguments.whitespace_split = True
        try:
            executable = next(arguments, "")
        except ValueError:
            return False
    elif event in _GIT_PROGRAM_INDEX:
        executable = _decode_executable(args[_GIT_PROGRAM_INDEX[event]])
    else:
        return False
    return Path(executable).name == "git"


def _check_git_launch(event: str, args: tuple[object, ...]) -> None:
    if not _launched_git(event, args):
        return
    source = None
    frame: FrameType | None = sys._getframe(1)
    while frame is not None:
        code = frame.f_code
        if code is _CHECKED_GIT_CODE:
            return
        if code is _TEST_CASE_CODE or code is _SHARED_REPO_SETUP_CODE:
            break
        if source is None and Path(code.co_filename).parent.name == "quality_gate":
            source = f"{code.co_filename}:{frame.f_lineno}"
        frame = frame.f_back
    if source is not None:
        command = args[:3] if event == "os.spawn" else args[:2]
        raise UncheckedGitLaunchError(f"Git launch outside Repository.run from {source}: {command!r}")


sys.addaudithook(_check_git_launch)




class GateDeltaTests(support_gate_delta.GateDeltaCase):
    def test_owner_case_coverage_loss_on_untouched_code(self) -> None:
        self.delta.seed_coverage_loss_on_untouched_code()
        report = self.delta.compare_rejected_candidate("coverage-loss-on-untouched-code")
        self.assertEqual(report["changed_paths"], ["tests/test_cases.py"])
        affected = {
            row["subject"]: row for row in report_rows(self.check_by_id(report, "crap"), "findings")
        }
        self.assertIn("pkg/a.py:branch", affected)
        self.assertTrue(affected["pkg/a.py:branch"]["blocking"])

    def test_owner_case_new_clone_with_untouched_peer(self) -> None:
        self.delta.seed_new_clone_with_untouched_peer()
        report = self.delta.compare_rejected_candidate("new-clone-with-untouched-peer")
        self.assertEqual(report["changed_paths"], ["b.py"])
        rows = self.check_by_id(report, "clones")["findings"]
        self.assertTrue(
            any(
                {row["path"] for row in report_rows(finding, "locations")} == {"a.py", "b.py"}
                for finding in report_rows(rows)
            )
        )

    def test_owner_case_last_caller_deletion(self) -> None:
        self.delta.seed_last_caller_deletion()
        report = self.delta.compare_rejected_candidate("last-caller-deletion")
        self.assertEqual(report["changed_paths"], ["pkg/caller.py"])
        rows = self.check_by_id(report, "shape")["findings"]
        self.assertEqual(
            [
                (report_value(row, "measurement", "rule"), report_value(row, "measurement", "file"))
                for row in report_rows(rows)
            ],
            [("UNCALLED", "pkg/a.py")],
        )

    def test_owner_case_new_cycle_through_untouched_nodes(self) -> None:
        self.delta.seed_new_cycle_through_untouched_nodes()
        component = self.delta.assert_graph_rebind("new-cycle-through-untouched-nodes", "pkg/a.py")
        self.assertCountEqual(component, ["pkg/a.py", "pkg/b.py", "pkg/c.py"])

    def test_owner_case_newly_resolved_import(self) -> None:
        self.delta.seed_newly_resolved_import()
        component = self.delta.assert_graph_rebind("newly-resolved-import", "pkg/new_provider.py")
        self.assertCountEqual(component, ["pkg/b.py", "pkg/new_provider.py"])

    def test_owner_case_runtime_data_reads(self) -> None:
        self.delta.seed_runtime_data_reads()
        report = self.delta.compare_rejected_candidate("runtime-data-reads")
        self.assertEqual(report["changed_paths"], [])
        self.assertEqual(self.check_by_id(report, "lint")["outcome"], "fail")
        suite = self.check_by_id(report, "tests")
        self.assertEqual(suite["outcome"], "fail")
        self.assertIn("--result-report", report_array(suite, "diagnostics", "argv"))
        self.assertTrue(
            any("runtime dependencies" in reason for reason in _strings(report["widening_reasons"]))
        )

    def test_owner_case_policy_change(self) -> None:
        self.delta.seed_policy_change()
        targeted = self.delta.run_gate("--base", self.delta.revision, "--diff-base", self.delta.revision)
        lint = self.check_by_id(targeted[1], "lint")
        self.assertNotEqual(targeted[1]["policy_sha256"], self.delta.policy_sha256)
        self.assertEqual(lint["outcome"], "fail")
        self.assertIn("required text", report_text(lint, "reason"))
        self.delta.compare_rejected_candidate("policy-change", targeted)

    def test_owner_case_tool_change(self) -> None:
        self.fixture_gate()
        self.write_config(RUFF_CONFIG)
        before = self.delta.verify_base()
        diagnostics = self.check_by_id(before, "lint")["diagnostics"]
        self.assertEqual(report_value(diagnostics, "argv"), [str(self.ruff_binary()), "--version"])
        self.assertIn("ruff ", report_text(diagnostics, "output_tail"))
        self.delta.change_tool_lock()
        targeted = self.delta.run_gate("--base", self.delta.revision, "--diff-base", self.delta.revision)
        lint = self.check_by_id(targeted[1], "lint")
        self.assertFalse(lint["satisfied"])
        self.assertIn("ruff missing-fixture-version is not installed", report_text(lint, "reason"))
        self.delta.compare_rejected_candidate("tool-change", targeted)

    def test_owner_case_gate_change(self) -> None:
        self.fixture_gate()
        self.delta.source_policy()
        self.write_config(self.config_path.read_text(encoding="utf-8").replace(
            '[checks.chars]\nadapter = "source_chars"',
            '[checks.chars]\nadapter = "source_chars"\nclasses = ["source"]', 1,
        ))
        self.delta.process_runner = True
        before = self.delta.verify_base()
        self.assertEqual(self.check_by_id(before, "chars")["outcome"], "pass")
        self.delta.change_gate_source()
        targeted = self.delta.run_gate("--base", self.delta.revision, "--diff-base", self.delta.revision)
        self.assertEqual(targeted[1]["changed_paths"], [])
        findings = self.check_by_id(targeted[1], "chars")["findings"]
        self.assertEqual([row["subject"] for row in report_rows(findings)], ["pkg/a.py:U+001B"])
        self.delta.compare_rejected_candidate("gate-change", targeted)

    def test_owner_case_deletion_of_a_rules_last_match(self) -> None:
        self.delta.seed_deletion_of_a_rules_last_match()
        report = self.delta.compare_rejected_candidate("deletion-of-a-rules-last-match")
        inventory = self.check_by_id(report, "inventory")
        self.assertIn("last.txt", report_text(inventory, "reason"))
        self.assertIn("matches no file", report_text(inventory, "reason"))

    def test_owner_case_dependency_sensitive_lint(self) -> None:
        self.delta.seed_dependency_sensitive_lint()
        report = self.delta.compare_rejected_candidate("dependency-sensitive-lint")
        self.assertEqual(report["changed_paths"], ["src/dep.el"])
        lint = self.check_by_id(report, "lint")
        self.assertEqual(lint["outcome"], "fail")
        diagnostics = report_value(lint, "measurement", "diagnostics")
        self.assertEqual([(row["path"], row["rule"]) for row in report_rows(diagnostics)],
                          [("src/lint-sample.el", "byte-compile")])
        self.assertIn("fixture-variable", report_text(report_rows(diagnostics)[0], "message"))
        self.assertTrue(
            any(reason.startswith("lint:") for reason in _strings(report["widening_reasons"])),
        )

    def assert_widened(self, fragment: str, *args: str) -> dict[str, object]:
        with mock.patch.object(source_chars, "_scan_file", wraps=source_chars._scan_file) as scan:
            result, document = self.delta.run_gate(*args)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(document["scope"], "targeted")
        self.assertIn(fragment, " ".join(_strings(document["widening_reasons"])))
        self.assertIn("pkg/a.py", [call.args[1] for call in scan.call_args_list])
        return document

    def test_partial_history_measures_head_instead_of_the_judged_base(self) -> None:
        self.write_config(self.delta.config_for_gate() + """
[history]
commits = 5
reasons.commits = "include the commits in the fixture history"
""")
        self.commit_all("base")
        base = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("pkg/a.py", "value = 2\n")
        self.commit_all("candidate")

        result, document = self.delta.run_gate("--only", "chars", "--diff-base", base)

        self.assertEqual(result.returncode, 0, output(result))
        measurement = fixture_mapping(document["history"], "history")
        self.assertEqual(measurement["range"], {"newest": document["revision"], "oldest": base, "commits": 2})
        self.assertEqual(
            fixture_mapping(measurement["files"], "history files")["pkg/a.py"],
            {"revisions": 2, "added": 2, "deleted": 1},
        )
        self.assertEqual(measurement["functions"], [])

    def test_empty_diff_measures_current_sources_on_every_run(self) -> None:
        self.delta.source_policy()
        self.delta.verify_base()
        for _ in range(2):
            report = self.assert_widened("runtime dependencies")
            self.assertEqual(report["changed_paths"], [])

    def test_changed_scope_reads_only_the_judged_selection(self) -> None:
        self.delta.verify_base()
        self.add_file("pkg/b.py", "import pkg.a\nvalue = 3\n")
        with mock.patch.object(source_chars, "_scan_file", wraps=source_chars._scan_file) as scan:
            targeted = self.delta.run_gate("--base", self.delta.revision, "--diff-base", self.delta.revision)
        result, _ = targeted
        self.assertEqual(result.returncode, 0, output(result))
        self.delta.candidate_reports("judged-source-selection", targeted)
        self.assertEqual([call.args[1] for call in scan.call_args_list], ["pkg/b.py"])

    def test_live_change_hidden_by_index_flags_still_reaches_the_check(self) -> None:
        self.delta.verify_base()
        for flag in ("assume-unchanged", "skip-worktree"):
            with self.subTest(flag=flag):
                self.git("update-index", f"--{flag}", "pkg/b.py")
                self.add_file("pkg/b.py", "import pkg.a\n# " + chr(27) + "\n")
                self.assertEqual(self.git("diff", "--name-only", self.delta.revision).stdout, "")
                report = self.delta.compare_rejected_candidate(f"{flag}-masks-worktree-edit")
                self.assertEqual(report["changed_paths"], ["pkg/b.py"])
                findings = self.check_by_id(report, "chars")["findings"]
                self.assertEqual([row["subject"] for row in report_rows(findings)], ["pkg/b.py:U+001B"])
                self.add_file("pkg/b.py", "import pkg.a\n")
                self.assertEqual(files.Repository(self.repo).live_diff_paths(
                    self.delta.revision, "fixture change selection", include_deleted=False,
                ), [])
                self.git("update-index", f"--no-{flag}", "pkg/b.py")

    def test_git_inspection_failures_keep_the_original_diagnostic(self) -> None:
        self.commit_all()
        launch = files.run
        cases = (
            (("rev-parse", "main^{commit}"), ()),
            (("rev-parse", "HEAD^{commit}"), ("--full", "--diff-base", "HEAD")),
            (("merge-base",), ()),
            (("ls-files", "-v", "-z"), ()),
        )
        for args, options in cases:
            with self.subTest(args=args, options=options):
                diagnostic = "fatal: injected failure for " + " ".join(args)

                def fail_probe(
                    argv: list[str], args: tuple[str, ...] = args, diagnostic: str = diagnostic,
                    **kwargs: Unpack[RunOptions],
                ) -> runner.RunResult:
                    if all(arg in argv for arg in args):
                        return runner.RunResult(tuple(argv), "completed", 128, stderr=diagnostic.encode())
                    return launch(argv, **kwargs)

                with mock.patch.object(files, "run", side_effect=fail_probe):
                    result, report = self.delta.run_gate(*options)
                self.assertNotEqual(result.returncode, 0, output(result))
                self.assertEqual(report["scope"], "full" if options else "targeted")
                self.assertEqual(report["decision"], "error")
                self.assertIn(diagnostic, _text(report["error"]))
                self.assertIn(diagnostic, result.stderr)







    def assert_git_launch_refused(self, launch: Callable[[], None]) -> None:
        launch.__code__ = launch.__code__.replace(co_filename=files.__file__)
        with self.assertRaisesRegex(AssertionError, r"Git launch outside Repository.run.*files.py.*git"):
            launch()

    def test_git_audit_hook_rejects_split_argv_subprocess(self) -> None:
        def bypass(_repo: Path) -> None:
            subprocess.run("git status".split(), cwd=self.repo, capture_output=True, check=True)

        bypass.__code__ = bypass.__code__.replace(co_filename=files.__file__)
        with (
            mock.patch.object(files.Repository, "resolve", side_effect=bypass),
            self.assertRaisesRegex(AssertionError, r"Git launch outside Repository.run.*files.py.*status"),
        ):
            self.run_qg("check")

    def test_git_audit_hook_rejects_posix_spawn(self) -> None:
        def bypass() -> None:
            pid = os.posix_spawnp("git", ["git", "--version"], os.environ)
            os.waitpid(pid, 0)

        self.assert_git_launch_refused(bypass)

    def test_git_audit_hook_rejects_exec(self) -> None:
        def bypass() -> None:
            sys.audit("os.exec", b"/usr/bin/git", [b"git", b"--version"], None)

        self.assert_git_launch_refused(bypass)

    def test_git_audit_hook_rejects_spawn(self) -> None:
        argv = ["/usr/bin/git", "--version"]

        def bypass() -> int:
            return os.spawnv(os.P_WAIT, argv[0], argv)

        def emit_spawn() -> None:
            sys.audit("os.spawn", os.P_WAIT, argv[0], argv, None)

        bypass.__code__ = bypass.__code__.replace(co_filename=files.__file__)
        with self.subTest(event="os.exec"):
            self.assertEqual(bypass(), 127)
        with self.subTest(event="os.spawn"):
            self.assert_git_launch_refused(emit_spawn)

    def test_git_audit_hook_rejects_system(self) -> None:
        def bypass() -> None:
            os.system("git --version")

        self.assert_git_launch_refused(bypass)

    def test_git_audit_hook_allows_checked_launches_fixtures_and_display_names(self) -> None:
        def label() -> str:
            display_name = "git"
            return display_name

        label.__code__ = label.__code__.replace(co_filename=files.__file__)
        self.assertEqual(label(), "git")
        self.assertIsInstance(self.git("status").stdout, str)
        self.assertEqual(files.Repository(self.repo).run(["status"], "audit test status").returncode, 0)

    def test_unavailable_default_reference_preserves_targeted_scope(self) -> None:
        self.delta.source_policy()
        self.commit_all()
        self.git("branch", "-m", "work")
        document = self.assert_widened("scope base unavailable")
        self.assertIsNone(document["resolved_base"])
        self.assertIsNone(document["changed_paths"])
        result, error = self.delta.run_gate("--base", "main")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(error["scope"], "targeted")
        self.assertIn("no such revision", _text(error["error"]))

    def test_valid_ref_with_no_merge_base_widens(self) -> None:
        self.delta.source_policy()
        self.commit_all()
        tree = self.git("rev-parse", "HEAD^{tree}").stdout.strip()
        unrelated = self.git("commit-tree", tree, "-m", "unrelated").stdout.strip()
        document = self.assert_widened("scope merge base unavailable", "--base", unrelated)
        self.assertEqual(document["base"], unrelated)
        self.assertIsNone(document["resolved_base"])

    def test_empty_targeted_diff_reports_zero_file_command_as_not_applicable(self) -> None:
        lint = '[checks.lint]\nadapter = "command"\nclasses = ["unused"]'
        policy = CONFIG.replace('[checks.lint]\nadapter = "command"', lint, 1) + (
            '\n[classes.unused]\ncode = true\ndescription = "Unused fixture class"\n'
        )
        self.write_config(policy)
        self.commit_all()
        result, document = self.delta.run_gate("--base", "HEAD")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(document["scope"], "targeted")
        self.assertEqual(document["changed_paths"], [])
        check = self.check_by_id(document, "lint")
        self.assertEqual(check["outcome"], "not_applicable")
        self.assertEqual(check["measurement"], {"files": 0})

    def test_inventory_recounts_after_rename_and_unstaged_revert(self) -> None:
        self.delta.source_policy()
        self.delta.verify_base()
        self.git("mv", "pkg/b.py", "pkg/moved.py")
        self.add_file("pkg/a.py", "value = 2\n")
        self.git("add", "pkg/a.py")
        self.add_file("pkg/a.py", "value = 1\n")

        (result, report), _ = self.delta.candidate_reports("rename-and-staged-revert")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertCountEqual(_strings(report["changed_paths"]), ["pkg/a.py", "pkg/b.py", "pkg/moved.py"])


    def test_comments_environment_reads_and_vocabulary_measure_the_current_corpus(self) -> None:
        checks_to_add = ("comments", "env_surface", "variants")
        adapters = {"comments": "comments", "env_surface": "env_surface", "variants": "variant_dispatch"}
        blocks = [
            f'\n[checks.{name}]\nadapter = "{adapters[name]}"\n'
            'classes = ["source"]\n'
            for name in checks_to_add
        ]
        self.write_config(CONFIG + "".join(blocks))
        peer = ("def choose(kind):\n    if kind == 'alpha':\n        return 1\n"
                "    if kind == 'beta':\n        return 2\n    return 0\n")
        self.add_file("pkg/b.py", peer)
        self.delta.verify_base()
        self.add_file("pkg/new.py", "import os\nos.getenv('FIXTURE_KEY')  # forbidden fixture note\n"
                      + peer.replace("choose", "select"))
        with (
            mock.patch.object(comments, "_python_findings", wraps=comments._python_findings) as comment_read,
            mock.patch.object(
                env_surface, "_python_findings", wraps=env_surface._python_findings,
            ) as env_read,
            mock.patch.object(
                python_lang, "_read_source", wraps=python_lang._read_source,
            ) as owners,
        ):
            targeted = self.delta.run_gate("--base", self.delta.revision, "--diff-base", self.delta.revision)
        for reader in (comment_read, env_read, owners):
            self.assertCountEqual([call.args[1] for call in reader.call_args_list],
                                  ["pkg/__init__.py", "pkg/a.py", "pkg/b.py", "pkg/new.py"])
        report = self.delta.compare_rejected_candidate("file-facts-and-corpus", targeted)
        self.assertEqual(self.check_by_id(report, "comments")["outcome"], "fail")
        self.assertEqual(self.check_by_id(report, "env_surface")["outcome"], "fail")
        finding, = report_rows(self.check_by_id(report, "variants"), "findings")
        self.assertCountEqual([row["path"] for row in report_rows(finding, "measurement", "owners")],
                              ["pkg/b.py", "pkg/new.py"])


def _inert_delta() -> mock.Mock:
    """A gate delta fixture that changes nothing and whose targeted and full reports agree on no evidence."""
    report: dict[str, object] = {
        "policy_sha256": "candidate", "changed_paths": mock.ANY, "widening_reasons": [],
        "checks": [
            {"id": name, "outcome": "pass", "satisfied": True, "reason": "", "findings": [],
             "diagnostics": {"argv": mock.ANY, "output_tail": "ruff "}}
            for name in ("inventory", "lint", "chars", "tests", "crap", "shape", "clones")
        ],
    }
    delta = mock.Mock(spec=support_gate_delta.GateDeltaFixture, revision="base", policy_sha256="base")
    delta.run_gate.return_value = (subprocess.CompletedProcess([], 1, "", ""), report)
    delta.verify_base.return_value = report
    delta.compare_rejected_candidate.return_value = report
    delta.assert_graph_rebind.return_value = []
    return delta


class OwnerCaseEvidenceTests(unittest.TestCase):
    def test_every_owner_case_fails_without_its_scenario(self) -> None:
        prefix = "test_owner_case_"
        failures: dict[str, int] = {}
        with mock.patch.object(support_gate_delta, "GateDeltaFixture", return_value=_inert_delta()):
            for method in unittest.TestLoader().getTestCaseNames(GateDeltaTests):
                if method.startswith(prefix):
                    result = unittest.TestResult()
                    unittest.TestSuite([GateDeltaTests(method)]).run(result)
                    self.assertEqual(result.errors, [], method)
                    failures[method.removeprefix(prefix).replace("_", "-")] = len(result.failures)
        self.assertEqual(failures, dict.fromkeys(EXPECTED_CASES, 1))
