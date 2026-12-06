"""Exercise affected selection through the gate in a disposable repository."""
from __future__ import annotations

import os
import shlex
import subprocess
import sys
import tomllib
import unittest
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from types import FrameType
from typing import Unpack
from unittest import mock

import support_gate_delta
from support_gate_delta import CHARACTERS, CONFIG, EXPECTED_CASES, _CheckRun, _strings, _text
from support import fixture_mapping
from support import report_rows, report_value
from support import (
    BASE_CONFIG, FixtureCase,
    RunOptions, SharedRepoCase, UncheckedGitLaunchError, baseline_text, fixture_check, output,
)

from quality_gate import (
    checks, comments, env_surface, files, python_lang, runner, source_chars,
)
from quality_gate import gate_result, ratchet, tools
from quality_gate.policy import CheckDef, Config

__all__ = ()


_CHECKED_GIT_CODE = files.run_git.__code__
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
        raise UncheckedGitLaunchError(f"Git launch outside run_git from {source}: {command!r}")


sys.addaudithook(_check_git_launch)


class RecordLayerTests(FixtureCase):
    def record_fixture(self, *, chars_baseline: bool = True) -> None:
        policy = BASE_CONFIG.replace('checks = ["smoke"]', 'checks = ["smoke", "detail", "chars", "shape"]')
        for name, layer, enforcement in (
            ("detail", "detail", "enforced"),
            ("shape", "shape", "advisory"),
        ):
            policy += f"""
[checks.{name}]
adapter = "command"
tier = 1
enforcement = "{enforcement}"
layer = "{layer}"
baseline = "{name}.toml"
run = ["python3", "-c", "raise SystemExit(1)"]
"""
        chars = CHARACTERS if chars_baseline else CHARACTERS.split("baseline =")[0]
        self.write_config(policy + chars)
        self.paths = {}
        for name in ("detail", "shape"):
            self.paths[name] = self.add_file(
                f"{name}.toml", baseline_text([], check=name, metric_version="command-exit/1"),
            )
        if chars_baseline:
            entry = {"subject": "a.py:U+001B", "bound": 4, "reason": "older reason", "expires": "2099-01-01"}
            self.paths["chars"] = self.add_file(
                "character-baseline.toml",
                baseline_text([entry], check="chars", metric_version="source-chars/1"),
            )
        self.add_file("a.py", "# \x1b\x07\x07\n")
        self.commit_all()

    def record_detail(self, reason: str = "seed detail debt") -> _CheckRun:
        return self.run_json("--full", "--record", "detail", "--reason", reason)

    def test_recordable_check_requires_a_verdict_and_a_baseline_for_findings(self) -> None:
        without_baseline = fixture_check("detail")
        check = replace(without_baseline, baseline=self.repo / "detail.toml")
        failure = gate_result.check_result(check, None, "fail")
        self.assertIs(checks._recordable_check(check, failure), check)

        incomplete = gate_result.check_result(check, None, "error", execution="error")
        with self.assertRaisesRegex(checks.GateError, r"^detail: incomplete measurement \(error\)$"):
            checks._recordable_check(check, incomplete)

        passed = gate_result.check_result(without_baseline, None, "pass")
        for missing in (None, without_baseline):
            with self.subTest(has_check=missing is not None):
                self.assertIsNone(checks._recordable_check(missing, passed))
                with self.assertRaisesRegex(
                    checks.GateError, "^detail: has findings but no baseline key in the policy$",
                ):
                    checks._recordable_check(missing, failure)

    def test_record_refuses_an_absolute_module_contract_finding(self) -> None:
        check = fixture_check("module-graph")
        result = gate_result.check_result(check, None, "fail", findings=[{"rule": "module-interface"}])
        with self.assertRaisesRegex(checks.GateError, "module-interface.*cannot be recorded"):
            checks._require_recordable_result(result)

    def test_record_writes_only_detail_and_full_check_passes(self) -> None:
        self.record_fixture()
        policy = self.config_path.read_bytes()
        shape = self.paths["shape"].read_bytes()
        original = tomllib.loads(self.paths["chars"].read_text())["entry"]

        result, report = self.record_detail()

        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(report["scope"], "record")
        self.assertEqual(
            list(fixture_mapping(fixture_mapping(report["record"], "record")["entries"], "entries").items()),
            [("detail", 1), ("chars", 1)],
        )
        self.assertIn("detail: recorded 1 entry", result.stderr)
        self.assertIn("chars: recorded 1 entry", result.stderr)
        self.assertEqual(self.check_by_id(report, "shape")["outcome"], "fail")
        self.assertEqual(self.config_path.read_bytes(), policy)
        self.assertEqual(self.paths["shape"].read_bytes(), shape)
        expected = {"subject": "a.py:U+0007", "bound": 2, "reason": "seed detail debt"}
        self.assertEqual(tomllib.loads(self.paths["chars"].read_text())["entry"], [*original, expected])

        result, report = self.run_json("--full")

        self.assertEqual(result.returncode, 0, output(result))
        for name in ("detail", "chars"):
            self.assertTrue(self.check_by_id(report, name)["satisfied"])
        recorded = self.paths["chars"].read_bytes()
        result, report = self.record_detail()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(fixture_mapping(report["record"], "record")["entries"], {})
        self.assertEqual(self.paths["chars"].read_bytes(), recorded)

    def test_record_reason_with_delete_character_round_trips(self) -> None:
        self.record_fixture()
        reason = "seed debt for \u007f in source"

        result, _ = self.record_detail(reason)

        self.assertEqual(result.returncode, 0, output(result))
        for name in ("detail", "chars"):
            entries = tomllib.loads(self.paths[name].read_text(encoding="utf-8"))["entry"]
            self.assertEqual(entries[-1]["reason"], reason)

    def assert_record_refused(
        self, diagnostic: str, *, expected_edits: dict[str, bytes] | None = None,
    ) -> None:
        before = {name: path.read_bytes() for name, path in self.paths.items()}
        policy = self.config_path.read_bytes()
        paths = set(self.repo.iterdir())

        result, report = self.record_detail()

        self.assertEqual(result.returncode, 1, output(result))
        reason = _text(fixture_mapping(report["record"], "record")["reason"])
        self.assertRegex(reason, r"^(chars|.*/character-baseline\.toml): ")
        self.assertIn(diagnostic, result.stderr)
        self.assertIn(reason, result.stderr)
        self.assertEqual(fixture_mapping(report["record"], "record")["entries"], {})
        self.assertEqual(
            {name: path.read_bytes() for name, path in self.paths.items()},
            before | (expected_edits or {}),
        )
        self.assertEqual(self.config_path.read_bytes(), policy)
        self.assertEqual(set(self.repo.iterdir()), paths)

    def test_record_refuses_a_check_without_baseline_key(self) -> None:
        self.record_fixture(chars_baseline=False)
        self.assert_record_refused("no baseline")
        self.assertFalse((self.repo / "character-baseline.toml").exists())

    def test_record_skips_a_clean_check_without_baseline_key(self) -> None:
        self.record_fixture(chars_baseline=False)
        self.add_file("a.py", "# ordinary text\n")

        result, report = self.record_detail()

        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(self.check_by_id(report, "chars")["outcome"], "pass")
        self.assertEqual(report_value(report, "record", "entries"), {"detail": 1})
        self.assertFalse((self.repo / "character-baseline.toml").exists())

    def test_record_refuses_an_unmeasured_subject(self) -> None:
        self.record_fixture()
        finding = source_chars._not_scanned_finding("a.py")
        with mock.patch.object(source_chars, "_scan_file", return_value=[finding]):
            self.assert_record_refused("unmeasured")

    def test_record_refuses_a_finding_missing_a_field(self) -> None:
        self.record_fixture()
        missing_bound = ratchet.Finding("a.py:U+0007", 1, "a.py:1")
        object.__setattr__(missing_bound, "value", None)
        for field, finding in (("subject", ratchet.Finding("", 1, "a.py:1")), ("bound", missing_bound)):
            with self.subTest(field=field), mock.patch.object(
                source_chars, "_scan_file", return_value=[finding],
            ):
                self.assert_record_refused(field)

    def test_record_refuses_a_completed_check_without_ratchet_measurement(self) -> None:
        self.record_fixture()
        run_check = checks._run_check

        def omit_ratchet(
            check: CheckDef, *, workspace: checks._CheckWorkspace,
            execution: checks._CheckExecution, destination: checks._CheckDestination,
        ) -> gate_result.CheckResult:
            result = run_check(check, workspace=workspace, execution=execution, destination=destination)
            if result.id == "chars":
                result.ratchet = None
            return result

        with mock.patch.object(checks, "_run_check", side_effect=omit_ratchet):
            self.assert_record_refused("missing ratchet measurement")

    def test_record_refuses_an_incomplete_measurement(self) -> None:
        self.record_fixture()
        with mock.patch.object(source_chars, "_scan_file", side_effect=ratchet.GateError("scan failed")):
            self.assert_record_refused("incomplete measurement (error)")

    def test_record_refuses_a_baseline_changed_after_measurement(self) -> None:
        self.record_fixture()
        destination = self.paths["chars"]
        updated = destination.read_bytes().replace(b"older reason", b"concurrent edit")
        write_recorded = checks._write_recorded

        def edit_then_stage(config: Config, results: list[gate_result.CheckResult],
                            candidates: gate_result.Baselines) -> None:
            destination.write_bytes(updated)
            write_recorded(config, results, candidates)

        with mock.patch.object(checks, "_write_recorded", side_effect=edit_then_stage):
            self.assert_record_refused(
                "baseline changed after measurement", expected_edits={"chars": updated},
            )

    def assert_record_refuses_publication_after_edit(self, *, replace_file: bool) -> None:
        self.record_fixture()
        destination = self.paths["chars"]
        publish_recorded = checks._publish_recorded
        original = destination.read_bytes()
        updated = original if replace_file else original + b"\n# concurrent edit\n"

        def edit_then_publish(plan: list[tuple[Path, Path, Path, bytes]]) -> None:
            if replace_file:
                replacement = self.base / "external.toml"
                replacement.write_bytes(updated)
                replacement.replace(destination)
            else:
                destination.write_bytes(updated)
            publish_recorded(plan)

        with mock.patch.object(checks, "_publish_recorded", side_effect=edit_then_publish):
            self.assert_record_refused(
                "baseline changed before publication", expected_edits={"chars": updated},
            )

    def test_record_refuses_a_baseline_edited_before_publication(self) -> None:
        self.assert_record_refuses_publication_after_edit(replace_file=False)

    def test_record_refuses_a_baseline_replaced_before_publication(self) -> None:
        self.assert_record_refuses_publication_after_edit(replace_file=True)

    def test_record_rolls_back_if_a_baseline_replacement_fails(self) -> None:
        self.record_fixture()
        original_replace = os.replace

        def fail_second_replacement(source: Path, destination: Path) -> None:
            if Path(source).name == "recorded" and destination == self.paths["chars"]:
                raise OSError("chars: fixture publication failure")
            return original_replace(source, destination)

        with mock.patch.object(os, "replace", side_effect=fail_second_replacement):
            self.assert_record_refused("fixture publication failure")


class GateDeltaTests(SharedRepoCase):
    def setUp(self) -> None:
        self.delta = support_gate_delta.GateDeltaFixture(self)
        self.delta.tools_dir = tools.tool_cache_dir().resolve()
        super().setUp()
        self.use_tool_cache(self.delta.tools_dir)

    def _seed_repo(self) -> None:
        super()._seed_repo()
        support_gate_delta.GateDeltaFixture(self).seed_candidate()

    def test_owner_case_coverage_loss_on_untouched_code(self) -> None:
        self.delta.owner_case_coverage_loss_on_untouched_code()

    def test_owner_case_new_clone_with_untouched_peer(self) -> None:
        self.delta.owner_case_new_clone_with_untouched_peer()

    def test_owner_case_last_caller_deletion(self) -> None:
        self.delta.owner_case_last_caller_deletion()

    def test_owner_case_new_cycle_through_untouched_nodes(self) -> None:
        self.delta.owner_case_new_cycle_through_untouched_nodes()

    def test_owner_case_newly_resolved_import(self) -> None:
        self.delta.owner_case_newly_resolved_import()

    def test_owner_case_runtime_data_reads(self) -> None:
        self.delta.owner_case_runtime_data_reads()

    def test_owner_case_ratchet_expiry(self) -> None:
        self.delta.owner_case_ratchet_expiry()

    def test_owner_case_policy_change(self) -> None:
        self.delta.owner_case_policy_change()

    def test_owner_case_tool_change(self) -> None:
        self.delta.owner_case_tool_change()

    def test_owner_case_gate_change(self) -> None:
        self.delta.owner_case_gate_change()

    def test_owner_case_deletion_of_a_rules_last_match(self) -> None:
        self.delta.owner_case_deletion_of_a_rules_last_match()

    def test_owner_case_dependency_sensitive_lint(self) -> None:
        self.delta.owner_case_dependency_sensitive_lint()

    def test_owner_cases_complete(self) -> None:
        prefix = "test_owner_case_"
        cases = {
            method.removeprefix(prefix).replace("_", "-")
            for method in unittest.TestLoader().getTestCaseNames(type(self))
            if method.startswith(prefix)
        }
        missing = sorted(EXPECTED_CASES - cases)
        extra = sorted(cases - EXPECTED_CASES)
        self.assertFalse(missing or extra, "\n".join([
            *(f"missing owner case {name}" for name in missing),
            *(f"unmapped fixture {name}" for name in extra),
        ]))

    def test_named_scope_result_trust_and_workflow_contracts(self) -> None:
        names = (
            "test_diff_base.OneResolutionTests.test_full_diff_base_wins_and_evaluates_tiers",
            "test_diff_base.OneResolutionTests.test_partial_keeps_a_separate_targeted_reference",
            "test_diff_base.OneResolutionTests.test_policy_diff_base_is_pinned_before_dispatch",
            "test_result.GateLedgerTests.test_empty_targeted_diff_keeps_runtime_and_records_real_execution",
            "test_result.GateLedgerTests.test_shared_override_is_taken_from_the_scheduler",
            "test_result.GateLedgerTests.test_trusted_targeted_uses_merge_base_and_records_final_trust_decision",
            "test_workflow.FullVerificationEntryTests.test_tracked_full_verification_entries_capture_explicit_full",
            "test_workflow.FullVerificationEntryTests.test_tracked_discovery_preserves_git_diagnostics",
            "test_test_efficiency.TestEvidenceTests.test_partial_base_preserves_the_configured_workers",
            "test_adapters.GitPayloadCommandTests.test_only_expected_git_payload_statuses_are_returned",
            "test_result.GateLedgerTests.test_git_inspections_preserve_index_bytes_after_a_tracked_mtime_change",
            "test_result.GateLedgerTests.test_identity_git_failures_reach_result_and_ledger",
            "test_trust.IdentityTrustTests.test_effective_baseline_digest_uses_canonical_utf8",
            "test_gate_result.CheckedGitTests.test_keeps_git_stderr_on_signal_budget_and_cleanup_failure",
            "test_test_shards.ShardsTests.test_runner_rejects_the_removed_affected_protocol",
            "test_worklist.WorklistGitFailureTests.test_signalled_git_churn_preserves_stderr",
        )
        suite = unittest.TestLoader().loadTestsFromNames(names)
        self.assertEqual(suite.countTestCases(), 16)
        failed_test = vars(unittest.loader).get("_FailedTest")
        assert isinstance(failed_test, type)
        problems: list[str] = []
        for group in suite:
            assert isinstance(group, unittest.TestSuite)
            problems.extend(str(test) for test in group if isinstance(test, failed_test))
        self.assertFalse(problems, "\n".join(problems))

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
                self.assertEqual(files.live_diff_paths(
                    self.repo, self.delta.revision, "fixture change selection", include_deleted=False,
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

    def test_prune_write_cannot_be_reported_as_full_verification(self) -> None:
        prefix, rest = CONFIG.split("[checks.chars]", 1)
        watch_baseline = (
            'run = ["python3", "-c", "from pathlib import Path; '
            "assert 'pkg/b.py' in Path('character-baseline.toml').read_text()"
            '", "{files}"]'
        )
        prefix = prefix[:prefix.index("run = [")] + watch_baseline + "\n"
        self.write_config(prefix + CHARACTERS + "[checks.tests]" + rest.split("[checks.tests]", 1)[1])
        entry = {"subject": "pkg/b.py:U+001B", "bound": 1, "reason": "fixture"}
        baseline = baseline_text([entry], check="chars", metric_version="source-chars/1")
        self.add_file("character-baseline.toml", baseline)
        self.commit_all()
        for args in ((), ("--full",)):
            with self.subTest(args=args):
                self.add_file("character-baseline.toml", baseline)
                full, verification = self.delta.run_gate("--full")
                self.assertEqual(full.returncode, 0, output(full))
                self.assertEqual(verification["decision"], "accepted")
                result, report = self.delta.run_gate(*args, "--prune", "chars")
                self.assertEqual(result.returncode, 0, output(result))
                self.assertTrue(fixture_mapping(report["prune"], "prune")["performed"])
                self.assertEqual(report["decision"], "accepted")
                self.assertEqual(report["obligations"], verification["obligations"])
                rejected, explicit = self.delta.run_gate("--full")
                self.assertEqual(rejected.returncode, 1, output(rejected))
                self.assertEqual(explicit["decision"], "rejected")
                self.assertEqual(report["scope"], "prune")

    def prune_fixture(self) -> Path:
        prefix = CONFIG.split("[checks.chars]", 1)[0]
        tests = CONFIG.split("[checks.tests]", 1)[1]
        self.write_config(prefix + CHARACTERS + "[checks.tests]" + tests)
        entry = {"subject": "pkg/b.py:U+001B", "bound": 1, "reason": "fixture"}
        baseline = baseline_text([entry], check="chars", metric_version="source-chars/1")
        path = self.add_file("character-baseline.toml", baseline)
        self.commit_all()
        return path

    def test_prune_records_dirty_ledger_end_after_changing_a_clean_baseline(self) -> None:
        path = self.prune_fixture()
        before = path.read_bytes()

        result, report = self.delta.run_gate("--prune", "chars")

        self.assertEqual(result.returncode, 0, output(result))
        self.assertTrue(fixture_mapping(report["prune"], "prune")["performed"])
        self.assertNotEqual(path.read_bytes(), before)

    def test_prune_reports_whether_baseline_bytes_changed_before_a_write_failure(self) -> None:
        path = self.prune_fixture()
        before = path.read_bytes()
        config = self.repo / "quality-gate.toml"
        second_check = CHARACTERS.replace("[checks.chars]", "[checks.chars-second]")
        second_check = second_check.replace("character-baseline.toml", "second-baseline.toml")
        self.write_config(config.read_text(encoding="utf-8").replace(
            '"lint", "tests", "chars"', '"lint", "tests", "chars", "chars-second"',
        ) + second_check)
        second = self.add_file("second-baseline.toml", baseline_text(
            [], check="chars-second", metric_version="source-chars/1",
        ))
        self.commit_all()
        second_before = second.read_bytes()
        write_baseline = checks.write_baseline
        error = "fixture baseline write failure"

        for failed_check in ("chars-second", "chars"):
            with self.subTest(failed_check=failed_check):
                path.write_bytes(before)

                def fail_write(
                    destination: Path, entries: list[ratchet.BaselineEntry], failed_check: str = failed_check,
                    *, check_id: str, metric_version: str,
                ) -> bytes:
                    if check_id == failed_check:
                        raise checks.GateError(error)
                    return write_baseline(
                        destination, entries, check_id=check_id, metric_version=metric_version
                    )

                with mock.patch.object(checks, "write_baseline", side_effect=fail_write):
                    result, report = self.delta.run_gate("--prune", "chars", "--prune", "chars-second")

                changed = failed_check == "chars-second"
                self.assertEqual(path.read_bytes() != before, changed, output(result))
                self.assertEqual(second.read_bytes(), second_before)
                self.assertIs(fixture_mapping(report["prune"], "prune")["performed"], changed)
                self.assertEqual(
                    fixture_mapping(report["prune"], "prune")["reason"],
                    f"{failed_check}: {error}" if changed else error,
                )
                self.assertEqual(result.returncode, 2 if changed else 1, output(result))

    def test_prune_leaves_baseline_unchanged_when_candidate_status_fails(self) -> None:
        path = self.prune_fixture()
        before = path.read_bytes()
        launch = files.run
        diagnostic = "fatal: injected failure in the final candidate status sample"
        status = ["status", "--porcelain"]

        def fail_status(
            argv: list[str], status: list[str] = status, **kwargs: Unpack[RunOptions],
        ) -> runner.RunResult:
            if measure.called and argv[-len(status):] == status:
                return runner.RunResult(tuple(argv), "completed", 128, stderr=diagnostic.encode())
            return launch(argv, **kwargs)

        with (
            mock.patch.object(files, "run", side_effect=fail_status),
            mock.patch.object(source_chars, "_scan_file", wraps=source_chars._scan_file) as measure,
        ):
            result, report = self.delta.run_gate("--prune", "chars")
        self.assertTrue(measure.called)
        self.assertNotEqual(result.returncode, 0, output(result))
        self.assertEqual(report["scope"], "prune")
        self.assertEqual(report["decision"], "error")
        self.assertIn(diagnostic, _text(report["error"]))
        self.assertFalse(fixture_mapping(report["prune"], "prune")["performed"])
        self.assertEqual(path.read_bytes(), before)

    def test_prune_leaves_baseline_unchanged_after_an_unrelated_execution_error(self) -> None:
        path = self.prune_fixture()
        before = path.read_bytes()
        hygiene = checks.hygiene_result
        diagnostic = "fatal: injected failure during hygiene enumeration"

        def fail_hygiene(root: Path, config: Config) -> files._HygieneResult:
            child = runner.RunResult(("git",), "completed", 128, stderr=diagnostic.encode())
            with mock.patch.object(files, "run", return_value=child):
                return hygiene(root, config)

        with mock.patch.object(checks, "hygiene_result", side_effect=fail_hygiene):
            result, report = self.delta.run_gate("--prune", "chars")
        self.assertNotEqual(result.returncode, 0, output(result))
        self.assertIn(diagnostic, result.stderr)
        self.assertEqual(self.check_by_id(report, "hygiene")["execution"], "error")
        self.assertTrue(self.check_by_id(report, "chars")["satisfied"], output(result))
        self.assertFalse(fixture_mapping(report["prune"], "prune")["performed"])
        self.assertEqual(path.read_bytes(), before)

    def assert_git_launch_refused(self, launch: Callable[[], None]) -> None:
        launch.__code__ = launch.__code__.replace(co_filename=files.__file__)
        with self.assertRaisesRegex(AssertionError, r"Git launch outside run_git.*files.py.*git"):
            launch()

    def test_git_audit_hook_rejects_split_argv_subprocess(self) -> None:
        def bypass(_repo: Path) -> None:
            subprocess.run("git status".split(), cwd=self.repo, capture_output=True, check=True)

        bypass.__code__ = bypass.__code__.replace(co_filename=files.__file__)
        with (
            mock.patch("quality_gate.cli.resolve_repo", side_effect=bypass),
            self.assertRaisesRegex(AssertionError, r"Git launch outside run_git.*files.py.*status"),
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
        self.assertEqual(files.run_git(self.repo, ["status"], "audit test status").returncode, 0)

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
        self.write_config(CONFIG.replace('"lint", "tests", "chars"', '"tests", "chars"'))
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
        class_checks = '"lint", "tests", "chars", "comments", "env_surface", "variants"'
        adapters = {"comments": "comments", "env_surface": "env_surface", "variants": "variant_dispatch"}
        blocks = [f'\n[checks.{name}]\nadapter = "{adapters[name]}"\ntier = 1\nenforcement = "enforced"\n'
                  for name in checks_to_add]
        self.write_config(CONFIG.replace('"lint", "tests", "chars"', class_checks) + "".join(blocks))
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
