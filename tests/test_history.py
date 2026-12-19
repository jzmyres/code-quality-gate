"""History report tests on disposable Git repositories."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest import mock

from support import (
    BASE_CONFIG,
    PYTHON_TEST_HEADER,
    FixtureCase,
    fixture_check,
    output,
    report_array,
    report_object,
    report_rows,
    report_text,
    report_value,
    stub_check_result,
)

from quality_gate import history
from quality_gate.files import Repository

__all__ = ()

HISTORY = """
[history]
commits = 5
reasons.commits = "include the commits in the fixture history"
"""


class HistoryReportTests(FixtureCase):
    def test_history_report_has_no_hub_measurement(self) -> None:
        self.write_config(BASE_CONFIG + HISTORY)
        self.commit_all()

        result, document = self.run_json("--only", "smoke")

        self.assertEqual(result.returncode, 0, output(result))
        measured = report_object(document, "history")
        self.assertEqual(measured["status"], "measured")
        files = report_object(measured, "files")
        self.assertTrue(files)
        with self.subTest(field="hub"):
            self.assertNotIn("hub", measured)
        with self.subTest(field="cross_module_changes"):
            for row in files.values():
                self.assertNotIn("cross_module_changes", report_object(row))

    def test_scripted_history_measures_churn_coupling_and_function_offsets(self) -> None:
        (self.repo / "a.py").unlink()
        policy = BASE_CONFIG
        policy = policy.replace('[[rule]]\npattern = "*.py"', """
[classes.test]
code = true
description = "Python tests"

[[rule]]
pattern = "tests/*.py"
class = "test"
reason = "tests"

[[rule]]
pattern = "pkg/*.py"
""".rstrip())
        self.write_config(policy + HISTORY + r"""
min_revs = 2
reasons.min_revs = "include files changed in two fixture commits"
min_shared_revs = 2
reasons.min_shared_revs = "include the fixture pair with two shared commits"
min_coupling = 66
reasons.min_coupling = "exercise the coupling percentage cutoff"
max_changeset_size = 2
reasons.max_changeset_size = "exclude the larger fixture changeset"

[checks.tests]
adapter = "tests"
[checks.tests.python]
run = ["{python}", "-m", "unittest", "discover", "-s", "tests"]
tests_pattern = '^Ran (\d+) tests? in'

[checks.crap]
adapter = "crap"
python = {}
requires = "tests"
threshold = 2
reasons.threshold = "make the small coverage fixture produce a finding"
""")
        self.add_file("tests/test_sample.py", PYTHON_TEST_HEADER + """
from pkg.sample import choose, stable

class Sample(unittest.TestCase):
    def test_calls(self):
        self.assertEqual((choose(), stable()), (3, 9))
""")
        self.add_file("pkg/other.py", "VALUE = 0\n")
        self.add_file("pkg/sample.py", "")
        self.commit_all("root")
        stable = "\n\ndef stable():\n    return 9\n"
        self.add_file("pkg/sample.py", "def choose():\n    return 1\n" + stable)
        self.add_file("pkg/other.py", "VALUE = 1\n")
        self.commit_all("add functions")
        oldest = self.git("rev-parse", "HEAD").stdout.strip()
        prefix = "# shifts both functions without editing them\n\n"
        self.add_file("pkg/sample.py", prefix + "def choose():\n    return 1\n" + stable)
        self.add_file("pkg/other.py", "VALUE = 2\n")
        self.commit_all("shift function lines")
        updated = prefix + "def choose():\n    return 3\n" + stable
        self.add_file("pkg/sample.py", updated)
        self.commit_all("edit one function")
        self.add_file("pkg/other.py", "VALUE = 3\n")
        self.commit_all("edit only the other file")
        self.add_file("pkg/sample.py", updated + "\n# outside both functions\n")
        self.add_file("pkg/other.py", "VALUE = 4\n")
        self.add_file("README.md", "# bulk edit\n")
        self.commit_all("large changeset")
        self.add_file(
            "pkg/sample.py", "# Uncommitted line shifts.\n" + updated + "\n# outside both functions\n",
        )

        result, document = self.run_json("--only", "crap", env=self.default_tool_env())

        self.assertEqual(result.returncode, 0, output(result))
        measured = document["history"]
        self.assertEqual(report_value(measured, "status"), "measured")
        self.assertNotIn("history", {check["id"] for check in report_rows(document, "checks")})
        self.assertEqual(report_value(measured, "range"), {
            "newest": document["revision"], "oldest": oldest, "commits": 5,
        })
        self.assertFalse(report_value(measured, "follow_renames"))
        self.assertEqual(
            report_value(measured, "files", "pkg/sample.py"),
            {"revisions": 4, "added": 11, "deleted": 1},
        )
        self.assertEqual(
            report_value(measured, "files", "pkg/other.py"),
            {"revisions": 4, "added": 4, "deleted": 4},
        )
        functions = {row["subject"]: row for row in report_rows(measured, "functions")}
        choose = functions["pkg/sample.py:choose"]
        stable_row = functions["pkg/sample.py:stable"]
        self.assertEqual((choose["revisions"], choose["added"], choose["deleted"]), (2, 3, 1))
        self.assertEqual((stable_row["revisions"], stable_row["added"], stable_row["deleted"]), (1, 2, 0))
        self.assertEqual(stable_row["stopped"], {"commit": oldest, "reason": "range replaced whole"})
        self.assertEqual(report_value(measured, "skipped_large_changesets"), 1)
        expected_degree = 200 * 2 // (3 + 3)
        self.assertEqual(report_value(measured, "coupling"), [{
            "left": "pkg/other.py", "right": "pkg/sample.py",
            "shared_revisions": 2, "degree": expected_degree,
        }])

    def test_first_parent_window_uses_the_merge_diff_and_counts_empty_commits(self) -> None:
        self.write_config(BASE_CONFIG + HISTORY)
        self.add_file("binary.md", b"\x00initial")
        self.commit_all("root")
        root = self.git("rev-parse", "HEAD").stdout.strip()
        self.git("switch", "-c", "side")
        self.add_file("README.md", "# side change\n")
        self.commit_all("side README")
        self.add_file("binary.md", b"\x00changed")
        self.commit_all("side binary")
        self.git("switch", "main")
        self.git("merge", "--no-ff", "--no-edit", "side")
        self.git("commit", "--allow-empty", "-m", "empty")

        result, document = self.run_json("--only", "smoke")

        self.assertEqual(result.returncode, 0, output(result))
        measurement = document["history"]
        self.assertEqual(
            report_value(measurement, "range"), {"newest": document["revision"], "oldest": root, "commits": 3}
        )
        self.assertEqual(
            report_value(measurement, "files", "README.md"),
            {"revisions": 2, "added": 2, "deleted": 1},
        )
        self.assertEqual(
            report_value(measurement, "files", "binary.md"),
            {"revisions": 2, "added": 0, "deleted": 0},
        )

    def test_shallow_checkout_reports_only_the_available_commits(self) -> None:
        self.write_config(BASE_CONFIG + HISTORY)
        for value in range(3):
            self.add_file("a.py", f"VALUE = {value}\n")
            self.commit_all(f"version {value}")
        oldest = self.git("rev-parse", "HEAD^").stdout.strip()
        shallow = self.base / "shallow"
        self.git("clone", "--depth=2", self.repo.as_uri(), str(shallow))

        result = self.run_qg("check", "--json", "--only", "smoke", repo=shallow)
        document = self.parse_json(result)

        self.assertEqual(result.returncode, 0, output(result))
        report = document["history"]
        self.assertEqual(
            report_value(report, "range"), {"newest": document["revision"], "oldest": oldest, "commits": 2}
        )
        self.assertEqual(
            report_value(report, "files", "a.py"),
            {"revisions": 2, "added": 2, "deleted": 1},
        )

    def test_cut_and_pasted_function_keeps_its_original_lineage(self) -> None:
        path = "moved source.py"
        block = "".join(f"# line {number}\n" for number in range(10))
        function = "def visit():\n    return 2\n"
        self.add_file(path, function.replace("2", "1") + block)
        self.commit_all("introduce function")
        self.add_file(path, function + block)
        self.commit_all("edit function")
        self.git("switch", "-c", "move")
        self.add_file(path, block + function)
        self.commit_all("move function")
        self.git("switch", "main")
        self.git("merge", "--no-ff", "--no-edit", "move")
        row = {"path": path, "subject": f"{path}:visit", "start_line": 11, "end_line": 12}
        results = [stub_check_result(
            fixture_check(adapter="crap"), 60, measurement={"function_measurements": [row]},
            coverage_scored_functions=True,
        )]
        evidence = Repository(self.repo).run([*history.LOG, "-3", "HEAD", "--"], "fixture log").stdout
        commits = history._parse_log(evidence, 3)

        with mock.patch.object(Repository, "run", autospec=True, side_effect=Repository.run) as run_git:
            measured, = history._function_churn(self.repo, commits, results)

        self.assertIn("--full-history", run_git.call_args.args[1])
        self.assertEqual(measured["revisions"], 2)
        self.assertEqual(measured["added"], 3)
        self.assertEqual(measured["deleted"], 1)
        self.assertEqual(report_value(measured, "stopped", "commit"), commits[-1].sha)

    def test_hunks_preserve_literal_paths_and_reject_corrupt_line_counts(self) -> None:
        patch = (
            b'\ndiff --git "a/a\\t.py" "b/a\\t.py"\n'
            b'--- "a/a\\t.py"\n+++ "b/a\\t.py"\n@@ -2 +2 @@\n-old\n+new\n'
        )
        parsed = history._parse_patches(patch)
        self.assertEqual(parsed["a\t.py"].hunks[0].added, (b"new",))
        with self.assertRaisesRegex(ValueError, "invalid unified diff hunk counts"):
            history._parse_patches(patch.replace(b"+2 @@", b"+2,2 @@"))

    def test_patch_with_a_file_type_change_has_both_sides(self) -> None:
        self.add_file("a.py", "target.py\n")
        self.commit_all()
        file = self.repo / "a.py"
        file.unlink()
        file.symlink_to("target.py")

        patch = history._working_patches(self.repo, "HEAD", {"a.py"})["a.py"]

        self.assertFalse(patch.deleted)
        self.assertEqual(patch.hunks[0].removed, (b"target.py",))
        self.assertEqual(patch.hunks[0].added, (b"target.py",))
        row = history._FunctionHistory("a.py", "a.py:<module>", 1, 1, 1, 1)
        history._walk_patch(row, patch, "type-change")
        self.assertEqual(row.stopped, {"commit": "type-change", "reason": "range replaced whole"})

    def test_mapping_handles_deletions_at_boundaries_and_under_a_definition(self) -> None:
        deletion = history._Hunk(3, (b"x", b"y"), 2, ())
        self.assertFalse(history._touches(deletion, 3, 5))
        self.assertTrue(history._touches(deletion, 2, 5))
        self.assertEqual(history._map_line(3, [deletion], start=True), 5)
        insertion = history._Hunk(4, (), 5, (b"x", b"y"))
        self.assertEqual(history._map_line(6, [insertion], start=False), 4)
        row = history._FunctionHistory("a.py", "a.py:f", 2, 5, 2, 5)
        history._walk_patch(row, history._Patch([deletion], deleted=False), "commit")
        self.assertEqual((row.start, row.end, row.churn.revisions, row.churn.deleted), (2, 7, 1, 2))
        history._walk_patch(row, history._Patch([deletion], deleted=True), "deleted")
        self.assertEqual(row.stopped, {"commit": "deleted", "reason": "file deleted"})

    def assert_failed_history_log(self) -> dict[str, object]:
        result, document = self.run_json("--only", "smoke")

        self.assertEqual(result.returncode, 0, output(result))
        report = report_object(document, "history")
        self.assertEqual(report["status"], "not measured")
        self.assertIn("git log --numstat --no-renames", report_text(report, "reason"))
        self.assertNotIn("files", report)
        return report

    def test_malformed_log_reports_failed_measurement_with_command(self) -> None:
        self.write_config(BASE_CONFIG + HISTORY)
        self.commit_all()
        sha = b"0" * 40
        invalid = (b"", b"\0not-a-commit\0", b"\0" + sha + b"\0\n?\t1\ta.py\0",
                   b"\0" + sha + b"\0\0" + sha + b"\0")
        for malformed in invalid:
            with self.subTest(malformed=malformed), mock.patch.object(
                history, "Repository", return_value=mock.Mock(**{
                    "run.return_value": SimpleNamespace(stdout=malformed, argv=("git", *history.LOG)),
                }),
            ):
                report = self.assert_failed_history_log()
                self.assertIn("invalid output", report_text(report, "reason"))
                self.assertIn("--numstat", report_array(report, "command"))

    def test_absent_history_is_reported(self) -> None:
        self.commit_all()

        result, document = self.run_json("--only", "smoke")

        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(document["history"], {
            "status": "not measured", "reason": "the policy declares no [history]",
        })

    def test_secrets_rejects_enforcement_key(self) -> None:
        self.write_config(BASE_CONFIG + HISTORY + """
[checks.secrets]
adapter = "secrets"
enforcement = "optional"
""")
        self.commit_all()

        result, document = self.run_json("--only", "secrets")

        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("checks.secrets.enforcement", report_text(document, "error"))
        self.assertIn("unknown key", report_text(document, "error"))

    def test_unborn_head_reports_the_failed_git_log_command(self) -> None:
        self.write_config(BASE_CONFIG + HISTORY)

        report = self.assert_failed_history_log()

        self.assertIn("HEAD", report_array(report, "command"))


class HistoryHelperTests(unittest.TestCase):
    def test_moved_span_matches_only_a_unique_removed_copy(self) -> None:
        from quality_gate import history

        added = history._Hunk(40, (), 10, (b"before", b"def f():", b"    pass", b"after"))
        removed = history._Hunk(5, (b"other", b"def f():", b"    pass"), 30, ())
        self.assertEqual(history._moved_span([added, removed], 11, 12), 6)
        self.assertIsNone(history._moved_span([added], 11, 12))
        self.assertIsNone(history._moved_span([removed], 11, 12))
        duplicate = history._Hunk(20, (b"def f():", b"    pass"), 50, ())
        self.assertIsNone(history._moved_span([added, removed, duplicate], 11, 12))
        tail = history._Hunk(60, (b"after",), 70, ())
        self.assertIsNone(history._moved_span([added, tail], 13, 14))

    def test_parse_patch_log_parses_records_and_refuses_malformed_logs(self) -> None:
        from quality_gate import history

        first = history._Commit("a" * 40, {"a.py": (1, 1)})
        second = history._Commit("b" * 40, {"b.py": (1, 0)})
        first_record = (
            b"\0" + b"a" * 40 + b"\n\ndiff --git a/a.py b/a.py\nindex 1..2 100644"
            b"\n--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-old\n+new\n"
        )
        second_record = b"\0" + b"b" * 40 + b"\n"
        commits = [first, second]
        self.assertEqual(
            history._parse_patch_log(first_record + second_record, commits, {"a.py"}),
            [{"a.py": history._Patch([history._Hunk(1, (b"old",), 1, (b"new",))], deleted=False)}, {}],
        )
        for log_bytes, message in (
            (b"header" + first_record + second_record, "unexpected patch record count"),
            (first_record, "unexpected patch record count"),
            (second_record + first_record, "unexpected commit ID in patch log"),
        ):
            with self.subTest(log=log_bytes), self.assertRaisesRegex(ValueError, message):
                history._parse_patch_log(log_bytes, commits, {"a.py"})
        with self.assertRaisesRegex(ValueError, "b{40}: missing diff hunks for 'b.py'"):
            history._parse_patch_log(first_record + second_record, commits, {"a.py", "b.py"})

    def test_walk_commit_handles_binary_patch_and_stopped_rows(self) -> None:
        from quality_gate import history

        binary = history._FunctionHistory("a.py", "a.py:f", 1, 1, 1, 1)
        history._walk_commit(history._Commit("a" * 40, {"a.py": None}), {}, {"a.py": [binary]})
        self.assertEqual(
            binary.stopped,
            {"commit": "a" * 40, "reason": "binary change has no line mapping"},
        )
        row = history._FunctionHistory("a.py", "a.py:g", 1, 1, 1, 1)
        patch = history._Patch([history._Hunk(1, (b"old",), 1, (b"new",))], deleted=False)
        history._walk_commit(
            history._Commit("b" * 40, {"a.py": (1, 1)}), {"a.py": patch}, {"a.py": [row]},
        )
        self.assertEqual(
            row.stopped,
            {"commit": "b" * 40, "reason": "range replaced whole"},
        )
        self.assertEqual((row.churn.revisions, row.churn.added, row.churn.deleted), (1, 1, 1))
        stopped = history._FunctionHistory("a.py", "a.py:h", 1, 1, 1, 1)
        stopped.stopped = {"commit": "old", "reason": "already stopped"}
        unpatched = history._FunctionHistory("a.py", "a.py:i", 1, 1, 1, 1)
        history._walk_commit(
            history._Commit("c" * 40, {"a.py": (1, 0)}), {}, {"a.py": [stopped, unpatched]},
        )
        self.assertEqual(stopped.stopped, {"commit": "old", "reason": "already stopped"})
        self.assertEqual(unpatched.churn.revisions, 0)

    def test_walk_history_skips_irrelevant_commits_and_walks_relevant_patches(self) -> None:
        from quality_gate import history

        row = history._FunctionHistory("a.py", "a.py:f", 1, 1, 1, 1)
        subjects = {"a.py": [row]}
        history._walk_history(
            Path("/fixture"), [history._Commit("a" * 40, {"b.py": (1, 0)})], subjects,
        )
        self.assertEqual(row.churn.revisions, 0)
        commit = history._Commit("b" * 40, {"a.py": (1, 0)})
        with (
            mock.patch.object(history, "_git_output", return_value=[{}]),
            mock.patch.object(history, "_walk_commit") as walk_commit,
        ):
            history._walk_history(Path("/fixture"), [commit], subjects)
        walk_commit.assert_called_once_with(commit, {}, subjects)

    def test_parse_file_patch_decodes_git_paths_and_refuses_malformed_headers(self) -> None:
        from quality_gate import history

        block = b"a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-old\n+new\n"
        path, patch = history._parse_file_patch(block)
        self.assertEqual(path, "a.py")
        self.assertEqual((patch.hunks[0].removed, patch.hunks[0].added), ((b"old",), (b"new",)))
        self.assertFalse(patch.deleted)
        for headers, expected, deleted in (
            (b"a/gone.py\n+++ /dev/null", "gone.py", True),
            (b"a/a b.py\t\n+++ b/a b.py\t", "a b.py", False),
            (b'"a/caf\\303\\251.py"\n+++ "b/caf\\303\\251.py"', "caf\u00e9.py", False),
        ):
            with self.subTest(path=expected):
                path, patch = history._parse_file_patch(headers + b"\n@@ -1 +0,0 @@\n-old\n")
                self.assertEqual((path, patch.deleted), (expected, deleted))
        with self.assertRaisesRegex(ValueError, "missing unified diff header"):
            history._parse_file_patch(b"a/a.py\nbad\n")
        with self.assertRaisesRegex(ValueError, "invalid diff path"):
            history._parse_file_patch(b"c/a.py\n+++ c/a.py\n@@ -1 +1 @@\n-old\n+new\n")
