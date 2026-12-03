"""History report tests on disposable Git repositories."""
from __future__ import annotations

import json
from types import SimpleNamespace
from unittest import mock

from support import report_rows
from support import (
    BASE_CONFIG,
    PYTHON_TEST_HEADER,
    FixtureCase,
    baseline_text,
    fixture_check,
    output,
    report_array,
    report_object,
    report_text,
    report_value,
    stub_check_result,
)

from quality_gate import history

__all__ = ()

HISTORY = """
[history]
commits = 5
reasons.commits = "include the commits in the fixture history"
"""


class HistoryReportTests(FixtureCase):
    def _write_hub_fixture(self) -> None:
        (self.repo / "a.py").unlink()
        self.write_config(BASE_CONFIG + HISTORY.replace("commits = 5", "commits = 7") + """
max_changeset_size = 4
reasons.max_changeset_size = "include the small fixture commits"

[checks.module-graph]
adapter = "module_graph"
tier = 1
enforcement = "enforced"
classes = ["python"]

[modules.left]
files = ["left/*.py"]
entry_points = []
allowed_dependencies = []

[modules.right]
files = ["right/*.py"]
entry_points = []
allowed_dependencies = []
""")
        self.add_file("left/local.py", "VALUE = 0\n")
        self.commit_all("initial fixture")
        self.add_file("left/local.py", "VALUE = 1\n")
        self.add_file("left/a0.py", "VALUE = 0\n")
        self.commit_all("within one module")
        for change in range(5):
            self.add_file("README.md", f"# Shared change {change}\n")
            self.add_file(f"left/a{change}.py", "VALUE = 1\n")
            self.add_file(f"right/b{change}.py", "VALUE = 1\n")
            if change:
                self.add_file("extra.md", f"# Second shared file {change}\n")
            self.commit_all("cross-module change")

    def test_change_hub_history_counts_cross_module_commits(self) -> None:
        self._write_hub_fixture()
        for path in ("README.md", "extra.md", "left/local.py", "left/a0.py", "right/b0.py"):
            self.add_file(path, "# Sweep over five files\n")
        self.commit_all("ignore a large changeset")

        destination = self.base / "history-map.json"
        result, document = self.run_json("--only", "module-graph", "--map", str(destination))

        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(report_value(document, "history", "files", "README.md",
                                      "cross_module_changes"), 5)
        self.assertEqual(report_value(document, "history", "files", "left/local.py",
                                      "cross_module_changes"), 0)
        snapshot = report_object(json.loads(destination.read_text(encoding="utf-8")))
        overlays = {
            file["path"]: report_object(file, "hub")
            for module in report_rows(snapshot, "modules") for file in report_rows(module, "files")
        }
        self.assertEqual(overlays["README.md"], {"status": "measured", "cross_module_changes": 5})
        self.assertEqual(overlays["left/local.py"], {"status": "measured", "cross_module_changes": 0})

    def test_change_hub_check_blocks_new_hubs_and_prunes_resolved_hubs(self) -> None:
        self._write_hub_fixture()
        self.write_config(self.read_file("quality-gate.toml") + """
[checks.change-hub]
adapter = "change_hub"
tier = 1
enforcement = "enforced"
min_cross_module_changes = 5
reasons.min_cross_module_changes = "exercise the inclusive cutoff"
baseline = "hubs.toml"
""")
        hubs = [{"subject": "README.md", "reason": "fixture debt"}]
        self.add_file("hubs.toml", baseline_text(hubs, check="change-hub", metric_version="change-hub/1"))
        self.commit_all("record the existing hub")
        accepted, document = self.run_json("--only", "change-hub")
        self.assertEqual(accepted.returncode, 0, output(accepted))
        shared, = report_rows(self.check_by_id(document, "change-hub"), "findings")
        self.assertEqual((shared["subject"], shared["blocking"]), ("README.md", False))

        for path in ("README.md", "extra.md", "left/a0.py", "right/b0.py"):
            self.add_file(path, "# Another cross-module change\n")
        self.commit_all("grow a recorded hub and introduce a new hub")
        refused, document = self.run_json("--only", "change-hub")
        self.assertEqual(refused.returncode, 1, output(refused))
        findings = report_rows(self.check_by_id(document, "change-hub"), "findings")
        self.assertEqual({row["subject"]: row["blocking"] for row in findings},
                         {"README.md": False, "extra.md": True})
        self.assertEqual({row["subject"]: report_value(row, "measurement", "cross_module_changes")
                          for row in findings}, {"README.md": 6, "extra.md": 5})

        for change in range(7):
            self.add_file("left/local.py", f"VALUE = {change + 2}\n")
            self.commit_all("age the cross-module changes out of the window")
        pruned, _ = self.run_json("--prune", "change-hub")
        self.assertEqual(pruned.returncode, 0, output(pruned))
        self.assertNotIn("README.md", self.read_file("hubs.toml"))

    def test_scripted_history_measures_churn_coupling_and_function_offsets(self) -> None:
        (self.repo / "a.py").unlink()
        policy = BASE_CONFIG.replace('checks = ["smoke"]', 'checks = ["tests", "crap"]')
        policy = policy.replace('[[rule]]\npattern = "*.py"', """
[classes.test]
code = true
description = "Python tests"
checks = ["tests"]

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
adapter = "python_tests"
tier = 1
enforcement = "enforced"
run = ["{python}", "-m", "unittest", "discover", "-s", "tests"]
tests_pattern = '^Ran (\d+) tests? in'

[checks.crap]
adapter = "python_crap"
tier = 1
enforcement = "enforced"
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
            {"revisions": 4, "added": 11, "deleted": 1, "cross_module_changes": 0},
        )
        self.assertEqual(
            report_value(measured, "files", "pkg/other.py"),
            {"revisions": 4, "added": 4, "deleted": 4, "cross_module_changes": 0},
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
            {"revisions": 2, "added": 2, "deleted": 1, "cross_module_changes": 1},
        )
        self.assertEqual(
            report_value(measurement, "files", "binary.md"),
            {"revisions": 2, "added": 0, "deleted": 0, "cross_module_changes": 1},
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
            {"revisions": 2, "added": 2, "deleted": 1, "cross_module_changes": 0},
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
            fixture_check(adapter="python_crap"), 60, measurement={"function_measurements": [row]},
        )]
        evidence = history.run_git(self.repo, [*history.LOG, "-3", "HEAD", "--"], "fixture log").stdout
        commits = history._parse_log(evidence, 3)

        with mock.patch.object(history, "run_git", wraps=history.run_git) as run_git:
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
                history, "run_git", return_value=SimpleNamespace(stdout=malformed),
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

    def test_history_does_not_enable_advisory_secrets(self) -> None:
        self.write_config(BASE_CONFIG + HISTORY + """
[checks.secrets]
adapter = "secrets"
tier = 1
enforcement = "advisory"
""")
        self.commit_all()

        result, document = self.run_json("--only", "secrets")

        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("checks.secrets.enforcement", report_text(document, "error"))

    def test_unborn_head_reports_the_failed_git_log_command(self) -> None:
        self.write_config(BASE_CONFIG + HISTORY)

        report = self.assert_failed_history_log()

        self.assertIn("HEAD", report_array(report, "command"))
