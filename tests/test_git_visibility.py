"""Git presentation settings cannot hide changes from the gate."""
from __future__ import annotations

from support import (
    BASE_CONFIG, FixtureCase, fixture_check, output, report_field, report_object, report_rows,
    stub_check_result,
)

from quality_gate import adapters, files, gate_result, history, shape

__all__ = ()

HISTORY = """
[history]
commits = 5
reasons.commits = "include the fixture commits"
"""

LINES = "one\ntwo\nthree\n"


class GitVisibilityTests(FixtureCase):
    def test_attributes_do_not_hide_changed_lines(self) -> None:
        paths = [
            f"{folder}/app{language.suffix}"
            for folder in ("pkg", "src") for language in files.SourceLanguage
        ]
        for path in paths:
            self.add_file(path, LINES)
        self.commit_all("base")
        self.add_file(".gitattributes", "pkg/* binary\n")
        self.git("add", ".gitattributes")
        self.git("commit", "-q", "-m", "attributes")
        self.add_file(".git/info/attributes", "src/* -diff\n")
        for path in paths:
            self.add_file(path, "one\nTWO\nthree\n")

        diff = shape.diff_lines(self.repo, "HEAD")

        self.assertEqual(
            {path: diff.added.get(path) for path in paths},
            {path: frozenset({2}) for path in paths},
        )

    def test_linked_worktree_attributes_do_not_hide_changed_lines(self) -> None:
        self.add_file("pkg/app.py", LINES)
        self.commit_all("base")
        self.add_file(".gitattributes", "*.py -diff\n")
        self.git("add", ".gitattributes")
        self.git("commit", "-q", "-m", "attributes")
        linked = self.base / "linked"
        self.git("worktree", "add", "-q", "-b", "linked", str(linked))
        (linked / "pkg" / "app.py").write_text("one\nTWO\nthree\n", encoding="utf-8")

        diff = shape.diff_lines(linked, "HEAD")

        self.assertEqual(diff.added.get("pkg/app.py"), frozenset({2}))

    def test_rename_with_edits_judges_only_the_edited_line(self) -> None:
        self.add_file("pkg/old.py", LINES)
        self.add_file("pkg/blob.md", b"\x00one\n")
        self.commit_all("base")
        base = self.git("rev-parse", "HEAD").stdout.strip()
        self.git("mv", "pkg/old.py", "pkg/new.py")
        self.add_file("pkg/new.py", "one\nTWO\nthree\n")
        self.add_file("pkg/blob.md", b"\x00two\n")
        self.commit_all("rename")
        self.git("config", "diff.renames", "false")

        diff = shape.diff_lines(self.repo, base)

        self.assertEqual(diff.added.get("pkg/new.py"), frozenset({2}))
        self.assertNotIn("pkg/blob.md", diff.added)
        self.assertNotIn("pkg/blob.md", diff.paths)

    def test_history_and_change_cost_read_text_hidden_by_attributes(self) -> None:
        self.write_config(BASE_CONFIG + HISTORY)
        self.add_file("pkg/mod.py", "VALUE = 1\n")
        self.commit_all("base")
        self.add_file(".gitattributes", "*.py binary\n")
        self.git("add", ".gitattributes")
        self.git("commit", "-q", "-m", "attributes")
        self.add_file("pkg/mod.py", "VALUE = 2\n")
        self.commit_all("change")

        result, document = self.run_json("--only", "smoke", "--diff-base", "HEAD^")

        self.assertEqual(result.returncode, 0, output(result))
        report = report_object(document, "history")
        self.assertEqual(
            report_object(report, "files")["pkg/mod.py"],
            {"revisions": 2, "added": 2, "deleted": 1},
        )
        cost = report_object(document, "change_cost")
        self.assertEqual((cost["lines_added"], cost["lines_removed"]), (1, 1))

    def test_private_excludes_do_not_ignore_untracked_files(self) -> None:
        self.add_file(".gitignore", "__pycache__/\nignored.py\n")
        self.commit_all("base")
        self.add_file("ignored.py", "value = 1\n")
        self.add_file("info.py", "value = 2\n")
        self.add_file(".git/info/exclude", "info.py\n")
        head = self.git("rev-parse", "HEAD").stdout.strip()
        self.assertFalse(files.DiffBase(head, "base").is_implicit_clean_head(self.repo))
        self.add_file("global.py", "value = 3\n")
        excludes = self.base / "excludes"
        excludes.write_text("global.py\n", encoding="utf-8")
        self.git("config", "core.excludesFile", str(excludes))

        repository = files.Repository(self.repo)
        untracked = set(repository.untracked_files())
        entries = {entry.path for entry in repository.entries()}

        self.assertIn("info.py", untracked)
        self.assertIn("global.py", untracked)
        self.assertNotIn("ignored.py", untracked)
        self.assertIn("info.py", entries)
        self.assertIn("global.py", entries)
        self.assertNotIn("ignored.py", entries)

    def test_private_exclude_cannot_make_the_report_clean(self) -> None:
        self.commit_all()
        self.add_file(".git/info/exclude", "private.py\n")
        self.add_file("private.py", "VALUE = 1\n")
        result, document = self.run_json("--only", "smoke")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertTrue(document["dirty"])

    def test_inter_hunk_context_does_not_add_unchanged_lines(self) -> None:
        self.add_file("a.py", LINES)
        self.commit_all()
        self.add_file("a.py", "ONE\ntwo\nTHREE\n")
        self.git("config", "diff.interHunkContext", "5")
        self.assertEqual(shape.diff_lines(self.repo, "HEAD").added, {"a.py": {1, 3}})

    def test_repository_settings_and_attributes_change_nothing(self) -> None:
        self.write_config(BASE_CONFIG + HISTORY)
        self.add_file(".gitattributes", "*.py binary\n")
        self.add_file("pkg/mod.py", "def answer():\n    return 1\n")
        self.add_file("hidden.sh", LINES)
        self.add_file("old.el", LINES)
        self.commit_all("base")
        self.add_file("pkg/mod.py", "def answer():\n    return 2\n")
        self.git("mv", "old.el", "new.el")
        self.add_file("new.el", "one\nTWO\nthree\n")
        self.commit_all("change")
        self.git("update-index", "--assume-unchanged", "hidden.sh")
        self.add_file("hidden.sh", "ONE\ntwo\nTHREE\n")
        self.add_file("pkg/mod.py", "\ndef answer():\n    return 2\n")
        self.add_file("global.py", "VALUE = 3\n")
        self.add_file("private.py", "VALUE = 4\n")
        self.add_file(".git/info/exclude", "private.py\n")
        self.add_file(".git/info/attributes", "*.el -diff\n")
        other = self.base / "other"
        other.mkdir()
        excludes = self.base / "excludes"
        excludes.write_text("global.py\n", encoding="utf-8")
        self.git("config", "diff.interHunkContext", "5")
        self.git("config", "diff.renames", "false")
        self.git("config", "core.excludesFile", str(excludes))
        self.git("config", "core.worktree", str(other))

        repository = files.Repository(self.repo)
        diff = shape.diff_lines(self.repo, "HEAD^")
        self.assertEqual(diff.added, {"pkg/mod.py": {1, 3}, "hidden.sh": {1, 3}, "new.el": {2}})
        self.assertEqual(diff.whole, {"global.py", "private.py"})
        live = repository.live_diff_paths("HEAD^", "live", include_deleted=False)
        self.assertEqual(set(live), diff.added.keys())
        all_paths = repository.live_diff_paths("HEAD^", "rename sources", include_deleted=True)
        self.assertEqual(set(all_paths), diff.added.keys() | {"old.el"})
        self.assertEqual(gate_result._file_churn(repository, "new.el", "HEAD"), 2)

        result, document = self.run_json("--base", "HEAD^", "--diff-base", "HEAD^")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(document["changed_paths"], sorted(diff.paths | {"old.el"}))
        cost = report_object(document, "change_cost")
        self.assertEqual((cost["lines_added"], cost["lines_removed"]), (4, 4))
        self.assertEqual(self.function_churn("pkg/mod.py"), (2, 3, 1))

    def test_global_options_do_not_exempt_a_diff(self) -> None:
        self.add_file("a.py", LINES)
        self.commit_all()
        self.add_file(".git/info/attributes", "*.py -diff\n")
        self.git("config", "diff.interHunkContext", "5")
        self.add_file("a.py", "ONE\ntwo\nTHREE\n")
        for prefix in (["-c", "core.quotePath=false"], ["--literal-pathspecs"]):
            with self.subTest(prefix=prefix):
                patch = files.Repository(self.repo).run(
                    [*prefix, "diff", "--unified=0", "HEAD", "--", "a.py"], "prefixed diff",
                ).stdout_text
                self.assertEqual(
                    [line for line in patch.splitlines() if line.startswith("@@")],
                    ["@@ -1 +1 @@", "@@ -3 +3 @@ two"],
                )

    def test_function_history_under_private_attributes_preserves_quoted_paths(self) -> None:
        path = "pkg/\u00e9\tmod.py"
        self.write_config(BASE_CONFIG + HISTORY)
        self.add_file(path, "\ndef answer():\n    return 1\n")
        self.commit_all("define")
        self.add_file(".git/info/attributes", "*.py -diff\n")
        self.assertEqual(self.function_churn(path), (1, 2, 0))

    def function_churn(self, path: str) -> tuple[int, int, int]:
        row = {"path": path, "subject": "answer", "start_line": 2, "end_line": 3}
        check = stub_check_result(
            fixture_check(adapter="crap"), 60, measurement={"function_measurements": [row]},
            coverage_scored_functions=True,
        )
        measured = history.measure(adapters.load_config(self.repo), "HEAD", [check])
        function, = report_rows(measured, "functions")
        return (
            report_field(function, int, "revisions"), report_field(function, int, "added"),
            report_field(function, int, "deleted"),
        )
