"""Git presentation settings cannot hide changes from the gate."""
from __future__ import annotations

from support import BASE_CONFIG, FixtureCase, output, report_object

from quality_gate import files, shape

__all__ = ()

HISTORY = """
[history]
commits = 5
reasons.commits = "include the fixture commits"
"""

LINES = "one\ntwo\nthree\n"


class GitVisibilityTests(FixtureCase):
    def _assert_history_and_cost(self, document: dict[str, object]) -> None:
        history = report_object(document, "history")
        self.assertEqual(
            report_object(history, "files")["pkg/mod.py"],
            {"revisions": 2, "added": 2, "deleted": 1},
        )
        cost = report_object(document, "change_cost")
        self.assertEqual((cost["lines_added"], cost["lines_removed"]), (1, 1))

    def test_attributes_do_not_hide_changed_lines(self) -> None:
        paths = ("pkg/app.py", "src/app.el", "src/app.sh", "doc/app.md")
        for path in paths:
            self.add_file(path, LINES)
        self.commit_all("base")
        self.add_file(".gitattributes", "*.py binary\n*.el -diff\n")
        self.git("add", ".gitattributes")
        self.git("commit", "-q", "-m", "attributes")
        info = self.repo / ".git" / "info"
        info.mkdir(exist_ok=True)
        (info / "attributes").write_text("*.sh binary\n*.md -diff\n", encoding="utf-8")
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
        self.add_file(".gitattributes", "*.py binary\n")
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
        self.add_file(".gitattributes", "*.py binary\n*.md -diff\n")
        self.git("add", ".gitattributes")
        self.git("commit", "-q", "-m", "attributes")
        base = self.git("rev-parse", "HEAD").stdout.strip()
        self.git("mv", "pkg/old.py", "pkg/new.py")
        self.add_file("pkg/new.py", "one\nTWO\nthree\n")
        self.add_file("pkg/blob.md", b"\x00two\n")
        self.commit_all("rename")
        self.git("config", "diff.renames", "false")
        self.git("config", "diff.interHunkContext", "5")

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
        self._assert_history_and_cost(document)

    def test_private_excludes_do_not_ignore_untracked_files(self) -> None:
        self.add_file(".gitignore", "__pycache__/\nignored.py\n")
        self.commit_all("base")
        self.add_file("ignored.py", "value = 1\n")
        self.add_file("info.py", "value = 2\n")
        info = self.repo / ".git" / "info"
        info.mkdir(exist_ok=True)
        (info / "exclude").write_text("info.py\n", encoding="utf-8")
        self.assertFalse(files.DiffBase("HEAD", "base").is_implicit_clean_head(self.repo))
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

    def test_repository_settings_and_attributes_change_nothing(self) -> None:
        self.write_config(BASE_CONFIG + HISTORY)
        self.add_file("pkg/mod.py", "VALUE = 1\n")
        self.commit_all("base")
        self.add_file("pkg/mod.py", "VALUE = 2\n")
        self.commit_all("change")
        self.add_file("global.py", "VALUE = 3\n")
        other = self.base / "other"
        other.mkdir()
        excludes = self.base / "excludes"
        excludes.write_text("global.py\n", encoding="utf-8")
        self.git("config", "diff.interHunkContext", "5")
        self.git("config", "diff.renames", "false")
        self.git("config", "core.excludesFile", str(excludes))
        self.git("config", "core.worktree", str(other))

        diff = shape.diff_lines(self.repo, "HEAD^")
        result, document = self.run_json("--only", "smoke", "--diff-base", "HEAD^")

        self.assertEqual(diff.added.get("pkg/mod.py"), frozenset({1}))
        self.assertIn("global.py", diff.whole)
        self.assertEqual(result.returncode, 0, output(result))
        self._assert_history_and_cost(document)
