"""Exercise the measured module graph without a declared module contract."""
from __future__ import annotations

import subprocess
from unittest import mock

from support import BASE_CONFIG, FixtureCase, SharedRepoCase, output, report_array, report_text

from quality_gate import files, runner
from quality_gate.policy import GateError

__all__ = ()

type _Process = subprocess.CompletedProcess[str]
type _Report = dict[str, object]

GRAPH_BASE_CONFIG = BASE_CONFIG
MODULE_GRAPH_CHECK = """\
[checks.module-graph]
adapter = "module_graph"
classes = ["python"]

"""


class StructuralModuleGraphTests(FixtureCase):
    def test_module_graph_lists_structural_rules(self) -> None:
        self.write_config(GRAPH_BASE_CONFIG + MODULE_GRAPH_CHECK)
        result, document = self.run_json("--only", "module-graph")
        self.assertEqual(result.returncode, 0, output(result))
        check = self.check_by_id(document, "module-graph")
        rules = report_array(check, "measurement", "rules")
        self.assertNotIn("open-interface", rules)
        self.assertEqual(rules, [
            "ancestor-internal", "cycle", "folder-cycle",
            "program-dependency", "subtree-internal", "suite-import",
        ])
        self.assertEqual(check["metric_version"], "module-graph/4")


class ModuleGraphScopeTests(SharedRepoCase):
    config = GRAPH_BASE_CONFIG + MODULE_GRAPH_CHECK

    def _seed_repo(self) -> None:
        super()._seed_repo()
        (self.repo / "a.py").unlink()
        self.add_file("app/main.py", "import library.api\n")
        self.add_file("library/api.py", "value = 1\n")
        self.add_file("library/z.py", "value = 2\n")
        self.write_config(self.config)
        self.commit_all()

    def change_feature(self) -> None:
        self.add_file("app/main.py", "import library.api\nvalue = 2\n")

    def assert_command_error(self, message: str, *args: str, env: dict[str, str] | None = None) -> _Process:
        result, document = self.run_json(*args, env=env)
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(document["decision"], "error")
        self.assertIn(message, report_text(document, "error"))
        self.assertIn(message, result.stderr)
        return result

    def fail_inventory_enumeration(self, message: str) -> None:
        original, failures = files.Repository.entries, [GateError(message)]

        def fail_first_enumeration(repository: files.Repository) -> list[files._GitFile]:
            if failures:
                raise failures.pop()
            return original(repository)

        self.enterContext(mock.patch.object(files.Repository, "entries", fail_first_enumeration))

    def test_changed_paths_include_committed_staged_renamed_and_untracked_files(self) -> None:
        self.add_file("library/z.py", "import library.api\n")
        self.commit_all("add an internal caller")
        _, document = self.run_json("--base", "HEAD")
        self.assertEqual(document["changed_paths"], [])

        self.git("mv", "README.md", "MOVED.md")
        self.change_feature()
        _, document = self.run_json("--base", "HEAD")
        self.assertEqual(document["changed_paths"], ["MOVED.md", "README.md", "app/main.py"])

        self.git("mv", "MOVED.md", "README.md")
        self.commit_all("feature")
        self.add_file("README.md", "# changed\n")
        self.git("add", "README.md")
        _, document = self.run_json("--base", "HEAD^", "--diff-base", "HEAD^")
        self.assertEqual(document["changed_paths"], ["README.md", "app/main.py"])

        self.git("restore", "--source=HEAD", "--staged", "--worktree", "README.md")
        self.add_file("README.md", "# changed\n")
        self.add_file("app/new.py", "value = 2\n")
        _, document = self.run_json("--base", "HEAD")
        self.assertCountEqual(report_array(document, "changed_paths"), ["README.md", "app/new.py"])

        (self.repo / "app/new.py").unlink()
        self.git("restore", "README.md")
        self.git("commit", "-q", "--allow-empty", "-m", "restore the tracked files")
        self.add_file("README.md", "# changed\n")
        self.add_file("orphan.py", "value = 2\n")
        _, document = self.run_json("--base", "HEAD")
        self.assertEqual(document["changed_paths"], ["README.md", "orphan.py"])

    def test_invalid_base_is_a_command_error(self) -> None:
        self.write_config(self.config + """
[checks.graph]
adapter = "module_graph"
classes = ["python"]

[checks.tree]
adapter = "module_graph"
classes = ["python"]
""")
        invalid = "qg-unknown-revision"
        for flag in ("--base",):
            with self.subTest(flag=flag):
                self.assert_command_error(invalid, flag, invalid)

    def test_invalid_base_is_a_command_error_with_an_unclassified_file(self) -> None:
        self.write_config(self.config + """
[checks.graph]
adapter = "module_graph"
classes = ["python"]

[checks.tree]
adapter = "module_graph"
classes = ["python"]
""")
        self.add_file("unknown.txt", "#!/usr/bin/env mystery\n")
        invalid = "qg-unknown-revision"
        for flag in ("--base",):
            with self.subTest(flag=flag):
                self.assert_command_error(invalid, flag, invalid)

    def test_unreadable_diff_is_a_command_error_with_an_unclassified_file(self) -> None:
        self.add_file("unknown.txt", "#!/usr/bin/env mystery\n")
        original = files.Repository.run

        def unreadable_diff(
            repository: files.Repository, args: list[str], operation: str, *,
            expected: tuple[int, ...] = (0,),
        ) -> runner.RunResult:
            if args[0] == "diff":
                raise GateError(f"{operation} failed: unreadable diff")
            return original(repository, args, operation, expected=expected)

        with mock.patch.object(files.Repository, "run", unreadable_diff):
            for args in ((), ("--base", "HEAD")):
                with self.subTest(args=args):
                    self.assert_command_error("unreadable diff", *args)
