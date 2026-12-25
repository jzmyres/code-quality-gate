"""Tests for inventory classification and configuration errors."""
from __future__ import annotations

import importlib
import os
import stat
import subprocess
import sys
import unittest
from collections.abc import Callable
from unittest import mock

from support import BASE_CONFIG, GATE, FixtureCase, output, report_object, report_rows, report_text
from quality_gate import adapters
from quality_gate.adapters import load_config

__all__ = ()

sys.path.insert(0, str(GATE))
files = importlib.import_module("quality_gate.files")
policy = importlib.import_module("quality_gate.policy")

LOCKFILE = (GATE / "tests" / "fixtures" / "inventory" / "straight-lockfile.eld").read_text(
    encoding="utf-8",
)
PLAIN_DATA_PATHS = ("requirements.txt", "upstream.patch", "changes.diff", "versions.env", "settings.conf")


class InventoryTests(FixtureCase):
    def test_inventory_classifies_make_toml_and_yaml(self) -> None:
        expected = {
            "Makefile": "make",
            "nested/GNUmakefile": "make",
            "a.mk": "make",
            "b.toml": "toml",
            "c.yaml": "yaml",
            "d.yml": "yaml",
        }
        for path in expected:
            self.add_file(path, "")
        config = load_config(self.repo)
        _, classes, _ = files.Inventory(self.repo, config).classify()
        self.assertEqual({path: classes.languages[path] for path in expected}, expected)

    def test_emacs_lisp_data_is_config(self) -> None:
        self.add_file("straight/versions/default.eld", LOCKFILE)
        config = load_config(self.repo)
        _, classes, violations = files.Inventory(self.repo, config).classify()
        self.assertEqual(violations, [])
        self.assertEqual(classes["straight/versions/default.eld"], "config")
        self.assertNotIn("straight/versions/default.eld", classes.code_paths)
        self.assertEqual(classes.languages["straight/versions/default.eld"], "lisp-data")

    def test_emacs_lisp_data_is_selected_as_data_not_as_code(self) -> None:
        self.add_file("straight/versions/default.eld", LOCKFILE)
        self.write_config(BASE_CONFIG + """
[checks.lint]
adapter = "lint"

[checks.comments]
adapter = "comments"

[checks.source-chars]
adapter = "source_chars"
""")
        config = load_config(self.repo)
        paths, classes, violations = files.Inventory(self.repo, config).classify()
        self.assertEqual(violations, [])
        drivers = adapters.language_drivers()
        selected = {
            name: files.select_files(config, config.checks[name], paths, classes, drivers)[0]
            for name in ("lint", "comments", "source-chars")
        }
        self.assertNotIn("straight/versions/default.eld", selected["lint"])
        self.assertNotIn("straight/versions/default.eld", selected["comments"])
        self.assertIn("straight/versions/default.eld", selected["source-chars"])

    def test_plain_data_formats_are_config(self) -> None:
        languages = dict.fromkeys(PLAIN_DATA_PATHS, "plain-data") | {".env": None}
        for path in languages:
            self.add_file(path, "")
        config = load_config(self.repo)
        _, classes, violations = files.Inventory(self.repo, config).classify()
        for path, language in languages.items():
            with self.subTest(path=path):
                self.assertEqual(classes.get(path), "config")
                self.assertEqual(classes.languages[path], language)
                self.assertNotIn(path, classes.code_paths)
        self.assertEqual(violations, [])

    def test_plain_data_formats_are_selected_as_data_not_as_code(self) -> None:
        for path in PLAIN_DATA_PATHS:
            self.add_file(path, 'root = "/home/alice"\n\x1b\n')
        self.write_config(BASE_CONFIG + """
[checks.lint]
adapter = "lint"
[checks.comments]
adapter = "comments"
[checks.source-chars]
adapter = "source_chars"
[checks.path-scope]
adapter = "path_scope"
""")
        result, document = self.run_json("--only", "source-chars", "path-scope")
        self.assertEqual(result.returncode, 1, output(result))
        for name in ("source-chars", "path-scope"):
            findings = report_rows(self.check_by_id(document, name), "findings")
            self.assertCountEqual(
                [report_text(row, "measurement", "path") for row in findings], PLAIN_DATA_PATHS,
            )
        config = load_config(self.repo)
        paths, classes, violations = files.Inventory(self.repo, config).classify()
        self.assertEqual(violations, [])
        drivers = adapters.language_drivers()
        for name in ("lint", "comments"):
            selected, _ = files.select_files(config, config.checks[name], paths, classes, drivers)
            self.assertFalse(set(PLAIN_DATA_PATHS).intersection(selected), name)

    def test_plain_data_formats_keep_shebang_and_location_precedence(self) -> None:
        self.add_file("script.txt", "#!/usr/bin/env python3\nprint('code')\n")
        self.add_file("mystery.patch", "#!/usr/bin/env mystery\n")
        self.add_file("README.txt", "Notes\n")
        self.add_file("LICENSE.txt", "Licence\n")
        self.add_file("tests/data.conf", "key = value\n")
        config = load_config(self.repo)
        _, classes, violations = files.Inventory(self.repo, config).classify()
        self.assertEqual([violation.subject for violation in violations], ["mystery.patch"])
        self.assertIsNone(classes.get("mystery.patch"))
        expected = {
            "script.txt": ("python", "python", True),
            "README.txt": ("doc", "plain-data", False),
            "LICENSE.txt": ("doc", "plain-data", False),
            "tests/data.conf": ("fixture", "plain-data", False),
        }
        self.assertEqual(
            {
                path: (classes.get(path), classes.languages.get(path), path in classes.code_paths)
                for path in expected
            },
            expected,
        )

    def test_ordinary_files_of_no_known_kind_are_classified_other(self) -> None:
        ordinary: dict[str, str | bytes] = {
            "versions": "version=1\n",
            "versions.env.bak": "version=1\n",
            "CHANGELOG": "Changes\n",
            "NEWS": "News\n",
            "CHANGELOG.0": "Old changes\n",
            ".github/PULL_REQUEST_TEMPLATE": "Describe the change.\n",
            "docs/htmlxref.cnf": "htmlxref\n",
            "Makefile.am": "SUBDIRS = src\n",
            "configure.ac": "AC_INIT([demo], [1])\n",
            "Cask": "(source gnu)\n",
            "py.typed": "",
            "manual.texi": "@chapter One\n",
            "logo.png": b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR",
            "libdemo.so": b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8,
        }
        for path, content in ordinary.items():
            self.add_file(path, content)
        (self.repo / "libdemo.so").chmod(0o755)
        result, document = self.run_json("--only", "smoke")
        self.assertEqual(result.returncode, 0, output(result))
        inventory = self.check_by_id(document, "inventory")
        self.assertEqual(inventory["outcome"], "pass")
        rows = {
            row["path"]: row
            for row in report_rows(inventory, "measurement", "inventory")
        }
        for path in ordinary:
            with self.subTest(path=path):
                self.assertEqual(rows[path]["class"], "other")
                self.assertIs(rows[path]["code"], expr2=False)
        other = report_object(document, "classes", "other")
        self.assertIs(other["code"], expr2=False)
        self.assertEqual(other["checks"], [])

    def test_valid_inventory_passes(self) -> None:
        self.add_file("b.py", "print('b')\n")
        result = self.run_qg("inventory")
        text = output(result)
        self.assertEqual(result.returncode, 0, text)
        self.assertIn("inventory: 5 files classified", result.stdout)

    def test_list_class_prints_one_file_per_line(self) -> None:
        self.add_file("b.py", "print('b')\n")
        result = self.run_qg("inventory", "--list", "python")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(result.stdout, "a.py\nb.py\n")

    def test_inventory_prints_only_the_summary_with_ruff_ignores(self) -> None:
        self.write_config(BASE_CONFIG + '\n[checks.lint]\nadapter = "lint"\n')
        self.add_file("ruff.toml", '[lint]\nper-file-ignores = { "a.py" = ["I001"] }\n')
        result = self.run_qg("inventory")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(result.stdout, "inventory: 5 files classified\n")

    def test_inventory_refuses_the_removed_listing_option(self) -> None:
        result = self.run_qg("inventory", "--listing")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(result.stdout, "")
        self.assertIn("unrecognized arguments: --listing", result.stderr)

    def test_list_unknown_class_exits_2(self) -> None:
        result = self.run_qg("inventory", "--list", "mystery")
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertIn("unknown class 'mystery'", text)

    def test_unknown_class_is_reported_before_file_enumeration(self) -> None:
        (self.repo / ".git" / "index").write_bytes(b"corrupt index\n")
        result = self.run_qg("inventory", "--list", "missing")
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertEqual(
            result.stderr,
            "inventory: unknown class 'missing'; "
            "known classes: "
            "bash, bash-test, c, c-header, c-header-test, c-test, ci, clojure, clojure-test, "
            "config, cpp, cpp-test, csharp, csharp-test, doc, elixir, elixir-test, erlang, "
            "erlang-test, fish, fish-test, fixture, go, go-test, haskell, haskell-test, java, java-test, "
            "javascript, javascript-test, jsx, jsx-test, kotlin, kotlin-test, lisp, lisp-test, "
            "lua, lua-test, ocaml, ocaml-test, other, perl, perl-test, php, php-test, python, "
            "python-test, r, r-test, ruby, ruby-test, rust, rust-test, scala, scala-test, sql, "
            "sql-test, submodule, swift, swift-test, tsx, tsx-test, typescript, typescript-test\n",
        )
        self.assertEqual(result.stdout, "")

    def test_list_known_but_empty_class_prints_nothing(self) -> None:
        result = self.run_qg("inventory", "--list", "lisp")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(result.stdout, "")

    def test_convention_table_classifies_files_by_location_name_and_language(self) -> None:
        expected = {
            "tests/test_case.py": ("python-test", True),
            "pkg/test_widget.py": ("python-test", True),
            "pkg/widget_test.py": ("python-test", True),
            "pkg/testdiscovery.py": ("python-test", True),
            "pkg/conftest.py": ("python-test", True),
            "pkg/cases-test.el": ("lisp-test", True),
            "pkg/cases-tests.el": ("lisp-test", True),
            "pkg/helper.py": ("python", True),
            "scripts/launch": ("bash", True),
            "tests/input.txt": ("fixture", False),
            ".github/workflows/check.yml": ("ci", False),
            "README.md": ("doc", False),
            "LICENSE": ("doc", False),
            "NOTICE.txt": ("doc", False),
            "settings.json": ("config", False),
            "Makefile": ("config", False),
            ".editorconfig": ("config", False),
        }
        for path in expected:
            self.add_file(path, "#!/bin/sh\ntrue\n" if path == "scripts/launch" else "")
        result, document = self.run_json("--only", "smoke")
        self.assertEqual(result.returncode, 0, output(result))
        rows = {
            row["path"]: (row["class"], row["code"])
            for row in report_rows(self.check_by_id(document, "inventory"), "measurement", "inventory")
        }
        self.assertEqual({path: rows[path] for path in expected}, expected)

    def test_file_content_code_is_never_classified_as_other_kind(self) -> None:
        paths = (
            "README.md", "docs/guide.md", "tests/note.txt", ".github/workflows/check.yml",
        )
        for path in paths:
            self.add_file(path, "#!/usr/bin/env python3\nprint('code')\n")
        self.commit_all()
        from quality_gate import survey

        _, classes = survey._survey_inventory(self.repo)
        self.assertEqual(
            {path: classes[path] for path in paths},
            {
                "README.md": "python",
                "docs/guide.md": "python",
                "tests/note.txt": "python-test",
                ".github/workflows/check.yml": "python",
            },
        )

    def test_unknown_shebang_document_is_unclassified(self) -> None:
        self.add_file("docs/notes.md", "#!/usr/bin/env mystery\n")
        self.add_file("broken", "#!\n")
        result = self.run_qg("inventory")
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        self.assertIn("docs/notes.md: unclassified", result.stderr)
        self.assertIn("unknown interpreter 'mystery'", result.stderr)
        self.assertIn("broken: unclassified (unknown interpreter '#!'", result.stderr)

    def test_unclassified_file_fails(self) -> None:
        self.add_file("mystery.txt", "#!/usr/bin/env fish\n")
        result = self.run_qg("inventory")
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        self.assertIn("mystery.txt", text)
        self.assertIn("unclassified", text)
        self.assertIn("unknown interpreter 'fish'", text)

    def test_executable_file_of_no_known_kind_fails_by_kind(self) -> None:
        path = self.add_file("launch", "echo hello\n")
        path.chmod(0o755)
        result = self.run_qg("inventory")
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        self.assertIn("launch", text)
        self.assertIn("unclassified", text)
        self.assertIn("executable file of no known code language", text)

    def test_shebang_detection_needs_no_patterns(self) -> None:
        self.add_file("script", "#!/bin/sh\necho hi\n")
        result = self.run_qg("inventory", "--list", "bash")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(result.stdout, "script\n")

    def test_a_blob_is_classified_like_its_file(self) -> None:
        content = "#!/usr/bin/env --debug python3\nprint(1)\n"
        self.add_file("example.py", content)

        def error_text(call: Callable[[], object]) -> str:
            try:
                call()
            except policy.GateError as error:
                return f"GateError: {error}"
            except TypeError as error:
                return f"TypeError: {error}"
            return "no error"

        disk = error_text(lambda: files.Source.of_file(self.repo / "example.py"))
        blob = error_text(lambda: files.Source.of_blob("example.py", content.encode()))
        self.assertIn("'--debug'", disk)
        self.assertIn("'--debug'", blob)
        self.assertTrue(disk.startswith("GateError: "), disk)
        self.assertTrue(blob.startswith("GateError: "), blob)

    def test_inventory_alone_decides_code(self) -> None:
        result, document = self.run_json("--only", "smoke")
        self.assertEqual(result.returncode, 0, output(result))
        inventory = self.check_by_id(document, "inventory")
        code = {row["path"] for row in report_rows(inventory, "measurement", "inventory") if row["code"]}
        self.assertIn("a.py", code)
        self.assertNotIn("README.md", code)

    def test_shebang_interpreter_skips_env_options_and_assignments(
        self,
    ) -> None:
        self.assertEqual(
            files._shebang_interpreter("#!/usr/bin/env -S python3 -u"),
            "python3",
        )
        self.assertEqual(
            files._shebang_interpreter("#!/usr/bin/env -u VAR python3"),
            "python3",
        )
        self.assertEqual(
            files._shebang_interpreter("#!/usr/bin/env VAR=1 bash"),
            "bash",
        )
        self.assertEqual(files._shebang_interpreter("#!/bin/sh -e"), "sh")
        self.assertIsNone(files._shebang_interpreter("#!/usr/bin/env -i"))
        self.assertIsNone(files._shebang_interpreter("not a shebang"))

    def test_env_interpreter_scan_returns_the_first_command(self) -> None:
        self.assertEqual(
            files._env_interpreter(["-S", "python3", "-u"]), "python3"
        )
        self.assertEqual(
            files._env_interpreter(["-u", "VAR", "python3"]), "python3"
        )
        self.assertEqual(files._env_interpreter(["VAR=1", "bash"]), "bash")
        self.assertIsNone(files._env_interpreter(["-i"]))
        self.assertIsNone(files._env_interpreter([]))

    def test_code_file_by_shebang_in_code_class_passes(self) -> None:
        self.add_file("script", "#!/usr/bin/env python3\nprint('x')\n")
        result = self.run_qg("inventory")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn("inventory: 5 files classified", result.stdout)

    def test_a_fifo_is_rejected(self) -> None:
        self.track_fifo()
        result = self.run_qg("inventory")
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        self.assertIn("pipe", text)
        self.assertIn("unsupported file type FIFO", text)

    def test_a_socket_is_rejected(self) -> None:
        self.add_file("sock", "regular\n")
        self.git("add", "sock")
        (self.repo / "sock").unlink()
        os.mknod(self.repo / "sock", stat.S_IFSOCK | 0o600)
        result = self.run_qg("inventory")
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        self.assertIn("sock", text)
        self.assertIn("unsupported file type socket", text)

    def test_an_untracked_metadata_shaped_name_is_its_own_file(self) -> None:
        name = "160000 " + "1" * 40 + " 0\tREADME.md"
        self.add_file(name, "x\n")
        entries = files.Repository(self.repo).entries()
        paths = [entry.path for entry in entries]
        self.assertIn(name, paths)
        self.assertEqual(paths.count("README.md"), 1)
        for entry in entries:
            if entry.path == name:
                self.assertFalse(entry.gitlink)

    def _inventory_after_deletion(
        self, *, staged: bool
    ) -> subprocess.CompletedProcess[str]:
        self.add_file("gone.md", "# gone\n")
        self.git("add", "gone.md")
        (self.repo / "gone.md").unlink()
        if staged:
            self.git("add", "-u", "gone.md")
        return self.run_qg("inventory")

    def test_a_deletion_is_not_enumerated(self) -> None:
        for staged in (False, True):
            with self.subTest(staged=staged):
                result = self._inventory_after_deletion(staged=staged)
                text = output(result)
                self.assertEqual(result.returncode, 0, text)
                self.assertNotIn("gone.md", text)
                self.assertIn("inventory: 4 files classified", result.stdout)

    def test_a_replaced_worktree_entry_is_not_a_deletion(self) -> None:
        self.add_file("gone.md", "# gone\n")
        self.git("add", "gone.md")
        (self.repo / "gone.md").unlink()
        (self.repo / "gone.md").mkdir()
        result = self.run_qg("inventory")
        text = output(result)
        self.assertEqual(result.returncode, 0, text)
        self.assertIn("gone.md", [entry.path for entry in files.Repository(self.repo).entries()])

    def test_shebang_reads_are_bounded(self) -> None:
        path = self.repo / "long-shebang"
        path.write_text(
            "#!/usr/bin/env python3\n" + "x" * 100000 + "\n",
            encoding="utf-8",
        )
        line = files._shebang_line(path)
        self.assertTrue(line.startswith("#!/usr/bin/env python3"))
        self.assertLessEqual(len(line.encode("utf-8")), files._SHEBANG_LIMIT)

    def test_selection_never_selects_a_submodule_for_any_registered_adapter(self) -> None:
        self.git(
            "update-index",
            "--add",
            "--cacheinfo",
            "160000,1111111111111111111111111111111111111111,"
            "code-quality-gate",
        )
        config = load_config(self.repo)
        paths, classes, violations = files.Inventory(self.repo, config).classify()
        self.assertEqual(violations, [])
        self.assertEqual(classes["code-quality-gate"], "submodule")
        drivers = adapters.language_drivers()
        for name, descriptor in adapters.ADAPTERS.items():
            check = policy.CheckDef(
                id=name,
                adapter=name,
                metric_version="",
                evidence=(),
                spec=None,
                threshold=None,
                descriptor=descriptor,
            )
            selected, selected_classes = files.select_files(
                config, check, paths, classes, drivers,
            )
            with self.subTest(adapter=name):
                self.assertNotIn("code-quality-gate", selected)
                self.assertNotIn("submodule", selected_classes)

    def test_gitlink_is_never_opened_and_is_a_submodule(self) -> None:
        self.git(
            "update-index",
            "--add",
            "--cacheinfo",
            "160000,1111111111111111111111111111111111111111,"
            "code-quality-gate",
        )
        result = self.run_qg("inventory", "--list", "submodule")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(result.stdout, "code-quality-gate\n")

    def test_a_gitlink_stage_excludes_the_path_from_shebang_reads(self) -> None:
        self.add_file("script", "#!/bin/sh\necho hi\n")
        self.git("add", "script")
        blob = self.git("hash-object", "-w", "script").stdout.strip()
        self.git("update-index", "--force-remove", "script")
        info = (
            f"100644 {blob} 1\tscript\n"
            f"160000 {'1' * 40} 2\tscript\n"
        )
        subprocess.run(
            ["git", "update-index", "--index-info"],
            cwd=self.repo,
            env=self.env(),
            input=info,
            text=True,
            capture_output=True,
            check=True,
        )
        result = self.run_qg("inventory")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(result.stderr, "")

    def test_gate_submodule_passes_the_quick_start_inventory(self) -> None:
        source = self.base / "gate-source"
        source.mkdir()
        env = self.env()
        subprocess.run(
            ["git", "init", "-q", "-b", "main"],
            cwd=source,
            env=env,
            check=True,
        )
        (source / "qg.py").write_text("# gate\n", encoding="utf-8")
        subprocess.run(
            ["git", "add", "qg.py"], cwd=source, env=env, check=True
        )
        subprocess.run(
            ["git", "commit", "-q", "-m", "gate"],
            cwd=source,
            env=env,
            check=True,
        )
        self.git(
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            "-q",
            str(source),
            "code-quality-gate",
        )
        result = self.run_qg("inventory")
        self.assertEqual(result.returncode, 0, output(result))
        hygiene = self.run_qg("hygiene")
        self.assertEqual(hygiene.returncode, 0, output(hygiene))

    def test_every_violation_is_printed(self) -> None:
        self.add_file("mystery.txt", "#!/usr/bin/env mystery\n")
        executable = self.add_file("other.zzz", "x\n")
        executable.chmod(0o755)
        result = self.run_qg("inventory")
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        self.assertIn("mystery.txt: unclassified", text)
        self.assertIn("other.zzz: unclassified", text)
        self.assertIn("executable file of no known code language", text)

    def test_enumeration_failure_fails_inventory(self) -> None:
        env = self.fake_git_failing_ls_files()
        result = self.run_qg("inventory", env=env)
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        self.assertIn("file enumeration failed", text)
        self.assertIn("simulated enumeration failure", text)

    def test_repo_must_be_top_level_of_work_tree(self) -> None:
        subdirectory = self.repo / "sub"
        subdirectory.mkdir()
        result = self.run_qg("inventory", repo=subdirectory)
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertIn("expected the top level of a git work tree", text)

    def test_repo_must_be_a_git_work_tree(self) -> None:
        plain = self.base / "plain"
        plain.mkdir()
        result = self.run_qg("inventory", repo=plain)
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertIn("expected the top level of a git work tree", text)

    def test_a_repo_path_that_cannot_be_resolved_exits_two_and_names_it(self) -> None:
        missing = self.base / "missing"
        result = self.run_qg("inventory", repo=missing)
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertEqual(result.stdout, "")
        self.assertIn("expected the top level of a git work tree", text)
        self.assertIn(str(missing), text)

    def test_a_repo_path_that_is_not_a_directory_exits_two(self) -> None:
        ordinary = self.add_file("ordinary.txt", "x\n")
        result = self.run_qg("inventory", repo=ordinary)
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertEqual(result.stdout, "")
        self.assertIn("got a non-directory", text)

    def test_a_top_level_that_cannot_be_resolved_still_names_it(self) -> None:
        subdirectory = self.repo / "sub"
        subdirectory.mkdir()
        unresolved = self.base / "gone"
        with mock.patch.object(files.Repository, "_toplevel", return_value=str(unresolved)):
            with self.assertRaises(files.UsageError) as raised:
                files.Repository.resolve(str(subdirectory))
        self.assertEqual(
            str(raised.exception),
            f"{subdirectory.resolve()}: expected the top level of a git work "
            f"tree, got {unresolved}",
        )

    def test_default_repo_is_the_current_directory(self) -> None:
        result = self.run_qg("inventory", include_repo=False, cwd=self.repo)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn("inventory: 4 files classified", result.stdout)

    def test_missing_config_exits_2(self) -> None:
        self.config_path.unlink()
        result = self.run_qg("inventory")
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertIn("quality-gate.toml", text)
        self.assertIn("expected", text)
        self.assertIn("missing", text)

    def test_invalid_toml_exits_2(self) -> None:
        self.write_config("[code\n")
        result = self.run_qg("inventory")
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertIn("quality-gate.toml", text)
        self.assertIn("valid TOML", text)

    def test_missing_code_section_is_accepted(self) -> None:
        self.write_config(BASE_CONFIG)
        result = self.run_qg("inventory")
        text = output(result)
        self.assertEqual(result.returncode, 0, text)
        self.assertIn("files classified", text)

    def test_code_table_is_refused(self) -> None:
        for name, table in (
            ("empty lists", 'patterns = []\nshebangs = []\n'),
            ("patterns not a list", 'patterns = "*.py"\nshebangs = ["python*"]\n'),
            ("pattern not a string", 'patterns = [1]\nshebangs = ["python*"]\n'),
            ("patterns missing", 'shebangs = ["python*"]\n'),
            ("shebangs missing", 'patterns = ["*.py"]\n'),
            ("shebang not a string", 'patterns = ["*.py"]\nshebangs = [1]\n'),
        ):
            with self.subTest(name=name):
                self.write_config(f"{BASE_CONFIG}\n[code]\n{table}")
                result = self.run_qg("inventory")
                text = output(result)
                self.assertEqual(result.returncode, 2, text)
                self.assertIn("top-level key 'code'", text)
                self.assertIn("inventory alone decides", text)

    def test_hygiene_max_bytes_wrong_type_exits_2(self) -> None:
        self.write_config(BASE_CONFIG + '\n[hygiene]\nmax_bytes = "big"\n')
        result = self.run_qg("hygiene")
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertIn("hygiene.max_bytes", text)
        self.assertIn("expected an integer", text)

    def test_hygiene_max_bytes_negative_exits_2(self) -> None:
        self.write_config(BASE_CONFIG + "\n[hygiene]\nmax_bytes = -1\n")
        result = self.run_qg("hygiene")
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertIn("hygiene.max_bytes", text)
        self.assertIn(">= 0", text)

    def test_other_invalid_config_values_exit_2(self) -> None:
        cases = [
            (
                "code table is refused",
                'schema = 2\ncode = "x"\n',
                "top-level key 'code'",
            ),
            (
                "hygiene is not a table",
                'hygiene = "x"\n' + BASE_CONFIG,
                "hygiene:",
            ),
        ]
        for name, config, key in cases:
            with self.subTest(name=name):
                self.write_config(config)
                result = self.run_qg("inventory")
                text = output(result)
                self.assertEqual(result.returncode, 2, text)
                self.assertIn(key, text)
                self.assertIn("expected", text)

    def test_check_min_tokens_zero_exits_2(self) -> None:
        self.write_config(
            BASE_CONFIG
            + '\n[checks.bad]\nadapter = "clones"\n'
            'min_tokens = 0\n'
        )
        result = self.run_qg("inventory")
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertIn("checks.bad.min_tokens", text)
        self.assertIn(">= 1", text)

    def test_check_without_baseline_is_accepted(self) -> None:
        self.write_config(
            BASE_CONFIG
            + '\n[checks.bad]\nadapter = "clones"\n'
            'min_tokens = 50\n'
            'reasons.min_tokens = "exercise the standard minimum clone size"\n'
        )
        result = self.run_qg("inventory")
        text = output(result)
        self.assertEqual(result.returncode, 0, text)
        self.assertNotIn("checks.bad.baseline", text)

    def test_check_unknown_key_exits_2(self) -> None:
        self.write_config(
            BASE_CONFIG
            + '\n[checks.bad]\nadapter = "source_chars"\n'
            'extra = 1\n'
        )
        result = self.run_qg("inventory")
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertIn("checks.bad.extra", text)
        self.assertIn("allowed keys", text)

    def test_no_command_exits_2(self) -> None:
        result = self.run_qg(include_repo=False)
        self.assertEqual(result.returncode, 2, output(result))

    def test_unknown_command_exits_2(self) -> None:
        result = self.run_qg("frobnicate")
        self.assertEqual(result.returncode, 2, output(result))


if __name__ == "__main__":
    unittest.main()


class ExactWorktreeLinkTests(FixtureCase):
    def test_read_link_uses_the_link_spelling_and_refuses_symlink_parents(self) -> None:
        from quality_gate import files

        (self.repo / "link").symlink_to("missing")
        self.assertEqual(files.Repository(self.repo)._link("link"), b"missing")
        folder = self.repo / "dir"
        folder.mkdir()
        (folder / "inner").symlink_to("another")
        (self.repo / "alias").symlink_to("dir")
        with self.assertRaises(OSError):
            files.Repository(self.repo)._link("alias/inner")
