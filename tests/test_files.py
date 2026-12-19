"""Tests for interpreter detection and module directories in inventory."""
from __future__ import annotations

import errno
import importlib
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from support import BASE_CONFIG, FixtureCase, output, with_clones
from quality_gate.adapters import load_config
from quality_gate.policy import Config, ConfigError, GateError, UsageError

__all__ = ()
ALLOWED_CLASSIFICATIONS = (
    "allowance 47b870833d9e41435fba8d08037de0b3f5d9e57c67551f610365cd4688baa544 "
    "classification rule *.toml:config\n"
    "allowance 8e58c1a51c6141bea9f6421f71a24531ec6624755e1a725d45e7c438b8f2a475 "
    "classification rule *.md:doc\n"
    "allowance e6f6ef279e6112fe1ddfecdf48d0576422f3319bf4877fbf5ac8c3f1034589da "
    "classification rule .gitignore:config\n"
)

files = importlib.import_module("quality_gate.files")
policy = importlib.import_module("quality_gate.policy")


class InterpreterLanguageTests(unittest.TestCase):
    def test_interpreter_language_ignores_version_suffixes(self) -> None:
        cases = (
            ("bash", "bash"),
            ("sh", "bash"),
            ("python3.12", "python"),
            ("python3", "python"),
            ("emacs", "lisp"),
            ("/usr/bin/bash", None),
            ("git", None),
            ("pytest", None),
        )
        for command, expected in cases:
            with self.subTest(command=command):
                self.assertEqual(files.SourceLanguage.of_interpreter(command), expected)


class ShebangParserTests(unittest.TestCase):
    def test_env_options_before_bash(self) -> None:
        for arguments in (
            "-S bash",
            "--split-string bash",
            "-u NAME bash",
            "--unset=NAME bash",
            "-i bash",
            "--ignore-environment bash",
            "- bash",
            "-C /some/dir bash",
            "--chdir=/some/dir bash",
            "NAME=VALUE bash",
            "-- bash",
            "-- NAME=VALUE bash",
        ):
            with self.subTest(arguments=arguments):
                self.assertEqual(
                    files._shebang_interpreter(f"#!/usr/bin/env {arguments}"),
                    "bash",
                )

    def test_env_parses_options_in_the_split_string(self) -> None:
        for arguments in (
            "-S -u NAME bash",
            "--split-string -C /some/dir bash",
            "-S -C 'some dir' bash",
            '-S --chdir="some dir" bash',
        ):
            with self.subTest(arguments=arguments):
                self.assertEqual(
                    files._shebang_interpreter(f"#!/usr/bin/env {arguments}"),
                    "bash",
                )

    def test_env_splits_whitespace_inside_an_argument(self) -> None:
        self.assertEqual(files._env_interpreter(["-S", "-u\tNAME  bash"]), "bash")
        self.assertEqual(files._env_interpreter(["--split-string", "-C 'some dir' bash"]), "bash")

    def test_env_option_terminator_allows_a_command_starting_with_dash(self) -> None:
        self.assertEqual(files._shebang_interpreter("#!/usr/bin/env -- -bash"), "-bash")

    def test_env_returns_no_interpreter_when_an_option_has_no_argument(self) -> None:
        self.assertIsNone(files._shebang_interpreter("#!/usr/bin/env -u"))


class ShebangInventoryTests(FixtureCase):
    def test_env_shebang_overrides_python_suffix(self) -> None:
        self.add_file("a.py", "#!/usr/bin/env -S -u NAME bash\ntrue\n")
        config = load_config(self.repo)
        _, classes, violations = files.Inventory(self.repo, config).classify()
        self.assertEqual(violations, [])
        self.assertEqual(classes.languages["a.py"], "bash")

    def test_env_unknown_option_fails_inventory(self) -> None:
        self.add_file("a.py", "#!/usr/bin/env -S --unknown=NAME bash\ntrue\n")
        result = self.run_qg("inventory")
        self.assertEqual(result.returncode, 1, output(result))
        self.assertIn("a.py: unsupported shebang env option '--unknown=NAME'", result.stderr)

    def test_clones_selects_source_in_a_non_code_class_that_lists_no_check(self) -> None:
        self.write_config(with_clones().replace('class = "python"', 'class = "doc"', 1))
        try:
            config: Config | None = load_config(self.repo)
        except ConfigError:
            config = None
        self.assertIsNotNone(config)
        assert config is not None
        paths, classes, _ = files.Inventory(self.repo, config).classify()
        self.assertEqual(
            files.select_files(config, config.checks["clones"], paths, classes), (["a.py"], ["doc"]),
        )


class ModuleDirectoryInventoryTests(FixtureCase):
    def test_code_outside_modules_names_each_file_and_all_declared_modules(self) -> None:
        self.write_config('module_dirs = ["src", "tools"]\n' + BASE_CONFIG)
        self.add_file("src/README.md", "# Source\n")
        self.add_file("tools/README.md", "# Tools\n")
        self.add_file("tools-extra/run.py", "print('outside')\n")
        self.git("add", "src", "tools", "tools-extra")
        result = self.run_qg("inventory")
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(
            result.stderr,
            "inventory: inventory/misplaced-code: a.py: code file outside declared module directories "
            "('src', 'tools')\n"
            "inventory: inventory/misplaced-code: tools-extra/run.py: "
            "code file outside declared module directories ('src', 'tools')\n"
            + ALLOWED_CLASSIFICATIONS,
        )

    def test_code_in_nested_module_passes_with_non_code_at_root(self) -> None:
        self.write_config('module_dirs = ["src/core", "src"]\n' + BASE_CONFIG)
        self.add_file("src/core/a.py", self.read_file("a.py"))
        (self.repo / "a.py").unlink()
        self.add_file("tools.lock.toml", "")
        self.git("add", "src")
        result = self.run_qg("inventory", "--list", "python")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(result.stdout, "src/core/a.py\n")

    def test_unused_module_requires_a_tracked_file(self) -> None:
        self.write_config('module_dirs = ["src", "lib"]\n' + BASE_CONFIG)
        self.add_file("src/a.py", self.read_file("a.py"))
        (self.repo / "a.py").unlink()
        self.add_file("lib/README.md", "# Untracked\n")
        self.add_file("library/README.md", "# Tracked\n")
        self.git("add", "src", "library")
        result = self.run_qg("inventory")
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(
            result.stderr,
            "inventory: inventory/unused-module-directory: "
            "module_dirs: unused module directory 'lib' (contains no tracked file)\n"
            + ALLOWED_CLASSIFICATIONS,
        )

    def test_omitting_module_dirs_preserves_inventory(self) -> None:
        self.write_config('module_dirs = []\n' + BASE_CONFIG)
        result = self.run_qg("inventory")
        self.assertEqual(result.returncode, 1, output(result))
        self.assertIn("a.py: code file outside declared module directories (none)", result.stderr)
        self.write_config()
        result = self.run_qg("inventory")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(result.stdout, "inventory: 4 files match 4 rules\n" + ALLOWED_CLASSIFICATIONS)
        self.assertEqual(result.stderr, "")

    def test_unclassified_shebang_code_outside_module_also_fails_placement(self) -> None:
        self.write_config('module_dirs = ["src"]\n' + BASE_CONFIG)
        self.add_file("scripts/run", "#!/bin/sh\ntrue\n")
        config = load_config(self.repo)
        entries = [files._GitFile("scripts/run", None)]
        validator = files._InventoryValidator(
            self.repo, config, entries, [], [0] * len(config.rules), {}, set()
        )
        validator._classify_files()
        validator._check_module_placement({"scripts/run"}, ("src",))
        self.assertEqual(
            list(map(str, validator.violations)),
            [
                "inventory/unclassified-file: scripts/run: unclassified (no rule matches)",
                "inventory/misplaced-code: scripts/run: "
                "code file outside declared module directories ('src')",
            ],
        )


class FileHelperContractTests(unittest.TestCase):
    def test_known_names_joins_names_or_reports_none(self) -> None:
        self.assertEqual(files._known_names(["python", "test"]), "python, test")
        self.assertEqual(files._known_names([]), "none")

    def test_read_regular_at_reads_bytes_and_reports_invalid_entries(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sample = root / "sample.txt"
            sample.write_bytes(b"content")
            pipe = root / "pipe"
            os.mkfifo(pipe)
            link = root / "link"
            link.symlink_to(sample)
            parent = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                self.assertEqual(
                    files._read_regular_at(
                        parent, "sample.txt", path=sample, nonregular="expected a regular file",
                    ),
                    b"content",
                )
                with self.assertRaisesRegex(GateError, "expected a regular file"):
                    files._read_regular_at(
                        parent, "pipe", path=pipe, nonregular="expected a regular file",
                    )
                with self.assertRaises(OSError) as refused:
                    files._read_regular_at(
                        parent, "link", path=link, nonregular="expected a regular file",
                    )
                self.assertEqual(refused.exception.errno, errno.ELOOP)
            finally:
                os.close(parent)

    def test_read_regular_at_records_a_failed_read_that_its_caller_handles(self) -> None:
        stream = mock.MagicMock()
        stream.fileno.return_value = 9
        stream.read.side_effect = OSError(errno.EIO, "read failed")
        stream.__enter__.return_value = stream
        with (
            mock.patch.object(files.os, "open", return_value=9),
            mock.patch.object(files.os, "fstat", return_value=mock.Mock(st_mode=stat.S_IFREG)),
            mock.patch.object(files.os, "fdopen", return_value=stream),
            self.assertRaisesRegex(files._InputError, "expected a readable file, got "),
            files.ReadRecord().complete(),
        ):
            with self.assertRaisesRegex(files._InputError, "expected a readable file, got "):
                files._read_regular_at(
                    0, "sample.txt", path=Path("/fixture/sample.txt"),
                    nonregular="expected a regular file",
                )

    def test_selected_link_source_reads_target_shebang_or_reports_no_language(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            script = root / "tool"
            script.write_text("#!/usr/bin/env python3\n", encoding="utf-8")
            link = root / "link"
            link.symlink_to(script)
            selection = files.Source._of_link(link)
            self.assertEqual((selection.language, selection.code), ("python", True))
            dangling = root / "dangling"
            dangling.symlink_to(root / "missing")
            missing = files.Source._of_link(dangling)
            self.assertEqual((missing.language, missing.code), (None, False))
            (root / "folder").mkdir()
            directory_link = root / "folder-link"
            directory_link.symlink_to(root / "folder")
            folder = files.Source._of_link(directory_link)
            self.assertEqual((folder.language, folder.code), (None, False))

    def test_resolve_preflight_scope_sets_commit_and_changed_paths_or_requires_a_base(self) -> None:
        root = Path("/fixture")
        scope = files.CheckScope(
            files.CheckScope.PREFLIGHT,
            judged=files.DiffBaseOverride(base=files.DiffBase("abc123", "--diff-base")),
        )
        with mock.patch.object(files, "_scope_paths", return_value=frozenset({"a.py"})) as scope_paths:
            scope._resolve_preflight(files.Repository(root), "abc123")
        self.assertEqual(scope.commit, "abc123")
        self.assertEqual(scope.changed, frozenset({"a.py"}))
        scope_paths.assert_called_once_with(
            files.Repository(root), "abc123",
            "check: --preflight --diff-base 'abc123': changed-file selection",
        )
        broken = files.CheckScope(
            files.CheckScope.PREFLIGHT, judged=files.DiffBaseOverride(error=ConfigError("bad base")),
        )
        with self.assertRaisesRegex(UsageError, "bad base"):
            broken._resolve_preflight(files.Repository(root), None)

    def test_unresolved_scope_sets_the_reason_or_reports_an_explicit_base(self) -> None:
        automatic = files.CheckScope(files.CheckScope.TARGETED, "missing-ref")
        automatic._unresolved(None, "got no such revision")
        self.assertEqual(
            automatic.reason, "scope base unavailable: 'missing-ref' got no such revision",
        )
        explicit = files.CheckScope(files.CheckScope.TARGETED, "main")
        with self.assertRaisesRegex(
            UsageError, "check: --base 'bad': expected an existing commit, got no such revision",
        ):
            explicit._unresolved("bad", "got no such revision")
