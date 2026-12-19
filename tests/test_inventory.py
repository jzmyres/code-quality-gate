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

from support import BASE_CONFIG, GATE, FixtureCase, output
from quality_gate.adapters import load_config
from quality_gate.files import _GitFile, _InventoryValidator
from quality_gate.policy import Config

__all__ = ()

sys.path.insert(0, str(GATE))
files = importlib.import_module("quality_gate.files")
policy = importlib.import_module("quality_gate.policy")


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
        self.write_config(BASE_CONFIG + "".join(
            f'\n[[rule]]\npattern = "{path}"\nclass = "config"\nreason = "configuration input"\n'
            for path in expected if path != "b.toml"
        ))
        config = load_config(self.repo)
        _, classes, _ = files.Inventory(self.repo, config).classify()
        self.assertEqual({path: classes.languages[path] for path in expected}, expected)

    def test_valid_inventory_passes(self) -> None:
        self.add_file("b.py", "print('b')\n")
        result = self.run_qg("inventory")
        text = output(result)
        self.assertEqual(result.returncode, 0, text)
        self.assertIn("inventory: 5 files match 4 rules", result.stdout)

    def test_list_class_prints_one_file_per_line(self) -> None:
        self.add_file("b.py", "print('b')\n")
        result = self.run_qg("inventory", "--list", "python")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(result.stdout, "a.py\nb.py\n")

    def test_inventory_validator_is_the_one_validation_owner(self) -> None:
        self.write_config(
            BASE_CONFIG.replace('class = "python"', 'class = "mystery"')
        )
        config = load_config(self.repo)
        entries, violations = files._reject_special_files(
            self.repo, files.Repository(self.repo).entries()
        )
        validator = files._InventoryValidator(
            self.repo,
            config,
            entries,
            violations,
            [0] * len(config.rules),
            {},
            {entry.path for entry in entries if entry.gitlink},
        )
        names, classes, reported = validator.validate()
        self.assertIn("a.py", names)
        self.assertNotIn("a.py", classes)
        self.assertEqual(
            list(map(str, reported)),
            [
                "inventory/unknown-class: rule[0] (pattern '*.py'): unknown class 'mystery' "
                "(known classes: config, doc, python)"
            ],
        )

    def inventory_validator(
        self, config: Config, entries: list[_GitFile] | None = None
    ) -> _InventoryValidator:
        entries = [] if entries is None else entries
        return _InventoryValidator(
            self.repo,
            config,
            entries,
            [],
            [0] * len(config.rules),
            {},
            {entry.path for entry in entries if entry.gitlink},
        )

    def test_validator_check_rules_names_every_invalid_rule(self) -> None:
        self.write_config(
            BASE_CONFIG.replace('class = "python"', 'class = "mystery"', 1)
        )
        validator = self.inventory_validator(load_config(self.repo))
        validator._check_rules()
        self.assertEqual(
            list(map(str, validator.violations)),
            [
                "inventory/unknown-class: rule[0] (pattern '*.py'): unknown class 'mystery' "
                "(known classes: config, doc, python)"
            ],
        )

    def test_validator_classify_files_records_hits_and_unclassified(
        self,
    ) -> None:
        validator = self.inventory_validator(
            load_config(self.repo),
            [
                files._GitFile("a.py", "100644"),
                files._GitFile("mystery.zzz", None),
            ],
        )
        validator._classify_files()
        self.assertEqual(validator.classes, {"a.py": "python"})
        self.assertEqual(validator.matched, [1, 0, 0, 0])
        self.assertEqual(
            list(map(str, validator.violations)),
            ["inventory/unclassified-file: mystery.zzz: unclassified (no rule matches)"],
        )

    def test_validator_classify_skips_a_path_with_a_gitlink_stage(self) -> None:
        self.write_config(
            BASE_CONFIG
            + '\n[[rule]]\npattern = "script"\nclass = "doc"\n'
            'reason = "an unmerged shell script"\n'
        )
        self.add_file("script", "#!/bin/sh\necho hi\n")
        config = load_config(self.repo)
        entries = [
            files._GitFile("script", "100644"),
            files._GitFile("script", "160000"),
        ]
        validator = self.inventory_validator(config, entries)
        validator._classify(entries[0], config.rules[-1])
        self.assertEqual(validator.classes, {"script": "doc"})
        self.assertEqual(validator.violations, [])

    def test_inventory_outcome_is_the_one_output_chooser(self) -> None:
        self.write_config(BASE_CONFIG)
        config = load_config(self.repo)
        status, stream, lines = files._inventory_outcome(
            ["a.py"], {"a.py": "python"}, [], config, "python"
        )
        self.assertEqual((status, stream, lines), (0, "stdout", ("a.py",)))
        status, stream, lines = files._inventory_outcome(
            ["a.py"], {}, ["bad"], config, None
        )
        self.assertEqual((status, stream), (1, "stderr"))
        self.assertEqual(lines, ("inventory: bad",))
        status, stream, lines = files._inventory_outcome(
            [], {}, [], config, "missing"
        )
        self.assertEqual(
            (status, stream, lines),
            (
                2,
                "stderr",
                (
                    "inventory: unknown class 'missing'; "
                    "known classes: config, doc, python",
                ),
            ),
        )
        status, stream, lines = files._inventory_outcome(
            [], {}, [], config, None
        )
        self.assertEqual(status, 0)
        self.assertEqual(stream, "stdout")
        self.assertEqual(
            lines,
            (f"inventory: 0 files match {len(config.rules)} rules",),
        )

    def test_classification_rules_are_listed_as_allowances(self) -> None:
        baseline = self.run_qg("inventory", "--listing")
        self.assertEqual(baseline.returncode, 0, output(baseline))
        baseline_ids = {line.split()[1] for line in baseline.stdout.splitlines()}
        self.add_file("tests/test_a.py", "print('a')\n")
        self.write_config(
            BASE_CONFIG.replace(
                "[classes.doc]",
                '[classes.test]\ncode = true\ntest = true\ndescription = "Tests"\n\n[classes.doc]',
            )
            + '\n[[rule]]\npattern = "tests/*.py"\nclass = "test"\nreason = "Tests"\n'
        )
        listed = self.run_qg("inventory", "--listing")
        self.assertEqual(listed.returncode, 0, output(listed))
        lines = listed.stdout.splitlines()
        new_lines = [line for line in lines if line.split()[1] not in baseline_ids]
        self.assertEqual(len(new_lines), 1, output(listed))
        fields = new_lines[0].split()
        self.assertEqual(fields[2:], ["classification", "rule", "tests/*.py:test"])
        self.assertEqual(
            {
                line.split()[4]
                for line in lines
                if line.split()[2] == "classification"
            },
            {"*.md:doc", "*.toml:config", ".gitignore:config", "tests/*.py:test"},
        )

    def test_unknown_adapter_is_listed_only_with_listing_mode(self) -> None:
        baseline = self.run_qg("inventory", "--listing")
        self.assertEqual(baseline.returncode, 0, output(baseline))
        policy = BASE_CONFIG + '\n[checks.mystery]\nadapter = "mystery_adapter"\n'
        self.write_config(policy)
        plain = self.run_qg("inventory")
        self.assertEqual(plain.returncode, 2, output(plain))
        self.assertIn("checks.mystery.adapter", plain.stderr)
        checked = self.run_qg("check")
        self.assertEqual(checked.returncode, 2, output(checked))
        self.assertIn("checks.mystery.adapter", checked.stderr)
        listed = self.run_qg("inventory", "--listing")
        self.assertEqual(listed.returncode, 0, output(listed))
        lines = listed.stdout.splitlines()
        unknown = [line for line in lines if line.split()[2] == "unknown-check"]
        self.assertEqual(len(unknown), 1, output(listed))
        fields = unknown[0].split()
        self.assertEqual(fields[3:], ["checks.mystery.adapter", "mystery:mystery_adapter"])
        self.assertEqual(
            list(lines),
            sorted([*baseline.stdout.splitlines(), unknown[0]], key=lambda line: line.split()[1]),
        )
        self.write_config(BASE_CONFIG + '\n[checks.""]\nadapter = "mystery_adapter"\n')
        empty = self.run_qg("inventory", "--listing")
        self.assertEqual(empty.returncode, 2, output(empty))
        self.assertIn("checks.: expected a non-empty check id", empty.stderr)

    def test_listing_reports_an_unreadable_ruff_config(self) -> None:
        self.write_config(BASE_CONFIG + '\n[checks.lint]\nadapter = "lint"\n')
        self.add_file("ruff.toml", "[lint\n")
        result = self.run_qg("inventory", "--listing")
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(result.stdout, "")
        self.assertIn("ruff.toml: expected valid TOML", result.stderr)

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
            "known classes: config, doc, python\n",
        )
        self.assertEqual(result.stdout, "")

    def test_list_known_but_empty_class_prints_nothing(self) -> None:
        self.write_config(
            BASE_CONFIG.replace(
                "[classes.python]",
                '[classes.empty]\ncode = true\ndescription = "Empty"\n'
                "[classes.python]",
            )
        )
        result = self.run_qg("inventory", "--list", "empty")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(result.stdout, "")

    def test_unclassified_file_fails(self) -> None:
        self.add_file("mystery.txt", "x\n")
        result = self.run_qg("inventory")
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        self.assertIn("mystery.txt", text)
        self.assertIn("unclassified", text)

    def test_file_matching_two_rules_fails(self) -> None:
        self.write_config(
            BASE_CONFIG
            + '\n[[rule]]\npattern = "*.py"\nclass = "python"\n'
            'reason = "too broad"\n'
        )
        result = self.run_qg("inventory")
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        self.assertIn("a.py", text)
        self.assertIn("matches 2 rules", text)

    def test_a_rule_with_an_empty_pattern_fails(self) -> None:
        self.write_config(
            BASE_CONFIG
            + '\n[[rule]]\npattern = ""\nclass = "config"\n'
            'reason = "an empty pattern"\n'
        )
        result = self.run_qg("inventory")
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        self.assertIn("empty pattern", text)

    def test_shebang_detection_needs_no_patterns(self) -> None:
        self.write_config(
            BASE_CONFIG
            + '\n[[rule]]\npattern = "script"\nclass = "doc"\n'
            'reason = "a shell script"\n'
        )
        self.add_file("script", "#!/bin/sh\necho hi\n")
        result = self.run_qg("inventory")
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        self.assertIn("script: code file classified as 'doc'", text)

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

    def test_rule_matching_no_file_fails(self) -> None:
        self.write_config(
            BASE_CONFIG
            + '\n[[rule]]\npattern = "missing/*.zzz"\nclass = "config"\n'
            'reason = "matches nothing"\n'
        )
        result = self.run_qg("inventory")
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        self.assertIn("missing/*.zzz", text)
        self.assertIn("matches no file", text)

    def test_empty_reason_fails(self) -> None:
        self.write_config(
            BASE_CONFIG.replace(
                'reason = "Python source"', 'reason = "   "'
            )
        )
        result = self.run_qg("inventory")
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        self.assertIn("empty reason", text)

    def test_unknown_rule_class_fails(self) -> None:
        self.write_config(
            BASE_CONFIG.replace('class = "python"', 'class = "mystery"')
        )
        result = self.run_qg("inventory")
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        self.assertIn("unknown class 'mystery'", text)

    def test_code_file_by_pattern_in_non_code_class_fails(self) -> None:
        self.write_config(
            BASE_CONFIG.replace('class = "python"', 'class = "doc"', 1)
        )
        result = self.run_qg("inventory")
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        self.assertIn("a.py", text)
        self.assertIn("code file classified as 'doc'", text)

    def test_code_file_by_shebang_in_non_code_class_fails(self) -> None:
        self.write_config(
            BASE_CONFIG
            + '\n[[rule]]\npattern = "script*"\nclass = "doc"\n'
            'reason = "shebang scripts"\n'
        )
        self.add_file(
            "script-env",
            "#!/usr/bin/env -S python3 -u\nprint('x')\n",
        )
        self.add_file(
            "script-assignment",
            "#!/usr/bin/env VAR=1 bash\necho hi\n",
        )
        self.add_file("script-direct", "#!/bin/sh -e\necho hi\n")
        result = self.run_qg("inventory")
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        for name in ("script-env", "script-assignment", "script-direct"):
            self.assertIn(name, text)
        self.assertIn("code file classified as 'doc'", text)

    def test_inventory_alone_decides_code(self) -> None:
        def inventory_code_paths() -> frozenset[str]:
            try:
                config = load_config(self.repo)
            except policy.ConfigError:
                return frozenset()
            _, classes, _ = files.Inventory(self.repo, config).classify()
            assert isinstance(classes, files.InventoryClasses)
            paths: frozenset[str] = classes.code_paths
            return paths

        self.write_config(BASE_CONFIG.replace('class = "python"', 'class = "doc"', 1))
        self.assertIn("a.py", inventory_code_paths())
        self.write_config(BASE_CONFIG.replace(
            "[classes.doc]\ncode = false", "[classes.doc]\ncode = true",
        ))
        self.assertIn("README.md", inventory_code_paths())
        self.write_config(BASE_CONFIG)
        self.assertNotIn("README.md", inventory_code_paths())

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

    def test_non_code_shebang_in_non_code_class_passes(self) -> None:
        self.write_config(
            BASE_CONFIG
            + '\n[[rule]]\npattern = "tool"\nclass = "doc"\n'
            'reason = "a perl script"\n'
        )
        self.add_file("tool", "#!/usr/bin/env perl\nprint 1;\n")
        result = self.run_qg("inventory")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn("inventory: 5 files match 5 rules", result.stdout)

    def test_code_file_by_shebang_in_code_class_passes(self) -> None:
        self.write_config(
            BASE_CONFIG
            + '\n[[rule]]\npattern = "script*"\nclass = "python"\n'
            'reason = "code scripts"\n'
        )
        self.add_file("script", "#!/usr/bin/env python3\nprint('x')\n")
        result = self.run_qg("inventory")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn("inventory: 5 files match 5 rules", result.stdout)

    def test_symlink_is_recorded_and_never_followed(self) -> None:
        self.write_config(
            BASE_CONFIG
            + '\n[[rule]]\npattern = "script*"\nclass = "doc"\n'
            'reason = "links"\n'
        )
        target = self.base / "outside-script"
        target.write_text("#!/bin/sh\necho outside\n", encoding="utf-8")
        (self.repo / "script-external").symlink_to(target)
        (self.repo / "script-dangling").symlink_to(self.base / "missing")
        result = self.run_qg("inventory")
        self.assertEqual(result.returncode, 0, output(result))
        entries = files.Repository(self.repo).entries()
        links = {entry.path for entry in entries if entry.path.startswith("script-")}
        self.assertEqual(links, {"script-external", "script-dangling"})
        self.assertTrue((self.repo / "script-external").is_symlink())

    def test_a_fifo_is_rejected(self) -> None:
        self.write_config(
            BASE_CONFIG
            + '\n[[rule]]\npattern = "pipe"\nclass = "doc"\n'
            'reason = "a fifo"\n'
        )
        self.add_file("pipe", "regular\n")
        self.git("add", "pipe")
        (self.repo / "pipe").unlink()
        os.mkfifo(self.repo / "pipe")
        result = self.run_qg("inventory")
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        self.assertIn("pipe", text)
        self.assertIn("unsupported file type FIFO", text)

    def test_a_socket_is_rejected(self) -> None:
        self.write_config(
            BASE_CONFIG
            + '\n[[rule]]\npattern = "sock"\nclass = "doc"\n'
            'reason = "a socket"\n'
        )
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
                self.assertIn("inventory: 4 files match 4 rules", result.stdout)

    def test_a_deletion_makes_its_rule_stale(self) -> None:
        self.write_config(
            BASE_CONFIG
            + '\n[[rule]]\npattern = "gone.md"\nclass = "doc"\n'
            'reason = "a deleted file"\n'
        )
        for staged in (False, True):
            with self.subTest(staged=staged):
                result = self._inventory_after_deletion(staged=staged)
                text = output(result)
                self.assertEqual(result.returncode, 1, text)
                self.assertIn("gone.md", text)
                self.assertIn("matches no file", text)
                self.assertNotIn("cannot inspect", text)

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

    def test_gitlink_is_never_opened_and_needs_one_rule(self) -> None:
        self.write_config(
            BASE_CONFIG.replace(
                "[classes.doc]",
                '[classes.gate]\ncode = false\n'
                'description = "Pinned submodule"\n\n'
                "[classes.doc]",
            )
            + '\n[[rule]]\npattern = "code-quality-gate"\n'
            'class = "gate"\nreason = "the pinned gate"\n'
        )
        self.git(
            "update-index",
            "--add",
            "--cacheinfo",
            "160000,1111111111111111111111111111111111111111,"
            "code-quality-gate",
        )
        result = self.run_qg("inventory")
        text = output(result)
        self.assertEqual(result.returncode, 0, text)
        self.assertIn("inventory: 5 files match 5 rules", result.stdout)

    def test_a_gitlink_stage_excludes_the_path_from_shebang_reads(self) -> None:
        self.write_config(
            BASE_CONFIG
            + '\n[[rule]]\npattern = "script"\nclass = "doc"\n'
            'reason = "an unmerged shell script"\n'
        )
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
        self.write_config(
            BASE_CONFIG.replace(
                "[classes.doc]",
                '[classes.gate]\ncode = false\n'
                'description = "Pinned submodule"\n\n'
                "[classes.doc]",
            )
            + '\n[[rule]]\npattern = ".gitmodules"\n'
            'class = "config"\nreason = "submodule declarations"\n'
            '\n[[rule]]\npattern = "code-quality-gate"\n'
            'class = "gate"\nreason = "the pinned gate"\n'
        )
        result = self.run_qg("inventory")
        self.assertEqual(result.returncode, 0, output(result))
        hygiene = self.run_qg("hygiene")
        self.assertEqual(hygiene.returncode, 0, output(hygiene))

    def test_every_violation_is_printed(self) -> None:
        self.add_file("mystery.txt", "x\n")
        self.write_config(
            BASE_CONFIG.replace(
                'reason = "Python source"', 'reason = "   "'
            )
            + '\n[[rule]]\npattern = "*.py"\nclass = "python"\n'
            'reason = "too broad"\n'
            + '\n[[rule]]\npattern = "missing/*.zzz"\nclass = "config"\n'
            'reason = "matches nothing"\n'
        )
        result = self.run_qg("inventory")
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        self.assertIn("mystery.txt", text)
        self.assertIn("matches 2 rules", text)
        self.assertIn("empty reason", text)
        self.assertIn("matches no file", text)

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
        self.assertIn("inventory: 4 files match 4 rules", result.stdout)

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
        self.write_config(
            'schema = 2\n'
            '[classes.python]\ncode = true\ndescription = "Python"\n'
            '[classes.doc]\ncode = false\ndescription = "Documentation"\n'
            '[classes.config]\ncode = false\ndescription = "Configuration"\n'
            '[checks.smoke]\nadapter = "command"\n'
            'run = ["python3", "-c", "print(1)"]\ntests_pattern = \'(\\d+)\'\n'
            '[[rule]]\npattern = "*.py"\nclass = "python"\nreason = "Python"\n'
            '[[rule]]\npattern = "*.md"\nclass = "doc"\nreason = "Documentation"\n'
            '[[rule]]\npattern = "*.toml"\nclass = "config"\nreason = "Configuration"\n'
            '[[rule]]\npattern = ".gitignore"\nclass = "config"\nreason = "Ignore rules"\n'
        )
        result = self.run_qg("inventory")
        text = output(result)
        self.assertEqual(result.returncode, 0, text)
        self.assertIn("files match", text)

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

    def test_missing_classes_section_exits_2(self) -> None:
        self.write_config(
            'schema = 2\n'
        )
        result = self.run_qg("inventory")
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertIn("classes:", text)
        self.assertIn("expected a table", text)

    def test_class_missing_code_exits_2(self) -> None:
        self.write_config(
            BASE_CONFIG.replace(
                'code = true\ndescription = "Python source"',
                'description = "Python source"',
            )
        )
        result = self.run_qg("inventory")
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertIn("classes.python.code", text)
        self.assertIn("missing", text)

    def test_class_code_wrong_type_exits_2(self) -> None:
        self.write_config(
            BASE_CONFIG.replace(
                'code = true\ndescription = "Python source"',
                'code = "yes"\ndescription = "Python source"',
            )
        )
        result = self.run_qg("inventory")
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertIn("classes.python.code", text)
        self.assertIn("expected a boolean", text)

    def test_class_description_empty_exits_2(self) -> None:
        self.write_config(
            BASE_CONFIG.replace(
                'description = "Python source"', 'description = ""'
            )
        )
        result = self.run_qg("inventory")
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertIn("classes.python.description", text)
        self.assertIn("non-empty string", text)

    def test_rule_missing_pattern_exits_2(self) -> None:
        self.write_config(
            BASE_CONFIG.replace(
                'pattern = "*.py"\nclass = "python"\nreason = "Python source"',
                'class = "python"\nreason = "Python source"',
            )
        )
        result = self.run_qg("inventory")
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertIn("rule[0].pattern", text)
        self.assertIn("missing", text)

    def test_rule_missing_class_exits_2(self) -> None:
        self.write_config(
            BASE_CONFIG.replace(
                'class = "python"\nreason = "Python source"',
                'reason = "Python source"',
            )
        )
        result = self.run_qg("inventory")
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertIn("rule[0].class", text)
        self.assertIn("missing", text)

    def test_rule_reason_wrong_type_exits_2(self) -> None:
        self.write_config(
            BASE_CONFIG.replace(
                'reason = "Python source"', "reason = 1"
            )
        )
        result = self.run_qg("inventory")
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertIn("rule[0].reason", text)
        self.assertIn("expected a string", text)

    def test_rule_wrong_type_exits_2(self) -> None:
        config = BASE_CONFIG.split("[[rule]]", 1)[0]
        self.write_config('rule = "not a table"\n' + config)
        result = self.run_qg("inventory")
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertIn("rule:", text)
        self.assertIn("array of tables", text)

    def test_hygiene_max_bytes_wrong_type_exits_2(self) -> None:
        self.write_config(
            BASE_CONFIG.replace(
                "[classes.python]",
                '[hygiene]\nmax_bytes = "big"\n\n[classes.python]',
            )
        )
        result = self.run_qg("hygiene")
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertIn("hygiene.max_bytes", text)
        self.assertIn("expected an integer", text)

    def test_hygiene_max_bytes_negative_exits_2(self) -> None:
        self.write_config(
            BASE_CONFIG.replace(
                "[classes.python]",
                "[hygiene]\nmax_bytes = -1\n\n[classes.python]",
            )
        )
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
                "classes is not a table",
                'schema = 2\nclasses = "x"\n',
                "classes:",
            ),
            (
                "class entry is not a table",
                'schema = 2\nclasses = { python = "x" }\n',
                "classes.python",
            ),
            (
                "class description is not a string",
                BASE_CONFIG.replace(
                    'description = "Python source"', "description = 1"
                ),
                "classes.python.description",
            ),
            (
                "hygiene is not a table",
                'hygiene = "x"\n' + BASE_CONFIG,
                "hygiene:",
            ),
            (
                "class description missing",
                BASE_CONFIG.replace(
                    'description = "Python source"\n', ""
                ),
                "classes.python.description",
            ),
            (
                "rule entry is not a table",
                'rule = [1]\n' + BASE_CONFIG.split("[[rule]]", 1)[0],
                "rule[0]",
            ),
            (
                "rule pattern is not a string",
                BASE_CONFIG.replace('pattern = "*.py"', "pattern = 1"),
                "rule[0].pattern",
            ),
            (
                "rule class is not a string",
                BASE_CONFIG.replace('class = "python"', "class = 1"),
                "rule[0].class",
            ),
            (
                "rule reason missing",
                BASE_CONFIG.replace(
                    'reason = "Python source"\n', ""
                ),
                "rule[0].reason",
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
            + '\n[checks.bad]\nadapter = "command"\n'
            'run = ["true"]\nextra = 1\n'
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
