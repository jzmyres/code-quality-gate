"""Exercise the Emacs driver of the unified lint check."""
from __future__ import annotations

import os
import shlex
import shutil
from pathlib import Path
from unittest import mock

from support import FixtureCase, output, report_rows, report_text
from support_lint import CLEAN_MODULE, LISP_SOURCE, config

from quality_gate.elisp_batch import batch_command
from quality_gate import elisp_lint, runner
from quality_gate.lint import Diagnostic, LintSpec, LintToolError

__all__ = ()


class ElispLintTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        self.emacs = shutil.which("emacs")
        assert self.emacs is not None
        (self.repo / "a.py").unlink()
        self.add_file("src/lint-sample.el", CLEAN_MODULE)
        self.write_config(config())

    def check_lint(self, expected: int, *, env: dict[str, str] | None = None) -> dict[str, object]:
        result, document = self.run_json("--full", env=env)
        self.assertEqual(result.returncode, expected, output(result))
        return self.check_by_id(document, "lint")

    def test_lint_policy_refuses_the_emacs_key(self) -> None:
        self.write_config(config('emacs = "emacs"\n'))
        result, document = self.run_json()
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(document["decision"], "error")
        self.assertIn("checks.lint", result.stderr)
        self.assertIn("emacs", result.stderr)

    def test_lint_leaves_git_directory_unchanged(self) -> None:
        classes, _, checks = config().partition("[checks.smoke]")
        _, rule_header, rules = checks.partition("[[rule]]")
        self.write_config(classes.replace('"smoke", "lint"', '"lint"') + rule_header + rules)
        self.commit_all()
        git_dir = self.repo / ".git"
        entries = sorted(git_dir.iterdir())
        modified = git_dir.stat().st_mtime_ns

        environment = {"PATH": self.restricted_path("git", "emacs")}
        with mock.patch.dict(os.environ, environment):
            self.assertEqual(self.check_lint(0)["outcome"], "pass")

        self.assertEqual(sorted(git_dir.iterdir()), entries)
        self.assertEqual(git_dir.stat().st_mtime_ns, modified)

    def test_batch_command_disables_vc_before_loading_helper(self) -> None:
        form = "(message \"fixture\")"
        command = batch_command(Path("helper.el"), form)
        self.assertIn("(setq vc-handled-backends nil)", command)
        vc_index = command.index("(setq vc-handled-backends nil)")
        self.assertEqual(command[vc_index - 1], "--eval")
        self.assertLess(vc_index, command.index("-l"))
        self.assertLess(vc_index, command.index(form))

    def test_load_path_resolves_dependency_and_compilation_leaves_no_artifacts(self) -> None:
        self.add_file("lib/dependency.el", "(defun dependency-value () 42)\n(provide 'dependency)\n")
        self.add_file("src/lint-sample.el", CLEAN_MODULE.replace("(defun", "(require 'dependency)\n\n(defun")
                      .replace("42)", "(dependency-value))"))
        extra_rules = """
[classes.support]
code = true
description = "Unmeasured support code"
[[rule]]
pattern = "lib/*.el"
class = "support"
reason = "Dependency fixture"
"""
        self.write_config(config('classes = ["python"]\nload_path = ["lib", "src"]\n', extra_rules))
        self.commit_all()
        self.assertEqual(report_rows(self.check_lint(0), "measurement", "diagnostics"), [])
        self.assertEqual(list(self.repo.rglob("*.elc")), [])
        self.assertEqual(self.git("status", "--short").stdout, "")

    def test_directory_local_variables_hide_no_diagnostic(self) -> None:
        self.add_file("src/lint-sample.el", LISP_SOURCE.replace('\n  "Return the fixture value"', ""))
        self.add_file("src/.dir-locals.el", (
            "((nil . ((byte-compile-warnings . nil)\n"
            "         (checkdoc-force-docstrings-flag . nil))))\n"
        ))
        rows = report_rows(self.check_lint(1), "measurement", "diagnostics")
        self.assertEqual(
            [row["rule"] for row in rows if row["path"] == "src/lint-sample.el"],
            ["byte-compile", "checkdoc"],
        )

    def test_each_file_compiles_in_its_own_emacs(self) -> None:
        first = CLEAN_MODULE.replace("(defun", "(defmacro fixture-macro () 42)\n\n(defun")
        self.add_file("src/lint-sample.el", first)
        second = CLEAN_MODULE.replace("lint-sample", "second").replace("42)", "(fixture-macro))")
        self.add_file("src/second.el", second)
        check = self.check_lint(1)
        diagnostics = report_rows(check, "measurement", "diagnostics")
        self.assertTrue(any(
            row["path"] == "src/second.el" and row["rule"] == "byte-compile"
            and "fixture-macro" in report_text(row, "message")
            for row in diagnostics
        ))
        self.assertEqual(list(self.repo.rglob("*.elc")), [])

    def test_missing_emacs_is_a_lisp_gap(self) -> None:
        result, document = self.run_json(env={"PATH": self.restricted_path("git", "python3")})
        self.assert_missing_tool(result, self.check_by_id(document, "lint"), language="lisp", tool="emacs")

    def test_a_missing_host_tool_is_resolved_by_repeating_the_check(self) -> None:
        result, _document = self.run_json(env={"PATH": self.restricted_path("git", "python3")})
        self.assertEqual(
            [line for line in result.stderr.splitlines() if line.startswith("  Command: ")],
            ["  Command: python3 -I qg.py check --only lint"],
        )

    def test_a_reader_value_error_is_a_lint_tool_error(self) -> None:
        diagnostic = Diagnostic(
            "src/lint-sample.el", 1, "byte-compile", "message", catalog_rule="byte-compile",
        )
        version = runner.RunResult((), "completed", 0, stdout=b"30.1")
        with (
            mock.patch.object(elisp_lint, "run", return_value=version),
            mock.patch.object(elisp_lint, "_batch_diagnostics", side_effect=[[diagnostic]]),
            mock.patch.object(elisp_lint, "definitions", side_effect=ValueError("reader failed")),
            self.assertRaisesRegex(LintToolError, r"Emacs reader \(emacs\).*reader failed"),
        ):
            elisp_lint.measure(self.repo, ["src/lint-sample.el"], LintSpec((), 60))

    def test_missing_emacs_and_invalid_child_reports_fail(self) -> None:
        bin_dir = self.base / "bin"
        bin_dir.mkdir()
        for program in ("git", "python3"):
            executable = shutil.which(program)
            assert executable is not None
            (bin_dir / program).symlink_to(executable)
        check = self.check_lint(1, env={"PATH": str(bin_dir)})
        self.assertIn("No such file or directory: 'emacs'", report_text(check, "reason"))
        self.assertIn("src/lint-sample.el", report_text(check, "reason"))

        wrapper = bin_dir / "emacs"
        wrapper.write_text(
            '#!/bin/sh\nif [ "$4" = "(princ emacs-version)" ]; then\n'
            f'  exec {shlex.quote(self.emacs or "")} "$@"\nfi\n'
            'exec "$0.fixture" "$@"\n',
            encoding="utf-8",
        )
        wrapper.chmod(0o755)
        fixture = wrapper.with_suffix(".fixture")
        env = {"PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}"}
        for status, message in ((0, "JSON lint report"), (7, "exit 7")):
            with self.subTest(status=status):
                fixture.write_text(f"#!/bin/sh\nexit {status}\n", encoding="utf-8")
                fixture.chmod(0o755)
                check = self.check_lint(1, env=env)
                self.assertEqual(check["outcome"], "fail")
                self.assertIn("Emacs compile", report_text(check, "reason"))
                self.assertIn("src/lint-sample.el", report_text(check, "reason"))
                self.assertIn(message, report_text(check, "reason"))
