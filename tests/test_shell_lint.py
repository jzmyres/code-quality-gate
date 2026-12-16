"""Exercise the ShellCheck driver of the unified lint check."""
from __future__ import annotations

import os
import unittest

from support import BASE_CONFIG, FixtureCase, output, report_rows, report_text
from support_lint import LINT_CONFIG

__all__ = ()


UNQUOTED = "#!/bin/bash\necho $1\n"


class ShellLintTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        (self.repo / "a.py").unlink()
        self.write_config(BASE_CONFIG.replace('pattern = "*.py"', 'pattern = "*.sh"') + LINT_CONFIG)

    def lint(self, env: dict[str, str] | None = None) -> dict[str, object]:
        result, document = self.run_json("--only", "lint", env={**self.default_tool_env(), **(env or {})})
        check = self.check_by_id(document, "lint")
        self.assertEqual(result.returncode, 0 if check["satisfied"] else 1, output(result))
        return check

    def rules(self, check: dict[str, object]) -> list[tuple[object, ...]]:
        return [
            (row["path"], row["line"], row["rule"])
            for row in report_rows(check, "measurement", "diagnostics")
        ]

    def test_each_shellcheck_comment_is_a_located_diagnostic(self) -> None:
        self.add_file("one.sh", UNQUOTED)
        self.add_file("two.sh", "#!/bin/bash\nunused=1\nexit 0\n")
        check = self.lint()
        self.assertEqual(check["outcome"], "fail")
        self.assertEqual(self.rules(check), [("one.sh", 2, "SC2086"), ("two.sh", 2, "SC2034")])

    def test_neither_a_configuration_file_nor_the_environment_hides_a_diagnostic(self) -> None:
        self.add_file("one.sh", UNQUOTED)
        (self.home / ".shellcheckrc").write_text("disable=all\n", encoding="utf-8")
        check = self.lint(env={"SHELLCHECK_OPTS": "--exclude=SC2086"})
        self.assertEqual(check["outcome"], "fail")
        self.assertEqual(self.rules(check), [("one.sh", 2, "SC2086")])

    def test_a_file_that_is_not_bash_syntax_is_an_error_naming_it(self) -> None:
        self.add_file("one.sh", "#!/bin/bash\nif true; then\n")
        check = self.lint()
        self.assertEqual(check["outcome"], "error")
        self.assertIn("cannot read one.sh: shfmt parse failed", report_text(check, "reason"))

    def test_missing_shellcheck_is_a_bash_gap(self) -> None:
        self.add_file("one.sh", "#!/bin/bash\nexit 0\n")
        result, document = self.run_json("--only", "lint", env={"PATH": self.restricted_path("git")})
        check = self.check_by_id(document, "lint")
        self.assertIn("bash: not measured (missing shellcheck)", result.stderr)
        self.assert_missing_tool(result, check, language="bash", tool="shellcheck")

    def test_a_report_that_contradicts_the_exit_status_names_the_tool_and_the_file(self) -> None:
        self.add_file("one.sh", "#!/bin/bash\nexit 0\n")
        wrapper = self.base / "bin" / "shellcheck"
        wrapper.parent.mkdir()
        env = {"PATH": f"{wrapper.parent}{os.pathsep}{os.environ['PATH']}"}
        row = '{"file":"other.sh","line":1,"code":1,"message":"m"}'
        for report, status, reason in (
            ('{"comments":[]}', 1, "expected a complete ShellCheck report"),
            (f'{{"comments":[{row}]}}', 1, "invalid ShellCheck diagnostic"),
            ("", 2, "exit 2"),
        ):
            with self.subTest(reason=reason):
                wrapper.write_text(f"#!/bin/sh\necho '{report}'\nexit {status}\n", encoding="utf-8")
                wrapper.chmod(0o755)
                check = self.lint(env=env)
                self.assertEqual(check["outcome"], "fail")
                self.assertIn("ShellCheck for one.sh", report_text(check, "reason"))
                self.assertIn(reason, report_text(check, "reason"))


if __name__ == "__main__":
    unittest.main()
