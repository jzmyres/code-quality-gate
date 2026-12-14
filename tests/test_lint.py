"""Exercise the unified lint check against the tools used by the shipped policy."""
from __future__ import annotations

from support import BASE_CONFIG, GATE, FixtureCase, output
from support_lint import LINT_CONFIG, LISP_SOURCE
from support_trust import TrustCase, with_protect

from quality_gate.adapters import load_config
from quality_gate.policy import ConfigError

__all__ = ()


def config() -> str:
    return BASE_CONFIG.replace(
        'checks = ["smoke"]', 'checks = ["smoke", "lint"]',
    ) + LINT_CONFIG + """
[classes.elisp]
code = true
description = "Elisp fixture"
checks = ["smoke", "lint"]

[classes.shell]
code = true
description = "Shell fixture"
checks = ["smoke", "lint"]

[[rule]]
pattern = "*.el"
class = "elisp"
reason = "Elisp fixture"
[[rule]]
pattern = "*.sh"
class = "shell"
reason = "Shell fixture"
"""


class LintTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        self.add_file("ruff.toml", '[lint]\nselect = ["F401"]\n')
        self.add_file("lint-sample.el", LISP_SOURCE)
        self.add_file("sample.sh", "#!/bin/bash\nexit 0\n")
        self.write_config(config())

    def test_matches_legacy_lint_diagnostics(self) -> None:
        from support import report_rows, report_value

        self.add_file("a.py", "import os\n")
        result, document = self.run_json(env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(document, "lint")
        self.assertEqual(check["outcome"], "fail")
        self.assertEqual(
            [
                (row["path"], row["line"], row["rule"])
                for row in report_rows(check, "measurement", "diagnostics")
            ],
            [("a.py", 1, "F401"), ("lint-sample.el", 9, "checkdoc"), ("lint-sample.el", 10, "byte-compile")],
        )
        self.assertEqual(report_value(check, "measurement", "not_measured"), [])
        self.assertEqual(report_value(check, "measurement", "missing_readers"), [
            {"language": "bash", "driver": "lint", "paths": ["sample.sh"]},
        ])

    def test_shipped_ruff_requires_function_annotations(self) -> None:
        from support import report_rows

        self.add_file("ruff.toml", (GATE / "ruff.toml").read_bytes())
        (self.repo / "lint-sample.el").unlink()
        (self.repo / "sample.sh").unlink()
        self.write_config(
            BASE_CONFIG.replace('checks = ["smoke"]', 'checks = ["smoke", "lint"]') + LINT_CONFIG
        )
        self.add_file("a.py", '"""Demonstrate missing type annotations."""\ndef greet(person):\n'
                      '    """Echo the supplied display name verbatim."""\n    return person\n')
        result, document = self.run_json("--only", "lint", env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(document, "lint")
        rules = {
            row["rule"] for row in report_rows(check, "measurement", "diagnostics") if row["path"] == "a.py"
        }
        self.assertEqual(rules, {"ANN001", "ANN201"})

    def test_shipped_ruff_rejects_implicit_interfaces(self) -> None:
        from support import report_rows

        self.add_file("ruff.toml", (GATE / "ruff.toml").read_bytes())
        self.add_file("flags.py", '''
"""Demonstrate ambiguous call-site modes."""

def _emit(enabled: bool = False) -> None:
    print(enabled)

_emit(True)
''')
        self.add_file("parameters.py", '''
"""Represent a call that should accept a coordinate record."""

def _plot(north: int, south: int, east: int, west: int, lower: int, upper: int) -> None:
    print(north, south, east, west, lower, upper)
''')
        self.add_file("docstrings.py", '''
class Store:
    def read(self) -> None:
        pass

def connect() -> None:
    pass
''')
        result, document = self.run_json("--only", "lint", env=self.default_tool_env())
        check = self.check_by_id(document, "lint")
        diagnostics = report_rows(check, "measurement", "diagnostics")
        for path, expected in (
            ("flags.py", {"FBT001", "FBT002", "FBT003"}),
            ("parameters.py", {"PLR0913"}),
            ("docstrings.py", {"D100", "D101", "D102", "D103"}),
        ):
            with self.subTest(path=path):
                rules = {row["rule"] for row in diagnostics if row["path"] == path}
                self.assertEqual(rules, expected, output(result))

    def test_shipped_ruff_allows_keyword_flags_and_cli_boundary(self) -> None:
        from support import report_rows

        self.add_file("ruff.toml", (GATE / "ruff.toml").read_bytes())
        self.add_file("lint-sample.el", LISP_SOURCE.replace('value"', 'value."')
                      .replace("lint-sample-missing-value)", "42)"))
        source = (
            '"""Declare the fixture command setup."""\n'
            'def main(*, enabled: bool) -> None:\n'
            '    print(enabled)\n'
            'main(enabled=True)\n'
        )
        self.add_file("quality_gate/cli.py", source)
        self.add_file("clean.py", source.replace(
            '    print(enabled)', '    """Write the caller-selected mode to stdout."""\n    print(enabled)',
        ))
        self.add_file("a.py", '''
"""Model a keyword-only mode in a constructor and overloaded API."""

from dataclasses import dataclass, field
from typing import Literal, overload

@dataclass
class _Ticket:
    enabled: bool = field(kw_only=True)

@overload
def _label(*, enabled: Literal[True]) -> str: ...

@overload
def _label(*, enabled: Literal[False]) -> None: ...

def _label(*, enabled: bool) -> str | None:
    return "ticket" if enabled else None

_label(enabled=_Ticket(enabled=True).enabled)
''')
        self.add_file("other.py", source)
        result, document = self.run_json("--only", "lint", env=self.default_tool_env())
        check = self.check_by_id(document, "lint")
        self.assertEqual([
            (row["path"], row["rule"]) for row in report_rows(check, "measurement", "diagnostics")
        ], [("other.py", "D103")], output(result))

    def test_clean_tools_pass_with_shell_reported_as_unmeasured(self) -> None:
        from support import report_value

        self.add_file("lint-sample.el", LISP_SOURCE.replace('value"', 'value."')
                      .replace("lint-sample-missing-value)", "42)"))
        result, document = self.run_json(env=self.default_tool_env())
        self.assertEqual(result.returncode, 0, output(result))
        check = self.check_by_id(document, "lint")
        self.assertEqual(report_value(check, "measurement", "diagnostics"), [])
        self.assertIn("bash: not measured (no lint reader)", result.stderr)


    def test_missing_ruff_leaves_stale_entries_unresolved_and_refuses_prune(self) -> None:
        from support import report_rows, report_value

        (self.repo / "lint-sample.el").unlink()
        (self.repo / "sample.sh").unlink()
        single_language = BASE_CONFIG.replace('checks = ["smoke"]', 'checks = ["smoke", "lint"]')
        self.write_config(single_language + LINT_CONFIG + 'baseline = "lint-baseline.toml"\n')
        baseline = baseline_text(
            [{"subject": "deleted.py:lint/old", "reason": "fixture diagnostic"}],
            check="lint", metric_version="lint/1",
        )
        self.add_file("lint-baseline.toml", baseline)
        result, document = self.run_json("--prune", "lint", tools_dir=self.base / "missing-ruff")
        check = self.check_by_id(document, "lint")
        self.assert_missing_tool(result, check, language="python", tool="ruff")
        self.assertEqual(check["resolved_baseline_entries"], [])
        self.assertEqual(check["unmeasured_baseline_entries"], ["deleted.py:lint/old"])
        self.assertEqual(report_rows(check, "findings"), [])
        self.assertFalse(report_value(document, "prune", "performed"))
        self.assertEqual(self.read_file("lint-baseline.toml"), baseline)

    def test_missing_and_failing_ruff_name_the_tool_and_file(self) -> None:
        from support import report_text

        from quality_gate.tools import tool_cache_dir

        cases = ((self.base / "missing", "unsupported"), (tool_cache_dir().resolve(), "fail"))
        for cache, outcome in cases:
            with self.subTest(cache=cache):
                self.add_file("ruff.toml", "invalid configuration\n")
                result, document = self.run_json(tools_dir=cache)
                self.assertEqual(result.returncode, 1, output(result))
                check = self.check_by_id(document, "lint")
                self.assertEqual(check["outcome"], outcome)
                self.assertIn("Ruff for a.py", report_text(check, "reason"))
                if outcome == "fail":
                    self.assertNotIn("missing ruff", result.stderr)

    def test_removed_elisp_adapters_get_the_unknown_adapter_error(self) -> None:
        for adapter in ("elisp_compile", "elisp_checkdoc"):
            with self.subTest(adapter=adapter):
                self.write_config(config().replace('adapter = "lint"', f'adapter = "{adapter}"'))
                error = rf"checks\.lint\.adapter: expected one of .*got str '{adapter}'"
                with self.assertRaisesRegex(ConfigError, error):
                    load_config(self.repo)

    def test_missing_selection_names_detected_languages(self) -> None:
        from support import report_text

        self.write_config(config().replace('checks = ["smoke", "lint"]', 'checks = ["smoke"]'))
        result, document = self.run_json()
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(document, "lint")
        self.assertEqual(check["outcome"], "fail")
        self.assertIn("no files selected", report_text(check, "reason"))


class RuffConfigTests(TrustCase):
    def setUp(self) -> None:
        super().setUp()
        self.lint_policy = BASE_CONFIG.replace('checks = ["smoke"]', 'checks = ["smoke", "lint"]')
        self.lint_policy += LINT_CONFIG + 'ruff_config = "pyproject.toml"\n'
        self.write_config(with_protect(self.lint_policy, "pyproject.toml"))

    def test_declared_pyproject_controls_the_pinned_ruff_check(self) -> None:
        from support import report_rows

        self.add_file("ruff.toml", '[lint]\nselect = ["F401"]\n')
        self.add_file("pyproject.toml", '[tool.ruff.lint]\nselect = ["F821"]\n')
        self.add_file("a.py", "import os\nmissing_name()\n")
        result, document = self.run_json("--only", "lint", env=self.default_tool_env())
        check = self.check_by_id(document, "lint")
        self.assertEqual(
            (result.returncode, [row["rule"] for row in report_rows(check, "measurement", "diagnostics")]),
            (1, ["F821"]),
            output(result),
        )

    def test_config_path_must_name_a_supported_root_file(self) -> None:
        for invalid in ("../ruff.toml", "settings/ruff.toml", "/ruff.toml", "lint.toml"):
            with self.subTest(invalid=invalid):
                self.write_config(self.lint_policy.replace("pyproject.toml", invalid))
                with self.assertRaisesRegex(
                    ConfigError, r"checks\.lint\.ruff_config: expected a repository-root config",
                ):
                    load_config(self.repo)

    def test_declared_config_requires_literal_protection(self) -> None:
        from support import report_text

        self.add_file("pyproject.toml", "[tool.ruff]\n")
        self.write_config(with_protect(self.lint_policy, "*.toml"))
        revision = self.directory_revision()
        result, document = self.trust_json(revision)
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(document, "lint")
        self.assertIn("pyproject.toml: Ruff config must be listed literally", report_text(check, "reason"))

    def test_missing_incomplete_or_extending_config_fails(self) -> None:
        from support import report_text

        self.add_file("other.toml", '[lint]\nselect = []\n')
        cases = (
            (None, "No such file or directory"),
            ("[project]\nname = 'example'\n", "expected a [tool.ruff] table"),
            ("[tool.ruff\n", "expected valid TOML"),
            ("[tool.ruff]\nextend = 'other.toml'\n", "extend is unsupported"),
        )
        for content, reason in cases:
            with self.subTest(content=content):
                if content is not None:
                    self.add_file("pyproject.toml", content)
                result, document = self.run_json("--only", "lint")
                self.assertEqual(result.returncode, 1, output(result))
                check = self.check_by_id(document, "lint")
                self.assertIn("pyproject.toml", report_text(check, "reason"))
                self.assertIn(reason, report_text(check, "reason"))

    def test_trusted_lint_blocks_an_unauthorized_config_change(self) -> None:
        self.add_file("pyproject.toml", '[tool.ruff.lint]\nselect = ["F401"]\n')
        self.add_file("a.py", "import os\n")
        revision = self.directory_revision()
        self.add_file("pyproject.toml", '[tool.ruff.lint]\nselect = []\n')
        result, document = self.trust_json(revision, env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "blocked")
        self.assertEqual(self.protected(document, "pyproject.toml")["status"], "blocked")
        self.assertEqual(self.check_by_id(document, "lint")["outcome"], "pass", output(result))

    def test_trusted_lint_refuses_a_config_symlink(self) -> None:
        config_path = self.add_file("pyproject.toml", "[tool.ruff]\n")
        revision = self.directory_revision()
        outside = self.base / "outside.toml"
        outside.write_bytes(config_path.read_bytes())
        config_path.unlink()
        config_path.symlink_to(outside)
        result = self.run_qg("check", "--policy-from", revision)
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("pyproject.toml", result.stderr)
        self.assertIn("a symlink", result.stderr)
