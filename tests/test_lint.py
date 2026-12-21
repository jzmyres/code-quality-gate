"""Exercise the unified lint check against the tools used by the shipped policy."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from support import BASE_CONFIG, GATE, FixtureCase, output
from support_lint import LINT_CONFIG, LISP_SOURCE

from quality_gate import lint
from quality_gate.adapters import load_config
from quality_gate.policy import ConfigError, PolicyTable

__all__ = ()


def config(options: str = "") -> str:
    return BASE_CONFIG + LINT_CONFIG + options + """
[classes.elisp]
code = true
description = "Elisp fixture"

[classes.shell]
code = true
description = "Shell fixture"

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
        self.add_file("a.py", '"""Print the fixture value."""\nprint(\'a\')\n')
        self.add_file("ruff.toml", '[lint]\nselect = ["F401"]\n')
        self.add_file("lint-sample.el", LISP_SOURCE)
        self.add_file("sample.sh", "#!/bin/bash\nexit 0\n")
        self.write_config(config())

    def test_matches_legacy_lint_diagnostics(self) -> None:
        from support import report_object, report_rows, report_value

        self.add_file("a.py", "import os\n")
        self.add_file("sample.sh", "#!/bin/bash\necho $1\n")
        result, document = self.run_json(env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(document, "lint")
        self.assertEqual(check["outcome"], "fail")
        self.assertEqual(
            [
                (row["path"], row["line"], row["rule"])
                for row in report_rows(check, "measurement", "diagnostics")
            ],
            [
                ("a.py", 1, "D100"), ("a.py", 1, "F401"), ("lint-sample.el", 9, "checkdoc"),
                ("lint-sample.el", 10, "byte-compile"), ("sample.sh", 2, "SC2086"),
            ],
        )
        self.assertEqual(report_value(check, "measurement", "not_measured"), [])
        self.assertNotIn("missing_readers", report_object(check["measurement"]))

    def test_gate_floor_enforces_selection_and_limits_without_profile(self) -> None:
        from support import report_rows

        (self.repo / "lint-sample.el").unlink()
        (self.repo / "sample.sh").unlink()
        self.write_config(BASE_CONFIG + LINT_CONFIG)
        self.add_file(
            "ruff.toml",
            "line-length = 120\n[lint]\nselect = [\"F401\"]\n[lint.pylint]\nmax-args = 50\n",
        )
        self.add_file(
            "a.py",
            "import os\n"
            "def f(a, b, c, d, e, f, flag: bool = False):\n"
            "    return flag\n"
            + "VALUE = '" + "x" * 115 + "'\n",
        )
        result, document = self.run_json("--only", "lint", env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        rules = {
            row["rule"] for row in report_rows(
                self.check_by_id(document, "lint"), "measurement", "diagnostics",
            )
        }
        self.assertLessEqual(
            {"E501", "ANN001", "ANN201", "FBT001", "FBT002", "PLR0913", "D100", "D103"},
            rules,
        )

    def test_shipped_ruff_requires_function_annotations(self) -> None:
        from support import report_rows

        self.add_file("ruff.toml", (GATE / "ruff.toml").read_bytes())
        (self.repo / "lint-sample.el").unlink()
        (self.repo / "sample.sh").unlink()
        self.write_config(
            BASE_CONFIG + LINT_CONFIG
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

    def test_shipped_ruff_and_types_accept_only_verified_override_names(self) -> None:
        from support import report_rows

        (self.repo / "lint-sample.el").unlink()
        (self.repo / "sample.sh").unlink()
        self.write_config(BASE_CONFIG + LINT_CONFIG + '\n[checks.types]\nadapter = "types"\n')
        self.add_file("ruff.toml", (GATE / "ruff.toml").read_bytes())
        self.add_file("a.py", '''\
"""Fixture module."""

import unittest
from typing import override


class Plain:
    """Plain fixture."""

    def addSuccess(self, test: unittest.TestCase) -> None:
        """Record nothing."""
        return None


class Result(unittest.TextTestResult):
    """Result fixture."""

    @override
    def addSuccess(self, test: unittest.TestCase) -> None:
        """Record nothing."""
        super().addSuccess(test)
''')
        self.add_file("b.py", '''\
"""Bogus fixture."""

import unittest
from typing import override


class Bogus:
    """Bogus fixture."""

    @override
    def addSuccess(self, test: unittest.TestCase) -> None:
        """Record nothing."""
        return None
''')
        result, document = self.run_json("--only", "lint", "types", env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        lint_rows = report_rows(self.check_by_id(document, "lint"), "measurement", "diagnostics")
        self.assertEqual(
            [(row["path"], row["line"], row["rule"]) for row in lint_rows],
            [("a.py", 10, "N802")],
        )
        type_rows = report_rows(self.check_by_id(document, "types"), "measurement", "diagnostics")
        self.assertEqual(
            [(row["path"], row["line"], row["rule"]) for row in type_rows],
            [("b.py", 11, "misc")],
        )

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
        documented = source.replace(
            '    print(enabled)', '    """Write the caller-selected mode to stdout."""\n    print(enabled)',
        )
        self.add_file("quality_gate/cli.py", documented)
        self.add_file("clean.py", documented)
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

    def test_clean_tools_pass_for_every_language_the_policy_selects(self) -> None:
        from support import report_rows, report_value

        self.add_file("lint-sample.el", LISP_SOURCE.replace('value"', 'value."')
                      .replace("lint-sample-missing-value)", "42)"))
        result, document = self.run_json(env=self.default_tool_env())
        self.assertEqual(result.returncode, 0, output(result))
        check = self.check_by_id(document, "lint")
        self.assertEqual(report_value(check, "measurement", "diagnostics"), [])
        self.assertIn("check: lint: ledger lint/bash: measured (read by checks.lint)", result.stderr)

        self.write_config(config('classes = ["elisp", "python"]\n'))
        result, document = self.run_json(env=self.default_tool_env())
        self.assertEqual(result.returncode, 0, output(result))
        excluded = {
            "check": "lint", "rule": "lint", "language": "bash", "status": "excluded",
            "reason": "the policy of checks.lint leaves out class shell", "paths": ["sample.sh"],
        }
        self.assertIn(excluded, report_rows(document, "ledger"))
        self.assertIn(f"check: lint: ledger lint/bash: excluded ({excluded['reason']})", result.stderr)


    def test_missing_ruff_is_a_python_gap(self) -> None:
        (self.repo / "lint-sample.el").unlink()
        (self.repo / "sample.sh").unlink()
        self.write_config(
            BASE_CONFIG + LINT_CONFIG
        )
        result, document = self.run_json("--only", "lint", tools_dir=self.base / "missing-ruff")
        self.assert_missing_tool(result, self.check_by_id(document, "lint"), language="python", tool="ruff")

    def test_a_missing_pinned_tool_is_resolved_by_the_one_fetch_command(self) -> None:
        result, _document = self.run_json("--only", "lint", tools_dir=self.base / "missing-ruff")
        self.assertEqual(
            [line for line in result.stderr.splitlines() if line.startswith("  Command: ")],
            ["  Command: python3 -I qg.py tools fetch"],
        )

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

        self.write_config(config().replace('adapter = "lint"', 'adapter = "lint"\nclasses = ["doc"]'))
        result, document = self.run_json()
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(document, "lint")
        self.assertEqual(check["outcome"], "fail")
        self.assertIn("no files selected", report_text(check, "reason"))


class RuffConfigTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        self.lint_policy = BASE_CONFIG
        self.lint_policy += LINT_CONFIG + 'ruff_config = "pyproject.toml"\n'
        self.write_config(self.lint_policy)

    def test_declared_pyproject_controls_the_pinned_ruff_check(self) -> None:
        from support import report_rows

        self.add_file("ruff.toml", '[lint]\nselect = ["F401"]\n')
        self.add_file("pyproject.toml", '[tool.ruff.lint]\nselect = ["F821"]\n')
        self.add_file("a.py", "import os\nmissing_name()\n")
        result, document = self.run_json("--only", "lint", env=self.default_tool_env())
        check = self.check_by_id(document, "lint")
        self.assertEqual(
            (result.returncode, [row["rule"] for row in report_rows(check, "measurement", "diagnostics")]),
            (1, ["D100", "F401", "F821"]),
            output(result),
        )

    def lint_diagnostics(self) -> list[tuple[str, int, str]]:
        from support import report_field, report_rows, report_text

        result, document = self.run_json("--only", "lint", env=self.default_tool_env())
        check = self.check_by_id(document, "lint")
        self.assertEqual(result.returncode, 1, output(result))
        return [
            (report_text(row, "path"), report_field(row, int, "line"), report_text(row, "rule"))
            for row in report_rows(check, "measurement", "diagnostics")
        ]

    def test_gate_floor_overrides_consumer_ignores_and_keeps_consumer_rules(self) -> None:
        self.add_file("pyproject.toml", """
[tool.ruff.lint]
select = ["ANN001", "E"]
extend-select = ["ANN201"]
ignore = ["E501", "ANN201"]
extend-ignore = ["F401"]
per-file-ignores = { "b.py" = ["F821", "ANN001"] }
""")
        self.add_file(
            "a.py",
            "import os\n"
            "def greet(person):\n"
            "    return person\n"
            f"VALUE = '{'x' * 100}'\n",
        )
        self.add_file("b.py", "missing_name()\ndef greet(person):\n    return person\n")
        self.assertEqual(
            self.lint_diagnostics(),
            [
                ("a.py", 1, "D100"), ("a.py", 1, "F401"), ("a.py", 2, "ANN001"),
                ("a.py", 2, "ANN201"), ("a.py", 2, "D103"), ("b.py", 1, "D100"),
                ("b.py", 1, "F821"), ("b.py", 2, "ANN001"), ("b.py", 2, "ANN201"),
                ("b.py", 2, "D103"),
            ],
        )

    def test_no_config_setting_hides_a_floor_rule(self) -> None:
        cases = {
            "top-level ignore": 'ignore = ["F401"]\n',
            "top-level per-file ignore": 'per-file-ignores = { "a.py" = ["F401"] }\n',
            "lint per-file ignore": 'lint.per-file-ignores = { "*" = ["ALL"] }\n',
            "forced exclusion": 'force-exclude = true\nexclude = ["a.py"]\n',
            "forced lint exclusion": 'force-exclude = true\nlint.exclude = ["a.py"]\n',
            "fix": "fix = true\n",
            "fix only": "fix-only = true\n",
        }
        source = "import os\n"
        for name, settings in cases.items():
            with self.subTest(setting=name):
                self.add_file("pyproject.toml", f'[tool.ruff]\nlint.select = ["F821"]\n{settings}')
                self.add_file("a.py", source)
                self.assertEqual(
                    self.lint_diagnostics(), [("a.py", 1, "D100"), ("a.py", 1, "F401")],
                )
                self.assertEqual((self.repo / "a.py").read_text(encoding="utf-8"), source)

    def test_gate_floor_adds_to_the_rules_ruff_selects_by_default(self) -> None:
        self.add_file("pyproject.toml", "[tool.ruff]\nline-length = 88\n")
        self.add_file("a.py", "import os\n" f"VALUE = '{'x' * 100}'\n")
        self.assertEqual(
            self.lint_diagnostics(),
            [("a.py", 1, "D100"), ("a.py", 1, "F401"), ("a.py", 1, "I001"), ("a.py", 2, "E501")],
        )

    def test_gate_floor_keeps_the_consumers_tighter_limits(self) -> None:
        self.add_file(
            "pyproject.toml",
            '[tool.ruff]\nline-length = 88\n[tool.ruff.lint]\nselect = ["F401"]\n'
            "[tool.ruff.lint.pylint]\nmax-args = 3\n",
        )
        self.add_file(
            "a.py",
            '"""Add four numbers."""\n\n\n'
            "def add(first: int, second: int, third: int, fourth: int) -> int:\n"
            '    """Return the sum."""\n'
            "    return first + second + third + fourth\n\n\n"
            f"VALUE = '{'x' * 90}'\n",
        )
        self.assertEqual(self.lint_diagnostics(), [("a.py", 4, "PLR0913"), ("a.py", 9, "E501")])

    def test_a_diagnostic_of_both_the_config_and_the_floor_is_reported_once_per_occurrence(self) -> None:
        self.add_file("pyproject.toml", '[tool.ruff.lint]\nselect = ["E741"]\n')
        self.add_file("a.py", "import os\nl, l = 1, 2\n")
        self.assertEqual(
            self.lint_diagnostics(),
            [("a.py", 1, "D100"), ("a.py", 1, "F401"), ("a.py", 2, "E741"), ("a.py", 2, "E741")],
        )

    def test_gate_floor_applies_without_a_config(self) -> None:
        self.write_config(
            BASE_CONFIG + LINT_CONFIG
        )
        self.add_file("a.py", f"VALUE = '{'x' * 100}'\n")
        self.assertEqual(self.lint_diagnostics(), [("a.py", 1, "D100")])

    def test_only_a_regular_self_contained_ruff_config_is_valid(self) -> None:
        def refusal(name: str) -> str:
            from quality_gate.lint import validate_ruff_config

            try:
                validate_ruff_config(self.repo, name)
            except Exception as error:
                return str(error)
            return "accepted"

        self.add_file("ruff.toml", '[lint]\nignore = ["F401"]\nper-file-ignores = { "a.py" = ["E501"] }\n')
        (self.repo / "linked.toml").symlink_to(self.repo / "ruff.toml")
        self.assertEqual(refusal("ruff.toml"), "accepted")
        self.assertEqual(refusal("linked.toml"), "linked.toml: Ruff config must be a regular file")

    def test_the_default_config_must_keep_its_ignores_in_reach_of_the_gate(self) -> None:
        from support import report_text

        self.write_config(
            BASE_CONFIG + LINT_CONFIG
        )
        self.add_file("other.toml", '[lint]\nignore = ["F401"]\n')
        self.add_file("a.py", "import os\n")
        per_file = 'extend-per-file-ignores = { "a.py" = ["F401"] }\n'
        cases = (
            ('extend = "other.toml"\n', "extend is unsupported"),
            (per_file, "extend-per-file-ignores is unsupported; use per-file-ignores"),
            (f"[lint]\n{per_file}", "extend-per-file-ignores is unsupported; use per-file-ignores"),
        )
        for content, reason in cases:
            with self.subTest(content=content):
                self.add_file("ruff.toml", content)
                result, document = self.run_json("--only", "lint", env=self.default_tool_env())
                self.assertEqual(result.returncode, 1, output(result))
                self.assertIn(reason, report_text(self.check_by_id(document, "lint"), "reason"))

    def test_config_path_must_name_a_supported_root_file(self) -> None:
        for invalid in ("../ruff.toml", "settings/ruff.toml", "/ruff.toml", "lint.toml"):
            with self.subTest(invalid=invalid):
                self.write_config(self.lint_policy.replace("pyproject.toml", invalid))
                with self.assertRaisesRegex(
                    ConfigError, r"checks\.lint\.ruff_config: expected a repository-root config",
                ):
                    load_config(self.repo)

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
                result, document = self.run_json("--only", "lint", env=self.default_tool_env())
                self.assertEqual(result.returncode, 1, output(result))
                check = self.check_by_id(document, "lint")
                self.assertIn("pyproject.toml", report_text(check, "reason"))
                self.assertIn(reason, report_text(check, "reason"))

    def test_lint_refuses_a_config_symlink(self) -> None:
        config_path = self.add_file("pyproject.toml", "[tool.ruff]\n")
        outside = self.base / "outside.toml"
        outside.write_bytes(config_path.read_bytes())
        config_path.unlink()
        config_path.symlink_to(outside)
        result = self.run_qg("check")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("pyproject.toml", result.stderr)
        self.assertIn("a symlink", result.stderr)


class PathValidationTests(unittest.TestCase):
    def test_relative_path_checks_root_escape_resolution_and_kind(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            root = base / "repo"
            root.mkdir()
            outside = base / "outside"
            outside.mkdir()
            (root / "link").symlink_to(outside, target_is_directory=True)
            table = PolicyTable({}, Path("quality-gate.toml"), "")
            lint.validate_relative_path(None, "anything", table, "load_path[0]", Path.is_file)
            for value, message in (
                ("", r"a repository-relative regular file"),
                ("../outside", r"a repository-relative regular file"),
                ("/absolute", r"a repository-relative regular file"),
                ("link", r"a repository-relative regular file"),
                (
                    "missing.py",
                    r"expected a regular file, got 'missing\.py' is missing or not a regular file",
                ),
            ):
                with self.subTest(value=value), self.assertRaisesRegex(ConfigError, message):
                    lint.validate_relative_path(root, value, table, "load_path[0]", Path.is_file)
            with mock.patch.object(Path, "resolve", side_effect=OSError("loop")):
                with self.assertRaisesRegex(
                    ConfigError, r"expected a repository-relative regular file, got loop",
                ):
                    lint.validate_relative_path(root, "missing.py", table, "load_path[0]", Path.is_file)
