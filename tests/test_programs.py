"""Exercise launch and packaging consumers through the api_shape check."""
from __future__ import annotations

import contextlib
import io

from support import BASE_CONFIG, FixtureCase, output, report_rows

import quality_gate
from typing import override

__all__ = ()

_API_CONFIG = BASE_CONFIG + """
[api_shape]
error_root = "errors.PackageError"

[checks.api-shape]
adapter = "api_shape"
"""


class _PackageEntryTests(FixtureCase):
    def test_package_entry_runs_the_gate_command(self) -> None:
        argv = ["--repo", str(self.repo), "standard"]
        try:
            with (
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                status = quality_gate.main(argv)
        except NotImplementedError as error:
            self.fail(f"package entry is not implemented: {error}")
        self.assertEqual(status, 0)


class ConsumerTests(FixtureCase):
    @override
    def setUp(self) -> None:
        super().setUp()
        self.add_file("errors.py", "class PackageError(Exception):\n    pass\n")
        self.add_file("orphan.py", 'def dead():\n    """Read the missing fixture value."""\n    return 1\n')
        self.write_config(_API_CONFIG)

    def findings(self) -> set[tuple[object, object, object]]:
        result, document = self.run_json("--only", "api-shape")
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(document, "api-shape")
        return {
            (row["path"], row["name"], row["rule"])
            for row in report_rows(check, "measurement", "findings")
        }

    def add_script(self, path: str = "script.py") -> None:
        self.add_file(path, 'def main():\n    """Run the documented tool."""\n    return 1\n')

    def test_packaging_tables_keep_named_definitions_in_use_and_tool_settings_name_none(self) -> None:
        self.add_script()
        self.add_script("window.py")
        self.add_script("plugin.py")
        self.add_file("pyproject.toml", '[project]\nname = "fixture"\n'
                      '[project.scripts]\ntool = "script:main"\n'
                      '[project.gui-scripts]\nwindow = "window:main [extra]"\n'
                      '[project.entry-points.host]\nplugin = "plugin:main"\n'
                      '[tool.ruff]\nexclude = ["orphan.py"]\n')
        self.assertEqual(self.findings(), {("orphan.py", "dead", "unused-public")})

    def test_packaging_entry_uses_import_root(self) -> None:
        (self.repo / "errors.py").unlink()
        self.add_file("src/errors.py", "class PackageError(Exception):\n    pass\n")
        self.add_script("src/pkg/cli.py")
        self.add_file("top.py", "value = 1\n")
        self.add_file("pyproject.toml", '[project]\nname = "fixture"\n'
                      '[project.scripts]\ntool = "pkg.cli:main"\n')
        self.write_config('python_import_roots = ["src"]\n' + _API_CONFIG)
        self.assertEqual(self.findings(), {("orphan.py", "dead", "unused-public")})

    def add_shell(self, content: str) -> None:
        self.write_config(_API_CONFIG)
        self.add_file("start.sh", content)

    def test_a_shell_file_without_its_parser_is_not_measured(self) -> None:
        self.add_shell("#!/bin/sh\n./orphan.py\n")
        result, document = self.run_json("--only", "api-shape")
        check = self.check_by_id(document, "api-shape")
        self.assert_missing_tool(result, check, language="bash", tool="shfmt")

    def test_an_undecodable_packaging_file_is_an_error(self) -> None:
        self.add_file("pyproject.toml", "[project\n")
        result, document = self.run_json("--only", "api-shape")
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(document, "api-shape")
        self.assertEqual(check["outcome"], "error")
        self.assertIn("pyproject.toml", str(check["reason"]))
