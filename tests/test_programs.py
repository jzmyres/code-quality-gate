"""Exercise measured program files through the api_shape check."""
from __future__ import annotations

import contextlib
import io

from support import BASE_CONFIG, FixtureCase, output, report_rows

import quality_gate
from quality_gate import adapters, programs
from quality_gate.files import Inventory

__all__ = ()

_API_CONFIG = BASE_CONFIG + """
[api_shape]
error_root = "errors.PackageError"

[checks.api-shape]
adapter = "api_shape"
"""


class _PackageEntryTests(FixtureCase):
    def test_package_entry_runs_the_gate_command(self) -> None:
        argv = ["--repo", str(self.repo), "inventory"]
        try:
            with (
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                status = quality_gate.main(argv)
        except NotImplementedError as error:
            self.fail(f"package entry is not implemented: {error}")
        self.assertEqual(status, 0)


class ProgramFileTests(FixtureCase):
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

    def programs_found(self) -> frozenset[str]:
        config = adapters.load_config(self.repo)
        files, classes, _ = Inventory(self.repo, config).classify()
        context = adapters.AdapterContext(
            self.repo, config, config.checks["api-shape"], files, classes, "check", {}, self.base,
            language_drivers=adapters.language_drivers(), inventory_files=files,
        )
        return programs.program_files(context)

    def add_script(self, path: str = "script.py") -> None:
        self.add_file(path, 'def main():\n    """Run the documented tool."""\n    return 1\n')

    def test_a_launched_script_is_a_program_and_its_unnamed_function_is_reported(self) -> None:
        self.add_script()
        self.add_file("launcher.py", 'import subprocess\nsubprocess.run(["python3", "script.py"])\n')
        self.assertEqual(self.findings(), {
            ("orphan.py", "dead", "unused-public"),
            ("script.py", "main", "unused-public"),
        })
        self.assertEqual(self.programs_found(), {"script.py"})

    def test_a_makefile_launches_what_its_commands_name_and_not_what_its_comments_name(self) -> None:
        self.default_tool_env()
        self.add_script()
        self.write_config(_API_CONFIG + '[[rule]]\npattern = "Makefile"\nclass = "config"\n'
                          'reason = "Fixture make commands"\n')
        self.add_file("Makefile", "# replaces orphan.py\nrun:\n\tpython3 script.py # not orphan.py\n")
        self.assertEqual(self.findings(), {
            ("orphan.py", "dead", "unused-public"),
            ("script.py", "main", "unused-public"),
        })
        self.assertEqual(self.programs_found(), {"script.py"})

    def test_configured_runner_launches_script(self) -> None:
        self.add_script()
        self.write_config(_API_CONFIG + '[checks.probe]\nadapter = "command"\nclasses = ["python"]\n'
                          'run = ["{python}", "script.py"]\ntests_pattern = "^(\\\\d+) passed"\n')
        self.assertEqual(self.findings(), {
            ("orphan.py", "dead", "unused-public"),
            ("script.py", "main", "unused-public"),
        })
        self.assertEqual(self.programs_found(), {"script.py"})

    def test_test_runner_launches_script(self) -> None:
        self.add_script()
        self.write_config(_API_CONFIG + '[checks.tests]\nadapter = "tests"\n[checks.tests.python]\n'
                          'run = ["{python}", "script.py"]\ntests_pattern = "^Ran (\\\\d+) tests?"\n')
        self.assertEqual(self.findings(), {
            ("orphan.py", "dead", "unused-public"),
            ("script.py", "main", "unused-public"),
        })
        self.assertEqual(self.programs_found(), {"script.py"})

    def test_packaging_entries_name_modules_and_tool_settings_name_none(self) -> None:
        self.add_script()
        self.add_script("window.py")
        self.add_script("plugin.py")
        self.add_file("pyproject.toml", '[project]\nname = "fixture"\n'
                      '[project.scripts]\ntool = "script:main"\n'
                      '[project.gui-scripts]\nwindow = "window:main [extra]"\n'
                      '[project.entry-points.host]\nplugin = "plugin"\n'
                      '[tool.ruff]\nexclude = ["orphan.py"]\n')
        self.assertEqual(self.findings(), {
            ("orphan.py", "dead", "unused-public"),
            ("plugin.py", "main", "unused-public"),
        })
        self.assertEqual(self.programs_found(), {"script.py", "window.py", "plugin.py"})

    def test_packaging_entry_uses_import_root(self) -> None:
        (self.repo / "errors.py").unlink()
        self.add_file("src/errors.py", "class PackageError(Exception):\n    pass\n")
        self.add_script("src/pkg/cli.py")
        self.add_file("top.py", "value = 1\n")
        self.add_file("pyproject.toml", '[project]\nname = "fixture"\n'
                      '[project.scripts]\ntool = "pkg.cli:main"\n')
        self.write_config('python_import_roots = ["src"]\n' + _API_CONFIG)
        self.assertEqual(self.findings(), {("orphan.py", "dead", "unused-public")})

    def test_a_main_run_launches_a_script_and_a_path_load_does_not(self) -> None:
        self.add_script()
        self.add_file("launcher.py", 'import importlib.util\nimport runpy\n'
                      'runpy.run_path("script.py", run_name="__main__")\n'
                      'importlib.util.spec_from_file_location("orphan", "orphan.py")\n')
        self.assertEqual(self.findings(), {
            ("orphan.py", "dead", "unused-public"),
            ("script.py", "main", "unused-public"),
        })
        self.assertEqual(self.programs_found(), {"script.py"})

    def test_relative_and_absolute_launch_paths(self) -> None:
        self.add_script("pkg/sibling.py")
        self.add_script("pkg/run.py")
        self.add_script("pkg/direct.py")
        launcher = (
            'import subprocess\n'
            'subprocess.run(["python3", "sibling.py"])\n'
            'subprocess.run(["python3", "pkg/run.py"])\n'
            f'subprocess.run(["python3", {str(self.repo / "pkg/direct.py")!r}])\n'
            'subprocess.run(["python3", "/bin/true"])\n'
        )
        self.add_file("pkg/launcher.py", launcher)
        self.assertEqual(self.findings(), {
            ("orphan.py", "dead", "unused-public"),
            ("pkg/direct.py", "main", "unused-public"),
            ("pkg/run.py", "main", "unused-public"),
            ("pkg/sibling.py", "main", "unused-public"),
        })
        self.assertEqual(self.programs_found(), {"pkg/sibling.py", "pkg/run.py", "pkg/direct.py"})

    def test_a_module_option_launches_the_module(self) -> None:
        self.add_script("tool/__main__.py")
        self.add_script("script.py")
        self.add_file("launcher.py", 'import subprocess\nsubprocess.run(["python3", "-m", "tool"])\n'
                      'subprocess.run(["python3", "-m", "script"])\n')
        self.assertEqual(self.findings(), {
            ("orphan.py", "dead", "unused-public"),
            ("script.py", "main", "unused-public"),
            ("tool/__main__.py", "main", "unused-public"),
        })
        self.assertEqual(self.programs_found(), {"script.py", "tool/__main__.py"})

    def add_shell(self, content: str) -> None:
        self.write_config(_API_CONFIG + '''classes = ["python"]

[classes.shell]
code = true
description = "Shell fixture"

[[rule]]
pattern = "*.sh"
class = "shell"
reason = "Shell fixture"
''')
        self.add_file("start.sh", content)

    def test_a_shell_command_launches_the_file_it_executes(self) -> None:
        self.default_tool_env()
        self.add_script()
        self.add_shell("#!/bin/sh\n# ./orphan.py\n./script.py\n")
        self.assertEqual(self.findings(), {
            ("orphan.py", "dead", "unused-public"),
            ("script.py", "main", "unused-public"),
        })
        self.assertEqual(self.programs_found(), {"script.py"})

    def test_a_shell_file_without_its_parser_is_not_measured(self) -> None:
        self.add_shell("#!/bin/sh\n./orphan.py\n")
        result, document = self.run_json("--only", "api-shape")
        check = self.check_by_id(document, "api-shape")
        self.assert_missing_tool(result, check, language="bash", tool="shfmt")

    def test_unresolved_launch_argument_is_not_a_program(self) -> None:
        self.add_script()
        self.add_script("launched.py")
        self.add_file("launcher.py", 'import subprocess\ncommand = "script.py"\n'
                      'subprocess.run(["python3", command])\n'
                      'subprocess.run(["python3", "launched.py"])\n')
        self.assertEqual(self.findings(), {
            ("orphan.py", "dead", "unused-public"),
            ("script.py", "main", "unused-public"),
            ("launched.py", "main", "unused-public"),
        })
        self.assertEqual(self.programs_found(), {"launched.py"})

    def test_an_undecodable_packaging_file_is_an_error(self) -> None:
        self.add_file("pyproject.toml", "[project\n")
        result, document = self.run_json("--only", "api-shape")
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(document, "api-shape")
        self.assertEqual(check["outcome"], "error")
        self.assertIn("pyproject.toml", str(check["reason"]))

    def test_lisp_suite_declaration_launches_lisp_script(self) -> None:
        self.add_file("script.el", '(defun script-entry ()\n  "Run the documented entry."\n  1)\n')
        self.add_file("orphan.el", '(defun orphan-entry ()\n  "Unused fixture helper."\n  1)\n')
        self.write_config(_API_CONFIG + '''
[classes.native]
code = true
description = "Lisp fixture"

[[rule]]
pattern = "*.el"
class = "native"
reason = "Lisp fixture"

[checks.lisp-suite]
adapter = "tests"
[checks.lisp-suite.lisp]
suite = "script.el"
''')
        self.assertEqual(self.findings(), {
            ("orphan.py", "dead", "unused-public"),
            ("orphan.el", "orphan-entry", "unused-public"),
            ("script.el", "script-entry", "unused-public"),
        })
        self.assertEqual(self.programs_found(), {"script.el"})
