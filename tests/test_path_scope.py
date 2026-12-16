"""Exercise path-scope through the gate on disposable repositories."""
from __future__ import annotations

from unittest import mock

from support import (
    BASE_CONFIG,
    FixtureCase,
    _add_check_to_class,
    fixture_check,
    fixture_context,
    output,
    report_object,
    report_rows,
)

from quality_gate import path_scope
from quality_gate.policy import ConfigError, GateError

__all__ = ()

CHECK = "path-scope"
SOURCE = "pkg/settings.md"
TEST_DATA = "tests/paths.txt"
PARENT = ".."


class PathScopeTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        self.add_file(TEST_DATA, "")
        text = BASE_CONFIG + """
[classes.test-data]
code = false
test = true
description = "Paths used to exercise the check"

[[rule]]
pattern = "tests/*.txt"
class = "test-data"
reason = "test fixtures"

[checks.path-scope]
adapter = "path_scope"
enforcement = "enforced"
"""
        text = _add_check_to_class(text, "doc", CHECK)
        self.write_config(_add_check_to_class(text, "test-data", CHECK))

    def assert_paths(self, expected: list[tuple[str, int, str]], *args: str) -> list[dict[str, object]]:
        result, document = self.run_json("--only", CHECK, *args)
        self.assertEqual(result.returncode, int(bool(expected)), output(result))
        check = self.check_by_id(document, CHECK)
        self.assertEqual(check["outcome"], "fail" if expected else "pass", output(result))
        findings = report_rows(check, "findings")
        measurements = [report_object(row, "measurement") for row in findings]
        self.assertCountEqual(
            [(row["path"], row["line"], row["literal"]) for row in measurements], expected,
        )
        for path, line, literal in expected:
            self.assertIn(f"{path}:{line}: {literal!r}", result.stderr)
            self.assertIn(
                "expected a path relative to the checkout, or a location from $HOME, XDG or a named variable",
                result.stderr,
            )
        return findings

    def test_home_root_paths_are_found(self) -> None:
        literals = ["/home/alice/settings", "/Users/bob/settings", "/root/settings"]
        self.add_file(SOURCE, "".join(f'settings = "{literal}"\n' for literal in literals))
        self.commit_all()
        self.assert_paths([(SOURCE, line, literal) for line, literal in enumerate(literals, 1)])

    def test_absolute_checkout_paths_are_found(self) -> None:
        root = self.repo.resolve()
        local = root / "pkg" / "local settings"
        self.add_file(TEST_DATA, f'root = "{root}"\nlocal = "{local}"\n')
        self.commit_all()
        self.assert_paths([(TEST_DATA, 1, str(root)), (TEST_DATA, 2, str(local))])

    def test_escaping_relative_path_is_found(self) -> None:
        literal = f"cache/{PARENT}/{PARENT}/{PARENT}/settings"
        self.add_file(SOURCE, f'settings = "{literal}"\n')
        self.commit_all()
        self.assert_paths([(SOURCE, 1, literal)])

    def test_violation_has_subject_value_and_threshold(self) -> None:
        self.add_file(SOURCE, 'settings = "/home/alice/settings"\n')
        self.commit_all()
        result, document = self.run_json("--only", CHECK)
        self.assertEqual(result.returncode, 1, output(result))
        finding, = report_rows(self.check_by_id(document, CHECK), "findings")
        self.assertTrue(finding.get("subject"), finding)
        self.assertEqual(finding["value"], 1)
        self.assertEqual(finding["threshold"], 0)
        self.assertEqual(finding["locations"], [{"path": SOURCE, "start_line": 1, "end_line": 1}])

    def test_inside_relative_path_is_allowed(self) -> None:
        self.add_file(SOURCE, f"settings = {PARENT}/local/settings\n")
        self.commit_all()
        self.assert_paths([])

    def test_test_flagged_class_allows_home_paths(self) -> None:
        self.add_file(TEST_DATA, "remote = /home/alice\nescape = ../../settings\n")
        self.commit_all()
        self.assert_paths([])

    def test_system_paths_and_urls_are_allowed(self) -> None:
        self.add_file(SOURCE, """
/dev/null /bin/sh /usr/bin/env /tmp
https://example.com/home/alice/settings
https://[::1]/home/alice/settings
file:///Users/alice/settings
custom+scheme://example.com/../../outside
$HOME/settings ${XDG_CONFIG_HOME}/home/alice/settings
""")
        self.commit_all()
        self.assert_paths([])

    def test_ci_workflow_paths_are_not_measured(self) -> None:
        workflow = ".github/workflows/check.yml"
        self.add_file(workflow, "cache: /home/gate/tools\n")
        self.write_config(self.config_path.read_text(encoding="utf-8") + """
[classes.ci]
code = false
description = "CI workflows declare paths in their own container layout"

[[rule]]
pattern = ".github/workflows/*.yml"
class = "ci"
reason = "CI workflows"
""")
        self.commit_all()
        result, document = self.run_json("--only", CHECK)
        self.assertEqual(result.returncode, 0, output(result))
        check = self.check_by_id(document, CHECK)
        self.assertEqual(check["outcome"], "pass", output(result))
        self.assertEqual(report_rows(check, "findings"), [])
        self.assertIn(f"{workflow}: not measured (class 'ci' is not selected)", result.stderr)

    def test_measurement_errors_mark_configuration_errors_by_kind(self) -> None:
        check = fixture_check(CHECK, "path_scope", None)
        context = fixture_context(check=check)
        cases = (
            (ConfigError("bad policy field"), True),
            (GateError("no such revision"), False),
        )
        for error, configuration in cases:
            with self.subTest(error=type(error).__name__):
                with mock.patch.object(path_scope, "_measure", side_effect=error):
                    result = path_scope._run_path_scope(context)
                self.assertEqual(result.outcome, "error")
                self.assertIs(result.configuration_error, configuration)

    def test_delta_ignores_unchanged_line(self) -> None:
        path = "pkg/local settings.md"
        literal = "/home/alice/settings"
        self.add_file(path, f"{literal}\nsettings = default\n")
        self.commit_all()
        self.add_file(path, f"{literal}\nsettings = {literal} {literal}\nbackup = {literal}\n")
        finding, = self.assert_paths([(path, 2, literal)], "--diff-base", "HEAD")
        self.assertEqual(finding["value"], 2)
        self.assertEqual(finding["location"], f"{path}:2")
        self.assertEqual(finding["locations"], [
            {"path": path, "start_line": 2, "end_line": 2},
            {"path": path, "start_line": 3, "end_line": 3},
        ])
