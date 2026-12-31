"""Exercise path-scope through the gate on disposable repositories."""
from __future__ import annotations

from unittest import mock
from typing import override

from support import (
    PARTIAL_EXIT,
    BASE_CONFIG,
    FixtureCase,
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
    @override
    def setUp(self) -> None:
        super().setUp()
        self.add_file(TEST_DATA, "")
        self.write_config(BASE_CONFIG + """
[checks.path-scope]
adapter = "path_scope"
""")

    def assert_paths(self, expected: list[tuple[str, int, str]], *args: str) -> list[dict[str, object]]:
        result, document = self.run_json("--only", CHECK, *args)
        self.assertEqual(result.returncode, 1 if expected else PARTIAL_EXIT, output(result))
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

    def test_paths_naming_the_checkout_directory_are_judged_as_any_other(self) -> None:
        root = self.repo.resolve()
        self.add_file(SOURCE, f'root = "{root}"\nlocal = "{root / "pkg" / "local settings"}"\n')
        self.commit_all()
        self.assert_paths([])

    def test_climbing_back_into_a_directory_of_the_checkout_name_is_found(self) -> None:
        literal = f"{PARENT}/{PARENT}/{self.repo.resolve().name}/settings"
        self.add_file(SOURCE, f'settings = "{literal}"\n')
        self.commit_all()
        self.assert_paths([(SOURCE, 1, literal)])

    def test_repeated_link_traversal_cannot_hide_an_escape_and_return(self) -> None:
        literal = ".here/" * 41 + f"{PARENT}/{PARENT}/{self.repo.name}/settings"
        source = self.add_file(SOURCE, f'settings = "{literal}"\n')
        (source.parent / ".here").symlink_to(".")
        self.commit_all()
        self.assert_paths([(SOURCE, 1, literal)])

    def test_link_cycle_cannot_establish_path_scope(self) -> None:
        source = self.add_file(SOURCE, f'settings = ".loop/{PARENT}/settings"\n')
        (source.parent / ".loop").symlink_to(".loop")
        self.commit_all()
        result, document = self.run_json("--only", CHECK)
        check = self.check_by_id(document, CHECK)
        self.assertEqual(check["outcome"], "error")
        self.assertIn("pkg/.loop: symlink cycle", result.stderr)
        self.assertIn("1 (class 'fixture' is not selected)", result.stderr)
        self.assertEqual(report_object(check, "measurement")["left_out"], {
            "class 'fixture' is not selected": [TEST_DATA],
        })

    def test_tree_links_are_followed_from_wherever_they_lead(self) -> None:
        (self.repo / "pkg").mkdir(exist_ok=True)
        (self.repo / "pkg" / ".down").symlink_to("nested/deeper")
        (self.repo / "pkg" / ".out").symlink_to(f"{PARENT}/{PARENT}")
        (self.repo / "pkg" / ".fixed").symlink_to(self.repo.resolve() / "pkg")
        inside = f".down/{PARENT}/{PARENT}/{PARENT}/settings"
        outside = [f".out/{PARENT}/settings", f".fixed/{PARENT}/settings"]
        self.add_file(SOURCE, "".join(f'settings = "{literal}"\n' for literal in (inside, *outside)))
        self.commit_all()
        self.assert_paths([(SOURCE, line, literal) for line, literal in enumerate(outside, 2)])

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

    def test_test_flagged_class_is_not_read(self) -> None:
        self.add_file(TEST_DATA, "remote = /home/alice\nescape = ../../settings\n")
        self.commit_all()
        self.assert_paths([])
        result, document = self.run_json("--only", CHECK)
        lines = [line for line in result.stderr.splitlines() if line.startswith(f"check: {CHECK} ")]
        self.assertEqual(len(lines), 1, result.stderr)
        self.assertIn("not measured: 1 (class 'fixture' is not selected)", lines[0])
        check = self.check_by_id(document, CHECK)
        self.assertEqual(report_object(check, "measurement")["left_out"], {
            "class 'fixture' is not selected": [TEST_DATA],
        })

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

    def test_ci_workflow_paths_are_measured(self) -> None:
        policy_text = self.config_path.read_text(encoding="utf-8")
        self.write_config(policy_text + 'classes = ["doc"]\n')
        refused = self.run_qg("check")
        self.assertEqual(refused.returncode, 2, output(refused))
        self.assertIn("checks.path-scope.classes: unknown key", refused.stderr)
        self.write_config(policy_text)
        workflow = ".github/workflows/check.yml"
        self.add_file(workflow, "cache: /home/gate/tools\n")
        self.commit_all()
        self.assert_paths([(workflow, 1, "/home/gate/tools")])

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

    def test_diff_base_scans_the_whole_file(self) -> None:
        path = "pkg/local settings.md"
        literal = "/home/alice/settings"
        self.add_file(path, f"{literal}\nsettings = default\n")
        self.commit_all()
        self.add_file(path, f"{literal}\nsettings = {literal} {literal}\nbackup = {literal}\n")
        finding, = self.assert_paths([(path, 1, literal)], "--diff-base", "HEAD")
        self.assertEqual(finding["value"], 3)
        self.assertEqual(finding["location"], f"{path}:1")
        self.assertEqual(finding["locations"], [
            {"path": path, "start_line": line, "end_line": line}
            for line in (1, 2, 3)
        ])

    def test_lines_without_scope_hints_skip_token_regex(self) -> None:
        self.add_file(SOURCE, "plain line one\nplain/relative/path\n/./home/alice/x\n/./root\n")
        with mock.patch.object(path_scope, "_TOKEN", wraps=path_scope._TOKEN) as token:
            rows = list(path_scope._file_occurrences(self.repo, SOURCE))
        self.assertEqual(
            [(row.locations[0].start_line, row.identity) for row in rows],
            [(3, "/./home/alice/x"), (4, "/./root")],
        )
        self.assertEqual(token.finditer.call_count, 2)
