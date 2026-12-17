"""Prove catalog fixture parsing, judging and command failure modes."""

from __future__ import annotations

import contextlib
import io
import json
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

from support import GATE, FixtureCase, output

from quality_gate import adapters, checks, crap, runner, shape
from quality_gate.adapter_core import CatalogRule
from quality_gate.files import git
from quality_gate.policy import UsageError
from quality_gate.runner import COMPLETED, RunResult
from quality_gate.tools import RunTools

__all__ = ()

_FIXTURE = checks._CatalogFixture(
    name="case.toml",
    rule="names/banned",
    language="python",
    expect="flag",
    files={"quality-gate.toml": "schema = 2\n", "a.py": "tmp = 1\n"},
    commits=(),
)
_POLICY = """\
schema = 2

[names]
banned = ["tmp"]
min_length = 2

[classes.python]
code = true
description = "Python source"

[classes.config]
code = false
description = "Configuration"

[[rule]]
pattern = "*.py"
class = "python"
reason = "Python source"

[[rule]]
pattern = "*.toml"
class = "config"
reason = "Configuration"

[checks.names]
adapter = "names"
"""
_RESULT = json.dumps(
    {
        "schema": 3,
        "checks": [
            {
                "id": "names",
                "adapter": "names",
                "execution": "completed",
                "outcome": "fail",
                "findings": [{"rule": "names/banned", "subject": "a.py:1"}],
            }
        ],
    }
)


class CatalogParsingTests(unittest.TestCase):
    def parse(self, document: str) -> checks._CatalogFixture:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "case.toml"
            path.write_text(document, encoding="utf-8")
            return checks._parse_catalog_fixture(path, path.read_bytes())

    def test_text_requires_a_nonempty_string(self) -> None:
        self.assertEqual(checks._catalog_text("value", "field"), "value")
        for value in (1, "", "  "):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "non-empty string"):
                checks._catalog_text(value, "field")

    def test_file_entries_require_string_contents_and_exact_paths(self) -> None:
        self.assertEqual(checks._catalog_file_entry("a.py", "x = 1\n", "files"), ("a.py", "x = 1\n"))
        for relative, content in ((1, "x"), ("a.py", 1)):
            with (
                self.subTest(relative=relative, content=content),
                self.assertRaisesRegex(
                    ValueError,
                    "string paths and contents",
                ),
            ):
                checks._catalog_file_entry(relative, content, "files")
        with self.assertRaisesRegex(Exception, "exact path"):
            checks._catalog_file_entry("*.py", "x = 1\n", "files")

    def test_files_require_a_nonempty_table(self) -> None:
        self.assertEqual(checks._catalog_files({"a.py": "x = 1\n"}, "files"), {"a.py": "x = 1\n"})
        values: list[object] = [[], {}]
        for value in values:
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "non-empty table"):
                checks._catalog_files(value, "files")

    def test_commits_require_exact_keys_and_files(self) -> None:
        self.assertEqual(
            checks._catalog_commit({"message": "change", "files": {"a.py": "x = 1\n"}}, "commits[0]"),
            checks._CatalogCommit(message="change", files={"a.py": "x = 1\n"}),
        )
        with self.assertRaisesRegex(ValueError, "expected a table"):
            checks._catalog_commit([], "commits[0]")
        with self.assertRaisesRegex(ValueError, "expected keys message, files"):
            checks._catalog_commit({"message": "change"}, "commits[0]")

    def test_commits_default_to_empty_and_accept_tables(self) -> None:
        self.assertEqual(checks._catalog_commits(None, "case"), ())
        with self.assertRaisesRegex(ValueError, "array of tables"):
            checks._catalog_commits({}, "case")
        commit = checks._catalog_commit({"message": "change", "files": {"a.py": ""}}, "commit")
        self.assertEqual(
            checks._catalog_commits([{"message": "change", "files": {"a.py": ""}}], "case"), (commit,)
        )

    def test_missing_keys_reports_each_required_key(self) -> None:
        self.assertEqual(checks._catalog_missing_keys({}), ["rule", "language", "expect", "files"])
        self.assertEqual(checks._catalog_missing_keys({"rule": "a/b"}), ["language", "expect", "files"])

    def test_keys_refuse_missing_or_unknown_names(self) -> None:
        checks._catalog_keys({"rule": "r", "language": "l", "expect": "flag", "files": {}}, "case")
        for document, pattern in (
            ({"rule": "r", "language": "l", "expect": "flag", "files": {}, "extra": 1}, "unknown extra"),
            ({"rule": "r", "language": "l", "expect": "flag"}, "missing files"),
            ({}, "missing .*unknown none"),
        ):
            with self.subTest(document=document), self.assertRaisesRegex(ValueError, pattern):
                checks._catalog_keys(document, "case")

    def test_parses_a_fixture_with_commits(self) -> None:
        fixture = self.parse("""\
rule = "names/banned"
language = "python"
expect = "pass"
files = { "quality-gate.toml" = "schema = 2\\n" }

[[commits]]
message = "add source"
files = { "a.py" = "value = 1\\n" }
""")
        self.assertEqual(fixture.name, "case.toml")
        self.assertEqual((fixture.rule, fixture.language, fixture.expect), ("names/banned", "python", "pass"))
        self.assertEqual(fixture.files, {"quality-gate.toml": "schema = 2\n"})
        self.assertEqual(fixture.commits[0].message, "add source")

    def test_parse_refuses_invalid_toml_expect_and_schema_keys(self) -> None:
        for document, pattern in (
            ("not toml", "valid TOML"),
            (
                """\
rule = "names/banned"
language = "python"
expect = "maybe"
files = { "quality-gate.toml" = "schema = 2\\n" }
""",
                "expected one of flag, pass",
            ),
            (
                """\
rule = "names/banned"
language = "python"
expect = "flag"
""",
                "missing files",
            ),
        ):
            with self.subTest(document=document), self.assertRaisesRegex(Exception, pattern):
                self.parse(document)

    def test_rule_table_reads_builtins_and_adapters(self) -> None:
        table = checks._catalog_rule_table()
        self.assertIn("inventory/unclassified-file", table)
        self.assertEqual(table["shape/SCC"].languages, ("python", "lisp", "bash"))


class CatalogTreeTests(unittest.TestCase):
    def fixture(self) -> checks._CatalogFixture:
        return checks._CatalogFixture(
            name="case.toml",
            rule="names/banned",
            language="python",
            expect="flag",
            files={"quality-gate.toml": _POLICY, "a.py": "value = 1\n"},
            commits=(checks._CatalogCommit(message="change", files={"a.py": "tmp = 1\n"}),),
        )

    def test_builds_files_and_follow_up_commits(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            checks._build_catalog_tree(root, self.fixture())
            self.assertEqual((root / "a.py").read_text(encoding="utf-8"), "tmp = 1\n")
            log = git(root, ["log", "--format=%s"], "catalog test log").decode()
            self.assertEqual(log.splitlines(), ["change", "fixture base"])

    def test_policy_checks_require_a_checks_table(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.add_policy(root, "schema = 2\n")
            with self.assertRaisesRegex(ValueError, "expected a \\[checks\\] table"):
                checks._catalog_policy_checks(root)
            self.add_policy(root, "schema = 2\n[checks.names]\nadapter = 'names'\n")
            self.assertEqual(checks._catalog_policy_checks(root), {"names": {"adapter": "names"}})
            self.add_policy(root, "schema = 2\n[checks]\nnames = 1\n")
            self.assertEqual(checks._catalog_policy_checks(root), {})

    def add_policy(self, root: Path, text: str) -> None:
        (root / "quality-gate.toml").write_text(text, encoding="utf-8")

    def test_policy_checks_refuse_missing_and_invalid_files(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaisesRegex(Exception, "cannot scan quality-gate.toml"):
                checks._catalog_policy_checks(root)
            self.add_policy(root, "not toml")
            with self.assertRaisesRegex(Exception, "valid TOML"):
                checks._catalog_policy_checks(root)

    def test_check_id_requires_exactly_one_adapter_check(self) -> None:
        fixture = self.fixture()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.add_policy(root, _POLICY)
            self.assertEqual(checks._fixture_check_id(root, fixture), ("names", None))
            self.add_policy(root, "schema = 2\n[checks]\n")
            self.assertEqual(
                checks._fixture_check_id(root, fixture),
                (None, "quality-gate.toml: expected one check for adapter 'names', got none"),
            )
            self.add_policy(root, _POLICY + "\n[checks.other]\nadapter = 'names'\n")
            self.assertEqual(
                checks._fixture_check_id(root, fixture),
                (None, "quality-gate.toml: expected one check for adapter 'names', got names, other"),
            )

    def test_external_command_targets_the_gate_check(self) -> None:
        command = checks._catalog_external_command(Path("/repo"), "shape", Path("/gate"))
        self.assertEqual(command[:4], [sys.executable, "-I", "/gate/qg.py", "--repo"])
        self.assertEqual(command[-4:], ["check", "--json", "--only", "shape"])
        self.assertEqual(command[4:6], ["/repo", "--tools-dir"])


class CatalogExecutionTests(unittest.TestCase):
    def test_external_check_returns_json_or_names_the_execution_failure(self) -> None:
        root = Path("/repo")
        gate = Path("/gate")
        completed = RunResult(("qg.py",), COMPLETED, 1, stdout=b'{"schema": 3}')
        with mock.patch.object(runner, "run", return_value=completed):
            self.assertEqual(
                checks._run_external_catalog_check(root, "names", gate),
                ('{"schema": 3}', None),
            )
        for result, expected in (
            (RunResult(("qg.py",), "error", None, error="killed"), "/gate/qg.py: killed"),
            (RunResult(("qg.py",), "error", None, stderr=b"broken"), "/gate/qg.py: broken"),
            (RunResult(("qg.py",), "budget", None), "/gate/qg.py: budget"),
        ):
            with self.subTest(result=result), mock.patch.object(runner, "run", return_value=result):
                self.assertEqual(checks._run_external_catalog_check(root, "names", gate), (None, expected))

    def test_own_check_captures_json_and_refuses_load_errors(self) -> None:
        tools = RunTools(Path("lock"), "sha", {})
        root = Path("/repo")
        with (
            mock.patch.object(checks, "load_config", return_value=mock.Mock()),
            mock.patch.object(checks, "command_check", side_effect=lambda *_args, **_kwargs: print("{}")),
        ):
            self.assertEqual(checks._run_own_catalog_check(root, "names", tools), ("{}\n", None))
        with mock.patch.object(checks, "load_config", side_effect=checks.GateError("bad policy")):
            self.assertEqual(checks._run_own_catalog_check(root, "names", tools), (None, "bad policy"))

    def test_check_dispatch_uses_the_external_gate_when_given(self) -> None:
        with mock.patch.object(checks, "_run_external_catalog_check", return_value=("{}", None)) as external:
            self.assertEqual(
                checks._run_catalog_check(Path("/repo"), "names", tools=None, gate=Path("/gate")),
                ("{}", None),
            )
        external.assert_called_once()
        with mock.patch.object(checks, "_run_own_catalog_check", return_value=("[]", None)) as own:
            self.assertEqual(
                checks._run_catalog_check(
                    Path("/repo"), "names", tools=RunTools(Path("l"), "s", {}), gate=None
                ),
                ("[]", None),
            )
        own.assert_called_once()


class CatalogJudgingTests(unittest.TestCase):
    def test_result_document_requires_schema_three(self) -> None:
        self.assertEqual(checks._catalog_result_document('{"schema": 3, "checks": []}')["schema"], 3)
        for text, pattern in (
            ('{"schema": 2}', "expected schema 3"),
            ('{"schema": "3"}', "expected schema 3"),
            ("[]", "expected a JSON object"),
        ):
            with self.subTest(text=text), self.assertRaisesRegex(ValueError, pattern):
                checks._catalog_result_document(text)

    def test_result_rows_decode_rows_and_validate_findings(self) -> None:
        rows = checks._catalog_result_rows(_RESULT)
        self.assertEqual(
            rows,
            [
                checks._CatalogResultRow(
                    identifier="names",
                    adapter="names",
                    execution="completed",
                    outcome="fail",
                    rules=("names/banned",),
                )
            ],
        )
        for text, pattern in (
            (json.dumps({"schema": 3, "checks": {}}), "expected a JSON array"),
            (json.dumps({"schema": 3, "checks": [{}]}), "catalog result checks\\[0\\]\\.id"),
            (
                json.dumps(
                    {
                        "schema": 3,
                        "checks": [
                            {
                                "id": "n",
                                "adapter": "a",
                                "execution": "completed",
                                "outcome": "fail",
                                "findings": [{}],
                            }
                        ],
                    }
                ),
                "catalog result checks\\[0\\]\\.findings\\[0\\]\\.rule",
            ),
        ):
            with self.subTest(text=text), self.assertRaisesRegex(ValueError, pattern):
                checks._catalog_result_rows(text)

    def test_finding_rule_requires_a_rule_string(self) -> None:
        self.assertEqual(checks._catalog_finding_rule("finding", {"rule": "names/banned"}), "names/banned")
        with self.assertRaisesRegex(ValueError, "expected str"):
            checks._catalog_finding_rule("finding", {"rule": 1})

    def test_check_row_requires_one_matching_row(self) -> None:
        row = checks._CatalogResultRow(
            identifier="names", adapter="names", execution="completed", outcome="pass", rules=()
        )
        self.assertEqual(checks._catalog_check_row([row], "names"), (row, None))
        self.assertEqual(
            checks._catalog_check_row([], "names"), (None, "result JSON has 0 rows for check 'names'")
        )
        self.assertEqual(
            checks._catalog_check_row([row, row], "names"),
            (None, "result JSON has 2 rows for check 'names'"),
        )

    def test_measurement_problem_names_adapter_execution_or_outcome(self) -> None:
        row = checks._CatalogResultRow(
            identifier="names", adapter="names", execution="completed", outcome="pass", rules=()
        )
        self.assertIsNone(checks._catalog_measurement_problem(row, "names"))
        for changed, expected in (
            (
                checks._CatalogResultRow(
                    identifier="names", adapter="other", execution="completed", outcome="pass", rules=()
                ),
                "reported adapter 'other'",
            ),
            (
                checks._CatalogResultRow(
                    identifier="names", adapter="names", execution="error", outcome="pass", rules=()
                ),
                "execution is 'error'",
            ),
            (
                checks._CatalogResultRow(
                    identifier="names",
                    adapter="names",
                    execution="completed",
                    outcome="unsupported",
                    rules=(),
                ),
                "outcome is 'unsupported'",
            ),
        ):
            with self.subTest(expected=expected):
                self.assertIn(expected, checks._catalog_measurement_problem(changed, "names") or "")

    def test_flag_fixture_requires_a_finding_of_its_rule(self) -> None:
        fixture = _FIXTURE
        found = checks._CatalogResultRow(
            identifier="names",
            adapter="names",
            execution="completed",
            outcome="fail",
            rules=("names/banned",),
        )
        self.assertEqual(checks._judge_flag_fixture(found, fixture), ("flag", None))
        other = checks._CatalogResultRow(
            identifier="names",
            adapter="names",
            execution="completed",
            outcome="fail",
            rules=("names/min_length",),
        )
        outcome, failure = checks._judge_flag_fixture(other, fixture)
        self.assertEqual(outcome, "flag")
        self.assertIn("reported no finding of rule names/banned", failure or "")
        clean = checks._CatalogResultRow(
            identifier="names", adapter="names", execution="completed", outcome="pass", rules=()
        )
        self.assertEqual(checks._judge_flag_fixture(clean, fixture)[0], "pass")

    def test_pass_fixture_requires_no_findings_and_a_passing_outcome(self) -> None:
        fixture = checks._CatalogFixture(
            name="pass.toml",
            rule="names/banned",
            language="python",
            expect="pass",
            files={"quality-gate.toml": "schema = 2\n"},
            commits=(),
        )
        clean = checks._CatalogResultRow(
            identifier="names", adapter="names", execution="completed", outcome="pass", rules=()
        )
        self.assertEqual(checks._judge_pass_fixture(clean, fixture), ("pass", None))
        found = checks._CatalogResultRow(
            identifier="names",
            adapter="names",
            execution="completed",
            outcome="fail",
            rules=("names/banned", "names/min_length"),
        )
        self.assertEqual(
            checks._judge_pass_fixture(found, fixture),
            ("flag", "pass fixture reported findings: names/banned, names/min_length"),
        )
        failed = checks._CatalogResultRow(
            identifier="names", adapter="names", execution="completed", outcome="fail", rules=()
        )
        self.assertEqual(
            checks._judge_pass_fixture(failed, fixture),
            ("not measured", "pass fixture check outcome is 'fail'"),
        )

    def test_rows_or_error_reports_json_failures(self) -> None:
        self.assertEqual(checks._catalog_rows_or_error(_RESULT)[1], None)
        rows, error = checks._catalog_rows_or_error("not json")
        self.assertIsNone(rows)
        self.assertIn("cannot read result JSON", error or "")

    def test_missing_text_defaults_only_without_an_error(self) -> None:
        self.assertEqual(checks._catalog_missing_text(None), "catalog check produced no JSON")
        self.assertEqual(checks._catalog_missing_text("failed"), "failed")

    def test_judge_refuses_missing_unreadable_and_unmeasured_results(self) -> None:
        fixture = _FIXTURE
        self.assertEqual(
            checks._judge_catalog_result(None, "failed", fixture, "names"),
            ("not measured", "failed"),
        )
        self.assertEqual(
            checks._judge_catalog_result(None, None, fixture, "names"),
            ("not measured", "catalog check produced no JSON"),
        )
        outcome, failure = checks._judge_catalog_result("not json", None, fixture, "names")
        self.assertEqual(outcome, "not measured")
        self.assertIn("cannot read result JSON", failure or "")
        outcome, failure = checks._judge_catalog_result('{"schema": 3, "checks": []}', None, fixture, "names")
        self.assertEqual(outcome, "not measured")
        self.assertIn("0 rows", failure or "")
        unsupported = json.dumps(
            {
                "schema": 3,
                "checks": [
                    {
                        "id": "names",
                        "adapter": "names",
                        "execution": "completed",
                        "outcome": "unsupported",
                        "findings": [],
                    }
                ],
            }
        )
        self.assertEqual(
            checks._judge_catalog_result(unsupported, None, fixture, "names"),
            ("not measured", "check 'names' outcome is 'unsupported'"),
        )
        self.assertEqual(checks._judge_catalog_result(_RESULT, None, fixture, "names"), ("flag", None))

    def test_judge_uses_pass_branch_for_pass_fixture(self) -> None:
        fixture = checks._CatalogFixture(
            name="pass.toml",
            rule="names/banned",
            language="python",
            expect="pass",
            files={"quality-gate.toml": "schema = 2\n"},
            commits=(),
        )
        clean = json.dumps(
            {
                "schema": 3,
                "checks": [
                    {
                        "id": "names",
                        "adapter": "names",
                        "execution": "completed",
                        "outcome": "pass",
                        "findings": [],
                    }
                ],
            }
        )
        self.assertEqual(checks._judge_catalog_result(clean, None, fixture, "names"), ("pass", None))


class CatalogCompletenessTests(unittest.TestCase):
    def fixture(self, name: str, rule: str, language: str | None, expect: str) -> checks._CatalogFixture:
        return checks._CatalogFixture(
            name=name,
            rule=rule,
            language=language,
            expect=expect,
            files={"quality-gate.toml": "schema = 2\n"},
            commits=(),
        )

    def test_language_helpers_select_rows_and_label_language(self) -> None:
        rows = [self.fixture("a.toml", "names/banned", "python", "flag")]
        self.assertEqual(checks._catalog_rows_for_language(rows, "python"), rows)
        self.assertEqual(checks._catalog_rows_for_language(rows, "lisp"), [])
        self.assertEqual(checks._catalog_language_label(None), "")
        self.assertEqual(checks._catalog_language_label("lisp"), " language lisp")
        self.assertTrue(checks._catalog_has_verdict(rows, "flag"))
        self.assertFalse(checks._catalog_has_verdict(rows, "pass"))

    def test_language_failures_name_missing_fixture_and_verdict(self) -> None:
        self.assertEqual(
            checks._completeness_language_failures("names/banned", "python", []),
            ["rule names/banned language python has no fixture"],
        )
        rows = [self.fixture("a.toml", "names/banned", "python", "flag")]
        self.assertEqual(
            checks._completeness_language_failures("names/banned", "python", rows),
            ["rule names/banned language python has no pass fixture"],
        )
        rows = [self.fixture("a.toml", "names/banned", None, "flag")]
        self.assertEqual(
            checks._completeness_language_failures("names/banned", None, rows),
            ["rule names/banned has no pass fixture"],
        )

    def test_rule_failures_cover_empty_repository_wide_and_languages(self) -> None:
        rule = CatalogRule("banned", ("python", "lisp"))
        self.assertEqual(
            checks._completeness_rule_failures("names/banned", rule, []),
            ["rule names/banned has no fixture"],
        )
        wide = CatalogRule("secret", ())
        rows = [
            self.fixture("a.toml", "secrets/secret", "python", "flag"),
            self.fixture("b.toml", "secrets/secret", "python", "pass"),
        ]
        self.assertEqual(checks._completeness_rule_failures("secrets/secret", wide, rows), [])
        rows = [
            self.fixture("a.toml", "names/banned", "python", "flag"),
            self.fixture("b.toml", "names/banned", "python", "pass"),
            self.fixture("c.toml", "names/banned", "lisp", "flag"),
        ]
        self.assertEqual(
            checks._completeness_rule_failures("names/banned", rule, rows),
            ["rule names/banned language lisp has no pass fixture"],
        )

    def test_completeness_checks_every_rule(self) -> None:
        rules = {"names/banned": CatalogRule("banned", ("python",))}
        rows = [
            self.fixture("a.toml", "names/banned", "python", "flag"),
            self.fixture("b.toml", "names/banned", "python", "pass"),
        ]
        self.assertEqual(checks._completeness_failures(rules, rows), [])
        rules["names/min_length"] = CatalogRule("min_length", ("python",))
        self.assertEqual(
            checks._completeness_failures(rules, rows),
            ["rule names/min_length has no fixture"],
        )

    def test_fixture_problem_refuses_unknown_rules_and_languages(self) -> None:
        rules = {
            "names/banned": CatalogRule("banned", ("python",)),
            "secrets/secret": CatalogRule("secret", ()),
        }
        self.assertEqual(
            checks._catalog_fixture_problem(_FIXTURE, rules),
            None,
        )
        unknown = checks._CatalogFixture(
            name="unknown.toml",
            rule="other/rule",
            language="python",
            expect="flag",
            files={"quality-gate.toml": "schema = 2\n"},
            commits=(),
        )
        self.assertEqual(
            checks._catalog_fixture_problem(unknown, rules),
            "rule 'other/rule' is not in the catalog",
        )
        wrong_language = checks._CatalogFixture(
            name="wrong.toml",
            rule="names/banned",
            language="lisp",
            expect="flag",
            files={"quality-gate.toml": "schema = 2\n"},
            commits=(),
        )
        self.assertEqual(
            checks._catalog_fixture_problem(wrong_language, rules),
            "rule 'names/banned' does not read language 'lisp'",
        )

    def test_partition_separates_runnable_and_rejected_fixtures(self) -> None:
        rules = {"names/banned": CatalogRule("banned", ("python",))}
        unknown = checks._CatalogFixture(
            name="unknown.toml",
            rule="other/rule",
            language="python",
            expect="flag",
            files={"quality-gate.toml": "schema = 2\n"},
            commits=(),
        )
        rows, rejected, failures = checks._partition_catalog_fixtures([_FIXTURE, unknown], rules)
        self.assertEqual(rows, [_FIXTURE])
        self.assertEqual(rejected, [(unknown, "not measured", None)])
        self.assertEqual(failures, ["unknown.toml: other/rule: rule 'other/rule' is not in the catalog"])

    def test_parse_directory_collects_valid_fixtures_and_failures(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "valid.toml").write_text(
                """\
rule = "names/banned"
language = "python"
expect = "flag"
files = { "quality-gate.toml" = "schema = 2\\n" }
""",
                encoding="utf-8",
            )
            (root / "broken.toml").write_text("not toml", encoding="utf-8")
            (root / "ignored.txt").write_text("not a fixture", encoding="utf-8")
            rows, failures = checks._parse_catalog_directory(root)
            self.assertEqual([row.name for row in rows], ["valid.toml"])
            self.assertEqual(len(failures), 1)
            self.assertIn("broken.toml:", failures[0])

    def test_directory_defaults_to_checkout_fixtures_and_refuses_missing(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "tests" / "fixtures" / "catalog").mkdir(parents=True)
            with mock.patch.object(checks, "_GATE_CHECKOUT", root):
                self.assertEqual(checks._catalog_directory(None), root / "tests" / "fixtures" / "catalog")
            with self.assertRaisesRegex(UsageError, "expected a fixtures directory"):
                checks._catalog_directory("missing")

    def test_directory_accepts_an_existing_explicit_path(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            self.assertEqual(checks._catalog_directory(str(root)), root)

    def test_existing_completeness_helpers_handle_empty_language_rows(self) -> None:
        rows = [self.fixture("a.toml", "names/banned", None, "pass")]
        self.assertEqual(
            checks._completeness_language_failures("names/banned", None, rows),
            ["rule names/banned has no flag fixture"],
        )
        rule = CatalogRule("banned", ("python", "lisp"))
        python_rows = [
            self.fixture("a.toml", "names/banned", "python", "flag"),
            self.fixture("b.toml", "names/banned", "python", "pass"),
        ]
        self.assertEqual(
            checks._completeness_rule_failures("names/banned", rule, python_rows),
            ["rule names/banned language lisp has no fixture"],
        )
        self.assertIsNone(
            checks._catalog_fixture_problem(
                checks._CatalogFixture(
                    name="wide.toml",
                    rule="secrets/secret",
                    language="python",
                    expect="flag",
                    files={"quality-gate.toml": "schema = 2\n"},
                    commits=(),
                ),
                {"secrets/secret": CatalogRule("secret", ())},
            )
        )

    def test_gate_path_requires_qg_py(self) -> None:
        self.assertIsNone(checks._catalog_gate_path(None))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaisesRegex(UsageError, "expected a gate checkout with qg.py"):
                checks._catalog_gate_path(str(root))
            (root / "qg.py").write_text("", encoding="utf-8")
            self.assertEqual(checks._catalog_gate_path(str(root)), root.resolve())


class CatalogRunTests(unittest.TestCase):
    def fixture(self) -> checks._CatalogFixture:
        return checks._CatalogFixture(
            name="case.toml",
            rule="names/banned",
            language="python",
            expect="flag",
            files={"quality-gate.toml": _POLICY, "a.py": "tmp = 1\n"},
            commits=(),
        )

    def test_fixture_run_builds_judges_and_reports_errors(self) -> None:
        fixture = self.fixture()
        with mock.patch.object(checks, "_run_catalog_check", return_value=(_RESULT, None)):
            self.assertEqual(
                checks._run_catalog_fixture(fixture, tools=None, gate=None),
                ("flag", None),
            )
        with mock.patch.object(checks, "_build_catalog_tree", side_effect=checks.GateError("bad tree")):
            self.assertEqual(
                checks._run_catalog_fixture(fixture, tools=None, gate=None),
                ("not measured", "bad tree"),
            )
        missing_policy = checks._CatalogFixture(
            name="missing.toml",
            rule="names/banned",
            language="python",
            expect="flag",
            files={"quality-gate.toml": "schema = 2\n[checks]\n", "a.py": "tmp = 1\n"},
            commits=(),
        )
        self.assertEqual(
            checks._run_catalog_fixture(missing_policy, tools=None, gate=None),
            ("not measured", "quality-gate.toml: expected one check for adapter 'names', got none"),
        )

    def test_run_rows_and_failure_lines_keep_order_and_not_measured(self) -> None:
        first = self.fixture()
        second = replace(first, name="other.toml", expect="pass")
        with mock.patch.object(
            checks,
            "_run_catalog_fixture",
            side_effect=[("flag", None), ("not measured", "bad json")],
        ):
            results = checks._run_catalog_rows([first, second], tools=None, gate=None)
        self.assertEqual(
            results,
            [(first, "flag", None), (second, "not measured", "bad json")],
        )
        self.assertEqual(
            checks._catalog_result_failures(results),
            ["other.toml: names/banned: not measured: bad json"],
        )
        self.assertEqual(
            checks._catalog_result_failures([(first, "flag", "no finding")]),
            ["case.toml: names/banned: no finding"],
        )

    def test_print_helpers_write_lines_to_their_streams(self) -> None:
        fixture = self.fixture()
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            checks._print_catalog_rows([(fixture, "flag", None)])
            checks._print_catalog_failures(["case.toml: names/banned: missing"])
        self.assertEqual(stdout.getvalue(), "names/banned python flag flag\n")
        self.assertEqual(stderr.getvalue(), "catalog: case.toml: names/banned: missing\n")

    def test_command_runs_rows_and_complete_failures(self) -> None:
        fixture = self.fixture()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            stdout = io.StringIO()
            stderr = io.StringIO()
            with (
                mock.patch.object(checks, "_parse_catalog_directory", return_value=([fixture], [])),
                mock.patch.object(checks, "_run_catalog_rows", return_value=[(fixture, "flag", None)]),
            ):
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    code = checks.command_catalog(str(root), complete=False, gate=None)
            self.assertEqual(code, 0)
            self.assertIn("names/banned python flag flag", stdout.getvalue())
            stdout = io.StringIO()
            stderr = io.StringIO()
            with (
                mock.patch.object(checks, "_parse_catalog_directory", return_value=([fixture], [])),
                mock.patch.object(checks, "_run_catalog_rows", return_value=[(fixture, "flag", None)]),
            ):
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    code = checks.command_catalog(str(root), complete=True, gate=None)
            self.assertEqual(code, 1)
            self.assertIn("catalog: rule names/min_length has no fixture", stderr.getvalue())

    def test_command_uses_the_named_gate_and_reports_failed_rows(self) -> None:
        fixture = self.fixture()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            gate = root / "gate"
            gate.mkdir()
            (gate / "qg.py").write_text("", encoding="utf-8")
            stdout = io.StringIO()
            stderr = io.StringIO()
            with mock.patch.object(checks, "_parse_catalog_directory", return_value=([fixture], ["parse"])):
                with mock.patch.object(
                    checks,
                    "_run_catalog_rows",
                    return_value=[(fixture, "flag", "no finding")],
                ) as rows:
                    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                        code = checks.command_catalog(str(root), complete=False, gate=str(gate))
            self.assertEqual(code, 1)
            self.assertIn("catalog: case.toml: names/banned: no finding", stderr.getvalue())
            self.assertIn("catalog: parse", stderr.getvalue())
            self.assertEqual(rows.call_args.kwargs["gate"], gate.resolve())


class CatalogCommandTests(FixtureCase):
    def fixture_toml(
        self,
        rule: str,
        language: str,
        expect: str,
        sources: dict[str, str],
        policy: str = _POLICY,
    ) -> str:
        lines = [
            f"rule = {json.dumps(rule)}",
            f"language = {json.dumps(language)}",
            f"expect = {json.dumps(expect)}",
            "",
            "[files]",
            f'"quality-gate.toml" = {json.dumps(policy)}',
        ]
        for path, content in sources.items():
            lines.append(f"{json.dumps(path)} = {json.dumps(content)}")
        return "\n".join(lines) + "\n"

    def run_catalog(self, directory: Path, *flags: str) -> subprocess.CompletedProcess[str]:
        return self.run_qg(
            "catalog",
            "--fixtures",
            str(directory),
            *flags,
            env=self.default_tool_env(),
        )

    def write_case(
        self,
        name: str,
        rule: str,
        language: str,
        expect: str,
        sources: dict[str, str],
    ) -> Path:
        directory = self.base / "cases"
        directory.mkdir(exist_ok=True)
        (directory / name).write_text(
            self.fixture_toml(rule, language, expect, sources),
            encoding="utf-8",
        )
        return directory

    def test_flag_fixture_without_its_rule_fails(self) -> None:
        directory = self.write_case(
            "flag-other.toml",
            "names/banned",
            "python",
            "flag",
            {"a.py": "a = 1\n"},
        )
        result = self.run_catalog(directory)
        self.assertEqual(result.returncode, 1, output(result))
        self.assertIn("flag-other.toml", result.stderr)
        self.assertIn("flag fixture reported no finding of rule names/banned", result.stderr)

    def test_pass_fixture_with_a_finding_fails(self) -> None:
        directory = self.write_case(
            "pass-broken.toml",
            "names/banned",
            "python",
            "pass",
            {"a.py": "tmp = 1\n"},
        )
        result = self.run_catalog(directory)
        self.assertEqual(result.returncode, 1, output(result))
        self.assertIn("pass-broken.toml", result.stderr)
        self.assertIn("pass fixture reported findings: names/banned", result.stderr)

    def test_pass_fixture_that_is_not_measured_fails(self) -> None:
        directory = self.write_case(
            "pass-unmeasured.toml",
            "names/banned",
            "python",
            "pass",
            {"a.py": "def broken(:\n"},
        )
        result = self.run_catalog(directory)
        self.assertEqual(result.returncode, 1, output(result))
        self.assertIn("pass-unmeasured.toml", result.stderr)
        self.assertIn("not measured", result.stderr)
        self.assertIn("names/banned python pass not measured", result.stdout)

    def test_fixture_naming_an_unknown_rule_fails(self) -> None:
        directory = self.write_case(
            "unknown-rule.toml",
            "missing/rule",
            "python",
            "flag",
            {"a.py": "value = 1\n"},
        )
        result = self.run_catalog(directory)
        self.assertEqual(result.returncode, 1, output(result))
        self.assertIn("unknown-rule.toml", result.stderr)
        self.assertIn("rule 'missing/rule' is not in the catalog", result.stderr)

    def test_complete_requires_every_rule_and_language(self) -> None:
        directory = self.base / "complete-cases"
        directory.mkdir()
        for name, expect, source in (
            ("flag.toml", "flag", "tmp = 1\n"),
            ("pass.toml", "pass", "value = 1\n"),
        ):
            (directory / name).write_text(
                self.fixture_toml("names/banned", "python", expect, {"a.py": source}),
                encoding="utf-8",
            )
        result = self.run_catalog(directory)
        self.assertEqual(result.returncode, 0, output(result))
        missing = self.run_catalog(directory, "--complete")
        self.assertEqual(missing.returncode, 1, output(missing))
        self.assertIn("names/banned language lisp has no fixture", missing.stderr)
        self.assertIn("rule names/min_length has no fixture", missing.stderr)


class CatalogProofTests(FixtureCase):
    def test_the_gate_suite_proves_every_group_fixture(self) -> None:
        result = self.run_qg("catalog", env=self.default_tool_env(), timeout=300)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(result.stdout.count(" flag flag"), 64)
        self.assertEqual(result.stdout.count(" pass pass"), 64)

    def check_adapter_fixtures(
        self, adapter: str, present: set[tuple[object, object, object]],
    ) -> None:
        for rule in adapters.ADAPTERS[adapter].rules:
            identifier = f"{adapter}/{rule.id}"
            for language in rule.languages:
                for verdict in ("flag", "pass"):
                    with self.subTest(rule=identifier, language=language, verdict=verdict):
                        self.assertIn((identifier, language, verdict), present)

    def test_group_fixtures_cover_every_rule_language_and_verdict(self) -> None:
        group = (
            "shape",
            "speculative_generality",
            "api_shape",
            "variant_dispatch",
            "untyped_interior",
            "compat_shims",
            "swallowed_errors",
            "comments",
            "names",
        )
        fixtures = [
            tomllib.loads(path.read_text(encoding="utf-8"))
            for path in sorted((GATE / "tests" / "fixtures" / "catalog").glob("*.toml"))
        ]
        present = {(row["rule"], row["language"], row["expect"]) for row in fixtures}
        for adapter in group:
            self.check_adapter_fixtures(adapter, present)

    def test_raising_a_standard_bound_by_one_fails_its_flag_fixture(self) -> None:
        fixtures = GATE / "tests" / "fixtures" / "catalog"
        cases = (
            (
                "shape-SCC-python-flag.toml",
                "shape/SCC",
                "shape",
                "DEFAULT_MAX_CHAIN",
                7,
            ),
            (
                "shape-LTC-python-flag.toml",
                "shape/LTC",
                "shape",
                "DEFAULT_CLONE_MIN_TOKENS",
                31,
            ),
            (
                "shape-CPF-python-flag.toml",
                "shape/CPF",
                "crap",
                "DEFAULT_CRAP_THRESHOLD",
                7,
            ),
        )
        for filename, rule, module_name, attribute, raised in cases:
            with self.subTest(rule=rule), tempfile.TemporaryDirectory() as directory:
                target = Path(directory)
                shutil.copy2(fixtures / filename, target / filename)
                module = {"shape": shape, "crap": crap}[module_name]
                with mock.patch.object(module, attribute, raised):
                    result = self.run_qg(
                        "catalog",
                        "--fixtures",
                        str(target),
                        env=self.default_tool_env(),
                    )
                self.assertEqual(result.returncode, 1, output(result))
                self.assertIn(rule, result.stderr)
                self.assertIn(filename, result.stderr)

    def test_gate_copy_without_the_shape_adapter_fails_shape_flag_fixtures(self) -> None:
        directory = self.base / "gate-shape-case"
        directory.mkdir()
        cases: list[str] = []
        for path in sorted((GATE / "tests" / "fixtures" / "catalog").glob("shape-*flag.toml")):
            shutil.copy2(path, directory / path.name)
            cases.append(path.name)
        gate = self.fixture_gate()
        (gate / "quality_gate" / "shape.py").unlink()
        adapters_file = gate / "quality_gate" / "adapters.py"
        adapters_file.write_text(
            adapters_file.read_text(encoding="utf-8").replace("    shape.ADAPTER,\n", ""),
            encoding="utf-8",
        )
        marker = self.base / "copy-catalog-ran"
        entry = gate / "qg.py"
        text = entry.read_text(encoding="utf-8")
        injection = (
            '    if "catalog" in sys.argv[1:]:\n'
            f'        Path({str(marker)!r}).write_text("ran", encoding="utf-8")\n'
            "    from quality_gate.cli import main"
        )
        entry.write_text(
            text.replace("    from quality_gate.cli import main", injection, 1),
            encoding="utf-8",
        )
        result = self.run_qg(
            "catalog",
            "--fixtures",
            str(directory),
            "--gate",
            str(gate),
            env=self.default_tool_env(),
            timeout=300,
        )
        self.assertEqual(result.returncode, 1, output(result))
        for name in cases:
            self.assertIn(name, result.stderr)
        self.assertIn("shape/", result.stderr)
        self.assertFalse(marker.exists(), "the copied gate's own catalog command ran")
