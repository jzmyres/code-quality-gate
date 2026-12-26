"""The standard profile at policy load and in gate results."""
from __future__ import annotations

import json
import re
import unittest
import dataclasses
from dataclasses import replace
from pathlib import Path
from unittest import mock

from support import (
    FixtureCase,
    output,
    report_rows,
)

from quality_gate import adapter_core, adapters, checks, gate_result, languages, names, policy, profile
from quality_gate.clones import _CloneSpec
from quality_gate.lint import LintSpec
from quality_gate.shape import _ShapeSpec
from quality_gate.test_cost import _TestCostSpec
from quality_gate.untyped_interior import _Policy
from quality_gate.adapters import load_config
from quality_gate.files import Inventory, SourceLanguage, select_files
from quality_gate.policy import Config, ConfigError, GateError

__all__ = ()


class ProfileReasonsTests(unittest.TestCase):
    def test_profile_rule_requires_driver_or_repository_wide(self) -> None:
        with self.subTest(scope="neither"):
            with self.assertRaisesRegex(ValueError, "requires a driver or repository_wide=True"):
                adapter_core.ProfileRule(required=False)
        with self.subTest(scope="both"):
            with self.assertRaisesRegex(ValueError, "cannot have both a driver and repository_wide=True"):
                adapter_core.ProfileRule(driver="lint", repository_wide=True, required=False)

    def test_every_descriptor_declares_its_profile_rule(self) -> None:
        for descriptor in adapters.ADAPTERS.values():
            with self.subTest(adapter=descriptor.name):
                self.assertIsNotNone(vars(descriptor).get("profile_rule"))
        self.assertNotIn("PROFILE", vars(profile))

    def test_nonzero_profile_bounds_have_reasons(self) -> None:
        for descriptor in adapters.ADAPTERS.values():
            rule = descriptor.profile_rule
            with self.subTest(adapter=descriptor.name):
                if rule.threshold:
                    self.assertTrue((rule.threshold_reason or "").strip())
                for key, limit in rule.limits:
                    if limit:
                        self.assertTrue(rule.limit_reasons.get(key, "").strip(), key)


PROFILE_POLICY = """\
schema = 2

[api_shape]
error_root = "errors.PackageError"

[checks.tests]
adapter = "tests"

[checks.tests.python]
run = ["python3", "-c", "print(1)"]
tests_pattern = '(\\d+)'

[checks.optional]
adapter = "test_cost"
"""


def _drivers_without_shell_lint() -> dict[str, languages.Language]:
    drivers = dict(adapters.language_drivers())
    drivers[SourceLanguage.BASH] = replace(drivers[SourceLanguage.BASH], lint=None)
    return drivers


class ProfileTests(FixtureCase):
    enforce_profile = True

    def setUp(self) -> None:
        super().setUp()
        self.add_file("entry.sh", "#!/bin/bash\nexit 0\n")
        self.write_config(PROFILE_POLICY)

    def test_empty_optional_check_is_not_applicable(self) -> None:
        self.assertNotIn("mutation", adapters.ADAPTERS)
        for relative in ("a.py", "entry.sh"):
            (self.repo / relative).unlink()
        result, document = self.run_json("--only", "optional")
        self.assertEqual(result.returncode, 0, output(result))
        check = self.check_by_id(document, "optional")
        self.assertEqual(check["outcome"], "not_applicable")
        self.assertEqual(check["measurement"], {"files": 0})
        self.assertIn("passed with 1 not applicable", result.stderr)
        source = self.base / "result.json"
        source.write_text(json.dumps(document), encoding="utf-8")
        exported = gate_result.project_repository_map(
            source.read_text(encoding="utf-8"), checks.DECISION_MESSAGES, adapters=adapters.ADAPTERS,
        )
        row = next(item for item in report_rows(exported, "checks") if item["id"] == "optional")
        self.assertEqual(row["outcome"], "not_applicable")

    def test_empty_class_selection_distinguishes_populated_and_empty_classes(self) -> None:
        config = load_config(self.repo)
        files, classes, _ = Inventory(self.repo, config).classify()
        for name, target_files, empty in (
            ("lint", files, None), ("optional", [], (["bash", "python"], None)),
        ):
            with self.subTest(check=name):
                context = adapter_core.AdapterContext(
                    self.repo, config, config.checks[name], target_files, classes, name, {}, self.base,
                    language_drivers=adapters.language_drivers(),
                    inventory_files=files,
                )
                self.assertEqual(adapters.empty_class_selection(context), empty)

    def test_empty_selection_reason_counts_only_supported_languages(self) -> None:
        drivers = _drivers_without_shell_lint()
        self.enterContext(mock.patch.object(adapters, "language_drivers", return_value=drivers))
        config = load_config(self.repo)
        files, classes, _ = Inventory(self.repo, config).classify()
        rule = adapters.ADAPTERS["lint"].profile_rule
        self.assertEqual(
            rule.empty_selection_reason(files, classes, adapters.language_drivers()),
            "python: 1 files detected",
        )

    def test_rule_supports_only_registered_drivers_for_its_languages(self) -> None:
        drivers = _drivers_without_shell_lint()
        self.assertTrue(adapters.ADAPTERS["lint"].profile_rule.supports(SourceLanguage.PYTHON, drivers))
        self.assertFalse(adapters.ADAPTERS["lint"].profile_rule.supports(SourceLanguage.BASH, drivers))
        crap = adapters.ADAPTERS["crap"].profile_rule
        for language in (SourceLanguage.BASH, SourceLanguage.LISP, SourceLanguage.PYTHON):
            with self.subTest(language=language):
                self.assertTrue(crap.supports(language, drivers))
        self.assertFalse(crap.supports(SourceLanguage.TOML, drivers))
        fails_first = adapters.ADAPTERS["fails_first"].profile_rule
        self.assertTrue(fails_first.supports(SourceLanguage.PYTHON, drivers))
        self.assertTrue(fails_first.supports(SourceLanguage.LISP, drivers))
        self.assertFalse(fails_first.supports(SourceLanguage.BASH, drivers))

    def test_a_reader_supplied_once_is_accepted_by_validation_and_used_by_the_check(self) -> None:
        drivers = dict(adapters.language_drivers())
        reader = mock.Mock(return_value=([names.Binding("entry.sh", 2, "data")], []))
        drivers[SourceLanguage.BASH] = replace(drivers[SourceLanguage.BASH], names=reader)
        self.enterContext(mock.patch.object(adapters, "LANGUAGE_DRIVERS", drivers))
        _result, document = self.run_json("--only", "names")
        findings = report_rows(self.check_by_id(document, "names"), "measurement", "findings")
        self.assertEqual([(row["path"], row["name"]) for row in findings], [("entry.sh", "data")])

    def load_policy(self) -> Config:
        try:
            return load_config(self.repo)
        except ConfigError as error:
            self.fail(str(error))

    def test_a_missing_reader_is_named_by_validation_and_by_the_check(self) -> None:
        config = self.load_policy()
        check = config.checks["surface-owner"]
        drivers = dict(adapters.language_drivers())
        drivers[SourceLanguage.BASH] = replace(drivers[SourceLanguage.BASH], surfaces=None)
        context = adapter_core.AdapterContext(
            self.repo, config, check, ["entry.sh"], {"entry.sh": "bash"}, "check: surface-owner", {},
            self.base, language_drivers=drivers, inventory_files=["entry.sh"],
        )
        run = adapters.ADAPTERS["surface_owner"].run
        assert run is not None
        self.assertEqual(run(context).reason, "bash: surfaces not measured")
        files, classes, _ = Inventory(self.repo, config).classify()
        selected, _ = select_files(config, check, files, classes, drivers)
        self.assertNotIn("entry.sh", selected)
        self.assertNotIn("classes", {field.name for field in dataclasses.fields(check)})

    def test_a_change_cost_reader_does_not_stand_in_for_the_environment_check(self) -> None:
        drivers = dict(adapters.language_drivers())
        drivers[SourceLanguage.BASH] = replace(drivers[SourceLanguage.BASH], env_surface=None)
        self.enterContext(mock.patch.object(adapters, "LANGUAGE_DRIVERS", drivers))
        config = self.load_policy()
        files, classes, _ = Inventory(self.repo, config).classify()
        selected, _ = select_files(config, config.checks["env-surface"], files, classes, drivers)
        self.assertNotIn("entry.sh", selected)
        self.assertNotIn(
            "classes", {field.name for field in dataclasses.fields(config.checks["env-surface"])},
        )

    def test_the_declared_native_suite_alone_supports_the_tests_check(self) -> None:
        config = self.load_policy()
        tests, complete = adapters.ADAPTERS["tests"], adapters.language_drivers()
        drivers = {**complete, SourceLanguage.PYTHON: replace(complete[SourceLanguage.PYTHON], suite=None)}
        remaining = {
            SourceLanguage.PYTHON: False, SourceLanguage.BASH: False, SourceLanguage.LISP: True,
        }
        for language, remains in remaining.items():
            with self.subTest(language=language):
                self.assertTrue(tests.profile_rule.supports(language, complete))
                self.assertIs(tests.profile_rule.supports(language, drivers), remains)
        context = adapter_core.AdapterContext(
            self.repo, config, config.checks["tests"], ["a.py"], {"a.py": "python"}, "check: tests", {},
            self.base, language_drivers=drivers, inventory_files=["a.py"],
        )
        assert tests.run is not None
        with self.assertRaisesRegex(GateError, "check tests: no suite driver for python"):
            tests.run(context)

    def test_a_configuration_reader_leaves_its_files_outside_the_standard_profile(self) -> None:
        self.add_file("settings.yaml", "key: 1\n")
        config = load_config(self.repo)
        drivers = adapters.language_drivers()
        self.assertTrue(adapters.ADAPTERS["comments"].profile_rule.supports(SourceLanguage.YAML, drivers))
        try:
            profile.validate(self.repo, config, drivers)
        except ConfigError as error:
            self.fail(f"the standard profile judged a configuration file: {error}")

    def test_ruff_floor_refuses_narrowed_rules_and_limits(self) -> None:
        selection = (
            '["E", "F", "W", "B", "N", "ANN", "RUF100", "PLR0124", '
            '"FBT", "PLR0913", "D100", "D101", "D102", "D103"]'
        )
        self.add_file("ruff.toml", f"[lint]\nselect = {selection}\n")
        load_config(self.repo)
        self.add_file("ruff.toml", f"[lint]\nselect = {selection.replace('"ANN", ', '')}\n")
        with self.assertRaisesRegex(ConfigError, r"ruff\.toml.*ANN"):
            load_config(self.repo)
        self.add_file(
            "ruff.toml",
            f"[lint]\nselect = {selection}\n[lint.pylint]\nmax-args = 50\n",
        )
        with self.assertRaisesRegex(ConfigError, r"max-args.*50.*standard is at most 5"):
            load_config(self.repo)
        self.add_file(
            "ruff.toml",
            f"line-length = 111\n[lint]\nselect = {selection}\n",
        )
        with self.assertRaisesRegex(ConfigError, r"line-length.*111.*standard is at most 110"):
            load_config(self.repo)
        widened = selection.replace("]", ', "I001"]')
        self.add_file(
            "ruff.toml",
            f"line-length = 100\n[lint]\nselect = {widened}\n[lint.pylint]\nmax-args = 4\n",
        )
        load_config(self.repo)
        self.add_file("ruff.toml", 'line-length = 100\n[lint]\nextend-select = ["I001"]\n')
        load_config(self.repo)

    def test_ruff_floor_refuses_a_loosened_line_limit_for_line_too_long(self) -> None:
        self.add_file("ruff.toml", "line-length = 100\n[lint.pycodestyle]\nmax-line-length = 500\n")
        with self.assertRaisesRegex(
            ConfigError, r"pycodestyle\.max-line-length 500, standard is at most 110",
        ):
            load_config(self.repo)

    def test_ruff_floor_refuses_name_and_rule_exemptions(self) -> None:
        selection = (
            '["E", "F", "W", "B", "N", "ANN", "RUF100", "PLR0124", '
            '"FBT", "PLR0913", "D100", "D101", "D102", "D103"]'
        )
        cases = (
            (
                f'[lint]\nselect = {selection}\n[lint.pep8-naming]\n'
                'ignore-names = ["runTest"]\n',
                r"ruff\.toml: lint\.pep8-naming\.ignore-names: runTest",
            ),
            (
                f'[lint]\nselect = {selection}\n[lint.pep8-naming]\n'
                'extend-ignore-names = ["addSuccess"]\n',
                r"ruff\.toml: lint\.pep8-naming\.extend-ignore-names: addSuccess",
            ),
            (
                f'[lint]\nselect = {selection}\nignore = ["N802"]\n',
                r"ruff\.toml: lint\.ignore: N802",
            ),
            (
                f'[lint]\nselect = {selection}\nignore = "N802"\n',
                r"ruff\.toml: lint\.ignore: N802",
            ),
            (
                f'[lint]\nselect = {selection}\nextend-ignore = ["E501"]\n',
                r"ruff\.toml: lint\.extend-ignore: E501",
            ),
            (
                f'[lint]\nselect = {selection}\nper-file-ignores = {{ "a.py" = ["ALL"] }}\n',
                r"ruff\.toml: lint\.per-file-ignores: ALL",
            ),
            (
                f'extend-per-file-ignores = {{ "a.py" = ["F401"] }}\n[lint]\nselect = {selection}\n',
                r"ruff\.toml: extend-per-file-ignores: F401",
            ),
        )
        for content, error in cases:
            with self.subTest(content=content):
                self.add_file("ruff.toml", content)
                with self.assertRaisesRegex(ConfigError, error):
                    load_config(self.repo)
        self.add_file(
            "ruff.toml",
            f'[lint]\nselect = {selection}\nignore = ["I001", "BLE001"]\n',
        )
        load_config(self.repo)

    def test_code_files_without_readers_fail_inventory_without_stopping_checks(self) -> None:
        self.add_file("main.go", "package main\n")
        self.add_file("script.fish", "function greet\n  echo hi\nend\n")
        self.add_file("broken.py", b"print('\x00')\n")
        result, document = self.run_json("--only", "source-chars")
        self.assertEqual(result.returncode, 1, output(result))
        inventory = self.check_by_id(document, "inventory")
        self.assertEqual(inventory["outcome"], "fail")
        findings = {
            (row["subject"], row["rule"], row["message"])
            for row in report_rows(inventory, "findings")
        }
        self.assertEqual(findings, {
            (
                "main.go",
                "inventory/unclassified-file",
                "main.go: unclassified (programming language suffix .go has no reader; move or rename it)",
            ),
            (
                "script.fish",
                "inventory/unclassified-file",
                "script.fish: unclassified (programming language suffix .fish has no reader; "
                "move or rename it)",
            ),
        }, output(result))
        check = self.check_by_id(document, "source-chars")
        self.assertEqual(check["outcome"], "fail")
        self.assertEqual(
            [row["subject"] for row in report_rows(check, "findings")],
            ["broken.py:U+0000"],
        )

    def test_files_need_only_the_checks_that_judge_them(self) -> None:
        self.add_file("test_a.py", "print('a')\n")
        self.add_file("data/seed.py", "SEED = 1\n")
        config = self.load_policy()
        inventoried, classes, _ = Inventory(self.repo, config).classify()
        code = {"a.py", "data/seed.py", "entry.sh", "test_a.py"}
        for name, expected in (
            ("lint", code), ("names", code - {"entry.sh"}), ("types", code - {"entry.sh"}),
            ("env-surface", code), ("api-shape", {"a.py", "data/seed.py"}),
            ("path-scope", set(inventoried) - {"test_a.py"}),
        ):
            with self.subTest(check=name):
                read, _names = select_files(
                    config, config.checks[name], inventoried, classes, adapters.language_drivers(),
                )
                self.assertEqual(set(read), expected)


class StandardPolicyTests(FixtureCase):
    enforce_profile = True

    def _minimal_policy(self) -> str:
        return """\
schema = 2

[api_shape]
error_root = "errors.PackageError"

[checks.tests]
adapter = "tests"

[checks.tests.python]
run = ["python3", "-c", "print(1)"]
tests_pattern = '(\\d+)'
"""

    def test_smallest_policy_passes_checks_with_a_submodule(self) -> None:
        self.write_config(self._minimal_policy())
        self.git(
            "update-index",
            "--add",
            "--cacheinfo",
            "160000,1111111111111111111111111111111111111111,"
            "code-quality-gate",
        )
        result, _document = self.run_json(
            "--only", "comments", "source-chars", "path-scope", "module-graph",
        )
        self.assertEqual(result.returncode, 0, output(result))

    def test_standard_checks_are_applied_without_declarations(self) -> None:
        self.write_config(self._minimal_policy())
        try:
            config = load_config(self.repo)
        except ConfigError as error:
            self.fail(str(error))
        adapter_names = {check.adapter for check in config.checks.values()}
        required = {
            descriptor.name for descriptor in adapters.ADAPTERS.values()
            if descriptor.profile_rule.required
        }
        self.assertTrue(
            required - {"tests", "crap"} <= adapter_names,
            required - adapter_names,
        )
        clones = config.checks["clones"].spec
        assert isinstance(clones, _CloneSpec)
        self.assertEqual(clones.min_tokens, 50)
        shape = config.checks["shape"].spec
        assert isinstance(shape, _ShapeSpec)
        self.assertEqual((shape.max_chain, shape.clone_min_tokens, shape.clone_similarity), (
            6, 30, 0.95,
        ))
        self.assertNotIn("scope", vars(shape))
        self.assertNotIn("base", vars(shape))
        self.assertIsNotNone(config.names)
        assert config.names is not None
        self.assertEqual(set(config.names.banned), set(names.STANDARD_BANNED_NAMES))
        self.assertEqual(config.names.min_length, names.STANDARD_MIN_NAME_LENGTH)
        self.assertEqual(config.max_bytes, 10485760)
        self.assertEqual(config.history.commits, 500)
        untyped = config.checks["untyped-interior"].spec
        assert isinstance(untyped, _Policy)
        self.assertIn("json.loads", untyped.sources)

    def test_fixed_standard_values_are_refused_with_the_key_named(self) -> None:
        standard_names = (
            '["x", "tmp", "temp", "data", "obj", "res", "val", "ret", "foo", "bar", "baz", '
            '"l", "s"]'
        )
        cases = (
            (f'\n[names]\nbanned = {standard_names}\nmin_length = 2\n', "names.banned"),
            (f'\n[names]\nbanned = {standard_names}\nmin_length = 3\n', "names.banned"),
            ('\n[names]\nbanned = ["tmp"]\nmin_length = 2\n', "names.banned"),
            (f'\n[names]\nbanned = {standard_names}\nmin_length = 1\n', "names.min_length"),
            ('\n[hygiene]\nmax_bytes = 10485760\n', "hygiene.max_bytes"),
            ('\n[hygiene]\nmax_bytes = 2048\n', "hygiene.max_bytes"),
            ('\n[hygiene]\nmax_bytes = 20000000\n', "hygiene.max_bytes"),
            (
                '\n[checks.clones]\nadapter = "clones"\nmin_tokens = 50\n'
                'reasons.min_tokens = "fixture reason"\n',
                "checks.clones.min_tokens",
            ),
            (
                '\n[checks.clones]\nadapter = "clones"\nmin_tokens = 51\n'
                'reasons.min_tokens = "fixture reason"\n',
                "checks.clones.min_tokens",
            ),
            (
                '\n[checks.clones]\nadapter = "clones"\nmin_tokens = 49\n'
                'reasons.min_tokens = "fixture reason"\n',
                "checks.clones.min_tokens",
            ),
            (
                '\n[checks.crap]\nadapter = "crap"\nrequires = "tests"\nthreshold = 6\n'
                'reasons.threshold = "fixture reason"\n[checks.crap.python]\n',
                "checks.crap.threshold",
            ),
            (
                '\n[checks.crap]\nadapter = "crap"\nrequires = "tests"\nthreshold = 7\n'
                'reasons.threshold = "fixture reason"\n[checks.crap.python]\n',
                "checks.crap.threshold",
            ),
            (
                '\n[checks.crap]\nadapter = "crap"\nrequires = "tests"\nthreshold = 5\n'
                'reasons.threshold = "fixture reason"\n[checks.crap.python]\n',
                "checks.crap.threshold",
            ),
            ('\n[checks.lint-extra]\nadapter = "lint"\n', "checks.lint-extra.adapter"),
            (
                '\n[checks.shape]\nadapter = "shape"\n'
                'max_chain = 6\nreasons.max_chain = "fixture reason"\n',
                "checks.shape.max_chain",
            ),
            (
                '\n[checks.shape]\nadapter = "shape"\n'
                'max_chain = 7\nreasons.max_chain = "fixture reason"\n',
                "checks.shape.max_chain",
            ),
            (
                '\n[checks.shape]\nadapter = "shape"\n'
                'clone_min_tokens = 30\nreasons.clone_min_tokens = "fixture reason"\n',
                "checks.shape.clone_min_tokens",
            ),
            (
                '\n[checks.shape]\nadapter = "shape"\n'
                'clone_similarity = 0.95\nreasons.clone_similarity = "fixture reason"\n',
                "checks.shape.clone_similarity",
            ),
            (
                '\n[checks.module-depth]\nadapter = "module_depth"\nthreshold = 18\n'
                'reasons.threshold = "fixture reason"\n',
                "checks.module-depth.threshold",
            ),
            (
                '\n[checks.module-depth]\nadapter = "module_depth"\nthreshold = 19\n'
                'reasons.threshold = "fixture reason"\n',
                "checks.module-depth.threshold",
            ),
            (
                '\n[checks.test-cost]\nadapter = "test_cost"\nrequires = "tests"\n'
                'max_test_cost_medians = 153.0\nreasons.max_test_cost_medians = "fixture reason"\n',
                "checks.test-cost.max_test_cost_medians",
            ),
            (
                '\n[checks.test-cost]\nadapter = "test_cost"\nrequires = "tests"\n'
                'max_test_cost_medians = 154.0\nreasons.max_test_cost_medians = "fixture reason"\n',
                "checks.test-cost.max_test_cost_medians",
            ),
            (
                '\n[checks.test-cost]\nadapter = "test_cost"\nrequires = "tests"\n'
                'max_changed_test_cost_medians = 38.0\n'
                'reasons.max_changed_test_cost_medians = "fixture reason"\n',
                "checks.test-cost.max_changed_test_cost_medians",
            ),
            (
                '\n[checks.untyped-interior]\nadapter = "untyped_interior"\n'
                'sources = ["json.loads"]\n',
                "checks.untyped-interior.sources[0]",
            ),
            (
                '\n[checks.crap]\nadapter = "crap"\nrequires = "tests"\n[checks.crap.python]\n',
                "checks.crap.requires",
            ),
            (
                '\n[checks.crap]\nadapter = "lint"\n',
                "checks.crap.adapter",
            ),
            (
                '\n[checks.names]\nadapter = "lint"\n',
                "checks.names.adapter",
            ),
            (
                '\n[checks.source-chars]\nadapter = "source_chars"\n'
                'allow = ["tab", "lf", "crlf", "form-feed-at-line-start"]\n',
                "checks.source-chars.allow",
            ),
            (
                '\n[checks.source-chars]\nadapter = "source_chars"\n'
                'deny = ["nul", "bare-cr", "esc", "del", "c1", "bidi"]\n',
                "checks.source-chars.deny",
            ),
        )
        for addition, key in cases:
            with self.subTest(key=key, addition=addition):
                self.write_config(self._minimal_policy() + addition)
                with self.assertRaisesRegex(
                    ConfigError, rf"{re.escape(key)}: fixed by the standard",
                ):
                    load_config(self.repo)

    def test_a_check_added_to_the_standard_later_needs_no_policy_edit(self) -> None:
        self.write_config(self._minimal_policy())
        added = replace(adapters.ADAPTERS["names"], name="later_names")
        with mock.patch.dict(adapters.ADAPTERS, {added.name: added}):
            try:
                config = load_config(self.repo)
            except ConfigError as error:
                self.fail(str(error))
        self.assertEqual(config.checks["later-names"].adapter, "later_names")

    def test_policy_settings_outside_the_standard_load_and_merge(self) -> None:
        (self.repo / "lib").mkdir()
        self.write_config(self._minimal_policy().replace(
            "schema = 2\n", 'schema = 2\npython_import_roots = [".", "lib"]\n',
        ) + """\
[checks.lint]
adapter = "lint"
load_path = ["lib"]
budget_seconds = 120
reasons.budget_seconds = "fixture time limit"

[checks.untyped-interior]
adapter = "untyped_interior"
sources = ["custom.read"]

[checks.verification]
adapter = "verification"

[checks.test-cost]
adapter = "test_cost"
requires = "tests"

[checks.module-depth]
adapter = "module_depth"
""")
        try:
            config = load_config(self.repo)
        except ConfigError as error:
            self.fail(str(error))
        lint = config.checks["lint"].spec
        assert isinstance(lint, LintSpec)
        self.assertEqual((lint.load_path, lint.budget_seconds), (("lib",), 120))
        untyped = config.checks["untyped-interior"].spec
        assert isinstance(untyped, _Policy)
        self.assertIn("json.loads", untyped.sources)
        self.assertIn("custom.read", untyped.sources)
        self.assertEqual(config.python_import_roots, (".", "lib"))
        test_cost = config.checks["test-cost"]
        assert isinstance(test_cost.spec, _TestCostSpec)
        self.assertEqual(test_cost.spec.changed_ceiling, 38.0)
        self.assertEqual(test_cost.threshold, 153.0)
        self.assertEqual(config.checks["module-depth"].threshold, 18)
        self.assertIsNone(config.checks["verification"].spec)

    def test_crap_is_derived_for_each_language_from_its_suites(self) -> None:
        self.add_file("script.sh", "#!/bin/bash\nexit 0\n")
        self.write_config(self._minimal_policy() + """
[checks.more-tests]
adapter = "tests"

[checks.more-tests.python]
run = ["python3", "-c", "print(1)"]
tests_pattern = '(\\d+)'
""")
        try:
            config = load_config(self.repo)
        except ConfigError as error:
            self.fail(str(error))
        self.assertEqual(config.checks["crap"].adapter, "crap")
        self.assertEqual(config.checks["crap"].threshold, 6.0)
        self.assertEqual(config.checks["crap"].required, ("tests", "more-tests"))
        self.assertEqual(config.checks["shell-crap"].adapter, "crap")
        self.assertEqual(config.checks["shell-crap"].required, ("tests", "more-tests"))

    def test_language_with_code_and_no_measuring_suite_is_refused_by_name(self) -> None:
        self.write_config("""\
schema = 2

[api_shape]
error_root = "errors.PackageError"
""")
        with self.assertRaisesRegex(ConfigError, r"got no suite that measures python"):
            load_config(self.repo)

    def test_a_use_language_needs_only_its_own_policy_values(self) -> None:
        (self.repo / "a.py").unlink()
        self.add_file("sample.el", "(defun sample () nil)\n")
        self.add_file("tests/sample-tests.el", "(require 'ert)\n(ert-deftest sample () (should t))\n")
        self.write_config("""\
schema = 2

[checks.tests]
adapter = "tests"

[checks.tests.lisp]
suite = "tests/sample-tests.el"
""")
        try:
            config = load_config(self.repo)
        except ConfigError as error:
            self.fail(str(error))
        self.assertIsNotNone(config)
        table = policy.PolicyTable(
            {"schema": 2, "module_dirs": ["src"], "python_import_roots": ["src"]},
            Path("/policy.toml"), "",
        )
        self.assertEqual(policy._declared_schema(table), 2)
        self.assertEqual(policy._parse_hygiene(table), (10485760, ()))
        self.assertEqual(policy._parse_module_dirs(table), ("src",))
        self.assertEqual(policy._parse_python_import_roots(table), ("src",))
        self.assertEqual(policy._configured_checks(table, {}).fields, {})
        self.assertIsNone(policy._parse_error_root(table))
        self.assertEqual(profile._required_languages({}), set())
        self.assertEqual(profile._required_policy_tables((), {}), set())


if __name__ == "__main__":
    unittest.main()
