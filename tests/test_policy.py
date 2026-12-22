"""Tests for the policy schema and inventory."""
from __future__ import annotations

import importlib
import json
import sys
import tomllib
import unittest
from unittest import mock
from pathlib import Path

from support import BASE_CONFIG, GATE, FixtureCase, output, with_clones
from quality_gate import adapters
from quality_gate.adapters import load_config
from quality_gate.command import CommandSpec
from quality_gate.python_tests import _PythonTestsSpec
from quality_gate.policy import Config, ConfigDocument, PolicyTable, RawTable

__all__ = ()

sys.path.insert(0, str(GATE))
policy = importlib.import_module("quality_gate.policy")
shards = importlib.import_module("quality_gate.test_shards")
files = importlib.import_module("quality_gate.files")

MODULE_CHECK = """\
[checks.module-graph]
adapter = "module_graph"
classes = ["python"]
"""
MODULE_POLICY = BASE_CONFIG + MODULE_CHECK + """
[modules.fixture]
files = ["*"]
entry_points = []
allowed_dependencies = []
"""
THRESHOLD_POLICY = BASE_CONFIG + r"""
[checks.tests]
adapter = "tests"
[checks.tests.python]
run = ["{python}", "-m", "unittest"]
tests_pattern = 'Ran (\d+) tests'

[checks.crap]
adapter = "crap"
python = {}
requires = "tests"
"""


class PolicyTests(FixtureCase):
    def test_removed_numeric_literals_check_is_refused(self) -> None:
        self.write_config(BASE_CONFIG + """
[checks.numeric-literals]
adapter = "numeric_literals"
""")
        with self.assertRaisesRegex(
            policy.ConfigError,
            r"checks\.numeric-literals\.adapter: expected one of .*, got str 'numeric_literals'$",
        ):
            load_config(self.repo)

    def test_removed_tree_edges_adapter_is_refused(self) -> None:
        self.write_config(BASE_CONFIG + """
[checks.legacy-tree]
adapter = "tree_edges"
""")
        with self.assertRaisesRegex(
            policy.ConfigError, r"checks\.legacy-tree\.adapter: expected one of .*, got str 'tree_edges'$",
        ):
            load_config(self.repo)

    def test_nonzero_check_threshold_requires_a_reason(self) -> None:
        fixture = BASE_CONFIG + """
[checks.clones]
adapter = "clones"
min_tokens = 50
"""
        self.write_config(fixture)
        with self.assertRaisesRegex(policy.ConfigError, r"checks\.clones\.min_tokens:.*reason.*50"):
            load_config(self.repo)

        for reason in ('" "', '42'):
            with self.subTest(reason=reason):
                self.write_config(fixture + f"reasons.min_tokens = {reason}\n")
                with self.assertRaisesRegex(policy.ConfigError, r"checks\.clones\.reasons\.min_tokens:"):
                    load_config(self.repo)

        history = fixture + 'reasons.min_tokens = "use the pinned tool default"\n\n[history]\ncommits = 17\n'
        self.write_config(history)
        with self.assertRaisesRegex(policy.ConfigError, r"history\.commits:.*reason.*17"):
            load_config(self.repo)
        self.write_config(history + 'reasons.commits = "include the fixture commits"\n')
        self.assertIsNotNone(load_config(self.repo).history)

    def test_reason_for_absent_or_zero_key_is_refused(self) -> None:
        for threshold in ("", "threshold = 0\n"):
            with self.subTest(threshold=threshold):
                self.write_config(THRESHOLD_POLICY + threshold + 'reasons = {threshold = "fixture cutoff"}\n')
                with self.assertRaisesRegex(policy.ConfigError, r"checks\.crap\.reasons\.threshold:"):
                    load_config(self.repo)

    def test_parse_history_requires_commits_and_supplies_coupling_defaults(self) -> None:
        path = self.config_path
        with self.assertRaisesRegex(policy.ConfigError, r"history\.commits"):
            policy._parse_history(PolicyTable({"history": {}}, path))
        self.write_config(BASE_CONFIG + """
[history]
commits = 17
reasons.commits = "exercise a custom history window"
""")
        history = load_config(self.repo).history
        self.assertEqual(history, policy._HistorySpec(17, 5, 5, 30, 30))

    def test_history_policy_rejects_invalid_fields(self) -> None:
        for table, key in (
            ('history = true\n' + BASE_CONFIG, "history"),
            (BASE_CONFIG + '\n[history]\ncommits = 0\n', "history.commits"),
            (BASE_CONFIG + '\n[history]\ncommits = true\n', "history.commits"),
            (BASE_CONFIG + '\n[history]\ncommits = 5\nmin_coupling = 101\n', "history.min_coupling"),
            (BASE_CONFIG + '\n[history]\ncommits = 5\nenforcement = "optional"\n', "history.enforcement"),
        ):
            with self.subTest(key=key):
                self.write_config(table)
                with self.assertRaisesRegex(policy.ConfigError, rf": {key.replace('.', '[.]')}:"):
                    load_config(self.repo)

    def test_check_requires_modules_and_resolves_dependency_names(self) -> None:
        for text, key, detail in (
            (MODULE_POLICY.replace(MODULE_CHECK, ""), "[modules]", "module-graph"),
            (MODULE_POLICY.replace("allowed_dependencies = []", 'allowed_dependencies = ["unknown"]'),
             "modules.fixture.allowed_dependencies[0]", "unknown module 'unknown'"),
        ):
            with self.subTest(key=key):
                self.write_config(text)
                result = self.run_qg_process("check")
                self.assertEqual(result.returncode, 2, output(result))
                self.assertIn(f"{self.config_path}: {key}", result.stderr)
                self.assertIn(detail, result.stderr)

    def test_module_tables_and_fields(self) -> None:
        for text, key in (
            ("modules = false\n" + BASE_CONFIG, "[modules]"),
            (BASE_CONFIG + "\n[modules]\nfixture = 1\n", "modules.fixture"),
            (MODULE_POLICY.replace('files = ["*"]\n', ""), "modules.fixture.files"),
            (MODULE_POLICY.replace("entry_points = []\n", ""), "modules.fixture.entry_points"),
            (MODULE_POLICY.replace("allowed_dependencies = []\n", ""),
             "modules.fixture.allowed_dependencies"),
            (MODULE_POLICY.replace("entry_points = []", "extra = []"), "modules.fixture.extra"),
            (MODULE_POLICY.replace('files = ["*"]', "files = []"), "modules.fixture.files"),
        ):
            with self.subTest(text=text):
                self.config_error(text, f"{self.config_path}: {key}")

    def test_module_arrays_and_items(self) -> None:
        for field, original, repeat in (
            ("files", '["*"]', "*"),
            ("entry_points", "[]", "a.py"),
            ("allowed_dependencies", "[]", "fixture"),
        ):
            for value, suffix in (("true", ""), ("[true]", "[0]"), (json.dumps([repeat, repeat]), "[1]")):
                with self.subTest(field=field, value=value):
                    text = MODULE_POLICY.replace(f"{field} = {original}", f"{field} = {value}")
                    self.config_error(text, f"{self.config_path}: modules.fixture.{field}{suffix}")

    def test_residual_module_files_are_optional_and_empty(self) -> None:
        for declaration in ("residual = true", "residual = true\nfiles = []"):
            with self.subTest(declaration=declaration):
                self.write_config(MODULE_POLICY.replace('files = ["*"]', declaration))
                module = load_config(self.repo).module_contracts.modules["fixture"]
                self.assertTrue(module.residual)
                self.assertEqual(module.files, ())

        self.write_config(MODULE_POLICY.replace('files = ["*"]', 'residual = false\nfiles = ["*"]'))
        module = load_config(self.repo).module_contracts.modules["fixture"]
        self.assertFalse(module.residual)
        self.assertEqual(module.files, ("*",))

    def test_residual_module_rejects_invalid_declarations(self) -> None:
        for declaration, field, detail in (
            ('residual = "true"\nfiles = ["*"]', "residual", "expected a boolean"),
            ("residual = true\nfiles = false", "files", "expected a list"),
            ('residual = true\nfiles = ["*"]', "files", "omitted or empty files"),
            ("residual = false", "files", "missing"),
            ("residual = false\nfiles = []", "files", "a non-empty list of file patterns"),
        ):
            with self.subTest(declaration=declaration):
                text = MODULE_POLICY.replace('files = ["*"]', declaration)
                self.config_error(text, f"modules.fixture.{field}", detail)

    def test_only_one_residual_module_is_allowed(self) -> None:
        text = MODULE_POLICY.replace('files = ["*"]', "residual = true") + """

[modules.other]
residual = true
entry_points = []
allowed_dependencies = []
"""
        self.config_error(text, "modules.other.residual", "at most one residual module", "'fixture'")

    def test_module_paths_are_canonical(self) -> None:
        for field, original in (("files", '["*"]'), ("entry_points", "[]")):
            for path in ("", "/a", "a/", "a//b", "./a", "a/../b", "a/./b", "a\x00b"):
                with self.subTest(field=field, path=path):
                    text = MODULE_POLICY.replace(f"{field} = {original}", f"{field} = {json.dumps([path])}")
                    self.config_error(
                        text, f"modules.fixture.{field}[0]", "canonical repository-relative path",
                    )

    def test_module_contracts_check_id_is_reserved(self) -> None:
        self.config_error(
            BASE_CONFIG.replace("[checks.smoke]", "[checks.module-contracts]"),
            "checks.module-contracts",
        )

    def test_module_graph_rejects_shared_base_as_an_unknown_key(self) -> None:
        self.write_config(MODULE_POLICY.replace(MODULE_CHECK, MODULE_CHECK + 'shared_base = "HEAD"\n'))
        with self.assertRaisesRegex(policy.ConfigError, r"checks\.module-graph\.shared_base: unknown key"):
            load_config(self.repo)

    def test_module_rejects_protected_paths_as_an_unknown_key(self) -> None:
        self.write_config(MODULE_POLICY + 'protected_paths = ["README.md"]\n')
        with self.assertRaisesRegex(policy.ConfigError, r"modules\.fixture\.protected_paths: unknown key"):
            load_config(self.repo)

    def test_module_graph_rejects_another_adapter_or_enforcement_key(self) -> None:
        for original, replacement, field, detail in (
            ('adapter = "module_graph"', 'adapter = "comments"', "adapter", "expected module_graph"),
            (MODULE_CHECK, MODULE_CHECK + 'enforcement = "optional"\n', "enforcement", "unknown key"),
        ):
            with self.subTest(field=field):
                config = MODULE_POLICY.replace(original, replacement)
                if field == "adapter":
                    config = config.replace('classes = ["python"]\n', "")
                self.config_error(config, f"checks.module-graph.{field}", detail)

    def config_error(self, text: str, *needles: str) -> str:
        self.write_config(text)
        result = self.run_qg("inventory")
        message = output(result)
        self.assertEqual(result.returncode, 2, message)
        for needle in needles:
            self.assertIn(needle, message)
        return message

    def test_removed_policy_tables_use_the_unknown_key_error(self) -> None:
        for name in ("stages", "stage_exceptions", "levels", "not_applicable"):
            with self.subTest(name=name):
                self.config_error(BASE_CONFIG + f"\n[[{name}]]\n", f"{name}: unknown key")

    def test_correctness_adapters_reject_enforcement_key(self) -> None:
        for adapter in ("tests", "secrets"):
            with self.subTest(adapter=adapter):
                check = (
                    f'\n[checks.correct]\nadapter = "{adapter}"\nenforcement = "optional"\n'
                )
                self.config_error(BASE_CONFIG + check, "checks.correct.enforcement", "unknown key")

    def test_command_layer_validates_value_and_lists_allowed_layers(self) -> None:
        config = BASE_CONFIG + (
            '\n[checks.lint]\nadapter = "command"\n'
            'run = ["true"]\nlayer = "after"\n'
        )
        self.config_error(config, "checks.lint.layer", "elimination, architecture, interface, shape, detail",
                          "got 'after'")

    def inventory_failure(self, text: str, *needles: str) -> str:
        self.write_config(text)
        result = self.run_qg("inventory")
        message = output(result)
        self.assertEqual(result.returncode, 1, message)
        for needle in needles:
            self.assertIn(needle, message)
        return message

    def test_schema_is_required(self) -> None:
        self.config_error(
            BASE_CONFIG.replace("schema = 2\n", ""),
            "schema",
            "missing",
        )

    def test_schema_must_be_two(self) -> None:
        self.config_error(
            BASE_CONFIG.replace("schema = 2", "schema = 1"),
            "schema",
            "expected 2",
            "1",
        )

    def test_schema_boolean_is_not_two(self) -> None:
        self.config_error(
            BASE_CONFIG.replace("schema = 2", "schema = true"),
            "schema",
            "expected 2",
        )

    def test_schema_float_is_not_two(self) -> None:
        self.config_error(
            BASE_CONFIG.replace("schema = 2", "schema = 2.0"),
            "schema",
            "expected 2",
        )

    def test_unknown_top_level_key_names_the_allowed_keys(self) -> None:
        message = self.config_error(
            BASE_CONFIG + "\n[clones]\nclasses = []\n",
            "clones",
            "allowed keys",
        )
        self.assertIn("schema", message)
        self.assertIn("checks", message)

    def test_module_dirs_are_optional(self) -> None:
        self.assertIsNone(load_config(self.repo).module_dirs)
        self.write_config('module_dirs = ["src", "tools/scripts"]\n' + BASE_CONFIG)
        self.assertEqual(
            load_config(self.repo).module_dirs, ("src", "tools/scripts")
        )

    def test_module_dirs_require_a_list_of_relative_directory_paths(self) -> None:
        for value, key in (
            ('"src"', "module_dirs"),
            ('[""]', "module_dirs[0]"),
            ('["."]', "module_dirs[0]"),
            ('["/src"]', "module_dirs[0]"),
            ('["src/../other"]', "module_dirs[0]"),
            ('["src/"]', "module_dirs[0]"),
            ('["src\\u0000"]', "module_dirs[0]"),
        ):
            with self.subTest(value=value):
                self.config_error(f"module_dirs = {value}\n" + BASE_CONFIG, key, "expected")

    def test_module_dirs_wrong_types_name_the_offending_value(self) -> None:
        for value, key, actual in (
            ('{directory = "lib"}', "module_dirs", "{'directory': 'lib'}"),
            ('[["lib"]]', "module_dirs[0]", "['lib']"),
            ('["lib", 17]', "module_dirs[1]", "17"),
        ):
            with self.subTest(value=value):
                self.config_error(f"module_dirs = {value}\n" + BASE_CONFIG, key, actual)

    def test_duplicate_module_directory_names_the_value_and_index(self) -> None:
        self.config_error(
            'module_dirs = ["lib", "lib"]\n' + BASE_CONFIG,
            "module_dirs[1]",
            "duplicate 'lib'",
        )

    def test_python_import_roots_default_to_the_repository_root(self) -> None:
        self.assertEqual(load_config(self.repo).python_import_roots, (".",))
        self.write_config('python_import_roots = ["src", ".", "vendor/lib"]\n' + BASE_CONFIG)
        self.assertEqual(load_config(self.repo).python_import_roots, ("src", ".", "vendor/lib"))

    def test_python_import_roots_are_unique_canonical_paths(self) -> None:
        for value, key in (
            ('"src"', "python_import_roots"),
            ('[]', "python_import_roots"),
            ('[1]', "python_import_roots[0]"),
            ('[""]', "python_import_roots[0]"),
            ('["/src"]', "python_import_roots[0]"),
            ('["src/../lib"]', "python_import_roots[0]"),
            ('["src/*"]', "python_import_roots[0]"),
            ('["src", "src"]', "python_import_roots[1]"),
        ):
            with self.subTest(value=value):
                self.config_error(f"python_import_roots = {value}\n" + BASE_CONFIG, key, "expected")

    def test_unknown_class_key(self) -> None:
        self.config_error(
            BASE_CONFIG.replace(
                'description = "Python source"',
                'description = "Python source"\nextra = true',
            ),
            "classes.python.extra",
            "allowed keys",
        )

    def test_code_table_is_refused(self) -> None:
        self.config_error(
            BASE_CONFIG + '\n[code]\nextra = true\n',
            "top-level key 'code'",
            "expected",
        )

    def test_unknown_rule_key(self) -> None:
        self.config_error(
            BASE_CONFIG.replace(
                'reason = "Python source"',
                'reason = "Python source"\nextra = true',
            ),
            "rule[0].extra",
            "allowed keys",
        )

    def test_unknown_check_key(self) -> None:
        self.config_error(
            BASE_CONFIG.replace(
                'run = ["python3", "-c", "print(1)"]',
                'run = ["python3", "-c", "print(1)"]\nextra = true',
            ),
            "checks.smoke.extra",
            "allowed keys",
        )

    def test_check_adapter_must_be_known(self) -> None:
        self.config_error(
            BASE_CONFIG.replace('adapter = "command"', 'adapter = "mystery"'),
            "checks.smoke.adapter",
            "one of command, clones",
        )

    def test_owners_adapter_is_unknown(self) -> None:
        self.config_error(
            BASE_CONFIG.replace('adapter = "command"', 'adapter = "owners"'),
            "checks.smoke.adapter",
            "one of command, clones",
            "got str 'owners'",
        )

    def test_check_enforcement_key_is_unknown(self) -> None:
        for value in ("enforced", "optional"):
            with self.subTest(value=value):
                self.config_error(
                    BASE_CONFIG.replace(
                        'adapter = "command"', f'adapter = "command"\nenforcement = "{value}"'
                    ),
                    "checks.smoke.enforcement",
                    "unknown key",
                )

    def test_check_tier_is_an_unknown_key(self) -> None:
        self.config_error(
            BASE_CONFIG.replace('adapter = "command"', 'adapter = "command"\ntier = 1'),
            "checks.smoke.tier: unknown key",
        )

    def test_completed_check_needs_an_argument_list(self) -> None:
        self.config_error(
            BASE_CONFIG.replace(
                'run = ["python3", "-c", "print(1)"]', "run = []"
            ),
            "checks.smoke.run",
            "non-empty",
        )

    def test_must_match_must_be_a_valid_regular_expression(self) -> None:
        self.config_error(
            BASE_CONFIG.replace(
                'run = ["python3", "-c", "print(1)"]',
                'run = ["python3", "-c", "print(1)"]\nmust_match = "[unclosed"',
            ),
            "checks.smoke.must_match",
            "valid regular expression",
        )

    def test_budget_seconds_must_be_positive(self) -> None:
        self.config_error(
            BASE_CONFIG.replace(
                'run = ["python3", "-c", "print(1)"]',
                'run = ["python3", "-c", "print(1)"]\nbudget_seconds = 0',
            ),
            "checks.smoke.budget_seconds",
            ">= 1",
        )

    def test_class_checks_list_is_refused(self) -> None:
        self.config_error(
            BASE_CONFIG.replace(
                "[classes.python]\n", '[classes.python]\nchecks = ["smoke"]\n'
            ),
            "classes.python.checks",
            "refused",
        )

    def test_class_test_flag_must_be_boolean(self) -> None:
        self.config_error(
            BASE_CONFIG.replace("[classes.python]\n", '[classes.python]\ntest = "yes"\n'),
            "classes.python.test: expected a boolean",
        )

    def test_test_classes_key_is_unknown(self) -> None:
        self.config_error(
            BASE_CONFIG + '\n[checks.path-scope]\nadapter = "path_scope"\n'
            'test_classes = ["python"]\n',
            "checks.path-scope.test_classes: unknown key",
        )

    def test_python_tests_rejects_workers_as_an_unknown_key(self) -> None:
        self.config_error(
            BASE_CONFIG
            + '\n[checks.tests]\nadapter = "tests"\n'
            '[checks.tests.python]\n'
            'run = ["{python}", "-m", "unittest", "discover"]\n'
            "tests_pattern = 'Ran (\\d+) tests'\n"
            "workers = 2\n",
            "checks.tests.python.workers",
            "allowed keys",
        )

    def test_unknown_coverage_mode_is_a_configuration_error(self) -> None:
        for value, shown in (('"arcs"', "'arcs'"), ("true", "True")):
            with self.subTest(value=value):
                self.config_error(
                    BASE_CONFIG
                    + '\n[checks.tests]\nadapter = "tests"\n'
                    '[checks.tests.python]\n'
                    'run = ["{python}", "-m", "unittest", "discover"]\n'
                    "tests_pattern = 'Ran (\\d+) tests'\n"
                    f"coverage = {value}\n",
                    "checks.tests.python.coverage",
                    shown,
                    "'line' or 'branch'",
                )

    def test_python_tests_needs_a_tests_pattern(self) -> None:
        self.config_error(
            BASE_CONFIG
            + '\n[checks.tests]\nadapter = "tests"\n'
            '[checks.tests.python]\n'
            'run = ["{python}", "-m", "unittest"]\n',
            "checks.tests.python.tests_pattern",
            "missing",
        )

    def test_python_tests_pattern_needs_one_capture_group(self) -> None:
        self.config_error(
            BASE_CONFIG
            + '\n[checks.tests]\nadapter = "tests"\n'
            '[checks.tests.python]\n'
            'run = ["{python}", "-m", "unittest"]\n'
            'tests_pattern = "Ran \\\\d+ tests"\n',
            "checks.tests.python.tests_pattern",
            "one capture group",
            "0 capture groups",
        )

    def test_python_crap_requires_a_known_check(self) -> None:
        self.config_error(
            BASE_CONFIG
            + '\n[checks.crap]\nadapter = "crap"\npython = {}\n'
            'requires = "missing"\n',
            "checks.crap.requires",
            "unknown check 'missing'",
        )

    def test_python_crap_requires_a_python_tests_check(self) -> None:
        self.config_error(
            BASE_CONFIG
            + '\n[checks.crap]\nadapter = "crap"\npython = {}\n'
            'requires = "smoke"\n',
            "checks.crap.requires",
            "is a command check",
        )

    def test_python_crap_requires_an_earlier_check(self) -> None:
        self.config_error(
            BASE_CONFIG
            + '\n[checks.crap]\nadapter = "crap"\npython = {}\n'
            'requires = "tests"\n'
            '\n[checks.tests]\nadapter = "tests"\n'
            '[checks.tests.python]\n'
            'run = ["{python}", "-m", "unittest"]\n'
            'tests_pattern = "Ran (\\\\d+) tests"\n',
            "checks.crap.requires",
            "'tests'",
            "declared earlier",
        )

    def test_python_crap_threshold_must_be_finite(self) -> None:
        for value in ("inf", "nan"):
            with self.subTest(value=value):
                self.config_error(
                    BASE_CONFIG
                    + '\n[checks.tests]\nadapter = "tests"\n'
                    '[checks.tests.python]\n'
                    'run = ["{python}", "-m", "unittest"]\n'
                    'tests_pattern = "Ran (\\\\d+) tests"\n'
                    '\n[checks.crap]\nadapter = "crap"\npython = {}\n'
                    'requires = "tests"\n'
                    f"threshold = {value}\n",
                    "checks.crap.threshold",
                    "finite",
                )


    def test_scalar_reader_messages_match_the_pre_table_readers(self) -> None:
        path = Path("/policy.toml")
        cases: tuple[tuple[str, RawTable, dict[str, object], str], ...] = (
            ("integer", {}, {},
             "/policy.toml: value: expected an integer, got missing"),
            ("integer", {"value": "x"}, {},
             "/policy.toml: value: expected an integer, got str 'x'"),
            ("integer", {"value": True}, {},
             "/policy.toml: value: expected an integer, got bool True"),
            ("integer", {"value": 1.5}, {},
             "/policy.toml: value: expected an integer, got float 1.5"),
            ("integer", {"value": float("inf")}, {},
             "/policy.toml: value: expected an integer, got float inf"),
            ("integer", {"value": 0}, {"minimum": 1},
             "/policy.toml: value: expected an integer >= 1, got 0"),
            ("integer", {"value": 5}, {"maximum": 4},
             "/policy.toml: value: expected an integer <= 4, got 5"),
            ("number", {}, {},
             "/policy.toml: value: expected a number, got missing"),
            ("number", {"value": "x"}, {},
             "/policy.toml: value: expected a finite number, got str 'x'"),
            ("number", {"value": True}, {},
             "/policy.toml: value: expected a finite number, got bool True"),
            ("number", {"value": float("inf")}, {},
             "/policy.toml: value: expected a finite number, got float inf"),
            ("number", {"value": float("nan")}, {},
             "/policy.toml: value: expected a finite number, got float nan"),
            ("number", {"value": 0.5}, {"minimum": 1},
             "/policy.toml: value: expected a finite number >= 1, got 0.5"),
            ("string", {}, {},
             "/policy.toml: value: expected a non-empty string, got missing"),
            ("string", {"value": 1}, {},
             "/policy.toml: value: expected a string, got int 1"),
            ("string", {"value": ""}, {},
             "/policy.toml: value: expected a non-empty string, got str ''"),
            ("string", {"value": "   "}, {},
             "/policy.toml: value: expected a non-empty string, got str '   '"),
            ("string", {"value": float("inf")}, {},
             "/policy.toml: value: expected a string, got float inf"),
            ("strings", {}, {},
             "/policy.toml: value: expected a list of strings, got missing"),
            ("strings", {"value": "x"}, {},
             "/policy.toml: value: expected a list of strings, got str 'x'"),
            ("strings", {"value": [1]}, {},
             "/policy.toml: value[0]: expected a string, got int 1"),
            ("strings", {"value": [float("inf")]}, {},
             "/policy.toml: value[0]: expected a string, got float inf"),
            ("table", {}, {},
             "/policy.toml: value: expected a table, got missing"),
            ("table", {"value": 1}, {},
             "/policy.toml: value: expected a table, got int 1"),
            ("boolean", {}, {},
             "/policy.toml: value: expected a boolean, got missing"),
            ("boolean", {"value": 1}, {},
             "/policy.toml: value: expected a boolean, got int 1"),
            ("boolean", {"value": float("inf")}, {},
             "/policy.toml: value: expected a boolean, got float inf"),
        )
        for reader, parent, options, expected in cases:
            with self.subTest(reader=reader, parent=parent):
                with self.assertRaises(policy.ConfigError) as raised:
                    getattr(PolicyTable(parent, path), reader)("value", **options)
                self.assertEqual(str(raised.exception), expected)
        self.assertEqual(PolicyTable({"value": []}, path).strings("value"), ())

    def test_readers_accept_subclasses_as_before(self) -> None:
        class IntSubclass(int):
            pass

        class FloatSubclass(float):
            pass

        class StringSubclass(str):
            pass

        class ListSubclass(list[object]):
            pass

        class DictSubclass(dict[str, object]):
            pass

        def holding(value: object) -> PolicyTable:
            return PolicyTable.of({"value": value}, Path("/policy.toml"), "")

        integer = IntSubclass(2)
        self.assertIs(holding(integer).integer("value"), integer)
        number = FloatSubclass(2.5)
        converted = holding(number).number("value")
        self.assertEqual(converted, 2.5)
        self.assertIs(type(converted), float)
        string = StringSubclass("text")
        self.assertIs(holding(string).string("value"), string)
        members = [StringSubclass("a"), StringSubclass("b")]
        strings = holding(ListSubclass(members)).strings("value")
        self.assertEqual(strings, ("a", "b"))
        self.assertIs(strings[0], members[0])
        self.assertIs(strings[1], members[1])
        table = DictSubclass({"key": "value"})
        self.assertIs(holding(table).table("value").fields, table)

    def test_elisp_decision_rules_are_an_unknown_key(self) -> None:
        prefix = (BASE_CONFIG + '\n[checks.legacy-tests]\nadapter = "tests"\n'
                  '[checks.legacy-tests.lisp]\nsuite = "tests/suite.el"\n'
                  '[checks.crap]\nadapter = "crap"\nrequires = "legacy-tests"\n'
                  '[checks.crap.lisp]\n')
        self.add_file("tests/suite.el", "")
        self.config_error(prefix + 'decision_rules = { branch = ["if"] }\n',
                          "checks.crap.lisp.decision_rules: unknown key")







    def test_baseline_key_naming_an_existing_file_loads(self) -> None:
        self.write_config(with_clones())
        result = self.run_qg("inventory")
        self.assertEqual(result.returncode, 0, output(result))


    def assert_default_shard_workers(self, config: Config) -> None:
        parser = shards._build_parser()
        for identifier, check in config.checks.items():
            spec = check.spec
            run = spec.run if isinstance(spec, (_PythonTestsSpec, CommandSpec)) else ()
            for position, arg in enumerate(run):
                if Path(arg).parts[-2:] == ("quality_gate", "test_shards.py"):
                    options = shards._read_options(parser, run[position + 1:])
                    self.assertEqual(options.workers, parser.get_default("workers"), identifier)
                    break

    def test_this_repository_policy_uses_default_shard_workers(self) -> None:
        self.assert_default_shard_workers(load_config(GATE))

    def test_shard_worker_policy_rejects_fixed_counts(self) -> None:
        config = BASE_CONFIG.replace('"smoke"', '"tests"').replace(
            '[checks.smoke]\nadapter = "command"', '[checks.tests]\nadapter = "tests"',
        )
        run = ["{python}", "-I", "quality_gate/test_shards.py", "-s", "tests"]
        original_run = 'run = ["python3", "-c", "print(1)"]'
        self.write_config(config.replace(original_run, "[checks.tests.python]\nrun = " + json.dumps(run)))
        self.assert_default_shard_workers(load_config(self.repo))
        for args in (("-j", "4"), ("-j4",), ("--workers", "4"), ("--workers=4",)):
            suite_run = "[checks.tests.python]\nrun = " + json.dumps([*run, *args])
            with self.subTest(args=args):
                self.write_config(config.replace(original_run, suite_run))
                fixture = load_config(self.repo)
                with self.assertRaises(AssertionError):
                    self.assert_default_shard_workers(fixture)

    def test_check_direction_defaults_to_max_and_accepts_min(self) -> None:
        self.write_config(BASE_CONFIG)
        result = self.run_qg("inventory")
        self.assertEqual(result.returncode, 0, output(result))
        self.write_config(BASE_CONFIG)
        result = self.run_qg("inventory")
        self.assertEqual(result.returncode, 0, output(result))


    def test_check_classes_key_narrows_selection(self) -> None:
        self.write_config(BASE_CONFIG)
        config = load_config(self.repo)
        check = config.checks["smoke"]
        self.assertEqual(files.selection_classes(config, check), ["python"])
        selected, names = files.select_files(
            config, check, ["tool.py", "README.md"], {"tool.py": "python", "README.md": "doc"},
        )
        self.assertEqual((selected, names), (["tool.py"], ["python"]))
        self.write_config(BASE_CONFIG.replace('classes = ["python"]', 'classes = ["python", "doc"]'))
        config = load_config(self.repo)
        check = config.checks["smoke"]
        self.assertEqual(files.selection_classes(config, check), ["doc", "python"])
        selected, names = files.select_files(
            config, check, ["tool.py", "README.md"], {"tool.py": "python", "README.md": "doc"},
        )
        self.assertEqual((selected, names), (["README.md", "tool.py"], ["doc", "python"]))

    def test_each_check_selects_the_kinds_its_adapter_judges(self) -> None:
        self.write_config(BASE_CONFIG.replace('pattern = "*.py"', 'pattern = "[!t]*.py"', 1) + """
[classes.test]
code = true
test = true
description = "Python tests"

[[rule]]
pattern = "tests/*.py"
class = "test"
reason = "Python tests"

[checks.api-shape]
adapter = "api_shape"

[checks.names]
adapter = "names"

[checks.comments]
adapter = "comments"

[checks.chars]
adapter = "source_chars"

[names]
banned = []
min_length = 1

[api_shape]
error_root = "app.errors.AppError"
""")
        loaded = load_config(self.repo)
        paths = ["tool.py", "tests/test_tool.py", "README.md"]
        classes = {"tool.py": "python", "tests/test_tool.py": "test", "README.md": "doc"}
        expected = {
            "api-shape": (["tool.py"], ["python"]),
            "names": (["tests/test_tool.py", "tool.py"], ["python", "test"]),
            "comments": (["README.md", "tests/test_tool.py", "tool.py"], ["config", "doc", "python", "test"]),
            "chars": (["README.md", "tests/test_tool.py", "tool.py"], ["config", "doc", "python", "test"]),
        }
        for identifier, selected_expected in expected.items():
            with self.subTest(check=identifier):
                selected, names = files.select_files(loaded, loaded.checks[identifier], paths, classes)
                self.assertEqual((selected, names), selected_expected)
        self.add_file("tests/test_tool.py", "")
        inventory, recorded, violations = files.Inventory(self.repo, loaded).classify()
        self.assertEqual(violations, [])
        tests, toml, source = "tests/test_tool.py", "quality-gate.toml", "a.py"
        for identifier, judged in {
            "api-shape": [source],
            "names": [source, tests],
            "comments": [source, toml, tests],
            "chars": [".gitignore", "README.md", source, toml, tests],
        }.items():
            with self.subTest(inventoried=identifier):
                selected, _names = files.select_files(
                    loaded, loaded.checks[identifier], inventory, recorded, adapters.language_drivers(),
                )
                self.assertEqual(selected, judged)

    def test_check_classes_must_name_known_classes(self) -> None:
        with self.subTest("empty list"):
            self.config_error(
                BASE_CONFIG.replace('classes = ["python"]', "classes = []", 1),
                "checks.smoke.classes",
                "expected at least one inventory class",
                "an empty list",
            )
        with self.subTest("unknown class"):
            self.write_config(BASE_CONFIG.replace('classes = ["python"]', 'classes = ["nope"]', 1))
            with self.assertRaisesRegex(
                policy.ConfigError, r"checks\.smoke\.classes.*got unknown classes \['nope'\]",
            ):
                load_config(self.repo)

    def test_verification_requires_messages_match_72eb80c(self) -> None:
        cases = (
            (
                BASE_CONFIG
                + '\n[checks.verification]\nadapter = "verification"\n'
                'requires = "missing"\n',
                "unknown check 'missing'",
            ),
            (
                BASE_CONFIG.replace("tests_pattern = '(\\d+)'\n", "")
                + '\n[checks.verification]\nadapter = "verification"\n'
                'requires = "smoke"\n',
                "'smoke' is a command check that produces no tests "
                "(no tests_pattern)",
            ),
        )
        for config, actual in cases:
            with self.subTest(actual=actual):
                self.write_config(config)
                with self.assertRaises(policy.ConfigError) as raised:
                    load_config(self.repo)
                self.assertEqual(
                    str(raised.exception),
                    f"{self.config_path}: checks.verification.requires: "
                    "expected the id of an earlier check that produces tests, "
                    f"got {actual}",
                )

    def test_verification_requires_refuses_command_without_tests_pattern(self) -> None:
        self.config_error(
            BASE_CONFIG.replace("tests_pattern = '(\\d+)'\n", "")
            + '\n[checks.verification]\nadapter = "verification"\n'
            'requires = "smoke"\n',
            "checks.verification.requires",
            "'smoke' is a command check",
            "produces no tests",
            "no tests_pattern",
            "an earlier check that produces tests",
        )

    def test_verification_requires_refuses_adapter_without_test_evidence(self) -> None:
        self.config_error(
            BASE_CONFIG
            + '\n[checks.duplicates]\nadapter = "clones"\n'
            '\n[checks.verification]\nadapter = "verification"\n'
            'requires = "duplicates"\n',
            "checks.verification.requires",
            "'duplicates' is a clones check that produces no tests",
        )

    def test_command_argument_with_nul_is_a_configuration_error(self) -> None:
        self.config_error(
            BASE_CONFIG.replace(
                'run = ["python3", "-c", "print(1)"]',
                'run = ["python3", "-c", "print(1)\\u0000"]',
            ),
            "checks.smoke.run[2]",
            "NUL",
        )


class PolicyValueHelperTests(unittest.TestCase):
    def test_a_parser_result_outside_toml_is_refused(self) -> None:
        document = ConfigDocument(Path("/policy.toml"), b"")
        invalid: tuple[object, ...] = ([], {"value": None}, {"rows": [{"value": object()}]}, {1: "name"})
        for value in invalid:
            with self.subTest(value=value):
                with mock.patch.object(tomllib, "loads", return_value=value):
                    with self.assertRaisesRegex(policy.ConfigError, "/policy.toml: expected valid TOML"):
                        self.assertIsNone(document.table)

    def test_code_rules_keep_only_the_rules_of_declared_code_classes(self) -> None:
        rules = "".join(
            f'[[rule]]\npattern = "{name}/*"\nclass = "{name}"\nreason = "fixture"\n'
            for name in ("source", "other", "undeclared")
        )
        classes = "[classes.source]\ncode = true\n[classes.other]\ncode = false\n"
        for declared, expected in ((classes, ["source/*"]), ("", [])):
            with self.subTest(declared=declared):
                document = ConfigDocument(Path("/policy.toml"), (rules + declared).encode())
                self.assertEqual([rule.pattern for rule in document.code_rules()], expected)

    def test_number_value_accepts_finite_numbers_and_rejects_invalid_values(self) -> None:
        def number(value: object, minimum: float) -> float:
            return PolicyTable.of({"value": value}, Path("/policy.toml"), "").number("value", minimum=minimum)

        converted = number(3, 1.0)
        self.assertEqual(converted, 3.0)
        self.assertIs(type(converted), float)
        self.assertEqual(number(2.5, 2.5), 2.5)
        for invalid in (True, "3", float("inf"), float("nan")):
            with self.subTest(invalid=invalid):
                with self.assertRaisesRegex(
                    policy.ConfigError,
                    r"/policy\.toml: value: expected a finite number, got ",
                ):
                    number(invalid, 0.0)
        with self.assertRaisesRegex(
            policy.ConfigError,
            r"/policy\.toml: value: expected a finite number >= 1\.0, got 0\.0",
        ):
            number(0.0, 1.0)

    def test_qualified_error_root_accepts_identifier_and_rejects_bad_roots(self) -> None:
        def table(fields: RawTable) -> PolicyTable:
            return PolicyTable(fields, Path("/policy.toml"), "api_shape")

        self.assertEqual(
            policy._qualified_error_root(table({"error_root": "pkg.errors.GateError"})),
            "pkg.errors.GateError",
        )
        for root in ("GateError", "pkg.9errors.GateError", "pkg..GateError"):
            with self.subTest(root=root):
                with self.assertRaisesRegex(
                    policy.ConfigError,
                    r"/policy\.toml: api_shape\.error_root: expected a fully qualified Python "
                    r"class name, got ",
                ):
                    policy._qualified_error_root(table({"error_root": root}))
        with self.assertRaisesRegex(
            policy.ConfigError,
            r"api_shape\.error_root: expected a non-empty string, got missing",
        ):
            policy._qualified_error_root(table({}))
        with self.assertRaisesRegex(policy.ConfigError, r"api_shape.*extra"):
            policy._qualified_error_root(table({"error_root": "pkg.errors.GateError", "extra": 1}))

    def test_module_values_rejects_unknown_allowed_dependency(self) -> None:
        def module(dependencies: list[str]) -> PolicyTable:
            return PolicyTable(
                {"allowed_dependencies": dependencies}, Path("/policy.toml"), "modules.fixture",
            )

        self.assertEqual(
            policy._module_values(module([]), "allowed_dependencies", {}),
            (),
        )
        with self.assertRaisesRegex(
            policy.ConfigError,
            r"modules\.fixture\.allowed_dependencies\[0\]: expected a declared module, "
            r"got unknown module 'missing'",
        ):
            policy._module_values(module(["missing"]), "allowed_dependencies", {})

    def test_refuse_inventory_selection_rejects_classes_for_inventory_code_check(self) -> None:
        path = Path("/policy.toml")
        clones = policy.CheckDef(
            id="clones", adapter="clones", metric_version="", evidence=(), spec=None,
            threshold=None, descriptor=adapters.ADAPTERS["clones"], classes=("python",),
        )
        with self.assertRaisesRegex(
            policy.ConfigError,
            r"/policy\.toml: checks\.clones\.classes: check 'clones' selects every inventory "
            r"code file itself and does not accept a 'classes' key",
        ):
            policy._refuse_inventory_selection(path, {"clones": clones})
        command = policy.CheckDef(
            id="command", adapter="command", metric_version="", evidence=(), spec=None,
            threshold=None, descriptor=adapters.ADAPTERS["command"], classes=("python",),
        )
        orphan = policy.CheckDef(
            id="orphan", adapter="missing", metric_version="", evidence=(), spec=None,
            threshold=None, descriptor=None, classes=("python",),
        )
        policy._refuse_inventory_selection(path, {"command": command, "orphan": orphan})


if __name__ == "__main__":
    unittest.main()
