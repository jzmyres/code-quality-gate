"""Tests for the policy schema and inventory obligations."""
from __future__ import annotations

import importlib
import json
import sys
import unittest
from collections.abc import Callable
from pathlib import Path

from support import report_rows
from support import BASE_CONFIG, GATE, FixtureCase, output, with_clones
from quality_gate.adapters import load_config
from quality_gate.command import CommandSpec
from quality_gate.python_tests import _PythonTestsSpec
from quality_gate.policy import Config

__all__ = ()

sys.path.insert(0, str(GATE))
policy = importlib.import_module("quality_gate.policy")
shards = importlib.import_module("quality_gate.test_shards")

MODULE_CHECK = """\
[checks.module-graph]
adapter = "module_graph"
tier = 1
enforcement = "enforced"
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
tier = 1
enforcement = "enforced"
[checks.tests.python]
run = ["{python}", "-m", "unittest"]
tests_pattern = 'Ran (\d+) tests'

[checks.crap]
adapter = "crap"
python = {}
tier = 1
enforcement = "enforced"
requires = "tests"
"""


class PolicyTests(FixtureCase):
    def test_removed_numeric_literals_check_is_refused(self) -> None:
        self.write_config(BASE_CONFIG + """
[checks.numeric-literals]
adapter = "numeric_literals"
tier = 1
enforcement = "advisory"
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
tier = 1
enforcement = "enforced"
""")
        with self.assertRaisesRegex(
            policy.ConfigError, r"checks\.legacy-tree\.adapter: expected one of .*, got str 'tree_edges'$",
        ):
            load_config(self.repo)

    def test_nonzero_check_threshold_requires_a_reason(self) -> None:
        fixture = BASE_CONFIG + """
[checks.clones]
adapter = "clones"
tier = 1
enforcement = "enforced"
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
            policy._parse_history({"history": {}}, path)
        self.write_config(BASE_CONFIG + """
[history]
commits = 17
reasons.commits = "exercise a custom history window"
""")
        history = load_config(self.repo).history
        self.assertEqual(history, policy.HistorySpec(17, 5, 5, 30, 30))

    def test_history_policy_rejects_invalid_fields(self) -> None:
        for table, key in (
            ('history = true\n' + BASE_CONFIG, "history"),
            (BASE_CONFIG + '\n[history]\ncommits = 0\n', "history.commits"),
            (BASE_CONFIG + '\n[history]\ncommits = true\n', "history.commits"),
            (BASE_CONFIG + '\n[history]\ncommits = 5\nmin_coupling = 101\n', "history.min_coupling"),
            (BASE_CONFIG + '\n[history]\ncommits = 5\nenforcement = "advisory"\n', "history.enforcement"),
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
                module = load_config(self.repo).modules["fixture"]
                self.assertTrue(module.residual)
                self.assertEqual(module.files, ())

        self.write_config(MODULE_POLICY.replace('files = ["*"]', 'residual = false\nfiles = ["*"]'))
        module = load_config(self.repo).modules["fixture"]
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

    def test_module_graph_rejects_another_adapter_or_advisory_enforcement(self) -> None:
        for original, replacement, field in (
            ('adapter = "module_graph"', 'adapter = "comments"', "adapter"),
            ('enforcement = "enforced"', 'enforcement = "advisory"', "enforcement"),
        ):
            with self.subTest(field=field):
                config = MODULE_POLICY.replace(original, replacement)
                if field == "adapter":
                    config = config.replace('classes = ["python"]\n', "")
                self.config_error(config, f"checks.module-graph.{field}")

    def config_error(self, text: str, *needles: str) -> str:
        self.write_config(text)
        result = self.run_qg("inventory")
        message = output(result)
        self.assertEqual(result.returncode, 2, message)
        for needle in needles:
            self.assertIn(needle, message)
        return message

    def test_removed_policy_tables_use_the_unknown_key_error(self) -> None:
        for name in ("stages", "stage_exceptions"):
            with self.subTest(name=name):
                self.config_error(BASE_CONFIG + f"\n[[{name}]]\n", f"{name}: unknown key")

    def test_correctness_adapters_cannot_declare_debt(self) -> None:
        for adapter in ("tests", "secrets"):
            for enforcement, baseline in (("advisory", ""), ("enforced", '\nbaseline = "debt.toml"')):
                with self.subTest(adapter=adapter, enforcement=enforcement):
                    check = (
                        f'\n[checks.correct]\nadapter = "{adapter}"\ntier = 1\n'
                        f'enforcement = "{enforcement}"{baseline}\n'
                    )
                    self.config_error(BASE_CONFIG + check, "checks.correct", "correctness check without debt")

    def test_command_layer_validates_value_and_lists_allowed_layers(self) -> None:
        config = BASE_CONFIG + (
            '\n[checks.lint]\nadapter = "command"\ntier = 1\nenforcement = "advisory"\n'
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

    def test_unknown_code_key(self) -> None:
        self.config_error(
            BASE_CONFIG.replace(
                'shebangs = ["sh", "bash", "python*"]',
                'shebangs = ["sh", "bash", "python*"]\nextra = true',
            ),
            "code.extra",
            "allowed keys",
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

    def test_code_class_must_list_a_check(self) -> None:
        self.inventory_failure(
            BASE_CONFIG.replace('checks = ["smoke"]\n', ""),
            "classes.python",
            "lists no check",
        )

    def test_class_must_not_name_an_unknown_check(self) -> None:
        self.inventory_failure(
            BASE_CONFIG.replace(
                'checks = ["smoke"]', 'checks = ["mystery"]'
            ),
            "classes.python",
            "unknown check 'mystery'",
        )

    def test_required_tiers_must_contain_one(self) -> None:
        self.config_error(
            BASE_CONFIG.replace("required_tiers = [1]", "required_tiers = [2]"),
            "levels.required_tiers",
            "containing 1",
        )

    def test_missing_required_tier_without_not_applicable(self) -> None:
        self.write_config(
            BASE_CONFIG.replace(
                "required_tiers = [1]", "required_tiers = [1, 2]"
            )
        )
        result, document = self.run_json()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "rejected")
        obligation = next(
            item
            for item in report_rows(document, "obligations")
            if item["class"] == "python" and item["tier"] == 2
        )
        self.assertEqual(obligation["status"], "unsatisfied")
        self.assertEqual(obligation["required"], ["properties", "fuzzing"])

    def test_missing_required_tier_with_not_applicable(self) -> None:
        self.write_config(
            BASE_CONFIG.replace(
                "required_tiers = [1]", "required_tiers = [1, 2]"
            )
            + '\n[[not_applicable]]\nclass = "python"\ntier = 2\n'
            'reason = "tier 2 has no adapter yet"\n'
        )
        result, document = self.run_json()
        self.assertEqual(result.returncode, 0, output(result))
        obligation = next(
            item
            for item in report_rows(document, "obligations")
            if item["class"] == "python" and item["tier"] == 2
        )
        self.assertEqual(obligation["status"], "exempted")
        self.assertEqual(obligation["reason"], "tier 2 has no adapter yet")

    def test_not_applicable_reason_must_be_non_empty(self) -> None:
        self.config_error(
            BASE_CONFIG
            + '\n[[not_applicable]]\nclass = "python"\ntier = 2\n'
            'reason = "   "\n',
            "not_applicable[0].reason",
            "non-empty",
        )

    def test_not_applicable_entries_are_validated_in_order(self) -> None:
        self.write_config(
            BASE_CONFIG.replace(
                "[code]",
                'not_applicable = [{ class = "missing", tier = 2, '
                'reason = "r" }, 0]\n\n[code]',
                1,
            )
        )
        with self.assertRaises(policy.ConfigError) as raised:
            load_config(self.repo)
        self.assertEqual(
            str(raised.exception),
            f"{self.config_path}: not_applicable[0].class: expected a "
            "configured class (config, doc, python), got unknown class "
            "'missing'",
        )

    def test_not_applicable_class_must_exist(self) -> None:
        self.config_error(
            BASE_CONFIG
            + '\n[[not_applicable]]\nclass = "mystery"\ntier = 2\n'
            'reason = "not a class"\n',
            "not_applicable[0].class",
            "unknown class 'mystery'",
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

    def test_check_enforcement_must_be_enforced_or_advisory(self) -> None:
        self.config_error(
            BASE_CONFIG.replace(
                'enforcement = "enforced"', 'enforcement = "optional"'
            ),
            "checks.smoke.enforcement",
            "enforced, advisory",
        )

    def test_check_tier_must_be_between_one_and_four(self) -> None:
        self.config_error(
            BASE_CONFIG.replace("tier = 1", "tier = 0"),
            "checks.smoke.tier",
            ">= 1",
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

    def test_classes_checks_must_be_a_string_list(self) -> None:
        self.config_error(
            BASE_CONFIG.replace('checks = ["smoke"]', "checks = [1]"),
            "classes.python.checks[0]",
            "a string",
        )

    def test_class_test_flag_must_be_boolean(self) -> None:
        self.config_error(
            BASE_CONFIG.replace("[classes.python]\n", '[classes.python]\ntest = "yes"\n'),
            "classes.python.test: expected a boolean",
        )

    def test_test_classes_key_is_unknown(self) -> None:
        self.config_error(
            BASE_CONFIG + '\n[checks.path-scope]\nadapter = "path_scope"\ntier = 1\n'
            'enforcement = "enforced"\ntest_classes = ["python"]\n',
            "checks.path-scope.test_classes: unknown key",
        )

    def test_python_tests_rejects_workers_as_an_unknown_key(self) -> None:
        self.config_error(
            BASE_CONFIG
            + '\n[checks.tests]\nadapter = "tests"\ntier = 1\n'
            'enforcement = "enforced"\n'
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
                    + '\n[checks.tests]\nadapter = "tests"\ntier = 1\n'
                    'enforcement = "enforced"\n'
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
            + '\n[checks.tests]\nadapter = "tests"\ntier = 1\n'
            'enforcement = "enforced"\n'
            '[checks.tests.python]\n'
            'run = ["{python}", "-m", "unittest"]\n',
            "checks.tests.python.tests_pattern",
            "missing",
        )

    def test_python_tests_pattern_needs_one_capture_group(self) -> None:
        self.config_error(
            BASE_CONFIG
            + '\n[checks.tests]\nadapter = "tests"\ntier = 1\n'
            'enforcement = "enforced"\n'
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
            + '\n[checks.crap]\nadapter = "crap"\npython = {}\ntier = 1\n'
            'enforcement = "enforced"\nrequires = "missing"\n'
            'baseline = "crap.toml"\n',
            "checks.crap.requires",
            "unknown check 'missing'",
        )

    def test_python_crap_requires_a_python_tests_check(self) -> None:
        self.config_error(
            BASE_CONFIG
            + '\n[checks.crap]\nadapter = "crap"\npython = {}\ntier = 1\n'
            'enforcement = "enforced"\nrequires = "smoke"\n'
            'baseline = "crap.toml"\n',
            "checks.crap.requires",
            "is a command check",
        )

    def test_python_crap_requires_an_earlier_check(self) -> None:
        self.config_error(
            BASE_CONFIG
            + '\n[checks.crap]\nadapter = "crap"\npython = {}\ntier = 1\n'
            'enforcement = "enforced"\nrequires = "tests"\n'
            'baseline = "crap.toml"\n'
            '\n[checks.tests]\nadapter = "tests"\ntier = 1\n'
            'enforcement = "enforced"\n'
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
                    'tier = 1\nenforcement = "enforced"\n'
                    '[checks.tests.python]\n'
                    'run = ["{python}", "-m", "unittest"]\n'
                    'tests_pattern = "Ran (\\\\d+) tests"\n'
                    '\n[checks.crap]\nadapter = "crap"\npython = {}\n'
                    'tier = 1\nenforcement = "enforced"\n'
                    'requires = "tests"\nbaseline = "crap.toml"\n'
                    f"threshold = {value}\n",
                    "checks.crap.threshold",
                    "finite",
                )


    def test_scalar_reader_messages_match_the_pre_table_readers(self) -> None:
        path = Path("/policy.toml")
        cases: tuple[tuple[Callable[..., object], dict[str, object], dict[str, object], str], ...] = (
            (policy.integer, {}, {},
             "/policy.toml: value: expected an integer, got missing"),
            (policy.integer, {"value": "x"}, {},
             "/policy.toml: value: expected an integer, got str 'x'"),
            (policy.integer, {"value": True}, {},
             "/policy.toml: value: expected an integer, got bool True"),
            (policy.integer, {"value": 1.5}, {},
             "/policy.toml: value: expected an integer, got float 1.5"),
            (policy.integer, {"value": float("inf")}, {},
             "/policy.toml: value: expected an integer, got float inf"),
            (policy.integer, {"value": 0}, {"bounds": policy.IntegerBounds(minimum=1)},
             "/policy.toml: value: expected an integer >= 1, got 0"),
            (policy.integer, {"value": 5}, {"bounds": policy.IntegerBounds(maximum=4)},
             "/policy.toml: value: expected an integer <= 4, got 5"),
            (policy.policy_number, {}, {},
             "/policy.toml: value: expected a number, got missing"),
            (policy.policy_number, {"value": "x"}, {},
             "/policy.toml: value: expected a finite number, got str 'x'"),
            (policy.policy_number, {"value": True}, {},
             "/policy.toml: value: expected a finite number, got bool True"),
            (policy.policy_number, {"value": float("inf")}, {},
             "/policy.toml: value: expected a finite number, got float inf"),
            (policy.policy_number, {"value": float("nan")}, {},
             "/policy.toml: value: expected a finite number, got float nan"),
            (policy.policy_number, {"value": 0.5}, {"bounds": policy.NumberBounds(minimum=1)},
             "/policy.toml: value: expected a finite number >= 1, got 0.5"),
            (policy._read_value, {}, {"rule": policy._INTEGER_LIST},
             "/policy.toml: value: expected a list of integers, got missing"),
            (policy._read_value, {"value": "x"}, {"rule": policy._INTEGER_LIST},
             "/policy.toml: value: expected a list of integers, got str 'x'"),
            (policy._read_value, {"value": [1.5]}, {"rule": policy._INTEGER_LIST},
             "/policy.toml: value[0]: expected an integer, got float 1.5"),
            (policy._read_value, {"value": [float("inf")]}, {"rule": policy._INTEGER_LIST},
             "/policy.toml: value[0]: expected an integer, got float inf"),
            (policy._read_value, {"value": [0]}, {"rule": policy._INTEGER_LIST},
             "/policy.toml: value[0]: expected an integer from 1 to 4, got 0"),
            (policy._read_value, {"value": [5]}, {"rule": policy._INTEGER_LIST},
             "/policy.toml: value[0]: expected an integer from 1 to 4, got 5"),
            (policy.string, {}, {},
             "/policy.toml: value: expected a non-empty string, got missing"),
            (policy.string, {"value": 1}, {},
             "/policy.toml: value: expected a string, got int 1"),
            (policy.string, {"value": ""}, {},
             "/policy.toml: value: expected a non-empty string, got str ''"),
            (policy.string, {"value": "   "}, {},
             "/policy.toml: value: expected a non-empty string, got str '   '"),
            (policy.string, {"value": float("inf")}, {},
             "/policy.toml: value: expected a string, got float inf"),
            (policy.string_list, {}, {},
             "/policy.toml: value: expected a list of strings, got missing"),
            (policy.string_list, {"value": "x"}, {},
             "/policy.toml: value: expected a list of strings, got str 'x'"),
            (policy.string_list, {"value": [1]}, {},
             "/policy.toml: value[0]: expected a string, got int 1"),
            (policy.string_list, {"value": [float("inf")]}, {},
             "/policy.toml: value[0]: expected a string, got float inf"),
            (policy._read_value, {}, {"rule": policy.POLICY_TABLE},
             "/policy.toml: value: expected a table, got missing"),
            (policy._read_value, {"value": 1}, {"rule": policy.POLICY_TABLE},
             "/policy.toml: value: expected a table, got int 1"),
            (policy._read_value, {}, {"rule": policy._BOOLEAN},
             "/policy.toml: value: expected a boolean, got missing"),
            (policy._read_value, {"value": 1}, {"rule": policy._BOOLEAN},
             "/policy.toml: value: expected a boolean, got int 1"),
            (policy._read_value, {"value": float("inf")},
             {"rule": policy._BOOLEAN},
             "/policy.toml: value: expected a boolean, got float inf"),
        )
        for reader, parent, options, expected in cases:
            with self.subTest(reader=reader.__name__, parent=parent):
                with self.assertRaises(policy.ConfigError) as raised:
                    if reader is policy._read_value:
                        reader(parent, "value", options["rule"],
                               location=policy._PolicyLocation(path=path, full_key="value"))
                    else:
                        reader(parent, "value", path, "value", **options)
                self.assertEqual(str(raised.exception), expected)
        self.assertEqual(
            policy.string_list({"value": []}, "value", path, "value"), ()
        )
        self.assertEqual(
            policy._read_value(
                {"value": []}, "value", policy._INTEGER_LIST,
                location=policy._PolicyLocation(path=path, full_key="value"),
            ),
            (),
        )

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

        path = Path("/policy.toml")
        integer = IntSubclass(2)
        self.assertIs(
            policy.integer({"value": integer}, "value", path, "value"),
            integer,
        )
        number = FloatSubclass(2.5)
        converted = policy.policy_number({"value": number}, "value", path, "value")
        self.assertEqual(converted, 2.5)
        self.assertIs(type(converted), float)
        string = StringSubclass("text")
        self.assertIs(
            policy.string({"value": string}, "value", path, "value"),
            string,
        )
        members = [StringSubclass("a"), StringSubclass("b")]
        strings = policy.string_list(
            {"value": ListSubclass(members)}, "value", path, "value"
        )
        self.assertEqual(strings, ("a", "b"))
        self.assertIs(strings[0], members[0])
        self.assertIs(strings[1], members[1])
        integers = [IntSubclass(1), IntSubclass(4)]
        integer_list = policy._read_value(
            {"value": ListSubclass(integers)}, "value", policy._INTEGER_LIST,
            location=policy._PolicyLocation(path=path, full_key="value"),
        )
        self.assertEqual(integer_list, (1, 4))
        self.assertIs(integer_list[0], integers[0])
        self.assertIs(integer_list[1], integers[1])
        table = DictSubclass({"key": "value"})
        self.assertIs(
            policy._read_value(
                {"value": table},
                "value",
                policy.POLICY_TABLE,
                location=policy._PolicyLocation(path=path, full_key="value")
            ),
            table,
        )

    def test_the_default_converter_returns_its_value(self) -> None:
        value = object()
        self.assertIs(policy._identity(value), value)

    def test_elisp_decision_rules_refuse_invalid_entries(self) -> None:
        prefix = (BASE_CONFIG + '\n[checks.crap]\nadapter = "crap"\n'
                  'tier = 1\nenforcement = "enforced"\nrequires = "smoke"\n'
                  'baseline = "crap.toml"\n[checks.crap.lisp]\n')
        cases = (
            ('decision_rules = "bad-table"', "decision_rules", "bad-table"),
            ('decision_rules = { mystery = ["x"] }', "decision_rules.mystery", "mystery"),
            ('decision_rules = { branch = "bad-list" }', "decision_rules.branch", "bad-list"),
            ('decision_rules = { branch = [42] }', "decision_rules.branch[0]", "42"),
            ('decision_rules = { branch = [""] }', "decision_rules.branch[0]", "''"),
            ('decision_rules = { branch = ["bad name"] }', "decision_rules.branch[0]", "bad name"),
            ('decision_rules = { branch = ["bad\\u0000name"] }', "decision_rules.branch[0]", "bad"),
            ('decision_rules = { branch = ["custom", "custom"] }', "decision_rules.branch[1]", "custom"),
            ('decision_rules = { branch = ["and"] }', "decision_rules.operands[0]", "and"),
        )
        for rules, key, entry in cases:
            with self.subTest(rules=rules):
                self.config_error(prefix + rules + "\n", f"checks.crap.lisp.{key}", entry)

    def test_baseline_check_header_must_match_the_policy(self) -> None:
        self.write_config(
            BASE_CONFIG
            + '\n[checks.orphan]\nadapter = "clones"\ntier = 1\n'
            'enforcement = "enforced"\nbaseline = "orphan.toml"\n'
        )
        self.add_file(
            "orphan.toml",
            'check = "other"\nmetric_version = '
            '"jscpd-clone-occurrences/1"\n',
        )
        message = self.config_error(
            self.read_file("quality-gate.toml"),
            "orphan.toml",
            "check",
            "other",
        )
        self.assertIn("orphan", message)

    def test_baseline_metric_version_must_match_the_policy(self) -> None:
        self.write_config(
            BASE_CONFIG
            + '\n[checks.orphan]\nadapter = "clones"\ntier = 1\n'
            'enforcement = "enforced"\nbaseline = "orphan.toml"\n'
        )
        self.add_file(
            "orphan.toml",
            'check = "orphan"\nmetric_version = "jscpd-clone-occurrences/2"\n',
        )
        self.config_error(
            self.read_file("quality-gate.toml"),
            "orphan.toml",
            "metric_version",
            "jscpd-clone-occurrences/1",
        )

    def test_two_checks_may_not_share_a_baseline_path(self) -> None:
        self.add_file(
            "shared.toml",
            'check = "one"\nmetric_version = "jscpd-clone-occurrences/1"\n',
        )
        self.config_error(
            BASE_CONFIG
            + '\n[checks.one]\nadapter = "clones"\ntier = 1\n'
            'enforcement = "enforced"\nbaseline = "shared.toml"\n'
            '\n[checks.two]\nadapter = "clones"\ntier = 1\n'
            'enforcement = "enforced"\nbaseline = "./shared.toml"\n',
            "checks.two.baseline",
            "shared.toml",
            "checks.one",
        )

    def test_baseline_key_naming_a_missing_file_is_a_configuration_error(
        self,
    ) -> None:
        message = self.config_error(
            with_clones(),
            "checks.clones.baseline",
            "quality-gate-clones.toml",
            "does not exist",
        )
        self.assertIn("existing baseline file", message)

    def test_baseline_key_naming_a_directory_is_a_configuration_error(
        self,
    ) -> None:
        (self.repo / "quality-gate-clones.toml").mkdir()
        message = self.config_error(
            with_clones(),
            "checks.clones.baseline",
            "quality-gate-clones.toml",
            "does not exist",
        )
        self.assertIn("existing baseline file", message)

    def test_a_missing_baseline_header_file_raises_naming_its_path(self) -> None:
        path = self.repo / "missing-header.toml"
        with self.assertRaises(policy.ConfigError) as raised:
            policy._baseline_header(path)
        self.assertIn(str(path), str(raised.exception))

    def test_baseline_key_naming_an_existing_file_loads(self) -> None:
        self.add_file(
            "quality-gate-clones.toml",
            'check = "clones"\n'
            'metric_version = "jscpd-clone-occurrences/1"\n',
        )
        self.write_config(with_clones())
        result = self.run_qg("inventory")
        self.assertEqual(result.returncode, 0, output(result))

    def test_this_repository_policy_loads(self) -> None:
        config = load_config(GATE)
        for identifier in ("clones", "source-chars", "elisp-crap"):
            with self.subTest(check=identifier):
                self.assertIsNone(config.checks[identifier].baseline)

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
        self.write_config(
            BASE_CONFIG.replace(
                'run = ["python3", "-c", "print(1)"]',
                'run = ["python3", "-c", "print(1)"]\n'
                'direction = "min"',
            )
        )
        result = self.run_qg("inventory")
        self.assertEqual(result.returncode, 0, output(result))

    def test_check_direction_must_be_max_or_min(self) -> None:
        self.config_error(
            BASE_CONFIG.replace(
                'run = ["python3", "-c", "print(1)"]',
                'run = ["python3", "-c", "print(1)"]\n'
                'direction = "sideways"',
            ),
            "checks.smoke.direction",
            "one of max, min",
            "sideways",
        )

    def test_verification_requires_messages_match_72eb80c(self) -> None:
        cases = (
            (
                BASE_CONFIG
                + '\n[checks.verification]\nadapter = "verification"\n'
                'tier = 1\nenforcement = "enforced"\nrequires = "missing"\n'
                'baseline = "verification.toml"\n',
                "unknown check 'missing'",
            ),
            (
                BASE_CONFIG.replace("tests_pattern = '(\\d+)'\n", "")
                + '\n[checks.verification]\nadapter = "verification"\n'
                'tier = 1\nenforcement = "enforced"\nrequires = "smoke"\n'
                'baseline = "verification.toml"\n',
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
            'tier = 1\nenforcement = "enforced"\nrequires = "smoke"\n'
            'baseline = "verification.toml"\n',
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
            'tier = 1\nenforcement = "enforced"\nbaseline = "clones.toml"\n'
            '\n[checks.verification]\nadapter = "verification"\n'
            'tier = 1\nenforcement = "enforced"\nrequires = "duplicates"\n'
            'baseline = "verification.toml"\n',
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


if __name__ == "__main__":
    unittest.main()
