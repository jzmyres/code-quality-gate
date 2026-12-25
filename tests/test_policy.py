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
"""
MODULE_POLICY = BASE_CONFIG + MODULE_CHECK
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
        with self.assertRaisesRegex(policy.ConfigError, r"history: unknown key"):
            load_config(self.repo)
        self.write_config(history + 'reasons.commits = "include the fixture commits"\n')
        with self.assertRaisesRegex(policy.ConfigError, r"history: unknown key"):
            load_config(self.repo)

    def test_reason_for_absent_or_zero_key_is_refused(self) -> None:
        for threshold in ("", "threshold = 0\n"):
            with self.subTest(threshold=threshold):
                self.write_config(THRESHOLD_POLICY + threshold + 'reasons = {threshold = "fixture cutoff"}\n')
                with self.assertRaisesRegex(policy.ConfigError, r"checks\.crap\.reasons\.threshold:"):
                    load_config(self.repo)

    def test_module_graph_rejects_shared_base_as_an_unknown_key(self) -> None:
        self.write_config(MODULE_POLICY.replace(MODULE_CHECK, MODULE_CHECK + 'shared_base = "HEAD"\n'))
        with self.assertRaisesRegex(policy.ConfigError, r"checks\.module-graph\.shared_base: unknown key"):
            load_config(self.repo)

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

    def test_removed_module_tables_use_the_unknown_key_error(self) -> None:
        declarations = {
            "modules": '[modules.application]\nfiles = ["*"]\nentry_points = []\nallowed_dependencies = []\n',
            "capabilities": '[capabilities.run]\nowner = "application"\nentry_points = ["a.py"]\n',
        }
        for name, declaration in declarations.items():
            with self.subTest(name=name):
                self.config_error(BASE_CONFIG + declaration, f"{name}: unknown key", "allowed keys")

    def test_correctness_adapters_reject_enforcement_key(self) -> None:
        for adapter in ("tests", "secrets"):
            with self.subTest(adapter=adapter):
                check = (
                    f'\n[checks.correct]\nadapter = "{adapter}"\nenforcement = "optional"\n'
                )
                self.config_error(BASE_CONFIG + check, "checks.correct.enforcement", "unknown key")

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

    def test_code_table_is_refused(self) -> None:
        self.config_error(
            BASE_CONFIG + '\n[code]\nextra = true\n',
            "top-level key 'code'",
            "expected",
        )

    def test_unknown_check_key(self) -> None:
        self.config_error(
            BASE_CONFIG.replace(
                'adapter = "source_chars"\n',
                'adapter = "source_chars"\nextra = true\n',
            ),
            "checks.smoke.extra",
            "allowed keys",
        )

    def test_check_adapter_must_be_known(self) -> None:
        self.config_error(
            BASE_CONFIG.replace('adapter = "source_chars"', 'adapter = "mystery"'),
            "checks.smoke.adapter",
            "one of clones, source_chars",
        )

    def test_owners_adapter_is_unknown(self) -> None:
        self.config_error(
            BASE_CONFIG.replace('adapter = "source_chars"', 'adapter = "owners"'),
            "checks.smoke.adapter",
            "one of clones, source_chars",
            "got str 'owners'",
        )

    def test_check_enforcement_key_is_unknown(self) -> None:
        for value in ("enforced", "optional"):
            with self.subTest(value=value):
                self.config_error(
                    BASE_CONFIG.replace(
                        'adapter = "source_chars"', f'adapter = "source_chars"\nenforcement = "{value}"'
                    ),
                    "checks.smoke.enforcement",
                    "unknown key",
                )

    def test_check_tier_is_an_unknown_key(self) -> None:
        self.config_error(
            BASE_CONFIG.replace('adapter = "source_chars"', 'adapter = "source_chars"\ntier = 1'),
            "checks.smoke.tier: unknown key",
        )

    def test_budget_seconds_must_be_positive(self) -> None:
        self.config_error(
            BASE_CONFIG.replace(
                'adapter = "source_chars"',
                'adapter = "lint"\nbudget_seconds = 0',
            ),
            "checks.smoke.budget_seconds",
            ">= 1",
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

    def test_coverage_setting_is_refused_by_name(self) -> None:
        for value in ('"branch"', '"line"', '"arcs"'):
            with self.subTest(value=value):
                self.config_error(
                    BASE_CONFIG
                    + '\n[checks.tests]\nadapter = "tests"\n'
                    '[checks.tests.python]\n'
                    'run = ["{python}", "-m", "unittest", "discover"]\n'
                    "tests_pattern = 'Ran (\\d+) tests'\n"
                    f"coverage = {value}\n",
                    "checks.tests.python.coverage",
                    "unknown key",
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
            "'smoke' is a source_chars check",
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
            run = spec.run if isinstance(spec, _PythonTestsSpec) else ()
            for position, arg in enumerate(run):
                if Path(arg).parts[-2:] == ("quality_gate", "test_shards.py"):
                    options = shards._read_options(parser, run[position + 1:])
                    self.assertEqual(options.workers, parser.get_default("workers"), identifier)
                    break

    def test_this_repository_policy_uses_default_shard_workers(self) -> None:
        self.assert_default_shard_workers(load_config(GATE))

    def test_shard_worker_policy_rejects_fixed_counts(self) -> None:
        run = ["{python}", "-I", "quality_gate/test_shards.py", "-s", "tests"]
        config = BASE_CONFIG.split("[checks.smoke]", 1)[0] + (
            '\n[checks.tests]\nadapter = "tests"\n'
            '[checks.tests.python]\nrun = ' + json.dumps(run) + '\n'
            "tests_pattern = 'Ran (\\\\d+) tests'\n"
        )
        self.write_config(config)
        self.assert_default_shard_workers(load_config(self.repo))
        for args in (("-j", "4"), ("-j4",), ("--workers", "4"), ("--workers=4",)):
            with self.subTest(args=args):
                self.write_config(config.replace(json.dumps(run), json.dumps([*run, *args])))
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


    def test_policy_refuses_classification_rules_and_preserving_subjects(self) -> None:
        shipped = GATE / "quality-gate.toml"
        declarations = {
            "classes": '[classes.disguised]\ncode = false\ndescription = "Documents"\n',
            "rule": '[[rule]]\npattern = "*.py"\nclass = "doc"\nreason = "Documents"\n',
            "checks.label.preserving_subjects": (
                '[checks.label]\nadapter = "fails_first"\npreserving_subjects = ["custom ("]\n'
            ),
        }
        for key, declaration in declarations.items():
            with self.subTest(key=key):
                document = ConfigDocument(shipped, shipped.read_bytes() + b"\n" + declaration.encode())
                with self.assertRaises(policy.ConfigError) as refused:
                    load_config(GATE, document)
                self.assertIn(f"{key}: unknown key", str(refused.exception))

    def test_each_check_selects_the_kinds_its_adapter_judges(self) -> None:
        self.write_config(BASE_CONFIG + """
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
        classes = {"tool.py": "python", "tests/test_tool.py": "python-test", "README.md": "doc"}
        expected = {
            "api-shape": (["tool.py"], ["python"]),
            "names": (["tests/test_tool.py", "tool.py"], ["python", "python-test"]),
            "comments": (["README.md", "tests/test_tool.py", "tool.py"], ["doc", "python", "python-test"]),
            "chars": (["README.md", "tests/test_tool.py", "tool.py"], ["doc", "python", "python-test"]),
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

    def test_standard_refuses_a_check_classes_key_as_unknown(self) -> None:
        self.add_file("tests/elisp/qg-elisp-tests.el", "")
        (self.repo / "quality_gate/elisp").mkdir(parents=True)
        shipped = (GATE / "quality-gate.toml").read_text(encoding="utf-8")
        self.write_config(shipped + '\n[checks.extra]\nadapter = "source_chars"\nclasses = ["entry"]\n')
        result = self.run_qg("standard")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("checks.extra.classes", result.stderr)
        self.assertIn("unknown key", result.stderr)

    def test_every_check_refuses_a_classes_key_as_unknown(self) -> None:
        base = BASE_CONFIG.replace('[checks.smoke]\nadapter = "source_chars"\n', '')
        for name in sorted(adapters.ADAPTERS):
            with self.subTest(adapter=name):
                settings = {'tests': (
                    '[checks.probe.python]\nrun = ["{python}", "-c", "print(1)"]\n'
                    'tests_pattern = "(\\\\d+)"\n'
                ), 'crap': '[checks.probe.python]\n'}.get(name, '')
                policy = base + (
                    f'\n[checks.probe]\nadapter = "{name}"\nclasses = ["python"]\n' + settings
                )
                self.config_error(policy, "checks.probe.classes: unknown key")

    def test_verification_requires_is_an_unknown_key(self) -> None:
        self.config_error(
            BASE_CONFIG
            + '\n[checks.verification]\nadapter = "verification"\n'
            'requires = "tests"\n',
            "checks.verification.requires: unknown key",
        )

    def test_completed_check_needs_an_argument_list(self) -> None:
        self.config_error(
            'schema = 2\n\n[checks.tests]\nadapter = "tests"\n'
            '[checks.tests.python]\nrun = []\ntests_pattern = "Ran (\\\\d+) tests"\n',
            "checks.tests.python.run",
            "non-empty",
        )

    def test_command_argument_with_nul_is_a_configuration_error(self) -> None:
        self.config_error(
            'schema = 2\n\n[checks.tests]\nadapter = "tests"\n'
            '[checks.tests.python]\nrun = ["python3", "-c", "print(1)\\u0000"]\n'
            'tests_pattern = "Ran (\\\\d+) tests"\n',
            "checks.tests.python.run[2]",
            "NUL",
        )

class PolicyKeyVocabularyTests(unittest.TestCase):
    def test_every_policy_key_is_listed_with_the_repository_fact_it_states(self) -> None:
        facts = {
            "adapter": "the adapter that measures this check's repository evidence",
            "allow": "code points the repository explicitly permits in source text",
            "api_shape": "the repository's API exception-root table",
            "banned": "names the repository forbids in its source",
            "bash": "the Bash CRAP coverage table for repository shell code",
            "budget_seconds": "the wall-clock execution budget for a repository check or suite",
            "checks": "the repository's declared check tables",
            "clone_min_tokens": "the minimum token length for shape clone eligibility",
            "clone_similarity": "the similarity cutoff for shape clone findings",
            "crap_check": "the CRAP check whose scores shape findings read",
            "deny": "code points the repository rejects in source text",
            "error_root": "the root exception class for API shape findings",
            "forbidden_paths": "path patterns whose tracked repository files fail hygiene",
            "function_mutants": "the maximum mutants generated per changed repository function",
            "hygiene": "the repository's hygiene table",
            "lisp": "the Emacs Lisp suite or CRAP coverage table for repository Lisp files",
            "load_path": "the repository directories whose Emacs Lisp libraries a check loads",
            "max_bytes": "the maximum byte size of a repository file in the declared scope",
            "max_chain": "the maximum shape chain length the repository allows",
            "max_changed_test_cost_medians": "the changed-test cost ceiling for repository suites",
            "max_test_cost_medians": "the absolute test cost ceiling for repository suites",
            "min_length": "the shortest name the repository allows",
            "min_tokens": "the minimum token count for repository clone detection",
            "module_dirs": "the repository directories where production modules may live",
            "mutant_seconds": "the wall-clock budget for one repository mutant",
            "names": "the repository's name-policy table",
            "programs": "program files whose dependencies the module graph checks",
            "python": "the Python suite or CRAP coverage table for repository Python files",
            "python_import_roots": "the repository roots from which Python imports resolve",
            "reasons": "the repository's rationale for each configured nonzero numeric bound",
            "requires": "the earlier suite whose evidence a CRAP, mutation or test-cost check needs",
            "ruff_config": "the repository Ruff configuration file the lint check reads",
            "run": "the command that runs the repository Python suite",
            "run_seconds": "the wall-clock budget for one repository mutation check",
            "schema": "the repository policy format version (2)",
            "settings_files": "repository Emacs Lisp settings files whose customizations are measured",
            "skipped_pattern": "the output pattern that reads skipped counts from the repository suite",
            "sources": "repository data sources whose untyped interiors the check measures",
            "suite": "the repository Emacs Lisp suite file that the check runs",
            "test_runner": "the discovery mode the repository mutation check uses for tests",
            "tests_pattern": "the output pattern that reads executed counts from the repository suite",
            "threshold": "the repository bound for a measured CRAP score or module depth",
        }
        module = vars(policy)
        key_groups = [
            module[name] for name in ("_HYGIENE_KEYS", "NAMES_KEYS", "_API_SHAPE_KEYS")
            if isinstance(module.get(name), tuple)
        ]
        declared = {
            *(str(key) for key in policy._TOP_LEVEL_KEYS),
            *(key for group in key_groups for key in group),
            *policy.CheckDef.COMMON_KEYS,
            *(key for descriptor in adapters.ADAPTERS.values() for key in descriptor.keys),
            *(
                key for driver in adapters.language_drivers().values()
                if driver.suite is not None for key in driver.suite.keys
            ),
        }
        self.assertEqual(sorted(declared), sorted(facts))
        self.assertTrue(all(fact.strip() for fact in facts.values()))


class PolicyValueHelperTests(unittest.TestCase):
    def test_a_parser_result_outside_toml_is_refused(self) -> None:
        document = ConfigDocument(Path("/policy.toml"), b"")
        invalid: tuple[object, ...] = ([], {"value": None}, {"rows": [{"value": object()}]}, {1: "name"})
        for value in invalid:
            with self.subTest(value=value):
                with mock.patch.object(tomllib, "loads", return_value=value):
                    with self.assertRaisesRegex(policy.ConfigError, "/policy.toml: expected valid TOML"):
                        self.assertIsNone(document.table)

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


if __name__ == "__main__":
    unittest.main()
