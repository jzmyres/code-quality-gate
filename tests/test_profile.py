"""The standard profile at policy load and in gate results."""
from __future__ import annotations

import json
import re
import unittest
from dataclasses import replace
from unittest import mock

from support import (
    BASE_CONFIG,
    SECRETS_CHECK,
    FixtureCase,
    output,
)

from quality_gate import adapter_core, adapters, checks, gate_result, languages, names, profile
from quality_gate.adapters import load_config
from quality_gate.files import Inventory, SourceLanguage
from quality_gate.policy import ConfigError, GateError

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


API_SHAPE_CHECK = """
[api_shape]
error_root = "errors.PackageError"

[checks.api-shape]
adapter = "api_shape"
classes = ["python"]
"""


TYPES_CHECK = """
[checks.types]
adapter = "types"
classes = ["python"]
"""


UNTYPED_INTERIOR_CHECK = """
[checks.untyped-interior]
adapter = "untyped_interior"
classes = ["python"]
boundary = []
sources = []
"""


PROFILE_POLICY = BASE_CONFIG + r'''
[names]
banned = ["x", "tmp", "temp", "data", "obj", "res", "val", "ret", "foo", "bar", "baz", "l", "s"]
min_length = 2

[classes.shell]
code = true
description = "Shell source"

[classes.empty]
code = true
description = "A class without files"

[classes.suite]
code = true
test = true
description = "Test suites"

[[rule]]
pattern = "*.sh"
class = "shell"
reason = "Shell source"

[modules.fixture]
files = ["*.py", "*.sh"]
entry_points = []
allowed_dependencies = []

[checks.module-graph]
adapter = "module_graph"
classes = ["python", "shell"]

[checks.lint]
adapter = "lint"

[checks.names]
adapter = "names"
classes = ["python"]

[checks.clones]
adapter = "clones"

[checks.chars]
adapter = "source_chars"

[checks.comments]
adapter = "comments"

[checks.swallowed]
adapter = "swallowed_errors"

[checks.shims]
adapter = "compat_shims"

[checks.generality]
adapter = "speculative_generality"
classes = ["python"]

[checks.env]
adapter = "env_surface"

[checks.variants]
adapter = "variant_dispatch"

[checks.surface-owner]
adapter = "surface_owner"
classes = ["python", "shell"]

[checks.tests]
adapter = "tests"
[checks.tests.python]
run = ["python3", "-c", "print(1)"]
tests_pattern = '(\d+)'

[checks.fails-first]
adapter = "fails_first"

[checks.crap]
adapter = "crap"
python = {}
requires = "tests"
threshold = 6
reasons.threshold = "exercise CRAP at the standard threshold"

[checks.shell-crap]
adapter = "crap"
bash = {}
requires = "tests"

[checks.shape]
adapter = "shape"
base = "HEAD"
crap_check = "crap"

[checks.verification]
adapter = "verification"
requires = "tests"

[checks.test-only]
adapter = "test_only"

[checks.path-scope]
adapter = "path_scope"

[checks.unused]
adapter = "command"
classes = ["empty"]
layer = "detail"
run = ["missing-command", "{files}"]
''' + SECRETS_CHECK + TYPES_CHECK + API_SHAPE_CHECK + UNTYPED_INTERIOR_CHECK


LEGACY_BLOB = """import sys

try:
    eval(sys.argv[1])
except:
    pass
"""


def legacy_policy() -> str:
    """Add class legacy, a code class that lists only tests and chars, for the file legacy/blob.py."""
    return PROFILE_POLICY.replace(
        'pattern = "*.py"', 'pattern = "[!l]*.py"',
    ).replace(
        'files = ["*.py", "*.sh"]', 'files = ["[!l]*.py", "*.sh"]',
    ) + '''
[classes.legacy]
code = true
description = "Legacy source"

[[rule]]
pattern = "legacy/*.py"
class = "legacy"
reason = "Legacy source"
'''


def mixed_policy() -> str:
    """Add a test file in class suite and a Python file in non-code class data."""
    return PROFILE_POLICY.replace(
        'pattern = "*.py"', 'pattern = "[!dt]*.py"',
    ).replace(
        'files = ["*.py", "*.sh"]', 'files = ["[!d]*.py", "*.sh"]',
    ).replace(
        'classes = ["python", "shell"]', 'classes = ["python", "shell", "suite", "data"]',
    ).replace(
        'classes = ["python"]', 'classes = ["python", "suite", "data"]',
    ) + '''
[classes.data]
code = false
description = "Data files"

[[rule]]
pattern = "data/*.py"
class = "data"
reason = "Data files"

[[rule]]
pattern = "test_*.py"
class = "suite"
reason = "Test files"
'''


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

    def test_a_narrowed_check_must_still_select_every_judged_file(self) -> None:
        self.add_file("pkg/mod.py", "VALUE = 1\n")
        self.write_config(PROFILE_POLICY.replace(
            'adapter = "lint"\n',
            'adapter = "lint"\nclasses = ["shell"]\n',
        ))
        with self.assertRaisesRegex(
            ConfigError, r"lint check selecting python .* in class 'python' is not selected",
        ):
            load_config(self.repo)

    def test_missing_python_lint_in_two_language_tree(self) -> None:
        self.write_config(PROFILE_POLICY.replace(
            '[checks.lint]\nadapter = "lint"\n', "",
        ))
        with self.assertRaisesRegex(ConfigError, r"lint.*python.*1 file"):
            load_config(self.repo)

    def test_types_must_select_python(self) -> None:
        self.write_config(PROFILE_POLICY.replace(', "types"', "").replace(TYPES_CHECK, ""))
        with self.assertRaisesRegex(ConfigError, r"types check.*python.*1 file"):
            load_config(self.repo)

    def test_api_shape_must_select_python(self) -> None:
        self.write_config(PROFILE_POLICY.replace(', "api-shape"', "").replace(API_SHAPE_CHECK, ""))
        with self.assertRaisesRegex(ConfigError, r"api_shape check.*python.*1 file"):
            load_config(self.repo)

    def test_untyped_interior_must_select_python(self) -> None:
        self.write_config(PROFILE_POLICY.replace(', "untyped-interior"', "")
                          .replace(UNTYPED_INTERIOR_CHECK, ""))
        with self.assertRaisesRegex(ConfigError, r"untyped_interior check.*python.*1 file"):
            load_config(self.repo)

    def test_test_only_must_select_python(self) -> None:
        self.write_config(PROFILE_POLICY.replace(
            'adapter = "test_only"',
            'adapter = "test_only"\nclasses = ["shell"]',
        ))
        with self.assertRaisesRegex(
            ConfigError, r"test_only check.*python.*1 file.*a\.py in class 'python' is not selected",
        ):
            load_config(self.repo)

    def test_looser_crap_threshold_is_rejected(self) -> None:
        self.write_config(PROFILE_POLICY.replace("threshold = 6", "threshold = 8"))
        with self.assertRaisesRegex(ConfigError, r"checks.crap.*8.*standard.*6"):
            load_config(self.repo)

    def test_module_depth_bound_can_be_lowered_but_not_raised(self) -> None:
        bound = adapters.ADAPTERS["module_depth"].profile_rule.threshold
        assert bound is not None
        lowered = bound - 1
        base = PROFILE_POLICY + "\n[checks.module-depth]\nadapter = \"module_depth\"\n"
        self.write_config(base + f"threshold = {lowered}\nreasons.threshold = \"exercise a lower bound\"\n")
        self.assertEqual(load_config(self.repo).checks["module-depth"].threshold, lowered)
        raised = bound + 1
        self.write_config(base + f"threshold = {raised}\nreasons.threshold = \"exercise a raised bound\"\n")
        with self.assertRaisesRegex(
            ConfigError, rf"checks\.module-depth\.threshold: {raised}, standard is {bound}",
        ):
            load_config(self.repo)

    def test_required_check_with_empty_class_names_detected_shell_files(self) -> None:
        from support import report_text

        self.write_config(PROFILE_POLICY + '''
[checks.empty-variants]
adapter = "variant_dispatch"
classes = ["empty"]
''')
        result, document = self.run_json("--only", "empty-variants")
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(document, "empty-variants")
        self.assertEqual(check["outcome"], "fail")
        self.assertRegex(report_text(check, "reason"), r"empty.*bash.*1 file")

    def test_empty_optional_check_is_not_applicable(self) -> None:
        from support import report_rows

        result, document = self.run_json("--only", "unused")
        self.assertEqual(result.returncode, 0, output(result))
        check = self.check_by_id(document, "unused")
        self.assertEqual(check["outcome"], "not_applicable")
        self.assertEqual(check["measurement"], {"files": 0})
        self.assertIn("passed with 1 not applicable", result.stderr)
        source = self.base / "result.json"
        source.write_text(json.dumps(document), encoding="utf-8")
        exported = gate_result.project_repository_map(
            source.read_text(encoding="utf-8"), checks.DECISION_MESSAGES, adapters=adapters.ADAPTERS,
        )
        row = next(item for item in report_rows(exported, "checks") if item["id"] == "unused")
        self.assertEqual(row["outcome"], "not_applicable")

    def test_empty_command_file_selection_does_not_launch_the_command(self) -> None:
        text = PROFILE_POLICY
        self.write_config(text + '''
[checks.empty-command]
adapter = "command"
classes = ["empty"]
run = ["missing-command", "{files}"]
''')
        result, document = self.run_json("--only", "empty-command")
        self.assertEqual(result.returncode, 0, output(result))
        check = self.check_by_id(document, "empty-command")
        self.assertEqual(check["outcome"], "not_applicable")
        self.assertEqual(check["measurement"], {"files": 0})

    def test_empty_class_selection_distinguishes_populated_and_empty_classes(self) -> None:
        config = load_config(self.repo)
        files, classes, _ = Inventory(self.repo, config).classify()
        for name, empty in (("lint", None), ("unused", (["empty"], None))):
            with self.subTest(check=name):
                context = adapter_core.AdapterContext(
                    self.repo, config, config.checks[name], files, classes, name, {}, self.base,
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

    def test_missing_tests_are_reported_before_other_required_checks(self) -> None:
        for missing, first in (
            ({"tests", "env", "fails-first"}, "tests"),
            ({"tests", "comments", "env"}, "comments"),
        ):
            with self.subTest(first=first):
                with self.assertRaisesRegex(ConfigError, rf"requires a {first} check selecting python"):
                    config = load_config(self.repo)
                    incomplete = replace(config, checks={
                        name: check for name, check in config.checks.items() if name not in missing
                    })
                    profile.validate(self.repo, incomplete, adapters.language_drivers())

    def test_fails_first_must_select_python(self) -> None:
        self.write_config(PROFILE_POLICY.replace(
            'adapter = "fails_first"',
            'adapter = "fails_first"\nclasses = ["shell"]',
        ))
        with self.assertRaisesRegex(ConfigError, r"fails_first check.*python.*1 file"):
            load_config(self.repo)

    def test_language_independent_check_is_required_even_without_a_known_language(self) -> None:
        (self.repo / "a.py").unlink()
        (self.repo / "entry.sh").unlink()
        (self.repo / "README.md").unlink()
        self.write_config(PROFILE_POLICY.replace('"chars", ', "").replace(
            '[checks.chars]\nadapter = "source_chars"\n', "",
        ))
        with self.assertRaisesRegex(ConfigError, r"source_chars check.*repository.*files detected"):
            load_config(self.repo)

    def test_secrets_is_required_even_without_a_known_language(self) -> None:
        (self.repo / "a.py").unlink()
        (self.repo / "entry.sh").unlink()
        self.write_config(PROFILE_POLICY.replace(SECRETS_CHECK, ""))
        with self.assertRaisesRegex(ConfigError, r"secrets check.*repository.*files detected"):
            load_config(self.repo)

    def test_lint_without_a_shell_reader_is_refused_when_shell_is_the_only_code(self) -> None:
        drivers = _drivers_without_shell_lint()
        self.enterContext(mock.patch.object(adapters, "LANGUAGE_DRIVERS", drivers))
        (self.repo / "a.py").unlink()
        policy = PROFILE_POLICY.replace(
            '[[rule]]\npattern = "*.py"\nclass = "python"\nreason = "Python source"\n', "",
        )
        self.write_config(policy.replace('files = ["*.py", "*.sh"]', 'files = ["*.sh"]'))
        with self.assertRaisesRegex(
            ConfigError,
            r"lint check that measures bash code .*entry\.sh in class 'shell' is not measured",
        ):
            load_config(self.repo)

    def test_a_reader_supplied_once_is_accepted_by_validation_and_used_by_the_check(self) -> None:
        from support import report_rows

        drivers = dict(adapters.language_drivers())
        reader = mock.Mock(return_value=([names.Binding("entry.sh", 2, "data")], []))
        drivers[SourceLanguage.BASH] = replace(drivers[SourceLanguage.BASH], names=reader)
        self.enterContext(mock.patch.object(adapters, "LANGUAGE_DRIVERS", drivers))
        self.write_config(PROFILE_POLICY.replace(
            'adapter = "names"\nclasses = ["python"]\n', 'adapter = "names"\n',
        ))
        _result, document = self.run_json("--only", "names")
        findings = report_rows(self.check_by_id(document, "names"), "measurement", "findings")
        self.assertEqual([(row["path"], row["name"]) for row in findings], [("entry.sh", "data")])

    def test_a_missing_reader_is_named_by_validation_and_by_the_check(self) -> None:
        config = load_config(self.repo)
        check = replace(config.checks["surface-owner"], classes=None)
        drivers = dict(adapters.language_drivers())
        drivers[SourceLanguage.BASH] = replace(drivers[SourceLanguage.BASH], surfaces=None)
        context = adapter_core.AdapterContext(
            self.repo, config, check, ["entry.sh"], {"entry.sh": "shell"}, "check: surface-owner", {},
            self.base, language_drivers=drivers, inventory_files=["entry.sh"],
        )
        run = adapters.ADAPTERS["surface_owner"].run
        assert run is not None
        self.assertEqual(run(context).reason, "bash: surfaces not measured")
        with mock.patch.object(adapters, "LANGUAGE_DRIVERS", drivers), self.assertRaisesRegex(
            ConfigError, r"surface_owner check that measures bash code .*entry\.sh .*\(no surfaces reader\)",
        ):
            load_config(self.repo)

    def test_a_change_cost_reader_does_not_stand_in_for_the_environment_check(self) -> None:
        drivers = dict(adapters.language_drivers())
        drivers[SourceLanguage.BASH] = replace(drivers[SourceLanguage.BASH], env_surface=None)
        self.enterContext(mock.patch.object(adapters, "LANGUAGE_DRIVERS", drivers))
        with self.assertRaisesRegex(
            ConfigError, r"env_surface check that measures bash code .*entry\.sh .*\(no env_surface reader\)",
        ):
            load_config(self.repo)

    def test_the_declared_native_suite_alone_supports_the_tests_check(self) -> None:
        config = load_config(self.repo)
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
        self.enterContext(mock.patch.object(adapters, "LANGUAGE_DRIVERS", drivers))
        with self.assertRaisesRegex(
            ConfigError, r"tests check that measures python code .*a\.py .*\(no suite reader\)",
        ):
            load_config(self.repo)

    def test_a_configuration_reader_leaves_its_files_outside_the_standard_profile(self) -> None:
        self.add_file("settings.yaml", "key: 1\n")
        self.write_config(PROFILE_POLICY.replace(
            'adapter = "comments"\n', 'adapter = "comments"\nclasses = ["python", "shell"]\n',
        ) + '''
[classes.settings]
code = false
description = "Configuration"

[[rule]]
pattern = "*.yaml"
class = "settings"
reason = "Configuration"
''')
        config = load_config(self.repo)
        drivers = adapters.language_drivers()
        self.assertTrue(adapters.ADAPTERS["comments"].profile_rule.supports(SourceLanguage.YAML, drivers))
        try:
            profile.validate(self.repo, config, drivers)
        except ConfigError as error:
            self.fail(f"the standard profile judged a configuration file: {error}")

    def test_a_tighter_crap_threshold_loads(self) -> None:
        self.write_config(PROFILE_POLICY.replace("threshold = 6", "threshold = 5"))
        self.assertEqual(load_config(self.repo).checks["crap"].threshold, 5)

    def test_measurement_cutoffs_cannot_be_raised(self) -> None:
        for table, setting, value, standard in (
            ("clones", "min_tokens", 51, 50),
            ("shape", "max_chain", 7, 6),
            ("shape", "clone_min_tokens", 31, 30),
            ("shape", "clone_similarity", 0.96, 0.95),
        ):
            with self.subTest(setting=setting):
                self.write_config(PROFILE_POLICY.replace(
                    f"[checks.{table}]\n",
                    f"[checks.{table}]\n{setting} = {value}\n"
                    f'reasons.{setting} = "exercise a looser cutoff"\n',
                ))
                error = rf"checks\.{table}\.{setting}.*{value}.*standard.*{standard}"
                with self.assertRaisesRegex(ConfigError, error):
                    load_config(self.repo)

    def test_required_check_validation_skips_unknown_adapter_and_rejects_loosened_threshold(self) -> None:
        config = load_config(self.repo)
        orphan = replace(
            config.checks["crap"], id="orphan", adapter="missing", descriptor=None, threshold=None,
        )
        profile._validate_required_checks(
            replace(config, checks={**config.checks, "orphan": orphan}), None,
        )
        loosened = replace(config.checks["crap"], threshold=7)
        with self.assertRaisesRegex(ConfigError, r"checks\.crap\.threshold: 7, standard is 6"):
            profile._validate_required_checks(
                replace(config, checks={**config.checks, "crap": loosened}), None,
            )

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

    def test_names_floor_refuses_missing_names_and_short_bindings(self) -> None:
        load_config(self.repo)
        self.write_config(PROFILE_POLICY.replace('"tmp", ', ""))
        with self.assertRaisesRegex(ConfigError, r"names\.banned.*tmp.*standard"):
            load_config(self.repo)
        self.write_config(PROFILE_POLICY.replace("min_length = 2", "min_length = 1"))
        with self.assertRaisesRegex(ConfigError, r"names\.min_length: 1, standard is 2"):
            load_config(self.repo)
        self.write_config(
            PROFILE_POLICY.replace('"s"]', '"s", "extra"]').replace(
                "min_length = 2", "min_length = 3",
            )
        )
        config = load_config(self.repo)
        assert config.names is not None
        self.assertIn("extra", config.names.banned)
        self.assertEqual(config.names.min_length, 3)

    def add_mixed_files(self) -> None:
        self.add_file("test_a.py", "print('a')\n")
        self.add_file("data/seed.py", "SEED = 1\n")

    def test_a_class_narrowed_away_from_a_required_check_fails_for_its_file(self) -> None:
        self.add_file("legacy/blob.py", LEGACY_BLOB)
        self.write_config(legacy_policy().replace(
            'adapter = "api_shape"\nclasses = ["python"]',
            'adapter = "api_shape"\nclasses = ["python", "shell"]',
        ))
        with self.assertRaisesRegex(
            ConfigError, r"api_shape check selecting python .*legacy/blob\.py in class 'legacy'",
        ):
            load_config(self.repo)

    def test_a_check_narrowed_away_from_a_test_class_fails(self) -> None:
        self.add_mixed_files()
        self.write_config(mixed_policy().replace(
            'adapter = "comments"', 'adapter = "comments"\nclasses = ["python", "shell", "data"]',
        ))
        with self.assertRaisesRegex(
            ConfigError, r"comments check selecting python .*test_a\.py in class 'suite'",
        ):
            load_config(self.repo)

    def test_a_check_narrowed_away_from_a_non_code_class_fails(self) -> None:
        self.add_mixed_files()
        self.write_config(mixed_policy().replace(
            'adapter = "comments"', 'adapter = "comments"\nclasses = ["python", "shell", "suite"]',
        ))
        with self.assertRaisesRegex(
            ConfigError, r"comments check selecting python .*data/seed\.py in class 'data'",
        ):
            load_config(self.repo)

    def test_a_python_file_in_a_code_false_class_needs_the_checks_that_judge_it(self) -> None:
        self.add_mixed_files()
        self.write_config(mixed_policy().replace(
            'adapter = "api_shape"\nclasses = ["python", "suite", "data"]',
            'adapter = "api_shape"\nclasses = ["python", "shell", "suite"]',
        ))
        with self.assertRaisesRegex(
            ConfigError, r"api_shape check selecting python .*data/seed\.py in class 'data'",
        ):
            load_config(self.repo)

    def test_files_need_only_the_checks_that_judge_them(self) -> None:
        self.add_mixed_files()
        self.write_config(mixed_policy())
        load_config(self.repo)

    def test_a_code_file_no_required_check_measures_fails(self) -> None:
        for name, reason in (
            (
                "main.go",
                r"api_shape check that measures go code .*main\.go in class 'python' is not measured "
                r"\(no api_shape reader\)",
            ),
            (
                "conf.yaml",
                r"api_shape check that measures yaml code .*conf\.yaml in class 'python' is not measured "
                r"\(no api_shape reader\)",
            ),
            (
                "tool.zig",
                r"api_shape check that measures unknown language code .*tool\.zig "
                r"in class 'python' is not measured",
            ),
        ):
            with self.subTest(file=name):
                self.add_file(name, "package main\n")
                self.write_config(
                    PROFILE_POLICY
                    + f'\n[[rule]]\npattern = "{name}"\nclass = "python"\nreason = "fixture"\n'
                )
                with self.assertRaisesRegex(ConfigError, reason):
                    load_config(self.repo)
                (self.repo / name).unlink()

    def test_narrowing_every_check_does_not_let_an_unmeasurable_language_load(self) -> None:
        narrowed = re.sub(
            r'(adapter = "(?!clones|secrets|source_chars|path_scope|command)\w+"\n)(?!classes)',
            r'\1classes = ["python", "shell"]\n', PROFILE_POLICY,
        )
        self.write_config(narrowed)
        load_config(self.repo)
        for name, language in (("main.go", "go"), ("tool.zig", "unknown language")):
            with self.subTest(file=name):
                self.add_file(name, "package main\n")
                self.write_config(narrowed + f'''
[classes.foreign]
code = true
description = "Source no required rule reads"

[[rule]]
pattern = "{name}"
class = "foreign"
reason = "fixture"
''')
                with self.assertRaisesRegex(
                    ConfigError,
                    rf"api_shape check that measures {language} code .*{name} in class 'foreign'",
                ):
                    load_config(self.repo)
                (self.repo / name).unlink()


if __name__ == "__main__":
    unittest.main()
