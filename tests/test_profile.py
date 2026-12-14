"""The standard profile at policy load and in gate results."""
from __future__ import annotations

import json
import shutil
import sys
import unittest
from dataclasses import replace
from unittest import mock

from support import (
    BASE_CONFIG,
    GATE,
    SECRETS_CHECK,
    TOOLS_LOCK,
    FixtureCase,
    output,
)
from support_environment_skips import undeclared_skips

from quality_gate import adapter_core, adapters, checks, gate_result, languages, profile
from quality_gate.adapters import load_config
from quality_gate.files import validate_inventory
from quality_gate.policy import ConfigError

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


class AlarmFixTests(unittest.TestCase):
    """Verify that detector fix records name existing regression tests."""

    def assert_fix_tests_resolve(self, review: profile._AlarmReview) -> None:
        """Require each fix ID to load one test case from the gate's tests directory."""
        with mock.patch.object(sys, "path", [str(GATE / "tests"), *sys.path]):
            for fix in review.fixes:
                message = f"{review.adapter} fix {fix.commit}: cannot resolve {fix.test_id}"
                try:
                    suite = unittest.TestLoader().loadTestsFromName(fix.test_id)
                except (TypeError, ValueError) as error:
                    raise AssertionError(message) from error
                test_ids = [test.id() for test in suite if isinstance(test, unittest.TestCase)]
                self.assertEqual(test_ids, [fix.test_id], message)

    def test_seeded_alarm_fix_tests_resolve(self) -> None:
        for review in profile.ALARMS:
            self.assert_fix_tests_resolve(review)

    def test_missing_alarm_fix_test_reports_adapter_commit_and_id(self) -> None:
        review = profile._AlarmReview(
            adapter="variant_dispatch", repository="editor", date="2026-12-01", findings=1, false_alarms=1,
            fixes=(profile._AlarmFix(
                commit="2afb8a8", test_id="test_profile.AlarmFixTests.test_missing_fixture",
            ),),
        )
        with self.assertRaisesRegex(
            AssertionError, r"variant_dispatch.*2afb8a8.*test_profile\.AlarmFixTests\.test_missing_fixture",
        ):
            self.assert_fix_tests_resolve(review)


API_SHAPE_CHECK = """
[api_shape]
error_root = "errors.PackageError"

[checks.api-shape]
adapter = "api_shape"
enforcement = "enforced"
"""


TYPES_CHECK = """
[checks.types]
adapter = "types"
enforcement = "enforced"
"""


UNTYPED_INTERIOR_CHECK = """
[checks.untyped-interior]
adapter = "untyped_interior"
enforcement = "enforced"
boundary = []
sources = []
"""


PROFILE_POLICY = BASE_CONFIG.replace(
    'checks = ["smoke"]',
    'checks = ["smoke", "lint", "comments", "swallowed", "shims", "generality", '
    '"env", "variants", "tests", "crap", "shape", "verification", "clones", "chars", '
    '"fails-first", "names", "types", "api-shape", "untyped-interior", "surface-owner", '
    '"module-graph"]',
) + r'''
[names]
banned = ["data"]
min_length = 2

[classes.shell]
code = true
description = "Shell source"
checks = [
    "smoke", "comments", "swallowed", "shims", "generality", "env", "variants", "shape",
    "tests", "shell-crap", "module-graph",
]

[classes.empty]
code = true
description = "A class without files"
checks = ["unused"]

[classes.suite]
code = true
test = true
description = "Test suites"
checks = ["fails-first"]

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
enforcement = "enforced"

[checks.lint]
adapter = "lint"
enforcement = "enforced"

[checks.names]
adapter = "names"
enforcement = "enforced"

[checks.clones]
adapter = "clones"
enforcement = "enforced"

[checks.chars]
adapter = "source_chars"
enforcement = "enforced"

[checks.comments]
adapter = "comments"
enforcement = "enforced"

[checks.swallowed]
adapter = "swallowed_errors"
enforcement = "enforced"

[checks.shims]
adapter = "compat_shims"
enforcement = "enforced"

[checks.generality]
adapter = "speculative_generality"
enforcement = "enforced"

[checks.env]
adapter = "env_surface"
enforcement = "enforced"

[checks.variants]
adapter = "variant_dispatch"
enforcement = "enforced"

[checks.surface-owner]
adapter = "surface_owner"
enforcement = "enforced"

[checks.tests]
adapter = "tests"
enforcement = "enforced"
[checks.tests.python]
run = ["python3", "-c", "print(1)"]
tests_pattern = '(\d+)'

[checks.fails-first]
adapter = "fails_first"
enforcement = "enforced"

[checks.crap]
adapter = "crap"
python = {}
enforcement = "enforced"
requires = "tests"
threshold = 6
reasons.threshold = "exercise CRAP at the standard threshold"

[checks.shell-crap]
adapter = "crap"
bash = {}
enforcement = "enforced"
requires = "tests"

[checks.shape]
adapter = "shape"
enforcement = "enforced"
base = "HEAD"
crap_check = "crap"

[checks.verification]
adapter = "verification"
enforcement = "enforced"
requires = "tests"

[checks.unused]
adapter = "path_scope"
enforcement = "advisory"
''' + SECRETS_CHECK + TYPES_CHECK + API_SHAPE_CHECK + UNTYPED_INTERIOR_CHECK


JUDGING_TESTS = (
    '"fails-first", "lint", "comments", "swallowed", "shims", "generality", "env", "names", "types", '
    '"verification"'
)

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
checks = ["tests", "chars"]

[[rule]]
pattern = "legacy/*.py"
class = "legacy"
reason = "Legacy source"
'''


def mixed_policy(*, suite_checks: str, data_checks: str) -> str:
    """Add a test file in class suite and a non-code file in class data, each listing the given checks."""
    return PROFILE_POLICY.replace(
        'pattern = "*.py"', 'pattern = "[!dt]*.py"',
    ).replace(
        'files = ["*.py", "*.sh"]', 'files = ["[!d]*.py", "*.sh"]',
    ).replace(
        'patterns = ["*.py", "*.sh", "*.el"]', 'patterns = ["[!d]*.py", "*.sh", "*.el"]',
    ).replace(
        'classes = ["python", "shell"]', 'classes = ["python", "shell", "suite"]',
    ).replace(
        'checks = ["fails-first"]', f'checks = [{suite_checks}, "module-graph"]',
    ) + f'''
[classes.data]
code = false
description = "Data files"
checks = [{data_checks}]

[[rule]]
pattern = "data/*.py"
class = "data"
reason = "Data files"

[[rule]]
pattern = "test_*.py"
class = "suite"
reason = "Test files"
'''


ADVISORY_VARIANT_POLICY = PROFILE_POLICY.replace(
    'adapter = "variant_dispatch"\nenforcement = "enforced"',
    'adapter = "variant_dispatch"\nenforcement = "advisory"',
)


class ProfileTests(FixtureCase):
    enforce_profile = True

    def setUp(self) -> None:
        super().setUp()
        self.add_file("entry.sh", "#!/bin/bash\nexit 0\n")
        self.write_config(PROFILE_POLICY)

    def test_a_narrowed_check_must_still_select_every_judged_file(self) -> None:
        self.add_file("pkg/mod.py", "VALUE = 1\n")
        self.write_config(PROFILE_POLICY.replace(
            'adapter = "lint"\nenforcement = "enforced"\n',
            'adapter = "lint"\nenforcement = "enforced"\nclasses = ["shell"]\n',
        ))
        with self.assertRaisesRegex(
            ConfigError, r"enforced lint check selecting python .* in class 'python' is not selected",
        ):
            load_config(self.repo)

    def test_missing_python_lint_in_two_language_tree(self) -> None:
        self.write_config(PROFILE_POLICY.replace('"lint", ', ""))
        with self.assertRaisesRegex(ConfigError, r"lint.*python.*1 file"):
            load_config(self.repo)

    def test_types_must_select_python(self) -> None:
        self.write_config(PROFILE_POLICY.replace(', "types"', "").replace(TYPES_CHECK, ""))
        with self.assertRaisesRegex(ConfigError, r"enforced types.*python.*1 file"):
            load_config(self.repo)

    def test_api_shape_must_select_python(self) -> None:
        self.write_config(PROFILE_POLICY.replace(', "api-shape"', "").replace(API_SHAPE_CHECK, ""))
        with self.assertRaisesRegex(ConfigError, r"enforced api_shape.*python.*1 file"):
            load_config(self.repo)

    def test_untyped_interior_must_select_python(self) -> None:
        self.write_config(PROFILE_POLICY.replace(', "untyped-interior"', "")
                          .replace(UNTYPED_INTERIOR_CHECK, ""))
        with self.assertRaisesRegex(ConfigError, r"enforced untyped_interior.*python.*1 file"):
            load_config(self.repo)

    def test_advisory_crap_does_not_satisfy_profile(self) -> None:
        self.write_config(PROFILE_POLICY.replace(
            'enforcement = "enforced"\nrequires = "tests"\nthreshold',
            'enforcement = "advisory"\nrequires = "tests"\nthreshold',
        ))
        with self.assertRaisesRegex(ConfigError, r"enforced crap.*python.*1 file"):
            load_config(self.repo)

    def test_advisory_variant_dispatch_satisfies_profile_without_evidence(self) -> None:
        self.write_config(ADVISORY_VARIANT_POLICY)
        self.assertEqual(load_config(self.repo).checks["variants"].enforcement, "advisory")
        self.write_config(ADVISORY_VARIANT_POLICY.replace(', "variants"', "").replace(
            '[checks.variants]\nadapter = "variant_dispatch"\nenforcement = "advisory"\n', "",
        ))
        with self.assertRaisesRegex(ConfigError, r"requires a variant_dispatch check"):
            load_config(self.repo)

    def test_variant_dispatch_requires_enforcement_with_two_reviewed_repositories(self) -> None:
        self.write_config(ADVISORY_VARIANT_POLICY)
        editor = profile._AlarmReview(
            adapter="variant_dispatch", repository="editor", date="2026-12-01", findings=1, false_alarms=0,
        )
        gate = replace(editor, repository="gate")
        with mock.patch.object(profile, "ALARMS", (editor, gate)):
            with self.assertRaisesRegex(ConfigError, r"requires an enforced variant_dispatch check"):
                load_config(self.repo)
        with mock.patch.object(profile, "ALARMS", (editor, replace(gate, false_alarms=1))):
            self.assertEqual(load_config(self.repo).checks["variants"].enforcement, "advisory")

    def test_looser_crap_threshold_is_rejected(self) -> None:
        self.write_config(PROFILE_POLICY.replace("threshold = 6", "threshold = 8"))
        with self.assertRaisesRegex(ConfigError, r"checks.crap.*8.*standard.*6"):
            load_config(self.repo)

    def test_required_check_with_empty_class_names_detected_shell_files(self) -> None:
        from support import report_text

        self.write_config(PROFILE_POLICY.replace(
            'checks = ["unused"]', 'checks = ["unused", "empty-variants"]',
        ) + '''
[checks.empty-variants]
adapter = "variant_dispatch"
enforcement = "enforced"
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
        text = PROFILE_POLICY.replace('checks = ["unused"]', 'checks = ["unused", "empty-command"]')
        self.write_config(text + '''
[checks.empty-command]
adapter = "command"
enforcement = "enforced"
run = ["missing-command", "{files}"]
''')
        result, document = self.run_json("--only", "empty-command")
        self.assertEqual(result.returncode, 0, output(result))
        check = self.check_by_id(document, "empty-command")
        self.assertEqual(check["outcome"], "not_applicable")
        self.assertEqual(check["measurement"], {"files": 0})

    def test_empty_class_selection_distinguishes_populated_and_empty_classes(self) -> None:
        config = load_config(self.repo)
        files, classes, _ = validate_inventory(self.repo, config)
        for name, empty in (("lint", None), ("unused", (["empty"], None))):
            with self.subTest(check=name):
                context = adapter_core.AdapterContext(
                    self.repo, config, config.checks[name], files, classes, name, {}, self.base,
                    language_drivers=adapters.language_drivers(),
                    inventory_files=files,
                )
                self.assertEqual(adapters.empty_class_selection(context), empty)

    def test_empty_selection_reason_counts_only_supported_languages(self) -> None:
        config = load_config(self.repo)
        files, classes, _ = validate_inventory(self.repo, config)
        rule = adapters.ADAPTERS["lint"].profile_rule
        self.assertEqual(
            rule.empty_selection_reason(files, classes, adapters.language_drivers()),
            "python: 1 files detected",
        )

    def test_rule_supports_only_registered_drivers_for_its_languages(self) -> None:
        drivers = adapters.language_drivers()
        self.assertTrue(adapters.ADAPTERS["lint"].profile_rule.supports(languages.PYTHON, drivers))
        self.assertFalse(adapters.ADAPTERS["lint"].profile_rule.supports(languages.BASH, drivers))
        crap = adapters.ADAPTERS["crap"].profile_rule
        for language in (languages.BASH, languages.LISP, languages.PYTHON):
            with self.subTest(language=language):
                self.assertTrue(crap.supports(language, drivers))
        self.assertFalse(crap.supports(languages.TOML, drivers))
        fails_first = adapters.ADAPTERS["fails_first"].profile_rule
        self.assertTrue(fails_first.supports(languages.PYTHON, drivers))
        self.assertTrue(fails_first.supports(languages.LISP, drivers))
        self.assertFalse(fails_first.supports(languages.BASH, drivers))

    def test_missing_tests_are_reported_before_other_required_checks(self) -> None:
        uncovered = load_config(self.repo)
        config = replace(uncovered, classes={
            **uncovered.classes,
            "config": replace(uncovered.classes["config"], checks=("comments",)),
        })
        for candidate, missing, first, language in (
            (config, {"env", "fails-first"}, "tests", "python"),
            (config, {"comments", "env"}, "comments", "python"),
            (uncovered, {"env", "fails-first"}, "comments", "toml"),
        ):
            with self.subTest(first=first, language=language):
                incomplete = replace(candidate, checks={
                    name: check for name, check in candidate.checks.items() if name not in missing | {"tests"}
                })
                with self.assertRaisesRegex(
                    ConfigError, rf"requires an enforced {first} check selecting {language}",
                ):
                    profile.validate(self.repo, incomplete, adapters.language_drivers())

    def test_fails_first_must_select_python(self) -> None:
        self.write_config(PROFILE_POLICY.replace(', "fails-first"', ""))
        with self.assertRaisesRegex(ConfigError, r"enforced fails_first.*python.*1 file"):
            load_config(self.repo)

    def test_language_independent_check_is_required_even_without_a_known_language(self) -> None:
        (self.repo / "a.py").unlink()
        (self.repo / "entry.sh").unlink()
        (self.repo / "README.md").unlink()
        self.write_config(PROFILE_POLICY.replace(
            '[checks.chars]\nadapter = "source_chars"\nenforcement = "enforced"',
            '[checks.chars]\nadapter = "source_chars"\nenforcement = "advisory"',
        ))
        with self.assertRaisesRegex(ConfigError, r"enforced source_chars.*repository.*files detected"):
            load_config(self.repo)

    def test_secrets_is_required_even_without_a_known_language(self) -> None:
        (self.repo / "a.py").unlink()
        (self.repo / "entry.sh").unlink()
        self.write_config(PROFILE_POLICY.replace(SECRETS_CHECK, ""))
        with self.assertRaisesRegex(ConfigError, r"enforced secrets.*repository.*files detected"):
            load_config(self.repo)

    def test_empty_lint_is_not_applicable_when_shell_is_the_only_code(self) -> None:
        (self.repo / "a.py").unlink()
        policy = PROFILE_POLICY.replace(
            '[[rule]]\npattern = "*.py"\nclass = "python"\nreason = "Python source"\n', "",
        )
        self.write_config(policy.replace('files = ["*.py", "*.sh"]', 'files = ["*.sh"]'))
        result, document = self.run_json("--only", "lint")
        self.assertEqual(result.returncode, 0, output(result))
        check = self.check_by_id(document, "lint")
        self.assertEqual(check["outcome"], "not_applicable")
        self.assertEqual(check["measurement"], {"files": 0})

    def test_profile_applies_to_trusted_policy_and_candidate_inventory(self) -> None:
        from support import report_text

        trusted = self.base / "trusted"
        trusted.mkdir()
        shutil.copy2(TOOLS_LOCK, trusted / TOOLS_LOCK.name)
        trusted_policy = trusted / self.config_path.name
        trusted_policy.write_text(PROFILE_POLICY.replace('"lint", ', ""), encoding="utf-8")
        self.add_file("second.py", "print(2)\n")
        result, document = self.run_json("--policy-from", str(trusted))
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(document["decision"], "error")
        self.assertRegex(report_text(document, "error"), r"lint.*python.*2 files detected")

    def test_layer_order_compares_a_policy_that_predates_the_profile(self) -> None:
        from support import report_value

        advisory = '''
[checks.existing-debt]
adapter = "command"
enforcement = "advisory"
layer = "architecture"
run = ["python3", "-c", "raise SystemExit(1)"]
'''
        self.write_config(PROFILE_POLICY.replace('"lint", ', "").replace(
            "threshold = 6", "threshold = 8",
        ) + advisory + '''
[checks.retired]
adapter = "old_adapter"
enforcement = "enforced"
''')
        self.commit_all("Base policy predates the profile")
        self.write_config(PROFILE_POLICY + advisory.replace('"advisory"', '"enforced"').replace(
            "raise SystemExit(1)", "print('fixed')",
        ))
        self.commit_all("Candidate policy adopts the profile and enforces the advisory")

        result, document = self.run_json("--only", "existing-debt", "--diff-base", "HEAD^")
        order = document["layer_order"]
        self.assertEqual(report_value(order, "status"), "pass", output(result))
        self.assertEqual(report_value(order, "growth"), [])
        self.assertEqual(
            report_value(order, "removed_checks"), ["retired (adapter old_adapter no longer registered)"]
        )
        self.assertEqual(result.returncode, 0, output(result))

    def test_tighter_threshold_is_allowed_and_reversing_direction_is_rejected(self) -> None:
        tighter = PROFILE_POLICY.replace("threshold = 6", "threshold = 5")
        self.write_config(tighter)
        self.assertEqual(load_config(self.repo).checks["crap"].threshold, 5)
        self.write_config(tighter.replace("threshold = 5", 'threshold = 5\ndirection = "min"'))
        with self.assertRaisesRegex(ConfigError, r"checks.crap.*5.*min.*standard.*6"):
            load_config(self.repo)

    def test_a_tighter_crap_threshold_loads(self) -> None:
        raised = PROFILE_POLICY.replace("threshold = 6", "threshold = 4")
        self.write_config(raised)
        self.assertEqual(load_config(self.repo).checks["crap"].threshold, 4)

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

    def add_mixed_files(self) -> None:
        self.add_file("test_a.py", "print('a')\n")
        self.add_file("data/seed.py", "SEED = 1\n")

    def test_a_class_that_omits_a_required_check_fails_for_its_file(self) -> None:
        self.add_file("legacy/blob.py", LEGACY_BLOB)
        self.write_config(legacy_policy())
        with self.assertRaisesRegex(
            ConfigError, r"enforced api_shape check selecting python .*legacy/blob\.py in class 'legacy'",
        ):
            load_config(self.repo)

    def test_a_test_class_that_omits_a_check_judging_tests_fails(self) -> None:
        self.add_mixed_files()
        self.write_config(mixed_policy(suite_checks='"fails-first"', data_checks='"comments"'))
        with self.assertRaisesRegex(
            ConfigError, r"enforced comments check selecting python .*test_a\.py in class 'suite'",
        ):
            load_config(self.repo)

    def test_a_non_code_class_that_omits_a_check_judging_non_code_fails(self) -> None:
        self.add_mixed_files()
        self.write_config(mixed_policy(suite_checks=JUDGING_TESTS, data_checks='"chars"'))
        with self.assertRaisesRegex(
            ConfigError, r"enforced comments check selecting python .*data/seed\.py in class 'data'",
        ):
            load_config(self.repo)

    def test_files_need_only_the_checks_that_judge_them(self) -> None:
        self.add_mixed_files()
        self.write_config(mixed_policy(suite_checks=JUDGING_TESTS, data_checks='"comments"'))
        load_config(self.repo)

    def test_a_code_file_no_required_check_measures_fails(self) -> None:
        for name, reason in (
            ("main.go", r"measures go code: main\.go in class 'python' is not measured"),
            ("tool.zig", r"measures unknown language code: tool\.zig in class 'python' is not measured"),
        ):
            with self.subTest(file=name):
                self.add_file(name, "package main\n")
                self.write_config(PROFILE_POLICY.replace(
                    'patterns = ["*.py", "*.sh", "*.el"]',
                    f'patterns = ["*.py", "*.sh", "*.el", "{name}"]',
                ) + f'\n[[rule]]\npattern = "{name}"\nclass = "python"\nreason = "fixture"\n')
                with self.assertRaisesRegex(ConfigError, reason):
                    load_config(self.repo)
                (self.repo / name).unlink()

    def test_shipped_policy_matches_profile(self) -> None:
        config = load_config(GATE)
        mutation = adapters.ADAPTERS["mutation"].profile_rule
        self.assertFalse(mutation.required)
        self.assertEqual(mutation.driver, "mutants")
        for language in (languages.PYTHON, languages.LISP, languages.BASH):
            self.assertTrue(mutation.supports(language, adapters.language_drivers()))
        for check in config.checks.values():
            for setting, standard in adapters.ADAPTERS[check.adapter].profile_rule.limits:
                self.assertEqual(getattr(check.spec, setting), standard, setting)
        self.assertEqual(
            {
                descriptor.name: descriptor.profile_rule.threshold
                for descriptor in adapters.ADAPTERS.values()
                if descriptor.profile_rule.required
            },
            {
                check.adapter: check.threshold for check in config.checks.values()
                if check.enforcement == "enforced" and adapters.ADAPTERS[check.adapter].profile_rule.required
            },
        )
        with self.subTest(policy="test skip declarations"):
            unlisted = list(undeclared_skips(GATE / "tests"))
            self.assertFalse(unlisted, "Skips require a reason in _ALLOWED_SKIPS\n" + "\n".join(unlisted))


if __name__ == "__main__":
    unittest.main()
