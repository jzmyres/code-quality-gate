"""Prove the gate's rules against the catalog fixtures, and the command against each way a fixture fails."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tomllib
from pathlib import Path
from types import ModuleType
from unittest import mock

from support import GATE, DrivenClock, FixtureCase, output

from quality_gate import adapters, checks, clones, crap, module_depth, shape
from quality_gate.json_input import JsonObject
from quality_gate.policy import UsageError

__all__ = ()

_CATALOG = GATE / "tests" / "fixtures" / "catalog"
_CODE_SHAPE = (
    "shape", "speculative_generality", "api_shape", "variant_dispatch", "untyped_interior", "compat_shims",
    "swallowed_errors", "comments", "names",
)
_ANALYSER_AND_POLICY = ("lint", "types", "command", "test_only", "inventory", "hygiene")
_MEASURED_AND_OWNERSHIP = (
    "crap", "clones", "source_chars", "path_scope", "module_graph", "module_depth", "surface_owner",
    "env_surface", "secrets",
)
_EVIDENCE_ADAPTERS = ("tests", "test_cost", "fails_first", "mutation", "verification")
_LANGUAGES = ("python", "lisp", "bash")
_NEEDS_PATH_TYPE = "fixture data holds regular files only"
_NEEDS_PERMISSION = "fixture data holds readable files only"
_NEEDS_EMACS = "the gate does not pin Emacs"
_NON_BLOCKING_ONLY = "the rule reports only a non-blocking finding, and the catalog flags blocking findings"
_ONLY_PYTHON_CRAP = "only the Python CRAP check supplies excluded-line evidence"
_NOT_PROVEN = {
    "lint/shellcheck bash": "the gate does not pin ShellCheck",
    "lint/byte-compile lisp": _NEEDS_EMACS,
    "lint/checkdoc lisp": _NEEDS_EMACS,
    "inventory/unsupported-file any": _NEEDS_PATH_TYPE,
    "inventory/unreadable-file any": _NEEDS_PERMISSION,
    "hygiene/unsupported-file any": _NEEDS_PATH_TYPE,
    "hygiene/unreadable-file any": _NEEDS_PERMISSION,
    "hygiene/oversized-file any": "a fixture over the standard bound is over this repository's own bound",
}
_POLICY = """\
schema = 2

[names]
banned = ["tmp"]
min_length = 2

[checks.names]
adapter = "names"
"""


_UNBUILT_GAPS = {
    "source_chars/decode any: no flag fixture: "
    "fixture files are UTF-8 text and cannot contain invalid UTF-8 bytes",
    "source_chars/not-scanned any: no flag fixture: "
    "fixture files are regular files and cannot create a tracked symlink or special file",
    "surface_owner/state path bash: no flag fixture: the shell surface reader does not read state path",
    "surface_owner/data format bash: no flag fixture: the shell surface reader does not read data format",
    "surface_owner/duplicate launch bash: no flag fixture: "
    "the shell surface reader supplies no command vector for duplicate launch",
    "module_graph/suite-import bash: no flag fixture: "
    "Bash has no test definition, so a Bash file is never a suite",
    "verification/not-run bash: no flag fixture: "
    "Bash has no native test definition, so verification reads no Bash test source",
    *(f"verification/no-cover {language}: no flag fixture: {_ONLY_PYTHON_CRAP}"
      for language in ("lisp", "bash")),
    *(f"tests/leak lisp: no {expect} fixture: "
      "the Emacs Lisp suite has no interpreter state leak measurement"
      for expect in ("flag", "pass")),
    *(f"fails_first/{rule} {language}: no flag fixture: {_NON_BLOCKING_ONLY}"
      for rule in ("not_runnable_on_base", "setup_changed", "exempted")
      for language in ("python", "lisp")),
    *(f"{rule}: no {expect} fixture: {reason}"
      for rule, reason in _NOT_PROVEN.items() for expect in ("flag", "pass")),
}


class _CatalogCase(FixtureCase):
    def catalog(self, *flags: str) -> subprocess.CompletedProcess[str]:
        """Judge the fixtures collected in the case directory."""
        with DrivenClock().driving(mutation_clock=DrivenClock(step=1.0)):
            return self.run_qg(
                "catalog", "--fixtures", str(self.cases()), *flags, env=self.default_tool_env(),
            )

    def cases(self) -> Path:
        directory = self.base / "cases"
        directory.mkdir(exist_ok=True)
        return directory

    def collect(self, pattern: str) -> list[str]:
        """Copy the repository's fixtures that match PATTERN into the case directory."""
        paths = sorted(_CATALOG.glob(pattern))
        self.assertTrue(paths, pattern)
        for path in paths:
            shutil.copy2(path, self.cases() / path.name)
        return [path.name for path in paths]

    def missing_without(self, *deleted: str) -> set[str]:
        """Name what `catalog --complete` misses in the repository's fixtures without the DELETED ones.

        Other tests prove each fixture, so this one judges none.
        """
        self.collect("*.toml")
        for name in deleted:
            (self.cases() / name).unlink()
        with mock.patch.object(checks, "_judge_fixture", return_value=("pass", None)):
            result = self.catalog("--complete")
        self.assertEqual(result.returncode, 1, output(result))
        return {line.removeprefix("catalog: ") for line in result.stderr.splitlines()}


class CatalogFixtureTests(_CatalogCase):
    """Run the repository's fixtures under the policy profile a consumer gets."""

    enforce_profile = True

    def prove_files(self, *patterns: str) -> set[str]:
        """Prove the repository's fixtures that match PATTERNS and return the lines the command printed."""
        for pattern in patterns:
            self.collect(pattern)
        result = self.catalog()
        self.assertEqual(result.returncode, 0, output(result))
        return set(result.stdout.splitlines())

    def prove(self, adapter: str, *languages: str) -> None:
        proven = self.prove_files(*(f"{adapter}-*-{language}-*.toml" for language in languages))
        for rule in adapters.ADAPTERS[adapter].rules:
            for language in set(rule.languages).intersection(languages):
                for verdict in ("flag", "pass"):
                    self.assertIn(f"{adapter}/{rule.id} {language} {verdict} {verdict}", proven)

    def test_measured_and_ownership_rules_for_python_and_any_file(self) -> None:
        self.prove_files(*(
            f"{adapter}-*-{language}-*.toml"
            for adapter, language in (
                ("crap", "python"), ("module_graph", "python"), ("module_depth", "python"),
                ("surface_owner", "python"), ("env_surface", "python"), ("clones", "any"),
                ("source_chars", "any"), ("path_scope", "any"), ("secrets", "any"),
            )
        ))

    def test_measured_and_ownership_rules_for_bash_and_lisp_surfaces(self) -> None:
        self.prove_files(*(
            f"{adapter}-*-{language}-*.toml"
            for adapter, language in (
                ("crap", "bash"), ("module_graph", "bash"), ("module_depth", "bash"),
                ("surface_owner", "bash"), ("env_surface", "bash"), ("surface_owner", "lisp"),
                ("env_surface", "lisp"),
            )
        ))

    def test_measured_and_module_rules_for_lisp(self) -> None:
        self.prove_files("crap-*-lisp-*.toml", "module_graph-*-lisp-*.toml", "module_depth-*-lisp-*.toml")

    def test_shape_rules_for_python(self) -> None:
        self.prove("shape", "python")

    def test_shape_rules_for_lisp(self) -> None:
        self.prove("shape", "lisp")

    def test_shape_rules_for_bash(self) -> None:
        self.prove("shape", "bash")

    def test_speculative_generality_rules(self) -> None:
        self.prove("speculative_generality", "python", "lisp")

    def test_api_shape_rules(self) -> None:
        self.prove("api_shape", "python", "lisp")

    def test_variant_dispatch_rules(self) -> None:
        self.prove("variant_dispatch", *_LANGUAGES)

    def test_untyped_interior_rules(self) -> None:
        self.prove("untyped_interior", "python")

    def test_compat_shims_rules(self) -> None:
        self.prove("compat_shims", *_LANGUAGES)

    def test_swallowed_errors_rules(self) -> None:
        self.prove("swallowed_errors", *_LANGUAGES)

    def test_comments_rules(self) -> None:
        self.prove("comments", *_LANGUAGES, "make", "toml", "yaml")

    def test_names_rules(self) -> None:
        self.prove("names", "python", "lisp")

    def test_lint_rules(self) -> None:
        self.prove("lint", "python")

    def test_profile_rules_and_no_allowance_rule(self) -> None:
        proven = self.prove_files("profile-*-any-*.toml")
        for rule in ("profile/ruff-floor", "profile/names-floor"):
            for expect in ("flag", "pass"):
                self.assertIn(f"{rule} any {expect} {expect}", proven)
        policy = (
            "schema = 2\n\n"
            '[checks.clones]\nadapter = "clones"\n\n'
            '[checks.source-chars]\nadapter = "source_chars"\n\n'
            '[checks.path-scope]\nadapter = "path_scope"\n\n'
            '[checks.secrets]\nadapter = "secrets"\n\n'
            '[checks.mystery]\nadapter = "mystery_adapter"\n'
        )
        allowance = self.cases() / "allowance.toml"
        allowance.write_text(
            'rule = "inventory/unknown-check"\nlanguage = "any"\nexpect = "flag"\n\n[files]\n'
            f'"quality-gate.toml" = {json.dumps(policy)}\n',
            encoding="utf-8",
        )
        result = self.catalog()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertIn("expected a rule of this catalog", output(result))

    def test_a_profile_flag_fixture_needs_its_own_refusal(self) -> None:
        fixture = self.collect("profile-names-any-flag.toml")[0]
        path = self.cases() / fixture
        path.write_text(
            path.read_text(encoding="utf-8").replace("min_length = 2", 'min_length = \\"two\\"'),
            encoding="utf-8",
        )
        result = self.catalog()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertRegex(
            result.stderr,
            rf"{re.escape(fixture)}: profile/names-floor: not measured: \S+quality-gate\.toml: "
            r"names\.min_length: expected an integer, got str 'two'",
        )

    def test_test_only_rules(self) -> None:
        self.prove("test_only", *_LANGUAGES)

    def test_command_rules(self) -> None:
        self.prove_files("command-*.toml")

    def test_hygiene_rules(self) -> None:
        self.prove_files("hygiene-*.toml")

    def test_inventory_path_rules(self) -> None:
        self.prove_files("inventory-*-file-*.toml", "inventory-*-code-*.toml")

    def test_inventory_policy_rules(self) -> None:
        self.prove_files("inventory-unused-*.toml")

    def test_types_mypy_flag(self) -> None:
        self.prove_files("types-mypy-*-flag.toml")

    def test_types_mypy_pass(self) -> None:
        self.prove_files("types-mypy-*-pass.toml")

    def test_types_cast_flag(self) -> None:
        self.prove_files("types-cast-*-flag.toml")

    def test_types_cast_pass(self) -> None:
        self.prove_files("types-cast-*-pass.toml")

    def test_types_dynamic_attribute_flag(self) -> None:
        self.prove_files("types-dynamic-attribute-*-flag.toml")

    def test_types_dynamic_attribute_pass(self) -> None:
        self.prove_files("types-dynamic-attribute-*-pass.toml")

    def test_evidence_rules_for_python_changed_tests_and_suppressions(self) -> None:
        self.prove_files(
            "fails_first-passed_on_base-python-*.toml", "fails_first-hidden_behaviour_change-python-*.toml",
            "verification-noqa-python-*.toml", "verification-file-suppression-python-*.toml",
            "verification-no-cover-python-*.toml",
        )

    def test_evidence_rules_for_python_permitted_changes_and_suites(self) -> None:
        self.prove_files(
            "fails_first-not_runnable_on_base-python-*.toml", "fails_first-setup_changed-python-*.toml",
            "fails_first-exempted-python-*.toml", "verification-config-ignore-python-*.toml",
            "verification-skipped-python-*.toml", "verification-not-run-python-*.toml",
        )

    def test_evidence_rules_for_python_suites_and_mutants(self) -> None:
        self.prove_files("tests-*-python-*.toml", "mutation-*-python-*.toml")

    def test_evidence_rules_for_bash_suites_and_test_cost(self) -> None:
        self.prove_files("tests-*-bash-*.toml", "test_cost-*.toml")

    def test_an_over_budget_bash_mutation_run_is_flagged(self) -> None:
        self.prove_files("mutation-OVER-BUDGET-bash-flag.toml")

    def test_evidence_rules_for_bash_mutants_and_verification(self) -> None:
        self.prove_files("mutation-*-bash-*.toml", "verification-*-bash-*.toml")

    def test_evidence_rules_for_lisp_suites_and_passing_tests(self) -> None:
        self.prove_files("tests-*-lisp-*.toml", "fails_first-passed_on_base-lisp-flag.toml")

    def test_evidence_rules_for_lisp_red_and_unrunnable_tests(self) -> None:
        self.prove_files(
            "fails_first-passed_on_base-lisp-pass.toml", "fails_first-not_runnable_on_base-lisp-*.toml",
        )

    def test_evidence_rules_for_lisp_hidden_changes_and_suppressions(self) -> None:
        self.prove_files(
            "fails_first-hidden_behaviour_change-lisp-*.toml", "verification-noqa-lisp-*.toml",
        )

    def test_evidence_rules_for_lisp_setup_changes_and_exclusions(self) -> None:
        self.prove_files(
            "fails_first-setup_changed-lisp-*.toml", "verification-file-suppression-lisp-*.toml",
            "verification-config-ignore-lisp-*.toml",
        )

    def test_evidence_rules_for_lisp_exemptions_and_unrun_tests(self) -> None:
        self.prove_files(
            "fails_first-exempted-lisp-*.toml", "verification-no-cover-lisp-*.toml",
            "verification-skipped-lisp-*.toml", "verification-not-run-lisp-*.toml",
        )

    def test_mutation_survived_lisp(self) -> None:
        self.prove_files("mutation-SURVIVED-lisp-*.toml")

    def test_mutation_no_test_lisp(self) -> None:
        self.prove_files("mutation-NO-TEST-lisp-*.toml")

    def test_mutation_over_budget_lisp(self) -> None:
        self.prove_files("mutation-OVER-BUDGET-lisp-*.toml")

    def test_only_the_named_rules_lack_a_fixture(self) -> None:
        self.assertEqual(self.missing_without(), _UNBUILT_GAPS)

    def test_a_deleted_fixture_is_named(self) -> None:
        self.assertEqual(
            self.missing_without("tests-failure-python-pass.toml"),
            {*_UNBUILT_GAPS, "tests/failure python: no pass fixture"},
        )


class CatalogBoundTests(_CatalogCase):
    def test_a_raised_standard_bound_fails_its_flag_fixtures(self) -> None:
        cases = {
            "max_chain": (shape, "DEFAULT_MAX_CHAIN", 7, "shape-SCC"),
            "clone_min_tokens": (shape, "DEFAULT_CLONE_MIN_TOKENS", 31, "shape-LTC"),
            "clone_similarity": (shape, "DEFAULT_CLONE_SIMILARITY", 0.951, "shape-LTC-similarity"),
            "threshold": (crap, "DEFAULT_CRAP_THRESHOLD", 7.0, "shape-CPF"),
        }
        limits = {
            name for adapter in adapters.ADAPTERS.keys() & {*_CODE_SHAPE, *_ANALYSER_AND_POLICY}
            for name, _standard in adapters.ADAPTERS[adapter].profile_rule.limits
        }
        self.assertEqual(limits | {"threshold"}, set(cases))
        for name, (module, default, raised, prefix) in cases.items():
            with self.subTest(bound=name):
                shutil.rmtree(self.cases())
                flags = [self.collect(f"{prefix}-{language}-flag.toml")[0] for language in _LANGUAGES]
                with mock.patch.object(module, default, raised):
                    result = self.catalog()
                self.assertEqual(result.returncode, 1, output(result))
                for flag in flags:
                    self.assertRegex(result.stderr, rf"{flag}: shape/\w+: expected flag, got no finding")

    def _moved_catalog(
        self, module: ModuleType, default: str, moved: float, patterns: tuple[str, ...],
    ) -> tuple[subprocess.CompletedProcess[str], list[str]]:
        """Judge the fixtures under a moved bound."""
        shutil.rmtree(self.cases())
        fixtures = [fixture for pattern in patterns for fixture in self.collect(pattern)]
        with mock.patch.object(module, default, moved):
            result = self.catalog()
        return result, fixtures

    def test_a_moved_measured_bound_fails_the_fixtures_beside_it(self) -> None:
        bounds: dict[str, tuple[ModuleType, str, dict[str, float]]] = {
            "crap": (crap, "DEFAULT_CRAP_THRESHOLD", {"flag": 7.0, "pass": 5.999}),
            "clones": (clones, "DEFAULT_MIN_TOKENS", {"flag": 51, "pass": 49}),
        }
        profiles = {
            name: adapters.ADAPTERS[name].profile_rule
            for name in (*_MEASURED_AND_OWNERSHIP, *_EVIDENCE_ADAPTERS)
        }
        bounded = {name for name, rule in profiles.items() if rule.threshold or rule.limits}
        self.assertEqual(bounded, set(bounds) | {"module_depth"})
        for adapter, (module, default, moves) in bounds.items():
            for expect, moved in moves.items():
                with self.subTest(adapter=adapter, bound=moved):
                    result, fixtures = self._moved_catalog(
                        module, default, moved, (f"{adapter}-*-{expect}.toml",),
                    )
                    self.assertEqual(result.returncode, 1, output(result))
                    for fixture in fixtures:
                        self.assertRegex(result.stderr, rf"{fixture}: {adapter}/\w+: expected {expect}, got ")

    def test_a_moved_module_depth_bound_fails_the_fixtures_beside_it(self) -> None:
        bound = adapters.ADAPTERS["module_depth"].profile_rule.threshold
        assert bound is not None
        moves = {"flag": bound + 1, "pass": bound - 1}
        for expect, moved in moves.items():
            with self.subTest(expect=expect):
                result, fixtures = self._moved_catalog(
                    module_depth, "_STANDARD_BOUND", moved,
                    (
                        f"module_depth-bound-*-{expect}.toml",
                        f"module_depth-move-*-{expect}.toml",
                    ),
                )
                self.assertEqual(result.returncode, 1, output(result))
                for fixture in fixtures:
                    self.assertRegex(
                        result.stderr, rf"{fixture}: module_depth/\w+: expected {expect}, got ",
                    )

    def test_a_moved_test_cost_bound_fails_the_fixtures_beside_it(self) -> None:
        moves = {
            "flag": ("2.0", "expected flag, got no finding"),
            "pass": ("0.999", "expected pass, got test_cost/test-cost"),
        }
        for expect, (moved, problem) in moves.items():
            with self.subTest(expect=expect):
                shutil.rmtree(self.cases())
                fixture = self.collect(f"test_cost-*-any-{expect}.toml")[0]
                path = self.cases() / fixture
                path.write_text(
                    path.read_text(encoding="utf-8").replace(
                        "max_changed_test_cost_medians = 1.0",
                        f"max_changed_test_cost_medians = {moved}",
                    ),
                    encoding="utf-8",
                )
                result = self.catalog()
                self.assertEqual(result.returncode, 1, output(result))
                self.assertIn(f"{fixture}: test_cost/test-cost: {problem}", result.stderr)


class CatalogCommandTests(_CatalogCase):
    def write_case(
        self, name: str, source: str, *,
        expect: str = "flag", rule: str = "names/banned", language: str = "python",
    ) -> None:
        fields = {"rule": rule, "language": language, "expect": expect}
        files = {"quality-gate.toml": _POLICY, "mod.py": source}
        (self.cases() / name).write_text(
            "\n".join([
                *(f"{key} = {json.dumps(value)}" for key, value in fields.items()), "[files]",
                *(f"{json.dumps(path)} = {json.dumps(content)}" for path, content in files.items()),
            ]),
            encoding="utf-8",
        )

    def refuse(self, *messages: str, flags: tuple[str, ...] = ()) -> None:
        result = self.catalog(*flags)
        self.assertEqual(result.returncode, 1, output(result))
        for message in messages:
            self.assertIn(message, output(result))

    def test_flag_fixture_without_a_finding_of_its_rule_fails(self) -> None:
        self.write_case("clean.toml", "value = 1\n")
        self.write_case("other.toml", "a = 1\n")
        self.refuse(
            "names/banned python flag pass",
            "clean.toml: names/banned: expected flag, got no finding",
            "other.toml: names/banned: expected flag, got names/min_length",
        )

    def test_pass_fixture_with_any_finding_fails(self) -> None:
        self.write_case("found.toml", "a = 1\n", expect="pass")
        self.refuse(
            "names/banned python pass flag", "found.toml: names/banned: expected pass, got names/min_length",
        )

    def test_pass_fixture_that_is_not_measured_fails(self) -> None:
        self.write_case("broken.toml", "def broken(:\n", expect="pass")
        self.refuse("names/banned python pass not measured", "broken.toml: names/banned: not measured: ")

    def test_fixture_of_a_rule_or_language_outside_the_catalog_fails(self) -> None:
        self.write_case("unknown.toml", "value = 1\n", rule="names/missing")
        self.write_case("unread.toml", "value = 1\n", language="bash")
        self.refuse(
            "unknown.toml: names/missing: not measured: expected a rule of this catalog",
            "unread.toml: names/banned: not measured: expected language python or lisp, got 'bash'",
        )

    def test_complete_names_every_missing_fixture(self) -> None:
        self.write_case("flag.toml", "tmp = 1\n")
        self.write_case("pass.toml", "value = 1\n", expect="pass")
        result = self.catalog()
        self.assertEqual(result.returncode, 0, output(result))
        self.refuse(
            "names/banned lisp: no flag fixture", "names/min_length python: no pass fixture",
            "inventory/unclassified-file any: no flag fixture", flags=("--complete",),
        )

    def test_an_adapter_without_guidance_fails_the_catalog(self) -> None:
        """Name a fixture adapter with no guidance as a catalog failure."""
        from dataclasses import replace

        self.write_case("clean.toml", "value = 1\n", expect="pass")
        descriptor = replace(adapters.ADAPTERS["command"], name="guidance-fixture")
        vars(descriptor)["guidance"] = {}
        with mock.patch.dict(adapters.ADAPTERS, {descriptor.name: descriptor}):
            result = self.catalog()
        self.assertEqual(result.returncode, 1, output(result))
        self.assertIn("catalog: adapter 'guidance-fixture': no guidance:", result.stderr)

    def test_standard_gaps_name_missing_guidance_measured_quantity_and_bound(self) -> None:
        """Name each missing standard text of a fixture adapter."""
        self.assertTrue("_standard_gaps" in vars(checks))
        from dataclasses import replace

        descriptor = replace(adapters.ADAPTERS["command"], name="standard-fixture")
        vars(descriptor)["guidance"] = {}
        try:
            gaps = checks._standard_gaps({descriptor.name: descriptor})
            self.assertEqual(checks._adapter_standard_gaps(descriptor), gaps)
            self.assertTrue(any("no guidance" in gap for gap in gaps), gaps)
            self.assertIsNotNone(checks._guidance_gap(descriptor))
            self.assertIsNone(checks._measured_gap(descriptor))
            vars(descriptor)["rules"] = ()
            gaps = checks._standard_gaps({descriptor.name: descriptor})
            self.assertTrue(any("no measured quantity" in gap for gap in gaps), gaps)
            self.assertIsNotNone(checks._measured_gap(descriptor))
            vars(descriptor)["profile_rule"] = None
            gaps = checks._standard_gaps({descriptor.name: descriptor})
            self.assertTrue(any("no bound text" in gap for gap in gaps), gaps)
            self.assertIsNotNone(checks._threshold_gap(descriptor))
            self.assertIsNone(checks._limits_gap(descriptor))
        except NotImplementedError as error:
            self.fail(f"the catalog does not name missing standard text: {error}")

    def test_standard_gaps_name_a_bound_without_reason_text(self) -> None:
        """Name a nonzero standard bound whose reason text is missing."""
        self.assertTrue("_standard_gaps" in vars(checks))
        from dataclasses import replace

        from quality_gate.adapter_core import ProfileRule

        descriptor = replace(adapters.ADAPTERS["command"], name="standard-fixture")
        profile = ProfileRule(
            required=False, repository_wide=True, threshold=3,
            limits=(("ceiling", 0), ("floor_tokens", 2)),
        )
        vars(descriptor)["profile_rule"] = profile
        try:
            self.assertEqual(
                checks._threshold_gap(descriptor),
                "adapter 'standard-fixture': no bound text for threshold 3",
            )
            self.assertEqual(
                checks._limits_gap(descriptor),
                "adapter 'standard-fixture': no bound text for floor_tokens",
            )
            self.assertEqual(
                checks._standard_gaps({descriptor.name: descriptor}),
                [
                    "adapter 'standard-fixture': no bound text for threshold 3",
                    "adapter 'standard-fixture': no bound text for floor_tokens",
                ],
            )
            vars(descriptor)["profile_rule"] = replace(
                profile, threshold_reason="exercise a stated bound",
                limit_reasons={"floor_tokens": "exercise a stated limit"},
            )
            self.assertIsNone(checks._threshold_gap(descriptor))
            self.assertIsNone(checks._limits_gap(descriptor))
            self.assertEqual(checks._standard_gaps({descriptor.name: descriptor}), [])
        except NotImplementedError as error:
            self.fail(f"the catalog does not name a bound without reason text: {error}")

    def test_shipped_adapters_have_no_standard_gaps(self) -> None:
        """Hold every shipped adapter to having guidance, measures and bound text."""
        self.assertTrue("_standard_gaps" in vars(checks))
        try:
            gaps = checks._standard_gaps(adapters.ADAPTERS)
        except NotImplementedError as error:
            self.fail(f"the catalog does not hold adapters to the standard: {error}")
        self.assertEqual(gaps, [])

    def test_a_fixture_run_measures_no_change_cost(self) -> None:
        """The change cost proves no rule, so no fixture pays for it."""
        self.collect("module_depth-move-python-flag.toml")
        with mock.patch.object(checks, "measure_change_cost", return_value={}) as measured:
            result = self.catalog()
        self.assertEqual(result.returncode, 0, output(result))
        measured.assert_not_called()

    def test_blocking_findings_decide_a_fixture_verdict(self) -> None:
        passing: JsonObject = {
            "id": "crap-python", "execution": "completed", "outcome": "pass",
            "findings": [{"rule": "crap/score", "blocking": False}],
        }
        self.assertEqual(checks._reported_rules(passing, "crap-python"), set())
        failing: JsonObject = {
            "id": "module-graph", "execution": "completed", "outcome": "fail",
            "findings": [{"rule": "module_graph/module-interface"}],
        }
        self.assertEqual(checks._reported_rules(failing, "module-graph"), {
            "module_graph/module-interface",
        })
        contradictory: JsonObject = {
            "id": "module-graph", "execution": "completed", "outcome": "pass",
            "findings": [{"rule": "module_graph/module-interface", "blocking": True}],
        }
        with self.assertRaisesRegex(ValueError, "outcome 'pass'"):
            checks._reported_rules(contradictory, "module-graph")

    def test_built_in_rule_is_measured(self) -> None:
        self.write_case(
            "classified.toml", "value = 1\n",
            rule="inventory/unclassified-file", language="any", expect="pass",
        )
        result = self.catalog()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn("inventory/unclassified-file any pass pass", result.stdout)

    def test_malformed_fixtures_are_refused_by_name(self) -> None:
        result = self.catalog()
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("expected TOML fixtures, got none", result.stderr)
        self.write_case("case.toml", "value = 1\n")
        path = self.cases() / "case.toml"
        valid = path.read_text(encoding="utf-8")
        for changed, message in (
            (valid.replace('"flag"', '"maybe"'), "case.toml: expect: expected flag or pass, got 'maybe'"),
            (valid.replace("language", "dialect"), "case.toml: dialect: unknown key"),
            (valid.replace("mod.py", "../mod.py"), "case.toml: files: expected a canonical"),
            (valid.partition("[files]")[0], "case.toml: files: expected a table of paths and contents"),
            (f"commits = 1\n{valid}", "case.toml: commits: expected an array of tables"),
            (f"commits = [1]\n{valid}", "case.toml: commits[0]: expected a table"),
            (f"{valid}\n[[commits]]\nmessage = 'empty'\n", "case.toml: commits[0].files: expected a table"),
        ):
            with self.subTest(message=message):
                path.write_text(changed, encoding="utf-8")
                with self.assertRaisesRegex(UsageError, re.escape(message)):
                    checks.command_catalog(str(self.cases()), None, complete=False)


class CatalogGateTests(_CatalogCase):
    def test_a_gate_without_the_shape_adapter_fails_the_shape_flags(self) -> None:
        flags = self.collect("shape-*-python-flag.toml")
        gate = self.fixture_gate()
        calls = self.base / "calls"
        entry = gate / "qg.py"
        entry.write_text(
            entry.read_text(encoding="utf-8").replace(
                "    sys.dont_write_bytecode = True\n", "",
            ).replace(
                "    sys.exit(quality_gate.main())",
                f"    with open({str(calls)!r}, 'a') as stream:\n        print(*sys.argv, file=stream)\n"
                "    sys.exit(quality_gate.main())",
            ),
            encoding="utf-8",
        )
        (gate / "quality_gate" / "shape.py").unlink()
        registry = gate / "quality_gate" / "adapters.py"
        registry.write_text(
            registry.read_text(encoding="utf-8").replace("    shape.ADAPTER,\n", ""), encoding="utf-8",
        )
        result = self.catalog("--gate", str(gate))
        self.assertEqual(result.returncode, 1, output(result))
        for flag in flags:
            self.assertRegex(result.stderr, rf"{flag}: shape/[\w-]+: not measured: ")
        runs = calls.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(runs), len(flags))
        for flag, run in zip(flags, runs, strict=True):
            fixture = tomllib.loads((self.cases() / flag).read_text(encoding="utf-8"))
            if "commits" in fixture:
                self.assertRegex(run, r"check --json --diff-base [0-9a-f]{40} --only shape$")
            else:
                self.assertTrue(run.endswith("check --json --only shape"), run)

    def test_another_gate_proves_a_fixture_by_its_result_document(self) -> None:
        self.collect("names-banned-python-*.toml")
        result = self.catalog("--gate", str(GATE))
        self.assertEqual(result.returncode, 0, output(result))

    def test_another_gate_proves_a_change_fixture_from_its_base_commit(self) -> None:
        self.collect("fails_first-passed_on_base-python-flag.toml")
        result = self.catalog("--gate", str(GATE))
        self.assertEqual(result.returncode, 0, output(result))

    def test_a_gate_without_a_readable_verdict_is_not_measured(self) -> None:
        self.collect("names-banned-python-flag.toml")
        gate = self.base / "candidate"
        gate.mkdir()
        row = {"id": "names", "execution": "completed", "outcome": "unsupported", "findings": []}
        for program, message in (
            ("print('broken')", "Expecting value"),
            ("print('{\"schema\": 3, \"checks\": []}')", "with one check 'names', got schema 3 with 0"),
            (f"print({json.dumps({'schema': 3, 'checks': [row]})!r})", "outcome 'unsupported'"),
            ("import os\nos.kill(os.getpid(), 9)", str(gate)),
        ):
            with self.subTest(message=message):
                (gate / "qg.py").write_text(program, encoding="utf-8")
                result = self.catalog("--gate", str(gate))
                self.assertEqual(result.returncode, 1, output(result))
                self.assertIn("names/banned python flag not measured", result.stdout)
                self.assertIn(message, result.stderr)
