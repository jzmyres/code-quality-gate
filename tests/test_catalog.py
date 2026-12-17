"""Prove the gate's rules against the catalog fixtures, and the command against each way a fixture fails."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from unittest import mock

from support import GATE, FixtureCase, output

from quality_gate import adapters, checks, crap, shape
from quality_gate.policy import UsageError

__all__ = ()

_CATALOG = GATE / "tests" / "fixtures" / "catalog"
_CODE_SHAPE = (
    "shape", "speculative_generality", "api_shape", "variant_dispatch", "untyped_interior", "compat_shims",
    "swallowed_errors", "comments", "names",
)
_LANGUAGES = ("python", "lisp", "bash")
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


class _CatalogCase(FixtureCase):
    def catalog(self, *flags: str) -> subprocess.CompletedProcess[str]:
        """Judge the fixtures collected in the case directory."""
        return self.run_qg("catalog", "--fixtures", str(self.cases()), *flags, env=self.default_tool_env())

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

    def assert_unproven_gaps(self) -> None:
        gaps = checks._catalog_gaps(checks._catalog_languages(), ())
        self.assertIn(
            "lint/shellcheck bash: not proven: requires shellcheck, which the gate does not pin", gaps,
        )

    def prove_fixtures(self, *patterns: str) -> set[str]:
        for pattern in patterns:
            self.collect(pattern)
        result = self.catalog()
        self.assertEqual(result.returncode, 0, output(result))
        self.assert_unproven_gaps()
        return set(result.stdout.splitlines())

    def assert_proven(self, proven: set[str], identifier: str, *verdicts: str) -> None:
        for verdict in verdicts or ("flag", "pass"):
            self.assertIn(f"{identifier} {verdict} {verdict}", proven)


class CatalogFixtureTests(_CatalogCase):
    """Run every code-shape fixture under the policy profile a consumer gets."""

    enforce_profile = True

    def prove(self, adapter: str, *languages: str) -> None:
        for language in languages:
            self.collect(f"{adapter}-*-{language}-*.toml")
        result = self.catalog()
        self.assertEqual(result.returncode, 0, output(result))
        proven = set(result.stdout.splitlines())
        for rule in adapters.ADAPTERS[adapter].rules:
            for language in set(rule.languages).intersection(languages):
                for verdict in ("flag", "pass"):
                    self.assertIn(f"{adapter}/{rule.id} {language} {verdict} {verdict}", proven)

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

    def test_lint_ruff_fixtures(self) -> None:
        self.assert_proven(self.prove_fixtures("lint-*.toml"), "lint/ruff python")

    def test_types_mypy_flag_fixture(self) -> None:
        self.assert_proven(
            self.prove_fixtures("types-mypy-python-flag.toml"), "types/mypy python", "flag",
        )

    def test_types_mypy_pass_fixture(self) -> None:
        self.assert_proven(
            self.prove_fixtures("types-mypy-python-pass.toml"), "types/mypy python", "pass",
        )

    def test_types_cast_flag_fixture(self) -> None:
        self.assert_proven(
            self.prove_fixtures("types-cast-python-flag.toml"), "types/cast python", "flag",
        )

    def test_types_cast_pass_fixture(self) -> None:
        self.assert_proven(
            self.prove_fixtures("types-cast-python-pass.toml"), "types/cast python", "pass",
        )

    def test_types_dynamic_attribute_flag_fixture(self) -> None:
        self.assert_proven(
            self.prove_fixtures("types-dynamic-attribute-python-flag.toml"),
            "types/dynamic-attribute python", "flag",
        )

    def test_types_dynamic_attribute_pass_fixture(self) -> None:
        self.assert_proven(
            self.prove_fixtures("types-dynamic-attribute-python-pass.toml"),
            "types/dynamic-attribute python", "pass",
        )

    def test_command_fixtures(self) -> None:
        proven = self.prove_fixtures("command-*.toml")
        for rule in ("exit-status", "output-mismatch", "no-test-executed"):
            self.assert_proven(proven, f"command/{rule} any")

    def test_test_only_fixtures(self) -> None:
        proven = self.prove_fixtures("test_only-*.toml")
        for language in _LANGUAGES:
            self.assert_proven(proven, f"test_only/test-only {language}")

    def test_inventory_policy_fixtures(self) -> None:
        proven = self.prove_fixtures(
            "inventory-empty-*.toml", "inventory-unused-rule-*.toml", "inventory-unknown-class-*.toml",
        )
        for rule in ("empty-pattern", "empty-reason", "unknown-class", "unused-rule"):
            self.assert_proven(proven, f"inventory/{rule} any")

    def test_inventory_classification_fixtures(self) -> None:
        proven = self.prove_fixtures(
            "inventory-unclassified-file-*.toml", "inventory-ambiguous-file-*.toml",
            "inventory-unused-module-directory-*.toml",
        )
        for rule in ("unclassified-file", "ambiguous-file", "unused-module-directory"):
            self.assert_proven(proven, f"inventory/{rule} any")

    def test_inventory_code_fixtures(self) -> None:
        proven = self.prove_fixtures(
            "inventory-misclassified-code-*.toml", "inventory-misplaced-code-*.toml",
        )
        for rule in ("misclassified-code", "misplaced-code"):
            self.assert_proven(proven, f"inventory/{rule} any")

    def test_hygiene_fixtures(self) -> None:
        proven = self.prove_fixtures("hygiene-*.toml")
        for rule in ("ignored-file", "forbidden-path"):
            self.assert_proven(proven, f"hygiene/{rule} any")


class CatalogBoundTests(_CatalogCase):
    def test_a_raised_standard_bound_fails_its_flag_fixtures(self) -> None:
        cases = {
            "max_chain": (shape, "DEFAULT_MAX_CHAIN", 7, "shape-SCC"),
            "clone_min_tokens": (shape, "DEFAULT_CLONE_MIN_TOKENS", 31, "shape-LTC"),
            "clone_similarity": (shape, "DEFAULT_CLONE_SIMILARITY", 0.951, "shape-LTC-similarity"),
            "threshold": (crap, "DEFAULT_CRAP_THRESHOLD", 7.0, "shape-CPF"),
        }
        limits = {
            name for adapter in _CODE_SHAPE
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

    def test_complete_names_every_unproven_rule_and_its_reason(self) -> None:
        self.write_case("flag.toml", "tmp = 1\n")
        self.write_case("pass.toml", "value = 1\n", expect="pass")
        result = self.catalog("--complete")
        self.assertEqual(result.returncode, 1, output(result))
        for rule, language, reason in (
            ("lint/shellcheck", "bash", "requires shellcheck, which the gate does not pin"),
            ("lint/byte-compile", "lisp", "requires emacs, which the gate does not pin"),
            ("lint/checkdoc", "lisp", "requires emacs, which the gate does not pin"),
            (
                "inventory/unsupported-file", "any",
                "fixture data holds regular files, not a path that is neither a regular file nor a symlink",
            ),
            (
                "inventory/unreadable-file", "any",
                "fixture data holds readable regular files, not an unreadable path",
            ),
            (
                "hygiene/unsupported-file", "any",
                "fixture data holds regular files, not a path that is neither a regular file nor a symlink",
            ),
            (
                "hygiene/unreadable-file", "any",
                "fixture data holds readable regular files, not an unmeasurable path",
            ),
            (
                "hygiene/oversized-file", "any",
                "a fixture over the 10485760-byte bound would itself exceed this repository's hygiene bound",
            ),
        ):
            self.assertIn(f"{rule} {language}: not proven: {reason}", output(result))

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
                "    from quality_gate.cli import main",
                f"    with open({str(calls)!r}, 'a') as stream:\n        print(*sys.argv, file=stream)\n"
                "    from quality_gate.cli import main",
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
        for run in runs:
            self.assertTrue(run.endswith("check --json --only shape"), run)

    def test_another_gate_proves_a_fixture_by_its_result_document(self) -> None:
        self.collect("names-banned-python-*.toml")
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
