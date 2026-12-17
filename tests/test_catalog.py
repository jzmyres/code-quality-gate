"""Prove the gate's rules against the catalog fixtures, and the command against each way a fixture fails."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tomllib
from pathlib import Path
from unittest import mock

from support import GATE, FixtureCase, output

from quality_gate import adapters, checks, clones, crap, shape
from quality_gate.json_input import JsonObject
from quality_gate.policy import UsageError

__all__ = ()

_CATALOG = GATE / "tests" / "fixtures" / "catalog"
_CODE_SHAPE = (
    "shape", "speculative_generality", "api_shape", "variant_dispatch", "untyped_interior", "compat_shims",
    "swallowed_errors", "comments", "names",
)
_ANALYSER_AND_POLICY = ("lint", "types", "command", "test_only", "inventory", "hygiene")
_LANGUAGES = ("python", "lisp", "bash")
_NEEDS_PATH_TYPE = "fixture data holds regular files only"
_NEEDS_PERMISSION = "fixture data holds readable files only"
_NEEDS_EMACS = "the gate does not pin Emacs"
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


_UNBUILT_GAPS = {
    ("source_chars/decode", "any", "flag"):
        ": fixture files are UTF-8 text and cannot contain invalid UTF-8 bytes",
    ("source_chars/not-scanned", "any", "flag"):
        ": fixture files are regular files and cannot create a tracked symlink or special file",
    ("surface_owner/state path", "bash", "flag"):
        ": the shell surface reader does not read state path",
    ("surface_owner/data format", "bash", "flag"):
        ": the shell surface reader does not read data format",
    ("surface_owner/duplicate launch", "bash", "flag"):
        ": the shell surface reader supplies no command vector for duplicate launch",
    ("module_graph/suite-import", "bash", "flag"):
        ": Bash has no test definition, so a Bash file is never a suite",
    ("module_graph/module-extraction", "lisp", "flag"):
        ": an Emacs Lisp reader refusal is a check error, not a completed finding",
    ("module_graph/module-extraction", "bash", "flag"):
        ": a shell reader failure is a check error, not a completed finding",
}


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


_GROUP_ADAPTERS = (
    "crap", "clones", "source_chars", "path_scope", "module_graph", "module_depth",
    "surface_owner", "env_surface", "secrets",
)


class CatalogFixtureTests(_CatalogCase):
    """Run the code-shape, analyser and policy fixtures under the policy profile a consumer gets."""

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

    def prove_fixtures(self, patterns: tuple[str, ...]) -> None:
        names: list[str] = []
        for pattern in patterns:
            names.extend(self.collect(pattern))
        expected: set[str] = set()
        for name in names:
            fixture = tomllib.loads((self.cases() / name).read_text(encoding="utf-8"))
            verdict = fixture["expect"]
            expected.add(f"{fixture['rule']} {fixture['language']} {verdict} {verdict}")
        result = self.catalog()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(set(result.stdout.splitlines()), expected)

    def test_python_group_fixtures_prove_their_rules(self) -> None:
        self.prove_fixtures((
            "crap-*-python-*.toml", "clones-*-any-*.toml", "source_chars-*-any-*.toml",
            "path_scope-*-any-*.toml", "surface_owner-*-python-*.toml",
            "module_graph-*-python-*.toml", "secrets-*-any-*.toml",
        ))

    def test_bash_and_extra_elisp_fixtures_prove_their_rules(self) -> None:
        self.prove_fixtures((
            "crap-*-bash-*.toml", "env_surface-*-bash-*.toml", "surface_owner-*-bash-*.toml",
            "module_depth-*-bash-*.toml", "module_graph-*-bash-*.toml",
            "surface_owner-*-lisp-*.toml", "module_depth-*-lisp-*.toml",
        ))

    def test_elisp_group_fixtures_prove_their_rules(self) -> None:
        self.prove_fixtures((
            "crap-*-lisp-*.toml", "env_surface-*-python-*.toml", "env_surface-*-lisp-*.toml",
            "module_depth-*-python-*.toml", "module_graph-*-lisp-*.toml",
        ))

    def test_complete_names_unbuilt_group_fixtures_with_their_reason(self) -> None:
        fixtures: list[checks._CatalogFixture] = []
        for path in sorted(_CATALOG.glob("*.toml")):
            document = tomllib.loads(path.read_text(encoding="utf-8"))
            if document["rule"].partition("/")[0] in _GROUP_ADAPTERS:
                fixtures.append(checks._CatalogFixture(
                    rule=document["rule"], language=document["language"],
                    expect=document["expect"], commits=(),
                ))
        gaps = checks._catalog_gaps(checks._catalog_languages(), fixtures)
        group_gaps = [gap for gap in gaps if gap.split("/", 1)[0] in _GROUP_ADAPTERS]
        self.assertEqual(set(group_gaps), {
            f"{rule} {language}: no {verdict} fixture{detail}"
            for (rule, language, verdict), detail in _UNBUILT_GAPS.items()
        })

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

    def test_test_only_rules(self) -> None:
        self.prove("test_only", *_LANGUAGES)

    def test_command_rules(self) -> None:
        self.prove_files("command-*.toml")

    def test_hygiene_rules(self) -> None:
        self.prove_files("hygiene-*.toml")

    def test_inventory_path_rules(self) -> None:
        self.prove_files("inventory-*-file-*.toml", "inventory-*-code-*.toml")

    def test_inventory_policy_rules(self) -> None:
        self.prove_files("inventory-empty-*.toml", "inventory-unknown-*.toml", "inventory-unused-*.toml")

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

    def test_only_the_named_analyser_and_policy_rules_lack_a_fixture(self) -> None:
        gaps = checks._catalog_gaps(checks._catalog_languages(), checks._read_fixtures(None).values())
        self.assertEqual(
            {gap for gap in gaps if gap.partition("/")[0] in _ANALYSER_AND_POLICY},
            {f"{rule}: no {expect} fixture" for rule in _NOT_PROVEN for expect in ("flag", "pass")},
            _NOT_PROVEN,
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

    def test_a_raised_group_bound_fails_its_flag_fixtures(self) -> None:
        bounds = {
            "crap-score": (crap, "DEFAULT_CRAP_THRESHOLD", 7.0),
            "clones-clone": (clones, "DEFAULT_MIN_TOKENS", 51),
        }
        for prefix, (module, constant, raised) in bounds.items():
            with self.subTest(bound=prefix):
                directory = self.cases()
                shutil.rmtree(directory)
                flags = self.collect(f"{prefix}-*-flag.toml")
                self.assertTrue(flags)
                with mock.patch.object(module, constant, raised):
                    result = self.catalog()
                self.assertEqual(result.returncode, 1, output(result))
                adapter = prefix.partition("-")[0]
                for flag in flags:
                    self.assertRegex(
                        result.stderr,
                        rf"{flag}: {adapter}/[\w-]+: expected flag, got no finding",
                    )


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

    def test_complete_names_an_unbuilt_fixture_with_its_reason(self) -> None:
        self.write_case("flag.toml", "tmp = 1\n")
        result = self.catalog("--complete")
        self.assertEqual(result.returncode, 1, output(result))
        for (rule, language, verdict), detail in _UNBUILT_GAPS.items():
            self.assertIn(f"{rule} {language}: no {verdict} fixture{detail}", result.stderr)

    def test_complete_names_every_missing_fixture(self) -> None:
        self.write_case("flag.toml", "tmp = 1\n")
        self.write_case("pass.toml", "value = 1\n", expect="pass")
        result = self.catalog()
        self.assertEqual(result.returncode, 0, output(result))
        self.refuse(
            "names/banned lisp: no flag fixture", "names/min_length python: no pass fixture",
            "inventory/unclassified-file any: no flag fixture", flags=("--complete",),
        )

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
