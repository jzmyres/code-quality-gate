"""One adapter descriptor drives parsing, running, display, direction and verification."""
from __future__ import annotations

import ast
import contextlib
import dataclasses
import importlib
import inspect
import io
import json
import re
import sys
import tempfile
import tokenize
import unittest
from collections.abc import Iterable, Iterator, Mapping
from functools import partial
from pathlib import Path
from types import MappingProxyType, SimpleNamespace
from unittest import mock

from support import (
    BASE_CONFIG,
    GATE,
    FixtureCase,
    fixture_check,
    fixture_config,
    fixture_context,
    report_rows,
    report_value,
    stub_check_result,
)
from support_adapters import STUB_ADAPTER, STUB_PROFILE_RULE, StubSpec, run_stub
from support_python_tests import tests_config

from quality_gate import (
    adapter_core,
    adapters,
    runner,
    checks,
    command,
    compat_shims,
    files,
    gate_result,
    languages,
    lint,
    mutation,
    policy,
    python_crap,
    python_lang,
    python_tests,
    ratchet,
    secrets,
    swallowed_errors,
)
from quality_gate.adapter_core import AdapterContext, occurrence_spec
from quality_gate.coverage_tool import CoverageMode
from quality_gate.adapters import load_config
from quality_gate.runner import RunResult

__all__ = ()

sys.path.insert(0, str(GATE))


STUB = dataclasses.replace(
    STUB_ADAPTER, keys=("count",), display=lambda value: f"{value:.2f}", budget=lambda spec: 3,
    layer="detail",
)


STUB_COUNT = """\
count = 4
reasons.count = "report four tests from the stub suite"
"""


STUB_CONFIG = """\
schema = 2


[classes.python]
code = true
description = "Python source"

[checks.stub]
adapter = "stub"
""" + STUB_COUNT


VERIFICATION_CONFIG = f"""\
schema = 2


[classes.python]
code = true
description = "Python source"

[checks.stub]
adapter = "stub"
{STUB_COUNT}
[checks.verification]
adapter = "verification"
"""

COVERAGE_CONFIG = STUB_CONFIG.split("[checks.stub]")[0] + r"""
[checks.python-suite]
adapter = "tests"
[checks.python-suite.python]
run = ["python3", "-m", "unittest"]
tests_pattern = 'Ran (\d+) tests'

[checks.python-measure]
adapter = "crap"
python = {}
requires = "python-suite"

[checks.elisp-suite]
adapter = "tests"
[checks.elisp-suite.lisp]
suite = "suite.el"

[checks.elisp-measure]
adapter = "crap"
lisp = {}
requires = "elisp-suite"

[checks.bridge]
adapter = "coverage-bridge"
requires = "elisp-measure"

[checks.verify]
adapter = "verification"
requires = "bridge"
"""


def parse_coverage_bridge(
    raw: dict[str, object], _root: Path, path: Path, full_key: str,
) -> adapters.ParsedSpec:
    requires = policy.PolicyTable(raw, path, full_key).string("requires")
    return adapters.ParsedSpec(StubSpec(1), "stub/1", ("tests",), requires=requires)


def _package_imports(tree: ast.AST) -> Iterator[str]:
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                names = (
                    [f"quality_gate.{node.module}"] if node.module
                    else [f"quality_gate.{alias.name}" for alias in node.names]
                )
            elif node.module == "quality_gate":
                names = [f"quality_gate.{alias.name}" for alias in node.names]
            else:
                names = [node.module or ""]
        else:
            continue
        for name in names:
            if name.startswith("quality_gate."):
                yield name.split(".")[1]


class ArchitectureTests(unittest.TestCase):
    def test_descriptors_belong_to_their_checks(self) -> None:
        from quality_gate import crap

        suites = importlib.import_module("quality_gate.suites")

        suite = adapters.ADAPTERS["tests"]
        self.assertEqual(
            dataclasses.replace(suite, keys=(), parse=None, suite_coverage_runners={}, with_language=None),
            suites.ADAPTER,
        )
        coverage = adapters.ADAPTERS["crap"]
        self.assertEqual(
            dataclasses.replace(coverage, keys=crap.ADAPTER.keys, parse=None, with_language=None),
            crap.ADAPTER,
        )
        bound_adapters = {"tests": suites.ADAPTER, "crap": crap.ADAPTER, "mutation": mutation.ADAPTER}
        occurrence_adapters = {"comments", "compat_shims", "swallowed_errors"}
        for descriptor in adapters.ADAPTERS.values():
            with self.subTest(adapter=descriptor.name):
                parse = (
                    descriptor.parse.func if isinstance(descriptor.parse, partial) else descriptor.parse
                )
                run = descriptor.run.func if isinstance(descriptor.run, partial) else descriptor.run
                owner = inspect.getmodule(run)
                if descriptor.name in occurrence_adapters:
                    self.assertIs(parse, occurrence_spec)
                else:
                    self.assertIs(inspect.getmodule(parse), owner)
                self.assertIsNotNone(owner)
                self.assertIsNot(owner, adapters)
                self.assertTrue(any(
                    value is bound_adapters.get(descriptor.name, descriptor)
                    for value in vars(owner).values()
                ))

        tree = ast.parse(Path(adapters.__file__).read_text(encoding="utf-8"))
        constructors = [
            node.lineno for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and (isinstance(node.func, ast.Name) and node.func.id == "AdapterDescriptor"
                 or isinstance(node.func, ast.Attribute) and node.func.attr == "AdapterDescriptor")
        ]
        self.assertEqual(constructors, [], "adapters.py must compose descriptors supplied by checks")

    def _assert_language_drivers_belong_to_composition(self) -> None:
        composition_callers = {"checks.py", "cli.py", "survey.py", "worklist.py"}
        for path in sorted((GATE / "quality_gate").rglob("*.py")):
            if path == Path(adapters.__file__):
                continue
            with self.subTest(module=str(path.relative_to(GATE))):
                with path.open("rb") as source:
                    names = {token.string for token in tokenize.tokenize(source.readline)
                             if token.type == tokenize.NAME}
                self.assertNotIn("LANGUAGE_DRIVERS", names)
                if path.name not in composition_callers:
                    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
                    self.assertNotIn("adapters", set(_package_imports(tree)))
        self.assertIsInstance(vars(adapters).get("LANGUAGE_DRIVERS"), MappingProxyType)

    def test_core_imports_only_core_modules(self) -> None:
        core = {
            "__init__", "adapter_core", "adapters", "checks", "cli", "files", "gate_result",
            "graph_evidence", "guidance", "json_input", "ledger", "map_derived", "map_rows", "outline",
            "output_patterns",
            "payload", "policy",
            "ratchet", "regexrun", "runner", "shell_syntax", "static_findings", "survey", "tools", "identity",
            "worklist",
        }
        for module in sorted(core | {"qg"}):
            path = GATE / "qg.py" if module == "qg" else GATE / "quality_gate" / f"{module}.py"
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for imported in _package_imports(tree):
                if module != "adapters":
                    with self.subTest(module=module, imported=imported):
                        self.assertIn(
                            imported, core,
                            f"{path.relative_to(GATE)} imports quality_gate.{imported} outside the core",
                        )
        self._assert_language_drivers_belong_to_composition()


class AdapterHelperTests(unittest.TestCase):
    def test_survey_graph_check_narrows_module_graph_to_the_given_classes(self) -> None:
        root = Path("/fixture")
        path = root / "quality-gate.toml"
        check = adapters.survey_graph_check(root, path, ["python", "doc"])
        self.assertEqual(check.id, "module-graph")
        self.assertEqual(check.adapter, "module_graph")
        self.assertEqual(check.classes, ("python", "doc"))
        self.assertEqual(check.evidence, ("static",))
        self.assertEqual(check.metric_version, "module-graph/4")
        self.assertEqual(check.threshold, 0)
        self.assertIs(check.descriptor, adapters.ADAPTERS["module_graph"])
        self.assertEqual(adapters.survey_graph_check(root, path, []).classes, ())


class GitPayloadCommandTests(unittest.TestCase):
    def test_only_expected_git_payload_statuses_are_returned(self) -> None:
        cases = (
            (("config", "--get-regexp", "fixture"), 1, True),
            (("rev-parse", "--verify", "--quiet", "missing"), 1, True),
            (("merge-base", "--is-ancestor", "one", "two"), 1, True),
            (("cat-file", "blob", "missing"), 1, False),
            (("merge-base", "--is-ancestor", "one", "two"), 128, False),
        )
        for args, code, expected in cases:
            with self.subTest(args=args, code=code):
                child = RunResult(("git",), "completed", code, stderr=b"fixture Git diagnostic")
                with mock.patch.object(secrets, "run", return_value=child) as launch:
                    command = partial(
                        secrets._secrets_git_command, GATE, 60, args, {}, 8192,
                    )
                    if expected:
                        self.assertIs(command(), child)
                    else:
                        with self.assertRaisesRegex(files.GitInspectionError, "fixture Git diagnostic"):
                            command()
                    launch.assert_called_once()


class PolicyAdapterBoundaryTests(FixtureCase):
    def run_adapter(
        self, config: policy.Config, identifier: str, classes: dict[str, str],
        prior: dict[str, gate_result.CheckResult] | None = None,
    ) -> gate_result.CheckResult:
        return checks._run_check(
            config.checks[identifier],
            workspace=checks._CheckWorkspace(
                root=self.repo, config=config, files=list(classes), classes=classes
            ),
            execution=checks._CheckExecution(prior=prior or {}),
            destination=checks._CheckDestination(prefix=identifier, evidence_dir=self.repo),
        )

    def test_removed_adapter_and_keys_are_rejected(self) -> None:
        retired = "_".join(("shared", "files"))
        adapter = 'adapter = "command"'
        self.write_config(BASE_CONFIG.replace(adapter, f'adapter = "{retired}"'))
        result = self.run_qg("check", "--only", "smoke")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("checks.smoke.adapter: expected one of ", result.stderr)
        self.assertIn(f"got str {retired!r}", result.stderr)

        for key in ("modules", "sweep", "window"):
            with self.subTest(key=key):
                self.write_config(BASE_CONFIG.replace(adapter, f"{adapter}\n{key} = 4"))
                result = self.run_qg("check", "--only", "smoke")
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn(f"checks.smoke.{key}: unknown key", result.stderr)

    def test_retired_family_adapter_is_unknown(self) -> None:
        identifier = "parallel-variants"
        adapter = identifier.replace("-", "_")
        self.write_config(BASE_CONFIG + f"""
[checks.{identifier}]
adapter = "{adapter}"
min_family = 3
min_nodes = 5
reasons.min_family = "require three members in a family"
reasons.min_nodes = "filter out small functions"
""")
        with self.assertRaisesRegex(
            policy.ConfigError, rf"checks[.]{identifier}[.]adapter: expected one of .*got str '{adapter}'",
        ):
            load_config(self.repo)

    def test_retired_domain_model_adapter_is_unknown(self) -> None:
        self.write_config(BASE_CONFIG + """
[checks.domain-model]
adapter = "domain_model"
""")
        with self.assertRaisesRegex(
            policy.ConfigError,
            r"checks[.]domain-model[.]adapter: expected one of .*got str 'domain_model'",
        ):
            load_config(self.repo)

    def test_change_hub_adapter_is_unknown(self) -> None:
        self.write_config(BASE_CONFIG + """
[checks.x]
adapter = "change_hub"
min_cross_module_changes = 1
reasons.min_cross_module_changes = "configure the retired check on main"
""")
        with self.assertRaisesRegex(
            policy.ConfigError, r"checks[.]x[.]adapter: expected one of .*got str 'change_hub'",
        ):
            load_config(self.repo)


    def crap_policy(self) -> policy.Config:
        text = COVERAGE_CONFIG.split("[checks.elisp-suite]")[0].replace(
            '[checks.python-measure]\nadapter = "crap"',
            '[checks.python-measure]\nadapter = "crap"\nclasses = ["left", "python"]',
        )
        self.write_config(text + r"""
threshold = 0

[classes.left]
code = true
description = "First CRAP selection"

[classes.right]
code = true
description = "Second CRAP selection"

[checks.other-suite]
adapter = "tests"
[checks.other-suite.python]
run = ["python3", "-m", "unittest"]
tests_pattern = 'Ran (\d+) tests'

[checks.other-measure]
adapter = "crap"
classes = ["right", "python"]
python = {}
requires = "other-suite"

[checks.verify]
adapter = "verification"
requires = "python-suite"
""")
        return load_config(self.repo)

    def crap_evidence(
        self, config: policy.Config, suites: Iterable[str]
    ) -> dict[str, gate_result.CheckResult]:
        coverage_config = self.add_file("coverage.ini", "fixture settings")
        prior = {}
        for suite in suites:
            evidence = self.add_file(suite + ".coverage", suite)
            prior[suite] = stub_check_result(
                config.checks[suite], 600, tests_ran=1, tests_skipped=0,
                evidence_path=evidence,
                adapter_data=gate_result.CoverageEvidence(evidence, coverage_config, suite),
            )
        return prior

    def coverage_double(self, analyses: Mapping[str, dict[str, list[int]]]) -> SimpleNamespace:
        def coverage(config_file: str) -> SimpleNamespace:
            excluded_by_path = analyses[config_file]

            def analyse(filename: str) -> tuple[str, list[int], list[int], list[int], str]:
                path = Path(filename).relative_to(self.repo).as_posix()
                excluded = excluded_by_path[path]
                statements = sorted({1, 2, 3, 4} - set(excluded))
                return filename, statements, excluded, [], ""

            return SimpleNamespace(
                load=lambda: None, analysis2=analyse,
                get_data=lambda: SimpleNamespace(
                    lines=lambda _filename: [1, 2, 3, 4],
                    measured_files=lambda: [str(self.repo / "measured.py")],
                ),
            )

        return SimpleNamespace(Coverage=coverage, CoverageException=RuntimeError)

    @contextlib.contextmanager
    def fake_coverage(self, analyses: Mapping[str, dict[str, list[int]]]) -> Iterator[None]:
        with (
            mock.patch.object(python_crap, "import_coverage", return_value=self.coverage_double(analyses)),
            mock.patch.object(python_crap, "coverage_config_data", side_effect=lambda settings, _: settings),
            mock.patch.object(python_crap, "coverage_mode", return_value="line"),
        ):
            yield

    def assert_exclusion_map(
        self, actual: dict[str, tuple[int, ...]] | None, expected: Mapping[str, tuple[int, ...]], label: str,
    ) -> None:
        self.assertIsNotNone(actual, label)
        assert actual is not None
        self.assertEqual(set(actual), set(expected), label)
        for path, lines in expected.items():
            self.assertTupleEqual(actual[path], lines, f"{label} {path}")

    def assert_no_cover_findings(
        self, result: gate_result.CheckResult, expected: Mapping[str, tuple[int, ...]],
    ) -> None:
        findings = [row for row in result.findings
                    if isinstance(row, ratchet.FindingResult) and row.subject.endswith(":no-cover")]
        subjects = {f"exclusions:{path}:no-cover": path for path in expected}
        self.assertCountEqual([row.subject for row in findings], subjects)
        for row in findings:
            path = subjects[row.subject]
            lines = expected[path]
            self.assertEqual(row.value, len(lines), path)
            self.assertEqual(row.location, f"{path}:{lines[0]}" if lines else path, path)
            self.assertEqual(
                [(item.path, item.start_line, item.end_line) for item in (row.locations or ())],
                [(path, line, line) for line in lines], path,
            )

    def test_crap_and_verification_use_coverage_owned_exclusions(self) -> None:
        config = self.crap_policy()
        source = (
            "def example(flag):\n    if flag:\n        return 1\n    return 0\n"
            "\n# Outside all subjects\n"
        )
        classes = {"shared.py": "python", "clean.py": "left", "empty.py": "left", "right.py": "right"}
        ownership = {path: set() if path == "empty.py" else {1, 2, 3, 4} for path in classes}
        for path, lines in ownership.items():
            self.add_file(path, source if lines else "# No measured subjects\n")
        analyses = {
            "python-suite": {"shared.py": [6, 3, 3], "clean.py": [6]},
            "other-suite": {"shared.py": [4], "right.py": [3]},
        }
        selections = {"python-measure": {"left", "python"}, "other-measure": {"right", "python"}}
        prior = self.crap_evidence(config, analyses)
        expected_union: dict[str, set[int]] = {}
        with self.fake_coverage(analyses):
            for identifier, selected in selections.items():
                result = self.run_adapter(config, identifier, classes, prior)
                requires, = config.checks[identifier].required
                analysis = analyses[requires]
                expected = {
                    path: tuple(sorted(owned & set(analysis[path])))
                    for path, owned in ownership.items() if owned and classes[path] in selected
                }
                self.assert_exclusion_map(result.excluded_lines, expected, identifier)
                self.assertNotIn("excluded_lines", result.to_json(), identifier)
                for path, excluded in expected.items():
                    expected_union.setdefault(path, set()).update(excluded)
                prior[identifier] = result
        failing = prior["python-measure"]
        self.assertEqual(failing.outcome, "fail", failing.reason)
        self.assertTrue(all(isinstance(item, ratchet.FindingResult) and item.measurement and item.locations
                            for item in failing.findings))
        stripped = {
            identifier: dataclasses.replace(
                prior[identifier],
                findings=[dataclasses.replace(row, measurement=None, locations=None)
                          for row in prior[identifier].findings if isinstance(row, ratchet.FindingResult)],
            )
            for identifier in selections
        }
        measured = self.run_adapter(config, "verify", classes, prior | stripped)
        self.assert_no_cover_findings(
            measured, {path: tuple(sorted(lines)) for path, lines in expected_union.items()},
        )
        unavailable = dataclasses.replace(failing, excluded_lines=None)
        for prior_results, detail in (
            (prior | {"python-measure": unavailable}, "reported no measurement"),
            ({key: value for key, value in prior.items() if key != "python-measure"}, "did not run"),
        ):
            with self.subTest(detail=detail):
                result = self.run_adapter(config, "verify", classes, prior_results)
                self.assertEqual(result.outcome, "error", result.reason)
                self.assertIn(f"python-measure {detail}", result.reason or "")

    def test_crap_discards_partial_analysis(self) -> None:
        source = "def example(flag):\n    if flag:\n        return 1\n    return 0\n"
        analysis = {"first.py": [3], "second.py": [2, 3, 4]}
        files = list(analysis)
        for path in files:
            self.add_file(path, source)
        evidence = self.add_file("fixture.coverage", "")
        with self.fake_coverage({"python-suite": analysis}):
            measurement = python_crap._measure_crap(self.repo, files, evidence, "python-suite")
        self.assertEqual(len(measurement.failures), 1, measurement.failures)
        self.assertIn("second.py:example: unmeasured", measurement.failures[0])
        self.assertEqual(measurement.findings, [])
        self.assertIsNone(measurement.excluded_lines)

    def test_verification_accepts_an_empty_map_or_no_crap_checks(self) -> None:
        config = self.crap_policy()
        classes = {"empty.py": "python"}
        self.add_file("empty.py", "# No measured subjects\n")
        analyses: dict[str, dict[str, list[int]]] = {"python-suite": {}, "other-suite": {}}
        prior = self.crap_evidence(config, analyses)
        with self.fake_coverage(analyses):
            for identifier in ("python-measure", "other-measure"):
                result = self.run_adapter(config, identifier, classes, prior)
                self.assert_exclusion_map(result.excluded_lines, {}, identifier)
                prior[identifier] = result
        measured = self.run_adapter(config, "verify", classes, prior)
        self.assertIsNotNone(measured.ratchet, measured.reason)
        self.assert_no_cover_findings(measured, {})
        without_crap = dataclasses.replace(config, checks={
            name: check for name, check in config.checks.items() if check.crap_language != "python"
        })
        prior["python-measure"] = dataclasses.replace(
            prior["python-measure"], excluded_lines={"outside.py": (2,)},
        )
        measured = self.run_adapter(without_crap, "verify", classes, prior)
        self.assertIsNotNone(measured.ratchet, measured.reason)
        self.assert_no_cover_findings(measured, {})

    def test_lint_uses_the_registered_driver(self) -> None:
        self.write_config(STUB_CONFIG.replace('adapter = "stub"', 'adapter = "lint"')
                          .replace(STUB_COUNT, ""))
        config = load_config(self.repo)
        driver = mock.Mock(return_value=[
            lint.Diagnostic("a.py", 3, "fixture", "a diagnostic", catalog_rule="ruff"),
        ])
        registry = dict(adapters.language_drivers())
        registry["python"] = dataclasses.replace(registry["python"], lint=driver)
        with mock.patch.object(checks, "language_drivers", return_value=registry):
            result = self.run_adapter(config, "stub", {"a.py": "python"})
        driver.assert_called_once_with(self.repo, ["a.py"], config.checks["stub"].spec)
        self.assertEqual(result.outcome, "fail")
        self.assertEqual(report_value(result.measurement, "diagnostics"), [
            {"path": "a.py", "line": 3, "rule": "fixture", "message": "a diagnostic"},
        ])

    def test_bash_mutants_run_the_registered_driver_command(self) -> None:
        self.write_config(BASE_CONFIG + """
[classes.shell]
code = true
description = "Shell source"

[[rule]]
pattern = "*.sh"
class = "shell"
reason = "Bash mutation fixture"

[checks.mutation]
adapter = "mutation"
base = "HEAD"
requires = "smoke"
function_mutants = 1
reasons.function_mutants = "exercise one mutant per function"
""")
        self.commit_all("base")
        self.add_file("value.sh", 'flag() { test "$1" -eq 1; }\nready() { test "$1" -eq 2; }\n')

        def required_suite(context: AdapterContext, check: policy.CheckDef) -> languages.MutationSuite:
            suite = command.mutation_suite(context, check)
            return dataclasses.replace(suite, command=(
                "bash", "-c", 'source value.sh; echo 1; flag 1 && ready 2',
            ))

        config = load_config(self.repo)
        registry = dict(adapters.language_drivers())
        bash = dataclasses.replace(registry["bash"])
        object.__setattr__(
            bash, "mutation_runner",
            SimpleNamespace(modes=(), required_suite=required_suite),
        )
        registry["bash"] = bash
        with mock.patch.object(checks, "language_drivers", return_value=registry):
            result = self.run_adapter(config, "mutation", {"value.sh": "shell"})
        self.assertEqual(result.outcome, "pass", result.reason)
        rows = report_rows(result.measurement, "mutants")
        self.assertEqual([report_value(row, "outcome") for row in rows], ["killed", "killed"])

    def test_lint_refuses_invalid_ruff_json(self) -> None:
        spec = lint.LintSpec((), 20)
        for payload, reason in (
            (b"", "Expecting value"),
            (b"{}", "expected complete Ruff JSON"),
            (b"[{}]", "invalid Ruff diagnostic"),
            (b"[]", "expected complete Ruff JSON"),
        ):
            child = RunResult((), "completed", 1, stdout=payload)
            with (
                self.subTest(payload=payload),
                mock.patch.object(python_lang, "tool_binary", return_value=Path("/fake/ruff")),
                mock.patch.object(python_lang, "run", return_value=child),
                self.assertRaisesRegex(lint.LintToolError, rf"Ruff for a\.py: {reason}"),
            ):
                python_lang.measure_lint(self.repo, ["a.py"], spec)


class AdapterRegistrationTests(unittest.TestCase):
    def test_adapters_declare_what_they_measure(self) -> None:
        for name, descriptor in adapters.ADAPTERS.items():
            with self.subTest(adapter=name):
                self.assertEqual(descriptor.measures, "tree")


    def test_descriptors_declare_their_full_measurement_reason(self) -> None:
        expected_phrases = {
            "api_shape": "interface dependencies",
            "command": "command runtime dependencies",
            "lint": "lint configuration and Emacs load inputs",
            "types": "full Python batch and its imports",
            "clones": "complete clone corpus",
        }
        reasons = {
            name: descriptor.full_measurement_reason
            for name, descriptor in adapters.ADAPTERS.items()
            if descriptor.full_measurement_reason is not None
        }
        self.assertEqual(reasons.keys(), expected_phrases.keys())
        for name, phrase in expected_phrases.items():
            with self.subTest(adapter=name):
                self.assertIn(phrase, reasons[name])
        for language, expected in (
            ("python", "Python suite runtime dependencies"),
            ("lisp", "ERT suite runtime dependencies"),
        ):
            with self.subTest(language=language):
                driver = adapters.language_drivers()[language].suite
                assert driver is not None
                self.assertIn(expected, driver.full_measurement_reason or "")
        self.assertEqual(
            {name for name, descriptor in adapters.ADAPTERS.items() if descriptor.read_only_graph},
            {"module_graph"},
        )



    def test_shim_occurrence_uses_names_and_preserves_location(self) -> None:
        row = compat_shims.Finding("source.py", 3, "new", "old")
        occurrence = compat_shims._shim_occurrence(row)
        moved = compat_shims._shim_occurrence(dataclasses.replace(row, line=8))
        self.assertEqual(occurrence.identity, ("new", "old"))
        self.assertEqual(occurrence.identity, moved.identity)
        self.assertEqual(occurrence.locations, (ratchet.Location("source.py", 3, 3),))
        self.assertEqual(row.diagnostic(), "source.py:3: new aliases old")

    def test_swallowed_occurrence_carries_location_and_stable_identity(self) -> None:
        row = swallowed_errors.Finding("a.py", 3, "python", "bare except: pass", "handler")
        occurrence = swallowed_errors._swallowed_occurrence(row)
        moved = swallowed_errors._swallowed_occurrence(dataclasses.replace(row, line=8))
        self.assertEqual(vars(occurrence), {
            "path": "a.py", "identity": ("python", "bare except: pass", "handler"),
            "locations": (ratchet.Location("a.py", 3, 3),), "detail": dict(row.report()),
            "rule": "swallowed_errors/swallowed-error",
        })
        self.assertEqual(occurrence.identity, moved.identity)

    def test_descriptor_has_no_language_version_fields(self) -> None:
        fields = {field.name for field in dataclasses.fields(adapters.AdapterDescriptor)}
        self.assertFalse({"minimum_emacs_version", "emacs_version", "minimum_python_version"} & fields)



    def assert_rejected(self, descriptor: adapters.AdapterDescriptor, field: str) -> None:
        before = tuple(adapters.ADAPTERS.items())
        with self.assertRaises(ValueError) as caught:
            adapters._register_adapter(descriptor)
        self.assertIn(descriptor.name, str(caught.exception))
        self.assertIn(field, str(caught.exception))
        self.assertEqual(adapters._adapter_names(), tuple(name for name, _ in before))
        for name, original in before:
            self.assertIs(adapters.ADAPTERS[name], original, name)

    def test_occupied_names_are_rejected(self) -> None:
        for name, descriptor in tuple(adapters.ADAPTERS.items()):
            with self.subTest(adapter=name):
                self.assert_rejected(descriptor, "duplicate name")
                self.assert_rejected(dataclasses.replace(STUB, name=name), "duplicate name")

    def test_registration_refuses_a_descriptor_without_a_profile_rule(self) -> None:
        descriptor = dataclasses.replace(STUB, name="missing-profile-rule-fixture")
        vars(descriptor).pop("profile_rule", None)
        with mock.patch.dict(adapters.ADAPTERS):
            self.assert_rejected(descriptor, "profile_rule")

    def test_a_rule_driver_must_be_a_language_field(self) -> None:
        descriptor = dataclasses.replace(
            STUB,
            name="unknown-driver-fixture",
            profile_rule=dataclasses.replace(
                STUB_PROFILE_RULE, driver="no_such_field", repository_wide=False,
            ),
        )
        with mock.patch.dict(adapters.ADAPTERS):
            with self.assertRaisesRegex(ValueError, r"unknown-driver-fixture.*no_such_field.*comments"):
                adapters._register_adapter(descriptor)
            self.assertNotIn(descriptor.name, adapters.ADAPTERS)

    def test_registration_refuses_a_language_fact_as_a_measurement(self) -> None:
        descriptor = dataclasses.replace(
            STUB, name="scope-fixture",
            profile_rule=dataclasses.replace(
                STUB_PROFILE_RULE, required=True, driver="table_scope", repository_wide=False,
            ),
        )
        with mock.patch.dict(adapters.ADAPTERS):
            with self.assertRaisesRegex(ValueError, r"scope-fixture.*'table_scope' is not a measurement"):
                adapters._register_adapter(descriptor)
            self.assertNotIn(descriptor.name, adapters.ADAPTERS)

    def test_invalid_metadata_is_rejected(self) -> None:
        descriptor = dataclasses.replace(STUB, name="unregistered-fixture")
        cases = [
            ("keys", ["count"]),
            ("keys", ("count", 42)),
            ("keys", ("count", "")),
            ("keys", ("count", " \t")),
            ("keys", ("count", "count")),
            *(("keys", ("count", key)) for key in policy.CheckDef.COMMON_KEYS),
            ("budget", 10),
        ]
        for field, value in cases:
            with self.subTest(field=field, value=value):
                invalid = dataclasses.replace(descriptor)
                object.__setattr__(invalid, field, value)
                self.assert_rejected(invalid, field)

    def with_rule_languages(self, adapter: str, languages: tuple[str, ...]) -> adapters.AdapterDescriptor:
        """Copy a shipped descriptor whose first rule claims LANGUAGES."""
        descriptor = dataclasses.replace(adapters.ADAPTERS[adapter], name="rule-fixture")
        rules = vars(descriptor).get("rules", ())
        vars(descriptor)["rules"] = (*(dataclasses.replace(rule, languages=languages) for rule in rules[:1]),
                                     *rules[1:])
        return descriptor

    def test_registration_refuses_rule_languages_its_drivers_do_not_read(self) -> None:
        for adapter, claimed, language in (
            ("shape", ("python", "lisp", "bash", "toml"), "toml"), ("lint", ("python", "toml"), "toml"),
            ("clones", ("python",), "python"),
        ):
            with self.subTest(adapter=adapter), mock.patch.dict(adapters.ADAPTERS):
                self.assert_rejected(
                    self.with_rule_languages(adapter, claimed),
                    f"lists {language!r}, which its drivers do not read",
                )

    def test_registration_refuses_a_rule_omitting_a_language_its_drivers_read(self) -> None:
        for adapter, claimed, language in (
            ("shape", ("python", "lisp"), "bash"), ("lint", (), "python"), ("comments", ("python",), "bash"),
        ):
            with self.subTest(adapter=adapter), mock.patch.dict(adapters.ADAPTERS):
                self.assert_rejected(
                    self.with_rule_languages(adapter, claimed),
                    f"omits {language!r}, which its drivers read",
                )

    def test_registration_refuses_missing_or_repeated_rules(self) -> None:
        shipped = vars(adapters.ADAPTERS["command"]).get("rules", ())
        for rules in (None, (), ("command",), (*shipped, *shipped)):
            descriptor = dataclasses.replace(STUB, name="rules-fixture")
            vars(descriptor)["rules"] = rules
            with self.subTest(rules=rules), mock.patch.dict(adapters.ADAPTERS):
                self.assert_rejected(
                    descriptor, "rules must be a non-empty tuple of CatalogRule with unique ids",
                )

    def test_registration_leaves_the_budget_provider_unevaluated(self) -> None:
        def budget(spec: StubSpec) -> int:
            return spec.count

        provider = mock.Mock(wraps=budget)
        descriptor = dataclasses.replace(STUB, name="lazy-budget-fixture", budget=provider)
        with mock.patch.dict(adapters.ADAPTERS):
            self.assertIs(adapters._register_adapter(descriptor), descriptor)
            self.assertIs(adapters.ADAPTERS[descriptor.name], descriptor)
            provider.assert_not_called()



class CheckDependencyTests(unittest.TestCase):
    def earlier(self) -> list[policy.CheckDef]:
        from support_crap import crap_descriptor

        return [
            dataclasses.replace(
                fixture_check(name, adapter), evidence=(evidence,),
                descriptor=(
                    crap_descriptor("python") if adapter == "crap"
                    else adapters.AdapterDescriptor.adapter_for(adapter)
                ),
            )
            for name, adapter, evidence in (
                ("lint", "command", "static"),
                ("unit", "tests", "tests"),
                ("crap", "crap", "crap"),
                ("acceptance", "tests", "tests"),
            )
        ]

    def descriptor(self, *, requires_tests: bool) -> adapters.AdapterDescriptor:
        return dataclasses.replace(STUB_ADAPTER, requires_tests=requires_tests)

    def test_test_dependencies_use_the_configured_check(self) -> None:
        self.assertEqual(
            adapter_core._test_check_dependencies("tests", self.earlier()),
            ["tests"],
        )

    def test_test_dependencies_take_each_earlier_test_producer(self) -> None:
        self.assertEqual(
            adapter_core._test_check_dependencies(None, self.earlier()),
            ["unit", "acceptance"],
        )

    def test_required_checks_adds_earlier_crap_checks(self) -> None:
        self.assertEqual(
            self.descriptor(requires_tests=True).required_checks(
                None, self.earlier()
            ),
            ("unit", "acceptance", "crap"),
        )

    def test_metric_version_follows_the_required_suite_coverage_mode(self) -> None:
        from support_crap import crap_descriptor

        descriptor = crap_descriptor("python")
        for mode, expected in (
            (CoverageMode.LINE, "python-lines/1"), (CoverageMode.BRANCH, "python-lines-branches/1"),
        ):
            with self.subTest(mode=mode):
                spec = python_tests._PythonTestsSpec(
                    run=(), tests_pattern="Ran", tests_pattern_re=re.compile("Ran"),
                    skipped_pattern=None, skipped_pattern_re=None, budget_seconds=1, coverage=mode,
                )
                suite = fixture_check("unit", "tests", spec)
                self.assertEqual(descriptor.resolve_metric_version("parsed/1", suite), expected)
                without_hook = self.descriptor(requires_tests=False)
                self.assertEqual(without_hook.resolve_metric_version("parsed/1", suite), "parsed/1")
        self.assertEqual(descriptor.resolve_metric_version("parsed/1", None), "parsed/1")

    def test_required_checks_without_tests_keeps_its_own_requires(self) -> None:
        descriptor = self.descriptor(requires_tests=False)
        self.assertEqual(
            descriptor.required_checks("tests", self.earlier()), ("tests",)
        )
        self.assertEqual(descriptor.required_checks(None, self.earlier()), ())

    def test_mutation_dependencies_keep_only_the_explicit_suite(self) -> None:
        descriptor = adapters.AdapterDescriptor.adapter_for("mutation")
        assert descriptor is not None
        required = adapters.AdapterDescriptor.required_checks(descriptor, "unit", self.earlier())
        self.assertEqual(required, ("unit",))
        self.assertEqual(adapters.AdapterDescriptor.required_checks(descriptor, None, self.earlier()), ())


class MutationAdapterTests(unittest.TestCase):
    def test_command_mutation_arguments_expand_files_and_pinned_tools(self) -> None:
        spec = command.CommandSpec(("{tool:shfmt}", "--plain", "{workers}"), 5, None, None)
        check = fixture_check("unit", "command", spec)
        with mock.patch.object(command, "tool_binary", return_value=Path("/pinned/shfmt")) as binary:
            suite = command.mutation_suite(fixture_context(), check)
        self.assertEqual(suite.command[:2], ("/pinned/shfmt", "--plain"))
        self.assertGreater(int(suite.command[2]), 0)
        binary.assert_called_once_with("shfmt")

    def test_required_mutation_command_preserves_the_test_adapter_arguments(self) -> None:
        context = fixture_context()
        unit = python_tests.parse_spec(
            {"run": ["{python}", "-m", "unittest"], "tests_pattern": r"^Ran (\d+) tests?"},
            Path("quality-gate.toml"), "checks.unit",
        )
        check = fixture_check("unit", "tests", unit)
        with mock.patch.object(python_lang, "tool_cache_dir", return_value=Path("/pinned/tools")):
            suite = python_lang.required_mutation_suite(context, check)
        assert suite is not None
        self.assertEqual(
            suite.command,
            (
                sys.executable, "-I", "-B", "-X", "qg-tools-dir=/pinned/tools",
                "-c", python_lang._unittest_bootstrap((".",)),
            ),
        )

    def test_required_python_mutation_command_expands_the_worker_token(self) -> None:
        with mock.patch.object(runner.Workers, "default", return_value=3):
            command_line = python_lang._required_command_argv(
                Path("."), ("{python}", "suite.py", "{workers}"), (".",),
            )
        self.assertEqual(command_line[-2:], ("suite.py", "3"))

    def test_required_python_mutation_bootstraps_a_literal_python_launcher(self) -> None:
        command_line = python_lang._required_command_argv(
            Path("."), ("python3", "-I", "-m", "unittest", "discover"), ("src",),
        )
        self.assertEqual(
            command_line, ("python3", "-I", "-c", python_lang._unittest_bootstrap(("src",)), "discover"),
        )

    def test_required_python_mutation_does_not_rewrite_a_non_python_launcher(self) -> None:
        argv = ("bash", "suite.sh", "-m", "unittest")
        self.assertEqual(python_lang._required_command_argv(Path("."), argv, (".",)), argv)

    def test_required_python_mutation_does_not_rewrite_an_inline_module(self) -> None:
        argv = ("{python}", "-c", "import unittest")
        command_line = python_lang._required_command_argv(Path("."), argv, (".",))
        self.assertEqual(command_line[-2:], argv[-2:])


class PythonTestsAdapterTests(FixtureCase):
    def test_invalid_run_argument_names_the_full_policy_key(self) -> None:
        with self.assertRaisesRegex(policy.ConfigError, r"checks\.tests\.run\[0\].*embedded NUL"):
            python_tests.parse_spec({"run": ["\0"]}, self.config_path, "checks.tests")

    def test_spec_rejects_empty_run_missing_pattern_and_unknown_coverage(self) -> None:
        with self.assertRaises(policy.ConfigError) as raised:
            python_tests.parse_spec({"run": []}, self.config_path, "checks.tests")
        message = str(raised.exception)
        self.assertIn("checks.tests.run", message)
        self.assertIn("a non-empty argument list", message)
        with self.assertRaises(policy.ConfigError) as raised:
            python_tests.parse_spec({"run": ["prog.py"]}, self.config_path, "checks.tests")
        message = str(raised.exception)
        self.assertIn("checks.tests.tests_pattern", message)
        self.assertIn("missing", message)
        with self.assertRaises(policy.ConfigError) as raised:
            python_tests.parse_spec(
                {
                    "run": ["prog.py"],
                    "tests_pattern": r"^Ran (\d+) tests?",
                    "coverage": "trace",
                },
                self.config_path,
                "checks.tests",
            )
        message = str(raised.exception)
        self.assertIn("checks.tests.coverage", message)
        self.assertIn("'line' or 'branch'", message)

    def test_unavailable_evidence_directory_fails_the_check(self) -> None:
        self.write_config(tests_config())
        config = load_config(self.repo)
        evidence_dir = self.base / "missing"
        with contextlib.redirect_stderr(io.StringIO()):
            result = checks._run_check(
                config.checks["tests"],
                workspace=checks._CheckWorkspace(root=self.repo, config=config, files=[], classes={}),
                destination=checks._CheckDestination(prefix="check: tests", evidence_dir=evidence_dir),
            )
        self.assertEqual((result.outcome, result.execution), ("error", "error"))
        self.assertIn("cannot create coverage data directory", result.reason or "")
        self.assertIn(str(evidence_dir / "data"), result.reason or "")


class StubAdapterTests(unittest.TestCase):
    def setUp(self) -> None:
        adapters._register_adapter(STUB)
        self.addCleanup(adapters._remove_adapter, "stub")
        temporary = tempfile.TemporaryDirectory(prefix="qg-stub-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / "a.py").write_text("VALUE = 1\n", encoding="utf-8")

    def config(self, text: str) -> policy.Config:
        (self.root / "quality-gate.toml").write_text(text, encoding="utf-8")
        return load_config(self.root)

    def run_stub_check(self, config: policy.Config, paths: list[str]) -> gate_result.CheckResult:
        return checks._run_check(
            config.checks["stub"],
            workspace=checks._CheckWorkspace(
                root=self.root, config=config, files=paths, classes=dict.fromkeys(paths, "python"),
            ),
            destination=checks._CheckDestination(prefix="check: stub", evidence_dir=self.root),
        )

    def test_adapter_context_requires_keyword_inventory(self) -> None:
        config = self.config(STUB_CONFIG)
        args: tuple[object, ...] = (
            self.root,
            config,
            config.checks["stub"],
            ["a.py"],
            {},
            "stub",
            {},
            self.root,
        )
        with self.assertRaisesRegex(TypeError, "inventory_files"):
            inspect.signature(adapters.AdapterContext).bind(*args)



    def test_only_exact_files_argument_expands_the_inventory(self) -> None:

        for argument, suite in (
            ("{files}", False),
            ("prefix={files}", False),
            ("{files}\n", False),
            ("{files}", True),
        ):
            with self.subTest(argument=argument, suite=suite):
                run = json.dumps([sys.executable, "-c", "print('Ran 1 test')", argument])
                config_text = STUB_CONFIG.replace('adapter = "stub"', 'adapter = "command"')
                config_text = config_text.replace(STUB_COUNT, f"run = {run}\n")
                if suite:
                    config_text += "\ntests_pattern = 'Ran ([0-9]+) test'\n"
                config = self.config(config_text)
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    result = self.run_stub_check(config, ["a.py"])
                    empty = self.run_stub_check(config, [])
                self.assertEqual(result.outcome, "pass", result.reason)
                expected = "a.py" if argument == "{files}" else argument
                self.assertEqual((result.diagnostics.argv or [])[-1], expected)
                if argument == "{files}":
                    self.assertIn("no files selected", empty.reason or "")
                else:
                    self.assertEqual(empty.outcome, "pass", empty.reason)

    def test_coverage_checks_keep_their_runtime_prerequisites(self) -> None:
        descriptor = dataclasses.replace(
            STUB, name="coverage-bridge", keys=("requires",), parse=parse_coverage_bridge,
        )
        adapters._register_adapter(descriptor)
        self.addCleanup(adapters._remove_adapter, descriptor.name)
        (self.root / "suite.el").touch()
        config = self.config(COVERAGE_CONFIG)
        scheduled = checks.needed_order(config, [config.checks["verify"]])
        for check in config.checks.values():
            if "crap" in check.evidence:
                self.assertIn(check.id, scheduled)
                for prerequisite in check.required:
                    self.assertLess(scheduled.index(prerequisite), scheduled.index(check.id))

    def _prior_seen_by_c(self, requirements: dict[str, tuple[str, ...]]) -> set[str]:
        seen: set[str] = set()

        def record_prior(context: adapters.AdapterContext) -> gate_result.CheckResult:
            if context.check.id == "c":
                seen.update(context.prior)
            return run_stub(context)

        configured = {
            name: dataclasses.replace(fixture_check(name, "stub", StubSpec(4)), required=required)
            for name, required in requirements.items()
        }
        inventory = stub_check_result(fixture_check(policy.Builtin.INVENTORY), 3)
        config = fixture_config(self.root, checks=configured)
        descriptor = dataclasses.replace(STUB, run=record_prior)
        workspace = checks.CheckInventory(
            root=self.root, config=config, files=["a.py"], classes={"a.py": "python"}, inventory_code=0,
        )
        with (
            mock.patch.dict(adapters.ADAPTERS, {"stub": descriptor}),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            checks.run_policy_checks(workspace=workspace, results=[inventory])
        return seen

    def test_prior_excludes_unrelated_checks(self) -> None:
        seen = self._prior_seen_by_c({"a": (), "b": (), "c": ("a",)})
        self.assertEqual(seen, {policy.Builtin.INVENTORY, "a"})

    def test_prior_includes_transitive_requirements(self) -> None:
        seen = self._prior_seen_by_c({"a": (), "b": ("a",), "unrelated": (), "c": ("b",)})
        self.assertEqual(seen, {policy.Builtin.INVENTORY, "a", "b"})

    def test_stub_is_parsed_run_and_displayed_through_the_registry(self) -> None:
        config = self.config(STUB_CONFIG)
        check = config.checks["stub"]
        self.assertEqual(check.spec, StubSpec(4))
        self.assertEqual(check.threshold, 0)

        result = self.run_stub_check(config, ["a.py"])
        self.assertEqual(result.outcome, "pass")
        self.assertEqual((result.tests_ran, result.tests_skipped), (4, 0))
        self.assertEqual(ratchet._display_number(2.5, check.descriptor), "2.50")

    def test_verification_uses_every_adapter_that_produces_tests(self) -> None:
        config = self.config(VERIFICATION_CONFIG)
        files = ["a.py"]
        classes = {"a.py": "python"}
        stub = checks._run_check(
            config.checks["stub"],
            workspace=checks._CheckWorkspace(root=self.root, config=config, files=files, classes=classes),
            destination=checks._CheckDestination(prefix="check: stub", evidence_dir=self.root),
        )
        verification = checks._run_check(
            config.checks["verification"],
            workspace=checks._CheckWorkspace(root=self.root, config=config, files=files, classes=classes),
            execution=checks._CheckExecution(prior={"stub": stub}),
            destination=checks._CheckDestination(prefix="check: verification", evidence_dir=self.root),
        )
        self.assertEqual(verification.outcome, "pass", verification.reason)
        self.assertTrue(verification.is_satisfied())
        self.assertIn(
            "tests:stub:skipped",
            [row["subject"] for row in report_rows(verification.to_json(), "findings")],
        )



    def test_any_adapter_can_report_its_tool_identity(self) -> None:
        config = self.config(STUB_CONFIG)
        result = run_stub(adapters.AdapterContext(
            self.root, config, config.checks["stub"], [], {}, "stub", {},
            self.root / "evidence", language_drivers=adapters.language_drivers(),
            inventory_files=[],
        ))
        self.assertNotIn("tool", result.to_json())
        result.tool = {"name": "fixture compiler", "version": "2.3"}
        document = result.to_json()
        self.assertEqual(document["tool"], result.tool)
        self.assertNotIn("emacs_version", document)








if __name__ == "__main__":
    unittest.main()
