"""One adapter descriptor drives parsing, running, display, direction and verification."""
from __future__ import annotations

import ast
import contextlib
import dataclasses
import hashlib
import importlib
import inspect
import io
import json
import re
import sys
import tempfile
import tokenize
import unittest
from collections.abc import Iterable, Iterator, Mapping, Sequence
from functools import partial
from pathlib import Path
from types import MappingProxyType, SimpleNamespace
from unittest import mock

from support import (
    BASE_CONFIG,
    GATE,
    FixtureCase,
    baseline_text,
    fixture_check,
    fixture_config,
    fixture_context,
    report_rows,
    report_value,
    stub_check_result,
    with_clones,
)
from support_adapters import (
    FLOOR_CONFIG,
    FLOOR_STUB,
    STUB_PROFILE_RULE,
    StubSpec,
    floor_entry_direction,
    parse_stub,
    run_stub,
)
from support_python_tests import tests_config

from quality_gate import (
    adapters,
    checks,
    clones,
    command,
    compat_shims,
    elisp_crap,
    elisp_lang,
    elisp_tests,
    files,
    gate_result,
    lint,
    mutation,
    policy,
    python_crap,
    python_lang,
    python_tests,
    ratchet,
    secrets,
    source_chars,
    speculative_generality,
    static_findings,
    swallowed_errors,
    trust,
    verification,
    worklist,
)
from quality_gate.adapter_core import occurrence_spec
from quality_gate.coverage_tool import CoverageMode
from quality_gate.adapters import _evaluate, _load_baseline, load_config
from quality_gate.runner import Diagnostics, RunResult

__all__ = ()

sys.path.insert(0, str(GATE))


STUB = adapters.AdapterDescriptor(
    "stub",
    ("count",),
    parse_stub,
    run_stub,
    runs_suite=False,
    measures="tree",
    display=lambda value: f"{value:.2f}",
    budget=lambda spec: 3,
    entry_direction=floor_entry_direction,
    layer="detail",
    profile_rule=STUB_PROFILE_RULE,
)


STUB_COUNT = """\
count = 4
reasons.count = "report four tests from the stub suite"
"""


STUB_CONFIG = """\
schema = 2

[code]
patterns = ["*.py"]
shebangs = []

[classes.python]
code = true
description = "Python source"
checks = ["stub"]

[checks.stub]
adapter = "stub"
tier = 1
enforcement = "enforced"
""" + STUB_COUNT


VERIFICATION_CONFIG = f"""\
schema = 2

[code]
patterns = ["*.py"]
shebangs = []

[classes.python]
code = true
description = "Python source"
checks = ["stub", "verification"]

[checks.stub]
adapter = "stub"
tier = 1
enforcement = "enforced"
{STUB_COUNT}
[checks.verification]
adapter = "verification"
tier = 1
enforcement = "enforced"
baseline = "verification.toml"
"""

COVERAGE_CONFIG = STUB_CONFIG.replace(
    'checks = ["stub"]', 'checks = ["python-measure", "elisp-measure"]',
).split("[checks.stub]")[0] + r"""
[checks.python-suite]
adapter = "tests"
tier = 1
enforcement = "enforced"
[checks.python-suite.python]
run = ["python3", "-m", "unittest"]
tests_pattern = 'Ran (\d+) tests'

[checks.python-measure]
adapter = "crap"
python = {}
tier = 1
enforcement = "enforced"
requires = "python-suite"

[checks.elisp-suite]
adapter = "tests"
tier = 1
enforcement = "enforced"
[checks.elisp-suite.lisp]
suite = "suite.el"

[checks.elisp-measure]
adapter = "crap"
lisp = {}
tier = 1
enforcement = "enforced"
requires = "elisp-suite"

[checks.bridge]
adapter = "coverage-bridge"
tier = 1
enforcement = "enforced"
requires = "elisp-measure"

[checks.verify]
adapter = "verification"
tier = 1
enforcement = "enforced"
requires = "bridge"
"""


def parse_coverage_bridge(
    raw: dict[str, object], _root: Path, path: Path, full_key: str,
) -> adapters.ParsedSpec:
    requires = policy.string(raw, "requires", path, f"{full_key}.requires")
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
        bound_adapters = {"tests": suites.ADAPTER, "crap": crap.ADAPTER}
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
        composition_callers = {"checks.py", "cli.py", "survey.py", "trust.py", "worklist.py"}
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
            "graph_evidence", "guidance", "json_input", "map_derived", "map_rows", "outline",
            "output_patterns",
            "payload", "policy",
            "ratchet", "regexrun", "runner", "shell_syntax", "static_findings", "survey", "tools", "trust",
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
tier = 1
enforcement = "enforced"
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
tier = 1
enforcement = "advisory"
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
tier = 1
enforcement = "enforced"
min_cross_module_changes = 1
reasons.min_cross_module_changes = "configure the retired check on main"
""")
        with self.assertRaisesRegex(
            policy.ConfigError, r"checks[.]x[.]adapter: expected one of .*got str 'change_hub'",
        ):
            load_config(self.repo)

    def test_swallowed_error_runner_reports_the_selected_file(self) -> None:
        name = "swallowed_errors"
        config_text = STUB_CONFIG.replace('adapter = "stub"', f'adapter = "{name}"')
        self.write_config(config_text.replace(STUB_COUNT, ""))
        path = "a.py"
        self.add_file(path, "try:\n    work()\nexcept:\n    pass\n")
        config = load_config(self.repo)
        classes = {path: "python"}
        context = adapters.AdapterContext(
            self.repo, config, config.checks["stub"], [path], classes, name, {}, self.repo,
            language_drivers=adapters.language_drivers(),
            inventory_files=[path],
        )
        result = swallowed_errors._run_swallowed_errors(context)
        self.assertEqual(result.outcome, "fail")
        self.assertEqual(result.reason, "a.py:3: python: bare except: pass")

        self.write_config(config_text.replace(STUB_COUNT, 'baseline = "baseline.toml"\n'))
        self.add_file("baseline.toml", baseline_text(
            [], check="stub", metric_version="swallowed-errors/1",
        ))
        config = load_config(self.repo)
        context = dataclasses.replace(context, config=config, check=config.checks["stub"])
        (self.repo / "baseline.toml").unlink()
        with contextlib.redirect_stderr(io.StringIO()):
            result = swallowed_errors._run_swallowed_errors(context)
        self.assertFalse(result.satisfied)
        self.assertIn("baseline.toml", result.reason or "")

    def crap_policy(self) -> policy.Config:
        text = COVERAGE_CONFIG.split("[checks.elisp-suite]")[0].replace(
            'checks = ["python-measure", "elisp-measure"]',
            'checks = ["python-measure", "other-measure", "verify"]',
        )
        self.write_config(text + r"""
threshold = 0

[classes.left]
code = true
description = "First CRAP selection"
checks = ["python-measure"]

[classes.right]
code = true
description = "Second CRAP selection"
checks = ["other-measure"]

[checks.other-suite]
adapter = "tests"
tier = 1
enforcement = "enforced"
[checks.other-suite.python]
run = ["python3", "-m", "unittest"]
tests_pattern = 'Ran (\d+) tests'

[checks.other-measure]
adapter = "crap"
python = {}
tier = 1
enforcement = "enforced"
requires = "other-suite"

[checks.verify]
adapter = "verification"
tier = 1
enforcement = "enforced"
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
        from quality_gate.languages import CrapSpec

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
                spec = config.checks[identifier].spec
                assert isinstance(spec, CrapSpec)
                analysis = analyses[spec.requires]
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
            name: check for name, check in config.checks.items() if policy.crap_language(check) != "python"
        })
        prior["python-measure"] = dataclasses.replace(
            prior["python-measure"], excluded_lines={"outside.py": (2,)},
        )
        measured = self.run_adapter(without_crap, "verify", classes, prior)
        self.assertIsNotNone(measured.ratchet, measured.reason)
        self.assert_no_cover_findings(measured, {})

    def assert_declarations(self, actual: Mapping[str, str], expected: Mapping[str, str]) -> None:
        self.assertEqual(set(actual), set(expected))
        self.assertEqual(list(actual), list(expected), "baseline declaration order")
        for identifier, value in expected.items():
            self.assertEqual(actual[identifier], value, identifier)

    def write_debt_policy(self, source: str, names: Mapping[str, str]) -> bytes:
        text = FLOOR_CONFIG.split("[checks.floor]")[0]
        declaration = FLOOR_CONFIG[FLOOR_CONFIG.index("[checks.floor]"):]
        for identifier, spelling in names.items():
            text += "\n" + declaration.replace("[checks.floor]", f"[checks.{identifier}]").replace(
                '"floor.toml"', json.dumps(spelling),
            )
            self.add_file(spelling, baseline_text([], check=identifier, metric_version="stub/1"))
        raw = (f"# {source}\n" + text).encode("utf-8")
        self.config_path.write_bytes(raw)
        return raw

    def debt_report(self, revision: str | None) -> tuple[int, str, str]:
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = worklist.command_debt(self.repo, revision, json_output=True)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_missing_policy_preserves_each_callers_diagnostic(self) -> None:
        self.config_path.unlink()
        with self.assertRaises(FileNotFoundError) as read_error:
            self.config_path.read_bytes()
        with self.assertRaises(policy.ConfigError) as load_error:
            load_config(self.repo)
        self.assertEqual(
            str(load_error.exception), f"{self.config_path}: expected a configuration file, got missing",
        )
        code, stdout, stderr = self.debt_report(None)
        self.assertEqual((code, stdout), (2, ""), stderr)
        self.assertEqual(
            stderr,
            f"debt: {self.config_path}: expected a readable configuration file, got {read_error.exception}\n",
        )

    def test_unreadable_policy_preserves_the_shared_diagnostic(self) -> None:
        self.config_path.unlink()
        self.config_path.mkdir()
        with self.assertRaises(IsADirectoryError) as read_error:
            self.config_path.read_bytes()
        expected = f"{self.config_path}: expected a readable configuration file, got {read_error.exception}"
        with self.assertRaises(policy.ConfigError) as load_error:
            load_config(self.repo)
        self.assertEqual(str(load_error.exception), expected)
        code, stdout, stderr = self.debt_report(None)
        self.assertEqual((code, stdout), (2, ""), stderr)
        self.assertEqual(stderr, f"debt: {expected}\n")

    def assert_debt_delegation(
        self, revision: str | None, raw: bytes, label: str, names: Mapping[str, str],
        reader_calls: Sequence[tuple[object, ...]],
    ) -> None:
        with (
            mock.patch.object(policy, "read_policy", wraps=policy.read_policy) as reader,
            mock.patch.object(policy, "decode_policy", wraps=policy.decode_policy) as decode,
            mock.patch.object(policy, "raw_baselines", wraps=policy.raw_baselines) as discover,
        ):
            code, stdout, stderr = self.debt_report(revision)
        self.assertEqual(code, 0, stderr)
        self.assertEqual(reader.call_args_list, reader_calls)
        self.assertEqual(reader.call_count, len(reader_calls))
        decode.assert_called_once_with(raw, label)
        discover.assert_called_once()
        rows = json.loads(stdout)["checks"]
        self.assertEqual([row["id"] for row in rows], list(names))
        self.assert_declarations({row["id"]: row["baseline"] for row in rows}, names)

    def test_policy_sources_share_decoding_and_preserve_baseline_declarations(self) -> None:
        revision_names = {"floor": "./rev//z.toml", "rev-only": "rev/./a.toml"}
        revision_raw = self.write_debt_policy("requested revision", revision_names)
        self.commit_all()
        sha = self.git("rev-parse", "HEAD").stdout.strip()
        trusted_names = {"floor": "./trusted//z.toml", "trusted-only": "trusted/./a.toml"}
        trusted_raw = self.write_debt_policy("trusted source", trusted_names)
        self.add_file("tools.lock.toml", "")
        self.commit_all()
        trusted_root = self.trusted_directory("HEAD")
        working_names = {"floor": "./current//z.toml", "current-only": "current/./a.toml"}
        working_raw = self.write_debt_policy("working tree", working_names)
        with (
            mock.patch.dict(adapters.ADAPTERS, {FLOOR_STUB.name: FLOOR_STUB}),
            mock.patch.object(policy, "read_policy", wraps=policy.read_policy) as reader,
            mock.patch.object(policy, "decode_policy", wraps=policy.decode_policy) as decode,
        ):
            config = load_config(self.repo)
            reader.assert_called_once_with(self.config_path)
            decode.assert_called_once_with(working_raw, str(self.config_path))
            self.assertEqual(list(config.checks), list(working_names))
            decode.reset_mock()
            with mock.patch.object(policy, "raw_baselines", wraps=policy.raw_baselines) as discover:
                prepared = trust.prepare_trust(self.repo, str(trusted_root), [])
                self.addCleanup(prepared.close)
            decode.assert_called_once_with(trusted_raw, f"{self.config_path} at {trusted_root}")
            discover.assert_called_once()
            self.assert_declarations(policy.raw_baselines(discover.call_args.args[0]), trusted_names)
            staged = prepared.rev_config.path.parent
            self.assertEqual(prepared.rev_config.path.read_bytes(), trusted_raw)
            self.assertEqual(
                {path.relative_to(staged).as_posix() for path in staged.rglob("*.toml")},
                {"quality-gate.toml", *(Path(name).as_posix() for name in trusted_names.values())},
            )
            for identifier, spelling in trusted_names.items():
                self.assertEqual(
                    prepared.rev_config.checks[identifier].baseline, staged / spelling, identifier,
                )
                self.assertEqual(
                    (staged / spelling).read_bytes(), (trusted_root / spelling).read_bytes(), identifier,
                )
            self.assert_debt_delegation(None, working_raw, str(self.config_path), working_names,
                                        [mock.call(self.config_path)])
            self.assert_debt_delegation(sha, revision_raw, f"{sha} ({sha}):quality-gate.toml",
                                        revision_names, [])

    def test_effective_policy_keeps_the_digest_of_the_bytes_decoded(self) -> None:
        trusted_raw = self.write_debt_policy("trusted source", {"floor": "./trusted//z.toml"})
        self.add_file("tools.lock.toml", "")
        self.commit_all()
        source = self.trusted_directory("HEAD")
        working_raw = self.write_debt_policy("working tree", {"floor": "./current//z.toml"})
        decode = policy.decode_policy

        def replace_after_decode(raw: bytes, label: str) -> policy.DecodedPolicy:
            decoded = decode(raw, label)
            self.config_path.write_bytes(working_raw + b"\n# changed after decoding\n")
            return decoded

        with mock.patch.dict(adapters.ADAPTERS, {FLOOR_STUB.name: FLOOR_STUB}):
            with mock.patch.object(policy, "decode_policy", side_effect=replace_after_decode) as decoder:
                config = load_config(self.repo)
            decoder.assert_called_once_with(working_raw, str(self.config_path))
            self.assertEqual(config.policy_sha256, hashlib.sha256(working_raw).hexdigest())
            self.config_path.write_bytes(working_raw)
            for allowed, effective in (([], trusted_raw), (["quality-gate.toml"], working_raw)):
                with self.subTest(allowed=allowed):
                    prepared = trust.prepare_trust(self.repo, str(source), allowed)
                    self.addCleanup(prepared.close)
                    self.assertEqual(prepared.config.policy_sha256, hashlib.sha256(effective).hexdigest())

    def test_raw_baselines_leave_malformed_declarations_to_validation(self) -> None:
        names = {"floor": "./baselines//floor.toml"}
        raw = self.write_debt_policy("raw declarations", names)
        raw = raw.replace(b"[checks.floor]", b"[checks]\nscalar = false\n\n[checks.floor]")
        raw += (
            b'\n[checks.invalid]\nadapter = "floor-stub"\ntier = 1\n'
            b'enforcement = "enforced"\ncount = 4\n'
            b'reasons.count = "report four tests from the invalid baseline fixture"\nbaseline = 42\n'
        )
        self.config_path.write_bytes(raw)
        document = policy.decode_policy(raw, str(self.config_path))
        self.assert_declarations(policy.raw_baselines(document), names)
        with self.assertRaisesRegex(policy.ConfigError, r"checks\.scalar"):
            load_config(self.repo)
        self.config_path.write_bytes(raw.replace(b"scalar = false\n", b""))
        with mock.patch.dict(adapters.ADAPTERS, {FLOOR_STUB.name: FLOOR_STUB}):
            with self.assertRaisesRegex(policy.ConfigError, r"checks\.invalid\.baseline"):
                load_config(self.repo)

    def test_invalid_policy_bytes_report_the_selected_source(self) -> None:
        for raw in (b"\xff", b"[invalid"):
            with self.subTest(raw=raw):
                self.config_path.write_bytes(raw)
                self.commit_all()
                sha = self.git("rev-parse", "HEAD").stdout.strip()
                trusted_root = self.trusted_directory(sha, name=f"trusted-{sha}")
                with self.assertRaises(policy.ConfigError) as invalid:
                    load_config(self.repo)
                self.assertIn(f"{self.config_path}: expected valid TOML", str(invalid.exception))
                with self.assertRaises(policy.UsageError) as usage:
                    trust.prepare_trust(self.repo, str(trusted_root), [])
                self.assertIn(
                    f"{self.config_path} at {trusted_root}: expected valid TOML", str(usage.exception),
                )
                labels = {None: str(self.config_path), sha: f"{sha} ({sha}):quality-gate.toml"}
                for revision, label in labels.items():
                    code, stdout, stderr = self.debt_report(revision)
                    self.assertEqual((code, stdout), (2, ""), stderr)
                    self.assertIn(f"{label}: expected valid TOML", stderr)

    def test_lint_uses_the_registered_driver(self) -> None:
        self.write_config(STUB_CONFIG.replace('adapter = "stub"', 'adapter = "lint"')
                          .replace(STUB_COUNT, ""))
        config = load_config(self.repo)
        driver = mock.Mock(return_value=[lint.Diagnostic("a.py", 3, "fixture", "a diagnostic")])
        registry = dict(adapters.language_drivers())
        registry["python"] = dataclasses.replace(registry["python"], lint=driver)
        with mock.patch.object(checks, "language_drivers", return_value=registry):
            result = self.run_adapter(config, "stub", {"a.py": "python"})
        driver.assert_called_once_with(self.repo, ["a.py"], config.checks["stub"].spec)
        self.assertEqual(result.outcome, "fail")
        self.assertEqual(report_value(result.measurement, "diagnostics"), [
            {"path": "a.py", "line": 3, "rule": "fixture", "message": "a diagnostic"},
        ])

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

    def test_descriptors_declare_their_result_facts(self) -> None:
        from support_crap import crap_descriptor

        self.assertEqual(
            {
                name for name, descriptor in adapters.ADAPTERS.items()
                if descriptor.reports_function_measurements
            },
            {"crap"},
        )
        self.assertEqual(
            {name for name in ("bash", "lisp", "python") if crap_descriptor(name).coverage_scored_functions},
            {"lisp", "python"},
        )
        self.assertEqual(
            {
                name: descriptor.relocatable_subject_family
                for name, descriptor in adapters.ADAPTERS.items()
                if descriptor.relocatable_subject_family is not None
            },
            {"untyped_interior": "untyped-interior", "variant_dispatch": "variant"},
        )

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

    def test_lint_registration(self) -> None:
        descriptor = adapters.ADAPTERS["lint"]
        assert descriptor.parse is not None
        parsed = descriptor.parse({}, GATE, GATE / "quality-gate.toml", "checks.lint")
        self.assertEqual(descriptor.layer, "detail")
        self.assertEqual(parsed.threshold, 0)
        self.assertIn("baseline", descriptor.keys)
        self.assertFalse(descriptor.runs_suite)
        self.assertEqual(descriptor.location_coverage, "complete")
        self.assertTrue({"elisp_compile", "elisp_checkdoc"}.isdisjoint(adapters.ADAPTERS))

    def test_source_finding_registration(self) -> None:
        for name, parser, layer, supports_baseline in (
            ("compat_shims", compat_shims._compat_shims_spec, "interface", True),
            ("speculative_generality", speculative_generality._speculative_generality_spec, "shape", False),
            ("swallowed_errors", swallowed_errors._swallowed_errors_spec, "detail", True),
        ):
            with self.subTest(adapter=name):
                descriptor = adapters.ADAPTERS[name]
                self.assertIs(descriptor.parse, parser)
                parsed = parser({}, GATE, GATE / "quality-gate.toml", f"checks.{name}")
                self.assertEqual(descriptor.layer, layer)
                self.assertEqual((parsed.threshold, parsed.evidence), (0, ("static",)))
                if supports_baseline:
                    self.assertIn("baseline", descriptor.allowed_keys())
                self.assertEqual(descriptor.direction_for_subject("sample.py", "min"), "max")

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
        self.assertEqual(occurrence, static_findings.Occurrence(
            "a.py", ("python", "bare except: pass", "handler"), (ratchet.Location("a.py", 3, 3),),
            dict(row.report()),
        ))
        self.assertEqual(occurrence.identity, moved.identity)

    def test_descriptor_has_no_language_version_fields(self) -> None:
        fields = {field.name for field in dataclasses.fields(adapters.AdapterDescriptor)}
        self.assertFalse({"minimum_emacs_version", "emacs_version", "minimum_python_version"} & fields)

    def test_fixed_or_configured_defaults_register_without_subject_rule(self) -> None:
        from quality_gate import adapter_core

        for default in (None, "max", "min"):
            with self.subTest(default=default), mock.patch.dict(adapters.ADAPTERS):
                descriptor = dataclasses.replace(
                    FLOOR_STUB,
                    default_direction=default, entry_direction=None,
                )
                self.assertIs(adapter_core.register_adapter(descriptor), descriptor)
                self.assertIs(adapters.adapter_for(descriptor.name), descriptor)
                self.assertEqual(descriptor.default_direction, default)
                for configured in ("max", "min"):
                    self.assertEqual(
                        descriptor.direction_for_subject("any-subject", configured),
                        default or configured,
                    )

    def test_shipped_adapters_register_unchanged(self) -> None:
        descriptors = tuple(adapters.ADAPTERS.values())
        with mock.patch.dict(adapters.ADAPTERS, clear=True):
            for descriptor in descriptors:
                with self.subTest(adapter=descriptor.name):
                    self.assertIs(adapters._register_adapter(descriptor), descriptor)
                    self.assertIs(adapters.adapter_for(descriptor.name), descriptor)
            self.assertEqual(adapters._adapter_names(), tuple(item.name for item in descriptors))
        self.assertEqual(adapters.ADAPTERS["command"].no_tests_hint, " (no tests_pattern)")
        self.assertTrue(adapters.ADAPTERS["tests"].parse_candidate_inputs)
        self.assertEqual(adapters.ADAPTERS["crap"].requires_adapter, "tests")
        self.assertEqual(adapters.ADAPTERS["clones"].failure_wording, "occurrences")
        self.assertEqual(adapters.ADAPTERS["clones"].subject_noun, "clone")
        self.assertIs(adapters.ADAPTERS["clones"].run, clones._run_clones)
        self.assertIs(adapters.ADAPTERS["source_chars"].run, source_chars._run_source_chars)
        self.assertIs(
            adapters.ADAPTERS["verification"].entry_direction, verification._verification_entry_direction,
        )
        self.assertIs(adapters.language_drivers()["lisp"].api_shape, elisp_lang.measure_api_shape)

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

    def test_invalid_metadata_is_rejected(self) -> None:
        descriptor = dataclasses.replace(STUB, name="unregistered-fixture")
        cases = [
            ("keys", ["count"]),
            ("keys", ("count", 42)),
            ("keys", ("count", "")),
            ("keys", ("count", " \t")),
            ("keys", ("count", "count")),
            *(("keys", ("count", key)) for key in policy.COMMON_CHECK_KEYS),
            ("budget", 10),
        ]
        for field, value in cases:
            with self.subTest(field=field, value=value):
                invalid = dataclasses.replace(descriptor)
                object.__setattr__(invalid, field, value)
                self.assert_rejected(invalid, field)

    def test_registration_leaves_the_budget_provider_unevaluated(self) -> None:
        def budget(spec: StubSpec) -> int:
            return spec.count

        provider = mock.Mock(wraps=budget)
        descriptor = dataclasses.replace(STUB, name="lazy-budget-fixture", budget=provider)
        with mock.patch.dict(adapters.ADAPTERS):
            self.assertIs(adapters._register_adapter(descriptor), descriptor)
            self.assertIs(adapters.adapter_for(descriptor.name), descriptor)
            provider.assert_not_called()

    def test_registration_refuses_an_unknown_subject_path_rule(self) -> None:
        descriptor = dataclasses.replace(STUB, name="subject-path-fixture")
        rule = "unknown-subject-path-rule"
        object.__setattr__(descriptor, "subject_path_rule", rule)
        with mock.patch.dict(adapters.ADAPTERS):
            self.assert_rejected(descriptor, rule)


class CheckDependencyTests(unittest.TestCase):
    def earlier(self) -> list[policy.CheckDef]:
        from support_crap import crap_descriptor

        return [
            dataclasses.replace(
                fixture_check(name, adapter), evidence=(evidence,),
                descriptor=crap_descriptor("python") if adapter == "crap" else adapters.adapter_for(adapter),
            )
            for name, adapter, evidence in (
                ("lint", "command", "static"),
                ("unit", "tests", "tests"),
                ("crap", "crap", "crap"),
                ("acceptance", "tests", "tests"),
            )
        ]

    def descriptor(self, *, requires_tests: bool) -> adapters.AdapterDescriptor:
        return adapters.AdapterDescriptor(
            "stub", (), parse_stub, run_stub, requires_tests=requires_tests,
            runs_suite=False,
            measures="tree",
            profile_rule=STUB_PROFILE_RULE,
        )

    def test_test_dependencies_use_the_configured_check(self) -> None:
        self.assertEqual(
            policy.test_check_dependencies("tests", self.earlier()),
            ["tests"],
        )

    def test_test_dependencies_take_each_earlier_test_producer(self) -> None:
        self.assertEqual(
            policy.test_check_dependencies(None, self.earlier()),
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
        descriptor = adapters.adapter_for("mutation")
        assert descriptor is not None
        required = adapters.AdapterDescriptor.required_checks(descriptor, "unit", self.earlier())
        self.assertEqual(required, ("unit",))
        self.assertEqual(adapters.AdapterDescriptor.required_checks(descriptor, None, self.earlier()), ())


class MutationAdapterTests(unittest.TestCase):
    def test_suite_paths_include_only_the_required_matching_language_suite(self) -> None:
        ert = elisp_tests.ElispTestsSpec("tests/suite.el", (), 10)
        required = (fixture_check("unit", "tests"), fixture_check("ert", "tests", ert))
        context = fixture_context()
        self.assertEqual(mutation._mutation_suite_paths(context, "lisp", required), {"tests/suite.el"})
        self.assertEqual(mutation._mutation_suite_paths(context, "python", required), set())
        self.assertEqual(mutation._mutation_suite_paths(context, "bash", required), set())

    def test_command_mutation_arguments_expand_files_and_pinned_tools(self) -> None:
        with mock.patch.object(mutation, "tool_binary", return_value=Path("/pinned/shfmt")) as binary:
            arguments = tuple(mutation._mutation_command_argument("{tool:shfmt}", []))
        self.assertEqual(arguments, ("/pinned/shfmt",))
        binary.assert_called_once_with("shfmt")
        self.assertEqual(
            tuple(mutation._mutation_command_argument("{files}", ["test.sh", "-odd.sh"])),
            ("test.sh", "./-odd.sh"),
        )
        self.assertEqual(tuple(mutation._mutation_command_argument("--plain", [])), ("--plain",))

    def test_required_mutation_command_rejects_an_unsupported_runner(self) -> None:
        check = fixture_check("unsupported", "tests")
        with self.assertRaisesRegex(policy.GateError, "check unsupported:.*has no mutation runner"):
            mutation._required_mutation_command(fixture_context(), check, [])

    def test_required_mutation_command_preserves_the_test_adapter_arguments(self) -> None:
        context = fixture_context()
        shell = fixture_check("shell", "command", command.CommandSpec(("sh", "{files}"), 5, None, None))
        arguments = mutation._required_mutation_command(context, shell, ["suite.sh"])
        self.assertEqual(arguments, ("sh", "suite.sh"))
        unit = python_tests.parse_spec(
            {"run": ["{python}", "-m", "unittest"], "tests_pattern": r"^Ran (\d+) tests?"},
            Path("quality-gate.toml"), "checks.unit",
        )
        check = fixture_check("unit", "tests", unit)
        with mock.patch.object(mutation, "tool_cache_dir", return_value=Path("/pinned/tools")):
            arguments = mutation._required_mutation_command(context, check, [])
        self.assertEqual(
            arguments, (sys.executable, "-I", "-B", "-X", "qg-tools-dir=/pinned/tools", "-m", "unittest"),
        )


class PythonTestsAdapterTests(FixtureCase):
    def test_invalid_run_argument_names_the_full_policy_key(self) -> None:
        with self.assertRaisesRegex(policy.ConfigError, r"checks\.tests\.run\[0\].*embedded NUL"):
            python_tests.parse_spec({"run": ["\0"]}, self.config_path, "checks.tests")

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

    def test_elisp_crap_uses_the_longest_inventory_path_for_baseline_subjects(self) -> None:
        selected_path = "lisp/calc.el"
        unselected_path = "lisp/calc.el:variant.el"
        context = adapters.AdapterContext(
            self.root,
            fixture_config(self.root),
            fixture_check(),
            [selected_path],
            {},
            "elisp-crap",
            {},
            self.root,
            language_drivers=adapters.language_drivers(),
            inventory_files=[selected_path, unselected_path],
        )
        selected = f"{selected_path}:compute"
        unselected = f"{unselected_path}:compute"
        entries = [ratchet.BaselineEntry(subject, 1, "reviewed") for subject in (selected, unselected)]
        domain = elisp_crap._domain(context, [selected_path], entries)
        self.assertEqual(domain.subjects, (selected,))

    def test_clone_baseline_sees_inventory_outside_the_planned_inputs(self) -> None:
        (self.root / "README.md").write_text("Fixture documentation.\n", encoding="utf-8")
        (self.root / "quality-gate-clones.toml").write_text(
            baseline_text([{
                "subject": "fp-present", "files": ["a.py", "README.md"], "reason": "reviewed",
            }]),
            encoding="utf-8",
        )
        config = self.config(with_clones())
        check = config.checks["clones"]
        classes = {"a.py": "python", "README.md": "doc"}
        measurement = clones._CloneMeasurement([], Diagnostics(), "completed")
        with (
            mock.patch.object(clones, "_measure_clones", return_value=measurement) as measure,
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            result = checks._run_check(
                check,
                workspace=checks._CheckWorkspace(
                    root=self.root, config=config, files=sorted(classes), classes=classes
                ),
                destination=checks._CheckDestination(prefix="check: clones", evidence_dir=self.root),
            )
        measure.assert_called_once()
        self.assertEqual(measure.call_args.args[1], {"a.py": "python"})
        self.assertEqual(result.resolved_baseline_entries, [])
        self.assertEqual(result.unmeasured_baseline_entries, ["fp-present"])

    def test_only_exact_files_argument_expands_the_inventory(self) -> None:
        import json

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
        config = fixture_config(self.root, checks=configured)
        inventory = stub_check_result(fixture_check(policy.INVENTORY), 3)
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
        self.assertEqual(seen, {policy.INVENTORY, "a"})

    def test_prior_includes_transitive_requirements(self) -> None:
        seen = self._prior_seen_by_c({"a": (), "b": ("a",), "unrelated": (), "c": ("b",)})
        self.assertEqual(seen, {policy.INVENTORY, "a", "b"})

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
        (self.root / "verification.toml").write_text(
            baseline_text(
                [{
                    "subject": "tests:stub:executed",
                    "bound": 4,
                    "reason": "stub floor",
                }],
                check="verification",
                metric_version="verification/1",
            ),
            encoding="utf-8",
        )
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
            "tests:stub:executed",
            [row["subject"] for row in report_rows(verification.to_json(), "findings")],
        )

    def test_built_in_adapter_without_a_baseline_accepts_no_entries(self) -> None:
        text = with_clones().replace(
            'baseline = "quality-gate-clones.toml"\n', ""
        )
        config = self.config(text)
        check = config.checks["clones"]
        self.assertIsNone(check.baseline)
        self.assertEqual(gate_result.load_check_baseline(check), [])

    def test_built_in_adapter_with_an_existing_baseline_loads_it(self) -> None:
        (self.root / "quality-gate-clones.toml").write_text(
            baseline_text(
                [{"subject": "fp1", "bound": 1, "reason": "reviewed"}]
            ),
            encoding="utf-8",
        )
        config = self.config(with_clones())
        entries = gate_result.load_check_baseline(config.checks["clones"])
        self.assertEqual(
            [(entry.subject, entry.bound, entry.reason) for entry in entries],
            [("fp1", 1, "reviewed")],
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

    def test_subject_labels_come_from_the_descriptor(self) -> None:
        for noun, existing, new in (
            ("", "existing", "added"),
            ("widget", "widget existing", "new widget added"),
        ):
            descriptor = dataclasses.replace(STUB, name=f"subject-{noun or 'empty'}", subject_noun=noun)
            adapters._register_adapter(descriptor)
            self.addCleanup(adapters._remove_adapter, descriptor.name)
            for adapter in (descriptor, descriptor.name):
                with self.subTest(noun=noun, adapter=adapter):
                    errors = io.StringIO()
                    with contextlib.redirect_stderr(errors):
                        result = _evaluate(
                            [
                                ratchet.Finding("existing", 2, "file:1"),
                                ratchet.Finding("added", 2, "file:2"),
                            ],
                            [ratchet.BaselineEntry("existing", 1, "accepted")],
                            threshold=0, enforcement="enforced", prefix="check: stub",
                            adapter=adapter, domain=ratchet.Domain.all(),
                        )
                    self.assertFalse(result.satisfied)
                    self.assertEqual(
                        errors.getvalue(),
                        f"check: stub: {existing}: value 2.00 exceeds threshold 0.00"
                        " and baseline bound 1.00 at file:1\n"
                        f"check: stub: {new}: value 2.00 exceeds threshold 0.00"
                        " at file:2\n",
                    )

    def test_findings_use_the_same_subject_direction_as_baseline_entries(self) -> None:
        entry = ratchet.BaselineEntry("tests:tests:executed", 4, "floor")
        finding = ratchet.Finding(
            "tests:tests:executed", 5, "test summary", kind="metric"
        )
        result = _evaluate(
            [finding],
            [entry],
            threshold=0,
            enforcement="enforced",
            prefix="check: verification",
            adapter="verification",
            domain=ratchet.Domain.all(),
        )
        self.assertEqual(result.entries[0].direction, "min")
        self.assertEqual(result.findings[0].direction, "min")
        self.assertFalse(result.findings[0].blocking)

        finding = ratchet.Finding(
            "not-a-test-subject", 5, "test summary", kind="executed"
        )
        result = _evaluate(
            [finding],
            [ratchet.BaselineEntry("not-a-test-subject", 4, "floor")],
            threshold=0,
            enforcement="enforced",
            prefix="check: verification",
            adapter="verification",
            domain=ratchet.Domain.all(),
        )
        self.assertEqual(result.entries[0].direction, "max")
        self.assertEqual(result.findings[0].direction, "max")
        self.assertTrue(result.findings[0].blocking)

    def test_descriptor_subject_rule_covers_floor_kind(self) -> None:
        entry = ratchet.BaselineEntry("floor-subject", 4, "floor")
        result = _evaluate(
            [ratchet.Finding("floor-subject", 5, "file:1", kind="floor")],
            [entry],
            threshold=0,
            enforcement="enforced",
            prefix="check: stub",
            adapter=STUB,
            domain=ratchet.Domain.all(),
        )
        self.assertEqual(result.findings[0].direction, "min")
        self.assertFalse(result.findings[0].blocking)

    def test_fixed_descriptor_default_drives_loading_and_evaluation(self) -> None:
        descriptor = dataclasses.replace(
            FLOOR_STUB, default_direction="min", entry_direction=None,
        )
        adapters._register_adapter(descriptor)
        self.addCleanup(adapters._remove_adapter, descriptor.name)
        path = self.root / "floor.toml"
        path.write_text(
            baseline_text(
                [{"subject": "anything", "bound": 4, "reason": "floor"}],
                check="floor", metric_version="stub/1",
            ),
            encoding="utf-8",
        )
        entries = _load_baseline(
            path, check_id="floor", metric_version="stub/1",
            adapter=descriptor, direction="max",
        )
        self.assertEqual(entries[0].direction, "min")
        result = _evaluate(
            [ratchet.Finding("anything", 3, "file:1")], entries,
            threshold=0, enforcement="enforced", prefix="check: floor",
            adapter=descriptor, domain=ratchet.Domain.all(), direction="max",
        )
        self.assertEqual(result.entries[0].direction, "min")
        self.assertEqual(result.findings[0].direction, "min")
        self.assertFalse(result.satisfied)

    def test_finding_without_entry_uses_the_subject_rule(self) -> None:
        result = _evaluate(
            [ratchet.Finding("floor-subject", 5, "file:1", kind="metric")], [],
            threshold=0, enforcement="enforced", prefix="check: stub",
            adapter=STUB, domain=ratchet.Domain.all(), direction="max",
        )
        self.assertEqual(result.findings[0].direction, "min")
        self.assertEqual(result.unmeasured, ["floor-subject"])
        self.assertFalse(result.satisfied)

    def test_prune_keeps_a_minimum_metric_at_its_measured_value(self) -> None:
        result = _evaluate(
            [ratchet.Finding("floor-subject", 5, "file:1", kind="floor")],
            [ratchet.BaselineEntry("floor-subject", 4, "floor")],
            threshold=0,
            enforcement="enforced",
            prefix="check: stub",
            adapter=STUB,
            domain=ratchet.Domain.all(),
        )
        self.assertEqual(result.findings[0].direction, "min")
        self.assertTrue(result.findings[0].covered_by_baseline)
        self.assertEqual(
            [entry.bound for entry in ratchet.pruned_entries(result)], [5]
        )


if __name__ == "__main__":
    unittest.main()
