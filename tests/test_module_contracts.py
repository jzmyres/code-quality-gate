"""Exercise declared module interfaces through the check command."""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import signal
import tomllib
import unittest
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import NotRequired, TypedDict, Unpack
from unittest import mock

from support import (
    BASE_CONFIG,
    GATE,
    FixtureCase,
    baseline_text,
    output,
    report_array,
    report_object,
    report_rows,
    report_text,
    report_value,
    with_clones,
)

from quality_gate import (
    checks,
    elisp_lang,
    files,
    module_graph,
    ratchet,
    runner,
    shell_syntax,
)
from quality_gate.adapters import load_config
from quality_gate.files import validate_inventory
from quality_gate.policy import CapabilityDef, GateError

__all__ = ()

MODULE_GRAPH_CHECK = """\
[checks.module-graph]
adapter = "module_graph"
tier = 1
enforcement = "enforced"
classes = ["python"]

"""
FIXTURE_MAP = """\
[modules.fixture]
files = ["*"]
entry_points = ["library/api.py"]
allowed_dependencies = []

"""
CONTRACT_MAP = """\
[modules.app]
files = ["app/*.py"]
entry_points = []
allowed_dependencies = ["library"]

[modules.library]
files = ["library/*.py"]
entry_points = ["library/z.py", "library/api.py"]
allowed_dependencies = []

"""
CONTRACT_CONFIG = BASE_CONFIG + MODULE_GRAPH_CHECK + CONTRACT_MAP
NO_ALLOWANCE = CONTRACT_CONFIG.replace('allowed_dependencies = ["library"]', "allowed_dependencies = []")
ENTRY_POINTS = ["library/api.py", "library/z.py"]
RESIDUAL_MAP = """\
[modules.fallback]
residual = true
entry_points = ["fallback/api.py"]
allowed_dependencies = ["library"]

"""


GRAPH_CHECKS = """[checks.graph]
adapter = "module_graph"
tier = 1
enforcement = "advisory"
classes = ["python"]

[checks.tree]
adapter = "module_graph"
classes = ["python"]
tier = 1
enforcement = "advisory"

"""
SCAN_CHECK = """[checks.scan]
adapter = "command"
tier = 1
enforcement = "enforced"
run = ["true", "{files}"]

"""

type _Report = dict[str, object]
type _Process = subprocess.CompletedProcess[str]


class _DependencyOptions(TypedDict):
    execution: module_graph.GraphExecution
    selection: NotRequired[module_graph._DependencyInputs]


def _expire_after[**Arguments, Result](
    operation: Callable[Arguments, Result],
) -> Callable[Arguments, Result]:
    def expire(*args: Arguments.args, **kwargs: Arguments.kwargs) -> Result:
        result = operation(*args, **kwargs)
        deadline = runner._check_deadline.get()
        assert deadline is not None
        deadline.started -= deadline.seconds
        return result

    return expire


def capability(*paths: str, name: str = "run-library", owner: str = "library") -> str:
    return f'\n[capabilities.{name}]\nowner = "{owner}"\nentry_points = {json.dumps(paths)}\n'


def contract_rows(check: _Report) -> list[_Report]:
    return [row for row in report_rows(check, "findings") if row.get("rule") in ratchet.MODULE_CONTRACT_RULES]


class DeclaredModuleGraphTests(FixtureCase):
    def test_module_cycle_reports_one_finding_with_file_witnesses(self) -> None:
        self.write_config(BASE_CONFIG + MODULE_GRAPH_CHECK + """
[modules.beta]
files = ["b.py"]
entry_points = ["b.py"]
allowed_dependencies = ["alpha"]

[modules.alpha]
files = ["a.py"]
entry_points = ["a.py"]
allowed_dependencies = ["beta"]
""")
        self.add_file("a.py", "import b\n")
        self.add_file("b.py", "import a\n")

        result, document = self.run_json("--only", "module-graph")
        self.assertEqual(result.returncode, 1, output(result))
        check = self.check_by_id(document, "module-graph")
        cycles = [row for row in report_rows(check, "findings")
                  if report_object(row, "measurement").get("rule") == "module-cycle"]
        self.assertEqual(len(cycles), 1, cycles)
        cycle, = cycles
        self.assertEqual(cycle["subject"], '["module-cycle","alpha","beta"]')
        self.assertEqual(report_array(cycle, "measurement", "component"), ["alpha", "beta"])
        self.assertEqual(report_rows(cycle, "locations"), [
            ratchet.Location(path, 1, 1).to_json() for path in ("a.py", "b.py")
        ])

        self.add_file("b.py", "")
        result, document = self.run_json("--only", "module-graph")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(report_rows(self.check_by_id(document, "module-graph"), "findings"), [])

    def test_open_interface_requires_multiple_owned_files(self) -> None:
        declarations = """\
[modules.single]
files = ["a.py"]
entry_points = ["a.py"]
allowed_dependencies = []

[modules."open"]
files = ["b.py", "c.py"]
entry_points = [
    "b.py",
    "c.py",
]
allowed_dependencies = []
"""
        graph_config = BASE_CONFIG + MODULE_GRAPH_CHECK
        config = graph_config + declarations
        self.write_config(config)
        for path in ("b.py", "c.py"):
            self.add_file(path, "")

        result, document = self.run_json("--only", "module-graph")
        check = self.check_by_id(document, "module-graph")
        findings = report_rows(check, "findings")
        self.assertEqual([row["subject"] for row in findings], ['["open-interface","open"]'])
        self.assertEqual(result.returncode, 1, output(result))
        finding, = findings
        self.assertEqual(report_object(finding, "measurement")["rule"], "open-interface")
        line = config.splitlines().index('[modules."open"]') + 1
        self.assertEqual(report_rows(finding, "locations"), [
            ratchet.Location("quality-gate.toml", line, line).to_json()
        ])

        self.add_file("graph.toml", '''check = "module-graph"
metric_version = "module-graph/4"
[[entry]]
subject = '["open-interface","open"]'
bound = 1
reason = "Existing fixture finding"
''')
        self.write_config(graph_config + 'baseline = "graph.toml"\n' + declarations)
        result, document = self.run_json("--only", "module-graph")
        self.assertEqual(result.returncode, 0, output(result))
        baselined, = report_rows(self.check_by_id(document, "module-graph"), "findings")
        self.assertTrue(baselined["covered_by_baseline"])

    def test_module_graph_lists_declared_structural_rules(self) -> None:
        self.write_config(BASE_CONFIG + MODULE_GRAPH_CHECK)
        result, document = self.run_json("--only", "module-graph")
        self.assertEqual(result.returncode, 0, output(result))
        check = self.check_by_id(document, "module-graph")
        rules = report_array(check, "measurement", "rules")
        self.assertTrue({"module-cycle", "open-interface"}.issubset(rules), rules)
        self.assertEqual(check["metric_version"], "module-graph/4")


class ShippedCapabilityTests(unittest.TestCase):
    def test_shipped_capability_ownership(self) -> None:
        sources = {
            path for rule in load_config(GATE).rules for path in GATE.glob(rule.pattern)
            if path.is_file() or path.is_symlink()
        }
        with tempfile.TemporaryDirectory(prefix="qg-shipped-policy-") as directory:
            repo = Path(directory)
            for source in sorted(sources):
                destination = repo / source.relative_to(GATE)
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(source, destination, follow_symlinks=False)

            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            subprocess.run(["git", "add", "-A", "-f"], cwd=repo, check=True)

            config = load_config(repo)
            survey = "quality_gate/survey.py"
            owners = [name for name, module in config.modules.items() if survey in module.files]
            self.assertEqual(owners, ["app"])
            self.assertIn(survey, config.modules["app"].entry_points)
            self.assertEqual(config.capabilities, {
                "run-quality-gate": CapabilityDef(owner="app", entry_points=("qg.py",)),
                "run-coverage-driver": CapabilityDef(
                    owner="python", entry_points=("quality_gate/covrun.py",),
                ),
            })
            paths, classes, violations = validate_inventory(repo, config)
            self.assertEqual(violations, [])
            _, findings = module_graph.resolve_ownership(
                config.modules, paths, classes.code_paths, config.capabilities.items(),
            )
            self.assertEqual(findings, [])


class GateModuleContractTests(FixtureCase):
    def configure_driver_boundary(self) -> None:
        self.write_config(BASE_CONFIG + MODULE_GRAPH_CHECK + """
[modules.core]
files = ["quality_gate/module_graph.py"]
entry_points = []
allowed_dependencies = []

[modules.driver]
files = ["quality_gate/python_lang.py"]
entry_points = ["quality_gate/python_lang.py"]
allowed_dependencies = []
""")
        self.add_file("quality_gate/python_lang.py", "measure = None\n")
        (self.repo / "a.py").unlink()
        self.git("add", "-A")

    def assert_core_driver_import_refused(self, statement: str, line: int) -> None:
        source = "quality_gate/module_graph.py"
        self.add_file(source, statement)
        result, document = self.run_json("--only", "module-graph")
        self.assertEqual(result.returncode, 1, output(result))
        finding, = contract_rows(self.check_by_id(document, "module-graph"))
        self.assertEqual(finding["failed_conditions"], ["dependency-not-allowed"])
        expected = module_graph.Edge(source, "quality_gate/python_lang.py", line)
        self.assertEqual(finding["edge"], expected.to_json())

    def test_core_cannot_import_language_driver(self) -> None:
        self.configure_driver_boundary()
        self.assert_core_driver_import_refused("from .python_lang import measure\n", 1)

    def test_core_cannot_dynamically_import_language_driver(self) -> None:
        self.configure_driver_boundary()
        for statement in (
            'from importlib import import_module\nimport_module(".python_lang", __package__)\n',
            'import importlib\nimportlib.import_module(name="quality_gate.python_lang")\n',
            'from importlib import import_module as load\nload(".python_lang", __package__)\n',
            'import importlib as library\nlibrary.import_module(name="quality_gate.python_lang")\n',
        ):
            with self.subTest(statement=statement):
                self.assert_core_driver_import_refused(statement, 2)

    def test_computed_dynamic_import_is_reported(self) -> None:
        self.configure_driver_boundary()
        source = "quality_gate/module_graph.py"
        self.add_file(source, 'from importlib import import_module as load\nname = "python_lang"\n'
                              'load(f".{name}", __package__)\n')
        result, document = self.run_json("--only", "module-graph")
        self.assertEqual(result.returncode, 1, output(result))
        finding, = contract_rows(self.check_by_id(document, "module-graph"))
        self.assertEqual((finding["rule"], finding["file"], finding["line"]),
                         ("module-extraction", source, 3))
        self.assertIn("dynamic import not measured", report_text(finding, "message"))

    def test_crap_measurement_modules_cannot_import_finding(self) -> None:
        languages = ("quality_gate/python_crap.py", "quality_gate/elisp_crap.py")
        self.assert_finding_import_refused(languages, "quality_gate/crap.py", "score", "Finding")

    def test_suite_runner_modules_cannot_import_finding(self) -> None:
        languages = ("quality_gate/python_tests.py", "quality_gate/elisp_tests.py")
        self.assert_finding_import_refused(
            languages, "quality_gate/test_results.py", "TestRecord", "FindingResult",
        )

    def assert_finding_import_refused(
        self, languages: tuple[str, ...], shared: str, protocol: str, finding: str
    ) -> None:
        (self.repo / "a.py").unlink()
        ratchet = "quality_gate/ratchet.py"
        paths = (*languages, ratchet, shared)
        shipped = tomllib.loads((GATE / "quality-gate.toml").read_text(encoding="utf-8"))["modules"]
        modules = {name: module for name, module in shipped.items() if set(paths) & set(module["files"])}
        config = BASE_CONFIG + MODULE_GRAPH_CHECK
        for name, module in modules.items():
            owned = [path for path in paths if path in module["files"]]
            entry_points = [path for path in owned if path in module["entry_points"]]
            dependencies = [name for name in module["allowed_dependencies"] if name in modules]
            config += (
                f"[modules.{name}]\n"
                f"files = {json.dumps(owned)}\n"
                f"entry_points = {json.dumps(entry_points)}\n"
                f"allowed_dependencies = {json.dumps(dependencies)}\n"
            )
        self.write_config(config)
        self.add_file(ratchet, f"class {finding}: pass\n")
        shared_import = ""
        if any(shared in module["files"] for module in modules.values()):
            self.add_file(shared, f"{protocol} = None\n")
            shared_import = f"from .{Path(shared).stem} import {protocol}\n"
        for path in languages:
            self.add_file(path, shared_import)
        self.git("add", "-A")

        result, document = self.run_json("--only", "module-graph")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(self.check_by_id(document, "module-graph")["findings"], [])

        for path in languages:
            self.add_file(path, shared_import + f"from .ratchet import {finding}\n")
        result, document = self.run_json("--only", "module-graph")
        self.assertEqual(result.returncode, 1, output(result))
        contract = self.check_by_id(document, "module-graph")
        refusals = {
            report_value(finding, "edge", "source"): finding["failed_conditions"]
            for finding in contract_rows(contract)
        }
        self.assertEqual(refusals, {path: ["dependency-not-allowed"] for path in languages})
        self.assertTrue(
            all(
                report_value(finding, "edge", "target") == ratchet
                for finding in contract_rows(contract)
            )
        )


@dataclass(frozen=True, kw_only=True)
class _CapabilityReference:
    source: str
    line: int
    target: str
    kind: str


class ModuleContractTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        (self.repo / "a.py").unlink()
        self.add_file("app/main.py", "import app.helper\nimport library.api\n")
        self.add_file("app/helper.py", "value = 1\n")
        self.add_file("library/api.py", "value = 2\n")
        self.add_file("library/private.py", "value = 3\n")
        self.add_file("library/z.py", "value = 4\n")
        self.write_config(CONTRACT_CONFIG)
        self.git("add", "-A")

    def test_module_graph_reports_module_interface_violation(self) -> None:
        self.write_config(BASE_CONFIG + MODULE_GRAPH_CHECK + CONTRACT_MAP)
        self.add_file("app/main.py", "import library.private\n")
        result, document = self.run_json("--only", "module-graph")
        check = self.check_by_id(document, "module-graph")
        self.assertIn("module-interface", [row.get("rule") for row in report_rows(check, "findings")])
        self.assertEqual(result.returncode, 1, output(result))

    def test_module_graph_checks_dependency_through_reexport(self) -> None:
        self.write_config(CONTRACT_CONFIG.replace(
            '"library/*.py"', '"library/api.py", "library/private.py", "library/z.py"',
        ).replace(
            'allowed_dependencies = []\n', 'allowed_dependencies = ["origin"]\n',
        ) + """\
[modules.origin]
files = ["library/origin.py"]
entry_points = ["library/origin.py"]
allowed_dependencies = []
""")
        self.add_file("app/main.py", "from library.api import n\n")
        self.add_file("library/api.py", "from .origin import n as n\n")
        self.add_file("library/origin.py", "n = 1\n")
        self.git("add", "-A")

        result, document = self.run_json("--only", "module-graph")
        check = self.check_by_id(document, "module-graph")
        self.assertEqual(contract_rows(check), [{
            "rule": "module-interface",
            "edge": {"source": "app/main.py", "target": "library/origin.py", "line": 1,
                     "kind": "import", "via": ["library/api.py"]},
            "source_module": "app",
            "target_module": "origin",
            "failed_conditions": ["dependency-not-allowed"],
            "permitted_entry_points": ["library/origin.py"],
        }])
        self.assertEqual(result.returncode, 1, output(result))

    def test_module_graph_baseline_refuses_module_interface_subject(self) -> None:
        config = BASE_CONFIG + MODULE_GRAPH_CHECK + CONTRACT_MAP
        self.write_config(config)
        metric = load_config(self.repo).checks["module-graph"].metric_version
        self.add_file("graph.toml", f"""check = "module-graph"
metric_version = "{metric}"
[[entry]]
subject = "module-interface"
bound = 1
reason = "fixture"
""")
        self.write_config(config.replace(
            'classes = ["python"]', 'classes = ["python"]\nbaseline = "graph.toml"',
        ))
        result, document = self.run_json("--only", "module-graph")
        check = self.check_by_id(document, "module-graph")
        self.assertIn("entry[0].subject", output(result))
        self.assertIn("module-interface", output(result))
        self.assertFalse(check["satisfied"])
        self.assertEqual(result.returncode, 1, output(result))

    def test_modules_require_module_graph(self) -> None:
        self.write_config(BASE_CONFIG + CONTRACT_MAP)
        result = self.run_qg_process("check")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("[modules]", result.stderr)
        self.assertIn("module-graph", result.stderr)

    def test_module_graph_classes_must_include_owned_files(self) -> None:
        self.add_file("library/entry.sh", "#!/bin/sh\n")
        config = CONTRACT_CONFIG.replace('files = ["library/*.py"]',
                                         'files = ["library/*.py", "library/entry.sh"]')
        self.write_config(config + """
[classes.shell]
code = true
description = "Shell scripts"
checks = ["smoke"]

[[rule]]
pattern = "*.sh"
class = "shell"
reason = "Shell source"
""")
        for identifier in ("module-graph", "smoke"):
            with self.subTest(identifier=identifier):
                result, document = self.run_json("--only", identifier)
                self.assertEqual(result.returncode, 2, output(result))
                error = report_text(document, "error")
                self.assertIn("checks.module-graph.classes", error)
                self.assertIn("missing library/entry.sh", error)

    def test_removed_module_contracts_table_is_refused(self) -> None:
        removed = '''
[checks.module-contracts]
adapter = "module_contracts"
tier = 1
enforcement = "enforced"
'''
        self.write_config(BASE_CONFIG + removed + CONTRACT_MAP)
        result = self.run_qg_process("check")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("checks.module-contracts", result.stderr)

    def contract(
        self, code: int, *args: str, stage: bool = True, env: dict[str, str] | None = None
    ) -> tuple[_Process, _Report, _Report]:
        if stage:
            self.git("add", "-A")
        result, document = self.run_json(*args, env=env)
        self.assertEqual(result.returncode, code, output(result))
        self.assertEqual(
            [row["id"] for row in report_rows(document, "checks")
             if row["id"] in ("inventory", "hygiene", "module-graph")],
            ["inventory", "hygiene", "module-graph"],
        )
        check = self.check_by_id(document, "module-graph")
        return result, document, {**check, "findings": contract_rows(check)}

    def assert_interface(
        self,
        result: _Process,
        finding: _Report,
        *,
        target: str,
        failed: list[str],
        permitted: list[str] = ENTRY_POINTS,
    ) -> None:
        self.assertEqual(finding, {
            "rule": "module-interface",
            "edge": {"source": "app/main.py", "line": 2, "target": target, "kind": "import"},
            "source_module": "app",
            "target_module": "library",
            "failed_conditions": failed,
            "permitted_entry_points": permitted,
        })
        for text in ("module-interface", f"app/main.py:2 -> {target} (import)", "app -> library",
                     *failed, f"permitted entry points: {json.dumps(permitted)}"):
            self.assertIn(text, result.stderr)

    def test_accepts_intra_module_private_and_cross_module_public_edges(self) -> None:
        _, _, check = self.contract(0)
        self.assertEqual(report_rows(check, "findings"), [])
        self.assertEqual(check["budget_seconds"], 600)

    def test_rejects_forbidden_src_layout_import(self) -> None:
        target = "src/pkg/runtime/api.py"
        (self.repo / "src/pkg").mkdir(parents=True)
        (self.repo / "library").rename(self.repo / "src/pkg/runtime")
        self.add_file("app/main.py", "import app.helper\nfrom pkg.runtime import api as service\n")
        config = NO_ALLOWANCE.replace("library/", "src/pkg/runtime/")
        self.write_config('python_import_roots = ["src"]\n' + config)
        result, _, check = self.contract(1)
        finding, = report_rows(check, "findings")
        self.assert_interface(
            result, finding, target=target,
            failed=["dependency-not-allowed"], permitted=[target, "src/pkg/runtime/z.py"],
        )

    def test_map_alone_requires_module_graph(self) -> None:
        self.write_config(NO_ALLOWANCE.replace(MODULE_GRAPH_CHECK, ""))
        self.add_file("orphan.py", "value = 0\n")
        self.git("add", "-A")
        result = self.run_qg_process("check", "--json")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("[modules]", result.stderr)
        self.assertIn("module-graph", result.stderr)

    def test_enabled_check_rejects_missing_map_and_unknown_dependencies(self) -> None:
        for config, diagnostic in (
            (CONTRACT_CONFIG.replace('enforcement = "enforced"\nclasses',
                                     'enforcement = "advisory"\nclasses'),
             "checks.module-graph.enforcement: expected enforced, got 'advisory'"),
            (CONTRACT_CONFIG.replace('["library"]', '["absent"]'),
             "modules.app.allowed_dependencies[0]: expected a declared module, got unknown module 'absent'"),
        ):
            with self.subTest(diagnostic=diagnostic):
                self.write_config(config)
                result = self.run_qg_process("check")
                self.assertEqual(result.returncode, 2, output(result))
                self.assertIn(f"{self.config_path}: {diagnostic}", result.stderr)

    def test_malformed_capability_policy_is_a_configuration_error(self) -> None:
        table = "\n[capabilities.run-library]\n"
        owner = 'owner = "library"\n'
        entry_points = 'entry_points = ["library/api.py"]\n'
        key = "capabilities.run-library"
        for declaration, diagnostic in (
            ("\ncapabilities = []\n", "capabilities"),
            ("\n[capabilities]\nrun-library = false\n", key),
            ('\n[capabilities."   "]\n' + owner + entry_points, "capabilities.   "),
            ('\n[capabilities.""]\n' + owner + entry_points, "capabilities."),
            (table + entry_points, f"{key}.owner"),
            (table + owner, f"{key}.entry_points"),
            (table + owner + entry_points + "extra = true\n", f"{key}.extra"),
            (table + 'owner = ["library"]\n' + entry_points, f"{key}.owner"),
            (table + 'owner = " "\n' + entry_points, f"{key}.owner"),
            (table + 'owner = "missing"\n' + entry_points, f"{key}.owner"),
            (table + owner + 'entry_points = "library/api.py"\n', f"{key}.entry_points"),
            (table + owner + "entry_points = [1]\n", f"{key}.entry_points[0]"),
            (capability(), f"{key}.entry_points"),
            (capability("library/api.py", "library/api.py"), f"{key}.entry_points[1]"),
        ):
            with self.subTest(declaration=declaration):
                config = (declaration + CONTRACT_CONFIG if diagnostic == "capabilities"
                          else CONTRACT_CONFIG + declaration)
                self.write_config(config)
                self.assert_capability_config_error(diagnostic)

    def assert_capability_config_error(self, key: str) -> None:
        result = self.run_qg_process("check")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn(f"{self.config_path}: {key}:", result.stderr)

    def test_capability_paths_must_be_exact_and_canonical(self) -> None:
        for path in ("", "/library/api.py", "library/./api.py", "library/../api.py", "library//api.py",
                     "library/api.py/", "library/api\0.py", "library/*.py", "library/?.py", "library/[a].py"):
            with self.subTest(path=path):
                self.write_config(CONTRACT_CONFIG + capability(path))
                self.assert_capability_config_error("capabilities.run-library.entry_points[0]")

    def test_only_nonempty_capabilities_require_the_contract_check(self) -> None:
        config = BASE_CONFIG
        for declaration in ("", "\n[capabilities]\n"):
            with self.subTest(declaration=declaration):
                self.write_config(config + declaration)
                self.assertEqual(load_config(self.repo).capabilities, {})
                result = self.run_qg_process("check")
                self.assertEqual(result.returncode, 0, output(result))
        self.write_config(config + capability("library/api.py"))
        self.assert_capability_config_error("capabilities")

    def test_explicit_contract_selection_runs_once_with_builtins(self) -> None:
        self.write_config(NO_ALLOWANCE)
        _, document, check = self.contract(1, "--only", "module-graph")
        self.assertEqual(document["selected"], ["module-graph"])
        self.assertEqual(len(report_rows(document, "checks")), 3)
        self.assertEqual(report_rows(check, "findings")[0]["failed_conditions"], ["dependency-not-allowed"])

    def test_extraction_uses_the_resolved_ownership_map(self) -> None:
        config = load_config(self.repo)
        files, classes, violations = validate_inventory(self.repo, config)
        self.assertEqual(violations, [])
        owners, findings = module_graph.resolve_ownership(
            config.modules, files, classes.code_paths, config.capabilities.items(),
        )
        self.assertEqual(findings, [])
        self.assertEqual(owners, {
            "app/helper.py": "app",
            "app/main.py": "app",
            "library/api.py": "library",
            "library/private.py": "library",
            "library/z.py": "library",
        })
        self.assertIn("README.md", files)
        self.assertNotIn("README.md", owners)
        with mock.patch.object(module_graph, "_extract_graph", wraps=module_graph._extract_graph) as extract:
            _, _, check = self.contract(0, "--only", "module-graph")
        extract.assert_called_once()
        context, source_kinds, _ = extract.call_args.args
        self.assertCountEqual(context.inventory_files, files)
        self.assertCountEqual(source_kinds, owners)
        self.assertEqual(check["findings"], [])
        self.assertEqual(report_value(check, "measurement", "modules"), sorted(owners))
        self.assertEqual(report_value(check, "measurement", "owners"), owners)

    def test_edge_kind_is_part_of_deduplication_and_ordering(self) -> None:
        config = load_config(self.repo)
        owners, findings = module_graph.resolve_ownership(
            config.modules, ("app/main.py", *ENTRY_POINTS, "library/private.py"),
            frozenset(("app/main.py", *ENTRY_POINTS, "library/private.py")),
        )
        self.assertEqual(findings, [])
        target = "library/private.py"
        path_load = module_graph.Edge("app/main.py", target, 1, "path-load")
        imported = module_graph.Edge("app/main.py", target, 1, "import")
        edges = [path_load, imported, path_load]
        interface_findings = module_graph._module_interface_findings(config.modules, owners, edges)
        self.assertEqual(interface_findings, [
            module_graph._InterfaceFinding(
                rule="module-interface", edge=edge.to_json(), source_module="app", target_module="library",
                failed_conditions=["target-not-entry-point"], permitted_entry_points=ENTRY_POINTS,
            )
            for edge in (imported, path_load)
        ])

    def assert_capability_finding(
        self, result: _Process, finding: _Report, *, reference: _CapabilityReference
    ) -> None:
        source = reference.source
        line = reference.line
        target = reference.target
        kind = reference.kind
        message = "capability 'run-library' can only be invoked by its owner 'library'"
        self.assertEqual(finding, {
            "rule": "capability-owner", "file": source, "line": line, "capability": "run-library",
            "owner": "library", "source_module": "app", "message": message,
            "edge": {"source": source, "target": target, "line": line, "kind": kind},
        })
        diagnostic = f"module-graph: capability-owner: {source}:{line}: {message}"
        self.assertIn(diagnostic, result.stderr.splitlines())

    def test_resolved_python_path_loaders_enforce_capability_ownership(self) -> None:
        target = "library/api.py"
        self.write_config(CONTRACT_CONFIG + capability(target))
        for statement, call in (
            ("import runpy", 'runpy.run_path("../library/./api.py")'),
            ("import importlib.util", 'importlib.util.spec_from_file_location("api", "../library/api.py")'),
        ):
            with self.subTest(call=call):
                self.add_file("app/main.py", f"{statement}\n\n{call}\n")
                result, _, check = self.contract(1)
                finding, = report_rows(check, "findings")
                self.assert_capability_finding(
                    result,
                    finding,
                    reference=_CapabilityReference(
                        source="app/main.py", line=3, target=target, kind="path-load"
                    ),
                )

    def test_capability_and_interface_violations_are_both_reported(self) -> None:
        target = "library/private.py"
        self.write_config(CONTRACT_CONFIG + capability(target))
        self.add_file("app/main.py", 'import runpy\nrunpy.run_path("../library/private.py")\n')
        result, _, check = self.contract(1)
        interface, ownership = report_rows(check, "findings")
        self.assertEqual(interface["rule"], "module-interface")
        self.assertEqual(interface["failed_conditions"], ["target-not-entry-point"])
        self.assertEqual(interface["edge"], ownership["edge"])
        self.assert_capability_finding(
            result,
            ownership,
            reference=_CapabilityReference(source="app/main.py", line=2, target=target, kind="path-load"))

    def test_unchanged_capability_violation_blocks_only_and_base_runs(self) -> None:
        target = "library/api.py"
        self.write_config(CONTRACT_CONFIG + capability(target))
        self.add_file("app/main.py", 'import runpy\nrunpy.run_path("../library/api.py")\n')
        self.commit_all()
        for args in (("--only", "module-graph"), ("--base", "HEAD"),
                     ("--only", "module-graph", "--base", "HEAD")):
            with self.subTest(args=args):
                result, document, check = self.contract(1, *args)
                if "--base" in args:
                    self.assertEqual(document["changed_paths"], [])
                finding, = report_rows(check, "findings")
                self.assert_capability_finding(
                    result,
                    finding,
                    reference=_CapabilityReference(
                        source="app/main.py", line=2, target=target, kind="path-load"
                    ),
                )

    def test_owner_calls_imports_and_undeclared_or_unresolved_targets_are_allowed(self) -> None:
        self.write_config(CONTRACT_CONFIG + capability("library/api.py", "library/private.py"))
        self.add_file(
            "library/z.py", 'import runpy\nrunpy.run_path("private.py")\nrunpy.run_path("api.py")\n',
        )
        self.add_file("app/main.py", 'import library.api\nimport runpy\nrunpy.run_path("../library/z.py")\n'
                      'path = "../library/api.py"\nrunpy.run_path(path)\n')
        _, _, check = self.contract(0)
        self.assertEqual(report_rows(check, "findings"), [])

    def test_multiple_capability_paths_and_shared_paths_produce_distinct_findings(self) -> None:
        self.write_config(CONTRACT_CONFIG + capability("library/z.py", name="also-run")
                          + capability("library/z.py", "library/api.py"))
        self.add_file("app/main.py", 'import runpy\nrunpy.run_path("../library/z.py")\n'
                      'runpy.run_path("../library/api.py")\n')
        _, _, check = self.contract(1)
        self.assertEqual(
            [
                (row["line"], report_value(row, "edge", "target"), row["capability"])
                for row in report_rows(check, "findings")
            ],
            [
                (2, "library/z.py", "also-run"),
                (2, "library/z.py", "run-library"),
                (3, "library/api.py", "run-library"),
            ],
        )

    def test_capability_finding_order_and_deduplication_include_edge_kind_and_capability(self) -> None:
        self.write_config(CONTRACT_CONFIG + capability("library/z.py", "library/api.py")
                          + capability("library/api.py", name="also-run"))
        config = load_config(self.repo)
        source, api, other = "app/main.py", "library/api.py", "library/z.py"
        owners = {source: "app", "app/helper.py": "app", api: "library", other: "library"}
        execute = module_graph.Edge(source, api, 1, "execute")
        edges = [
            module_graph.Edge(source, other, 1, "execute"), module_graph.Edge(source, api, 2, "execute"),
            module_graph.Edge(source, api, 1, "source"), execute, execute,
            module_graph.Edge("app/helper.py", api, 9, "execute"),
        ]
        expected = [
            ("app/helper.py", 9, api, "execute", "also-run"),
            ("app/helper.py", 9, api, "execute", "run-library"),
            (source, 1, api, "execute", "also-run"), (source, 1, api, "execute", "run-library"),
            (source, 1, api, "source", "also-run"), (source, 1, api, "source", "run-library"),
            (source, 1, other, "execute", "run-library"),
            (source, 2, api, "execute", "also-run"), (source, 2, api, "execute", "run-library"),
        ]
        for calls in (edges, list(reversed(edges))):
            findings = module_graph._capability_findings(config.capabilities, owners, calls)
            self.assertEqual(
                [
                    (
                        row["file"],
                        row["line"],
                        report_value(row, "edge", "target"),
                        report_value(row, "edge", "kind"),
                        row["capability"],
                    )
                    for row in findings
                ],
                expected,
            )

    def test_rejects_an_allowed_dependency_on_a_private_file(self) -> None:
        self.add_file("app/main.py", "import app.helper\nimport library.private\n")
        result, _, check = self.contract(1)
        finding, = report_rows(check, "findings")
        self.assert_interface(result, finding, target="library/private.py", failed=["target-not-entry-point"])

    def test_rejects_a_public_target_without_a_dependency_allowance(self) -> None:
        self.write_config(NO_ALLOWANCE)
        result, _, check = self.contract(1, "--only", "module-graph")
        finding, = report_rows(check, "findings")
        self.assert_interface(result, finding, target="library/api.py", failed=["dependency-not-allowed"])

    def test_reports_both_failures_and_empty_entry_points(self) -> None:
        self.write_config(NO_ALLOWANCE.replace(
            'entry_points = ["library/z.py", "library/api.py"]', "entry_points = []",
        ))
        result, _, check = self.contract(1)
        finding, = report_rows(check, "findings")
        self.assert_interface(result, finding, target="library/api.py", permitted=[],
                              failed=["dependency-not-allowed", "target-not-entry-point"])

    def test_preserves_distinct_edges_when_the_diagnostic_tail_truncates(self) -> None:
        self.add_file("app/main.py", "import library.private, library.private\n" * 45)
        result, _, check = self.contract(1)
        self.assertTrue(report_value(check, "diagnostics", "output_truncated"))
        self.assertNotIn("app/main.py:1 ->", report_text(check, "diagnostics", "output_tail"))
        self.assertIn("app/main.py:1 ->", result.stderr)
        self.assertEqual(
            [report_value(row, "edge", "line") for row in report_rows(check, "findings")], list(range(1, 46))
        )
        self.assertTrue(all(
            row["failed_conditions"] == ["target-not-entry-point"] for row in report_rows(check, "findings")
        ))

    def assert_map_failure(self, *, stage: bool = True) -> tuple[_Process, list[_Report]]:
        with mock.patch.object(module_graph, "_module_interface_findings") as evaluate:
            result, document, check = self.contract(1, stage=stage)
        evaluate.assert_not_called()
        self.assertTrue(self.check_by_id(document, "inventory")["satisfied"])
        self.assertEqual(check["budget_seconds"], 600)
        return result, report_rows(check, "findings")

    def test_staged_code_outside_modules_fails_independently_of_inventory(self) -> None:
        self.add_file("orphan.py", "value = 0\n")
        result, findings = self.assert_map_failure()
        self.assertIn(
            "module-graph: uncovered-file: orphan.py: no declared module owner",
            result.stderr.splitlines(),
        )
        finding, = findings
        self.assertEqual((finding["rule"], finding["file"]), ("uncovered-file", "orphan.py"))

    def test_untracked_nonignored_code_outside_modules_fails(self) -> None:
        self.add_file("orphan.py", "value = 0\n")
        self.assertEqual(self.git("ls-files", "orphan.py").stdout, "")
        result, findings = self.assert_map_failure(stage=False)
        self.assertIn(
            "module-graph: uncovered-file: orphan.py: no declared module owner",
            result.stderr.splitlines(),
        )
        self.assertEqual(findings[0]["file"], "orphan.py")

    def test_uncovered_non_utf8_path_is_retained_in_the_finding(self) -> None:
        path = "orphan\udcff.py"
        self.add_file(path, "value = 0\n")
        _, _, check = self.contract(1)
        self.assertEqual(report_rows(check, "findings")[0]["file"], path)
        self.assertIn(r"orphan\udcff.py", report_text(check, "diagnostics", "output_tail"))

    def test_distinct_owners_are_reported_in_sorted_order(self) -> None:
        self.write_config(CONTRACT_CONFIG.replace(
            'files = ["library/*.py"]', 'files = ["library/*.py", "app/*.py"]',
        ))
        result, findings = self.assert_map_failure()
        self.assertIn("app/main.py: multiple module owners: app, library", result.stderr)
        self.assertEqual([row["file"] for row in findings], ["app/helper.py", "app/main.py"])
        self.assertTrue(all(row["owners"] == ["app", "library"] for row in findings))

    def test_residual_owns_unclaimed_code_from_inventory(self) -> None:
        config = (CONTRACT_CONFIG + RESIDUAL_MAP).replace(
            'allowed_dependencies = ["library"]', 'allowed_dependencies = ["library", "fallback"]', 1,
        ).replace('patterns = ["*.py",', 'patterns = ["*.lua", "*.py",')
        config += '\n[[rule]]\npattern = "*.lua"\nclass = "python"\nreason = "Lua source"\n'
        self.write_config(config + capability("fallback/api.py", owner="fallback"))
        self.add_file("app/main.py", "import fallback.api\n")
        self.add_file("fallback/api.py", "import library.api\n")
        self.add_file(".gitignore", "ignored.py\n")
        self.git("add", "-A")
        self.add_file("fallback/data.lua", "return 1\n")
        self.add_file("ignored.py", "value = 2\n")
        policy = load_config(self.repo)
        paths, classes, violations = validate_inventory(self.repo, policy)
        owners, findings = module_graph.resolve_ownership(
            policy.modules, paths, classes.code_paths, policy.capabilities.items(),
        )
        self.assertEqual(violations, [])
        self.assertEqual(findings, [])
        self.assertEqual(owners, {
            "app/helper.py": "app",
            "app/main.py": "app",
            "fallback/api.py": "fallback",
            "fallback/data.lua": "fallback",
            "library/api.py": "library",
            "library/private.py": "library",
            "library/z.py": "library",
        })
        _, _, check = self.contract(0, stage=False)
        self.assertEqual(report_rows(check, "findings"), [])

    def test_residual_preserves_unused_patterns_and_explicit_overlap(self) -> None:
        self.add_file("fallback/api.py", "value = 0\n")
        self.write_config((CONTRACT_CONFIG + RESIDUAL_MAP).replace(
            'files = ["library/*.py"]', 'files = ["library/*.py", "app/main.py", "missing/*.py"]',
        ))
        _, findings = self.assert_map_failure()
        unused, overlap = findings
        self.assertEqual((unused["rule"], unused["pattern"]), ("unused-pattern", "missing/*.py"))
        self.assertEqual((overlap["rule"], overlap["file"], overlap["owners"]),
                         ("ambiguous-ownership", "app/main.py", ["app", "library"]))

    def test_residual_entry_points_require_owned_code(self) -> None:
        config = (CONTRACT_CONFIG + RESIDUAL_MAP).replace(
            'entry_points = ["fallback/api.py"]', 'entry_points = ["README.md", "app/main.py"]',
        )
        self.write_config(config + capability("library/api.py", owner="fallback"))
        _, findings = self.assert_map_failure()
        self.assertEqual([(row["key"], row["reason"]) for row in findings], [
            ("modules.fallback.entry_points[0]", "not an inventoried code file"),
            ("modules.fallback.entry_points[1]", "owned by app"),
            ("capabilities.run-library.entry_points[0]", "owned by library"),
        ])

    def test_residual_enforces_dependencies_private_targets_and_capabilities_with_empty_diff(self) -> None:
        config = (CONTRACT_CONFIG + RESIDUAL_MAP).replace(
            'allowed_dependencies = ["library"]', 'allowed_dependencies = ["library", "fallback"]', 1,
        )
        self.write_config(config + capability("fallback/api.py", name="run-api", owner="fallback"))
        self.add_file(
            "app/main.py", 'import runpy\nimport fallback.private\nrunpy.run_path("../fallback/api.py")\n',
        )
        self.add_file("fallback/api.py", "import app.helper\n")
        self.add_file("fallback/private.py", "value = 0\n")
        self.commit_all()
        _, document, check = self.contract(1, "--only", "module-graph", "--base", "HEAD")
        self.assertEqual(document["changed_paths"], [])
        private_target, undeclared_dependency, capability_owner = report_rows(check, "findings")
        self.assertEqual(private_target["rule"], "module-interface")
        self.assertEqual(private_target["failed_conditions"], ["target-not-entry-point"])
        self.assertEqual(private_target["target_module"], "fallback")
        self.assertEqual(undeclared_dependency["rule"], "module-interface")
        self.assertEqual(undeclared_dependency["failed_conditions"],
                         ["dependency-not-allowed", "target-not-entry-point"])
        self.assertEqual(undeclared_dependency["source_module"], "fallback")
        self.assertEqual(capability_owner["rule"], "capability-owner")
        self.assertEqual((capability_owner["owner"], capability_owner["source_module"]), ("fallback", "app"))

    def test_patterns_may_overlap_within_a_module(self) -> None:
        self.write_config(CONTRACT_CONFIG.replace(
            'files = ["app/*.py"]', 'files = ["app/*.py", "app/main.py"]',
        ))
        self.contract(0)

    def test_patterns_must_match_code_and_are_case_sensitive(self) -> None:
        self.write_config(CONTRACT_CONFIG.replace(
            'files = ["app/*.py"]', 'files = ["app/*.py", "README.md", "APP/*.py"]',
        ))
        result, findings = self.assert_map_failure()
        for index, pattern in enumerate(("README.md", "APP/*.py"), 1):
            key = f"modules.app.files[{index}]"
            self.assertIn(
                f"module-graph: unused-pattern: {key}: pattern {pattern!r}"
                " matches no inventoried code file",
                result.stderr.splitlines(),
            )
            self.assertEqual(findings[index - 1]["key"], key)
            self.assertEqual(findings[index - 1]["module"], "app")

    def test_entry_points_must_exist_be_code_and_have_the_declared_owner(self) -> None:
        self.write_config(CONTRACT_CONFIG.replace(
            "entry_points = []", 'entry_points = ["missing.py", "README.md", "library/api.py"]', 1,
        ))
        result, findings = self.assert_map_failure()
        self.assertEqual([row["rule"] for row in findings], ["invalid-entry-point"] * 3)
        for row, reason in zip(findings, ("absent from inventory", "not an inventoried code file",
                                          "owned by library"), strict=True):
            self.assertEqual(row["module"], "app")
            self.assertEqual(row["reason"], reason)
            self.assertIn(f"{row['key']}: {row['file']}: {reason}", result.stderr)

    def test_entry_points_require_a_unique_owner(self) -> None:
        self.add_file("orphan.py", "value = 0\n")
        self.write_config(CONTRACT_CONFIG.replace(
            "entry_points = []", 'entry_points = ["orphan.py", "app/main.py"]', 1,
        ).replace('files = ["library/*.py"]', 'files = ["library/*.py", "app/main.py"]'))
        _, findings = self.assert_map_failure()
        self.assertEqual([row["reason"] for row in findings if row["rule"] == "invalid-entry-point"],
                         ["has no module owner", "has multiple module owners: app, library"])

    def test_capability_entry_points_require_present_code_and_the_declared_owner(self) -> None:
        self.add_file("orphan.py", "value = 0\n")
        paths = ("missing.py", "README.md", "app/main.py", "orphan.py", "app/helper.py")
        self.write_config(CONTRACT_CONFIG.replace(
            'files = ["library/*.py"]', 'files = ["library/*.py", "app/helper.py"]',
        ) + capability(*paths))
        result, findings = self.assert_map_failure()
        invalid = [row for row in findings if row["rule"] == "invalid-entry-point"]
        reasons = ("absent from inventory", "not an inventoried code file", "owned by app",
                   "has no module owner", "has multiple module owners: app, library")
        for index, (row, path, reason) in enumerate(zip(invalid, paths, reasons, strict=True)):
            key = f"capabilities.run-library.entry_points[{index}]"
            self.assertEqual(
                (row["key"], row["file"], row["module"], row["reason"]), (key, path, "library", reason),
            )
            self.assertIn(f"invalid-entry-point: {key}: {path}: {reason}", result.stderr)

    def test_single_module_still_validates_capability_entry_points(self) -> None:
        config = BASE_CONFIG + MODULE_GRAPH_CHECK + FIXTURE_MAP
        self.write_config(config + capability("missing.py", owner="fixture"))
        result, findings = self.assert_map_failure()
        finding, = findings
        self.assertEqual(finding["key"], "capabilities.run-library.entry_points[0]")
        self.assertEqual(finding["reason"], "absent from inventory")
        self.assertIn(finding["message"], result.stderr)
        self.write_config(config + capability("library/api.py", owner="fixture"))
        _, _, check = self.contract(0)
        self.assertEqual(report_rows(check, "findings"), [])

    def test_all_code_requires_ownership_even_without_an_extractor(self) -> None:
        self.add_file("app/data.lua", "return 1\n")
        config = CONTRACT_CONFIG.replace('patterns = ["*.py",', 'patterns = ["*.lua", "*.py",')
        config += '\n[[rule]]\npattern = "*.lua"\nclass = "python"\nreason = "Lua source"\n'
        self.write_config(config)
        _, findings = self.assert_map_failure()
        self.assertEqual(findings[0]["file"], "app/data.lua")
        self.write_config(config.replace('files = ["app/*.py"]', 'files = ["app/*"]'))
        with mock.patch.object(module_graph, '_dependencies', wraps=module_graph._dependencies) as extract:
            self.contract(0)
        self.assertNotIn("app/data.lua", extract.call_args.args[1])

    def test_empty_map_requires_a_code_free_tree(self) -> None:
        self.write_config(CONTRACT_CONFIG.replace(CONTRACT_MAP, "[modules]\n\n"))
        _, findings = self.assert_map_failure()
        self.assertEqual(len(findings), 5)
        for directory in ("app", "library"):
            shutil.rmtree(self.repo / directory)
        start = self.read_file("quality-gate.toml").index('[[rule]]\npattern = "*.py"')
        end = self.read_file("quality-gate.toml").index('[[rule]]\npattern = "*.md"')
        config = self.read_file("quality-gate.toml")
        self.write_config(config[:start] + config[end:])
        _, _, check = self.contract(0)
        self.assertEqual(report_rows(check, "findings"), [])
        self.assertEqual(check["budget_seconds"], 600)

    def test_single_module_has_no_extraction(self) -> None:
        self.write_config(BASE_CONFIG + MODULE_GRAPH_CHECK + FIXTURE_MAP)
        with (
            mock.patch.object(module_graph, "_extract_graph", wraps=module_graph._extract_graph) as extract,
            mock.patch.object(checks, "_arm_run_limit", wraps=checks._arm_run_limit) as limit,
        ):
            _, _, check = self.contract(0)
        extract.assert_called_once()
        limit.assert_called_once_with(1500)
        self.assertEqual(check["budget_seconds"], 600)

    def test_result_records_ownership_with_and_without_extraction(self) -> None:
        paths = ("app/helper.py", "app/main.py", "library/api.py", "library/private.py", "library/z.py")
        for config in (CONTRACT_CONFIG, BASE_CONFIG + MODULE_GRAPH_CHECK + FIXTURE_MAP):
            with self.subTest(multiple_modules=config == CONTRACT_CONFIG):
                self.write_config(config)
                _, _, check = self.contract(0)
                expected = {path: path.split("/")[0] if config == CONTRACT_CONFIG else "fixture"
                            for path in paths}
                self.assertEqual(report_object(check.get("measurement", {})).get("owners"), expected)

    def test_base_rejects_a_map_only_change_and_a_committed_violation_without_a_diff(self) -> None:
        self.commit_all()
        self.write_config(NO_ALLOWANCE)
        for expected in (["quality-gate.toml"], []):
            with self.subTest(changed=expected):
                result, document, check = self.contract(1, "--base", "HEAD")
                self.assertEqual(document["changed_paths"], expected)
                self.assert_interface(result, report_rows(check, "findings")[0], target="library/api.py",
                                      failed=["dependency-not-allowed"])
                if expected:
                    self.commit_all()

    def test_trusted_check_uses_the_effective_map_over_candidate_files(self) -> None:
        self.write_config(NO_ALLOWANCE)
        self.add_file("app/main.py", "import app.helper\n")
        self.commit_all()
        trusted = str(self.trusted_directory("HEAD"))
        self.write_config(CONTRACT_CONFIG)
        self.add_file("app/main.py", "import app.helper\nimport library.api\n")
        result, document, check = self.contract(1, "--policy-from", trusted)
        self.assertEqual(document["decision"], "blocked")
        self.assert_interface(result, report_rows(check, "findings")[0], target="library/api.py",
                              failed=["dependency-not-allowed"])
        self.contract(0, "--policy-from", trusted, "--allow-protected", "quality-gate.toml")

    def test_authorized_map_cannot_repair_an_invalid_trusted_policy_before_loading(self) -> None:
        self.write_config(BASE_CONFIG + CONTRACT_MAP)
        self.commit_all()
        trusted = self.trusted_directory("HEAD")
        self.write_config(CONTRACT_CONFIG)
        self.git("add", "-A")
        result = self.run_qg_process(
            "check", "--policy-from", str(trusted), "--allow-protected", "quality-gate.toml",
        )
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("[modules]: expected [checks.module-graph], got missing", result.stderr)

    def test_inventory_failure_skips_map_resolution_and_extraction(self) -> None:
        self.add_file("unknown.txt", "")
        with mock.patch.object(module_graph, "resolve_ownership") as ownership, \
                mock.patch.object(module_graph, "_extract_graph") as extract:
            result, _, check = self.contract(1)
        ownership.assert_not_called()
        extract.assert_not_called()
        self.assertIn("check: module-graph: skipped because inventory failed", result.stderr)
        self.assertEqual(check["caused_by"], ["inventory"])
        self.assertIn("inventory", report_text(check, "reason"))
        self.assertEqual(report_rows(check, "findings"), [])
        self.assertEqual(check["budget_seconds"], 600)
        self.assertNotIn("owners", report_object(check.get("measurement", {})))

        (self.repo / "unknown.txt").unlink()
        self.commit_all()
        (self.repo / "README.md").unlink()
        for args in ((), ("--base", "HEAD")):
            with self.subTest(args=args), mock.patch.object(module_graph, "_extract_graph") as extract:
                _, document, _ = self.contract(1, *args, stage=False)
                extract.assert_not_called()
                inventory = self.check_by_id(document, "inventory")
                self.assertFalse(inventory["satisfied"])
                self.assertIn(
                    "pattern '*.md'): matches no file", report_text(inventory, "diagnostics", "output_tail")
                )

        self.git("restore", "README.md")
        config = CONTRACT_CONFIG.replace('pattern = "*.py"', 'pattern = "library/*.py"')
        self.write_config(config)
        _, document, _ = self.contract(1)
        inventory = self.check_by_id(document, "inventory")
        self.assertIn("app/main.py: unclassified", report_text(inventory, "diagnostics", "output_tail"))

        self.write_config(config + """
[classes.app-python]
code = true
description = "Application Python source"
checks = ["smoke"]

[[rule]]
pattern = "app/main.py"
class = "app-python"
reason = "Application Python source"

[[rule]]
pattern = "app/helper.py"
class = "python"
reason = "Python source"
""")
        result, document = self.run_json()
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("missing app/main.py", report_text(document, "error"))

    def test_worklist_runs_its_configured_check_without_contracts(self) -> None:
        self.write_config(with_clones() + MODULE_GRAPH_CHECK + CONTRACT_MAP)
        self.add_file("quality-gate-clones.toml", baseline_text([]))
        self.add_file("orphan.py", "value = 0\n")
        self.git("add", "-A")
        with mock.patch.object(module_graph, "_run_module_graph") as contracts:
            result = self.run_qg("worklist", "clones", "--json", env=self.install_fake_jscpd())
        contracts.assert_not_called()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertNotIn("module-graph", output(result))
        self.assertEqual(load_config(self.repo).checks["module-graph"].metric_version, "module-graph/4")

    def test_python_extraction_failure_blocks(self) -> None:
        self.add_file("app/main.py", "import (\n")
        result, _, check = self.contract(1)
        finding, = report_rows(check, "findings")
        self.assertEqual(finding["rule"], "module-extraction")
        self.assertIn("app/main.py: expected readable, valid Python source", report_text(finding, "message"))
        self.assertIn(finding["message"], result.stderr)

    def configure_shell(self, source: str) -> None:
        self.add_file("app/use.sh", source)
        self.add_file("library/private.sh", "value=3\n")
        self.write_config(CONTRACT_CONFIG.replace('files = ["app/*.py"]', 'files = ["app/*"]')
                          .replace('files = ["library/*.py"]', 'files = ["library/*"]') + """
[[rule]]
pattern = "*.sh"
class = "python"
reason = "Shell source"
""")

    def test_shell_source_edge_is_checked_with_the_pinned_parser(self) -> None:
        self.configure_shell("source ../library/private.sh\n")
        with mock.patch.object(shell_syntax, "run", wraps=runner.run) as run:
            _, _, check = self.contract(1, env=self.default_tool_env())
        self.assertEqual([call.args[0][-1] for call in run.call_args_list],
                         ["app/use.sh"] * 3 + ["library/private.sh"] * 3)
        finding, = report_rows(check, "findings")
        self.assertEqual(finding["edge"], {
            "source": "app/use.sh", "target": "library/private.sh", "line": 1, "kind": "source",
        })
        self.assertEqual(finding["failed_conditions"], ["target-not-entry-point"])

    def allow_library_target(self, target: str) -> None:
        config = self.read_file("quality-gate.toml")
        current = 'entry_points = ["library/z.py", "library/api.py"]'
        self.write_config(config.replace(current, f"entry_points = {json.dumps([*ENTRY_POINTS, target])}")
                          + capability(target))

    def test_resolved_shell_calls_enforce_capability_ownership(self) -> None:
        for command, kind in (
            ("source ../library/private.sh", "source"), (". ../library/private.sh", "source"),
            ("../library/private.sh", "execute"), ("bash ../library/private.sh", "execute"),
            ("sh ../library/private.sh", "execute"),
        ):
            with self.subTest(command=command):
                self.configure_shell(f"\n{command}\n")
                target = "library/private.sh"
                self.allow_library_target(target)
                result, _, check = self.contract(1, env=self.default_tool_env())
                finding, = report_rows(check, "findings")
                self.assert_capability_finding(
                    result,
                    finding,
                    reference=_CapabilityReference(source="app/use.sh", line=2, target=target, kind=kind))

    def configure_elisp(self, source: str) -> None:
        self.add_file("app/use.el", source)
        self.add_file("library/fixture.el", "(provide 'fixture)\n")
        self.write_config(CONTRACT_CONFIG.replace('files = ["app/*.py"]', 'files = ["app/*"]')
                          .replace('files = ["library/*.py"]', 'files = ["library/*"]') + """
[[rule]]
pattern = "*.el"
class = "python"
reason = "Lisp source"
""")

    def test_elisp_require_uses_the_same_interface_rules(self) -> None:
        self.configure_elisp("(require 'fixture)\n")
        result, _, check = self.contract(1)
        finding, = report_rows(check, "findings")
        self.assertEqual(finding["edge"], {
            "source": "app/use.el", "target": "library/fixture.el", "line": 1, "kind": "require",
        })
        self.assertEqual(finding["failed_conditions"], ["target-not-entry-point"])
        self.assertIn("app/use.el:1 -> library/fixture.el (require)", result.stderr)

    def test_resolved_elisp_require_enforces_capability_ownership(self) -> None:
        self.configure_elisp("\n(require 'fixture)\n")
        target = "library/fixture.el"
        self.allow_library_target(target)
        result, _, check = self.contract(1)
        finding, = report_rows(check, "findings")
        self.assert_capability_finding(
            result,
            finding,
            reference=_CapabilityReference(source="app/use.el", line=2, target=target, kind="require"),
        )

    def test_elisp_reader_and_preparation_errors_block(self) -> None:
        for stage, line, source, detail in (
            ("reader", 3, "(require 'fixture)\n(provide 'use)\n(",
             f"End of file during parsing: {self.repo / 'app/use.el'}"),
            ("preparation", 4, "(require 'fixture)\n(provide 'use)\n;; Local Variables:\n"
             ';; read-symbol-shorthands: #1=(("f-" . "fixture-"))\n;; End:\n',
             'Invalid read syntax: "#1=", 1, 27'),
        ):
            with self.subTest(stage=stage):
                self.configure_elisp(source)
                result, _, check = self.contract(1)
                finding, = report_rows(check, "findings")
                self.assertEqual(finding["rule"], "module-extraction")
                self.assertEqual(
                    (finding["file"], finding["line"], finding["stage"]), ("app/use.el", line, stage),
                )
                message = f"Emacs Lisp source with a {stage} error ({detail}) is outside the extractor"
                self.assertEqual(finding["message"], message)
                self.assertIn(
                    f"module-graph: module-extraction: app/use.el:{line}: {message}",
                    result.stderr.splitlines(),
                )

    def test_elisp_reader_finding_survives_python_extraction_failure(self) -> None:
        self.configure_elisp("(provide 'use)\n(")
        self.add_file("app/main.py", "import (\n")
        result, _, check = self.contract(1)
        reader_message = (
            f"Emacs Lisp source with a reader error (End of file during parsing: {self.repo / 'app/use.el'})"
            " is outside the extractor"
        )
        python_message = (
            "app/main.py: expected readable, valid Python source, got invalid syntax (main.py, line 1)"
        )
        self.assertEqual(report_rows(check, "findings"), [
            {"rule": "module-extraction", "file": "app/use.el", "line": 2, "kind": "reader-error",
             "stage": "reader", "message": reader_message},
            {"rule": "module-extraction", "stage": "module graph dependencies", "message": python_message},
        ])
        self.assertIn(
            f"module-graph: module-extraction: app/use.el:2: {reader_message}",
            result.stderr.splitlines(),
        )
        self.assertIn(f"module-graph: module-extraction: {python_message}", result.stderr.splitlines())

    def test_elisp_outside_record_is_nonblocking(self) -> None:
        self.configure_elisp("(require (intern \"fixture\"))\n")
        _, _, check = self.contract(0)
        self.assertEqual(report_rows(check, "findings"), [])

    def test_emacs_launch_failure_blocks(self) -> None:
        self.configure_elisp("(provide 'use)\n")
        offline = runner.RunResult((), "error", None, error="offline")
        with mock.patch.object(elisp_lang, "run", return_value=offline):
            _, _, check = self.contract(1)
        finding, = report_rows(check, "findings")
        self.assertEqual(finding["rule"], "module-extraction")
        self.assertIn("cannot read Emacs Lisp module graph for app/use.el, library/fixture.el: offline",
                      report_text(finding, "message"))

    def test_invalid_emacs_report_blocks(self) -> None:
        self.configure_elisp("(provide 'use)\n")

        def invalid_report(argv: list[str] | tuple[str, ...], **_: object) -> runner.RunResult:
            Path(argv[-1]).write_text(json.dumps({
                "app/use.el": [{"kind": "require", "line": 1, "target": "absent.el"}],
                "library/fixture.el": [],
            }), encoding="utf-8")
            return runner.RunResult((), "completed", 0)

        with mock.patch.object(elisp_lang, "run", side_effect=invalid_report):
            _, _, check = self.contract(1)
        self.assertIn(
            "app/use.el: invalid Emacs reader record",
            report_text(report_rows(check, "findings")[0], "message"),
        )

    def test_multi_module_run_allocates_and_uses_the_contract_deadline(self) -> None:
        with mock.patch.object(checks, "check_deadline", wraps=runner.check_deadline) as deadline, \
                mock.patch.object(checks, "_arm_run_limit", wraps=checks._arm_run_limit) as limit:
            _, _, check = self.contract(0, "--only", "smoke", "module-graph")
        self.assertEqual([call.args[0] for call in deadline.call_args_list], ["smoke", "module-graph"])
        self.assertEqual(deadline.call_args_list[0].args[2], 600)
        limit.assert_called_once_with(1500)
        self.assertIn("owners", report_object(check, "measurement"))

    def test_expiry_during_graph_or_edge_evaluation_blocks(self) -> None:
        for function, stage in ((module_graph._dependencies, "module graph dependencies"),
                                (module_graph._module_interface_findings, "module interface evaluation")):
            with self.subTest(stage=stage), mock.patch.object(
                module_graph, function.__name__, side_effect=_expire_after(function),
            ):
                _, _, check = self.contract(1)
                self.assertEqual(check["budget_seconds"], 600)
                self.assertEqual(check["execution"], "budget")
                self.assertEqual(report_rows(check, "findings")[-1]["stage"], stage)
                self.assertIn(
                    "deadline: 600 seconds", report_text(report_rows(check, "findings")[-1], "message")
                )

    def test_enclosing_run_timeout_preserves_error_path(self) -> None:
        with mock.patch.object(
            module_graph, "_dependencies",
            side_effect=lambda *_args, **_kwargs: signal.raise_signal(signal.SIGALRM),
        ):
            result, document = self.run_json("--only", "module-graph")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(document["decision"], "error")
        self.assertIn("during module-graph: module graph dependencies", report_text(document, "error"))

    def add_scan_check(self) -> None:
        config = self.read_file("quality-gate.toml").replace(
            'checks = ["smoke"]', 'checks = ["smoke", "scan"]',
        )
        self.write_config(config + SCAN_CHECK)

    def test_shell_word_decoding_with_pinned_parser(self) -> None:
        self.configure_shell(
            "sou\"rc\"e $'../library/priv\\x61te.sh'\n"
            "source ../library/pri\\\nvate.sh\n"
            "source ../library/priv\\ate.sh\n"
            ". '../library/'private.sh\n"
            '"source" "../library/pri"vate.sh\n'
            "source $'../library/priv\\u0061te.sh'\n"
            "source $'../library/priv\\u00e9te.sh'\n"
            "source $'../library/priv\\141te.sh'\n"
            "source $'../library/private.sh\\0suffix'\n"
            "source '../library/literal\\8.sh'\n"
            'source "../library/literal\\8.sh"\n'
        )
        literal = r"library/literal\8.sh"
        self.add_file(literal, "")
        _, _, check = self.contract(1, env=self.default_tool_env())
        resolved = {5: "library/private.sh", 6: "library/private.sh", 11: literal, 12: literal}
        self.assertEqual(
            [row["edge"] for row in report_rows(check, "findings")],
            [{"source": "app/use.sh", "target": target, "line": line, "kind": "source"}
             for line, target in resolved.items()],
        )
        self.assertEqual(
            [
                (row["file"], row["line"], row["kind"])
                for row in report_rows(check, "measurement", "unresolved")
            ],
            [("app/use.sh", line, "source") for line in (1, 2, 4, 7, 8, 9, 10)],
        )

    def test_resolved_elisp_load_enforces_capability_ownership(self) -> None:
        target = "library/fixture.el"
        for contents in ('(load "library/fixture")', '(load-file "../library/fixture.el")'):
            with self.subTest(contents=contents):
                self.configure_elisp("\n" + contents + "\n")
                self.allow_library_target(target)
                result, _, check = self.contract(1, "--full")
                finding, = report_rows(check, "findings")
                self.assert_capability_finding(
                    result,
                    finding,
                    reference=_CapabilityReference(
                        source="app/use.el", line=2, target=target, kind="path-load"
                    ),
                )
                self.assertIn(finding["edge"], report_rows(check, "measurement", "edges"))

    def test_refused_or_failed_extraction_is_retried(self) -> None:
        self.configure_elisp("(\n")
        self.write_config(self.read_file("quality-gate.toml") + GRAPH_CHECKS)
        self.add_scan_check()
        self.commit_all()
        self.add_file("library/api.py", "value = 3\n")
        args = ("--base", "HEAD", "--only", "module-graph", "graph", "tree", "scan")
        with mock.patch.object(module_graph, '_dependencies', wraps=module_graph._dependencies) as extract:
            result, document, contract = self.contract(1, *args)
        self.assertEqual(extract.call_count, 3, result.stderr)
        refusal, = report_rows(contract, "measurement", "reader_refusals")
        for call in extract.call_args_list:
            self.assertEqual([path for path, language in call.args[1].items() if language == "lisp"],
                             ["app/use.el", "library/fixture.el"])
            self.assertEqual(call.kwargs["execution"].partial.reader_refusals, [refusal])
        for identifier in ("graph", "tree"):
            check = self.check_by_id(document, identifier)
            self.assertTrue(check["satisfied"])
            self.assertEqual(report_rows(check, "measurement", "reader_refusals"), [refusal])
        eligible = ["app/helper.py", "app/main.py", "app/use.el", "library/api.py",
                    "library/fixture.el", "library/private.py", "library/z.py"]
        scan = self.check_by_id(document, "scan")
        self.assertEqual(report_array(scan, "diagnostics", "argv")[1:], eligible)

        self.add_file("app/use.el", "")
        self.add_file("app/main.py", "run_path\n")
        self.commit_all()
        self.add_file("library/api.py", "value = 4\n")
        original = module_graph._dependencies
        with mock.patch.object(module_graph, '_dependencies') as extract:
            def fail_once(
                root: Path, sources: Mapping[str, str],
                **kwargs: Unpack[_DependencyOptions],
            ) -> module_graph.Extraction:
                if extract.call_count == 1:
                    raise ValueError("injected extraction failure")
                return original(root, sources, **kwargs)

            extract.side_effect = fail_once
            result, document, contract = self.contract(1, *args)
        self.assertEqual(extract.call_count, 2, result.stderr)
        self.assertEqual(contract["execution"], "error")
        self.assertIn(
            "injected extraction failure", report_text(report_rows(contract, "findings")[-1], "message")
        )
        self.assertEqual(report_value(contract, "measurement", "owners"),
                         {path: path.split("/")[0] for path in eligible})
        scan = self.check_by_id(document, "scan")
        self.assertEqual(report_array(scan, "diagnostics", "argv")[1:], eligible)
        reports = []
        for identifier in ("graph", "tree"):
            check = self.check_by_id(document, identifier)
            unresolved, = report_rows(check, "measurement", "unresolved")
            self.assertEqual(unresolved["operand"], "run_path")
            reports.append(report_object(check, "measurement"))
        for key in ("modules", "edges", "unresolved", "reader_refusals", "providers"):
            self.assertEqual(reports[0][key], reports[1][key], key)
        location = "app/main.py:1: unresolved path load run_path"
        diagnostics = [line for line in result.stderr.splitlines() if location in line]
        self.assertEqual(len(diagnostics), 1)

    def test_complete_extraction_is_shared_by_graph_consumers(self) -> None:
        self.configure_elisp('(load-file "../library/api.py")\n')
        self.write_config(self.read_file("quality-gate.toml") + GRAPH_CHECKS)
        self.add_scan_check()
        self.commit_all()
        self.add_file("library/api.py", "value = 3\n")
        with mock.patch.object(module_graph, '_dependencies', wraps=module_graph._dependencies) as extract:
            _, document, contract = self.contract(
                0, "--base", "HEAD", "--only", "module-graph", "graph", "tree", "scan",
            )
        extract.assert_called_once()
        scan = self.check_by_id(document, "scan")
        self.assertEqual(report_array(scan, "diagnostics", "argv")[1:], [
            "app/helper.py", "app/main.py", "app/use.el", "library/api.py",
            "library/fixture.el", "library/private.py", "library/z.py",
        ])
        for identifier in ("graph", "tree"):
            report = report_object(self.check_by_id(document, identifier), "measurement")
            self.assertNotIn("owners", report)
            for key, value in report_object(contract, "measurement").items():
                if key not in ("owners", "rules"):
                    self.assertEqual(report[key], value, f"{identifier}.{key}")

    def test_validated_refusal_survives_failure_and_next_consumer_retries(self) -> None:
        self.configure_elisp("(\n")
        self.write_config(self.read_file("quality-gate.toml") + GRAPH_CHECKS)
        self.add_scan_check()
        self.commit_all()
        self.add_file("library/api.py", "import (\n")
        with mock.patch.object(module_graph, '_dependencies', wraps=module_graph._dependencies) as extract:
            result, document, contract = self.contract(
                1, "--base", "HEAD", "--only", "module-graph", "graph", "tree", "scan",
            )
        self.assertEqual(extract.call_count, 3, result.stderr)
        self.assertEqual(contract["execution"], "error")
        refusal, = report_rows(contract, "measurement", "reader_refusals")
        self.assertEqual((refusal["file"], refusal["line"], refusal["stage"]), ("app/use.el", 2, "reader"))
        self.assertIn("library/api.py", report_text(report_rows(contract, "findings")[-1], "message"))
        for identifier in ("graph", "tree"):
            check = self.check_by_id(document, identifier)
            self.assertEqual(check["outcome"], "error")
            self.assertEqual(report_rows(check, "measurement", "reader_refusals"), [refusal])
            self.assertNotIn("edges", report_object(check, "measurement"))
            self.assertEqual(check["resolved_baseline_entries"], [])


class _SurfaceFixture(FixtureCase):
    config = CONTRACT_CONFIG.replace(
        'entry_points = ["library/z.py", "library/api.py"]', 'entry_points = ["library/api.py"]',
    )

    def setUp(self) -> None:
        super().setUp()
        (self.repo / "a.py").unlink()
        self.add_file("app/main.py", "import library.api\n")
        self.add_file("library/api.py", "value = 1\n")
        self.add_file("library/z.py", "value = 2\n")
        self.write_config(self.config)
        self.commit_all()

    def change_feature(self) -> None:
        self.add_file("app/main.py", "import library.api\nvalue = 2\n")

    def assert_command_error(self, message: str, *args: str, env: dict[str, str] | None = None) -> _Process:
        result, document = self.run_json(*args, env=env)
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(document["decision"], "error")
        self.assertIn(message, report_text(document, "error"))
        self.assertIn(message, result.stderr)
        return result

    def fail_inventory_enumeration(self, message: str) -> None:
        enumerate_entries = self.enterContext(
            mock.patch.object(files, "enumerate_entries", wraps=files.enumerate_entries)
        )

        def fail_first_enumeration(_root: Path) -> object:
            if enumerate_entries.call_count == 1:
                raise GateError(message)
            return mock.DEFAULT

        enumerate_entries.side_effect = fail_first_enumeration


class ModuleGraphScopeTests(_SurfaceFixture):
    def test_changed_paths_include_committed_staged_renamed_and_untracked_files(self) -> None:
        self.add_file("library/z.py", "import library.api\n")
        self.commit_all("add an internal caller")
        _, document = self.run_json("--base", "HEAD")
        self.assertEqual(document["changed_paths"], [])

        self.git("mv", "README.md", "MOVED.md")
        self.change_feature()
        _, document = self.run_json("--base", "HEAD")
        self.assertEqual(document["changed_paths"], ["MOVED.md", "README.md", "app/main.py"])

        self.git("mv", "MOVED.md", "README.md")
        self.commit_all("feature")
        self.add_file("README.md", "# changed\n")
        self.git("add", "README.md")
        _, document = self.run_json("--base", "HEAD^", "--diff-base", "HEAD^")
        self.assertEqual(document["changed_paths"], ["README.md", "app/main.py"])

        self.git("restore", "--source=HEAD", "--staged", "--worktree", "README.md")
        self.add_file("README.md", "# changed\n")
        self.add_file("app/new.py", "value = 2\n")
        _, document = self.run_json("--base", "HEAD")
        self.assertCountEqual(report_array(document, "changed_paths"), ["README.md", "app/new.py"])

        (self.repo / "app/new.py").unlink()
        self.git("restore", "README.md")
        self.write_config(self.config.replace('files = ["app/*.py"]', "residual = true"))
        self.commit_all("declare a residual module")
        self.add_file("README.md", "# changed\n")
        self.add_file("orphan.py", "value = 2\n")
        _, document = self.run_json("--base", "HEAD")
        self.assertEqual(document["changed_paths"], ["README.md", "orphan.py"])

    def test_inventory_enumeration_error_skips_graph_checks(self) -> None:
        self.change_feature()
        self.add_file("README.md", "# changed\n")
        error = "could not enumerate inventory entries"
        self.fail_inventory_enumeration(error)
        with (
            mock.patch.object(module_graph, "resolve_ownership") as ownership,
            mock.patch.object(module_graph, "_extract_graph") as extract,
        ):
            result, document = self.run_json("--base", "HEAD")

        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(document["decision"], "rejected")
        self.assertEqual(document["changed_paths"], ["README.md", "app/main.py"])
        inventory = self.check_by_id(document, "inventory")
        self.assertFalse(inventory["satisfied"])
        self.assertEqual(inventory["execution"], "error")
        self.assertIn(error, report_text(inventory, "diagnostics", "output_tail"))
        ownership.assert_not_called()
        extract.assert_not_called()
        contracts = self.check_by_id(document, "module-graph")
        self.assertFalse(contracts["satisfied"])
        self.assertEqual(contracts["outcome"], "unsupported")
        self.assertEqual(contracts["execution"], "error")
        self.assertEqual(contracts["caused_by"], ["inventory"])
        self.assertEqual(contracts["budget_seconds"], 600)
        self.assertEqual(report_rows(contracts, "findings"), [])
        reason = "skipped because inventory failed"
        self.assertEqual(contracts["reason"], reason)
        self.assertIn(f"check: module-graph: {reason}", result.stderr.splitlines())

    def test_multi_module_findings_excludes_transitive_callers(self) -> None:
        owners = {"app/main.py": "app", "library/z.py": "library", "library/api.py": "library"}
        edges = [
            module_graph.Edge("app/main.py", "library/z.py", 1),
            module_graph.Edge("library/z.py", "library/api.py", 1),
        ]
        self.assertEqual(module_graph._multi_module_findings(owners, edges, frozenset(owners)), [])

    def test_invalid_base_is_a_command_error(self) -> None:
        self.write_config(self.config + GRAPH_CHECKS)
        invalid = "qg-unknown-revision"
        for flag in ("--base", "--diff-base"):
            with self.subTest(flag=flag):
                self.assert_command_error(invalid, flag, invalid)

    def test_invalid_base_is_a_command_error_with_an_unclassified_file(self) -> None:
        self.write_config(self.config + GRAPH_CHECKS)
        self.add_file("unknown.txt", "")
        invalid = "qg-unknown-revision"
        for flag in ("--base", "--diff-base"):
            with self.subTest(flag=flag):
                self.assert_command_error(invalid, flag, invalid)

    def test_unreadable_diff_is_a_command_error_with_an_unclassified_file(self) -> None:
        self.add_file("unknown.txt", "")
        original = files.git

        def unreadable_diff(root: Path, args: list[str], operation: str) -> bytes:
            if args[0] == "diff":
                raise GateError(f"{operation} failed: unreadable diff")
            return original(root, args, operation)

        with mock.patch.object(files, "git", side_effect=unreadable_diff):
            for args in ((), ("--base", "HEAD")):
                with self.subTest(args=args):
                    self.assert_command_error("unreadable diff", *args)


class SharedSurfaceTests(_SurfaceFixture):
    config = _SurfaceFixture.config.replace(
        MODULE_GRAPH_CHECK, MODULE_GRAPH_CHECK.rstrip() + '\nshared_base = "HEAD"\n\n',
    ).replace("[modules.app]\n", '[modules.app]\nprotected_paths = ["README.md"]\n')

    def contract(
        self, code: int, *args: str, env: dict[str, str] | None = None
    ) -> tuple[_Process, _Report, list[_Report]]:
        result, document = self.run_json(*args, env=env)
        self.assertEqual(result.returncode, code, output(result))
        return result, document, contract_rows(self.check_by_id(document, "module-graph"))

    def assert_shared_entry_point(
        self, *args: str, env: dict[str, str] | None = None, code: int = 1,
    ) -> _Report:
        result, document, findings = self.contract(code, *args, env=env)
        finding, = findings
        self.assertEqual(finding["rule"], "shared-entry-point")
        self.assertEqual(finding["file"], "app/main.py")
        self.assertEqual(finding["module"], "app")
        self.assertEqual(finding["protected_path"], "README.md")
        for message in (report_text(finding, "message"), "app/main.py", "README.md", "in module app"):
            self.assertIn(message, result.stderr)
        return document

    def test_shared_entry_point_blocks_full_only_and_trusted_checks(self) -> None:
        trusted = self.trusted_directory("HEAD")
        self.write_config(self.config.replace('shared_base = "HEAD"\n', ""))
        self.change_feature()
        self.add_file("README.md", "# changed\n")
        self.assert_shared_entry_point("--policy-from", str(trusted))
        self.write_config(self.config)
        self.assert_shared_entry_point()
        self.assert_shared_entry_point("--only", "module-graph")

    def test_committed_feature_and_staged_protected_edit_block_together(self) -> None:
        self.change_feature()
        self.contract(0)
        self.commit_all("feature")
        self.contract(0, "--base", "HEAD^")
        self.add_file("README.md", "# changed\n")
        self.git("add", "README.md")
        self.contract(0)
        self.assert_shared_entry_point("--base", "HEAD^", "--diff-base", "HEAD^")

    def test_protected_rename_counts_as_an_edit(self) -> None:
        self.git("mv", "README.md", "MOVED.md")
        self.contract(0)
        self.change_feature()
        self.assert_shared_entry_point("--base", "HEAD")

    def test_shared_entry_point_includes_an_untracked_residual_feature(self) -> None:
        feature = "app/new.py"
        protected = "README.md"
        self.add_file(feature, "value = 2\n")
        self.contract(0, "--base", "HEAD")
        self.add_file(protected, "# changed\n")
        _, _, findings = self.contract(1, "--base", "HEAD")
        self.assertEqual(
            [(row["rule"], row["module"], row["file"], row["protected_path"]) for row in findings],
            [("shared-entry-point", "app", feature, protected)],
        )
        self.contract(1, "--full")

        (self.repo / feature).unlink()
        self.git("restore", "README.md")
        self.write_config(self.config.replace('files = ["app/*.py"]', "residual = true"))
        self.commit_all()
        self.add_file("orphan.py", "value = 2\n")
        self.add_file("README.md", "# changed\n")
        _, _, findings = self.contract(1, "--base", "HEAD")
        finding, = findings
        self.assertEqual((finding["rule"], finding["module"], finding["file"], finding["protected_path"]),
                         ("shared-entry-point", "app", "orphan.py", "README.md"))

    def test_protected_deletion_reports_the_pair_when_its_inventory_rule_is_unmatched(self) -> None:
        (self.repo / "README.md").unlink()
        self.change_feature()
        for args in ((), ("--base", "HEAD")):
            with self.subTest(args=args), mock.patch.object(module_graph, "_extract_graph") as extract:
                document = self.assert_shared_entry_point(*args)
                extract.assert_not_called()
                contracts = self.check_by_id(document, "module-graph")
                self.assertEqual(report_value(contracts, "measurement", "owners", "app/main.py"), "app")

        self.git("restore", "README.md")
        self.assert_no_pairs_after_inventory_enumeration_error()

    def assert_no_pairs_after_inventory_enumeration_error(self) -> None:
        self.change_feature()
        self.add_file("README.md", "# changed\n")
        self.fail_inventory_enumeration("could not enumerate inventory entries")
        with (
            mock.patch.object(module_graph, "resolve_ownership") as ownership,
            mock.patch.object(module_graph, "_extract_graph") as extract,
            mock.patch.object(
                module_graph, "shared_changed_paths", wraps=module_graph.shared_changed_paths,
            ) as shared,
        ):
            result, document, findings = self.contract(1, "--base", "HEAD")

        shared.assert_called_once()
        ownership.assert_not_called()
        extract.assert_not_called()
        self.assertEqual(findings, [])
        contracts = self.check_by_id(document, "module-graph")
        self.assertEqual(contracts["outcome"], "fail")
        self.assertIsNone(contracts["budget_seconds"])
        reason = "module-graph: graph checks skipped because inventory failed"
        self.assertEqual(contracts["reason"], reason)
        self.assertIn(reason, result.stderr.splitlines())

    def test_protected_file_replaced_by_directory_counts_as_an_edit(self) -> None:
        trusted = self.trusted_directory("HEAD")
        (self.repo / "README.md").unlink()
        self.add_file("README.md/description.md", "# replacement\n")
        self.change_feature()
        for args in ((), ("--base", "HEAD"), ("--policy-from", str(trusted))):
            with self.subTest(args=args):
                self.assert_shared_entry_point(*args)

    def test_protected_file_replaced_by_symlink_counts_as_an_edit(self) -> None:
        readme = self.repo / "README.md"
        readme.unlink()
        readme.symlink_to("library/api.py")
        self.change_feature()
        self.assert_shared_entry_point()

    def test_unclassified_code_can_be_a_uniquely_owned_feature(self) -> None:
        config = self.config.replace('pattern = "*.py"', 'pattern = "library/*.py"')
        config = config.replace("[code]", 'module_dirs = ["app", "library"]\n\n[code]')
        self.write_config(config)
        self.change_feature()
        self.add_file("README.md", "# changed\n")
        self.assert_shared_entry_point(code=2)

    def test_pairs_are_ordered_and_protected_code_is_excluded_as_a_feature(self) -> None:
        self.write_config(self.config.replace('["README.md"]', '["library/z.py", "README.md"]'))
        self.add_file("README.md", "# changed\n")
        self.add_file("library/z.py", "value = 3\n")
        self.contract(0)
        self.change_feature()
        self.add_file("app/another.py", "value = 1\n")
        self.git("add", "app/another.py")
        _, _, findings = self.contract(1)
        self.assertEqual(
            [(row["file"], row["protected_path"]) for row in findings],
            [("app/another.py", "README.md"), ("app/another.py", "library/z.py"),
             ("app/main.py", "README.md"), ("app/main.py", "library/z.py")],
        )

    def test_tracked_target_with_two_caller_modules_blocks_on_empty_diff(self) -> None:
        self.add_file("library/z.py", "import library.api\n")
        self.write_config(self.config.replace('protected_paths = ["README.md"]\n', ""))
        self.commit_all("add an internal caller")
        result, _, findings = self.contract(1, "--base", "HEAD")
        finding, = findings
        self.assertEqual(finding["rule"], "multi-module-file")
        self.assertEqual(finding["file"], "library/api.py")
        self.assertEqual(finding["modules"], ["app", "library"])
        self.assertIn(finding["message"], result.stderr)
        self.write_config(self.config.replace('shared_base = "HEAD"\n', ""))
        self.change_feature()
        self.add_file("README.md", "# changed\n")
        self.assertEqual(self.contract(0)[2], [])

    def test_multiple_callers_in_one_module_pass(self) -> None:
        self.add_file("app/another.py", "import library.api\n")
        self.commit_all("add another app caller")
        self.assertEqual(self.contract(0, "--base", "HEAD")[2], [])

    def test_untracked_target_passes_until_added_to_the_index(self) -> None:
        self.add_file("library/z.py", "import library.api\n")
        self.commit_all("add an internal caller")
        self.git("rm", "--cached", "library/api.py")
        self.assertEqual(self.contract(0)[2], [])
        self.git("add", "library/api.py")
        self.assertEqual(self.contract(1)[2][0]["rule"], "multi-module-file")

    def test_base_precedence(self) -> None:
        self.change_feature()
        self.add_file("README.md", "# changed\n")
        self.commit_all("feature and shared edit")
        self.contract(0)
        self.assert_shared_entry_point("--diff-base", "HEAD^")
        self.assert_shared_entry_point(
            "--base", "HEAD", "--diff-base", "HEAD^",
        )
        self.write_config(self.config.replace('shared_base = "HEAD"', 'shared_base = "HEAD^"'))
        self.assert_shared_entry_point()
        self.contract(0, "--diff-base", "HEAD")
        self.contract(0, "--full", "--diff-base", "HEAD")

    def test_affected_scope_uses_merge_base_and_override_uses_resolved_commit(self) -> None:
        self.git("checkout", "-b", "other")
        self.add_file("README.md", "# changed\n")
        self.commit_all("edit documentation on other branch")
        self.git("checkout", "main")
        self.add_file("README.md", "# changed\n")
        self.change_feature()
        self.commit_all("edit documentation and feature on main")
        self.contract(0, "--base", "other")
        self.assert_shared_entry_point("--base", "other", "--diff-base", "HEAD^")
        self.contract(0, "--diff-base", "other")

    def test_rejects_a_directory_in_the_base_even_if_the_candidate_removes_it(self) -> None:
        self.write_config(self.config.replace('protected_paths = ["README.md"]',
                                              'protected_paths = ["library"]'))
        self.commit_all("declare a directory as a protected path")
        trusted = self.trusted_directory("HEAD")
        self.change_feature()
        shutil.rmtree(self.repo / "library")
        for args in ((), ("--base", "HEAD"), ("--policy-from", str(trusted))):
            with self.subTest(args=args):
                result = self.assert_command_error("directory 'library'", *args)
                self.assertIn("modules.app.protected_paths[0]", result.stderr)

    def test_rejects_paths_missing_from_the_selected_base(self) -> None:
        self.add_file("docs/registry.md", "# registry\n")
        self.commit_all("add a registry after the comparison base")
        self.write_config(self.config.replace('["README.md"]', '["docs/registry.md"]'))
        self.contract(0)
        self.assert_command_error("no entry for 'docs/registry.md'", "--diff-base", "HEAD^")
        self.write_config(self.config.replace('["README.md"]', '["readme.md"]'))
        self.assert_command_error("no entry for 'readme.md'")

    def test_validates_paths_against_the_merge_base_in_affected_scope(self) -> None:
        self.git("checkout", "-b", "other")
        (self.repo / "README.md").unlink()
        self.commit_all("remove the protected file on the other branch")
        self.git("checkout", "main")
        self.add_file("README.md", "# changed\n")
        self.change_feature()
        self.commit_all("edit the protected file and a feature on main")
        self.contract(0, "--base", "other")
        self.assert_shared_entry_point("--base", "other", "--diff-base", "HEAD^")
        self.assert_command_error("no entry for 'README.md'", "--diff-base", "other")

    def test_rejects_a_symlink_in_the_base(self) -> None:
        (self.repo / "registry.md").symlink_to("README.md")
        self.commit_all("add a symlink")
        self.write_config(self.config.replace('["README.md"]', '["registry.md"]'))
        self.assert_command_error("symlink 'registry.md'")

    def test_rejects_a_gitlink_in_the_base_even_if_the_candidate_stages_a_regular_file(self) -> None:
        head = self.git("rev-parse", "HEAD").stdout.strip()
        self.git("update-index", "--add", "--cacheinfo", "160000", head, "vendor.md")
        self.git("commit", "-q", "-m", "add a gitlink")
        self.add_file("vendor.md", "# vendor\n")
        self.git("add", "vendor.md")
        self.write_config(self.config.replace('["README.md"]', '["vendor.md"]'))

        result, document = self.run_json()
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(document["decision"], "error")
        self.assertEqual(document["checks"], [])
        error = document["error"]
        for fragment in (
            "modules.app.protected_paths[0]",
            "expected a regular file in diff base",
            "got gitlink 'vendor.md'",
        ):
            self.assertIn(fragment, report_text(error))
            self.assertIn(fragment, result.stderr)
        prefix = f"{self.config_path}: modules.app.protected_paths[0]:"
        self.assertTrue(report_text(error).startswith(prefix), error)
        self.assertIn(error, result.stderr.splitlines())

    def test_opted_out_policy_does_not_validate_paths_against_a_base(self) -> None:
        config = self.config.replace('shared_base = "HEAD"\n', "")
        self.write_config(config.replace('["README.md"]', '["library", "absent.md"]'))
        self.assertEqual(self.contract(0, "--base", "HEAD")[2], [])

    def test_rejects_invalid_protected_paths(self) -> None:
        for value in ('"README.md"', "[1]", '[""]', '["/README.md"]', '["docs/../README.md"]',
                      '["docs//README.md"]', '["READ*.md"]', '["README.m?"]', '["README.[m]d"]',
                      '["README.md", "README.md"]'):
            with self.subTest(value=value):
                self.write_config(self.config.replace('protected_paths = ["README.md"]',
                                                      f"protected_paths = {value}"))
                result = self.run_qg("check")
                self.assertEqual(result.returncode, 2, output(result))
                self.assertIn("modules.app.protected_paths", result.stderr)
        self.write_config(self.config.replace("[modules.library]\n",
                                              '[modules.library]\nprotected_paths = ["README.md"]\n'))
        result = self.run_qg("check")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("modules.library.protected_paths[0]", result.stderr)
        self.assertIn("duplicate 'README.md'", result.stderr)

    def test_rejects_malformed_shared_base(self) -> None:
        self.assertEqual(load_config(self.repo).checks["module-graph"].diff_reference, "HEAD")
        for value in ('"  "', '1', r'"HEAD\u0000"'):
            with self.subTest(value=value):
                self.write_config(self.config.replace('shared_base = "HEAD"', f"shared_base = {value}"))
                result = self.run_qg("check")
                self.assertEqual(result.returncode, 2, output(result))
                self.assertIn("checks.module-graph.shared_base", result.stderr)
        invalid = "qg-unknown-revision"
        self.write_config(self.config.replace('shared_base = "HEAD"', f'shared_base = "{invalid}"'))
        self.assert_command_error(invalid)
