"""Reusable repositories and candidate cases for gate delta tests."""
from __future__ import annotations

import contextlib
import json
import shutil
import subprocess
import sys
from collections.abc import Callable, Iterator
from pathlib import Path
from unittest import mock

import support
from support import (
    GATE, PYTHON_TEST_HEADER, TOOLS_LOCK, fixture_mapping, output, report_rows, report_value,
)

from quality_gate import checks, module_graph, resources, tools
from quality_gate.json_input import array
from quality_gate.json_input import field as json_field

__all__ = ()


def shard_command(gate: Path) -> str:
    return json.dumps(["{python}", str(gate / "quality_gate" / "test_shards.py"), "-s", "tests"])


SHARD_COMMAND = shard_command(GATE)

CONFIG = r"""
schema = 2


[checks.lint]
adapter = "path_scope"

[checks.chars]
adapter = "source_chars"

[checks.tests]
adapter = "tests"
[checks.tests.python]
run = @SHARD_COMMAND@
tests_pattern = '^Ran (\d+) tests? in'
""".replace("@SHARD_COMMAND@", SHARD_COMMAND)

CRAP = """\
[checks.crap]
adapter = "crap"
python = {}
requires = "tests"
threshold = 6
reasons.threshold = "exercise CRAP at the standard threshold"
"""

SHAPE_CONFIG = CONFIG + CRAP + """\
[checks.shape]
adapter = "shape"
crap_check = "crap"
"""

GRAPH_CHECKS = """
[checks.graph]
adapter = "module_graph"

"""

SUITE_GRAPH = """
[checks.graph]
adapter = "module_graph"
"""


UNITTEST_COMMAND = '["{python}", "-m", "unittest", "discover", "-s", "tests"]'

RUFF_CONFIG = CONFIG.replace(
    '[checks.lint]\nadapter = "path_scope"',
    '[checks.lint]\nadapter = "lint"',
)

RUNTIME_CONFIG = CONFIG.replace(
    '[checks.lint]\nadapter = "path_scope"',
    """[checks.lint]
adapter = "tests"
[checks.lint.python]
run = ["{python}", "-m", "unittest", "discover", "-s", "tests", "-p", "runtime_check.py"]
tests_pattern = '^Ran (\\d+) tests? in'
""",
)


@contextlib.contextmanager
def gate_inputs_in(gate: Path, lock: Path) -> Iterator[None]:
    """Make GATE's quality_gate directory, the LOCK file and GATE the gate inputs a preflight watches."""
    with (
        mock.patch.object(checks, "_GATE_SOURCE", gate / "quality_gate"),
        mock.patch.object(checks, "_GATE_CHECKOUT", gate),
        mock.patch.object(checks, "default_lock_path", return_value=lock),
    ):
        yield


def graph_before_suite(policy: str, graph: str = "graph") -> str:
    """Return POLICY with a module graph check GRAPH over sources and tests ordered before its suite."""
    graphed = SUITE_GRAPH.lstrip().replace("graph", graph, 1)
    return policy.replace("[checks.tests]", graphed + "\n[checks.tests]")


def suite_policy(*, run: str = SHARD_COMMAND, graph_last: bool = False) -> str:
    """Return CONFIG running RUN, with a module graph over sources and tests before or after the suite."""
    config = CONFIG.replace(SHARD_COMMAND, run)
    if graph_last:
        return config + SUITE_GRAPH
    return graph_before_suite(config)




EXPECTED_CASES = {
    "coverage-loss-on-untouched-code",
    "new-clone-with-untouched-peer",
    "last-caller-deletion",
    "new-cycle-through-untouched-nodes",
    "runtime-data-reads",
    "policy-change",
    "tool-change",
    "gate-change",
    "newly-resolved-import",
    "dependency-sensitive-lint",
}

_SCOPE_FIELDS = {"scope", "base", "resolved_base", "changed_paths", "widening_reasons"}
_CHECK_FIELDS = {
    "id", "kind", "adapter", "evidence", "metric_version", "execution", "outcome",
    "satisfied", "caused_by", "budget_seconds", "findings",
    "reason", "location_coverage", "tool",
}
_GRAPH_DETAIL = {
    "module_count": "modules",
    "edge_count": "edges",
    "provider_count": "providers",
}
_GRAPH_TOTALS = {"fan_in_total": "fan_in", "fan_out_total": "fan_out"}


type _CheckRun = tuple[subprocess.CompletedProcess[str], dict[str, object]]


def _rows(value: object) -> list[dict[str, object]]:
    return [fixture_mapping(row, "report row") for row in array(value, "report rows")]


def _text(value: object) -> str:
    return json_field(value, str, "report text")


def _strings(value: object) -> list[str]:
    return [_text(member) for member in array(value, "report strings")]


def _graph_aggregates(measurement: object) -> dict[str, object]:
    summary = fixture_mapping(measurement, "graph measurement").copy()
    for aggregate, detail in _GRAPH_DETAIL.items():
        summary[aggregate] = len(array(summary.pop(detail), detail))
    for aggregate, detail in _GRAPH_TOTALS.items():
        if detail in summary:
            summary[aggregate] = sum(
                json_field(value, int, detail)
                for value in fixture_mapping(summary.pop(detail), detail).values()
            )
    summary.pop("tree", None)
    if "directory_rollups" in summary:
        summary["directory_rollups"] = [
            {"depth": row["depth"], "directory_count": len(array(row["directories"], "directories")),
             "edge_count": len(array(row["edges"], "edges")), "cycles": row["cycles"]}
            for row in _rows(summary["directory_rollups"])
        ]
    return summary


def _test_rows(check: object) -> list[dict[str, object]]:
    return [
        {name: value for name, value in row.items() if name not in {
            "duration_seconds", "cpu_seconds", "worker_pid", "started_at", "ended_at",
            "peak_rss_mib", "samples", "memory_reason",
        }}
        for row in _rows(check)
    ]


def _diagnostics(check: object) -> dict[str, object]:
    return {
        name: value for name, value in fixture_mapping(check, "diagnostics").items()
        if name not in {"argv", "output_bytes", "output_tail", "output_truncated"}
    }


class GateDeltaCase(support.SharedRepoCase):
    """Run each test in the seeded gate delta candidate repository."""

    def setUp(self) -> None:
        self.delta = GateDeltaFixture(self)
        self.delta.tools_dir = tools.tool_cache_dir().resolve()
        super().setUp()
        self.use_tool_cache(self.delta.tools_dir)

    def _seed_repo(self) -> None:
        super()._seed_repo()
        GateDeltaFixture(self).seed_candidate()


class GateDeltaFixture:
    """Seed the same candidate repository for targeted and preflight checks."""

    revision: str
    policy_sha256: object
    tools_dir: Path

    def __init__(self, test: support.SharedRepoCase) -> None:
        self.test = test
        self.full_base = True
        self.process_runner = False

    def seed_candidate(self) -> None:
        (self.test.repo / "a.py").unlink()
        self.test.write_config(CONFIG)
        self.test.add_file("pkg/__init__.py", "")
        self.test.add_file("pkg/a.py", "value = 1\n")
        self.test.add_file("pkg/b.py", "import pkg.a\n")
        self.write_case("from pkg import a", "self.assertEqual(a.value, 1)")

    def seed_suite_selection(self, policy: str) -> None:
        """Commit a suite where test_through.py reaches pkg/a.py through pkg/b.py, unlike test_cases.py."""
        self.test.write_config(policy)
        self.test.add_file("pkg/c.py", "value = 3\n")
        self.test.add_file("pkg/d.py", "value = 4\n")
        self.write_case("from pkg import c", "self.assertEqual(c.value, 3)")
        self.test.add_file(
            "tests/test_through.py",
            PYTHON_TEST_HEADER + "\nimport pkg.b\nclass Through(unittest.TestCase):\n"
            "    def test_through(self):\n        self.assertEqual(pkg.b.pkg.a.value, 1)\n",
        )
        self.test.commit_all()
        self.revision = self.test.git("rev-parse", "HEAD").stdout.strip()

    def write_case(self, imports: str, body: str) -> None:
        self.test.add_file(
            "tests/test_cases.py", PYTHON_TEST_HEADER + f"\n{imports}\nclass Example(unittest.TestCase):\n"
            f"    def test_value(self):\n        {body}\n",
        )

    def config_for_gate(self) -> str:
        return CONFIG.replace(SHARD_COMMAND, shard_command(self.test.gate))

    def run_gate(self, *args: str) -> _CheckRun:
        if self.process_runner:
            return self.run_gate_process(*args)
        with mock.patch.object(resources.Sampler, "_sample", return_value=None):
            return self.test.run_json(*args)

    def run_gate_process(self, *args: str) -> _CheckRun:
        launch = (
            "import runpy, sys\n"
            f"sys.path.insert(0, {str(self.test.gate)!r})\n"
            "from quality_gate import resources\n"
            "resources.Sampler._sample = lambda self: None\n"
            f"runpy.run_path({str(self.test.gate / 'qg.py')!r}, run_name='__main__')\n"
        )
        argv = [sys.executable, "-I", "-B", "-c", launch,
                "--tools-dir", str(self.tools_dir), "--repo", str(self.test.repo)]
        child = subprocess.run(
            [*argv, "check", "--json", *args],
            cwd=self.test.repo, env=self.test.env(), capture_output=True, text=True,
        )
        return child, self.test.parse_json(child)

    def commit_base(self) -> None:
        self.test.commit_all()
        self.revision = self.test.git("rev-parse", "HEAD").stdout.strip()

    def verify_base(
        self, *, judged: str | None = None,
    ) -> dict[str, object]:
        self.commit_base()
        result, document = self.run_gate("--full", "--diff-base", judged or self.revision)
        self.test.assertEqual(result.returncode, 0, output(result))
        self.test.assertEqual(document["decision"], "accepted")
        self.test.assertEqual(document["scope"], "full")
        self.test.assertIs(document["dirty"], expr2=False)
        return document

    def accept_base(
        self, *, judged: str | None = None, expect: Callable[[dict[str, object]], None] | None = None,
    ) -> None:
        """Commit the base; unless seeding for a preflight, verify it in a full run and EXPECT its result."""
        if not self.full_base:
            self.commit_base()
            return
        document = self.verify_base(judged=judged)
        if expect is not None:
            expect(document)

    def measured_src(self, document: dict[str, object]) -> dict[str, object]:
        return fixture_mapping(self.test.check_by_id(document, "graph")["measurement"], "measurement")

    def compare_fields(self, case: str, path: str, targeted: object, full: object) -> None:
        if isinstance(targeted, dict) and isinstance(full, dict):
            for key in sorted(targeted.keys() | full.keys()):
                where = f"{path}.{key}"
                self.test.assertIn(key, targeted, f"{case} {where}: missing in targeted")
                self.test.assertIn(key, full, f"{case} {where}: missing in full")
                self.compare_fields(case, where, targeted[key], full[key])
        elif isinstance(targeted, list) and isinstance(full, list):
            self.test.assertEqual(len(targeted), len(full), f"{case} {path}.length")
            for index, (left, right) in enumerate(zip(targeted, full, strict=True)):
                self.compare_fields(case, f"{path}[{index}]", left, right)
        else:
            self.test.assertEqual(targeted, full, f"{case} {path}")

    def compare_check(
        self, case: str, targeted: dict[str, object], full: dict[str, object],
    ) -> None:
        path = f"checks.{full['id']}"
        for key in sorted(targeted.keys() | full.keys()):
            where = f"{path}.{key}"
            if key in {"selection", "duration_seconds", "test_resources"}:
                continue
            self.test.assertIn(key, targeted, f"{case} {where}: missing in targeted")
            self.test.assertIn(key, full, f"{case} {where}: missing in full")
            left, right = targeted[key], full[key]
            if key == "measurement":
                if isinstance(right, dict) and "modules" in right and full["adapter"] in {
                    "module_graph",
                }:
                    right = _graph_aggregates(right)
            elif key == "test_results":
                left, right = _test_rows(left), _test_rows(right)
            elif key == "diagnostics":
                left, right = _diagnostics(left), _diagnostics(right)
            else:
                self.test.assertIn(key, _CHECK_FIELDS, f"{case} {where}: unmapped field")
            self.compare_fields(case, where, left, right)

    def candidate_reports(
        self, case: str, targeted_result: _CheckRun | None = None,
    ) -> tuple[_CheckRun, dict[str, object]]:
        diff = ("--diff-base", self.revision)
        if targeted_result is None:
            targeted_result = self.run_gate("--base", self.revision, *diff)
        target, targeted = targeted_result
        full, complete = self.run_gate("--full", *diff)
        self.test.assertEqual(full.returncode, target.returncode, f"{case}: {output(full)}")
        self.test.assertEqual((targeted["scope"], complete["scope"]), ("targeted", "full"))
        for key in sorted(targeted.keys() | complete.keys()):
            if key == "checks":
                target_rows, full_rows = _rows(targeted[key]), _rows(complete[key])
                self.test.assertEqual([row["id"] for row in target_rows], [row["id"] for row in full_rows])
                for left, right in zip(target_rows, full_rows, strict=True):
                    self.compare_check(case, left, right)
            elif key not in _SCOPE_FIELDS:
                self.test.assertEqual(key in targeted, key in complete, f"{case} {key}: missing field")
                self.compare_fields(case, key, targeted[key], complete[key])
        return (target, targeted), complete

    def compare_rejected_candidate(
        self, case: str, targeted_result: _CheckRun | None = None,
    ) -> dict[str, object]:
        (result, report), _ = self.candidate_reports(case, targeted_result)
        self.test.assertEqual(result.returncode, 1, output(result))
        return report

    def graph_policy(self) -> None:
        self.test.write_config(CONFIG + GRAPH_CHECKS)

    def assert_graph_rebind(self, name: str, changed_path: str) -> list[str]:
        with mock.patch.object(module_graph, "parse_source", wraps=module_graph.parse_source) as parse:
            targeted = self.run_gate("--base", self.revision, "--diff-base", self.revision)
        self.test.assertTrue(
            {changed_path, "pkg/b.py"}.issubset(call.args[1] for call in parse.call_args_list),
        )
        report = self.compare_rejected_candidate(name, targeted)
        graph = self.test.check_by_id(report, "graph")
        finding, = report_rows(graph, "findings")
        component: object = report_value(finding, "measurement", "component")
        assert isinstance(component, list) and all(isinstance(path, str) for path in component)
        return component

    def source_policy(self) -> None:
        self.test.write_config(self.config_for_gate())

    def seed(self, case: str) -> Callable[..., _CheckRun]:
        """Commit CASE's base without a full run and make its candidate under a policy with a module graph
        check before the suite, as a consumer has; return the candidate's runner."""
        self.full_base = False
        write = self.test.write_config
        with mock.patch.object(self.test, "write_config", side_effect=lambda text: write(graph_before_suite(
            text, "imports",
        ))):
            self.test.write_config(self.test.config_path.read_text(encoding="utf-8"))
            if case == "gate-change":
                return self.seed_gate_checkout(self.change_gate_source, CONFIG)
            seeding: Callable[[], Callable[..., _CheckRun]] = getattr(self, "seed_" + case.replace("-", "_"))
            return seeding()

    def seed_gate_checkout(self, change: Callable[[], None], policy: str) -> Callable[..., _CheckRun]:
        """Commit a gate checkout at gate/ inside the repository, as a consumer has it, then CHANGE it."""
        gate = self.test.repo / "gate"
        (gate / "quality_gate").mkdir(parents=True)
        shutil.copy2(TOOLS_LOCK, gate / "tools.lock.toml")
        shutil.copy2(GATE / "quality_gate" / "source_chars.py", gate / "quality_gate" / "source_chars.py")
        self.test.gate = gate
        self.test.write_config(policy)
        self.accept_base()
        change()

        def run(*args: str) -> _CheckRun:
            with gate_inputs_in(gate, gate / "tools.lock.toml"):
                return self.run_gate(*args)
        return run

    def seed_coverage_loss_on_untouched_code(self) -> Callable[..., _CheckRun]:
        policy = CONFIG
        self.test.write_config(policy + CRAP)
        self.test.add_file("pkg/a.py", "def branch(a, b):\n    if a and b:\n        return 1\n    return 0\n")
        self.write_case("from pkg.a import branch", "self.assertEqual((branch(1, 1), branch(0, 0)), (1, 0))")
        self.accept_base(expect=lambda before: self.test.assertEqual(
            self.test.check_by_id(before, "crap")["outcome"], "pass",
        ))
        self.write_case("", "self.assertTrue(True)")
        return self.run_gate

    def seed_new_clone_with_untouched_peer(self) -> Callable[..., _CheckRun]:
        from support import with_clones

        self.test.write_config(with_clones())
        (self.test.repo / "pkg" / "__init__.py").unlink()
        (self.test.repo / "pkg" / "a.py").unlink()
        (self.test.repo / "pkg" / "b.py").unlink()
        (self.test.repo / "tests" / "test_cases.py").unlink()
        original = (
            "def collect(paths):\n"
            "    count = 0\n    total = 0\n    for path in paths:\n"
            "        if not path.exists():\n            continue\n"
            "        content = path.read_text(encoding='utf-8')\n"
            "        count = count + 1\n        total = total + len(content)\n"
            "    return f'{count} files with {total} bytes'\n"
        )
        self.test.add_file("a.py", original)
        self.accept_base()
        self.test.add_file("b.py", original)
        return self.run_gate

    def seed_last_caller_deletion(self) -> Callable[..., _CheckRun]:
        self.test.write_config(SHAPE_CONFIG.replace(
            '"chars", "shape"', '"chars", "crap", "shape"',
        ) + '\n[checks.unused]\nadapter = "unused"\n')
        self.test.add_file("pkg/a.py", "def helper():\n    return 1\n")
        self.test.add_file("pkg/caller.py", "from pkg.a import helper\nvalue = helper()\n")
        self.write_case(
            "import pkg.a",
            "self.assertEqual(getattr(pkg.a, 'helper')(), 1)",
        )
        self.test.commit_all("original caller")
        initial = self.test.git("rev-parse", "HEAD").stdout.strip()
        self.test.add_file("pkg/caller.py", "from pkg.a import helper\nvalue = helper() + 1\n")
        self.accept_base(judged=initial)
        (self.test.repo / "pkg" / "caller.py").unlink()
        return self.run_gate

    def seed_new_cycle_through_untouched_nodes(self) -> Callable[..., _CheckRun]:
        self.graph_policy()
        self.test.add_file("pkg/c.py", "import pkg.b\n")
        self.accept_base()
        self.test.add_file("pkg/a.py", "import pkg.c\nvalue = 1\n")
        return self.run_gate

    def seed_newly_resolved_import(self) -> Callable[..., _CheckRun]:
        self.graph_policy()
        self.test.add_file("pkg/b.py", "import pkg.new_provider\n")
        self.write_case("", "self.assertTrue(True)")
        self.accept_base(expect=lambda before: self.test.assertEqual(self.measured_src(before)["edges"], []))
        self.test.add_file("pkg/new_provider.py", "import pkg.b\n")
        return self.run_gate

    def seed_runtime_data_reads(self) -> Callable[..., _CheckRun]:
        self.test.write_config(RUNTIME_CONFIG)
        self.test.add_file(".gitignore", "__pycache__/\nstate.txt\n")
        self.test.add_file("state.txt", "ok")
        self.test.add_file(
            "tests/runtime_check.py",
            PYTHON_TEST_HEADER + "from pathlib import Path\n\n"
            "class RuntimeTests(unittest.TestCase):\n"
            "    def test_state(self):\n"
            "        self.assertEqual(Path('state.txt').read_text(), 'ok')\n",
        )
        self.write_case("from pathlib import Path", "self.assertEqual(Path('state.txt').read_text(), 'ok')")
        self.accept_base()
        self.test.add_file("state.txt", "bad")
        return self.run_gate

    def seed_policy_change(self) -> Callable[..., _CheckRun]:
        def accepted(before: dict[str, object]) -> None:
            self.test.assertEqual(self.test.check_by_id(before, "lint")["outcome"], "pass")
            self.policy_sha256 = before["policy_sha256"]

        self.test.add_file("notes.md", "/home/fixture/private/path\n")
        self.test.write_config(CONFIG.replace(
            '[checks.lint]\nadapter = "path_scope"',
            '[checks.lint]\nadapter = "source_chars"',
        ))
        self.accept_base(expect=accepted)
        self.test.write_config(CONFIG)
        return self.run_gate

    def seed_tool_change(self) -> Callable[..., _CheckRun]:
        gate = self.test.repo / "gate"
        gate.mkdir()
        shutil.copy2(TOOLS_LOCK, gate / "tools.lock.toml")
        self.test.gate = gate
        (self.test.repo / "pkg" / "b.py").unlink()
        self.test.add_file("pkg/__init__.py", '"""Fixture package."""\n')
        self.test.add_file("pkg/a.py", '"""Provide the fixture value."""\n\nvalue = 1\n')
        self.test.add_file(
            "tests/test_cases.py",
            '"""Fixture test."""\n\nfrom __future__ import annotations\n\n'
            'import unittest\n\n\nclass ExampleTests(unittest.TestCase):\n'
            '    """Check the fixture."""\n\n'
            '    def test_value(self) -> None:\n'
            '        """Pass the fixture check."""\n'
            '        self.assertEqual(len("fixture"), 7)\n',
        )
        self.test.write_config(RUFF_CONFIG)
        self.accept_base()
        self.change_tool_lock()

        def run(*args: str) -> _CheckRun:
            with gate_inputs_in(gate, gate / "tools.lock.toml"):
                return self.run_gate(*args)

        return run

    def change_tool_lock(self) -> None:
        self.test.set_tool_version("ruff", "missing-fixture-version")

    def change_gate_source(self) -> None:
        path = self.test.gate / "quality_gate" / "source_chars.py"
        source = path.read_text(encoding="utf-8")
        original = "return _rejected_findings(relative, text, _REJECTED)"
        self.test.assertEqual(source.count(original), 1)
        path.write_text(source.replace(
            original,
            'return _rejected_findings(relative, text.replace("value", "\\x1balue"), _REJECTED)',
        ), encoding="utf-8")

    def seed_dependency_sensitive_lint(self) -> Callable[..., _CheckRun]:
        from support_lint import CLEAN_MODULE, config

        for relative in ("pkg/__init__.py", "pkg/a.py", "pkg/b.py", "tests/test_cases.py"):
            (self.test.repo / relative).unlink()
        self.test.add_file("src/lint-sample.el", CLEAN_MODULE)
        self.test.write_config(config('load_path = ["src"]\n'))
        dependency = CLEAN_MODULE.replace("lint-sample", "dep")
        self.test.add_file(
            "src/dep.el", dependency.replace("(defun", "(defvar fixture-variable 1)\n\n(defun"),
        )
        caller = CLEAN_MODULE.replace("(defun", "(require 'dep)\n\n(defun")
        self.test.add_file("src/lint-sample.el", caller.replace("42)", "fixture-variable)"))
        self.accept_base()
        self.test.add_file("src/dep.el", dependency)
        return self.run_gate
