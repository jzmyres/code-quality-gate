"""Reusable repositories and candidate cases for gate delta tests."""
from __future__ import annotations

import contextlib
import datetime
import json
import shutil
import subprocess
import sys
from collections.abc import Callable, Iterator
from pathlib import Path
from unittest import mock

import support
from support import (
    GATE, PYTHON_TEST_HEADER, TOOLS_LOCK, baseline_text, fixture_mapping, output, report_array,
    report_rows, report_text, report_value,
)

from quality_gate import checks, gate_result, module_graph, resources, tools
from quality_gate.json_input import array
from quality_gate.json_input import field as json_field

__all__ = ()


def shard_command(gate: Path) -> str:
    return json.dumps(["{python}", str(gate / "quality_gate" / "test_shards.py"), "-s", "tests"])


SHARD_COMMAND = shard_command(GATE)

CONFIG = r"""
schema = 2

[code]
patterns = ["*.py", "*.sh"]
shebangs = ["python*", "sh", "bash"]

[classes.source]
code = true
description = "Sources"
checks = ["lint", "tests", "chars"]

[classes.test]
code = true
test = true
description = "Test sources"
checks = ["tests"]

[classes.data]
code = false
description = "Data and configuration"

[[rule]]
pattern = "pkg/*"
class = "source"
reason = "Source modules"

[[rule]]
pattern = "tests/*.py"
class = "test"
reason = "Tests"

[[rule]]
pattern = "*.toml"
class = "data"
reason = "Configuration"

[[rule]]
pattern = "README.md"
class = "data"
reason = "Fixture data"

[[rule]]
pattern = ".gitignore"
class = "data"
reason = "Ignore rules"

[checks.lint]
adapter = "command"
tier = 1
enforcement = "enforced"
run = ["python3", "-c", "import sys; print(sys.argv[1:])", "{files}"]

[checks.chars]
adapter = "source_chars"
tier = 1
enforcement = "enforced"
scope = "changed"
base = "HEAD"

[checks.tests]
adapter = "tests"
tier = 1
enforcement = "enforced"
[checks.tests.python]
run = @SHARD_COMMAND@
tests_pattern = '^Ran (\d+) tests? in'
""".replace("@SHARD_COMMAND@", SHARD_COMMAND)

CRAP = """\
[checks.crap]
adapter = "crap"
python = {}
tier = 1
enforcement = "enforced"
requires = "tests"
threshold = 6
reasons.threshold = "exercise CRAP at the standard threshold"
"""

SHAPE_CONFIG = CONFIG.replace('"lint", "tests", "chars"', '"lint", "tests", "chars", "shape"') + CRAP + """\
[checks.shape]
adapter = "shape"
tier = 1
enforcement = "enforced"
scope = "changed"
base = "HEAD"
crap_check = "crap"
"""

GRAPH_CHECKS = """
[checks.graph]
adapter = "module_graph"
tier = 1
enforcement = "enforced"
classes = ["source"]

"""

SUITE_GRAPH = """
[checks.graph]
adapter = "module_graph"
tier = 1
enforcement = "enforced"
classes = ["source", "test"]
"""


UNITTEST_COMMAND = '["{python}", "-m", "unittest", "discover", "-s", "tests"]'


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
    return (policy.replace('"lint", "tests", "chars"', f'"lint", "tests", "chars", "{graph}"')
            .replace('checks = ["tests"]', f'checks = ["tests", "{graph}"]')
            .replace("[checks.tests]", SUITE_GRAPH.lstrip().replace("graph", graph, 1) + "\n[checks.tests]"))


def suite_policy(*, run: str = SHARD_COMMAND, graph: bool = True, graph_last: bool = False) -> str:
    """Return CONFIG running RUN, with a module graph over sources and tests before or after the suite."""
    config = CONFIG.replace(SHARD_COMMAND, run)
    if not graph:
        return config
    if graph_last:
        return (config.replace('"lint", "tests", "chars"', '"lint", "tests", "chars", "graph"')
                .replace('checks = ["tests"]', 'checks = ["tests", "graph"]')) + SUITE_GRAPH
    return graph_before_suite(config)


RUFF_CONFIG = CONFIG.replace(
    '["python3", "-c", "import sys; print(sys.argv[1:])", "{files}"]', '["{tool:ruff}", "--version"]',
)

CHARACTERS = """
[checks.chars]
adapter = "source_chars"
tier = 1
enforcement = "enforced"
baseline = "character-baseline.toml"
"""

EXPECTED_CASES = {
    "coverage-loss-on-untouched-code",
    "new-clone-with-untouched-peer",
    "last-caller-deletion",
    "new-cycle-through-untouched-nodes",
    "runtime-data-reads",
    "ratchet-expiry",
    "policy-change",
    "tool-change",
    "gate-change",
    "newly-resolved-import",
    "deletion-of-a-rules-last-match",
    "dependency-sensitive-lint",
}

_SCOPE_FIELDS = {"scope", "base", "resolved_base", "changed_paths", "widening_reasons"}
_CHECK_FIELDS = {
    "id", "kind", "tier", "enforcement", "adapter", "evidence", "metric_version", "execution", "outcome",
    "satisfied", "caused_by", "budget_seconds", "findings", "resolved_baseline_entries",
    "unmeasured_baseline_entries", "reason", "location_coverage", "tool",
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
            cwd=self.test.repo, env=self.test.env(), capture_output=True, text=True, timeout=120,
        )
        return child, self.test.parse_json(child)

    def commit_base(self) -> None:
        self.test.commit_all()
        self.revision = self.test.git("rev-parse", "HEAD").stdout.strip()

    def verify_base(
        self, *, judged: str | None = None, run: Callable[..., _CheckRun] | None = None,
    ) -> dict[str, object]:
        self.commit_base()
        run_gate = run or self.run_gate
        result, document = run_gate("--full", "--diff-base", judged or self.revision)
        self.test.assertEqual(result.returncode, 0, output(result))
        self.test.assertIn(document["decision"], {"accepted", "accepted_with_exceptions"})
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
        self, case: str, targeted_result: _CheckRun | None = None, *,
        run: Callable[..., _CheckRun] | None = None,
    ) -> tuple[_CheckRun, dict[str, object]]:
        run_gate = run or self.run_gate
        diff = ("--diff-base", self.revision)
        if targeted_result is None:
            targeted_result = run_gate("--base", self.revision, *diff)
        target, targeted = targeted_result
        full, complete = run_gate("--full", *diff)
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
        self, case: str, targeted_result: _CheckRun | None = None, *,
        run: Callable[..., _CheckRun] | None = None,
    ) -> dict[str, object]:
        (result, report), _ = self.candidate_reports(case, targeted_result, run=run)
        self.test.assertEqual(result.returncode, 1, output(result))
        return report

    def graph_policy(self) -> None:
        checks = '"lint", "tests", "chars", "graph"'
        self.test.write_config(CONFIG.replace('"lint", "tests", "chars"', checks) + GRAPH_CHECKS)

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
        self.test.write_config(
            self.config_for_gate().replace('scope = "changed"\nbase = "HEAD"', 'scope = "all"'),
        )

    def seed(self, case: str) -> Callable[..., _CheckRun]:
        """Commit CASE's base without a full run and make its candidate under a policy with a module graph
        check before the suite, as a consumer has; return the candidate's runner."""
        self.full_base = False
        write = self.test.write_config
        gate_changes = {
            "tool-change": (self.change_tool_lock, RUFF_CONFIG),
            "gate-change": (self.change_gate_source, CONFIG),
        }
        with mock.patch.object(self.test, "write_config", side_effect=lambda text: write(graph_before_suite(
            text, "imports",
        ))):
            self.test.write_config(self.test.config_path.read_text(encoding="utf-8"))
            if case in gate_changes:
                return self.seed_gate_checkout(*gate_changes[case])
            seeding: Callable[[], Callable[..., _CheckRun]] = getattr(self, "seed_" + case.replace("-", "_"))
            return seeding()

    def seed_gate_checkout(self, change: Callable[[], None], policy: str) -> Callable[..., _CheckRun]:
        """Commit a gate checkout at gate/ inside the repository, as a consumer has it, then CHANGE it."""
        gate = self.test.repo / "gate"
        (gate / "quality_gate").mkdir(parents=True)
        shutil.copy2(TOOLS_LOCK, gate / "tools.lock.toml")
        shutil.copy2(GATE / "quality_gate" / "source_chars.py", gate / "quality_gate" / "source_chars.py")
        self.test.gate = gate
        self.test.write_config(
            policy + '\n[classes.gate]\ncode = true\ndescription = "Gate checkout"\nchecks = ["chars"]\n'
            + '\n[[rule]]\npattern = "gate/quality_gate/*"\nclass = "gate"\nreason = "Gate checkout"\n',
        )
        self.accept_base()
        change()

        def run(*args: str) -> _CheckRun:
            with gate_inputs_in(gate, gate / "tools.lock.toml"):
                return self.run_gate(*args)
        return run

    def seed_coverage_loss_on_untouched_code(self) -> Callable[..., _CheckRun]:
        policy = CONFIG.replace('"lint", "tests", "chars"', '"lint", "tests", "chars", "crap"')
        self.test.write_config(policy + CRAP)
        self.test.add_file("pkg/a.py", "def branch(a, b):\n    if a and b:\n        return 1\n    return 0\n")
        self.write_case("from pkg.a import branch", "self.assertEqual((branch(1, 1), branch(0, 0)), (1, 0))")
        self.accept_base(expect=lambda before: self.test.assertEqual(
            self.test.check_by_id(before, "crap")["outcome"], "pass",
        ))
        self.write_case("", "self.assertTrue(True)")
        return self.run_gate

    def owner_case_coverage_loss_on_untouched_code(self) -> None:
        self.seed_coverage_loss_on_untouched_code()
        report = self.compare_rejected_candidate("coverage-loss-on-untouched-code")
        self.test.assertEqual(report["changed_paths"], ["tests/test_cases.py"])
        affected = {
            row["subject"]: row for row in report_rows(self.test.check_by_id(report, "crap"), "findings")
        }
        self.test.assertTrue(affected["pkg/a.py:branch"]["blocking"])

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
        self.test.add_file("quality-gate-clones.toml", baseline_text([]))
        self.accept_base()
        self.test.add_file("b.py", original)
        return self.run_gate

    def owner_case_new_clone_with_untouched_peer(self) -> None:
        self.seed_new_clone_with_untouched_peer()
        report = self.compare_rejected_candidate("new-clone-with-untouched-peer")
        self.test.assertEqual(report["changed_paths"], ["b.py"])
        rows = self.test.check_by_id(report, "clones")["findings"]
        self.test.assertTrue(
            any(
                {row["path"] for row in report_rows(finding, "locations")} == {"a.py", "b.py"}
                for finding in report_rows(rows)
            )
        )

    def seed_last_caller_deletion(self) -> Callable[..., _CheckRun]:
        self.test.write_config(SHAPE_CONFIG.replace('"chars", "shape"', '"chars", "crap", "shape"'))
        self.test.add_file("pkg/a.py", "def helper():\n    return 1\n")
        self.test.add_file("pkg/caller.py", "from pkg.a import helper\nvalue = helper()\n")
        self.write_case("", "self.assertTrue(True)")
        self.test.commit_all("original caller")
        initial = self.test.git("rev-parse", "HEAD").stdout.strip()
        self.test.add_file("pkg/caller.py", "from pkg.a import helper\nvalue = helper() + 1\n")
        self.accept_base(judged=initial)
        (self.test.repo / "pkg" / "caller.py").unlink()
        return self.run_gate

    def owner_case_last_caller_deletion(self) -> None:
        self.seed_last_caller_deletion()
        report = self.compare_rejected_candidate("last-caller-deletion")
        self.test.assertEqual(report["changed_paths"], ["pkg/caller.py"])
        rows = self.test.check_by_id(report, "shape")["findings"]
        self.test.assertEqual(
            [
                (report_value(row, "measurement", "rule"), report_value(row, "measurement", "file"))
                for row in report_rows(rows)
            ],
            [("UNCALLED", "pkg/a.py")],
        )

    def seed_new_cycle_through_untouched_nodes(self) -> Callable[..., _CheckRun]:
        self.graph_policy()
        self.test.add_file("pkg/c.py", "import pkg.b\n")
        self.accept_base()
        self.test.add_file("pkg/a.py", "import pkg.c\nvalue = 1\n")
        return self.run_gate

    def owner_case_new_cycle_through_untouched_nodes(self) -> None:
        self.seed_new_cycle_through_untouched_nodes()
        component = self.assert_graph_rebind("new-cycle-through-untouched-nodes", "pkg/a.py")
        self.test.assertCountEqual(component, ["pkg/a.py", "pkg/b.py", "pkg/c.py"])

    def seed_newly_resolved_import(self) -> Callable[..., _CheckRun]:
        self.graph_policy()
        self.test.add_file("pkg/b.py", "import pkg.new_provider\n")
        self.write_case("", "self.assertTrue(True)")
        self.accept_base(expect=lambda before: self.test.assertEqual(self.measured_src(before)["edges"], []))
        self.test.add_file("pkg/new_provider.py", "import pkg.b\n")
        return self.run_gate

    def owner_case_newly_resolved_import(self) -> None:
        self.seed_newly_resolved_import()
        component = self.assert_graph_rebind("newly-resolved-import", "pkg/new_provider.py")
        self.test.assertCountEqual(component, ["pkg/b.py", "pkg/new_provider.py"])

    def seed_runtime_data_reads(self) -> Callable[..., _CheckRun]:
        self.test.add_file(".gitignore", "__pycache__/\nstate.txt\n")
        self.test.add_file("state.txt", "ok")
        self.write_case("from pathlib import Path", "self.assertEqual(Path('state.txt').read_text(), 'ok')")
        command = 'from pathlib import Path; raise SystemExit(Path("state.txt").read_text() != "ok")'
        self.test.write_config(CONFIG.replace("import sys; print(sys.argv[1:])", command.replace('"', r'\"')))
        self.accept_base()
        self.test.add_file("state.txt", "bad")
        return self.run_gate

    def owner_case_runtime_data_reads(self) -> None:
        self.seed_runtime_data_reads()
        report = self.compare_rejected_candidate("runtime-data-reads")
        self.test.assertEqual(report["changed_paths"], [])
        self.test.assertEqual(self.test.check_by_id(report, "lint")["outcome"], "fail")
        suite = self.test.check_by_id(report, "tests")
        self.test.assertEqual(suite["outcome"], "fail")
        self.test.assertIn("--result-report", report_array(suite, "diagnostics", "argv"))
        self.test.assertTrue(
            any("runtime dependencies" in reason for reason in _strings(report["widening_reasons"]))
        )

    def seed_ratchet_expiry(self) -> Callable[..., _CheckRun]:
        self.test.write_config(CONFIG.split("[checks.chars]", 1)[0] + CHARACTERS
                          + "[checks.tests]" + CONFIG.split("[checks.tests]", 1)[1])
        self.test.add_file("pkg/b.py", "# " + chr(27) + "\n")
        entry = {"subject": "pkg/b.py:U+001B", "bound": 1, "reason": "fixture", "expires": "2020-01-02"}
        baseline = baseline_text([entry], check="chars", metric_version="source-chars/1")
        self.test.add_file("character-baseline.toml", baseline)
        self.accept_base(expect=lambda before: self.test.assertEqual(
            before["decision"], "accepted_with_exceptions",
        ))
        return self.run_gate

    def owner_case_ratchet_expiry(self) -> None:
        evaluate = gate_result.evaluate
        with mock.patch.object(gate_result, "evaluate", side_effect=lambda *args, **kwargs: evaluate(
            *args, **kwargs, today=datetime.date(2020, 1, 1),
        )):
            self.seed_ratchet_expiry()
        report = self.compare_rejected_candidate("ratchet-expiry")
        self.test.assertEqual(report["changed_paths"], [])
        finding, = report_rows(self.test.check_by_id(report, "chars"), "findings")
        self.test.assertTrue(finding["expired"])
        self.test.assertTrue(finding["blocking"])

    def seed_policy_change(self) -> Callable[..., _CheckRun]:
        def accepted(before: dict[str, object]) -> None:
            self.test.assertEqual(self.test.check_by_id(before, "lint")["outcome"], "pass")
            self.policy_sha256 = before["policy_sha256"]

        self.accept_base(expect=accepted)
        self.test.write_config(CONFIG.replace("[checks.lint]", '[checks.lint]\nmust_match = "required text"'))
        return self.run_gate

    def owner_case_policy_change(self) -> None:
        self.seed_policy_change()
        targeted = self.run_gate("--base", self.revision, "--diff-base", self.revision)
        lint = self.test.check_by_id(targeted[1], "lint")
        self.test.assertNotEqual(targeted[1]["policy_sha256"], self.policy_sha256)
        self.test.assertEqual(lint["outcome"], "fail")
        self.test.assertIn("required text", report_text(lint, "reason"))
        self.compare_rejected_candidate("policy-change", targeted)

    def change_tool_lock(self) -> None:
        self.test.set_tool_version("ruff", "missing-fixture-version")

    def owner_case_tool_change(self) -> None:
        self.test.fixture_gate()
        self.test.write_config(RUFF_CONFIG)
        before = self.verify_base()
        diagnostics = self.test.check_by_id(before, "lint")["diagnostics"]
        self.test.assertEqual(report_value(diagnostics, "argv"), [str(self.test.ruff_binary()), "--version"])
        self.test.assertIn("ruff ", report_text(diagnostics, "output_tail"))
        self.change_tool_lock()
        targeted = self.run_gate("--base", self.revision, "--diff-base", self.revision)
        lint = self.test.check_by_id(targeted[1], "lint")
        self.test.assertFalse(lint["satisfied"])
        self.test.assertIn("ruff missing-fixture-version is not installed", report_text(lint, "reason"))
        self.compare_rejected_candidate("tool-change", targeted)

    def change_gate_source(self) -> None:
        path = self.test.gate / "quality_gate" / "source_chars.py"
        source = path.read_text(encoding="utf-8")
        original = "return _file_findings(relative, source_bytes)"
        self.test.assertEqual(source.count(original), 1)
        path.write_text(source.replace(
            original, r'return _file_findings(relative, source_bytes.replace(b"value", b"\x1balue"))',
        ), encoding="utf-8")

    def owner_case_gate_change(self) -> None:
        self.test.fixture_gate()
        self.source_policy()
        before = self.verify_base(run=self.run_gate_process)
        self.test.assertEqual(self.test.check_by_id(before, "chars")["outcome"], "pass")
        self.change_gate_source()
        targeted = self.run_gate_process("--base", self.revision, "--diff-base", self.revision)
        self.test.assertEqual(targeted[1]["changed_paths"], [])
        findings = self.test.check_by_id(targeted[1], "chars")["findings"]
        self.test.assertEqual([row["subject"] for row in report_rows(findings)], ["pkg/a.py:U+001B"])
        self.compare_rejected_candidate("gate-change", targeted, run=self.run_gate_process)

    def seed_deletion_of_a_rules_last_match(self) -> Callable[..., _CheckRun]:
        self.test.write_config(
            CONFIG + '\n[[rule]]\npattern = "last.txt"\nclass = "data"\nreason = "fixture"\n',
        )
        self.test.add_file("last.txt", "last match\n")
        self.accept_base()
        (self.test.repo / "last.txt").unlink()
        return self.run_gate

    def owner_case_deletion_of_a_rules_last_match(self) -> None:
        self.seed_deletion_of_a_rules_last_match()
        report = self.compare_rejected_candidate("deletion-of-a-rules-last-match")
        inventory = self.test.check_by_id(report, "inventory")
        self.test.assertIn("last.txt", report_text(inventory, "reason"))
        self.test.assertIn("matches no file", report_text(inventory, "reason"))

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

    def owner_case_dependency_sensitive_lint(self) -> None:
        self.seed_dependency_sensitive_lint()
        report = self.compare_rejected_candidate("dependency-sensitive-lint")
        self.test.assertEqual(report["changed_paths"], ["src/dep.el"])
        lint = self.test.check_by_id(report, "lint")
        self.test.assertEqual(lint["outcome"], "fail")
        diagnostics = report_value(lint, "measurement", "diagnostics")
        self.test.assertEqual([(row["path"], row["rule"]) for row in report_rows(diagnostics)],
                              [("src/lint-sample.el", "byte-compile")])
        self.test.assertIn("fixture-variable", report_text(report_rows(diagnostics)[0], "message"))
        self.test.assertTrue(
            any(reason.startswith("lint:") for reason in _strings(report["widening_reasons"])),
        )
