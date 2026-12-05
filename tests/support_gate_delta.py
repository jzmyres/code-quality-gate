"""Reusable repositories and candidate cases for gate delta tests."""
from __future__ import annotations

import datetime
import hashlib
import json
import sqlite3
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from unittest import mock

import support
from support import (
    GATE, PYTHON_TEST_HEADER, baseline_text, fixture_mapping, output, report_array,
    report_rows, report_text, report_value,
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

[code]
patterns = ["*.py", "*.sh"]
shebangs = ["python*", "sh", "bash"]

[classes.source]
code = true
description = "Sources"
checks = ["lint", "tests", "chars"]

[classes.test]
code = true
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
adapter = "python_tests"
tier = 1
enforcement = "enforced"
run = @SHARD_COMMAND@
tests_pattern = '^Ran (\d+) tests? in'
""".replace("@SHARD_COMMAND@", SHARD_COMMAND)

CRAP = """\
[checks.crap]
adapter = "python_crap"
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


class GateDeltaFixture(support.SharedRepoCase):
    """Seed the same candidate repository for targeted and preflight checks."""

    def setUp(self) -> None:
        self.tools_dir = tools.tool_cache_dir().resolve()
        super().setUp()
        self.use_tool_cache(self.tools_dir)

    def _seed_repo(self) -> None:
        super()._seed_repo()
        (self.repo / "a.py").unlink()
        self.write_config(CONFIG)
        self.add_file("pkg/__init__.py", "")
        self.add_file("pkg/a.py", "value = 1\n")
        self.add_file("pkg/b.py", "import pkg.a\n")
        self.write_case("from pkg import a", "self.assertEqual(a.value, 1)")

    def write_case(self, imports: str, body: str) -> None:
        self.add_file(
            "tests/test_cases.py", PYTHON_TEST_HEADER + f"\n{imports}\nclass Example(unittest.TestCase):\n"
            f"    def test_value(self):\n        {body}\n",
        )

    def config_for_gate(self) -> str:
        return CONFIG.replace(SHARD_COMMAND, shard_command(self.gate))

    def run_gate(self, *args: str) -> _CheckRun:
        with mock.patch.object(resources.Sampler, "_sample", return_value=None):
            return self.run_json(*args)

    def run_gate_at(self, gate: Path, *args: str) -> _CheckRun:
        launch = (
            "import runpy, sys\n"
            f"sys.path.insert(0, {str(gate)!r})\n"
            "from quality_gate import resources\n"
            "resources.Sampler._sample = lambda self: None\n"
            f"runpy.run_path({str(gate / 'qg.py')!r}, run_name='__main__')\n"
        )
        argv = [sys.executable, "-I", "-B", "-c", launch,
                "--tools-dir", str(self.tools_dir), "--repo", str(self.repo)]
        child = subprocess.run(
            [*argv, "check", "--json", *args],
            cwd=self.repo, env=self.env(), capture_output=True, text=True, timeout=120,
        )
        return child, self.parse_json(child)

    def run_gate_process(self, *args: str) -> _CheckRun:
        return self.run_gate_at(self.gate, *args)

    def git_in(self, directory: Path, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", *args],
            cwd=directory,
            env=self.env(),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=True,
        )

    def add_gate_submodule(self, relative: str = "tools/gate") -> tuple[Path, Path]:
        upstream = self.fixture_gate()
        self.git_in(upstream, "init", "-q")
        self.git_in(upstream, "config", "user.name", "Fixture")
        self.git_in(upstream, "config", "user.email", "fixture@example.invalid")
        self.git_in(upstream, "add", "-A")
        self.git_in(upstream, "commit", "-q", "-m", "initial gate")
        self.write_config(
            CONFIG.replace(
                SHARD_COMMAND,
                json.dumps(["{python}", "-m", "unittest", "discover", "-s", "tests"]),
            )
            + '\n[[rule]]\npattern = ".gitmodules"\nclass = "data"\nreason = "Submodule config"\n'
            + f'\n[[rule]]\npattern = "{relative}"\nclass = "data"\nreason = "Gate submodule"\n'
        )
        self.git("-c", "protocol.file.allow=always", "submodule", "add", "-q", str(upstream), relative)
        return upstream, self.repo / relative

    def bump_gate_submodule(self, upstream: Path, relative: str = "tools/gate") -> str:
        (upstream / "NOTE.txt").write_text("pin bump\n", encoding="utf-8")
        self.git_in(upstream, "add", "NOTE.txt")
        self.git_in(upstream, "commit", "-q", "-m", "bump gate")
        submodule = self.repo / relative
        self.git_in(submodule, "-c", "protocol.file.allow=always", "pull", "-q", "--ff-only")
        self.git("add", relative)
        self.git("commit", "-q", "-m", "bump gate submodule")
        return self.git_in(submodule, "rev-parse", "HEAD").stdout.strip()

    def verify_base(
        self, *, judged: str | None = None, run: Callable[..., _CheckRun] | None = None,
    ) -> dict[str, object]:
        self.commit_all()
        self.revision = self.git("rev-parse", "HEAD").stdout.strip()
        run_gate = run or self.run_gate
        result, document = run_gate("--full", "--diff-base", judged or self.revision)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn(document["decision"], {"accepted", "accepted_with_exceptions"})
        self.assertEqual(document["scope"], "full")
        self.assertIs(document["dirty"], expr2=False)
        return document

    def measured_src(self, document: dict[str, object]) -> dict[str, object]:
        return fixture_mapping(self.check_by_id(document, "graph")["measurement"], "measurement")

    def compare_fields(self, case: str, path: str, targeted: object, full: object) -> None:
        if isinstance(targeted, dict) and isinstance(full, dict):
            for key in sorted(targeted.keys() | full.keys()):
                where = f"{path}.{key}"
                self.assertIn(key, targeted, f"{case} {where}: missing in targeted")
                self.assertIn(key, full, f"{case} {where}: missing in full")
                self.compare_fields(case, where, targeted[key], full[key])
        elif isinstance(targeted, list) and isinstance(full, list):
            self.assertEqual(len(targeted), len(full), f"{case} {path}.length")
            for index, (left, right) in enumerate(zip(targeted, full, strict=True)):
                self.compare_fields(case, f"{path}[{index}]", left, right)
        else:
            self.assertEqual(targeted, full, f"{case} {path}")

    def compare_check(
        self, case: str, targeted: dict[str, object], full: dict[str, object],
    ) -> None:
        path = f"checks.{full['id']}"
        for key in sorted(targeted.keys() | full.keys()):
            where = f"{path}.{key}"
            if key in {"selection", "duration_seconds", "test_resources"}:
                continue
            self.assertIn(key, targeted, f"{case} {where}: missing in targeted")
            self.assertIn(key, full, f"{case} {where}: missing in full")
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
                self.assertIn(key, _CHECK_FIELDS, f"{case} {where}: unmapped field")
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
        self.assertEqual(full.returncode, target.returncode, f"{case}: {output(full)}")
        self.assertEqual((targeted["scope"], complete["scope"]), ("targeted", "full"))
        for key in sorted(targeted.keys() | complete.keys()):
            if key == "checks":
                target_rows, full_rows = _rows(targeted[key]), _rows(complete[key])
                self.assertEqual([row["id"] for row in target_rows], [row["id"] for row in full_rows])
                for left, right in zip(target_rows, full_rows, strict=True):
                    self.compare_check(case, left, right)
            elif key not in _SCOPE_FIELDS:
                self.assertEqual(key in targeted, key in complete, f"{case} {key}: missing field")
                self.compare_fields(case, key, targeted[key], complete[key])
        return (target, targeted), complete

    def compare_rejected_candidate(
        self, case: str, targeted_result: _CheckRun | None = None, *,
        run: Callable[..., _CheckRun] | None = None,
    ) -> dict[str, object]:
        (result, report), _ = self.candidate_reports(case, targeted_result, run=run)
        self.assertEqual(result.returncode, 1, output(result))
        return report

    def graph_policy(self) -> None:
        checks = '"lint", "tests", "chars", "graph"'
        self.write_config(CONFIG.replace('"lint", "tests", "chars"', checks) + GRAPH_CHECKS)

    def assert_graph_rebind(self, name: str, changed_path: str) -> list[str]:
        with mock.patch.object(module_graph, "parse_source", wraps=module_graph.parse_source) as parse:
            targeted = self.run_gate("--base", self.revision, "--diff-base", self.revision)
        self.assertTrue({changed_path, "pkg/b.py"}.issubset(call.args[1] for call in parse.call_args_list))
        report = self.compare_rejected_candidate(name, targeted)
        graph = self.check_by_id(report, "graph")
        finding, = report_rows(graph, "findings")
        component: object = report_value(finding, "measurement", "component")
        assert isinstance(component, list) and all(isinstance(path, str) for path in component)
        return component

    def source_policy(self) -> None:
        self.write_config(self.config_for_gate().replace('scope = "changed"\nbase = "HEAD"', 'scope = "all"'))

    def owner_case_coverage_loss_on_untouched_code(self) -> None:
        policy = CONFIG.replace('"lint", "tests", "chars"', '"lint", "tests", "chars", "crap"')
        self.write_config(policy + CRAP)
        self.add_file("pkg/a.py", "def branch(a, b):\n    if a and b:\n        return 1\n    return 0\n")
        self.write_case("from pkg.a import branch", "self.assertEqual((branch(1, 1), branch(0, 0)), (1, 0))")
        before = self.verify_base()
        self.assertEqual(self.check_by_id(before, "crap")["outcome"], "pass")
        self.write_case("", "self.assertTrue(True)")
        report = self.compare_rejected_candidate("coverage-loss-on-untouched-code")
        self.assertEqual(report["changed_paths"], ["tests/test_cases.py"])
        affected = {row["subject"]: row for row in report_rows(self.check_by_id(report, "crap"), "findings")}
        self.assertTrue(affected["pkg/a.py:branch"]["blocking"])

    def owner_case_new_clone_with_untouched_peer(self) -> None:
        from support import with_clones

        self.write_config(with_clones())
        (self.repo / "pkg" / "__init__.py").unlink()
        (self.repo / "pkg" / "a.py").unlink()
        (self.repo / "pkg" / "b.py").unlink()
        (self.repo / "tests" / "test_cases.py").unlink()
        original = (
            "def collect(paths):\n"
            "    count = 0\n    total = 0\n    for path in paths:\n"
            "        if not path.exists():\n            continue\n"
            "        content = path.read_text(encoding='utf-8')\n"
            "        count = count + 1\n        total = total + len(content)\n"
            "    return f'{count} files with {total} bytes'\n"
        )
        self.add_file("a.py", original)
        self.add_file("quality-gate-clones.toml", baseline_text([]))
        self.verify_base()
        self.add_file("b.py", original)
        report = self.compare_rejected_candidate("new-clone-with-untouched-peer")
        self.assertEqual(report["changed_paths"], ["b.py"])
        rows = self.check_by_id(report, "clones")["findings"]
        self.assertTrue(
            any(
                {row["path"] for row in report_rows(finding, "locations")} == {"a.py", "b.py"}
                for finding in report_rows(rows)
            )
        )

    def owner_case_last_caller_deletion(self) -> None:
        self.write_config(SHAPE_CONFIG.replace('"chars", "shape"', '"chars", "crap", "shape"'))
        self.add_file("pkg/a.py", "def helper():\n    return 1\n")
        self.add_file("pkg/caller.py", "from pkg.a import helper\nvalue = helper()\n")
        self.write_case("", "self.assertTrue(True)")
        self.commit_all("original caller")
        initial = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("pkg/caller.py", "from pkg.a import helper\nvalue = helper() + 1\n")
        self.verify_base(judged=initial)
        (self.repo / "pkg" / "caller.py").unlink()
        report = self.compare_rejected_candidate("last-caller-deletion")
        self.assertEqual(report["changed_paths"], ["pkg/caller.py"])
        rows = self.check_by_id(report, "shape")["findings"]
        self.assertEqual(
            [
                (report_value(row, "measurement", "rule"), report_value(row, "measurement", "file"))
                for row in report_rows(rows)
            ],
            [("UNCALLED", "pkg/a.py")],
        )

    def owner_case_new_cycle_through_untouched_nodes(self) -> None:
        self.graph_policy()
        self.add_file("pkg/c.py", "import pkg.b\n")
        self.verify_base()
        self.add_file("pkg/a.py", "import pkg.c\nvalue = 1\n")
        component = self.assert_graph_rebind("new-cycle-through-untouched-nodes", "pkg/a.py")
        self.assertCountEqual(component, ["pkg/a.py", "pkg/b.py", "pkg/c.py"])

    def owner_case_newly_resolved_import(self) -> None:
        self.graph_policy()
        self.add_file("pkg/b.py", "import pkg.new_provider\n")
        self.write_case("", "self.assertTrue(True)")
        before = self.verify_base()
        self.assertEqual(self.measured_src(before)["edges"], [])
        self.add_file("pkg/new_provider.py", "import pkg.b\n")
        component = self.assert_graph_rebind("newly-resolved-import", "pkg/new_provider.py")
        self.assertCountEqual(component, ["pkg/b.py", "pkg/new_provider.py"])

    def owner_case_runtime_data_reads(self) -> None:
        self.add_file(".gitignore", "__pycache__/\nstate.txt\n")
        self.add_file("state.txt", "ok")
        self.write_case("from pathlib import Path", "self.assertEqual(Path('state.txt').read_text(), 'ok')")
        command = 'from pathlib import Path; raise SystemExit(Path("state.txt").read_text() != "ok")'
        self.write_config(CONFIG.replace("import sys; print(sys.argv[1:])", command.replace('"', r'\"')))
        self.verify_base()
        self.add_file("state.txt", "bad")
        report = self.compare_rejected_candidate("runtime-data-reads")
        self.assertEqual(report["changed_paths"], [])
        self.assertEqual(self.check_by_id(report, "lint")["outcome"], "fail")
        suite = self.check_by_id(report, "tests")
        self.assertEqual(suite["outcome"], "fail")
        self.assertIn("--result-report", report_array(suite, "diagnostics", "argv"))
        self.assertTrue(
            any("runtime dependencies" in reason for reason in _strings(report["widening_reasons"]))
        )

    def seed_expiring_ratchet_entry(self) -> None:
        self.write_config(CONFIG.split("[checks.chars]", 1)[0] + CHARACTERS
                          + "[checks.tests]" + CONFIG.split("[checks.tests]", 1)[1])
        self.add_file("pkg/b.py", "# " + chr(27) + "\n")
        entry = {"subject": "pkg/b.py:U+001B", "bound": 1, "reason": "fixture", "expires": "2030-01-02"}
        baseline = baseline_text([entry], check="chars", metric_version="source-chars/1")
        self.add_file("character-baseline.toml", baseline)

    def ratchet_day(self, day: int) -> mock._patch[mock.MagicMock]:
        date = mock.Mock()
        date.today.return_value = datetime.date(2030, 1, day)
        return mock.patch.object(checks, "datetime", mock.Mock(date=date))

    def owner_case_ratchet_expiry(self) -> None:
        self.seed_expiring_ratchet_entry()
        with self.ratchet_day(1):
            before = self.verify_base()
        self.assertEqual(before["decision"], "accepted_with_exceptions")
        with self.ratchet_day(3):
            report = self.compare_rejected_candidate("ratchet-expiry")
        self.assertEqual(report["changed_paths"], [])
        finding, = report_rows(self.check_by_id(report, "chars"), "findings")
        self.assertTrue(finding["expired"])
        self.assertTrue(finding["blocking"])

    def owner_case_policy_change(self) -> None:
        before = self.verify_base()
        self.assertEqual(self.check_by_id(before, "lint")["outcome"], "pass")
        self.write_config(CONFIG.replace("[checks.lint]", '[checks.lint]\nmust_match = "required text"'))
        targeted = self.run_gate("--base", self.revision, "--diff-base", self.revision)
        lint = self.check_by_id(targeted[1], "lint")
        self.assertNotEqual(targeted[1]["policy_sha256"], before["policy_sha256"])
        self.assertEqual(lint["outcome"], "fail")
        self.assertIn("required text", report_text(lint, "reason"))
        self.compare_rejected_candidate("policy-change", targeted)

    def owner_case_tool_change(self) -> None:
        self.fixture_gate()
        self.write_config(CONFIG.replace(
            '["python3", "-c", "import sys; print(sys.argv[1:])", "{files}"]',
            '["{tool:ruff}", "--version"]',
        ))
        before = self.verify_base()
        diagnostics = self.check_by_id(before, "lint")["diagnostics"]
        self.assertEqual(report_value(diagnostics, "argv"), [str(self.ruff_binary()), "--version"])
        self.assertIn("ruff ", report_text(diagnostics, "output_tail"))
        self.set_tool_version("ruff", "missing-fixture-version")
        targeted = self.run_gate("--base", self.revision, "--diff-base", self.revision)
        lint = self.check_by_id(targeted[1], "lint")
        self.assertFalse(lint["satisfied"])
        self.assertIn("ruff missing-fixture-version is not installed", report_text(lint, "reason"))
        self.compare_rejected_candidate("tool-change", targeted)

    def owner_case_gate_change(self) -> None:
        gate = self.fixture_gate()
        self.source_policy()
        before = self.verify_base(run=self.run_gate_process)
        self.assertEqual(self.check_by_id(before, "chars")["outcome"], "pass")
        path = gate / "quality_gate" / "source_chars.py"
        source = path.read_text(encoding="utf-8")
        original = "return _file_findings(relative, source_bytes)"
        self.assertEqual(source.count(original), 1)
        path.write_text(source.replace(
            original, r'return _file_findings(relative, source_bytes.replace(b"value", b"\x1balue"))',
        ), encoding="utf-8")
        targeted = self.run_gate_process("--base", self.revision, "--diff-base", self.revision)
        self.assertEqual(targeted[1]["changed_paths"], [])
        findings = self.check_by_id(targeted[1], "chars")["findings"]
        self.assertEqual([row["subject"] for row in report_rows(findings)], ["pkg/a.py:U+001B"])
        self.compare_rejected_candidate("gate-change", targeted, run=self.run_gate_process)

    def owner_case_deletion_of_a_rules_last_match(self) -> None:
        self.write_config(CONFIG + '\n[[rule]]\npattern = "last.txt"\nclass = "data"\nreason = "fixture"\n')
        self.add_file("last.txt", "last match\n")
        self.verify_base()
        (self.repo / "last.txt").unlink()
        report = self.compare_rejected_candidate("deletion-of-a-rules-last-match")
        inventory = self.check_by_id(report, "inventory")
        self.assertIn("last.txt", report_text(inventory, "reason"))
        self.assertIn("matches no file", report_text(inventory, "reason"))

    def owner_case_dependency_sensitive_lint(self) -> None:
        from support_lint import CLEAN_MODULE, config

        for relative in ("pkg/__init__.py", "pkg/a.py", "pkg/b.py", "tests/test_cases.py"):
            (self.repo / relative).unlink()
        self.add_file("src/lint-sample.el", CLEAN_MODULE)
        self.write_config(config('load_path = ["src"]\n'))
        dependency = CLEAN_MODULE.replace("lint-sample", "dep")
        self.add_file("src/dep.el", dependency.replace("(defun", "(defvar fixture-variable 1)\n\n(defun"))
        caller = CLEAN_MODULE.replace("(defun", "(require 'dep)\n\n(defun")
        self.add_file("src/lint-sample.el", caller.replace("42)", "fixture-variable)"))
        self.verify_base()
        self.add_file("src/dep.el", dependency)
        targeted = self.run_gate("--base", self.revision, "--diff-base", self.revision)
        report = self.compare_rejected_candidate("dependency-sensitive-lint", targeted)
        self.assertEqual(report["changed_paths"], ["src/dep.el"])
        lint = self.check_by_id(report, "lint")
        self.assertEqual(lint["outcome"], "fail")
        diagnostics = report_value(lint, "measurement", "diagnostics")
        self.assertEqual([(row["path"], row["rule"]) for row in report_rows(diagnostics)],
                         [("src/lint-sample.el", "byte-compile")])
        self.assertIn("fixture-variable", report_text(report_rows(diagnostics)[0], "message"))
        self.assertTrue(any(reason.startswith("lint:") for reason in _strings(report["widening_reasons"])))


def write_stamped_test_map(case: support.FixtureCase) -> tuple[Path, str, str]:
    """Commit the fixture repository and write a stamped function map next to it."""
    case.commit_all()
    commit = case.git("rev-parse", "HEAD").stdout.strip()
    digest = hashlib.sha256(case.config_path.read_bytes()).hexdigest()
    path = case.base / "test-map.json"
    path.write_text(json.dumps({
        "commit": commit,
        "policy_sha256": digest,
        "tests": {"tests/test_item.py::test_read": {"a.py": ["Item.read", "read"]}},
    }), encoding="utf-8")
    return path, commit, digest


def write_synthetic_test_map(
    case: support.FixtureCase,
    *,
    commit: str,
    inputs: dict[str, dict[str, str | None] | None],
    tests: dict[str, dict[str, list[str]]] | None = None,
    suite_inputs: dict[str, str | None] | None = None,
    name: str = "test-map.json",
) -> Path:
    """Write a synthetic stamped test map with per-test and suite-level inputs for a fixture."""
    digest = hashlib.sha256((case.repo / "quality-gate.toml").read_bytes()).hexdigest()
    path = case.base / name
    path.write_text(json.dumps({
        "commit": commit,
        "policy_sha256": digest,
        "tests": tests or {},
        "inputs": inputs,
        "suite_inputs": {} if suite_inputs is None else suite_inputs,
    }), encoding="utf-8")
    return path


def setup_ignored_runtime_input_repo(case: support.FixtureCase, *, config: str) -> str:
    """Create a repo where an untouched pytest reads a gitignored file, plus an unrelated module."""
    case.write_config(config)
    case.add_file(".gitignore", "__pycache__/\nruntime.txt\n")
    case.add_file("runtime.txt", "ok\n")
    case.add_file("a.py", "value = 1\n")
    case.add_file(
        "tests/test_runtime.py",
        "from pathlib import Path\n\n"
        "def test_reads_ignored_input():\n"
        "    assert Path('runtime.txt').read_text(encoding='utf-8') == 'ok\\n'\n",
    )
    case.commit_all()
    return case.git("rev-parse", "HEAD").stdout.strip()


def setup_runtime_probe_repo(
    case: support.FixtureCase,
    *,
    config: str,
    ignored: str,
    files: dict[str, str],
) -> str:
    """Create and commit a repo with ignored runtime fixtures and an unrelated module."""
    case.write_config(config)
    case.add_file(".gitignore", "__pycache__/\n" + ignored)
    case.add_file("a.py", "value = 1\n")
    for name, text in files.items():
        case.add_file(name, text)
    case.commit_all()
    return case.git("rev-parse", "HEAD").stdout.strip()


def write_sqlite_value(path: Path, value: int) -> None:
    """Replace a one-row SQLite database fixture with the given integer value."""
    path.unlink(missing_ok=True)
    connection = sqlite3.connect(path)
    try:
        with connection:
            connection.execute("create table t (v integer)")
            connection.execute("insert into t values (?)", (value,))
    finally:
        connection.close()
