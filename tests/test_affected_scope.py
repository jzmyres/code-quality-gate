"""Exercise affected selection through the gate in a disposable repository."""
from __future__ import annotations

import datetime
import json
import io
import os
import shlex
import subprocess
import sys
import tomllib
import tarfile
import unittest
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from types import FrameType
from typing import Unpack
from unittest import mock

from support import fixture_mapping
from support import report_array, report_object
from support import report_rows, report_text, report_value
from support import (
    BASE_CONFIG, GATE, PYTHON_TEST_HEADER, FixtureCase,
    RunOptions, UncheckedGitLaunchError, baseline_text, fixture_check, output,
)

from quality_gate import (
    checks, comments, env_surface, files, module_graph, python_lang, runner, source_chars, tools,
)
from quality_gate import gate_result, ratchet
from quality_gate.json_input import array
from quality_gate.json_input import field as json_field
from quality_gate.policy import CheckDef, Config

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

_DOCUMENT_FIELDS = {
    "schema", "gate_version", "revision", "dirty", "policy_sha256", "decision", "state", "obligations",
    "prune", "error", "trust", "diff_base", "policy_diff_bases", "evaluation_date",
    "active_layer", "layers", "layer_order", "change_cost", "history", "worklist_churn",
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


_CHECKED_GIT_CODE = files.run_git.__code__
_TEST_CASE_CODE = unittest.TestCase.run.__code__
_GIT_PROGRAM_INDEX = {"subprocess.Popen": 0, "os.posix_spawn": 0, "os.exec": 0, "os.spawn": 1}


def _decode_executable(value: object) -> str:
    if isinstance(value, (str, bytes, os.PathLike)):
        return os.fsdecode(value)
    raise TypeError(f"invalid executable {value!r}")


def _launched_git(event: str, args: tuple[object, ...]) -> bool:
    if event == "os.system":
        arguments = shlex.shlex(_decode_executable(args[0]), posix=True, punctuation_chars=True)
        arguments.commenters = ""
        arguments.whitespace_split = True
        try:
            executable = next(arguments, "")
        except ValueError:
            return False
    elif event in _GIT_PROGRAM_INDEX:
        executable = _decode_executable(args[_GIT_PROGRAM_INDEX[event]])
    else:
        return False
    return Path(executable).name == "git"


def _check_git_launch(event: str, args: tuple[object, ...]) -> None:
    if not _launched_git(event, args):
        return
    source = None
    frame: FrameType | None = sys._getframe(1)
    while frame is not None:
        code = frame.f_code
        if code is _CHECKED_GIT_CODE:
            return
        if code is _TEST_CASE_CODE:
            break
        if source is None and Path(code.co_filename).parent.name == "quality_gate":
            source = f"{code.co_filename}:{frame.f_lineno}"
        frame = frame.f_back
    if source is not None:
        command = args[:3] if event == "os.spawn" else args[:2]
        raise UncheckedGitLaunchError(f"Git launch outside run_git from {source}: {command!r}")


sys.addaudithook(_check_git_launch)


class RecordLayerTests(FixtureCase):
    def record_fixture(self, *, chars_baseline: bool = True) -> None:
        policy = BASE_CONFIG.replace('checks = ["smoke"]', 'checks = ["smoke", "detail", "chars", "shape"]')
        for name, layer, enforcement in (
            ("detail", "detail", "enforced"),
            ("shape", "shape", "advisory"),
        ):
            policy += f"""
[checks.{name}]
adapter = "command"
tier = 1
enforcement = "{enforcement}"
layer = "{layer}"
baseline = "{name}.toml"
run = ["python3", "-c", "raise SystemExit(1)"]
"""
        chars = CHARACTERS if chars_baseline else CHARACTERS.split("baseline =")[0]
        self.write_config(policy + chars)
        self.paths = {}
        for name in ("detail", "shape"):
            self.paths[name] = self.add_file(
                f"{name}.toml", baseline_text([], check=name, metric_version="command-exit/1"),
            )
        if chars_baseline:
            entry = {"subject": "a.py:U+001B", "bound": 4, "reason": "older reason", "expires": "2099-01-01"}
            self.paths["chars"] = self.add_file(
                "character-baseline.toml",
                baseline_text([entry], check="chars", metric_version="source-chars/1"),
            )
        self.add_file("a.py", "# \x1b\x07\x07\n")
        self.commit_all()

    def record_detail(self, reason: str = "seed detail debt") -> _CheckRun:
        return self.run_json("--full", "--record", "detail", "--reason", reason)

    def test_recordable_check_requires_a_verdict_and_a_baseline_for_findings(self) -> None:
        without_baseline = fixture_check("detail")
        check = replace(without_baseline, baseline=self.repo / "detail.toml")
        failure = gate_result.check_result(check, None, "fail")
        self.assertIs(checks._recordable_check(check, failure), check)

        incomplete = gate_result.check_result(check, None, "error", execution="error")
        with self.assertRaisesRegex(checks.GateError, r"^detail: incomplete measurement \(error\)$"):
            checks._recordable_check(check, incomplete)

        passed = gate_result.check_result(without_baseline, None, "pass")
        for missing in (None, without_baseline):
            with self.subTest(has_check=missing is not None):
                self.assertIsNone(checks._recordable_check(missing, passed))
                with self.assertRaisesRegex(
                    checks.GateError, "^detail: has findings but no baseline key in the policy$",
                ):
                    checks._recordable_check(missing, failure)

    def test_record_refuses_an_absolute_module_contract_finding(self) -> None:
        check = fixture_check("module-graph")
        result = gate_result.check_result(check, None, "fail", findings=[{"rule": "module-interface"}])
        with self.assertRaisesRegex(checks.GateError, "module-interface.*cannot be recorded"):
            checks._require_recordable_result(result)

    def test_record_writes_only_detail_and_full_check_passes(self) -> None:
        self.record_fixture()
        policy = self.config_path.read_bytes()
        shape = self.paths["shape"].read_bytes()
        original = tomllib.loads(self.paths["chars"].read_text())["entry"]

        result, report = self.record_detail()

        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(report["scope"], "record")
        self.assertEqual(
            list(fixture_mapping(fixture_mapping(report["record"], "record")["entries"], "entries").items()),
            [("detail", 1), ("chars", 1)],
        )
        self.assertIn("detail: recorded 1 entry", result.stderr)
        self.assertIn("chars: recorded 1 entry", result.stderr)
        self.assertEqual(self.check_by_id(report, "shape")["outcome"], "fail")
        self.assertEqual(self.config_path.read_bytes(), policy)
        self.assertEqual(self.paths["shape"].read_bytes(), shape)
        expected = {"subject": "a.py:U+0007", "bound": 2, "reason": "seed detail debt"}
        self.assertEqual(tomllib.loads(self.paths["chars"].read_text())["entry"], [*original, expected])

        result, report = self.run_json("--full")

        self.assertEqual(result.returncode, 0, output(result))
        for name in ("detail", "chars"):
            self.assertTrue(self.check_by_id(report, name)["satisfied"])
        recorded = self.paths["chars"].read_bytes()
        result, report = self.record_detail()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(fixture_mapping(report["record"], "record")["entries"], {})
        self.assertEqual(self.paths["chars"].read_bytes(), recorded)

    def test_record_reason_with_delete_character_round_trips(self) -> None:
        self.record_fixture()
        reason = "seed debt for \u007f in source"

        result, _ = self.record_detail(reason)

        self.assertEqual(result.returncode, 0, output(result))
        for name in ("detail", "chars"):
            entries = tomllib.loads(self.paths[name].read_text(encoding="utf-8"))["entry"]
            self.assertEqual(entries[-1]["reason"], reason)

    def assert_record_refused(
        self, diagnostic: str, *, expected_edits: dict[str, bytes] | None = None,
    ) -> None:
        before = {name: path.read_bytes() for name, path in self.paths.items()}
        policy = self.config_path.read_bytes()
        paths = set(self.repo.iterdir())

        result, report = self.record_detail()

        self.assertEqual(result.returncode, 1, output(result))
        reason = _text(fixture_mapping(report["record"], "record")["reason"])
        self.assertRegex(reason, r"^(chars|.*/character-baseline\.toml): ")
        self.assertIn(diagnostic, result.stderr)
        self.assertIn(reason, result.stderr)
        self.assertEqual(fixture_mapping(report["record"], "record")["entries"], {})
        self.assertEqual(
            {name: path.read_bytes() for name, path in self.paths.items()},
            before | (expected_edits or {}),
        )
        self.assertEqual(self.config_path.read_bytes(), policy)
        self.assertEqual(set(self.repo.iterdir()), paths)

    def test_record_refuses_a_check_without_baseline_key(self) -> None:
        self.record_fixture(chars_baseline=False)
        self.assert_record_refused("no baseline")
        self.assertFalse((self.repo / "character-baseline.toml").exists())

    def test_record_skips_a_clean_check_without_baseline_key(self) -> None:
        self.record_fixture(chars_baseline=False)
        self.add_file("a.py", "# ordinary text\n")

        result, report = self.record_detail()

        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(self.check_by_id(report, "chars")["outcome"], "pass")
        self.assertEqual(report_value(report, "record", "entries"), {"detail": 1})
        self.assertFalse((self.repo / "character-baseline.toml").exists())

    def test_record_refuses_an_unmeasured_subject(self) -> None:
        self.record_fixture()
        finding = source_chars._not_scanned_finding("a.py")
        with mock.patch.object(source_chars, "_scan_file", return_value=[finding]):
            self.assert_record_refused("unmeasured")

    def test_record_refuses_a_finding_missing_a_field(self) -> None:
        self.record_fixture()
        missing_bound = ratchet.Finding("a.py:U+0007", 1, "a.py:1")
        object.__setattr__(missing_bound, "value", None)
        for field, finding in (("subject", ratchet.Finding("", 1, "a.py:1")), ("bound", missing_bound)):
            with self.subTest(field=field), mock.patch.object(
                source_chars, "_scan_file", return_value=[finding],
            ):
                self.assert_record_refused(field)

    def test_record_refuses_a_completed_check_without_ratchet_measurement(self) -> None:
        self.record_fixture()
        run_check = checks._run_check

        def omit_ratchet(
            check: CheckDef, *, workspace: checks._CheckWorkspace,
            execution: checks._CheckExecution, destination: checks._CheckDestination,
        ) -> gate_result.CheckResult:
            result = run_check(check, workspace=workspace, execution=execution, destination=destination)
            if result.id == "chars":
                result.ratchet = None
            return result

        with mock.patch.object(checks, "_run_check", side_effect=omit_ratchet):
            self.assert_record_refused("missing ratchet measurement")

    def test_record_refuses_an_incomplete_measurement(self) -> None:
        self.record_fixture()
        with mock.patch.object(source_chars, "_scan_file", side_effect=ratchet.GateError("scan failed")):
            self.assert_record_refused("incomplete measurement (error)")

    def test_record_refuses_a_baseline_changed_after_measurement(self) -> None:
        self.record_fixture()
        destination = self.paths["chars"]
        updated = destination.read_bytes().replace(b"older reason", b"concurrent edit")
        write_recorded = checks._write_recorded

        def edit_then_stage(config: Config, results: list[gate_result.CheckResult],
                            candidates: gate_result.Baselines) -> None:
            destination.write_bytes(updated)
            write_recorded(config, results, candidates)

        with mock.patch.object(checks, "_write_recorded", side_effect=edit_then_stage):
            self.assert_record_refused(
                "baseline changed after measurement", expected_edits={"chars": updated},
            )

    def assert_record_refuses_publication_after_edit(self, *, replace_file: bool) -> None:
        self.record_fixture()
        destination = self.paths["chars"]
        publish_recorded = checks._publish_recorded
        original = destination.read_bytes()
        updated = original if replace_file else original + b"\n# concurrent edit\n"

        def edit_then_publish(plan: list[tuple[Path, Path, Path, bytes]]) -> None:
            if replace_file:
                replacement = self.base / "external.toml"
                replacement.write_bytes(updated)
                replacement.replace(destination)
            else:
                destination.write_bytes(updated)
            publish_recorded(plan)

        with mock.patch.object(checks, "_publish_recorded", side_effect=edit_then_publish):
            self.assert_record_refused(
                "baseline changed before publication", expected_edits={"chars": updated},
            )

    def test_record_refuses_a_baseline_edited_before_publication(self) -> None:
        self.assert_record_refuses_publication_after_edit(replace_file=False)

    def test_record_refuses_a_baseline_replaced_before_publication(self) -> None:
        self.assert_record_refuses_publication_after_edit(replace_file=True)

    def test_record_rolls_back_if_a_baseline_replacement_fails(self) -> None:
        self.record_fixture()
        original_replace = os.replace

        def fail_second_replacement(source: Path, destination: Path) -> None:
            if Path(source).name == "recorded" and destination == self.paths["chars"]:
                raise OSError("chars: fixture publication failure")
            return original_replace(source, destination)

        with mock.patch.object(os, "replace", side_effect=fail_second_replacement):
            self.assert_record_refused("fixture publication failure")


class GateDeltaTests(FixtureCase):
    def setUp(self) -> None:
        self.tools_dir = tools.tool_cache_dir().resolve()
        super().setUp()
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

    def tool_env(self) -> dict[str, str]:
        self.use_tool_cache(self.tools_dir)
        return self.env()

    def config_for_gate(self) -> str:
        return CONFIG.replace(SHARD_COMMAND, shard_command(self.gate))

    def run_gate(self, *args: str) -> _CheckRun:
        if self.gate == GATE:
            return self.run_json(*args, env=self.tool_env())
        argv = [*self.python_prefix(), str(self.gate / "qg.py"),
                "--tools-dir", str(self.tools_dir), "--repo", str(self.repo)]
        child = subprocess.run(
            [*argv, "check", "--json", *args],
            cwd=self.repo, env=self.env(self.tool_env()), capture_output=True, text=True, timeout=120,
        )
        return child, self.parse_json(child)

    def verify_base(self, *, judged: str | None = None) -> dict[str, object]:
        self.commit_all()
        self.revision = self.git("rev-parse", "HEAD").stdout.strip()
        result, document = self.run_gate("--full", "--diff-base", judged or self.revision)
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

    def compare_candidate(
        self, case: str, targeted_result: _CheckRun | None = None, *, expected: int = 1,
    ) -> dict[str, object]:
        diff = ("--diff-base", self.revision)
        if targeted_result is None:
            targeted_result = self.run_gate("--base", self.revision, *diff)
        target, targeted = targeted_result
        full, complete = self.run_gate("--full", *diff)
        self.assertEqual(target.returncode, expected, output(target))
        self.assertEqual(full.returncode, target.returncode, f"{case}: {output(full)}")
        self.assertEqual((targeted["scope"], complete["scope"]), ("targeted", "full"))
        for key in sorted(targeted.keys() | complete.keys()):
            if key == "checks":
                target_rows, full_rows = _rows(targeted[key]), _rows(complete[key])
                self.assertEqual([row["id"] for row in target_rows], [row["id"] for row in full_rows])
                for left, right in zip(target_rows, full_rows, strict=True):
                    self.compare_check(case, left, right)
            elif key not in _SCOPE_FIELDS:
                self.assertIn(key, _DOCUMENT_FIELDS, f"{case} {key}: unmapped field")
                self.assertEqual(key in targeted, key in complete, f"{case} {key}: missing field")
                self.compare_fields(case, key, targeted[key], complete[key])
        return targeted

    def case_coverage(self, name: str) -> None:
        policy = CONFIG.replace('"lint", "tests", "chars"', '"lint", "tests", "chars", "crap"')
        self.write_config(policy + CRAP)
        self.add_file("pkg/a.py", "def branch(a, b):\n    if a and b:\n        return 1\n    return 0\n")
        self.write_case("from pkg.a import branch", "self.assertEqual((branch(1, 1), branch(0, 0)), (1, 0))")
        before = self.verify_base()
        self.assertEqual(self.check_by_id(before, "crap")["outcome"], "pass")
        self.write_case("", "self.assertTrue(True)")
        report = self.compare_candidate(name)
        self.assertEqual(report["changed_paths"], ["tests/test_cases.py"])
        affected = {row["subject"]: row for row in report_rows(self.check_by_id(report, "crap"), "findings")}
        self.assertTrue(affected["pkg/a.py:branch"]["blocking"])

    def case_clone(self, name: str) -> None:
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
        report = self.compare_candidate(name)
        self.assertEqual(report["changed_paths"], ["b.py"])
        rows = self.check_by_id(report, "clones")["findings"]
        self.assertTrue(
            any(
                {row["path"] for row in report_rows(finding, "locations")} == {"a.py", "b.py"}
                for finding in report_rows(rows)
            )
        )

    def case_last_caller(self, name: str) -> None:
        self.write_config(SHAPE_CONFIG.replace('"chars", "shape"', '"chars", "crap", "shape"'))
        self.add_file("pkg/a.py", "def helper():\n    return 1\n")
        self.add_file("pkg/caller.py", "from pkg.a import helper\nvalue = helper()\n")
        self.write_case("", "self.assertTrue(True)")
        self.commit_all("original caller")
        initial = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("pkg/caller.py", "from pkg.a import helper\nvalue = helper() + 1\n")
        self.verify_base(judged=initial)
        (self.repo / "pkg" / "caller.py").unlink()
        report = self.compare_candidate(name)
        self.assertEqual(report["changed_paths"], ["pkg/caller.py"])
        rows = self.check_by_id(report, "shape")["findings"]
        self.assertEqual(
            [
                (report_value(row, "measurement", "rule"), report_value(row, "measurement", "file"))
                for row in report_rows(rows)
            ],
            [("UNCALLED", "pkg/a.py")],
        )

    def graph_policy(self) -> None:
        checks = '"lint", "tests", "chars", "graph"'
        self.write_config(CONFIG.replace('"lint", "tests", "chars"', checks) + GRAPH_CHECKS)

    def assert_graph_rebind(self, name: str, changed_path: str) -> list[str]:
        with mock.patch.object(module_graph, "parse_source", wraps=module_graph.parse_source) as parse:
            targeted = self.run_gate("--base", self.revision, "--diff-base", self.revision)
        self.assertTrue({changed_path, "pkg/b.py"}.issubset(call.args[1] for call in parse.call_args_list))
        report = self.compare_candidate(name, targeted)
        graph = self.check_by_id(report, "graph")
        finding, = report_rows(graph, "findings")
        component: object = report_value(finding, "measurement", "component")
        assert isinstance(component, list) and all(isinstance(path, str) for path in component)
        return component

    def case_cycle(self, name: str) -> None:
        self.graph_policy()
        self.add_file("pkg/c.py", "import pkg.b\n")
        self.verify_base()
        self.add_file("pkg/a.py", "import pkg.c\nvalue = 1\n")
        component = self.assert_graph_rebind(name, "pkg/a.py")
        self.assertCountEqual(component, ["pkg/a.py", "pkg/b.py", "pkg/c.py"])

    def case_import_provider(self, name: str) -> None:
        self.graph_policy()
        self.add_file("pkg/b.py", "import pkg.new_provider\n")
        self.write_case("", "self.assertTrue(True)")
        before = self.verify_base()
        self.assertEqual(self.measured_src(before)["edges"], [])
        self.add_file("pkg/new_provider.py", "import pkg.b\n")
        component = self.assert_graph_rebind(name, "pkg/new_provider.py")
        self.assertCountEqual(component, ["pkg/b.py", "pkg/new_provider.py"])

    def case_runtime_data(self, name: str) -> None:
        self.add_file(".gitignore", "__pycache__/\nstate.txt\n")
        self.add_file("state.txt", "ok")
        self.write_case("from pathlib import Path", "self.assertEqual(Path('state.txt').read_text(), 'ok')")
        command = 'from pathlib import Path; raise SystemExit(Path("state.txt").read_text() != "ok")'
        self.write_config(CONFIG.replace("import sys; print(sys.argv[1:])", command.replace('"', r'\"')))
        self.verify_base()
        self.add_file("state.txt", "bad")
        report = self.compare_candidate(name)
        self.assertEqual(report["changed_paths"], [])
        self.assertEqual(self.check_by_id(report, "lint")["outcome"], "fail")
        suite = self.check_by_id(report, "tests")
        self.assertEqual(suite["outcome"], "fail")
        self.assertIn("--result-report", report_array(suite, "diagnostics", "argv"))
        self.assertTrue(
            any("runtime dependencies" in reason for reason in _strings(report["widening_reasons"]))
        )

    def case_expiry(self, name: str) -> None:
        self.write_config(CONFIG.split("[checks.chars]", 1)[0] + CHARACTERS
                          + "[checks.tests]" + CONFIG.split("[checks.tests]", 1)[1])
        self.add_file("pkg/b.py", "# " + chr(27) + "\n")
        entry = {"subject": "pkg/b.py:U+001B", "bound": 1, "reason": "fixture", "expires": "2030-01-02"}
        baseline = baseline_text([entry], check="chars", metric_version="source-chars/1")
        self.add_file("character-baseline.toml", baseline)
        evaluate = gate_result.evaluate

        def at(day: int) -> mock._patch[mock.MagicMock]:
            return mock.patch.object(gate_result, "evaluate", side_effect=lambda *args, **kwargs: evaluate(
                *args, **kwargs, today=datetime.date(2030, 1, day),
            ))

        with at(1):
            before = self.verify_base()
        self.assertEqual(before["decision"], "accepted_with_exceptions")
        with at(3):
            report = self.compare_candidate(name)
        self.assertEqual(report["changed_paths"], [])
        finding, = report_rows(self.check_by_id(report, "chars"), "findings")
        self.assertTrue(finding["expired"])
        self.assertTrue(finding["blocking"])

    def case_policy(self, name: str) -> None:
        before = self.verify_base()
        self.assertEqual(self.check_by_id(before, "lint")["outcome"], "pass")
        self.write_config(CONFIG.replace("[checks.lint]", '[checks.lint]\nmust_match = "required text"'))
        targeted = self.run_gate("--base", self.revision, "--diff-base", self.revision)
        lint = self.check_by_id(targeted[1], "lint")
        self.assertNotEqual(targeted[1]["policy_sha256"], before["policy_sha256"])
        self.assertEqual(lint["outcome"], "fail")
        self.assertIn("required text", report_text(lint, "reason"))
        self.compare_candidate(name, targeted)

    def case_tool(self, name: str) -> None:
        self.fixture_gate()
        self.write_config(self.config_for_gate().replace(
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
        self.compare_candidate(name, targeted)

    def case_gate(self, name: str) -> None:
        gate = self.fixture_gate()
        self.source_policy()
        before = self.verify_base()
        self.assertEqual(self.check_by_id(before, "chars")["outcome"], "pass")
        path = gate / "quality_gate" / "source_chars.py"
        source = path.read_text(encoding="utf-8")
        original = "return _file_findings(relative, source_bytes)"
        self.assertEqual(source.count(original), 1)
        path.write_text(source.replace(
            original, r'return _file_findings(relative, source_bytes.replace(b"value", b"\x1balue"))',
        ), encoding="utf-8")
        targeted = self.run_gate("--base", self.revision, "--diff-base", self.revision)
        self.assertEqual(targeted[1]["changed_paths"], [])
        findings = self.check_by_id(targeted[1], "chars")["findings"]
        self.assertEqual([row["subject"] for row in report_rows(findings)], ["pkg/a.py:U+001B"])
        self.compare_candidate(name, targeted)

    def case_rule_deletion(self, name: str) -> None:
        self.write_config(CONFIG + '\n[[rule]]\npattern = "last.txt"\nclass = "data"\nreason = "fixture"\n')
        self.add_file("last.txt", "last match\n")
        self.verify_base()
        (self.repo / "last.txt").unlink()
        report = self.compare_candidate(name)
        inventory = self.check_by_id(report, "inventory")
        self.assertIn("last.txt", report_text(inventory, "reason"))
        self.assertIn("matches no file", report_text(inventory, "reason"))

    def case_lint(self, name: str) -> None:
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
        report = self.compare_candidate(name)
        self.assertEqual(report["changed_paths"], ["src/dep.el"])
        lint = self.check_by_id(report, "lint")
        self.assertEqual(lint["outcome"], "fail")
        diagnostics = report_value(lint, "measurement", "diagnostics")
        self.assertEqual([(row["path"], row["rule"]) for row in report_rows(diagnostics)],
                         [("src/lint-sample.el", "byte-compile")])
        self.assertIn("fixture-variable", report_text(report_rows(diagnostics)[0], "message"))
        self.assertTrue(any(reason.startswith("lint:") for reason in _strings(report["widening_reasons"])))

    def test_owner_cases(self) -> None:
        registry = {
            "coverage-loss-on-untouched-code": self.case_coverage,
            "new-clone-with-untouched-peer": self.case_clone,
            "last-caller-deletion": self.case_last_caller,
            "new-cycle-through-untouched-nodes": self.case_cycle,
            "runtime-data-reads": self.case_runtime_data,
            "ratchet-expiry": self.case_expiry,
            "policy-change": self.case_policy,
            "tool-change": self.case_tool,
            "gate-change": self.case_gate,
            "newly-resolved-import": self.case_import_provider,
            "deletion-of-a-rules-last-match": self.case_rule_deletion,
            "dependency-sensitive-lint": self.case_lint,
        }
        missing = sorted(EXPECTED_CASES - registry.keys())
        extra = sorted(registry.keys() - EXPECTED_CASES)
        self.assertFalse(missing or extra, "\n".join([
            *(f"missing owner case {name}" for name in missing),
            *(f"unmapped fixture {name}" for name in extra),
        ]))
        for name, fixture in registry.items():
            with self.subTest(case=name):
                self.setUp()
                fixture(name)


    def test_named_scope_result_trust_and_workflow_contracts(self) -> None:
        names = (
            "test_diff_base.OneResolutionTests.test_full_diff_base_wins_and_evaluates_tiers",
            "test_diff_base.OneResolutionTests.test_partial_keeps_a_separate_targeted_reference",
            "test_diff_base.OneResolutionTests.test_policy_diff_base_is_pinned_before_dispatch",
            "test_gate_result.LedgerProjectionTests.test_unwind_record_keeps_unknown_scope_details_and_active_dispatch",
            "test_result.GateLedgerTests.test_empty_targeted_diff_keeps_runtime_and_records_real_execution",
            "test_result.GateLedgerTests.test_shared_override_is_taken_from_the_scheduler",
            "test_result.GateLedgerTests.test_trusted_targeted_uses_merge_base_and_records_final_trust_decision",
            "test_workflow.FullVerificationEntryTests.test_tracked_full_verification_entries_capture_explicit_full",
            "test_workflow.FullVerificationEntryTests.test_tracked_discovery_preserves_git_diagnostics",
            "test_test_efficiency.TestEvidenceTests.test_partial_base_preserves_the_configured_workers",
            "test_adapters.GitPayloadCommandTests.test_only_expected_git_payload_statuses_are_returned",
            "test_result.GateLedgerTests.test_git_inspections_preserve_index_bytes_after_a_tracked_mtime_change",
            "test_result.GateLedgerTests.test_identity_git_failures_reach_result_and_ledger",
            "test_trust.IdentityTrustTests.test_effective_baseline_digest_uses_canonical_utf8",
            "test_gate_result.CheckedGitTests.test_keeps_git_stderr_on_signal_budget_and_cleanup_failure",
            "test_test_shards.ShardsTests.test_runner_rejects_the_removed_affected_protocol",
            "test_worklist.WorklistGitFailureTests.test_signalled_git_churn_preserves_stderr",
        )
        suite = unittest.defaultTestLoader.loadTestsFromNames(names)
        result = unittest.TestResult()
        suite.run(result)
        problems = [f"{test}: {message}" for test, message in [*result.failures, *result.errors]]
        self.assertEqual(result.testsRun, len(names))
        self.assertFalse(problems, "\n".join(problems))

    def source_policy(self) -> None:
        self.write_config(self.config_for_gate().replace('scope = "changed"\nbase = "HEAD"', 'scope = "all"'))

    def assert_widened(self, fragment: str, *args: str) -> dict[str, object]:
        with mock.patch.object(source_chars, "_scan_file", wraps=source_chars._scan_file) as scan:
            result, document = self.run_gate(*args)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(document["scope"], "targeted")
        self.assertIn(fragment, " ".join(_strings(document["widening_reasons"])))
        self.assertIn("pkg/a.py", [call.args[1] for call in scan.call_args_list])
        return document

    def test_partial_history_measures_head_instead_of_the_judged_base(self) -> None:
        self.write_config(self.config_for_gate() + """
[history]
commits = 5
reasons.commits = "include the commits in the fixture history"
""")
        self.commit_all("base")
        base = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("pkg/a.py", "value = 2\n")
        self.commit_all("candidate")

        result, document = self.run_gate("--only", "chars", "--diff-base", base)

        self.assertEqual(result.returncode, 0, output(result))
        measurement = fixture_mapping(document["history"], "history")
        self.assertEqual(measurement["range"], {"newest": document["revision"], "oldest": base, "commits": 2})
        self.assertEqual(
            fixture_mapping(measurement["files"], "history files")["pkg/a.py"],
            {"revisions": 2, "added": 2, "deleted": 1},
        )
        self.assertEqual(measurement["functions"], [])

    def test_empty_diff_measures_current_sources_on_every_run(self) -> None:
        self.source_policy()
        self.verify_base()
        for _ in range(2):
            report = self.assert_widened("runtime dependencies")
            self.assertEqual(report["changed_paths"], [])

    def test_changed_scope_reads_only_the_judged_selection(self) -> None:
        self.verify_base()
        self.add_file("pkg/b.py", "import pkg.a\nvalue = 3\n")
        with mock.patch.object(source_chars, "_scan_file", wraps=source_chars._scan_file) as scan:
            targeted = self.run_gate("--base", self.revision, "--diff-base", self.revision)
        self.compare_candidate("judged-source-selection", targeted, expected=0)
        self.assertEqual([call.args[1] for call in scan.call_args_list], ["pkg/b.py"])

    def test_live_change_hidden_by_index_flags_still_reaches_the_check(self) -> None:
        self.verify_base()
        for flag in ("assume-unchanged", "skip-worktree"):
            with self.subTest(flag=flag):
                self.git("update-index", f"--{flag}", "pkg/b.py")
                self.add_file("pkg/b.py", "import pkg.a\n# " + chr(27) + "\n")
                self.assertEqual(self.git("diff", "--name-only", self.revision).stdout, "")
                report = self.compare_candidate(f"{flag}-masks-worktree-edit")
                self.assertEqual(report["changed_paths"], ["pkg/b.py"])
                findings = self.check_by_id(report, "chars")["findings"]
                self.assertEqual([row["subject"] for row in report_rows(findings)], ["pkg/b.py:U+001B"])
                self.add_file("pkg/b.py", "import pkg.a\n")
                self.assertEqual(files.live_diff_paths(
                    self.repo, self.revision, "fixture change selection", include_deleted=False,
                ), [])
                self.git("update-index", f"--no-{flag}", "pkg/b.py")

    def test_git_inspection_failures_keep_the_original_diagnostic(self) -> None:
        self.commit_all()
        launch = files.run
        cases = (
            (("rev-parse", "main^{commit}"), ()),
            (("rev-parse", "HEAD^{commit}"), ("--full", "--diff-base", "HEAD")),
            (("merge-base",), ()),
            (("ls-files", "-v", "-z"), ()),
        )
        for args, options in cases:
            with self.subTest(args=args, options=options):
                diagnostic = "fatal: injected failure for " + " ".join(args)

                def fail_probe(
                    argv: list[str], args: tuple[str, ...] = args, diagnostic: str = diagnostic,
                    **kwargs: Unpack[RunOptions],
                ) -> runner.RunResult:
                    if all(arg in argv for arg in args):
                        return runner.RunResult(tuple(argv), "completed", 128, stderr=diagnostic.encode())
                    return launch(argv, **kwargs)

                with mock.patch.object(files, "run", side_effect=fail_probe):
                    result, report = self.run_gate(*options)
                self.assertNotEqual(result.returncode, 0, output(result))
                self.assertEqual(report["scope"], "full" if options else "targeted")
                self.assertEqual(report["decision"], "error")
                self.assertIn(diagnostic, _text(report["error"]))
                self.assertIn(diagnostic, result.stderr)

    def test_prune_write_cannot_be_reported_as_full_verification(self) -> None:
        prefix, rest = CONFIG.split("[checks.chars]", 1)
        watch_baseline = (
            'run = ["python3", "-c", "from pathlib import Path; '
            "assert 'pkg/b.py' in Path('character-baseline.toml').read_text()"
            '", "{files}"]'
        )
        prefix = prefix[:prefix.index("run = [")] + watch_baseline + "\n"
        self.write_config(prefix + CHARACTERS + "[checks.tests]" + rest.split("[checks.tests]", 1)[1])
        entry = {"subject": "pkg/b.py:U+001B", "bound": 1, "reason": "fixture"}
        baseline = baseline_text([entry], check="chars", metric_version="source-chars/1")
        self.add_file("character-baseline.toml", baseline)
        self.commit_all()
        for args in ((), ("--full",)):
            with self.subTest(args=args):
                self.add_file("character-baseline.toml", baseline)
                full, verification = self.run_gate("--full")
                self.assertEqual(full.returncode, 0, output(full))
                self.assertEqual(verification["decision"], "accepted")
                ledger = self.base / "prune.jsonl"
                result, report = self.run_gate(*args, "--prune", "chars", "--ledger", str(ledger))
                self.assertEqual(result.returncode, 0, output(result))
                self.assertTrue(fixture_mapping(report["prune"], "prune")["performed"])
                self.assertEqual(report["decision"], "accepted")
                self.assertEqual(report["obligations"], verification["obligations"])
                rejected, explicit = self.run_gate("--full")
                self.assertEqual(rejected.returncode, 1, output(rejected))
                self.assertEqual(explicit["decision"], "rejected")
                self.assertEqual(report["scope"], "prune")
                record = json.loads(ledger.read_text(encoding="utf-8").splitlines()[-1])
                self.assertEqual(record["scope"], report["scope"])

    def prune_fixture(self) -> Path:
        prefix = CONFIG.split("[checks.chars]", 1)[0]
        tests = CONFIG.split("[checks.tests]", 1)[1]
        self.write_config(prefix + CHARACTERS + "[checks.tests]" + tests)
        entry = {"subject": "pkg/b.py:U+001B", "bound": 1, "reason": "fixture"}
        baseline = baseline_text([entry], check="chars", metric_version="source-chars/1")
        path = self.add_file("character-baseline.toml", baseline)
        self.commit_all()
        return path

    def test_prune_rejects_missing_ledger_parent_before_writing_baseline(self) -> None:
        path = self.prune_fixture()
        before = path.read_bytes()
        ledger = self.base / "missing" / "prune.jsonl"

        result, report = self.run_gate("--prune", "chars", "--ledger", str(ledger))

        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn(str(ledger), _text(report["error"]))
        self.assertFalse(fixture_mapping(report["prune"], "prune")["performed"])
        self.assertEqual(path.read_bytes(), before)

    def test_prune_records_dirty_ledger_end_after_changing_a_clean_baseline(self) -> None:
        path = self.prune_fixture()
        before = path.read_bytes()
        ledger = self.base / "prune.jsonl"
        head = self.git("rev-parse", "HEAD").stdout.strip()

        result, report = self.run_gate("--prune", "chars", "--ledger", str(ledger))

        self.assertEqual(result.returncode, 0, output(result))
        self.assertTrue(fixture_mapping(report["prune"], "prune")["performed"])
        self.assertNotEqual(path.read_bytes(), before)
        record = json.loads(ledger.read_text(encoding="utf-8"))
        self.assertEqual(record["start"], {"revision": head, "dirty": False})
        self.assertEqual(record["end"], {"revision": head, "dirty": True})
        self.assertIsNone(record["attribution_revision"])

    def test_prune_reports_whether_baseline_bytes_changed_before_a_write_failure(self) -> None:
        path = self.prune_fixture()
        before = path.read_bytes()
        config = self.repo / "quality-gate.toml"
        second_check = CHARACTERS.replace("[checks.chars]", "[checks.chars-second]")
        second_check = second_check.replace("character-baseline.toml", "second-baseline.toml")
        self.write_config(config.read_text(encoding="utf-8").replace(
            '"lint", "tests", "chars"', '"lint", "tests", "chars", "chars-second"',
        ) + second_check)
        second = self.add_file("second-baseline.toml", baseline_text(
            [], check="chars-second", metric_version="source-chars/1",
        ))
        self.commit_all()
        second_before = second.read_bytes()
        ledger = self.base / "failed-write.jsonl"
        write_baseline = checks.write_baseline
        error = "fixture baseline write failure"

        for failed_check, with_ledger in (("chars-second", False), ("chars-second", True), ("chars", False)):
            with self.subTest(failed_check=failed_check, with_ledger=with_ledger):
                path.write_bytes(before)

                def fail_write(
                    destination: Path, entries: list[ratchet.BaselineEntry], failed_check: str = failed_check,
                    *, check_id: str, metric_version: str,
                ) -> bytes:
                    if check_id == failed_check:
                        raise checks.GateError(error)
                    return write_baseline(
                        destination, entries, check_id=check_id, metric_version=metric_version
                    )

                args = ("--ledger", str(ledger)) if with_ledger else ()
                with mock.patch.object(checks, "write_baseline", side_effect=fail_write):
                    result, report = self.run_gate("--prune", "chars", "--prune", "chars-second", *args)

                changed = failed_check == "chars-second"
                self.assertEqual(path.read_bytes() != before, changed, output(result))
                self.assertEqual(second.read_bytes(), second_before)
                if with_ledger:
                    record = json.loads(ledger.read_text(encoding="utf-8"))
                    self.assertFalse(record["start"]["dirty"])
                    self.assertTrue(record["end"]["dirty"])
                self.assertIs(fixture_mapping(report["prune"], "prune")["performed"], changed)
                self.assertEqual(
                    fixture_mapping(report["prune"], "prune")["reason"],
                    f"{failed_check}: {error}" if changed else error,
                )
                self.assertEqual(result.returncode, 2 if changed else 1, output(result))

    def test_prune_reports_performed_when_ledger_publication_fails(self) -> None:
        path = self.prune_fixture()
        before = path.read_bytes()
        ledger = self.base / "prune.jsonl"

        with mock.patch.object(
            checks.gate_result, "_publish_first_record",
            side_effect=PermissionError("fixture ledger failure"),
        ) as publish:
            result, report = self.run_gate("--prune", "chars", "--ledger", str(ledger))

        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(report["decision"], "error")
        self.assertIn("fixture ledger failure", _text(report["error"]))
        self.assertTrue(fixture_mapping(report["prune"], "prune")["performed"])
        self.assertNotEqual(path.read_bytes(), before)
        publish.assert_called_once_with(ledger, mock.ANY)

    def test_prune_leaves_baseline_unchanged_when_candidate_status_fails(self) -> None:
        path = self.prune_fixture()
        before = path.read_bytes()
        launch = files.run
        diagnostic = "fatal: injected failure in the final candidate status sample"
        for with_ledger in (False, True):
            with self.subTest(with_ledger=with_ledger):
                path.write_bytes(before)
                ledger = self.base / "failed-prune.jsonl"
                status = ["status", "--porcelain"]
                if with_ledger:
                    status.extend(["--untracked-files=all", "--ignore-submodules=none"])

                def fail_status(
                    argv: list[str], status: list[str] = status, **kwargs: Unpack[RunOptions],
                ) -> runner.RunResult:
                    if measure.called and argv[-len(status):] == status:
                        return runner.RunResult(tuple(argv), "completed", 128, stderr=diagnostic.encode())
                    return launch(argv, **kwargs)

                args = ("--ledger", str(ledger)) if with_ledger else ()
                with (
                    mock.patch.object(files, "run", side_effect=fail_status),
                    mock.patch.object(source_chars, "_scan_file", wraps=source_chars._scan_file) as measure,
                ):
                    result, report = self.run_gate("--prune", "chars", *args)
                self.assertTrue(measure.called)
                self.assertNotEqual(result.returncode, 0, output(result))
                self.assertEqual(report["scope"], "prune")
                self.assertEqual(report["decision"], "error")
                self.assertIn(diagnostic, _text(report["error"]))
                self.assertFalse(fixture_mapping(report["prune"], "prune")["performed"])
                self.assertEqual(path.read_bytes(), before)
                if with_ledger:
                    record = json.loads(ledger.read_text(encoding="utf-8").splitlines()[-1])
                    self.assertEqual(record["decision"], "error")
                    self.assertFalse(record["complete"])

    def test_prune_leaves_baseline_unchanged_after_an_unrelated_execution_error(self) -> None:
        path = self.prune_fixture()
        before = path.read_bytes()
        hygiene = checks.hygiene_result
        diagnostic = "fatal: injected failure during hygiene enumeration"

        def fail_hygiene(root: Path, config: Config) -> files._HygieneResult:
            child = runner.RunResult(("git",), "completed", 128, stderr=diagnostic.encode())
            with mock.patch.object(files, "run", return_value=child):
                return hygiene(root, config)

        with mock.patch.object(checks, "hygiene_result", side_effect=fail_hygiene):
            result, report = self.run_gate("--prune", "chars")
        self.assertNotEqual(result.returncode, 0, output(result))
        self.assertIn(diagnostic, result.stderr)
        self.assertEqual(self.check_by_id(report, "hygiene")["execution"], "error")
        self.assertTrue(self.check_by_id(report, "chars")["satisfied"], output(result))
        self.assertFalse(fixture_mapping(report["prune"], "prune")["performed"])
        self.assertEqual(path.read_bytes(), before)

    def graph_findings(self, root: Path, *, historical: bool = False) -> tuple[set[str], set[str]]:
        checks = ("module-graph", "module-tree") if historical else ("module-graph",)
        result = subprocess.run(
            [*self.python_prefix(), str(root / "qg.py"), "check", "--only", *checks, "--json"],
            cwd=root, env=self.env(self.tool_env()), capture_output=True, text=True, timeout=120,
        )
        document = self.parse_json(result)
        self.assertTrue(document["checks"], output(result))
        graph = self.check_by_id(document, "module-graph")
        for identifier in checks:
            check = self.check_by_id(document, identifier)
            self.assertEqual(check["execution"], "completed", output(result))
            self.assertTrue(report_value(check, "measurement", "edges"), output(result))
            self.assertFalse(report_value(check, "measurement", "reader_refusals"), output(result))
        cycles = {
            report_text(row, "subject")
            for row in report_rows(graph, "findings")
            if "measurement" in row and "cycle" in report_object(row, "measurement")
            and report_object(row, "measurement").get("rule") != "module-cycle"
        }
        folder_check = self.check_by_id(document, "module-tree") if historical else graph
        folders = {
            report_text(row, "subject")
            for row in report_rows(folder_check, "findings")
            if "measurement" in row and report_object(row, "measurement").get("rule") in {
                "subtree-internal", "ancestor-internal", "folder-cycle",
            }
        }
        return cycles, folders

    def test_no_new_graph_cycle_or_tree_finding_relative_to_db07ec9(self) -> None:
        self.repo = self.base / "graph-base"
        self.repo.mkdir()
        base = files.git(GATE, ["archive", "db07ec9"], "gate delta base archive")
        with tarfile.open(fileobj=io.BytesIO(base)) as archive:
            archive.extractall(self.repo, filter="data")
        files.git(self.repo, ["init", "-q"], "gate delta base repository")
        files.git(self.repo, ["add", "-A"], "gate delta base inventory")
        base_cycles, base_tree = self.graph_findings(self.repo, historical=True)
        cycles, tree = self.graph_findings(GATE)
        self.assertEqual(cycles - base_cycles, set())
        self.assertEqual(tree - base_tree, set())

    def assert_git_launch_refused(self, launch: Callable[[], None]) -> None:
        launch.__code__ = launch.__code__.replace(co_filename=files.__file__)
        with self.assertRaisesRegex(AssertionError, r"Git launch outside run_git.*files.py.*git"):
            launch()

    def test_git_audit_hook_rejects_split_argv_subprocess(self) -> None:
        def bypass(_repo: Path) -> None:
            subprocess.run("git status".split(), cwd=self.repo, capture_output=True, check=True)

        bypass.__code__ = bypass.__code__.replace(co_filename=files.__file__)
        with (
            mock.patch("quality_gate.cli.resolve_repo", side_effect=bypass),
            self.assertRaisesRegex(AssertionError, r"Git launch outside run_git.*files.py.*status"),
        ):
            self.run_qg("check")

    def test_git_audit_hook_rejects_posix_spawn(self) -> None:
        def bypass() -> None:
            pid = os.posix_spawnp("git", ["git", "--version"], os.environ)
            os.waitpid(pid, 0)

        self.assert_git_launch_refused(bypass)

    def test_git_audit_hook_rejects_exec(self) -> None:
        def bypass() -> None:
            sys.audit("os.exec", b"/usr/bin/git", [b"git", b"--version"], None)

        self.assert_git_launch_refused(bypass)

    def test_git_audit_hook_rejects_spawn(self) -> None:
        argv = ["/usr/bin/git", "--version"]

        def bypass() -> int:
            return os.spawnv(os.P_WAIT, argv[0], argv)

        def emit_spawn() -> None:
            sys.audit("os.spawn", os.P_WAIT, argv[0], argv, None)

        bypass.__code__ = bypass.__code__.replace(co_filename=files.__file__)
        with self.subTest(event="os.exec"):
            self.assertEqual(bypass(), 127)
        with self.subTest(event="os.spawn"):
            self.assert_git_launch_refused(emit_spawn)

    def test_git_audit_hook_rejects_system(self) -> None:
        def bypass() -> None:
            os.system("git --version")

        self.assert_git_launch_refused(bypass)

    def test_git_audit_hook_allows_checked_launches_fixtures_and_display_names(self) -> None:
        def label() -> str:
            display_name = "git"
            return display_name

        label.__code__ = label.__code__.replace(co_filename=files.__file__)
        self.assertEqual(label(), "git")
        self.assertIsInstance(self.git("status").stdout, str)
        self.assertEqual(files.run_git(self.repo, ["status"], "audit test status").returncode, 0)

    def test_unavailable_default_reference_preserves_targeted_scope(self) -> None:
        self.source_policy()
        self.commit_all()
        self.git("branch", "-m", "work")
        document = self.assert_widened("scope base unavailable")
        self.assertIsNone(document["resolved_base"])
        self.assertIsNone(document["changed_paths"])
        result, error = self.run_gate("--base", "main")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(error["scope"], "targeted")
        self.assertIn("no such revision", _text(error["error"]))

    def test_valid_ref_with_no_merge_base_widens(self) -> None:
        self.source_policy()
        self.commit_all()
        tree = self.git("rev-parse", "HEAD^{tree}").stdout.strip()
        unrelated = self.git("commit-tree", tree, "-m", "unrelated").stdout.strip()
        document = self.assert_widened("scope merge base unavailable", "--base", unrelated)
        self.assertEqual(document["base"], unrelated)
        self.assertIsNone(document["resolved_base"])

    def test_empty_targeted_diff_reports_zero_file_command_as_not_applicable(self) -> None:
        self.write_config(CONFIG.replace('"lint", "tests", "chars"', '"tests", "chars"'))
        self.commit_all()
        result, document = self.run_gate("--base", "HEAD")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(document["scope"], "targeted")
        self.assertEqual(document["changed_paths"], [])
        check = self.check_by_id(document, "lint")
        self.assertEqual(check["outcome"], "not_applicable")
        self.assertEqual(check["measurement"], {"files": 0})

    def test_inventory_recounts_after_rename_and_unstaged_revert(self) -> None:
        self.source_policy()
        self.verify_base()
        self.git("mv", "pkg/b.py", "pkg/moved.py")
        self.add_file("pkg/a.py", "value = 2\n")
        self.git("add", "pkg/a.py")
        self.add_file("pkg/a.py", "value = 1\n")

        report = self.compare_candidate("rename-and-staged-revert", expected=0)
        self.assertCountEqual(_strings(report["changed_paths"]), ["pkg/a.py", "pkg/b.py", "pkg/moved.py"])


    def test_comments_environment_reads_and_vocabulary_measure_the_current_corpus(self) -> None:
        checks_to_add = ("comments", "env_surface", "variants")
        class_checks = '"lint", "tests", "chars", "comments", "env_surface", "variants"'
        adapters = {"comments": "comments", "env_surface": "env_surface", "variants": "variant_dispatch"}
        blocks = [f'\n[checks.{name}]\nadapter = "{adapters[name]}"\ntier = 1\nenforcement = "enforced"\n'
                  for name in checks_to_add]
        self.write_config(CONFIG.replace('"lint", "tests", "chars"', class_checks) + "".join(blocks))
        peer = ("def choose(kind):\n    if kind == 'alpha':\n        return 1\n"
                "    if kind == 'beta':\n        return 2\n    return 0\n")
        self.add_file("pkg/b.py", peer)
        self.verify_base()
        self.add_file("pkg/new.py", "import os\nos.getenv('FIXTURE_KEY')  # forbidden fixture note\n"
                      + peer.replace("choose", "select"))
        with (
            mock.patch.object(comments, "_python_findings", wraps=comments._python_findings) as comment_read,
            mock.patch.object(
                env_surface, "_python_findings", wraps=env_surface._python_findings,
            ) as env_read,
            mock.patch.object(
                python_lang, "_read_source", wraps=python_lang._read_source,
            ) as owners,
        ):
            targeted = self.run_gate("--base", self.revision, "--diff-base", self.revision)
        for reader in (comment_read, env_read, owners):
            self.assertCountEqual([call.args[1] for call in reader.call_args_list],
                                  ["pkg/__init__.py", "pkg/a.py", "pkg/b.py", "pkg/new.py"])
        report = self.compare_candidate("file-facts-and-corpus", targeted)
        self.assertEqual(self.check_by_id(report, "comments")["outcome"], "fail")
        self.assertEqual(self.check_by_id(report, "env_surface")["outcome"], "fail")
        finding, = report_rows(self.check_by_id(report, "variants"), "findings")
        self.assertCountEqual([row["path"] for row in report_rows(finding, "measurement", "owners")],
                              ["pkg/b.py", "pkg/new.py"])
