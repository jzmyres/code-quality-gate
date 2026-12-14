"""Tests for the combined check command and CLI wiring."""
from __future__ import annotations

import contextlib
import dataclasses
import importlib
import io
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import weakref
from collections.abc import Callable
from pathlib import Path
from unittest import mock

from support import (
    BASE_CONFIG,
    GATE,
    PYTHON_TEST_HEADER,
    FixtureCase,
    fixture_check,
    fixture_config,
    output,
    report_field,
    report_object,
    report_rows,
    report_text,
    sarif_report,
    stub_check_result,
    with_clones,
)
from support_adapters import SLEEP_STUB, STUB_PROFILE_RULE
from support_crap import crap_config

from quality_gate import elisp_lint, python_lang, python_types
from quality_gate.adapter_core import AdapterContext, AdapterDescriptor
from quality_gate.checks import (
    _ConfiguredDispatch,
    _measure_unit_in_worker,
    _OutputCall,
    _PolicySelection,
    _prepare_dispatch,
    _StreamName,
    _UnitDelivery,
)
from quality_gate.files import DiffBaseOverride, InventoryClasses
from quality_gate.gate_result import CheckResult
from quality_gate.lint import LintSpec
from quality_gate.policy import CheckDef, ParsedSpec
from quality_gate.type_check import TypesSpec
from support_trust import TrustCase

__all__ = ()

sys.path.insert(0, str(GATE))
adapters = importlib.import_module("quality_gate.adapters")
checks = importlib.import_module("quality_gate.checks")
gate_result = importlib.import_module("quality_gate.gate_result")
cli = importlib.import_module("quality_gate.cli")
policy = importlib.import_module("quality_gate.policy")
tools = importlib.import_module("quality_gate.tools")
runner = importlib.import_module("quality_gate.runner")


@dataclasses.dataclass(frozen=True)
class _RequiresSpec:
    requires: str


def _parse_requires(raw: dict[str, object], root: Path, path: Path, full_key: str) -> ParsedSpec:
    required = policy.string(raw, "requires", path, f"{full_key}.requires")
    return ParsedSpec(
        _RequiresSpec(requires=required), "requires/1", ("static",),
        requires=required,
    )


def _run_requires(context: AdapterContext) -> CheckResult:
    return stub_check_result(context.check, 60)


REQUIRES_STUB = adapters.AdapterDescriptor(
    "requires-stub", ("requires",), _parse_requires, _run_requires,
    runs_suite=False,
    judges_tests=True,
    judges_non_code=True,
    measures="tree",
    profile_rule=STUB_PROFILE_RULE,
)


def _two_check_config(lint_run: str = '["python3", "-c", "print(1)"]') -> str:
    return BASE_CONFIG.replace(
        'checks = ["smoke"]', 'checks = ["smoke", "lint"]'
    ) + (
        '\n[checks.lint]\nadapter = "command"\n'
        'enforcement = "enforced"\n'
        f"run = {lint_run}\n"
        "tests_pattern = '(\\d+)'\n"
    )


def _prerequisite_config() -> str:
    return BASE_CONFIG.replace(
        'checks = ["smoke"]', 'checks = ["tests", "verify"]'
    ) + (
        '\n[checks.tests]\nadapter = "command"\n'
        'enforcement = "enforced"\n'
        'run = ["python3", "-c", "print(1)"]\n'
        "tests_pattern = '(\\d+)'\n\n"
        '[checks.verify]\nadapter = "requires-stub"\n'
        'enforcement = "enforced"\nrequires = "tests"\n'
    )


def _sleep_config(entries: list[tuple[str, int, int]]) -> str:
    names = ", ".join(json.dumps(name) for name, _sleep, _budget in entries)
    lines = [
        "schema = 2",
        "",
        "[code]",
        'patterns = ["*.py", "*.sh", "*.el"]',
        'shebangs = ["sh", "bash", "python*"]',
        "",
        "",
        "[classes.python]",
        "code = true",
        'description = "Python source"',
        f"checks = [{names}]",
        "",
        "[classes.doc]",
        "code = false",
        'description = "Documentation"',
        "",
        "[classes.config]",
        "code = false",
        'description = "Configuration"',
        "",
        "[[rule]]",
        'pattern = "*.py"',
        'class = "python"',
        'reason = "Python source"',
        "",
        "[[rule]]",
        'pattern = "*.md"',
        'class = "doc"',
        'reason = "Documentation"',
        "",
        "[[rule]]",
        'pattern = "*.toml"',
        'class = "config"',
        'reason = "Configuration"',
        "",
        "[[rule]]",
        'pattern = ".gitignore"',
        'class = "config"',
        'reason = "Ignore rules"',
        "",
    ]
    for name, sleep, budget in entries:
        lines.extend([
            f"[checks.{name}]",
            'adapter = "sleep-stub"',
            'enforcement = "enforced"',
            f"sleep_seconds = {sleep}",
            f"budget_seconds = {budget}",
            'reasons.budget_seconds = "exercise the per-check timeout"',
        ])
        if sleep:
            lines.append('reasons.sleep_seconds = "run long enough to exercise interruption"')
        lines.append("")
    return "\n".join(lines)


def _run_directories(root: Path) -> list[Path]:
    return [
        path for path in root.iterdir() if path.name.startswith("qg-run-")
    ]


def _failing_run_directory_cleanup() -> contextlib.AbstractContextManager[object]:
    original = tempfile.TemporaryDirectory.cleanup

    def cleanup(directory: tempfile.TemporaryDirectory[str]) -> None:
        if Path(directory.name).name.startswith("qg-run-"):
            finalizer: object = vars(directory)["_finalizer"]
            assert isinstance(finalizer, weakref.finalize)
            finalizer.detach()
            raise OSError("denied")
        original(directory)

    return mock.patch.object(tempfile.TemporaryDirectory, "cleanup", cleanup)


class RuffRuleTests(unittest.TestCase):
    def test_self_comparison(self) -> None:
        command = [
            str(tools.tool_binary("ruff")), "check", "--no-cache",
            "--config", "ruff.toml", "--output-format", "json",
        ]
        seed = subprocess.run(
            [*command, "--stdin-filename", "seed.py", "-"],
            cwd=GATE, input='"""Exercise the self-comparison lint rule."""\nx = 1\nassert x == x\n',
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(seed.returncode, 1, output(seed))
        self.assertEqual([item["code"] for item in json.loads(seed.stdout)], ["PLR0124"], output(seed))

        tracked = subprocess.check_output(["git", "ls-files", "-z", "--", "*.py"], cwd=GATE)
        paths = os.fsdecode(tracked).split("\0")[:-1]
        self.assertTrue(paths)
        scan = subprocess.run(
            [*command, "--select", "PLR0124", "--ignore-noqa", "--", *paths],
            cwd=GATE, capture_output=True, text=True, check=False,
        )
        self.assertEqual(scan.returncode, 0, output(scan))
        self.assertEqual(json.loads(scan.stdout), [], output(scan))


class ToolReportTests(FixtureCase):
    def _executable(self, name: str, source: str) -> Path:
        path = self.add_file(name, f"#!{sys.executable}\n{source}")
        path.chmod(0o755)
        return path

    def test_lint_reads_a_complete_large_ruff_report(self) -> None:
        binary = self._executable("ruff", """\
import json
from pathlib import Path

print(json.dumps([
    {"filename": str(Path("a.py").resolve()), "location": {"row": line},
     "code": "F821", "message": "Undefined name 'missing_variable'"}
    for line in range(1, 12_001)
]))
raise SystemExit(1)
""")
        spec = LintSpec(load_path=(), budget_seconds=10)
        with mock.patch.object(python_lang, "tool_binary", return_value=binary):
            diagnostics = python_lang.measure_lint(self.repo, ["a.py"], spec)
        self.assertEqual(len(diagnostics), 12_000)

    def test_types_reads_a_complete_large_mypy_report(self) -> None:
        self.add_file("mypy/__init__.py", "")
        self.add_file("mypy/__main__.py", """\
import json

for line in range(1, 10_001):
    print(json.dumps({"file": "a.py", "line": line, "severity": "error",
                      "code": "name-defined", "message": "Name 'missing_variable' is not defined"}))
raise SystemExit(1)
""")
        with mock.patch.object(python_types, "installed_tool", return_value=(None, self.repo)):
            diagnostics = python_types.measure(self.repo, ["a.py"], TypesSpec(budget_seconds=10))
        self.assertEqual(len(diagnostics), 10_000)

    def test_elisp_lint_reads_a_complete_large_compiler_report(self) -> None:
        self.add_file("sample.el", '(message "fixture")\n')
        binary = self._executable("emacs", """\
import json
import sys
from pathlib import Path

form = sys.argv[-1]
version = "30.1"
if form == "(princ emacs-version)":
    print(version)
    raise SystemExit(0)

mode = "compile" if form.startswith("(qg-elisp-lint--compile ") else "checkdoc"
files = ["sample.el"]
failed = files if mode == "compile" else []
report = Path(form.rsplit('"', 2)[1])
report.write_text(json.dumps({"emacs_version": version, "mode": mode, "files": files,
                              "failed": failed, "issues": []}), encoding="utf-8")
if failed:
    for line in range(1, 16_001):
        print(f"sample.el:{line}:1: Warning: reference to free variable 'missing-variable'",
              file=sys.stderr)
""")
        spec = LintSpec(load_path=(), budget_seconds=10)
        with mock.patch.dict(os.environ, PATH=f"{binary.parent}{os.pathsep}{os.environ['PATH']}"):
            diagnostics = elisp_lint.measure(self.repo, ["sample.el"], spec)
        self.assertEqual(len(diagnostics), 16_000)


class CheckTests(FixtureCase):

    def test_the_clones_subcommand_no_longer_exists(self) -> None:
        completed = self.run_qg("clones")
        self.assertEqual(completed.returncode, 2, output(completed))
        self.assertIn("invalid choice: 'clones'", completed.stderr)

    def test_retired_option_is_rejected(self) -> None:
        result = self.run_qg("check", "--reuse-store", str(self.base / "store"))
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("unrecognized arguments", result.stderr)
        self.assertIn("--reuse-store", result.stderr)

    def test_checks_run_again_on_each_invocation(self) -> None:
        marker = self.base / "runs"
        code = f"open({str(marker)!r}, 'a').write('x'); print(1)"
        command = json.dumps([sys.executable, "-I", "-c", code])
        self.write_config(BASE_CONFIG.replace('["python3", "-c", "print(1)"]', command))
        for _ in range(2):
            result = self.run_qg("check")
            self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(marker.read_text(encoding="utf-8"), "xx")




    def test_check_runs_inventory_and_hygiene(self) -> None:
        result = self.run_qg("check")
        text = output(result)
        self.assertEqual(result.returncode, 0, text)
        self.assertIn("check: inventory", text)
        self.assertIn("inventory: 4 files match 4 rules", text)
        self.assertIn("check: hygiene", text)
        self.assertIn("hygiene: 4 files within 10485760 bytes", text)
        self.assertIn("check: smoke (command)", text)
        self.assertIn("check: passed (3 checks)", text)

    def test_check_reports_inventory_failure_and_still_runs_hygiene(self) -> None:
        self.add_file("mystery.txt", "x\n")
        result = self.run_qg("check")
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        self.assertIn("inventory: mystery.txt", text)
        self.assertIn("hygiene: 5 files within", text)
        self.assertIn("skipped because inventory failed", text)
        self.assertIn("check: failed (inventory, smoke)", text)

    def test_check_reports_hygiene_failure(self) -> None:
        self.write_config(
            BASE_CONFIG.replace(
                "[classes.python]",
                "[hygiene]\nmax_bytes = 10\n\n[classes.python]",
            )
        )
        result = self.run_qg("check")
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        self.assertIn("inventory: 4 files match 4 rules", text)
        self.assertIn("exceeds max_bytes 10", text)
        self.assertIn("check: failed (hygiene)", text)

    def test_check_runs_clones_when_configured(self) -> None:
        self.write_config(with_clones())
        env = self.install_fake_jscpd(sarif_report([]))
        result = self.run_qg("check", env=env)
        text = output(result)
        self.assertEqual(result.returncode, 0, text)
        self.assertIn("check: clones (clones)", text)
        self.assertIn("check: clones: 0 clones", text)
        self.assertIn("check: passed (4 checks)", text)

    def check_failure(self, *needles: str, env: dict[str, str] | None = None) -> None:
        result = self.run_qg("check", env=env)
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        for needle in needles:
            self.assertIn(needle, text)

    def test_check_reports_clone_failure(self) -> None:
        self.write_config(with_clones())
        env = self.install_fake_jscpd(
            sarif_report([("fp1", [("a.py", 1, 8), ("b.py", 1, 8)])])
        )
        self.add_file("b.py", "print('b')\n")
        self.check_failure("new clone fp1", "check: failed (clones)", env=env)

    def test_check_reports_missing_tool(self) -> None:
        self.write_config(with_clones())
        self.use_tool_cache(self.base / "empty-tools")
        self.check_failure("tools fetch", "check: failed (clones)")

    def test_check_reports_enumeration_failure(self) -> None:
        env = self.fake_git_failing_ls_files()
        result = self.run_qg("check", env=env)
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        self.assertIn("file enumeration failed", text)
        self.assertIn("check: failed (inventory, hygiene, smoke)", text)

    def test_check_with_missing_config_exits_2(self) -> None:
        self.config_path.unlink()
        result = self.run_qg("check")
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertIn("quality-gate.toml", text)

    def test_failed_builtin_carries_the_structured_reason(self) -> None:
        self.add_file("mystery.txt", "x\n")
        _result, document = self.run_json()
        inventory = self.check_by_id(document, "inventory")
        self.assertEqual(inventory["outcome"], "fail")
        self.assertIn("unclassified", report_text(inventory, "reason"))
        self.assertNotIn("selected", document)

    def test_in_process_diagnostics_keep_the_last_four_kib(self) -> None:
        messages = [f"{index:04d} " + "x" * 100 for index in range(100)]
        diagnostics = gate_result.tail_diagnostics(
            messages, argv=None, exit_code=1
        )
        self.assertTrue(diagnostics.output_truncated)
        self.assertLessEqual(
            len(diagnostics.output_tail.encode("utf-8")), 4096
        )
        self.assertTrue(diagnostics.output_tail.endswith("x" * 100))

    def test_check_skips_clones_when_inventory_fails(self) -> None:
        self.add_file("mystery.txt", "x\n")
        self.write_config(with_clones())
        self.check_failure(
            "check: clones: skipped because inventory failed",
            "check: failed (inventory, smoke, clones)",
        )


class PartialRunTests(FixtureCase):
    def test_only_runs_inventory_hygiene_and_the_named_check(self) -> None:
        self.write_config(_two_check_config())
        result, document = self.run_json("--only", "smoke")
        text = output(result)
        self.assertEqual(result.returncode, 0, text)
        self.assertIn("check: inventory", text)
        self.assertIn("check: hygiene", text)
        self.assertIn("check: smoke (command)", text)
        self.assertNotIn("check: lint (command)", text)
        self.assertEqual(document["decision"], "partial")
        self.assertEqual(document["selected"], ["smoke"])
        self.assertIn("check: partial run passed (3 checks)", text)

    def test_only_runs_selected_checks_in_policy_order(self) -> None:
        marker = self.repo / "smoke-ran"
        smoke = json.dumps([
            sys.executable, "-I", "-c",
            f"open({str(marker)!r}, 'w').write('x'); print(1)",
        ])
        lint = json.dumps([
            sys.executable, "-I", "-c",
            f"assert open({str(marker)!r}).read() == 'x'; print(1)",
        ])
        self.write_config(
            _two_check_config(lint).replace(
                'run = ["python3", "-c", "print(1)"]', f"run = {smoke}", 1
            )
        )
        result, document = self.run_json("--only", "lint", "smoke")
        text = output(result)
        self.assertEqual(result.returncode, 0, text)
        self.assertIn("check: smoke (command)", text)
        self.assertIn("check: lint (command)", text)
        self.assertLess(
            text.index("check: smoke (command)"),
            text.index("check: lint (command)"),
        )
        self.assertEqual(document["selected"], ["smoke", "lint"])

    def test_a_selected_failing_check_is_rejected(self) -> None:
        self.write_config(
            _two_check_config('["python3", "-c", "raise SystemExit(1)"]')
        )
        result, document = self.run_json("--only", "lint")
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        self.assertEqual(document["decision"], "rejected")
        self.assertEqual(document["selected"], ["lint"])

    def test_a_selected_check_runs_its_prerequisite_first(self) -> None:
        self.write_config(_prerequisite_config())
        with mock.patch.dict(adapters.ADAPTERS, {REQUIRES_STUB.name: REQUIRES_STUB}):
            result, document = self.run_json("--only", "verify")
        text = output(result)
        self.assertEqual(result.returncode, 0, text)
        self.assertIn("check: tests (command)", text)
        self.assertIn("check: verify (requires-stub)", text)
        self.assertLess(
            text.index("check: tests (command)"),
            text.index("check: verify (requires-stub)"),
        )
        self.assertEqual(document["decision"], "partial")
        self.assertEqual(document["selected"], ["tests", "verify"])


class PartialRunArgumentTests(FixtureCase):
    def test_unknown_check_id_exits_two_before_any_check(self) -> None:
        self.write_config(_two_check_config())
        result = self.run_qg("check", "--only", "nope")
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertIn("unknown check 'nope'", text)
        self.assertNotIn("check: inventory", text)

    def test_repeated_check_id_exits_two_before_any_check(self) -> None:
        self.write_config(_two_check_config())
        result = self.run_qg("check", "--only", "smoke", "smoke")
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertIn("duplicate check id 'smoke'", text)
        self.assertNotIn("check: inventory", text)



class RunDirectoryTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        self.temporary_root = self.base / "tmp"
        self.temporary_root.mkdir()

    def run_with_temporary(self, *args: str) -> subprocess.CompletedProcess[str]:
        return self.run_qg(
            *args, env={"TMPDIR": str(self.temporary_root)}
        )

    def test_a_passing_run_leaves_no_run_directory(self) -> None:
        result = self.run_with_temporary("check")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(_run_directories(self.temporary_root), [])

    def test_a_failing_run_leaves_no_run_directory(self) -> None:
        self.write_config(
            _two_check_config('["python3", "-c", "raise SystemExit(1)"]')
        )
        result = self.run_with_temporary("check")
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(_run_directories(self.temporary_root), [])

    def test_crap_reads_the_tests_evidence_during_the_run(self) -> None:
        (self.repo / "a.py").unlink()
        self.write_config(crap_config())
        self.add_file("pkg/one.py", "def one():\n    return 1\n")
        self.add_file(
            "tests/test_one.py",
            PYTHON_TEST_HEADER
            + "\nclass Sample(unittest.TestCase):\n"
            "    def test_one(self):\n"
            "        from pkg.one import one\n"
            "        self.assertEqual(one(), 1)\n",
        )
        environment = self.default_tool_env()
        environment["TMPDIR"] = str(self.temporary_root)
        result = self.run_qg("check", "--json", env=environment)
        self.assertEqual(result.returncode, 0, output(result))
        document = self.parse_json(result)
        self.assertEqual(self.check_by_id(document, "tests")["outcome"], "pass")
        crap = self.check_by_id(document, "crap")
        self.assertEqual(crap["outcome"], "pass")
        finding = {
            item["subject"]: item for item in report_rows(crap, "findings")
        }["pkg/one.py:one"]
        self.assertGreater(report_field(finding, int, "measurement", "executed"), 0)
        self.assertEqual(_run_directories(self.temporary_root), [])

    def test_a_failed_removal_is_an_error(self) -> None:
        with _failing_run_directory_cleanup():
            result = self.run_with_temporary("check")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("cannot remove the run directory", result.stderr)
        directories = _run_directories(self.temporary_root)
        self.assertEqual(len(directories), 1)
        self.assertIn(str(directories[0]), result.stderr)


def _wait_for_marker(path: Path) -> None:
    deadline = time.monotonic() + 2
    while not path.exists():
        if time.monotonic() >= deadline:
            raise AssertionError(f"missing marker {path.name}")
        time.sleep(0.01)


def _without_durations(stdout: bytes) -> bytes:
    return re.sub(rb'(?m)^( +"duration_seconds": )[-+\d.eE]+', rb'\g<1>0', stdout)


class ConcurrentCheckTests(TrustCase):
    def setUp(self) -> None:
        super().setUp()
        self.run_log = self.base / "adapter-runs"

    def record_check_run(self, context: AdapterContext) -> None:
        with self.run_log.open("a", encoding="ascii") as log:
            log.write(f"{context.check.id} {os.getpid()}\n")

    def assert_check_runs(self, *expected: str) -> dict[str, int]:
        entries = [line.split() for line in self.run_log.read_text(encoding="ascii").splitlines()]
        self.run_log.unlink()
        self.assertCountEqual([identifier for identifier, _pid in entries], expected, entries)
        return {identifier: int(pid) for identifier, pid in entries}

    def configure_checks(self, entries: dict[str, str], run: Callable[[AdapterContext], CheckResult]) -> None:
        prefix, checks_and_rules = BASE_CONFIG.split("[checks.smoke]", 1)
        _, rules = checks_and_rules.split("[[rule]]", 1)
        self.write_config(
            prefix.replace('checks = ["smoke"]', f"checks = {json.dumps(list(entries))}")
            + "[[rule]]" + rules
            + "".join(
                f'\n[checks.{name}]\nenforcement = "enforced"\n{settings}\n'
                for name, settings in entries.items()
            )
        )

        def parse_stub(_raw: dict[str, object], _root: Path, _path: Path, _key: str) -> ParsedSpec:
            return ParsedSpec(_RequiresSpec(requires=""), "requires/1", ("tests",))

        def run_logged(context: AdapterContext) -> CheckResult:
            self.record_check_run(context)
            return run(context)

        def run_stub(context: AdapterContext) -> CheckResult:
            result = run_logged(context)
            if "tests" in result.evidence:
                result.measurement = gate_result.measurement_payload({"tests": 1})
            return result

        pooled = adapters.AdapterDescriptor(
            "pooled-stub", (), parse_stub, run_stub, runs_suite=False, measures="tree",
            judges_tests=True, judges_non_code=True,
            profile_rule=STUB_PROFILE_RULE,
        )
        self.enterContext(mock.patch.dict(adapters.ADAPTERS, {
            "pooled-stub": pooled,
            "suite-stub": dataclasses.replace(pooled, name="suite-stub", runs_suite=True),
            "module_graph": dataclasses.replace(adapters.ADAPTERS["module_graph"], run=run_logged),
            REQUIRES_STUB.name: dataclasses.replace(REQUIRES_STUB, run=run_logged),
            "test_cost": dataclasses.replace(adapters.ADAPTERS["test_cost"], run=run_logged),
        }))

    def use_independent_checks(self, run: Callable[[AdapterContext], CheckResult]) -> None:
        self.configure_checks(dict.fromkeys(("first", "second"), 'adapter = "pooled-stub"'), run)

    def run_independent_checks(self, run: Callable[[AdapterContext], CheckResult]) -> str:
        self.use_independent_checks(run)
        with mock.patch.object(runner, "CHECK_POOL", 2, create=True):
            result = self.run_qg("check")
        self.assertEqual(result.returncode, 0, output(result))
        self.assert_check_runs("first", "second")
        return result.stdout

    def run_pooled_batch(
        self, entries: dict[str, str], run: Callable[[AdapterContext], CheckResult], pool: int,
    ) -> subprocess.CompletedProcess[str]:
        self.configure_checks(entries, run)
        with mock.patch.object(runner, "CHECK_POOL", pool):
            return self.run_qg("check")

    def test_independent_checks_wait_for_each_others_start(self) -> None:
        def run(context: AdapterContext) -> CheckResult:
            identifier = context.check.id
            (self.base / identifier).touch()
            peer = "second" if identifier == "first" else "first"
            _wait_for_marker(self.base / peer)
            return stub_check_result(context.check, 60)

        self.run_independent_checks(run)

    def test_out_of_order_finishes_keep_each_checks_output_together(self) -> None:
        finished = self.base / "second-finished"

        def run(context: AdapterContext) -> CheckResult:
            identifier = context.check.id
            print(f"{identifier} start")
            if identifier == "first":
                _wait_for_marker(finished)
            print(f"{identifier} finish")
            if identifier == "second":
                finished.touch()
            return stub_check_result(context.check, 60)

        stdout = self.run_independent_checks(run)
        self.assertEqual(
            [line for line in stdout.splitlines() if line.endswith((" start", " finish"))],
            ["first start", "first finish", "second start", "second finish"],
        )

    def test_suite_and_command_run_alone_in_the_parent(self) -> None:
        parent = os.getpid()
        finished = [self.base / name for name in ("first-finished", "peer-finished")]
        suite_done = self.base / "suite-done"
        command_done = self.base / "command-done"
        command = (
            "from pathlib import Path; "
            f"assert Path({str(suite_done)!r}).exists(); "
            f"Path({str(command_done)!r}).touch()"
        )

        def run(context: AdapterContext) -> CheckResult:
            match context.check.id:
                case "suite":
                    self.assertEqual(os.getpid(), parent)
                    self.assertTrue(all(path.exists() for path in finished))
                    suite_done.touch()
                case "last":
                    self.assertTrue(command_done.exists())
                case _:
                    (self.base / f"{context.check.id}-finished").touch()
            return stub_check_result(context.check, 60)

        self.configure_checks({
            "first": 'adapter = "pooled-stub"',
            "peer": 'adapter = "pooled-stub"',
            "suite": 'adapter = "suite-stub"',
            "command": f'adapter = "command"\nrun = {json.dumps([sys.executable, "-c", command])}',
            "last": 'adapter = "pooled-stub"',
        }, run)
        descriptor: AdapterDescriptor = adapters.ADAPTERS["command"]
        original = descriptor.run
        assert original is not None

        def run_command(context: AdapterContext) -> CheckResult:
            self.record_check_run(context)
            self.assertEqual(os.getpid(), parent)
            return original(context)

        with (
            mock.patch.dict(adapters.ADAPTERS, {"command": dataclasses.replace(descriptor, run=run_command)}),
            mock.patch.object(runner, "CHECK_POOL", 2, create=True),
        ):
            result = self.run_qg("check")
        self.assertEqual(result.returncode, 0, output(result))
        pids = self.assert_check_runs("first", "peer", "suite", "command", "last")
        self.assertEqual(pids["suite"], parent)
        self.assertEqual(pids["command"], parent)

    def test_test_cost_runs_alone_in_the_parent(self) -> None:
        self.configure_checks({
            "cost": 'adapter = "test_cost"\nmax_test_cost_medians = 4.0'
                    '\nreasons.max_test_cost_medians = "exercise test cost dispatch"',
            "first": 'adapter = "pooled-stub"',
            "second": 'adapter = "pooled-stub"',
        }, lambda context: stub_check_result(context.check, 60))
        with mock.patch.object(runner, "CHECK_POOL", 3):
            result = self.run_qg("check")
        self.assertEqual(result.returncode, 0, output(result))
        pids = self.assert_check_runs("cost", "first", "second")
        self.assertEqual(pids["cost"], os.getpid())
        self.assertNotEqual(pids["first"], os.getpid())
        self.assertNotEqual(pids["second"], os.getpid())

    def test_pool_sizes_produce_equivalent_text_and_json(self) -> None:
        def run(context: AdapterContext) -> CheckResult:
            identifier = context.check.id
            print(f"{identifier} stdout", end="")
            sys.stdout.flush()
            print(f"{identifier} stderr", file=sys.stderr, flush=True)
            sys.stderr.buffer.write(f"{identifier} binary\n".encode())
            sys.stderr.buffer.flush()
            print(" end")
            return stub_check_result(context.check, 60)

        main: Callable[[list[str]], int] = cli.main

        def run_with_buffered_stderr(argv: list[str]) -> int:
            stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8")
            try:
                with contextlib.redirect_stderr(stderr):
                    return main(argv)
            finally:
                stderr.detach()

        self.configure_checks(dict.fromkeys(("first", "second", "third"), 'adapter = "pooled-stub"'), run)
        for extra in ((), ("--json",)):
            with (
                self.subTest(extra=extra),
                mock.patch.object(cli, "main", side_effect=run_with_buffered_stderr),
                mock.patch.object(runner, "CHECK_POOL", 1),
            ):
                serial = self.run_qg("check", *extra)
                self.assert_check_runs("first", "second", "third")
                with mock.patch.object(runner, "CHECK_POOL", 2):
                    pooled = self.run_qg("check", *extra)
                self.assert_check_runs("first", "second", "third")
                self.assertEqual(serial.returncode, 0, output(serial))
                self.assertEqual(pooled.returncode, 0, output(pooled))
                self.assertEqual(serial.stderr.encode(), pooled.stderr.encode())
                serial_stdout, pooled_stdout = serial.stdout.encode(), pooled.stdout.encode()
                if extra:
                    serial_stdout = _without_durations(serial_stdout)
                    pooled_stdout = _without_durations(pooled_stdout)
                self.assertEqual(serial_stdout, pooled_stdout)

    def test_dependent_check_reads_its_prerequisite(self) -> None:
        def run(context: AdapterContext) -> CheckResult:
            if context.check.id == "dependent":
                self.assertEqual(context.prior["first"].outcome, "pass")
            return stub_check_result(context.check, 60)

        self.configure_checks({
            "first": 'adapter = "pooled-stub"',
            "second": 'adapter = "pooled-stub"',
            "dependent": 'adapter = "requires-stub"\nrequires = "first"',
        }, run)
        with mock.patch.object(runner, "CHECK_POOL", 3):
            result = self.run_qg("check")
        self.assertEqual(result.returncode, 0, output(result))
        self.assert_check_runs("first", "second", "dependent")

    def test_trusted_tool_identities_keep_sequential_order(self) -> None:
        names = {"first": "ruff", "second": "jscpd"}
        parent = os.getpid()
        second_resolved = self.base / "second-resolved"

        def run(context: AdapterContext) -> CheckResult:
            identifier = context.check.id
            if os.getpid() != parent and identifier == "first":
                _wait_for_marker(second_resolved)
            tools.installed_tool(names[identifier])
            if os.getpid() != parent and identifier == "second":
                second_resolved.touch()
            return stub_check_result(context.check, 60)

        self.use_independent_checks(run)
        revision = self.directory_revision()
        for name in names.values():
            pin = tools.load_tools(self.gate / "tools.lock.toml")[name]
            binary = self.home / ".local/share/code-quality-gate/tools" / f"{name}-{pin.version}" / pin.binary
            binary.parent.mkdir(parents=True, exist_ok=True)
            binary.touch()

        identities = []
        with mock.patch.object(
            tools, "tool_payload_digest", side_effect=lambda pin, _path: pin.payload_sha256,
        ):
            for pool in (1, 2):
                with mock.patch.object(runner, "CHECK_POOL", pool):
                    result = self.run_qg("check", "--full", "--json", "--policy-from", revision)
                self.assertEqual(result.returncode, 0, output(result))
                self.assert_check_runs("first", "second")
                document = self.parse_json(result)
                identities.append([
                    list(report_object(document, "trust", snapshot, "tools").items())
                    for snapshot in ("identity_before", "identity_after")
                ])
        self.assertEqual(identities[0], identities[1])
        for identity in identities[1]:
            self.assertEqual([name for name, _value in identity], list(names.values()))

    def test_adjacent_module_graph_checks_report_diagnostics_once(self) -> None:
        def run(context: AdapterContext) -> CheckResult:
            if context.check.adapter == "module_graph":
                cache = context.graph_cache
                assert cache is not None
                if 1 not in cache.diagnosed:
                    print("graph diagnostic", file=sys.stderr)
                    cache.diagnosed.add(1)
            return stub_check_result(context.check, 60)

        self.configure_checks({
            "first": 'adapter = "pooled-stub"',
            "graph-one": 'adapter = "module_graph"\nclasses = ["python"]',
            "graph-two": 'adapter = "module_graph"\nclasses = ["python"]',
        }, run)
        with mock.patch.object(runner, "CHECK_POOL", 2):
            result = self.run_qg("check")
        self.assertEqual(result.returncode, 0, output(result))
        self.assert_check_runs("first", "graph-one", "graph-two")
        self.assertEqual(result.stderr.splitlines().count("graph diagnostic"), 1)

    def test_deferred_link_language_is_resolved_before_first_check(self) -> None:
        target = self.add_file("script.py", "#!/usr/bin/env python3\n")
        link = "script.data"
        (self.repo / link).symlink_to(target.name)
        (self.repo / "script.toml").symlink_to(target.name)

        def run(context: AdapterContext) -> CheckResult:
            classes = context.classes
            assert isinstance(classes, InventoryClasses)
            self.assertNotIn(link, classes.deferred_links)
            self.assertEqual(classes.languages[link], "python")
            self.assertEqual(classes.languages["script.toml"], "toml")
            return stub_check_result(context.check, 60)

        self.configure_checks({"first": 'adapter = "pooled-stub"'}, run)
        self.write_config(self.config_path.read_text(encoding="utf-8") + (
            f'\n[[rule]]\npattern = "{link}"\nclass = "config"\nreason = "Deferred link fixture"\n'
        ))
        result = self.run_qg("check")
        self.assertEqual(result.returncode, 0, output(result))
        self.assert_check_runs("first")

    def test_worker_exceptions_match_sequential_errors_and_output(self) -> None:
        parent = os.getpid()
        started = self.base / "third-started"
        for error_type in (policy.GateError, ValueError):
            with self.subTest(error=error_type.__name__):
                started.unlink(missing_ok=True)

                def run(context: AdapterContext, error: type[Exception] = error_type) -> CheckResult:
                    print(f"{context.check.id} output", flush=True)
                    if context.check.id == "third":
                        started.touch()
                    if context.check.id == "second":
                        if os.getpid() != parent:
                            _wait_for_marker(started)
                        raise error("adapter raised")
                    return stub_check_result(context.check, 60)

                self.configure_checks(
                    dict.fromkeys(("first", "second", "third"), 'adapter = "pooled-stub"'), run,
                )
                with mock.patch.object(runner, "CHECK_POOL", 1):
                    serial = self.run_qg("check")
                self.assert_check_runs("first", "second")
                with mock.patch.object(runner, "CHECK_POOL", 3):
                    pooled = self.run_qg("check")
                self.assert_check_runs("first", "second", "second", "third")
                self.assertEqual(serial.returncode, pooled.returncode)
                self.assertEqual(serial.stdout, pooled.stdout)
                self.assertNotIn("third output", pooled.stdout)
                self.assertEqual(
                    serial.stderr.partition("Traceback")[0], pooled.stderr.partition("Traceback")[0],
                )
                self.assertEqual(serial.stderr.splitlines()[-1], pooled.stderr.splitlines()[-1])
                self.assertIn("adapter raised", pooled.stderr)

        started.unlink()
        fourth_started = self.base / "fourth-started"

        def recover(context: AdapterContext) -> CheckResult:
            identifier = context.check.id
            if os.getpid() != parent:
                if identifier == "third":
                    started.touch()
                if identifier == "fourth":
                    fourth_started.touch()
                if identifier == "second":
                    _wait_for_marker(started)
                    _wait_for_marker(fourth_started)
                    raise policy.GateError("only the worker raises")
            print(f"{identifier} delivered")
            return stub_check_result(context.check, 60)

        self.configure_checks(
            dict.fromkeys(("first", "second", "third", "fourth"), 'adapter = "pooled-stub"'), recover,
        )
        with mock.patch.object(runner, "CHECK_POOL", 3):
            result = self.run_qg("check")
        self.assertEqual(result.returncode, 1, output(result))
        self.assertIn("only the worker raises", result.stderr)
        self.assert_check_runs("first", "second", "second", "third", "fourth")
        self.assertEqual(
            [line for line in result.stdout.splitlines() if line.endswith(" delivered")],
            ["first delivered", "second delivered", "third delivered", "fourth delivered"],
        )

    def test_worker_failures_are_kept_when_replays_succeed(self) -> None:
        parent = os.getpid()

        def run(context: AdapterContext) -> CheckResult:
            identifier = context.check.id
            if os.getpid() != parent and identifier != "first":
                raise policy.GateError(f"{identifier} worker failed")
            print(f"{identifier} delivered")
            return stub_check_result(context.check, 60)

        self.configure_checks(
            dict.fromkeys(("first", "second", "third"), 'adapter = "pooled-stub"'), run,
        )
        with mock.patch.object(runner, "CHECK_POOL", 3):
            result = self.run_qg("check")
        self.assertEqual(result.returncode, 1, output(result))
        self.assertIn("second worker failed", result.stderr)
        self.assertIn(
            "concurrent worker for check third also failed: GateError: third worker failed",
            result.stderr,
        )
        self.assert_check_runs("first", "second", "third", "second", "third")
        self.assertEqual(
            [line for line in result.stdout.splitlines() if line.endswith(" delivered")],
            ["first delivered", "second delivered", "third delivered"],
        )

    def test_matching_replay_exposes_another_completed_worker_failure(self) -> None:
        parent = os.getpid()

        def run(context: AdapterContext) -> CheckResult:
            identifier = context.check.id
            print(f"{identifier} output")
            if identifier == "second":
                raise policy.GateError("second failed")
            if identifier == "third" and os.getpid() != parent:
                raise policy.GateError("third worker failed")
            return stub_check_result(context.check, 60)

        result = self.run_pooled_batch(
            dict.fromkeys(("first", "second", "third"), 'adapter = "pooled-stub"'), run, 3,
        )
        self.assertEqual(result.returncode, 1, output(result))
        self.assertNotIn("third output", result.stdout)
        self.assertIn("second failed", result.stderr)
        self.assertIn(
            "concurrent worker for check third also failed: GateError: third worker failed",
            result.stderr,
        )
        self.assert_check_runs("first", "second", "third", "second")

    def test_different_replay_failure_reports_both_causes(self) -> None:
        parent = os.getpid()

        def run(context: AdapterContext) -> CheckResult:
            if context.check.id == "second":
                cause = "worker cause" if os.getpid() != parent else "replay cause"
                raise policy.GateError("outer") from ValueError(cause)
            return stub_check_result(context.check, 60)

        result = self.run_pooled_batch(
            dict.fromkeys(("first", "second"), 'adapter = "pooled-stub"'), run, 2,
        )
        self.assertEqual(result.returncode, 1, output(result))
        self.assertIn("replay cause", result.stderr)
        self.assertIn("worker cause", result.stderr)
        self.assertIn("concurrent worker for check second also failed", result.stderr)
        self.assert_check_runs("first", "second", "second")

    def test_replay_failure_keeps_worker_failures_in_policy_order(self) -> None:
        parent = os.getpid()

        def run(context: AdapterContext) -> CheckResult:
            identifier = context.check.id
            if os.getpid() == parent:
                if identifier == "first":
                    return stub_check_result(context.check, 60)
                if identifier == "second":
                    raise policy.GateError("second replay failed differently")
            raise policy.GateError(f"{identifier} worker failed")

        result = self.run_pooled_batch(
            dict.fromkeys(("first", "second", "third"), 'adapter = "pooled-stub"'), run, 3,
        )
        self.assertEqual(result.returncode, 1, output(result))
        self.assertIn("second replay failed differently", result.stderr)
        self.assertIn("second worker failed", result.stderr)
        notes = [
            result.stderr.index(f"concurrent worker for check {identifier} also failed")
            for identifier in ("first", "second", "third")
        ]
        self.assertEqual(notes, sorted(notes))
        self.assert_check_runs("first", "second", "third", "first", "second")

    def test_exception_matching_uses_the_visible_chain(self) -> None:
        worker_note = ValueError("worker note")
        replay_note = ValueError("worker note")
        worker_note.add_note("worker detail")
        replay_note.add_note("worker detail")
        self.assertTrue(checks._exceptions_match(worker_note, replay_note))
        chained_worker = policy.GateError("outer")
        worker_error: BaseException = chained_worker
        try:
            raise chained_worker from ValueError("worker cause")
        except policy.GateError as raised_worker:
            worker_error = raised_worker
        chained_replay = policy.GateError("outer")
        replay_error: BaseException = chained_replay
        try:
            raise chained_replay from ValueError("replay cause")
        except policy.GateError as raised_replay:
            replay_error = raised_replay
        self.assertFalse(checks._exceptions_match(worker_error, replay_error))
        self.assertIn("ValueError: worker cause", checks._failure_note("second", worker_error))
        fallback = checks._reconstructed_failure(
            (checks._FailureLink("no_such_module.Missing", "lost", ("a note",)),)
        )
        self.assertIsInstance(fallback, RuntimeError)
        self.assertEqual(str(fallback), "lost")
        self.assertEqual(fallback.__notes__, ["a note"])

    def test_missing_delivery_names_the_check_and_worker_status(self) -> None:
        parent = os.getpid()
        started = self.base / "second-started"

        def run(context: AdapterContext) -> CheckResult:
            if context.check.id == "second":
                started.touch()
            elif os.getpid() != parent:
                _wait_for_marker(started)
                os._exit(17)
            return stub_check_result(context.check, 60)

        self.use_independent_checks(run)
        with mock.patch.object(runner, "CHECK_POOL", 2):
            result = self.run_qg("check")
        self.assert_check_runs("first", "second")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("first", result.stderr)
        self.assertIn("exit status 17", result.stderr)

    def test_run_limit_cleans_up_workers_and_tool(self) -> None:
        parent = os.getpid()
        peer = self.base / "peer-pid"
        worker = self.base / "worker-pid"
        tool = self.base / "tool-pid"
        delivered = self.base / "first-delivered"
        grace = 0.2
        program = (
            "import os, signal, time\n"
            "from pathlib import Path\n"
            f"Path({str(tool)!r}).write_text(str(os.getpid()))\n"
            f"while not Path({str(delivered)!r}).exists():\n"
            "    time.sleep(0.01)\n"
            f"os.kill({parent}, signal.SIGALRM)\n"
            "time.sleep(5)\n"
        )

        def run(context: AdapterContext) -> CheckResult:
            match context.check.id:
                case "first":
                    _wait_for_marker(tool)
                    _wait_for_marker(peer)
                    print("first delivered")
                case "second":
                    worker.write_text(str(os.getpid()), encoding="utf-8")
                    signal.signal(signal.SIGTERM, signal.SIG_IGN)
                    runner.run([sys.executable, "-c", program], limits=runner.RunLimits(budget_seconds=10))
                case "third":
                    peer.write_text(str(os.getpid()), encoding="utf-8")
                    signal.pause()
            return stub_check_result(context.check, 60)

        replay = checks._UnitDelivery.replay
        released_at: float | None = None

        def release_tool(delivery: _UnitDelivery) -> None:
            nonlocal released_at
            replay(delivery)
            released_at = time.monotonic()
            delivered.touch()

        self.configure_checks(dict.fromkeys(("first", "second", "third"), 'adapter = "pooled-stub"'), run)
        with (
            mock.patch.object(runner, "CHECK_POOL", 3),
            mock.patch.object(runner, "GRACE_SECONDS", grace),
            mock.patch.object(checks._UnitDelivery, "replay", release_tool),
        ):
            result = self.run_qg("check")
        finished_at = time.monotonic()
        self.assert_check_runs("first", "second", "third")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("first delivered", result.stdout.splitlines())
        self.assertIn("during second: concurrent batch", result.stderr)
        assert released_at is not None
        self.assertLess(finished_at - released_at, grace + runner.CLEANUP_SECONDS)
        for marker in (worker, peer, tool):
            pid = int(marker.read_text(encoding="utf-8"))
            with self.assertRaises(ProcessLookupError):
                os.kill(pid, 0)

    def test_live_extra_thread_prevents_forking(self) -> None:
        stop = threading.Event()
        thread = threading.Thread(name="extra-live-thread", target=stop.wait)
        with runner.concurrent_workers(iter((("first", "value"),)), str) as deliveries:
            thread.start()
            try:
                with self.assertRaisesRegex(policy.UsageError, "extra-live-thread"):
                    next(deliveries)
            finally:
                stop.set()
                thread.join()


class RunLimitTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        adapters._register_adapter(SLEEP_STUB)
        self.addCleanup(adapters._remove_adapter, SLEEP_STUB.name)

    def run_cli(self, *args: str) -> tuple[int, str, str]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = cli.main(["--repo", str(self.repo), *args])
        return code, stdout.getvalue(), stderr.getvalue()

    def assert_run_limit(
        self, entries: list[tuple[str, int, int]], limit: int, step: str, allowance: int,
    ) -> None:
        self.write_config(_sleep_config(entries))
        started = time.monotonic()
        with mock.patch.object(checks, "RUN_ALLOWANCE_SECONDS", allowance):
            code, _stdout, stderr = self.run_cli("check")
        self.assertEqual(code, 2, stderr)
        self.assertLess(time.monotonic() - started, 10)
        self.assertIn(f"{limit} s limit", stderr)
        self.assertIn(f"during {step}: check setup", stderr)

    def test_a_sleeping_check_ends_the_run_with_exit_two(self) -> None:
        self.assert_run_limit([("sleep", 30, 1)], 1, "sleep", 0)

    def test_a_run_timeout_writes_an_error_document(self) -> None:
        self.write_config(_sleep_config([("sleep", 30, 1)]))
        with mock.patch.object(checks, "RUN_ALLOWANCE_SECONDS", 0):
            code, stdout, stderr = self.run_cli("check", "--json")
        self.assertEqual(code, 2, stderr)
        document = json.loads(stdout)
        self.assertEqual(document["decision"], "error")
        self.assertIn("1 s limit", document["error"])

    def test_the_limit_is_the_sum_of_the_checks_budgets_plus_the_allowance(self) -> None:
        self.assert_run_limit(
            [("first", 0, 1), ("second", 30, 2)], 4, "second", 1
        )

    def test_a_partial_run_limit_sums_only_the_selected_checks(self) -> None:
        self.write_config(
            _sleep_config([("sleep", 30, 1), ("unselected", 0, 100)])
        )
        started = time.monotonic()
        with mock.patch.object(checks, "RUN_ALLOWANCE_SECONDS", 0):
            code, stdout, stderr = self.run_cli("check", "--only", "sleep")
        self.assertEqual(code, 2, stderr)
        self.assertLess(time.monotonic() - started, 10)
        self.assertIn("1 s limit", stderr)
        self.assertNotIn("unselected", stdout)

    def temporary_root(self) -> Path:
        root = self.base / "tmp"
        root.mkdir()
        return root

    def test_a_stopped_run_leaves_no_run_directory(self) -> None:
        root = self.temporary_root()
        self.write_config(_sleep_config([("sleep", 30, 1)]))
        with mock.patch.object(checks, "RUN_ALLOWANCE_SECONDS", 0):
            result = self.run_qg("check", env={"TMPDIR": str(root)})
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("the run exceeded its 1 s limit", result.stderr)
        self.assertEqual(_run_directories(root), [])

    def test_a_stopped_run_reports_a_failed_removal(self) -> None:
        root = self.temporary_root()
        self.write_config(_sleep_config([("sleep", 30, 1)]))
        with mock.patch.object(checks, "RUN_ALLOWANCE_SECONDS", 0), \
                _failing_run_directory_cleanup():
            result = self.run_qg("check", env={"TMPDIR": str(root)})
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("the run exceeded its 1 s limit", result.stderr)
        self.assertIn("cannot remove the run directory", result.stderr)
        directories = _run_directories(root)
        self.assertEqual(len(directories), 1)
        self.assertIn(str(directories[0]), result.stderr)

    @staticmethod
    def _handler(_signum: int, _frame: object) -> None:
        pass

    def test_the_timer_and_handler_are_restored_after_a_run(self) -> None:
        handler = self._handler
        previous = signal.signal(signal.SIGALRM, handler)
        self.addCleanup(signal.setitimer, signal.ITIMER_REAL, 0.0)
        self.addCleanup(signal.signal, signal.SIGALRM, previous)
        self.write_config(_sleep_config([("quick", 0, 1)]))
        with mock.patch.object(checks, "RUN_ALLOWANCE_SECONDS", 0):
            code, _stdout, stderr = self.run_cli("check")
        self.assertEqual(code, 0, stderr)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))
        self.assertIs(signal.getsignal(signal.SIGALRM), handler)

        self.write_config(_sleep_config([("sleep", 30, 1)]))
        with mock.patch.object(checks, "RUN_ALLOWANCE_SECONDS", 0):
            code, _stdout, stderr = self.run_cli("check")
        self.assertEqual(code, 2, stderr)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))
        self.assertIs(signal.getsignal(signal.SIGALRM), handler)


def _print_and_pass(context: AdapterContext) -> CheckResult:
    print(f"{context.check.id} measured")
    return stub_check_result(context.check, 60)


PRINTING_STUB = dataclasses.replace(REQUIRES_STUB, run=_print_and_pass)


class RecordedStreamTests(unittest.TestCase):
    def test_text_and_bytes_calls_are_logged_in_order(self) -> None:
        log: list[_OutputCall] = []
        stream = checks._RecordedStream(log, "stderr")
        stream.write("text")
        stream.buffer.write(b"raw")
        stream.buffer.flush()
        stream.flush()
        self.assertEqual(log, [
            ("stderr", False, "text"),
            ("stderr", True, b"raw"),
            ("stderr", True, None),
            ("stderr", False, None),
        ])


class MeasureUnitInWorkerTests(unittest.TestCase):
    def dispatch_for(self, root: Path, check: CheckDef) -> _ConfiguredDispatch:
        config = fixture_config(root, checks={check.id: check})
        workspace = checks.CheckInventory(
            root=root, config=config, files=["a.py"], classes={"a.py": "python"}, inventory_code=0,
        )
        inventory = stub_check_result(fixture_check(policy.INVENTORY), 3)
        selection = _PolicySelection(selected_checks=[check], base_override=DiffBaseOverride())
        return _prepare_dispatch(
            root / "runs", workspace=workspace, selection=selection, results=[inventory],
        )

    def measure_unit(self, stdout_name: _StreamName, *, failing: bool = False) -> _UnitDelivery:
        with (
            tempfile.TemporaryDirectory() as directory,
            mock.patch.dict(adapters.ADAPTERS, {"requires-stub": PRINTING_STUB}),
        ):
            root = Path(directory)
            (root / "runs").mkdir()
            check = fixture_check("unit", "requires-stub", _RequiresSpec(requires="static"))
            dispatch = self.dispatch_for(root, check)
            with contextlib.ExitStack() as stack:
                if failing:
                    measure = mock.patch.object(_ConfiguredDispatch, "measure", side_effect=RuntimeError)
                    stack.enter_context(measure)
                return _measure_unit_in_worker((check,), dispatch=dispatch, stdout_name=stdout_name)

    def test_measure_returns_the_results_and_the_recorded_output(self) -> None:
        delivery = self.measure_unit("stdout")
        assert delivery.results is not None
        self.assertEqual([result.id for result in delivery.results], ["unit"])
        self.assertIn(("stdout", False, "unit measured"), delivery.output)

    def test_a_measure_that_raises_delivers_its_failure(self) -> None:
        delivery = self.measure_unit("stderr", failing=True)
        self.assertIsNone(delivery.results)
        self.assertEqual(delivery.output, [])
        self.assertIsNone(delivery.resolutions)
        self.assertIsInstance(delivery.failure, RuntimeError)
        self.assertEqual(delivery.check_id, "unit")


if __name__ == "__main__":
    unittest.main()
