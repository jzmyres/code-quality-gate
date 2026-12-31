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
import unittest
import weakref
from collections import deque
from collections.abc import Callable, Iterator
from pathlib import Path
from unittest import mock

from support import (
    BASE_CONFIG,
    GATE,
    PARTIAL_EXIT,
    PYTHON_TEST_HEADER,
    DrivenClock,
    FixtureCase,
    caller_environment,
    fixture_check,
    fixture_config,
    output,
    report_field,
    report_rows,
    report_text,
    sarif_report,
    search_path,
    stub_check_result,
    wait_until,
    with_clones,
)
from support_adapters import SLEEP_STUB, STUB_ADAPTER, still_alarm
from support_crap import crap_config
from support_python_tests import tests_config
from typing import override

from quality_gate import elisp_lint, python_lang, python_types
from quality_gate.adapter_core import AdapterContext
from quality_gate.checks import (
    _ConfiguredDispatch,
    _measure_unit_in_worker,
    _PolicySelection,
    _prepare_dispatch,
    _UnitDelivery,
    CheckProgress,
)
from quality_gate.files import _CURRENT_READS, DiffBaseOverride, InventoryClasses, ReadRecord
from quality_gate.gate_result import CheckResult
from quality_gate.lint import LintSpec
from quality_gate.policy import CheckDef, ParsedSpec, RawTable
from quality_gate.type_check import TypesSpec

__all__ = ()

sys.path.insert(0, str(GATE))
adapters = importlib.import_module("quality_gate.adapters")
checks = importlib.import_module("quality_gate.checks")
gate_result = importlib.import_module("quality_gate.gate_result")
cli = importlib.import_module("quality_gate.cli")
policy = importlib.import_module("quality_gate.policy")
tools = importlib.import_module("quality_gate.tools")
runner = importlib.import_module("quality_gate.runner")


def _parse_requires(_raw: RawTable, _root: Path, _path: Path, _full_key: str) -> ParsedSpec:
    return ParsedSpec(None, "requires/1", ("static",))


def _run_requires(context: AdapterContext) -> CheckResult:
    return stub_check_result(context.check, 60)


REQUIRES_STUB = dataclasses.replace(
    adapters.ADAPTERS["verification"], name="requires-stub", parse=_parse_requires, run=_run_requires,
    profile_rule=STUB_ADAPTER.profile_rule, source_gaps=None,
)


def _two_check_config() -> str:
    return BASE_CONFIG + (
        '\n[checks.lint]\nadapter = "source_chars"\n'
    )



def _sleep_config(entries: list[tuple[str, int, int]]) -> str:
    lines = ["schema = 2", ""]
    for name, sleep, budget in entries:
        lines.extend([
            f"[checks.{name}]",
            'adapter = "sleep-stub"',
            f"sleep_seconds = {sleep}",
            f"budget_seconds = {budget}",
            'reasons.budget_seconds = "exercise the per-check timeout"',
        ])
        lines.append('reasons.sleep_seconds = "exercise interruption"')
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
        self.add_file("mypy/errorcodes.py", "error_codes = {}\n")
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
if not form.startswith("("):
    print(json.dumps([["sample.el", [], None]]))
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
        with caller_environment(self.env({"PATH": search_path(binary.parent)})):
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
        self.add_file(
            "tests/test_sample.py",
            PYTHON_TEST_HEADER
            + f"import pathlib\npathlib.Path({str(marker)!r}).open('a').write('x')\n"
            + "class Sample(unittest.TestCase):\n"
            + "    def test_ok(self):\n"
            + "        self.assertTrue(True)\n",
        )
        self.write_config(tests_config())
        for _ in range(2):
            result = self.run_qg("check", env=self.default_tool_env())
            self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(marker.read_text(encoding="utf-8"), "xx")




    def test_check_runs_inventory_and_hygiene(self) -> None:
        result = self.run_qg("check")
        text = output(result)
        self.assertEqual(result.returncode, 0, text)
        self.assertIn("check: inventory", text)
        self.assertIn("inventory: 4 files classified", text)
        self.assertIn("check: hygiene", text)
        self.assertIn("hygiene: 4 files within 10485760 bytes", text)
        self.assertIn("check: smoke (source_chars)", text)
        self.assertIn("check: passed (3 checks)", text)

    def test_check_reports_inventory_failure_and_still_runs_hygiene(self) -> None:
        self.add_file("mystery.txt", "#!/usr/bin/env mystery\n")
        result = self.run_qg("check")
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        self.assertIn("inventory: inventory/unclassified-file: mystery.txt", text)
        self.assertIn("hygiene: 5 files within", text)
        self.assertIn("check: smoke (source_chars)", text)
        self.assertNotIn("skipped because inventory failed", text)
        self.assertNotIn("consequences", text)

    def test_failed_inventory_still_judges_known_files(self) -> None:
        self.add_file("a.py", b"print('\x00')\n")
        self.add_file("mystery.txt", "#!/usr/bin/env mystery\n")
        result, document = self.run_json("--only", "smoke")
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        inventory = self.check_by_id(document, "inventory")
        smoke = self.check_by_id(document, "smoke")
        self.assertEqual(inventory["outcome"], "fail")
        self.assertEqual(smoke["outcome"], "fail")
        self.assertEqual(
            [row["subject"] for row in report_rows(smoke, "findings")],
            ["a.py:U+0000"],
        )

    def test_check_reports_hygiene_failure(self) -> None:
        self.write_config(BASE_CONFIG)
        with self.hygiene_limit(10):
            result = self.run_qg("check")
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        self.assertIn("inventory: 4 files classified", text)
        self.assertIn("exceeds max_bytes 10", text)
        self.assertIn("check: failed (hygiene)", text)

    def test_check_runs_clones_when_configured(self) -> None:
        self.write_config(with_clones())
        env = self.install_fake_jscpd(sarif_report([]))
        result = self.run_qg("check", env=env)
        text = output(result)
        self.assertEqual(result.returncode, 0, text)
        self.assertIn("check: clones (clones): passed (0 clones", text)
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
        self.check_failure("tools fetch", "check: failed (unfinished: clones)")

    def test_check_reports_enumeration_failure(self) -> None:
        env = self.fake_git_failing_ls_files()
        result = self.run_qg("check", env=env)
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        self.assertIn("file enumeration failed", text)
        self.assertIn(
            "check: failed (unfinished: inventory, hygiene; consequences: smoke because inventory)",
            text,
        )

    def test_check_with_missing_config_exits_2(self) -> None:
        self.config_path.unlink()
        result = self.run_qg("check")
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertIn("quality-gate.toml", text)

    def test_failed_builtin_carries_the_structured_reason(self) -> None:
        self.add_file("mystery.txt", "#!/usr/bin/env mystery\n")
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

    def test_check_runs_clones_when_inventory_fails(self) -> None:
        self.add_file("mystery.txt", "#!/usr/bin/env mystery\n")
        self.write_config(with_clones())
        self.check_failure(
            "check: clones (clones)",
            "inventory: inventory/unclassified-file: mystery.txt",
        )


class PartialRunTests(FixtureCase):
    def test_only_runs_inventory_hygiene_and_the_named_check(self) -> None:
        self.write_config(_two_check_config())
        result, document = self.run_json("--only", "smoke")
        text = output(result)
        self.assertEqual(result.returncode, PARTIAL_EXIT, text)
        self.assertIn("check: inventory", text)
        self.assertIn("check: hygiene", text)
        self.assertIn("check: smoke (source_chars)", text)
        self.assertNotIn("check: lint (source_chars)", text)
        self.assertEqual(document["decision"], "partial")
        self.assertEqual(document["selected"], ["smoke"])
        self.assertEqual(
            result.stderr.splitlines()[-2],
            "check: partial run: 3 passed, 0 not applicable, 1 not run: lint; "
            "no verdict on the change; run check --preflight --diff-base REV",
        )
        self.assertNotIn("rules ran:", result.stderr)

    def test_only_runs_selected_checks_in_policy_order(self) -> None:
        marker = self.repo / "smoke-ran"
        suites = []
        for name, action in (
            ("smoke", 'self.assertEqual(marker.write_text("x"), 1)'),
            ("lint", 'self.assertEqual(marker.read_text(), "x")'),
        ):
            filename = f"{name}_order.py"
            self.add_file(
                f"tests/{filename}",
                PYTHON_TEST_HEADER + "from pathlib import Path\n"
                "class OrderTests(unittest.TestCase):\n"
                "    def test_order(self):\n"
                f"        marker = Path({str(marker)!r})\n"
                f"        {action}\n",
            )
            argv = ["{python}", "-m", "unittest", "discover", "-s", "tests", "-p", filename]
            suites.append(tests_config(run=json.dumps(argv)).partition("schema = 2")[2].replace(
                "checks.tests", f"checks.{name}",
            ))
        self.write_config("schema = 2\n" + "".join(suites))
        result, document = self.run_json("--only", "lint", "smoke", env=self.default_tool_env())
        text = output(result)
        self.assertEqual(result.returncode, PARTIAL_EXIT, text)
        self.assertIn("check: smoke (tests)", text)
        self.assertIn("check: lint (tests)", text)
        self.assertLess(
            text.index("check: smoke (tests)"),
            text.index("check: lint (tests)"),
        )
        self.assertEqual(document["selected"], ["smoke", "lint"])
        self.assertEqual(
            result.stderr.splitlines()[-2],
            "check: partial run: 4 passed, 0 not applicable, 0 not run: none; "
            "no verdict on the change; run check --preflight --diff-base REV",
        )
        self.assertNotIn("rules ran:", result.stderr)

    def test_a_selected_failing_check_is_rejected(self) -> None:
        self.write_config(_two_check_config())
        self.add_file("bad.py", "\x00\n")
        result, document = self.run_json("--only", "lint")
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        self.assertEqual(document["decision"], "rejected")
        self.assertEqual(document["selected"], ["lint"])
        self.assertEqual(
            result.stderr.splitlines()[-2],
            "check: partial run: 2 passed, 0 not applicable, 1 not run: smoke; "
            "no verdict on the change; run check --preflight --diff-base REV",
        )

    def test_a_selected_check_runs_its_prerequisite_first(self) -> None:
        self.add_file(
            "tests/test_prereq.py", PYTHON_TEST_HEADER
            + "from pathlib import Path\nclass PrerequisiteTests(unittest.TestCase):\n"
            "    def test_input(self):\n"
            "        self.assertTrue(Path('a.py').is_file())\n",
        )
        self.write_config(
            tests_config() + '[checks.verify]\nadapter = "requires-stub"\n'
        )
        with mock.patch.dict(adapters.ADAPTERS, {REQUIRES_STUB.name: REQUIRES_STUB}):
            result, document = self.run_json("--only", "verify", env=self.default_tool_env())
        text = output(result)
        self.assertEqual(result.returncode, PARTIAL_EXIT, text)
        self.assertIn("check: tests (tests)", text)
        self.assertIn("check: verify (requires-stub)", text)
        self.assertLess(
            text.index("check: tests (tests)"),
            text.index("check: verify (requires-stub)"),
        )
        self.assertEqual(document["decision"], "partial")
        self.assertEqual(document["selected"], ["tests", "verify"])

    def test_selected_runs_with_and_without_map_leave_unused_function_undecided(self) -> None:
        self.write_config(
            "schema = 2\n"
            'python_import_roots = ["."]\n\n'
            "[checks.lint]\n"
            'adapter = "lint"\n\n'
            "[checks.unused]\n"
            'adapter = "unused"\n\n'
            "[checks.module-graph]\n"
            'adapter = "module_graph"\n'
        )
        self.add_file("a.py", '"""Fixture root module."""\n\nVALUE = 1\n')
        self.add_file("pkg/__init__.py", "")
        self.add_file(
            "pkg/app.py",
            '"""Fixture application module."""\n\n\n'
            'def used() -> int:\n    """Return the active value."""\n    return 1\n\n\n'
            "print(used())\n",
        )
        self.commit_all()
        base = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file(
            "pkg/app.py",
            '"""Fixture application module."""\n\n\n'
            'def used() -> int:\n    """Return the active value."""\n    return 1\n\n\n'
            'def added_unused() -> int:\n    """Return an unused value."""\n    return 2\n\n\n'
            "print(used())\n",
        )
        env = self.default_tool_env()
        cases = (
            (
                ("--only", "lint", "--diff-base", base),
                "check: partial run: 3 passed, 0 not applicable, 2 not run: unused, module-graph; "
                "no verdict on the change; run check --preflight --diff-base REV",
            ),
            (
                ("--only", "lint", "--preflight", "--diff-base", base),
                "check: partial run: 4 passed, 0 not applicable, 1 not run: unused; "
                "no verdict on the change; run check --preflight --diff-base REV",
            ),
        )
        for index, (args, expected_verdict) in enumerate(cases):
            for map_flag in ((), ("--map", str(self.base / f"map-{index}.json"))):
                with self.subTest(args=args, mapped=bool(map_flag)):
                    result = self.run_qg_process(
                        "check", "--json", *args, *map_flag, env=env,
                    )
                    self.assertEqual(result.returncode, 3, output(result))
                    document = json.loads(result.stdout)
                    self.assertEqual(document["decision"], "partial")
                    self.assertIn("ran", document["rules"])
                    self.assertIn("not_run", document["rules"])
                    self.assertEqual(result.stderr.splitlines()[-2], expected_verdict)
                    self.assertNotIn("rules ran:", result.stderr)
                    if map_flag:
                        mapped = json.loads(Path(map_flag[1]).read_text(encoding="utf-8"))
                        self.assertEqual(mapped["decision"], "partial")
        preflight = self.run_qg_process(
            "check", "--json", "--preflight", "--diff-base", base, env=env,
        )
        self.assertEqual(preflight.returncode, 1, output(preflight))
        preflight_doc = json.loads(preflight.stdout)
        self.assertEqual(preflight_doc["decision"], "rejected")
        self.assertIn("unused/definition", preflight.stderr)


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

    def test_repeated_only_option_runs_every_named_check(self) -> None:
        self.write_config(_two_check_config())
        result, document = self.run_json("--only", "smoke", "--only", "lint")
        text = output(result)
        self.assertEqual(result.returncode, PARTIAL_EXIT, text)
        self.assertIn("check: smoke (source_chars)", text)
        self.assertIn("check: lint (source_chars)", text)
        self.assertEqual(document["selected"], ["smoke", "lint"])



class RunDirectoryTests(FixtureCase):
    @override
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
        self.write_config(_two_check_config())
        self.add_file("bad.py", "\x00\n")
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
    wait_until(path.exists)


def _without_durations(stdout: bytes) -> bytes:
    return re.sub(rb'(?m)^( +"duration_seconds": )[-+\d.eE]+', rb'\g<1>0', stdout)


@dataclasses.dataclass
class _HeldFirstWorkers:
    """Run each worker in this process, and hold the oldest back while completion order allows it."""

    lose_first: Callable[[], Exception] | None = None
    events: list[str] = dataclasses.field(default_factory=list)
    working: bool = False

    @contextlib.contextmanager
    def concurrent[Work, Delivery](
        self, jobs: Iterator[tuple[str, Work]], execute: Callable[[Work], Delivery],
        *, limit: int | None = None, ordered: bool = True,
    ) -> Iterator[Iterator[Delivery]]:
        yield self._deliveries(jobs, execute, runner.CHECK_POOL if limit is None else limit, ordered=ordered)

    def _deliveries[Work, Delivery](
        self, jobs: Iterator[tuple[str, Work]], execute: Callable[[Work], Delivery],
        limit: int, *, ordered: bool,
    ) -> Iterator[Delivery]:
        running: deque[tuple[str, Work]] = deque()
        while True:
            while len(running) < limit and (job := next(jobs, None)) is not None:
                self.events.append(f"start {job[0]}")
                running.append(job)
            if not running:
                return
            name, work = running.popleft() if ordered else running.pop()
            self.events.append(f"deliver {name}")
            if name == "first" and self.lose_first is not None:
                raise self.lose_first()
            yield self._isolated(execute, work)

    def _isolated[Work, Delivery](self, execute: Callable[[Work], Delivery], work: Work) -> Delivery:
        reads = ReadRecord()
        reads.failures.extend(ReadRecord.current().failures)
        token = _CURRENT_READS.set(reads)
        self.working = True
        try:
            return execute(work)
        finally:
            self.working = False
            _CURRENT_READS.reset(token)


def _progress_events(stderr: str) -> list[dict[str, object]]:
    prefix = "qg-progress "
    return [
        json.loads(line.removeprefix(prefix)) for line in stderr.splitlines() if line.startswith(prefix)
    ]


class ConcurrentCheckTests(FixtureCase):
    @override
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
        self.write_config(
            BASE_CONFIG.split("[checks.smoke]", 1)[0]
            + "".join(
                f'\n[checks.{name}]\n{settings}\n'
                for name, settings in entries.items()
            )
        )

        def parse_stub(_raw: RawTable, _root: Path, _path: Path, _key: str) -> ParsedSpec:
            return ParsedSpec(None, "requires/1", ("tests",))

        def run_logged(context: AdapterContext) -> CheckResult:
            self.record_check_run(context)
            return run(context)

        def run_stub(context: AdapterContext) -> CheckResult:
            result = run_logged(context)
            if "tests" in result.evidence:
                result.measurement = gate_result.measurement_payload({"tests": 1})
            return result

        pooled = dataclasses.replace(STUB_ADAPTER, name="pooled-stub", parse=parse_stub, run=run_stub)
        self.enterContext(mock.patch.dict(adapters.ADAPTERS, {
            "pooled-stub": pooled,
            "suite-stub": dataclasses.replace(pooled, name="suite-stub", runs_suite=True),
            "module_graph": dataclasses.replace(adapters.ADAPTERS["module_graph"], run=run_logged),
            REQUIRES_STUB.name: dataclasses.replace(REQUIRES_STUB, run=run_logged),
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

    def run_held_first(
        self, workers: _HeldFirstWorkers, names: tuple[str, ...],
        run: Callable[[AdapterContext], CheckResult], pool: int = 2,
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object], list[str]]:
        """Return the run, its only document and the policy checks reported done, in order."""
        self.configure_checks(dict.fromkeys(names, 'adapter = "pooled-stub"'), run)
        with (
            mock.patch.object(runner.Workers, "concurrent", workers.concurrent),
            mock.patch.object(runner, "CHECK_POOL", pool),
        ):
            result, document = self.run_json("--progress")
        done = [
            str(event["check"]) for event in _progress_events(result.stderr)
            if event["event"] == "done" and event["check"] in names and event["state"] != "not measured"
        ]
        return result, document, done

    def run_timed_checks(
        self, workers: _HeldFirstWorkers, seconds: dict[str, float],
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object], list[str]]:
        """Let each check take its SECONDS on a clock that nothing else moves."""
        clock = DrivenClock()

        def run(context: AdapterContext) -> CheckResult:
            clock.now += seconds[context.check.id]
            return stub_check_result(context.check, 60)

        with clock.driving():
            return self.run_held_first(workers, tuple(seconds), run)

    def test_a_free_worker_starts_the_next_check_while_the_first_still_runs(self) -> None:
        workers = _HeldFirstWorkers()
        seconds = {"first": 2.0, "second": 4.0, "third": 8.0}
        result, document, done = self.run_timed_checks(workers, seconds)
        self.assertEqual(workers.events, [
            "start first", "start second", "deliver second", "start third", "deliver third", "deliver first",
        ])
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(done, list(seconds))
        rows = {str(row["id"]): row["duration_seconds"] for row in report_rows(document, "checks")}
        self.assertEqual(list(rows.items())[2:], list(seconds.items()))

    def test_progress_reports_the_time_a_check_measured_not_the_wait_for_its_turn(self) -> None:
        seconds = {"first": 2.0, "second": 4.0, "third": 8.0}
        result, _document, _done = self.run_timed_checks(_HeldFirstWorkers(), seconds)
        reported = {
            event["check"]: event["seconds"] for event in _progress_events(result.stderr)
            if event["event"] == "done" and event["check"] in seconds
        }
        self.assertEqual(reported, seconds)

    def test_a_worker_failure_stops_the_refill_while_the_first_check_still_runs(self) -> None:
        names = ("first", "second", "third", "fourth", "fifth")
        worker = "concurrent worker for check third"
        cases = {
            "third worker failed": (["first", "second"], "third worker failed", ()),
            "third replay failed": (["first", "second"], "third replay failed", (
                "sequential replay for check third failed differently",
                f"{worker} also failed: GateError: third worker failed",
            )),
            "": (["first", "second", "third"], f"{worker} failed: GateError: third worker failed", ()),
        }
        for replay, (reported, error, notes) in cases.items():
            with self.subTest(replay=replay):
                workers = _HeldFirstWorkers()

                def run(
                    context: AdapterContext, held: _HeldFirstWorkers = workers, replayed: str = replay,
                ) -> CheckResult:
                    message = "third worker failed" if held.working else replayed
                    if context.check.id == "third" and message:
                        raise policy.GateError(message)
                    return stub_check_result(context.check, 60)

                result, document, done = self.run_held_first(workers, names, run)
                self.assertEqual(workers.events, [
                    "start first", "start second", "deliver second", "start third", "deliver third",
                    "deliver first",
                ])
                self.assert_check_runs("first", "second", "third", "third")
                self.assertEqual(result.returncode, 1, output(result))
                self.assertEqual(done, reported)
                self.assertTrue(report_text(document, "error").startswith(error), output(result))
                lines = result.stderr.splitlines()
                self.assertEqual([line for line in lines if line in notes], list(notes), output(result))

    def test_an_aborted_batch_keeps_the_reads_and_failures_already_delivered(self) -> None:
        names = ("first", "second", "third", "fourth")
        failing = ("second", "third")

        def run(context: AdapterContext) -> CheckResult:
            identifier = context.check.id
            ReadRecord.current().failures.append(f"{identifier}: unreadable")
            if identifier in failing:
                raise policy.GateError(f"{identifier} worker failed")
            return stub_check_result(context.check, 60)

        limit = "the run exceeded its 9 s limit (its checks' budgets plus 3 s)"
        for lose_first, message in (
            (lambda: policy.UsageError("first worker ended"), "first worker ended"),
            (lambda: runner.CheckDeadline.TimeoutError(9, 3), f"{limit} during first: concurrent batch"),
        ):
            with self.subTest(message=message):
                workers = _HeldFirstWorkers(lose_first=lose_first)
                result, document, done = self.run_held_first(workers, names, run, pool=3)
                self.assertEqual(result.returncode, 2, output(result))
                self.assertEqual(document["error"], "second: unreadable")
                self.assertEqual(done, [])
                lines = [
                    line for line in result.stderr.splitlines()
                    if line.endswith(("unreadable", message, "worker failed"))
                ]
                self.assertEqual(lines, [
                    "second: unreadable", "third: unreadable", message,
                    *(
                        f"concurrent worker for check {name} also failed: GateError: {name} worker failed"
                        for name in failing
                    ),
                ])

    def test_a_failed_read_leaves_the_replay_and_worker_diagnostics_visible(self) -> None:
        parent = os.getpid()

        def run(context: AdapterContext) -> CheckResult:
            identifier = context.check.id
            ReadRecord.current().failures.append(f"{identifier}: unreadable")
            if identifier == "second":
                raise policy.GateError("replay failed" if os.getpid() == parent else "worker failed")
            return stub_check_result(context.check, 60)

        self.use_independent_checks(run)
        with mock.patch.object(runner, "CHECK_POOL", 2):
            result, document = self.run_json()
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(document["error"], "first: unreadable")
        lines = result.stderr.splitlines()
        self.assertEqual(lines[lines.index("first: unreadable"):], [
            "first: unreadable", "second: unreadable", "replay failed",
            "check: second: failed while running the check",
            "sequential replay for check second failed differently",
            "concurrent worker for check second also failed: GateError: worker failed",
            "check: second: failed while running the check",
        ])

    def test_independent_checks_wait_for_each_others_start(self) -> None:
        def run(context: AdapterContext) -> CheckResult:
            identifier = context.check.id
            (self.base / identifier).touch()
            peer = "second" if identifier == "first" else "first"
            _wait_for_marker(self.base / peer)
            return stub_check_result(context.check, 60)

        self.run_independent_checks(run)

    def test_suite_and_command_run_alone_in_the_parent(self) -> None:
        parent = os.getpid()
        finished = [self.base / name for name in ("first-finished", "peer-finished")]
        suite_done = self.base / "suite-done"
        command_done = self.base / "command-done"

        last_finished = self.base / "last-finished"

        def run(context: AdapterContext) -> CheckResult:
            match context.check.id:
                case "suite":
                    self.assertEqual(os.getpid(), parent)
                    self.assertTrue(all(path.exists() for path in finished))
                    self.assertTrue(last_finished.exists())
                    suite_done.touch()
                case "command":
                    self.assertEqual(os.getpid(), parent)
                    self.assertTrue(suite_done.exists())
                    command_done.touch()
                case "last":
                    self.assertFalse(suite_done.exists())
                    last_finished.touch()
                case _:
                    (self.base / f"{context.check.id}-finished").touch()
            return stub_check_result(context.check, 60)

        self.configure_checks({
            "first": 'adapter = "pooled-stub"',
            "peer": 'adapter = "pooled-stub"',
            "suite": 'adapter = "suite-stub"',
            "command": 'adapter = "suite-stub"',
            "last": 'adapter = "pooled-stub"',
        }, run)
        with mock.patch.object(runner, "CHECK_POOL", 2, create=True):
            result = self.run_qg("check")
        self.assertEqual(result.returncode, 0, output(result))
        pids = self.assert_check_runs("first", "peer", "suite", "command", "last")
        self.assertEqual(pids["suite"], parent)
        self.assertEqual(pids["command"], parent)

    def test_pool_sizes_produce_equivalent_text_and_json(self) -> None:
        def run(context: AdapterContext) -> CheckResult:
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
        self.commit_all()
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
            "dependent": 'adapter = "requires-stub"',
        }, run)
        with mock.patch.object(runner, "CHECK_POOL", 3):
            result = self.run_qg("check")
        self.assertEqual(result.returncode, 0, output(result))
        self.assert_check_runs("first", "second", "dependent")

    def test_link_language_is_read_before_the_first_check(self) -> None:
        target = self.add_file("script.py", "#!/usr/bin/env python3\n")
        link = "script.data"
        (self.repo / link).symlink_to(target.name)
        (self.repo / "script.toml").symlink_to(target.name)

        def run(context: AdapterContext) -> CheckResult:
            classes = context.classes
            assert isinstance(classes, InventoryClasses)
            self.assertEqual(classes.languages[link], "python")
            self.assertEqual(classes.languages["script.toml"], "python")
            return stub_check_result(context.check, 60)

        self.configure_checks({"first": 'adapter = "pooled-stub"'}, run)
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
                self.assertEqual(serial.stderr, pooled.stderr)
                self.assertIn("adapter raised", pooled.stderr)

    def test_worker_only_failure_survives_replay_with_in_flight_peers(self) -> None:
        parent = os.getpid()
        started = self.base / "third-started"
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
            return stub_check_result(context.check, 60)

        self.configure_checks(
            dict.fromkeys(("first", "second", "third", "fourth"), 'adapter = "pooled-stub"'), recover,
        )
        with mock.patch.object(runner, "CHECK_POOL", 3):
            result = self.run_qg("check")
        self.assertEqual(result.returncode, 1, output(result))
        self.assertIn("only the worker raises", result.stderr)
        self.assertIn("check: second: failed while running the check", result.stderr)
        self.assert_check_runs("first", "second", "second", "third", "fourth")

    def test_worker_failures_are_kept_when_replays_succeed(self) -> None:
        parent = os.getpid()

        def run(context: AdapterContext) -> CheckResult:
            identifier = context.check.id
            if os.getpid() != parent and identifier != "first":
                raise policy.GateError(f"{identifier} worker failed")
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
        self.assertIn("check: second: failed while running the check", result.stderr)
        self.assert_check_runs("first", "second", "third", "second", "third")

    def test_matching_replay_exposes_another_completed_worker_failure(self) -> None:
        parent = os.getpid()

        def run(context: AdapterContext) -> CheckResult:
            identifier = context.check.id
            if identifier == "second":
                raise policy.GateError("second failed")
            if identifier == "third" and os.getpid() != parent:
                raise policy.GateError("third worker failed")
            return stub_check_result(context.check, 60)

        result = self.run_pooled_batch(
            dict.fromkeys(("first", "second", "third"), 'adapter = "pooled-stub"'), run, 3,
        )
        self.assertEqual(result.returncode, 1, output(result))
        self.assertIn("check: third: failed while running the check", result.stderr)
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
        self.assertEqual(result.stderr.count("replay cause"), 1)
        self.assertEqual(result.stderr.count("worker cause"), 1)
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

    def test_worker_only_local_exception_preserves_visible_diagnostic(self) -> None:
        parent = os.getpid()

        class LocalError(RuntimeError):
            pass

        def run(context: AdapterContext) -> CheckResult:
            if context.check.id == "second" and os.getpid() != parent:
                failure = LocalError("visible worker error")
                failure.add_note("worker detail")
                failure.__context__ = ValueError("hidden context")
                raise failure from None
            return stub_check_result(context.check, 60)

        descriptors = {name: 'adapter = "pooled-stub"' for name in ("first", "second")}
        self.configure_checks(descriptors, run)
        with mock.patch.object(runner, "CHECK_POOL", 2):
            result = self.run_qg("check")
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(result.stderr.count("visible worker error"), 1)
        self.assertEqual(result.stderr.count("worker detail"), 1)
        self.assertNotIn("hidden context", result.stderr)

    def test_memory_exhaustion_fails_the_check_without_unbounded_replay(self) -> None:
        def run(context: AdapterContext) -> CheckResult:
            if context.check.id == "second":
                bytearray(128 << 20)
            return stub_check_result(context.check, 60)

        self.use_independent_checks(run)
        with (
            mock.patch.object(runner, "CHECK_POOL", 2),
            mock.patch.object(runner, "PROCESS_MEMORY_BOUND", 64 << 20, create=True),
        ):
            result, document = self.run_json()
        self.assertEqual(result.returncode, 1, output(result))
        self.assert_check_runs("first", "second")
        check = self.check_by_id(document, "second")
        self.assertEqual(check["outcome"], "fail", check)
        self.assertIn("process memory bound 64 MiB", report_text(check, "reason"))
        self.assertIn("check: second: process memory bound 64 MiB", result.stderr)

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
                case "second":
                    worker.write_text(str(os.getpid()), encoding="utf-8")
                    signal.signal(signal.SIGTERM, signal.SIG_IGN)
                    runner.run([sys.executable, "-c", program], limits=runner.RunLimits(budget_seconds=10))
                case "third":
                    peer.write_text(str(os.getpid()), encoding="utf-8")
                    signal.pause()
            return stub_check_result(context.check, 60)

        emit = checks._emit_delivery

        def release_tool(delivery: _UnitDelivery, dispatch: _ConfiguredDispatch,
                         results: list[CheckResult], progress: CheckProgress) -> None:
            emit(delivery, dispatch, results, progress)
            delivered.touch()

        self.configure_checks(dict.fromkeys(("first", "second", "third"), 'adapter = "pooled-stub"'), run)
        with (
            DrivenClock(step=1e-6).driving(),
            mock.patch.object(runner, "CHECK_POOL", 3),
            mock.patch.object(runner, "GRACE_SECONDS", 0.0),
            mock.patch.object(checks, "_emit_delivery", release_tool),
        ):
            result = self.run_qg("check")
        self.assert_check_runs("first", "second", "third")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertNotIn("first delivered", result.stdout.splitlines())
        self.assertIn("during second: concurrent batch", result.stderr)
        for marker in (worker, peer, tool):
            pid = int(marker.read_text(encoding="utf-8"))
            with self.assertRaises(ProcessLookupError):
                os.kill(pid, 0)

    def test_live_extra_thread_prevents_forking(self) -> None:
        stop = threading.Event()
        thread = threading.Thread(name="extra-live-thread", target=stop.wait)
        with runner.Workers.concurrent(iter((("first", "value"),)), str) as deliveries:
            thread.start()
            try:
                with self.assertRaisesRegex(policy.UsageError, "extra-live-thread"):
                    next(deliveries)
            finally:
                stop.set()
                thread.join()


class RunLimitTests(FixtureCase):
    @override
    def setUp(self) -> None:
        super().setUp()
        adapters._register_adapter(SLEEP_STUB)
        self.addCleanup(adapters._remove_adapter, SLEEP_STUB.name)
        self.enterContext(still_alarm())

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
        with mock.patch.object(checks, "RUN_ALLOWANCE_SECONDS", allowance):
            code, _stdout, stderr = self.run_cli("check")
        self.assertEqual(code, 2, stderr)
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
        with mock.patch.object(checks, "RUN_ALLOWANCE_SECONDS", 0):
            code, stdout, stderr = self.run_cli("check", "--only", "sleep")
        self.assertEqual(code, 2, stderr)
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


class MeasureUnitInWorkerTests(unittest.TestCase):
    def dispatch_for(self, root: Path, check: CheckDef) -> _ConfiguredDispatch:
        config = fixture_config(root, checks={check.id: check})
        workspace = checks.CheckInventory(
            root=root, config=config, files=["a.py"], classes={"a.py": "python"}, inventory_code=0,
        )
        inventory = stub_check_result(fixture_check(policy.Builtin.INVENTORY), 3)
        selection = _PolicySelection(selected_checks=[check], base_override=DiffBaseOverride())
        return _prepare_dispatch(
            root / "runs", workspace=workspace, selection=selection, results=[inventory],
        )

    def measure_unit(self, *, failing: bool = False) -> _UnitDelivery:
        with (
            tempfile.TemporaryDirectory() as directory,
            mock.patch.dict(adapters.ADAPTERS, {"requires-stub": REQUIRES_STUB}),
        ):
            root = Path(directory)
            (root / "runs").mkdir()
            (root / "a.py").write_text("", encoding="utf-8")
            check = fixture_check("unit", "requires-stub")
            dispatch = self.dispatch_for(root, check)
            with contextlib.ExitStack() as stack:
                if failing:
                    measure = mock.patch.object(_ConfiguredDispatch, "measure", side_effect=RuntimeError)
                    stack.enter_context(measure)
                try:
                    return _measure_unit_in_worker((check,), dispatch=dispatch)
                except TypeError as error:
                    self.fail(f"measure unit requires removed console capture parameter: {error}")

    def test_a_worker_delivers_only_the_reads_that_failed_in_it(self) -> None:
        inherited = ReadRecord()
        inherited.failures.append("earlier: unreadable")
        token = _CURRENT_READS.set(inherited)
        self.addCleanup(_CURRENT_READS.reset, token)
        for failing in (False, True):
            with self.subTest(failing=failing):
                self.assertEqual(self.measure_unit(failing=failing).failed_reads, [])

    def test_measure_returns_the_results(self) -> None:
        delivery = self.measure_unit()
        assert delivery.results is not None
        self.assertEqual([result.id for result in delivery.results], ["unit"])
        self.assertNotIn("output", vars(delivery))

    def test_a_measure_that_raises_delivers_its_failure(self) -> None:
        delivery = self.measure_unit(failing=True)
        self.assertIsNone(delivery.results)
        self.assertIsNone(delivery.resolutions)
        self.assertNotIn("output", vars(delivery))
        self.assertEqual([link.kind for link in delivery.failure], ["builtins.RuntimeError"])
        self.assertEqual(delivery.check_id, "unit")


if __name__ == "__main__":
    unittest.main()
