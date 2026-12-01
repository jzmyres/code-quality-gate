"""Tests for the combined check command and CLI wiring."""
from __future__ import annotations

import contextlib
import importlib
import io
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
import weakref
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from support import report_field
from support import report_value
from support import report_array, report_rows, report_text
from support import (
    BASE_CONFIG,
    GATE,
    PYTHON_TEST_HEADER,
    FixtureCase,
    baseline_text,
    output,
    sarif_report,
    stub_check_result,
    with_clones,
)
from test_python_crap import crap_config
from quality_gate.gate_result import AdapterContext, CheckResult
from quality_gate.policy import ParsedSpec

__all__ = ()

sys.path.insert(0, str(GATE))
adapters = importlib.import_module("quality_gate.adapters")
checks = importlib.import_module("quality_gate.checks")
gate_result = importlib.import_module("quality_gate.gate_result")
cli = importlib.import_module("quality_gate.cli")
policy = importlib.import_module("quality_gate.policy")
tools = importlib.import_module("quality_gate.tools")


class _SleepSpec:
    def __init__(self, sleep_seconds: int, budget_seconds: int) -> None:
        self.sleep_seconds = sleep_seconds
        self.budget_seconds = budget_seconds


def _parse_sleep(raw: dict[str, object], root: Path, path: Path, full_key: str) -> ParsedSpec:
    baseline = None
    if "baseline" in raw:
        baseline = root / policy.string(
            raw, "baseline", path, f"{full_key}.baseline"
        )
    threshold = None
    if "threshold" in raw:
        threshold = policy.policy_number(
            raw, "threshold", path, f"{full_key}.threshold"
        )
    return ParsedSpec(
        _SleepSpec(
            policy.integer(raw, "sleep_seconds", path, f"{full_key}.sleep_seconds"),
            policy.integer(raw, "budget_seconds", path, f"{full_key}.budget_seconds"),
        ),
        "sleep/1",
        ("tests",),
        threshold=threshold,
        baseline=baseline,
    )


def _run_sleep(context: AdapterContext) -> CheckResult:
    check = context.check
    spec = check.spec
    assert isinstance(spec, _SleepSpec)
    time.sleep(spec.sleep_seconds)
    return stub_check_result(
        check,
        spec.budget_seconds,
        measurement={"tests": 1},
        tests_ran=1,
        tests_skipped=0,
    )


SLEEP_STUB = adapters.AdapterDescriptor(
    "sleep-stub",
    ("sleep_seconds", "budget_seconds", "baseline", "threshold"),
    _parse_sleep,
    _run_sleep,
    runs_suite=False,
    budget=lambda spec: spec.budget_seconds,
)


def _parse_requires(raw: dict[str, object], root: Path, path: Path, full_key: str) -> ParsedSpec:
    required = policy.string(raw, "requires", path, f"{full_key}.requires")
    return ParsedSpec(
        SimpleNamespace(requires=required), "requires/1", ("static",),
        requires=required,
    )


def _run_requires(context: AdapterContext) -> CheckResult:
    return stub_check_result(context.check, 60)


REQUIRES_STUB = adapters.AdapterDescriptor(
    "requires-stub", ("requires",), _parse_requires, _run_requires,
    runs_suite=False,
)


def _two_check_config(lint_run: str = '["python3", "-c", "print(1)"]') -> str:
    return BASE_CONFIG.replace(
        'checks = ["smoke"]', 'checks = ["smoke", "lint"]'
    ) + (
        '\n[checks.lint]\nadapter = "command"\ntier = 1\n'
        'enforcement = "enforced"\n'
        f"run = {lint_run}\n"
        "tests_pattern = '(\\d+)'\n"
    )


def _prerequisite_config() -> str:
    return BASE_CONFIG.replace(
        'checks = ["smoke"]', 'checks = ["tests", "verify"]'
    ) + (
        '\n[checks.tests]\nadapter = "command"\ntier = 1\n'
        'enforcement = "enforced"\n'
        'run = ["python3", "-c", "print(1)"]\n'
        "tests_pattern = '(\\d+)'\n\n"
        '[checks.verify]\nadapter = "requires-stub"\ntier = 1\n'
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
        "[levels]",
        "required_tiers = [1]",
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
            "tier = 1",
            'enforcement = "enforced"',
            f"sleep_seconds = {sleep}",
            f"budget_seconds = {budget}",
            "",
        ])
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


class CheckTests(FixtureCase):
    def test_retired_clones_command_is_rejected(self) -> None:
        for args in (("clones",), ("clones", "--prune")):
            with self.subTest(args=args):
                result = self.run_qg(*args)
                self.assertEqual(result.returncode, 2, output(result))
                self.assertIn("invalid choice: 'clones'", result.stderr)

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

    def test_prune_without_a_baseline_key_writes_no_file(self) -> None:
        self.write_config(with_clones().replace(
            'baseline = "quality-gate-clones.toml"\n', ""
        ))
        result = self.run_qg("check", "--prune", "clones")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("check: clones: no baseline to prune", result.stderr)
        self.assertFalse(
            (self.repo / "quality-gate-clones.toml").exists()
        )

    def test_a_check_without_a_baseline_key_still_fails_on_a_finding(self) -> None:
        self.write_config(with_clones().replace(
            'baseline = "quality-gate-clones.toml"\n', ""
        ))
        self.add_file("b.py", "print('b')\n")
        env = self.install_fake_jscpd(
            sarif_report([("fp1", [("a.py", 1, 8), ("b.py", 1, 8)])])
        )
        result, document = self.run_json(env=env)
        self.assertEqual(result.returncode, 1, output(result))
        self.assertIn("new clone fp1", result.stderr)
        check = self.check_by_id(document, "clones")
        self.assertEqual(check["outcome"], "fail")
        self.assertFalse(check["satisfied"])
        self.assertEqual(len(report_array(check, "findings")), 1)
        finding = report_array(check, "findings")[0]
        self.assertEqual(report_value(finding, "subject"), "fp1")
        self.assertIsNone(report_value(finding, "bound"))
        self.assertTrue(report_value(finding, "blocking"))

    def test_prune_exit_rejects_refusal_even_when_the_gate_was_accepted(self) -> None:
        self.assertEqual(checks._decision_exit_code("accepted", "clones", {"performed": False}), 1)
        self.assertEqual(checks._decision_exit_code("accepted", "clones", {"performed": True}), 0)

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
        self.assertIn(
            "check: consequences (obligation python tier 1 because smoke)",
            text,
        )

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
        self.add_file(
            "quality-gate-clones.toml", baseline_text([], check="clones")
        )
        env = self.install_fake_jscpd(sarif_report([]))
        result = self.run_qg("check", env=env)
        text = output(result)
        self.assertEqual(result.returncode, 0, text)
        self.assertIn("check: clones (clones)", text)
        self.assertIn("check: clones: 0 clones", text)
        self.assertIn("check: passed (4 checks)", text)

    def check_failure(self, env: dict[str, str], *needles: str) -> None:
        result = self.run_qg("check", env=env)
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        for needle in needles:
            self.assertIn(needle, text)

    def test_check_reports_clone_failure(self) -> None:
        self.write_config(with_clones())
        self.add_file(
            "quality-gate-clones.toml", baseline_text([], check="clones")
        )
        env = self.install_fake_jscpd(
            sarif_report([("fp1", [("a.py", 1, 8), ("b.py", 1, 8)])])
        )
        self.add_file("b.py", "print('b')\n")
        self.check_failure(env, "new clone fp1", "check: failed (clones)")

    def test_check_reports_missing_tool(self) -> None:
        self.write_config(with_clones())
        self.add_file(
            "quality-gate-clones.toml", baseline_text([], check="clones")
        )
        env = {"QG_TOOLS_DIR": str(self.base / "empty-tools")}
        self.check_failure(env, "tools fetch", "check: failed (clones)")

    def test_check_reports_enumeration_failure(self) -> None:
        env = self.fake_git_failing_ls_files()
        result = self.run_qg("check", env=env)
        text = output(result)
        self.assertEqual(result.returncode, 1, text)
        self.assertIn("file enumeration failed", text)
        self.assertIn("check: failed (inventory, hygiene, smoke)", text)
        self.assertIn(
            "check: consequences (obligation python tier 1 because smoke)",
            text,
        )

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
        self.add_file(
            "quality-gate-clones.toml", baseline_text([], check="clones")
        )
        env = {"QG_TOOLS_DIR": str(self.base / "empty-tools")}
        self.check_failure(
            env,
            "check: clones: skipped because inventory failed",
            "check: failed (inventory, smoke, clones)",
            "check: consequences (obligation python tier 1 because smoke)",
        )


class PartialRunTests(FixtureCase):
    def assert_unevaluated_python_tier(self, document: dict[str, object], text: str) -> None:
        self.assertEqual(document["obligations"], [{
            "class": "python", "tier": 1, "status": "not_evaluated", "required": ["tests"],
            "checks": [], "caused_by": None, "reason": "partial run",
        }])
        self.assertIn('check: obligations not evaluated ("python" tier 1)', text)

    def test_partial_summary_distinguishes_class_boundaries(self) -> None:
        escaped_name = 'quoted "name" with a backslash \\ and a line break\n café'
        prefix = "check: obligations not evaluated ("
        summaries = []
        for names in (("python tier 1, shell", escaped_name), ("python", "shell", escaped_name)):
            first_class = json.dumps(names[0], ensure_ascii=False)
            config = BASE_CONFIG.replace("[classes.python]", f"[classes.{first_class}]")
            config = config.replace('class = "python"', f"class = {first_class}")
            for name in names[1:]:
                config += (
                    f"\n[classes.{json.dumps(name, ensure_ascii=False)}]\n"
                    'code = true\ndescription = "Additional source"\nchecks = ["smoke"]\n'
                )
            self.write_config(config)
            result, document = self.run_json("--only", "smoke")
            self.assertEqual(result.returncode, 0, output(result))
            expected = [(name, 1) for name in names]
            self.assertEqual(
                [(row["class"], row["tier"]) for row in report_rows(document, "obligations")], expected,
            )
            lines = [line for line in result.stderr.splitlines() if line.startswith(prefix)]
            pairs = ", ".join(f"{json.dumps(name)} tier {tier}" for name, tier in expected)
            self.assertEqual(lines, [f"{prefix}{pairs})"], result.stderr)
            summaries.append(lines[0])
        self.assertNotEqual(*summaries)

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
        self.assert_unevaluated_python_tier(document, text)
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
        self.assert_unevaluated_python_tier(document, text)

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

    def test_only_with_prune_exits_two_before_any_check(self) -> None:
        self.write_config(_two_check_config())
        result = self.run_qg("check", "--only", "smoke", "--prune", "smoke")
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertIn("--only", text)
        self.assertIn("--prune", text)
        self.assertNotIn("check: inventory", text)

    def test_only_with_policy_from_exits_two_before_any_check(self) -> None:
        self.write_config(_two_check_config())
        self.commit_all()
        trusted = self.trusted_directory("HEAD")
        result = self.run_qg(
            "check", "--only", "smoke", "--policy-from", str(trusted)
        )
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertIn("--only", text)
        self.assertIn("--policy-from", text)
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
        self.add_file("quality-gate-crap.toml", baseline_text(
            [], check="crap", metric_version="python-lines/1",
        ))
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


if __name__ == "__main__":
    unittest.main()
