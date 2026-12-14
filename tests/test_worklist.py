"""End-to-end tests for the churn x current-value worklist."""
from __future__ import annotations

import contextlib
import dataclasses
import io
import os
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from unittest import mock

from support import (
    BASE_CONFIG,
    PYTHON_TEST_HEADER,
    FixtureCase,
    output,
    report_rows,
)
from support_adapters import SLEEP_STUB, STUB_PROFILE_RULE
from support_crap import crap_config
from support_verification import (
    verification_config,
)

from quality_gate import adapters, checks, gate_result, policy, worklist
from quality_gate.adapter_core import AdapterContext
from quality_gate.adapters import load_config
from quality_gate.gate_result import (
    CheckResult, check_result,
)

__all__ = ()


ALPHA = """def alpha(value):
    if value:
        if value > 1:
            if value > 2:
                return 3
    return 0
"""

BETA = """def beta(value):
    if value:
        if value > 1:
            return 2
    return 0
"""



PASSING_TEST = (
    PYTHON_TEST_HEADER
    + "\nclass Sample(unittest.TestCase):\n"
    "    def test_ok(self):\n"
    "        self.assertTrue(True)\n"
)

FAILING_TEST = (
    PYTHON_TEST_HEADER
    + "\nclass Sample(unittest.TestCase):\n"
    "    def test_fails(self):\n"
    "        self.fail('boom')\n"
)

ALPHA_TEST = (
    PYTHON_TEST_HEADER
    + "\nfrom pkg.alpha import alpha\n"
    "\nclass Sample(unittest.TestCase):\n"
    "    def test_ok(self):\n"
    "        self.assertEqual(alpha(0), 0)\n"
    "        self.assertEqual(alpha(1), 0)\n"
    "        self.assertEqual(alpha(2), 0)\n"
    "        self.assertEqual(alpha(3), 3)\n"
)

DEBT_TEST = (
    PYTHON_TEST_HEADER
    + "\nfrom pkg.alpha import alpha\n"
    "from pkg.beta import beta\n"
    "\nclass Sample(unittest.TestCase):\n"
    "    def test_ok(self):\n"
    "        self.assertEqual(alpha(0), 0)\n"
    "        self.assertEqual(alpha(1), 0)\n"
    "        self.assertEqual(alpha(2), 0)\n"
    "        self.assertEqual(alpha(3), 3)\n"
    "        self.assertEqual(beta(0), 0)\n"
    "        self.assertEqual(beta(1), 0)\n"
    "        self.assertEqual(beta(2), 2)\n"
)






def advisory_crap_config() -> str:
    return crap_config().replace(
        '[checks.crap]\nadapter = "crap"\nenforcement = "enforced"',
        '[checks.crap]\nadapter = "crap"\nenforcement = "advisory"',
    )




def write_advisory_fixture(case: FixtureCase) -> None:
    (case.repo / "a.py").unlink()
    case.write_config(advisory_crap_config())
    case.add_file("pkg/alpha.py", ALPHA)
    case.add_file("pkg/beta.py", BETA)
    case.add_file("tests/test_sample.py", DEBT_TEST)
    case.commit_all("initial")
    case.add_file("pkg/alpha.py", ALPHA + "# alpha churn\n")
    case.commit_all("alpha change")
    case.add_file("pkg/beta.py", BETA + "# beta churn\n")
    case.commit_all("beta change one")
    case.add_file("pkg/beta.py", BETA + "# beta churn\n# beta churn again\n")
    case.commit_all("beta change two")






@dataclass(frozen=True)
class _BridgeSpec:
    requires: str


def _bridge_parse(raw: dict[str, object], root: Path, path: Path, full_key: str) -> policy.ParsedSpec:
    required = policy.string(raw, "requires", path, f"{full_key}.requires")
    return policy.ParsedSpec(_BridgeSpec(required), "bridge/1", ("tests",), requires=required)


def _bridge_run(context: AdapterContext) -> CheckResult:
    check, prior = context.check, context.prior
    spec = check.spec
    assert isinstance(spec, _BridgeSpec)
    required = prior[spec.requires]
    return check_result(check, time.monotonic(), required.outcome,
                         tests_ran=required.tests_ran, tests_skipped=required.tests_skipped)








def run_worklist(
    case: FixtureCase, *args: str, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    return case.run_qg(
        "worklist", *args, env=env or case.default_tool_env()
    )






def _run_directories(root: Path) -> list[Path]:
    return [
        path for path in root.iterdir() if path.name.startswith("qg-run-")
    ]


def slow_config() -> str:
    return BASE_CONFIG.replace(
        "checks = [\"smoke\"]", "checks = [\"slow\"]"
    ).replace(
        '[checks.smoke]\nadapter = "command"',
        '[checks.slow]\nadapter = "sleep-stub"',
    ).replace('enforcement = "enforced"', 'enforcement = "advisory"').replace(
        'run = ["python3", "-c", "print(1)"]\ntests_pattern = \'(\\d+)\'',
        'sleep_seconds = 30\nbudget_seconds = 1\n'
        'reasons.sleep_seconds = "run long enough to exercise interruption"\n'
        'reasons.budget_seconds = "exercise the per-check timeout"\n'
        'threshold = 0',
    )


def run_worklist_with_tmpdir(
    case: FixtureCase, *args: str
) -> tuple[subprocess.CompletedProcess[str], Path]:
    root = case.base / "tmp"
    root.mkdir()
    environment = case.default_tool_env()
    environment["TMPDIR"] = str(root)
    return run_worklist(case, *args, env=environment), root


def snapshot_tree(repo: Path) -> dict[str, bytes]:
    snapshot: dict[str, bytes] = {}
    for path in sorted(repo.rglob("*")):
        relative = path.relative_to(repo)
        if not path.is_file():
            continue
        snapshot[str(relative)] = path.read_bytes()
    return snapshot


class WorklistOrderTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        write_advisory_fixture(self)





    def test_a_worklist_run_leaves_no_run_directory(self) -> None:
        result, root = run_worklist_with_tmpdir(self, "--json", "crap")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertNotIn("ResourceWarning", result.stderr)
        self.assertNotIn("Implicitly cleaning up", result.stderr)
        self.assertEqual(_run_directories(root), [])






class WorklistUnreliableTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        (self.repo / "a.py").unlink()
        self.write_config(advisory_crap_config())
        self.add_file("pkg/alpha.py", ALPHA)
        self.add_file("tests/test_sample.py", FAILING_TEST)
        self.commit_all()

    def test_failing_required_check_exits_one_and_ranks_nothing(self) -> None:
        result = run_worklist(self, "crap")
        self.assertEqual(result.returncode, 1, output(result))
        self.assertIn("worklist: tests:", result.stderr)
        self.assertIn("expected a passing check", result.stderr)
        self.assertIn("got fail", result.stderr)
        self.assertNotIn("CHURN", result.stdout)
        self.assertNotIn("pkg/alpha.py:alpha", result.stdout)

    def test_a_failing_dependency_leaves_no_run_directory(self) -> None:
        result, root = run_worklist_with_tmpdir(self, "--json", "crap")
        self.assertEqual(result.returncode, 1, output(result))
        self.assertIn("worklist: tests:", result.stderr)
        self.assertNotIn("ResourceWarning", result.stderr)
        self.assertEqual(_run_directories(root), [])


def fake_git_failing(case: FixtureCase, failure: str = "exit 128") -> dict[str, str]:
    bin_dir = case.base / "fake-bin-log"
    bin_dir.mkdir(exist_ok=True)
    real_git = shutil.which("git")
    assert real_git is not None
    script = bin_dir / "git"
    script.write_text(
        "#!/bin/bash\n"
        'for arg in "$@"; do\n'
        '  if [ "$arg" = "log" ]; then\n'
        '    echo "fatal: simulated Git failure" >&2\n'
        f"    {failure}\n"
        "  fi\n"
        "done\n"
        f'exec "{real_git}" "$@"\n',
        encoding="utf-8",
    )
    script.chmod(0o755)
    env = case.default_tool_env()
    env["PATH"] = f"{bin_dir}:{os.environ['PATH']}"
    return env






class WorklistFileChurnTests(FixtureCase):
    def test_unborn_git_history_reports_its_path_and_preserves_the_tree(self) -> None:
        path = "pkg/alpha.py"
        self.add_file(path, ALPHA)
        before = snapshot_tree(self.repo)
        with self.assertRaises(policy.GateError) as raised:
            gate_result._worklist_file_churn(self.repo, path)
        message = str(raised.exception)
        self.assertIn("expected exit status 0", message)
        self.assertIn(path, message)
        self.assertEqual(snapshot_tree(self.repo), before)

    def test_literal_pathspecs_count_only_the_named_file(self) -> None:
        self.add_file("pkg/a[1].py", ALPHA)
        self.add_file("pkg/a1.py", BETA)
        self.commit_all()
        for step in range(3):
            self.add_file("pkg/a1.py", BETA + f"# tweak {step}\n")
            self.commit_all(f"tweak {step}")
        self.assertEqual(gate_result._worklist_file_churn(self.repo, "pkg/a[1].py"), 1)
        self.assertEqual(gate_result._worklist_file_churn(self.repo, "pkg/a1.py"), 4)

    def test_history_is_counted_completely_or_reported_as_truncated(self) -> None:
        history = mock.Mock(output_truncated=False, stdout_text=("a" * 40 + "\n") * 26_002)
        with mock.patch.object(gate_result, "run_git", return_value=history) as git:
            self.assertEqual(gate_result._worklist_file_churn(self.repo, "pkg/alpha.py"), 26_002)
            self.assertIsNone(git.call_args.kwargs["execution"].limits.capture_limit)
            history.output_truncated = True
            with self.assertRaisesRegex(policy.GateError, "truncat"):
                gate_result._worklist_file_churn(self.repo, "pkg/alpha.py")

    def test_churn_failure_names_the_git_log_command(self) -> None:
        for failure, wording in (("exit 128", "got 128"), ('kill -TERM "$$"', "git signal")):
            with self.subTest(failure=failure):
                env = fake_git_failing(self, failure)
                with mock.patch.dict(os.environ, {"PATH": env["PATH"]}):
                    with self.assertRaises(policy.GateError) as raised:
                        gate_result._worklist_file_churn(self.repo, "pkg/alpha.py")
                message = str(raised.exception)
                self.assertIn("log --follow --format=%H --", message)
                self.assertIn(wording, message)
                self.assertIn("fatal: simulated Git failure", message)






class WorklistArgumentTests(FixtureCase):
    def test_unknown_check_id_exits_two(self) -> None:
        result = self.run_qg("worklist", "nope")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("unknown check 'nope'", result.stderr)




    def test_repeated_check_id_exits_two_and_names_the_id(self) -> None:
        self.write_config(crap_config())
        result = run_worklist(self, "--json", "crap", "crap")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("crap", result.stderr)
        self.assertIn("duplicate", result.stderr)
        self.assertNotIn("rows", self.parse_json(result))


class WorklistProducerTests(FixtureCase):
    def test_advisory_worklist_runs_transitive_producers_first(self) -> None:
        bridge = adapters.AdapterDescriptor(
            "bridge", ("requires",), _bridge_parse, _bridge_run,
            runs_suite=False, judges_tests=True, judges_non_code=True, measures="tree",
            requires_adapter="tests", profile_rule=STUB_PROFILE_RULE,
        )
        config = verification_config(requires="bridge").replace(
            '[checks.verification]\nadapter = "verification"\nenforcement = "enforced"',
            '[checks.bridge]\nadapter = "bridge"\nenforcement = "enforced"\nrequires = "tests"\n\n'
            '[checks.verification]\nadapter = "verification"\nenforcement = "advisory"',
        )
        (self.repo / "a.py").unlink()
        self.add_file("tests/test_sample.py", ALPHA_TEST)
        self.add_file("pkg/alpha.py", ALPHA + "\nVALUE = 1  # noqa: E501\n")
        self.write_config(config)
        with mock.patch.dict(adapters.ADAPTERS, bridge=bridge):
            completed = run_worklist(self, "--json", "verification")
        self.assertEqual(completed.returncode, 0, output(completed))
        runs = [line.split()[1] for line in completed.stderr.splitlines()
                if line in ("check: tests (tests)", "check: bridge (bridge)")]
        self.assertEqual(runs, ["tests", "bridge"])
        findings = report_rows(self.parse_json(completed), "advisory_findings")
        self.assertEqual(
            [(row["subject"], row["value"]) for row in findings], [("exclusions:pkg/alpha.py:noqa", 1)],
        )

    def test_advisory_verification_uses_all_earlier_producers_or_its_named_one(self) -> None:
        producer = (
            '[checks.other]\nadapter = "tests"\nenforcement = "enforced"\n'
            '[checks.other.python]\nrun = ["{python}", "-m", "unittest", "discover", "-s", "tests"]\n'
            'tests_pattern = "Ran ([0-9]+) test"\n\n'
        )
        (self.repo / "a.py").unlink()
        self.add_file("tests/test_sample.py", ALPHA_TEST)
        self.add_file("pkg/alpha.py", ALPHA + "\nVALUE = 1  # noqa: E501\n")
        for required in (None, "tests"):
            with self.subTest(required=required):
                config = verification_config(requires=required).replace(
                    '[checks.verification]\nadapter = "verification"\nenforcement = "enforced"',
                    producer + '[checks.verification]\nadapter = "verification"\nenforcement = "advisory"',
                )
                self.write_config(config)
                completed = run_worklist(self, "--json", "verification")
                self.assertEqual(completed.returncode, 0, output(completed))
                self.assertIn("check: tests (tests)", completed.stderr)
                self.assertEqual("check: other (tests)" in completed.stderr, required is None)
                report = self.parse_json(completed)
                self.assertEqual(
                    [(row["subject"], row["value"]) for row in report_rows(report, "advisory_findings")],
                    [("exclusions:pkg/alpha.py:noqa", 1)],
                )









class WorklistInPlaceTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        write_advisory_fixture(self)
        self.second = self.base / "second"
        self.git("clone", "-q", str(self.repo), str(self.second))

    def sample_test(self, body: str) -> str:
        return (PYTHON_TEST_HEADER
                + "\nfrom pkg.alpha import alpha\n"
                "from pkg.beta import beta\n"
                "\nclass Sample(unittest.TestCase):\n"
                "    def test_run(self):\n" + body
                + "        self.assertEqual(alpha(0), 0)\n"
                "        self.assertEqual(alpha(1), 0)\n"
                "        self.assertEqual(alpha(2), 0)\n"
                "        self.assertEqual(alpha(3), 3)\n"
                "        self.assertEqual(beta(0), 0)\n"
                "        self.assertEqual(beta(1), 0)\n"
                "        self.assertEqual(beta(2), 2)\n")

    def test_a_check_write_lands_in_the_repository_without_changing_the_report(self) -> None:
        writing = self.sample_test(
            "        pathlib.Path('test-results.json').write_text('{}')\n")
        quiet = self.sample_test("        self.assertTrue(True)\n")
        self.add_file("tests/test_sample.py", writing)
        (self.second / "tests/test_sample.py").write_text(quiet, encoding="utf-8")
        written = run_worklist(self, "--json", "crap")
        self.assertEqual(written.returncode, 0, output(written))
        self.assertTrue((self.repo / "test-results.json").exists())
        quiet_result = self.run_qg(
            "worklist", "--json", "crap", repo=self.second,
            env=self.default_tool_env(),
        )
        self.assertEqual(quiet_result.returncode, 0, output(quiet_result))
        self.assertFalse((self.second / "test-results.json").exists())
        self.assertEqual(self.parse_json(written), self.parse_json(quiet_result))


class WorklistCheckErrorTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        write_advisory_fixture(self)

    def test_an_error_running_the_selected_checks_ranks_nothing(self) -> None:
        config = load_config(self.repo)
        for error in (
            policy.GateError("cannot run the selected checks"),
            OSError("cannot create the run directory"),
        ):
            with self.subTest(error=type(error).__name__), mock.patch.object(
                worklist, "run_policy_checks", side_effect=error
            ), contextlib.redirect_stdout(io.StringIO()) as stdout, \
                    contextlib.redirect_stderr(io.StringIO()) as stderr:
                code = worklist.command_worklist(
                    self.repo, config, ["crap"], json_output=False
                )
            self.assertEqual(code, 1)
            self.assertNotIn("worklist: churn x current value", stdout.getvalue())
            self.assertNotIn("CHURNxVALUE", stdout.getvalue())
            self.assertEqual(stderr.getvalue(), f"worklist: {error}\n")


class WorklistRunLimitTests(FixtureCase):
    def test_a_stopped_selected_check_reports_the_run_limit(self) -> None:
        self.write_config(slow_config())
        descriptor = dataclasses.replace(SLEEP_STUB, layer=policy.DETAIL_LAYER)
        with mock.patch.dict(adapters.ADAPTERS, {descriptor.name: descriptor}), \
                mock.patch.object(checks, "RUN_ALLOWANCE_SECONDS", 0):
            result, root = run_worklist_with_tmpdir(self, "--json", "slow")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("the run exceeded its 1 s limit", result.stderr)
        self.assertEqual(_run_directories(root), [])
