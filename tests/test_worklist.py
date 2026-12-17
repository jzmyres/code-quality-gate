"""End-to-end tests for the churn x current-value worklist."""
from __future__ import annotations

import contextlib
import dataclasses
import io
import json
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
    report_array,
    report_object,
    report_rows,
)
from support_adapters import SLEEP_STUB, STUB_PROFILE_RULE
from support_crap import crap_config
from support_verification import (
    verification_config,
)

from quality_gate import adapters, checks, files, gate_result, policy, worklist
from quality_gate.adapter_core import AdapterContext
from quality_gate.adapters import load_config
from quality_gate.gate_result import (
    CheckResult, check_result,
)
from quality_gate.ratchet import Finding, Location, RatchetCriteria, evaluate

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






def write_churn_fixture(case: FixtureCase) -> None:
    (case.repo / "a.py").unlink()
    case.write_config(crap_config())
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
class _CeilingSpec:
    subjects: tuple[str, ...]


def _parse_ceiling(
    raw: dict[str, object], root: Path, path: Path, full_key: str,
) -> policy.ParsedSpec:
    subjects = policy.string(raw, "subjects", path, f"{full_key}.subjects")
    return policy.ParsedSpec(_CeilingSpec(tuple(subjects.split())), "ceiling/1", ("static",), threshold=2)


def _run_ceiling(context: AdapterContext) -> CheckResult:
    """Measure identical subjects, of which only the accepted one has its own ceiling."""
    spec = context.check.spec
    assert isinstance(spec, _CeilingSpec)
    findings = [
        Finding(f"pkg/beta.py:{name}", 5, "pkg/beta.py:1",
                locations=(Location("pkg/beta.py", 1, 1),), threshold=10 if name == "accepted" else None)
        for name in spec.subjects
    ]
    return gate_result.finish_ratchet(
        context.check, context.prefix, time.monotonic(), "ceiling fixture measured",
        record=gate_result.RatchetRecord(findings=findings),
    )


CEILING_ADAPTER = adapters.AdapterDescriptor(
    "ceiling-stub", ("subjects",), _parse_ceiling, _run_ceiling,
    runs_suite=False, judges_tests=True, judges_non_code=True, measures="tree",
    profile_rule=STUB_PROFILE_RULE, layer=policy.DETAIL_LAYER,
    rules=(adapters.CatalogRule("stub", ()),),
    guidance=adapters.ADAPTERS["command"].guidance,
)


def ceiling_config(subjects: str) -> str:
    return BASE_CONFIG.replace(
        '[checks.smoke]\nadapter = "command"\nclasses = ["python"]\n'
        'run = ["python3", "-c", "print(1)"]\ntests_pattern = \'(\\d+)\'',
        f'[checks.ceiling]\nadapter = "ceiling-stub"\nsubjects = "{subjects}"',
    )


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
        '[checks.smoke]\nadapter = "command"',
        '[checks.slow]\nadapter = "sleep-stub"',
    ).replace(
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
        write_churn_fixture(self)





    def test_a_worklist_run_leaves_no_run_directory(self) -> None:
        result, root = run_worklist_with_tmpdir(self, "--json", "crap")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertNotIn("ResourceWarning", result.stderr)
        self.assertNotIn("Implicitly cleaning up", result.stderr)
        self.assertEqual(_run_directories(root), [])






class DebtAgreementTests(FixtureCase):
    """The ledger, the worklist and the map agree on which findings are debt."""

    def setUp(self) -> None:
        super().setUp()
        write_churn_fixture(self)
        registered = mock.patch.dict(adapters.ADAPTERS, {CEILING_ADAPTER.name: CEILING_ADAPTER})
        registered.start()
        self.addCleanup(registered.stop)

    def reports(self, config: str) -> tuple[dict[str, object], list[dict[str, object]]]:
        """Return the worklist report, and the plans of the live and the saved-result map."""
        self.write_config(config)
        self.commit_all("debt policy")
        listed = run_worklist(self, "--json")
        self.assertEqual(listed.returncode, 0, output(listed))
        live = self.base / "live.json"
        checked = self.run_qg("check", "--json", "--map", str(live), env=self.default_tool_env())
        self.assertTrue(live.is_file(), output(checked))
        saved = gate_result.project_repository_map(
            checked.stdout, checks.DECISION_MESSAGES, adapters=adapters.ADAPTERS,
        )
        plans = [report_object(report_object(json.loads(live.read_text(encoding="utf-8"))), "plan"),
                 report_object(saved, "plan")]
        return self.parse_json(listed), plans

    def detail_layer(self, report: dict[str, object]) -> dict[str, object]:
        return next(row for row in report_rows(report, "layers") if row["name"] == "detail")

    def test_an_accepted_ceiling_is_recorded_and_creates_no_work(self) -> None:
        listed, plans = self.reports(ceiling_config("accepted"))
        ledger = self.detail_layer(listed)
        self.assertEqual((ledger.get("accepted"), ledger["debt"]), ({"ceiling": 1}, 0))
        self.assertEqual((listed["findings"], listed["active_layer"]), ([], None))
        for plan in plans:
            self.assertIsNone(plan["active_layer"])
            self.assertEqual([row["checks"] for row in report_rows(plan, "layers")], [[]] * 5)
            self.assertEqual(plan["unlayered_checks"], [])

    def test_only_the_ordinary_entry_beside_an_accepted_one_is_debt(self) -> None:
        listed, plans = self.reports(ceiling_config("accepted ordinary"))
        ledger = self.detail_layer(listed)
        self.assertEqual(
            (ledger.get("accepted"), ledger["findings"], ledger["debt"]),
            ({"ceiling": 1}, {"ceiling": 1}, 1),
        )
        ordinary = ["pkg/beta.py:ordinary"]
        self.assertEqual([row["subject"] for row in report_rows(listed, "findings")], ordinary)
        for plan in plans:
            layer = self.detail_layer(plan)
            check, = report_rows(layer, "checks")
            self.assertEqual(
                check["reasons"], [{"kind": "blocking", "count": 1, "reason": "blocking findings"}],
            )
            self.assertEqual([row["subject"] for row in report_rows(check, "top_items")], ordinary)
            self.assertEqual([row["subject"] for row in report_rows(layer, "worklist")], ordinary)

    def test_the_map_counts_an_opaque_failure_as_the_ledger_does(self) -> None:
        failing = BASE_CONFIG.replace("print(1)", "print(1); raise SystemExit(1)").replace(
            'adapter = "command"', 'adapter = "command"\nlayer = "detail"',
        )
        listed, plans = self.reports(failing)
        self.assertEqual(self.detail_layer(listed)["findings"], {"smoke": 1})
        self.assertEqual(len(report_array(listed, "findings")), 1)
        for plan in plans:
            check, = report_rows(self.detail_layer(plan), "checks")
            reason, = report_rows(check, "reasons")
            self.assertEqual((reason["kind"], reason["count"], check["count"]), ("check failure", 1, 1))
            self.assertNotEqual(reason["reason"], "blocking findings")

    def test_acceptance_starts_above_the_threshold_and_ends_at_the_ceiling(self) -> None:
        values = {"within threshold": 2, "above threshold": 3, "at ceiling": 10, "breached": 11}
        measured = evaluate(
            [Finding(name, value, "a.py:1", threshold=10) for name, value in values.items()],
            criteria=RatchetCriteria(
                threshold=2, prefix="check: ceiling", adapter="ceiling-stub", report=False,
            ),
        )
        rows = [finding.to_json() for finding in measured.findings]
        self.assertEqual(
            [(row["subject"], row.get("accepted", False), row["blocking"]) for row in rows],
            [("within threshold", False, False), ("above threshold", True, False),
             ("at ceiling", True, False), ("breached", False, True)],
        )

    def test_a_raw_finding_that_does_not_block_is_no_debt(self) -> None:
        self.write_config(ceiling_config("accepted"))
        rows: list[dict[str, object]] = [
            {"subject": "reported", "blocking": False}, {"subject": "blocking", "blocking": True},
        ]
        config = load_config(self.repo)
        result = check_result(config.checks["ceiling"], None, "fail", findings=rows)
        self.assertEqual(gate_result.remaining_findings(result), rows[1:])
        detail = next(row for row in gate_result.layer_ledger(config, [result]) if row.name == "detail")
        self.assertEqual(detail.debt, 1)


class WorklistUnreliableTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        (self.repo / "a.py").unlink()
        self.write_config(crap_config())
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
            gate_result.worklist_file_churn(self.repo, path)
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
        self.assertEqual(gate_result.worklist_file_churn(self.repo, "pkg/a[1].py"), 1)
        self.assertEqual(gate_result.worklist_file_churn(self.repo, "pkg/a1.py"), 4)

    def test_history_is_counted_completely_or_reported_as_truncated(self) -> None:
        history = mock.Mock(output_truncated=False, stdout_text=("a" * 40 + "\n") * 26_002)
        with mock.patch.object(files, "run_git", return_value=history) as git:
            self.assertEqual(gate_result.worklist_file_churn(self.repo, "pkg/alpha.py"), 26_002)
            self.assertIsNone(git.call_args.kwargs["execution"].limits.capture_limit)
            history.output_truncated = True
            with self.assertRaisesRegex(policy.GateError, "truncat"):
                gate_result.worklist_file_churn(self.repo, "pkg/alpha.py")

    def test_churn_failure_names_the_git_log_command(self) -> None:
        for failure, wording in (("exit 128", "got 128"), ('kill -TERM "$$"', "git signal")):
            with self.subTest(failure=failure):
                env = fake_git_failing(self, failure)
                with mock.patch.dict(os.environ, {"PATH": env["PATH"]}):
                    with self.assertRaises(policy.GateError) as raised:
                        gate_result.worklist_file_churn(self.repo, "pkg/alpha.py")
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
    def test_worklist_runs_transitive_producers_first(self) -> None:
        bridge = adapters.AdapterDescriptor(
            "bridge", ("requires",), _bridge_parse, _bridge_run,
            runs_suite=False, judges_tests=True, judges_non_code=True, measures="tree",
            requires_adapter="tests", profile_rule=STUB_PROFILE_RULE,
            rules=(adapters.CatalogRule("stub", ()),),
    guidance=adapters.ADAPTERS["command"].guidance,
        )
        config = verification_config(requires="bridge").replace(
            '[checks.verification]\nadapter = "verification"',
            '[checks.bridge]\nadapter = "bridge"\nrequires = "tests"\n\n'
            '[checks.verification]\nadapter = "verification"',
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
        findings = report_rows(self.parse_json(completed), "findings")
        self.assertEqual(
            [(row["subject"], row["value"]) for row in findings], [("exclusions:pkg/alpha.py:noqa", 1)],
        )

    def test_verification_uses_all_earlier_producers_or_its_named_one(self) -> None:
        producer = (
            '[checks.other]\nadapter = "tests"\n'
            '[checks.other.python]\nrun = ["{python}", "-m", "unittest", "discover", "-s", "tests"]\n'
            'tests_pattern = "Ran ([0-9]+) test"\n\n'
        )
        (self.repo / "a.py").unlink()
        self.add_file("tests/test_sample.py", ALPHA_TEST)
        self.add_file("pkg/alpha.py", ALPHA + "\nVALUE = 1  # noqa: E501\n")
        for required in (None, "tests"):
            with self.subTest(required=required):
                config = verification_config(requires=required).replace(
                    '[checks.verification]\nadapter = "verification"',
                    producer + '[checks.verification]\nadapter = "verification"',
                )
                self.write_config(config)
                completed = run_worklist(self, "--json", "verification")
                self.assertEqual(completed.returncode, 0, output(completed))
                self.assertIn("check: tests (tests)", completed.stderr)
                self.assertEqual("check: other (tests)" in completed.stderr, required is None)
                report = self.parse_json(completed)
                self.assertEqual(
                    [(row["subject"], row["value"]) for row in report_rows(report, "findings")],
                    [("exclusions:pkg/alpha.py:noqa", 1)],
                )









class WorklistInPlaceTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        write_churn_fixture(self)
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
        write_churn_fixture(self)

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
