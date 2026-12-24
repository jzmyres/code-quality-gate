"""End-to-end tests for the churn x current-value worklist."""
from __future__ import annotations

import dataclasses
import json
import shutil
from dataclasses import dataclass
from pathlib import Path
from unittest import mock

from support import (
    BASE_CONFIG,
    PYTHON_TEST_HEADER,
    FixtureCase,
    caller_environment,
    output,
    report_array,
    report_object,
    report_rows,
    search_path,
)
from support_adapters import STUB_ADAPTER
from support_crap import crap_config

from quality_gate import adapters, checks, files, gate_result, policy
from quality_gate.adapter_core import AdapterContext
from quality_gate.adapters import load_config
from quality_gate.gate_result import CheckResult, CheckRun, LayerLedger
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
    raw: policy.RawTable, root: Path, path: Path, full_key: str,
) -> policy.ParsedSpec:
    subjects = policy.PolicyTable(raw, path, full_key).string("subjects")
    return policy.ParsedSpec(_CeilingSpec(tuple(subjects.split())), "ceiling/1", ("static",), threshold=2)


def _run_ceiling(context: AdapterContext) -> CheckResult:
    """Measure identical subjects, of which only the accepted one has its own ceiling."""
    spec = context.check.spec
    assert isinstance(spec, _CeilingSpec)
    run = CheckRun(context.check, context.prefix)
    if spec.subjects == ("opaque",):
        return run.result("fail")
    findings = [
        Finding(f"pkg/beta.py:{name}", 5, "pkg/beta.py:1",
                locations=(Location("pkg/beta.py", 1, 1),), threshold=10 if name == "accepted" else None,
                rule="ceiling-stub/character")
        for name in spec.subjects
    ]
    return run.judge(findings, "ceiling fixture measured")


CEILING_ADAPTER = dataclasses.replace(
    STUB_ADAPTER, name="ceiling-stub", keys=("subjects",), parse=_parse_ceiling, run=_run_ceiling,
    layer=policy.Layer.DETAIL,
)


def ceiling_config(subjects: str) -> str:
    return BASE_CONFIG.replace(
        '[checks.smoke]\nadapter = "source_chars"\nclasses = ["python"]\n',
        f'[checks.ceiling]\nadapter = "ceiling-stub"\nsubjects = "{subjects}"',
    )


def snapshot_tree(repo: Path) -> dict[str, bytes]:
    snapshot: dict[str, bytes] = {}
    for path in sorted(repo.rglob("*")):
        relative = path.relative_to(repo)
        if not path.is_file():
            continue
        snapshot[str(relative)] = path.read_bytes()
    return snapshot


class DebtAgreementTests(FixtureCase):
    """The ledger, the worklist and the map agree on which findings are debt."""

    def setUp(self) -> None:
        super().setUp()
        write_churn_fixture(self)
        registered = mock.patch.dict(adapters.ADAPTERS, {CEILING_ADAPTER.name: CEILING_ADAPTER})
        registered.start()
        self.addCleanup(registered.stop)

    def reports(self, config: str) -> tuple[dict[str, object], list[dict[str, object]]]:
        """Return the check ledger, and the plans of the live and the saved-result map."""
        self.write_config(config)
        self.commit_all("debt policy")
        live = self.base / "live.json"
        checked = self.run_qg("check", "--json", "--map", str(live), env=self.default_tool_env())
        self.assertIn(checked.returncode, (0, 1), output(checked))
        document = self.parse_json(checked)
        self.assertTrue(live.is_file(), output(checked))
        findings: list[dict[str, object]] = []
        for check in report_rows(document, "checks"):
            rows = report_rows(check, "findings")
            if not rows and (check["execution"], check["outcome"]) == ("completed", "fail"):
                rows = [{"subject": "check", "message": check["reason"]}]
            findings.extend(
                {"check": check["id"], **finding}
                for finding in rows
                if finding.get("blocking", check["outcome"] == "fail")
            )
        listed = {
            "layers": document["layers"],
            "active_layer": document["active_layer"],
            "findings": findings,
        }
        saved = gate_result.project_repository_map(
            checked.stdout, checks.DECISION_MESSAGES, adapters=adapters.ADAPTERS,
        )
        plans = [report_object(report_object(json.loads(live.read_text(encoding="utf-8"))), "plan"),
                 report_object(saved, "plan")]
        return listed, plans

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
        listed, plans = self.reports(ceiling_config("opaque").replace("checks.ceiling", "checks.smoke"))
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
            [Finding(name, value, "a.py:1", threshold=10, rule="crap/score")
             for name, value in values.items()],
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
        rows: list[gate_result.FindingDocument] = [
            {"subject": "reported", "blocking": False}, {"subject": "blocking", "blocking": True},
        ]
        config = load_config(self.repo)
        result = CheckRun(config.checks["ceiling"], "check: ceiling").result("fail", findings=rows)
        self.assertEqual(result.remaining_findings(), rows[1:])
        detail = next(row for row in LayerLedger.measure(config, [result]).rows if row.name == "detail")
        self.assertEqual(detail.debt, 1)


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
    env["PATH"] = search_path(bin_dir)
    return env






class WorklistFileChurnTests(FixtureCase):
    def churn(self, path: str) -> gate_result._WorklistChurn:
        """Measure the churn of one file that a check reports."""
        check = policy.CheckDef("detail", "crap", "fixture/1", (), None, 2)
        result = CheckRun(check, "check: fixture").result("fail", findings=[
            {"subject": "risky", "value": 4, "blocking": True, "location": f"{path}:1"},
        ])
        return gate_result.measure_worklist_churn(self.repo, None, [result])

    def test_unborn_git_history_reports_its_path_and_preserves_the_tree(self) -> None:
        path = "pkg/alpha.py"
        self.add_file(path, ALPHA)
        before = snapshot_tree(self.repo)
        message = self.churn(path)["errors"][path]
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
        for path, count in (("pkg/a[1].py", 1), ("pkg/a1.py", 4)):
            with self.subTest(path=path):
                self.assertEqual(self.churn(path), {"files": {path: count}, "errors": {}})
                self.assertEqual(gate_result._file_churn(files.Repository(self.repo), path, "HEAD"), count)

    def test_history_is_counted_completely_or_reported_as_truncated(self) -> None:
        history = mock.Mock(output_truncated=False, stdout_text=("a" * 40 + "\n") * 26_002)
        path = "pkg/alpha.py"
        with mock.patch.object(files.Repository, "run", autospec=True, return_value=history) as git:
            self.assertEqual(self.churn(path), {"files": {path: 26_002}, "errors": {}})
            self.assertIsNone(git.call_args.args[0].limits.capture_limit)
            history.output_truncated = True
            self.assertIn("truncat", self.churn(path)["errors"][path])

    def test_churn_failure_names_the_git_log_command(self) -> None:
        for failure, wording in (("exit 128", "got 128"), ('kill -TERM "$$"', "git signal")):
            with self.subTest(failure=failure):
                env = fake_git_failing(self, failure)
                with caller_environment(env):
                    message = self.churn("pkg/alpha.py")["errors"]["pkg/alpha.py"]
                self.assertIn("log --follow --format=%H --", message)
                self.assertIn(wording, message)
                self.assertIn("fatal: simulated Git failure", message)






