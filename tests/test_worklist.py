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
import unittest
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Never
from unittest import mock

from support import (
    BASE_CONFIG,
    GATE,
    PYTHON_TEST_HEADER,
    FixtureCase,
    baseline_text,
    output,
    report_array,
    report_field,
    report_rows,
    report_text,
    report_value,
    with_clones,
)
from support_adapters import FLOOR_STUB, SLEEP_STUB, STUB_PROFILE_RULE, StubSpec
from support_crap import crap_config
from support_verification import (
    BASELINE,
    exclusion_entry,
    verification_baseline,
    verification_config,
)

from quality_gate import adapters, checks, crap, gate_result, policy, worklist
from quality_gate.adapter_core import AdapterContext, Measurement
from quality_gate.adapters import load_config
from quality_gate.gate_result import (
    CheckResult, RatchetRecord, check_result, finish_ratchet, load_check_baseline,
)
from quality_gate.ratchet import Domain, Finding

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

SIMPLE = """def simple():
    return 0
"""

GHOST = """def ghost(value):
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

SIMPLE_TEST = (
    PYTHON_TEST_HEADER
    + "\nfrom pkg.alpha import simple\n"
    "\nclass Sample(unittest.TestCase):\n"
    "    def test_ok(self):\n"
    "        self.assertEqual(simple(), 0)\n"
)

SIMPLE_GHOST_TEST = (
    PYTHON_TEST_HEADER
    + "\nfrom pkg.alpha import simple\n"
    "from pkg.ghost import ghost\n"
    "\nclass Sample(unittest.TestCase):\n"
    "    def test_ok(self):\n"
    "        self.assertEqual(simple(), 0)\n"
    "        self.assertEqual(ghost(0), 0)\n"
    "        self.assertEqual(ghost(1), 0)\n"
    "        self.assertEqual(ghost(2), 2)\n"
)

SCHEMA_TEST = (
    PYTHON_TEST_HEADER
    + "\nfrom pkg.alpha import alpha, simple\n"
    "from pkg.ghost import ghost\n"
    "\nclass Sample(unittest.TestCase):\n"
    "    def test_ok(self):\n"
    "        self.assertEqual(alpha(0), 0)\n"
    "        self.assertEqual(alpha(1), 0)\n"
    "        self.assertEqual(alpha(2), 0)\n"
    "        self.assertEqual(alpha(3), 3)\n"
    "        self.assertEqual(simple(), 0)\n"
    "        self.assertEqual(ghost(0), 0)\n"
    "        self.assertEqual(ghost(1), 0)\n"
    "        self.assertEqual(ghost(2), 2)\n"
)

ELISP_MODULE = """;;; core.el --- fixture -*- lexical-binding: t -*-
(defun alpha-elisp (x)
  (when x
    (when (> x 1)
      2)))
(provide 'core)
"""

ELISP_SUITE = """(require 'ert)
(ert-deftest fixture ()
  (should (null (alpha-elisp nil)))
  (should (null (alpha-elisp 1)))
  (should (= (alpha-elisp 2) 2)))
(ert-run-tests-batch-and-exit t)
"""


def python_baseline(entries: list[dict[str, object]]) -> str:
    return baseline_text(
        entries, check="crap", metric_version="python-lines/1"
    )


def elisp_baseline(entries: list[dict[str, object]]) -> str:
    return baseline_text(
        entries, check="elisp-crap", metric_version="elisp-edebug/1"
    )


def advisory_crap_config() -> str:
    return crap_config().replace(
        '[checks.crap]\nadapter = "crap"\nenforcement = "enforced"',
        '[checks.crap]\nadapter = "crap"\nenforcement = "advisory"',
    )


DEBT_ENTRIES: list[dict[str, object]] = [
    {"subject": "pkg/alpha.py:alpha", "bound": 25, "reason": "alpha debt"},
    {"subject": "pkg/beta.py:beta", "bound": 15, "reason": "beta debt"},
]


def write_debt_fixture(case: FixtureCase, *, baseline: bool = True) -> None:
    (case.repo / "a.py").unlink()
    config = crap_config(baseline="quality-gate-crap.toml") if baseline else advisory_crap_config()
    case.write_config(config)
    case.add_file("pkg/alpha.py", ALPHA)
    case.add_file("pkg/beta.py", BETA)
    case.add_file("tests/test_sample.py", DEBT_TEST)
    if baseline:
        case.add_file("quality-gate-crap.toml", python_baseline(DEBT_ENTRIES))
    case.commit_all("initial")
    case.add_file("pkg/alpha.py", ALPHA + "# alpha churn\n")
    case.commit_all("alpha change")
    case.add_file("pkg/beta.py", BETA + "# beta churn\n")
    case.commit_all("beta change one")
    case.add_file("pkg/beta.py", BETA + "# beta churn\n# beta churn again\n")
    case.commit_all("beta change two")


def write_crap_fixture(
    case: FixtureCase,
    entries: list[dict[str, object]],
    *,
    threshold: int | None = None,
    message: str = "fixture",
) -> None:
    (case.repo / "a.py").unlink()
    case.write_config(crap_config(threshold=threshold, baseline="quality-gate-crap.toml"))
    case.add_file("pkg/alpha.py", SIMPLE)
    case.add_file("tests/test_sample.py", SIMPLE_TEST)
    case.add_file("quality-gate-crap.toml", python_baseline(entries))
    case.commit_all(message)


def combined_config() -> str:
    text = crap_config(baseline="quality-gate-crap.toml").replace(
        'patterns = ["*.py"]', 'patterns = ["*.py", "*.el"]',
    )
    extra = '''\
[classes.elisp]
code = true
description = "Emacs Lisp source"
checks = ["legacy-tests", "elisp-crap"]

[classes.elisp-suite]
code = true
description = "Emacs Lisp suite"
checks = ["smoke"]

[checks.legacy-tests]
adapter = "tests"
enforcement = "enforced"
[checks.legacy-tests.lisp]
suite = "tests/suite.el"
load_path = ["src"]

[checks.smoke]
adapter = "command"
enforcement = "enforced"
run = ["python3", "-c", "print(1)"]
tests_pattern = '(\\d+)'

[checks.elisp-crap]
adapter = "crap"
lisp = {}
enforcement = "enforced"
requires = "legacy-tests"
threshold = 6
reasons.threshold = "exercise CRAP at the standard threshold"
baseline = "quality-gate-elisp-crap.toml"

[[rule]]
pattern = "src/*.el"
class = "elisp"
reason = "Emacs Lisp source"

[[rule]]
pattern = "tests/*.el"
class = "elisp-suite"
reason = "Emacs Lisp suite"
'''
    return text + "\n" + extra


def write_mixed_language_fixture(
    case: FixtureCase, *, reason: str, message: str = "fixture"
) -> None:
    (case.repo / "a.py").unlink()
    case.write_config(combined_config())
    case.add_file("pkg/alpha.py", SIMPLE)
    case.add_file("tests/test_sample.py", SIMPLE_TEST)
    case.add_file("quality-gate-crap.toml", python_baseline([]))
    case.add_file("src/core.el", ELISP_MODULE)
    case.add_file("tests/suite.el", ELISP_SUITE)
    case.add_file(
        "quality-gate-elisp-crap.toml",
        elisp_baseline([
            {"subject": "src/core.el:alpha-elisp", "bound": 15, "reason": reason},
        ]),
    )
    case.commit_all(message)


def commit_revision(case: FixtureCase, message: str) -> str:
    case.commit_all(message)
    return case.git("rev-parse", "HEAD").stdout.strip()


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


def _run_floor_metric(context: AdapterContext) -> CheckResult:
    spec = context.check.spec
    assert isinstance(spec, StubSpec)
    return finish_ratchet(
        context.check, context.prefix, time.monotonic(), "floor fixture measured",
        record=RatchetRecord(
            findings=[Finding("floor-subject", spec.count, "floor fixture")],
            entries=load_check_baseline(context.check),
            domain=Domain.of_subjects(["floor-subject"]),
        ),
    )


FLOOR_METRIC = dataclasses.replace(
    FLOOR_STUB, name="floor-metric", run=_run_floor_metric, layer=policy.DETAIL_LAYER,
    entry_direction=lambda subject, configured: "min" if subject.startswith("floor-") else configured,
)


FLOOR_CHECK = (
    '\n[checks.floor]\nadapter = "floor-metric"\nenforcement = "enforced"\ncount = 3\n'
    'reasons.count = "measure three from the floor fixture"\nbaseline = "floor.toml"\n'
)


def floor_baseline(*subjects: tuple[str, int]) -> str:
    return baseline_text(
        [{"subject": subject, "bound": bound, "reason": "floor fixture"} for subject, bound in subjects],
        check="floor", metric_version="stub/1",
    )


def use_floor_metric(case: FixtureCase, *subjects: tuple[str, int]) -> None:
    case.enterContext(mock.patch.dict(adapters.ADAPTERS, {FLOOR_METRIC.name: FLOOR_METRIC}))
    case.add_file("floor.toml", floor_baseline(*subjects))


def _no_threshold_parse(raw: dict[str, object], root: Path, path: Path, full_key: str) -> policy.ParsedSpec:
    baseline = Path(policy.string(raw, "baseline", path, f"{full_key}.baseline"))
    if not baseline.is_absolute():
        baseline = root / baseline
    return adapters.ParsedSpec(
        None, "python-lines/1", ("crap",), baseline=baseline
    )


def _no_threshold_run(_context: AdapterContext) -> Never:
    raise AssertionError("debt started a check")


NO_THRESHOLD = adapters.AdapterDescriptor(
    "no-threshold", ("baseline",), _no_threshold_parse, _no_threshold_run,
    runs_suite=False, judges_tests=True, judges_non_code=True, measures="tree", layer="detail",
    profile_rule=STUB_PROFILE_RULE,
)


def run_worklist(
    case: FixtureCase, *args: str, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    return case.run_qg(
        "worklist", *args, env=env or case.default_tool_env()
    )


def run_debt(
    case: FixtureCase, *args: str, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    return case.run_qg("debt", *args, env=env or case.default_tool_env())


def documented_json(
    case: FixtureCase, command: Callable[[FixtureCase, str], subprocess.CompletedProcess[str]], section: str,
) -> tuple[dict[str, object], dict[str, object]]:
    schema = (GATE / "docs/SCHEMA.md").read_text(encoding="utf-8")
    decoded: object = json.loads(
        schema.split(f"## Result: `{section} --json`", 1)[1]
        .split("```json\n", 1)[1].split("```", 1)[0]
    )
    assert isinstance(decoded, dict)
    example: dict[str, object] = decoded
    result = command(case, "--json")
    case.assertEqual(result.returncode, 0, output(result))
    document = case.parse_json(result)
    case.assertEqual(set(document), set(example))
    case.assertEqual(document["schema"], example["schema"])
    return document, example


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
        write_debt_fixture(self, baseline=False)

    def store_debt_baseline(self) -> None:
        self.write_config(crap_config(baseline="quality-gate-crap.toml"))
        self.add_file("quality-gate-crap.toml", python_baseline(DEBT_ENTRIES))
        self.commit_all("store the debt baseline")

    def test_accepted_entry_is_counted_but_stays_out_of_debt_and_worklist(self) -> None:
        self.store_debt_baseline()
        path = "quality-gate-crap.toml"
        self.add_file(path, self.read_file(path) + "expires = 2999-01-01\naccepted = true\n")
        debt = run_debt(self, "--json")
        self.assertEqual(debt.returncode, 0, output(debt))
        document = self.parse_json(debt)
        check, = report_rows(document, "checks")
        layer = report_rows(document, "layers")[-1]
        self.assertEqual((layer["debt"], layer["accepted"]), (1, {"crap": 1}))
        self.assertEqual((check["entries"], check["debt"], check["accepted"]), (2, 1, 1))
        self.assertEqual([row["subject"] for row in report_rows(check, "rows")], ["pkg/alpha.py:alpha"])

        worklist = run_worklist(self, "--json", "crap")
        self.assertEqual(worklist.returncode, 0, output(worklist))
        ranked = self.parse_json(worklist)
        self.assertEqual(ranked["accepted"], {"crap": 1})
        self.assertEqual([row["subject"] for row in report_rows(ranked, "rows")], ["pkg/alpha.py:alpha"])

    def test_rows_ranked_by_unrounded_product(self) -> None:
        self.store_debt_baseline()
        result = run_worklist(self, "--json", "crap")
        self.assertEqual(result.returncode, 0, output(result))
        document = self.parse_json(result)
        self.assertEqual(document["schema"], 1)
        self.assertEqual(document["notes"], [])
        rows = report_rows(document, "rows")
        self.assertEqual(
            [row["subject"] for row in rows],
            ["pkg/beta.py:beta", "pkg/alpha.py:alpha"],
        )
        self.assertEqual(report_value(rows[0], "check"), "crap")
        self.assertEqual(report_value(rows[0], "churn"), 3)
        self.assertEqual(report_value(rows[0], "bound"), 15)
        self.assertEqual(report_value(rows[0], "value"), 3.0)
        self.assertEqual(report_value(rows[0], "churn_x_value"), 9.0)
        self.assertTrue(report_text(rows[0], "location").startswith("pkg/beta.py:"))
        self.assertEqual(report_value(rows[1], "check"), "crap")
        self.assertEqual(report_value(rows[1], "churn"), 2)
        self.assertEqual(report_value(rows[1], "bound"), 25)
        self.assertEqual(report_value(rows[1], "value"), 4.0)
        self.assertEqual(report_value(rows[1], "churn_x_value"), 8.0)
        self.assertTrue(report_text(rows[1], "location").startswith("pkg/alpha.py:"))

    def test_equal_displayed_products_are_sorted_by_their_actual_values(self) -> None:
        self.store_debt_baseline()
        (self.repo / "pkg/alpha.py").unlink()
        (self.repo / "pkg/beta.py").unlink()
        assignments = "".join(f"    value += {number}\n" for number in range(10))
        source = (
            "def smaller(flag):\n    value = 0\n" + assignments
            + "    if flag:\n        value += 1\n    return value\n\n"
            + "def bigger(flag):\n    value = 0\n" + assignments
            + "    if flag:\n        value += 1\n        value += 2\n    return value\n"
        )
        self.add_file("pkg/fractions.py", source)
        self.add_file("tests/test_sample.py", PYTHON_TEST_HEADER
                      + "\nfrom pkg.fractions import smaller, bigger\n"
                      + "\nclass Sample(unittest.TestCase):\n"
                      + "    def test_both(self):\n"
                      + "        self.assertEqual(smaller(False), 45)\n"
                      + "        self.assertEqual(smaller(True), 46)\n"
                      + "        self.assertEqual(bigger(False), 45)\n"
                      + "        self.assertEqual(bigger(True), 48)\n")
        self.add_file("quality-gate-crap.toml", python_baseline([
            {"subject": "pkg/fractions.py:smaller", "bound": 7, "reason": "smaller"},
            {"subject": "pkg/fractions.py:bigger", "bound": 7, "reason": "bigger"},
        ]))
        self.commit_all("fractional scores")
        real_score = crap.score
        fractional = {"pkg/fractions.py:smaller": 2.01, "pkg/fractions.py:bigger": 2.02}

        def score_for_ranking(records: list[Measurement]) -> crap.Scores:
            scores = real_score(records)
            self.assertEqual(
                {finding.subject: finding.value for finding in scores.findings
                 if finding.subject in fractional},
                dict.fromkeys(fractional, 2.0),
            )
            scores.findings = [
                dataclasses.replace(finding, value=fractional.get(finding.subject, finding.value))
                for finding in scores.findings
            ]
            return scores

        with mock.patch.object(crap, "score", side_effect=score_for_ranking):
            result = run_worklist(self, "--json", "crap")
        self.assertEqual(result.returncode, 0, output(result))
        rows = report_rows(self.parse_json(result), "rows")
        self.assertEqual([row["subject"] for row in rows], [
            "pkg/fractions.py:bigger", "pkg/fractions.py:smaller",
        ])
        self.assertGreater(
            report_field(rows[0], float, "churn_x_value"), report_field(rows[1], float, "churn_x_value")
        )
        self.assertEqual(f"{report_value(rows[0], "churn_x_value"):.1f}", f"{rows[1]['churn_x_value']:.1f}")

    def test_a_worklist_run_leaves_no_run_directory(self) -> None:
        result, root = run_worklist_with_tmpdir(self, "--json", "crap")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertNotIn("ResourceWarning", result.stderr)
        self.assertNotIn("Implicitly cleaning up", result.stderr)
        self.assertEqual(_run_directories(root), [])


class WorklistElispTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        write_mixed_language_fixture(self, reason="elisp debt")

    def test_elisp_debt_appears_in_the_same_report(self) -> None:
        result = run_worklist(self, "--json")
        self.assertEqual(result.returncode, 0, output(result))
        document = self.parse_json(result)
        rows = report_rows(document, "rows")
        self.assertEqual(len(rows), 1)
        self.assertEqual(report_value(rows[0], "check"), "elisp-crap")
        self.assertEqual(report_value(rows[0], "subject"), "src/core.el:alpha-elisp")
        self.assertEqual(report_value(rows[0], "churn"), 1)
        self.assertEqual(report_value(rows[0], "bound"), 15)
        self.assertEqual(report_value(rows[0], "value"), 3.0)
        self.assertEqual(report_value(rows[0], "churn_x_value"), 3.0)


class WorklistNestedElispTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        (self.repo / "a.py").unlink()
        self.write_config(combined_config())
        self.add_file("pkg/alpha.py", SIMPLE)
        self.add_file("tests/test_sample.py", SIMPLE_TEST)
        self.add_file("quality-gate-crap.toml", python_baseline([]))
        self.add_file(
            "src/core.el",
            "(defun outer (flag)\n"
            "  (if flag\n"
            "      (cl-labels ((inner () 1)) #'inner)\n"
            "    (cl-labels ((inner () 2)) #'inner)))\n",
        )
        self.add_file(
            "tests/suite.el",
            "(require 'ert)\n"
            "(ert-deftest fixture ()\n"
            "  (should (= (funcall (outer t)) 1))\n"
            "  (should (= (funcall (outer nil)) 2)))\n"
            "(ert-run-tests-batch-and-exit t)\n",
        )
        self.add_file(
            "quality-gate-elisp-crap.toml",
            elisp_baseline([
                {
                    "subject": 'src/core.el:["outer",["inner",2]]',
                    "bound": 15,
                    "reason": "nested local debt",
                },
            ]),
        )
        self.commit_all("nested local fixture")

    def test_only_the_second_nested_function_is_ranked(self) -> None:
        result = run_worklist(self, "--json")
        self.assertEqual(result.returncode, 0, output(result))
        rows = report_rows(self.parse_json(result), "rows")
        self.assertEqual(len(rows), 1)
        self.assertEqual(
            report_value(rows[0], "subject"),
            'src/core.el:["outer",["inner",2]]',
        )
        self.assertEqual(report_value(rows[0], "check"), "elisp-crap")
        self.assertEqual(report_value(rows[0], "value"), 1.0)


class WorklistNoteTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        write_crap_fixture(
            self,
            [
                {
                    "subject": "pkg/alpha.py:removed",
                    "bound": 25,
                    "reason": "removed debt",
                },
                {
                    "subject": "pkg/ghost.py:ghost",
                    "bound": 15,
                    "reason": "untracked debt",
                },
            ],
        )
        self.add_file("pkg/ghost.py", GHOST)
        self.add_file("tests/test_sample.py", SIMPLE_GHOST_TEST)

    def test_removed_subject_and_untracked_file_are_notes(self) -> None:
        result = run_worklist(self, "--json", "crap")
        self.assertEqual(result.returncode, 0, output(result))
        document = self.parse_json(result)
        self.assertEqual(document["rows"], [])
        notes = {
            (note["subject"], note["reason"]): note
            for note in report_rows(document, "notes")
        }
        self.assertIn(
            ("pkg/alpha.py:removed", "no longer exists"), notes
        )
        self.assertIn(
            ("pkg/ghost.py:ghost", "churn not measured"), notes
        )
        self.assertEqual(notes[("pkg/ghost.py:ghost", "churn not measured")]["file"],
                         "pkg/ghost.py")

    def test_outside_selected_files_is_unmeasured_and_deleted_subject_is_absent(self) -> None:
        config = crap_config(baseline="quality-gate-crap.toml").replace(
            'checks = ["tests"]\n\n[classes.config]',
            'checks = ["tests"]\n\n[classes.other]\ncode = true\n'
            'description = "Other Python"\nchecks = ["tests"]\n\n[classes.config]',
        )
        config += ('\n[[rule]]\npattern = "other/*.py"\nclass = "other"\n'
                   'reason = "outside the crap selection"\n')
        self.write_config(config)
        (self.repo / "pkg/ghost.py").unlink()
        self.add_file("other/existing.py", GHOST)
        self.add_file("tests/test_sample.py", SIMPLE_TEST)
        self.add_file("quality-gate-crap.toml", python_baseline([
            {"subject": "other/existing.py:ghost", "bound": 15, "reason": "outside scope"},
            {"subject": "pkg/alpha.py:removed", "bound": 25, "reason": "removed"},
        ]))
        self.commit_all("Store the scoped baseline entries")
        check, document = self.run_json(env=self.default_tool_env())
        self.assertEqual(check.returncode, 0, output(check))
        crap = self.check_by_id(document, "crap")
        self.assertIn("other/existing.py:ghost", report_array(crap, "unmeasured_baseline_entries"))
        self.assertIn("pkg/alpha.py:removed", report_array(crap, "resolved_baseline_entries"))
        result = run_worklist(self, "--json", "crap")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(self.parse_json(result)["notes"], [
            {"check": "crap", "subject": "other/existing.py:ghost", "reason": "unmeasured"},
            {"check": "crap", "subject": "pkg/alpha.py:removed", "reason": "no longer exists"},
        ])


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


class WorklistGitFailureTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        write_debt_fixture(self)

    def fake_git_failing(self, failure: str = "exit 128") -> dict[str, str]:
        return fake_git_failing(self, failure)

    def test_failed_git_invocation_exits_one_and_names_command(self) -> None:
        result = run_worklist(
            self, "--json", "crap", env=self.fake_git_failing()
        )
        self.assertEqual(result.returncode, 1, output(result))
        self.assertIn("log --follow --format=%H --", result.stderr)
        self.assertIn("expected exit status 0", result.stderr)
        self.assertIn("128", result.stderr)
        self.assertIn("fatal: simulated Git failure", result.stderr)
        self.assertNotIn("CHURN", result.stdout)

    def test_signalled_git_churn_preserves_stderr(self) -> None:
        env = self.fake_git_failing('kill -TERM "$$"')
        result = run_worklist(self, "--json", "crap", env=env)
        self.assertEqual(result.returncode, 1, output(result))
        self.assertIn("log --follow --format=%H --", result.stderr)
        self.assertIn("git signal", result.stderr)
        self.assertIn("fatal: simulated Git failure", result.stderr)
        self.assertNotIn("CHURN", result.stdout)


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
        with mock.patch.object(gate_result, "run_git", return_value=history) as git:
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


class WorklistChurnTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        (self.repo / "a.py").unlink()
        self.write_config(crap_config(baseline="quality-gate-crap.toml"))
        self.add_file("tests/test_sample.py", ALPHA_TEST)

    def test_metacharacters_in_paths_are_literal(self) -> None:
        self.add_file("pkg/a[1].py", ALPHA)
        self.add_file("pkg/a1.py", BETA)
        self.add_file("tests/test_sample.py", PYTHON_TEST_HEADER
                      + "\nimport importlib.util\n"
                      "from pkg.a1 import beta\n"
                      "\nclass Sample(unittest.TestCase):\n"
                      "    def test_ok(self):\n"
                      "        self.assertEqual(beta(0), 0)\n"
                      "        self.assertEqual(beta(1), 0)\n"
                      "        self.assertEqual(beta(2), 2)\n"
                      "        root = pathlib.Path(__file__).resolve().parent.parent\n"
                      "        spec = importlib.util.spec_from_file_location(\n"
                      "            'bracketed', root / 'pkg' / 'a[1].py')\n"
                      "        module = importlib.util.module_from_spec(spec)\n"
                      "        spec.loader.exec_module(module)\n"
                      "        self.assertEqual(module.alpha(0), 0)\n"
                      "        self.assertEqual(module.alpha(1), 0)\n"
                      "        self.assertEqual(module.alpha(2), 0)\n"
                      "        self.assertEqual(module.alpha(3), 3)\n")
        self.add_file("quality-gate-crap.toml", python_baseline([
            {"subject": "pkg/a[1].py:alpha", "bound": 25, "reason": "brackets"},
            {"subject": "pkg/a1.py:beta", "bound": 15, "reason": "plain"},
        ]))
        self.commit_all()
        for number in range(3):
            self.add_file("pkg/a1.py", BETA + f"# change {number}\n")
            self.commit_all(f"plain {number}")
        result = run_worklist(self, "--json", "crap")
        self.assertEqual(result.returncode, 0, output(result))
        rows = report_rows(self.parse_json(result), "rows")
        self.assertEqual(len(rows), 2)
        plain, bracketed = rows
        self.assertEqual((plain["subject"], plain["churn"], plain["value"],
                          plain["churn_x_value"]),
                         ("pkg/a1.py:beta", 4, 3.0, 12.0))
        self.assertEqual((bracketed["subject"], bracketed["churn"], bracketed["value"],
                          bracketed["churn_x_value"]),
                         ("pkg/a[1].py:alpha", 1, 4.0, 4.0))

    def test_history_over_capture_limit_is_complete_or_reports_truncation(self) -> None:
        self.add_file("pkg/alpha.py", ALPHA)
        self.add_file("quality-gate-crap.toml", python_baseline([
            {"subject": "pkg/alpha.py:alpha", "bound": 25, "reason": "debt"},
        ]))
        self.commit_all()
        touches = 26_002
        parent = self.git("rev-parse", "HEAD").stdout.strip()
        records = []
        for number in range(touches - 1):
            content = ALPHA + f"# change {number}\n"
            records.append(
                "commit refs/heads/main\n"
                "committer qg test <qg@example.invalid> 1700000000 +0000\n"
                "data 1\nx\n"
                + (f"from {parent}\n" if number == 0 else "")
                + f"M 100644 inline pkg/alpha.py\ndata {len(content.encode())}\n"
                f"{content}\n"
            )
        imported = subprocess.run(
            ["git", "fast-import", "--quiet"], cwd=self.repo, env=self.env(),
            input="".join(records), text=True, capture_output=True,
        )
        self.assertEqual(imported.returncode, 0, output(imported))
        result = run_worklist(self, "--json", "crap")
        if result.returncode == 1:
            self.assertIn("truncat", result.stderr.lower(), output(result))
            self.assertEqual(result.stdout, "")
        else:
            self.assertEqual(result.returncode, 0, output(result))
            self.assertEqual(report_value(report_array(self.parse_json(result), "rows")[0], "churn"), touches)


class WorklistEmptyHistoryTests(FixtureCase):
    def test_uncommitted_repository_reports_git_failure_without_changing_tree(self) -> None:
        (self.repo / "a.py").unlink()
        self.write_config(crap_config(baseline="quality-gate-crap.toml"))
        self.add_file("pkg/alpha.py", ALPHA)
        self.add_file("tests/test_sample.py", ALPHA_TEST)
        self.add_file("quality-gate-crap.toml", python_baseline([
            {"subject": "pkg/alpha.py:alpha", "bound": 25, "reason": "new debt"},
        ]))
        before = snapshot_tree(self.repo)
        result = run_worklist(self, "--json", "crap")
        self.assertEqual(result.returncode, 1, output(result))
        self.assertIn("expected exit status 0", result.stderr)
        self.assertIn("pkg/alpha.py", result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertEqual(snapshot_tree(self.repo), before)


class WorklistArgumentTests(FixtureCase):
    def test_unknown_check_id_exits_two(self) -> None:
        result = self.run_qg("worklist", "nope")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("unknown check 'nope'", result.stderr)

    def test_a_baseline_key_naming_a_missing_file_exits_two(self) -> None:
        (self.repo / "a.py").unlink()
        self.write_config(crap_config(baseline="quality-gate-crap.toml"))
        result = self.run_qg("worklist")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("checks.crap.baseline", result.stderr)
        self.assertIn("quality-gate-crap.toml", result.stderr)
        self.assertIn("does not exist", result.stderr)

    def test_check_without_baseline_exits_two(self) -> None:
        result = self.run_qg("worklist", "smoke")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("expected a baseline, got none", result.stderr)

    def test_no_eligible_checks_produces_an_empty_report(self) -> None:
        result = run_worklist(self, "--json")
        self.assertEqual(result.returncode, 0, output(result))
        report = self.parse_json(result)
        self.assertIsNone(report["active_layer"])
        self.assertEqual([row["debt"] for row in report_rows(report, "layers")], [0] * 5)
        for key in ("rows", "slack", "notes", "advisory_findings"):
            self.assertEqual(report[key], [])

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


class WorklistMinimumTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        (self.repo / "a.py").unlink()
        use_floor_metric(self, ("floor-subject", 1))
        self.write_config(verification_config(baseline=BASELINE, requires=None) + FLOOR_CHECK)
        self.add_file("pkg/mod.py", "VALUE = 1  # noqa: E501\n")
        self.add_file(
            "tests/test_sample.py",
            PYTHON_TEST_HEADER + "\nclass Sample(unittest.TestCase):\n"
            "    def test_one(self): self.assertTrue(True)\n"
            "    def test_two(self): self.assertTrue(True)\n"
            "    def test_three(self): self.assertTrue(True)\n",
        )
        self.add_file(
            "quality-gate-verification.toml",
            verification_baseline([exclusion_entry("pkg/mod.py", "noqa", 2)]),
        )
        self.commit_all()

    def test_implicit_verification_runs_every_earlier_producer(self) -> None:
        second = ('[checks.second-tests]\nadapter = "tests"\n'
                  'enforcement = "enforced"\n'
                  '[checks.second-tests.python]\n'
                  'run = ["{python}", "-m", "unittest", "discover", "-s", "tests"]\n'
                  "tests_pattern = '^Ran (\\d+) tests? in'\n\n")
        self.write_config(verification_config(baseline=BASELINE, requires=None).replace(
            "[checks.verification]", second + "[checks.verification]"))
        self.commit_all("Add the second producer")
        check, _document = self.run_json(env=self.default_tool_env())
        self.assertEqual(check.returncode, 0, output(check))
        result = run_worklist(self, "--json", "verification")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn("check: tests (tests)", result.stderr)
        self.assertIn("check: second-tests (tests)", result.stderr)
        self.assertEqual(
            [report_value(row, "subject") for row in report_rows(self.parse_json(result), "rows")],
            ["exclusions:pkg/mod.py:noqa"],
        )

    def test_explicit_verification_runs_only_its_named_producer(self) -> None:
        second = ('[checks.second-tests]\nadapter = "tests"\n'
                  'enforcement = "enforced"\n'
                  '[checks.second-tests.python]\n'
                  'run = ["{python}", "-c", "raise SystemExit(1)"]\n'
                  "tests_pattern = '^Ran (\\d+) tests? in'\n\n")
        self.write_config(verification_config(baseline=BASELINE, requires="tests").replace(
            "[checks.verification]", second + "[checks.verification]"))
        result = run_worklist(self, "--json", "verification")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertNotIn("check: second-tests", result.stderr)
        self.assertEqual(report_value(report_array(self.parse_json(result), "rows")[0], "value"), 1)

    def test_a_selected_producer_also_runs_its_own_prerequisite(self) -> None:
        descriptor = adapters.AdapterDescriptor(
            "bridge", ("requires",), _bridge_parse, _bridge_run,
            runs_suite=False,
            judges_tests=True,
            judges_non_code=True,
            measures="tree",
            requires_adapter="tests",
            profile_rule=STUB_PROFILE_RULE,
        )
        bridge = ('[checks.bridge]\nadapter = "bridge"\n'
                  'enforcement = "enforced"\nrequires = "tests"\n\n')
        self.write_config(verification_config(baseline=BASELINE, requires="bridge").replace(
            "[checks.verification]", bridge + "[checks.verification]"))
        with mock.patch.dict(adapters.ADAPTERS, {"bridge": descriptor}):
            result = run_worklist(self, "--json", "verification")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(report_value(report_array(self.parse_json(result), "rows")[0], "value"), 1)
        self.assertIn("check: tests (tests)", result.stderr)
        self.assertIn("check: bridge (bridge)", result.stderr)

    def test_minimum_slack_is_reported_beside_maximum_debt(self) -> None:
        human = run_worklist(self, "verification", "floor")
        self.assertEqual(human.returncode, 0, output(human))
        self.assertIn("SLACK", human.stdout)
        self.assertIn("1.0     3.0     2.0  floor  floor-subject", human.stdout)
        self.assertIn("exclusions:pkg/mod.py:noqa", human.stdout)
        machine = run_worklist(self, "--json")
        self.assertEqual(machine.returncode, 0, output(machine))
        document = self.parse_json(machine)
        self.assertEqual(document["slack"], [{
            "check": "floor", "subject": "floor-subject", "bound": 1, "value": 3, "slack": 2,
        }])
        self.assertEqual(
            report_value(report_array(document, "rows")[0], "subject"), "exclusions:pkg/mod.py:noqa"
        )
        self.assertEqual(report_value(report_array(document, "rows")[0], "bound"), 2)
        self.assertEqual(report_value(report_array(document, "rows")[0], "value"), 1)


class WorklistJsonTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        write_debt_fixture(self)

    def test_json_rows_match_human_rows(self) -> None:
        human = run_worklist(self)
        self.assertEqual(human.returncode, 0, output(human))
        machine = run_worklist(self, "--json")
        self.assertEqual(machine.returncode, 0, output(machine))
        document = self.parse_json(machine)
        self.assertEqual(len(report_array(document, "rows")), 2)
        for row in report_rows(document, "rows"):
            line = (
                f"{row['churn']:>5} {row['bound']:>7.1f} "
                f"{row['value']:>7.1f} {row['churn_x_value']:>12.1f}  "
                f"{row['check']}  {row['subject']}  {row['location']}"
            )
            self.assertIn(line, human.stdout)
        self.assertEqual(document["notes"], [])
        self.assertNotIn("Not ranked:", human.stdout)


class WorklistSchemaTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        (self.repo / "a.py").unlink()
        config = crap_config(threshold=6, baseline="quality-gate-crap.toml").replace(
            '[classes.config]',
            '[classes.other]\ncode = true\ndescription = "Outside CRAP"\n'
            'checks = ["tests"]\n\n[classes.config]',
        ).replace('checks = ["tests", "crap"]', 'checks = ["tests", "crap", "verification"]')
        config += ('\n[checks.verification]\nadapter = "verification"\n'
                   'enforcement = "enforced"\nrequires = "tests"\n'
                   '\n[[rule]]\npattern = "other/*.py"\nclass = "other"\nreason = "outside CRAP"\n')
        use_floor_metric(self, ("floor-subject", 1), ("floor-missing", 1))
        self.write_config(config + FLOOR_CHECK)
        self.add_file("pkg/alpha.py", ALPHA + "\n" + SIMPLE)
        self.add_file("other/existing.py", GHOST)
        self.add_file("tests/test_sample.py", SCHEMA_TEST)
        self.add_file("quality-gate-crap.toml", python_baseline([
            {"subject": subject, "bound": bound, "reason": "schema fixture"}
            for subject, bound in (
                ("pkg/alpha.py:alpha", 25), ("pkg/alpha.py:simple", 6),
                ("other/existing.py:ghost", 15), ("pkg/alpha.py:removed", 25),
                ("pkg/ghost.py:ghost", 15),
            )
        ]))
        self.commit_all()
        self.add_file("pkg/ghost.py", GHOST)

    def test_json_keys_and_states_agree_with_schema(self) -> None:
        document, example = documented_json(self, run_worklist, "worklist")
        for name in ("rows", "slack"):
            self.assertTrue(document[name], name)
            for item in report_rows(document, name):
                with self.subTest(array=name, subject=item["subject"]):
                    self.assertEqual(set(item), set(report_rows(example, name)[0]))
        self.assertEqual([row["subject"] for row in report_rows(document, "rows")], ["pkg/alpha.py:alpha"])
        self.assertEqual([item["subject"] for item in report_rows(document, "slack")], ["floor-subject"])
        documented_notes = {note["reason"]: set(note) for note in report_rows(example, "notes")}
        self.assertEqual({note["reason"] for note in report_rows(document, "notes")}, set(documented_notes))
        for note in report_rows(document, "notes"):
            with self.subTest(reason=note["reason"]):
                self.assertEqual(set(note), documented_notes[note["reason"]])
        self.assertEqual({note["subject"]: note["reason"] for note in report_rows(document, "notes")}, {
            "other/existing.py:ghost": "unmeasured",
            "floor-missing": "not measured",
            "pkg/alpha.py:removed": "no longer exists",
            "pkg/ghost.py:ghost": "churn not measured",
        })


class WorklistInPlaceTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        write_debt_fixture(self, baseline=False)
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
        write_debt_fixture(self, baseline=False)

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


def write_threshold_debt_fixture(case: FixtureCase) -> None:
    write_crap_fixture(
        case,
        [
            {"subject": "pkg/alpha.py:above", "bound": 7, "reason": "above"},
            {"subject": "pkg/alpha.py:at", "bound": 6, "reason": "at"},
        ],
        threshold=6,
    )


class DebtSelectionTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        write_threshold_debt_fixture(self)

    def test_crap_counts_only_the_entries_above_its_threshold(self) -> None:
        result = run_debt(self, "--json")
        self.assertEqual(result.returncode, 0, output(result))
        check = report_rows(self.parse_json(result), "checks")[0]
        self.assertEqual(report_value(check, "entries"), 2)
        self.assertEqual(report_value(check, "debt"), 1)
        self.assertEqual(
            [row["subject"] for row in report_rows(check, "rows")],
            ["pkg/alpha.py:above"],
        )
        self.assertEqual(report_rows(check, "rows")[0]["threshold"], 6)

    def test_human_report_has_one_line_per_baseline_and_a_total(self) -> None:
        result = run_debt(self)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn("crap: 1 debt entries of 2, 0 accepted\n", result.stdout)
        self.assertIn("debt: 1 entries\n", result.stdout)


class DebtMultipleBaselineTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        (self.repo / "a.py").unlink()
        config = crap_config(threshold=6, baseline="quality-gate-crap.toml") + (
            '\n[checks.clones]\nadapter = "clones"\n'
            'enforcement = "enforced"\nmin_tokens = 50\n'
            'reasons.min_tokens = "exercise the standard minimum clone size"\n'
            'baseline = "quality-gate-clones.toml"\n'
        )
        self.write_config(config)
        self.add_file("quality-gate-crap.toml", python_baseline([
            {"subject": "pkg/alpha.py:above", "bound": 7, "reason": "above"},
            {"subject": "pkg/alpha.py:at", "bound": 6, "reason": "at"},
        ]))
        self.add_file("quality-gate-clones.toml", baseline_text([
            {"subject": "first", "bound": 1, "reason": "first"},
            {"subject": "second", "bound": 3, "reason": "second"},
        ]))
        self.commit_all()

    def test_checks_follow_policy_order_and_the_total_sums_every_check(self) -> None:
        result = run_debt(self, "--json")
        self.assertEqual(result.returncode, 0, output(result))
        document = self.parse_json(result)
        self.assertEqual([check["id"] for check in report_rows(document, "checks")],
                         ["crap", "clones"])
        crap, clones = report_rows(document, "checks")
        self.assertEqual((crap["entries"], crap["debt"]), (2, 1))
        self.assertEqual([row["subject"] for row in report_rows(crap, "rows")],
                         ["pkg/alpha.py:above"])
        self.assertEqual((clones["entries"], clones["debt"]), (2, 2))
        self.assertEqual([row["subject"] for row in report_rows(clones, "rows")],
                         ["first", "second"])
        self.assertEqual(document["debt"], 3)


class DebtCloneTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        (self.repo / "a.py").unlink()
        self.write_config(with_clones(baseline=True))
        self.add_file("quality-gate-clones.toml", baseline_text([
            {"subject": "first", "bound": 1, "reason": "first"},
            {"subject": "second", "bound": 3, "reason": "second"},
        ]))
        self.commit_all()

    def test_a_clone_baseline_counts_every_entry(self) -> None:
        result = run_debt(self, "--json")
        self.assertEqual(result.returncode, 0, output(result))
        document = self.parse_json(result)
        check = report_rows(document, "checks")[0]
        self.assertEqual((report_value(check, "id"), check["entries"], check["debt"]),
                         ("clones", 2, 2))
        self.assertEqual([row["threshold"] for row in report_rows(check, "rows")], [0, 0])
        self.assertEqual(document["debt"], 2)


class DebtNoThresholdTests(FixtureCase):
    def test_a_check_without_a_threshold_counts_every_max_entry(self) -> None:
        (self.repo / "a.py").unlink()
        config = crap_config(baseline="quality-gate-crap.toml").replace(
            '[checks.crap]\nadapter = "crap"',
            '[checks.crap]\nadapter = "no-threshold"',
        ).replace("[checks.crap.python]\n", "").replace(
            'requires = "tests"\nbaseline = "quality-gate-crap.toml"',
            'baseline = "quality-gate-crap.toml"',
        )
        self.write_config(config)
        self.add_file("quality-gate-crap.toml", python_baseline([
            {"subject": "pkg/low.py:low", "bound": 1, "reason": "low"},
            {"subject": "pkg/high.py:high", "bound": 4, "reason": "high"},
        ]))
        self.commit_all("no threshold")
        with mock.patch.dict(adapters.ADAPTERS, {NO_THRESHOLD.name: NO_THRESHOLD}):
            result = run_debt(self, "--json")
        self.assertEqual(result.returncode, 0, output(result))
        check = report_rows(self.parse_json(result), "checks")[0]
        self.assertEqual((report_value(check, "entries"), check["debt"]), (2, 2))
        self.assertEqual([row["threshold"] for row in report_rows(check, "rows")], [None, None])
        self.assertEqual(
            [row["subject"] for row in report_rows(check, "rows")],
            ["pkg/low.py:low", "pkg/high.py:high"],
        )


class DebtRevisionTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        write_crap_fixture(
            self,
            [{"subject": "pkg/alpha.py:old", "bound": 8, "reason": "old"}],
            threshold=6,
            message="old baseline",
        )
        self.old = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("quality-gate-crap.toml", python_baseline([
            {"subject": "pkg/alpha.py:new", "bound": 9, "reason": "new"},
        ]))
        self.commit_all("new baseline")

    def test_an_older_revision_reports_that_commits_entries(self) -> None:
        old = run_debt(self, "--json", "--revision", self.old)
        self.assertEqual(old.returncode, 0, output(old))
        old_document = self.parse_json(old)
        self.assertEqual(old_document["revision"], self.old)
        self.assertEqual(
            [row["subject"] for row in report_rows(report_rows(old_document, "checks")[0], "rows")],
            ["pkg/alpha.py:old"],
        )
        current = run_debt(self, "--json")
        self.assertEqual(current.returncode, 0, output(current))
        current_document = self.parse_json(current)
        self.assertIsNone(current_document["revision"])
        self.assertEqual(
            [row["subject"] for row in report_rows(report_rows(current_document, "checks")[0], "rows")],
            ["pkg/alpha.py:new"],
        )

    def _started(self, *args: str) -> tuple[subprocess.CompletedProcess[str], list[list[str]]]:
        with mock.patch.object(
            subprocess, "Popen", wraps=subprocess.Popen
        ) as started:
            result = run_debt(self, "--json", *args)
        return result, [call.args[0] for call in started.call_args_list]

    def _git_commands(self, commands: list[list[str]]) -> set[str]:
        for command in commands:
            self.assertEqual(command[0], "git", command)
        return {command[command.index("-C") + 2] for command in commands}

    def test_the_run_starts_no_subprocess_other_than_git(self) -> None:
        result, commands = self._started("--revision", self.old)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertTrue(commands)
        self.assertEqual(self._git_commands(commands), {"rev-parse", "show"})

    def test_working_tree_mode_starts_only_git(self) -> None:
        result, commands = self._started()
        self.assertEqual(result.returncode, 0, output(result))
        self.assertTrue(commands)
        self.assertEqual(self._git_commands(commands), {"rev-parse"})


class DebtCommittedInputTests(FixtureCase):
    def test_a_revision_reads_suites_the_working_tree_lost(self) -> None:
        write_mixed_language_fixture(self, reason="old", message="mixed language")
        revision = self.git("rev-parse", "HEAD").stdout.strip()
        (self.repo / "tests/suite.el").unlink()
        shutil.rmtree(self.repo / "src")
        result = run_debt(self, "--json", "--revision", revision)
        self.assertEqual(result.returncode, 0, output(result))
        check = self.check_by_id(self.parse_json(result), "elisp-crap")
        self.assertEqual((check["entries"], check["debt"]), (1, 1))
        self.assertEqual(
            [row["subject"] for row in report_rows(check, "rows")],
            ["src/core.el:alpha-elisp"],
        )

    def test_the_working_tree_reads_only_its_policy_and_baselines(self) -> None:
        write_mixed_language_fixture(self, reason="current", message="mixed language")
        before = run_debt(self, "--json")
        self.assertEqual(before.returncode, 0, output(before))
        expected = self.parse_json(before)
        (self.repo / "tests/suite.el").unlink()
        shutil.rmtree(self.repo / "src")
        after = run_debt(self, "--json")
        self.assertEqual(after.returncode, 0, output(after))
        self.assertEqual(self.parse_json(after), expected)


class DebtBaselinePathTests(FixtureCase):
    def test_a_nul_baseline_path_exits_two_in_both_modes(self) -> None:
        (self.repo / "a.py").unlink()
        self.write_config(crap_config(baseline="bad\\u0000baseline.toml"))
        revision = commit_revision(self, "nul baseline path")
        for args in ((), ("--revision", revision)):
            with self.subTest(mode=args):
                result = run_debt(self, "--json", *args)
                self.assertEqual(result.returncode, 2, output(result))
                self.assertEqual(result.stdout, "")
                self.assertIn("bad", result.stderr)
                self.assertIn("baseline.toml", result.stderr)
                self.assertNotIn("Traceback", result.stderr)
                if args:
                    self.assertIn(revision, result.stderr)


class DebtStagedBaselineTests(FixtureCase):
    def test_a_baseline_that_cannot_be_staged_exits_two_and_names_it(self) -> None:
        write_crap_fixture(self, [], message="with baseline")
        self.write_config(crap_config(baseline="quality-gate-crap.toml") + (
            '\n[checks.clones]\nadapter = "clones"\n'
            'enforcement = "enforced"\nmin_tokens = 50\n'
            'reasons.min_tokens = "exercise the standard minimum clone size"\n'
            'baseline = "quality-gate-crap.toml/missing.toml"\n'
        ))
        revision = commit_revision(self, "nested baseline")
        result = run_debt(self, "--revision", revision)
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(result.stdout, "")
        self.assertIn(revision, result.stderr)
        self.assertIn("quality-gate-crap.toml/missing.toml", result.stderr)
        self.assertNotIn("Traceback", result.stderr)


STAGING_FAILURES = {
    "create": (
        "original = tempfile.mkdtemp\n"
        "def mkdtemp(suffix=None, prefix=None, dir=None):\n"
        "    if prefix == 'qg-debt-':\n"
        "        raise OSError(errno.ENOSPC, 'No space left on device')\n"
        "    return original(suffix, prefix, dir)\n"
        "tempfile.mkdtemp = mkdtemp\n"
    ),
    "remove": (
        "original = tempfile.TemporaryDirectory.cleanup\n"
        "def cleanup(directory):\n"
        "    if directory.name.rsplit(os.sep, 1)[-1].startswith('qg-debt-'):\n"
        "        with open(LEFTOVERS, 'a', encoding='utf-8') as stream:\n"
        "            stream.write(directory.name + '\\n')\n"
        "        directory._finalizer.detach()\n"
        "        raise OSError(errno.ENOSPC, 'No space left on device')\n"
        "    return original(directory)\n"
        "tempfile.TemporaryDirectory.cleanup = cleanup\n"
    ),
}


def run_debt_process(
    case: FixtureCase, injection: str, *args: str
) -> subprocess.CompletedProcess[str]:
    """Run the real CLI with one filesystem operation made to fail."""
    runner = case.base / "injected-runner.py"
    leftovers = case.base / "staging-leftovers.txt"
    runner.write_text(
        "import errno, os, runpy, sys, tempfile\n"
        "from pathlib import Path\n"
        f"sys.path.insert(0, {str(GATE)!r})\n"
        f"LEFTOVERS = {str(leftovers)!r}\n"
        f"{injection}"
        f"runpy.run_path({str(GATE / 'qg.py')!r}, run_name='__main__')\n",
        encoding="utf-8",
    )
    return subprocess.run(
        [
            *case.python_prefix(),
            str(runner),
            "--repo", str(case.repo),
            "debt", *args,
        ],
        cwd=str(case.repo),
        env=case.env(case.default_tool_env()),
        capture_output=True,
        text=True,
        timeout=120,
    )


class DebtStagingFailureTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        write_crap_fixture(self, [], message="with baseline")
        self.revision = self.git("rev-parse", "HEAD").stdout.strip()
        self.addCleanup(self._remove_staging_areas)

    def _remove_staging_areas(self) -> None:
        """Remove what a failed removal left, so the suite's TMPDIR stays clean."""
        recorded = self.base / "staging-leftovers.txt"
        if not recorded.exists():
            return
        for leftover in recorded.read_text(encoding="utf-8").splitlines():
            shutil.rmtree(leftover, ignore_errors=True)

    def _assert_usage_error(self, result: subprocess.CompletedProcess[str]) -> None:
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(result.stdout, "")
        self.assertIn("staging area", result.stderr)
        self.assertIn("No space left on device", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_a_staging_area_that_cannot_be_created_exits_two(self) -> None:
        self._assert_usage_error(run_debt_process(
            self, STAGING_FAILURES["create"], "--revision", self.revision
        ))

    def test_a_staging_area_that_cannot_be_removed_exits_two(self) -> None:
        self._assert_usage_error(run_debt_process(
            self, STAGING_FAILURES["remove"], "--revision", self.revision
        ))


BASELINE_STAGING_FAILURES = {
    "directory": (
        "original = Path.mkdir\n"
        "def mkdir(path, *args, **options):\n"
        "    if path.name == 'baselines':\n"
        "        raise OSError(errno.ENOSPC, 'No space left on device')\n"
        "    return original(path, *args, **options)\n"
        "Path.mkdir = mkdir\n"
    ),
    "write": (
        "original = Path.write_bytes\n"
        "def write_bytes(path, data):\n"
        "    if path.name == 'quality-gate-crap.toml':\n"
        "        raise OSError(errno.ENOSPC, 'No space left on device')\n"
        "    return original(path, data)\n"
        "Path.write_bytes = write_bytes\n"
    ),
}


class DebtBaselineStagingFailureTests(FixtureCase):
    """Staging a baseline's own filesystem failures exit 2 and name both."""

    baseline = "baselines/quality-gate-crap.toml"

    def setUp(self) -> None:
        super().setUp()
        (self.repo / "a.py").unlink()
        self.write_config(crap_config(baseline=self.baseline))
        self.add_file("pkg/alpha.py", SIMPLE)
        self.add_file("tests/test_sample.py", PASSING_TEST)
        self.add_file(self.baseline, python_baseline([]))
        self.revision = commit_revision(self, "nested baseline")

    def _assert_usage_error(self, operation: str) -> None:
        result = run_debt_process(
            self,
            BASELINE_STAGING_FAILURES[operation],
            "--revision",
            self.revision,
        )
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(result.stdout, "")
        self.assertIn(self.revision, result.stderr)
        self.assertIn(self.baseline, result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_a_baseline_directory_that_cannot_be_created_exits_two(self) -> None:
        self._assert_usage_error("directory")

    def test_a_baseline_that_cannot_be_written_exits_two(self) -> None:
        self._assert_usage_error("write")


class DebtBaselineSpellingTests(FixtureCase):
    def test_the_policy_spelling_survives_in_both_modes(self) -> None:
        (self.repo / "a.py").unlink()
        self.add_file("pkg/alpha.py", SIMPLE)
        self.add_file("quality-gate-crap.toml", python_baseline([]))
        spellings = (
            str(self.repo / "quality-gate-crap.toml"),
            "./quality-gate-crap.toml",
        )
        for baseline in spellings:
            with self.subTest(baseline=baseline):
                self.write_config(crap_config(baseline=baseline))
                revision = commit_revision(self, f"baseline {baseline}")
                for args in ((), ("--revision", revision)):
                    with self.subTest(mode=args):
                        result = run_debt(self, "--json", *args)
                        self.assertEqual(result.returncode, 0, output(result))
                        check = report_rows(self.parse_json(result), "checks")[0]
                        self.assertEqual(report_value(check, "baseline"), baseline)


class DebtFailureTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        write_crap_fixture(
            self,
            [{"subject": "pkg/alpha.py:alpha", "bound": 8, "reason": "debt"}],
            message="with baseline",
        )
        (self.repo / "quality-gate-crap.toml").unlink()
        self.commit_all("without baseline")
        self.missing = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("quality-gate-crap.toml", "entry = [\n")
        self.commit_all("invalid baseline")
        self.invalid_baseline = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("quality-gate.toml", "schema = [\n")
        self.commit_all("invalid policy")
        self.invalid_policy = self.git("rev-parse", "HEAD").stdout.strip()

    def test_a_missing_baseline_at_the_revision_exits_two_and_names_it(self) -> None:
        result = run_debt(self, "--revision", self.missing)
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("quality-gate-crap.toml", result.stderr)
        self.assertIn(self.missing, result.stderr)
        self.assertEqual(result.stdout, "")

    def test_an_unknown_revision_exits_two_and_names_it(self) -> None:
        result = run_debt(self, "--revision", "no-such-revision")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("no-such-revision", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_an_unparseable_baseline_at_the_revision_exits_two(self) -> None:
        result = run_debt(self, "--revision", self.invalid_baseline)
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("quality-gate-crap.toml", result.stderr)
        self.assertIn(self.invalid_baseline, result.stderr)
        self.assertEqual(result.stdout, "")

    def test_an_unparseable_policy_at_the_revision_exits_two(self) -> None:
        result = run_debt(self, "--revision", self.invalid_policy)
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("quality-gate.toml", result.stderr)
        self.assertIn(self.invalid_policy, result.stderr)
        self.assertEqual(result.stdout, "")


class DebtSchemaTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        write_threshold_debt_fixture(self)

    def test_json_matches_the_documented_shape(self) -> None:
        document, example = documented_json(self, run_debt, "debt")
        self.assertTrue(document["checks"])
        for check in report_rows(document, "checks"):
            self.assertEqual(set(check), set(report_rows(example, "checks")[0]))
            for row in report_rows(check, "rows"):
                self.assertEqual(set(row), set(report_rows(report_rows(example, "checks")[0], "rows")[0]))


class DebtEmptyTests(FixtureCase):
    def test_a_policy_without_a_baseline_has_no_debt(self) -> None:
        machine = run_debt(self, "--json")
        self.assertEqual(machine.returncode, 0, output(machine))
        report = self.parse_json(machine)
        self.assertIsNone(report["active_layer"])
        self.assertEqual([row["debt"] for row in report_rows(report, "layers")], [0] * 5)
        self.assertEqual((report["schema"], report["revision"], report["checks"], report["debt"]),
                         (1, None, [], 0))
        human = run_debt(self)
        self.assertEqual(human.returncode, 0, output(human))
        self.assertEqual(human.stdout, "active layer: none\ndebt: 0 entries\n")


class DebtPolicyReadTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        write_threshold_debt_fixture(self)

    def test_the_policy_is_read_once_and_its_entries_survive_its_removal(self) -> None:
        policy_path = self.repo / "quality-gate.toml"
        original_read = Path.read_bytes
        opened: list[Path] = []

        def read_once(path: Path) -> bytes:
            payload = original_read(path)
            if path == policy_path:
                opened.append(path)
                policy_path.unlink()
            return payload

        with mock.patch.object(Path, "read_bytes", read_once):
            result = run_debt(self, "--json")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(len(opened), 1)
        check = report_rows(self.parse_json(result), "checks")[0]
        self.assertEqual(
            [row["subject"] for row in report_rows(check, "rows")],
            ["pkg/alpha.py:above"],
        )

    def test_a_policy_that_cannot_be_read_exits_two_and_names_it(self) -> None:
        policy_path = self.repo / "quality-gate.toml"
        policy_path.unlink()
        policy_path.mkdir()
        result = run_debt(self)
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(result.stdout, "")
        self.assertIn(str(policy_path), result.stderr)
        self.assertNotIn("Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main()
