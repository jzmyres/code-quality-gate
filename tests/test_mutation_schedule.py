"""Verify the checked mutation schedule and the separate manual decision harness."""
from __future__ import annotations

import re
import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

import mutate_gate
from support import BASE_CONFIG, GATE, stub_check_result

from quality_gate import runner
from quality_gate.adapter_core import AdapterContext
from quality_gate.adapters import adapter_for, load_config
from quality_gate.files import select_files
from quality_gate.gate_result import CheckResult
from quality_gate.policy import ConfigError

__all__ = ()


class MutationScheduleTests(unittest.TestCase):
    def test_shipped_policy_leaves_mutation_on_demand(self) -> None:
        config = load_config(GATE)
        self.assertNotIn("mutation", [check.adapter for check in config.checks.values()])
        self.assertIsNotNone(adapter_for("mutation"))

    def test_manual_harness_runs_both_native_classes_with_their_own_suites(self) -> None:
        native = adapter_for("mutation")
        self.assertIsNotNone(native)
        assert native is not None
        hook = "scripts/pre-push"
        elisp = "quality_gate/elisp/qg-elisp-mutation.el"
        classes = {hook: "hooks", elisp: "elisp"}
        runs: dict[str, tuple[tuple[str, ...], list[str]]] = {}

        def run(context: AdapterContext) -> CheckResult:
            paths, _classes = select_files(context.config, context.check, context.files, context.classes)
            runs[context.check.id] = (context.check.required, paths)
            return stub_check_result(context.check, 300, satisfied=False)

        with (
            mock.patch("quality_gate.adapters.adapter_for", return_value=replace(native, run=run)),
            mock.patch("quality_gate.files.validate_inventory", return_value=(list(classes), classes, [])),
            mock.patch("quality_gate.files.git", return_value=b"empty-tree\n"),
        ):
            self.assertFalse(mutate_gate._run_native_mutations(GATE))
        self.assertEqual(runs, {
            "elisp-mutation": (("elisp-tests",), [elisp]),
            "hooks-mutation": (("hook-tests",), [hook]),
        })

    def test_the_old_adapter_name_gets_the_unknown_adapter_error(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "quality-gate.toml").write_text(BASE_CONFIG.replace(
                'adapter = "command"', 'adapter = "python_mutation"',
            ), encoding="utf-8")
            message = "checks.smoke.adapter: expected one of .*python_mutation"
            with self.assertRaisesRegex(ConfigError, message):
                load_config(root)

    def test_mutation_on_demand_workflow_jobs_require_manual_dispatch(self) -> None:
        """Match job headers and inline or block run steps by workflow indentation."""
        workflow = (GATE / ".github" / "workflows" / "check.yml").read_text(encoding="utf-8")
        _, _, jobs = workflow.partition("\njobs:\n")
        mutation_jobs = []
        for job in re.split(r"(?m)(?=^  [\w-]+: *$)", jobs):
            run_steps = re.findall(r"(?m)^        run:([^\n]*(?:\n {10,}[^\n]*)*)", job)
            if any(re.search(r"\bmake[ \t]+mutation\b", step) for step in run_steps):
                mutation_jobs.append(job)
        self.assertTrue(mutation_jobs, "Expected a CI job that runs make mutation")
        for job in mutation_jobs:
            with self.subTest(job=job.splitlines()[0].strip()):
                self.assertEqual(
                    re.findall(r"(?m)^    if: *(.*)$", job),
                    ["github.event_name == 'workflow_dispatch'"],
                )

    def test_mutation_suites_and_import_probes_run_through_the_runner(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "tests").mkdir()
            (root / "tests" / "test_sample.py").write_text(
                "import unittest\n"
                "class Sample(unittest.TestCase):\n"
                "    def test_passes(self):\n"
                "        self.assertTrue(True)\n",
                encoding="utf-8",
            )
            (root / "sample").mkdir()
            (root / "sample" / "decision.py").write_text("VALUE = 1\n", encoding="utf-8")
            (root / "sample" / "slow.py").write_text("import time\ntime.sleep(30)\n", encoding="utf-8")
            settings = mutate_gate._SuiteInvocation(timeout=20, driver=Path(mutate_gate.__file__).resolve())
            launch = runner.ProcessSupervisor.start
            with mock.patch.object(runner.ProcessSupervisor, "start", autospec=True, side_effect=launch) as start:
                status, result, detail = mutate_gate._run_suite(root, "tests", root, settings=settings)
                valid = mutate_gate._import_check(root, "sample/decision.py", 20)
                slow = mutate_gate._import_check(root, "sample/slow.py", 0.2)
        self.assertEqual(status, "passed", detail)
        self.assertEqual(result["ids"], ["test_sample.Sample.test_passes"])
        self.assertIsNone(valid)
        self.assertEqual(slow, "module sample.slow import exceeded 0.2 seconds")
        modes = [call.args[0].mode for call in start.call_args_list]
        self.assertEqual(modes, [runner.ProcessMode.INDEPENDENT] * 3)
