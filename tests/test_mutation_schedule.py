"""Verify the checked mutation schedule and the separate manual decision harness."""
from __future__ import annotations

import json
import re
import subprocess
import sys
import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

import mutate_gate
from support import BASE_CONFIG, GATE, stub_check_result
from support_runner import interruptible

from quality_gate.adapter_core import AdapterContext, AdapterDescriptor
from quality_gate.adapters import ADAPTERS, load_config
from quality_gate.files import Inventory, Repository, select_files
from quality_gate.gate_result import CheckResult
from quality_gate.policy import ConfigError

__all__ = ()


class MutationScheduleTests(unittest.TestCase):
    def test_shipped_policy_leaves_mutation_on_demand(self) -> None:
        config = load_config(GATE)
        self.assertNotIn("mutation", [check.adapter for check in config.checks.values()])
        self.assertIn("mutation", ADAPTERS)

    def test_manual_harness_runs_both_native_classes_with_their_own_suites(self) -> None:
        native = AdapterDescriptor.adapter_for("mutation")
        self.assertIsNotNone(native)
        assert native is not None
        hook = "scripts/pre-push"
        elisp = "quality_gate/elisp/qg-elisp-mutation.el"
        classes = {hook: "bash", elisp: "lisp"}
        runs: dict[str, tuple[tuple[str, ...], list[str]]] = {}

        def run(context: AdapterContext) -> CheckResult:
            paths, _classes = select_files(context.config, context.check, context.files, context.classes)
            runs[context.check.id] = (context.check.required, paths)
            return stub_check_result(context.check, 300, satisfied=False)

        with (
            mock.patch("quality_gate.adapters.load_config", return_value=load_config(GATE)),
            mock.patch.object(AdapterDescriptor, "adapter_for", return_value=replace(native, run=run)),
            mock.patch.object(Inventory, "classify", return_value=(list(classes), classes, [])),
            mock.patch.object(Repository, "run", return_value=mock.Mock(stdout_text="empty-tree\n")),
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
                'adapter = "source_chars"', 'adapter = "python_mutation"',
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

    def run_harness(self, body: str) -> object:
        """Run BODY in a process that can be interrupted, and read the JSON it prints."""
        paths = f"import sys; sys.path[:0] = [{str(GATE)!r}, {str(GATE / 'tests')!r}]\n"
        program = f"{paths}import json, os, pathlib\nimport mutate_gate\n{body}"
        result = subprocess.run(
            [sys.executable, "-I", "-c", program], capture_output=True, text=True,
            preexec_fn=interruptible,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        document: object = json.loads(result.stdout)
        return document

    def test_an_interrupted_mutation_suite_is_stopped_and_reaped(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "tests").mkdir()
            (root / "tests" / "test_sample.py").write_text(
                "import os, pathlib, signal, time, unittest\n"
                "class Sample(unittest.TestCase):\n"
                "    def test_interrupts(self):\n"
                f"        pathlib.Path({str(root / 'pid')!r}).write_text(str(os.getpid()))\n"
                "        os.kill(os.getppid(), signal.SIGINT)\n"
                "        time.sleep(30)\n",
                encoding="utf-8",
            )
            seen = self.run_harness(
                f"root = pathlib.Path({str(root)!r})\n"
                "driver = pathlib.Path(mutate_gate.__file__)\n"
                "settings = mutate_gate._SuiteInvocation(timeout=float('inf'), driver=driver)\n"
                "try:\n"
                "    mutate_gate._run_suite(root, 'tests', root, settings=settings)\n"
                "except KeyboardInterrupt:\n"
                "    alive = os.path.exists('/proc/' + (root / 'pid').read_text())\n"
                "    print(json.dumps('running' if alive else 'stopped'))\n"
            )
            self.assertEqual(seen, "stopped")

    def test_an_interrupted_mutation_batch_stops_every_running_suite(self) -> None:
        with TemporaryDirectory() as directory:
            root, record = Path(directory, "source"), Path(directory, "record")
            for path in (root / "tests", root / "sample", record):
                path.mkdir(parents=True)
            (root / "sample" / "decision.py").write_text(
                "def first():\n    return True\ndef second():\n    return True\n", encoding="utf-8",
            )
            (root / "tests" / "test_sample.py").write_text(
                "import os, pathlib, signal, time, unittest\n"
                "from sample import decision\n"
                f"record = pathlib.Path({str(record)!r})\n"
                "class Sample(unittest.TestCase):\n"
                "    def hold(self, name):\n"
                "        (record / f'{name}.tmp').write_text(str(os.getpid()))\n"
                "        (record / f'{name}.tmp').rename(record / f'{name}.pid')\n"
                "        if name == 'second':\n"
                "            while not (record / 'first.pid').exists():\n"
                "                time.sleep(0.01)\n"
                "            os.kill(int((record / 'harness').read_text()), signal.SIGINT)\n"
                "        time.sleep(60)\n"
                "        (record / f'{name}.finished').touch()\n"
                "    def test_first(self):\n"
                "        decision.first() or self.hold('first')\n"
                "    def test_second(self):\n"
                "        decision.second() or self.hold('second')\n",
                encoding="utf-8",
            )
            seen = self.run_harness(
                f"root, record = pathlib.Path({str(root)!r}), pathlib.Path({str(record)!r})\n"
                "(record / 'harness').write_text(str(os.getpid()))\n"
                "decisions = tuple(mutate_gate.Decision(\n"
                "    name, 'sample/decision.py', name, 'opposite_return', 'return True', 'fixture',\n"
                ") for name in ('first', 'second'))\n"
                "sys.stdout = sys.stderr\n"
                "try:\n"
                "    report = mutate_gate.run_mutations(root, decisions, timeout=float('inf'))\n"
                "    seen = ['not interrupted', *report.errors]\n"
                "except KeyboardInterrupt:\n"
                "    pids = [path.read_text() for path in record.glob('*.pid')]\n"
                "    alive = [pid for pid in pids if os.path.exists(f'/proc/{pid}')]\n"
                "    finished = [path.name for path in record.glob('*.finished')]\n"
                "    seen = [len(pids), alive, finished]\n"
                "print(json.dumps(seen), file=sys.__stdout__)\n"
            )
            self.assertEqual(seen, [2, [], []])

    def test_an_import_probe_that_times_out_leaves_no_process_behind(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "slow.py").write_text(
                "import pathlib, subprocess, time\n"
                "child = subprocess.Popen(['sleep', '30'])\n"
                f"pathlib.Path({str(root / 'pid.tmp')!r}).write_text(str(child.pid))\n"
                f"pathlib.Path({str(root / 'pid.tmp')!r}).rename({str(root / 'pid')!r})\n"
                "time.sleep(30)\n",
                encoding="utf-8",
            )
            seen = self.run_harness(
                "import subprocess, time\n"
                "from quality_gate import runner\n"
                f"root = pathlib.Path({str(root)!r})\n"
                "wait = subprocess.Popen.wait\n"
                "def wait_from_the_import(process, timeout=None):\n"
                "    while not (root / 'pid').exists() and process.poll() is None:\n"
                "        time.sleep(0.01)\n"
                "    return wait(process, timeout)\n"
                "subprocess.Popen.wait = wait_from_the_import\n"
                "message = mutate_gate._import_check(root, 'slow.py', 2)\n"
                "fields = runner._proc_fields('/proc/' + (root / 'pid').read_text() + '/stat')\n"
                "print(json.dumps([message, fields is not None and fields[0] != 'Z']))\n"
            )
            self.assertEqual(seen, ["module slow import exceeded 2 seconds", False])
