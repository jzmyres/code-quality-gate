"""The CI steps and the tracked full-verification entries."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

from support import GATE, FixtureCase, report_array, report_object, report_rows, report_text, search_path
from quality_gate import files, runner

__all__ = ()


WORKFLOW = GATE / ".github" / "workflows" / "check.yml"


def load_workflow(path: Path) -> dict[str, object]:
    parsed = subprocess.check_output(
        [
            "perl", "-MCPAN::Meta::YAML", "-MJSON::PP", "-e",
            "my $documents = CPAN::Meta::YAML->read($ARGV[0]) or die CPAN::Meta::YAML->errstr; "
            "die 'expected one YAML document' unless @$documents == 1; "
            "print encode_json($documents->[0]);",
            "--", str(path),
        ],
    )
    return report_object(json.loads(parsed))


class WorkflowTrustTests(unittest.TestCase):
    def test_only_pushes_to_main_and_manual_dispatch_start_ci(self) -> None:
        workflow = load_workflow(WORKFLOW)
        events = report_object(workflow, "on")
        self.assertEqual(set(events), {"push", "workflow_dispatch"})
        self.assertEqual(report_object(events, "push"), {"branches": "[main]"})
        self.assertNotIn("pull_request", WORKFLOW.read_text(encoding="utf-8"))

    def test_push_approval_applies_to_every_check_matrix_entry(self) -> None:
        workflow = load_workflow(WORKFLOW)
        self.assertIn("push", report_object(workflow, "on"))
        jobs = report_object(workflow, "jobs")
        check = report_object(jobs, "check")
        self.assertEqual(
            report_object(check.get("environment", {})).get("name"),
            "${{ github.event_name == 'push' && 'judge-change' || '' }}",
        )
        self.assertEqual(set(jobs), {"check", "mutation"})
        self.assertNotIn("if", check)
        self.assertNotIn("needs", check)
        self.assertEqual(check["container"], "${{ matrix.image }}")
        matrix = report_rows(check, "strategy", "matrix", "include")
        self.assertEqual({entry["image"] for entry in matrix}, {"debian:13", "ubuntu:26.04"})

        private_import = re.compile(
            r"\bfrom\s+quality_gate(?:\.\w+)+\s+import\s+(?:\(\s*)?"
            r"(?:\w+(?:\s+as\s+\w+)?\s*,\s*)*_\w+"
        )
        for directory in (WORKFLOW.parent, GATE / "scripts"):
            for path in directory.iterdir():
                if path.is_file():
                    with self.subTest(path=path.name):
                        self.assertNotRegex(path.read_text(encoding="utf-8"), private_import)

    def test_both_jobs_share_setup_and_only_a_manual_run_mutates(self) -> None:
        jobs = report_object(load_workflow(WORKFLOW), "jobs")
        check, mutation = (
            {
                report_text(step.get("name", "checkout")): (step.get("uses"), step.get("run"))
                for step in report_rows(jobs, job, "steps")
            }
            for job in ("check", "mutation")
        )
        for name in (
            "Assert runtime versions",
            "checkout",
            "Create unprivileged user",
            "Restore pinned tools",
            "Set checkout and cache permissions",
            "Fetch pinned tools",
        ):
            with self.subTest(step=name):
                self.assertIn(name, check)
                self.assertEqual(mutation.get(name), check[name])
        self.assertEqual(
            report_object(jobs, "mutation").get("if"),
            "github.event_name == 'workflow_dispatch'",
        )

    def test_push_uses_the_event_base_without_resolving_it(self) -> None:
        workflow = load_workflow(WORKFLOW)
        steps = report_rows(workflow, "jobs", "check", "steps")
        full = next(step for step in steps if step.get("name") == "Run the full check")
        self.assertEqual(report_object(full.get("env", {})).get("BEFORE"), "${{ github.event.before }}")
        text = json.dumps(workflow)
        for token in (
            "Resolve the judged change",
            "DEFAULT_BRANCH", "JUDGED_COMMIT", "merge-base", "rev-parse",
        ):
            with self.subTest(token=token):
                self.assertNotIn(token, text)


_FULL_ENTRIES = {
    "Makefile:check",
    ".github/workflows/check.yml:Run the full check",
}
_MAKE_CHECK = re.compile(r'(?:^|[\s;])make\s+(?:-[^\s]+\s+)*check(?:\s|$)')
_GATE_CHECK = re.compile(r'\bqg\.py["\']?(?:\s+--repo\s+\S+)?\s+check(?:\s|$)')


def _make_recipes(text: str) -> dict[str, str]:
    targets: tuple[str, ...] = ()
    recipes: dict[str, str] = {}
    for line in text.splitlines():
        if line.startswith("\t"):
            for target in targets:
                recipes[target] = recipes[target] + line[1:] + "\n"
        elif matched := re.match(r"^([^\s:#=]+(?: +[^\s:#=]+)*):(?:[^=]|$)", line):
            targets = tuple(matched[1].split())
            recipes.update(dict.fromkeys(targets, ""))
        elif line and not line.startswith("#"):
            targets = ()
    return recipes


def _tracked_full_entries() -> dict[str, str]:
    tracked = files.Repository(GATE).run(
        ["ls-files", "-z", "Makefile", ".github/workflows"], "tracked gate entry discovery",
    ).stdout
    entries = {}
    for path in os.fsdecode(tracked).split("\0"):
        if path == "Makefile":
            text = (GATE / path).read_text(encoding="utf-8")
            for name, recipe in _make_recipes(text).items():
                if name != "preflight" and _GATE_CHECK.search(recipe):
                    entries[f"{path}:{name}"] = recipe
        elif path.endswith((".yml", ".yaml")):
            for job in report_object(load_workflow(GATE / path), "jobs").values():
                for step in report_rows(report_object(job).get("steps", [])):
                    script = report_text(step.get("run", ""))
                    if _GATE_CHECK.search(script) or _MAKE_CHECK.search(script):
                        entries[f"{path}:{step['name']}"] = script
    return entries


class FullVerificationEntryTests(FixtureCase):
    def test_tracked_discovery_preserves_git_diagnostics(self) -> None:
        diagnostic = "fatal: injected workflow discovery failure"
        child = runner.RunResult(("git",), "completed", 128, stderr=diagnostic.encode())
        with mock.patch.object(files, "run", return_value=child):
            with self.assertRaisesRegex(files.GitInspectionError, diagnostic):
                _tracked_full_entries()

    def _capture_invocation(
        self, entry: str, recipe: str, *make_args: str, base_checkout: bool = False,
        event: str = "push",
    ) -> list[dict[str, object]]:
        gate = self.base / "python3"
        gate.write_text(
            f"#!{sys.executable}\n"
            "import json, os, sys\n"
            "print(json.dumps(dict(argv=sys.argv[1:], "
            "user=os.environ.get('CAPTURE_USER'), "
            "diff_base_exported='DIFF_BASE' in os.environ)))\n",
            encoding="utf-8",
        )
        gate.chmod(0o700)
        self.add_file("Makefile", (GATE / "Makefile").read_bytes())
        if entry.startswith("Makefile:"):
            target = entry.removeprefix("Makefile:")
            command = [
                "make", "-C", str(self.repo), "--no-print-directory", target, f"PYTHON={gate}", *make_args,
            ]
        else:
            wrapper = (
                'runuser() { test "$1" = -u && test "$3" = -- || return 91; '
                'export CAPTURE_USER="$2"; shift 3; "$@"; }\n'
            )
            command = ["/bin/bash", "-eu", "-c", wrapper + recipe]
        environment = self.env({
            "PATH": search_path(self.base),
            "GITHUB_EVENT_NAME": event,
            "BEFORE": "fixture-event-base" if event == "push" else "",
            "GITHUB_WORKSPACE": str(self.repo),
        })
        for name in ("DIFF_BASE", "MAKEFLAGS", "MFLAGS", "MAKEOVERRIDES", "BASE_CHECKOUT"):
            environment.pop(name, None)
        if base_checkout:
            environment["BASE_CHECKOUT"] = str(self.base / "trusted checkout")
        result = subprocess.run(
            command, cwd=self.repo, env=environment,
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, f"{entry}: {result.stdout}{result.stderr}")
        return [
            report_object(json.loads(line)) for line in result.stdout.splitlines() if line.startswith("{")
        ]

    def test_make_check_passes_the_optional_diff_base(self) -> None:
        argv = ["-I", "qg.py", "check", "--full"]
        [default] = self._capture_invocation("Makefile:check", "")
        [explicit] = self._capture_invocation("Makefile:check", "", "DIFF_BASE=HEAD^{commit}")
        map_args = ["--json", "--map", "/dev/null"]
        self.assertEqual(default["argv"], [*argv, *map_args])
        self.assertEqual(explicit["argv"], [*argv, "--diff-base", "HEAD^{commit}", *map_args])
        self.assertFalse(default["diff_base_exported"])
        self.assertFalse(explicit["diff_base_exported"])

    def test_make_preflight_passes_the_diff_base(self) -> None:
        sha = "0123456789abcdef0123456789abcdef01234567"
        [invocation] = self._capture_invocation("Makefile:preflight", "", f"DIFF_BASE={sha}")
        self.assertEqual(invocation["argv"], ["-I", "qg.py", "check", "--preflight", "--diff-base", sha])

    def test_only_pushes_compare_the_full_tree_with_the_previous_tip(self) -> None:
        workflow_steps = report_rows(load_workflow(WORKFLOW), "jobs", "check", "steps")
        checkout = next(step for step in workflow_steps
                        if report_text(step.get("uses", "")).startswith("actions/checkout@"))
        self.assertEqual(report_object(checkout, "with").get("fetch-depth"), "0")
        self.assertEqual(
            report_object(checkout, "with").get("persist-credentials"),
            "${{ github.event_name != 'push' }}",
        )
        steps = {report_text(step, "name"): step for step in workflow_steps if "name" in step}
        full = [(step.get("name"), step.get("if")) for step in workflow_steps
                if _MAKE_CHECK.search(report_text(step.get("run", "")))]
        self.assertEqual(full, [("Run the full check", None)])
        recipe = report_text(steps["Run the full check"], "run")
        for event, options in (
            ("push", ["--diff-base", "fixture-event-base"]),
            ("workflow_dispatch", []),
        ):
            with self.subTest(event=event):
                invocations = self._capture_invocation("Run the full check", recipe, event=event)
                self.assertEqual(len(invocations), 1, invocations)
                [invocation] = invocations
                self.assertEqual(
                    invocation["argv"],
                    [
                        "-I", "qg.py", "check", "--full", *options,
                        "--json", "--map", "/dev/null",
                    ],
                )
                self.assertEqual(invocation["user"], "gate")
                self.assertFalse(invocation["diff_base_exported"])
        missing = subprocess.run(
            ["/bin/bash", "-eu", "-c", recipe], cwd=self.repo,
            env=self.env({"PATH": search_path(self.base), "GITHUB_EVENT_NAME": "push", "BEFORE": ""}),
            capture_output=True, text=True,
        )
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn("missing previous main commit", missing.stderr)

    def test_tools_fetch_ignores_the_base_checkout_override(self) -> None:
        steps = report_rows(load_workflow(WORKFLOW), "jobs", "check", "steps")
        fetch = next(step for step in steps if step.get("name") == "Fetch pinned tools")
        self.assertNotIn("if", fetch)
        [invocation] = self._capture_invocation(
            "Fetch pinned tools", report_text(fetch, "run"), base_checkout=True,
        )
        self.assertEqual(invocation["argv"], ["-I", "-B", str(self.repo / "qg.py"), "tools", "fetch"])
        self.assertEqual(invocation["user"], "gate")

    def test_tracked_full_verification_entries_capture_explicit_full(self) -> None:
        discovered = _tracked_full_entries()
        missing = sorted(_FULL_ENTRIES - discovered.keys())
        extra = sorted(discovered.keys() - _FULL_ENTRIES)
        errors = [
            *(f"{entry}: no mapped assertion" for entry in extra),
            *(f"{entry}: invocation could not be discovered" for entry in missing),
        ]
        for entry in sorted(discovered.keys() & _FULL_ENTRIES):
            with self.subTest(entry=entry):
                make_args = ("DIFF_BASE=fixture-event-base",) if entry == "Makefile:check" else ()
                captured = [row for row in self._capture_invocation(entry, discovered[entry], *make_args)
                            if "check" in report_array(row, "argv")]
                self.assertTrue(captured, f"{entry}: gate invocation did not resolve")
                for row in captured:
                    argv = report_array(row, "argv")
                    self.assertIn("--full", argv, f"{entry}: missing --full in {argv}")
                    self.assertIn("check", argv, entry)
                    self.assertIn("--diff-base", argv)
                    self.assertEqual(argv[argv.index("--diff-base") + 1], "fixture-event-base")
                    if entry != "Makefile:check":
                        self.assertEqual(row["user"], "gate")
                    self.assertFalse(row["diff_base_exported"], entry)
        self.assertFalse(errors, "\n".join(errors))


if __name__ == "__main__":
    unittest.main()
