"""The CI steps that select the base and run the gate."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

from support import GATE, FixtureCase, report_array, report_object, report_rows, report_text
from quality_gate import files, runner

__all__ = ()


WORKFLOW = GATE / ".github" / "workflows" / "check.yml"
STEP = "Resolve the judged change"


def load_workflow(path: Path) -> dict[str, object]:
    parsed = subprocess.check_output(
        [
            "perl", "-MCPAN::Meta::YAML", "-MJSON::PP", "-e",
            "my $documents = CPAN::Meta::YAML->read($ARGV[0]) or die CPAN::Meta::YAML->errstr; "
            "die 'expected one YAML document' unless @$documents == 1; "
            "print encode_json($documents->[0]);",
            "--", str(path),
        ],
        timeout=15,
    )
    return report_object(json.loads(parsed))


def workflow_script() -> str:
    """Read the base step with the test's own user in place of the workflow user."""
    steps = report_rows(load_workflow(WORKFLOW), "jobs", "check", "steps")
    step = next(step for step in steps if step.get("name") == STEP)
    return report_text(step, "run").replace("runuser -u gate -- ", "")


class ResolveChangeStepTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        self.script = workflow_script()
        self.base_commit = self.commit({}, "base")
        self.publish_main()
        self.invocations = 0

    def commit(self, files: dict[str, str], message: str) -> str:
        for relative, content in files.items():
            self.add_file(relative, content)
        self.commit_all(message)
        return self.git("rev-parse", "HEAD").stdout.strip()

    def publish_main(self) -> None:
        origin = self.base / "origin.git"
        if not origin.exists():
            self.git("init", "--bare", "-q", str(origin))
            self.git("remote", "add", "origin", str(origin))
        self.git("push", "-q", "origin", "main:main")

    def run_step(
        self,
        *,
        event: str,
        sha: str,
        before: str | None = None,
    ) -> tuple[subprocess.CompletedProcess[str], str | None]:
        self.invocations += 1
        env_file = self.base / f"github-env-{self.invocations}"
        env_file.touch()
        env = self.env({
            "GITHUB_EVENT_NAME": event,
            "GITHUB_SHA": sha,
            "GITHUB_ENV": str(env_file),
            "DEFAULT_BRANCH": "main",
        })
        env.pop("BEFORE", None)
        if before is not None:
            env["BEFORE"] = before
        result = subprocess.run(
            ["bash", "-e", "-c", self.script],
            cwd=self.repo,
            env=env,
            capture_output=True,
            text=True,
        )
        return result, self.written_base(env_file)

    def written_base(self, path: Path) -> str | None:
        if not path.exists():
            return None
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.startswith("JUDGED_COMMIT="):
                return line.split("=", 1)[1]
        return None

    def test_a_push_uses_the_first_parent(self) -> None:
        self.git("branch", "topic")
        first_parent = self.commit({"pkg/first.py": "VALUE = 1\n"}, "first parent")
        self.git("checkout", "-q", "topic")
        self.commit({"pkg/second.py": "VALUE = 2\n"}, "second parent")
        self.git("checkout", "-q", "main")
        self.git("merge", "-q", "--no-ff", "-m", "merge topic", "topic")
        tip = self.git("rev-parse", "HEAD").stdout.strip()
        for before in (None, self.base_commit):
            with self.subTest(before=before):
                result, written = self.run_step(event="push", sha=tip, before=before)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(written, first_parent)

    def test_a_push_of_a_root_commit_fails_and_names_it(self) -> None:
        result, written = self.run_step(event="push", sha=self.base_commit, before="0" * 40)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIsNone(written)
        self.assertIn(self.base_commit, result.stderr)

    def test_a_manual_run_without_a_before_uses_the_merge_base(self) -> None:
        tip = self.commit({"pkg/change.py": "VALUE = 1\n"}, "change")
        result, written = self.run_step(event="workflow_dispatch", sha=tip)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(written, self.base_commit)

    def test_a_manual_run_on_a_branch_named_none_uses_the_merge_base(self) -> None:
        tip = self.commit({"pkg/change.py": "VALUE = 1\n"}, "change")
        self.git("checkout", "-q", "-b", "none")
        expected = self.git("merge-base", "HEAD", "origin/main").stdout.strip()
        result, written = self.run_step(event="workflow_dispatch", sha=tip)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(written, expected)
        self.assertNotEqual(written, self.git("rev-parse", "HEAD").stdout.strip())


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
        shared = {
            "Assert runtime versions",
            "Create unprivileged user",
            "Restore pinned tools",
            "Set checkout and cache permissions",
            "Fetch pinned tools",
        }
        for job_name in ("check", "mutation"):
            with self.subTest(job=job_name):
                steps = report_rows(report_object(jobs, job_name), "steps")
                by_name = {report_text(step.get("name", "")): step for step in steps}
                self.assertTrue(shared.issubset(by_name))
                self.assertIn(
                    "emacs --version",
                    report_text(by_name["Assert runtime versions"], "run"),
                )
                self.assertIn(
                    "python3 --version",
                    report_text(by_name["Assert runtime versions"], "run"),
                )
                self.assertTrue(report_text(by_name[""], "uses").startswith("actions/checkout@"))
                self.assertTrue(
                    report_text(by_name["Restore pinned tools"], "uses").startswith("actions/cache@"),
                )
                self.assertIn(
                    "chown -R gate:gate",
                    report_text(by_name["Set checkout and cache permissions"], "run"),
                )
                self.assertEqual(
                    report_text(by_name["Fetch pinned tools"], "run"),
                    'runuser -u gate -- python3 -I -B "$GITHUB_WORKSPACE/qg.py" tools fetch',
                )
        self.assertEqual(
            report_object(jobs, "mutation").get("if"),
            "github.event_name == 'workflow_dispatch'",
        )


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
    tracked = files.run_git(
        GATE, ["ls-files", "-z", "Makefile", ".github/workflows"], "tracked gate entry discovery",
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
            "PATH": os.pathsep.join([str(self.base), os.environ["PATH"]]),
            "JUDGED_COMMIT": "fixture-event-base",
            "GITHUB_WORKSPACE": str(self.repo),
        })
        for name in ("DIFF_BASE", "MAKEFLAGS", "MFLAGS", "MAKEOVERRIDES", "BASE_CHECKOUT"):
            environment.pop(name, None)
        if base_checkout:
            environment["BASE_CHECKOUT"] = str(self.base / "trusted checkout")
        result = subprocess.run(
            command, cwd=self.repo, env=environment,
            capture_output=True, text=True, timeout=15,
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

    def test_both_events_invoke_one_full_check_with_the_judged_base(self) -> None:
        workflow_steps = report_rows(load_workflow(WORKFLOW), "jobs", "check", "steps")
        checkout = next(step for step in workflow_steps
                        if report_text(step.get("uses", "")).startswith("actions/checkout@"))
        self.assertEqual(
            report_object(checkout, "with").get("persist-credentials"),
            "${{ github.event_name != 'push' }}",
        )
        steps = {report_text(step, "name"): step for step in workflow_steps if "name" in step}
        self.assertNotIn("BEFORE", report_object(steps[STEP], "env"))
        self.assertIn("Run the full check", steps)
        full = steps["Run the full check"]
        self.assertNotIn("if", full)
        script = report_text(full, "run")
        self.assertIn('make -k check DIFF_BASE="$JUDGED_COMMIT"', script)
        for event in ("push", "workflow_dispatch"):
            with self.subTest(event=event):
                [invocation] = self._capture_invocation("Run the full check", script, base_checkout=False)
                self.assertEqual(
                    invocation["argv"],
                    [
                        "-I", "qg.py", "check", "--full", "--diff-base", "fixture-event-base",
                        "--json", "--map", "/dev/null",
                    ],
                )
                self.assertEqual(invocation["user"], "gate")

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
                    self.assertEqual(argv[argv.index("--diff-base") + 1], "fixture-event-base")
                    if entry.startswith(".github/workflows/"):
                        self.assertEqual(row["user"], "gate")
        self.assertFalse(errors, "\n".join(errors))


if __name__ == "__main__":
    unittest.main()
