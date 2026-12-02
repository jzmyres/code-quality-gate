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
        before: str | None = None,
        pr_base: str | None = None,
    ) -> tuple[subprocess.CompletedProcess[str], str | None]:
        self.invocations += 1
        env_file = self.base / f"github-env-{self.invocations}"
        env_file.touch()
        env = self.env({
            "GITHUB_EVENT_NAME": event,
            "GITHUB_ENV": str(env_file),
            "GITHUB_BASE_REF": "main",
            "DEFAULT_BRANCH": "main",
        })
        if before is not None:
            env["BEFORE"] = before
        if pr_base is not None:
            env["PR_BASE_SHA"] = pr_base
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

    def test_a_push_with_an_existing_before_uses_it(self) -> None:
        self.commit({"pkg/change.py": "VALUE = 1\n"}, "change")
        result, written = self.run_step(
            event="push", before=self.base_commit
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(written, self.base_commit)

    def test_a_push_without_a_usable_before_fails_even_with_a_merge_base(self) -> None:
        self.commit({"pkg/change.py": "VALUE = 1\n"}, "change")
        for name, before in (
            ("unset", None),
            ("empty", ""),
            ("all zeros", "0" * 40),
            ("an old force-pushed commit", "a" * 40),
        ):
            with self.subTest(case=name):
                result, written = self.run_step(event="push", before=before)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIsNone(written)
                self.assertIn("no base commit for push", result.stderr)

    def test_a_manual_run_without_a_before_uses_the_merge_base(self) -> None:
        self.commit({"pkg/change.py": "VALUE = 1\n"}, "change")
        result, written = self.run_step(event="workflow_dispatch")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(written, self.base_commit)

    def test_a_manual_run_on_a_branch_named_none_uses_the_merge_base(self) -> None:
        self.commit({"pkg/change.py": "VALUE = 1\n"}, "change")
        self.git("checkout", "-q", "-b", "none")
        expected = self.git("merge-base", "HEAD", "origin/main").stdout.strip()
        result, written = self.run_step(event="workflow_dispatch")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(written, expected)
        self.assertNotEqual(written, self.git("rev-parse", "HEAD").stdout.strip())

    def test_a_pull_request_keeps_its_event_base_when_the_branch_moved(self) -> None:
        self.git("checkout", "-q", "-b", "feature")
        self.commit({"pkg/feature.py": "VALUE = 2\n"}, "feature")
        self.git("checkout", "-q", "main")
        moved = self.commit({"pkg/main.py": "VALUE = 3\n"}, "main moves")
        self.publish_main()
        self.git("checkout", "-q", "feature")
        self.assertNotEqual(moved, self.base_commit)
        result, written = self.run_step(
            event="pull_request", pr_base=self.base_commit
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(written, self.base_commit)

    def test_a_pull_request_base_missing_from_history_fails(self) -> None:
        self.git("checkout", "-q", "-b", "feature")
        self.commit({"pkg/feature.py": "VALUE = 2\n"}, "feature")
        result, written = self.run_step(
            event="pull_request", pr_base="a" * 40
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIsNone(written)
        self.assertIn("no base commit for pull_request", result.stderr)

    def test_a_pull_request_without_a_base_on_a_branch_named_none_fails(self) -> None:
        self.git("checkout", "-q", "-b", "none")
        self.commit({"pkg/none.py": "VALUE = 5\n"}, "none branch")
        for name, pr_base in (
            ("unset", None),
            ("empty", ""),
        ):
            with self.subTest(case=name):
                result, written = self.run_step(
                    event="pull_request", pr_base=pr_base
                )
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIsNone(written)
                self.assertIn("no base commit for pull_request", result.stderr)

    def test_the_base_checkout_contains_the_event_commit(self) -> None:
        self.commit({"README.md": "# candidate\n"}, "candidate changes a file")
        steps = report_rows(load_workflow(WORKFLOW), "jobs", "check", "steps")
        extract = next(step for step in steps if step.get("name") == "Extract the base checkout")
        env_file = self.base / "extract-env"
        result = subprocess.run(
            ["bash", "-eo", "pipefail", "-c", report_text(extract, "run").replace("runuser -u gate -- ", "")],
            cwd=self.repo, capture_output=True, text=True, timeout=15,
            env=self.env({
                "GITHUB_ENV": str(env_file),
                "JUDGED_COMMIT": self.base_commit,
                "RUNNER_TEMP": str(self.base),
            }),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        name, directory = env_file.read_text(encoding="utf-8").strip().split("=", 1)
        self.assertEqual(name, "BASE_CHECKOUT")
        base = Path(directory)
        self.assertFalse(base.is_relative_to(self.repo))
        self.assertEqual((base / "README.md").read_text(encoding="utf-8"), "# fixture\n")
        self.assertEqual(base.stat().st_mode & 0o222, 0)


class WorkflowTrustTests(unittest.TestCase):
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


_FULL_ENTRIES = {
    "Makefile:check",
    ".github/workflows/check.yml:Run the gate",
    ".github/workflows/check.yml:Run the self-check",
    ".github/workflows/check.yml:Run the approved judge",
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
                if _GATE_CHECK.search(recipe):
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
        self, entry: str, recipe: str, *make_args: str, base_checkout: bool = True,
    ) -> list[dict[str, object]]:
        gate = self.base / "python3"
        gate.write_text(
            f"#!{sys.executable}\n"
            "import json, os, sys\n"
            "from pathlib import Path\n"
            "if sys.argv[3:4] == ['map']:\n"
            "    print(Path(sys.argv[4]).read_text(), end='')\n"
            "print(json.dumps(dict(argv=sys.argv[1:], "
            "user=os.environ.get('CAPTURE_USER'), "
            "diff_base_exported='DIFF_BASE' in os.environ)))\n",
            encoding="utf-8",
        )
        gate.chmod(0o700)
        self.add_file("Makefile", (GATE / "Makefile").read_bytes())
        if entry.startswith("Makefile:"):
            command = ["make", "--no-print-directory", "check", f"PYTHON={gate}", *make_args]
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
        default, default_map = self._capture_invocation("Makefile:check", "")
        explicit, explicit_map = self._capture_invocation("Makefile:check", "", "DIFF_BASE=HEAD^{commit}")
        self.assertEqual(default["argv"], [*argv, "--json"])
        self.assertEqual(explicit["argv"], [*argv, "--diff-base", "HEAD^{commit}", "--json"])
        self.assertFalse(default["diff_base_exported"])
        self.assertFalse(explicit["diff_base_exported"])
        for projected in (default_map, explicit_map):
            command = report_array(projected, "argv")
            self.assertEqual(command[:3], ["-I", "qg.py", "map"])
            self.assertEqual(command[4:], ["--output", "/dev/null"])
            self.assertFalse(Path(report_text(command[3])).exists())

    def test_make_check_reports_map_refusal_and_preserves_check_failure(self) -> None:
        self.add_file("Makefile", (GATE / "Makefile").read_bytes())
        for check_status, make_args in (
            (0, ()),
            (0, (".SHELLFLAGS=-u -o pipefail -c",)),
            (1, ()),
        ):
            with self.subTest(check_status=check_status, make_args=make_args):
                stub = self.add_file(
                    "python-stub",
                    "#!/bin/sh\n"
                    'case "$3" in\n'
                    f"  check) echo '{{}}'; exit {check_status} ;;\n"
                    '  map) echo "map: refused fixture result" >&2; exit 2 ;;\n'
                    "  *) exit 99 ;;\n"
                    "esac\n",
                )
                stub.chmod(0o700)
                result = subprocess.run(
                    ["make", "--no-print-directory", "check", f"PYTHON={stub}", *make_args],
                    cwd=self.repo, env=self.env({"LC_ALL": "C", "MAKEFLAGS": "", "MFLAGS": ""}),
                    capture_output=True, text=True, timeout=15,
                )
                self.assertIn("map: refused fixture result", result.stderr)
                self.assertNotEqual(result.returncode, 0, result.stderr)
                self.assertIn(f"Error {check_status or 2}", result.stderr)

    def test_pull_request_invokes_the_base_program_and_policy(self) -> None:
        workflow = load_workflow(WORKFLOW)
        self.assertIn("pull_request", report_object(workflow, "on"))
        steps = report_rows(workflow, "jobs", "check", "steps")
        extract = next(step for step in steps if step.get("name") == "Extract the base checkout")
        trusted_step = next(step for step in steps if step.get("name") == "Run the gate")
        self.assertEqual(extract["if"], "github.event_name == 'pull_request'")
        self.assertEqual(trusted_step["if"], extract["if"])
        [invocation] = self._capture_invocation("Run the gate", report_text(trusted_step, "run"))
        base = self.base / "trusted checkout"
        self.assertEqual(invocation["argv"], [
            "-I", "-B", str(base / "qg.py"), "--repo", str(self.repo),
            "check", "--full", "--diff-base", "fixture-event-base", "--policy-from", str(base),
        ])

    def test_push_invokes_candidate_check_with_the_event_base(self) -> None:
        workflow_steps = report_rows(load_workflow(WORKFLOW), "jobs", "check", "steps")
        checkout = next(step for step in workflow_steps
                        if report_text(step.get("uses", "")).startswith("actions/checkout@"))
        self.assertEqual(
            report_object(checkout, "with").get("persist-credentials"),
            "${{ github.event_name != 'push' }}",
        )
        steps = {report_text(step, "name"): step for step in workflow_steps if "name" in step}
        self.assertEqual(report_text(steps[STEP], "env", "BEFORE"), "${{ github.event.before }}")
        self.assertIn("Run the approved judge", steps)
        approved = steps["Run the approved judge"]
        self.assertEqual(approved["if"], "github.event_name == 'push'")
        script = report_text(approved, "run")
        self.assertIn('make -k check DIFF_BASE="$JUDGED_COMMIT"', script)
        invocation, _ = self._capture_invocation("Run the approved judge", script, base_checkout=False)
        self.assertEqual(
            invocation["argv"],
            ["-I", "qg.py", "check", "--full", "--diff-base", "fixture-event-base", "--json"],
        )
        self.assertEqual(invocation["user"], "gate")

    def test_tools_fetch_uses_the_checkout_for_each_event(self) -> None:
        steps = report_rows(load_workflow(WORKFLOW), "jobs", "check", "steps")
        extract = next(step for step in steps if step.get("name") == "Extract the base checkout")
        fetch = next(step for step in steps if step.get("name") == "Fetch pinned tools")
        self.assertEqual(extract["if"], "github.event_name == 'pull_request'")
        self.assertLess(steps.index(extract), steps.index(fetch))
        self.assertNotIn("if", fetch)
        script = report_text(fetch, "run")
        for event, checkout in (
            ("pull_request", self.base / "trusted checkout"),
            ("push", self.repo),
            ("workflow_dispatch", self.repo),
        ):
            with self.subTest(event=event):
                [invocation] = self._capture_invocation(
                    "Fetch pinned tools", script, base_checkout=event == "pull_request",
                )
                self.assertEqual(invocation["argv"], ["-I", "-B", str(checkout / "qg.py"), "tools", "fetch"])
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
