"""The CI step that finds the base commit for every event."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

from support import GATE, FixtureCase
from quality_gate import files, runner


WORKFLOW = GATE / ".github" / "workflows" / "check.yml"
STEP = "      - name: Resolve the judged change"


def step_script(lines: list[str], step: str) -> str:
    start = lines.index(step)
    run_at = next(index for index in range(start + 1, len(lines)) if lines[index].startswith("        run:"))
    inline = lines[run_at].removeprefix("        run:").strip()
    if inline != "|":
        return inline + "\n"
    body: list[str] = []
    for line in lines[run_at + 1:]:
        if not line.startswith("          "):
            break
        body.append(line[10:])
    return "\n".join(body) + "\n"


def workflow_script() -> str:
    """Read the base step with the test's own user in place of the workflow user."""
    lines = WORKFLOW.read_text(encoding="utf-8").splitlines()
    return step_script(lines, STEP).replace("runuser -u gate -- ", "")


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
            if line.startswith("QG_DIFF_BASE="):
                return line.split("=", 1)[1]
        return None

    def test_a_push_with_an_existing_before_uses_it(self) -> None:
        self.commit({"pkg/change.py": "VALUE = 1\n"}, "change")
        result, written = self.run_step(
            event="push", before=self.base_commit
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(written, self.base_commit)

    def test_a_push_without_a_usable_before_uses_the_merge_base(self) -> None:
        self.commit({"pkg/change.py": "VALUE = 1\n"}, "change")
        expected = self.git("merge-base", "HEAD", "origin/main").stdout.strip()
        for name, before in (
            ("all zeros", "0" * 40),
            ("an old force-pushed commit", "a" * 40),
        ):
            with self.subTest(case=name):
                result, written = self.run_step(event="push", before=before)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(written, expected)

    def test_a_push_with_neither_lookup_succeeds_fails(self) -> None:
        self.git("checkout", "-q", "--orphan", "unrelated")
        self.commit({"pkg/other.py": "VALUE = 4\n"}, "unrelated")
        result, written = self.run_step(event="push", before="a" * 40)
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


if __name__ == "__main__":
    unittest.main()


_FULL_ENTRIES = {"Makefile:check", ".github/workflows/check.yml:Run the gate"}
_MAKE_CHECK = re.compile(r'(?:^|[\s;])make\s+(?:-[^\s]+\s+)*check(?:\s|$)')
_GATE_CHECK = re.compile(r'\bqg\.py\s+check(?:\s|$)')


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
            lines = (GATE / path).read_text(encoding="utf-8").splitlines()
            for line in lines:
                if line.startswith("      - name: "):
                    step = _script_if_present(lines, line)
                    if _GATE_CHECK.search(step) or _MAKE_CHECK.search(step):
                        entries[f"{path}:{line.split(': ', 1)[1]}"] = step
    return entries


def _script_if_present(lines: list[str], line: str) -> str:
    index = lines.index(line)
    body = []
    for current in lines[index + 1:]:
        if current.startswith("      - ") or (current and not current.startswith("        ")):
            break
        body.append(current)
    if not any(item.startswith("        run:") for item in body):
        return ""
    return step_script([line, *body], line)


class FullVerificationEntryTests(FixtureCase):
    def test_tracked_discovery_preserves_git_diagnostics(self):
        diagnostic = "fatal: injected workflow discovery failure"
        child = runner.RunResult(("git",), "completed", 128, stderr=diagnostic.encode())
        with mock.patch.object(files, "run", return_value=child):
            with self.assertRaisesRegex(files.GitInspectionError, diagnostic):
                _tracked_full_entries()

    def _capture_invocation(self, entry: str, recipe: str) -> list[dict]:
        gate = self.base / "capture-gate"
        gate.write_text(
            f"#!{sys.executable}\n"
            "import json, os, sys\n"
            "print(json.dumps(dict(argv=sys.argv[1:], base=os.environ.get('QG_DIFF_BASE'), "
            "user=os.environ.get('CAPTURE_USER'))))\n",
            encoding="utf-8",
        )
        gate.chmod(0o700)
        makefile = self.add_file("Makefile", (GATE / "Makefile").read_bytes())
        if entry.startswith("Makefile:"):
            self.assertRegex(recipe, r"^\$\(PYTHON\) [^\n;&|$]+\n$")
            command = ["make", "--no-print-directory", "-f", str(makefile), "check", f"PYTHON={gate}"]
        else:
            executable_lines = [line for line in recipe.splitlines() if line.strip()]
            self.assertEqual(len(executable_lines), 2, f"{entry}: unresolvable shell body")
            self.assertRegex(executable_lines[0], r"""^printf '[^']+' "\$QG_DIFF_BASE"$""")
            self.assertRegex(
                executable_lines[1],
                r'^runuser -u [\w-]+ -- env QG_DIFF_BASE="\$QG_DIFF_BASE" make [-\w ]+check$',
            )
            wrapper = (
                'runuser() { test "$1" = -u && test "$3" = -- || return 91; '
                'export CAPTURE_USER="$2"; shift 3; "$@"; }\n'
                'env() { export "$1"; shift; "$@"; }\n'
                'make() { command make --no-print-directory "$@" "PYTHON=$CAPTURE_GATE"; }\n'
            )
            command = ["/bin/bash", "-eu", "-c", wrapper + recipe]
        environment = self.env({"QG_DIFF_BASE": "fixture-event-base", "CAPTURE_GATE": str(gate)})
        result = subprocess.run(
            command, cwd=self.repo, env=environment,
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(result.returncode, 0, f"{entry}: {result.stdout}{result.stderr}")
        return [json.loads(line) for line in result.stdout.splitlines() if line.startswith("{")]

    def test_tracked_full_verification_entries_capture_explicit_full(self):
        discovered = _tracked_full_entries()
        missing = sorted(_FULL_ENTRIES - discovered.keys())
        extra = sorted(discovered.keys() - _FULL_ENTRIES)
        errors = [
            *(f"{entry}: no mapped assertion" for entry in extra),
            *(f"{entry}: invocation could not be discovered" for entry in missing),
        ]
        for entry in sorted(discovered.keys() & _FULL_ENTRIES):
            with self.subTest(entry=entry):
                captured = self._capture_invocation(entry, discovered[entry])
                self.assertTrue(captured, f"{entry}: gate invocation did not resolve")
                for row in captured:
                    self.assertIn("--full", row["argv"], f"{entry}: missing --full in {row['argv']}")
                    self.assertIn("check", row["argv"], entry)
                    self.assertEqual(row["base"], "fixture-event-base")
                    if entry.endswith(":Run the gate"):
                        self.assertEqual(row["user"], "gate")
        self.assertFalse(errors, "\n".join(errors))
