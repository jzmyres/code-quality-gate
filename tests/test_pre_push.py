"""Exercise the installed pre-push hook against disposable Git repositories."""
import shutil
import subprocess
import sys

from support import BASE_CONFIG, GATE, FixtureCase, output

__all__ = ()


class PrePushTests(FixtureCase):
    def setUp(self) -> None:
        super().setUp()
        gate = self.fixture_gate()
        shutil.copytree(gate / "quality_gate", self.repo / "quality_gate")
        for name in ("qg.py", "tools.lock.toml"):
            shutil.copy2(gate / name, self.repo / name)
        self.policy = BASE_CONFIG + (
            '\n[[rule]]\npattern = "*.el"\nclass = "python"\nreason = "fixture gate source"\n'
            '\n[[rule]]\npattern = "quality_gate/shell_trace.sh"\nclass = "python"\n'
            'reason = "fixture gate Bash startup helper"\n'
        )
        smoke = "print(int(__import__('pathlib').Path('a.py').read_text().startswith('# pass')))"
        self.write_config(self.policy.replace("print(1)", smoke))
        self.commit_all("base policy rejects the smoke check")
        self.origin = self.base / "origin.git"
        self.git("init", "--bare", "-q", str(self.origin))
        self.git("remote", "add", "origin", str(self.origin))
        self.git("push", "-q", "origin", "main")
        self.git("config", "core.hooksPath", str(GATE / "scripts"))

    def push(self, ref: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", "push", "origin", ref],
            cwd=self.repo, env=self.default_tool_env(), capture_output=True, text=True, timeout=30,
        )

    def test_push_refuses_a_commit_that_weakens_its_own_policy(self) -> None:
        self.write_config(self.policy)
        self.commit_all("candidate replaces the failing check with a passing check")
        result = subprocess.run(
            [sys.executable, "-I", "qg.py", "check", "--full"],
            cwd=self.repo, env=self.env(), capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0, output(result))

        result = self.push("main")
        self.assertEqual(result.returncode, 1, output(result))
        self.assertIn("quality-gate.toml", result.stderr)
        self.assertIn("blocked", result.stderr)

    def test_push_checks_the_named_commit_with_uncommitted_changes_present(self) -> None:
        self.git("checkout", "-qb", "feature")
        self.add_file("a.py", "# pass\n")
        self.commit_all("candidate satisfies the base smoke check")
        self.git("checkout", "-q", "main")
        self.write_config(self.policy)

        result = self.push("feature")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(self.config_path.read_text(encoding="utf-8"), self.policy)
        self.assertEqual(self.git("worktree", "list", "--porcelain").stdout.count("worktree "), 1)

    def test_push_without_a_remote_tracking_main_fails(self) -> None:
        self.git("update-ref", "-d", "refs/remotes/origin/main")
        self.git("checkout", "-qb", "feature")
        result = self.push("feature")
        self.assertEqual(result.returncode, 1, output(result))
        self.assertIn("missing base commit at refs/remotes/origin/main", result.stderr)

    def test_push_runs_the_base_shard_runner(self) -> None:
        run = '"{python}", "quality_gate/test_shards.py", "-s", "tests"'
        self.write_config(
            self.policy.replace('adapter = "command"', 'adapter = "python_tests"')
            .replace('"python3", "-c", "print(1)"', run)
            .replace(r"(\d+)", r"^Ran (\d+) tests? in")
        )
        self.add_file(
            "tests/test_example.py",
            "from unittest import TestCase\n\n"
            "class Example(TestCase):\n"
            "    def test_passes(self):\n"
            "        pass\n",
        )
        self.commit_all("base uses the bundled shard runner")
        self.git("-c", "core.hooksPath=/dev/null", "push", "-q", "origin", "main")
        self.git("checkout", "-qb", "feature")
        self.add_file("quality_gate/test_shards.py", "raise SystemExit('candidate shard runner executed')\n")
        self.commit_all("candidate replaces its copy of the shard runner")

        result = self.push("feature")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn("smoke: passed (1 tests", result.stdout)
