"""Exercise the installed pre-push hook against disposable Git repositories."""
import subprocess
from typing import override

from support import GATE, FixtureCase, inheriting, output, search_path

__all__ = ()


class PrePushTests(FixtureCase):
    @override
    def setUp(self) -> None:
        super().setUp()
        self.add_file("qg.py", 'raise SystemExit("fixture base judge was called")\n')
        self.commit_all("base")
        self.origin = self.base / "origin.git"
        self.git("init", "--bare", "-q", str(self.origin))
        self.git("remote", "add", "origin", str(self.origin))
        self.git("push", "-q", "origin", "main")
        self.git("config", "core.hooksPath", str(GATE / "scripts"))
        make = self.home / "make"
        make.write_text(
            '#!/bin/sh\nset -e\ngit rev-parse HEAD\nprintf "%s\\n" "$@"\nexit "$FIXTURE_MAKE_STATUS"\n',
            encoding="utf-8",
        )
        make.chmod(0o700)

    def push(self, *refs: str, check_status: int = 0) -> subprocess.CompletedProcess[str]:
        environment = self.env({
            "PATH": search_path(self.home),
            "FIXTURE_MAKE_STATUS": str(check_status),
        })
        return subprocess.run(
            inheriting(["git", "push", "origin", *refs], environment),
            cwd=self.repo, capture_output=True, text=True,
        )

    def test_main_push_runs_candidate_check_with_the_advertised_base(self) -> None:
        old_tracking = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("README.md", "# remote advances\n")
        self.commit_all("advance remote main")
        self.git("-c", "core.hooksPath=/dev/null", "push", "-q", "origin", "main", "HEAD:refs/heads/obsolete")
        base = self.git("rev-parse", "HEAD").stdout.strip()
        self.git("update-ref", "refs/remotes/origin/main", old_tracking)
        self.add_file("qg.py", "# candidate changes the judge\n")
        self.commit_all("change the judge")
        candidate = self.git("rev-parse", "HEAD").stdout.strip()

        result = self.push("main", ":refs/heads/obsolete")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(result.stdout.splitlines(), [candidate, "-k", "check", f"DIFF_BASE={base}"])
        self.assertEqual(self.git("ls-remote", "origin", "refs/heads/obsolete").stdout, "")

    def test_push_checks_the_named_commit_with_uncommitted_changes_present(self) -> None:
        base = self.git("rev-parse", "refs/remotes/origin/main").stdout.strip()
        self.git("checkout", "-qb", "feature")
        self.add_file("a.py", "# committed change\n")
        self.commit_all("consumer change")
        candidate = self.git("rev-parse", "HEAD").stdout.strip()
        self.git("checkout", "-q", "main")
        self.add_file("a.py", "# uncommitted change\n")

        result = self.push("feature")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(result.stdout.splitlines(), [candidate, "-k", "check", f"DIFF_BASE={base}"])
        self.assertEqual(self.read_file("a.py"), "# uncommitted change\n")
        self.assertEqual(self.git("worktree", "list", "--porcelain").stdout.count("worktree "), 1)

    def test_push_without_a_remote_tracking_main_fails(self) -> None:
        self.git("update-ref", "-d", "refs/remotes/origin/main")
        self.git("checkout", "-qb", "feature")
        result = self.push("feature")
        self.assertEqual(result.returncode, 1, output(result))
        self.assertIn("missing base commit at refs/remotes/origin/main", result.stderr)

    def test_a_failing_candidate_check_refuses_the_push_and_removes_the_worktree(self) -> None:
        base = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("a.py", "# candidate change\n")
        self.commit_all("candidate")
        candidate = self.git("rev-parse", "HEAD").stdout.strip()

        result = self.push("main", check_status=2)
        self.assertEqual(result.returncode, 1, output(result))
        self.assertEqual(result.stdout.splitlines(), [candidate, "-k", "check", f"DIFF_BASE={base}"])
        self.assertEqual(self.git("ls-remote", "origin", "refs/heads/main").stdout.strip(),
                         f"{base}\trefs/heads/main")
        self.assertEqual(self.git("worktree", "list", "--porcelain").stdout.count("worktree "), 1)
