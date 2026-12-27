"""Judge working trees and committed changes through the public command."""
from pathlib import Path
from unittest import mock

from support import FixtureCase, fixture_context, output, report_rows

from quality_gate import runner
from quality_gate.payload import payload_digest


class ChangeTests(FixtureCase):
    """Check how the gate selects a base and detects regressions in each static check."""

    def setUp(self) -> None:
        """Declare the static readers used in this isolated policy."""
        super().setUp()
        self.write_config(self.read_file("quality-gate.toml") + """
[checks.change]
adapter = "change"

[checks.shape]
adapter = "shape"

[checks.unused]
adapter = "unused"
""")

    def test_reuse_static_results(self) -> None:
        """Run each candidate reader once even when change is selected first."""
        self.add_file("a.py", "print(1)\n")
        self.commit_all()
        check, _ = self.run_json("--only", "change", "shape", "unused", "--diff-base", "HEAD")
        self.assertEqual(check.returncode, 0, output(check))
        self.assertEqual(output(check).count("check: unused (unused)"), 1)
        check, _ = self.run_json("--only", "change", "--diff-base", "HEAD")
        self.assertIn("change: candidate unused finished", check.stderr)

    def test_base_history_reads_share_one_checkout_digest(self) -> None:
        """History reads on the same base must pay for its contents only once."""
        self.add_file("entry.py", "def abandoned(): return 1\n")
        self.commit_all()
        self.add_file("entry.py", "def abandoned(): return 2\n")
        counts = self.base / "checkout-reads"

        def record(root: Path) -> str:
            if (root / "entry.py").is_file() and root != self.repo:
                with counts.open("a") as stream:
                    print("scan", file=stream)
            return payload_digest(root)

        with mock.patch.object(runner, "payload_digest", record):
            result, _ = self.run_json("--only", "change", "--diff-base", "HEAD")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertEqual(counts.read_text().splitlines(), ["scan"])

    def test_dynamic_sites(self) -> None:
        """Count gaps independently of their location and of unused definitions."""
        self.add_file("a.py", "def dormant(): return 1\nexec(input())\n")
        self.commit_all()
        self.add_file("a.py", "exec(input())\n")
        clean, _ = self.run_json("--only", "change", "--diff-base", "HEAD")
        self.assertEqual(clean.returncode, 0, output(clean))
        self.add_file("a.py", "exec(input())\nexec(input())\n")
        worse, _ = self.run_json("--only", "change", "--diff-base", "HEAD")
        self.assertEqual(worse.returncode, 1, output(worse))
        self.assertIn("unmeasured sites 1 -> 2", worse.stdout)

    def test_growth_and_dead_code(self) -> None:
        """Accept deletion and tested growth while rejecting more dead code."""
        self.add_file("a.py", "def dormant(): return 1\n")
        self.commit_all()
        self.git("switch", "-c", "topic")
        self.add_file("a.py", "print('hello')\n")
        self.commit_all("fix (remove dormant code)")
        result, _ = self.run_json("--only", "change")
        self.assertEqual(result.returncode, 0, output(result))
        self.add_file("a.py", "def double(x): return x * 2\nprint(double(3))\n")
        self.add_file(
            "tests/test_double.py",
            "from a import double\n\ndef test_double():\n    assert double(3) == 6\n",
        )
        result, _ = self.run_json("--only", "change", "--diff-base", "HEAD")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn("complexity", result.stdout)
        self.assertIn("lines", result.stdout)
        self.add_file("a.py", "def lost(): return 1\ndef forgotten(): return 2\n")
        self.commit_all("feat (add output)")
        result, _ = self.run_json("--only", "change")
        self.assertIn("change/findings", result.stdout)
        self.assertIn("unused", result.stdout)

    def test_missing_inputs(self) -> None:
        """Missing history and malformed code cannot pass."""
        self.assertIn("--diff-base", output(self.run_qg("check", "--only", "change")))
        self.commit_all()
        self.add_file("a.py", "def broken(\n")
        result, _ = self.run_json("--only", "change", "--diff-base", "HEAD")
        self.assertNotEqual(result.returncode, 0)

    def test_remote_without_head(self) -> None:
        """Require a remote branch and use its history when fetch omitted the HEAD alias."""
        self.commit_all()
        self.git("remote", "add", "origin", ".")
        missing = self.run_qg("check", "--only", "shape")
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn("cannot resolve the default branch base", output(missing))
        self.add_file("a.py", "def extra(): return 3\n")
        self.commit_all("refactor (extract extra)")
        for branch in ("master", "main"):
            reference = f"refs/remotes/origin/{branch}"
            self.git("update-ref", reference, "HEAD^")
            result, doc = self.run_json("--only", "shape")
            self.assertIn(reference, result.stdout)
            check = self.check_by_id(doc, "shape")
            self.assertEqual(report_rows(check, "measurement", "refactor_commits")[0]["status"], "fail")

    def test_default_range(self) -> None:
        """Reject a refactor that raises complexity since the branch forked from main."""
        self.commit_all()
        self.git("switch", "-c", "topic")
        self.add_file("a.py", "def extra(): return 3\n")
        self.commit_all("refactor (extract extra)")
        result, _ = self.run_json("--only", "shape")
        self.assertIn("shape/RC", result.stdout)

    def test_intermediate(self) -> None:
        """A transient name is evidence only on a newly added literal line."""
        self.add_file("app.py", "print('gone.txt')\n")
        self.commit_all()
        self.git("switch", "-c", "topic")
        temporary = self.add_file("gone.txt", "staging\n")
        self.commit_all("feat (stage a file)")
        temporary.unlink()
        self.commit_all("fix (remove staging file)")
        clean, _ = self.run_json("--only", "change")
        self.assertEqual(clean.returncode, 0, output(clean))
        self.add_file("app.py", "print('gone.txt')\nprint('gone.txt')\n")
        result, _ = self.run_json("--only", "change")
        self.assertIn("change/intermediate", result.stdout)

    def test_repeated_intermediate_occurrences(self) -> None:
        """Keep identical obsolete literals at different sites without repeating a location."""
        self.add_file("live.py", "print('before')\n")
        self.commit_all()
        obsolete = self.add_file("cache.txt", "obsolete\n")
        self.commit_all("feat (add temporary cache)")
        obsolete.unlink()
        self.add_file("live.py", "print('cache.txt', 'cache.txt')\nprint('cache.txt')\n")
        result, doc = self.run_json("--only", "change", "--diff-base", "HEAD^")
        self.assertEqual(result.returncode, 1, output(result))
        verdict = self.check_by_id(doc, "change")
        self.assertEqual(len(report_rows(verdict, "findings")), 2)

    def test_added_literals(self) -> None:
        """Select only added production literals for the intermediate reference check."""
        from quality_gate import shape

        self.add_file("live.py", "print('before')\n")
        self.commit_all()
        self.add_file("live.py", "print('before')\nprint('after')\n")
        self.add_file("tests/test_text.py", "print('fixture')\n")
        clean, _ = self.run_json("--only", "change", "--diff-base", "HEAD")
        self.assertEqual(clean.returncode, 0, output(clean))
        context = fixture_context(root=self.repo)
        context.inventory_files.extend(["live.py", "tests/test_text.py"])
        context.classes.update({"live.py": "python", "tests/test_text.py": "python-test"})
        self.assertEqual(list(shape.added_literals(context, "HEAD")), [("live.py", 2, "after")])

    def test_policy_cannot_relax_the_verdict(self) -> None:
        """Reject an attempted threshold instead of swallowing a regression."""
        self.commit_all()
        clean, _ = self.run_json("--only", "change")
        self.assertEqual(clean.returncode, 0, output(clean))
        policy = self.read_file("quality-gate.toml")
        self.write_config(policy.replace('[checks.change]', '[checks.change]\nthreshold = 5'))
        result, _ = self.run_json("--only", "change")
        self.assertNotEqual(result.returncode, 0, output(result))

    def test_more_dead_code_despite_simpler_calls(self) -> None:
        """Report a new unused definition even when a commit removes recursion."""
        self.add_file("a.py", "def recur(): return recur()\nrecur()\n")
        self.commit_all()
        self.add_file("a.py", "def obsolete(): return 1\n")
        self.commit_all("feat (simplify dispatch)")
        result, _ = self.run_json("--only", "change", "--diff-base", "HEAD^")
        self.assertIn("unused findings 0 -> 1", result.stdout)
