"""Run the README example against a small Python application."""
from __future__ import annotations

import re
import shlex
import subprocess
from textwrap import dedent

from support import GATE, FixtureCase, output

__all__ = ()


class QuickStartTests(FixtureCase):
    enforce_profile = True

    def test_quick_start_names_the_required_git_option(self) -> None:
        readme = (GATE / "README.md").read_text(encoding="utf-8")
        requirements = next(line for line in readme.splitlines() if line.startswith("You need "))
        self.assertIn("Git with `--attr-source`", requirements)
        self.assertEqual(readme.count("--attr-source"), 1)

    def test_readme_quick_start_runs_in_a_small_repository(self) -> None:
        readme = (GATE / "README.md").read_text(encoding="utf-8")
        section = readme.partition("## Quick start")[2].partition("\n## ")[0]
        examples = re.findall(r"(?m)^    .+(?:\n(?:    .*|$))*", section)
        self.assertEqual(len(examples), 3, "Quick start needs installation, policy and a check")
        install, policy, check = map(dedent, examples)
        submodule, fetch = install.splitlines()
        self.add_file("a.py", '"""Print a greeting."""\nprint("Hello")\n')
        self.add_file("tests/test_greeting.py", '''"""Check the greeting."""
import io
import runpy
import unittest
from contextlib import redirect_stdout


class GreetingTests(unittest.TestCase):
    """Exercise the program."""

    def test_greeting(self) -> None:
        """Check the message a visitor sees."""
        with redirect_stdout(io.StringIO()) as stream:
            runpy.run_path("a.py")
        self.assertEqual(stream.getvalue(), "Hello\\n")
''')
        self.commit_all()
        source = self.fixture_gate()
        for args in (("init", "-q"), ("add", "-A"), ("commit", "-qm", "gate")):
            self.git("-C", str(source), *args)
        git, *arguments = shlex.split(submodule)
        self.assertEqual(git, "git")
        self.git(
            "-c", "protocol.allow=never", "-c", "protocol.file.allow=always",
            "-c", f"url.{source}.insteadOf=https://github.com/jzmyres/code-quality-gate.git",
            *arguments,
        )
        environment = self.default_tool_env()

        def run(command: str) -> str:
            result = subprocess.run(
                shlex.split(command), cwd=self.repo, env=environment, capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 0, output(result))
            return result.stdout

        run(fetch)
        self.write_config(policy)
        self.assertIn("check: passed", run(check))
