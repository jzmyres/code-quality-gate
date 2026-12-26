"""Accept clean repositories of one language and of several under the whole standard profile."""
from __future__ import annotations

import subprocess
import tempfile
import unittest
from dataclasses import dataclass
from pathlib import Path

from support import GATE, FixtureCase, output, report_rows, report_strings

from quality_gate import adapters, languages, tools
from quality_gate.files import SourceLanguage

__all__ = ()


@dataclass(frozen=True)
class _Sources:
    """Give one language's clean files, its suite runner and the options only it needs."""

    suffix: str
    files: dict[str, str]
    suite: str
    policy: str = ""


SOURCES: dict[str, _Sources] = {
    SourceLanguage.PYTHON: _Sources(
        suffix="py",
        files={
            "src/greeting.py": (
                '"""Compose the greeting shown to a reader."""\n\n\n'
                "def greeting(reader: str) -> str:\n"
                '    """Address the named reader politely."""\n'
                '    return f"Hello, {reader}"\n'
            ),
            "src/welcome.py": (
                '"""Print the greeting for the default reader."""\n'
                "from greeting import greeting\n\n"
                'print(greeting("reader"))\n'
            ),
            "tests/test_programs.py": (
                '"""Run both programs as a reader does.\n\n'
                ">>> import runpy\n>>> import subprocess\n>>> import sys\n"
                '>>> sys.path.insert(0, "src")\n'
                '>>> _ = runpy.run_path("src/welcome.py")\n'
                "Hello, reader\n"
                '>>> hail = ["bash", "src/hail.sh"]\n'
                ">>> subprocess.run(hail, capture_output=True, text=True, check=True).stdout.strip()\n"
                "'Hello, reader'\n"
                '"""\n'
            ),
        },
        suite=(
            'run = ["{python}", "-m", "doctest", "-v", "tests/test_programs.py"]\n'
            'tests_pattern = "^(\\\\d+) passed"\n'
        ),
        policy='python_import_roots = ["src"]\n',
    ),
    SourceLanguage.LISP: _Sources(
        suffix="el",
        files={
            "src/salute.el": (
                ";;; salute.el --- Salute a reader  -*- lexical-binding: t; -*-\n\n"
                ";;; Commentary:\n\n;;; Code:\n\n"
                "(defun salute-reader ()\n"
                '  "Show the salute for the current reader."\n'
                '  (let ((name "reader")) (message "%s" (concat "Hello, " name))))\n\n'
                "(provide 'salute)\n"
                ";;; salute.el ends here\n"
            ),
            "src/salute-start.el": (
                ";;; salute-start.el --- Salute at startup  -*- lexical-binding: t; -*-\n\n"
                ";;; Commentary:\n\n;;; Code:\n\n"
                "(require 'salute)\n\n"
                "(salute-reader)\n\n"
                "(provide 'salute-start)\n"
                ";;; salute-start.el ends here\n"
            ),
            "tests/salute-tests.el": (
                ";;; salute-tests.el --- Test the salute  -*- lexical-binding: t; -*-\n\n"
                ";;; Commentary:\n\n;;; Code:\n\n"
                "(require 'ert)\n"
                "(require 'salute)\n\n"
                "(ert-deftest salute-names-the-reader ()\n"
                '  "Compare the text shown to the reader."\n'
                '  (should (equal (salute-reader) "Hello, reader")))\n\n'
                "(provide 'salute-tests)\n\n"
                "(ert-run-tests-batch-and-exit t)\n"
                ";;; salute-tests.el ends here\n"
            ),
        },
        suite='suite = "tests/salute-tests.el"\nload_path = ["src"]\n',
    ),
    SourceLanguage.BASH: _Sources(
        suffix="sh",
        files={
            "src/hail.sh": (
                "#!/bin/bash\nset -euo pipefail\n\n"
                "hail() {\n    local reader=\"$1\"\n    printf 'Hello, %s\\n' \"$reader\"\n}\n\n"
                "hail reader\n"
            ),
            "tests/suite.sh": (
                "#!/bin/bash\nset -euo pipefail\n\n"
                "[[ $(bash src/hail.sh) == 'Hello, reader' ]]\n"
                "printf 'Ran 1 test in 0.001s\\n'\n"
            ),
        },
        suite='run = ["bash", "tests/suite.sh"]\ntests_pattern = "^Ran (\\\\d+) tests? in"\n',
    ),
}

def _suite_check(language: str) -> str:
    runner = SourceLanguage.PYTHON if language == SourceLanguage.BASH else language
    return (
        f'\n[checks.tests-{language}]\nadapter = "tests"\n'
        f"[checks.tests-{language}.{runner}]\n{SOURCES[language].suite}"
    )


def policy_for(files: dict[str, str], selected: tuple[str, ...], suites: tuple[str, ...]) -> str:
    """Compose a policy that supplies only the settings the gate cannot know."""
    error_root = (
        '\n[api_shape]\nerror_root = "greeting.GreetingError"\n'
        if SourceLanguage.PYTHON in selected else ""
    )
    lint = (
        '\n[checks.lint]\nadapter = "lint"\nload_path = ["src"]\n'
        if SourceLanguage.LISP in selected else ""
    )
    return (
        "schema = 2\n" + "".join(SOURCES[name].policy for name in selected) + error_root
        + "".join(map(_suite_check, suites)) + lint
    )


UNREAD: dict[str, set[object]] = {
    SourceLanguage.LISP: {"types", "untyped_interior"},
    SourceLanguage.BASH: {
        "api_shape", "fails_first", "names", "speculative_generality", "types", "untyped_interior",
    },
}


_ISOLATED_PYTHON_FILES = {
    "greeting.py": (
        '"""Compose the greeting shown to a reader."""\n\n\n'
        "def greeting(reader: str) -> str:\n"
        '    """Address the named reader politely."""\n'
        '    return f"Hello, {reader}"\n'
    ),
    "welcome.py": (
        '"""Print the greeting for the default reader."""\n'
        "from greeting import greeting\n\n"
        'print(greeting("reader"))\n'
    ),
    "tests/test_greeting.py": (
        '"""Check the greeting shown to a reader."""\n'
        "import unittest\n\n"
        "from greeting import greeting\n\n\n"
        "class GreetingTests(unittest.TestCase):\n"
        '    """Check the greeting shown to a reader."""\n\n'
        "    def test_greets(self) -> None:\n"
        '        """Assert the greeting names its reader."""\n'
        '        self.assertEqual(greeting("friend"), "Hello, friend")\n'
    ),
    "ruff.toml": "line-length = 110\n",
}
_ISOLATED_PYTHON_POLICY = (
    "schema = 2\n\n"
    '[api_shape]\nerror_root = "greeting.GreetingError"\n\n'
    '[checks.tests]\nadapter = "tests"\n\n'
    "[checks.tests.python]\n"
    'run = ["{python}", "-m", "unittest", "discover", "-s", "tests"]\n'
    'tests_pattern = "^Ran (\\\\d+) tests? in"\n'
)


class AcceptanceTests(FixtureCase):
    enforce_profile = True

    def _unmeasured_in(
        self, document: dict[str, object], selected: tuple[str, ...],
    ) -> dict[str, set[object]]:
        measured = {
            (row["rule"], row["language"]) for row in report_rows(document, "ledger")
            if row["status"] == "measured"
        }
        read_by_language = {
            name for name, adapter in adapters.ADAPTERS.items()
            if adapter.profile_rule.required and adapter.profile_rule.driver is not None
        }
        return {
            language: {rule for rule in read_by_language if (rule, language) not in measured}
            for language in selected
        }

    def _isolated_acceptance(self, requested: str, *, with_base: bool) -> dict[str, set[object]]:
        records = languages.Languages(adapters.language_drivers()).profiled()
        cases: dict[str | None, tuple[dict[str, str], str]] = {
            SourceLanguage.PYTHON: (_ISOLATED_PYTHON_FILES, _ISOLATED_PYTHON_POLICY),
            SourceLanguage.LISP: (
                SOURCES[SourceLanguage.LISP].files,
                policy_for(
                    SOURCES[SourceLanguage.LISP].files,
                    (SourceLanguage.LISP,),
                    (SourceLanguage.LISP,),
                ),
            ),
            SourceLanguage.BASH: (
                SOURCES[SourceLanguage.BASH].files,
                policy_for(
                    SOURCES[SourceLanguage.BASH].files,
                    (SourceLanguage.BASH,),
                    (SourceLanguage.BASH,),
                ),
            ),
            None: (
                {"README.md": "# Fixture\n", "GUIDE.adoc": "= Guide\n"},
                "schema = 2\n",
            ),
        }
        self.assertEqual(set(cases) - {None}, set(records))
        pinned = set(tools.load_tools(GATE / "tools.lock.toml"))
        requested_document: dict[str, object] | None = None
        for language in (*records, None):
            with self.subTest(language=language or "documents", base=with_base):
                files, policy = cases[language]
                if language == SourceLanguage.PYTHON:
                    self.accept_types_of(sorted(path for path in files if path.endswith(".py")))
                own = set(records[language].programs) if language is not None else set()
                other = {
                    program for name, record in records.items()
                    if name != language for program in record.programs
                } - own
                others_pinned = sorted(other.intersection(pinned))
                own_path = sorted(own.difference(pinned))
                tools_dir = self.restricted_tools(
                    *(name for name in sorted(pinned) if name not in others_pinned)
                )
                self.use_tool_cache(tools_dir)
                environment = {"PATH": self.restricted_path("git", "python3", *own_path)}
                with tempfile.TemporaryDirectory(prefix="qg-isolated-", dir=self.base) as directory:
                    repo = Path(directory) / "repo"
                    repo.mkdir()
                    for relative, content in files.items():
                        target = repo / relative
                        target.parent.mkdir(parents=True, exist_ok=True)
                        target.write_text(content, encoding="utf-8")
                    (repo / "quality-gate.toml").write_text(policy, encoding="utf-8")
                    subprocess.run(
                        ["git", "init", "-q", "-b", "main"], cwd=repo, env=self.env(),
                        check=True, capture_output=True,
                    )
                    for command in (
                        ["git", "add", "-A"],
                        ["git", "-c", "user.name=probe", "-c", "user.email=probe@example.invalid",
                         "commit", "-q", "-m", "base"],
                    ):
                        subprocess.run(command, cwd=repo, env=self.env(), check=True, capture_output=True)
                    extra = ("--diff-base", "HEAD") if with_base else ()
                    result = self.run_qg(
                        "check", "--json", "--full", *extra, env=environment, cwd=repo, repo=repo,
                    )
                    document = self.parse_json(result)
                    self.assertEqual(result.returncode, 0, output(result))
                    self.assertEqual(document["decision"], "accepted", output(result))
                    self.assertNotIn("Traceback", result.stderr)
                    if language is None:
                        clones = self.check_by_id(document, "clones")
                        self.assertEqual(clones["outcome"], "not_applicable")
                        self.assertNotIn("clones/clone", report_strings(document, "rules", "ran"))
                    if language == requested:
                        requested_document = document
        assert requested_document is not None
        return self._unmeasured_in(requested_document, (requested,))

    def unmeasured_rules(
        self, selected: tuple[str, ...], suites: tuple[str, ...], files: dict[str, str],
    ) -> dict[str, set[object]]:
        """Accept clean files under the whole profile and name the required rules that measure no code."""
        if selected == (SourceLanguage.LISP,):
            return self._isolated_acceptance(SourceLanguage.LISP, with_base=True)
        if selected == (SourceLanguage.BASH,):
            return self._isolated_acceptance(SourceLanguage.BASH, with_base=False)
        (self.repo / "a.py").unlink()
        self.add_file("ruff.toml", "line-length = 110\n")
        for path, content in files.items():
            self.add_file(path, content)
        self.write_config(policy_for(files, selected, suites))
        self.commit_all()
        result, document = self.run_json("--full", "--diff-base", "HEAD", env=self.default_tool_env())
        refused = [
            (row["id"], row["reason"]) for row in report_rows(document, "checks") if not row["satisfied"]
        ]
        self.assertEqual((refused, document["decision"]), ([], "accepted"), result.stderr)
        self.assertEqual(result.returncode, 0, result.stderr)
        return self._unmeasured_in(document, selected)

    def test_a_clean_lisp_repository_leaves_only_the_rules_without_a_reader(self) -> None:
        selected = (SourceLanguage.LISP,)
        unmeasured = self.unmeasured_rules(selected, selected, SOURCES[SourceLanguage.LISP].files)
        self.assertEqual(unmeasured, {SourceLanguage.LISP: UNREAD[SourceLanguage.LISP]})

    def test_a_clean_bash_repository_leaves_only_the_rules_without_a_reader(self) -> None:
        selected = (SourceLanguage.BASH,)
        unmeasured = self.unmeasured_rules(selected, selected, SOURCES[SourceLanguage.BASH].files)
        self.assertEqual(unmeasured, {SourceLanguage.BASH: UNREAD[SourceLanguage.BASH]})

    def test_a_clean_mixed_repository_leaves_only_the_rules_without_a_reader(self) -> None:
        files = {
            **SOURCES[SourceLanguage.PYTHON].files,
            "src/hail.sh": SOURCES[SourceLanguage.BASH].files["src/hail.sh"],
        }
        self.accept_types_of(sorted(SOURCES[SourceLanguage.PYTHON].files))
        selected = (SourceLanguage.PYTHON, SourceLanguage.BASH)
        unmeasured = self.unmeasured_rules(selected, (SourceLanguage.PYTHON,), files)
        self.assertEqual(
            unmeasured, {SourceLanguage.PYTHON: set(), SourceLanguage.BASH: UNREAD[SourceLanguage.BASH]},
        )


if __name__ == "__main__":
    unittest.main()
