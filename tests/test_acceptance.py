"""Accept clean repositories of one language and of several under the whole standard profile."""
from __future__ import annotations

import unittest
from dataclasses import dataclass

from support import FixtureCase, report_rows

from quality_gate import adapters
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
                "(defun salute--text (reader)\n"
                '  "Return the salute that names READER."\n'
                '  (let ((name reader)) (concat "Hello, " name)))\n\n'
                "(defun salute-reader ()\n"
                '  "Show the salute for the current reader."\n'
                '  (message "%s" (salute--text "reader")))\n\n'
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
        if any(name in (SourceLanguage.PYTHON, SourceLanguage.LISP) for name in selected) else ""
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


class AcceptanceTests(FixtureCase):
    enforce_profile = True

    def unmeasured_rules(
        self, selected: tuple[str, ...], suites: tuple[str, ...], files: dict[str, str],
    ) -> dict[str, set[object]]:
        """Accept clean files under the whole profile and name the required rules that measure no code."""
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
