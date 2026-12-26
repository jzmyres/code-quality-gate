"""Accept clean repositories of one language and of several under the whole standard profile."""
from __future__ import annotations

import unittest
from dataclasses import dataclass

from support import FixtureCase, output, report_rows, report_strings

from quality_gate import adapters, elisp, shell_lint, tools
from quality_gate.files import SourceLanguage

__all__ = ()


@dataclass(frozen=True)
class _Sources:
    """Give one language's clean files, its suite runner and the options only it needs."""

    programs: tuple[str, ...]
    files: dict[str, str]
    suite: str
    policy: str = ""


SOURCES: dict[str, _Sources] = {
    SourceLanguage.PYTHON: _Sources(
        programs=SourceLanguage.PYTHON.tool_pins,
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
        programs=(elisp.BATCH_PREFIX[0],),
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
        programs=(SourceLanguage.BASH.value, shell_lint.SHELLCHECK, *SourceLanguage.BASH.tool_pins),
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


def policy_for(selected: tuple[str, ...], suites: tuple[str, ...]) -> str:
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


class AcceptanceTests(FixtureCase):
    enforce_profile = True

    def _isolated_repository(self, language: str | None) -> dict[str, str]:
        self.repo = self.base / (language or "documents")
        self.repo.mkdir()
        self.git("init", "-q", "-b", "main")
        if language is None:
            files = {"README.md": "# Fixture\n", "GUIDE.adoc": "= Guide\n"}
            programs: tuple[str, ...] = ()
            policy = "schema = 2\n"
        else:
            source = SOURCES[language]
            files = source.files.copy()
            programs = source.programs
            policy = policy_for((language,), (language,))
        if language == SourceLanguage.PYTHON:
            files["tests/test_programs.py"] = (
                '"""Check the greeting.\n\n'
                '>>> import sys\n>>> sys.path.insert(0, "src")\n'
                '>>> from greeting import greeting\n'
                '>>> greeting("friend")\n'
                "'Hello, friend'\n"
                '"""\n'
            )
            files["ruff.toml"] = "line-length = 110\n"
        for name, content in files.items():
            self.add_file(name, content)
        self.write_config(policy)
        self.commit_all()
        pins = tools.PINNED_TOOL_LANGUAGES
        shared = {name for name, owner in pins.items() if owner is None}
        self.use_tool_cache(self.restricted_tools(*sorted(shared.union(pins.keys() & set(programs)))))
        return {"PATH": self.restricted_path("git", "python3", *sorted(set(programs) - pins.keys()))}

    def test_each_suite_language_needs_only_its_own_tools_and_policy(self) -> None:
        languages = [
            name for name, record in adapters.language_drivers().items()
            if record.suite is not None or record.suite_languages
        ]
        for language in [*languages, None]:
            environment = self._isolated_repository(language)
            for base in ((), ("--diff-base", "HEAD")):
                with self.subTest(language=language, base=base):
                    result, document = self.run_json("--full", *base, env=environment)
                    self.assertEqual(result.returncode, 0, output(result))
                    self.assertEqual(document["decision"], "accepted", output(result))
                    if language is None:
                        self.assertEqual(self.check_by_id(document, "clones")["outcome"], "not_applicable")
                        self.assertNotIn("clones/clone", report_strings(document, "rules", "ran"))

    def unmeasured_rules(
        self, selected: tuple[str, ...], suites: tuple[str, ...], files: dict[str, str],
    ) -> dict[str, set[object]]:
        """Accept clean files under the whole profile and name the required rules that measure no code."""
        (self.repo / "a.py").unlink()
        self.add_file("ruff.toml", "line-length = 110\n")
        for path, content in files.items():
            self.add_file(path, content)
        self.write_config(policy_for(selected, suites))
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
