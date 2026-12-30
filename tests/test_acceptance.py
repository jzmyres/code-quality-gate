"""Accept clean repositories of one language and of several under the whole standard profile."""
from __future__ import annotations

import subprocess
import tempfile
import unittest
from dataclasses import dataclass
from pathlib import Path
from typing import ClassVar, override

from support import FixtureCase, report_rows, report_strings

from quality_gate import adapters, elisp, shell_lint, tools
from quality_gate.files import Repository, SourceLanguage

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
                '"""Run both programs as a reader does."""\n'
                "import pathlib\nimport subprocess\nimport sys\nimport unittest\n\n"
                "sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / 'src'))\n"
                "from greeting import greeting\n\n\n"
                "class Programs(unittest.TestCase):\n"
                '    """Exercise the fixture programs."""\n\n'
                "    def test_greeting(self) -> None:\n"
                '        """Greet a friend."""\n'
                "        self.assertEqual(greeting('friend'), 'Hello, friend')\n\n"
                "    def test_welcome(self) -> None:\n"
                '        """Run the welcome program."""\n'
                "        run = subprocess.run(\n"
                "            [sys.executable, 'src/welcome.py'],\n"
                "            capture_output=True, text=True, check=True,\n"
                "        )\n"
                "        self.assertEqual(run.stdout.strip(), 'Hello, reader')\n\n"
                "    def test_hail(self) -> None:\n"
                '        """Run the hail program."""\n'
                "        run = subprocess.run(\n"
                "            ['bash', 'src/hail.sh'],\n"
                "            capture_output=True, text=True, check=True,\n"
                "        )\n"
                "        self.assertEqual(run.stdout.strip(), 'Hello, reader')\n"
            ),
        },
        suite='run = ["{python}", "-m", "unittest", "discover", "-s", "tests"]\n',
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
                '  (call-process "python3" nil nil nil "--version")\n'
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
        programs=(
            SourceLanguage.BASH.value, shell_lint.SHELLCHECK,
            *SourceLanguage.BASH.tool_pins, *SourceLanguage.PYTHON.tool_pins,
        ),
        suite='run = ["{python}", "-m", "unittest", "discover", "-s", "tests"]\n',
        files={
            "src/hail.sh": (
                "#!/bin/bash\nset -euo pipefail\n\n"
                "hail() {\n    local reader=\"$1\"\n    printf 'Hello, %s\\n' \"$reader\"\n}\n\n"
                "hail reader\n"
            ),
            "tests/test_programs.py": (
                '"""Run the hail program."""\n'
                "import pathlib\nimport subprocess\nimport unittest\n\n"
                "SYSPATH = str(pathlib.Path(__file__).resolve().parent.parent / 'src')\n\n\n"
                "class Programs(unittest.TestCase):\n"
                '    """Exercise the fixture program."""\n\n'
                "    def test_hail(self) -> None:\n"
                '        """Run the hail program."""\n'
                "        run = subprocess.run(\n"
                "            ['bash', SYSPATH + '/hail.sh'],\n"
                "            capture_output=True, text=True, check=True,\n"
                "        )\n"
                "        self.assertEqual(run.stdout.strip(), 'Hello, reader')\n"
            ),
        },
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
    SourceLanguage.PYTHON: set(),
    SourceLanguage.LISP: {"types", "untyped_interior"},
    SourceLanguage.BASH: {
        "api_shape", "fails_first", "names", "speculative_generality", "types", "untyped_interior",
    },
}


def _unmeasured(document: dict[str, object], selected: tuple[str, ...]) -> dict[str, set[object]]:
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


class _AcceptanceCase(FixtureCase):
    enforce_profile = True

    def assert_accepted(self, result: subprocess.CompletedProcess[str], document: dict[str, object]) -> None:
        refused = [
            (row["id"], row["reason"]) for row in report_rows(document, "checks") if not row["satisfied"]
        ]
        self.assertEqual((refused, document["decision"]), ([], "accepted"), result.stderr)
        self.assertEqual(result.returncode, 0, result.stderr)


class IsolatedLanguageTests(_AcceptanceCase):
    runs: ClassVar[dict[tuple[str | None, tuple[str, ...]], subprocess.CompletedProcess[str]]]

    @classmethod
    @override
    def setUpClass(cls) -> None:
        """Share each full run between the acceptance and rule coverage assertions."""
        super().setUpClass()
        fixture = cls()
        directory = cls.enterClassContext(tempfile.TemporaryDirectory(prefix="qg-isolated-"))
        fixture._create_workspace(Path(directory))
        languages = [
            name for name, record in adapters.language_drivers().items()
            if record.suite is not None or record.suite_languages
        ]
        cls.runs = {}
        for language in [*languages, None]:
            environment = fixture._isolated_repository(language)
            for base in ((), ("--diff-base", "HEAD")):
                cls.runs[language, base] = fixture.run_qg("check", "--json", "--full", *base, env=environment)

    def _isolated_repository(self, language: str | None) -> dict[str, str]:
        self.repo = self.base / (language or "documents")
        self.repo.mkdir()
        repository = Repository(self.repo, env=self.env())
        repository.run(["init", "-q", "-b", "main"], "isolated repository")
        if language is None:
            files = {"README.md": "# Fixture\n", "DESIGN.md": "# Design\n"}
            programs: tuple[str, ...] = ()
            policy = "schema = 2\n"
        else:
            source = SOURCES[language]
            files = source.files.copy()
            programs = source.programs
            policy = policy_for((language,), (language,))
        if language == SourceLanguage.PYTHON:
            files["tests/test_programs.py"] = (
                '"""Check the greeting."""\n'
                "import pathlib\nimport sys\nimport unittest\n\n"
                "sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / 'src'))\n"
                "from greeting import greeting\n\n\n"
                "class Programs(unittest.TestCase):\n"
                '    """Exercise the greeting."""\n\n'
                "    def test_greeting(self) -> None:\n"
                '        """Greet a friend."""\n'
                "        self.assertEqual(greeting('friend'), 'Hello, friend')\n"
            )
            files["ruff.toml"] = "line-length = 110\n"
        elif language == SourceLanguage.BASH:
            files["src/hail.sh"] += "python3 --version >/dev/null\n"
        for name, content in files.items():
            self.add_file(name, content)
        self.write_config(policy)
        repository.run(["add", "-A"], "isolated sources")
        repository.run(["commit", "-q", "-m", "base"], "isolated base")
        pins = tools.PINNED_TOOL_LANGUAGES
        shared = {name for name, owner in pins.items() if owner is None}
        self.use_tool_cache(self.restricted_tools(*sorted(shared.union(pins.keys() & set(programs)))))
        return {"PATH": self.restricted_path("git", "python3", *sorted(set(programs) - pins.keys()))}

    def test_each_suite_language_needs_only_its_own_tools_and_policy(self) -> None:
        for (language, base), result in self.runs.items():
            with self.subTest(language=language, base=base):
                document = self.parse_json(result)
                self.assert_accepted(result, document)
                if language is None:
                    self.assertEqual(self.check_by_id(document, "clones")["outcome"], "not_applicable")
                    self.assertNotIn("clones/clone", report_strings(document, "rules", "ran"))

    def test_clean_repositories_leave_only_the_rules_without_a_reader(self) -> None:
        for (language, base), result in self.runs.items():
            with self.subTest(language=language, base=base):
                document = self.parse_json(result)
                self.assertIn("ledger", document, result.stderr)
                if language is None:
                    self.assertEqual(report_rows(document, "ledger"), [])
                else:
                    expected = UNREAD[language] if base else UNREAD[language] | {"fails_first"}
                    self.assertEqual(_unmeasured(document, (language,)), {language: expected})


class AcceptanceTests(_AcceptanceCase):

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
        self.assert_accepted(result, document)
        return _unmeasured(document, selected)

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
