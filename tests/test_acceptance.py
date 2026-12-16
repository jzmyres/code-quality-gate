"""Accept clean repositories of one language and of several under the whole standard profile."""
from __future__ import annotations

import fnmatch
import json
import unittest
from dataclasses import dataclass, field

from support import FixtureCase, report_rows

from quality_gate import adapters, languages

__all__ = ()


@dataclass(frozen=True)
class _Sources:
    """Give one language's clean files, its suite runner and the options only it needs."""

    suffix: str
    files: dict[str, str]
    suite: str
    crap_options: str = ""
    policy: str = ""
    options: dict[str, str] = field(default_factory=dict)


SUITE_PATTERN = 'tests_pattern = "^Ran (\\\\d+) tests? in"\n'

SOURCES = {
    languages.PYTHON: _Sources(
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
            "tests/test_welcome.py": (
                '"""Run the program as a reader does."""\n'
                "import contextlib\nimport io\nimport runpy\nimport sys\nimport unittest\n"
                "from pathlib import Path\n\n"
                'SOURCE = Path(__file__).resolve().parent.parent / "src"\n\n\n'
                "class WelcomeTests(unittest.TestCase):\n"
                '    """Compare what the program prints."""\n\n'
                "    def test_the_reader_is_greeted(self) -> None:\n"
                '        """Expect the greeting on standard output."""\n'
                "        sys.path.insert(0, str(SOURCE))\n"
                "        printed = io.StringIO()\n"
                "        with contextlib.redirect_stdout(printed):\n"
                '            runpy.run_path(str(SOURCE / "welcome.py"))\n'
                '        self.assertEqual(printed.getvalue(), "Hello, reader\\n")\n'
            ),
        },
        suite='run = ["{python}", "-m", "unittest", "discover", "-s", "tests"]\n' + SUITE_PATTERN,
        crap_options='threshold = 6\nreasons = { threshold = "the standard threshold" }\n',
        policy='python_import_roots = ["src"]\n',
        options={
            "untyped_interior": "boundary = []\nsources = []\n",
        },
    ),
    languages.LISP: _Sources(
        suffix="el",
        files={
            "src/salute.el": (
                ";;; salute.el --- Salute a reader  -*- lexical-binding: t; -*-\n\n"
                ";;; Commentary:\n\n;;; Code:\n\n"
                "(defun salute--text (reader)\n"
                '  "Return the salute that names READER."\n'
                '  (concat "Hello, " reader))\n\n'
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
        crap_options='threshold = 6\nreasons = { threshold = "the standard threshold" }\n',
        options={"lint": 'load_path = ["src"]\n'},
    ),
    languages.BASH: _Sources(
        suffix="sh",
        files={
            "src/hail.sh": (
                "#!/bin/bash\nset -euo pipefail\n\n"
                "hail() {\n    printf 'Hello, %s\\n' \"$1\"\n}\n\n"
                "hail reader\n"
            ),
            "tests/suite.sh": (
                "#!/bin/bash\nset -euo pipefail\n\n"
                "[[ $(bash src/hail.sh) == 'Hello, reader' ]]\n"
                "printf 'Ran 1 test in 0.001s\\n'\n"
            ),
        },
        suite='run = ["bash", "tests/suite.sh"]\n' + SUITE_PATTERN,
    ),
}

SHELL_CASE = (
    '"""Run the shell program from the Python suite."""\n'
    "import subprocess\nimport unittest\n\n\n"
    "class HailTests(unittest.TestCase):\n"
    '    """Compare what the shell program prints."""\n\n'
    "    def test_the_reader_is_hailed(self) -> None:\n"
    '        """Expect the greeting on standard output."""\n'
    '        printed = subprocess.run(["bash", "src/hail.sh"], capture_output=True, text=True, check=True)\n'
    '        self.assertEqual(printed.stdout, "Hello, reader\\n")\n'
)

COMMON_OPTIONS = {
    "api_shape": '\n[api_shape]\nerror_root = "greeting.GreetingError"\n',
    "shape": 'base = "HEAD"\ncrap_check = "crap-{0}"\n',
    "verification": 'requires = "tests-{0}"\n',
}

COMMON_POLICY = """\
schema = 2

[names]
banned = ["data"]
min_length = 2

[classes.support]
code = false
description = "Configuration and documentation"

[[rule]]
pattern = "*.toml"
class = "support"
reason = "configuration"

[[rule]]
pattern = "*.md"
class = "support"
reason = "documentation"

[[rule]]
pattern = ".gitignore"
class = "support"
reason = "ignore rules"

[modules.fixture]
files = ["src/*", "tests/*"]
entry_points = []
allowed_dependencies = []
"""


def _patterns(language: str, files: dict[str, str]) -> dict[str, str]:
    """Map the language's production and test classes to their files, leaving out a class without any."""
    suffix = SOURCES[language].suffix
    patterns = {language: f"src/*.{suffix}", f"{language}-test": f"tests/*.{suffix}"}
    return {name: pattern for name, pattern in patterns.items() if fnmatch.filter(files, pattern)}


def _classes(patterns: dict[str, str]) -> str:
    return "".join(
        f'\n[classes.{name}]\ncode = true\ntest = {json.dumps(name.endswith("-test"))}\n'
        f'description = "{name} files"\n'
        f'\n[[rule]]\npattern = "{pattern}"\nclass = "{name}"\nreason = "{name} files"\n'
        for name, pattern in patterns.items()
    )


def _suite_check(language: str) -> str:
    runner = languages.PYTHON if language == languages.BASH else language
    return (
        f'\n[checks.tests-{language}]\nadapter = "tests"\n'
        f"[checks.tests-{language}.{runner}]\n{SOURCES[language].suite}"
    )


def _crap_check(language: str, suites: tuple[str, ...]) -> str:
    """Score a language from its own suite, or from the first suite when it has none."""
    suite = language if language in suites else suites[0]
    return (
        f'\n[checks.crap-{language}]\nadapter = "crap"\nrequires = "tests-{suite}"\n'
        f"{SOURCES[language].crap_options}[checks.crap-{language}.{language}]\n"
    )


def _check(
    descriptor: adapters.AdapterDescriptor, selected: tuple[str, ...], files: dict[str, str],
) -> str:
    """Declare a required check over the languages it has a reader for, or nothing when there are none."""
    rule = descriptor.profile_rule
    read = [name for name in selected if rule.supports(name, adapters.LANGUAGE_DRIVERS)]
    if not rule.required or not read:
        return ""
    identifier = descriptor.name.replace("_", "-")
    table = f'\n[checks.{identifier}]\nadapter = "{descriptor.name}"\n'
    if len(read) < len(selected):
        classes = [kind for name in read for kind in _patterns(name, files)]
        table += f"classes = {json.dumps(classes)}\n"
    table += COMMON_OPTIONS.get(descriptor.name, "").format(selected[0])
    return table + "".join(SOURCES[name].options.get(descriptor.name, "") for name in read)


def policy_for(files: dict[str, str], selected: tuple[str, ...], suites: tuple[str, ...]) -> str:
    """Compose the standard profile's checks for the selected languages from the shipped registry."""
    return (
        "".join(SOURCES[name].policy for name in selected) + COMMON_POLICY
        + "".join(_classes(_patterns(name, files)) for name in selected)
        + "".join(map(_suite_check, suites)) + "".join(_crap_check(name, suites) for name in selected)
        + "".join(
            _check(descriptor, selected, files) for descriptor in adapters.ADAPTERS.values()
            if descriptor.name not in {"tests", "crap"}
        )
    )


UNREAD: dict[str, set[object]] = {
    languages.LISP: {"types", "untyped_interior"},
    languages.BASH: {
        "api_shape", "fails_first", "names", "speculative_generality", "surface_owner", "types",
        "untyped_interior",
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
        selected = (languages.LISP,)
        unmeasured = self.unmeasured_rules(selected, selected, SOURCES[languages.LISP].files)
        self.assertEqual(unmeasured, {languages.LISP: UNREAD[languages.LISP]})

    def test_a_clean_bash_repository_leaves_only_the_rules_without_a_reader(self) -> None:
        selected = (languages.BASH,)
        unmeasured = self.unmeasured_rules(selected, selected, SOURCES[languages.BASH].files)
        self.assertEqual(unmeasured, {languages.BASH: UNREAD[languages.BASH]})

    def test_a_clean_mixed_repository_leaves_only_the_rules_without_a_reader(self) -> None:
        files = {
            **SOURCES[languages.PYTHON].files, "tests/test_hail.py": SHELL_CASE,
            "src/hail.sh": SOURCES[languages.BASH].files["src/hail.sh"],
        }
        unmeasured = self.unmeasured_rules((languages.PYTHON, languages.BASH), (languages.PYTHON,), files)
        self.assertEqual(unmeasured, {languages.PYTHON: set(), languages.BASH: UNREAD[languages.BASH]})


if __name__ == "__main__":
    unittest.main()
