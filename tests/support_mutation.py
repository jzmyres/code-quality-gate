"""Repository fixture and policy for Python mutation suites."""
from __future__ import annotations

import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING

from support import (
    BASE_CONFIG, FixtureCase, _add_check_to_class, output, report_rows, report_text,
)

if TYPE_CHECKING:
    from quality_gate.languages import FunctionShape, MutationAttempt

__all__ = ()


TEST_CHECK = (
    "\n[checks.tests]\n"
    'adapter = "tests"\n'
    'enforcement = "enforced"\n'
    "[checks.tests.python]\n"
    'run = ["{python}", "-m", "unittest", "discover", "-s", "tests"]\n'
    'tests_pattern = "^Ran ([0-9]+) tests? in"\n'
)


def mutation_attempt(
    function: FunctionShape, tests: tuple[str, ...], *, stage: str = "mutant run",
    root: Path = Path("."), remaining: Callable[[], float] = lambda: 10.0,
) -> MutationAttempt:
    from quality_gate.languages import MutationAttempt

    return MutationAttempt(
        function=function, tests=tests, stage=stage, mode="unittest",
        copy_root=root, source_root=root, seconds=10, budget_cut=False,
        tools_dir=Path("/tools"), import_roots=(".",), environment={},
        remaining=remaining,
    )


def mutation_config(*, tests_check: bool = True, **values: str | int | bool) -> str:
    text = BASE_CONFIG.replace('pattern = "*.py"', 'pattern = "[!t]*.py"', 1) + (
        '\n[classes.test]\ncode = true\ntest = true\ndescription = "Python tests"\n'
        '\n[[rule]]\npattern = "tests/*.py"\nclass = "test"\nreason = "tests"\n'
    )
    base = values.pop("base", "HEAD^")
    lines = [
        "",
        "[checks.mutation]",
        'adapter = "mutation"',
        'enforcement = "enforced"',
        'scope = "changed"',
        f'base = "{base}"',
    ]
    for key, value in values.items():
        if isinstance(value, str):
            lines.append(f'{key} = "{value}"')
        else:
            lines.append(f"{key} = {value}")
            if type(value) is int and value:
                lines.append(f'reasons.{key} = "exercise the configured mutation limit"')
    text = text + (TEST_CHECK if tests_check else "") + "\n".join(lines) + "\n"
    text = _add_check_to_class(text, "python", "mutation")
    if tests_check:
        text = _add_check_to_class(text, "python", "tests")
    return text


class MutationCase(FixtureCase):
    """A fixture repository with a base commit and a change commit."""

    def setUp(self) -> None:
        super().setUp()
        self.write_config(mutation_config())

    def base_commit(self, files: dict[str, str] | None = None) -> None:
        self.commit_files(files, "base")

    def commit(self, files: dict[str, str]) -> None:
        self.commit_files(files, "change")

    def commit_files(self, files: dict[str, str] | None, message: str) -> None:
        for relative, content in (files or {}).items():
            self.add_file(relative, content)
        self.commit_all(message)

    def run_mutation(
        self, env: dict[str, str] | None = None,
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, object], dict[str, object]]:
        result, document = self.run_json("--only", "mutation", env=env)
        return result, document, self.check_by_id(document, "mutation")

    def mutants(self, check: dict[str, object]) -> list[dict[str, object]]:
        return report_rows(check, "measurement", "mutants")

    def assert_function_was_mutated(
        self, result: subprocess.CompletedProcess[str], check: dict[str, object]
    ) -> None:
        self.assertTrue(self.mutants(check), output(result))
        self.assertFalse(any(
            "no test names it" in report_text(finding, "subject")
            for finding in report_rows(check, "findings")
        ), check["findings"])

    def assert_check_error(self) -> dict[str, object]:
        result, document, check = self.run_mutation()
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(document["decision"], "error")
        self.assertEqual(check["outcome"], "error")
        return check

    def assert_over_budget(
        self, result: subprocess.CompletedProcess[str], check: dict[str, object]
    ) -> None:
        self.assertNotEqual(result.returncode, 0, output(result))
        self.assertTrue(any(
            "over budget" in report_text(finding, "subject")
            for finding in report_rows(check, "findings")
        ), check["findings"])

    def assert_unlisted_baseline_error(
        self, source: str, test_source: str
    ) -> dict[str, object]:
        self.base_commit()
        self.commit({
            "pkg/app.py": source,
            "tests/test_app.py": test_source,
        })
        result, document, check = self.run_mutation(env={
            "QG_FIXTURE_UNLISTED": "1",
        })
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(document["decision"], "error")
        self.assertEqual(check["outcome"], "error")
        self.assertIn("test_reads_unlisted_variable", report_text(check, "reason"))
        self.assertIn("allowlisted", report_text(check, "reason"))
        return check
