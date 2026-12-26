"""Keep every rule free of any one repository, and run the checks on code nobody wrote for the gate."""
from __future__ import annotations

import ast
import gzip
import json
import re
import shutil
import subprocess
import sys
import sysconfig
import unittest
from collections.abc import Iterable, Iterator
from pathlib import Path
from types import ModuleType
from typing import ClassVar

from support import GATE, FixtureCase, SharedRepoCase, report_object, report_rows, report_text

from quality_gate import adapters, python_tests

__all__ = ()

_LARGEST_SAMPLE_BYTES = 65536
_NOT_ON_OUTSIDE_CODE = {
    "lint": "its Lisp rules compile the code, and outside code is only read",
    "test_cost": "it reads the results of a suite",
}
_READING_CHECKS = [
    name for name, adapter in adapters.ADAPTERS.items()
    if not adapter.runs_suite and name not in _NOT_ON_OUTSIDE_CODE
]


def _sample(files: Iterable[Path], root: Path, step: int) -> dict[str, bytes]:
    """Take every STEP-th file of at most 64 KiB in path order, outside folders of tests."""
    contents = {}
    for path in sorted(files):
        relative = path.relative_to(root)
        if {"test", "tests", "site-packages"}.isdisjoint(relative.parts):
            content = path.read_bytes()
            packed = path.suffix == ".gz"
            contents[str(relative.with_suffix("") if packed else relative)] = (
                gzip.decompress(content) if packed else content
            )
    small = {name: content for name, content in contents.items() if len(content) <= _LARGEST_SAMPLE_BYTES}
    return dict(list(small.items())[::step])


class OutsideCodeTests(SharedRepoCase):
    """Run the checks once on the whole sample, for the class."""

    _files: ClassVar[dict[str, bytes]]
    _failure: ClassVar[str]

    def _seed_repo(self) -> None:
        self.repo.mkdir()
        self.git("init", "-q", "-b", "main")
        checks = "".join(f'[checks.{name}]\nadapter = "{name}"\n' for name in _READING_CHECKS)
        self.write_config('schema = 2\n[api_shape]\nerror_root = "app.AppError"\n' + checks.replace(
            'adapter = "untyped_interior"\n', 'adapter = "untyped_interior"\nsources = ["json.loads"]\n',
        ))
        self.commit_all()
        python = Path(sysconfig.get_path("stdlib"))
        lisp = Path(subprocess.run(
            ["emacs", "-Q", "--batch", "--eval", "(princ lisp-directory)"],
            capture_output=True, text=True, check=True,
        ).stdout)
        cls = type(self)
        cls._files = {
            **_sample(python.rglob("*.py"), python, 10),
            **_sample([*lisp.rglob("*.el"), *lisp.rglob("*.el.gz")], lisp, 50),
        }
        cls._failure = self.failure_on(cls._files)

    def failure_on(self, files: dict[str, bytes], *only: str) -> str:
        """Run the reading checks on FILES alone and say which of them end without a verdict."""
        shutil.rmtree(self.repo / "outside", ignore_errors=True)
        for name, content in files.items():
            self.add_file(f"outside/{name}", content)
        self.git("add", "-A")
        result = self.run_qg_process("check", "--json", *only, env=self.default_tool_env())
        if not result.stdout:
            return result.stderr[-2000:]
        rows = report_rows(report_object(json.loads(result.stdout)), "checks")
        return "\n".join(
            f"{row['id']}: {row['execution']} {row['outcome']}: {row.get('reason')}" for row in rows
            if row["execution"] not in ("completed", "not_run") or row["outcome"] == "error"
        )

    def test_every_reading_check_finishes_on_the_installed_python_and_lisp(self) -> None:
        self.assertEqual({Path(name).suffix for name in self._files}, {".py", ".el"})
        if self._failure:
            located = {
                check: [
                    name for name, content in self._files.items()
                    if self.failure_on({name: content}, "--only", check)
                ]
                for check in _READING_CHECKS if self.failure_on(self._files, "--only", check)
            }
            self.fail(f"checks without a verdict, with the files that break each: {located}\n{self._failure}")


class OutsideFormTests(FixtureCase):
    def comments_of(self, name: str) -> dict[str, object]:
        """Run the comments check on the installed Emacs Lisp file NAME."""
        source, = Path("/usr/share/emacs").glob(f"[0-9]*/lisp/**/{name}.gz")
        self.add_file(f"{source.parent.name}/{name}", gzip.decompress(source.read_bytes()))
        self.write_config('schema = 2\n[checks.comments]\nadapter = "comments"\n')
        _, document = self.run_json(env=self.default_tool_env())
        return self.check_by_id(document, "comments")

    def test_reading_a_file_runs_no_hook_that_waits_for_its_load(self) -> None:
        self.assertNotIn("Invalid Quail map", report_text(self.comments_of("PY-b5.el"), "reason"))

    def test_a_character_outside_unicode_leaves_the_file_measured(self) -> None:
        self.assertNotEqual(self.comments_of("ethio-util.el")["outcome"], "error")


_QUALIFIED_NAME = re.compile(r"[a-z_]\w*(?:\.\w+)+")
_SOURCE_PATH = re.compile(r"[\w-]+/(?:[\w.-]+/)*[\w.-]+\.(?:py|el|sh)")
_FILE_SUFFIXES = (".py", ".json", ".toml")
_KNOWN_MODULES = sys.stdlib_module_names | {"pytest", "py"}


def _names_a_project(text: str) -> bool:
    """Tell a source path or a qualified name that no language, library or test runner defines."""
    if _SOURCE_PATH.fullmatch(text):
        return True
    return (
        _QUALIFIED_NAME.fullmatch(text) is not None and not text.endswith(_FILE_SUFFIXES)
        and text.partition(".")[0] not in _KNOWN_MODULES
    )


def _python_strings(path: Path) -> Iterator[str]:
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            yield node.value


def _rule_strings() -> Iterator[tuple[str, str]]:
    """List the strings of every module that supplies a check or reads a language, and of its programs."""
    for value in vars(adapters).values():
        if isinstance(value, ModuleType) and value.__name__.startswith("quality_gate."):
            path = Path(str(value.__file__))
            yield from ((path.name, text) for text in _python_strings(path))
    package = GATE / "quality_gate"
    for path in (*package.glob("elisp/*.el"), *package.glob("*.sh")):
        for text in re.findall(r'"([^"\s]+)"', path.read_text(encoding="utf-8")):
            yield path.name, text


class RuleInvariantTests(unittest.TestCase):
    def test_no_rule_names_a_module_function_or_file_of_a_project(self) -> None:
        for name in ("quality_gate.runner.run", "some_app.tasks.launch", "tools/start.py", "lisp/init.el"):
            self.assertTrue(_names_a_project(name), name)
        strings = list(_rule_strings())
        self.assertLessEqual({"python_lang.py", "elisp_lang.py", "shell_lang.py"}, set(dict(strings)))
        self.assertEqual([(path, text) for path, text in strings if _names_a_project(text)], [])

    def test_the_shard_runner_is_known_wherever_a_repository_keeps_the_gate(self) -> None:
        for script in ("quality_gate/test_shards.py", "vendor/gate/quality_gate/test_shards.py"):
            spec = python_tests.parse_spec(
                {"run": ["{python}", script, "-s", "checks"], "tests_pattern": "^Ran (.*)"},
                GATE / "absent" / "quality-gate.toml", "checks.tests.python",
            )
            self.assertEqual(spec.discovery, ("checks", "test*.py"), script)


if __name__ == "__main__":
    unittest.main()
