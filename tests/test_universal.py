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
from collections import Counter
from collections.abc import Iterable, Iterator
from pathlib import Path
from types import ModuleType
from typing import ClassVar

from support import (
    GATE, SharedRepoCase, report_array, report_object, report_rows, report_strings, report_text,
    tests_config_lines,
)

from quality_gate import adapters, elisp_crap, python_crap, python_tests

__all__ = ()

_LARGEST_SAMPLE_BYTES = 65536
_READER_REGRESSIONS = {"leim/quail/PY-b5.el", "language/ethio-util.el"}
_READING_CHECKS = {
    name for name, adapter in adapters.ADAPTERS.items()
    if not adapter.runs_suite and name != "test_cost"
}


def _sample(files: Iterable[Path], root: Path, step: int) -> dict[str, bytes]:
    """Read regular sources in path order, including the two installed Lisp reader regressions."""
    contents = {}
    for path in sorted(files):
        relative = path.relative_to(root)
        if path.is_symlink() or not path.is_file():
            continue
        if {"test", "tests", "site-packages", "dist-packages"}.isdisjoint(relative.parts):
            packed = path.suffix == ".gz"
            name = str(relative.with_suffix("") if packed else relative)
            content = gzip.decompress(path.read_bytes()) if packed else path.read_bytes()
            if len(content) <= _LARGEST_SAMPLE_BYTES:
                contents[name] = content
    chosen = set(sorted(contents)[::step]) | _READER_REGRESSIONS.intersection(contents)
    return {f"outside/{name}": contents[name] for name in sorted(chosen)}


def _complexity_failures(root: Path, language: str, paths: list[str]) -> list[str]:
    failures: list[str] = []
    if language == "python":
        for path in paths:
            try:
                parsed = python_crap._parse_selected(root, [path])
                functions = parsed[path][1]
            except Exception as error:
                failures.append(f"{path}: {error}")
                continue
            identities = Counter(function.identity for function in functions)
            duplicates = sorted(identity for identity, count in identities.items() if count > 1)
            if duplicates:
                failures.append(f"{path}: duplicate complexity identity {duplicates[0]}")
        return failures
    try:
        definitions, reason = elisp_crap._complexity(root, paths)
    except Exception as error:
        name = next((path for path in paths if path in str(error)), ", ".join(paths))
        return [f"{name}: {error}"]
    if reason is not None:
        name = next((path for path in paths if path in reason), ", ".join(paths))
        return [f"{name}: {reason}"]
    try:
        records = elisp_crap._measure_records(root, definitions, [])
    except Exception as error:
        return [f"{', '.join(paths)}: {error}"]
    identities = Counter(record.identity for record in records)
    for identity, count in sorted(identities.items()):
        if count > 1:
            path = next((item for item in paths if identity.startswith(f"{item}:")), paths[0])
            failures.append(f"{path}: duplicate complexity identity {identity}")
    return failures


def _file_counts(document: dict[str, object], paths: set[str]) -> list[str]:
    """Count distinct sample files in the gate's locations and measurement ledger."""
    messages = []
    for row in report_rows(document, "checks"):
        name = report_text(row, "id")
        findings = {
            report_text(location, "path") for finding in report_rows(row, "findings")
            for location in report_rows(finding.get("locations") or [])
        }
        missing = {
            path for item in report_rows(document, "ledger")
            if item["check"] == name and item["status"] == "not measured"
            for path in report_strings(item, "paths")
        }
        measurement = report_object(row.get("measurement") or {})
        for item in report_array(measurement.get("not_measured", [])):
            missing.add(item.partition(":")[0] if isinstance(item, str) else report_text(item, "path"))
        failed = row["execution"] != "completed" or row["outcome"] not in ("pass", "fail", "unsupported")
        errors = {path for path in paths if path in str(row.get("reason"))} if failed else set()
        print(f"{name}: {len(findings & paths)} findings, {len(errors)} errors, "
              f"{len(missing & paths)} not measured", file=sys.stderr)
        if failed:
            messages.append(f"{name}: {row['execution']} {row['outcome']} on {sorted(errors or paths)}: "
                            f"{row.get('reason')}")
    return messages


class OutsideCodeTests(SharedRepoCase):
    """Exercise the real readers together and retain the batch verdicts for assertions."""

    _failures: ClassVar[list[str]]
    _files: ClassVar[set[str]]

    def _read_sample(self, files: dict[str, bytes], language: str, policy: list[str]) -> list[str]:
        print(f"{language}: {len(files)} sample files", file=sys.stderr)
        checks = {
            name for name in _READING_CHECKS
            if adapters.ADAPTERS[name].profile_rule.supports(language, adapters.language_drivers())
        }
        if language == "lisp":
            checks.remove("lint")
        policy.extend(('[api_shape]', 'error_root = "app.AppError"'))
        for name in sorted(checks):
            policy.extend((f"[checks.{name}]", f'adapter = "{name}"'))
            if name == "untyped_interior":
                policy.append('sources = ["json.loads"]')
        self.write_config("\n".join(policy) + "\n")
        for path, content in files.items():
            self.add_file(path, content)
        failures = _complexity_failures(self.repo, language, sorted(files))
        self.git("add", "-A")
        result = self.run_qg_process("check", "--json", env=self.default_tool_env())
        if result.returncode not in (0, 1) or not result.stdout:
            return [
                *failures,
                f"{sorted(checks)} on {sorted(files)}: exit {result.returncode}: {result.stderr[-2000:]}",
            ]
        try:
            document = report_object(json.loads(result.stdout))
        except json.JSONDecodeError as error:
            return [
                *failures,
                f"{sorted(checks)} on {sorted(files)}: {error}: {result.stderr[-2000:]}",
            ]
        ran = {report_text(row, "id") for row in report_rows(document, "checks")}
        failures.extend(_file_counts(document, set(files)))
        if absent := checks - ran:
            failures.append(f"checks missing on {sorted(files)}: {sorted(absent)}")
        return failures

    def _seed_repo(self) -> None:
        self.repo.mkdir()
        self.git("init", "-q", "-b", "main")
        self.add_file("ruff.toml", "line-length = 110\n")
        self.commit_all()
        python = Path(sysconfig.get_path("stdlib"))
        lisp = Path(subprocess.run(
            ["emacs", "-Q", "--batch", "--eval", "(princ lisp-directory)"],
            capture_output=True, text=True, check=True,
        ).stdout)
        scripts = _sample(python.rglob("*.py"), python, 10)
        sources = _sample([*lisp.rglob("*.el"), *lisp.rglob("*.el.gz")], lisp, 50)
        cls = type(self)
        cls._files = scripts.keys() | sources.keys()
        cls._failures = []
        if not scripts or not sources:
            return
        self.add_file("tests/sample-tests.el", (
            "(require 'ert)\n"
            '(ert-deftest sample-installed () (should (file-directory-p "outside")))\n'
            "(ert-run-tests-batch-and-exit t)\n"
        ))
        cls._failures = self._read_sample(scripts, "python", [
            "schema = 2", "[checks.tests]", 'adapter = "tests"', "[checks.tests.lisp]",
            'suite = "tests/sample-tests.el"',
        ])
        shutil.rmtree(self.repo / "outside")
        shutil.rmtree(self.repo / "tests")
        self.add_file("tests/test_sample.py", (
            "import unittest\nfrom pathlib import Path\n"
            "class Sample(unittest.TestCase):\n"
            "    def test_sources(self):\n"
            "        self.assertTrue(any(Path('outside').rglob('*.el')))\n"
        ))
        cls._failures.extend(self._read_sample(sources, "lisp", tests_config_lines(r"^Ran (\d+) tests? in")))

    def test_every_reading_check_finishes_on_the_installed_python_and_lisp(self) -> None:
        self.assertEqual({Path(name).suffix for name in self._files}, {".py", ".el"})
        self.assertFalse(self._failures, "\n".join(self._failures))


_QUALIFIED_NAME = re.compile(r"(?:[a-z_]\w*(?:\.\w+)+|[A-Z]\w*\.[a-z_]\w*)")
_SOURCE_PATH = re.compile(r"(?:[\w.-]+/)*[\w-]+\.(?:py|el|sh)")
_FILE_SUFFIXES = (".json", ".toml")
_PACKAGE = Path(adapters.__file__).parent
_PROJECT = (GATE / "README.md").read_text(encoding="utf-8").splitlines()[0].removeprefix("# ")
_KNOWN_MODULES = sys.stdlib_module_names | {"pytest", "py"}


def _names_a_project(text: str) -> bool:
    """Tell a source path or a qualified name that no language, library or test runner defines."""
    if text in (_PACKAGE.name, _PROJECT) or _SOURCE_PATH.fullmatch(text):
        return True
    return (
        _QUALIFIED_NAME.fullmatch(text) is not None and not text.endswith(_FILE_SUFFIXES)
        and text.partition(".")[0] not in _KNOWN_MODULES
    )


def _python_strings(path: Path) -> Iterator[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    siblings = {
        argument for call in ast.walk(tree) if isinstance(call, ast.Call)
        and isinstance(call.func, ast.Attribute) and call.func.attr == "with_name"
        and isinstance(call.func.value, ast.Call)
        and any(isinstance(arg, ast.Name) and arg.id == "__file__" for arg in call.func.value.args)
        for argument in call.args
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and node not in siblings:
            yield node.value


def _rule_strings() -> Iterator[tuple[str, str]]:
    """List the strings of every module that supplies a check or reads a language, and of its programs."""
    for value in vars(adapters).values():
        if isinstance(value, ModuleType) and value.__name__.startswith("quality_gate."):
            path = Path(str(value.__file__))
            yield from ((path.name, text) for text in _python_strings(path))
    for path in (*_PACKAGE.rglob("*.el"), *_PACKAGE.rglob("*.sh")):
        for text in re.findall(r'"([^"\s]+)"', path.read_text(encoding="utf-8")):
            yield path.name, text


class RuleInvariantTests(unittest.TestCase):
    def test_no_rule_names_a_module_function_or_file_of_a_project(self) -> None:
        for name in (
            "quality_gate", "code-quality-gate", "quality_gate.runner.run", "ProcessSupervisor.start",
            "some_app.tasks.launch", "entry.py", "tools/start.py", "lisp/init.el",
        ):
            self.assertTrue(_names_a_project(name), name)
        strings = list(_rule_strings())
        self.assertLessEqual({"python_lang.py", "elisp_lang.py", "shell_lang.py"}, set(dict(strings)))
        self.assertEqual([(path, text) for path, text in strings if _names_a_project(text)], [])

    def test_a_project_path_does_not_establish_the_shard_protocol(self) -> None:
        for script in ("quality_gate/test_shards.py", "vendor/gate/quality_gate/test_shards.py"):
            spec = python_tests.parse_spec(
                {"run": ["{python}", script, "-s", "checks"], "tests_pattern": "^Ran (.*)"},
                GATE / "absent" / "quality-gate.toml", "checks.tests.python",
            )
            self.assertIsNone(spec.discovery, script)


if __name__ == "__main__":
    unittest.main()
