"""Run selected pytest tests and report their collection, execution and origins.

This child runs as a script under isolated Python. It imports no gate package,
so measuring a project with the same package name leaves its imports clean.
"""
from __future__ import annotations

import json
import os
import sys
from collections.abc import Callable, Generator
from dataclasses import dataclass
from operator import attrgetter
from pathlib import Path as Path
from types import ModuleType
from typing import TYPE_CHECKING, Protocol


_collected_filename = attrgetter("obj.__file__")


class _TestNode(Protocol):
    nodeid: str


class _TestItem(Protocol):
    nodeid: str
    path: Path
    parent: _TestNode | None
    name: str
    originalname: str

    getparent: Callable[[type], _TestNode | None]


class _TestSession(Protocol):
    items: list[_TestItem]


class _CollectionReport(Protocol):
    nodeid: str
    failed: bool


class _TestReport(Protocol):
    nodeid: str
    failed: bool
    when: str
    skipped: bool


class _ExceptionInfo(Protocol):
    value: BaseException


class _TestCall(Protocol):
    excinfo: _ExceptionInfo | None


class _HookResult(Protocol):
    get_result: Callable[[], _TestReport]


def _module_files() -> set[Path]:
    files = set()
    for name, module in list(sys.modules.items()):
        if name == "__main__":
            continue
        if isinstance(module, ModuleType):
            filename = vars(module).get("__file__")
            if isinstance(filename, str):
                files.add(Path(filename).resolve())
    return files


def _selected_tests(copy: Path, tests: list[str]) -> tuple[set[Path], dict[str, Path]]:
    resolved = {test: _selector_path(copy, test) for test in tests}
    functions = {test: path for test, path in resolved.items() if "::" in test}
    if functions and len(functions) != len(tests):
        raise ValueError("expected unique pytest function selectors without file selections")
    return set(resolved.values()), functions


def _selector_path(copy: Path, selector: str) -> Path:
    relative, delimiter, function = selector.partition("::")
    path = (copy / relative).resolve()
    if path == copy or not path.is_relative_to(copy):
        raise ValueError(f"pytest selected path escapes its copy: {relative!r}")
    if delimiter and not _valid_function_selector(copy, path, relative, function):
        raise ValueError(f"expected a canonical copied pytest file and test function in {selector!r}")
    return path


def _valid_function_selector(copy: Path, path: Path, relative: str, function: str) -> bool:
    return (
        path.relative_to(copy).as_posix() == relative and path.suffix == ".py"
        and function.startswith("test_") and function.isidentifier()
    )


def _label_in_family(label: str, name: str, family: str) -> bool:
    return label == name and (label == family or (label.startswith(f"{family}[") and label.endswith("]")))


class _Evidence:
    def __init__(
        self, expected_files: set[Path], test_module: type, failure_type: type,
        *, expected_functions: dict[str, Path] | None = None, test_function: type = object,
    ) -> None:
        self.expected_files = expected_files
        self.test_module = test_module
        self.failure_type = failure_type
        self.expected_functions = expected_functions or {}
        self.test_function = test_function
        self.collected: list[str] = []
        self.executed: list[str] = []
        self.assertions: list[str] = []
        self.errors: set[str] = set()

    def pytest_collection_finish(self, session: _TestSession) -> None:
        files: set[Path] = set()
        families: set[str | None] = set()
        for item in session.items:
            files.add(self._record_item(item))
            if self.expected_functions:
                families.add(self._matching_family(item))
        if not files:
            self.errors.add("pytest collected zero selected tests")
        elif files != self.expected_files:
            self.errors.add("pytest did not collect tests from exactly the selected copied files")
        if families != self.expected_functions.keys():
            self.errors.add("pytest did not collect exactly the selected copied function families")

    def _record_item(self, item: _TestItem) -> Path:
        self.collected.append(item.nodeid)
        path = item.path.resolve()
        module = item.getparent(self.test_module)
        if module is not None:
            filename = _collected_filename(module)
            assert isinstance(filename, (str, os.PathLike))
            if Path(filename).resolve() != path:
                self.errors.add(f"pytest loaded a test module outside its copied file: {item.nodeid}")
        return path

    def _matching_family(self, item: _TestItem) -> str | None:
        module = item.getparent(self.test_module)
        if module is None or not isinstance(item, self.test_function):
            return None
        if item.parent is not module:
            return None
        relative, _, label = item.nodeid.partition("::")
        family = f"{relative}::{item.originalname}"
        if self.expected_functions.get(family) != item.path.resolve():
            return None
        return family if _label_in_family(label, item.name, item.originalname) else None

    def pytest_deselected(self, items: list[_TestItem]) -> None:
        if self.expected_functions and any(self._matching_family(item) is not None for item in items):
            self.errors.add("pytest deselected an instance of a selected copied function family")

    def pytest_collectreport(self, report: _CollectionReport) -> None:
        if report.failed:
            self.errors.add(f"pytest collection error in {report.nodeid}")

    def pytest_runtest_makereport(
        self, item: _TestItem, call: _TestCall,
    ) -> Generator[None, _HookResult, None]:
        result = yield
        report = result.get_result()
        if report.when == "call" and not report.skipped:
            self.executed.append(item.nodeid)
        if not report.failed:
            return
        if self._is_assertion(report, call):
            self.assertions.append(item.nodeid)
        else:
            self.errors.add(f"pytest {report.when} error in {item.nodeid}")

    def _is_assertion(self, report: _TestReport, call: _TestCall) -> bool:
        return (
            report.when == "call" and call.excinfo is not None
            and isinstance(call.excinfo.value, (AssertionError, self.failure_type))
        )

    def write(self, path: Path, source: Path, target: Path) -> None:
        imported = _module_files()
        if target not in imported and not self.errors:
            self.errors.add(f"pytest did not import the measured module from the copy: {target.name}")
        leaked = sorted(filename for filename in imported if filename.is_relative_to(source))
        if leaked:
            self.errors.add(f"pytest imported from the source checkout: {leaked[0]}")
        path.write_text(json.dumps({
            "collected": self.collected,
            "executed": self.executed,
            "assertions": self.assertions,
            "errors": sorted(self.errors),
        }), encoding="utf-8")


def _import_path(copy: Path, original: Path, roots: list[str]) -> list[str]:
    local = []
    for relative in roots:
        path = (copy / relative).resolve()
        if not path.is_relative_to(copy):
            raise ValueError("pytest mutation import root escapes its copy")
        local.append(str(path))
    remaining = (entry for entry in sys.path if not Path(entry).resolve().is_relative_to(original))
    return list(dict.fromkeys([*local, str(copy), *remaining]))


@dataclass(frozen=True)
class _Invocation:
    original: Path
    copy: Path
    report: Path
    relative_target: str
    import_path: list[str]
    tests: list[str]


def _parse_invocation(argv: list[str]) -> _Invocation:
    source, report, relative_target, roots, *tests = argv
    original = Path(source).resolve()
    copy = Path.cwd().resolve()
    if roots.startswith("\ufeff"):
        raise json.JSONDecodeError("Unexpected UTF-8 BOM (decode using utf-8-sig)", roots, 0)
    decoded_roots = json.JSONDecoder().decode(roots)
    if not isinstance(decoded_roots, list) or not all(isinstance(root, str) for root in decoded_roots):
        raise ValueError("expected a list of pytest mutation import roots")
    return _Invocation(
        original, copy, Path(report), relative_target, _import_path(copy, original, decoded_roots), tests,
    )


def _main(argv: list[str]) -> int:
    invocation = _parse_invocation(argv)
    loaded: ModuleType | None = None
    if not TYPE_CHECKING:
        try:
            import pytest
        except ImportError as error:
            invocation.report.write_text(json.dumps({
                "collected": [], "executed": [], "assertions": [],
                "errors": [f"pytest is unavailable: {error}"],
                "unavailable": True,
            }), encoding="utf-8")
            return 1
        loaded = pytest
    else:
        raise AssertionError("pytest runs in the mutation child")
    assert loaded is not None
    pytest_module = loaded
    sys.path[:] = invocation.import_path
    files, functions = _selected_tests(invocation.copy, invocation.tests)
    evidence = _Evidence(
        files, pytest_module.Module, pytest_module.fail.Exception, expected_functions=functions,
        test_function=pytest_module.Function if functions else object,
    )
    pytest_module.hookimpl(hookwrapper=True, tryfirst=True)(_Evidence.pytest_runtest_makereport)
    status = pytest_module.main(
        [f"--rootdir={invocation.copy}", "--", *(f"./{test}" for test in invocation.tests)],
        plugins=[evidence],
    )
    evidence.write(
        invocation.report, invocation.original, (invocation.copy / invocation.relative_target).resolve(),
    )
    assert isinstance(status, int)
    return status


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
