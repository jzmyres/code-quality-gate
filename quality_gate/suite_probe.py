"""Collect or replay native Python tests in an isolated child."""
from __future__ import annotations

import importlib.util
import inspect
import json
import sys
import unittest
from collections.abc import Callable
from importlib import import_module
from pathlib import Path
from types import ModuleType
from typing import Protocol, TypedDict


def _load_shard_runner() -> ModuleType:
    path = Path(__file__).with_name("test_shards.py")
    spec = importlib.util.spec_from_file_location("_qg_suite_test_shards", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load the shard runner at {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


test_shards = _load_shard_runner()


class _UnittestProgram(unittest.TestProgram):
    test: unittest.TestSuite

    def runTests(self) -> None:
        """Leave the native loader's suite available for selection."""
        return None


def _unittest_discovery(kind: str, arguments: list[str]) -> list[unittest.TestCase]:
    if kind == "shards":
        options = test_shards.read_options(test_shards.build_parser(), arguments)
        discover: Callable[[str, str], list[unittest.TestCase]] = test_shards._discover
        return discover(options.start, options.pattern)
    program = _UnittestProgram(module=None, argv=["unittest", *arguments], exit=False)
    return list(test_shards._flatten(program.test))


def _relative_source(path: str | Path) -> str:
    return Path(path).resolve().relative_to(Path.cwd()).as_posix()


def _unittest_source(case: unittest.TestCase) -> str:
    owner = vars(case).get("_testFunc") if isinstance(case, unittest.FunctionTestCase) else type(case)
    assert callable(owner)
    source = inspect.getsourcefile(inspect.unwrap(owner))
    if source is None:
        raise ValueError(f"no defining source file for {case.id()}")
    return _relative_source(source)


def _failed_module_path(name: str) -> str:
    parts = name.split(".")
    for directory in sys.path:
        path = Path(directory).joinpath(*parts)
        for source in (path.with_suffix(".py"), path / "__init__.py"):
            if source.is_file() and source.resolve().is_relative_to(Path.cwd()):
                return _relative_source(source)
    return name


def _unittest_collection(
    cases: list[unittest.TestCase], ids: list[str],
) -> tuple[dict[str, str], dict[str, str]]:
    files: dict[str, str] = {}
    errors: dict[str, str] = {}
    failed_test = vars(unittest.loader).get("_FailedTest")
    assert isinstance(failed_test, type)
    for case, name in zip(cases, ids, strict=True):
        if isinstance(case, failed_test):
            module: str = vars(case).get("_testMethodName", "")
            failure: object = vars(case).get("_exception")
            errors[_failed_module_path(module)] = str(failure)
            continue
        source = _unittest_source(case)
        if files.setdefault(name, source) != source:
            raise ValueError(f"unittest ID {name!r} has multiple defining files")
    return files, errors


def _unittest_replay_outcomes(records: list[list[object]]) -> dict[str, str]:
    statuses = {
        "blocked": "not run",
        "error": "errored",
        "expected failure": "passed",
        "failure": "failed",
        "fixture skipped": "skipped",
        "unexpected success": "failed",
    }
    priority = {"failed": 0, "errored": 0, "not run": 1, "skipped": 1, "passed": 2}
    outcomes: dict[str, str] = {}
    for _, name, native, *_ in records:
        assert isinstance(name, str) and isinstance(native, str)
        status = statuses.get(native, native)
        previous = outcomes.setdefault(name, status)
        if priority[status] > priority[previous]:
            outcomes[name] = status
    return outcomes


def _unittest_replay(
    cases: list[unittest.TestCase], ids: list[str], selected: set[str],
) -> tuple[dict[str, str], dict[str, str]]:
    positions = [index for index, name in enumerate(ids) if name in selected]
    result = test_shards._execute(cases, ids, positions)
    errors = {name: detail for name, status, detail in result["fixtures"] if status == "error"}
    return _unittest_replay_outcomes(result["records"]), errors


class _ProbeReport(TypedDict):
    tests: dict[str, str]
    outcomes: dict[str, str]
    collection_errors: dict[str, str]


def _unittest_probe(kind: str, arguments: list[str], selection: dict[str, str] | None) -> _ProbeReport:
    cases = _unittest_discovery(kind, arguments)
    ids = [case.id() for case in cases]
    files, errors = _unittest_collection(cases, ids)
    outcomes: dict[str, str] = {}
    if selection:
        selected = {name for name, path in selection.items() if files.get(name) == path}
        outcomes, fixture_errors = _unittest_replay(cases, ids, selected)
        errors.update(fixture_errors)
    return {"tests": files, "outcomes": outcomes, "collection_errors": errors}


class _PytestItem(Protocol):
    nodeid: str
    path: Path


class _PytestConfig(Protocol):
    option: object


class _PytestSession(Protocol):
    config: _PytestConfig
    items: list[_PytestItem]


class _PytestCollectionReport(Protocol):
    nodeid: str
    failed: bool
    longreprtext: str


class _PytestTestReport(Protocol):
    nodeid: str
    failed: bool
    when: str
    skipped: bool
    outcome: str


class _PytestProbe:
    def __init__(self, selection: dict[str, str] | None) -> None:
        self.selection = selection
        self.files: dict[str, str] = {}
        self.outcomes: dict[str, str] = {}
        self.errors: dict[str, str] = {}

    def pytest_collection_finish(self, session: _PytestSession) -> None:
        self.files = {item.nodeid: _relative_source(item.path) for item in session.items}
        if len(self.files) != len(session.items):
            raise ValueError("duplicate pytest IDs")
        selection = self.selection
        if selection is not None:
            session.items[:] = [
                item for item in session.items if selection.get(item.nodeid) == self.files[item.nodeid]
            ]

    def pytest_sessionstart(self, session: _PytestSession) -> None:
        if vars(session.config.option).get("numprocesses"):
            raise ValueError("pytest worker processes cannot share the fails-first selection")

    def pytest_collectreport(self, report: _PytestCollectionReport) -> None:
        if report.failed:
            self.errors[report.nodeid] = report.longreprtext

    def pytest_runtest_logreport(self, report: _PytestTestReport) -> None:
        if report.failed:
            self.outcomes[report.nodeid] = "failed" if report.when == "call" else "errored"
        elif report.when == "call" or report.skipped:
            self.outcomes.setdefault(report.nodeid, report.outcome)


def _pytest_probe(arguments: list[str], selection: dict[str, str] | None) -> _ProbeReport:
    pytest = import_module("pytest")
    probe = _PytestProbe(selection)
    mode = "--collect-only" if selection is None else "--continue-on-collection-errors"
    status = pytest.main([*arguments, mode, "--maxfail=0", "-p", "no:cacheprovider"], plugins=[probe])
    if status not in (0, 1, 5) and not (status == 2 and probe.errors):
        raise ValueError(f"pytest could not start or complete (exit {status})")
    return {"tests": probe.files, "outcomes": probe.outcomes, "collection_errors": probe.errors}


def _probe_main(argv: list[str]) -> None:
    root = Path.cwd()
    sys.path.insert(0, str(root))
    kind, request, report, *arguments = argv
    selection = json.loads(Path(request).read_text(encoding="utf-8"))
    evidence = (_pytest_probe(arguments, selection) if kind == "pytest"
                else _unittest_probe(kind, arguments, selection))
    Path(report).write_text(json.dumps(evidence), encoding="utf-8")


if __name__ == "__main__":
    _probe_main(sys.argv[1:])
