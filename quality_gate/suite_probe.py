"""Collect or replay pytest cases and doctest examples in an isolated child."""
from __future__ import annotations

import contextlib
import doctest
import inspect
import io
import json
import sys
from argparse import Namespace
from collections.abc import Container
from dataclasses import dataclass
from getopt import gnu_getopt
from importlib import import_module
from itertools import compress
from pathlib import Path
from types import FunctionType
from typing import Protocol, TypedDict


def _relative_source(path: str | Path) -> str:
    return Path(path).resolve().relative_to(Path.cwd()).as_posix()


class _ProbeReport(TypedDict):
    tests: dict[str, str]
    outcomes: dict[str, str]
    collection_errors: dict[str, str]
    definitions: dict[str, str]


class _PytestItem(Protocol):
    nodeid: str
    path: Path

    @property
    def function(self) -> FunctionType:
        ...


class _PytestConfig(Protocol):
    option: Namespace
    args: list[str]
    rootpath: Path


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
        self.definitions: dict[str, str] = {}
        self.root = Path.cwd()
        self.collected = False

    def pytest_collection_finish(self, session: _PytestSession) -> None:
        self.files = {item.nodeid: _relative_source(item.path) for item in session.items}
        if len(self.files) != len(session.items):
            raise ValueError("duplicate pytest IDs")
        selection = self.selection
        if selection is None:
            self.definitions = {
                item.nodeid: inspect.getsource(inspect.unwrap(item.function)) for item in session.items
            }
        else:
            matches = (selection.get(item.nodeid) == self.files[item.nodeid] for item in session.items)
            session.items[:] = compress(session.items, matches)
        self.collected = True

    def pytest_sessionstart(self, session: _PytestSession) -> None:
        config = session.config
        options = vars(config.option)
        if self.selection is not None and options.get("numprocesses"):
            raise ValueError("pytest worker processes cannot share the fails-first selection")
        self.root = config.rootpath
        if self.selection is not None:
            config.args[:] = sorted(set(self.selection.values()))
            options["pyargs"] = False

    def pytest_collectreport(self, report: _PytestCollectionReport) -> None:
        if report.failed:
            path = (self.root / report.nodeid).resolve()
            name = _relative_source(path) if path.is_relative_to(Path.cwd()) else report.nodeid
            self.errors[name] = report.longreprtext

    def pytest_runtest_logreport(self, report: _PytestTestReport) -> None:
        if report.failed:
            self.outcomes[report.nodeid] = "failed" if report.when == "call" else "errored"
        elif report.when == "call" or report.skipped:
            self.outcomes.setdefault(report.nodeid, report.outcome)

    def check_completion(self, status: int, diagnostics: str) -> None:
        if status in (0, 1, 5) or (status == 2 and self.errors):
            return
        reason = diagnostics.strip() or f"pytest could not start or complete (exit {status})"
        if self.collected:
            raise ValueError(reason)
        self.errors["<suite startup>"] = reason


def _pytest_probe(arguments: list[str], selection: dict[str, str] | None) -> _ProbeReport:
    pytest = import_module("pytest")
    probe = _PytestProbe(selection)
    mode = "--collect-only" if selection is None else "--continue-on-collection-errors"
    with contextlib.redirect_stderr(io.StringIO()) as diagnostics:
        status = pytest.main([*arguments, mode, "--maxfail=0", "-p", "no:cacheprovider"], plugins=[probe])
    probe.check_completion(status, diagnostics.getvalue())
    return {
        "tests": probe.files, "outcomes": probe.outcomes, "collection_errors": probe.errors,
        "definitions": probe.definitions,
    }


def _doctests(path: Path, source: str) -> list[doctest.DocTest]:
    if path.suffix == ".py":
        from pydoc import importfile

        sys.path.insert(0, str(path.parent))
        try:
            module = importfile(str(path))
        finally:
            del sys.path[0]
        return doctest.DocTestFinder().find(module, name=f"{source}::{module.__name__}")
    text = path.read_text(encoding="utf-8")
    return [doctest.DocTestParser().get_doctest(text, {"__name__": "__main__"}, source, source, 0)]


def _doctest_outcome(example: doctest.Example, failed: int, options: int) -> str:
    if example.options.get(doctest.SKIP, bool(options & doctest.SKIP)):
        return "skipped"
    return "failed" if failed else "passed"


def _doctest_replay(
    test: doctest.DocTest, names: list[str], selected: Container[str], options: int,
) -> dict[str, str]:
    indexes = {index for index, name in enumerate(names) if name in selected}
    last = max(indexes, default=-1)
    outcomes: dict[str, str] = {}
    runner = doctest.DocTestRunner(verbose=False, optionflags=options)
    for index, example in enumerate(test.examples[:last + 1]):
        test.examples = [example]
        result = runner.run(test, clear_globs=index == last)
        if index in indexes:
            outcomes[names[index]] = _doctest_outcome(example, result.failed, options)
    return outcomes


def _doctest_arguments(arguments: list[str]) -> tuple[list[str], int]:
    switches, files = gnu_getopt(arguments, "vfo:", ["verbose", "fail-fast", "option="])
    if not files:
        raise ValueError("python -m doctest requires at least one file")
    flags = 0
    for option, value in switches:
        if option in {"-o", "--option"}:
            flags |= doctest.OPTIONFLAGS_BY_NAME[value]
    return files, flags


def _record_doctests(
    report: _ProbeReport, path: Path, source: str, selected: Container[str], options: int,
) -> None:
    try:
        tests = _doctests(path, source)
    except (Exception, SystemExit) as error:
        report["collection_errors"][source] = f"{type(error).__name__}: {error}"
        return
    for test in tests:
        names = [f"{test.name}::{index}" for index in range(1, len(test.examples) + 1)]
        report["tests"].update(dict.fromkeys(names, source))
        if selected:
            report["outcomes"].update(_doctest_replay(test, names, selected, options))
        else:
            report["definitions"].update({
                name: json.dumps(
                    [example.source, example.want, example.exc_msg, example.options], sort_keys=True,
                )
                for name, example in zip(names, test.examples, strict=True)
            })


def _doctest_probe(arguments: list[str], selection: dict[str, str] | None) -> _ProbeReport:
    filenames, options = _doctest_arguments(arguments)
    paths = {_relative_source(file): Path(file) for file in filenames}
    selected: Container[str] = ()
    if selection is not None:
        selected = selection.keys()
        selected_files = set(selection.values())
        paths = {source: path for source, path in paths.items() if source in selected_files}
    report: _ProbeReport = {"tests": {}, "outcomes": {}, "collection_errors": {}, "definitions": {}}
    for source, path in paths.items():
        _record_doctests(report, path, source, selected, options)
    return report


PYTEST = "pytest"
PROBES = {PYTEST: _pytest_probe, doctest.__name__: _doctest_probe}


@dataclass(frozen=True)
class _ProbeRequest:
    kind: str
    selection: dict[str, str] | None
    report: Path
    arguments: list[str]

    @classmethod
    def parse(cls, argv: list[str]) -> _ProbeRequest:
        kind, request, report, *arguments = argv
        text = Path(request).read_text(encoding="utf-8")
        if text.startswith("\ufeff"):
            raise json.JSONDecodeError("Unexpected UTF-8 BOM (decode using utf-8-sig)", text, 0)
        selection = json.JSONDecoder().decode(text)
        if selection is not None and (
            not isinstance(selection, dict)
            or not all(isinstance(value, str) for value in selection.values())
        ):
            raise ValueError("expected a test selection keyed by test ID with source paths")
        return cls(kind, selection, Path(report), arguments)


def _probe_main(argv: list[str]) -> None:
    sys.path.insert(0, str(Path.cwd()))
    request = _ProbeRequest.parse(argv)
    probe = PROBES[request.kind]
    evidence = probe(request.arguments, request.selection)
    request.report.write_text(json.dumps(evidence), encoding="utf-8")


def _pytest_run(argv: list[str]) -> int:
    report, *arguments = argv
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    sys.path.insert(1, str(Path.cwd()))
    pytest = import_module("pytest")
    return int(pytest.main(["-p", "quality_gate.pytest_cost", "--qg-cost-report", report, *arguments]))


if __name__ == "__main__":
    if sys.argv[1:2] == ["--_qg-pytest-run"]:
        sys.exit(_pytest_run(sys.argv[2:]))
    _probe_main(sys.argv[1:])
