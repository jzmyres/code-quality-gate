"""Collect or replay pytest cases in an isolated child."""
from __future__ import annotations

import json
import sys
from importlib import import_module
from pathlib import Path
from typing import Protocol, TypedDict


def _relative_source(path: str | Path) -> str:
    return Path(path).resolve().relative_to(Path.cwd()).as_posix()


class _ProbeReport(TypedDict):
    tests: dict[str, str]
    outcomes: dict[str, str]
    collection_errors: dict[str, str]


class _PytestItem(Protocol):
    nodeid: str
    path: Path


class _PytestConfig(Protocol):
    option: object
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
        self.root = Path.cwd()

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
        config = session.config
        options = vars(config.option)
        if options.get("numprocesses"):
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
    request, report, *arguments = argv
    selection = json.loads(Path(request).read_text(encoding="utf-8"))
    evidence = _pytest_probe(arguments, selection)
    Path(report).write_text(json.dumps(evidence), encoding="utf-8")


if __name__ == "__main__":
    _probe_main(sys.argv[1:])
