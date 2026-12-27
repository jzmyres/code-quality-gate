"""Record process and waited-for child CPU time in pytest's test protocol."""
from __future__ import annotations

import json
import os
import re
import sys
import time
from argparse import Namespace
from collections.abc import Iterator
from functools import cached_property
from importlib import import_module
from pathlib import Path
from typing import NotRequired, Protocol, TypedDict

from .coverage_tool import coverage_config_path
from .run_state import RepositoryInventory, RunState, read_repository_files
from .suite_journal import Journal, journal_for, journal_text
from .test_shards import assertion_counter, cpu_time


class _Item(Protocol):
    nodeid: str
    path: Path
    location: tuple[str, int | None, str]


class _ExcInfo(Protocol):
    value: BaseException


class _Call(Protocol):
    excinfo: _ExcInfo | None


class _Report(Protocol):
    nodeid: str
    when: str
    failed: bool
    skipped: bool
    longreprtext: str


class _PluginManager(Protocol):
    def register(self, plugin: _Recorder) -> str | None:
        ...


class _Parser(Protocol):
    def addoption(self, name: str, *, action: str = "store") -> None:
        ...


class _Hooks(Protocol):
    def pytest_deselected(self, *, items: list[_Item]) -> None:
        ...


class _Invocation(Protocol):
    dir: Path


class _Config(Protocol):
    pluginmanager: _PluginManager
    hook: _Hooks
    invocation_params: _Invocation
    rootpath: Path
    option: Namespace
    workeroutput: _WorkerOutput

    def getoption(self, name: str) -> str | list[str] | None:
        ...


class _Node(Protocol):
    workerinput: dict[str, str]
    workeroutput: _WorkerOutput


class _Coverage(Protocol):
    def start(self) -> None:
        ...

    def stop(self) -> None:
        ...

    def save(self) -> None:
        ...


class _Timing(TypedDict):
    id: str
    path: NotRequired[str]
    line: NotRequired[int]
    outcome: str
    cpu_seconds: float | None
    duration_seconds: float | None
    worker_pid: int | None
    xdist_worker: str | None
    started_at: float | None
    ended_at: float | None
    condition: str | None
    memory_exhausted: NotRequired[bool]
    assertions: int | None


class _WorkerOutput(TypedDict, total=False):
    qg_test_cost: list[_Timing]


_LOCAL_WORKER = re.compile(r"(?:[1-9][0-9]*\*)?popen")


class _Recorder:
    def __init__(self, config: _Config) -> None:
        self.config = config
        self.worker: str | None = None
        self.coverage: _Coverage | None = None
        self.root = config.invocation_params.dir
        self.timing: list[_Timing] = []
        self.selected: set[str] = set()
        self.outcome = "not run"
        self.condition: str | None = None
        self.memory_exhausted = False
        self.journal: Journal | None = None

    @staticmethod
    def add_report_option(parser: _Parser) -> None:
        parser.addoption("--qg-cost-report")
        parser.addoption("--qg-only")
        parser.addoption("--qg-files", action="append")
        parser.addoption("--qg-not-files", action="append")

    @classmethod
    def configure(cls, config: _Config) -> None:
        pytest = import_module("pytest")
        pytest.hookimpl(trylast=True)(cls.pytest_collection_modifyitems)
        pytest.hookimpl(hookwrapper=True, tryfirst=True)(cls.pytest_runtest_protocol)
        pytest.hookimpl(hookwrapper=True)(cls.pytest_runtest_makereport)
        pytest.hookimpl(optionalhook=True)(cls.pytest_testnodedown)
        pytest.hookimpl(optionalhook=True)(cls.pytest_xdist_node_collection_finished)
        pytest.hookimpl(optionalhook=True)(cls.pytest_configure_node)
        recorder = cls(config)
        workerinput = vars(config).get("workerinput")
        if workerinput is None:
            _refuse_remote_workers(vars(config.option))
        else:
            recorder.worker = workerinput["workerid"]
            if (expected := workerinput.get("qg_coverage")) is not None:
                data_dir = Path(workerinput["qg_coverage_data"])
                sys.path.insert(0, str(Path(expected).parent.parent))
                coverage = import_module("coverage")
                actual = vars(coverage).get("__file__")
                if actual != expected:
                    raise pytest.UsageError(
                        f"cannot measure coverage for pytest-xdist worker {recorder.worker}: "
                        f"expected the pinned coverage package {expected}, got {actual}"
                    )
                active = coverage.Coverage.current()
                if active is not None:
                    raise pytest.UsageError(
                        f"cannot measure coverage for pytest-xdist worker {recorder.worker}: "
                        f"coverage session already active with dataset {active.get_data().data_filename()}"
                    )
                session: _Coverage = coverage.Coverage(
                    data_file=str(data_dir / f".coverage.{recorder.worker}"),
                    config_file=str(coverage_config_path(data_dir)),
                )
                session.start()
                recorder.coverage = session
        counter = assertion_counter(recorder.inventory)
        counter.observe_method(type(pytest.raises(Exception)).__exit__)
        counter.observe_method(type(pytest.warns(Warning)).__exit__)
        config.pluginmanager.register(recorder)

    def pytest_configure_node(self, node: _Node) -> None:
        report = self.config.getoption("--qg-cost-report")
        assert isinstance(report, str)
        data_dir = Path(report).parent
        node.workerinput["qg_cost_report"] = report
        if coverage_config_path(data_dir).is_file():
            node.workerinput["qg_coverage"] = vars(import_module("coverage"))["__file__"]
            node.workerinput["qg_coverage_data"] = str(data_dir)

    def pytest_collection_modifyitems(self, items: list[_Item]) -> None:
        only = self.config.getoption("--qg-only")
        selected: list[_Item] = []
        deselected: list[_Item] = []
        for item in items:
            if self._runs_file(item):
                (selected if only in (None, item.nodeid) else deselected).append(item)
        if deselected:
            self.config.hook.pytest_deselected(items=deselected)
        items[:] = selected

    def _runs_file(self, item: _Item) -> bool:
        files = self.config.getoption("--qg-files")
        excluded = self.config.getoption("--qg-not-files")
        if excluded is not None:
            return self._repo_relative(item.path) not in excluded
        return files is None or self._repo_relative(item.path) in files

    def _journal(self) -> Journal | None:
        """Open this process's journal once, or report that the report path is unavailable."""
        if self.journal is not None:
            return self.journal
        report = self.config.getoption("--qg-cost-report")
        if not isinstance(report, str):
            return None
        root = journal_text(journal_for(Path(report)))
        if root is None:
            return None
        name = "controller.jsonl" if self.worker is None else f"xdist-{self.worker}.jsonl"
        journal = Journal(Path(root) / name)
        journal.open()
        self.journal = journal
        return journal

    def pytest_runtest_protocol(self, item: _Item) -> Iterator[None]:
        self.outcome = "not run"
        self.condition = None
        self.memory_exhausted = False
        path, line = self.source(item)
        counter = assertion_counter(self.inventory)
        counter.start()
        journal = self._journal()
        if journal is not None:
            journal.started(item.nodeid)
        started_at = time.time()
        start = time.monotonic()
        cpu = cpu_time()
        try:
            yield
        finally:
            assertions = counter.stop()
            if journal is not None:
                journal.ended(item.nodeid)
        row: _Timing = {
            "id": item.nodeid, "outcome": self.outcome, "condition": self.condition,
            "path": path, "line": line,
            "cpu_seconds": cpu_time() - cpu, "duration_seconds": time.monotonic() - start,
            "worker_pid": os.getpid(), "xdist_worker": self.worker,
            "started_at": started_at, "ended_at": time.time(), "assertions": assertions,
        }
        if self.memory_exhausted:
            row["memory_exhausted"] = True
        self.timing.append(row)

    def pytest_runtest_makereport(self, call: _Call) -> Iterator[None]:
        if call.excinfo is not None and isinstance(call.excinfo.value, MemoryError):
            self.memory_exhausted = True
        yield

    def pytest_runtest_logreport(self, report: _Report) -> None:
        if report.failed:
            self.outcome = "failed" if report.when == "call" else "errored"
            self.condition = report.longreprtext
        elif self.outcome == "not run":
            if report.skipped:
                self.outcome = "skipped"
            elif report.when == "call":
                self.outcome = "passed"

    def _repo_relative(self, target: Path) -> str:
        return Path(os.path.relpath(target, self.root)).as_posix()

    @cached_property
    def inventory(self) -> RepositoryInventory:
        """Use the controller's report directory even when a worker runs without coverage."""
        worker = vars(self.config).get("workerinput")
        report = worker["qg_cost_report"] if worker is not None else self.config.getoption("--qg-cost-report")
        if not isinstance(report, str):
            raise ValueError("pytest cost: --qg-cost-report PATH is required for inventory")
        path = RunState(Path(report).parent).repository_files
        return RepositoryInventory(self.root.resolve(), read_repository_files(path))

    def source(self, item: _Item) -> tuple[str, int]:
        """Resolve pytest's defining location relative to the adapter's repository-root invocation.

        When the inventory omits the defining file, use line 1 of the
        item's collecting file.
        """
        path, line, _ = item.location
        defined = self.config.rootpath / path
        if (relative := self.inventory.source(defined)) is not None:
            return relative, 1 if line is None else line + 1
        return self._repo_relative(item.path), 1

    def pytest_deselected(self, items: list[_Item]) -> None:
        self.selected.update(item.nodeid for item in items)

    def pytest_collection_finish(self, session: _Session) -> None:
        self.selected.update(item.nodeid for item in session.items)

    def pytest_xdist_node_collection_finished(self, ids: list[str]) -> None:
        self.selected.update(ids)

    def pytest_testnodedown(self, node: _Node) -> None:
        if isinstance(vars(node).get("workeroutput"), dict):
            rows = node.workeroutput.get("qg_test_cost")
            if isinstance(rows, list):
                self.timing.extend(rows)

    def pytest_sessionfinish(self) -> None:
        if self.coverage is not None:
            self.coverage.stop()
            self.coverage.save()
        if self.journal is not None:
            self.journal.close()
        if isinstance(vars(self.config).get("workeroutput"), dict):
            self.config.workeroutput["qg_test_cost"] = self.records()
            return
        report = self.config.getoption("--qg-cost-report")
        assert isinstance(report, str)
        Path(report).write_text(json.dumps(self.records(), allow_nan=False), encoding="utf-8")

    def records(self) -> list[_Timing]:
        completed = [row for row in self.timing if row["cpu_seconds"] is not None]
        collected = self.selected.union(row["id"] for row in self.timing)
        remaining = collected.difference(row["id"] for row in completed)
        return [*completed, *(_not_run(name) for name in sorted(remaining))]


class _Session(Protocol):
    items: list[_Item]


def _not_run(name: str) -> _Timing:
    return {
        "id": name, "outcome": "not run", "cpu_seconds": None, "duration_seconds": None,
        "worker_pid": None, "xdist_worker": None, "started_at": None, "ended_at": None, "condition": None,
        "assertions": None,
    }


def _refuse_remote_workers(options: dict[str, list[str]]) -> None:
    unsupported = [
        *(f"--tx={spec}" for spec in options.get("tx", []) if _LOCAL_WORKER.fullmatch(spec) is None),
        *(f"--px={spec}" for spec in options.get("px", [])),
    ]
    if unsupported:
        pytest = import_module("pytest")
        raise pytest.UsageError(
            f"cannot measure coverage for {' '.join(unsupported)}: "
            "expected only local 'popen' or 'N*popen' workers and no --px"
        )


pytest_addoption = _Recorder.add_report_option
pytest_configure = _Recorder.configure
