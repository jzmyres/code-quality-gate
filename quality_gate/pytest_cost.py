"""Record process and waited-for child CPU time in pytest's test protocol."""
from __future__ import annotations

import json
import os
import re
import resource
import sys
import time
from argparse import Namespace
from collections.abc import Iterator
from importlib import import_module
from pathlib import Path
from typing import NotRequired, Protocol, TypedDict

from .coverage_tool import coverage_config_path
from .suite_evidence import PhaseTiming
from .test_shards import assertion_counter, cpu_time
from .test_shards import cpu_time as fixture_cpu_time


class _Item(Protocol):
    nodeid: str
    path: Path
    location: tuple[str, int | None, str]


class _FixtureFunction(Protocol):
    __module__: str


class _Fixture(Protocol):
    argname: str
    baseid: str
    func: _FixtureFunction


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
    fixture_cpu_seconds: NotRequired[dict[str, float]]
    phases: NotRequired[dict[str, PhaseTiming]]
    waited_child_cpu_seconds: NotRequired[float]
    assertions: int | None


class _WorkerOutput(TypedDict, total=False):
    qg_test_cost: list[_Timing]


_LOCAL_WORKER = re.compile(r"(?:[1-9][0-9]*\*)?popen")


def _waited_child_cpu_time() -> float:
    children = resource.getrusage(resource.RUSAGE_CHILDREN)
    return children.ru_utime + children.ru_stime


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
        self.fixture_cpu: dict[str, float] = {}
        self.phases: dict[str, PhaseTiming] = {}
        self.nested_fixture_cpu = 0.0

    @staticmethod
    def add_report_option(parser: _Parser) -> None:
        parser.addoption("--qg-cost-report")
        parser.addoption("--qg-only")
        parser.addoption("--qg-files", action="append")

    @classmethod
    def configure(cls, config: _Config) -> None:
        pytest = import_module("pytest")
        pytest.hookimpl(trylast=True)(cls.pytest_collection_modifyitems)
        pytest.hookimpl(hookwrapper=True, tryfirst=True)(cls.pytest_runtest_protocol)
        pytest.hookimpl(hookwrapper=True, tryfirst=True)(cls.pytest_fixture_setup)
        for hook in (cls.pytest_runtest_setup, cls.pytest_runtest_call, cls.pytest_runtest_teardown):
            pytest.hookimpl(hookwrapper=True, tryfirst=True)(hook)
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
                recorder._start_worker_coverage(expected, Path(workerinput["qg_coverage_data"]))
        counter = assertion_counter()
        counter.observe_method(type(pytest.raises(Exception)).__exit__)
        counter.observe_method(type(pytest.warns(Warning)).__exit__)
        config.pluginmanager.register(recorder)

    def _start_worker_coverage(self, expected: str, data_dir: Path) -> None:
        pytest = import_module("pytest")
        sys.path.insert(0, str(Path(expected).parent.parent))
        coverage = import_module("coverage")
        actual = vars(coverage).get("__file__")
        if actual != expected:
            raise pytest.UsageError(
                f"cannot measure coverage for pytest-xdist worker {self.worker}: "
                f"expected the pinned coverage package {expected}, got {actual}"
            )
        active = coverage.Coverage.current()
        if active is not None:
            raise pytest.UsageError(
                f"cannot measure coverage for pytest-xdist worker {self.worker}: "
                f"coverage session already active with dataset {active.get_data().data_filename()}"
            )
        session: _Coverage = coverage.Coverage(
            data_file=str(data_dir / f".coverage.{self.worker}"),
            config_file=str(coverage_config_path(data_dir)),
        )
        session.start()
        self.coverage = session

    def pytest_configure_node(self, node: _Node) -> None:
        report = self.config.getoption("--qg-cost-report")
        assert isinstance(report, str)
        data_dir = Path(report).parent
        if coverage_config_path(data_dir).is_file():
            node.workerinput["qg_coverage"] = vars(import_module("coverage"))["__file__"]
            node.workerinput["qg_coverage_data"] = str(data_dir)

    def pytest_collection_modifyitems(self, items: list[_Item]) -> None:
        only = self.config.getoption("--qg-only")
        files = self.config.getoption("--qg-files")
        selected: list[_Item] = []
        deselected: list[_Item] = []
        for item in items:
            if files is None or self._repo_relative(item.path) in files:
                (selected if only in (None, item.nodeid) else deselected).append(item)
        if deselected:
            self.config.hook.pytest_deselected(items=deselected)
        items[:] = selected

    def pytest_runtest_protocol(self, item: _Item) -> Iterator[None]:
        self.outcome = "not run"
        self.condition = None
        self.memory_exhausted = False
        self.fixture_cpu.clear()
        self.phases.clear()
        self.nested_fixture_cpu = 0.0
        path, line = self.source(item)
        counter = assertion_counter()
        counter.start()
        started_at = time.time()
        start = time.monotonic()
        child_cpu = _waited_child_cpu_time()
        cpu = cpu_time()
        try:
            yield
        finally:
            assertions = counter.stop()
        row: _Timing = {
            "id": item.nodeid, "outcome": self.outcome, "condition": self.condition,
            "path": path, "line": line,
            "cpu_seconds": cpu_time() - cpu, "duration_seconds": time.monotonic() - start,
            "worker_pid": os.getpid(), "xdist_worker": self.worker,
            "started_at": started_at, "ended_at": time.time(), "assertions": assertions,
            "fixture_cpu_seconds": self.fixture_cpu.copy(), "phases": self.phases.copy(),
            "waited_child_cpu_seconds": _waited_child_cpu_time() - child_cpu,
        }
        if self.memory_exhausted:
            row["memory_exhausted"] = True
        self.timing.append(row)

    def pytest_runtest_setup(self) -> Iterator[None]:
        yield from self._phase("setup")

    def pytest_runtest_call(self) -> Iterator[None]:
        yield from self._phase("call")

    def pytest_runtest_teardown(self) -> Iterator[None]:
        yield from self._phase("teardown")

    def _phase(self, name: str) -> Iterator[None]:
        wall = time.monotonic()
        child = _waited_child_cpu_time()
        process = time.process_time()
        try:
            yield
        finally:
            children = _waited_child_cpu_time() - child
            self.phases[name] = {
                "cpu_seconds": time.process_time() - process + children,
                "waited_child_cpu_seconds": children,
                "wall_seconds": time.monotonic() - wall,
            }

    def pytest_fixture_setup(self, fixturedef: _Fixture) -> Iterator[None]:
        """Charge a new fixture setup exclusively, including when its setup raises."""
        parent_nested = self.nested_fixture_cpu
        self.nested_fixture_cpu = 0.0
        start = fixture_cpu_time()
        try:
            yield
        finally:
            elapsed = fixture_cpu_time() - start
            exclusive = max(0.0, elapsed - self.nested_fixture_cpu)
            self.nested_fixture_cpu = parent_nested + elapsed
            origin = fixturedef.baseid or fixturedef.func.__module__
            name = f"{origin}::{fixturedef.argname}"
            self.fixture_cpu[name] = self.fixture_cpu.get(name, 0.0) + exclusive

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

    def source(self, item: _Item) -> tuple[str, int]:
        """Resolve pytest's defining location relative to the adapter's repository-root invocation.

        When the defining file lies outside the repository, use line 1 of the
        item's collecting file.
        """
        path, line, _ = item.location
        defined = self._repo_relative(self.config.rootpath / path)
        if not {"", ".", ".."}.intersection(defined.split("/")):
            return defined, 1 if line is None else line + 1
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
