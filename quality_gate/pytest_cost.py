"""Record process and waited-for child CPU time in pytest's test protocol."""
from __future__ import annotations

import json
import os
import re
import sys
import time
import uuid
from argparse import Namespace
from collections.abc import Callable, Iterable, Iterator
from importlib import import_module
from pathlib import Path
from typing import NoReturn, Protocol, TypedDict

from .coverage_tool import (
    coverage_config_path,
    record_worker_refusal,
    register_worker_coverage,
    registered_coverage_package,
)
from .json_input import load_json
from .policy import UnsupportedError
from .test_shards import cpu_time


class _Item(Protocol):
    nodeid: str
    path: Path
    location: tuple[str, int | None, str]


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
    @property
    def addoption(self) -> Callable[[str], None]:
        ...


class _Invocation(Protocol):
    dir: Path


class _Config(Protocol):
    pluginmanager: _PluginManager
    invocation_params: _Invocation
    rootpath: Path
    option: Namespace
    workeroutput: _WorkerOutput

    def getoption(self, name: str) -> str:
        ...


class _Node(Protocol):
    workeroutput: _WorkerOutput


class _Timing(TypedDict):
    id: str
    path: str
    line: int
    outcome: str
    cpu_seconds: float | None
    duration_seconds: float | None
    worker_pid: int | None
    xdist_worker: str | None
    started_at: float | None
    ended_at: float | None
    condition: str | None


class _CoverageData(Protocol):
    def data_filename(self) -> str:
        ...


class _CoverageSession(Protocol):
    def start(self) -> None:
        ...

    def stop(self) -> None:
        ...

    def save(self) -> None:
        ...

    def get_data(self) -> _CoverageData:
        ...

    def sys_info(self) -> Iterable[tuple[str, str]]:
        ...


class _WorkerOutput(TypedDict, total=False):
    qg_test_cost: list[_Timing]


class _EarlyConfig(Protocol):
    known_args_namespace: Namespace


def _refuse(data_dir: Path, message: str) -> NoReturn:
    record_worker_refusal(data_dir, message)
    pytest = import_module("pytest")
    raise pytest.UsageError(message)


class _Recorder:
    _worker_session: tuple[str, _CoverageSession, Path] | None = None

    def __init__(self, config: _Config) -> None:
        self.config = config
        self.root = config.invocation_params.dir
        self.timing: list[_Timing] = []
        self.selected: dict[str, tuple[str, int]] = {}
        self.worker_sources: dict[str, tuple[str, int]] = {}
        self.worker_loss: str | None = None
        self.outcome = "not run"
        self.condition: str | None = None

    @staticmethod
    def add_report_option(parser: _Parser) -> None:
        parser.addoption("--qg-cost-report")

    @staticmethod
    def load_initial_conftests(early_config: _EarlyConfig, args: list[str]) -> None:
        """Start worker coverage and keep xdist scratch space inside the gate's evidence directory.

        Assumes the adapter places --qg-cost-report inside <evidence>/data/.
        """
        options = vars(early_config.known_args_namespace)
        data_dir = Path(options["qg_cost_report"]).parent
        if worker := os.environ.get("PYTEST_XDIST_WORKER"):
            try:
                expected = registered_coverage_package(data_dir)
            except UnsupportedError as error:
                _refuse(data_dir, f"cannot measure coverage for pytest xdist: {error}")
            sys.path.insert(0, str(expected.parent.parent))
            coverage = import_module("coverage")
            actual = coverage.__file__
            if actual is None or Path(actual).resolve() != expected.resolve():
                _refuse(
                    data_dir,
                    f"cannot measure coverage for pytest xdist: expected {expected}, got {actual}",
                )
            existing = coverage.Coverage.current()
            if existing is not None:
                existing_file = existing.get_data().data_filename()
                _refuse(
                    data_dir,
                    f"cannot measure coverage for pytest xdist worker {worker}: "
                    f"coverage session already active ({type(existing).__qualname__}, "
                    f"dataset {existing_file})",
                )
            dataset = data_dir / f".coverage.{uuid.uuid4().hex}"
            cover: _CoverageSession = coverage.Coverage(
                data_file=str(dataset),
                config_file=str(coverage_config_path(data_dir)),
            )
            cover.start()
            _Recorder._worker_session = (worker, cover, dataset)
            register_worker_coverage(
                data_dir,
                dataset=dataset.name,
                worker=worker,
                interpreter=f"{sys.executable} (Python {sys.version.split()[0]})",
                core=str(dict(cover.sys_info())["core"]),
                coverage_package=str(coverage.__file__),
            )
            return

        transports = options.get("tx") or []
        unsupported = [spec for spec in transports if re.fullmatch(r"(?:[1-9]\d*\*)?popen", spec) is None]
        if unsupported or options.get("px"):
            option, values = ("--tx", unsupported) if unsupported else ("--px", options["px"])
            _refuse(
                data_dir,
                f"cannot measure coverage for {option} {values!r}: expected local popen workers",
            )
        if (transports or options.get("numprocesses")) and options.get("basetemp") is None:
            args.insert(0, f"--basetemp={data_dir.parent / 'pytest-temp'}")

    @classmethod
    def configure(cls, config: _Config) -> None:
        pytest = import_module("pytest")
        pytest.hookimpl(hookwrapper=True, tryfirst=True)(cls.pytest_runtest_protocol)
        pytest.hookimpl(tryfirst=True)(cls.pytest_collection_finish)
        pytest.hookimpl(optionalhook=True)(cls.pytest_testnodedown)
        pytest.hookimpl(optionalhook=True)(cls.pytest_xdist_node_collection_finished)
        config.pluginmanager.register(cls(config))

    def pytest_runtest_protocol(self, item: _Item) -> Iterator[None]:
        self.outcome = "not run"
        self.condition = None
        path, line = self.source(item)
        started_at = time.time()
        start = time.monotonic()
        cpu = cpu_time()
        yield
        self.timing.append({
            "id": item.nodeid, "outcome": self.outcome, "condition": self.condition,
            "path": path, "line": line,
            "cpu_seconds": cpu_time() - cpu, "duration_seconds": time.monotonic() - start,
            "worker_pid": os.getpid(), "xdist_worker": os.environ.get("PYTEST_XDIST_WORKER"),
            "started_at": started_at, "ended_at": time.time(),
        })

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

    def _worker_collection_path(self, worker_id: str) -> Path | None:
        report = self.config.getoption("--qg-cost-report")
        if not isinstance(report, str) or not report:
            return None
        return Path(f"{report}.{worker_id}.collected.json")

    def _read_worker_collection(self, node: _Node | None) -> dict[str, str]:
        worker_input = vars(node).get("workerinput") if node is not None else None
        if not isinstance(worker_input, dict):
            return {}
        worker_id = worker_input.get("workerid")
        if not isinstance(worker_id, str) or not worker_id:
            return {}
        target = self._worker_collection_path(worker_id)
        if target is None or not target.is_file():
            return {}
        try:
            loaded = load_json(target.read_text(encoding="utf-8"))
        finally:
            target.unlink(missing_ok=True)
        if not isinstance(loaded, dict):
            return {}
        return {
            key: value for key, value in loaded.items()
            if isinstance(key, str) and isinstance(value, str)
        }

    def pytest_deselected(self, items: list[_Item]) -> None:
        if not vars(self.config.option).get("qg_affected_selection"):
            self.selected.update((item.nodeid, self.source(item)) for item in items)

    def pytest_collection_finish(self, session: _Session) -> None:
        self.selected.update((item.nodeid, self.source(item)) for item in session.items)
        worker_input = vars(self.config).get("workerinput")
        if not isinstance(worker_input, dict):
            return
        worker_id = worker_input.get("workerid")
        if not isinstance(worker_id, str) or not worker_id:
            return
        target = self._worker_collection_path(worker_id)
        if target is None:
            return
        collected = {item.nodeid: self._repo_relative(item.path) for item in session.items}
        target.write_text(json.dumps(collected, allow_nan=False), encoding="utf-8")

    def pytest_xdist_node_collection_finished(
        self, ids: list[str], node: _Node | None = None,
    ) -> None:
        collected = self._read_worker_collection(node)
        for name in ids:
            collecting_path = collected.get(name)
            if collecting_path is not None:
                self.worker_sources[name] = (collecting_path, 1)
            else:
                path = self.config.rootpath / name.partition("::")[0]
                self.worker_sources[name] = (self._repo_relative(path), 1)

    def pytest_testnodedown(self, node: _Node) -> None:
        if isinstance(vars(node).get("workeroutput"), dict):
            rows = node.workeroutput.get("qg_test_cost")
            if isinstance(rows, list):
                self.timing.extend(rows)
                self.selected.update((row["id"], (row["path"], row["line"])) for row in rows)
        else:
            self.worker_loss = "xdist worker stopped without reporting test results"

    def pytest_sessionfinish(self) -> None:
        if isinstance(vars(self.config).get("workeroutput"), dict):
            if worker := os.environ.get("PYTEST_XDIST_WORKER"):
                data_dir = Path(self.config.getoption("--qg-cost-report")).parent
                session = _Recorder._worker_session
                _Recorder._worker_session = None
                if session is None or session[0] != worker:
                    _refuse(
                        data_dir,
                        f"cannot measure coverage for pytest xdist worker {worker}: "
                        "gate coverage session was not started",
                    )
                _, owned, expected_dataset = session
                coverage = import_module("coverage")
                current = coverage.Coverage.current()
                if current is not owned:
                    if current is None:
                        _refuse(
                            data_dir,
                            f"cannot measure coverage for pytest xdist worker {worker}: "
                            "gate coverage session stopped tracing",
                        )
                    _refuse(
                        data_dir,
                        f"cannot measure coverage for pytest xdist worker {worker}: "
                        f"expected gate coverage session for {expected_dataset}, "
                        f"got active {type(current).__qualname__} "
                        f"({current.get_data().data_filename()})",
                    )
                owned.stop()
                owned.save()
                actual_path = Path(owned.get_data().data_filename())
                if actual_path.resolve() != expected_dataset.resolve() or not expected_dataset.is_file():
                    _refuse(
                        data_dir,
                        f"cannot measure coverage for pytest xdist worker {worker}: "
                        f"expected dataset {expected_dataset}, got {actual_path}",
                    )
            self.config.workeroutput["qg_test_cost"] = self.records()
            return
        report = Path(self.config.getoption("--qg-cost-report"))
        report.write_text(json.dumps(self.records(), allow_nan=False), encoding="utf-8")

    def records(self) -> list[_Timing]:
        """Keep collected test IDs when a worker returns no native measurements."""
        completed = [row for row in self.timing if row["cpu_seconds"] is not None]
        sources = self.worker_sources | self.selected
        if self.worker_loss is not None:
            sources.update(self.worker_sources)
        remaining = sources.keys() - {row["id"] for row in completed}
        return [
            *completed,
            *(_not_run(name, sources[name], self.worker_loss if name in self.worker_sources else None)
              for name in sorted(remaining)),
        ]


class _Session(Protocol):
    items: list[_Item]


def _not_run(name: str, source: tuple[str, int], condition: str | None) -> _Timing:
    return {
        "id": name, "outcome": "not run", "cpu_seconds": None, "duration_seconds": None,
        "path": source[0], "line": source[1],
        "worker_pid": None, "xdist_worker": None, "started_at": None, "ended_at": None,
        "condition": condition,
    }


pytest_addoption = _Recorder.add_report_option
pytest_load_initial_conftests = _Recorder.load_initial_conftests
pytest_configure = _Recorder.configure
