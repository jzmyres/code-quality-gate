"""Collect pytest coverage contexts using the gate's active coverage instance."""
from __future__ import annotations

import importlib.util
import json
import os
import sys
import time
from collections.abc import Callable, Generator, Sequence
from contextlib import contextmanager
from importlib import import_module
from pathlib import Path
from types import ModuleType
from typing import Protocol, TypedDict, runtime_checkable


# This module is loaded by the optional pytest runner. The ordinary gate and
# its source analysis require neither pytest nor coverage on the system path.
pytest = import_module("pytest")


class _HookDecorator(Protocol):
    def __call__[Hook: Callable[..., object]](self, function: Hook, /) -> Hook:
        ...


class _HookMarker(Protocol):
    def __call__(
        self, *, wrapper: bool = False, tryfirst: bool = False, optionalhook: bool = False,
    ) -> _HookDecorator:
        ...


_hookimpl: _HookMarker = pytest.hookimpl


class _Item(Protocol):
    nodeid: str
    path: Path


class _CallInfo(Protocol):
    when: str


class _TestReport(Protocol):
    nodeid: str
    user_properties: list[tuple[str, object]]
    when: str
    outcome: str
    duration: float
    failed: bool
    longreprtext: str


class _PluginManager(Protocol):
    is_blocked: Callable[[str], bool]
    hasplugin: Callable[[str], bool]
    register: Callable[[_Evidence], str | None]


class _Config(Protocol):
    pluginmanager: _PluginManager
    getoption: Callable[[str], str | None]


class _Session(Protocol):
    items: list[_Item]
    config: _Config


class _Parser(Protocol):
    addoption: Callable[..., None]


class _AuditReport(TypedDict):
    reads: dict[str, list[str]]
    subprocesses: list[str]


class _SessionReport(TypedDict):
    reads: dict[str, list[str]]
    subprocesses: list[str]
    selected: list[str] | None
    deselected: list[str]
    paths: dict[str, str]


class _WorkerOutput(TypedDict, total=False):
    qg_coverage: _SessionReport


@runtime_checkable
class _Node(Protocol):
    workeroutput: _WorkerOutput


class _PhaseReport(TypedDict):
    phase: str
    outcome: str
    xfail: bool
    duration_seconds: float
    cpu_seconds: float | None
    failure: str | None


class _GatewaySpec(Protocol):
    popen: bool
    chdir: str | None
    python: str | None


class _Driver(Protocol):
    def switch_context(self, new_context: str) -> str | None:
        ...
    def stop(self) -> None:
        ...
    def save(self) -> None:
        ...


def _driver_module(prefix: list[str]) -> ModuleType:
    name = "_qg_coverage_driver"
    loader = importlib.util.spec_from_file_location(name, prefix[2])
    if loader is None or loader.loader is None:
        raise ValueError("cannot load the gate's pytest coverage driver")
    module = importlib.util.module_from_spec(loader)
    sys.modules[name] = module
    loader.loader.exec_module(module)
    return module


class _Audit(Protocol):
    root: Path
    context: str
    reads: dict[str, set[str]]
    subprocesses: set[str]

    def install(self) -> None:
        ...
    def document(self) -> _AuditReport:
        ...


class _Evidence:
    def __init__(self, target: Path, cover: _Driver, audit: _Audit, *, worker: bool) -> None:
        self.target = target
        self.cover = cover
        self.worker = worker
        self.collection: list[str] | None = None
        self.deselected: list[str] = []
        self.phases: dict[str, list[_PhaseReport]] = {}
        self.audit = audit
        self.paths: dict[str, str] = {}
        self.phase_cpu: dict[str, float] = {}
        self.pytest_runtest_setup = self._setup
        self.pytest_runtest_call = self._call
        self.pytest_runtest_teardown = self._teardown
        self.pytest_deselected = self._deselect
        self.pytest_collection_finish = self._finish_collection
        self.pytest_runtest_logreport = self._record_phase
        self.pytest_runtest_makereport = self._make_report
        self.pytest_xdist_setupnodes = self._validate_workers
        self.pytest_testnodedown = self._merge_worker
        self.pytest_sessionfinish = self._finish_session

    @contextmanager
    def phase(self, node: str, phase: str) -> Generator[None]:
        context = f"{node}|{phase}"
        self.cover.switch_context(context)
        self.audit.context = context
        os.environ["QG_COVERAGE_NODE"] = context
        started = time.process_time_ns()
        try:
            yield
        finally:
            elapsed = time.process_time_ns() - started
            self.phase_cpu[context] = elapsed / 1_000_000_000
            self.cover.switch_context("")
            self.audit.context = ""
            os.environ.pop("QG_COVERAGE_NODE", None)

    @_hookimpl(wrapper=True, tryfirst=True)
    def _setup(self, item: _Item) -> Generator[None]:
        with self.phase(item.nodeid, "setup"):
            yield

    @_hookimpl(wrapper=True, tryfirst=True)
    def _call(self, item: _Item) -> Generator[None]:
        with self.phase(item.nodeid, "run"):
            yield

    @_hookimpl(wrapper=True, tryfirst=True)
    def _teardown(self, item: _Item) -> Generator[None]:
        with self.phase(item.nodeid, "teardown"):
            yield

    def _paths(self, items: list[_Item]) -> None:
        for item in items:
            path = item.path.absolute()
            if not path.is_relative_to(self.audit.root):
                raise pytest.UsageError("gate coverage requires pytest cases inside the repository")
            self.paths[item.nodeid] = path.relative_to(self.audit.root).as_posix()

    def _deselect(self, items: list[_Item]) -> None:
        self.deselected.extend(item.nodeid for item in items)
        self._paths(items)

    def _finish_collection(self, session: _Session) -> None:
        self.collection = [item.nodeid for item in session.items]
        self._paths(session.items)

    @_hookimpl(wrapper=True)
    def _make_report(
        self, item: _Item, call: _CallInfo,
    ) -> Generator[None, _TestReport, _TestReport]:
        report = yield
        stage = "run" if call.when == "call" else call.when
        report.user_properties.append(
            ("qg_cpu_seconds", self.phase_cpu.pop(f"{item.nodeid}|{stage}", None))
        )
        return report

    def _record_phase(self, report: _TestReport) -> None:
        if self.worker or "context" in vars(report):
            return
        cpu = dict(report.user_properties).get("qg_cpu_seconds")
        self.phases.setdefault(report.nodeid, []).append({
            "phase": report.when, "outcome": report.outcome,
            "xfail": "wasxfail" in vars(report), "duration_seconds": report.duration,
            "cpu_seconds": cpu if isinstance(cpu, float) else None,
            "failure": report.longreprtext if report.failed else None,
        })

    @_hookimpl(optionalhook=True)
    def _validate_workers(
        self, config: _Config, specs: Sequence[_GatewaySpec],
    ) -> None:
        if config.getoption("dist") == "each":
            raise pytest.UsageError("gate coverage requires a single execution per pytest node")
        if any(not spec.popen or spec.chdir or spec.python for spec in specs):
            raise pytest.UsageError(
                "gate coverage requires local pytest workers with the controller's Python"
            )

    def _session_evidence(self) -> _SessionReport:
        return {
            "selected": self.collection,
            "deselected": sorted(self.deselected),
            "paths": self.paths,
            **self.audit.document(),
        }

    @_hookimpl(optionalhook=True)
    def _merge_worker(self, node: _Node, error: object | None) -> None:
        if error is not None:
            return
        collected = node.workeroutput["qg_coverage"]
        selected, deselected, paths = collected["selected"], collected["deselected"], collected["paths"]
        if self.collection is not None and (selected, deselected, paths) != (
            self.collection, self.deselected, self.paths,
        ):
            raise pytest.UsageError("gate coverage workers reported different pytest collections")
        self.collection = selected
        self.deselected = deselected
        self.paths = paths
        for context, reads in collected["reads"].items():
            self.audit.reads.setdefault(context, set()).update(reads)
        self.audit.subprocesses.update(collected["subprocesses"])

    @_hookimpl(tryfirst=True)
    def _finish_session(self, session: _Session) -> None:
        if self.worker:
            self.cover.stop()
            self.cover.save()
            worker = session.config
            assert isinstance(worker, _Node)
            worker.workeroutput["qg_coverage"] = self._session_evidence()
            return
        document = {"schema": 1, **self._session_evidence(), "phases": self.phases}
        self.target.write_text(json.dumps(document, sort_keys=True), encoding="utf-8")


def _add_options(parser: _Parser) -> None:
    """Accept the test-context spelling when the gate owns coverage."""
    parser.addoption("--cov-context", choices=["test"], default="test")


def _load_initial_conftests(early_config: _Config) -> None:
    """Install the same collector in the controller and local xdist workers."""
    own_process = os.environ["QG_PYTEST_CONTROLLER"] == str(os.getpid())
    worker = not own_process and "PYTEST_XDIST_WORKER" in os.environ
    if not own_process and not worker:
        raise pytest.UsageError("pytest was started outside the gate's coverage controller")
    manager = early_config.pluginmanager
    if not manager.is_blocked("cov") or manager.hasplugin("pytest_cov.plugin"):
        raise pytest.UsageError("gate coverage requires pytest-cov to be disabled")
    prefix = json.loads(os.environ["QG_PYTHON"])
    report = Path(prefix[3]) / "pytest.json"
    if own_process and report.exists():
        raise pytest.UsageError("gate coverage requires one pytest session per suite command")
    driver = _driver_module(prefix)
    cover: _Driver | None
    if worker:
        cover = driver._start_worker(prefix)
    else:
        cover = import_module("coverage").Coverage.current()
    if cover is None:
        raise pytest.UsageError("gate coverage is inactive")
    evidence = _Evidence(report, cover, driver._ReadAudit(Path(prefix[4])), worker=worker)
    evidence.audit.install()
    manager.register(evidence)


pytest_addoption = _hookimpl()(_add_options)
pytest_load_initial_conftests = _hookimpl(tryfirst=True)(_load_initial_conftests)
