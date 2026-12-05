"""Record Python function starts for each pytest node in its executing process."""
from __future__ import annotations

import json
import os
import sys
from collections.abc import Iterator
from importlib import import_module
from pathlib import Path
from types import CodeType
from typing import Protocol

from .test_map import TestFunctions

pytest = import_module("pytest")
_monitor = sys.monitoring
_OPTION = "--qg-function-map"
_WORKER_KEY = "qg_test_functions"


class _Item(Protocol):
    nodeid: str


class _Parser(Protocol):
    def addoption(self, name: str) -> None:
        ...


class _PluginManager(Protocol):
    def register(self, plugin: _FunctionRecorder) -> str | None:
        ...


class _Invocation(Protocol):
    dir: Path


class _Config(Protocol):
    pluginmanager: _PluginManager
    invocation_params: _Invocation
    workeroutput: dict[str, TestFunctions]

    def getoption(self, name: str) -> str:
        ...


class _Node(Protocol):
    workeroutput: dict[str, TestFunctions]
    gateway: _Gateway


class _Gateway(Protocol):
    id: str


def _claim_tool() -> int:
    """Claim one of the six monitoring slots while reserving the coverage slot."""
    for tool in range(6):
        if tool != _monitor.COVERAGE_ID and _monitor.get_tool(tool) is None:
            _monitor.use_tool_id(tool, "gate pytest function map")
            return tool
    raise pytest.UsageError("pytest function map: expected a free monitoring tool ID distinct from coverage")


class _FunctionRecorder:
    def __init__(self, config: _Config) -> None:
        self.config = config
        self.path = Path(config.getoption(_OPTION))
        self.root_prefix = os.path.join(config.invocation_params.dir, "")
        self.tool: int | None = None
        self.current: set[CodeType] | None = None
        self.nodes: dict[str, set[CodeType]] = {}
        self.parts: list[TestFunctions] = []
        self.missing: list[str] = []

    @staticmethod
    def add_map_option(parser: _Parser) -> None:
        parser.addoption(_OPTION)

    @classmethod
    def configure(cls, config: _Config) -> None:
        pytest.hookimpl(hookwrapper=True, tryfirst=True)(cls.pytest_runtest_protocol)
        pytest.hookimpl(tryfirst=True)(cls.pytest_runtest_setup)
        pytest.hookimpl(optionalhook=True)(cls.pytest_testnodedown)
        pytest.hookimpl(trylast=True)(cls.pytest_unconfigure)
        config.pluginmanager.register(cls(config))

    def pytest_sessionstart(self) -> None:
        self.tool = _claim_tool()
        events = _monitor.events.PY_START | _monitor.events.PY_RESUME
        _monitor.register_callback(self.tool, _monitor.events.PY_START, self.record)
        _monitor.register_callback(self.tool, _monitor.events.PY_RESUME, self.record)
        _monitor.set_events(self.tool, events)

    def pytest_runtest_protocol(self) -> Iterator[None]:
        try:
            yield
        finally:
            self.current = None

    def pytest_runtest_setup(self, item: _Item) -> None:
        if item.nodeid in self.nodes:
            raise pytest.UsageError(
                f"{self.path}: expected one execution, got duplicate test ID {item.nodeid!r}",
            )
        self.current = self.nodes[item.nodeid] = set()
        _monitor.restart_events()

    def record(self, code: CodeType, _offset: int) -> object:
        """Record the code object and return the opaque monitoring sentinel."""
        if (self.current is not None and code.co_name != "<module>"
                and code.co_filename.startswith(self.root_prefix)):
            self.current.add(code)
        return _monitor.DISABLE

    def pytest_testnodedown(self, node: _Node) -> None:
        worker_output = isinstance(vars(node).get("workeroutput"), dict)
        part = node.workeroutput.get(_WORKER_KEY) if worker_output else None
        if part is None:
            self.missing.append(node.gateway.id)
        else:
            self.parts.append(part)

    def pytest_sessionfinish(self) -> None:
        if self.tool is not None:
            _monitor.set_events(self.tool, 0)
        records = self.records()
        if isinstance(vars(self.config).get("workeroutput"), dict):
            self.config.workeroutput[_WORKER_KEY] = records
            return
        try:
            if self.missing:
                raise ValueError(f"expected a map part from each worker, missing {', '.join(self.missing)}")
            self.path.write_text(json.dumps([records, *self.parts], sort_keys=True), encoding="utf-8")
        except (OSError, ValueError) as error:
            raise pytest.UsageError(f"pytest function map {self.path}: {error}") from error

    def records(self) -> TestFunctions:
        result: TestFunctions = {}
        for node, codes in self.nodes.items():
            files: dict[str, set[str]] = {}
            for code in codes:
                path = code.co_filename.removeprefix(self.root_prefix)
                files.setdefault(path, set()).add(code.co_qualname)
            result[node] = {path: sorted(names) for path, names in files.items()}
        return result

    def pytest_unconfigure(self) -> None:
        if self.tool is not None:
            _monitor.set_events(self.tool, 0)
            _monitor.register_callback(self.tool, _monitor.events.PY_START, None)
            _monitor.register_callback(self.tool, _monitor.events.PY_RESUME, None)
            _monitor.free_tool_id(self.tool)


pytest_addoption = _FunctionRecorder.add_map_option
pytest_configure = _FunctionRecorder.configure
