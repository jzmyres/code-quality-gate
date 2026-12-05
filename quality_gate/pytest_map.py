"""Record Python function starts and opened inputs for each pytest node in its executing process."""
from __future__ import annotations

import json
import os
import sys
from collections.abc import Iterator
from importlib import import_module
from pathlib import Path
from types import CodeType, FrameType
from typing import Protocol, TypedDict

from .test_map import InputDigests, TestFunctions, TestInputs, hash_file_or_missing

pytest = import_module("pytest")
_monitor = sys.monitoring
_OPTION = "--qg-function-map"
_WORKER_KEY = "qg_test_functions"
_INCOMPLETE_EVENTS = frozenset({
    "subprocess.Popen",
    "os.system",
    "os.exec",
    "os.posix_spawn",
    "os.spawn",
    "os.fork",
    "sqlite3.connect",
})
_DIR_LIST_EVENTS = frozenset({"os.listdir", "os.scandir"})


class _MapPart(TypedDict):
    tests: TestFunctions
    inputs: TestInputs
    suite_inputs: InputDigests | None


class _Item(Protocol):
    nodeid: str


class _FixtureDef(Protocol):
    scope: str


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
    workeroutput: dict[str, _MapPart]

    def getoption(self, name: str) -> str:
        ...


class _Node(Protocol):
    workeroutput: dict[str, _MapPart]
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


_ACTIVE_RECORDER: _FunctionRecorder | None = None
_AUDIT_HOOK_INSTALLED = False


def _audit_event(event: str, args: tuple[object, ...]) -> None:
    recorder = _ACTIVE_RECORDER
    if recorder is None:
        return
    if event == "open":
        recorder.record_open(args)
    elif event in _INCOMPLETE_EVENTS:
        recorder.record_incomplete()
    elif event in _DIR_LIST_EVENTS:
        recorder.record_dir_list(args)


class _FunctionRecorder:
    def __init__(self, config: _Config) -> None:
        self.config = config
        self.path = Path(config.getoption(_OPTION))
        self.root_lexical = Path(os.path.abspath(config.invocation_params.dir))
        self.root = self.root_lexical.resolve()
        self.root_prefix = os.path.join(config.invocation_params.dir, "")
        self.resolved_root_prefix = os.path.join(self.root, "")
        self.tool: int | None = None
        self.paused = False
        self.suite_window_depth = 0
        self.current: set[CodeType] | None = None
        self.current_node: str | None = None
        self.current_inputs: set[Path] | None = None
        self.current_incomplete = False
        self.suite_inputs: set[Path] = set()
        self.suite_incomplete = False
        self.nodes: dict[str, set[CodeType]] = {}
        self.node_inputs: TestInputs = {}
        self.parts: list[_MapPart] = []
        self.missing: list[str] = []

    @staticmethod
    def add_map_option(parser: _Parser) -> None:
        parser.addoption(_OPTION)

    @classmethod
    def configure(cls, config: _Config) -> None:
        global _ACTIVE_RECORDER, _AUDIT_HOOK_INSTALLED
        pytest.hookimpl(hookwrapper=True, tryfirst=True)(cls.pytest_runtest_protocol)
        pytest.hookimpl(hookwrapper=True, tryfirst=True)(cls.pytest_fixture_setup)
        pytest.hookimpl(tryfirst=True)(cls.pytest_runtest_setup)
        pytest.hookimpl(optionalhook=True)(cls.pytest_testnodedown)
        pytest.hookimpl(trylast=True)(cls.pytest_unconfigure)
        recorder = cls(config)
        config.pluginmanager.register(recorder)
        if not _AUDIT_HOOK_INSTALLED:
            sys.addaudithook(_audit_event)
            _AUDIT_HOOK_INSTALLED = True
        _ACTIVE_RECORDER = recorder

    def pytest_sessionstart(self) -> None:
        global _ACTIVE_RECORDER
        self.tool = _claim_tool()
        events = _monitor.events.PY_START | _monitor.events.PY_RESUME
        _monitor.register_callback(self.tool, _monitor.events.PY_START, self.record)
        _monitor.register_callback(self.tool, _monitor.events.PY_RESUME, self.record)
        _monitor.set_events(self.tool, events)
        _ACTIVE_RECORDER = self

    def pytest_fixture_setup(self, fixturedef: _FixtureDef) -> Iterator[None]:
        wider = fixturedef.scope != "function"
        if wider:
            self.suite_window_depth += 1
        try:
            yield
        finally:
            if wider:
                self.suite_window_depth -= 1

    def pytest_runtest_protocol(self) -> Iterator[None]:
        try:
            yield
        finally:
            node = self.current_node
            opened = self.current_inputs
            incomplete = self.current_incomplete
            self.current = None
            self.current_node = None
            self.current_inputs = None
            self.current_incomplete = False
            if node is not None:
                if incomplete or opened is None:
                    self.node_inputs[node] = None
                else:
                    self.node_inputs[node] = self._hash_paths(opened)

    def pytest_runtest_setup(self, item: _Item) -> None:
        if item.nodeid in self.nodes:
            raise pytest.UsageError(
                f"{self.path}: expected one execution, got duplicate test ID {item.nodeid!r}",
            )
        self.current = self.nodes[item.nodeid] = set()
        self.current_node = item.nodeid
        self.current_inputs = set()
        self.current_incomplete = False
        _monitor.restart_events()

    def record(self, code: CodeType, _offset: int) -> object:
        """Record the code object and return the opaque monitoring sentinel."""
        if (self.current is not None and code.co_name != "<module>"
                and code.co_filename.startswith(self.root_prefix)):
            self.current.add(code)
        return _monitor.DISABLE

    def _is_repo_initiated(self) -> bool:
        try:
            frame: FrameType | None = sys._getframe(1)
        except ValueError:
            return False
        while frame is not None:
            filename = frame.f_code.co_filename
            if filename == __file__:
                frame = frame.f_back
                continue
            if filename.startswith(self.root_prefix) or filename.startswith(self.resolved_root_prefix):
                return True
            if filename.startswith("<frozen importlib."):
                return False
            frame = frame.f_back
        return False

    def _in_suite_window(self) -> bool:
        return self.current_inputs is None or self.suite_window_depth > 0

    def _mark_incomplete(self) -> None:
        if self._in_suite_window():
            self.suite_incomplete = True
        else:
            self.current_incomplete = True

    def _repo_relative(self, path: Path) -> Path | None:
        if path != self.root_lexical and path.is_relative_to(self.root_lexical):
            return path.relative_to(self.root_lexical)
        if path != self.root and path.is_relative_to(self.root):
            return path.relative_to(self.root)
        return None

    def _is_in_repo(self, path: Path) -> bool:
        return (
            path == self.root_lexical or path.is_relative_to(self.root_lexical)
            or path == self.root or path.is_relative_to(self.root)
        )

    def _hash_paths(self, opened: set[Path]) -> InputDigests | None:
        self.paused = True
        try:
            digests: InputDigests = {}
            for rel in sorted(opened):
                target = self.root_lexical / rel
                if target.is_dir():
                    return None
                digests[rel.as_posix()] = hash_file_or_missing(target)
            return digests
        finally:
            self.paused = False

    def record_open(self, args: tuple[object, ...]) -> None:
        """Record repo-relative lexical and resolved paths opened by repository code."""
        if self.paused or not args or not self._is_repo_initiated():
            return
        raw_path = args[0]
        if isinstance(raw_path, int) or not isinstance(raw_path, (str, bytes, os.PathLike)):
            return
        decoded = os.fsdecode(raw_path)
        if not decoded or "\0" in decoded:
            return
        targets = self.suite_inputs if self._in_suite_window() else self.current_inputs
        if targets is None:
            return
        lexical = Path(os.path.abspath(decoded))
        resolved = Path(os.path.realpath(decoded))
        if lexical == self.root_lexical or lexical == self.root or resolved == self.root:
            self._mark_incomplete()
            return
        rel_lexical = self._repo_relative(lexical)
        if rel_lexical is not None:
            targets.add(rel_lexical)
        rel_resolved = self._repo_relative(resolved)
        if rel_resolved is not None:
            targets.add(rel_resolved)

    def record_dir_list(self, args: tuple[object, ...]) -> None:
        """Mark inputs incomplete when repository code lists a directory inside the repository."""
        if self.paused or not self._is_repo_initiated():
            return
        raw_path = args[0] if args else None
        if isinstance(raw_path, int):
            self._mark_incomplete()
            return
        if raw_path is None:
            decoded = os.getcwd()
        elif isinstance(raw_path, (str, bytes, os.PathLike)):
            decoded = os.fsdecode(raw_path)
        else:
            return
        if not decoded or "\0" in decoded:
            return
        if self._is_in_repo(Path(os.path.abspath(decoded))) or self._is_in_repo(Path(os.path.realpath(decoded))):
            self._mark_incomplete()

    def record_incomplete(self) -> None:
        """Mark inputs incomplete on unhashable child-process or database audit events."""
        if self.paused or not self._is_repo_initiated():
            return
        self._mark_incomplete()

    def pytest_testnodedown(self, node: _Node) -> None:
        worker_output = isinstance(vars(node).get("workeroutput"), dict)
        part = node.workeroutput.get(_WORKER_KEY) if worker_output else None
        if part is None:
            self.missing.append(node.gateway.id)
        else:
            self.parts.append(part)

    def pytest_sessionfinish(self) -> None:
        global _ACTIVE_RECORDER
        if _ACTIVE_RECORDER is self:
            _ACTIVE_RECORDER = None
        if self.tool is not None:
            _monitor.set_events(self.tool, 0)
        suite_inputs = None if self.suite_incomplete else self._hash_paths(self.suite_inputs)
        part: _MapPart = {
            "tests": self.records(),
            "inputs": self.node_inputs,
            "suite_inputs": suite_inputs,
        }
        if isinstance(vars(self.config).get("workeroutput"), dict):
            self.config.workeroutput[_WORKER_KEY] = part
            return
        try:
            if self.missing:
                raise ValueError(f"expected a map part from each worker, missing {', '.join(self.missing)}")
            self.path.write_text(json.dumps([part, *self.parts], sort_keys=True), encoding="utf-8")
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
        global _ACTIVE_RECORDER
        if _ACTIVE_RECORDER is self:
            _ACTIVE_RECORDER = None
        if self.tool is not None:
            _monitor.set_events(self.tool, 0)
            _monitor.register_callback(self.tool, _monitor.events.PY_START, None)
            _monitor.register_callback(self.tool, _monitor.events.PY_RESUME, None)
            _monitor.free_tool_id(self.tool)


pytest_addoption = _FunctionRecorder.add_map_option
pytest_configure = _FunctionRecorder.configure
