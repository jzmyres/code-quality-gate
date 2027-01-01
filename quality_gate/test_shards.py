"""Discover and run a unittest suite across coverage-aware workers."""
from __future__ import annotations

import argparse
import ast
import contextlib
import dis
import faulthandler
import fcntl
import functools
import inspect
import itertools
import json
import os
import resource
import shlex
import struct
import subprocess
import sys
import time
import unittest
import unittest.util
from collections import Counter, deque
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from difflib import SequenceMatcher
from importlib import import_module
from importlib.machinery import PathFinder
from operator import attrgetter
from pathlib import Path
from textwrap import indent
from time import process_time
from time import time as wall_time
from types import CodeType, FunctionType, ModuleType, TracebackType
from typing import (
    override,
    TYPE_CHECKING,
    NamedTuple,
    NotRequired,
    Protocol,
    TextIO,
    TypeGuard,
    TypedDict,
    runtime_checkable,
)

if not __package__:
    __package__ = "_qg_shard_support"
    support = ModuleType(__package__)
    support.__path__ = [str(Path(__file__).resolve().parent)]
    sys.modules[__package__] = support

from .graph_evidence import SourceReadError
from .files import InventoryClasses
from .json_input import JsonValue, array, load_json, mapping
from .policy import GateError
from .probe_evidence import STARTUP, ProbeReport, case_phase, describe_failure, state_digest
from .python_syntax import read_python
from .run_state import (
    CollectedTest, Failure, FailureKind, Occurrence, Phase, Receipt, RepositoryInventory, RunState,
    child_inventory, current_inventory, read_selection, select_occurrences, split_selection,
)
from .runner import ProcessSupervisor, RunLimits, Scratch, explicit_environment
from .suite_journal import Journal, journal_for, journal_text, open_journal

_CHARACTER_NAMES = import_module("unicodedata")

_FAILED_OUTCOMES = ("leak", "unexpected success", "failure", "error")
EVENT_OUTCOMES = ("passed", "skipped", "expected failure", *_FAILED_OUTCOMES)
_PASSED = EVENT_OUTCOMES[0]
_SKIPPED = EVENT_OUTCOMES[1]
_EXPECTED_FAILURE = EVENT_OUTCOMES[2]
_LEAK, _UNEXPECTED_SUCCESS, _FAILURE, _ERROR = _FAILED_OUTCOMES
_FIXTURE_SKIPPED = "fixture skipped"
_BLOCKED = "blocked"
_FIXTURE_OUTCOMES = {_FIXTURE_SKIPPED: _SKIPPED, _BLOCKED: _ERROR}

PORTABLE_OUTCOMES = {
    _PASSED: _PASSED,
    _SKIPPED: _SKIPPED,
    _BLOCKED: "not run",
    _ERROR: "errored",
    _EXPECTED_FAILURE: _PASSED,
    _FAILURE: "failed",
    _LEAK: "failed",
    _FIXTURE_SKIPPED: _SKIPPED,
    _UNEXPECTED_SUCCESS: "failed",
}

type ReportRecord = list[JsonValue]


class _WorkerReport(TypedDict):
    ids: list[str]
    records: list[ReportRecord]
    fixtures: NotRequired[Sequence[JsonValue]]
    started: NotRequired[Sequence[JsonValue]]


class _WorkerFrames(TypedDict):
    started: list[int]
    terminal: list[ReportRecord]
    fixture: list[JsonValue]

type CaseEvent = tuple[str, str, str]
type Observe = Callable[[str, JsonValue], None]
type ExceptionInfo = tuple[type[BaseException], BaseException, TracebackType] | tuple[None, None, None]

if TYPE_CHECKING:
    from unittest.runner import _WritelnDecorator

    _TextTestResult = unittest.TextTestResult[_WritelnDecorator]
else:
    _TextTestResult = unittest.TextTestResult

_exc_info_to_string = attrgetter("_exc_info_to_string")


def _journal_event(journal: TextIO, event: str, value: JsonValue) -> None:
    print(json.dumps([event, value]), file=journal, flush=True)


def _memory_bound_text() -> str | None:
    """Name this worker's inherited data limit, or return None when it is unlimited."""
    soft, _hard = resource.getrlimit(resource.RLIMIT_DATA)
    return None if soft == resource.RLIM_INFINITY else RunLimits.memory_text(soft)


def _decode_journal_frame(line: str) -> tuple[str, JsonValue]:
    if not line.endswith("\n"):
        raise ValueError("incomplete journal frame")
    frame = load_json(line)
    if not isinstance(frame, list) or len(frame) != 2 or not isinstance(frame[0], str):
        raise ValueError(f"invalid journal frame: {frame!r}")
    return frame[0], frame[1]


@dataclass(frozen=True, kw_only=True)
class _StopMeasurements:
    duration: float | None = None
    started_wall: float | None = None
    stopped_wall: float | None = None
    cpu_seconds: float | None = None
    assertions: int | None = None


_DEFAULT_MEASUREMENTS = _StopMeasurements()

type _InterpreterState = tuple[list[str], list[str], dict[str, str]]


class _EnvironmentRecord:
    """Follow the process environment from its known start through its audited changes."""

    def __init__(self) -> None:
        self.values: dict[str, str] = {}
        self._hooked = False

    def begin(self, environment: Mapping[str, str] | None) -> None:
        """Record every later change to the environment this process started with, when that is known."""
        if environment is None:
            return
        self.values = dict(environment)
        if not self._hooked:
            self._hooked = True
            sys.addaudithook(self._audit)

    def _audit(self, event: str, arguments: tuple[bytes | str | int | None, ...]) -> None:
        match event, arguments:
            case "os.putenv", (bytes() as key, bytes() as value):
                self.values[os.fsdecode(key)] = os.fsdecode(value)
            case "os.unsetenv", (bytes() as key,):
                self.values.pop(os.fsdecode(key), None)


_ENVIRONMENT = _EnvironmentRecord()


def _interpreter_state() -> _InterpreterState:
    return list(sys.argv), list(sys.path), dict(_ENVIRONMENT.values)


def _list_change(before: Sequence[str], after: Sequence[str]) -> str | None:
    changes = []
    for tag, before_start, before_end, after_start, after_end in SequenceMatcher(
        None, before, after, autojunk=False,
    ).get_opcodes():
        if tag == "equal":
            continue
        if tag == "insert":
            changes.append(f"added {after[after_start:after_end]!r}")
        elif tag == "delete":
            changes.append(f"removed {before[before_start:before_end]!r}")
        else:
            changes.append(
                f"replaced {before[before_start:before_end]!r} with {after[after_start:after_end]!r}"
            )
    return "; ".join(changes) or None


def _environment_change(before: dict[str, str], after: dict[str, str]) -> str | None:
    changes = []
    for key in sorted(before.keys() | after.keys()):
        previous = before.get(key)
        current = after.get(key)
        if previous == current:
            continue
        if previous is None:
            changes.append(f"added {key!r}: {current!r}")
        elif current is None:
            changes.append(f"removed {key!r}: {previous!r}")
        else:
            changes.append(f"changed {key!r}: {previous!r} -> {current!r}")
    return "; ".join(changes) or None


def _interpreter_changes(before: _InterpreterState, after: _InterpreterState) -> str | None:
    changes = []
    if (change := _list_change(before[0], after[0])) is not None:
        changes.append(f"sys.argv: {change}")
    if (change := _list_change(before[1], after[1])) is not None:
        changes.append(f"sys.path: {change}")
    if (change := _environment_change(before[2], after[2])) is not None:
        changes.append(f"os.environ: {change}")
    return "; ".join(changes) or None


type _SourcePosition = tuple[int, int]
type _AssertSpan = tuple[_SourcePosition, _SourcePosition]


def _assert_spans(tree: ast.Module) -> tuple[_AssertSpan, ...]:
    return tuple(
        ((node.lineno, node.col_offset), (node.end_lineno, node.end_col_offset))
        for node in ast.walk(tree)
        if isinstance(node, ast.Assert) and node.end_lineno is not None and node.end_col_offset is not None
    )


def _starts_in_assertion(position: dis.Positions | None, spans: tuple[_AssertSpan, ...]) -> bool:
    if position is None or position.lineno is None or position.col_offset is None:
        return False
    start = (position.lineno, position.col_offset)
    return any(first <= start < last for first, last in spans)


class _AssertionCounter:
    """Observe entry to assertion statements and assertion implementations."""

    def __init__(self, inventory: RepositoryInventory) -> None:
        self._tool: int | None = None
        self._marks: list[int] = []
        self._count = 0
        self.inventory = inventory
        self._offsets: dict[tuple[str, CodeType], frozenset[int]] = {}
        self._spans: dict[str, tuple[_AssertSpan, ...]] = {}
        self._external: set[str] = set()
        case = unittest.TestCase()
        contexts = {
            "assertRaises": case.assertRaises(Exception),
            "assertRaisesRegex": case.assertRaisesRegex(Exception, ""),
            "assertWarns": case.assertWarns(Warning),
            "assertWarnsRegex": case.assertWarnsRegex(Warning, ""),
            "assertLogs": case.assertLogs(),
            "assertNoLogs": case.assertNoLogs(),
        }
        self._context_checks: dict[CodeType, bool] = {
            vars(unittest.TestCase)[name].__code__: False for name in contexts
        }
        for context in contexts.values():
            self._observe_method(vars(type(context))["__exit__"])

    def observe_pytest(self, pytest: ModuleType) -> None:
        """Include the assertions made when exiting a pytest context manager."""
        self._observe_method(type(pytest.raises(Exception)).__exit__)
        self._observe_method(type(pytest.warns(Warning)).__exit__)

    def _observe_method(self, method: FunctionType) -> None:
        """Observe the implementation of a runner's assertion method."""
        self._context_checks[method.__code__] = True

    def _ensure_tool(self) -> int | None:
        if self._tool is not None:
            return self._tool
        for tool_id in (3, 4):
            if sys.monitoring.get_tool(tool_id) is None:
                sys.monitoring.use_tool_id(tool_id, "qg test assertions")
                sys.monitoring.register_callback(
                    tool_id, sys.monitoring.events.INSTRUCTION, self._on_instruction,
                )
                sys.monitoring.register_callback(tool_id, sys.monitoring.events.LINE, self._on_line)
                events = sys.monitoring.events
                self._tool = tool_id
                sys.monitoring.register_callback(tool_id, events.PY_START, self._on_entry)
                sys.monitoring.register_callback(tool_id, events.PY_RESUME, self._on_entry)
                sys.monitoring.set_events(tool_id, events.PY_START | events.PY_RESUME)
                return tool_id
        return None

    def start(self) -> None:
        """Begin observing assertions during a test."""
        tool = self._ensure_tool()
        if tool is not None:
            self._marks.append(self._count)

    def stop(self) -> int | None:
        """Return the count for the active test, or None if observation was unavailable."""
        if not self._marks:
            return None
        return int(self._count != self._marks.pop())

    def _on_entry(self, code: CodeType, _offset: int) -> _MonitorReturn | None:
        offsets = self._offsets_for(code)
        external_assertion = code.co_filename in self._external and code.co_name.lower().startswith("assert")
        if self._context_checks.get(code, external_assertion):
            self._count += 1
            return None
        if offsets:
            assert self._tool is not None
            events = sys.monitoring.events
            sys.monitoring.set_local_events(self._tool, code, events.INSTRUCTION | events.LINE)
        return sys.monitoring.DISABLE

    def _on_line(self, code: CodeType, _line: int) -> _MonitorReturn:
        """Observe the exact offset when a line event replaces an instruction event."""
        if not self._offsets_for(code):
            return sys.monitoring.DISABLE
        self._on_instruction(code, sys._getframe(1).f_lasti)
        return None

    def _on_instruction(self, code: CodeType, offset: int) -> _MonitorReturn:
        if offset not in self._offsets_for(code):
            return sys.monitoring.DISABLE
        self._count += 1
        return None

    def _offsets_for(self, code: CodeType) -> frozenset[int]:
        filename = code.co_filename
        key = (filename, code)
        if key not in self._offsets:
            if filename not in self._spans:
                self._spans[filename] = self._read_spans(filename)
            spans = self._spans[filename]
            self._offsets[key] = frozenset(
                instruction.offset for instruction in dis.get_instructions(code)
                if _starts_in_assertion(instruction.positions, spans)
            ) if spans else frozenset()
        return self._offsets[key]

    def _read_spans(self, filename: str) -> tuple[_AssertSpan, ...]:
        """Index external files by origin and repository files by assertion spans."""
        if filename.startswith("<"):
            return ()
        source = self.inventory.source(filename)
        if source is None:
            self._external.add(filename)
            return ()
        try:
            path = self.inventory.root / source
            return _assert_spans(read_python(str(path), path).tree)
        except (OSError, RuntimeError, SourceReadError):
            return ()


_ASSERTION_COUNTER: _AssertionCounter | None = None


def assertion_counter(inventory: RepositoryInventory) -> _AssertionCounter:
    """Share monitoring callbacks while keeping code classifications local to one run."""
    global _ASSERTION_COUNTER
    if _ASSERTION_COUNTER is None:
        _ASSERTION_COUNTER = _AssertionCounter(inventory)
    counter = _ASSERTION_COUNTER
    if counter.inventory is not inventory:
        counter.inventory = inventory
        counter._spans.clear()
        counter._offsets.clear()
        counter._external.clear()
        sys.monitoring.restart_events()
    return counter


def cpu_time() -> float:
    """Read process CPU time plus the user and system time of reaped children."""
    children = resource.getrusage(resource.RUSAGE_CHILDREN)
    return process_time() + children.ru_utime + children.ru_stime


class _MonitorReturn(Protocol):
    """Mark the sentinel a system monitoring callback returns."""


class _LeakFailure(NamedTuple):
    test: unittest.TestCase
    detail: str


class _NoJournal:
    """Accept test start and end events when no journal is configured."""

    def started(self, name: str) -> None:
        """Ignore NAME starting."""
        return None

    def ended(self, name: str) -> None:
        """Ignore NAME ending."""
        return None


_NO_JOURNAL = _NoJournal()


_SETUP_FIXTURES = ("setUpClass (", "setUpModule (")


_REPLAY_OUTCOMES = {**PORTABLE_OUTCOMES, _EXPECTED_FAILURE: _EXPECTED_FAILURE}


class _ShardResult(_TextTestResult):
    event_fields = (
        ("skipped", "skipped"),
        ("expected failure", "expectedFailures"),
        ("unexpected success", "unexpectedSuccesses"),
        ("failure", "failures"),
        ("error", "errors"),
    )

    position: int
    started_at: float
    started_wall: float
    started_cpu: float
    passed_tests: list[unittest.TestCase]

    def __init__(
        self, stream: _WritelnDecorator, *, descriptions: bool, verbosity: int,
        ids: list[str] | None, observe: Observe | None,
    ) -> None:
        super().__init__(stream, descriptions, verbosity)
        self.discover_ids = ids is None
        self.ids = [] if ids is None else ids
        self.worker_pid = os.getpid()
        self.observe = observe
        self.journal: Journal | _NoJournal = _NO_JOURNAL
        self.raised: dict[int | str, list[Failure]] = {}
        self.records: list[ReportRecord] = []
        self.started: list[int] = []
        self.fixtures: list[CaseEvent] = []
        self.fixture_outcomes: dict[str, str] = {}
        self.initial_state: _InterpreterState = ([], [], {})
        self.offsets = dict.fromkeys((field for _, field in self.event_fields), 0)
        self.scheduled_test: unittest.TestCase | None = None
        self.active_test: unittest.TestCase | None = None
        self.counter = assertion_counter(current_inventory.get())

    @override
    def startTest(self, test: unittest.TestCase) -> None:
        if self.discover_ids:
            self.position = len(self.ids)
            self.ids.extend(_test_ids([test]))
            self.scheduled_test = test
        if test is not self.scheduled_test:
            name = _test_ids([test])[0]
            raise ValueError(f"unexpected unittest occurrence {name!r}")
        if self.active_test is not None:
            raise ValueError(f"unittest occurrence {self.ids[self.position]!r} started again before stopping")
        self.active_test = test
        self.passed_tests = []
        self.started.append(self.position)
        self.emit("started", self.position)
        self.journal.started(self.ids[self.position])
        super().startTest(test)
        self.initial_state = _interpreter_state()
        self.counter.start()
        self.started_at = time.monotonic()
        self.started_wall = wall_time()
        self.started_cpu = cpu_time()

    @override
    def stopTestRun(self) -> None:
        super().stopTestRun()
        if self.testsRun != len(self.started):
            raise ValueError(f"unittest counted {self.testsRun} tests but started {len(self.started)}")

    @override
    def addSuccess(self, test: unittest.TestCase) -> None:
        super().addSuccess(test)
        self.passed_tests.append(test)

    @override
    def addSubTest(
        self, test: unittest.TestCase, subtest: unittest.TestCase, err: ExceptionInfo | None,
    ) -> None:
        super().addSubTest(test, subtest, err)
        if err is None:
            self.passed_tests.append(subtest)

    @override
    def addSkip(self, test: unittest.TestCase, reason: str) -> None:
        super().addSkip(test, reason)
        self.fixture_event(test, _SKIPPED, reason)

    @override
    def addError(self, test: unittest.TestCase, err: ExceptionInfo) -> None:
        super().addError(test, err)
        self.fixture_event(test, "error", self.errors[-1][1])

    def _exc_info_to_string(self, err: ExceptionInfo, test: unittest.TestCase) -> str:
        active, error = self.active_test, err[1]
        assert error is not None
        key: int | str
        if active is None or isinstance(test, _error_holder(unittest.suite)):
            key = name = test.id()
            phase = Phase.SETUP if name.startswith(_SETUP_FIXTURES) else Phase.CLEANUP
            failure = describe_failure(error, phase)
        else:
            key, name = self.position, self.ids[self.position]
            failure = describe_failure(error, case_phase(active, error), active.failureException)
        self.raised.setdefault(key, []).append(failure)
        rendered: str = _exc_info_to_string(super())(err, test)
        if isinstance(error, MemoryError) and (bound := _memory_bound_text()) is not None:
            return f"{RunLimits.memory_failure(bound, name)}\n{rendered}"
        return rendered

    def fixture_event(self, test: unittest.TestCase, outcome: str, detail: str) -> None:
        if isinstance(test, _error_holder(unittest.suite)):
            name = test.id()
            event = (name, outcome, detail)
            self.fixtures.append(event)
            self.fixture_outcomes[name] = outcome
            self.emit("fixture", event)

    @override
    def stopTest(self, test: unittest.TestCase) -> None:
        assertions = self.counter.stop()
        stopped_wall = wall_time()
        stopped_at = time.monotonic()
        if test is not self.active_test:
            raise ValueError(f"unittest occurrence {_test_ids([test])[0]!r} stopped without starting")
        self.journal.ended(self.ids[self.position])
        if (leak := _interpreter_changes(self.initial_state, _interpreter_state())) is not None:
            self.failures.append(_LeakFailure(test, leak + "\n"))
            self.raised.setdefault(self.position, []).append(Failure(FailureKind.OTHER, message=leak))
        cpu_seconds = cpu_time() - self.started_cpu
        self.active_test = None
        if sys.exception() is None:
            events = list(self.events(test))
            outcome = _case_outcome(events)
            if outcome is None:
                name = self.ids[self.position]
                raise ValueError(f"unittest occurrence {name!r} stopped without an outcome")
            self.record(
                test,
                outcome,
                events,
                None,
                measurements=_StopMeasurements(
                    duration=stopped_at - self.started_at, started_wall=self.started_wall,
                    stopped_wall=stopped_wall, cpu_seconds=cpu_seconds, assertions=assertions,
                ))
        super().stopTest(test)

    def record(
        self,
        test: unittest.TestCase,
        outcome: str,
        events: list[CaseEvent],
        fixture: str | None,
        *,
        measurements: _StopMeasurements = _DEFAULT_MEASUREMENTS,
    ) -> None:
        record: ReportRecord = [
            self.position, self.ids[self.position], outcome, events, measurements.duration, fixture,
            self.worker_pid, measurements.started_wall, measurements.stopped_wall,
            measurements.cpu_seconds, _case_source(test), measurements.assertions,
        ]
        self.records.append(record)
        self.emit("terminal", record)

    def emit(self, event: str, value: JsonValue) -> None:
        if self.observe is not None:
            self.observe(event, value)

    def events(self, current: unittest.TestCase) -> Iterator[CaseEvent]:
        for test in self.passed_tests:
            yield self.event_id(test, current), "passed", ""
        yield from self.result_events(current)

    def result_events(self, current: unittest.TestCase) -> Iterator[CaseEvent]:
        for outcome, field in self.event_fields:
            entries = getattr(self, field)
            for entry in entries[self.offsets[field]:]:
                test, detail = entry if isinstance(entry, tuple) else (entry, "")
                if not isinstance(test, _error_holder(unittest.suite)):
                    yield (
                        self.event_id(test, current),
                        _LEAK if isinstance(entry, _LeakFailure) else outcome,
                        detail,
                    )
            self.offsets[field] = len(entries)

    def event_id(self, test: unittest.TestCase, current: unittest.TestCase) -> str:
        return self.ids[self.position] if test is current else _test_ids([test])[0]


def _case_outcome(events: Iterable[Sequence[str]]) -> str | None:
    outcomes = {outcome for _, outcome, _ in events}
    if _PASSED in outcomes:
        outcomes.discard(_SKIPPED)
    return max(outcomes, key=EVENT_OUTCOMES.index, default=None)


_error_holder = attrgetter("_ErrorHolder")
_module_setup_failed = attrgetter("_moduleSetUpFailed")
_failed_test = attrgetter("_FailedTest")


class _ShardSuite(unittest.TestSuite):
    def __init__(self, tests: Iterable[unittest.TestCase], positions: Iterable[int]) -> None:
        super().__init__(tests)
        self.positions = iter(positions)

    def _handle_class_set_up(self, test: unittest.TestCase, result: _ShardResult) -> None:
        result.position = next(self.positions)
        result.active_test = result.scheduled_test = None
        setup = vars(unittest.TestSuite).get("_handleClassSetUp")
        if not callable(setup):
            raise TypeError("unittest class setup must be callable")
        setup(self, test, result)
        fixture = _blocking_fixture(test, result)
        if fixture is None:
            result.scheduled_test = test
            return
        outcome = result.fixture_outcomes.get(fixture)
        if outcome is not None:
            result.record(test, _FIXTURE_SKIPPED if outcome == _SKIPPED else _BLOCKED, [], fixture)


_shard_suite_class_setup = "_handleClassSetUp"
setattr(_ShardSuite, _shard_suite_class_setup, _ShardSuite._handle_class_set_up)


def _blocking_fixture(test: unittest.TestCase, result: _ShardResult) -> str | None:
    cls = type(test)
    if _module_setup_failed(result):
        return f"setUpModule ({cls.__module__})"
    for base in cls.__mro__:
        attributes = vars(base)
        if "_classSetupFailed" in attributes:
            if attributes["_classSetupFailed"]:
                return f"setUpClass ({unittest.util.strclass(cls)})"
            break
    return None


def _flatten(suite: unittest.TestSuite) -> Iterator[unittest.TestCase]:
    cls = type(suite)
    base = unittest.suite.BaseTestSuite
    if cls.run not in (base.run, unittest.TestSuite.run) or cls.__call__ is not base.__call__:
        raise ValueError(
            f"discovery suite {cls.__qualname__} in module {cls.__module__}: "
            "expected standard unittest suite execution, got a custom run or __call__"
        )
    for test in suite:
        if isinstance(test, unittest.suite.BaseTestSuite):
            yield from _flatten(test)
        else:
            yield test


def _discover(
    start: str, pattern: str, loader: unittest.TestLoader | None = None,
) -> list[unittest.TestCase]:
    loader = loader if loader is not None else unittest.TestLoader()
    try:
        suite = loader.discover(start, pattern)
    except ImportError as error:
        raise ValueError(
            f"discovery start {start!r}: expected an importable test directory, got {error}"
        ) from error
    return list(_flatten(suite))


def _fixture_module(test: unittest.TestCase, test_id: str) -> str:
    if isinstance(test, _failed_test(unittest.loader)):
        return test_id.removeprefix("unittest.loader._FailedTest.")
    return type(test).__module__


@dataclass(frozen=True)
class _DiscoveryScope:
    root: Path
    start: Path
    top: Path
    pattern: str

    def usable(self) -> bool:
        """Allow module loading only for discovery rooted inside this checkout."""
        return self.start.is_dir() and self.start.is_relative_to(self.root)

    def loaded(self, files: Iterable[str]) -> list[Path]:
        """Keep the FILES under the start directory."""
        paths = ((self.root / name).resolve() for name in files)
        return [path for path in paths if path.is_relative_to(self.start)]

    def package_hook(self, files: Iterable[str]) -> str | None:
        """Name the first package __init__.py above a loaded file that defines load_tests, or None."""
        inits = {
            self.start / directory / "__init__.py"
            for path in self.loaded(files) for directory in path.relative_to(self.start).parents
        }
        for init in sorted(inits):
            hook = _package_hook(init, init.relative_to(self.root)) if init.is_file() else None
            if hook is not None:
                return hook
        return None


def _package_hook(init: Path, shown: Path) -> str | None:
    try:
        tree = read_python(str(shown), init).tree
    except SourceReadError as error:
        return f"package {shown} does not parse, so it may define load_tests: cannot read {error}"
    names = {getattr(node, attr, None) for node in ast.walk(tree) for attr in ("id", "name", "asname")}
    return f"package {shown} defines load_tests" if "load_tests" in names else None


def _scope(root: Path, start: str, top: str | None, pattern: str) -> _DiscoveryScope:
    base = root.resolve()
    first = (base / start).resolve()
    return _DiscoveryScope(base, first, (base / top).resolve() if top is not None else first, pattern)


_find_test_path = attrgetter("_find_test_path")


def _selected_files(files: Iterable[str]) -> tuple[set[Path], set[Path]]:
    selected = {Path(name).resolve() for name in files}
    return selected, {parent for file in selected for parent in file.parents}


class _SelectingLoader(unittest.TestLoader):
    """Load the selected files that discovery would load, by following discovery's package walk."""

    def __init__(self, files: Iterable[str]) -> None:
        super().__init__()
        self.files, self.directories = _selected_files(files)

    def _find_test_path(
        self, full_path: str, pattern: str, **options: bool,
    ) -> tuple[unittest.TestSuite | None, bool]:
        path = Path(full_path).resolve()
        package = path / "__init__.py"
        if path in self.files or package in self.files:
            suite: tuple[unittest.TestSuite | None, bool] = _find_test_path(super())(
                full_path, pattern, **options
            )
            return suite
        return None, path in self.directories and (package.is_file() or options.get("namespace", False))


class _ExcludingLoader(unittest.TestLoader):
    """Load everything discovery would load outside the excluded files."""

    def __init__(self, excluded: Iterable[str]) -> None:
        super().__init__()
        self.excluded, _directories = _selected_files(excluded)

    def _find_test_path(
        self, full_path: str, pattern: str, **options: bool,
    ) -> tuple[unittest.TestSuite | None, bool]:
        path = Path(full_path).resolve()
        if not self.excluded.isdisjoint((path, path / "__init__.py")):
            return None, path.is_dir()
        suite: tuple[unittest.TestSuite | None, bool] = _find_test_path(super())(
            full_path, pattern, **options
        )
        return suite


def _loader(files: Sequence[str], excluded: Sequence[str]) -> unittest.TestLoader:
    if excluded:
        return _ExcludingLoader(excluded)
    return _SelectingLoader(files) if files else unittest.TestLoader()


SHARDS_KIND = "shards"
UNITTEST_KIND = "unittest"
_DISCOVERY_PREFIXES = {SHARDS_KIND: (), UNITTEST_KIND: ("discover",)}


def _positional_arguments(kind: str, unknown: Sequence[str]) -> list[str]:
    return [argument for argument in unknown if not argument.startswith("-")] if kind == UNITTEST_KIND else []


def _discovery_reading(
    kind: str, arguments: Sequence[str],
) -> tuple[argparse.Namespace, list[str]] | str:
    prefix = _DISCOVERY_PREFIXES.get(kind)
    if prefix is None:
        return _NOT_DISCOVERY
    parser = argparse.ArgumentParser(add_help=False, exit_on_error=False)
    parser.add_argument("-s", "--start-directory", dest="start")
    parser.add_argument("-p", "--pattern", default=InventoryClasses.DISCOVERY_PATTERN)
    parser.add_argument("-t", "--top-level-directory", dest="top")
    parser.add_argument("-k", action="append")
    try:
        options, unknown = parser.parse_known_args(arguments[len(prefix):])
    except argparse.ArgumentError as error:
        return f"has unreadable discovery options: {error}"
    if tuple(arguments[:len(prefix)]) != prefix:
        return _NOT_DISCOVERY
    return options, _positional_arguments(kind, unknown)


_NOT_DISCOVERY = "is not discovery with -s, so loading files by name cannot follow it"


def discovery_start(kind: str, arguments: Sequence[str]) -> tuple[str, str] | None:
    """Read the start directory and filename pattern of a unittest discovery command."""
    result = _discovery_reading(kind, arguments)
    if isinstance(result, str):
        return None
    options, positional = result
    return options.start or next(iter(positional), "."), options.pattern


def selection_widening(root: Path, kind: str, arguments: Sequence[str], files: Sequence[str]) -> str | None:
    """Name why loading FILES by name may run other tests than the KIND command's discovery, or None."""
    result = _discovery_reading(kind, arguments)
    if isinstance(result, str):
        return result
    reading, positional = result
    if reading.start is None:
        return _NOT_DISCOVERY
    if positional:
        return (
            f"has positional discovery argument {positional[0]!r}, "
            "so loading files by name cannot follow it"
        )
    scope = _scope(root, reading.start, reading.top, reading.pattern)
    if not scope.usable():
        return (
            f"has start {reading.start!r} that is not a directory under the root, "
            "so loading files by name cannot follow it"
        )
    reason = scope.package_hook(files)
    return None if reason is None else f"cannot load files by name: {reason}"


def _ordered_blocks(
    tests: Sequence[unittest.TestCase], ids: Sequence[str],
) -> list[list[int]]:
    modules = [_fixture_module(test, test_id) for test, test_id in zip(tests, ids, strict=True)]
    last = {module: index for index, module in enumerate(modules)}
    start = end = 0
    blocks: list[list[int]] = []
    for index, module in enumerate(modules):
        end = max(end, last[module])
        if index == end:
            blocks.append(list(range(start, end + 1)))
            start = end + 1
    return sorted(blocks, key=len, reverse=True)


def _test_ids(tests: Iterable[unittest.TestCase]) -> list[str]:
    module = sys.modules.get("coverage")
    active = module.Coverage.current() if module is not None else None
    with contextlib.ExitStack() as restore:
        if active is not None:
            active.stop()
            restore.callback(active.start)
        return [test.id() for test in tests]


class _ShardRunner(unittest.TextTestRunner):
    def __init__(
        self, stream: TextIO, ids: list[str], observe: Observe | None,
        journal: Journal | None = None,
    ) -> None:
        super().__init__(stream=stream, warnings=None if sys.warnoptions else "default")
        self.ids = ids
        self.observe = observe
        self.journal = journal

    @override
    def _makeResult(self) -> _ShardResult:
        result = _ShardResult(
            self.stream, descriptions=self.descriptions, verbosity=self.verbosity,
            ids=self.ids, observe=self.observe,
        )
        result.journal = self.journal or _NO_JOURNAL
        return result


def _run_cases(
    tests: Sequence[unittest.TestCase], ids: list[str], selected: Sequence[int],
    observe: Observe | None, journal: Journal | None = None,
) -> _ShardResult:
    suite = _ShardSuite([tests[position] for position in selected], selected)
    with open(os.devnull, "w", encoding="utf-8") as stream:
        result = _ShardRunner(stream, ids, observe, journal).run(suite)
    if not isinstance(result, _ShardResult):
        raise ValueError("unittest runner did not return a shard result")
    return result


def _execute(
    tests: Sequence[unittest.TestCase], ids: list[str],
    journal: Journal | None = None,
) -> _WorkerReport:
    result = _run_cases(tests, ids, range(len(tests)), None, journal)
    return {"ids": ids, "records": result.records, "fixtures": result.fixtures, "started": result.started}


def _discovery_difference(expected: Sequence[str], actual: Sequence[str], worker: int) -> str | None:
    absent = "<end of discovery>"
    pairs = itertools.zip_longest(expected, actual, fillvalue=absent)
    for position, (want, got) in enumerate(pairs, 1):
        if want != got:
            return f"worker {worker} discovery differs at position {position}: expected {want!r}, got {got!r}"
    return None


def _record_problems[Record](expected: Iterable[int], records: Sequence[Record]) -> dict[str, list[int]]:
    counts = Counter(map(record_position, records))
    return {
        "missing": sorted(set(expected) - counts.keys()),
        "unexpected": sorted(counts.keys() - set(expected)),
        "duplicated": sorted(position for position, count in counts.items() if count > 1),
    }


def _position_label(ids: Sequence[str], position: int) -> str:
    name = ids[position] if 0 <= position < len(ids) else "<outside discovery>"
    return f"position {position + 1} ({name!r})"


def _position_labels(ids: Sequence[str], positions: Iterable[int]) -> str:
    return ", ".join(_position_label(ids, position) for position in positions)


def valid_ids[Value](ids: Value) -> TypeGuard[list[str]]:
    """Recognize a discovery receipt containing only string test identifiers."""
    return isinstance(ids, list) and all(isinstance(name, str) for name in ids)


def _valid_event[Value](event: Value, outcomes: Sequence[str]) -> bool:
    return (
        isinstance(event, (list, tuple)) and len(event) == 3
        and all(isinstance(item, str) for item in event) and event[1] in outcomes
    )


def valid_duration[Value](value: Value) -> TypeGuard[int | float]:
    """Recognize finite, nonnegative elapsed seconds in a driver receipt."""
    return (type(value) is int or type(value) is float) and 0 <= value <= sys.float_info.max


def valid_events[Value](events: Value, outcomes: Sequence[str]) -> TypeGuard[list[Sequence[str]]]:
    """Validate event triples and their outcomes before interpreting worker evidence."""
    return isinstance(events, list) and all(map(functools.partial(_valid_event, outcomes=outcomes), events))


def _validate_fixture_record(
    label: str, record: ReportRecord, outcome: str, fixture_events: set[tuple[str, str]],
) -> None:
    _, _, _, events, duration, fixture, *_ = record
    if not isinstance(fixture, str):
        raise ValueError(f"{label}: expected a setup fixture ID, got {fixture!r}")
    if (duration, events) != (None, []):
        raise ValueError(f"{label}: invalid timing or case events for {outcome!r}")
    if (fixture, _FIXTURE_OUTCOMES[outcome]) not in fixture_events:
        raise ValueError(f"{label}: missing setup fixture evidence for {outcome!r}: {fixture!r}")


def _validate_case_record(label: str, record: ReportRecord) -> None:
    _, _, outcome, events, duration, fixture, *_ = record
    if not valid_events(events, EVENT_OUTCOMES):
        raise ValueError(f"{label}: invalid unittest outcome events")
    if outcome != _case_outcome(events) or fixture is not None or not valid_duration(duration):
        raise ValueError(f"{label}: invalid outcome or duration: {outcome!r}, {duration!r}")


def _validate_terminal(
    ids: list[str], records: list[ReportRecord], fixture_events: set[tuple[str, str]],
) -> None:
    for record in records:
        position = record_position(record)
        name, outcome = record[1:3]
        label = _position_label(ids, position)
        if name != ids[position]:
            raise ValueError(f"{label}: expected the discovery ID, got {name!r}")
        if not isinstance(outcome, str):
            raise ValueError(f"{label}: invalid outcome {outcome!r}")
        if outcome in _FIXTURE_OUTCOMES:
            _validate_fixture_record(label, record, outcome, fixture_events)
        else:
            _validate_case_record(label, record)


def _valid_position[Value](position: Value) -> TypeGuard[int]:
    return type(position) is int


def _validate_starts[Record](
    ids: list[str], expected: list[int], records: Sequence[Record], started: list[int],
) -> None:
    terminal = [array(record, "terminal record") for record in records]
    measured = [record_position(record) for record in terminal if record[4] is not None]
    if started[:len(measured)] != measured:
        detail = _position_labels(ids, sorted(set(started) | set(measured)))
        raise ValueError(f"started occurrences disagree with measured records: {detail}")
    outstanding = started[len(measured):]
    allowed = expected[len(records):len(records) + 1]
    if outstanding not in ([], allowed):
        raise ValueError(f"unexpected outstanding starts: {_position_labels(ids, outstanding)}")


def record_position[Value](record: Value) -> int:
    """Read the discovery position of a terminal worker record."""
    if not isinstance(record, list):
        raise ValueError(f"invalid terminal record: {record!r}")
    position = record[0] if record else None
    if not _valid_position(position):
        raise ValueError(f"invalid terminal record: {record!r}")
    return position


def record_cpu(record: ReportRecord) -> float | None:
    """Return validated CPU seconds when supplied by the worker."""
    if record[9] is None:
        return None
    cpu = record[9]
    if record[5] is None and valid_duration(cpu):
        return cpu
    raise ValueError(f"position {record_position(record) + 1}: invalid terminal CPU time")


def valid_assertion_count[Value](value: Value) -> TypeGuard[int]:
    """Recognize a nonnegative executed assertion count."""
    return type(value) is int and value >= 0


def record_assertions(record: ReportRecord) -> int | None:
    """Read the worker's executed assertion count, including explicit unavailability."""
    value = record[11]
    if value is None or valid_assertion_count(value):
        return value
    raise ValueError(f"position {record_position(record) + 1}: invalid executed assertion count {value!r}")


def record_source(record: ReportRecord) -> str | None:
    """Return the repository-relative file defining the record's test, or None when the worker found none."""
    source = record[10]
    if source is None or (isinstance(source, str) and source):
        return source
    raise ValueError(f"position {record_position(record) + 1}: invalid test source {source!r}")


def _record_problem_detail[Record](ids: list[str], expected: list[int], records: Sequence[Record]) -> str:
    return "; ".join(
        f"{name} {_position_labels(ids, positions)}"
        for name, positions in _record_problems(expected, records).items() if positions
    )


def _setup_fixtures[Value](fixtures: Value) -> set[tuple[str, str]]:
    if not valid_events(fixtures, ("error", "skipped")):
        raise ValueError("invalid unittest fixture events")
    return {
        (name, outcome) for name, outcome, _ in fixtures
        if name.startswith(_SETUP_FIXTURES)
    }


def _validate_started[Record, Started](
    ids: list[str], expected: list[int], records: Sequence[Record], started: Started,
) -> None:
    if started is None:
        return
    if not isinstance(started, list) or not all(map(_valid_position, started)):
        raise ValueError(f"invalid started occurrences: {started!r}")
    _validate_starts(ids, expected, records, started)


def validate_records[Records, Fixtures](
    ids: list[str], records: Records, fixtures: Fixtures, *, started: Sequence[JsonValue] | None = None,
) -> None:
    """Require one terminal record per discovered occurrence, in discovery order."""
    if not isinstance(records, list):
        raise ValueError("expected a list of terminal records")
    _validate_records(ids, records, fixtures, [range(len(ids))], started=started)


def _validate_records[Fixtures, Started](
    ids: list[str], records: list[ReportRecord], fixtures: Fixtures, claimed: Iterable[Iterable[int]], *,
    started: Started,
) -> None:
    positions = []
    for record in records:
        position = record_position(record)
        positions.append(position)
        if len(record) != 12:
            raise ValueError(f"{_position_label(ids, position)}: invalid terminal record shape")
        record_cpu(record)
        record_source(record)
        record_assertions(record)
    expected = list(itertools.chain.from_iterable(claimed))
    if details := _record_problem_detail(ids, expected, records):
        raise ValueError(
            f"shard record validation failed: expected one record per discovery position, got {details}"
        )
    if positions != expected:
        raise ValueError(f"out-of-order terminal records: {_position_labels(ids, positions)}")
    _validate_terminal(ids, records, _setup_fixtures(fixtures))
    _validate_started(ids, expected, records, started)


def _validate_reports(ids: list[str], reports: list[_WorkerReport]) -> None:
    for worker, report in enumerate(reports, 1):
        difference = _discovery_difference(ids, report["ids"], worker)
        if difference:
            raise ValueError(difference)
    records = sorted(_records(reports), key=record_position)
    fixtures = [event for report in reports for event in report.get("fixtures", [])]
    validate_records(ids, records, fixtures, started=_report_starts(reports))


def _valid_positions[Value](positions: Sequence[Value]) -> TypeGuard[Sequence[int]]:
    return all(map(_valid_position, positions))


def _report_starts(reports: list[_WorkerReport]) -> list[int] | None:
    if any("started" not in report for report in reports):
        return None
    positions: list[int] = []
    for report in reports:
        started = report["started"]
        if not _valid_positions(started):
            raise ValueError(f"invalid started occurrences: {started!r}")
        positions.extend(started)
    return sorted(positions)


def _records(reports: list[_WorkerReport]) -> list[ReportRecord]:
    return [record for report in reports for record in report["records"]]


def _worker_prefix(raw: str) -> list[str]:
    try:
        prefix = load_json(raw)
    except ValueError as error:
        raise argparse.ArgumentTypeError(f"expected a JSON command prefix, got {raw!r}") from error
    if not _valid_prefix(prefix):
        raise argparse.ArgumentTypeError(f"expected a nonempty JSON list of command arguments, got {raw!r}")
    return prefix


def _valid_prefix[Value](prefix: Value) -> TypeGuard[list[str]]:
    return isinstance(prefix, list) and bool(prefix) and all(isinstance(arg, str) and arg for arg in prefix)


def _optional_environment[Value](value: Value) -> TypeGuard[dict[str, str] | None]:
    return value is None or isinstance(value, dict) and all(isinstance(item, str) for item in value.values())


def _environment(raw: str) -> dict[str, str]:
    """Read the variables a suite's process started with."""
    try:
        document: object = json.loads(raw)
    except ValueError as error:
        raise argparse.ArgumentTypeError(f"expected a JSON environment, got {raw!r}") from error
    if _optional_environment(document) and document is not None:
        return document
    raise argparse.ArgumentTypeError(f"expected a JSON object of strings, got {raw!r}")


class _WorkerPlan(TypedDict):
    ids: list[str]
    blocks: list[list[int]]
    journal: NotRequired[str | None]


def _valid_blocks[Value](blocks: Value) -> TypeGuard[list[list[int]]]:
    if not isinstance(blocks, list):
        return False
    for block in blocks:
        if not isinstance(block, list) or not block or not _valid_positions(block):
            return False
    return True


def _read_worker_plan(path: Path) -> _WorkerPlan:
    document = load_json(path.read_text(encoding="utf-8"))
    match document:
        case {"ids": ids, "blocks": blocks} if (
            valid_ids(ids) and _valid_blocks(blocks)
        ):
            fields = mapping(document, "plan")
            journal = fields.get("journal")
            if journal is not None and not isinstance(journal, str):
                raise ValueError("expected a journal path string")
            plan: _WorkerPlan = {"ids": ids, "blocks": blocks}
            if isinstance(journal, str):
                plan["journal"] = journal
            return plan
    raise ValueError(f"{path}: expected discovery IDs and module blocks")


_CLAIM = struct.Struct("!I")


def _claimed_blocks(counter: Path, worker: int, blocks: list[list[int]]) -> list[list[int]]:
    with counter.open("rb") as stream:
        fcntl.flock(stream, fcntl.LOCK_SH)
        owners = stream.read()
    return [blocks[index] for index, (owner,) in enumerate(_CLAIM.iter_unpack(owners)) if owner == worker]


@runtime_checkable
class _LineBuffered(Protocol):
    def reconfigure(self, *, line_buffering: bool) -> None:
        ...


def _run_claimed_blocks(
    tests: Sequence[unittest.TestCase], plan: _WorkerPlan, counter_path: Path, index: int, journal: TextIO,
) -> None:
    journal_root = plan.get("journal")
    root = Path(journal_root) if isinstance(journal_root, str) else None
    with counter_path.open("ab") as counter:
        with open_journal(root, f"worker-{index}.jsonl") as shared:
            blocks = plan["blocks"]
            observe = functools.partial(_journal_event, journal)
            while True:
                fcntl.flock(counter, fcntl.LOCK_EX)
                try:
                    claimed = counter.seek(0, os.SEEK_END) // _CLAIM.size
                    if claimed >= len(blocks):
                        block: int | None = None
                    else:
                        counter.write(_CLAIM.pack(index))
                        counter.flush()
                        block = claimed
                finally:
                    fcntl.flock(counter, fcntl.LOCK_UN)
                if block is None:
                    break
                _run_cases(tests, plan["ids"], blocks[block], observe, shared)


def _worker(options: _ShardOptions) -> None:
    if not isinstance(sys.stdout, _LineBuffered):
        raise TypeError("standard output reconfigure must be callable")
    sys.stdout.reconfigure(line_buffering=True)
    assert options.worker is not None
    plan_file, index = options.worker
    path = Path(plan_file).with_name(f"worker-{index}.json")
    plan = _read_worker_plan(Path(plan_file))
    tests = _discover(options.start, options.pattern, _loader(options.files, options.excluded))
    ids = _test_ids(tests)
    with path.with_suffix(".jsonl").open("w", encoding="utf-8") as journal:
        if ids == plan["ids"]:
            _run_claimed_blocks(tests, plan, path.with_name("counter"), int(index), journal)
    path.write_text(json.dumps(ids), encoding="utf-8")


def _worker_journal(path: Path, *, interrupted: bool) -> _WorkerFrames:
    events: _WorkerFrames = {"started": [], "terminal": [], "fixture": []}
    try:
        journal = path.open(encoding="utf-8")
    except FileNotFoundError:
        return events
    with journal:
        for line in journal:
            if interrupted and not line.endswith("\n"):
                break
            event, value = _decode_journal_frame(line)
            _append_worker_frame(events, event, value)
    return events


def _append_worker_frame(events: _WorkerFrames, event: str, value: JsonValue) -> None:
    match event:
        case "terminal":
            record_position(value)
            assert isinstance(value, list)
            events["terminal"].append(value)
        case "fixture":
            events["fixture"].append(value)
        case "started":
            if not _valid_position(value):
                raise ValueError(f"invalid started occurrence: {value!r}")
            events["started"].append(value)
        case _:
            raise ValueError(f"unexpected worker journal event {event!r}")


def _worker_context(
    ids: list[str], records: list[ReportRecord], started: Sequence[int], error: ValueError,
) -> str:
    finished = set(map(record_position, records))
    details = [str(error)]
    for position in reversed(started):
        if position not in finished:
            details.append(f"running test: {_position_label(ids, position)}")
            break
    if (bound := _memory_bound_text()) is not None:
        details.append(f"process memory bound {bound}")
    return "; ".join(details)


def _worker_failure(
    path: Path, ids: list[str], positions: list[int], records: list[ReportRecord], reason: str,
) -> ValueError:
    missing = _record_problems(positions, records)["missing"]
    outstanding = _position_labels(ids, missing) or "none"
    with path.with_suffix(".log").open(encoding="utf-8", errors="replace") as stream:
        tail = "".join(deque(stream, maxlen=50))
    log = indent(tail.rstrip(), "  ")
    return ValueError(
        f"Unrecorded tests: {outstanding}\n{log}\nshard worker {path.name}: {reason}"
    )


class _WorkerSignalError(GateError):
    """Report a worker that a signal ended, so that the whole run ends by the same signal."""

    def __init__(self, detail: str, number: int) -> None:
        super().__init__(detail)
        self.number = number


def _worker_exit_reason(status: int) -> str:
    reason = f"expected exit status 0, got {status}"
    if status < 0:
        return f"{reason} (terminated by signal {-status})"
    return reason


def _worker_records(path: Path, ids: list[str], positions: list[int], status: int) -> _WorkerFrames:
    try:
        return _worker_journal(path.with_suffix(".jsonl"), interrupted=bool(status))
    except (OSError, ValueError, RecursionError) as error:
        reason = f"invalid worker journal: {error}"
        if status:
            reason = f"{_worker_exit_reason(status)}; {reason}"
        raise _worker_failure(path, ids, positions, [], reason) from error


def _read_worker(status: int, path: Path, ids: list[str], claimed: list[list[int]]) -> _WorkerReport:
    positions = list(itertools.chain.from_iterable(claimed))
    events = _worker_records(path, ids, positions, status)
    records, fixtures, started = events["terminal"], events["fixture"], events["started"]
    try:
        if status:
            raise ValueError(_worker_exit_reason(status))
        try:
            discovered = load_json(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, RecursionError) as error:
            raise ValueError(f"expected a readable JSON report at {path}, got {error}") from error
        if not valid_ids(discovered):
            raise ValueError(f"{path}: expected a discovery ID list of strings")
        if ids == discovered:
            _validate_records(ids, records, fixtures, claimed, started=started)
        return {"ids": discovered, "records": records, "fixtures": fixtures, "started": started}
    except ValueError as error:
        reason = _worker_context(ids, records, started, error)
        raise _worker_failure(path, ids, positions, records, reason) from error


def _spawn_worker(
    processes: ProcessSupervisor, argv: list[str], log: Path, environment: dict[str, str],
) -> subprocess.Popen[bytes]:
    try:
        with log.open("wb") as output:
            return ProcessSupervisor.start(
                processes, argv, options=ProcessSupervisor.Options(
                    env=environment, stdout=output, stderr=subprocess.STDOUT,
                ),
            )
    except OSError as error:
        raise ValueError(f"shard worker {shlex.join(argv)}: expected to start, got {error}") from error


def _worker_command(options: _ShardOptions, environment: dict[str, str]) -> list[str]:
    prefix = options.python_prefix or [sys.executable, "-I", "-B"]
    selection = ["--files", *options.files] if options.files else []
    if options.excluded:
        selection = ["--not-files", *options.excluded]
    if options.repository_files is None:
        raise ValueError("starting workers requires --repository-files PATH")
    return [
        *prefix, str(Path(__file__).resolve()), "-s", options.start, "-p", options.pattern, *selection,
        "--environment", json.dumps(environment), "--repository-files", str(options.repository_files),
    ]


def _worker_reports(
    workers: Sequence[tuple[subprocess.Popen[bytes], Path]], ids: list[str], counter: Path,
    blocks: list[list[int]],
) -> list[_WorkerReport]:
    """Read each finished worker's report, or raise the signal that ended one."""
    reports = []
    for index, (child, path) in enumerate(workers):
        status = child.wait()
        try:
            reports.append(_read_worker(status, path, ids, _claimed_blocks(counter, index, blocks)))
        except ValueError as error:
            if status < 0:
                raise _WorkerSignalError(str(error), -status) from error
            raise
    return reports


def _parallel(
    options: _ShardOptions, tests: list[unittest.TestCase], ids: list[str], *,
    blocks: list[list[int]] | None = None,
) -> list[_WorkerReport]:
    if blocks is None:
        blocks = _ordered_blocks(tests, ids)
    environment = explicit_environment() if options.environment is None else options.environment
    command = _worker_command(options, environment)
    with (
        Scratch.directory(prefix="qg-shards-") as directory,
        ProcessSupervisor.supervise(ProcessSupervisor.Mode.INHERITED) as processes,
    ):
        plan = Path(directory) / "plan.json"
        counter = plan.with_name("counter")
        counter.touch()
        document: _WorkerPlan = {"ids": ids, "blocks": blocks, "journal": journal_text(
            journal_for(options.result_report),
        )}
        plan.write_text(json.dumps(document), encoding="utf-8")
        workers = []
        assert options.workers is not None
        for index in range(min(options.workers, len(blocks))):
            argv = [*command, "--worker", str(plan), str(index)]
            path = plan.with_name(f"worker-{index}.json")
            child = _spawn_worker(processes, argv, path.with_suffix(".log"), environment)
            workers.append((child, path))
        return _worker_reports(workers, ids, counter, blocks)


def _print_details(events: Iterable[CaseEvent]) -> None:
    labels = {
        _FAILURE: "FAIL", _ERROR: "ERROR", _UNEXPECTED_SUCCESS: "UNEXPECTED SUCCESS", _LEAK: "FAIL",
    }
    for test_id, outcome, traceback in events:
        if outcome in labels:
            print(f"{'=' * 70}\n{labels[outcome]}: {test_id}\n{'-' * 70}")
            print(traceback, end="")


def _events(records: list[ReportRecord], reports: list[_WorkerReport]) -> Iterator[CaseEvent]:
    for record in records:
        yield from _event_rows(record[3])
    for report in reports:
        yield from _event_rows(report["fixtures"])


def _event_rows[Value](value: Value) -> Iterator[CaseEvent]:
    assert isinstance(value, (list, tuple))
    for row in value:
        match row:
            case [str() as name, str() as outcome, str() as detail]:
                yield name, outcome, detail
            case _:
                raise ValueError(f"invalid event row: {row!r}")


def _summary_status(counts: Counter[str]) -> tuple[bool, str]:
    fields = {
        "failures": counts[_FAILURE] + counts[_LEAK], "errors": counts[_ERROR],
        _SKIPPED: counts[_SKIPPED],
        "expected failures": counts[_EXPECTED_FAILURE],
        "unexpected successes": counts[_UNEXPECTED_SUCCESS],
    }
    failed = any(counts[outcome] for outcome in _FAILED_OUTCOMES)
    status = "FAILED" if failed else "OK"
    suffix = ", ".join(f"{name}={count}" for name, count in fields.items() if count)
    return failed, f"{status} ({suffix})" if suffix else status


def _summary(reports: list[_WorkerReport], elapsed: float) -> int:
    records = sorted(_records(reports), key=record_position)
    events = list(_events(records, reports))
    _print_details(events)
    outcomes = Counter(record[2] for record in records)
    ran = len(records) - outcomes[_BLOCKED] - outcomes[_FIXTURE_SKIPPED]
    completed = ran - outcomes[_SKIPPED]
    counts = Counter(event[1] for event in events)
    failed, status = _summary_status(counts)
    noun = "test" if ran == 1 else "tests"
    print(f"{'-' * 70}\nRan {ran} {noun} in {elapsed:.3f}s\n")
    if (ran, counts[_SKIPPED]) == (0, 0):
        print(status if failed else "NO TESTS RAN")
        return 5
    print(status)
    print(f"CompletedUnskippedTests: {completed}")
    return int(failed)


def _write_result_report(path: Path | None, ids: list[str], reports: list[_WorkerReport], status: int) -> int:
    if path is None:
        return status
    document = {
        "ids": ids,
        "records": sorted(_records(reports), key=record_position),
        "fixtures": [event for report in reports for event in report["fixtures"]],
    }
    try:
        path.write_text(json.dumps(document, allow_nan=False), encoding="utf-8")
    except OSError as error:
        print(f"unittest shards: cannot write test result report {path}: {error}", file=sys.stderr)
        return 1
    return status


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-s", "--start-directory", dest="start", required=True)
    parser.add_argument("-p", "--pattern", default=InventoryClasses.DISCOVERY_PATTERN)
    parser.add_argument("-j", "--workers", type=int)
    parser.add_argument("--worker", nargs=2, help=argparse.SUPPRESS)
    parser.add_argument("--files", nargs="+", default=[], metavar="PATH")
    parser.add_argument("--not-files", nargs="+", default=[], dest="excluded", metavar="PATH")
    parser.add_argument("--result-report", type=Path, metavar="PATH")
    parser.add_argument("--repository-files", type=Path, metavar="PATH")
    parser.add_argument("--python-prefix", type=_worker_prefix, metavar="JSON")
    parser.add_argument("--environment", type=_environment, metavar="JSON")
    return parser


@dataclass(frozen=True)
class _ShardOptions:
    start: str
    pattern: str
    workers: int | None
    worker: list[str] | None
    files: list[str]
    excluded: list[str]
    result_report: Path | None
    repository_files: Path | None
    python_prefix: list[str] | None
    environment: dict[str, str] | None


def _optional_texts[Value](value: Value) -> TypeGuard[list[str] | None]:
    return value is None or valid_ids(value)


def _read_options(
    parser: argparse.ArgumentParser, argv: Sequence[str] | None,
) -> _ShardOptions:
    """Read arguments and validate the parsed namespace."""
    match parser.parse_args(argv):
        case argparse.Namespace(
            start=str() as start, pattern=str() as pattern,
            workers=int() | None as workers, worker=worker,
            files=files, excluded=excluded, result_report=Path() | None as result_report,
            repository_files=Path() | None as repository_files,
            python_prefix=python_prefix, environment=environment,
        ) if (
            _optional_texts(worker) and valid_ids(files) and valid_ids(excluded)
            and _optional_texts(python_prefix)
            and _optional_environment(environment)
        ):
            return _ShardOptions(
                start=start, pattern=pattern, workers=workers,
                worker=worker, files=files, excluded=excluded, result_report=result_report,
                repository_files=repository_files,
                python_prefix=python_prefix, environment=environment,
            )
    raise ValueError("invalid shard options")


def _options(argv: list[str] | None) -> _ShardOptions:
    parser = _build_parser()
    options = _read_options(parser, argv)
    if options.workers is None:
        if options.worker is None:
            parser.error("--workers is required")
    elif options.workers < 1:
        parser.error(f"--workers: expected an integer >= 1, got {options.workers}")
    if (options.repository_files, current_inventory.get(None)) == (None, None):
        parser.error("--repository-files is required")
    return options


@contextlib.contextmanager
def _quiet(output: TextIO) -> Iterator[None]:
    with contextlib.ExitStack() as restore:
        for descriptor in (1, 2):
            saved = os.dup(descriptor)
            restore.callback(os.close, saved)
            restore.callback(os.dup2, saved, descriptor)
            os.dup2(output.fileno(), descriptor)
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            yield


def _parallel_blocks(
    tests: list[unittest.TestCase], ids: list[str], workers: int | None,
) -> list[list[int]] | None:
    if workers == 1:
        return None
    blocks = _ordered_blocks(tests, ids)
    return None if len(blocks) == 1 else blocks


def _run(options: _ShardOptions) -> tuple[list[str], list[_WorkerReport]]:
    with open(os.devnull, "w", encoding="utf-8") as output, _quiet(output):
        tests = _discover(options.start, options.pattern, _loader(options.files, options.excluded))
        ids = _test_ids(tests)
        blocks = _parallel_blocks(tests, ids, options.workers)
        if blocks is None and options.environment is not None:
            with open_journal(journal_for(options.result_report), "main.jsonl") as journal:
                report = _execute(tests, ids, journal=journal)
            return ids, [report]
    return ids, _parallel(options, tests, ids, blocks=blocks)


def main(argv: list[str] | None = None) -> int:
    """Discover and execute the requested unittest suite, optionally writing a shard receipt."""
    options = None
    try:
        options = _options(argv)
        with child_inventory(options.repository_files):
            _ENVIRONMENT.begin(options.environment)
            start = time.monotonic()
            if options.worker:
                _worker(options)
                return 0
            ids, reports = _run(options)
            _validate_reports(ids, reports)
    except (ValueError, ImportError, OSError) as error:
        print(f"unittest shards: {error}", file=sys.stderr)
        if options is not None and options.result_report is not None:
            print(f"unittest shards: no test result report written to {options.result_report}",
                  file=sys.stderr)
        return 1
    status = _summary(reports, time.monotonic() - start)
    return _write_result_report(options.result_report, ids, reports, status)


class _UnittestProgram(unittest.TestProgram):
    test: unittest.TestSuite

    @override
    def runTests(self) -> None:
        """Leave the native loader's suite available for selection."""
        return None


class _TimedUnittestRunner(unittest.TextTestRunner):
    journal: Journal | None = None

    @override
    def _makeResult(self) -> _ShardResult:
        result = _ShardResult(
            self.stream, descriptions=self.descriptions, verbosity=self.verbosity, ids=None, observe=None,
        )
        result.journal = self.journal or _NO_JOURNAL
        return result


def _run_unittest_selection(
    report: Path, arguments: list[str], *,
    files: Sequence[str] = (), excluded: Sequence[str] = (),
) -> int:
    start = time.monotonic()
    try:
        tests = _unittest_discovery(UNITTEST_KIND, arguments, _loader(files, excluded))
        ids = _test_ids(tests)
        with open_journal(journal_for(report), "main.jsonl") as journal:
            reports = [_execute(tests, ids, journal=journal)]
        _validate_reports(ids, reports)
    except (ValueError, ImportError, OSError) as error:
        print(f"unittest shards: {error}", file=sys.stderr)
        return 1
    return _write_result_report(report, ids, reports, _summary(reports, time.monotonic() - start))


def _run_unittest(argv: list[str]) -> int:
    report, _option, environment, *command = argv
    repository_path = RunState(Path(report).parent).repository_files
    _ENVIRONMENT.begin(_environment(environment))
    arguments, selection = split_selection(command)
    if selection:
        parser = argparse.ArgumentParser(prog="unittest shards")
        group = parser.add_mutually_exclusive_group(required=True)
        group.add_argument("--files", nargs="+", default=[], metavar="PATH")
        group.add_argument("--not-files", nargs="+", default=[], dest="excluded", metavar="PATH")
        match parser.parse_args(selection):
            case argparse.Namespace(files=files, excluded=excluded) if (
                valid_ids(files) and valid_ids(excluded)
            ):
                with child_inventory(repository_path):
                    return _run_unittest_selection(
                        Path(report), arguments, files=files, excluded=excluded,
                    )
        raise ValueError("invalid unittest selection")
    with child_inventory(repository_path):
        with open_journal(journal_for(Path(report)), "main.jsonl") as journal:
            _TimedUnittestRunner.journal = journal
            try:
                program = unittest.TestProgram(
                    module=None, argv=["python -m unittest", *arguments],
                    testRunner=_TimedUnittestRunner, exit=False,
                )
            finally:
                _TimedUnittestRunner.journal = None
            result = program.result
        assert isinstance(result, _ShardResult)
        status = int(not result.wasSuccessful()) if result.testsRun or result.skipped else 5
        return _write_result_report(
            Path(report), result.ids,
            [{"ids": result.ids, "records": result.records, "fixtures": result.fixtures}],
            status,
        )


def _named_test_source(name: str) -> tuple[str, Path] | None:
    search = sys.path
    prefix = []
    source = None
    module_name = ""
    for part in name.split("."):
        prefix.append(part)
        spec = PathFinder.find_spec(".".join(prefix), search)
        if spec is None:
            break
        source = spec.origin
        module_name = spec.name
        if spec.submodule_search_locations is None:
            break
        search = list(spec.submodule_search_locations)
    return (module_name, Path(source).resolve()) if source is not None else None


_get_module_from_name = attrgetter("_get_module_from_name")


class _CollectingLoader(unittest.TestLoader):
    """Load the whole collection and remember which file collects each case."""

    def __init__(self) -> None:
        super().__init__()
        self._collected: dict[int, tuple[unittest.TestCase, str | None]] = {}
        self.load_errors: dict[str, BaseException] = {}
        self.import_errors: dict[str, BaseException] = {}

    def collector(self, case: unittest.TestCase) -> str:
        """Name the repository file that collected CASE."""
        _, source = self._collected.get(id(case), (case, None))
        if source is None:
            raise ValueError(f"no collecting file in the repository for {case.id()}")
        return source

    def _collect(self, suite: unittest.TestSuite, path: str | Path | None) -> list[unittest.TestCase]:
        source = None if path is None else current_inventory.get().source(path)
        cases = list(_flatten(suite))
        for case in cases:
            self._collected.setdefault(id(case), (case, source))
        return cases

    def _get_module_from_name(self, name: str) -> ModuleType:
        try:
            module: ModuleType = _get_module_from_name(super())(name)
        except Exception as error:
            self.import_errors[name] = error
            raise
        return module

    @override
    def loadTestsFromModule(
        self, module: ModuleType, **options: str | None,
    ) -> unittest.TestSuite:
        """Load a module's tests and name it as their collector."""
        suite = super().loadTestsFromModule(module, **options)
        self._collect(suite, vars(module).get("__file__"))
        return suite

    @override
    def loadTestsFromNames(
        self, names: Sequence[str], module: ModuleType | None = None,
    ) -> unittest.TestSuite:
        """Load every explicit target, keeping the error of a file that cannot supply its own."""
        return self.suiteClass([case for name in names for case in self._load_named(name, module)])

    def _load_named(self, name: str, module: ModuleType | None) -> list[unittest.TestCase]:
        source = _named_test_source(name)
        if source is None:
            return list(_flatten(self.loadTestsFromName(name, module)))
        module_name, path = source
        try:
            cases = self._collect(self._named_suite(name, module, module_name), path)
        except (Exception, SystemExit) as error:
            self._record_load_error(path, error)
            return []
        if len(cases) == 1 and isinstance(cases[0], _failed_test(unittest.loader)):
            self._record_load_error(path, vars(cases[0])["_exception"])
            return []
        return cases

    def _named_suite(self, name: str, module: ModuleType | None, module_name: str) -> unittest.TestSuite:
        if module is None:
            module = self._get_module_from_name(module_name)
            name = name.removeprefix(module_name).removeprefix(".")
        return self.loadTestsFromName(name, module) if name else self.loadTestsFromModule(module)

    def _record_load_error(self, path: Path, error: BaseException) -> None:
        self.load_errors[current_inventory.get().source(path) or str(path)] = error


def _unittest_discovery(
    kind: str, arguments: list[str], loader: unittest.TestLoader,
) -> list[unittest.TestCase]:
    if kind == SHARDS_KIND:
        options = _read_options(_build_parser(), arguments)
        return _discover(options.start, options.pattern, loader)
    program = _UnittestProgram(module=None, argv=["unittest", *arguments], testLoader=loader, exit=False)
    return list(_flatten(program.test))


def _case_source(case: unittest.TestCase) -> str | None:
    owner = vars(case).get("_testFunc") if isinstance(case, unittest.FunctionTestCase) else type(case)
    assert callable(owner)
    try:
        source = inspect.getsourcefile(inspect.unwrap(owner))
    except (TypeError, OSError):
        return None
    if source is None:
        return None
    return current_inventory.get().source(source)


def _unittest_source(case: unittest.TestCase) -> str:
    source = _case_source(case)
    if source is None:
        raise ValueError(f"no defining source file in the repository for {case.id()}")
    return source


def _failed_module_path(name: str) -> str:
    inventory = current_inventory.get()
    parts = name.split(".")
    for directory in sys.path:
        path = Path(directory).joinpath(*parts)
        for source in (path.with_suffix(".py"), path / "__init__.py"):
            if source.is_file() and (relative := inventory.source(source)) is not None:
                return relative
    return name


def _number_tests(
    cases: Mapping[int, unittest.TestCase], ids: list[str], loader: _CollectingLoader,
) -> dict[int, Occurrence]:
    """Count each origin in collection order and retain only state unique within that origin."""
    origins = {
        position: (ids[position], _unittest_source(case), loader.collector(case))
        for position, case in cases.items()
    }
    totals = Counter(origins.values())
    places: Counter[tuple[str, str, str]] = Counter()
    first: dict[tuple[str, str, str, str], int] = {}
    tests: dict[int, Occurrence] = {}
    for position, case in cases.items():
        origin = origins[position]
        places[origin] += 1
        state = state_digest(case)
        if state is not None:
            previous = first.setdefault((*origin, state), position)
            if previous != position:
                tests[previous] = tests[previous]._replace(state=None)
                state = None
        tests[position] = Occurrence(*origin, places[origin], totals[origin], state)
    return tests


def _loaded_cases(
    report: ProbeReport, cases: list[unittest.TestCase], loader: _CollectingLoader,
    selection: list[Occurrence] | None,
) -> dict[int, unittest.TestCase]:
    """Keep the position of each loaded case and report the files that failed to load.

    A replay reports only those that decide whether a selected test is collected.
    """
    errors = {file: (str(error), error) for file, error in loader.load_errors.items()}
    loaded = {}
    for position, case in enumerate(cases):
        if isinstance(case, _failed_test(unittest.loader)):
            module: str = vars(case)["_testMethodName"]
            error: BaseException = vars(case)["_exception"]
            errors[_failed_module_path(module)] = str(error), loader.import_errors.get(module, error)
        else:
            loaded[position] = case
    reported = errors.keys() if selection is None else errors.keys() & _collecting_files(selection)
    for file in sorted(reported):
        report.load_failed(file, *errors[file])
    return loaded


def _definition(case: unittest.TestCase) -> str:
    method = getattr(case, vars(case)["_testMethodName"])
    return inspect.getsource(inspect.unwrap(vars(case).get("_testFunc", method)))


def _collecting_files(selection: Iterable[Occurrence]) -> set[str]:
    """Name the files, with their packages, whose load decides whether a selected test is collected."""
    collectors = {test.collector for test in selection}
    packages = {(parent / "__init__.py").as_posix() for file in collectors for parent in Path(file).parents}
    return collectors | packages


def _receipt(test: Occurrence, record: ReportRecord, raised: Mapping[int | str, list[Failure]]) -> Receipt:
    """Report a case, where a skip of the whole case outranks its passed subtests.

    A blocked case reports the failures of the fixture that blocked it.
    """
    name, native, events, _, fixture = record[1:6]
    assert isinstance(native, str)
    skipped = any(event == name and outcome == _SKIPPED for event, outcome, _ in _event_rows(events))
    outcome = _SKIPPED if native == _PASSED and skipped else _REPLAY_OUTCOMES[native]
    source = fixture if isinstance(fixture, str) else record_position(record)
    return Receipt(test, outcome, record_assertions(record), raised.get(source, []))


def _unittest_replay(
    report: ProbeReport, cases: list[unittest.TestCase], ids: list[str], selected: dict[int, Occurrence],
) -> None:
    """Run the selected positions of the whole collection and keep one receipt for each."""
    positions = list(selected)
    result = _run_cases(cases, ids, positions, None)
    _validate_records(ids, result.records, result.fixtures, [positions], started=result.started)
    for record in result.records:
        report.receipts.append(_receipt(selected[record_position(record)], record, result.raised))
    for name, status, detail in result.fixtures:
        if status == _ERROR:
            report.collection_errors[name] = detail
            report.collection_failures[name] = result.raised[name]


def _unittest_probe(
    kind: str, arguments: list[str], selection: list[Occurrence] | None,
) -> ProbeReport:
    loader = _CollectingLoader()
    report = ProbeReport()
    try:
        cases = _unittest_discovery(kind, arguments, loader)
    except (Exception, SystemExit) as error:
        report.load_failed(STARTUP, f"{type(error).__name__}: {error}", error)
        return report
    ids = [case.id() for case in cases]
    tests = _number_tests(_loaded_cases(report, cases, loader, selection), ids, loader)
    if selection is None:
        report.tests = [
            CollectedTest(test, _definition(cases[position])) for position, test in tests.items()
        ]
    else:
        report.tests = [CollectedTest(test) for test in tests.values()]
        _unittest_replay(report, cases, ids, select_occurrences(tests, selection))
    return report


def _probe_main(argv: list[str]) -> None:
    _option, environment, kind, request, report, *arguments = argv
    repository_path = RunState(Path(report).parent).repository_files
    _ENVIRONMENT.begin(_environment(environment))
    with child_inventory(repository_path):
        evidence = _unittest_probe(kind, arguments, read_selection(Path(request)))
    evidence.write(Path(report))


def _unittest_command(argv: list[str]) -> int | None:
    if argv[:1] == ["--_qg-unittest-run"]:
        return _run_unittest(argv[1:])
    if argv[:1] == ["--_qg-unittest-probe"]:
        _probe_main(argv[1:])
        return 0
    return None


@contextlib.contextmanager
def _ending_by_worker_signal() -> Iterator[None]:
    """End this process by the signal that ended one of its workers."""
    try:
        yield
    except _WorkerSignalError as error:
        print(f"unittest shards: {error}", file=sys.stderr)
        faulthandler.disable()
        os.kill(os.getpid(), error.number)
        sys.exit(error.exit_code)


if __name__ == "__main__":
    sys.path.insert(0, str(Path.cwd()))
    status = _unittest_command(sys.argv[1:])
    if status is not None:
        sys.exit(status)
    with os.fdopen(os.dup(2), "w", encoding="utf-8") as diagnostics:
        faulthandler.enable(file=diagnostics)
        with _ending_by_worker_signal():
            sys.exit(main(sys.argv[1:]))
