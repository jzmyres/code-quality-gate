"""Discover and run a unittest suite across coverage-aware workers."""
from __future__ import annotations

import argparse
import contextlib
import faulthandler
import functools
import itertools
import json
import os
import shlex
import subprocess
import sys
import tempfile
import time
import unittest
import unittest.util
from collections import Counter, deque
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass
from operator import attrgetter
from pathlib import Path
from time import time as wall_time
from types import TracebackType
from typing import TYPE_CHECKING, NotRequired, Protocol, TextIO, TypeGuard, TypedDict, runtime_checkable

FAILED_OUTCOMES = ("unexpected success", "failure", "error")
EVENT_OUTCOMES = ("passed", "skipped", "expected failure", *FAILED_OUTCOMES)
FIXTURE_OUTCOMES = {"fixture skipped": "skipped", "blocked": "error"}

type ReportRecord = list[object]


class WorkerReport(TypedDict):
    ids: list[str]
    records: list[ReportRecord]
    fixtures: NotRequired[Sequence[object]]
    started: NotRequired[Sequence[object]]


class _WorkerFrames(TypedDict):
    started: list[object]
    terminal: list[ReportRecord]
    fixture: list[object]

type CaseEvent = tuple[str, str, str]
type Observe = Callable[[str, object], None]
type ExceptionInfo = tuple[type[BaseException], BaseException, TracebackType] | tuple[None, None, None]

if TYPE_CHECKING:
    from unittest.runner import _TextTestStream

    _TextTestResult = unittest.TextTestResult[_TextTestStream]
else:
    _TextTestResult = unittest.TextTestResult


class ShardError(Exception):
    pass


def _journal_event(journal: TextIO, event: str, value: object) -> None:
    print(json.dumps([event, value]), file=journal, flush=True)


def _decode_journal_frame(line: str) -> tuple[str, object]:
    if not line.endswith("\n"):
        raise ValueError("incomplete journal frame")
    frame = json.loads(line)
    if not isinstance(frame, list) or len(frame) != 2 or not isinstance(frame[0], str):
        raise ValueError(f"invalid journal frame: {frame!r}")
    return frame[0], frame[1]


class ShardResult(_TextTestResult):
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
    passed_tests: list[unittest.TestCase]

    def __init__(
        self, stream: _TextTestStream, descriptions: bool, verbosity: int,
        *, ids: list[str], observe: Observe | None,
    ) -> None:
        super().__init__(stream, descriptions, verbosity)
        self.ids = ids
        self.worker_pid = os.getpid()
        self.observe = observe
        self.records: list[list[object]] = []
        self.started: list[int] = []
        self.fixtures: list[CaseEvent] = []
        self.fixture_outcomes: dict[str, str] = {}
        self.offsets = dict.fromkeys((field for _, field in self.event_fields), 0)
        self.scheduled_test: unittest.TestCase | None = None
        self.active_test: unittest.TestCase | None = None

    def startTest(self, test: unittest.TestCase) -> None:
        if test is not self.scheduled_test:
            name = _test_ids([test])[0]
            raise ShardError(f"unexpected unittest occurrence {name!r}")
        if self.active_test is not None:
            raise ShardError(f"unittest occurrence {self.ids[self.position]!r} started again before stopping")
        self.active_test = test
        self.passed_tests = []
        self.started.append(self.position)
        self.emit("started", self.position)
        super().startTest(test)
        self.started_at = time.monotonic()
        self.started_wall = wall_time()

    def addSuccess(self, test: unittest.TestCase) -> None:
        super().addSuccess(test)
        self.passed_tests.append(test)

    def addSubTest(
        self, test: unittest.TestCase, subtest: unittest.TestCase, err: ExceptionInfo | None,
    ) -> None:
        super().addSubTest(test, subtest, err)
        if err is None:
            self.passed_tests.append(subtest)

    def addSkip(self, test: unittest.TestCase, reason: str) -> None:
        super().addSkip(test, reason)
        self.fixture_event(test, "skipped", reason)

    def addError(self, test: unittest.TestCase, err: ExceptionInfo) -> None:
        super().addError(test, err)
        self.fixture_event(test, "error", self.errors[-1][1])

    def fixture_event(self, test: unittest.TestCase, outcome: str, detail: str) -> None:
        if isinstance(test, _error_holder(unittest.suite)):
            name = test.id()
            event = (name, outcome, detail)
            self.fixtures.append(event)
            self.fixture_outcomes[name] = outcome
            self.emit("fixture", event)

    def stopTest(self, test: unittest.TestCase) -> None:
        stopped_wall = wall_time()
        stopped_at = time.monotonic()
        if test is not self.active_test:
            raise ShardError(f"unittest occurrence {_test_ids([test])[0]!r} stopped without starting")
        self.active_test = None
        if sys.exception() is None:
            events = list(self.events(test))
            outcome = _case_outcome(events)
            if outcome is None:
                name = self.ids[self.position]
                raise ShardError(f"unittest occurrence {name!r} stopped without an outcome")
            self.record(outcome, events, stopped_at - self.started_at,
                        started_wall=self.started_wall, stopped_wall=stopped_wall)
        super().stopTest(test)

    def record(
        self, outcome: str, events: list[CaseEvent], duration: float | None, fixture: str | None = None,
        *, started_wall: float | None = None, stopped_wall: float | None = None,
    ) -> None:
        record: list[object] = [
            self.position, self.ids[self.position], outcome, events, duration, fixture,
            self.worker_pid, started_wall, stopped_wall,
        ]
        self.records.append(record)
        self.emit("terminal", record)

    def emit(self, event: str, value: object) -> None:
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
                    yield self.event_id(test, current), outcome, detail
            self.offsets[field] = len(entries)

    def event_id(self, test: unittest.TestCase, current: unittest.TestCase) -> str:
        return self.ids[self.position] if test is current else _test_ids([test])[0]


def _case_outcome(events: Iterable[Sequence[str]]) -> str | None:
    outcomes = {outcome for _, outcome, _ in events}
    if "passed" in outcomes:
        outcomes.discard("skipped")
    return max(outcomes, key=EVENT_OUTCOMES.index, default=None)


_error_holder = attrgetter("_ErrorHolder")
_module_setup_failed = attrgetter("_moduleSetUpFailed")
_failed_test = attrgetter("_FailedTest")


class ShardSuite(unittest.TestSuite):
    def __init__(self, tests: Iterable[unittest.TestCase], positions: Iterable[int]) -> None:
        super().__init__(tests)
        self.positions = iter(positions)

    def _handleClassSetUp(self, test: unittest.TestCase, result: ShardResult) -> None:
        result.position = next(self.positions)
        result.active_test = result.scheduled_test = None
        setup: object = vars(unittest.TestSuite).get("_handleClassSetUp")
        if not callable(setup):
            raise TypeError("unittest class setup must be callable")
        setup(self, test, result)
        fixture = _blocking_fixture(test, result)
        if fixture is None:
            result.scheduled_test = test
            return
        outcome = result.fixture_outcomes.get(fixture)
        if outcome is not None:
            result.record("fixture skipped" if outcome == "skipped" else "blocked", [], None, fixture)


def _blocking_fixture(test: unittest.TestCase, result: ShardResult) -> str | None:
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


def _check_suite(suite: unittest.TestSuite) -> None:
    cls = type(suite)
    base = unittest.suite.BaseTestSuite
    if cls.run not in (base.run, unittest.TestSuite.run) or cls.__call__ is not base.__call__:
        raise ShardError(
            f"discovery suite {cls.__qualname__} in module {cls.__module__}: "
            "expected standard unittest suite execution, got a custom run or __call__"
        )


def _flatten(suite: unittest.TestSuite) -> Iterator[unittest.TestCase]:
    _check_suite(suite)
    for test in suite:
        if isinstance(test, unittest.suite.BaseTestSuite):
            yield from _flatten(test)
        else:
            yield test


def _discover(start: str, pattern: str) -> list[unittest.TestCase]:
    loader = unittest.TestLoader()
    try:
        suite = loader.discover(start, pattern)
    except ImportError as error:
        raise ShardError(
            f"discovery start {start!r}: expected an importable test directory, got {error}"
        ) from error
    return list(_flatten(suite))


def _module_blocks(modules: Sequence[str]) -> Iterator[range]:
    last = {module: index for index, module in enumerate(modules)}
    start = end = 0
    for index, module in enumerate(modules):
        end = max(end, last[module])
        if index == end:
            yield range(start, end + 1)
            start = end + 1


def _fixture_module(test: unittest.TestCase, test_id: str) -> str:
    if isinstance(test, _failed_test(unittest.loader)):
        return test_id.removeprefix("unittest.loader._FailedTest.")
    return type(test).__module__


def assign_shares(tests: Sequence[unittest.TestCase], ids: Sequence[str], workers: int) -> list[list[int]]:
    modules = [_fixture_module(test, test_id) for test, test_id in zip(tests, ids, strict=True)]
    blocks = list(_module_blocks(modules))
    shares: list[list[int]] = [[] for _ in range(min(workers, len(blocks)))]
    for block in sorted(blocks, key=len, reverse=True):
        min(shares, key=len).extend(block)
    return [sorted(share) for share in shares]


@contextlib.contextmanager
def _without_coverage() -> Iterator[None]:
    module = sys.modules.get("coverage")
    active = module.Coverage.current() if module is not None else None
    with contextlib.ExitStack() as restore:
        if active is not None:
            active.stop()
            restore.callback(active.start)
        yield


def _test_ids(tests: Iterable[unittest.TestCase]) -> list[str]:
    with _without_coverage():
        return [test.id() for test in tests]


def _execute(
    tests: Sequence[unittest.TestCase], ids: list[str], positions: Sequence[int] | None = None,
    observe: Observe | None = None,
) -> WorkerReport:
    selected = range(len(tests)) if positions is None else positions
    suite = ShardSuite([tests[position] for position in selected], selected)
    result_class = functools.partial(ShardResult, ids=ids, observe=observe)
    with open(os.devnull, "w", encoding="utf-8") as stream:
        result = unittest.TextTestRunner(
            stream=stream, resultclass=result_class, warnings=None if sys.warnoptions else "default",
        ).run(suite)
    if not isinstance(result, ShardResult):
        raise ShardError("unittest runner did not return a shard result")
    return {"ids": ids, "records": result.records, "fixtures": result.fixtures, "started": result.started}


def _discovery_difference(expected: Sequence[str], actual: Sequence[str], worker: int) -> str | None:
    absent = "<end of discovery>"
    pairs = itertools.zip_longest(expected, actual, fillvalue=absent)
    for position, (want, got) in enumerate(pairs, 1):
        if want != got:
            return f"worker {worker} discovery differs at position {position}: expected {want!r}, got {got!r}"
    return None


def _record_problems(expected: Iterable[int], records: Sequence[ReportRecord]) -> dict[str, list[int]]:
    counts = Counter(map(_record_position, records))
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


def _valid_ids(ids: object) -> TypeGuard[list[str]]:
    return isinstance(ids, list) and all(isinstance(name, str) for name in ids)


def _valid_event(event: object, outcomes: Sequence[str]) -> bool:
    return (
        isinstance(event, (list, tuple)) and len(event) == 3
        and all(isinstance(item, str) for item in event) and event[1] in outcomes
    )


def _duration(value: object) -> bool:
    return (type(value) is int or type(value) is float) and 0 <= value <= sys.float_info.max


def _valid_events(events: object, outcomes: Sequence[str]) -> TypeGuard[list[Sequence[str]]]:
    return isinstance(events, list) and all(map(functools.partial(_valid_event, outcomes=outcomes), events))


def _validate_fixture_record(label: str, record: ReportRecord, fixture_events: set[tuple[str, str]]) -> None:
    _, _, outcome, events, duration, fixture, *_ = record
    if duration is not None or events != []:
        raise ShardError(f"{label}: invalid timing or case events for {outcome!r}")
    assert isinstance(fixture, str) and isinstance(outcome, str)
    if (fixture, FIXTURE_OUTCOMES[outcome]) not in fixture_events:
        raise ShardError(f"{label}: missing setup fixture evidence for {outcome!r}: {fixture!r}")


def _validate_case_record(label: str, record: ReportRecord) -> None:
    _, _, outcome, events, duration, fixture, *_ = record
    if not _valid_events(events, EVENT_OUTCOMES):
        raise ShardError(f"{label}: invalid unittest outcome events")
    if outcome != _case_outcome(events) or fixture is not None or not _duration(duration):
        raise ShardError(f"{label}: invalid outcome or duration: {outcome!r}, {duration!r}")


def _validate_terminal(ids: list[str], record: ReportRecord, fixture_events: set[tuple[str, str]]) -> None:
    position = _record_position(record)
    name, outcome, _, _, fixture, *_ = record[1:]
    label = _position_label(ids, position)
    if name != ids[position]:
        raise ShardError(f"{label}: expected the discovery ID, got {name!r}")
    if not isinstance(outcome, str):
        raise ShardError(f"{label}: invalid outcome {outcome!r}")
    if outcome in FIXTURE_OUTCOMES:
        if not isinstance(fixture, str):
            raise ShardError(f"{label}: expected a setup fixture ID, got {fixture!r}")
        _validate_fixture_record(label, record, fixture_events)
    else:
        _validate_case_record(label, record)


def _valid_position(position: object) -> TypeGuard[int]:
    return type(position) is int


def _validate_starts(
    ids: list[str], expected: list[int], records: list[ReportRecord], started: list[int],
) -> None:
    measured = [_record_position(record) for record in records if record[4] is not None]
    if started[:len(measured)] != measured:
        detail = _position_labels(ids, sorted(set(started) | set(measured)))
        raise ShardError(f"started occurrences disagree with measured records: {detail}")
    outstanding = started[len(measured):]
    allowed = expected[len(records):len(records) + 1]
    if outstanding not in ([], allowed):
        raise ShardError(f"unexpected outstanding starts: {_position_labels(ids, outstanding)}")


def _record_position(record: object) -> int:
    if not isinstance(record, list) or not record or not _valid_position(record[0]):
        raise ShardError(f"invalid terminal record: {record!r}")
    return record[0]


def _record_problem_detail(ids: list[str], expected: list[int], records: list[ReportRecord]) -> str:
    return "; ".join(
        f"{name} {_position_labels(ids, positions)}"
        for name, positions in _record_problems(expected, records).items() if positions
    )


def _validate_schedule(ids: list[str], expected: list[int], records: list[ReportRecord]) -> None:
    details = _record_problem_detail(ids, expected, records)
    if details:
        raise ShardError(
            f"shard record validation failed: expected one record per discovery position, got {details}"
        )
    positions = list(map(_record_position, records))
    if positions != expected:
        raise ShardError(f"out-of-order terminal records: {_position_labels(ids, positions)}")


def _validate_record_shapes(ids: list[str], records: object) -> None:
    if not isinstance(records, list):
        raise ShardError("expected a list of terminal records")
    for record in records:
        position = _record_position(record)
        if len(record) != 9:
            raise ShardError(f"{_position_label(ids, position)}: invalid terminal record shape")


def _setup_fixtures(fixtures: object) -> set[tuple[str, str]]:
    if not _valid_events(fixtures, ("error", "skipped")):
        raise ShardError("invalid unittest fixture events")
    return {
        (name, outcome) for name, outcome, _ in fixtures
        if name.startswith(("setUpClass (", "setUpModule ("))
    }


def _validate_started(
    ids: list[str], expected: list[int], records: list[ReportRecord], started: object,
) -> None:
    if started is None:
        return
    if not isinstance(started, list) or not all(map(_valid_position, started)):
        raise ShardError(f"invalid started occurrences: {started!r}")
    _validate_starts(ids, expected, records, started)


def _validate_records(
    ids: object, expected: Iterable[int], records: list[ReportRecord], fixtures: object,
    *, complete: bool = True, started: object = None,
) -> None:
    if not _valid_ids(ids):
        raise ShardError("expected a discovery ID list of strings")
    _validate_record_shapes(ids, records)
    expected = list(expected)
    _validate_schedule(ids, expected if complete else expected[:len(records)], records)
    fixture_events = _setup_fixtures(fixtures)
    for record in records:
        _validate_terminal(ids, record, fixture_events)
    _validate_started(ids, expected, records, started)


def validate_reports(ids: list[str], reports: list[WorkerReport]) -> None:
    for worker, report in enumerate(reports, 1):
        difference = _discovery_difference(ids, report["ids"], worker)
        if difference:
            raise ShardError(difference)
    records = sorted(_records(reports), key=_record_position)
    fixtures = [event for report in reports for event in report.get("fixtures", [])]
    _validate_records(ids, range(len(ids)), records, fixtures, started=_report_starts(reports))


def _valid_positions(positions: Sequence[object]) -> TypeGuard[Sequence[int]]:
    return all(map(_valid_position, positions))


def _report_starts(reports: list[WorkerReport]) -> list[int] | None:
    if any("started" not in report for report in reports):
        return None
    positions: list[int] = []
    for report in reports:
        started = report["started"]
        if not _valid_positions(started):
            raise ShardError(f"invalid started occurrences: {started!r}")
        positions.extend(started)
    return sorted(positions)


def _records(reports: list[WorkerReport]) -> list[ReportRecord]:
    return [record for report in reports for record in report["records"]]


def _worker_prefix() -> list[str]:
    if "QG_PYTHON" not in os.environ:
        return [sys.executable, "-I", "-B"]
    raw = os.environ["QG_PYTHON"]
    try:
        prefix = json.loads(raw)
    except ValueError as error:
        raise ShardError(f"QG_PYTHON: expected a JSON command prefix, got {raw!r}") from error
    if not _valid_prefix(prefix):
        raise ShardError(f"QG_PYTHON: expected a nonempty JSON list of command arguments, got {raw!r}")
    return prefix


def _valid_prefix(prefix: object) -> TypeGuard[list[str]]:
    return isinstance(prefix, list) and bool(prefix) and all(isinstance(arg, str) and arg for arg in prefix)


class _WorkerPlan(TypedDict):
    ids: list[str]
    shares: list[list[int]]


def _valid_shares(shares: object) -> TypeGuard[list[list[int]]]:
    if not isinstance(shares, list):
        return False
    for share in shares:
        if not isinstance(share, list) or not _valid_positions(share):
            return False
    return True


def _read_worker_plan(path: Path) -> _WorkerPlan:
    document: object = json.loads(path.read_text(encoding="utf-8"))
    match document:
        case {"ids": ids, "shares": shares}:
            if _valid_shares(shares) and _valid_ids(ids):
                return {"ids": ids, "shares": shares}
    raise ShardError(f"{path}: expected discovery IDs and worker assignments")


@runtime_checkable
class _LineBuffered(Protocol):
    def reconfigure(self, *, line_buffering: bool) -> None:
        ...


def _worker(options: ShardOptions) -> None:
    if not isinstance(sys.stdout, _LineBuffered):
        raise TypeError("standard output reconfigure must be callable")
    sys.stdout.reconfigure(line_buffering=True)
    assert options.worker is not None
    plan_file, index = options.worker
    path = Path(plan_file).with_name(f"worker-{index}.json")
    plan = _read_worker_plan(Path(plan_file))
    tests = _discover(options.start, options.pattern)
    ids = _test_ids(tests)
    selected = plan["shares"][int(index)] if ids == plan["ids"] else []
    with path.with_suffix(".jsonl").open("w", encoding="utf-8") as journal:
        _execute(tests, ids, selected, functools.partial(_journal_event, journal))
    path.write_text(json.dumps(ids), encoding="utf-8")


def _worker_journal(path: Path, interrupted: bool) -> _WorkerFrames:
    events: _WorkerFrames = {"started": [], "terminal": [], "fixture": []}
    try:
        with path.open(encoding="utf-8") as journal:
            _read_worker_frames(journal, events, interrupted)
    except FileNotFoundError:
        pass
    return events


def _read_worker_frames(journal: TextIO, events: _WorkerFrames, interrupted: bool) -> None:
    for line in journal:
        if interrupted and not line.endswith("\n"):
            break
        event, value = _decode_journal_frame(line)
        _append_worker_frame(events, event, value)


def _append_worker_frame(events: _WorkerFrames, event: str, value: object) -> None:
    match event:
        case "terminal":
            _record_position(value)
            assert isinstance(value, list)
            events["terminal"].append(value)
        case "fixture":
            events["fixture"].append(value)
        case "started":
            events["started"].append(value)
        case _:
            raise ValueError(f"unexpected worker journal event {event!r}")


def _worker_failure(
    path: Path, ids: list[str], positions: list[int], records: list[ReportRecord], reason: str,
) -> ShardError:
    missing = _record_problems(positions, records)["missing"]
    outstanding = _position_labels(ids, missing) or "none"
    with path.with_suffix(".log").open(encoding="utf-8", errors="replace") as stream:
        tail = "".join(deque(stream, maxlen=50))
    return ShardError(f"shard worker {path.name}: {reason}\nUnrecorded tests: {outstanding}\n{tail}")


def _load_worker_report(path: Path) -> list[str]:
    try:
        ids = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as error:
        raise ShardError(f"expected a readable JSON report at {path}, got {error}") from error
    if not _valid_ids(ids):
        raise ShardError(f"{path}: expected a discovery ID list of strings")
    return ids


def _worker_records(path: Path, ids: list[str], positions: list[int], status: int) -> _WorkerFrames:
    try:
        return _worker_journal(path.with_suffix(".jsonl"), interrupted=bool(status))
    except (OSError, ShardError, ValueError, RecursionError) as error:
        reason = f"invalid worker journal: {error}"
        if status:
            reason = f"expected exit status 0, got {status}; {reason}"
        raise _worker_failure(path, ids, positions, [], reason) from error


def _read_worker(
    process: subprocess.Popen[bytes], path: Path, ids: list[str], positions: list[int],
) -> WorkerReport:
    status = process.wait()
    events = _worker_records(path, ids, positions, status)
    records, fixtures, started = events["terminal"], events["fixture"], events["started"]
    try:
        if status:
            raise ShardError(f"expected exit status 0, got {status}")
        discovered = _load_worker_report(path)
        if ids == discovered:
            _validate_records(ids, positions, records, fixtures, started=started)
        return {"ids": discovered, "records": records, "fixtures": fixtures, "started": started}
    except ShardError as error:
        raise _worker_failure(path, ids, positions, records, str(error)) from error


def _stop_worker(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is None:
        process.kill()
    process.wait()


def _spawn_worker(argv: list[str], log: Path) -> subprocess.Popen[bytes]:
    try:
        with log.open("wb") as output:
            return subprocess.Popen(argv, stdout=output, stderr=subprocess.STDOUT)
    except OSError as error:
        raise ShardError(f"shard worker {shlex.join(argv)}: expected to start, got {error}") from error


def _parallel(
    options: ShardOptions, tests: list[unittest.TestCase], ids: list[str],
) -> list[WorkerReport]:
    assert options.workers is not None
    shares = assign_shares(tests, ids, options.workers)
    prefix = _worker_prefix()
    command = [*prefix, str(Path(__file__).resolve()), "-s", options.start, "-p", options.pattern]
    with tempfile.TemporaryDirectory(prefix="qg-shards-") as directory, contextlib.ExitStack() as workers:
        plan = Path(directory) / "plan.json"
        plan.write_text(json.dumps({"ids": ids, "shares": shares}), encoding="utf-8")
        processes = []
        for index, positions in enumerate(shares):
            argv = [*command, "--worker", str(plan), str(index)]
            path = plan.with_name(f"worker-{index}.json")
            process = _spawn_worker(argv, path.with_suffix(".log"))
            workers.callback(_stop_worker, process)
            processes.append((process, path, ids, positions))
        return [_read_worker(*worker) for worker in processes]


def _print_details(events: Iterable[CaseEvent]) -> None:
    labels = {"failure": "FAIL", "error": "ERROR", "unexpected success": "UNEXPECTED SUCCESS"}
    for test_id, outcome, traceback in events:
        if outcome in labels:
            print(f"{'=' * 70}\n{labels[outcome]}: {test_id}\n{'-' * 70}")
            print(traceback, end="")


def _events(records: list[ReportRecord], reports: list[WorkerReport]) -> Iterator[CaseEvent]:
    for record in records:
        yield from _event_rows(record[3])
    for report in reports:
        yield from _event_rows(report["fixtures"])


def _event_rows(value: object) -> Iterator[CaseEvent]:
    assert isinstance(value, (list, tuple))
    for row in value:
        match row:
            case [str() as name, str() as outcome, str() as detail]:
                yield name, outcome, detail
            case _:
                raise ShardError(f"invalid event row: {row!r}")


def _summary_status(counts: Counter[str]) -> tuple[bool, str]:
    fields = {
        "failures": counts["failure"], "errors": counts["error"], "skipped": counts["skipped"],
        "expected failures": counts["expected failure"], "unexpected successes": counts["unexpected success"],
    }
    failed = any(counts[outcome] for outcome in ("failure", "error", "unexpected success"))
    status = "FAILED" if failed else "OK"
    suffix = ", ".join(f"{name}={count}" for name, count in fields.items() if count)
    return failed, f"{status} ({suffix})" if suffix else status


def _print_summary(ran: int, elapsed: float, status: str) -> None:
    noun = "test" if ran == 1 else "tests"
    print(f"{'-' * 70}\nRan {ran} {noun} in {elapsed:.3f}s\n")
    print(status)


def _summary(reports: list[WorkerReport], elapsed: float) -> int:
    records = sorted(_records(reports), key=_record_position)
    events = list(_events(records, reports))
    _print_details(events)
    outcomes = [record[2] for record in records]
    ran = len(records) - outcomes.count("blocked") - outcomes.count("fixture skipped")
    counts = Counter(event[1] for event in events)
    failed, status = _summary_status(counts)
    if ran == 0 and not counts["skipped"]:
        _print_summary(ran, elapsed, status if failed else "NO TESTS RAN")
        return 5
    _print_summary(ran, elapsed, status)
    return int(failed)


def _write_result_report(path: Path | None, ids: list[str], reports: list[WorkerReport], status: int) -> int:
    if path is None:
        return status
    document = {
        "ids": ids,
        "records": sorted(_records(reports), key=_record_position),
        "fixtures": [event for report in reports for event in report["fixtures"]],
    }
    try:
        path.write_text(json.dumps(document, allow_nan=False), encoding="utf-8")
    except OSError as error:
        print(f"unittest shards: cannot write test result report {path}: {error}", file=sys.stderr)
        return 1
    return status


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-s", "--start-directory", dest="start", required=True)
    parser.add_argument("-p", "--pattern", default="test*.py")
    parser.add_argument("-j", "--workers", type=int)
    parser.add_argument("--result-report", type=Path, metavar="PATH")
    parser.add_argument("--worker", nargs=2, help=argparse.SUPPRESS)
    return parser


@dataclass(frozen=True)
class ShardOptions:
    start: str
    pattern: str
    workers: int | None
    worker: list[str] | None
    result_report: Path | None


def read_options(
    parser: argparse.ArgumentParser, argv: Sequence[str] | None,
) -> ShardOptions:
    """Read arguments whose values and defaults are validated by the parser."""
    namespace = parser.parse_args(argv)
    return ShardOptions(**vars(namespace))


def _options(argv: list[str] | None) -> ShardOptions:
    parser = build_parser()
    options = read_options(parser, argv)
    if options.workers is None and options.worker is None:
        parser.error("--workers is required")
    if options.workers is not None and options.workers < 1:
        parser.error(f"--workers: expected an integer >= 1, got {options.workers}")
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


def _run(options: ShardOptions) -> tuple[list[str], list[WorkerReport]]:
    with open(os.devnull, "w", encoding="utf-8") as output, _quiet(output):
        tests = _discover(options.start, options.pattern)
        ids = _test_ids(tests)
        if options.workers == 1:
            return ids, [_execute(tests, ids)]
    return ids, _parallel(options, tests, ids)


def main(argv: list[str] | None = None) -> int:
    options = None
    try:
        options = _options(argv)
        start = time.monotonic()
        if options.worker:
            _worker(options)
            return 0
        ids, reports = _run(options)
        validate_reports(ids, reports)
    except (ShardError, ImportError, OSError) as error:
        print(f"unittest shards: {error}", file=sys.stderr)
        if options is not None and options.result_report is not None:
            print(f"unittest shards: no test result report written to {options.result_report}",
                  file=sys.stderr)
        return 1
    status = _summary(reports, time.monotonic() - start)
    return _write_result_report(options.result_report, ids, reports, status)


if __name__ == "__main__":
    with os.fdopen(os.dup(2), "w", encoding="utf-8") as diagnostics:
        faulthandler.enable(file=diagnostics)
        sys.exit(main(sys.argv[1:]))
