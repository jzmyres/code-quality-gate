"""Collect or replay pytest cases in an isolated child."""
from __future__ import annotations

import ast
import contextlib
import hashlib
import inspect
import io
import json
import sys
import unittest
from argparse import Namespace
from collections.abc import Callable, Generator
from dataclasses import dataclass
from functools import partial
from importlib import import_module
from pathlib import Path
from types import FunctionType, ModuleType, TracebackType
from typing import Protocol

if not __package__:
    __package__ = "_qg_probe_support"
    support = ModuleType(__package__)
    support.__path__ = [str(Path(__file__).resolve().parent)]
    sys.modules[__package__] = support

from .probe_evidence import STARTUP, ProbeReport, case_phase, describe_failure, state_digest
from .pytest_cost import item_source
from .run_state import (
    CollectedTest, Failure, Occurrence, Phase, Receipt, RunState, child_inventory, current_inventory,
    read_selection, select_occurrences, split_selection,
)
from .test_shards import EVENT_OUTCOMES, PORTABLE_OUTCOMES, assertion_counter


def _is_assertion(node: ast.AST) -> bool:
    match node:
        case ast.Assert():
            return True
        case ast.Call(func=ast.Attribute(value=ast.Name(id="self"), attr=name)):
            return name.startswith("assert")
        case ast.Call(func=ast.Attribute(value=ast.Name(id="pytest"), attr="raises")):
            return True
    return False


def assertion_digests[Key](definitions: dict[Key, str]) -> dict[Key, str]:
    """Hash Python assertions without changing the contents of indented literals."""
    result = {}
    for name, definition in definitions.items():
        source = "if True:\n" + definition if definition.startswith((" ", "\t")) else definition
        forms = _assertion_forms(ast.parse(source))
        result[name] = hashlib.sha256(json.dumps(forms).encode()).hexdigest()
    return result


def _assertion_forms(tree: ast.AST) -> list[str]:
    assertions = [(node.lineno, node.col_offset, ast.dump(node)) for node in ast.walk(tree)
                  if isinstance(node, (ast.Assert, ast.Call)) and _is_assertion(node)]
    return [form for _, _, form in sorted(assertions)]


type _ExceptionInfo = tuple[type[BaseException], BaseException, TracebackType | None]


class _PytestItem(Protocol):
    nodeid: str
    path: Path
    location: tuple[str, int | None, str]
    instance: unittest.TestCase | None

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


class _PytestException(Protocol):
    value: BaseException


class _PytestCall(Protocol):
    when: str
    excinfo: _PytestException | None


class _PytestNode(Protocol):
    nodeid: str


class _PytestHookResult(Protocol):
    @property
    def excinfo(self) -> _ExceptionInfo | None:
        ...


class _PytestPluginManager(Protocol):
    def hasplugin(self, name: str) -> bool:
        ...


class _PytestEarlyConfig(Protocol):
    pluginmanager: _PytestPluginManager


def _registers_xdist(plugins: _PytestPluginManager) -> bool:
    return plugins.hasplugin("xdist") or plugins.hasplugin("xdist.plugin")


type _PytestStage = Generator[None, _PytestHookResult, None]


class _PytestProbe:
    def __init__(self, selection: list[Occurrence] | None, *, historical: bool = False) -> None:
        self.selection = selection
        self.historical = historical
        self.input_missing = False
        self.tests: dict[str, Occurrence] = {}
        self.receipts: list[Receipt] = []
        self.outcomes: list[str] = []
        self.started: list[str] = []
        self.finished: list[str] = []
        self.errors: dict[str, str] = {}
        self.definitions: dict[str, str] = {}
        self.failures: dict[str, list[Failure]] = {}
        self.collection_failures: dict[str, list[Failure]] = {}
        self.active: str | None = None
        self.stage = Phase.UNKNOWN
        self.unwound: tuple[BaseException | None, Phase] = (None, Phase.UNKNOWN)
        self.case: unittest.TestCase | None = None
        self.root = Path.cwd()
        self.collected = False

    @classmethod
    def declare_hooks(cls) -> None:
        """Mark the hooks before pytest registers the probe."""
        pytest = import_module("pytest")
        pytest.hookimpl(tryfirst=True)(cls.pytest_collection)
        pytest.hookimpl(hookwrapper=True, tryfirst=True)(cls.pytest_runtest_protocol)
        for stage in (
            cls.pytest_load_initial_conftests, cls.pytest_runtest_setup, cls.pytest_fixture_setup,
            cls.pytest_runtest_call, cls.pytest_runtest_teardown,
        ):
            pytest.hookimpl(hookwrapper=True)(stage)

    def pytest_collection(self, session: _PytestSession) -> bool | None:
        config = session.config
        if self.historical and not vars(config.option).get("pyargs") and any(
            not Path(argument.partition("::")[0]).exists() for argument in config.args
        ):
            self.input_missing = True
            return True
        return None

    def _occurrence(self, item: _PytestItem) -> Occurrence:
        inventory = current_inventory.get()
        collector = item.path.resolve().relative_to(inventory.root).as_posix()
        source, _ = item_source(inventory, self.root, item.location, collector)
        callspec = vars(item).get("callspec")
        state = "" if callspec is None else state_digest(callspec.params)
        return Occurrence(item.nodeid, source, collector, state=state)

    def pytest_collection_finish(self, session: _PytestSession) -> None:
        items = session.items
        self.tests = {item.nodeid: self._occurrence(item) for item in items}
        if len(self.tests) != len(items):
            raise ValueError("duplicate pytest IDs")
        if self.selection is None:
            self.definitions = {
                item.nodeid: inspect.getsource(inspect.unwrap(item.function)) for item in items
            }
        else:
            positions = select_occurrences(dict(enumerate(self.tests.values())), self.selection)
            items[:] = [items[position] for position in positions]
        self.collected = True

    def pytest_sessionstart(self, session: _PytestSession) -> None:
        self.root = session.config.rootpath

    def pytest_load_initial_conftests(
        self, early_config: _PytestEarlyConfig, args: list[str],
    ) -> _PytestStage:
        result = yield
        plugins = early_config.pluginmanager
        xdist = _registers_xdist(plugins)
        if self.selection is not None and xdist:
            args.extend(("-n", "0"))
        if (excinfo := result.excinfo) is not None:
            error = excinfo[1]
            self.collection_failures[STARTUP] = [describe_failure(error.__cause__ or error, Phase.LOAD)]

    def pytest_collectreport(self, report: _PytestCollectionReport) -> None:
        if report.failed:
            self.errors[self.collection_source(report.nodeid)] = report.longreprtext

    def collection_source(self, nodeid: str) -> str:
        path = (self.root / nodeid).resolve()
        return current_inventory.get().source(path) or nodeid

    def pytest_runtest_protocol(self, item: _PytestItem) -> _PytestStage:
        pytest = import_module("pytest")
        counter = assertion_counter(current_inventory.get())
        counter.observe_pytest(pytest)
        self.case = None
        self.unwound = (None, Phase.UNKNOWN)
        test = self._occurrence(item)
        self.active = test.name
        self.started.clear()
        self.finished.clear()
        self.outcomes.clear()
        counter.start()
        yield
        self.active = None
        self.receipts.append(self._receipt(test, counter.stop()))

    def pytest_runtest_setup(self, item: _PytestItem) -> _PytestStage:
        self.started.append(item.nodeid)
        yield from self._stage(Phase.SETUP)

    def pytest_fixture_setup(self) -> _PytestStage:
        yield from self._stage(Phase.SETUP)

    def pytest_runtest_teardown(self) -> _PytestStage:
        yield from self._stage(Phase.CLEANUP)

    def pytest_runtest_call(self, item: _PytestItem) -> _PytestStage:
        case = item.instance
        if isinstance(case, unittest.TestCase):
            self.case = case
            yield
        else:
            yield from self._stage(Phase.BODY)

    def _stage(self, phase: Phase) -> _PytestStage:
        """Name PHASE for failures reported meanwhile and for an exception that leaves it."""
        outer, self.stage = self.stage, phase
        result = yield
        if result.excinfo is not None and self.unwound[0] is not result.excinfo[1]:
            self.unwound = (result.excinfo[1], phase)
        self.stage = outer

    def _phase(self, error: BaseException) -> Phase:
        if self.unwound[0] is error:
            return self.unwound[1]
        if self.stage is not Phase.UNKNOWN or self.case is None:
            return self.stage
        return case_phase(self.case, error)

    def pytest_exception_interact(self, node: _PytestNode, call: _PytestCall) -> None:
        if call.excinfo is None:
            return
        pytest = import_module("pytest")
        error = call.excinfo.value
        if call.when == "collect":
            if isinstance(error, pytest.Collector.CollectError) and error.__cause__ is not None:
                error = error.__cause__
            source = self.collection_source(node.nodeid)
            self.collection_failures[source] = [describe_failure(error, Phase.LOAD)]
        else:
            self._check_active(node.nodeid)
            assertion = AssertionError if self.case is None else self.case.failureException
            failure = describe_failure(error, self._phase(error), (assertion, pytest.fail.Exception))
            self.failures.setdefault(node.nodeid, []).append(failure)

    def _check_active(self, name: str) -> None:
        if name != self.active:
            raise ValueError(f"pytest reported a result for {name} without starting it")

    def pytest_runtest_logreport(self, report: _PytestTestReport) -> None:
        self._check_active(report.nodeid)
        called = report.when == "call"
        if report.failed:
            self.outcomes.append("failure" if called else "error")
        elif called or report.skipped:
            self.outcomes.append(report.outcome)
        if report.when == "teardown":
            self.finished.append(report.nodeid)

    def check_completion(self, status: int, diagnostics: str) -> None:
        if status in (0, 1, 5) or (status == 2 and self.errors):
            return
        reason = diagnostics.strip() or f"pytest could not start or complete (exit {status})"
        if self.collected:
            raise ValueError(reason)
        self.errors[STARTUP] = reason

    def report(self) -> ProbeReport:
        """Keep the whole collection beside one receipt for each run of a selected test."""
        digests = assertion_digests(self.definitions)
        return ProbeReport(
            tests=[
                CollectedTest(test, self.definitions.get(name), digests.get(name))
                for name, test in self.tests.items()
            ],
            receipts=self.receipts,
            collection_errors=self.errors, collection_failures=self.collection_failures,
            input_missing=self.input_missing,
        )

    def _receipt(self, test: Occurrence, assertions: int | None) -> Receipt:
        if not self.started or self.started != self.finished:
            raise ValueError(
                f"pytest starts disagree with results for {test.name}: {self.started} vs {self.finished}"
            )
        if self.started != [test.name]:
            raise ValueError(f"receipts: more than one row for {test.name}")
        outcome = PORTABLE_OUTCOMES[max(self.outcomes, key=EVENT_OUTCOMES.index)]
        return Receipt(test, outcome, assertions, self.failures.pop(test.name, []))


def _pytest_probe(
    arguments: list[str], selection: list[Occurrence] | None, *, historical: bool = False,
) -> ProbeReport:
    pytest = import_module("pytest")
    probe = _PytestProbe(selection, historical=historical)
    probe.declare_hooks()

    mode = "--collect-only" if selection is None else "--continue-on-collection-errors"
    diagnostics = io.StringIO()
    with contextlib.redirect_stdout(diagnostics), contextlib.redirect_stderr(diagnostics):
        status = pytest.main(
            [*arguments, mode, "--maxfail=0", "-p", "no:cacheprovider"], plugins=[probe],
        )
    probe.check_completion(status, diagnostics.getvalue())
    return probe.report()


PYTEST = "pytest"
HISTORICAL_PYTEST = "historical-pytest"
type _Probe = Callable[[list[str], list[Occurrence] | None], ProbeReport]

_CHILD_PROBES: dict[str, _Probe] = {
    PYTEST: _pytest_probe,
    HISTORICAL_PYTEST: partial(_pytest_probe, historical=True),
}


@dataclass(frozen=True)
class _ProbeRequest:
    kind: str
    selection: list[Occurrence] | None
    report: Path
    arguments: list[str]

    @classmethod
    def parse(cls, argv: list[str]) -> _ProbeRequest:
        kind, request, report, *arguments = argv
        return cls(kind, read_selection(Path(request)), Path(report), arguments)


def _probe_main(argv: list[str]) -> None:
    sys.path.insert(0, str(Path.cwd()))
    request = _ProbeRequest.parse(argv)
    with child_inventory(RunState(request.report.parent).repository_files):
        evidence = _CHILD_PROBES[request.kind](request.arguments, request.selection)
    evidence.write(request.report)


def plugin_spelling(option: str) -> str:
    """Name the pytest cost plugin's spelling of the adapter's selection OPTION."""
    return option.replace("--", "--qg-", 1)


def _pytest_run(argv: list[str]) -> int:
    report, *command = argv
    own, selection = split_selection(command)
    arguments = [*(f"{plugin_spelling(selection[0])}={value}" for value in selection[1:]), *own]
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    sys.path.insert(1, str(Path.cwd()))
    pytest = import_module("pytest")
    basetemp = f"--basetemp={Path(report).parent / 'pytest-basetemp'}"
    options = ["-p", "quality_gate.pytest_cost", "--qg-cost-report", report, basetemp, *arguments]
    return int(pytest.main(options))


if __name__ == "__main__":
    if sys.argv[1:2] == ["--_qg-pytest-run"]:
        sys.exit(_pytest_run(sys.argv[2:]))
    _probe_main(sys.argv[1:])
