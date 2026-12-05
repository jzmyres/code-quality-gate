"""Collect or replay pytest cases and doctest examples in an isolated child."""
from __future__ import annotations

import ast
import contextlib
import dis
import doctest
import hashlib
import inspect
import io
import json
import os
import sys
from argparse import Namespace
from collections.abc import Container, Generator
from dataclasses import dataclass
from getopt import gnu_getopt
from importlib import import_module
from itertools import compress
from pathlib import Path
from types import FunctionType, ModuleType, TracebackType
from typing import Protocol, TypedDict

if not __package__:
    __package__ = "_qg_probe_support"
    support = ModuleType(__package__)
    support.__path__ = [str(Path(__file__).resolve().parent)]
    sys.modules[__package__] = support

from .json_input import array, field, load_json
from .run_state import Failure, FailureKind


def _relative_source(path: str | Path) -> str:
    return Path(path).resolve().relative_to(Path.cwd()).as_posix()


class _ProbeReport(TypedDict):
    tests: dict[str, str]
    outcomes: dict[str, str]
    collection_errors: dict[str, str]
    definitions: dict[str, str]
    assertions: dict[str, str]
    failures: dict[str, list[Failure]]
    collection_failures: dict[str, list[Failure]]


def _is_assertion(node: ast.AST) -> bool:
    match node:
        case ast.Assert():
            return True
        case ast.Call(func=ast.Attribute(value=ast.Name(id="self"), attr=name)):
            return name.startswith("assert")
        case ast.Call(func=ast.Attribute(value=ast.Name(id="pytest"), attr="raises")):
            return True
    return False


def assertion_digests(definitions: dict[str, str]) -> dict[str, str]:
    """Hash Python assertions without changing the contents of indented literals."""
    result = {}
    for name, definition in definitions.items():
        source = "if True:\n" + definition if definition.startswith((" ", "\t")) else definition
        result[name] = _digest(_assertion_forms(ast.parse(source)))
    return result


def _assertion_forms(tree: ast.AST) -> list[str]:
    assertions = [(node.lineno, node.col_offset, ast.dump(node)) for node in ast.walk(tree)
                  if isinstance(node, (ast.Assert, ast.Call)) and _is_assertion(node)]
    return [form for _, _, form in sorted(assertions)]


def _digest(forms: list[str]) -> str:
    return hashlib.sha256(json.dumps(forms).encode()).hexdigest()


def _import_name(error: ImportError) -> str | None:
    """Recover the exact IMPORT_FROM operand, including for multiline and aliased imports."""
    frame = error.__traceback__
    if frame is None or isinstance(error, ModuleNotFoundError):
        return error.name
    return _import_from(frame) or error.name


def _import_from(frame: TracebackType) -> str | None:
    while frame.tb_next is not None:
        frame = frame.tb_next
    for instruction in dis.get_instructions(frame.tb_frame.f_code):
        match instruction:
            case dis.Instruction(opname="IMPORT_FROM", argval=str() as name, offset=offset) if (
                offset == frame.tb_lasti
            ):
                return name
    return None


def _attribute_scope(module: ModuleType | None, scope: str) -> str:
    filename = vars(module).get("__file__") if module is not None else None
    return f"{os.path.relpath(filename)}:{scope}" if isinstance(filename, str) else ""


def _attribute_owners[Receiver](receiver: Receiver) -> tuple[str, ...]:
    if isinstance(receiver, ModuleType):
        return (_attribute_scope(receiver, ""),)
    cls = receiver if isinstance(receiver, type) else type(receiver)
    return tuple(_attribute_scope(sys.modules.get(base.__module__), base.__qualname__)
                 for base in cls.__mro__)


def describe_failure(error: BaseException | None) -> Failure:
    """Read Python exception metadata without relying on the exception text."""
    match error:
        case AttributeError(name=str() as name, obj=receiver) if name:
            return Failure(FailureKind.MISSING_DEFINITION, name, _attribute_owners(receiver))
        case NameError(name=str() as name) if name:
            return Failure(FailureKind.MISSING_DEFINITION, name)
        case ImportError() if imported := _import_name(error):
            return Failure(FailureKind.MISSING_DEFINITION, imported)
        case AssertionError():
            return Failure(FailureKind.ASSERTION)
    return Failure(FailureKind.OTHER)


class _PytestItem(Protocol):
    nodeid: str
    path: Path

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
    def excinfo(self) -> tuple[type[BaseException], BaseException, TracebackType | None] | None:
        ...


class _PytestProbe:
    def __init__(self, selection: dict[str, str] | None) -> None:
        self.selection = selection
        self.files: dict[str, str] = {}
        self.outcomes: dict[str, str] = {}
        self.errors: dict[str, str] = {}
        self.definitions: dict[str, str] = {}
        self.failures: dict[str, list[Failure]] = {}
        self.collection_failures: dict[str, list[Failure]] = {}
        self.root = Path.cwd()
        self.collected = False

    def pytest_collection_finish(self, session: _PytestSession) -> None:
        self.files = {item.nodeid: _relative_source(item.path) for item in session.items}
        if len(self.files) != len(session.items):
            raise ValueError("duplicate pytest IDs")
        selection = self.selection
        if selection is None:
            self.definitions = {
                item.nodeid: inspect.getsource(inspect.unwrap(item.function)) for item in session.items
            }
        else:
            matches = (selection.get(item.nodeid) == self.files[item.nodeid] for item in session.items)
            session.items[:] = compress(session.items, matches)
        self.collected = True

    def pytest_sessionstart(self, session: _PytestSession) -> None:
        config = session.config
        options = vars(config.option)
        if self.selection is not None and options.get("numprocesses"):
            raise ValueError("pytest worker processes cannot share the fails-first selection")
        self.root = config.rootpath
        if self.selection is not None:
            config.args[:] = sorted(set(self.selection.values()))
            options["pyargs"] = False

    def pytest_collectreport(self, report: _PytestCollectionReport) -> None:
        if report.failed:
            self.errors[self.collection_source(report.nodeid)] = report.longreprtext

    def collection_source(self, nodeid: str) -> str:
        path = (self.root / nodeid).resolve()
        return _relative_source(path) if path.is_relative_to(Path.cwd()) else nodeid

    def pytest_exception_interact(self, node: _PytestNode, call: _PytestCall) -> None:
        if call.excinfo is None:
            return
        pytest = import_module("pytest")
        error = call.excinfo.value
        if call.when == "collect":
            if isinstance(error, pytest.Collector.CollectError) and error.__cause__ is not None:
                error = error.__cause__
            self.collection_failures[self.collection_source(node.nodeid)] = [describe_failure(error)]
            return
        failure = (Failure(FailureKind.ASSERTION) if isinstance(error, pytest.fail.Exception)
                   else describe_failure(error))
        self.failures.setdefault(node.nodeid, []).append(failure)

    def pytest_runtest_logreport(self, report: _PytestTestReport) -> None:
        if report.failed:
            self.outcomes[report.nodeid] = "failed" if report.when == "call" else "errored"
        elif report.when == "call" or report.skipped:
            self.outcomes.setdefault(report.nodeid, report.outcome)

    def check_completion(self, status: int, diagnostics: str) -> None:
        if status in (0, 1, 5) or (status == 2 and self.errors):
            return
        reason = diagnostics.strip() or f"pytest could not start or complete (exit {status})"
        if self.collected:
            raise ValueError(reason)
        self.errors["<suite startup>"] = reason


def _pytest_probe(arguments: list[str], selection: dict[str, str] | None) -> _ProbeReport:
    pytest = import_module("pytest")
    probe = _PytestProbe(selection)

    def startup() -> Generator[None, _PytestHookResult, None]:
        result = yield
        if (excinfo := result.excinfo) is not None:
            error = excinfo[1]
            probe.collection_failures["<suite startup>"] = [describe_failure(error.__cause__ or error)]

    class _StartupPlugin:
        pytest_load_initial_conftests = staticmethod(pytest.hookimpl(hookwrapper=True)(startup))

    startup_plugin = _StartupPlugin()
    mode = "--collect-only" if selection is None else "--continue-on-collection-errors"
    with contextlib.redirect_stderr(io.StringIO()) as diagnostics:
        status = pytest.main(
            [*arguments, mode, "--maxfail=0", "-p", "no:cacheprovider"], plugins=[probe, startup_plugin],
        )
    probe.check_completion(status, diagnostics.getvalue())
    return {
        "tests": probe.files, "outcomes": probe.outcomes, "collection_errors": probe.errors,
        "definitions": probe.definitions, "assertions": assertion_digests(probe.definitions),
        "failures": probe.failures, "collection_failures": probe.collection_failures,
    }


def _doctests(path: Path, source: str) -> list[doctest.DocTest]:
    if path.suffix == ".py":
        from pydoc import importfile

        sys.path.insert(0, str(path.parent))
        try:
            module = importfile(str(path))
        finally:
            del sys.path[0]
        return doctest.DocTestFinder().find(module, name=f"{source}::{module.__name__}")
    text = path.read_text(encoding="utf-8")
    return [doctest.DocTestParser().get_doctest(text, {"__name__": "__main__"}, source, source, 0)]


def _run_doctest_example(
    runner: doctest.DebugRunner, test: doctest.DocTest, options: int,
) -> tuple[str, Failure | None]:
    runner.optionflags = options
    try:
        runner.run(test, clear_globs=False)
    except doctest.DocTestFailure:
        return "failed", Failure(FailureKind.ASSERTION)
    except doctest.UnexpectedException as error:
        return "failed", describe_failure(error.exc_info[1])
    skipped = test.examples[0].options.get(doctest.SKIP, bool(options & doctest.SKIP))
    return ("skipped" if skipped else "passed"), None


def _doctest_replay(
    report: _ProbeReport, test: doctest.DocTest, names: list[str], selected: Container[str], options: int,
) -> None:
    indexes = {index for index, name in enumerate(names) if name in selected}
    last = max(indexes, default=-1)
    runner = doctest.DebugRunner(verbose=False)
    for index, example in enumerate(test.examples[:last + 1]):
        test.examples = [example]
        outcome, failure = _run_doctest_example(runner, test, options)
        if index not in indexes:
            continue
        name = names[index]
        report["outcomes"][name] = outcome
        if failure is not None:
            report["failures"][name] = [failure]
    test.globs.clear()


def _doctest_arguments(arguments: list[str]) -> tuple[list[str], int]:
    switches, files = gnu_getopt(arguments, "vfo:", ["verbose", "fail-fast", "option="])
    if not files:
        raise ValueError("python -m doctest requires at least one file")
    flags = 0
    for option, value in switches:
        if option in {"-o", "--option"}:
            flags |= doctest.OPTIONFLAGS_BY_NAME[value]
    return files, flags


def _doctest_assertion(example: doctest.Example) -> str:
    try:
        tree = ast.parse(example.source)
    except SyntaxError:
        return _digest([example.source, example.want, example.exc_msg or ""])
    if not (example.want or example.exc_msg):
        return _digest(_assertion_forms(tree))
    return _digest([
        ast.dump(tree), example.want, example.exc_msg or "", json.dumps(example.options, sort_keys=True),
    ])


def _describe_doctest(report: _ProbeReport, names: list[str], examples: list[doctest.Example]) -> None:
    for name, example in zip(names, examples, strict=True):
        report["definitions"][name] = json.dumps(
            [example.source, example.want, example.exc_msg, example.options], sort_keys=True,
        )
        report["assertions"][name] = _doctest_assertion(example)


def _record_doctests(
    report: _ProbeReport, path: Path, source: str, selected: Container[str], options: int,
) -> None:
    from pydoc import ErrorDuringImport

    try:
        tests = _doctests(path, source)
    except (Exception, SystemExit) as error:
        report["collection_errors"][source] = f"{type(error).__name__}: {error}"
        original = error.value if isinstance(error, ErrorDuringImport) else error
        report["collection_failures"][source] = [describe_failure(original)]
        return
    for test in tests:
        names = [f"{test.name}::{index}" for index in range(1, len(test.examples) + 1)]
        report["tests"].update(dict.fromkeys(names, source))
        if selected:
            _doctest_replay(report, test, names, selected, options)
        else:
            _describe_doctest(report, names, test.examples)


def _doctest_probe(arguments: list[str], selection: dict[str, str] | None) -> _ProbeReport:
    filenames, options = _doctest_arguments(arguments)
    paths = {_relative_source(file): Path(file) for file in filenames}
    selected: Container[str] = ()
    if selection is not None:
        selected = selection.keys()
        selected_files = set(selection.values())
        paths = {source: path for source, path in paths.items() if source in selected_files}
    report: _ProbeReport = {
        "tests": {}, "outcomes": {}, "collection_errors": {}, "definitions": {},
        "assertions": {}, "failures": {}, "collection_failures": {},
    }
    for source, path in paths.items():
        _record_doctests(report, path, source, selected, options)
    return report


PYTEST = "pytest"
PROBES = {PYTEST: _pytest_probe, doctest.__name__: _doctest_probe}


@dataclass(frozen=True)
class _ProbeRequest:
    kind: str
    selection: dict[str, str] | None
    report: Path
    arguments: list[str]

    @classmethod
    def parse(cls, argv: list[str]) -> _ProbeRequest:
        kind, request, report, *arguments = argv
        text = Path(request).read_text(encoding="utf-8")
        if text.startswith("\ufeff"):
            raise json.JSONDecodeError("Unexpected UTF-8 BOM (decode using utf-8-sig)", text, 0)
        selection = json.JSONDecoder().decode(text)
        if selection is not None and (
            not isinstance(selection, dict)
            or not all(isinstance(value, str) for value in selection.values())
        ):
            raise ValueError("expected a test selection keyed by test ID with source paths")
        return cls(kind, selection, Path(report), arguments)


def _probe_main(argv: list[str]) -> None:
    sys.path.insert(0, str(Path.cwd()))
    request = _ProbeRequest.parse(argv)
    probe = PROBES[request.kind]
    evidence = probe(request.arguments, request.selection)
    request.report.write_text(json.dumps(evidence), encoding="utf-8")


AFFECTED_TESTS_OPTION = "--qg-affected-tests"


@dataclass(frozen=True)
class AffectedTests:
    """Exchange planned file and node ownership and the runner's omission count."""

    files: frozenset[str]
    nodes: frozenset[str]

    @classmethod
    def read(cls, path: Path) -> AffectedTests:
        """Read the adapter's file and node selection request."""
        files, nodes = array(load_json(path.read_text(encoding="utf-8")), "test selection")
        return cls(
            frozenset(field(item, str, "test file") for item in array(files, "test files")),
            frozenset(field(item, str, "test node") for item in array(nodes, "test nodes")),
        )

    def owns(self, name: str, path: str) -> bool:
        """Match static defining files and coverage-backed test identifiers."""
        return path in self.files or name in self.nodes

    @staticmethod
    def report(path: Path) -> Path:
        """Locate the omission count alongside the selection request."""
        return path.with_suffix(".unowned")


class _PytestSelection:
    def __init__(self, node_id: str | None, request: Path | None) -> None:
        self.node_id = node_id
        self.request = request
        self.omitted = 0

    def pytest_configure(self, config: _PytestConfig) -> None:
        """Disable distribution before xdist's configure hook consults dist."""
        options = vars(config.option)
        options["numprocesses"] = None
        options["dist"] = "no"

    def pytest_sessionstart(self, session: _PytestSession) -> None:
        if self.node_id is not None:
            session.config.args[:] = [self.node_id]
            vars(session.config.option)["pyargs"] = False
        if self.request is not None:
            vars(session.config.option)["qg_affected_selection"] = True

    def pytest_collection_modifyitems(self, items: list[_PytestItem]) -> None:
        if self.request is None:
            items[:] = [item for item in items if item.nodeid == self.node_id]
            return
        ownership = AffectedTests.read(self.request)
        selected = [
            item for item in items
            if ownership.owns(item.nodeid, _relative_source(item.path))
        ]
        self.omitted = len(items) - len(selected)
        items[:] = selected
        AffectedTests.report(self.request).write_text(str(self.omitted), encoding="utf-8")


def _pytest_run(argv: list[str]) -> int:
    report, *arguments = argv
    only = None
    if arguments[:1] == ["--only"]:
        if len(arguments) < 2:
            raise ValueError("expected a pytest node ID after --only")
        only, arguments = arguments[1], arguments[2:]
    request = None
    if arguments[:1] == [AFFECTED_TESTS_OPTION]:
        _, filename, *arguments = arguments
        request = Path(filename)
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    sys.path.insert(1, str(Path.cwd()))
    pytest = import_module("pytest")
    selection = None
    if only is not None or request is not None:
        pytest.hookimpl(tryfirst=True)(_PytestSelection.pytest_configure)
        pytest.hookimpl(tryfirst=True)(_PytestSelection.pytest_collection_modifyitems)
        selection = _PytestSelection(only, request)
    status = int(pytest.main(
        ["-p", "quality_gate.pytest_cost", "--qg-cost-report", report, *arguments],
        plugins=[selection] if selection is not None else [],
    ))
    if status == pytest.ExitCode.NO_TESTS_COLLECTED and selection is not None and selection.omitted:
        return 0
    return status


if __name__ == "__main__":
    if sys.argv[1:2] == ["--_qg-pytest-run"]:
        sys.exit(_pytest_run(sys.argv[2:]))
    _probe_main(sys.argv[1:])
