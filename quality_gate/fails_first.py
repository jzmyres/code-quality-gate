"""Judge new and assertion-altered native tests on the base."""
from __future__ import annotations

import os
import stat
import time
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from functools import partial
from itertools import chain
from pathlib import Path, PurePosixPath
from typing import Final, Literal, NotRequired, TypedDict

from .comments import shebang_words
from .guidance import AdapterGuidance
from .adapter_core import (
    AdapterContext, AdapterDescriptor, ProfileRule, CatalogRule, language_measurement, occurrence_spec,
    refuse_language, run_readers,
)
from .files import (
    Inventory, InventoryClasses, MeasurementUnavailableError, Repository, Source,
    partition_languages,
)
from .gate_result import (
    CheckOutcome, CheckResult, CheckRun, FindingDocument, Measurement, measurement_payload, ResultField,
)
from .graph_evidence import Edge, SourceReadError, UnresolvedDiagnostic
from .json_input import mapping
from .languages import CodeFormsDriver, Languages, ShapeSources
from .module_graph import GraphExecution, read_graph
from .policy import (
    AdapterSpec,
    CheckDef,
    Config,
    ConfigDocument,
    GateError as GateError,
)
from .runner import CheckDeadline, Scratch, explicit_environment
from .run_state import Failure, FailureKind, Occurrence, Phase, RepositoryInventory, RunState
from .test_results import Definition, Outcome, SuiteDriver, SuiteEvidence


_TEST_ONLY_REASON = "test-only change: no production file changed, nothing to prove red"
_BLOCKING_LABELS = {("altered",): "altered", ("new",): "new", ("altered", "new"): "new and altered"}
_PASSED_ON_BASE: Final = "passed_on_base"
_EXEMPTED: Final = "exempted"
_HIDDEN_CHANGE: Final = "hidden_behaviour_change"
_NOT_RUNNABLE: Final = "not_runnable_on_base"
_SETUP_CHANGED: Final = "setup_changed"
_NO_RED_TEST: Final = "no_red_test"
_NO_RED_TEST_TEXT: Final = (
    "Production code changed in {files}. Add or alter a test that fails on the base by an assertion, "
    "or label the commit '{prefix}...)' and meet the preserving rules."
)
_FINDING_TEXT = {
    _PASSED_ON_BASE: "{kind} test {subject} passed on the base",
    _EXEMPTED: "{kind} test {subject} exempted by {commit}",
    _HIDDEN_CHANGE: (
        "{kind} test {subject} failed on the base (hidden behaviour change in a preserving commit)"
    ),
    _NOT_RUNNABLE: "{kind} test {subject} not runnable on the base (missing definition)",
    _SETUP_CHANGED: "test {subject} setup changed",
}
_INTERFACE_TEXT = (
    "{change} public name {name} in {file}: the preserving commit changes the public interface, "
    "so it must be labelled behaviour change"
)


_SOURCE_EDGE: Final = "source"
REFACTOR_PREFIX: Final = "refactor ("


@dataclass(frozen=True)
class _Suite:
    name: str
    language: str
    spec: AdapterSpec
    driver: SuiteDriver

    @property
    def key(self) -> tuple[str, str]:
        return self.name, self.language

    def replay(self, inventory: RepositoryInventory, tests: Sequence[Occurrence]) -> SuiteEvidence:
        CheckDeadline.mark(f"fails-first {self.name}: replay")
        return _probe_suite(self, inventory, tests, historical=False)


def _checkout_inventory(root: Path) -> RepositoryInventory:
    return RepositoryInventory(root, frozenset(entry.path for entry in Repository(root).entries()))


def _probe_suite(
    suite: _Suite, inventory: RepositoryInventory, selection: Sequence[Occurrence] | None,
    *, historical: bool,
) -> SuiteEvidence:
    if selection is None:
        CheckDeadline.mark(f"fails-first {suite.name}: discovery")
    with Scratch.directory(prefix="qg-test-probe-") as work:
        RunState(Path(work)).write_repository_files(inventory.files)
        evidence = suite.driver.probe(
            inventory.root, suite.spec, Path(work), selection, historical=historical,
        )
    if not isinstance(evidence, SuiteEvidence):
        raise ValueError("expected native suite evidence")
    return evidence


def _checkout(root: Path, base: str, target: Path) -> None:
    CheckDeadline.mark("fails-first base checkout")
    env = explicit_environment() | {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
    operation = f"checkout of base {base}"
    with Scratch.changing_state():
        Repository(root, env=env).run(
            ["clone", "--quiet", "--local", "--no-hardlinks", "--no-checkout", "--template=",
             "--", str(root), str(target)], operation,
        )
        Repository(target, env=env).run(
            ["-c", "core.hooksPath=/dev/null", "checkout", "--quiet", "--detach", base], operation,
        )


def _collection_failure(errors: Mapping[str, str]) -> str:
    return "; ".join(f"{file}: {detail}" for file, detail in sorted(errors.items()))


_WORKTREE = "worktree"


def _judged_entry(context: AdapterContext, commit: Repository.Commit, entry: Repository.DiffEntry) -> bool:
    path = entry.path
    for mode, revision in ((entry.old_mode, commit.parent), (entry.new_mode, commit.sha)):
        if mode == "120000":
            return True
        if mode.startswith("100"):
            shown = Repository(context.root).run(["show", f"{revision}:{path}"], "fails-first changed file")
            source = Source.of_blob(path, shown.stdout)
            if source.code or InventoryClasses.is_test(source.file_class(path, discovery=())):
                return True
    return path == context.config.path.name


def _comparison_paths(context: AdapterContext, commit: Repository.Commit) -> set[str]:
    repository = Repository(context.root)
    operation = "fails-first changed files"
    if commit.sha == _WORKTREE:
        assert commit.parent is not None
        paths = repository.changed_paths(commit.parent, operation)
        return paths.union(repository.untracked_files(operation))
    if not commit.parent:
        raise MeasurementUnavailableError("first parent unavailable")
    entries = repository.raw_diff(commit.parent, commit.sha, operation)
    if any(_judged_entry(context, commit, entry) for entry in entries):
        return {entry.path for entry in entries}
    return set()


def _comparisons(root: Path, base: str) -> tuple[list[Repository.Commit], str]:
    repository = Repository(root)
    head, error = repository.commit("HEAD")
    if head is None:
        raise MeasurementUnavailableError(error)
    operation = "fails-first commit range"
    comparisons = list(reversed(repository.commits(
        base, head, operation, trailer="Characterization-Test",
    )))
    if not repository.worktree_clean(head, operation):
        comparisons.append(Repository.Commit(_WORKTREE, (head,), ""))
        return comparisons, _WORKTREE
    return comparisons, head


def _test_blob(root: Path, name: str) -> tuple[bytes, str]:
    repository = Repository(root)
    stamp = repository.stamp(name)
    if stamp is None:
        raise MeasurementUnavailableError(f"test-side file is missing: {name!r}")
    mode, test_bytes = repository.blob(name, stamp[2])
    if mode is None or test_bytes is None:
        raise MeasurementUnavailableError(f"test-side file is neither a regular file nor a link: {name!r}")
    if repository.stamp(name) != stamp:
        raise MeasurementUnavailableError(f"test-side file changed during inspection: {name!r}")
    return test_bytes, mode


def _test_destination(target: Path, relative: str) -> Path:
    path = PurePosixPath(relative)
    if path.is_absolute() or not path.parts or ".." in path.parts or path.parts[0] == ".git":
        raise MeasurementUnavailableError(f"invalid test-side file: {relative!r}")
    destination = target / path
    if destination.parent.resolve() != destination.parent:
        raise MeasurementUnavailableError(f"test-side file has a symlinked base parent: {relative!r}")
    return destination


def _install_test_file(source: Path, target: Path, relative: str) -> None:
    test_bytes, mode = _test_blob(source, relative)
    destination = _test_destination(target, relative)
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.is_symlink() or not destination.is_dir():
        destination.unlink(missing_ok=True)
    else:
        for directory, _, _ in os.walk(destination, topdown=False):
            Path(directory).rmdir()
    if mode == "120000":
        destination.symlink_to(os.fsdecode(test_bytes))
    else:
        destination.write_bytes(test_bytes)
        destination.chmod(0o755 if mode == "100755" else 0o644)


def _changed_class(context: AdapterContext, base: Path, path: str) -> str | None:
    current = context.classes.get(path)
    target = base / path
    if InventoryClasses.is_code(current) or not os.path.lexists(target):
        return current
    gitlink = target.is_dir() and not target.is_symlink()
    source = Source(None) if gitlink else Source.for_file(base, path)
    return source.file_class(path, discovery=context.config.discovery, gitlink=gitlink)


class _Changes:
    """Keep removed code in scope even when replaced with data at the same path."""

    def __init__(self, context: AdapterContext, base: Path, paths: set[str]) -> None:
        self.tests: set[str] = set()
        self.production: list[str] = []
        self._has_other = False
        for path in sorted(paths):
            name = _changed_class(context, base, path)
            if name is None:
                continue
            kind = InventoryClasses.TABLE[name]
            if kind.test:
                self.tests.add(path)
            else:
                self._has_other = True
                if kind.code:
                    self.production.append(path)

    @property
    def test_only(self) -> bool:
        return bool(self.tests) and not self._has_other


type _Definitions = dict[str, set[str]]


def _source_definitions(root: Path, paths: set[str], suite: _Suite) -> list[Definition]:
    read_definitions = suite.driver.definitions
    if read_definitions is None:
        return []
    sources = [
        name for name in sorted(paths)
        if (root / name).is_file() and (root / name).resolve() == root / name
    ]
    return list(read_definitions(suite.spec, root, sources))


def _owners(rows: list[Definition]) -> _Definitions:
    definitions: _Definitions = {}
    for row in rows:
        definitions.setdefault(row.name, set()).add(row.owner)
    return definitions


def _install_stubs(base: Path, groups: list[_Replay]) -> None:
    for path, stub in dict.fromkeys(stub for group in groups for stub in group.definitions.stubs):
        destination = _test_destination(base, path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(destination, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o644)
        with os.fdopen(descriptor, "a", encoding="utf-8") as stream:
            stream.write(f"\n{stub}")


@dataclass(frozen=True)
class _DefinitionChanges:
    base: _Definitions = field(default_factory=dict)
    candidate: _Definitions = field(default_factory=dict)
    stubs: tuple[tuple[str, str], ...] = ()

    @classmethod
    def read(
        cls, base: list[Definition], candidate: list[Definition], *, stubbed: bool,
    ) -> _DefinitionChanges:
        present = {(row.name, row.owner) for row in base}
        stubs = tuple(
            (row.path, row.stub) for row in candidate
            if stubbed and row.stub is not None and (row.name, row.owner) not in present
        )
        return cls(_owners(base), _owners(candidate), stubs)

    def missing_status(self, failure: Failure) -> _FindingStatus | None:
        match failure:
            case Failure(FailureKind.MISSING_DEFINITION, str() as name, owners) if name in self.candidate:
                present_on_base = name in self.base
                if owners is not None and (present_on_base or self.candidate[name].isdisjoint(owners)):
                    return _HIDDEN_CHANGE
                if not present_on_base:
                    return _NOT_RUNNABLE
        return None

    def missing_replay_status(self, failures: tuple[Failure, ...]) -> _FindingStatus | None:
        statuses = {self.missing_status(failure) for failure in failures}
        if _HIDDEN_CHANGE in statuses:
            return _HIDDEN_CHANGE
        return _NOT_RUNNABLE if statuses == {_NOT_RUNNABLE} else None


@dataclass(frozen=True)
class _BaseResult:
    outcome: Outcome | None = None
    startup_failure: str | None = None
    failures: tuple[Failure, ...] = ()
    executed_assertions: int | None = None
    gap: str | None = None

    def failed(self) -> bool:
        blocked = self.outcome is Outcome.NOT_RUN and bool(self.failures)
        return self.startup_failure is not None or blocked or Outcome.failed(self.outcome)

    def failed_by_assertion(self) -> bool:
        return Outcome.failed(self.outcome) and any(failure.proves_red for failure in self.failures)

    def missing_definitions(self) -> list[str]:
        return sorted({failure.identifier for failure in self.failures if failure.identifier})

    def detail(self) -> str:
        if self.startup_failure or self.gap:
            return self.startup_failure or str(self.gap)
        messages = [failure.text() for failure in self.failures if failure.message]
        return "\n".join([self._status(), *messages])

    def _status(self) -> str:
        if self.outcome is None:
            return "missing result from defining file"
        if names := self.missing_definitions():
            return f"{self.outcome} (missing {', '.join(names)})"
        if self.failed():
            return f"{self.outcome} {self._failure_status()}"
        if self.outcome == Outcome.PASSED:
            return "passed without a recorded assertion"
        return self.outcome

    def _failure_status(self) -> str:
        phases = dict.fromkeys(failure.phase for failure in self.failures if failure.is_assertion)
        if phases:
            return f"by an assertion outside the test body (phase: {', '.join(phases)})"
        return "without an assertion failure"

    def preserving_status(self, definitions: _DefinitionChanges) -> _FindingStatus | None:
        if not self.failed():
            confirmed = self.outcome == Outcome.PASSED and self.executed_assertions
            return _PASSED_ON_BASE if confirmed else None
        if self.failed_by_assertion():
            return _HIDDEN_CHANGE
        return definitions.missing_replay_status(self.failures)

    @classmethod
    def for_test(cls, test: _JudgedTest, receipt: SuiteEvidence, startup: _BaseResult | None) -> _BaseResult:
        key, file = test.occurrence, test.occurrence.collector
        if file in receipt.collection_errors:
            return cls(startup_failure=f"{file}: {receipt.collection_errors[file]}",
                       failures=receipt.collection_failures.get(file, ()))
        result = cls(receipt.outcomes.get(key), failures=receipt.failures.get(key, ()),
                     executed_assertions=receipt.executed_assertions.get(key), gap=receipt.gaps.get(key))
        return startup if startup is not None and result.blocked_by(startup) else result

    def blocked_by(self, startup: _BaseResult) -> bool:
        """Only a load failure can explain a gap in collection."""
        if self.failures or self.outcome not in (None, Outcome.NOT_RUN):
            return False
        return self.gap is None or any(failure.phase is Phase.LOAD for failure in startup.failures)

    @classmethod
    def for_suite(cls, group: _Replay, receipt: SuiteEvidence) -> _BaseResult | None:
        errors = receipt.collection_errors
        if not errors.keys() - {test.collector for test in group.tests}:
            return None
        failures = tuple(failure for file in errors for failure in
                         receipt.collection_failures.get(file, (Failure(FailureKind.OTHER),)))
        return cls(startup_failure=_collection_failure(errors), failures=failures)


@dataclass
class _HistoricDiscovery:
    seen: dict[tuple[str, str], dict[Occurrence, _TestDefinition]] = field(default_factory=dict)
    started: dict[tuple[str, str], bool] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    def record(self, suite: _Suite, receipt: SuiteEvidence) -> None:
        self.seen.setdefault(suite.key, {}).update(_test_definitions(receipt))
        if receipt.collection_errors:
            self.failed(suite.key, _collection_failure(receipt.collection_errors))
        elif not receipt.input_missing:
            self.started[suite.key] = True

    def failed(self, key: tuple[str, str], reason: str) -> None:
        self.started[key] = False
        self.errors.append(f"suite {key[0]} on the unmodified base: {reason}")


@dataclass
class _Evidence:
    discovered: _HistoricDiscovery = field(default_factory=_HistoricDiscovery)
    exemptions: dict[str, str] = field(default_factory=dict)
    refusal: SourceReadError | None = None
    counts: Counter[_TestKind] = field(default_factory=Counter)
    proofs: dict[_JudgedTest, tuple[Failure, ...]] = field(default_factory=dict)
    findings: list[_TestFinding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    leftovers: list[Scratch.RunLeftover] = field(default_factory=list)
    test_only: bool = False
    preserving: bool = False

    @property
    def red(self) -> Collection[_JudgedTest]:
        """Name the tests that failed on the base by an assertion in their body."""
        return self.proofs.keys()

    @property
    def counts_only(self) -> bool:
        return self.test_only and not self.preserving

    def requires_replay(self) -> bool:
        return bool(self.counts) and not self.counts_only

    def exempt(self, groups: Iterable[_Replay]) -> None:
        """Report each test that a trailer of the commit names instead of replaying it."""
        commits = self.exemptions
        for group in groups:
            tests = group.tests
            for test in [test for test in tests if test.name in commits]:
                self.findings.append(_finding(
                    tests.pop(test), commits[test.name], status=_EXEMPTED, blocking=False,
                ))

    def record(self, test: _JudgedTest, result: _BaseResult, definitions: _DefinitionChanges) -> None:
        if self.preserving:
            if finding := _preserving_finding(test, result, definitions):
                self.findings.append(finding)
                return
        elif result.failed_by_assertion():
            self.proofs[test] = result.failures
            return
        elif result.outcome == Outcome.PASSED:
            self.findings.append(_finding(test))
            return
        location = " on the base" if self.preserving else ""
        self.errors.append(f"{test.kind} test {test.occurrence.label}{location}: {result.detail()}")

    def replay(self, group: _Replay, inventory: RepositoryInventory) -> None:
        try:
            evidence = group.suite.replay(inventory, list(group.tests))
        except (OSError, GateError, ValueError) as error:
            self.errors.append(f"suite {group.suite.name} overlay replay: {error}")
            return
        self.leftovers.extend(
            replace(item, label=f"{group.suite.name} {item.label}") for item in evidence.leftovers
        )
        if group.can_record(evidence, preserving=self.preserving):
            self.record_suite(group, evidence)
        elif evidence.collection_errors:
            detail = _collection_failure(evidence.collection_errors)
            suffix = " (no matching suite on the unmodified base)" if group.base_started is None else ""
            self.errors.append(f"suite {group.suite.name} overlay replay{suffix}: {detail}")

    def record_suite(self, group: _Replay, evidence: SuiteEvidence) -> None:
        startup = _BaseResult.for_suite(group, evidence)
        for test in group.tests.values():
            self.record(test, _BaseResult.for_test(test, evidence, startup), group.definitions)

    def proof(self) -> list[_TestDetails]:
        if self.errors:
            return []
        rows = sorted(self.proofs.items(), key=lambda row: row[0].occurrence[:4])
        return [test.report(failures) for test, failures in rows]

    def counts_text(self) -> str | None:
        new, altered = self.counts["new"], self.counts["altered"]
        if self.errors:
            return None
        if self.counts_only:
            summary = f"{_TEST_ONLY_REASON} ({new} new, {altered} altered)"
        elif new + altered:
            counts = f"{new} new tests"
            if altered:
                counts += f", {altered} altered tests"
            summary = counts + self.proof_summary()
        else:
            summary = "no new tests"
        return summary

    def proof_summary(self) -> str:
        return " judged as preserving" if self.preserving else f", {len(self.red)} proved red"

    def blocking_reason(self) -> str | None:
        blocking = [row for row in self.findings if row["blocking"]]
        if not blocking:
            return None
        kinds = {str(row[ResultField.KIND]) for row in blocking}
        if label := _BLOCKING_LABELS.get(tuple(sorted(kinds))):
            return f"{label} tests passed on the base"
        return blocking[0]["diagnostic"]

    def hidden_changes(self) -> list[str]:
        return sorted(row["subject"] for row in self.findings if row["status"] == _HIDDEN_CHANGE)

    def ordered_findings(self, commit: str, result: CheckResult) -> list[FindingDocument]:
        rows = sorted(self.findings, key=lambda row: (row[ResultField.SUBJECT], row["file"]))
        findings = [dict(mapping(row, "fails-first finding")) for row in rows]
        findings.extend(result.finding_documents())
        for finding in findings:
            finding["commit"] = commit
        return findings

type _TestKind = Literal["new", "altered"]
type _FindingStatus = Literal[
    "exempted", "passed_on_base", "hidden_behaviour_change", "not_runnable_on_base", "setup_changed",
    "no_red_test",
]


@dataclass(frozen=True)
class _JudgedTest:
    occurrence: Occurrence
    kind: _TestKind
    moved_from: Occurrence | None = None

    @property
    def name(self) -> str:
        return self.occurrence.name

    @property
    def file(self) -> str:
        return self.occurrence.source

    def report(self, failures: tuple[Failure, ...]) -> _TestDetails:
        details = _TestDetails(
            subject=self.name, file=self.file, kind=self.kind, failures=_failure_details(failures),
        )
        _add_collection(details, self.occurrence)
        if self.moved_from is not None:
            details["moved_from"] = self.moved_from.name
            details["moved_from_file"] = self.moved_from.source
        return details


class _FailureDetails(TypedDict):
    kind: str
    phase: str
    message: str
    places: list[str]


def _failure_details(failures: Iterable[Failure]) -> list[_FailureDetails]:
    return [
        _FailureDetails(
            kind=failure.kind, phase=failure.phase, message=failure.message, places=list(failure.places),
        )
        for failure in failures
    ]


class _TestDetails(TypedDict):
    subject: str
    file: str
    kind: _TestKind
    failures: list[_FailureDetails]
    collected_by: NotRequired[str]
    place: NotRequired[int]
    total: NotRequired[int]
    moved_from: NotRequired[str]
    moved_from_file: NotRequired[str]


class _TestFinding(TypedDict):
    subject: str
    file: str
    kind: _TestKind | Literal["setup", "interface", "production"]
    blocking: bool
    status: _FindingStatus
    rule: str
    commit: NotRequired[str]
    missing_definitions: NotRequired[list[str]]
    failures: NotRequired[list[_FailureDetails]]
    collected_by: NotRequired[str]
    place: NotRequired[int]
    total: NotRequired[int]
    change: NotRequired[str]
    diagnostic: str
    moved_from: NotRequired[str]
    moved_from_file: NotRequired[str]


def _add_collection(row: _TestDetails | _TestFinding, test: Occurrence) -> None:
    """Name the collecting file and the place where the ID and its file leave them open."""
    if test.collector != test.source:
        row["collected_by"] = test.collector
    if test.total > 1:
        row["place"], row["total"] = test.place, test.total


def _add_origin(finding: _TestFinding, origin: Occurrence) -> None:
    finding["moved_from"] = origin.name
    finding["moved_from_file"] = origin.source
    finding["diagnostic"] += (
        f": moved from {origin.name} ({origin.source}) to {finding['subject']} ({finding['file']})"
    )


def _finding(
    test: _JudgedTest, commit: str | None = None, *,
    status: _FindingStatus = _PASSED_ON_BASE, blocking: bool = True,
) -> _TestFinding:
    finding = _TestFinding(
        subject=test.name, file=test.file, kind=test.kind,
        blocking=blocking, status=status, rule=f"{ADAPTER.name}/{status}",
        diagnostic=_FINDING_TEXT[status].format(
            kind=test.kind, subject=test.occurrence.label, commit=commit,
        ),
    )
    _add_collection(finding, test.occurrence)
    if test.moved_from is not None:
        _add_origin(finding, test.moved_from)
    if commit is not None:
        finding["commit"] = commit
    return finding


def _setup_finding(test: Occurrence, origin: Occurrence) -> _TestFinding:
    finding = _TestFinding(
        subject=test.name, file=test.source, kind="setup", blocking=False, status=_SETUP_CHANGED,
        rule=f"{ADAPTER.name}/{_SETUP_CHANGED}",
        diagnostic=_FINDING_TEXT[_SETUP_CHANGED].format(subject=test.label),
    )
    _add_collection(finding, test)
    if origin.name != test.name:
        _add_origin(finding, origin)
    return finding


def _preserving_finding(
    test: _JudgedTest, result: _BaseResult, definitions: _DefinitionChanges,
) -> _TestFinding | None:
    status = result.preserving_status(definitions)
    if status is None:
        return None
    finding = _finding(test, status=status, blocking=status == _HIDDEN_CHANGE)
    if status == _NOT_RUNNABLE:
        finding["missing_definitions"] = result.missing_definitions()
    elif status == _HIDDEN_CHANGE:
        finding["failures"] = _failure_details(result.failures)
    return finding


@dataclass(frozen=True)
class _Replay:
    suite: _Suite
    tests: dict[Occurrence, _JudgedTest]
    base_started: bool | None
    definitions: _DefinitionChanges = field(default_factory=_DefinitionChanges)

    def can_record(self, evidence: SuiteEvidence, *, preserving: bool) -> bool:
        if self.base_started is not None:
            return self.base_started
        return preserving or not evidence.collection_errors


@dataclass(frozen=True)
class _TestDefinition:
    source: str | None
    assertions: str | None

    def _assertions_changed(self, after: _TestDefinition, test: _JudgedTest) -> bool:
        if None in (self.assertions, after.assertions):
            raise MeasurementUnavailableError(f"no comparable test assertions for {test.name} in {test.file}")
        return self.assertions != after.assertions

    def change(self, after: _TestDefinition, test: _JudgedTest) -> _Change:
        if None in (self.source, after.source):
            raise MeasurementUnavailableError(f"no comparable test definition for {test.name} in {test.file}")
        if self._assertions_changed(after, test):
            return "altered"
        return "setup" if self.source != after.source else None


def _function_name(test: Occurrence) -> str:
    if "::" in test.name:
        _, rest = test.name.split("::", 1)
        head, bracket, tail = rest.partition("[")
        return head.rsplit("::", 1)[-1] + bracket + tail
    return test.name.rsplit(".", 1)[-1]


def _test_definitions(receipt: SuiteEvidence) -> dict[Occurrence, _TestDefinition]:
    return {
        test: _TestDefinition(receipt.definitions.get(test), receipt.assertions.get(test))
        for test in receipt.tests
    }


def _grouped[Key](
    tests: Iterable[Occurrence], read: Callable[[Occurrence], Key],
) -> dict[Key, list[Occurrence]]:
    groups: dict[Key, list[Occurrence]] = {}
    for test in tests:
        groups.setdefault(read(test), []).append(test)
    return groups


def _paired_equals(
    candidates: list[Occurrence], bases: list[Occurrence],
) -> dict[Occurrence, Occurrence]:
    """Pair tests that share an ID by their files and state, and a further copy with its original."""
    free = _grouped(bases, lambda test: (test.source, test.collector, test.state))
    originals: dict[tuple[str, str | None], Occurrence] = {
        (test.source, test.state): test for test in bases if test.state is not None
    }
    pairs = {}
    for test in candidates:
        if equals := free.get((test.source, test.collector, test.state)):
            pairs[test] = equals.pop(0)
        elif original := originals.get((test.source, test.state)):
            pairs[test] = original
    return pairs


def _paired_tests(
    candidate: Iterable[Occurrence], base: Iterable[Occurrence],
) -> dict[Occurrence, Occurrence]:
    """Pair each candidate test with the base test that it continues, by its ID or else its function."""
    after = _grouped(candidate, lambda test: test.name)
    before = _grouped(base, lambda test: test.name)
    pairs: dict[Occurrence, Occurrence] = {}
    for name in after.keys() & before.keys():
        if len(after[name]) == len(before[name]) == 1:
            pairs[after[name][0]] = before[name][0]
        else:
            pairs.update(_paired_equals(after[name], before[name]))
    added = chain.from_iterable(after[name] for name in after.keys() - before.keys())
    removed = chain.from_iterable(before[name] for name in before.keys() - after.keys())
    return pairs | _moved_pairs(added, removed)


def _moved_pairs(
    added: Iterable[Occurrence], removed: Iterable[Occurrence],
) -> dict[Occurrence, Occurrence]:
    candidates, bases = _grouped(added, _function_name), _grouped(removed, _function_name)
    return {
        candidates[function][0]: tests[0] for function, tests in bases.items()
        if len(tests) == len(candidates.get(function, [])) == 1
    }


type _Change = Literal["altered", "setup"] | None


def _classify_test(
    test: Occurrence, after: _TestDefinition, origin: Occurrence, before: _TestDefinition,
) -> _JudgedTest | _TestFinding | None:
    moved = origin.name != test.name
    altered = _JudgedTest(test, "altered", origin if moved else None)
    change: _Change
    if moved:
        change = "altered" if before._assertions_changed(after, altered) else "setup"
    else:
        change = before.change(after, altered)
    if change == "altered":
        return altered
    return _setup_finding(test, origin) if change == "setup" else None


def _changed_tests(
    discovered: SuiteEvidence, known: dict[Occurrence, _TestDefinition],
) -> tuple[dict[Occurrence, _JudgedTest], list[_TestFinding]]:
    tests: dict[Occurrence, _JudgedTest] = {}
    setup: list[_TestFinding] = []
    pairs = _paired_tests(discovered.tests, known)
    for test, after in sorted(_test_definitions(discovered).items(), key=lambda row: row[0][:4]):
        origin = pairs.get(test)
        if origin is None:
            tests[test] = _JudgedTest(test, "new")
            continue
        outcome = _classify_test(test, after, origin, known[origin])
        if isinstance(outcome, _JudgedTest):
            tests[test] = outcome
        elif outcome is not None:
            setup.append(outcome)
    return tests, setup


def _discover_changed(
    context: AdapterContext, candidate: Iterable[_Suite], historic: _HistoricDiscovery, evidence: _Evidence,
) -> list[_Replay]:
    groups = []
    counts: Counter[_TestKind] = Counter()
    inventory = RepositoryInventory(context.root, frozenset(context.inventory_files))
    for suite in candidate:
        try:
            candidate_evidence = _probe_suite(suite, inventory, None, historical=False)
        except (OSError, GateError, ValueError) as error:
            raise MeasurementUnavailableError(f"suite {suite.name} on the candidate: {error}") from error
        if candidate_evidence.collection_errors:
            detail = _collection_failure(candidate_evidence.collection_errors)
            raise MeasurementUnavailableError(
                f"suite {suite.name} on the candidate could not collect {detail}"
            )
        evidence.discovered.record(suite, candidate_evidence)
        known = historic.seen.get(suite.key, {})
        tests, setup = _changed_tests(candidate_evidence, known)
        counts.update(test.kind for test in tests.values())
        evidence.findings.extend(setup)
        groups.append(_Replay(suite, tests, historic.started.get(suite.key)))
    evidence.counts = counts
    return groups


def _base_suites(document: ConfigDocument, candidate: Mapping[str, _Suite]) -> list[_Suite]:
    checks = document.table.fields.get("checks", {})
    if not isinstance(checks, dict):
        raise MeasurementUnavailableError("expected a table of base check declarations")
    return [suite for name, suite in candidate.items() if name in checks]


def _discover_base(
    root: Path, document: ConfigDocument, candidate: Mapping[str, _Suite],
) -> _HistoricDiscovery:
    discovery = _HistoricDiscovery()
    inventory = _checkout_inventory(root)
    for suite in _base_suites(document, candidate):
        try:
            discovery.record(suite, _probe_suite(suite, inventory, None, historical=True))
        except (OSError, GateError, ValueError) as error:
            discovery.failed(suite.key, str(error))
    return discovery


def _test_checks(config: Config) -> list[CheckDef]:
    return [check for check in config.checks.values() if check.produces_tests]


def _read_languages(context: AdapterContext) -> dict[str | None, tuple[str, ...]]:
    return {
        language: () for check in _test_checks(context.config)
        if (language := check.suite_language) is not None
    }


def _configured_suites(
    config: Config, drivers: Mapping[str, SuiteDriver],
) -> tuple[dict[str, _Suite], list[str]]:
    suites, unsupported = {}, []
    for check in _test_checks(config):
        language = check.suite_language
        driver = drivers.get(language) if language is not None else None
        if driver is None or language is None:
            unsupported.append(check.id)
        else:
            suites[check.id] = _Suite(check.id, language, check.spec, driver)
    return suites, unsupported


def _replay_changed(
    context: AdapterContext, sha: str, replay: Path, groups: list[_Replay], evidence: _Evidence,
) -> None:
    if not groups:
        return
    _checkout(context.root, sha, replay)
    base_files = {entry.path for entry in Repository(replay).entries()}
    removed = base_files.difference(context.inventory_files)
    for path in sorted(_Changes(context, replay, removed).tests):
        _test_destination(replay, path).unlink()
    for path in sorted(context.test_paths):
        _install_test_file(context.root, replay, path)
    _install_stubs(replay, groups)
    inventory = _checkout_inventory(replay)
    for group in groups:
        evidence.replay(group, inventory)


def _with_definitions(
    candidate: Path, base: Path, groups: list[_Replay], sources: set[str], *, stubbed: bool,
) -> list[_Replay]:
    return [
        replace(group, definitions=_DefinitionChanges.read(
            _source_definitions(base, sources, group.suite),
            _source_definitions(candidate, sources, group.suite),
            stubbed=stubbed,
        ))
        for group in groups if group.tests
    ]


def _base_policy(path: Path) -> ConfigDocument:
    try:
        return ConfigDocument.read(path)
    except FileNotFoundError:
        return ConfigDocument(path, b"")


def _public_names(
    context: AdapterContext, root: Path, paths: list[str],
) -> tuple[dict[tuple[str, str, str], str], dict[str, str]]:
    """Map each public name to its file, alongside each file's detected language."""
    languages = {
        path: Source.of_file(root / path).language or "unknown language"
        for path in paths if (root / path).is_file()
    }
    names = run_readers(
        partition_languages(languages), Languages(context.language_drivers).public_names,
        lambda _language, reader, files: reader(ShapeSources(
            root, dict.fromkeys(files), python_import_roots=context.config.python_import_roots,
        )).items(),
        missing=refuse_language,
    )
    return dict(names), languages


def _tree_context(context: AdapterContext, root: Path) -> AdapterContext:
    """Judge the files of another checkout under the same policy."""
    files, classes, _ = Inventory(root, context.config).classify()
    return replace(context, root=root, inventory_files=files, classes=classes)


def _source_targets(edges: Iterable[Edge]) -> set[str]:
    return {edge.target for edge in edges if edge.kind == _SOURCE_EDGE and edge.source != edge.target}


def _possible_sourcing(rows: Iterable[UnresolvedDiagnostic]) -> Iterator[tuple[str, str]]:
    """Name each file that a computed source command may read, with the caller that leaves it open."""
    for row in rows:
        if row["kind"] == _SOURCE_EDGE:
            for target in set(row["possible_targets"]) - {row["file"]}:
                yield target, (
                    f"{row['file']}:{row['line']}: public names not measured ({target}: {row['message']})"
                )


@dataclass
class _Sourcing:
    """Hold which files of the sourced languages another file sources in either tree, or may source."""
    languages: frozenset[str]
    targets: set[str] = field(default_factory=set)
    possible: dict[str, set[str]] = field(default_factory=dict)
    errors: set[str] = field(default_factory=set)


def _add_sourcing(sourcing: _Sourcing, tree: AdapterContext) -> None:
    sources = {
        path: language for path, language in tree.registered_languages(tree.inventory_files).items()
        if language in sourcing.languages
    }
    extraction = read_graph(tree, sources, GraphExecution(drivers=tree.language_drivers))
    sourcing.targets.update(_source_targets(extraction.edges))
    sourcing.errors.update(
        f"{row['file']}:{row['line']}: {row['message']}" for row in extraction.evidence.reader_refusals
    )
    for target, caller in _possible_sourcing(extraction.evidence.unresolved):
        sourcing.possible.setdefault(target, set()).add(caller)


def _read_sourcing(context: AdapterContext, base: Path, changed: Iterable[str]) -> _Sourcing:
    """Read the source commands of both trees when a changed file is in a sourced language."""
    records = Languages(context.language_drivers)
    sourcing = _Sourcing(frozenset(
        name for name, record in records.items() if record.sourced_private_name is not None
    ))
    if not sourcing.languages.isdisjoint(changed):
        for language in sorted(sourcing.languages):
            language_measurement(records, "module_edges", language)
        for tree in (_tree_context(context, base), context):
            _add_sourcing(sourcing, tree)
    return sourcing


def _interface_changes(
    context: AdapterContext, base: Path, paths: list[str],
) -> tuple[list[_TestFinding], list[str]]:
    before, base_languages = _public_names(context, base, paths)
    after, languages = _public_names(context, context.root, paths)
    sourcing = _read_sourcing(context, base, {*base_languages.values(), *languages.values()})
    findings: list[_TestFinding] = []
    for change, defined, kinds, other in (
        ("added", after, languages, before), ("removed", before, base_languages, after),
    ):
        for key in sorted(defined.keys() - other.keys()):
            name, file = key[-1], defined[key]
            if kinds[file] in sourcing.languages and file not in sourcing.targets:
                sourcing.errors.update(sourcing.possible.get(file, ()))
                continue
            findings.append(_TestFinding(
                subject=name, file=file, kind="interface", blocking=True,
                status=_HIDDEN_CHANGE, rule=f"{ADAPTER.name}/{_HIDDEN_CHANGE}", change=change,
                diagnostic=_INTERFACE_TEXT.format(change=change, name=name, file=file),
            ))
    return findings, sorted(sourcing.errors)


def _file_kind(repository: Repository, path: str) -> tuple[int, str | None, list[str]] | None:
    stamp = repository.stamp(path)
    if stamp is None or not stat.S_ISREG(stamp[2]):
        return None
    content = repository.read(path)
    if content is None:
        raise MeasurementUnavailableError(f"{path}: expected a regular source file")
    line = Source.first_line(content).rstrip("\r")
    return stamp[2] & 0o111, Source.of_blob(path, content).language, shebang_words(line)


def _changed_code(context: AdapterContext, base: Path, paths: list[str]) -> list[str]:
    before, after = Repository(base), Repository(context.root)
    languages = {
        path: kind[1] for path in paths if (kind := _file_kind(before, path)) is not None
        and kind == _file_kind(after, path)
    }
    reader_for: Callable[[str | None], CodeFormsDriver] = Languages(context.language_drivers).reader(
        "code_forms",
    )
    unchanged = run_readers(
        partition_languages(languages), reader_for,
        lambda _language, reader, files: reader(base, files).items() & reader(context.root, files).items(),
        missing=refuse_language,
    )
    return sorted(set(paths).difference(path for path, _ in unchanged))


def _check_red_proof(
    context: AdapterContext, base: Path, paths: list[str], evidence: _Evidence,
) -> None:
    if evidence.preserving or evidence.errors or evidence.red or evidence.blocking_reason():
        return
    if changed := _changed_code(context, base, paths):
        listed = ", ".join(changed)
        evidence.findings.append(_TestFinding(
            subject=listed, file=changed[0], kind="production", blocking=True,
            status=_NO_RED_TEST, rule=f"{ADAPTER.name}/{_NO_RED_TEST}",
            diagnostic=_NO_RED_TEST_TEXT.format(files=listed, prefix=REFACTOR_PREFIX),
        ))


def _retire_discovery(
    discoveries: dict[str, _HistoricDiscovery], parents: Counter[str | None],
    commit: Repository.Commit, *, carry: bool,
) -> None:
    parent = commit.parent
    if parent is None:
        return
    parents[parent] -= 1
    cached = discoveries.get(parent) if parents[parent] else discoveries.pop(parent, None)
    if carry and cached is not None and commit.sha in parents:
        discoveries[commit.sha] = cached


@dataclass
class _Range:
    context: AdapterContext
    suites: Mapping[str, _Suite]
    result: CheckResult
    parents: Counter[str | None]
    live: str = ""
    discoveries: dict[str, _HistoricDiscovery] = field(default_factory=dict)
    counts: Counter[_TestKind] = field(default_factory=Counter)
    proved: list[_TestDetails] = field(default_factory=list)
    findings: list[FindingDocument] = field(default_factory=list)
    rows: list[Measurement] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    failed: list[CheckResult] = field(default_factory=list)
    unmeasured: int = 0
    preserving: bool = True
    test_only: bool = True

    def record(
        self, commit: Repository.Commit, evidence: _Evidence, result: CheckResult, seconds: float,
    ) -> None:
        incomplete = not result.is_measured()
        local = evidence.ordered_findings(commit.sha, result)
        self.findings.extend(local)
        red = evidence.proof()
        self.counts.update(evidence.counts)
        self.proved.extend(red)
        self.preserving &= evidence.preserving
        self.test_only &= evidence.test_only
        self.result = result
        status = "measured"
        if incomplete:
            status = "not measured"
            self.unmeasured += 1
            self.failed.append(result)
            self.errors.append(f"{commit.sha}: not measured: {result.reason}")
        elif result.outcome != CheckOutcome.PASS:
            self.failed.append(result)
            self.errors.append(f"{commit.sha}: {result.reason}")
        self.rows.append(measurement_payload({
            **_proof(red, evidence.counts), "commit": commit.sha, "parent": commit.parent or "",
            "subject": commit.subject, "commit_kind": _kind(preserving=evidence.preserving),
            "test_only": evidence.test_only, "outcome": result.outcome, "reason": result.reason,
            "status": status, "duration_seconds": seconds, "findings": local,
        }))

    def judge(self, commit: Repository.Commit) -> _Evidence:
        evidence = _Evidence(preserving=commit.subject.startswith(REFACTOR_PREFIX))
        budget = ADAPTER.budget_seconds(self.context.check.spec)
        carry = False
        with CheckDeadline.scope(self.context.check.id, time.monotonic(), budget):
            try:
                paths = _comparison_paths(self.context, commit)
                carry = not paths
                if paths:
                    with Scratch.directory(prefix="qg-fails-first-") as directory:
                        self.compare(commit, paths, Path(directory), evidence)
            except SourceReadError as error:
                evidence.refusal = error
            except (OSError, GateError, ValueError, KeyError, TypeError) as error:
                evidence.errors.append(str(error))
            if not CheckDeadline.remaining(budget):
                evidence.errors.append(f"timeout after {budget} seconds")
        _retire_discovery(self.discoveries, self.parents, commit, carry=carry)
        return evidence

    def compare(
        self, commit: Repository.Commit, paths: set[str], directory: Path, evidence: _Evidence,
    ) -> None:
        base = directory / "repo"
        parent = commit.parent
        assert parent is not None
        _checkout(self.context.root, parent, base)
        context = self.context
        suites = list(self.suites.values())
        if commit.sha != self.live:
            target = directory / "candidate"
            _checkout(self.context.root, commit.sha, target)
            context = _tree_context(self.context, target)
            suites = _base_suites(_base_policy(target / context.config.path.name), self.suites)
        changed = _Changes(context, base, paths)
        evidence.test_only = changed.test_only
        if evidence.preserving:
            findings, errors = _interface_changes(context, base, changed.production)
            evidence.findings.extend(findings)
            evidence.errors.extend(errors)
        else:
            evidence.exemptions = dict.fromkeys(commit.trailers, commit.sha)
        if parent not in self.discoveries:
            policy = _base_policy(base / context.config.path.name)
            self.discoveries[parent] = _discover_base(base, policy, self.suites)
        historic = self.discoveries[parent]
        evidence.errors.extend(historic.errors)
        groups = _discover_changed(context, suites, historic, evidence)
        if commit.sha in self.parents:
            self.discoveries[commit.sha] = evidence.discovered
        if evidence.requires_replay():
            evidence.exempt(groups)
            groups = _with_definitions(
                context.root, base, groups, paths - changed.tests, stubbed=not evidence.preserving,
            )
            _replay_changed(context, parent, directory / "replay", groups, evidence)
        _check_red_proof(context, base, changed.production, evidence)


def _measure(context: AdapterContext, sha: str, suites: Mapping[str, _Suite]) -> _Range:
    run = CheckRun(context.check, context.prefix)
    comparisons, live = _comparisons(context.root, sha)
    parents = Counter(commit.parent for commit in comparisons)
    measured = _Range(context, suites, run.result("pass"), parents, live)
    for index, commit in enumerate(comparisons, 1):
        started = time.monotonic()
        evidence = measured.judge(commit)
        result = run.report_leftovers(_verdict(run, evidence), evidence.leftovers)
        result.summary = evidence.counts_text()
        elapsed = max(0.0, time.monotonic() - started)
        measured.record(commit, evidence, result, elapsed)
        context.progress({
            "index": index, "total": len(comparisons), "commit": commit.sha, "seconds": elapsed,
        })
    measured.result = min(measured.failed, key=CheckResult.severity, default=measured.result)
    if len(comparisons) > 1:
        measured.result.summary = None
        measured.result.reason = "; ".join(measured.errors) or None
    elif not comparisons:
        measured.preserving = measured.test_only = False
        measured.result.summary = "no new tests"
    return measured


def _verdict(run: CheckRun, evidence: _Evidence) -> CheckResult:
    if evidence.refusal:
        return run.failed(evidence.refusal)
    if hidden := evidence.hidden_changes():
        return run.result(
            "fail",
            reason=f"hidden behaviour change in a preserving commit: {', '.join(hidden)}",
        )
    if evidence.errors:
        return run.not_measured("; ".join(evidence.errors))
    if reason := evidence.blocking_reason():
        return run.result("fail", reason=reason)
    reason = _TEST_ONLY_REASON if evidence.counts_only else None
    return run.result("pass", reason=reason)


def _kind(*, preserving: bool) -> str:
    return "preserving" if preserving else "strict"


def _proof(red: list[_TestDetails], counts: Counter[_TestKind]) -> Measurement:
    return measurement_payload({
        "new_tests": counts["new"],
        "altered_tests": counts["altered"],
        "proved_red": len(red),
        "red_tests": [row["subject"] for row in red],
        "red_test_details": red,
    })


def _report(sha: str, measured: _Range, unsupported: list[str]) -> CheckResult:
    result = measured.result
    result.findings = measured.findings
    result.resolved_base = sha
    result.measurement = measurement_payload({
        **_proof(measured.proved, measured.counts),
        "commits": measured.rows, "unmeasured_suites": unsupported,
        "test_only": measured.test_only, "commit_kind": _kind(preserving=measured.preserving),
    })
    if unsupported:
        result.record_gap("no native suite driver", len(unsupported), source="unmeasured_suites")
    if measured.unmeasured:
        result.reason = "; ".join(measured.errors)
        result.record_gap(result.cause(), measured.unmeasured, source="commits")
    return result


def _run(
    context: AdapterContext,
) -> CheckResult:
    """Compare changed tests with their executions on a disposable checkout of the judged base."""
    run = CheckRun(context.check, context.prefix)
    choice = context.base_override
    if choice.error is not None:
        return run.not_measured(str(choice.error))
    if choice.base is None:
        reason = "no diff base: there is no change to judge"
        return run.result(CheckOutcome.NOT_APPLICABLE, reason=reason)
    suites, unsupported = _configured_suites(context.config, Languages(context.language_drivers).suites())
    sha = choice.base.commit
    try:
        if suites:
            evidence = _measure(context, sha, suites)
        else:
            result = run.not_measured("no configured suites with native test IDs")
            evidence = _Range(context, suites, result, Counter(), preserving=False, test_only=False)
    except (OSError, GateError, ValueError) as error:
        return run.not_measured(str(error))
    return _report(sha, evidence, unsupported)


_fails_first_spec = partial(occurrence_spec, metric_version="fails-first/1")

_COMPARISON = "changed tests, their results and public names against the base"


ADAPTER = AdapterDescriptor(
    "fails_first",
    (),
    _fails_first_spec,
    _run,
    runs_suite=True,
    suite_evidence=True,
    judges_tests=True,
    judges_non_code=False,
    measures="tree",
    compares=_COMPARISON,
    profile_rule=ProfileRule(0, "suite", required=True, coverage_priority=9),
    read_languages=_read_languages,
    location_coverage="partial",
    layer="no_debt",
    change_check=True,
    guidance=AdapterGuidance(
        principle=(
            "Every new or altered test for a behavior change must fail on the base for its defect."
        ),
        fixes=(
            "Remove a test whose guarantee is already proved.",
            "Replay on the base and confirm why each test failed.",
            "Keep test files loadable on the base: reach new definitions only inside tests.",
            "An existing test's setup changes only where the change makes that setup invalid input, "
            "and only as far as makes it valid again.",
            "An existing assertion changes only where it states behaviour the change replaces, and the "
            "changed test then fails on the base; every other assertion stays.",
            "A test whose only subject is a removed mechanism is deleted with it.",
        ),
        refused=(
            "Counting setup failures, skips or changed fixtures as red.",
        ),
        limits=(
            'For Bash, the public-name comparison checks top-level bindings only in files '
            'the repository sources; outside callers and startup files are not checked. '
            'A changed language without a public-name reader cannot be measured.',
            'A test-only behaviour change is counted without replay against production code.',
            'A change to setup alone is reported separately and does not prove a test red.',
            'Under a strict change, new variables get no stub, so a test that only fails to '
            'find a new variable does not prove the change.',
            'Under a strict change, only an assertion failure proves a test red; a missing '
            'definition, import, other error, skip or startup failure leaves it unmeasured.',
            'A configured suite file, load directory or discovery root absent on the base '
            'gives the check no base tests.',
            'Without an explicit diff base there is no change to judge.',
        ),
    ),
    rules=CatalogRule.catalog(
        ("python", "lisp"),
        _PASSED_ON_BASE, _HIDDEN_CHANGE, _NOT_RUNNABLE, _SETUP_CHANGED, _EXEMPTED, _NO_RED_TEST,
        Scratch.LEFTOVER,
        compares=_COMPARISON, comparison_only=True,
    ),
)
