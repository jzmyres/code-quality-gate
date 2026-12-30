"""Judge new and assertion-altered native tests on the base."""
from __future__ import annotations

import os
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from functools import partial
from itertools import chain
from pathlib import Path, PurePosixPath
from typing import Final, Literal, Never, NotRequired, TypedDict

from . import shape
from .guidance import AdapterGuidance
from .adapter_core import (
    AdapterContext, AdapterDescriptor, ProfileRule, CatalogRule, occurrence_spec, run_readers,
)
from .files import (
    Inventory, InventoryClasses, MeasurementUnavailableError, Repository, Source,
    partition_languages,
)
from .gate_result import (
    CheckResult, CheckRun, FindingDocument, measurement_payload, ResultField,
)
from .graph_evidence import SourceReadError
from .json_input import mapping
from .languages import Languages, ShapeSources
from .policy import (
    AdapterSpec,
    CheckDef,
    Config,
    ConfigDocument,
    GateError as GateError,
)
from .runner import CheckDeadline, Scratch, explicit_environment
from .run_state import Failure, FailureKind, RepositoryInventory, RunState
from .test_results import Definition, Outcome, SuiteDriver, SuiteEvidence


_TEST_ONLY_REASON = "test-only change: no production file changed, nothing to prove red"
_BLOCKING_LABELS = {("altered",): "altered", ("new",): "new", ("altered", "new"): "new and altered"}
_PASSED_ON_BASE: Final = "passed_on_base"
_EXEMPTED: Final = "exempted"
_HIDDEN_CHANGE: Final = "hidden_behaviour_change"
_NOT_RUNNABLE: Final = "not_runnable_on_base"
_SETUP_CHANGED: Final = "setup_changed"
_FINDING_TEXT = {
    _PASSED_ON_BASE: "{kind} test {subject} passed on the base",
    _EXEMPTED: "{kind} test {subject} exempted by {commit}",
    _HIDDEN_CHANGE: (
        "{kind} test {subject} failed on the base (hidden behaviour change in a preserving commit range)"
    ),
    _NOT_RUNNABLE: "{kind} test {subject} not runnable on the base (missing definition)",
    _SETUP_CHANGED: "test {subject} setup changed",
}
_INTERFACE_TEXT = (
    "{change} public name {name} in {file}: the preserving commit range changes the public interface, "
    "so its commits must be labelled behaviour change"
)


@dataclass(frozen=True)
class _Suite:
    name: str
    language: str
    spec: AdapterSpec
    driver: SuiteDriver

    @property
    def key(self) -> tuple[str, str]:
        return self.name, self.language

    def work(self, sources: Iterable[tuple[str, str | None]]) -> dict[str, set[str]]:
        """Index each comparable test by its suite's executable statements."""
        return {
            name: self.driver.statements(source) for name, source in sources if source is not None
        }

    def replay(self, inventory: RepositoryInventory, tests: dict[str, str]) -> SuiteEvidence:
        CheckDeadline.mark(f"fails-first {self.name}: replay")
        return _probe_suite(self, inventory, tests, historical=False)


def _checkout_inventory(root: Path) -> RepositoryInventory:
    return RepositoryInventory(root, frozenset(entry.path for entry in Repository(root).entries()))


def _probe_suite(
    suite: _Suite, inventory: RepositoryInventory, selection: dict[str, str] | None, *, historical: bool,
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


def checkout_base(root: Path, base: str, target: Path) -> None:
    """Materialize a detached historical tree without repository hooks."""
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


def _range_log(root: Path, base: str, git_format: str, operation: str) -> str:
    log = Repository(root).run(["log", "-z", f"--format={git_format}", f"{base}..HEAD", "--"], operation)
    if log.output_truncated:
        raise MeasurementUnavailableError(f"incomplete history for {operation}")
    return log.stdout_text


def _characterizations(root: Path, base: str, *, preserving: bool) -> dict[str, str]:
    if preserving:
        return {}
    CheckDeadline.mark("fails-first characterization trailers")
    log = _range_log(
        root, base, "%H%n%(trailers:key=Characterization-Test,valueonly,unfold=true)",
        "fails-first characterization trailers",
    )
    commits: dict[str, str] = {}
    for row in log.split("\0"):
        commit, _, trailers = row.partition("\n")
        for name in trailers.splitlines():
            commits.setdefault(name.strip(), commit)
    return commits


def _is_preserving(root: Path, base: str) -> bool:
    operation = "fails-first commit kind"
    subjects = _range_log(root, base, "%s", operation).removesuffix("\0").split("\0")
    if not all(subject.startswith(shape.REFACTOR_PREFIX) for subject in subjects):
        return False
    repository = Repository(root)
    return repository.worktree_clean("HEAD", operation)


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


def _base_class(base: Path, path: str, config: Config) -> str | None:
    target = base / path
    if not os.path.lexists(target):
        return None
    gitlink = target.is_dir() and not target.is_symlink()
    source = Source(None) if gitlink else Source.for_file(base, path)
    return source.file_class(path, discovery=config.discovery, gitlink=gitlink)


class _Changes:
    """Partition changed paths using candidate classes and the original files for deletions."""

    def __init__(self, context: AdapterContext, base: Path, paths: set[str]) -> None:
        self.tests: set[str] = set()
        self.production: list[str] = []
        self._has_other = False
        for path in sorted(paths):
            name = context.classes.get(path) or _base_class(base, path, context.config)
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


def _overlay(context: AdapterContext, base: Path) -> None:
    base_files = {entry.path for entry in Repository(base).entries()}
    removed = base_files.difference(context.inventory_files)
    for path in sorted(_Changes(context, base, removed).tests):
        _test_destination(base, path).unlink()
    for path in sorted(context.test_paths):
        _install_test_file(context.root, base, path)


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

    def failed(self) -> bool:
        return self.startup_failure is not None or Outcome.failed(self.outcome)

    def failed_by_assertion(self) -> bool:
        return self.startup_failure is None and Failure(FailureKind.ASSERTION) in self.failures

    def missing_definitions(self) -> list[str]:
        return sorted({failure.identifier for failure in self.failures if failure.identifier})

    def detail(self) -> str:
        if self.startup_failure:
            return self.startup_failure
        status = self.outcome.value if self.outcome is not None else "missing result from defining file"
        if names := self.missing_definitions():
            return f"{status} (missing {', '.join(names)})"
        if self.failed():
            return f"{status} without an assertion failure"
        return status

    def preserving_status(self, definitions: _DefinitionChanges) -> _FindingStatus | None:
        if not self.failed():
            return _PASSED_ON_BASE if self.outcome == Outcome.PASSED else None
        if self.failed_by_assertion():
            return _HIDDEN_CHANGE
        return definitions.missing_replay_status(self.failures)

    @classmethod
    def for_test(cls, test: _JudgedTest, receipt: SuiteEvidence, startup: _BaseResult | None) -> _BaseResult:
        name, file = test.name, test.file
        if file in receipt.collection_errors:
            return cls(startup_failure=f"{file}: {receipt.collection_errors[file]}",
                       failures=receipt.collection_failures.get(file, ()))
        matched = receipt.tests.get(name) == file
        result = (
            cls(receipt.outcomes.get(name), failures=receipt.failures.get(name, ())) if matched else cls()
        )
        if startup is not None and result.outcome in (None, Outcome.NOT_RUN):
            return startup
        return result

    @classmethod
    def for_suite(cls, group: _Replay, receipt: SuiteEvidence) -> _BaseResult | None:
        errors = receipt.collection_errors
        if not errors.keys() - group.files.values():
            return None
        failures = tuple(failure for file in errors for failure in
                         receipt.collection_failures.get(file, (Failure(FailureKind.OTHER),)))
        return cls(startup_failure=_collection_failure(errors), failures=failures)


@dataclass
class _Evidence:
    counts: Counter[_TestKind] = field(default_factory=Counter)
    red: set[_JudgedTest] = field(default_factory=set)
    findings: list[_TestFinding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    leftovers: list[Scratch.RunLeftover] = field(default_factory=list)
    test_only: bool = False
    preserving: bool = False

    @property
    def counts_only(self) -> bool:
        return self.test_only and not self.preserving

    def requires_replay(self) -> bool:
        return bool(self.counts) and not self.counts_only

    def record(self, test: _JudgedTest, result: _BaseResult, definitions: _DefinitionChanges) -> None:
        if self.preserving:
            if finding := _preserving_finding(test, result, definitions):
                self.findings.append(finding)
                return
        elif result.failed_by_assertion():
            self.red.add(test)
            return
        elif result.outcome == Outcome.PASSED:
            self.findings.append(_finding(test))
            return
        location = " on the base" if self.preserving else ""
        self.errors.append(f"{test.kind} test {test.name}{location}: {result.detail()}")

    def replay(self, group: _Replay, inventory: RepositoryInventory) -> None:
        try:
            evidence = group.suite.replay(inventory, group.files)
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

    def counts_text(self) -> str | None:
        new, altered = self.counts["new"], self.counts["altered"]
        if self.counts_only and not self.errors:
            summary = f"{_TEST_ONLY_REASON} ({new} new, {altered} altered)"
        elif new + altered:
            counts = f"{new} new tests"
            if altered:
                counts += f", {altered} altered tests"
            summary = counts + self.proof_summary()
        elif self.errors:
            return None
        else:
            summary = "no new tests"
        return summary

    def proof_summary(self) -> str:
        return " judged as preserving" if self.preserving else f", {len(self.red)} proved red"

    def blocking_kinds(self) -> tuple[str, ...]:
        kinds = {str(row[ResultField.KIND]) for row in self.findings if row["blocking"]}
        return tuple(sorted(kinds))

    def hidden_changes(self) -> list[str]:
        return sorted(row["subject"] for row in self.findings if row["status"] == _HIDDEN_CHANGE)

    def ordered_findings(self) -> list[FindingDocument]:
        rows = sorted(self.findings, key=lambda row: (row[ResultField.SUBJECT], row["file"]))
        return [dict(mapping(row, "fails-first finding")) for row in rows]

type _TestKind = Literal["new", "altered"]
type _FindingStatus = Literal[
    "unproven_growth",
    "exempted", "passed_on_base", "hidden_behaviour_change", "not_runnable_on_base", "setup_changed",
]


@dataclass(frozen=True)
class _JudgedTest:
    name: str
    file: str
    kind: _TestKind
    moved_from: str | None = None
    moved_from_file: str = ""

    def report(self) -> _TestDetails:
        details = _TestDetails(subject=self.name, file=self.file, kind=self.kind)
        if self.moved_from is not None:
            details["moved_from"] = self.moved_from
            details["moved_from_file"] = self.moved_from_file
        return details


class _TestDetails(TypedDict):
    subject: str
    file: str
    kind: _TestKind
    moved_from: NotRequired[str]
    moved_from_file: NotRequired[str]


class _TestFinding(TypedDict):
    subject: str
    file: str
    kind: _TestKind | Literal["setup", "interface"]
    blocking: bool
    status: _FindingStatus
    rule: str
    commit: NotRequired[str]
    missing_definitions: NotRequired[list[str]]
    change: NotRequired[str]
    diagnostic: str
    moved_from: NotRequired[str]
    moved_from_file: NotRequired[str]


def _add_origin(finding: _TestFinding, origin: str, origin_file: str) -> None:
    finding["moved_from"] = origin
    finding["diagnostic"] += (
        f": moved from {origin} ({origin_file}) to {finding['subject']} ({finding['file']})"
    )
    if origin_file:
        finding["moved_from_file"] = origin_file


def _finding(
    test: _JudgedTest, commit: str | None = None, *,
    status: _FindingStatus = _PASSED_ON_BASE, blocking: bool = True,
) -> _TestFinding:
    finding = _TestFinding(
        subject=test.name, file=test.file, kind=test.kind,
        blocking=blocking, status=status, rule=f"{ADAPTER.name}/{status}",
        diagnostic=_FINDING_TEXT[status].format(kind=test.kind, subject=test.name, commit=commit),
    )
    if test.moved_from is not None:
        _add_origin(finding, test.moved_from, test.moved_from_file)
    if commit is not None:
        finding["commit"] = commit
    return finding


def _setup_finding(
    name: str, file: str, origin: str | None = None, origin_file: str = "",
) -> _TestFinding:
    finding = _TestFinding(
        subject=name, file=file, kind="setup", blocking=False, status=_SETUP_CHANGED,
        rule=f"{ADAPTER.name}/{_SETUP_CHANGED}",
        diagnostic=_FINDING_TEXT[_SETUP_CHANGED].format(subject=name),
    )
    if origin is not None:
        _add_origin(finding, origin, origin_file)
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
    return finding


@dataclass(frozen=True)
class _Replay:
    suite: _Suite
    tests: dict[str, _JudgedTest]
    base_started: bool | None
    definitions: _DefinitionChanges = field(default_factory=_DefinitionChanges)

    @property
    def files(self) -> dict[str, str]:
        return {name: test.file for name, test in self.tests.items()}

    def can_record(self, evidence: SuiteEvidence, *, preserving: bool) -> bool:
        if self.base_started is not None:
            return self.base_started
        return preserving or not evidence.collection_errors


@dataclass
class _HistoricDiscovery:
    seen: dict[tuple[str, str], dict[str, _TestDefinition]] = field(default_factory=dict)
    started: dict[tuple[str, str], bool] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    def record(self, suite: _Suite, receipt: SuiteEvidence) -> None:
        self.seen.setdefault(suite.key, {}).update({
            name: _TestDefinition(
                receipt.definitions.get(name), receipt.assertions.get(name), receipt.tests[name],
            )
            for name in receipt.tests
        })
        if receipt.collection_errors:
            self.failed(suite.key, _collection_failure(receipt.collection_errors))
        elif not receipt.input_missing:
            self.started[suite.key] = True

    def failed(self, key: tuple[str, str], reason: str) -> None:
        self.started[key] = False
        self.errors.append(f"suite {key[0]} on the unmodified base: {reason}")


@dataclass(frozen=True)
class _TestDefinition:
    source: str | None
    assertions: str | None
    file: str = ""

    def _assertions_changed(self, after: _TestDefinition, test: _JudgedTest) -> bool:
        if None in (self.assertions, after.assertions):
            raise MeasurementUnavailableError(f"no comparable test assertions for {test.name} in {test.file}")
        return self.assertions != after.assertions

    def change(self, after: _TestDefinition, test: _JudgedTest) -> Literal["altered", "setup"] | None:
        if None in (self.source, after.source):
            raise MeasurementUnavailableError(f"no comparable test definition for {test.name} in {test.file}")
        if self._assertions_changed(after, test):
            return "altered"
        return "setup" if self.source != after.source else None


def _function_name(test_name: str) -> str:
    if "::" in test_name:
        _, rest = test_name.split("::", 1)
        head, bracket, tail = rest.partition("[")
        return head.rsplit("::", 1)[-1] + bracket + tail
    return test_name.rsplit(".", 1)[-1]


def _moved_pairs(candidate_only: Iterable[str], base_only: Iterable[str]) -> dict[str, str]:
    candidates: dict[str, list[str]] = {}
    bases: dict[str, list[str]] = {}
    for name in sorted(candidate_only):
        candidates.setdefault(_function_name(name), []).append(name)
    for name in sorted(base_only):
        bases.setdefault(_function_name(name), []).append(name)
    pairs: dict[str, str] = {}
    for function, base_names in bases.items():
        candidate_names = candidates.get(function, [])
        if len(base_names) == len(candidate_names) == 1:
            pairs[candidate_names[0]] = base_names[0]
    return pairs


def _classify_test(
    name: str, file: str, discovered: SuiteEvidence, known: dict[str, _TestDefinition],
    moved: dict[str, str],
) -> _JudgedTest | _TestFinding | None:
    if origin := moved.get(name):
        before = known[origin]
        after = _TestDefinition(discovered.definitions.get(name), discovered.assertions.get(name), file)
        altered = _JudgedTest(name, file, "altered", origin, before.file)
        if before._assertions_changed(after, altered):
            return altered
        return _setup_finding(name, file, origin, before.file)
    if name not in known:
        return _JudgedTest(name, file, "new")
    altered = _JudgedTest(name, file, "altered")
    after = _TestDefinition(discovered.definitions.get(name), discovered.assertions.get(name))
    change = known[name].change(after, altered)
    if change == "altered":
        return altered
    if change == "setup":
        return _setup_finding(name, file)
    return None


def _changed_tests(
    discovered: SuiteEvidence, known: dict[str, _TestDefinition],
) -> tuple[dict[str, _JudgedTest], list[_TestFinding]]:
    tests: dict[str, _JudgedTest] = {}
    setup: list[_TestFinding] = []
    moved = _moved_pairs(
        discovered.tests.keys() - known.keys(),
        known.keys() - discovered.tests.keys(),
    )
    for name in sorted(discovered.tests):
        outcome = _classify_test(name, discovered.tests[name], discovered, known, moved)
        if isinstance(outcome, _JudgedTest):
            tests[name] = outcome
        elif outcome is not None:
            setup.append(outcome)
    return tests, setup


@dataclass(frozen=True)
class _DiscoveredChanges:
    ids: dict[tuple[str, str], set[str]]
    groups: list[_Replay]
    splits: dict[tuple[str, str], dict[str, set[str]]]

    def new_ids(self) -> dict[tuple[str, str], set[str]]:
        ids: dict[tuple[str, str], set[str]] = {}
        for group in self.groups:
            ids.setdefault(group.suite.key, set()).update(
                test.name for test in group.tests.values() if test.kind == "new"
            )
        return ids


def _moved_statements(
    before: dict[str, set[str]], after: dict[str, set[str]],
) -> dict[str, tuple[str, set[str]]]:
    """Identify each uniquely owned move and whether work remains in the original test."""
    holders = Counter(chain.from_iterable(before.values()))
    moved = {}
    for name, held in before.items():
        current = after.get(name, set())
        retained = {name} if held & current else set()
        for statement in held - current:
            if holders[statement] == 1:
                moved[statement] = name, retained
    return moved


def _split_tests(
    known: dict[str, _TestDefinition], definitions: Mapping[str, str], suite: _Suite,
) -> dict[str, set[str]]:
    """Find the new tests carrying work from a single test and any part that stayed in place."""
    before = suite.work((name, test.source) for name, test in known.items())
    after = suite.work(definitions.items())
    moved = _moved_statements(before, after)
    parts: dict[str, set[str]] = {}
    for name in after.keys() - known.keys():
        for statement in after[name] & moved.keys():
            origin, retained = moved[statement]
            parts.setdefault(origin, retained).add(name)
    return {origin: names for origin, names in parts.items() if len(names) > 1}


def _discover_changed(
    context: AdapterContext, candidate: Iterable[_Suite], historic: _HistoricDiscovery, evidence: _Evidence,
) -> _DiscoveredChanges:
    groups = []
    changed: dict[tuple[str, str], set[str]] = {}
    splits: dict[tuple[str, str], dict[str, set[str]]] = {}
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
        known = historic.seen.get(suite.key, {})
        tests, setup = _changed_tests(candidate_evidence, known)
        splits[suite.key] = _split_tests(known, candidate_evidence.definitions, suite)
        changed_ids = changed.setdefault(suite.key, set())
        changed_ids.update(tests)
        changed_ids.update(row["subject"] for row in setup)
        counts.update(test.kind for test in tests.values())
        evidence.findings.extend(setup)
        groups.append(_Replay(suite, tests, historic.started.get(suite.key)))
    evidence.counts = counts
    return _DiscoveredChanges(changed, groups, splits)


def _discover_base(
    root: Path, document: ConfigDocument, candidate: Mapping[str, _Suite],
) -> _HistoricDiscovery:
    checks = document.table.fields.get("checks", {})
    if not isinstance(checks, dict):
        raise MeasurementUnavailableError("expected a table of base check declarations")
    discovery = _HistoricDiscovery()
    inventory = _checkout_inventory(root)
    for name, suite in candidate.items():
        if name not in checks:
            continue
        try:
            discovery.record(suite, _probe_suite(suite, inventory, None, historical=True))
        except (OSError, GateError, ValueError) as error:
            discovery.failed(suite.key, str(error))
    return discovery


def _test_checks(config: Config, names: tuple[str, ...] | None = None) -> list[CheckDef]:
    if names is None:
        return [check for check in config.checks.values() if check.produces_tests]
    return [config.checks[name] for name in names]


def _read_languages(context: AdapterContext) -> dict[str | None, tuple[str, ...]]:
    return {
        language: () for check in _test_checks(context.config)
        if (language := check.suite_language) is not None
    }


def _configured_suites(
    config: Config, drivers: Mapping[str, SuiteDriver], names: tuple[str, ...] | None = None,
) -> tuple[dict[str, _Suite], list[str]]:
    suites, unsupported = {}, []
    for check in _test_checks(config, names):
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
    commits = _characterizations(context.root, sha, preserving=evidence.preserving)
    pending = []
    for group in groups:
        tests = group.tests
        for name in sorted(tests.keys() & commits.keys()):
            evidence.findings.append(_finding(
                tests.pop(name), commits[name], status=_EXEMPTED, blocking=False,
            ))
        if tests:
            pending.append(group)
    if not pending:
        return
    checkout_base(context.root, sha, replay)
    _overlay(context, replay)
    _install_stubs(replay, pending)
    inventory = _checkout_inventory(replay)
    for group in pending:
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


def discover_changed_tests(
    context: AdapterContext, base: str, *, names: tuple[str, ...],
) -> _DiscoveredChanges:
    """Classify changed native IDs for explicitly requested suites against a base commit."""
    drivers = Languages(context.language_drivers).suites()
    suites, unsupported = _configured_suites(context.config, drivers, names)
    if unsupported:
        raise MeasurementUnavailableError(f"no native test discovery for suites {', '.join(unsupported)}")
    with Scratch.directory(prefix="qg-test-cost-base-") as directory:
        checkout = Path(directory) / "repo"
        checkout_base(context.root, base, checkout)
        path = checkout / context.config.path.name
        historic = _discover_base(checkout, _base_policy(path), suites)
        if historic.errors:
            raise MeasurementUnavailableError("; ".join(historic.errors))
        return _discover_changed(context, suites.values(), historic, _Evidence())


def _public_names(
    context: AdapterContext, root: Path, paths: list[str],
) -> tuple[dict[tuple[str, str, str], str], set[str]]:
    """Map each public name to its file, and report each file whose names no reader can list."""
    unmeasured: set[str] = set()

    def missing(
        language: str, files: list[str], _error: MeasurementUnavailableError,
    ) -> tuple[Never, ...]:
        unmeasured.update(f"{path}: public names not measured ({language})" for path in files)
        return ()

    languages = {
        path: Source.of_file(root / path).language or "unknown language"
        for path in paths if (root / path).is_file()
    }
    names = run_readers(
        partition_languages(languages), Languages(context.language_drivers).public_names,
        lambda _language, reader, files: reader(ShapeSources(
            root, dict.fromkeys(files), python_import_roots=context.config.python_import_roots,
        )).items(),
        missing=missing,
    )
    return dict(names), unmeasured


def _interface_changes(
    context: AdapterContext, base: Path, paths: list[str],
) -> tuple[list[_TestFinding], list[str]]:
    before, base_unmeasured = _public_names(context, base, paths)
    after, unmeasured = _public_names(context, context.root, paths)
    findings = [
        _TestFinding(
            subject=name, file=defined[owner, namespace, name], kind="interface", blocking=True,
            status=_HIDDEN_CHANGE, rule=f"{ADAPTER.name}/{_HIDDEN_CHANGE}", change=change,
            diagnostic=_INTERFACE_TEXT.format(change=change, name=name, file=defined[owner, namespace, name]),
        )
        for change, defined, other in (("added", after, before), ("removed", before, after))
        for owner, namespace, name in sorted(defined.keys() - other.keys())
    ]
    return findings, sorted(base_unmeasured | unmeasured)


def _measure(context: AdapterContext, sha: str, suites: Mapping[str, _Suite]) -> _Evidence:
    evidence = _Evidence()
    try:
        evidence.preserving = _is_preserving(context.root, sha)
        with Scratch.directory(prefix="qg-fails-first-") as directory:
            base = Path(directory) / "repo"
            checkout_base(context.root, sha, base)
            policy_path = base / context.config.path.name
            base_policy = _base_policy(policy_path)
            operation = "fails-first changed files"
            repository = Repository(context.root)
            paths = repository.changed_paths(sha, operation)
            paths.update(repository.untracked_files(operation))
            changed = _Changes(context, base, paths)
            evidence.test_only = changed.test_only
            if evidence.preserving:
                findings, errors = _interface_changes(context, base, changed.production)
                evidence.findings.extend(findings)
                evidence.errors.extend(errors)
            if suites:
                historic = _discover_base(base, base_policy, suites)
                evidence.errors.extend(historic.errors)
                groups = _discover_changed(context, suites.values(), historic, evidence).groups
                if evidence.requires_replay():
                    groups = _with_definitions(
                        context.root, base, groups, paths - changed.tests, stubbed=not evidence.preserving,
                    )
                    _replay_changed(context, sha, Path(directory) / "replay", groups, evidence)
            else:
                evidence.errors.append("no configured suites with native test IDs")
            _judge_growth(context, base, evidence, changed.production)
    except SourceReadError:
        raise
    except (OSError, GateError, ValueError, KeyError, TypeError) as error:
        evidence.errors.append(str(error))
    return evidence


def _verdict(run: CheckRun, evidence: _Evidence) -> CheckResult:
    if hidden := evidence.hidden_changes():
        return run.result(
            "fail",
            reason=f"hidden behaviour change in a preserving commit range: {', '.join(hidden)}",
        )
    if evidence.errors:
        return run.result(
            "unsupported", execution="not_run", satisfied=False,
            reason="; ".join(evidence.errors),
        )
    if kinds := evidence.blocking_kinds():
        label = _BLOCKING_LABELS.get(kinds)
        return run.result("fail", reason=f"{label} tests passed on the base" if label else None)
    reason = _TEST_ONLY_REASON if evidence.counts_only else None
    return run.result("pass", reason=reason)


def _report(run: CheckRun, sha: str, evidence: _Evidence, unsupported: list[str]) -> CheckResult:
    result = _verdict(run, evidence)
    result.findings = evidence.ordered_findings()
    result.summary = evidence.counts_text()
    result.resolved_base = sha
    red = sorted(evidence.red, key=lambda test: (test.name, test.file))
    red_names: list[str] = []
    red_details: list[_TestDetails] = []
    for test in red:
        red_names.append(test.name)
        red_details.append(test.report())
    result.measurement = measurement_payload({
        "new_tests": evidence.counts["new"],
        "altered_tests": evidence.counts["altered"],
        "proved_red": len(red),
        "red_tests": red_names,
        "red_test_details": red_details,
        "unmeasured_suites": unsupported,
        "test_only": evidence.test_only,
        "commit_kind": ("strict", "preserving")[evidence.preserving],
    })
    if unsupported:
        result.record_gap("no native suite driver", len(unsupported), source="unmeasured_suites")
    return run.report_leftovers(result, evidence.leftovers)


def base_context(context: AdapterContext, base: Path) -> AdapterContext:
    """Classify the base checkout with the candidate policy and return its check context."""
    config = replace(context.config, root=base, path=base / context.config.path.name)
    files, classes, _ = Inventory(base, config).classify()
    return replace(context, root=base, config=config, inventory_files=files, files=files, classes=classes)


def growth_refusal(before: int, after: int, *, red: bool) -> str:
    """Require a changed test proved red on the comparison base for additional decisions."""
    if after <= before or red:
        return ""
    return f"production decisions {before} -> {after} without a test proved red on the base"


def replay_evidence(context: AdapterContext) -> tuple[bool, str]:
    """Combine all replay checks that judged this checkout against the chosen commit."""
    reason = "fails_first did not run on this base"
    for result in context.replay:
        if result.measurement and result.measurement.get("proved_red"):
            return True, ""
        reason = result.reason or "no changed test proved red"
    suites = Languages(context.language_drivers).suites()
    if suites.keys().isdisjoint(context.registered_languages(context.inventory_files).values()):
        reason += ", no configured runner can prove a changed test red"
    return False, reason


def _judge_growth(
    context: AdapterContext, base: Path, evidence: _Evidence, production: list[str],
) -> None:
    """Record unproven growth when production decisions exceed the base total."""
    if not production or evidence.errors:
        return
    before, _ = shape.production_totals(base_context(context, base))
    after, _ = shape.production_totals(context)
    if refusal := growth_refusal(before, after, red=bool(evidence.red)):
        evidence.findings.append(_TestFinding(
            subject="production decisions", file=context.config.path.name, kind="interface",
            blocking=True, status="unproven_growth", rule="fails_first/unproven_growth",
            diagnostic=refusal,
        ))


def _run(
    context: AdapterContext,
) -> CheckResult:
    """Compare changed tests with their executions on a disposable checkout of the judged base."""
    run = CheckRun(context.check, context.prefix)
    choice = context.base_override
    if choice.error is not None:
        return run.not_measured(str(choice.error))
    if choice.base is None:
        return run.not_measured("missing comparison commit, pass --diff-base REV")
    suites, unsupported = _configured_suites(context.config, Languages(context.language_drivers).suites())
    sha = choice.base.commit
    try:
        evidence = _measure(context, sha, suites)
    except SourceReadError as error:
        return run.failed(error)
    return _report(run, sha, evidence, unsupported)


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
            "Every new or altered test for a behavior change must fail on the base for the defect it proves."
        ),
        fixes=(
            "Delete redundant code, inline it or return it to its caller, then combine related work.",
            "Remove a redundant test when existing evidence already proves its guarantee.",
            "Execute the real surface and assert its observable behavior, including failure paths.",
            "Replay the test on the base and verify that the original defect causes the failure.",
            "Keep each test file loadable on the base: reach definitions that are new in this change "
            "inside the tests that use them, so each test fails on the base by itself.",
            "An existing test's setup changes only where the change makes that setup invalid input, "
            "and only as far as makes it valid again.",
            "An existing assertion changes only where it states behaviour the change replaces, and the "
            "changed test then fails on the base; every other assertion stays.",
            "A test whose only subject is a removed mechanism is deleted with it.",
        ),
        refused=(
            "Treating a string search as evidence that an executable surface works.",
            "Relying on unrelated setup failures, skips or changed fixtures for a red result.",
        ),
    ),
    rules=CatalogRule.catalog(
        ("python", "lisp"),
        _PASSED_ON_BASE, _HIDDEN_CHANGE, _NOT_RUNNABLE, _SETUP_CHANGED, _EXEMPTED,
        "unproven_growth", Scratch.LEFTOVER,
        compares=_COMPARISON, comparison_only=True, unit=CatalogRule.OCCURRENCES,
    ),
)
