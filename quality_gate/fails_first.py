"""Judge new and assertion-altered native tests on the base."""
from __future__ import annotations

import json
import os
import sys
import time
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field, replace
from functools import partial
from pathlib import Path, PurePosixPath
from typing import Final, Literal, NotRequired, TypedDict

from .adapter_core import ADAPTERS, AdapterContext, AdapterDescriptor, PreflightPart
from .files import (
    CachedCandidateTests,
    DiffBaseOverride,
    GitExecution,
    MeasurementUnavailableError,
    compare_hidden_paths,
    enumerate_entries,
    matching_rules,
    path_stamp,
    worktree_blob,
    worktree_changes,
)
from .files import (
    run_git as run_git,
)
from .gate_result import (
    KIND_FIELD, NOT_APPLICABLE, SUBJECT_FIELD, CheckResult, FindingDocument, check_result,
    measurement_payload, not_measured,
)
from .languages import SuiteDriver, language_records
from .policy import (
    AdapterSpec,
    Config,
    ParsedSpec,
    RawTable,
    Rule,
    TOP_LEVEL_KEYS,
    config_error,
    optional_string_list,
    parse_rules,
    read_policy,
    string_list,
    test_check_dependencies,
)
from .policy import GateError as GateError
from .runner import mark_step, temporary_directory
from .run_state import Failure, FailureKind
from .test_results import Outcome, SuiteEvidence


_TEST_CLASSES_EXPECTED = "a non-empty list of declared class names"
_TEST_ONLY_REASON = "test-only change: no production file changed, nothing to prove red"
_BLOCKING_LABELS = {("altered",): "altered", ("new",): "new", ("altered", "new"): "new and altered"}
_PASSED_ON_BASE: Final = "passed_on_base"
_EXEMPTED: Final = "exempted"
_HIDDEN_CHANGE: Final = "hidden_behaviour_change"
_NOT_RUNNABLE: Final = "not_runnable_on_base"
_SETUP_CHANGED: Final = "setup_changed"
_FINDING_TEXT = {
    _PASSED_ON_BASE: "{subject} passed on the base",
    _EXEMPTED: "{subject} exempted by {commit}",
    _HIDDEN_CHANGE: (
        "{subject} failed on the base (hidden behaviour change in a preserving commit range)"
    ),
    _NOT_RUNNABLE: "{subject} not runnable on the base (missing definition)",
    _SETUP_CHANGED: "{subject} setup changed",
}


@dataclass(frozen=True)
class _FailsFirstSpec:
    test_classes: frozenset[str]
    preserving_subjects: tuple[str, ...]

    def require_classes(self, config: Config, check_id: str) -> None:
        if unknown := self.test_classes.difference(config.classes):
            raise config_error(
                config.path, f"checks.{check_id}.test_classes",
                _TEST_CLASSES_EXPECTED, f"unknown classes {sorted(unknown)!r}",
            )


@dataclass(frozen=True)
class _Suite:
    name: str
    adapter: str
    probe: Callable[[Path, Path, dict[str, str] | None], SuiteEvidence]
    definitions: Callable[[Path, list[str]], Iterable[tuple[str, str]]] | None = None

    @classmethod
    def from_spec(cls, name: str, driver: SuiteDriver, spec: AdapterSpec) -> _Suite:
        def probe(root: Path, directory: Path, selection: dict[str, str] | None) -> SuiteEvidence:
            evidence = driver.probe(root, spec, directory, selection)
            if not isinstance(evidence, SuiteEvidence):
                raise ValueError("expected native suite evidence")
            return evidence

        definitions = partial(driver.definitions, spec) if driver.definitions is not None else None
        return cls(name, driver.adapter, probe, definitions)

    def discover(self, root: Path) -> SuiteEvidence:
        mark_step(f"fails-first {self.name}: discovery")
        return self._probe(root, None)

    def replay(self, root: Path, tests: dict[str, str]) -> SuiteEvidence:
        mark_step(f"fails-first {self.name}: replay")
        return self._probe(root, tests)

    def _probe(self, root: Path, selection: dict[str, str] | None) -> SuiteEvidence:
        with temporary_directory(prefix="qg-test-probe-") as work:
            return self.probe(root, Path(work), selection)


def _checkout(root: Path, base: str, target: Path) -> None:
    mark_step("fails-first base checkout")
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    run_git(root, ["clone", "--quiet", "--local", "--no-hardlinks", "--no-checkout", "--template=",
                   "--", str(root), str(target)], f"checkout of base {base}", execution=GitExecution(env=env))
    run_git(target, ["-c", "core.hooksPath=/dev/null", "checkout", "--quiet", "--detach", base],
            f"checkout of base {base}", execution=GitExecution(env=env))


@dataclass(frozen=True)
class _SuiteDeclaration:
    name: str
    adapter: str
    fields: RawTable


def _suite_declaration[Value](name: str, check: Value) -> _SuiteDeclaration:
    if not isinstance(check, dict):
        raise ValueError(f"checks.{name}: expected a table")
    adapter = check["adapter"]
    if not isinstance(adapter, str):
        raise ValueError(f"checks.{name}.adapter: expected text")
    return _SuiteDeclaration(name, adapter, check)


def _base_suite_declarations(raw: RawTable) -> Iterator[_SuiteDeclaration]:
    checks = raw.get(TOP_LEVEL_KEYS[7], {})
    if not isinstance(checks, dict):
        raise MeasurementUnavailableError("expected a table of base suite declarations")
    for name, check in checks.items():
        yield _suite_declaration(name, check)


def _collection_failure(errors: Mapping[str, str]) -> str:
    return "; ".join(f"{file}: {detail}" for file, detail in sorted(errors.items()))


def _range_log(root: Path, base: str, git_format: str, operation: str) -> str:
    log = run_git(root, ["log", "-z", f"--format={git_format}", f"{base}..HEAD", "--"], operation)
    if log.output_truncated:
        raise MeasurementUnavailableError(f"incomplete history for {operation}")
    return log.stdout_text


def _characterizations(root: Path, base: str) -> dict[str, str]:
    mark_step("fails-first characterization trailers")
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


def _is_preserving(root: Path, base: str, prefixes: tuple[str, ...]) -> bool:
    if not prefixes:
        return False
    operation = "fails-first commit kind"
    subjects = _range_log(root, base, "%s", operation).removesuffix("\0").split("\0")
    if not all(subject.startswith(prefixes) for subject in subjects):
        return False
    status = run_git(
        root, ["status", "--porcelain", "--untracked-files=all", "--ignore-submodules=none"], operation,
    )
    return not status.stdout and not any(
        comparison.changed for comparison in compare_hidden_paths(root, "HEAD", operation).values()
    )


def _test_path(relative: str) -> PurePosixPath:
    path = PurePosixPath(relative)
    if path.is_absolute() or not path.parts or ".." in path.parts or path.parts[0] == ".git":
        raise MeasurementUnavailableError(f"invalid test-side file: {relative!r}")
    return path


def _test_blob(root: Path, name: str) -> tuple[bytes, str]:
    stamp = path_stamp(root, name)
    if stamp is None:
        raise MeasurementUnavailableError(f"test-side file is missing: {name!r}")
    mode, test_bytes = worktree_blob(root, name, stamp[2])
    if mode is None or test_bytes is None:
        raise MeasurementUnavailableError(f"test-side file is neither a regular file nor a link: {name!r}")
    if path_stamp(root, name) != stamp:
        raise MeasurementUnavailableError(f"test-side file changed during inspection: {name!r}")
    return test_bytes, mode


def _test_destination(target: Path, relative: str) -> Path:
    destination = target / _test_path(relative)
    if destination.parent.resolve() != destination.parent:
        raise MeasurementUnavailableError(f"test-side file has a symlinked base parent: {relative!r}")
    return destination


def _install_test_file(source: Path, target: Path, relative: str) -> None:
    test_bytes, mode = _test_blob(source, relative)
    destination = _test_destination(target, relative)
    destination.parent.mkdir(parents=True, exist_ok=True)
    _remove_test_destination(destination)
    if mode == "120000":
        destination.symlink_to(os.fsdecode(test_bytes))
    else:
        destination.write_bytes(test_bytes)
        destination.chmod(0o755 if mode == "100755" else 0o644)


def _remove_test_destination(destination: Path) -> None:
    if destination.is_symlink() or not destination.is_dir():
        destination.unlink(missing_ok=True)
        return
    for directory, _, _ in os.walk(destination, topdown=False):
        Path(directory).rmdir()


def _classified_as_test(
    path: str, current: tuple[Rule, ...], historic: tuple[Rule, ...], test_classes: frozenset[str],
) -> bool:
    matches = matching_rules(path, current) or matching_rules(path, historic)
    return len(matches) == 1 and matches[0][1].class_name in test_classes


def _classified_test_paths(
    context: AdapterContext, paths: set[str], historic_rules: tuple[Rule, ...],
    test_classes: frozenset[str],
) -> set[str]:
    return {
        path for path in paths
        if _classified_as_test(path, context.config.rules, historic_rules, test_classes)
    }


def _deleted_tests(
    context: AdapterContext, base: Path, historic_rules: tuple[Rule, ...],
    test_classes: frozenset[str],
) -> list[str]:
    base_files = {entry.path for entry in enumerate_entries(base) if not entry.gitlink}
    removed = base_files.difference(context.inventory_files)
    return sorted(_classified_test_paths(context, removed, historic_rules, test_classes))


def _overlay(context: AdapterContext, base: Path, policy_path: Path) -> None:
    spec = context.check.spec
    assert isinstance(spec, _FailsFirstSpec)
    historic_rules = parse_rules(_base_policy(policy_path), policy_path)
    for path in _deleted_tests(context, base, historic_rules, spec.test_classes):
        _test_destination(base, path).unlink()
    for path, name in sorted(context.classes.items()):
        if name in spec.test_classes:
            _install_test_file(context.root, base, path)


def _test_only_change(
    context: AdapterContext, paths: set[str], test_classes: frozenset[str], historic_rules: tuple[Rule, ...],
) -> bool:
    classes = {
        rule.class_name
        for path in paths
        for _, rule in (matching_rules(path, context.config.rules) or matching_rules(path, historic_rules))
    }
    return bool(classes) and classes <= test_classes


type _Definitions = dict[str, set[str]]


def _source_files(root: Path, paths: set[str]) -> list[str]:
    return [
        name for name in sorted(paths)
        if (root / name).is_file() and (root / name).resolve() == root / name
    ]


def _source_definitions(root: Path, paths: set[str], suite: _Suite) -> _Definitions:
    if suite.definitions is None:
        return {}
    definitions: _Definitions = {}
    for name, owner in suite.definitions(root, _source_files(root, paths)):
        definitions.setdefault(name, set()).add(owner)
    return definitions


@dataclass(frozen=True)
class _DefinitionChanges:
    base: _Definitions = field(default_factory=dict)
    candidate: _Definitions = field(default_factory=dict)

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
        return self.startup_failure is not None or self.outcome in (Outcome.FAILED, Outcome.ERRORED)

    def missing_definitions(self) -> list[str]:
        return sorted({failure.identifier for failure in self.failures if failure.identifier})

    def detail(self, *, preserving: bool) -> str:
        if self.startup_failure:
            return self.startup_failure
        status = self.outcome.value if self.outcome is not None else "missing result from defining file"
        if preserving and (names := self.missing_definitions()):
            return f"{status} (missing {', '.join(names)})"
        return status

    def preserving_status(self, definitions: _DefinitionChanges) -> _FindingStatus | None:
        if not self.failed():
            return _PASSED_ON_BASE if self.outcome == Outcome.PASSED else None
        if self.startup_failure is None and Failure(FailureKind.ASSERTION) in self.failures:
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
    red: dict[_JudgedTest, str | None] = field(default_factory=dict)
    findings: list[_TestFinding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    unsupported: list[str] = field(default_factory=list)
    duration_seconds: float = 0.0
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
        elif result.failed():
            self.red[test] = result.startup_failure
            return
        elif result.outcome == Outcome.PASSED:
            self.findings.append(_finding(test))
            return
        location = " on the base" if self.preserving else ""
        detail = result.detail(preserving=self.preserving)
        self.errors.append(f"{test.kind} test {test.name}{location}: {detail}")

    def replay(self, group: _Replay, root: Path) -> None:
        try:
            evidence = group.suite.replay(root, group.files)
        except (OSError, GateError, ValueError) as error:
            self.errors.append(f"suite {group.suite.name} overlay replay: {error}")
            return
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

    def summary(self, prefix: str) -> tuple[str, ...]:
        new, altered = self.counts["new"], self.counts["altered"]
        if self.counts_only and not self.errors:
            summary = f"{_TEST_ONLY_REASON} ({new} new, {altered} altered)"
        elif new + altered:
            counts = f"{new} new tests"
            if altered:
                counts += f", {altered} altered tests"
            summary = counts + self.proof_summary()
        elif self.errors:
            return ()
        else:
            summary = "no new tests"
        return (f"{prefix}: {summary} ({self.duration_seconds:.3f}s)",)

    def proof_summary(self) -> str:
        return " judged as preserving" if self.preserving else f", {len(self.red)} proved red"

    def blocking_label(self) -> str | None:
        kinds = {str(row[KIND_FIELD]) for row in self.findings if row["blocking"]}
        return _BLOCKING_LABELS.get(tuple(sorted(kinds)))

    def hidden_changes(self) -> list[str]:
        return sorted(row["subject"] for row in self.findings if row["status"] == _HIDDEN_CHANGE)

    def startup_proofs(self) -> dict[str, str]:
        return {test.name: proof for test, proof in self.red.items() if proof is not None}

    def ordered_findings(self) -> list[FindingDocument]:
        rows = sorted(self.findings, key=lambda row: (row[SUBJECT_FIELD], row["file"]))
        return [dict(row) for row in rows]

    def lines(self, prefix: str) -> list[str]:
        lines = [
            f"{prefix}: {_finding_line(row)}"
            for row in self.ordered_findings()
        ]
        if self.errors:
            lines.append(f"{prefix}: not measured ({'; '.join(self.errors)})")
        for test, reason in sorted(self.red.items(), key=lambda item: (item[0].name, item[0].file)):
            startup = (
                f" by overlay startup failure: {json.dumps(reason, ensure_ascii=False)}" if reason else ""
            )
            lines.append(f"{prefix}: {test.kind} test {test.name} proved red{startup}")
        lines.extend(self.summary(prefix))
        lines.extend(
            f"{prefix}: suite {name} not measured (no native suite driver)" for name in self.unsupported
        )
        return lines


type _TestKind = Literal["new", "altered"]
type _FindingStatus = Literal[
    "exempted", "passed_on_base", "hidden_behaviour_change", "not_runnable_on_base", "setup_changed",
]


@dataclass(frozen=True)
class _JudgedTest:
    name: str
    file: str
    kind: _TestKind

    def report(self) -> _TestDetails:
        return _TestDetails(subject=self.name, file=self.file, kind=self.kind)


class _TestDetails(TypedDict):
    subject: str
    file: str
    kind: _TestKind


class _TestFinding(TypedDict):
    subject: str
    file: str
    kind: _TestKind | Literal["setup"]
    blocking: bool
    status: _FindingStatus
    commit: NotRequired[str]
    missing_definitions: NotRequired[list[str]]


def _finding_line(row: FindingDocument) -> str:
    status = str(row["status"])
    kind = "" if status == _SETUP_CHANGED else f"{row[KIND_FIELD]} "
    return f"{kind}test {_FINDING_TEXT[status].format_map(row)}"


def _finding(
    test: _JudgedTest, commit: str | None = None, *,
    status: _FindingStatus = _PASSED_ON_BASE, blocking: bool = True,
) -> _TestFinding:
    finding = _TestFinding(
        subject=test.name, file=test.file, kind=test.kind,
        blocking=blocking, status=status,
    )
    if commit is not None:
        finding["commit"] = commit
        finding["status"] = _EXEMPTED
        finding["blocking"] = False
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
    seen: dict[str, dict[str, _TestDefinition]] = field(default_factory=dict)
    started: dict[tuple[str, str], bool] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    def record(self, declaration: _SuiteDeclaration, receipt: SuiteEvidence) -> None:
        self.seen.setdefault(declaration.adapter, {}).update({
            name: _TestDefinition(receipt.definitions.get(name), receipt.assertions.get(name))
            for name in receipt.tests
        })
        if receipt.collection_errors:
            self.failed(declaration, _collection_failure(receipt.collection_errors))
        else:
            self.started[declaration.adapter, declaration.name] = True

    def failed(self, declaration: _SuiteDeclaration, reason: str) -> None:
        self.started[declaration.adapter, declaration.name] = False
        self.errors.append(f"suite {declaration.name} on the unmodified base: {reason}")


@dataclass(frozen=True)
class _TestDefinition:
    source: str | None
    assertions: str | None

    def change(self, after: _TestDefinition, test: _JudgedTest) -> Literal["altered", "setup"] | None:
        if None in (self.source, after.source):
            raise MeasurementUnavailableError(f"no comparable test definition for {test.name} in {test.file}")
        if None in (self.assertions, after.assertions):
            raise MeasurementUnavailableError(f"no comparable test assertions for {test.name} in {test.file}")
        if self.assertions != after.assertions:
            return "altered"
        return "setup" if self.source != after.source else None


def _changed_tests(
    discovered: SuiteEvidence, known: dict[str, _TestDefinition], seen: set[str],
) -> tuple[dict[str, _JudgedTest], list[_TestFinding]]:
    tests: dict[str, _JudgedTest] = {}
    setup: list[_TestFinding] = []
    for name in sorted(discovered.tests.keys() - seen):
        file = discovered.tests[name]
        if name not in known:
            tests[name] = _JudgedTest(name, file, "new")
            continue
        altered = _JudgedTest(name, file, "altered")
        after = _TestDefinition(discovered.definitions.get(name), discovered.assertions.get(name))
        change = known[name].change(after, altered)
        if change == "altered":
            tests[name] = altered
        elif change == "setup":
            setup.append(_TestFinding(
                subject=name, file=file, kind="setup", blocking=False, status=_SETUP_CHANGED,
            ))
    return tests, setup


@dataclass(frozen=True)
class _DiscoveredChanges:
    ids: dict[str, set[str]]
    groups: list[_Replay]

    def new_ids(self) -> dict[str, set[str]]:
        ids: dict[str, set[str]] = {}
        for group in self.groups:
            ids.setdefault(group.suite.adapter, set()).update(
                test.name for test in group.tests.values() if test.kind == "new"
            )
        return ids


def _candidate_evidence(suite: _Suite, root: Path) -> SuiteEvidence:
    try:
        evidence = suite.discover(root)
    except (OSError, GateError, ValueError) as error:
        raise MeasurementUnavailableError(f"suite {suite.name} on the candidate: {error}") from error
    if evidence.collection_errors:
        detail = _collection_failure(evidence.collection_errors)
        raise MeasurementUnavailableError(f"suite {suite.name} on the candidate could not collect {detail}")
    return evidence


def _cached_candidate_evidence(
    suite: _Suite, root: Path, cache: dict[str, CachedCandidateTests | GateError] | None,
) -> SuiteEvidence:
    if cache is not None and suite.name in cache:
        cached = cache[suite.name]
        if isinstance(cached, GateError):
            raise cached
        assert isinstance(cached, SuiteEvidence)
        return cached
    try:
        evidence = _candidate_evidence(suite, root)
    except GateError as error:
        if cache is not None:
            cache[suite.name] = error
        raise
    if cache is not None:
        cache[suite.name] = evidence
    return evidence


def _discover_changed(
    root: Path, candidate: list[_Suite], historic: _HistoricDiscovery, evidence: _Evidence,
    *, candidate_cache: dict[str, CachedCandidateTests | GateError] | None = None,
) -> _DiscoveredChanges:
    groups = []
    seen: dict[str, set[str]] = {}
    changed: dict[str, set[str]] = {}
    counts: Counter[_TestKind] = Counter()
    for suite in candidate:
        adapter = suite.adapter
        candidate_evidence = _cached_candidate_evidence(suite, root, candidate_cache)
        seen_ids = seen.setdefault(adapter, set())
        tests, setup = _changed_tests(candidate_evidence, historic.seen.get(adapter, {}), seen_ids)
        changed_ids = changed.setdefault(adapter, set())
        changed_ids.update(tests)
        changed_ids.update(row["subject"] for row in setup)
        counts.update(test.kind for test in tests.values())
        evidence.findings.extend(setup)
        groups.append(_Replay(suite, tests, historic.started.get((adapter, suite.name))))
        seen_ids.update(candidate_evidence.tests)
    evidence.counts = counts
    return _DiscoveredChanges(changed, groups)


def _exempt_characterizations(
    groups: list[_Replay], evidence: _Evidence, commits: dict[str, str],
) -> None:
    for group in groups:
        tests = group.tests
        for name in sorted(tests.keys() & commits.keys()):
            evidence.findings.append(_finding(tests.pop(name), commits[name]))


@dataclass(frozen=True)
class _SuitePolicy:
    drivers: dict[str, SuiteDriver]

    def discover_base(self, path: Path, raw: RawTable) -> _HistoricDiscovery:
        discovery = _HistoricDiscovery()
        for declaration in _base_suite_declarations(raw):
            driver = self.drivers.get(declaration.adapter)
            if driver is None:
                continue
            parse = ADAPTERS[driver.adapter].parse
            assert parse is not None
            try:
                spec = parse(declaration.fields, path.parent, path, f"checks.{declaration.name}").spec
                receipt = _Suite.from_spec(declaration.name, driver, spec).discover(path.parent)
                discovery.record(declaration, receipt)
            except (OSError, GateError, ValueError) as error:
                discovery.failed(declaration, str(error))
        return discovery

    def configured(
        self, config: Config, names: tuple[str, ...] | None = None,
    ) -> tuple[list[_Suite], list[str]]:
        suites, unsupported = [], []
        selected = test_check_dependencies(None, config.checks.values()) if names is None else names
        for name in selected:
            check = config.checks[name]
            driver = self.drivers.get(check.adapter)
            if driver is None:
                unsupported.append(check.id)
            else:
                suites.append(_Suite.from_spec(check.id, driver, check.spec))
        return suites, unsupported


def _replay_changed(
    context: AdapterContext, sha: str, replay: Path, groups: list[_Replay], evidence: _Evidence,
) -> None:
    if not evidence.preserving:
        _exempt_characterizations(groups, evidence, _characterizations(context.root, sha))
    pending = [group for group in groups if group.tests]
    if not pending:
        return
    _checkout(context.root, sha, replay)
    _overlay(context, replay, replay / context.config.path.name)
    for group in pending:
        evidence.replay(group, replay)


def _with_definitions(
    candidate: Path, base: Path, groups: list[_Replay], sources: set[str],
) -> list[_Replay]:
    changes: dict[str, _DefinitionChanges] = {}
    for group in groups:
        if group.tests and group.suite.adapter not in changes:
            changes[group.suite.adapter] = _DefinitionChanges(
                _source_definitions(base, sources, group.suite),
                _source_definitions(candidate, sources, group.suite),
            )
    return [replace(group, definitions=changes[group.suite.adapter]) for group in groups if group.tests]


def _base_policy(path: Path) -> RawTable:
    try:
        return read_policy(path).document
    except FileNotFoundError:
        return {}


def _suite_drivers(context: AdapterContext) -> dict[str, SuiteDriver]:
    return {
        language.suite.adapter: language.suite
        for language in language_records(context.language_drivers).values()
        if language.suite is not None
    }


def _discovery_suites(
    context: AdapterContext, names: tuple[str, ...] | None,
) -> tuple[_SuitePolicy, list[_Suite]]:
    drivers = _suite_drivers(context)
    policy = _SuitePolicy(drivers)
    suites, unsupported = policy.configured(context.config, names)
    if names is None:
        return policy, suites
    if unsupported:
        raise MeasurementUnavailableError(f"no native test discovery for suites {', '.join(unsupported)}")
    return _SuitePolicy({suite.adapter: drivers[suite.adapter] for suite in suites}), suites


def _base_discovery(
    context: AdapterContext,
    policy: _SuitePolicy,
    suites: list[_Suite],
    base: Path | str,
    commit: str | None,
) -> _HistoricDiscovery:
    changes = context.base_override.changes if context.base_override is not None else None
    key = (commit, tuple(sorted({suite.adapter for suite in suites}))) if commit is not None else None
    if changes is not None and key is not None and key in changes.base_tests:
        cached = changes.base_tests[key]
        assert isinstance(cached, _HistoricDiscovery)
        return cached
    if isinstance(base, str):
        with temporary_directory(prefix="qg-test-cost-base-") as directory:
            checkout = Path(directory) / "repo"
            _checkout(context.root, base, checkout)
            path = checkout / context.config.path.name
            historic = policy.discover_base(path, _base_policy(path))
    else:
        path = base / context.config.path.name
        historic = policy.discover_base(path, _base_policy(path))
    if changes is not None and key is not None:
        changes.base_tests[key] = historic
    return historic


def discover_changed_tests(
    context: AdapterContext, base: Path | str, *, names: tuple[str, ...] | None = None,
    evidence: _Evidence | None = None, commit: str | None = None,
) -> _DiscoveredChanges:
    """Classify new, assertion-altered and setup-changed native IDs by suite adapter."""
    resolved_commit = base if isinstance(base, str) else commit
    policy, suites = _discovery_suites(context, names)
    historic = _base_discovery(context, policy, suites, base, resolved_commit)
    if evidence is None:
        if historic.errors:
            raise MeasurementUnavailableError("; ".join(historic.errors))
        evidence = _Evidence()
    evidence.errors.extend(historic.errors)
    candidate_cache = context.base_override.changes.candidate_tests if context.base_override is not None else None
    return _discover_changed(
        context.root, suites, historic, evidence, candidate_cache=candidate_cache,
    )


def _measure(context: AdapterContext, sha: str, suites: list[_Suite]) -> _Evidence:
    evidence = _Evidence()
    spec = context.check.spec
    assert isinstance(spec, _FailsFirstSpec)
    if not suites:
        evidence.errors.append("no configured suites with native test IDs")
        return evidence
    try:
        evidence.preserving = _is_preserving(context.root, sha, spec.preserving_subjects)
        with temporary_directory(prefix="qg-fails-first-") as directory:
            base = Path(directory) / "repo"
            _checkout(context.root, sha, base)
            policy_path = base / context.config.path.name
            raw = _base_policy(policy_path)
            historic_rules = parse_rules(raw, policy_path)
            operation = "fails-first changed files"
            paths = set(worktree_changes(context.root, sha, operation, resolved=context.base_override))
            evidence.test_only = _test_only_change(context, paths, spec.test_classes, historic_rules)
            groups = discover_changed_tests(context, base, evidence=evidence, commit=sha).groups
            if evidence.requires_replay():
                if evidence.preserving:
                    tests = _classified_test_paths(context, paths, historic_rules, spec.test_classes)
                    sources = paths - tests
                    groups = _with_definitions(context.root, base, groups, sources)
                _replay_changed(context, sha, Path(directory) / "replay", groups, evidence)
    except (OSError, GateError, ValueError, KeyError, TypeError) as error:
        evidence.errors.append(str(error))
    return evidence


def _verdict(context: AdapterContext, start: float, evidence: _Evidence) -> CheckResult:
    if hidden := evidence.hidden_changes():
        return check_result(
            context.check, start, "fail",
            reason=f"hidden behaviour change in a preserving commit range: {', '.join(hidden)}",
        )
    if evidence.errors:
        return check_result(
            context.check, start, "unsupported", execution="not_run", satisfied=False,
            reason="; ".join(evidence.errors),
        )
    if label := evidence.blocking_label():
        return check_result(context.check, start, "fail", reason=f"{label} tests passed on the base")
    reason = _TEST_ONLY_REASON if evidence.counts_only else None
    return check_result(context.check, start, "pass", reason=reason)


def _report(
    context: AdapterContext, start: float, sha: str, evidence: _Evidence, unsupported: list[str],
) -> CheckResult:
    result = _verdict(context, start, evidence)
    result.findings = evidence.ordered_findings()
    result.resolved_base = sha
    red = sorted(evidence.red, key=lambda test: (test.name, test.file))
    new, altered = evidence.counts["new"], evidence.counts["altered"]
    result.measurement = measurement_payload({
        "new_tests": new, "altered_tests": altered, "proved_red": len(red),
        "red_tests": [test.name for test in red], "red_test_details": [test.report() for test in red],
        "startup_proofs": evidence.startup_proofs(),
        "unmeasured_suites": unsupported, "test_only": evidence.test_only,
        "commit_kind": "preserving" if evidence.preserving else "strict",
    })
    evidence.duration_seconds = result.duration_seconds
    evidence.unsupported = unsupported
    streams = dict.fromkeys(evidence.summary(context.prefix), sys.stdout)
    for line in evidence.lines(context.prefix):
        print(line, file=streams.get(line, sys.stderr))
    return result


def _run(
    context: AdapterContext,
) -> CheckResult:
    """Compare changed tests with their executions on a disposable checkout of the judged base."""
    start = time.monotonic()
    spec = context.check.spec
    assert isinstance(spec, _FailsFirstSpec)
    spec.require_classes(context.config, context.check.id)
    choice = context.base_override or DiffBaseOverride()
    if choice.error is not None:
        return not_measured(context.check, start, context.prefix, str(choice.error))
    if choice.base is None:
        reason = "no diff base: there is no change to judge"
        print(f"{context.prefix}: {NOT_APPLICABLE}: {reason}", file=sys.stderr)
        return check_result(context.check, start, NOT_APPLICABLE, reason=reason)
    policy = _SuitePolicy(_suite_drivers(context))
    suites, unsupported = policy.configured(context.config)
    sha = choice.base.commit
    evidence = _measure(context, sha, suites)
    return _report(context, start, sha, evidence, unsupported)


def _fails_first_spec(raw: RawTable, _root: Path, path: Path, key: str) -> ParsedSpec:
    field = f"{key}.test_classes"
    value = raw.get("test_classes")
    if not isinstance(value, list) or not value:
        actual = repr(value) if "test_classes" in raw else "missing"
        raise config_error(path, field, _TEST_CLASSES_EXPECTED, actual)
    names = frozenset(string_list(raw, "test_classes", path, field))
    field = f"{key}.preserving_subjects"
    prefixes = optional_string_list(raw, "preserving_subjects", path, field)
    if "" in prefixes:
        raise config_error(path, field, "a list of non-empty commit subject prefixes", repr(list(prefixes)))
    return ParsedSpec(_FailsFirstSpec(names, prefixes), "fails-first/1", ("static",), threshold=0)



ADAPTER = AdapterDescriptor(
    "fails_first",
    ("test_classes", "preserving_subjects"),
    _fails_first_spec,
    _run,
    runs_suite=True,
    measures="tree",
    preflight=PreflightPart.NOT_COVERED,
    location_coverage="partial",
    layer="no_debt",
    change_check=True,
)
