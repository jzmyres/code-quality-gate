"""Check that new and altered native tests fail on the judged base."""
from __future__ import annotations

import json
import os
import sys
import time
from collections import Counter
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Final, Literal, NotRequired, TypedDict

from .adapter_core import ADAPTERS, AdapterContext, AdapterDescriptor
from .files import (
    DiffBaseOverride,
    GitExecution,
    MeasurementUnavailableError,
    changed_paths,
    enumerate_entries,
    matching_rules,
    path_stamp,
    untracked_files,
    worktree_blob,
)
from .files import (
    run_git as run_git,
)
from .gate_result import (
    KIND_FIELD, SUBJECT_FIELD, CheckResult, FindingDocument, check_result, measurement_payload, not_measured,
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
    parse_rules,
    read_policy,
    string_list,
    test_check_dependencies,
)
from .policy import GateError as GateError
from .runner import mark_step, temporary_directory
from .test_results import Outcome, SuiteEvidence


_TEST_CLASSES_EXPECTED = "a non-empty list of declared class names"
_TEST_ONLY_REASON = "test-only change: no production file changed, nothing to prove red"
_BLOCKING_LABELS = {("altered",): "altered", ("new",): "new", ("altered", "new"): "new and altered"}
_PASSED_ON_BASE: Final = "passed_on_base"
_EXEMPTED: Final = "exempted"
_FINDING_TEXT = {
    _PASSED_ON_BASE: "{subject} passed on the base",
    _EXEMPTED: "{subject} exempted by {commit}",
}


@dataclass(frozen=True)
class _FailsFirstSpec:
    test_classes: frozenset[str]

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

    @classmethod
    def from_spec(cls, name: str, driver: SuiteDriver, spec: AdapterSpec) -> _Suite:
        def probe(root: Path, directory: Path, selection: dict[str, str] | None) -> SuiteEvidence:
            evidence = driver.probe(root, spec, directory, selection)
            if not isinstance(evidence, SuiteEvidence):
                raise ValueError("expected native suite evidence")
            return evidence

        return cls(name, driver.adapter, probe)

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


def _characterizations(root: Path, base: str) -> dict[str, str]:
    mark_step("fails-first characterization trailers")
    log = run_git(
        root, ["log", "-z", "--format=%H%n%(trailers:key=Characterization-Test,valueonly,unfold=true)",
               f"{base}..HEAD", "--"], "fails-first characterization trailers",
    )
    if log.output_truncated:
        raise MeasurementUnavailableError("incomplete characterization trailer history")
    commits: dict[str, str] = {}
    for row in log.stdout_text.split("\0"):
        commit, _, trailers = row.partition("\n")
        for name in trailers.splitlines():
            commits.setdefault(name.strip(), commit)
    return commits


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


def _deleted_test(
    path: str, current: tuple[Rule, ...], historic: tuple[Rule, ...], test_classes: frozenset[str],
) -> bool:
    matches = matching_rules(path, current) or matching_rules(path, historic)
    return len(matches) == 1 and matches[0][1].class_name in test_classes


def _deleted_tests(
    context: AdapterContext, base: Path, historic_rules: tuple[Rule, ...],
    test_classes: frozenset[str],
) -> Iterator[str]:
    base_files = {entry.path for entry in enumerate_entries(base) if not entry.gitlink}
    for path in sorted(base_files.difference(context.inventory_files)):
        if _deleted_test(path, context.config.rules, historic_rules, test_classes):
            yield path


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
    context: AdapterContext, sha: str, test_classes: frozenset[str], historic_rules: tuple[Rule, ...],
) -> bool:
    operation = "fails-first changed files"
    paths = changed_paths(context.root, sha, operation)
    paths.update(untracked_files(context.root, operation))
    classes = {
        rule.class_name
        for path in paths
        for _, rule in (matching_rules(path, context.config.rules) or matching_rules(path, historic_rules))
    }
    return bool(classes) and classes <= test_classes


@dataclass
class _Evidence:
    counts: Counter[_TestKind] = field(default_factory=Counter)
    red: dict[_JudgedTest, str | None] = field(default_factory=dict)
    findings: list[_TestFinding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    unsupported: list[str] = field(default_factory=list)
    duration_seconds: float = 0.0
    test_only: bool = False

    def record(self, test: _JudgedTest, outcome: Outcome | None, *, startup_failure: str | None) -> None:
        if startup_failure is not None or outcome in (Outcome.FAILED, Outcome.ERRORED):
            self.red[test] = startup_failure
        elif outcome == Outcome.PASSED:
            self.findings.append(_finding(test))
        else:
            detail = outcome.value if outcome is not None else "missing result from defining file"
            self.errors.append(f"{test.kind} test {test.name}: {detail}")

    def replay(self, group: _Replay, root: Path) -> None:
        try:
            evidence = group.suite.replay(root, group.files)
        except (OSError, GateError, ValueError) as error:
            self.errors.append(f"suite {group.suite.name} overlay replay: {error}")
            return
        if group.base_started:
            self.record_suite(group, evidence)
            return
        if evidence.collection_errors:
            detail = _collection_failure(evidence.collection_errors)
            suffix = " (no matching suite on the unmodified base)" if group.base_started is None else ""
            self.errors.append(f"suite {group.suite.name} overlay replay{suffix}: {detail}")
        elif group.base_started is None:
            self.record_suite(group, evidence)

    def record_suite(self, group: _Replay, evidence: SuiteEvidence) -> None:
        errors = evidence.collection_errors
        suite_failure = _collection_failure(errors) if errors.keys() - group.files.values() else None
        for name, test in group.tests.items():
            outcome = evidence.outcomes.get(name) if evidence.tests.get(name) == test.file else None
            startup_failure: str | None
            if test.file in errors:
                startup_failure = f"{test.file}: {errors[test.file]}"
            else:
                startup_failure = suite_failure if outcome in (None, Outcome.NOT_RUN) else None
            self.record(test, outcome, startup_failure=startup_failure)

    def summary(self, prefix: str) -> tuple[str, ...]:
        new, altered = self.counts["new"], self.counts["altered"]
        if self.test_only and not self.errors:
            summary = f"{_TEST_ONLY_REASON} ({new} new, {altered} altered)"
        elif new + altered:
            counts = f"{new} new tests"
            if altered:
                counts += f", {altered} altered tests"
            summary = f"{counts}, {len(self.red)} proved red"
        elif self.errors:
            return ()
        else:
            summary = "no new tests"
        return (f"{prefix}: {summary} ({self.duration_seconds:.3f}s)",)

    def ordered_findings(self) -> list[FindingDocument]:
        rows = sorted(self.findings, key=lambda row: (row[SUBJECT_FIELD], row["file"]))
        return [dict(row) for row in rows]

    def lines(self, prefix: str) -> list[str]:
        lines = [
            f"{prefix}: {row[KIND_FIELD]} test {_FINDING_TEXT[str(row['status'])].format_map(row)}"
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
    kind: _TestKind
    blocking: bool
    status: Literal["exempted", "passed_on_base"]
    commit: NotRequired[str]


def _finding(test: _JudgedTest, commit: str | None = None) -> _TestFinding:
    finding = _TestFinding(
        subject=test.name, file=test.file, kind=test.kind,
        blocking=commit is None, status=_PASSED_ON_BASE if commit is None else _EXEMPTED,
    )
    if commit is not None:
        finding["commit"] = commit
    return finding


@dataclass(frozen=True)
class _Replay:
    suite: _Suite
    tests: dict[str, _JudgedTest]
    base_started: bool | None

    @property
    def files(self) -> dict[str, str]:
        return {name: test.file for name, test in self.tests.items()}


@dataclass
class _HistoricDiscovery:
    seen: dict[str, dict[str, str | None]] = field(default_factory=dict)
    started: dict[tuple[str, str], bool] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    def record(self, declaration: _SuiteDeclaration, receipt: SuiteEvidence) -> None:
        self.seen.setdefault(declaration.adapter, {}).update({
            name: receipt.definitions.get(name) for name in receipt.tests
        })
        if receipt.collection_errors:
            self.failed(declaration, _collection_failure(receipt.collection_errors))
        else:
            self.started[declaration.adapter, declaration.name] = True

    def failed(self, declaration: _SuiteDeclaration, reason: str) -> None:
        self.started[declaration.adapter, declaration.name] = False
        self.errors.append(f"suite {declaration.name} on the unmodified base: {reason}")


def _changed_tests(
    discovered: SuiteEvidence, known: dict[str, str | None], seen: set[str],
) -> dict[str, _JudgedTest]:
    tests: dict[str, _JudgedTest] = {}
    for name in sorted(discovered.tests.keys() - seen):
        file = discovered.tests[name]
        if name not in known:
            tests[name] = _JudgedTest(name, file, "new")
            continue
        before, after = known[name], discovered.definitions.get(name)
        if before is None or after is None:
            raise MeasurementUnavailableError(f"no comparable test definition for {name} in {file}")
        if before != after:
            tests[name] = _JudgedTest(name, file, "altered")
    return tests


def _discover_changed(
    root: Path, candidate: list[_Suite], historic: _HistoricDiscovery,
) -> list[_Replay]:
    groups = []
    seen: dict[str, set[str]] = {}
    for suite in candidate:
        adapter = suite.adapter
        try:
            candidate_evidence = suite.discover(root)
        except (OSError, GateError, ValueError) as error:
            raise MeasurementUnavailableError(f"suite {suite.name} on the candidate: {error}") from error
        if candidate_evidence.collection_errors:
            detail = _collection_failure(candidate_evidence.collection_errors)
            raise MeasurementUnavailableError(
                f"suite {suite.name} on the candidate could not collect {detail}"
            )
        seen_ids = seen.setdefault(adapter, set())
        tests = _changed_tests(candidate_evidence, historic.seen.get(adapter, {}), seen_ids)
        groups.append(_Replay(suite, tests, historic.started.get((adapter, suite.name))))
        seen_ids.update(candidate_evidence.tests)
    return groups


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

    def configured(self, config: Config) -> tuple[list[_Suite], list[str]]:
        suites, unsupported = [], []
        for name in test_check_dependencies(None, config.checks.values()):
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
    if not evidence.counts:
        return
    _exempt_characterizations(groups, evidence, _characterizations(context.root, sha))
    pending = [group for group in groups if group.tests]
    if not pending:
        return
    _checkout(context.root, sha, replay)
    _overlay(context, replay, replay / context.config.path.name)
    for group in pending:
        evidence.replay(group, replay)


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


def discover_base_ids(context: AdapterContext, sha: str, adapters: set[str]) -> dict[str, set[str]]:
    """Collect native test identities on the judged base without executing the tests."""
    drivers = _suite_drivers(context)
    policy = _SuitePolicy({adapter: drivers[adapter] for adapter in adapters & drivers.keys()})
    with temporary_directory(prefix="qg-test-cost-base-") as directory:
        base = Path(directory) / "repo"
        _checkout(context.root, sha, base)
        path = base / context.config.path.name
        discovery = policy.discover_base(path, _base_policy(path))
    if discovery.errors:
        raise MeasurementUnavailableError("; ".join(discovery.errors))
    return {adapter: set(tests) for adapter, tests in discovery.seen.items()}


def _measure(context: AdapterContext, sha: str, suites: list[_Suite], policy: _SuitePolicy) -> _Evidence:
    evidence = _Evidence()
    spec = context.check.spec
    assert isinstance(spec, _FailsFirstSpec)
    if not suites:
        evidence.errors.append("no configured suites with native test IDs")
        return evidence
    try:
        with temporary_directory(prefix="qg-fails-first-") as directory:
            base = Path(directory) / "repo"
            _checkout(context.root, sha, base)
            policy_path = base / context.config.path.name
            raw = _base_policy(policy_path)
            historic_rules = parse_rules(raw, policy_path)
            evidence.test_only = _test_only_change(context, sha, spec.test_classes, historic_rules)
            historic = policy.discover_base(policy_path, raw)
            evidence.errors.extend(historic.errors)
            groups = _discover_changed(context.root, suites, historic)
            evidence.counts = Counter(test.kind for group in groups for test in group.tests.values())
            if not evidence.test_only:
                _replay_changed(context, sha, Path(directory) / "replay", groups, evidence)
    except (OSError, GateError, ValueError, KeyError, TypeError) as error:
        evidence.errors.append(str(error))
    return evidence


def _verdict(context: AdapterContext, start: float, evidence: _Evidence) -> CheckResult:
    if evidence.errors:
        return check_result(
            context.check, start, "unsupported", execution="not_run", satisfied=False,
            reason="; ".join(evidence.errors),
        )
    kinds = {str(row[KIND_FIELD]) for row in evidence.findings if row["blocking"]}
    if label := _BLOCKING_LABELS.get(tuple(sorted(kinds))):
        return check_result(context.check, start, "fail", reason=f"{label} tests passed on the base")
    reason = _TEST_ONLY_REASON if evidence.test_only else None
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
        "startup_proofs": {test.name: proof for test, proof in evidence.red.items() if proof is not None},
        "unmeasured_suites": unsupported, "test_only": evidence.test_only,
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
    if choice.base is None:
        reason = str(choice.error or "no diff base supplied via --diff-base")
        return not_measured(context.check, start, context.prefix, reason)
    policy = _SuitePolicy(_suite_drivers(context))
    suites, unsupported = policy.configured(context.config)
    sha = choice.base.commit
    evidence = _measure(context, sha, suites, policy)
    return _report(context, start, sha, evidence, unsupported)


def _fails_first_spec(raw: RawTable, _root: Path, path: Path, key: str) -> ParsedSpec:
    field = f"{key}.test_classes"
    value = raw.get("test_classes")
    if not isinstance(value, list) or not value:
        actual = repr(value) if "test_classes" in raw else "missing"
        raise config_error(path, field, _TEST_CLASSES_EXPECTED, actual)
    names = frozenset(string_list(raw, "test_classes", path, field))
    return ParsedSpec(_FailsFirstSpec(names), "fails-first/1", ("static",), threshold=0)



ADAPTER = AdapterDescriptor(
    "fails_first",
    ("test_classes",),
    _fails_first_spec,
    _run,
    runs_suite=True,
    measures="tree",
    location_coverage="partial",
    layer="no_debt",
)
