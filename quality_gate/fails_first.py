"""Check that new native test IDs fail when replayed on the judged base."""
from __future__ import annotations

import json
import os
import sys
import time
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from .adapter_core import ADAPTERS, AdapterContext, AdapterDescriptor
from .files import (
    DiffBaseOverride,
    GitExecution,
    MeasurementUnavailableError,
    enumerate_entries,
    matching_rules,
    path_stamp,
    worktree_blob,
)
from .files import (
    run_git as run_git,
)
from .gate_result import CheckResult, check_result, not_measured
from .languages import SuiteDriver, language_records
from .policy import (
    Config,
    ParsedSpec,
    RawTable,
    Rule,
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
    driver: SuiteDriver
    spec: object

    def discover(self, root: Path) -> SuiteEvidence:
        mark_step(f"fails-first {self.name}: discovery")
        return self._probe(root, None)

    def replay(self, root: Path, tests: dict[str, str]) -> SuiteEvidence:
        mark_step(f"fails-first {self.name}: replay")
        return self._probe(root, tests)

    def _probe(self, root: Path, selection: dict[str, str] | None) -> SuiteEvidence:
        with temporary_directory(prefix="qg-test-probe-") as work:
            evidence = self.driver.probe(root, self.spec, Path(work), selection)
            if not isinstance(evidence, SuiteEvidence):
                raise ValueError("expected native suite evidence")
            return evidence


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
    fields: dict[str, object]


def _suite_declaration(name: str, check: object) -> _SuiteDeclaration:
    if not isinstance(check, dict):
        raise ValueError(f"checks.{name}: expected a table")
    adapter = check["adapter"]
    if not isinstance(adapter, str):
        raise ValueError(f"checks.{name}.adapter: expected text")
    return _SuiteDeclaration(name, adapter, check)


def _base_suite_declarations(raw: RawTable) -> Iterator[_SuiteDeclaration]:
    checks = raw.get("checks", {})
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


@dataclass
class _Evidence:
    count: int = 0
    red: list[str] = field(default_factory=list)
    startup_proofs: dict[str, str] = field(default_factory=dict)
    findings: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def record(self, name: str, file: str, outcome: Outcome | None, *, startup_failure: str | None) -> None:
        if startup_failure is not None:
            self.startup_proofs[name] = startup_failure
            self.red.append(name)
        elif outcome in (Outcome.FAILED, Outcome.ERRORED):
            self.red.append(name)
        elif outcome == Outcome.PASSED:
            self.findings.append(_finding(name, file))
        else:
            detail = outcome.value if outcome is not None else "missing result from defining file"
            self.errors.append(f"{name}: {detail}")

    def replay(self, group: _Replay, root: Path) -> None:
        try:
            evidence = group.suite.replay(root, group.tests)
        except (OSError, GateError, ValueError) as error:
            self.errors.append(f"suite {group.suite.name} overlay replay: {error}")
            return
        if group.base_started:
            self.record_suite(group.tests, evidence)
            return
        if evidence.collection_errors:
            detail = _collection_failure(evidence.collection_errors)
            suffix = " (no matching suite on the unmodified base)" if group.base_started is None else ""
            self.errors.append(f"suite {group.suite.name} overlay replay{suffix}: {detail}")
        elif group.base_started is None:
            self.record_suite(group.tests, evidence)

    def record_suite(self, tests: dict[str, str], evidence: SuiteEvidence) -> None:
        errors = evidence.collection_errors
        suite_failure = _collection_failure(errors) if errors.keys() - tests.values() else None
        for name, file in tests.items():
            outcome = evidence.outcomes.get(name) if evidence.tests.get(name) == file else None
            startup_failure: str | None
            if file in errors:
                startup_failure = f"{file}: {errors[file]}"
            else:
                startup_failure = suite_failure if outcome in (None, Outcome.NOT_RUN) else None
            self.record(name, file, outcome, startup_failure=startup_failure)


def _finding(name: str, file: str, commit: str | None = None) -> dict[str, object]:
    return {
        "subject": name, "file": file, "blocking": commit is None,
        **({"status": "exempted", "commit": commit} if commit is not None else {"status": "passed_on_base"}),
    }


@dataclass(frozen=True)
class _Replay:
    suite: _Suite
    tests: dict[str, str]
    base_started: bool | None


@dataclass
class _HistoricDiscovery:
    seen: dict[str, set[str]] = field(default_factory=dict)
    started: dict[tuple[str, str], bool] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    def record(self, declaration: _SuiteDeclaration, receipt: SuiteEvidence) -> None:
        self.seen.setdefault(declaration.adapter, set()).update(receipt.tests)
        if receipt.collection_errors:
            self.failed(declaration, _collection_failure(receipt.collection_errors))
        else:
            self.started[declaration.adapter, declaration.name] = True

    def failed(self, declaration: _SuiteDeclaration, reason: str) -> None:
        self.started[declaration.adapter, declaration.name] = False
        self.errors.append(f"suite {declaration.name} on the unmodified base: {reason}")


def _discover_new(
    root: Path, candidate: list[_Suite], historic: _HistoricDiscovery,
) -> list[_Replay]:
    groups = []
    for suite in candidate:
        adapter = suite.driver.adapter
        known = historic.seen.setdefault(adapter, set())
        try:
            candidate_evidence = suite.discover(root)
        except (OSError, GateError, ValueError) as error:
            raise MeasurementUnavailableError(f"suite {suite.name} on the candidate: {error}") from error
        if candidate_evidence.collection_errors:
            detail = _collection_failure(candidate_evidence.collection_errors)
            raise MeasurementUnavailableError(
                f"suite {suite.name} on the candidate could not collect {detail}"
            )
        discovered = candidate_evidence.tests
        tests = {name: discovered[name] for name in sorted(discovered.keys() - known)}
        groups.append(_Replay(suite, tests, historic.started.get((adapter, suite.name))))
        known.update(discovered)
    return groups


def _exempt_characterizations(
    groups: list[_Replay], evidence: _Evidence, commits: dict[str, str],
) -> None:
    for group in groups:
        tests = group.tests
        for name in sorted(tests.keys() & commits.keys()):
            evidence.findings.append(_finding(name, tests.pop(name), commits[name]))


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
                receipt = _Suite(declaration.name, driver, spec).discover(path.parent)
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
                suites.append(_Suite(check.id, driver, check.spec))
        return suites, unsupported


def _replay_new(
    context: AdapterContext, sha: str, replay: Path, groups: list[_Replay], evidence: _Evidence,
) -> None:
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


def base_suite_ids(context: AdapterContext, revision: str, name: str) -> set[str]:
    """Read the complete native discovery of one named suite on the judged revision."""
    drivers = {
        language.suite.adapter: language.suite
        for language in language_records(context.language_drivers).values() if language.suite is not None
    }
    adapter = context.config.checks[name].adapter
    with temporary_directory(prefix="qg-base-suite-") as directory:
        base = Path(directory) / "repo"
        _checkout(context.root, revision, base)
        path = base / context.config.path.name
        matches = [suite for suite in _base_suite_declarations(_base_policy(path)) if suite.name == name]
        if not matches:
            return set()
        declaration = matches[0]
        if declaration.adapter != adapter or adapter not in drivers:
            raise MeasurementUnavailableError(f"suite {name} changed its test adapter")
        parser = ADAPTERS[adapter].parse
        assert parser is not None
        spec = parser(declaration.fields, base, path, f"checks.{name}").spec
        receipt = _Suite(name, drivers[adapter], spec).discover(base)
        if receipt.collection_errors:
            raise MeasurementUnavailableError(_collection_failure(receipt.collection_errors))
        return set(receipt.tests)


def _measure(context: AdapterContext, sha: str, suites: list[_Suite], policy: _SuitePolicy) -> _Evidence:
    evidence = _Evidence()
    if not suites:
        evidence.errors.append("no configured suites with native test IDs")
        return evidence
    try:
        with temporary_directory(prefix="qg-fails-first-") as directory:
            base = Path(directory) / "repo"
            _checkout(context.root, sha, base)
            policy_path = base / context.config.path.name
            historic = policy.discover_base(policy_path, _base_policy(policy_path))
            evidence.errors.extend(historic.errors)
            groups = _discover_new(context.root, suites, historic)
            evidence.count = sum(len(group.tests) for group in groups)
            if evidence.count:
                _replay_new(context, sha, Path(directory) / "replay", groups, evidence)
    except (OSError, GateError, ValueError, KeyError, TypeError) as error:
        evidence.errors.append(str(error))
    return evidence


def _verdict(context: AdapterContext, start: float, evidence: _Evidence) -> CheckResult:
    if evidence.errors:
        return not_measured(context.check, start, context.prefix, "; ".join(evidence.errors))
    if any(row["blocking"] for row in evidence.findings):
        return check_result(context.check, start, "fail", reason="new tests passed on the base")
    return check_result(context.check, start, "pass")


def _print_findings(prefix: str, findings: list[dict[str, object]]) -> None:
    for finding in findings:
        message = (f"{finding['subject']} passed on the base" if finding["blocking"] else
                   f"{finding['subject']} exempted by {finding['commit']}")
        print(f"{prefix}: {message}", file=sys.stderr)


def _report(
    context: AdapterContext, start: float, sha: str, evidence: _Evidence, unsupported: list[str],
) -> CheckResult:
    findings = sorted(evidence.findings, key=lambda row: (row["subject"], row["file"]))
    _print_findings(context.prefix, findings)
    result = _verdict(context, start, evidence)
    result.findings = findings
    result.resolved_base = sha
    result.measurement = {
        "new_tests": evidence.count, "proved_red": len(evidence.red), "red_tests": sorted(evidence.red),
        "startup_proofs": evidence.startup_proofs, "unmeasured_suites": unsupported,
    }
    for name, reason in sorted(evidence.startup_proofs.items()):
        print(f"{context.prefix}: {name} proved red by overlay startup failure: "
              f"{json.dumps(reason, ensure_ascii=False)}", file=sys.stderr)
    summary = (f"{evidence.count} new tests, {len(evidence.red)} proved red"
               if evidence.count else "no new tests")
    if evidence.count or not evidence.errors:
        print(f"{context.prefix}: {summary} ({result.duration_seconds:.3f}s)")
    for name in unsupported:
        print(f"{context.prefix}: suite {name} not measured (no native suite driver)", file=sys.stderr)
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
        reason = str(choice.error or "no diff base supplied via --diff-base or QG_DIFF_BASE")
        return not_measured(context.check, start, context.prefix, reason)
    drivers = {
        language.suite.adapter: language.suite
        for language in language_records(context.language_drivers).values() if language.suite is not None
    }
    policy = _SuitePolicy(drivers)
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
