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
    path_stamp,
    worktree_blob,
)
from .files import (
    run_git as run_git,
)
from .gate_result import CheckResult, check_result, not_measured
from .json_input import array
from .json_input import field as json_field
from .languages import SuiteDriver, language_records
from .policy import Config, ParsedSpec, PolicyAdapter, RawTable, decode_policy
from .policy import GateError as GateError
from .runner import mark_step, temporary_directory
from .test_results import Outcome, SuiteEvidence


@dataclass(frozen=True)
class _Suite:
    name: str
    driver: SuiteDriver
    spec: object

    def probe(self, root: Path, files: set[str], selection: dict[str, str] | None) -> SuiteEvidence:
        with temporary_directory(prefix="qg-test-probe-") as work:
            try:
                directory = Path(work)
                manifest = directory / "test-files.json"
                if selection is None:
                    mark_step(f"fails-first {self.name}: discovery")
                else:
                    mark_step(f"fails-first {self.name}: replay")
                    manifest.write_text(json.dumps(sorted(files)), encoding="utf-8")
                evidence = self.driver.probe(root, self.spec, directory, selection)
                if not isinstance(evidence, SuiteEvidence):
                    raise ValueError("expected native suite evidence")
                if selection is None:
                    files.update(evidence.tests.values())
                    files.update(_reported_test_files(manifest))
                return evidence
            except (OSError, GateError, ValueError) as error:
                raise MeasurementUnavailableError(f"suite {self.name}: {error}") from error


def _reported_test_files(manifest: Path) -> set[str]:
    if not manifest.exists():
        return set()
    reported = array(json.loads(manifest.read_text(encoding="utf-8")), manifest.name)
    return {json_field(path, str, manifest.name) for path in reported}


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


def _base_suite_declarations(policy_path: Path) -> Iterator[_SuiteDeclaration]:
    if not policy_path.exists():
        return
    raw = decode_policy(policy_path.read_bytes(), str(policy_path)).document
    checks = raw.get("checks", {})
    if not isinstance(checks, dict):
        raise MeasurementUnavailableError("expected a table of base suite declarations")
    for name, check in checks.items():
        yield _suite_declaration(name, check)


def _base_suites(
    root: Path, drivers: dict[str, SuiteDriver], adapters: Mapping[str, PolicyAdapter]
) -> list[_Suite]:
    policy_path = root / "quality-gate.toml"
    suites = []
    for declaration in _base_suite_declarations(policy_path):
        driver = drivers.get(declaration.adapter)
        if driver is not None:
            parse = adapters[driver.adapter].parse
            assert parse is not None
            spec = parse(declaration.fields, root, policy_path, f"checks.{declaration.name}").spec
            suites.append(_Suite(declaration.name, driver, spec))
    return suites


def _discover(suite: _Suite, root: Path, files: set[str]) -> dict[str, str]:
    evidence = suite.probe(root, files, selection=None)
    if evidence.collection_errors:
        file, detail = next(iter(evidence.collection_errors.items()))
        raise MeasurementUnavailableError(f"suite {suite.name} could not collect {file}: {detail}")
    return evidence.tests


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
        raise MeasurementUnavailableError(f"invalid defining test file: {relative!r}")
    return path


def _test_blob(root: Path, name: str) -> tuple[bytes, int]:
    stamp = path_stamp(root, name)
    if stamp is None:
        raise MeasurementUnavailableError(f"defining test file is missing: {name!r}")
    mode, test_bytes = worktree_blob(root, name, stamp[2])
    if mode not in ("100644", "100755") or test_bytes is None:
        raise MeasurementUnavailableError(f"defining test file is not a regular file: {name!r}")
    if path_stamp(root, name) != stamp:
        raise MeasurementUnavailableError(f"defining test file changed during inspection: {name!r}")
    return test_bytes, 0o644 | (stamp[2] & 0o111)


def _overlay(source: Path, target: Path, relative: str) -> None:
    path = _test_path(relative)
    test_bytes, mode = _test_blob(source, relative)
    destination = target / path
    if destination.parent.resolve() != destination.parent:
        raise MeasurementUnavailableError(f"defining test file has a symlinked base parent: {relative!r}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.is_symlink():
        destination.unlink()
    destination.write_bytes(test_bytes)
    destination.chmod(mode)


@dataclass
class _Evidence:
    count: int = 0
    red: list[str] = field(default_factory=list)
    findings: list[dict[str, object]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def record(self, name: str, file: str, outcome: Outcome | None) -> None:
        if outcome in (Outcome.FAILED, Outcome.ERRORED):
            self.red.append(name)
        elif outcome == Outcome.PASSED:
            self.findings.append(_finding(name, file))
        else:
            detail = outcome.value if outcome is not None else "missing result from defining file"
            self.errors.append(f"{name}: {detail}")

    def replay(self, suite: _Suite, root: Path, tests: dict[str, str], files: set[str]) -> None:
        if not tests:
            return
        try:
            evidence = suite.probe(root, files, tests)
        except MeasurementUnavailableError as error:
            self.errors.append(str(error))
            return
        unrelated = evidence.collection_errors.keys() - tests.values()
        for file in sorted(unrelated):
            self.errors.append(f"suite {suite.name} could not start or collect {file}: "
                               f"{evidence.collection_errors[file]}")
        for name, file in tests.items():
            self.record(name, file, _test_outcome(evidence, name, file))

def _test_outcome(replay: SuiteEvidence, name: str, file: str) -> Outcome | None:
    if file in replay.collection_errors:
        return Outcome.ERRORED
    if replay.tests.get(name) == file:
        return replay.outcomes.get(name)
    return None


def _finding(name: str, file: str, commit: str | None = None) -> dict[str, object]:
    return {
        "subject": name, "file": file, "blocking": commit is None,
        **({"status": "exempted", "commit": commit} if commit is not None else {"status": "passed_on_base"}),
    }


@dataclass(frozen=True)
class _Replay:
    suite: _Suite
    tests: dict[str, str]
    files: set[str]


def _discover_new(
    root: Path, base: Path, candidate: list[_Suite], historic: list[_Suite],
) -> list[_Replay]:
    seen: dict[str, set[str]] = {}
    files: dict[str, set[str]] = {}
    for suite in historic:
        adapter = suite.driver.adapter
        discovered = _discover(suite, base, files.setdefault(adapter, set()))
        seen.setdefault(adapter, set()).update(discovered)
    groups = []
    for suite in candidate:
        adapter = suite.driver.adapter
        known = seen.setdefault(adapter, set())
        paths = files.setdefault(adapter, set())
        discovered = _discover(suite, root, paths)
        tests = {name: discovered[name] for name in sorted(discovered.keys() - known)}
        groups.append(_Replay(suite, tests, paths))
        known.update(discovered)
    return groups


def _replay_new(
    root: Path, base: Path, sha: str, groups: list[_Replay], evidence: _Evidence,
) -> None:
    commits = _characterizations(root, sha)
    for group in groups:
        tests = group.tests
        for name in sorted(tests.keys() & commits.keys()):
            evidence.findings.append(_finding(name, tests.pop(name), commits[name]))
    paths = set().union(*(group.tests.values() for group in groups))
    for file in sorted(paths):
        _overlay(root, base, file)
    for group in groups:
        evidence.replay(group.suite, base, group.tests, group.files)


@dataclass(frozen=True)
class _SuitePolicy:
    drivers: dict[str, SuiteDriver]
    adapters: Mapping[str, PolicyAdapter]

    def configured(self, config: Config) -> tuple[list[_Suite], list[str]]:
        suites, unsupported = [], []
        for check in config.checks.values():
            if "tests" not in check.evidence:
                continue
            driver = self.drivers.get(check.adapter)
            if driver is None:
                unsupported.append(check.id)
            else:
                suites.append(_Suite(check.id, driver, check.spec))
        return suites, unsupported


def _measure(root: Path, sha: str, suites: list[_Suite], policy: _SuitePolicy) -> _Evidence:
    evidence = _Evidence()
    if not suites:
        evidence.errors.append("no configured suites with native test IDs")
        return evidence
    try:
        with temporary_directory(prefix="qg-fails-first-") as directory:
            base = Path(directory) / "repo"
            _checkout(root, sha, base)
            historic = _base_suites(base, policy.drivers, policy.adapters)
            groups = _discover_new(root, base, suites, historic)
            evidence.count = sum(len(group.tests) for group in groups)
            if evidence.count:
                _replay_new(root, base, sha, groups, evidence)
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
        "unmeasured_suites": unsupported,
    }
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
    choice = context.base_override or DiffBaseOverride()
    if choice.base is None:
        reason = str(choice.error or "no diff base supplied via --diff-base or QG_DIFF_BASE")
        return not_measured(context.check, start, context.prefix, reason)
    drivers = {
        language.suite.adapter: language.suite
        for language in language_records(context.language_drivers).values() if language.suite is not None
    }
    policy = _SuitePolicy(drivers, ADAPTERS)
    suites, unsupported = policy.configured(context.config)
    sha = choice.base.commit
    evidence = _measure(context.root, sha, suites, policy)
    return _report(context, start, sha, evidence, unsupported)


def _fails_first_spec(_raw: RawTable, _root: Path, _path: Path, _key: str) -> ParsedSpec:
    return ParsedSpec(None, "fails-first/1", ("static",), threshold=0)



ADAPTER = AdapterDescriptor(
    "fails_first",
    (),
    _fails_first_spec,
    _run,
    runs_suite=True,
    location_coverage="partial",
    layer="no_debt",
)
