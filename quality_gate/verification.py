"""The verification-loss adapter: unrun test files, skipped tests, coverage exclusions and suppressions."""
from __future__ import annotations

import sys
import time
from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Protocol, runtime_checkable

from . import module_graph, policy
from .adapter_core import AdapterContext, AdapterDescriptor, ElispTestsSpec, ProfileRule, SourceGap
from .files import read_utf8, select_files, source_languages
from .gate_result import (
    PASS,
    CheckResult,
    RatchetEvidence,
    RatchetRecord,
    finish_ratchet,
    load_check_baseline,
    ratchet_error,
    ratchet_result,
)
from .languages import Suppressions, SuppressionsReader, language_records, registered_languages
from .policy import (
    CheckDef,
    Config,
    GateError,
    ParsedSpec,
    RawTable,
    SubjectPathRule,
    baseline_path,
    string,
    suite_language,
    test_check_dependencies,
)
from .ratchet import BaselineEntry, Domain, Finding, Location
from .runner import Diagnostics, mark_step
from .test_results import suite_driver


@dataclass(frozen=True)
class _VerificationSpec:
    requires: str | None


def _parse_spec(
    raw: RawTable, root: Path, path: Path, full_key: str
) -> ParsedSpec:
    """Validate the verification baseline and required suite evidence from policy."""
    requires: str | None = None
    if "requires" in raw:
        requires = string(raw, "requires", path, f"{full_key}.requires")
    baseline = baseline_path(raw, root, path, full_key)
    return ParsedSpec(
        _VerificationSpec(requires),
        "verification/1",
        (),
        threshold=0,
        baseline=baseline,
        requires=requires,
    )


def _location(relative: str, lines: list[int]) -> str:
    if not lines:
        return relative
    return f"{relative}:{lines[0]}"


def _file_suppression_location(relative: str, directives: list[tuple[int, str]]) -> str:
    if not directives:
        return relative
    line, directive = directives[0]
    return f"{relative}:{line} ({directive})"


def _measure_exclusions(
    relative: str, suppressions: Suppressions
) -> list[Finding]:
    lines, file_suppressions = suppressions
    return [
        Finding(
            f"exclusions:{relative}:noqa",
            len(lines),
            _location(relative, lines),
            locations=tuple(Location(relative, line, line) for line in lines),
            kind="exclusion",
        ),
        Finding(
            f"exclusions:{relative}:file-suppression",
            len(file_suppressions),
            _file_suppression_location(relative, file_suppressions),
            locations=tuple(
                Location(relative, line, line) for line, _ in file_suppressions
            ),
            kind="exclusion",
        ),
    ]


def _skipped_finding(check_id: str, ran: int, skipped: int) -> Finding:
    return Finding(
        f"tests:{check_id}:skipped",
        skipped,
        f"test summary {check_id}",
        measurement={"ran": ran, "skipped": skipped},
        kind="skipped",
    )


@runtime_checkable
class _DeclaredSuite(Protocol):
    @property
    def declared_paths(self) -> tuple[str, ...]:
        """Name the paths the suite's own declaration lists, such as its runner or the suite file it loads."""
        ...


def _suite_files(context: AdapterContext, test_check: CheckDef) -> list[str]:
    """List the test check's suite files in the language its runner runs."""
    language = suite_language(test_check)
    runner = suite_driver(context.language_drivers, language)
    if runner is None or runner.files is None:
        return []
    listed = sorted(set(runner.files(replace(context, check=test_check))))
    kinds = source_languages(context.root, listed, context.config, context.classes)
    return [path for path in listed if kinds[path] == language]


def _reached(context: AdapterContext, files: list[str], seeds: set[str]) -> set[str]:
    """Return the executed files and every suite file they reach through dependency edges."""
    sources = registered_languages(context, files)
    extraction = module_graph.read_graph(context, sources, module_graph.GraphExecution(
        evidence_dir=context.evidence_dir, driver_for=module_graph.edge_driver(context.language_drivers),
    ))
    targets: dict[str, set[str]] = {}
    for edge in extraction.edges:
        targets.setdefault(edge.source, set()).add(edge.target)
    reached = set(seeds)
    pending = list(seeds)
    while pending:
        for target in targets.get(pending.pop(), set()) - reached:
            reached.add(target)
            pending.append(target)
    return reached


def _not_run_findings(
    context: AdapterContext, test_check: CheckDef, sources: frozenset[str],
) -> list[Finding]:
    """Name each suite file that no executed test, dependency edge or suite declaration accounts for."""
    spec = test_check.spec
    assert isinstance(spec, _DeclaredSuite)
    files = _suite_files(context, test_check)
    seeds = sources.intersection(context.inventory_files)
    reached = _reached(context, sorted(seeds.union(files)), set(seeds))
    reached.update(spec.declared_paths)
    return [
        Finding(f"tests:{test_check.id}:not-run:{path}", 1, path, kind="not-run")
        for path in files if path not in reached
    ]


def _suite_sources(context: AdapterContext) -> dict[str, frozenset[str] | None]:
    """Map each passing test check verification reads to its executed test files, or None when unrecorded."""
    spec = context.check.spec
    assert isinstance(spec, _VerificationSpec)
    sources: dict[str, frozenset[str] | None] = {}
    for identifier in test_check_dependencies(spec.requires, context.prior.values()):
        result = context.prior.get(identifier)
        if result is not None and result.outcome == PASS:
            sources[identifier] = result.test_sources
    return sources


def _missing_suite_evidence(
    test_check: CheckDef, sources: frozenset[str] | None, files: list[str],
) -> str | None:
    """Identify the evidence missing from the unrun-test rule for this check, first match wins."""
    spec = test_check.spec
    if isinstance(spec, ElispTestsSpec) and not spec.test_classes:
        return "declared test classes"
    if sources is None:
        return "test source"
    return None if files else "suite file"


def _source_gaps(context: AdapterContext) -> list[SourceGap]:
    """Name each suite whose unrun-test rule cannot be measured."""
    gaps: list[SourceGap] = []
    for identifier, sources in _suite_sources(context).items():
        test_check = context.config.checks[identifier]
        files = _suite_files(context, test_check)
        if driver := _missing_suite_evidence(test_check, sources, files):
            paths = tuple(files) if driver == "test source" else ()
            gaps.append(SourceGap(identifier, suite_language(test_check), paths, driver))
    return gaps


class _CrapExclusions:
    """The union of coverage exclusions from CRAP checks that report excluded lines."""

    def __init__(self) -> None:
        self.files: dict[str, set[int]] = {}

    @classmethod
    def measure(
        cls, config: Config, prior: dict[str, CheckResult]
    ) -> "_CrapExclusions":
        exclusions = cls()
        for check in config.checks.values():
            descriptor = check.descriptor
            if descriptor is None or descriptor.declaration_evidence != "excluded_lines":
                continue
            result = prior.get(check.id)
            if result is None:
                raise GateError(
                    f"no-cover exclusions unreliable: {check.id} did not run"
                )
            exclusions._add(check.id, result)
        return exclusions

    def _add(self, identifier: str, result: CheckResult) -> None:
        if result.excluded_lines is None:
            raise GateError(
                f"no-cover exclusions unreliable: {identifier} reported no "
                "measurement"
            )
        for relative, lines in result.excluded_lines.items():
            self.files.setdefault(relative, set()).update(lines)

    def findings(self) -> list[Finding]:
        findings: list[Finding] = []
        for relative, excluded in self.files.items():
            lines = sorted(excluded)
            findings.append(
                Finding(
                    f"exclusions:{relative}:no-cover",
                    len(lines),
                    _location(relative, lines),
                    locations=tuple(
                        Location(relative, line, line) for line in lines
                    ),
                    kind="exclusion",
                )
            )
        return findings


def _measure_verification(
    root: Path,
    files: Mapping[str, SuppressionsReader],
    test_counts: list[tuple[str, int, int]],
    no_cover: _CrapExclusions,
) -> list[Finding]:
    findings: list[Finding] = no_cover.findings()
    for check_id, ran, skipped in test_counts:
        findings.append(_skipped_finding(check_id, ran, skipped))
    for relative, reader in files.items():
        findings.extend(_measure_exclusions(relative, reader(relative, read_utf8(root, relative))))
    findings.sort(key=lambda item: item.subject)
    return findings


def _recorded_test_counts(
    result: CheckResult,
) -> tuple[int, int] | None:
    if result.tests_ran is None or result.tests_skipped is None:
        return None
    return result.tests_ran, result.tests_skipped


def _missing_test_count(
    identifier: str, result: CheckResult
) -> str | None:
    if _recorded_test_counts(result) is None:
        return (
            f"test counts unreliable: {identifier} recorded no "
            "ran/skipped counts"
        )
    return None


def _count_problem(
    identifier: str, result: CheckResult | None
) -> str | None:
    if result is None:
        return f"test counts unreliable: {identifier} did not run"
    if result.outcome != "pass":
        return f"test counts unreliable: {identifier} did not pass"
    return _missing_test_count(identifier, result)


def _verification_counts(
    check: CheckDef, prior: dict[str, CheckResult]
) -> tuple[list[tuple[str, int, int]] | None, str | None]:
    spec = check.spec
    assert isinstance(spec, _VerificationSpec)
    identifiers = test_check_dependencies(spec.requires, prior.values())
    if not identifiers:
        return None, "no test adapter check to measure"
    counts: list[tuple[str, int, int]] = []
    for identifier in identifiers:
        result = prior.get(identifier)
        problem = _count_problem(identifier, result)
        if problem is not None:
            return None, problem
        assert result is not None
        recorded = _recorded_test_counts(result)
        assert recorded is not None
        counts.append((identifier, *recorded))
    return counts, None


def _verification_findings(
    context: AdapterContext, files: Mapping[str, SuppressionsReader], start: float,
) -> list[Finding] | CheckResult:
    check, prefix, prior = context.check, context.prefix, context.prior
    no_cover = _CrapExclusions.measure(context.config, prior)
    mark_step("verification test counts")
    counts, problem = _verification_counts(check, prior)
    if problem is not None:
        print(f"{prefix}: {problem}", file=sys.stderr)
        return ratchet_result(
            check,
            start,
            "unsupported",
            evidence=RatchetEvidence(diagnostics=Diagnostics(error=problem), reason=problem),
        )
    assert counts is not None
    mark_step("verification analysis")
    findings = _measure_verification(context.root, files, counts, no_cover)
    mark_step("verification test sources")
    for identifier, sources in _suite_sources(context).items():
        test_check = context.config.checks[identifier]
        suite_files = _suite_files(context, test_check)
        if sources is not None and _missing_suite_evidence(test_check, sources, suite_files) is None:
            findings.extend(_not_run_findings(context, test_check, sources))
    findings.sort(key=lambda item: item.subject)
    return findings


def _verification_baseline(check: CheckDef, findings: list[Finding]) -> list[BaselineEntry]:
    """Load exemptions while keeping unrun test files ineligible for baseline coverage."""
    required = {finding.subject for finding in findings if finding.kind == "not-run"}
    return [entry for entry in load_check_baseline(check) if entry.subject not in required]


def _verification_ratchet(
    context: AdapterContext,
    findings: list[Finding],
    readers: Mapping[str, SuppressionsReader],
    start: float,
) -> CheckResult:
    check, prefix = context.check, context.prefix
    mark_step("baseline loading")
    entries = _verification_baseline(check, findings)
    mark_step("verification domain analysis")
    reader_languages = ", ".join(name.capitalize() for name in sorted(readers)) or "source"
    domain = Domain.of_subjects(
        [finding.subject for finding in findings],
        f"the measured {reader_languages} files and test checks",
    )
    return finish_ratchet(
        check,
        prefix,
        start,
        f"{len(findings)} subjects within baseline",
        record=RatchetRecord(
            findings=findings,
            entries=entries,
            domain=domain,
        ),
    )


def _suppression_readers(context: AdapterContext) -> dict[str, SuppressionsReader]:
    return {
        name: record.suppressions
        for name, record in language_records(context.language_drivers).items()
        if record.suppressions is not None
    }


def _run_verification(context: AdapterContext) -> CheckResult:
    """Compare skipped tests, unrun test files and measured source exemptions with their accepted bounds."""
    root, config, check = context.root, context.config, context.check
    start = time.monotonic()
    mark_step("file selection")
    selected, _names = select_files(config, check, context.files, context.classes)
    mark_step("suppression file selection")
    try:
        languages = source_languages(root, selected, config, context.classes)
        readers = _suppression_readers(context)
        files = {
            path: readers[language] for path, language in languages.items()
            if language is not None and language in readers
        }
        findings = _verification_findings(context, files, start)
        if isinstance(findings, CheckResult):
            return findings
        return _verification_ratchet(context, findings, readers, start)
    except GateError as error:
        return ratchet_error(check, start, context.prefix, error)


ADAPTER = AdapterDescriptor(
    "verification",
    ("requires", "baseline"),
    _parse_spec,
    _run_verification,
    location_coverage="partial",
    default_direction="max",
    requires_tests=True,
    runs_suite=False,
    measures="tree",
    profile_rule=ProfileRule(0, required=True, coverage_priority=28, driver="suppressions"),
    layer=policy.DETAIL_LAYER,
    subject_path_rule=SubjectPathRule.EXCLUSIONS_FILE,
    declared_after="excluded_lines",
    declaration_order_reason=(
        "verification counts the exclusions of every CRAP check, so it must come after them"
    ),
    source_gaps=_source_gaps,
)
