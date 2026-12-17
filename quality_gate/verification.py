"""The verification-loss adapter: unrun test files, skipped tests, coverage exclusions and suppressions."""
from __future__ import annotations

import sys
import time
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, runtime_checkable

from . import module_graph, policy
from .guidance import AdapterGuidance
from .adapter_core import AdapterContext, AdapterDescriptor, ProfileRule, SourceGap
from .adapter_core import CatalogRule
from .files import partition_languages, ruff_exemptions, select_files
from .graph_evidence import DependencyGraph, Direction
from .gate_result import (
    NOT_APPLICABLE,
    PASS,
    CheckResult,
    RatchetEvidence,
    RatchetRecord,
    finish_ratchet,
    ratchet_error,
    ratchet_result,
)
from .languages import Suppressions, language_records, registered_languages, test_files
from .policy import (
    CheckDef,
    Config,
    GateError,
    ParsedSpec,
    RawTable,
    string,
    suite_language,
    test_check_dependencies,
)
from .ratchet import Finding, Location
from .runner import Diagnostics, mark_step
from .test_results import suite_driver


@dataclass(frozen=True)
class _VerificationSpec:
    requires: str | None


def _parse_spec(
    raw: RawTable, root: Path, path: Path, full_key: str
) -> ParsedSpec:
    """Validate the required suite evidence from policy."""
    requires: str | None = None
    if "requires" in raw:
        requires = string(raw, "requires", path, f"{full_key}.requires")
    return ParsedSpec(
        _VerificationSpec(requires),
        "verification/1",
        (),
        threshold=0,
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
            rule=f"{ADAPTER.name}/noqa",
        ),
        Finding(
            f"exclusions:{relative}:file-suppression",
            len(file_suppressions),
            _file_suppression_location(relative, file_suppressions),
            locations=tuple(
                Location(relative, line, line) for line, _ in file_suppressions
            ),
            kind="exclusion",
            rule=f"{ADAPTER.name}/file-suppression",
        ),
    ]


def _skipped_finding(check_id: str, ran: int, skipped: int) -> Finding:
    return Finding(
        f"tests:{check_id}:skipped",
        skipped,
        f"test summary {check_id}",
        measurement={"ran": ran, "skipped": skipped},
        kind="skipped",
        rule=f"{ADAPTER.name}/skipped",
    )


@runtime_checkable
class _DeclaredSuite(Protocol):
    @property
    def declared_paths(self) -> tuple[str, ...]:
        """Name the paths the suite's own declaration lists, such as its runner or the suite file it loads."""
        ...


def _suite_files(context: AdapterContext, test_check: CheckDef) -> list[str]:
    """List the test-flagged files in the language the test check's runner runs."""
    language = suite_language(test_check)
    if language is None or suite_driver(context.language_drivers, language) is None:
        return []
    return test_files(context, language)


def _reached(context: AdapterContext, files: list[str], seeds: set[str]) -> set[str]:
    """Return the executed files and every suite file they reach through dependency edges."""
    sources = registered_languages(context, files)
    extraction = module_graph.read_graph(context, sources, module_graph.GraphExecution(
        evidence_dir=context.evidence_dir, driver_for=module_graph.edge_driver(context.language_drivers),
    ))
    return DependencyGraph(extraction.edges).reachable(seeds, Direction.FORWARD)


def _not_run_findings(
    context: AdapterContext, test_check: CheckDef, sources: frozenset[str],
    selection: frozenset[str] | None,
) -> list[Finding]:
    """Name each suite file that no executed test, dependency edge or suite declaration accounts for."""
    spec = test_check.spec
    assert isinstance(spec, _DeclaredSuite)
    files = _suite_files(context, test_check)
    candidates = files if selection is None else [path for path in files if path in selection]
    seeds = sources.intersection(context.inventory_files)
    declared = set(spec.declared_paths).intersection(context.inventory_files)
    reached = _reached(context, sorted(seeds.union(files).union(declared)), seeds.union(declared))
    return [
        Finding(
            f"tests:{test_check.id}:not-run:{path}", 1, path, kind="not-run",
            rule=f"{ADAPTER.name}/not-run",
        )
        for path in candidates if path not in reached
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


def _missing_suite_evidence(sources: frozenset[str] | None, files: list[str]) -> str | None:
    """Identify the evidence missing from the unrun-test rule for this check, first match wins."""
    if sources is None:
        return "test source"
    return None if files else "suite file"


def _source_gaps(context: AdapterContext) -> list[SourceGap]:
    """Name each suite whose unrun-test rule cannot be measured."""
    gaps: list[SourceGap] = []
    for identifier, sources in _suite_sources(context).items():
        test_check = context.config.checks[identifier]
        files = _suite_files(context, test_check)
        if driver := _missing_suite_evidence(sources, files):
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
        if result.outcome == NOT_APPLICABLE:
            return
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
                    rule=f"{ADAPTER.name}/no-cover",
                )
            )
        return findings


_COUNTED_CONFIG_IGNORES = frozenset({
    "ignore", "extend-ignore", "per-file-ignores", "extend-per-file-ignores",
})


def _config_ignore_findings(root: Path, config: Config) -> list[Finding]:
    """Count each Ruff config ignore of every lint check in the loaded policy."""
    ignores = {
        (name, f"{setting.removeprefix('lint.')}:{entry}")
        for check in config.checks.values()
        for name, setting, entry in ruff_exemptions(root, check)
        if setting.removeprefix("lint.") in _COUNTED_CONFIG_IGNORES
    }
    return [
        Finding(
            f"exclusions:{name}:config-ignore:{ignore}", 1, name, kind="exclusion",
            rule=f"{ADAPTER.name}/config-ignore",
        )
        for name, ignore in sorted(ignores)
    ]


def _measure_verification(
    suppressions: Iterable[tuple[str, Suppressions]],
    test_counts: list[tuple[str, int, int]],
    no_cover: _CrapExclusions,
) -> list[Finding]:
    findings: list[Finding] = no_cover.findings()
    for check_id, ran, skipped in test_counts:
        findings.append(_skipped_finding(check_id, ran, skipped))
    for relative, directives in suppressions:
        findings.extend(_measure_exclusions(relative, directives))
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


def _suppressions(context: AdapterContext, files: list[str]) -> Iterator[tuple[str, Suppressions]]:
    """Read the suppressions of every selected file whose language has a reader."""
    records = language_records(context.language_drivers)
    for language, paths in partition_languages(registered_languages(context, files)).items():
        reader = records[language].suppressions
        if reader is not None:
            yield from reader(context.root, paths)


def _verification_findings(
    context: AdapterContext, files: list[str], start: float,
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
    findings = _measure_verification(_suppressions(context, files), counts, no_cover)
    findings.extend(_config_ignore_findings(context.root, context.config))
    mark_step("verification test sources")
    for identifier, sources in _suite_sources(context).items():
        test_check = context.config.checks[identifier]
        suite_files = _suite_files(context, test_check)
        if sources is not None and _missing_suite_evidence(sources, suite_files) is None:
            result = context.prior[identifier]
            findings.extend(_not_run_findings(context, test_check, sources, result.test_selection))
    findings.sort(key=lambda item: item.subject)
    return findings


def _verification_ratchet(
    context: AdapterContext,
    findings: list[Finding],
    start: float,
) -> CheckResult:
    check, prefix = context.check, context.prefix
    return finish_ratchet(
        check,
        prefix,
        start,
        f"{len(findings)} subjects measured",
        record=RatchetRecord(
            findings=findings,
        ),
    )


def _run_verification(context: AdapterContext) -> CheckResult:
    """Compare skipped tests, unrun test files and measured source exemptions with their accepted bounds."""
    check = context.check
    start = time.monotonic()
    mark_step("file selection")
    selected, _names = select_files(
        context.config, check, context.files, context.classes, context.language_drivers,
    )
    try:
        findings = _verification_findings(context, selected, start)
        if isinstance(findings, CheckResult):
            return findings
        return _verification_ratchet(context, findings, start)
    except (GateError, OSError, ValueError) as error:
        return ratchet_error(check, start, context.prefix, error)


ADAPTER = AdapterDescriptor(
    "verification",
    ("requires",),
    _parse_spec,
    _run_verification,
    location_coverage="partial",
    requires_tests=True,
    runs_suite=False,
    judges_tests=True,
    judges_non_code=False,
    measures="tree",
    profile_rule=ProfileRule(0, required=True, coverage_priority=28, driver="suppressions"),
    layer=policy.DETAIL_LAYER,
    declared_after="excluded_lines",
    can_skip_empty_selection=lambda _context: False,
    declaration_order_reason=(
        "verification counts the exclusions of every CRAP check, so it must come after them"
    ),
    source_gaps=_source_gaps,
    guidance=AdapterGuidance(
        principle=(
            "Every documented guarantee needs a test that executes the relevant surface and asserts "
            "the behavior."
        ),
        fixes=(
            "Delete an obsolete guarantee along with the behavior it described.",
            "Exercise the real interface and assert both the promised result and the failure path.",
            "Show that the new or altered test fails on the original defect.",
        ),
        refused=(
            "Searching for text or implementation details in place of executing the surface.",
            "Claiming a guarantee backed only by a test that would also pass on the defect.",
        ),
    ),
    rules=(
        CatalogRule('noqa', ('python', 'lisp', 'bash')), CatalogRule('file-suppression', ('python', 'lisp', 'bash')), CatalogRule('no-cover', ('python', 'lisp', 'bash')), CatalogRule('config-ignore', ('python', 'lisp', 'bash')), CatalogRule('skipped', ('python', 'lisp', 'bash')), CatalogRule('not-run', ('python', 'lisp', 'bash')),
    ),
)
