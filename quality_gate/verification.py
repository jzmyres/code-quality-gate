"""The verification-loss adapter: unrun test files, skipped tests, coverage exclusions and suppressions."""
from __future__ import annotations

import sys
from collections.abc import Iterable, Iterator, Mapping
from pathlib import Path
from . import module_graph
from .guidance import AdapterGuidance
from .adapter_core import AdapterContext, AdapterDescriptor, ProfileRule, SourceGap, CatalogRule
from .files import InventoryClasses, Repository, partition_languages, select_files
from .graph_evidence import DependencyGraph, Direction
from .gate_result import CheckOutcome, CheckResult, CheckRun
from .languages import Languages, Suppressions
from .lint import LintSpec, RUFF_IGNORE_SETTINGS
from .policy import (
    CheckDef, Config, ConfigDocument, DeclaredSuite, GateError, Layer, ParsedSpec, RawTable,
)
from .thresholds import Finding, Location
from .runner import Diagnostics, CheckDeadline
from .test_results import SuiteDriver


def _parse_spec(
    raw: RawTable, root: Path, path: Path, full_key: str
) -> ParsedSpec:
    """Declare verification evidence and its fixed zero threshold."""
    return ParsedSpec(None, "verification/1", (), threshold=0)


def _location(relative: str, lines: list[int]) -> str:
    if not lines:
        return relative
    return f"{relative}:{lines[0]}"


def _measure_exclusions(
    relative: str, suppressions: Suppressions
) -> list[Finding]:
    lines, file_suppressions = suppressions
    if file_suppressions:
        line, directive = file_suppressions[0]
        suppression_location = f"{relative}:{line} ({directive})"
    else:
        suppression_location = relative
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
            suppression_location,
            locations=tuple(
                Location(relative, line, line) for line, _ in file_suppressions
            ),
            kind="exclusion",
            rule=f"{ADAPTER.name}/file-suppression",
        ),
    ]


def _suite_files(context: AdapterContext, test_check: CheckDef) -> list[str]:
    """List the suite's test files in its runner language and those its declaration names."""
    spec = test_check.spec
    declared_paths = spec.declared_paths if isinstance(spec, DeclaredSuite) else ()
    files: list[str] = []
    language = test_check.suite_language
    if language is not None and SuiteDriver.declared(context.language_drivers, language) is not None:
        files = context.test_files(language)
    declared: set[str] = set(declared_paths).intersection(context.inventory_files)
    named = [path for path in declared if InventoryClasses.is_test(context.classes.get(path))]
    return sorted(set(files).union(named))


def _reached(context: AdapterContext, files: list[str], seeds: set[str]) -> set[str]:
    """Return the executed files and every suite file they reach through dependency edges."""
    sources = context.registered_languages(files)
    extraction = module_graph.read_graph(context, sources, module_graph.GraphExecution(
        evidence_dir=context.evidence_dir, driver_for=module_graph.edge_driver(context.language_drivers),
    ))
    return DependencyGraph(extraction.edges).reachable(seeds, Direction.FORWARD)


def _not_run_findings(
    test_check: CheckDef, files: list[str], selection: frozenset[str] | None, reached: set[str],
) -> list[Finding]:
    """Name each suite file that no executed test, dependency edge or suite declaration accounts for."""
    candidates = files if selection is None else [path for path in files if path in selection]
    return [
        Finding(
            f"tests:{test_check.id}:not-run:{path}", 1, path, kind="not-run",
            rule=f"{ADAPTER.name}/not-run",
        )
        for path in candidates if path not in reached
    ]


def _measured_suites(context: AdapterContext) -> list[tuple[CheckDef, list[str], CheckResult]]:
    """Collect each passing suite that has enough evidence for the unrun-test rule."""
    measured: list[tuple[CheckDef, list[str], CheckResult]] = []
    for identifier, result in _passing_suites(context).items():
        test_check = context.config.checks[identifier]
        suite_files = _suite_files(context, test_check)
        if _missing_suite_evidence(result, suite_files) is None:
            measured.append((test_check, suite_files, result))
    return measured


def _suite_not_run_findings(context: AdapterContext) -> list[Finding]:
    """Report every suite file that no passing suite executes, reaches or declares."""
    measured = _measured_suites(context)
    if not measured:
        return []
    inventory = context.inventory_files
    seeds: set[str] = set()
    declared: set[str] = set()
    files: set[str] = set()
    for test_check, suite_files, result in measured:
        sources = result.test_sources if result.test_sources is not None else frozenset()
        seeds.update(sources.intersection(inventory))
        spec = test_check.spec
        assert isinstance(spec, DeclaredSuite)
        declared.update(set(spec.declared_paths).intersection(inventory))
        files.update(suite_files)
    accounted = seeds | declared
    reached = _reached(context, sorted(accounted | files), accounted)
    return [
        finding
        for test_check, suite_files, result in measured
        for finding in _not_run_findings(test_check, suite_files, result.test_selection, reached)
    ]


def _read_suites(prior: Mapping[str, CheckResult]) -> list[str]:
    """Name every check that already ran and produced tests."""
    return [identifier for identifier, result in prior.items() if "tests" in result.evidence]


def _passing_suites(context: AdapterContext) -> dict[str, CheckResult]:
    """Map each passing test check to its result."""
    return {
        identifier: context.prior[identifier]
        for identifier in _read_suites(context.prior)
        if context.prior[identifier].outcome == CheckOutcome.PASS
    }


def _missing_suite_evidence(result: CheckResult, files: list[str]) -> str | None:
    """Identify the evidence missing from the unrun-test rule for this suite, first match wins."""
    if result.test_records and result.test_sources is None:
        return "test source"
    return None if files else "suite file"


def _source_gaps(context: AdapterContext) -> list[SourceGap]:
    """Name each suite whose unrun-test rule cannot be measured."""
    gaps: list[SourceGap] = []
    for identifier, result in _passing_suites(context).items():
        test_check = context.config.checks[identifier]
        files = _suite_files(context, test_check)
        if driver := _missing_suite_evidence(result, files):
            paths = tuple(files) if driver == "test source" else ()
            gaps.append(SourceGap(identifier, test_check.suite_language, paths, driver))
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
        if result.outcome == CheckOutcome.NOT_APPLICABLE:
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


def _ruff_items[Value](value: Value) -> list[str]:
    items = ["true"] if value is True else value
    return [item for item in items if isinstance(item, str)] if isinstance(items, list) else []


def _ruff_entries[Value](value: Value) -> list[str]:
    """Name each entry of an exempting setting: a list item, a nested table's entry or an enabled flag."""
    if isinstance(value, dict):
        return [f"{name}:{entry}" for name, nested in value.items() for entry in _ruff_entries(nested)]
    return _ruff_items(value)


def _ruff_ignores(root: Path, name: str) -> Iterator[str]:
    content = Repository(root).read_input(name)
    if content is None:
        return
    settings = ConfigDocument(name, content).ruff_settings()
    for table in (settings, settings.get("lint")):
        if isinstance(table, dict):
            for key in RUFF_IGNORE_SETTINGS:
                yield from (f"{key}:{entry}" for entry in _ruff_entries(table.get(key)))


def _config_ignore_findings(root: Path, config: Config) -> list[Finding]:
    """Count each Ruff config ignore of every lint check in the loaded policy."""
    names = (check.spec.ruff_path for check in config.checks.values() if isinstance(check.spec, LintSpec))
    ignores = {(name, ignore) for name in dict.fromkeys(names) for ignore in _ruff_ignores(root, name)}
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
        findings.append(Finding(
            f"tests:{check_id}:skipped",
            skipped,
            f"test summary {check_id}",
            measurement={"ran": ran, "skipped": skipped},
            kind="skipped",
            rule=f"{ADAPTER.name}/skipped",
        ))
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


def _count_problem(
    identifier: str, result: CheckResult | None
) -> str | None:
    if result is None:
        return f"test counts unreliable: {identifier} did not run"
    if result.outcome != "pass":
        return f"test counts unreliable: {identifier} did not pass"
    if _recorded_test_counts(result) is None:
        return (
            f"test counts unreliable: {identifier} recorded no "
            "ran/skipped counts"
        )
    return None


def _verification_counts(
    prior: dict[str, CheckResult]
) -> tuple[list[tuple[str, int, int]] | None, str | None]:
    identifiers = _read_suites(prior)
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
    records = Languages(context.language_drivers)
    for language, paths in partition_languages(context.registered_languages(files)).items():
        reader = records[language].suppressions
        if reader is not None:
            yield from reader(context.root, paths)


def _verification_findings(
    context: AdapterContext, files: list[str], run: CheckRun,
) -> list[Finding] | CheckResult:
    prefix, prior = context.prefix, context.prior
    no_cover = _CrapExclusions.measure(context.config, prior)
    CheckDeadline.mark("verification test counts")
    counts, problem = _verification_counts(prior)
    if problem is not None:
        print(f"{prefix}: {problem}", file=sys.stderr)
        return run.measured("unsupported", diagnostics=Diagnostics(error=problem), reason=problem)
    assert counts is not None
    CheckDeadline.mark("verification analysis")
    findings = _measure_verification(_suppressions(context, files), counts, no_cover)
    findings.extend(_config_ignore_findings(context.root, context.config))
    CheckDeadline.mark("verification test sources")
    findings.extend(_suite_not_run_findings(context))
    findings.sort(key=lambda item: item.subject)
    return findings


def _run_verification(context: AdapterContext) -> CheckResult:
    """Compare skipped tests, unrun test files and measured source exemptions with their accepted bounds."""
    run = CheckRun(context.check, context.prefix)
    CheckDeadline.mark("file selection")
    selected, _names = select_files(
        context.config, context.check, context.files, context.classes, context.language_drivers,
    )
    try:
        findings = _verification_findings(context, selected, run)
        if isinstance(findings, CheckResult):
            return findings
        return run.judge(findings, f"{len(findings)} subjects measured")
    except (GateError, OSError, ValueError) as error:
        return run.failed(error)


ADAPTER = AdapterDescriptor(
    "verification",
    (),
    _parse_spec,
    _run_verification,
    location_coverage="partial",
    requires_tests=True,
    runs_suite=False,
    judges_tests=True,
    judges_non_code=False,
    measures="tree",
    profile_rule=ProfileRule(0, required=True, coverage_priority=28, driver="suppressions"),
    layer=Layer.DETAIL,
    declared_after=("excluded_lines", "tests"),
    can_skip_empty_selection=lambda _context: False,
    declaration_order_reason=(
        "verification counts the exclusions of every CRAP check, so it must come after them, "
        "and it asks the test files of every tests check, so every tests check must come before it"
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
    rules=CatalogRule.catalog(
        ("python", "lisp", "bash"),
        "noqa", "file-suppression", "no-cover", "config-ignore", "skipped", "not-run",
    ),
)
