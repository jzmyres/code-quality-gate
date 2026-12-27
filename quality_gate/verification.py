"""The verification-loss adapter: unrun test files, skipped tests, coverage exclusions and suppressions."""
from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from functools import partial
from pathlib import Path
from . import module_graph
from .guidance import AdapterGuidance
from .adapter_core import (
    AdapterContext, AdapterDescriptor, ProfileRule, SourceGap, CatalogRule, run_readers, skip_language,
)
from .crap_evidence import EXCLUDED_LINES
from .files import InventoryClasses, Repository, partition_languages, select_files
from .graph_evidence import DependencyGraph, Direction
from .gate_result import CheckOutcome, CheckResult, CheckRun
from .languages import Languages, Suppressions, SuppressionsReader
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
        evidence_dir=context.evidence_dir, drivers=context.language_drivers,
    ))
    return DependencyGraph(extraction.edges).reachable(seeds, Direction.FORWARD)


def _not_run_findings(test_check: CheckDef, files: list[str], excused: set[str]) -> list[Finding]:
    """Name each suite file that no suite accounts for or sets aside."""
    return [
        Finding(
            f"tests:{test_check.id}:not-run:{path}", 1, path, kind="not-run",
            rule=f"{ADAPTER.name}/not-run",
        )
        for path in files if path not in excused
    ]


def _suite_coverage(context: AdapterContext) -> tuple[dict[str, list[str]], set[str]]:
    """Compute reachability once from all passing suites and their declared tests."""
    inventory = context.inventory_files
    measured: dict[str, list[str]] = {}
    accounted: set[str] = set()
    omitted: set[str] = set()
    for identifier, result in _passing_suites(context).items():
        check = context.config.checks[identifier]
        files = _suite_files(context, check)
        if result.test_selection is not None:
            omitted.update(set(files).difference(result.test_selection))
        if _missing_suite_evidence(result, files) is not None:
            continue
        measured[identifier] = files
        assert isinstance(check.spec, DeclaredSuite)
        accounted.update(check.spec.declared_paths)
        if result.test_sources is not None:
            accounted.update(result.test_sources)
    if measured:
        accounted.intersection_update(inventory)
        files = sorted(accounted.union(*measured.values()))
        omitted.update(_reached(context, files, accounted))
    return measured, omitted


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


def _reports_exclusions(check: CheckDef) -> bool:
    return check.descriptor is not None and check.descriptor.declaration_evidence == EXCLUDED_LINES


class _CrapExclusions:
    """The union of coverage exclusions from CRAP checks that report excluded lines."""

    def __init__(self) -> None:
        self.files: dict[str, set[int]] = {}

    @classmethod
    def measure(
        cls, context: AdapterContext
    ) -> "_CrapExclusions":
        exclusions = cls()
        for identifier in context.check.required:
            check = context.config.checks[identifier]
            if not _reports_exclusions(check):
                continue
            result = context.prior.get(check.id)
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


def _verification_findings(
    context: AdapterContext, run: CheckRun, exemptions: list[Finding],
) -> list[Finding] | CheckResult:
    prior = context.prior
    no_cover = _CrapExclusions.measure(context)
    CheckDeadline.mark("verification test counts")
    identifiers = _read_suites(prior)
    if not identifiers:
        reason = "no test adapter check to measure"
        return run.measured("unsupported", diagnostics=Diagnostics(error=reason), reason=reason)
    skipped_findings = []
    for identifier in identifiers:
        result = prior.get(identifier)
        problem = _count_problem(identifier, result)
        if problem is not None:
            return run.measured(
                "unsupported", diagnostics=Diagnostics(error=problem), reason=problem,
            )
        assert result is not None
        recorded = _recorded_test_counts(result)
        assert recorded is not None
        ran, skipped = recorded
        skipped_findings.append(Finding(
            f"tests:{identifier}:skipped",
            skipped,
            f"test summary {identifier}",
            measurement={"ran": ran, "skipped": skipped},
            kind="skipped",
            rule=f"{ADAPTER.name}/skipped",
        ))
    CheckDeadline.mark("verification analysis")
    findings = no_cover.findings() + skipped_findings + exemptions
    CheckDeadline.mark("verification test sources")
    measured, excused = _suite_coverage(context)
    for identifier, suite_files in measured.items():
        findings.extend(_not_run_findings(context.config.checks[identifier], suite_files, excused))
    findings.sort(key=lambda item: item.subject)
    return findings


def _source_exemptions(
    context: AdapterContext, selected: list[str], scanned: frozenset[str],
) -> list[Finding]:
    files = [path for path in selected if path not in scanned]
    findings = []
    reader_for: Callable[[str | None], SuppressionsReader] = Languages(
        context.language_drivers,
    ).reader("suppressions")
    for relative, directives in run_readers(
        partition_languages(context.registered_languages(files)), reader_for,
        lambda _language, reader, paths: reader(context.root, paths),
        missing=skip_language,
    ):
        findings.extend(_measure_exclusions(relative, directives))
    return findings


def _run_verification(
    context: AdapterContext, *, scanned: frozenset[str] = frozenset(),
    exemptions: list[Finding] | None = None,
) -> CheckResult:
    """Compare skipped tests, unrun test files and measured source exemptions with their accepted bounds."""
    run = CheckRun(context.check, context.prefix)
    CheckDeadline.mark("file selection")
    selected, _names = select_files(
        context.config, context.check, context.files, context.classes, context.language_drivers,
    )
    try:
        if exemptions is None:
            exemptions = _config_ignore_findings(context.root, context.config)
        exemptions.extend(_source_exemptions(context, selected, scanned))
        if context.pending:
            context.continuations[context.check.id] = partial(
                _run_verification, scanned=frozenset(selected), exemptions=exemptions,
            )
        findings = _verification_findings(context, run, exemptions)
        if isinstance(findings, CheckResult):
            return findings
        return run.judge(findings, f"{len(findings)} subjects measured")
    except (GateError, OSError, ValueError) as error:
        return run.failed(error)


def _prerequisites(earlier: list[CheckDef]) -> tuple[str, ...]:
    return (
        *(check.id for check in earlier if check.produces_tests),
        *(check.id for check in earlier if _reports_exclusions(check)),
    )


ADAPTER = AdapterDescriptor(
    "verification",
    (),
    _parse_spec,
    _run_verification,
    location_coverage="partial",
    prerequisites=_prerequisites,
    suite_evidence=True,
    runs_suite=False,
    judges_tests=True,
    judges_non_code=False,
    measures="tree",
    profile_rule=ProfileRule(0, required=True, coverage_priority=28, driver="suppressions"),
    layer=Layer.DETAIL,
    declared_after=(EXCLUDED_LINES, "tests"),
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
        limits=(
            'Only Python CRAP supplies excluded-line evidence.',
            'A missing or unmatched suite summary leaves counts unmeasured and makes '
            'verification unsupported, regardless of file selection.',
            'Without per-test results, the suite declaration supplies the known test paths.',
            'A passing suite can account for a file through a dependency edge. That does '
            'not establish which cases in the file ran.',
            'Preflight leaves test files outside the selection out of the not-run rule.',
            'A suite whose executed tests do not all name their defining file is not measured.',
            'A passing test check whose suite files name no test-flagged file is not measured.',
            'Matching text inside a string does not count as a suppression directive.',
            "A test defined outside the suite's test files produces no not-run finding.",
            'A missing input is never treated as a value, so an unmeasured suite never passes '
            'the not-run rule.',
        ),
    ),
    rules=CatalogRule.catalog(
        ("python", "lisp", "bash"),
        "noqa", "file-suppression", "no-cover", "config-ignore", "skipped", "not-run",
    ),
)
