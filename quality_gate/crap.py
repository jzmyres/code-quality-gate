"""Score CRAP from language-specific complexity and coverage measurements."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from functools import partial
from pathlib import Path

from . import adapter_core, history, languages
from .guidance import AdapterGuidance
from .adapter_core import (
    AdapterContext, AdapterDescriptor, CatalogRule, LanguageRegistry, ProfileRule, adapter_selection,
)
from .crap_evidence import (
    CrapDriver, CrapFacts, CrapUnavailableError,
)
from .crap_score import judge_scores as judge_scores
from .crap_score import report as report
from .crap_score import score as score
from .files import selection_classes
from .gate_result import CheckResult, CheckRun, PendingSubject, ResultField, measurement_payload
from .policy import CheckDef, GateError, Layer, ParsedSpec, PolicyTable, RawTable, UnsupportedError
from .runner import Diagnostics, ExecutionOutcome

DEFAULT_CRAP_THRESHOLD = 6
_NO_SUBJECTS = "no subjects measured by the required suite"


def _parse(
    raw: RawTable, root: Path, path: Path, key: str, *, drivers: Mapping[str, AdapterDescriptor],
) -> ParsedSpec:
    table = PolicyTable(raw, path, key)
    language, fields = table.language(drivers, kind="CRAP language")
    fields.check_keys(())
    driver = drivers[language]
    assert driver.metric_version is not None
    return ParsedSpec(
        None,
        driver.metric_version,
        ("crap",),
        threshold=DEFAULT_CRAP_THRESHOLD,
        descriptor=driver,
    )


def _with_language(
    _descriptor: AdapterDescriptor, language: str, *, drivers: Mapping[str, AdapterDescriptor],
) -> AdapterDescriptor:
    return drivers[language]


def _unavailable_result(run: CheckRun, error: CrapUnavailableError) -> CheckResult:
    reason = str(error)
    return run.measured(
        "fail" if ExecutionOutcome.from_execution(error.execution).budget else "unsupported",
        execution=error.execution, diagnostics=error.diagnostics or Diagnostics(error=reason),
        reason=reason,
    )


def _measure(
    context: AdapterContext, run: CheckRun, driver: CrapDriver, selected: list[str], prior: CrapFacts | None,
) -> CrapFacts | CheckResult:
    try:
        if prior is None:
            return driver.measure(context, selected)
        return prior.complete(context, driver, selected)
    except CrapUnavailableError as error:
        return _unavailable_result(run, error)
    except UnsupportedError as error:
        return _unavailable_result(run, CrapUnavailableError(str(error)))
    except (GateError, OSError, ValueError, KeyError, RecursionError) as error:
        return run.failed(error)


def _duplicate_failures(records: list[adapter_core.Measurement]) -> list[str]:
    first: dict[str, adapter_core.Measurement] = {}
    failures: list[str] = []
    for record in records:
        earlier = first.setdefault(record.identity, record)
        if earlier is not record:
            failures.append(
                f"duplicate function identity {record.identity}: {earlier.path}:{earlier.start_line} "
                f"and {record.path}:{record.start_line}",
            )
    return failures


def _coverage_can_pass(row: adapter_core.Measurement, threshold: float) -> bool:
    own_hits = row.hits if row.own_hits is None else row.own_hits
    value = row.cc**2 * (1 - row.hits / row.points)**3 + row.cc
    return (row.requires_execution and own_hits == 0) or value > threshold


def _record_is_open(row: adapter_core.Measurement, threshold: float) -> bool:
    if row.points == 0 or row.cc > threshold or row.hits == row.points:
        return False
    return _coverage_can_pass(row, threshold)


def _partition_settled(
    context: AdapterContext, records: list[adapter_core.Measurement],
) -> tuple[list[adapter_core.Measurement], list[adapter_core.Measurement]]:
    if not context.partial_coverage:
        return records, []
    threshold = context.check.threshold
    assert threshold is not None
    settled: list[adapter_core.Measurement] = []
    open_records: list[adapter_core.Measurement] = []
    for row in records:
        (open_records if _record_is_open(row, threshold) else settled).append(row)
    return settled, open_records


def _judge(
    context: AdapterContext, run: CheckRun, selected: list[str], facts: CrapFacts,
) -> tuple[CheckResult, list[adapter_core.Measurement]]:
    records = facts.records
    outside: list[str] = []
    if change := history.Change.read(context, records):
        records, outside = change.partition(
            records, lambda row: change.touches(row.path, row.start_line, row.end_line),
            lambda row: row.identity,
        )
    records, open_records = _partition_settled(context, records)
    scores = score(records, message=context.selection_note)
    language = languages.Languages(context.language_drivers)[str(context.check.crap_language)]
    document = report(scores.findings, language.private_name, outside=tuple(outside))
    document["unmeasured"] = [
        {"path": item.path, "reason": item.reason} for item in facts.unmeasured_files
    ]
    measurement = measurement_payload(document)
    if selected and not facts.records and not context.changed_only:
        result = _unavailable_result(run, CrapUnavailableError(_NO_SUBJECTS))
        result.measurement = measurement
        return result, []
    return judge_scores(run, scores, ("functions", "function"), measurement), open_records


def _pending_subjects(
    context: AdapterContext, facts: CrapFacts, open_records: list[adapter_core.Measurement],
) -> list[PendingSubject]:
    language = context.check.crap_language
    detail = context.selection_note or "remaining tests have not run"
    return [
        *(PendingSubject(
            subject=row.identity,
            location=(
                f"{row.path}:{row.start_line}"
                if row.reporting.line_only else f"{row.path}:{row.start_line}-{row.end_line}"
            ),
            reason=f"incomplete coverage ({detail})", language=language, paths=(row.path,),
        ) for row in open_records),
        *(PendingSubject(
            subject=item.path, location=item.path, reason=item.reason,
            language=language, paths=(item.path,),
        ) for item in facts.unmeasured_files),
    ]


def _record_pending(
    context: AdapterContext, result: CheckResult, facts: CrapFacts,
    open_records: list[adapter_core.Measurement],
) -> None:
    if not context.partial_coverage:
        return
    for pending in _pending_subjects(context, facts, open_records):
        result.record_pending(pending)
    if open_records and result.is_satisfied():
        result.summary = f"{result.summary}; {len(open_records)} no verdict yet"


def _finish(
    context: AdapterContext, run: CheckRun, selected: list[str], facts: CrapFacts,
) -> CheckResult:
    if context.pending:
        context.continuations[context.check.id] = partial(_run, prior=_covered_files(facts))
    if rejected := [*facts.failures, *_duplicate_failures(facts.records)]:
        return run.rejected(rejected)
    result, open_records = _judge(context, run, selected, facts)
    for item in facts.unmeasured_files:
        result.record_gap(item.reason, 1, source="unmeasured")
    _record_pending(context, result, facts, open_records)
    result.excluded_lines = facts.excluded_lines
    if facts.unmeasured_files:
        result.partial_evidence = {
            str(context.check.crap_language): "; ".join(
                f"{item.path}: {item.reason}" for item in facts.unmeasured_files
            ),
        }
    return result


def _covered_files(facts: CrapFacts) -> CrapFacts:
    """Reuse complete file measurements when later tests cannot add any hits."""
    incomplete = {row.path for row in facts.records if row.hits < row.points}
    return CrapFacts(
        [row for row in facts.records if row.path not in incomplete], excluded_lines=facts.excluded_lines,
    )


def _run(context: AdapterContext, *, prior: CrapFacts | None = None) -> CheckResult:
    driver: CrapDriver | None = adapter_core.declared_reader(
        context.language_drivers, "crap", context.check.crap_language,
    )
    if driver is None:
        return CheckRun(context.check, context.prefix).result(
            "unsupported", execution="not_run", satisfied=False,
            reason=f"no CRAP reader for {context.check.crap_language or 'unknown language'}",
        )
    _, run, selected, _names = adapter_selection(context)
    if reason := _unreliable_suite(context):
        return _unavailable_result(run, CrapUnavailableError(reason))
    if failure := _instrumentation_failure(context, run, selected):
        return failure
    facts = _measure(context, run, driver, selected, prior)
    if isinstance(facts, CheckResult):
        return facts
    return _finish(context, run, selected, facts)


def _read_languages(context: AdapterContext) -> dict[str | None, tuple[str, ...]]:
    return {context.check.crap_language: ()}


def _unreliable_suite(context: AdapterContext) -> str | None:
    """Return the failure message for the first prerequisite suite that did not pass."""
    for name in context.check.required:
        required = context.prior.get(name)
        if required is None or required.outcome != "pass":
            return f"coverage unreliable: {name} did not pass"
    return None


def _suites_passed(context: AdapterContext) -> bool:
    return _unreliable_suite(context) is None


def _instrumentation_failure(
    context: AdapterContext, run: CheckRun, selected: list[str],
) -> CheckResult | None:
    """Reject the first selected file whose class a prerequisite suite does not select."""
    for requires in context.check.required:
        required = context.config.checks[requires]
        selected_classes = set(selection_classes(required, context.classes))
        for path in selected:
            if context.classes[path] not in selected_classes:
                message = (
                    f"check {context.check.id}: {path} must also be instrumented "
                    f"by required check {requires}"
                )
                return run.result(
                    ExecutionOutcome.RUN_ERROR, execution=ExecutionOutcome.RUN_ERROR, reason=message,
                    configuration_error=True,
                )
    return None


def _display(value: float) -> str:
    """Format a complexity score using the precision expected in diagnostics and thresholds."""
    return f"{value:.1f}"


ADAPTER = AdapterDescriptor(
    "crap",
    (),
    None,
    _run,
    location_coverage="complete",
    display=_display,
    suite_evidence=True,
    runs_suite=True,
    can_skip_empty_selection=_suites_passed,
    judges_tests=False,
    judges_non_code=False,
    measures="tree",
    profile_rule=ProfileRule(
        DEFAULT_CRAP_THRESHOLD, "crap", required=True, coverage_priority=6,
        threshold_reason="owner 2026-11-14: CRAP at most 6, with no baselines",
        spread_rules={"threshold": "shape/RC"},
    ),
    read_languages=_read_languages,
    layer=Layer.DETAIL,
    map_fields=(ResultField.FUNCTION_MEASUREMENTS,),
    reports_function_measurements=True,
    coverage_scored_functions=True,
    guidance=AdapterGuidance(
        principle="Reduce decision complexity through cohesive design and cover real behavior.",
        fixes=(
            "Delete decisions that no requirement needs.",
            "Move remaining decisions into tables, maps, pattern dispatch or configuration values.",
            "Give related state and behavior one owner with a small interface.",
            "Extract a meaningfully named helper when it is reused or independently tested.",
            "Add a test for an uncovered behavior or failure path.",
        ),
        refused=(
            "Fragmenting a function to move complexity outside its reported span.",
            "Exercising lines without asserting behavior.",
        ),
        limits=(
            'Python coverage is line-only.',
            'Python decisions are recognised by called name, not resolved imports: a user '
            'function with a measured name counts and an aliased import is not recognised.',
            'Python decision tables are not scope-resolved: a local or parameter reusing a '
            "module table's name is counted as that table.",
            'A starred element of unwritten length counts as one element, and each dictionary '
            'unpack counts as one key.',
            'Python nested functions have their own scores but also contribute to the '
            'enclosing complexity.',
            'Overload and Protocol stubs with ellipsis bodies have no runtime score.',
            'A Python function whose body begins on its declaration line is unmeasured.',
            'A separately scored lambda needs body lines after its declaration for coverage.',
            'A Python function with zero measurable statements is unmeasured.',
            'Emacs Lisp CRAP scores only top-level function and macro definitions.',
            'An Emacs Lisp subject with no Edebug stop point is unmeasured, and entries outside '
            'every subject are ignored.',
            'A shell file with no Bash trace, including a script run under sh or dash, is not '
            'measured.',
            'Preflight scores changed definitions and can miss coverage loss in untouched ones.',
            'With unresolved dependencies a test outside the selection may cover the code.',
            'A changed shell script that no selected test starts is not measured under preflight.',
            'Emacs Lisp CRAP uses the Emacs found on PATH and measures only when the selection '
            'contains Emacs Lisp files.',
            'A failed required suite leaves CRAP unsupported rather than scored.',
        ),
    ),
    rules=CatalogRule.catalog(("python", "lisp", "bash"), "score"),
)


def _covering_suites(language: str, earlier: list[CheckDef]) -> tuple[str, ...]:
    return tuple(check.id for check in earlier if language in check.suite_coverage)


def bind(registry: LanguageRegistry) -> AdapterDescriptor:
    """Bind policy parsing to the CRAP facts provider of each language."""
    drivers = {
        name: record.crap for name, record in languages.Languages(registry).items()
        if record.crap is not None
    }
    descriptors = {
        language: replace(
            ADAPTER,
            requires_suite_coverage=language,
            prerequisites=partial(_covering_suites, language),
            metric_version=driver.metric_version,
            declaration_evidence=driver.declaration_evidence,
        )
        for language, driver in drivers.items()
    }
    return replace(
        ADAPTER, keys=tuple(drivers), parse=partial(_parse, drivers=descriptors),
        with_language=partial(_with_language, drivers=descriptors),
    )
