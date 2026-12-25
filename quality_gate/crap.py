"""Score CRAP from language-specific complexity and coverage measurements."""
from __future__ import annotations

import sys
from collections.abc import Callable, Mapping
from dataclasses import replace
from functools import partial
from pathlib import Path

from . import adapter_core, languages
from .guidance import AdapterGuidance
from .adapter_core import (
    AdapterContext, AdapterDescriptor, CatalogRule, LanguageRegistry, ProfileRule, adapter_selection,
)
from .crap_evidence import (
    CrapDriver, CrapFacts, CrapUnavailableError, CrapUnmeasured,
)
from .crap_score import judge_scores as judge_scores
from .crap_score import report as report
from .crap_score import score as score
from .files import selection_classes
from .gate_result import CheckResult, CheckRun, Measurement, ResultField, measurement_payload
from .policy import GateError, Layer, ParsedSpec, PolicyTable, RawTable, UnsupportedError
from .thresholds import Finding
from .runner import Diagnostics, ExecutionOutcome

DEFAULT_CRAP_THRESHOLD = 6.0


def _parse(
    raw: RawTable, root: Path, path: Path, key: str, *, drivers: Mapping[str, AdapterDescriptor],
) -> ParsedSpec:
    table = PolicyTable(raw, path, key)
    language, fields = table.language(drivers, kind="CRAP language", shared_keys=ADAPTER.keys)
    fields.check_keys(())
    driver = drivers[language]
    assert driver.metric_version is not None
    return ParsedSpec(
        None,
        driver.metric_version,
        ("crap",),
        threshold=table.number("threshold", DEFAULT_CRAP_THRESHOLD, minimum=0),
        requires=table.string("requires"),
        descriptor=driver,
    )


def _with_language(
    _descriptor: AdapterDescriptor, language: str, *, drivers: Mapping[str, AdapterDescriptor],
) -> AdapterDescriptor:
    return drivers[language]


def _unavailable_result(run: CheckRun, error: CrapUnavailableError) -> CheckResult:
    reason = str(error)
    print(f"{run.prefix}: {reason}", file=sys.stderr)
    diagnostics = error.diagnostics or Diagnostics(error=reason)
    if ExecutionOutcome.from_execution(error.execution).budget:
        return run.measured(
            "fail", execution=error.execution, diagnostics=diagnostics, reason=reason,
        )
    return run.measured(
        "unsupported", execution=error.execution, diagnostics=diagnostics, reason=reason,
    )


def _guarded[Value](
    run: CheckRun, action: Callable[[], Value],
) -> Value | CheckResult:
    try:
        return action()
    except CrapUnavailableError as error:
        return _unavailable_result(run, error)
    except UnsupportedError as error:
        return _unavailable_result(run, CrapUnavailableError(str(error)))
    except (GateError, OSError, ValueError, KeyError, RecursionError) as error:
        return run.failed(error)


def _duplicate_failures(records: list[adapter_core.Measurement]) -> list[str]:
    first: dict[str, tuple[str, int]] = {}
    failures: list[str] = []
    for record in records:
        earlier = first.get(record.identity)
        if earlier is None:
            first[record.identity] = (record.path, record.start_line)
        else:
            path, line = earlier
            failures.append(
                f"duplicate function identity {record.identity}: {path}:{line} and "
                f"{record.path}:{record.start_line}",
            )
    return failures


def _private_name(context: AdapterContext) -> Callable[[str], bool] | None:
    language = context.check.crap_language
    record = (
        languages.Languages(context.language_drivers).get(language)
        if language is not None else None
    )
    return None if record is None else record.private_name


def _unmeasured_rows(
    run: CheckRun, files: tuple[CrapUnmeasured, ...] | None,
) -> tuple[list[dict[str, str]] | None, list[str]]:
    if files is None:
        return None, []
    rows: list[dict[str, str]] = []
    details: list[str] = []
    for item in files:
        print(f"{run.prefix}: {item.path}: not measured ({item.reason})", file=sys.stderr)
        rows.append({"path": item.path, "reason": item.reason})
        details.append(f"{item.path}: {item.reason}")
    return rows, details


def _result_measurement(
    findings: list[Finding], private_name: Callable[[str], bool] | None,
    unmeasured: list[dict[str, str]] | None, *, partial: bool,
) -> Measurement | None:
    if partial and not findings:
        if unmeasured is None:
            return None
        return measurement_payload({
            "functions": 0, "function_measurements": [], "unmeasured": unmeasured,
        })
    document = report(findings, private_name)
    if unmeasured is not None:
        document["unmeasured"] = unmeasured
    return measurement_payload(document)


def _record_unmeasured(
    result: CheckResult, context: AdapterContext, details: list[str],
) -> None:
    if details:
        result.partial_evidence = {
            str(context.check.crap_language): "; ".join(details),
        }


def _empty_reason(context: AdapterContext, facts: CrapFacts) -> str | None:
    if facts.unmeasured_files is None or facts.records or context.changed_only:
        return None
    return "no subjects measured by the required suite"


def _prepare(
    context: AdapterContext, run: CheckRun, driver: CrapDriver,
) -> CheckResult | None:
    if driver.probe is not None:
        probe = _guarded(run, partial(driver.probe, context))
        if isinstance(probe, CheckResult):
            return probe
    if reason := _unreliable_suite(context.prior, context.check.required):
        print(f"{run.prefix}: {reason}", file=sys.stderr)
        return run.measured(
            "unsupported", diagnostics=Diagnostics(error=reason), reason=reason,
        )
    return None


def _finish(context: AdapterContext, run: CheckRun, facts: CrapFacts) -> CheckResult:
    if duplicates := _duplicate_failures(facts.records):
        return run.rejected(duplicates, None)
    rows, details = _unmeasured_rows(run, facts.unmeasured_files)
    scores = score(facts.records, message=context.selection_note)
    failures = [*facts.failures, *scores.failures]
    private_name = _private_name(context)
    if failures:
        result = run.rejected(
            failures, _result_measurement(scores.findings, private_name, rows, partial=True),
        )
        _record_unmeasured(result, context, details)
        return result
    measurement = _result_measurement(scores.findings, private_name, rows, partial=False)
    reason = _empty_reason(context, facts)
    if reason is not None:
        print(f"{run.prefix}: {reason}", file=sys.stderr)
        result = run.measured("unsupported", reason=reason)
        result.measurement = measurement
    else:
        result = judge_scores(run, scores, ("functions", "function"), measurement)
    if result.evaluation is not None:
        result.excluded_lines = facts.excluded_lines
    _record_unmeasured(result, context, details)
    return result


def _run(context: AdapterContext) -> CheckResult:
    driver: CrapDriver | None = adapter_core.declared_reader(
        context.language_drivers, "crap", context.check.crap_language,
    )
    if driver is None:
        return CheckRun(context.check, context.prefix).result(
            "unsupported", execution="not_run", satisfied=False,
        )
    _, run, selected, _names = adapter_selection(context)
    if failure := _prepare(context, run, driver):
        return failure
    if failure := _instrumentation_failure(context, run, selected):
        return failure
    facts = _guarded(run, partial(driver.measure, context, selected))
    if isinstance(facts, CheckResult):
        return facts
    assert isinstance(facts, CrapFacts)
    return _finish(context, run, facts)


def _read_languages(context: AdapterContext) -> dict[str | None, tuple[str, ...]]:
    return {context.check.crap_language: ()}


def _unreliable_suite(prior: Mapping[str, CheckResult], requires: tuple[str, ...]) -> str | None:
    """Return the failure message for the first prerequisite suite that did not pass."""
    for name in requires:
        required = prior.get(name)
        if required is None or required.outcome != "pass":
            return f"coverage unreliable: {name} did not pass"
    return None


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
                print(f"{context.prefix}: {message}", file=sys.stderr)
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
    ("requires", "threshold"),
    None,
    _run,
    location_coverage="complete",
    display=_display,
    requires_adapter="tests",
    parser_validates_keys=True,
    runs_suite=True,
    judges_tests=False,
    judges_non_code=False,
    measures="tree",
    profile_rule=ProfileRule(
        6, "crap", required=True, coverage_priority=6,
        threshold_reason="owner 2026-11-14: CRAP at most 6, with no baselines",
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
    ),
    rules=CatalogRule.catalog(("python", "lisp", "bash"), "score"),
)


def bind(registry: LanguageRegistry) -> AdapterDescriptor:
    """Bind policy parsing to the CRAP facts provider of each language."""
    drivers = {
        name: record.crap for name, record in languages.Languages(registry).items()
        if record.crap is not None
    }
    descriptors = {
        language: replace(
            ADAPTER,
            run=_run,
            requires_suite_coverage=language,
            metric_version=driver.metric_version,
            can_skip_empty_selection=driver.can_skip_empty_selection,
            provides_suite_coverage=driver.provides_suite_coverage,
            declaration_evidence=driver.declaration_evidence,
        )
        for language, driver in drivers.items()
    }
    return replace(
        ADAPTER, keys=(*ADAPTER.keys, *drivers), parse=partial(_parse, drivers=descriptors),
        with_language=partial(_with_language, drivers=descriptors),
    )
