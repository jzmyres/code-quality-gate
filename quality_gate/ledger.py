"""Record which required rules measured which detected languages, and why the others were not."""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from functools import partial
from itertools import filterfalse
from pathlib import Path
from typing import TypedDict

from .adapter_core import (
    AdapterContext, AdapterDescriptor, ProfileRule, language_measurement, run_readers, skip_language,
)
from .files import (
    DynamicEvaluation, InventoryClasses, partition_languages, select_files, selection_classes,
    source_languages,
)
from .gate_result import (
    CheckOutcome, CheckResult, LedgerEntry, MeasurementValue, ResultField, measurement_payload,
)
from .policy import GateError, UnsupportedError
from .runner import ExecutionOutcome
from .tools import PINNED_TOOL_LANGUAGES

MEASURED = "measured"
NOT_MEASURED = "not measured"
EXCLUDED = "excluded"
_DYNAMIC_EVALUATIONS = "dynamic_evaluations"
DYNAMIC_KIND = "dynamic-evaluation"

type _Paths = Mapping[str | None, Sequence[str]]


class _MissingReader(TypedDict):
    language: str | None
    driver: str
    paths: list[str]


class _MissingTool(TypedDict):
    language: str
    tool: str


def _by_name(language: str | None) -> tuple[bool, str]:
    return language is None, str(language)


def _partition(context: AdapterContext, paths: list[str]) -> dict[str | None, list[str]]:
    return partition_languages(
        source_languages(context.root, paths, context.classes),
    )


def _judged_code(context: AdapterContext) -> _Paths:
    """Return the code of the classes the adapter judges by language."""
    classes = context.classes
    names = selection_classes(context.check, classes)
    code = classes.code_paths if isinstance(classes, InventoryClasses) else classes.keys()
    return _partition(context, [path for path in context.files if path in code and classes[path] in names])


class _Gaps:
    """Keep each gap in a check's evidence and what it means for its language.

    CAUSES names the missing tool or reader that leaves a language unmeasured. PARTIAL names evidence
    the suite does not supply, while the rule's own reader still measured.
    """

    def __init__(self, context: AdapterContext) -> None:
        self.context = context
        self.causes: dict[str | None, str] = {}
        self.partial: dict[str | None, str] = {}
        self.readers: list[_MissingReader] = []

    def _reader(self, language: str | None, driver: str, paths: Sequence[str]) -> None:
        self.readers.append(_MissingReader(language=language, driver=driver, paths=list(paths)))

    def tools(self, missing: Mapping[str, str]) -> list[_MissingTool]:
        """Name each tool that was not found and the language it reads."""
        for tool, language in missing.items():
            cause = f"missing {tool}"
            if tool in PINNED_TOOL_LANGUAGES:
                cause = str(UnsupportedError.for_tool(cause))
            self.causes.setdefault(language, cause)
        return [_MissingTool(language=language, tool=tool) for tool, language in missing.items()]

    def _language_gap(
        self, rule: ProfileRule, driver: str, language: str | None, paths: list[str],
    ) -> None:
        cause = f"no {driver} reader"
        if language is None:
            preview = ", ".join(paths[:10]) + f" and {len(paths) - 10} more" * (len(paths) > 10)
            reason = f"{cause} for {len(paths)} files: {preview}"
        elif rule.supports(language, self.context.language_drivers):
            return
        else:
            reason = cause
        self.causes.setdefault(language, reason)
        self._reader(language, driver, paths)

    def languages(self, descriptor: AdapterDescriptor, read: _Paths) -> None:
        """Name each language the check reads whose record lacks the rule's driver."""
        rule = descriptor.profile_rule
        driver = rule.driver
        if driver is None:
            return
        for language in sorted(read, key=_by_name):
            self._language_gap(rule, driver, language, list(read[language]))

    def evidence(self, descriptor: AdapterDescriptor, result: CheckResult) -> None:
        """Name the suite sources and language evidence the adapter could not obtain."""
        for source in descriptor.source_gaps(self.context) if descriptor.source_gaps is not None else ():
            self._reader(source.language, source.driver, source.paths)
            self.partial.setdefault(source.language, f"{source.suite}: no {source.driver}")
        for gap in result.reader_gaps:
            self._reader(gap.language, gap.driver, ())
            self.partial.setdefault(gap.language, f"no {gap.driver} reader")
        self.partial.update(result.partial_evidence)


def _verdict(result: CheckResult, check_id: str, language: str | None, gaps: _Gaps) -> tuple[str, str]:
    """Give the status and reason of a language the check read."""
    if language in gaps.causes:
        return NOT_MEASURED, gaps.causes[language]
    if (
        result.execution != ExecutionOutcome.COMPLETED
        or result.outcome in (CheckOutcome.ERROR, "unsupported")
    ):
        return NOT_MEASURED, result.cause()
    if result.outcome == CheckOutcome.NOT_APPLICABLE:
        return EXCLUDED, result.cause()
    reason = f"read by checks.{check_id}"
    return MEASURED, f"{reason}, except {gaps.partial[language]}" if language in gaps.partial else reason


def _entry(
    context: AdapterContext, language: str | None, verdict: tuple[str, str], paths: list[str],
) -> LedgerEntry:
    """Record the status and reason of some of the paths a check judges in one language."""
    status, reason = verdict
    return LedgerEntry(
        check=context.check.id, rule=context.check.adapter, language=language, status=status,
        reason=reason, paths=paths, count=max(len(paths), int(status == NOT_MEASURED)),
    )


def _rows(
    context: AdapterContext, language: str | None, judged: Sequence[str], read: Sequence[str],
    verdict: tuple[str, str],
) -> list[LedgerEntry]:
    """Split a language's judged files into those the check read and those each excluded class holds."""
    groups: dict[tuple[str, str], list[str]] = defaultdict(list)
    if not judged:
        groups[verdict] = []
    selected = frozenset(read)
    for path in sorted(judged):
        reason = f"the check leaves out class {context.classes[path]}"
        groups[verdict if path in selected else (EXCLUDED, reason)].append(path)
    return [_entry(context, language, group, paths) for group, paths in groups.items()]


def _entries(
    context: AdapterContext, descriptor: AdapterDescriptor, result: CheckResult, read: _Paths, gaps: _Gaps,
) -> Iterator[LedgerEntry]:
    """Account for each language with code the adapter judges, read or left out, or that it is bound to."""
    rule = descriptor.profile_rule
    if not rule.required and rule.driver is None:
        return
    judged = {**dict.fromkeys(filterfalse(read.get, read), ()), **_judged_code(context)}
    for language in sorted(judged, key=_by_name):
        verdict = _verdict(result, context.check.id, language, gaps)
        yield from _rows(context, language, judged[language], read.get(language, ()), verdict)


def _causes(entries: Sequence[LedgerEntry]) -> list[str]:
    """Name the cause of each language or dynamic site that was not measured."""
    return [
        f"{entry['language'] or 'unknown'}: {entry['reason']}"
        for entry in entries
        if entry["status"] == NOT_MEASURED
    ]


def _dynamic_entry(context: AdapterContext, language: str | None, site: DynamicEvaluation) -> LedgerEntry:
    subject = f"{site.path}:{site.line}"
    reason = f"{subject}: dynamic evaluation {site.construct} not measured"
    entry = _entry(context, language, (NOT_MEASURED, reason), [site.path])
    entry["kind"] = DYNAMIC_KIND
    entry["subject"] = subject
    return entry


type _DynamicReader = Callable[[Path, list[str]], list[DynamicEvaluation]]


def _dynamic_language_entries(
    context: AdapterContext, language: str | None, reader: _DynamicReader, paths: list[str],
) -> list[LedgerEntry]:
    try:
        sites = reader(context.root, paths)
    except (GateError, OSError, ValueError) as error:
        return [_entry(context, language, (NOT_MEASURED, f"dynamic evaluation not read ({error})"), paths)]
    return [_dynamic_entry(context, language, site) for site in sites]


def _site_entries(
    context: AdapterContext, read: _Paths, sites: Sequence[DynamicEvaluation],
) -> list[LedgerEntry]:
    """Record the SITES a check could not read in its own files."""
    return [
        _dynamic_entry(context, language, site)
        for language, paths in read.items() for site in sites if site.path in paths
    ]


def _dynamic_entries(
    context: AdapterContext, read: _Paths, descriptor: AdapterDescriptor,
) -> list[LedgerEntry]:
    """Record each dynamic evaluation in the files a check reads that are present after it ran."""
    if descriptor.compares_static:
        return []
    reader_for: Callable[[str | None], _DynamicReader] = partial(
        language_measurement, context.language_drivers, _DYNAMIC_EVALUATIONS,
    )
    present = {
        language: [path for path in read[language] if (context.root / path).exists()]
        for language in sorted(read, key=_by_name)
    }
    return run_readers(
        present, reader_for, partial(_dynamic_language_entries, context), missing=skip_language,
    )


def _add_measurement(
    result: CheckResult, name: str, rows: Sequence[_MissingReader] | Sequence[_MissingTool],
) -> None:
    if rows:
        result.measurement = {**(result.measurement or {}), **(measurement_payload({name: rows}) or {})}


def _withhold_pass(result: CheckResult, causes: Iterable[str]) -> None:
    """Leave a check without a verdict, keeping the reason of one that already failed to run."""
    if result.is_satisfied() or result.reason is None:
        result.reason = "; ".join(causes)
    result.outcome = "unsupported"
    result.satisfied = False


def _profile_excluded(
    context: AdapterContext, descriptor: AdapterDescriptor, language: str, paths: Sequence[str],
) -> bool:
    """Report whether a required check leaves out an unsupported profiled or non-code language."""
    rule, drivers, classes = descriptor.profile_rule, context.language_drivers, context.classes
    if not isinstance(classes, InventoryClasses) or rule.supports(language, drivers):
        return False
    code_paths = classes.code_paths.intersection(paths)
    record = drivers.get(language)
    if record is None:
        return not code_paths
    return record.profile and len(code_paths) == len(paths)


def _descriptor_paths(
    context: AdapterContext, descriptor: AdapterDescriptor,
    selected: dict[str | None, list[str]],
) -> dict[str | None, list[str]]:
    read_languages = descriptor.read_languages
    if read_languages is None:
        return selected
    return {
        language: list(paths or selected.get(language, ()))
        for language, paths in read_languages(context).items()
    }


def _read_paths(context: AdapterContext, descriptor: AdapterDescriptor) -> dict[str | None, list[str]]:
    """Return the paths a check reads, excluding unsupported profiled or non-code languages."""
    files, _ = select_files(context.config, context.check, context.files, context.classes)
    selected = partition_languages(
        source_languages(context.root, files, context.classes),
    )
    read = _descriptor_paths(context, descriptor, selected)
    if not descriptor.profile_rule.required:
        return read
    return {
        language: paths for language, paths in read.items()
        if not (language is not None and paths and _profile_excluded(context, descriptor, language, paths))
    }


_MEASURED_FIELDS = frozenset({
    "files", "tests", "functions", "function_measurements", "definitions", "owners",
    "findings", "diagnostics", "child_environments", "evidence", "added", "base", "refactor_commits",
    "unreachable", "incomplete",
    ResultField.PRODUCTION_COMPLEXITY, ResultField.LINES,
    ResultField.NOT_COMPARED, ResultField.UNMEASURED_ON_BOTH,
    "modules", "edges", "providers", "python_import_roots", "outside_extractor", "fan_in", "fan_out",
    ResultField.VALUE, ResultField.THRESHOLD, ResultField.RULES, "tree", "directory_rollups",
    "slowest_tests", "changed_tests", "measured_tests", "median_cpu_seconds",
    "max_changed_test_cost_medians", "confirmation",
    "new_tests", "altered_tests", "proved_red", "red_tests", "red_test_details", "test_only", "commit_kind",
})


def _fully_measured(value: MeasurementValue) -> bool:
    if value in (None, [], {}):
        return True
    if isinstance(value, list):
        return all(_fully_measured(row) for row in value)
    return (
        isinstance(value, Mapping) and value.get("status") == MEASURED and not value.get("unmeasured_tests")
    )


def _validate_measurement(result: CheckResult) -> None:
    """Require each additional quantity to be the evidence of a ledger row, regardless of its key."""
    measurement = result.measurement or {}
    details = {id(row.get("detail")) for row in result.ledger}
    for name in measurement.keys() - _MEASURED_FIELDS:
        value = measurement[name]
        if id(value) not in details and not _fully_measured(value):
            raise GateError(f"check {result.id}: measurement outside the ledger: {name}")


def public_rows(results: Iterable[CheckResult]) -> list[LedgerEntry]:
    """Return the ledger rows a result document publishes."""
    rows = []
    for result in results:
        for entry in result.ledger:
            if entry.get("kind") != "gap":
                row = entry.copy()
                del row["count"]
                rows.append(row)
    return rows


def _expressed_languages(language_rows: Sequence[LedgerEntry]) -> set[str | None]:
    return {
        entry["language"] for entry in language_rows
        if entry["status"] == NOT_MEASURED
    }


def _measurement_gaps(
    result: CheckResult, missing: Sequence[_MissingTool], readers: Sequence[_MissingReader],
    language_rows: Sequence[LedgerEntry],
) -> None:
    expressed = _expressed_languages(language_rows)
    for tool_row in missing:
        if tool_row["language"] not in expressed:
            result.record_gap(f"missing {tool_row['tool']}", 1)
    for reader_row in readers:
        if reader_row["language"] not in expressed:
            result.record_gap(
                f"no {reader_row['driver']} reader", max(len(reader_row["paths"]), 1),
            )


def record(
    context: AdapterContext, descriptor: AdapterDescriptor, result: CheckResult, missing: Mapping[str, str],
) -> None:
    """Attach a check's ledger rows; a check with an unmeasured language does not pass."""
    _validate_measurement(result)
    gaps = _Gaps(context)
    tools = gaps.tools(missing)
    _add_measurement(result, "missing_tools", tools)
    read = _read_paths(context, descriptor)
    gaps.languages(descriptor, read)
    gaps.evidence(descriptor, result)
    _add_measurement(result, "missing_readers", gaps.readers)
    result.measured_before_gaps = result.is_measured() and not missing
    language_rows = (
        *_entries(context, descriptor, result, read, gaps),
        *_dynamic_entries(context, read, descriptor),
        *_site_entries(context, read, result.unmeasured_sites),
    )
    result.ledger = (*language_rows, *result.ledger)
    _measurement_gaps(result, tools, gaps.readers, language_rows)
    causes = _causes(language_rows)
    if missing or (causes and result.is_satisfied()):
        _withhold_pass(result, causes or gaps.causes.values())
