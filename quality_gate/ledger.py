"""Record which required rules measured which detected languages, and why the others were not."""
from __future__ import annotations

import sys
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
from .gate_result import CheckOutcome, CheckResult, LedgerEntry, measurement_payload
from .policy import GateError, UnsupportedError
from .runner import ExecutionOutcome
from .tools import PINNED_TOOL_LANGUAGES

MEASURED = "measured"
NOT_MEASURED = "not measured"
EXCLUDED = "excluded"
_DYNAMIC_EVALUATIONS = "dynamic_evaluations"
_DYNAMIC_KIND = "dynamic-evaluation"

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
    """Print each gap in a check's evidence and keep what it means for its language.

    CAUSES names the missing tool or reader that leaves a language unmeasured. PARTIAL names evidence
    the suite does not supply, while the rule's own reader still measured.
    """

    def __init__(self, context: AdapterContext) -> None:
        self.context = context
        self.causes: dict[str | None, str] = {}
        self.partial: dict[str | None, str] = {}
        self.readers: list[_MissingReader] = []

    def _notice(self, label: str, reason: str) -> None:
        print(f"{self.context.prefix}: {label}: not measured ({reason})", file=sys.stderr)

    def _reader(self, language: str | None, driver: str, paths: Sequence[str]) -> None:
        self.readers.append(_MissingReader(language=language, driver=driver, paths=list(paths)))

    def tools(self, missing: Mapping[str, str]) -> list[_MissingTool]:
        """Name each tool that was not found and the language it reads."""
        for tool, language in missing.items():
            self._notice(language, f"missing {tool}")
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
            label = "unknown language"
            reason = f"{cause} for {len(paths)} files: {preview}"
        elif rule.supports(language, self.context.language_drivers):
            return
        else:
            label, reason = language, cause
        self._notice(label, reason)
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
            self._notice(source.suite, f"no {source.driver}")
            self._reader(source.language, source.driver, source.paths)
            self.partial.setdefault(source.language, f"{source.suite}: no {source.driver}")
        for gap in result.reader_gaps:
            self._notice(gap.language, f"no {gap.driver} reader")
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
        reason=reason, paths=paths,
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


def _unmeasured(prefix: str, entries: Sequence[LedgerEntry]) -> list[str]:
    """Print the ledger rows and name the cause of each language that was not measured."""
    causes = []
    for entry in entries:
        label = entry["language"] or "unknown"
        print(
            f"{prefix}: ledger {entry['rule']}/{label}: {entry['status']} ({entry['reason']})",
            file=sys.stderr,
        )
        if entry["status"] == NOT_MEASURED:
            causes.append(f"{label}: {entry['reason']}")
    return causes


def _dynamic_entry(context: AdapterContext, language: str | None, site: DynamicEvaluation) -> LedgerEntry:
    subject = f"{site.path}:{site.line}"
    reason = f"{subject}: dynamic evaluation {site.construct} not measured"
    entry = _entry(context, language, (NOT_MEASURED, reason), [site.path])
    entry["kind"] = _DYNAMIC_KIND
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


def _dynamic_entries(context: AdapterContext, read: _Paths) -> list[LedgerEntry]:
    """Record each dynamic evaluation in the files a check reads that are present after it ran."""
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


def record(
    context: AdapterContext, descriptor: AdapterDescriptor, result: CheckResult, missing: Mapping[str, str],
) -> None:
    """Attach and print a check's ledger rows; a check with an unmeasured language does not pass."""
    gaps = _Gaps(context)
    _add_measurement(result, "missing_tools", gaps.tools(missing))
    read = _read_paths(context, descriptor)
    gaps.languages(descriptor, read)
    gaps.evidence(descriptor, result)
    _add_measurement(result, "missing_readers", gaps.readers)
    result.ledger = (
        *_entries(context, descriptor, result, read, gaps), *_dynamic_entries(context, read),
        *_site_entries(context, read, result.unmeasured_sites),
    )
    causes = _unmeasured(context.prefix, result.ledger)
    if missing or (causes and result.is_satisfied()):
        _withhold_pass(result, causes or gaps.causes.values())
