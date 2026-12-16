"""Record which required rules measured which detected languages, and why the others were not."""
from __future__ import annotations

import sys
from collections.abc import Iterable, Iterator, Mapping, Sequence
from typing import TypedDict

from .adapter_core import AdapterContext, AdapterDescriptor
from .files import (
    inventoried_source_languages, judged_code_files, partition_languages, select_files,
)
from .gate_result import ERROR, NOT_APPLICABLE, CheckResult, LedgerEntry, measurement_payload
from .runner import COMPLETED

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
    return partition_languages(inventoried_source_languages(context.root, paths, context.classes))


def _selected_languages(context: AdapterContext) -> _Paths:
    selected, _ = select_files(context.config, context.check, context.files, context.classes)
    return _partition(context, selected)


def _unknown_language_reason(paths: list[str]) -> str:
    limit = 10
    preview = ", ".join(paths[:limit])
    if len(paths) > limit:
        preview += f" and {len(paths) - limit} more"
    return f"{len(paths)} files: {preview}"


class _Gaps:
    """Print each gap in a check's evidence and keep what it means for its language.

    CAUSES names the missing tool or reader that leaves a language unmeasured. PARTIAL names suite
    evidence an opaque test command does not supply, while the rule's own reader still measured.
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
            self.causes.setdefault(language, f"missing {tool}")
        return [_MissingTool(language=language, tool=tool) for tool, language in missing.items()]

    def languages(self, descriptor: AdapterDescriptor, read: _Paths) -> None:
        """Name each language the check reads whose record lacks the rule's driver."""
        rule = descriptor.profile_rule
        if rule.driver is None:
            return
        cause = f"no {rule.driver} reader"
        for language in sorted(read, key=_by_name):
            paths = list(read[language])
            if language is None:
                reason = _unknown_language_reason(paths)
                self._notice("unknown language", reason)
                self.causes.setdefault(None, f"{cause} for {reason}")
            elif not rule.supports(language, self.context.language_drivers):
                self._notice(language, cause)
                self.causes.setdefault(language, cause)
            else:
                continue
            self._reader(language, rule.driver, paths)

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


def _verdict(result: CheckResult, check_id: str, language: str | None, gaps: _Gaps) -> tuple[str, str]:
    """Give the status and reason of a language the check read."""
    if language in gaps.causes:
        return "not measured", gaps.causes[language]
    if result.execution != COMPLETED or result.outcome in (ERROR, "unsupported"):
        return "not measured", result.cause()
    if result.outcome == NOT_APPLICABLE:
        return "excluded", result.cause()
    reason = f"read by checks.{check_id}"
    return "measured", f"{reason}, except {gaps.partial[language]}" if language in gaps.partial else reason


def _read_paths(judged: list[str], selected: Sequence[str] | None) -> list[str] | None:
    """Return the judged code a check read, or None for no code; an empty selection reads the language."""
    if selected is None:
        return None
    return sorted(set(judged).intersection(selected)) or None if selected else sorted(judged)


def _excluded(context: AdapterContext, paths: list[str]) -> tuple[str, str]:
    classes = ", ".join(sorted({context.classes[path] for path in paths}))
    return "excluded", f"the policy of checks.{context.check.id} leaves out class {classes}"


def _entries(
    context: AdapterContext, descriptor: AdapterDescriptor, result: CheckResult, read: _Paths, gaps: _Gaps,
) -> Iterator[LedgerEntry]:
    """Account for each language with code the adapter judges, whether the policy reads or leaves it out."""
    files = judged_code_files(context.config, context.check, context.files, context.classes)
    code = _partition(context, files)
    for language in sorted(code.keys() | read.keys(), key=_by_name):
        judged = code.get(language, [])
        paths = _read_paths(judged, read.get(language))
        rows = [] if paths is None else [(_verdict(result, context.check.id, language, gaps), paths)]
        if left_out := sorted(set(judged).difference(paths or ())):
            rows.append((_excluded(context, left_out), left_out))
        for (status, reason), covered in rows:
            yield LedgerEntry(
                check=context.check.id, rule=descriptor.name, language=language, status=status,
                reason=reason, paths=covered,
            )


def _unmeasured(context: AdapterContext, entries: Sequence[LedgerEntry]) -> list[str]:
    """Print the ledger rows and name the cause of each language that was not measured."""
    causes = []
    for entry in entries:
        label = entry["language"] or "unknown"
        print(
            f"{context.prefix}: ledger {entry['rule']}/{label}: {entry['status']} ({entry['reason']})",
            file=sys.stderr,
        )
        if entry["status"] == "not measured":
            causes.append(f"{label}: {entry['reason']}")
    return causes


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


def record(
    context: AdapterContext, descriptor: AdapterDescriptor, result: CheckResult, missing: Mapping[str, str],
) -> None:
    """Attach and print a check's ledger rows; a check with an unmeasured language does not pass."""
    gaps = _Gaps(context)
    _add_measurement(result, "missing_tools", gaps.tools(missing))
    read = (descriptor.read_languages or _selected_languages)(context)
    gaps.languages(descriptor, read)
    gaps.evidence(descriptor, result)
    _add_measurement(result, "missing_readers", gaps.readers)
    if descriptor.profile_rule.required or descriptor.profile_rule.driver is not None:
        result.ledger = tuple(_entries(context, descriptor, result, read, gaps))
    causes = _unmeasured(context, result.ledger)
    if missing or (causes and result.is_satisfied()):
        _withhold_pass(result, causes or gaps.causes.values())
