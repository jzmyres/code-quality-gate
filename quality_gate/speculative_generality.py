"""Find definitions whose measured uses never exercise their variability."""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Never

from . import static_findings
from .guidance import AdapterGuidance
from .adapter_core import (
    AdapterContext,
    AdapterDescriptor,
    ProfileRule,
    adapter_selection,
    language_measurement,
    run_readers,
    CatalogRule,
)
from .comments import CommentSource, ReadError
from .files import MeasurementUnavailableError, partition_languages, source_languages
from .gate_result import CheckResult, ResultField
from .policy import LanguageRegistry, Layer, ParsedSpec, PolicyTable, RawTable
from .runner import CheckDeadline


@dataclass(frozen=True)
class _Policy:
    """Name the settings files permitted to supply customization values."""
    settings_files: tuple[str, ...]


@dataclass(frozen=True)
class Source(CommentSource):
    """Supply the repository and lookup policy needed when readers resolve concrete calls."""
    python_import_roots: tuple[str, ...]
    settings_files: tuple[str, ...]

    def settings_languages(self, records: LanguageRegistry) -> tuple[str | None, ...]:
        """Name the languages whose readers consume the configured settings files."""
        if not self.settings_files:
            return ()
        return tuple(
            language for language, record in records.items()
            if record.reads_settings
        )


@dataclass(frozen=True, order=True)
class Definition:
    """Locate a callable whose arguments or behavior contribute to a generality finding."""
    path: str
    line: int
    name: str

    def report(self) -> dict[str, str | int]:
        """Represent a definition's repository path, line and name in structured evidence."""
        return {ResultField.PATH: self.path, ResultField.LINE: self.line, "definition": self.name}


@dataclass(frozen=True, order=True)
class Finding:
    """Identify the generality rule and subject associated with one source definition."""
    definition: Definition
    kind: str
    subject: str = ""

    def report(self) -> dict[str, str | int]:
        """Serialize the concrete definition and argument or option the rule found."""
        row = {**self.definition.report(), ResultField.KIND: self.kind}
        if self.subject:
            row["subject"] = self.subject
        return row

    def occurrence(self) -> static_findings.Occurrence:
        """Use the definition, rule and subject to identify this occurrence."""
        definition = self.definition
        identity = (definition.name, self.kind, self.subject)
        return static_findings.Occurrence.from_line(
            definition.path, definition.line, identity, self.report(),
            rule=f"{ADAPTER.name}/{self.kind}",
        )


@dataclass(frozen=True)
class _Unmeasured:
    """Retain source information for an unavailable measurement."""
    definition: Definition
    reason: str

    def report(self) -> dict[str, str | int]:
        """Expose the absent evidence and affected definition."""
        return {**self.definition.report(), "reason": self.reason}


@dataclass
class Measurement:
    """Collect known findings, unavailable subjects and source failures for one check."""
    findings: list[Finding] = field(default_factory=list)
    unmeasured: list[_Unmeasured] = field(default_factory=list)
    errors: list[ReadError] = field(default_factory=list)

    def unavailable(self, definition: Definition, reason: str) -> None:
        """Record a definition whose evidence cannot establish its behavior."""
        self.unmeasured.append(_Unmeasured(definition, reason))

    def report(self) -> dict[str, list[dict[str, str | int]]]:
        """Serialize findings and unavailable evidence with their source locations."""
        return {
            "findings": [row.report() for row in sorted(self.findings)],
            "not_measured": [row.report() for row in sorted(
                self.unmeasured, key=lambda row: (row.definition.path, row.definition.line),
            )],
        }


type _Driver = Callable[[Source, list[str], Measurement], None]


def _measure(
    source: Source, languages: Mapping[str, str | None], records: LanguageRegistry,
) -> Measurement:
    """Dispatch reader work by source language and collect all observed generality evidence."""
    result = Measurement()
    batches = partition_languages(languages)
    for settings_language in source.settings_languages(records):
        batches.setdefault(settings_language, [])
    driver_for: Callable[[str | None], _Driver] = partial(
        language_measurement, records, ADAPTER.name,
    )

    def read(_language: str | None, driver: _Driver, paths: list[str]) -> tuple[Never, ...]:
        driver(source, paths, result)
        return ()

    def missing(
        _language: str | None, paths: list[str], error: MeasurementUnavailableError,
    ) -> tuple[Never, ...]:
        result.errors.extend(ReadError.for_paths(paths or list(source.settings_files), str(error)))
        return ()

    run_readers(batches, driver_for, read, missing=missing)
    return result


@dataclass
class Calls:
    """Accumulate defaults, arguments and function value uses for a definition."""
    definition: Definition
    defaults: dict[str, bool]
    arguments: list[dict[str, str | None]] = field(default_factory=list)
    unresolved: str = ""

    def record_value_reference(self) -> None:
        """Mark the signature as having callers beyond the resolved call sites."""
        self.unresolved = self.unresolved or "function value reference"

    def collect(self, result: Measurement) -> None:
        """Compare measured calls with declared options and record findings or missing evidence."""
        if reason := self.unmeasured_reason():
            result.unavailable(self.definition, reason)
            return
        for name, optional in self.defaults.items():
            kind = _parameter_kind(name, optional=optional, calls=self.arguments)
            if kind:
                result.findings.append(Finding(self.definition, kind, name))

    def unmeasured_reason(self) -> str:
        """Explain why the available callers cannot establish parameter behavior."""
        return self.unresolved or ("" if self.arguments else "no resolved call sites")


_OMITTED = object()


def _constant_argument[Value](value: Value, calls: list[dict[str, str | None]]) -> bool:
    return isinstance(value, str) and len(calls) >= 2


def _parameter_kind(name: str, *, optional: bool, calls: list[dict[str, str | None]]) -> str:
    values = {call.get(name, _OMITTED) for call in calls}
    if optional and values == {_OMITTED}:
        return "unused_default"
    if len(values) != 1:
        return ""
    value, = values
    return "constant_argument" if _constant_argument(value, calls) else ""


def _speculative_generality_spec(raw: RawTable, _root: Path, path: Path, key: str) -> ParsedSpec:
    table = PolicyTable(raw, path, key)
    settings = table.strings("settings_files", ())
    for filename in settings:
        table.exact_path("settings_files", filename)
    return ParsedSpec(_Policy(settings), "speculative-generality/1", ("static",), threshold=0)


def _run_speculative_generality(context: AdapterContext) -> CheckResult:
    spec, run, selected, _classes = adapter_selection(context)
    assert isinstance(spec, _Policy)
    classified = source_languages(context.root, selected, context.classes)
    source = Source(
        context.root, CheckDeadline.remaining, 30, context.config.python_import_roots, spec.settings_files,
    )
    measurement = _measure(source, classified, context.language_drivers)
    result = static_findings.source_occurrences(
        run,
        dict(measurement.report()),
        "speculative-generality",
        evidence=static_findings.SourceEvidence(
            rows=(row.occurrence() for row in measurement.findings),
            errors=[error.text for error in measurement.errors],
        ),
    )
    for reason, count in Counter(row.reason for row in measurement.unmeasured).items():
        result.record_gap(reason, count, source="not_measured")
    return result


ADAPTER = AdapterDescriptor(
    "speculative_generality",
    ("settings_files",),
    _speculative_generality_spec,
    _run_speculative_generality,
    runs_suite=False,
    judges_tests=True,
    judges_non_code=False,
    measures="tree",
    profile_rule=ProfileRule(
        0, "speculative_generality", required=True, coverage_priority=23,
    ),
    layer=Layer.SHAPE,
    guidance=AdapterGuidance(
        principle="Choose the simplest implementation that fully meets current requirements.",
        fixes=(
            "Retire code with no real consumer, including code used only by its own tests.",
            "Inline indirection that adds no responsibility and remove speculative options.",
            "Keep only abstractions required by real callers.",
        ),
        refused=(
            "Adding plugin layers, hooks or settings for hypothetical needs.",
            "Keeping a test-only consumer to justify an unnecessary feature.",
        ),
        limits=(
            'Bash has no reader, so shell files are outside this check.',
            'A function referenced as a value is exempt from constant_argument and '
            'unused_default even when other callers invoke it directly.',
            'Python Protocol methods have fixed signatures and are outside both argument rules.',
            'Without a resolved call the argument rules are unmeasured. One call cannot '
            'establish a constant argument.',
            'Unpacked Python calls and computed Emacs Lisp calls leave affected definitions '
            'unmeasured.',
            'Python implementation counts use declared bases and protocol implementations '
            'evidenced by annotated assignments.',
            'Unmeasured subjects do not contribute to the threshold.',
        ),
    ),
    rules=CatalogRule.catalog(
        ("python", "lisp"),
        "constant_argument", "unused_default", "unchanged_defcustom",
        "single_entry_dispatch", "single_implementation",
    ),
)
