"""Find definitions whose measured uses never exercise their variability."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path

from . import policy, static_findings
from .guidance import AdapterGuidance
from .adapter_core import (
    CatalogRule,
    AdapterContext,
    AdapterDescriptor,
    ProfileRule,
    adapter_selection,
    language_measurement,
)
from .comments import CommentSource, ReadError
from .files import MeasurementUnavailableError, partition_languages, source_languages
from .gate_result import KIND_FIELD, LINE_FIELD, PATH_FIELD, CheckResult
from .policy import (
    ParsedSpec,
    RawTable,
    config_error,
    optional_string_list,
    validate_exact_path,
)
from .runner import remaining_budget


@dataclass(frozen=True)
class Policy:
    """Declare externally callable definitions and the settings files permitted to supply values."""
    public_entry_points: tuple[str, ...] = ()
    settings_files: tuple[str, ...] = ()


@dataclass(frozen=True)
class Source(CommentSource):
    """Supply the repository and lookup policy needed when readers resolve concrete calls."""
    python_import_roots: tuple[str, ...]
    policy: Policy


@dataclass(frozen=True, order=True)
class Definition:
    """Locate a callable whose arguments or behavior contribute to a generality finding."""
    path: str
    line: int
    name: str

    def report(self) -> dict[str, str | int]:
        """Represent a definition's repository path, line and name in structured evidence."""
        return {PATH_FIELD: self.path, LINE_FIELD: self.line, "definition": self.name}


@dataclass(frozen=True, order=True)
class Finding:
    """Identify the generality rule and subject associated with one source definition."""
    definition: Definition
    kind: str
    subject: str = ""

    def report(self) -> dict[str, str | int]:
        """Serialize the concrete definition and argument or option the rule found."""
        row = {**self.definition.report(), KIND_FIELD: self.kind}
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

    def definition_is_public(self, policy: Policy, definition: Definition) -> bool:
        """Recognize configured entry points whose use may fall outside the measured source tree."""
        if f"{definition.path}:{definition.name}" in policy.public_entry_points:
            self.unavailable(definition, "policy-listed public entry point")
            return True
        return False

    def record(self, policy: Policy, row: Finding) -> None:
        """Add a finding unless the policy declares its definition as supplied externally."""
        if not self.definition_is_public(policy, row.definition):
            self.findings.append(row)

    def report(self) -> dict[str, list[dict[str, str | int]]]:
        """Serialize findings and unavailable evidence with their source locations."""
        return {
            "findings": [row.report() for row in sorted(self.findings)],
            "not_measured": [row.report() for row in sorted(
                self.unmeasured, key=lambda row: (row.definition.path, row.definition.line),
            )],
        }


def _measure(
    source: Source, languages: Mapping[str, str | None], *,
    driver_for: Callable[[str | None], Callable[[Source, list[str], Measurement], None]],
) -> Measurement:
    """Dispatch reader work by source language and collect all observed generality evidence."""
    result = Measurement()
    batches = partition_languages(languages)
    if source.policy.settings_files:
        batches.setdefault("lisp", [])
    for language, paths in batches.items():
        try:
            driver = driver_for(language)
        except MeasurementUnavailableError as error:
            result.errors.extend(ReadError(path, f"{path}: {error}") for path in paths)
        else:
            driver(source, paths, result)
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

    def collect(self, policy: Policy, result: Measurement) -> None:
        """Compare measured calls with declared options and record findings or missing evidence."""
        if result.definition_is_public(policy, self.definition):
            return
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
    public = optional_string_list(raw, "public_entry_points", path, f"{key}.public_entry_points")
    settings = optional_string_list(raw, "settings_files", path, f"{key}.settings_files")
    allowances = []
    for entry in public:
        filename, separator, definition = entry.rpartition(":")
        if not separator or not definition.strip():
            raise config_error(path, f"{key}.public_entry_points", "'path:definition'", repr(entry))
        validate_exact_path(path, f"{key}.public_entry_points", filename)
        allowances.append(policy.Allowance(
            "public-entry-point", f"{key}.public_entry_points", entry, paths=(filename,),
        ))
    for filename in settings:
        validate_exact_path(path, f"{key}.settings_files", filename)
    return ParsedSpec(
        Policy(public, settings), "speculative-generality/1", ("static",), threshold=0,
        allowances=tuple(allowances),
    )


def _run_speculative_generality(context: AdapterContext) -> CheckResult:
    driver_for: Callable[[str | None], Callable[[Source, list[str], Measurement], None]] = partial(
        language_measurement, context.language_drivers, ADAPTER.name,
    )
    spec, start, selected, _classes = adapter_selection(context)
    assert isinstance(spec, Policy)
    languages = source_languages(context.root, selected, context.classes)
    source = Source(
        context.root, remaining_budget, 30, context.config.python_import_roots, spec,
    )
    result = _measure(source, languages, driver_for=driver_for)
    return static_findings.source_occurrences(
        context,
        start,
        dict(result.report()),
        "speculative-generality",
        evidence=static_findings.SourceEvidence(
            rows=(row.occurrence() for row in result.findings),
            errors=[error.text for error in result.errors],
        ),
    )


ADAPTER = AdapterDescriptor(
    "speculative_generality",
    ("public_entry_points", "settings_files"),
    _speculative_generality_spec,
    _run_speculative_generality,
    runs_suite=False,
    judges_tests=True,
    judges_non_code=False,
    measures="tree",
    profile_rule=ProfileRule(
        0, "speculative_generality", required=True, coverage_priority=23,
    ),
    layer=policy.SHAPE_LAYER,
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
    ),
    rules=(
        CatalogRule('constant_argument', ('python', 'lisp')), CatalogRule('unused_default', ('python', 'lisp')), CatalogRule('unchanged_defcustom', ('python', 'lisp')), CatalogRule('single_entry_dispatch', ('python', 'lisp')), CatalogRule('single_implementation', ('python', 'lisp')),
    ),
)
