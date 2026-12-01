"""Find definitions whose measured uses never exercise their variability."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

from .comments import CommentSource, ReadError
from .files import MeasurementUnavailableError, partition_languages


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
        return {"path": self.path, "line": self.line, "definition": self.name}


@dataclass(frozen=True, order=True)
class Finding:
    """Identify the generality rule and subject associated with one source definition."""
    definition: Definition
    kind: str
    subject: str = ""

    def report(self) -> dict[str, str | int]:
        """Serialize the concrete definition and argument or option the rule found."""
        row = {**self.definition.report(), "kind": self.kind}
        if self.subject:
            row["subject"] = self.subject
        return row

    def diagnostic(self) -> str:
        """Describe the finding with its source location for a human review."""
        where = self.definition
        subject = f" ({self.subject})" if self.subject else ""
        return f"{where.path}:{where.line}: {where.name}{subject}: {self.kind}"


@dataclass(frozen=True)
class Unmeasured:
    """Retain unresolved source and subject information so it cannot count as passing evidence."""
    path: str
    reason: str
    definition: Definition | None = None
    subjects: tuple[tuple[str, str], ...] = ()

    def report(self) -> dict[str, str | int]:
        """Expose the absent evidence, affected definition and unresolved subject names."""
        row = self.definition.report() if self.definition else {"path": self.path}
        return {**row, "reason": self.reason}


@dataclass
class Measurement:
    """Collect known findings, unavailable subjects and source failures for one check."""
    findings: list[Finding] = field(default_factory=list)
    unmeasured: list[Unmeasured] = field(default_factory=list)
    errors: list[ReadError] = field(default_factory=list)

    def unavailable(
        self, definition: Definition, reason: str, subjects: tuple[tuple[str, str], ...] = (),
    ) -> None:
        """Record a definition whose evidence cannot establish the behavior of the given subjects."""
        self.unmeasured.append(Unmeasured(definition.path, reason, definition, subjects))

    def definition_is_public(
        self, policy: Policy, definition: Definition, subjects: tuple[tuple[str, str], ...],
    ) -> bool:
        """Recognize configured entry points whose use may fall outside the measured source tree."""
        if f"{definition.path}:{definition.name}" in policy.public_entry_points:
            self.unavailable(definition, "policy-listed public entry point", subjects)
            return True
        return False

    def record(self, policy: Policy, row: Finding) -> None:
        """Add a finding unless the policy declares its definition as supplied externally."""
        if not self.definition_is_public(policy, row.definition, ((row.kind, row.subject),)):
            self.findings.append(row)

    def report(self) -> dict[str, list[dict[str, str | int]]]:
        """Serialize findings and unavailable evidence with their source locations."""
        return {
            "findings": [row.report() for row in sorted(self.findings)],
            "not_measured": [row.report() for row in sorted(
                self.unmeasured, key=lambda row: (row.path, row.definition.line if row.definition else 0),
            )],
        }


def measure(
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
        subjects = self.subjects()
        if result.definition_is_public(policy, self.definition, subjects):
            return
        if reason := self.unmeasured_reason():
            result.unavailable(self.definition, reason, subjects)
            return
        for name, optional in self.defaults.items():
            kind = _parameter_kind(name, optional=optional, calls=self.arguments)
            if kind:
                result.findings.append(Finding(self.definition, kind, name))

    def subjects(self) -> tuple[tuple[str, str], ...]:
        """List parameter names whose values can contribute to a generality decision."""
        return tuple(
            (kind, name) for name in self.defaults for kind in ("constant_argument", "unused_default")
        )

    def unmeasured_reason(self) -> str:
        """Explain why the available callers cannot establish parameter behavior."""
        return self.unresolved or ("" if self.arguments else "no resolved call sites")


_OMITTED = object()


def _parameter_kind(name: str, *, optional: bool, calls: list[dict[str, str | None]]) -> str:
    values = {call.get(name, _OMITTED) for call in calls}
    if optional and values == {_OMITTED}:
        return "unused_default"
    if len(values) != 1:
        return ""
    value, = values
    return "constant_argument" if isinstance(value, str) else ""
