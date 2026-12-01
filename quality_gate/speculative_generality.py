"""Find definitions whose measured uses never exercise their variability."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

from .comments import CommentSource, ReadError
from .files import MeasurementUnavailableError, partition_languages


@dataclass(frozen=True)
class Policy:
    public_entry_points: tuple[str, ...] = ()
    settings_files: tuple[str, ...] = ()


@dataclass(frozen=True)
class Source(CommentSource):
    python_import_roots: tuple[str, ...]
    policy: Policy


@dataclass(frozen=True, order=True)
class Definition:
    path: str
    line: int
    name: str

    def report(self) -> dict[str, str | int]:
        return {"path": self.path, "line": self.line, "definition": self.name}


@dataclass(frozen=True, order=True)
class Finding:
    definition: Definition
    kind: str
    subject: str = ""

    def report(self) -> dict[str, str | int]:
        row = {**self.definition.report(), "kind": self.kind}
        if self.subject:
            row["subject"] = self.subject
        return row

    def diagnostic(self) -> str:
        where = self.definition
        subject = f" ({self.subject})" if self.subject else ""
        return f"{where.path}:{where.line}: {where.name}{subject}: {self.kind}"


@dataclass(frozen=True)
class Unmeasured:
    path: str
    reason: str
    definition: Definition | None = None
    subjects: tuple[tuple[str, str], ...] = ()

    def report(self) -> dict[str, str | int]:
        row = self.definition.report() if self.definition else {"path": self.path}
        return {**row, "reason": self.reason}


@dataclass
class Measurement:
    findings: list[Finding] = field(default_factory=list)
    unmeasured: list[Unmeasured] = field(default_factory=list)
    errors: list[ReadError] = field(default_factory=list)

    def unavailable(
        self, definition: Definition, reason: str, subjects: tuple[tuple[str, str], ...] = (),
    ) -> None:
        self.unmeasured.append(Unmeasured(definition.path, reason, definition, subjects))

    def definition_is_public(
        self, policy: Policy, definition: Definition, subjects: tuple[tuple[str, str], ...],
    ) -> bool:
        if f"{definition.path}:{definition.name}" in policy.public_entry_points:
            self.unavailable(definition, "policy-listed public entry point", subjects)
            return True
        return False

    def record(self, policy: Policy, row: Finding) -> None:
        if not self.definition_is_public(policy, row.definition, ((row.kind, row.subject),)):
            self.findings.append(row)

    def report(self) -> dict[str, list[dict[str, str | int]]]:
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
    definition: Definition
    defaults: dict[str, bool]
    arguments: list[dict[str, str | None]] = field(default_factory=list)
    unresolved: str = ""

    def collect(self, policy: Policy, result: Measurement) -> None:
        subjects = self.subjects()
        if result.definition_is_public(policy, self.definition, subjects):
            return
        if reason := self.unresolved or self.missing_calls():
            result.unavailable(self.definition, reason, subjects)
            return
        for name, optional in self.defaults.items():
            kind = _parameter_kind(name, optional, self.arguments)
            if kind:
                result.findings.append(Finding(self.definition, kind, name))

    def subjects(self) -> tuple[tuple[str, str], ...]:
        return tuple(
            (kind, name) for name in self.defaults for kind in ("constant_argument", "unused_default")
        )

    def missing_calls(self) -> str:
        return "" if self.arguments else "no resolved call sites"


_OMITTED = object()


def _parameter_kind(name: str, optional: bool, calls: list[dict[str, str | None]]) -> str:
    values = {call.get(name, _OMITTED) for call in calls}
    if optional and values == {_OMITTED}:
        return "unused_default"
    if len(values) != 1:
        return ""
    value, = values
    return "constant_argument" if isinstance(value, str) else ""
