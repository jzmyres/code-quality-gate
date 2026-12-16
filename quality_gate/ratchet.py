"""The generic reasoned threshold evaluator for measured findings."""
from __future__ import annotations

import math
import sys
from dataclasses import dataclass, field
from typing import Final, Protocol

from .policy import GateError as GateError
from .policy import PolicyAdapter, UnsupportedError


DUPLICATE_LAUNCH = "duplicate launch"

AMBIGUOUS_OWNERSHIP: Final = "ambiguous-ownership"
CAPABILITY_OWNER: Final = "capability-owner"
INVALID_ENTRY_POINT: Final = "invalid-entry-point"
MODULE_EXTRACTION: Final = "module-extraction"
MODULE_INTERFACE: Final = "module-interface"
MULTI_MODULE_FILE: Final = "multi-module-file"
SHARED_ENTRY_POINT: Final = "shared-entry-point"
UNCOVERED_FILE: Final = "uncovered-file"
UNUSED_PATTERN: Final = "unused-pattern"

MODULE_CONTRACT_RULES = (
    AMBIGUOUS_OWNERSHIP,
    CAPABILITY_OWNER,
    INVALID_ENTRY_POINT,
    MODULE_EXTRACTION,
    MODULE_INTERFACE,
    MULTI_MODULE_FILE,
    SHARED_ENTRY_POINT,
    UNCOVERED_FILE,
    UNUSED_PATTERN,
)


class _RatchetDescriptor(Protocol):
    @property
    def subject_noun(self) -> str:
        ...

    @property
    def failure_wording(self) -> str:
        ...

    def display(self, value: float, /) -> str:
        ...


@dataclass(frozen=True)
class Location:
    """Identify an inclusive line range in a repository-relative source file."""
    path: str
    start_line: int
    end_line: int

    def to_json(self) -> dict[str, object]:
        """Expose the source path and inclusive line bounds in a finding record."""
        return {"path": self.path, "start_line": self.start_line, "end_line": self.end_line}

    def __str__(self) -> str:
        if self.start_line == self.end_line:
            return f"{self.path}:{self.start_line}"
        return f"{self.path}:{self.start_line}-{self.end_line}"


@dataclass(frozen=True)
class Finding:
    """Hold a measured value with its stable subject identity and source evidence."""
    subject: str
    value: float
    location: str
    measurement: dict[str, object] | None = None
    locations: tuple[Location, ...] | None = None
    kind: str = "metric"
    threshold: float | None = field(default=None, kw_only=True)


@dataclass
class FindingResult:
    """Retain a subject's measured value, applicable limits and policy disposition."""
    subject: str
    value: float
    threshold: float
    blocking: bool = field(kw_only=True)
    location: str
    accepted: bool = field(default=False, kw_only=True)
    expired: bool = field(default=False, kw_only=True)
    error: str | None = None
    measurement: dict[str, object] | None = None
    locations: tuple[Location, ...] | None = None
    kind: str = "metric"

    def to_json(self) -> dict[str, object]:
        """Serialize the finding's evidence and omit fields that do not apply."""
        result: dict[str, object] = {
            "subject": self.subject,
            "kind": self.kind,
            "value": self.value,
            "threshold": self.threshold,
            "blocking": self.blocking,
            "location": self.location,
        }
        if self.accepted:
            result["accepted"] = True
        if self.expired:
            result["expired"] = True
        if self.error is not None:
            result["error"] = self.error
        if self.measurement is not None:
            result["measurement"] = self.measurement
        result["locations"] = (
            [location.to_json() for location in self.locations]
            if self.locations is not None else None
        )
        return result


@dataclass
class RatchetResult:
    """Keep numeric findings and the final outcome for a check."""
    findings: list[FindingResult]
    measured: dict[str, float]
    outcome: str
    satisfied: bool = field(kw_only=True)


def baseline_number(value: float | int) -> str:
    """Format a numeric bound without padding integers with a decimal suffix."""
    if isinstance(value, int):
        return str(value)
    if value.is_integer():
        return str(int(value))
    return repr(value)


def _subject_label(subject: str, descriptor: _RatchetDescriptor | None) -> str:
    if descriptor is None or not descriptor.subject_noun:
        return subject
    return f"new {descriptor.subject_noun} {subject}"


def _display_number(value: float, descriptor: _RatchetDescriptor | None) -> str:
    if descriptor is not None:
        return descriptor.display(value)
    return baseline_number(value)


def _occurrence_detail(finding: Finding, threshold: float) -> str:
    times = "time" if finding.value == 1 else "times"
    return (
        f"occurs {baseline_number(finding.value)} {times}, exceeding threshold "
        f"{baseline_number(threshold)}"
    )


def _metric_detail(
    finding: Finding, threshold: float, descriptor: _RatchetDescriptor | None,
) -> str:
    value = _display_number(finding.value, descriptor)
    limit = _display_number(threshold, descriptor)
    if value == limit:
        value = repr(float(finding.value))
    return f"value {value} exceeds threshold {limit}"


def _format_failure(
    prefix: str,
    finding: Finding,
    threshold: float,
    descriptor: _RatchetDescriptor | None,
) -> str:
    label = _subject_label(finding.subject, descriptor)
    if descriptor is not None and descriptor.failure_wording == "occurrences":
        detail = _occurrence_detail(finding, threshold)
    else:
        detail = _metric_detail(finding, threshold, descriptor)
    return f"{prefix}: {finding.kind}: {label}: {detail} at {finding.location}"


def _require_finite(value: float, message: str) -> None:
    if not math.isfinite(value):
        raise UnsupportedError(message)


def _validate_inputs(
    findings: list[Finding], threshold: float, prefix: str,
) -> None:
    _require_finite(threshold, f"{prefix}: non-finite threshold {threshold!r}")
    for finding in findings:
        if finding.threshold is not None:
            _require_finite(finding.threshold, f"{prefix}: {finding.subject}: non-finite threshold")
        if isinstance(finding.value, bool) or not isinstance(finding.value, (int, float)):
            raise UnsupportedError(f"{prefix}: {finding.subject}: expected a measured number for bound")
        _require_finite(
            finding.value,
            f"{prefix}: {finding.subject}: non-finite measured value "
            f"{finding.value!r}",
        )


@dataclass
class _Verdict:
    result: FindingResult
    failure: str | None = None


@dataclass
class _Evaluation:
    measured: dict[str, float]
    results: list[FindingResult]
    failures: list[str]
    failed: bool


@dataclass(frozen=True, kw_only=True)
class RatchetCriteria:
    """Supply the configured threshold and metric-specific comparison behavior."""
    threshold: float
    prefix: str
    adapter: str | PolicyAdapter
    descriptor: _RatchetDescriptor | None = None
    report: bool = True


def _verdict(
    finding: Finding, threshold: float, prefix: str,
    descriptor: _RatchetDescriptor | None, policy_threshold: float,
) -> _Verdict:
    outside = finding.value > threshold
    accepted = (
        not outside and finding.threshold is not None
        and finding.threshold > policy_threshold and finding.value > policy_threshold
    )
    result = FindingResult(
        subject=finding.subject,
        value=finding.value,
        threshold=threshold,
        blocking=outside,
        location=finding.location,
        accepted=accepted,
        measurement=finding.measurement,
        locations=finding.locations,
        kind=finding.kind,
    )
    failure = None
    if outside:
        failure = _format_failure(prefix, finding, threshold, descriptor)
    return _Verdict(result=result, failure=failure)


def _evaluate_all(
    findings: list[Finding], threshold: float, prefix: str,
    descriptor: _RatchetDescriptor | None,
) -> _Evaluation:
    failures: list[str] = []
    failed = False
    measured: dict[str, float] = {}
    results: list[FindingResult] = []
    for finding in findings:
        if finding.subject in measured:
            raise GateError(
                f"{prefix}: duplicate measured subject {finding.subject!r}"
            )
        measured[finding.subject] = finding.value
        effective = finding.threshold if finding.threshold is not None else threshold
        verdict = _verdict(finding, effective, prefix, descriptor, threshold)
        results.append(verdict.result)
        if verdict.failure is not None:
            failures.append(verdict.failure)
        failed |= verdict.result.blocking
    return _Evaluation(measured=measured, results=results, failures=failures, failed=failed)


def _report(criteria: RatchetCriteria, failures: list[str]) -> None:
    if not criteria.report:
        return
    for message in failures:
        print(message, file=sys.stderr)


def evaluate(
    findings: list[Finding],
    *,
    criteria: RatchetCriteria,
) -> RatchetResult:
    """Compare measured subjects with their thresholds."""
    threshold = criteria.threshold
    _validate_inputs(findings, threshold, criteria.prefix)
    evaluation = _evaluate_all(
        findings, threshold, criteria.prefix, criteria.descriptor,
    )
    _report(criteria, evaluation.failures)
    return RatchetResult(
        findings=evaluation.results,
        measured=evaluation.measured,
        outcome="fail" if evaluation.failed else "pass",
        satisfied=not evaluation.failed,
    )
