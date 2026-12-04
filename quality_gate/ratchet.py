"""The generic reasoned ratchet: baselines, decisions, pruning and writing."""
from __future__ import annotations

import datetime
import json
import math
import os
import sys
import tomllib
from .policy import DuplicateKey
from contextvars import ContextVar
from dataclasses import dataclass, replace, field
from pathlib import Path
from typing import Protocol

from .json_input import load_json
from .policy import BaselineEntry as BaselineEntry
from .policy import GateError as GateError
from .policy import BASELINE_FILES, AdapterName, CheckDef, PolicyAdapter, UnsupportedError, describe, unique
from .runner import publication_directory

RUN_DATE: ContextVar[datetime.date | None] = ContextVar("qg_ratchet_date", default=None)
UNSELECTED_SUBJECTS: ContextVar[frozenset[str]] = ContextVar("qg_unselected_subjects", default=frozenset())
STALE_BASELINE_ENTRY = "stale baseline entry"


class _RatchetDescriptor(Protocol):
    @property
    def subject_noun(self) -> str:
        ...

    @property
    def failure_wording(self) -> str:
        ...

    def display(self, value: float, /) -> str:
        ...

    def direction_for_subject(self, subject: str, configured: str) -> str:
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


MAX_FINDING_LOCATIONS = 64


@dataclass(frozen=True)
class Finding:
    """Hold a measured value with its stable subject identity and source evidence."""
    subject: str
    value: float
    location: str
    measurement: dict[str, object] | None = None
    locations: tuple[Location, ...] | None = None
    kind: str = "metric"
    omitted_locations: int = field(default=0, kw_only=True)
    threshold: float | None = field(default=None, kw_only=True)

    def __post_init__(self) -> None:
        if self.omitted_locations < 0:
            raise ValueError(f"omitted_locations must be non-negative, got {self.omitted_locations}")
        if self.locations is not None and len(self.locations) > MAX_FINDING_LOCATIONS:
            dropped = len(self.locations) - MAX_FINDING_LOCATIONS
            object.__setattr__(self, "locations", self.locations[:MAX_FINDING_LOCATIONS])
            object.__setattr__(self, "omitted_locations", self.omitted_locations + dropped)


@dataclass(frozen=True)
class Domain:
    """The subjects one complete measurement covered.

    A file domain matches subjects whose `PATH` prefix is one of the
    measured files (CRAP's `PATH:Qualified.name` subjects).  A subject
    domain lists the subjects one scan measured (clone fingerprints bound to
    their files).  `all` is for a scan whose own completeness proves the
    absence of every subject.
    """

    files: tuple[str, ...] | None = None
    description: str = "all measured subjects"
    subjects: tuple[str, ...] | None = None

    @classmethod
    def all(cls) -> "Domain":
        """Treat every unobserved baseline entry as inside the measured subject domain."""
        return cls(None, "the complete subject domain")

    @classmethod
    def of_files(
        cls, files: list[str] | tuple[str, ...], description: str = "the selected files"
    ) -> "Domain":
        """Limit resolution of baseline entries to the files covered by the analysis."""
        return cls(tuple(files), description)

    @classmethod
    def of_subjects(
        cls,
        subjects: list[str] | tuple[str, ...],
        description: str = "the measured subjects",
    ) -> "Domain":
        """Limit baseline resolution to subjects whose absence can be verified."""
        return cls(None, description, tuple(subjects))

    def contains(self, subject: str) -> bool:
        """Check whether the adapter measured enough evidence to resolve this subject."""
        if subject in UNSELECTED_SUBJECTS.get():
            return False
        if self.subjects is not None:
            return subject in self.subjects
        if self.files is None:
            return True
        return subject.rpartition(":")[0] in self.files


@dataclass
class FindingResult:
    """Retain a subject's measured value, applicable limits and policy disposition."""
    subject: str
    value: float
    bound: float | None
    threshold: float
    baseline_reason: str | None
    blocking: bool = field(kw_only=True)
    location: str
    covered_by_baseline: bool = field(default=False, kw_only=True)
    expired: bool = field(default=False, kw_only=True)
    error: str | None = None
    measurement: dict[str, object] | None = None
    locations: tuple[Location, ...] | None = None
    direction: str = "max"

    baseline_expires: datetime.date | None = None
    kind: str = "metric"
    omitted_locations: int = field(default=0, kw_only=True)

    def __post_init__(self) -> None:
        if self.omitted_locations < 0:
            raise ValueError(f"omitted_locations must be non-negative, got {self.omitted_locations}")
        if self.locations is not None and len(self.locations) > MAX_FINDING_LOCATIONS:
            dropped = len(self.locations) - MAX_FINDING_LOCATIONS
            self.locations = self.locations[:MAX_FINDING_LOCATIONS]
            self.omitted_locations += dropped

    def to_json(self) -> dict[str, object]:
        """Serialize the finding's evidence and omit fields that do not apply."""
        result: dict[str, object] = {
            "subject": self.subject,
            "value": self.value,
            "bound": self.bound,
            "threshold": self.threshold,
            "baseline_reason": self.baseline_reason,
            "covered_by_baseline": self.covered_by_baseline,
            "blocking": self.blocking,
            "location": self.location,
            "expired": self.expired,
        }
        if self.error is not None:
            result["error"] = self.error
        if self.direction == "min":
            result["direction"] = self.direction
        if self.measurement is not None:
            result["measurement"] = self.measurement
        if self.omitted_locations:
            result["omitted_locations"] = self.omitted_locations
        result["locations"] = (
            [location.to_json() for location in self.locations]
            if self.locations is not None else None
        )
        return result


@dataclass
class RatchetResult:
    """Keep numeric findings, resolved debt and the final enforcement outcome for a check."""
    findings: list[FindingResult]
    resolved: list[str]
    unmeasured: list[str]
    entries: list[BaselineEntry]
    measured: dict[str, float]
    outcome: str
    satisfied: bool = field(kw_only=True)
    exceptions: bool = field(kw_only=True)
    direction: str = "max"
    adapter: str | PolicyAdapter = "metric"
    stale: tuple[str, ...] = ()


def _cycle_paths(subject: str) -> tuple[str, ...]:
    try:
        row = load_json(subject)
    except (ValueError, RecursionError):
        return ()
    match row:
        case ["file-cycle", None, str(source), str(target), str()]:
            return source, target
    return ()


def _longest_subject_path(root: Path, path: str) -> str:
    """Look for the longest existing path when the definition name contains colons."""
    candidate = path
    while candidate and not _baseline_file_exists(root, candidate):
        candidate = candidate.rpartition(":")[0]
    return candidate or path


def _file_subject_paths(subject: str, root: Path, adapter: str) -> tuple[str, ...]:
    if adapter == AdapterName.VERIFICATION:
        prefix, _, subject = subject.partition(":")
        if prefix != "exclusions":
            return ()
    path = subject.rpartition(":")[0]
    if adapter in {AdapterName.ELISP_CRAP, AdapterName.SHELL_CRAP}:
        path = _longest_subject_path(root, path)
    return (path,) if path else ()


def _subject_paths(entry: BaselineEntry, root: Path, adapter: str) -> tuple[str, ...]:
    if adapter == AdapterName.CLONES:
        return tuple(entry.extras.get(BASELINE_FILES, ()))
    if adapter == AdapterName.MODULE_TREE:
        return _cycle_paths(entry.subject)
    if adapter in {AdapterName.COMMAND, AdapterName.TEST_COST}:
        return ()
    return _file_subject_paths(entry.subject, root, adapter)


def _baseline_file_exists(root: Path, name: str) -> bool:
    path = Path(name)
    return not path.is_absolute() and ".." not in path.parts and (root / path).is_file()


def _missing_paths(root: Path, paths: tuple[str, ...]) -> bool:
    return any(not _baseline_file_exists(root, path) for path in paths)


def has_missing_file(root: Path, adapter: str, entry: BaselineEntry) -> bool:
    """Check whether a stored subject still has all of its repository files."""
    return _missing_paths(root, _subject_paths(entry, root, adapter))


@dataclass(frozen=True)
class BaselineScope:
    """Keep file existence separate from the selection covered by a measurement."""

    entries: list[BaselineEntry]
    stale: list[BaselineEntry]
    unselected: frozenset[str]


def baseline_scope(
    root: Path, adapter: str, entries: list[BaselineEntry], selected: set[str],
) -> BaselineScope:
    """Identify entries that reference missing files or lie outside this scan."""
    present, stale, unselected = [], [], set()
    for entry in entries:
        paths = _subject_paths(entry, root, adapter)
        if _missing_paths(root, paths):
            stale.append(entry)
            continue
        present.append(entry)
        if any(path not in selected for path in paths):
            unselected.add(entry.subject)
    return BaselineScope(present, stale, frozenset(unselected))


def stale_findings(check: CheckDef, prefix: str, entries: list[BaselineEntry]) -> list[FindingResult]:
    """Report missing source files as blocking baseline findings."""
    findings = []
    for entry in entries:
        print(
            f"{prefix}: {check.baseline}: {STALE_BASELINE_ENTRY} {entry.subject}; "
            f"run python3 -I qg.py check --prune {check.id}",
            file=sys.stderr,
        )
        findings.append(FindingResult(
            subject=entry.subject, value=0, bound=entry.bound, threshold=check.threshold or 0,
            baseline_reason=entry.reason, blocking=True, location=str(check.baseline),
            error=STALE_BASELINE_ENTRY, direction=entry.direction, kind=STALE_BASELINE_ENTRY,
        ))
    return findings


def resolve_stale(result: RatchetResult, entries: list[BaselineEntry], prefix: str) -> None:
    """Mark stale entries removable during a requested prune."""
    result.stale = tuple(entry.subject for entry in entries)
    result.resolved.extend(result.stale)
    for subject in result.stale:
        print(f"{prefix}: resolved {subject} ({STALE_BASELINE_ENTRY})")


@dataclass
class _Verdict:
    result: FindingResult
    failure: str | None = None
    raw_failure: bool = False
    blocking_failure: bool = False
    resolved: bool = False
    exception: bool = False
    unmeasured: bool = False


@dataclass
class _Evaluation:
    measured: dict[str, float]
    results: list[FindingResult]
    resolved: list[str]
    unmeasured: list[str]
    failures: list[str]
    raw_failure: bool
    blocking_failure: bool
    exceptions: bool


_BASELINE_CHECK = "check"
_METRIC_VERSION_FIELD = "metric_version"
_BASELINE_ENTRIES = "entry"
_BASELINE_KEYS = (_BASELINE_CHECK, _METRIC_VERSION_FIELD, _BASELINE_ENTRIES)


def _baseline_error(path: Path, key: str, expected: str, actual: str) -> GateError:
    return GateError(f"{path}: {key}: expected {expected}, got {actual}")


def _date_value(value: object) -> datetime.date | None:
    if isinstance(value, datetime.datetime):
        return value.date()
    if isinstance(value, datetime.date):
        return value
    return None


def _read_baseline(path: Path) -> dict[str, object]:
    try:
        with path.open("rb") as stream:
            return tomllib.load(stream)
    except OSError as error:
        raise GateError(f"cannot read baseline {path}: {error}") from error
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as error:
        raise GateError(f"invalid baseline {path}: {error}") from error


def _check_header(
    path: Path, baseline: dict[str, object], check_id: str, metric_version: str
) -> None:
    expected = {_BASELINE_CHECK: check_id, _METRIC_VERSION_FIELD: metric_version}
    for key, want in expected.items():
        value = baseline.get(key)
        where = f"{want!r} (the configured check)"
        if not isinstance(value, str) or not value.strip():
            raise _baseline_error(
                path,
                key,
                where,
                "missing" if value is None else describe(value),
            )
        if value != want:
            raise _baseline_error(path, key, where, f"{value!r}")


def _validate_extra(
    path: Path, where: str, name: str, value: object
) -> list[str]:
    if (
        isinstance(value, list)
        and all(isinstance(item, str) for item in value)
    ):
        return value
    raise _baseline_error(
        path,
        f"{where}.{name}",
        "a list of strings",
        describe(value),
    )


def _extras(
    path: Path,
    where: str,
    raw: dict[str, object],
    allowed_extras: tuple[str, ...],
) -> dict[str, list[str]]:
    return {
        name: _validate_extra(path, where, name, raw[name])
        for name in allowed_extras if name in raw
    }


def _entry_subject(path: Path, where: str, raw: dict[str, object]) -> str:
    subject = raw.get("subject")
    if isinstance(subject, str) and subject.strip():
        return subject
    raise _baseline_error(
        path,
        f"{where}.subject",
        "a non-empty string",
        "missing" if subject is None else describe(subject),
    )


def _entry_bound(path: Path, where: str, raw: dict[str, object]) -> float:
    bound = raw.get("bound")
    if (
        not isinstance(bound, bool)
        and isinstance(bound, (int, float))
        and math.isfinite(bound)
    ):
        return bound
    raise _baseline_error(
        path,
        f"{where}.bound",
        "a finite number",
        "missing" if bound is None else describe(bound),
    )


def _entry_reason(path: Path, where: str, raw: dict[str, object]) -> str:
    reason = raw.get(_BASELINE_REASON, "")
    if isinstance(reason, str):
        return reason
    raise _baseline_error(
        path, f"{where}.reason", "a string", describe(reason)
    )


def _entry_expires(
    path: Path, where: str, raw: dict[str, object]
) -> datetime.date | None:
    if _BASELINE_EXPIRY not in raw:
        return None
    expires = _date_value(raw[_BASELINE_EXPIRY])
    if expires is not None:
        return expires
    raise _baseline_error(
        path,
        f"{where}.expires",
        "a TOML date",
        describe(raw[_BASELINE_EXPIRY]),
    )


_BASELINE_SUBJECT = "subject"
_BASELINE_BOUND = "bound"
_BASELINE_REASON = "reason"
_BASELINE_EXPIRY = "expires"
_BASELINE_ENTRY_KEYS = (_BASELINE_SUBJECT, _BASELINE_BOUND, _BASELINE_REASON, _BASELINE_EXPIRY)


def _parse_baseline_entry(
    path: Path,
    where: str,
    raw: object,
    allowed_extras: tuple[str, ...],
) -> BaselineEntry:
    if not isinstance(raw, dict):
        raise _baseline_error(path, where, "a table", describe(raw))
    allowed = (*_BASELINE_ENTRY_KEYS, *allowed_extras)
    for key in raw:
        if key not in allowed:
            raise _baseline_error(
                path,
                f"{where}.{key}",
                f"a known key ({', '.join(allowed)})",
                "unknown key",
            )
    return BaselineEntry(
        _entry_subject(path, where, raw),
        _entry_bound(path, where, raw),
        _entry_reason(path, where, raw),
        _entry_expires(path, where, raw),
        _extras(path, where, raw, allowed_extras),
    )


@dataclass(frozen=True, kw_only=True)
class BaselineMetric:
    """Define the expected check identity, metric version and subject-bound schema."""
    check_id: str
    metric_version: str
    allowed_extras: tuple[str, ...] = ()
    descriptor: _RatchetDescriptor | None = None
    direction: str = "max"


@dataclass(frozen=True, kw_only=True)
class _MetricSeverity:
    expired: bool
    threshold: float
    descriptor: _RatchetDescriptor | None
    direction: str


@dataclass(frozen=True, kw_only=True)
class _FailureSeverity:
    expired: bool
    threshold: float
    descriptor: _RatchetDescriptor | None
    direction: str = "max"


@dataclass(frozen=True, kw_only=True)
class _UnmeasuredDomain:
    measured: dict[str, float]
    empty: set[str]
    expired: set[str]
    domain: Domain


@dataclass(frozen=True, kw_only=True)
class _UnmeasuredResults:
    results: list[FindingResult]
    resolved: list[str]
    unmeasured: list[str]


@dataclass(frozen=True, kw_only=True)
class _FindingStatus:
    expired: bool
    valid_entry: bool
    blocking: bool
    empty_reason_subjects: set[str]


@dataclass(frozen=True, kw_only=True)
class _FindingRule:
    threshold: float
    enforcement: str
    direction: str


@dataclass(frozen=True, kw_only=True)
class _FailureStatus:
    expired: bool
    passes: bool
    empty_reason_subjects: set[str]


@dataclass(frozen=True, kw_only=True)
class _FailureRule:
    threshold: float
    descriptor: _RatchetDescriptor | None
    direction: str
    prefix: str


@dataclass(frozen=True, kw_only=True)
class _VerdictRule:
    threshold: float
    enforcement: str
    prefix: str
    descriptor: _RatchetDescriptor | None


@dataclass(frozen=True, kw_only=True)
class _BaselineIndex:
    by_subject: dict[str, BaselineEntry]
    expired_subjects: set[str]
    empty_reason_subjects: set[str]


@dataclass(frozen=True, kw_only=True)
class _RatchetMessages:
    failures: list[str]
    resolved: list[str]
    unmeasured: list[str]


@dataclass(frozen=True, kw_only=True)
class _PriorFailures:
    failures: list[str]
    raw_failure: bool
    blocking_failure: bool


@dataclass(frozen=True, kw_only=True)
class RatchetCriteria:
    """Supply the configured threshold, enforcement and metric-specific comparison behavior."""
    threshold: float
    enforcement: str
    prefix: str
    adapter: str | PolicyAdapter
    direction: str = "max"
    descriptor: _RatchetDescriptor | None = None


def load_baseline(
    path: Path,
    *,
    metric: BaselineMetric,
) -> list[BaselineEntry]:
    """Validate the file header, unique subjects and limits before returning accepted entries."""
    baseline = _read_baseline(path)
    for key in baseline:
        if key not in _BASELINE_KEYS:
            allowed = ", ".join(_BASELINE_KEYS)
            raise GateError(
                f"{path}: {key}: unknown key; allowed keys: {allowed}"
            )
    _check_header(path, baseline, metric.check_id, metric.metric_version)
    raw_entries = baseline.get(_BASELINE_ENTRIES, [])
    if not isinstance(raw_entries, list):
        raise _baseline_error(
            path, _BASELINE_ENTRIES, "an array of tables", describe(raw_entries)
        )
    entries: list[BaselineEntry] = []
    seen: set[str] = set()
    for index, raw in enumerate(raw_entries):
        entry = _parse_baseline_entry(
            path, f"entry[{index}]", raw, metric.allowed_extras
        )
        entry = replace(
            entry,
            direction=_subject_direction(metric.descriptor, metric.direction, entry.subject),
        )
        unique(
            seen,
            entry.subject,
            _baseline_error,
            problem=DuplicateKey(
                path=path,
                where=f"entry[{index}].subject",
                expected="a unique subject",
                actual=f"duplicate {entry.subject!r}",
            ),
        )
        entries.append(entry)
    return entries


def baseline_number(value: float | int) -> str:
    """Format a numeric bound without padding integers with a decimal suffix."""
    if isinstance(value, int):
        return str(value)
    if value.is_integer():
        return str(int(value))
    return repr(value)


def _toml_list(value: list[object]) -> str:
    if not all(isinstance(item, str) for item in value):
        raise GateError(
            f"cannot write baseline value of type {type(value).__name__}"
        )
    return _toml_json(value=value)


def _toml_json(*, value: str | bool | list[object]) -> str:
    return json.dumps(value, ensure_ascii=False).replace("\x7f", "\\u007f")


def _toml_value(value: object) -> str:
    match value:
        case list():
            return _toml_list(value)
        case bool() | str():
            return _toml_json(value=value)
        case int() | float():
            _require_finite(value, "cannot write a non-finite baseline value", GateError)
            return baseline_number(value)
        case datetime.date():
            return value.isoformat()
    raise GateError(f"cannot write baseline value of type {type(value).__name__}")


def _write_atomic(path: Path, text: str) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with publication_directory(prefix=".qg-baseline-", dir=path.parent) as directory:
            temporary = Path(directory) / path.name
            handle = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(handle, "w", encoding="utf-8") as stream:
                stream.write(text)
            os.replace(temporary, path)
    except OSError as error:
        raise GateError(f"cannot write baseline {path}: {error}") from error


def baseline_bytes(
    entries: list[BaselineEntry],
    *,
    check_id: str,
    metric_version: str,
) -> bytes:
    """Serialize baseline entries with their check and metric identity."""
    lines = [
        f"check = {_toml_value(check_id)}",
        f"metric_version = {_toml_value(metric_version)}",
        "",
        "# Reasoned ratchet baseline: each entry accepts a measured subject up to",
        "# its bound, for the stated reason. Add entries with --record or by hand.",
        "# --prune tightens bounds and removes resolved entries.",
        "",
    ]
    for entry in entries:
        lines.append("[[entry]]")
        lines.append(f"subject = {_toml_value(entry.subject)}")
        lines.append(f"bound = {_toml_value(entry.bound)}")
        lines.append(f"reason = {_toml_value(entry.reason)}")
        if entry.expires is not None:
            lines.append(f"expires = {_toml_value(entry.expires)}")
        for key in sorted(entry.extras):
            lines.append(f"{key} = {_toml_value(entry.extras[key])}")
        lines.append("")
    return "\n".join(lines).encode("utf-8")


def write_baseline(
    path: Path,
    entries: list[BaselineEntry],
    *,
    check_id: str,
    metric_version: str,
) -> bytes:
    """Write the check header and entries atomically so a failed write preserves prior data."""
    raw = baseline_bytes(entries, check_id=check_id, metric_version=metric_version)
    _write_atomic(path, raw.decode("utf-8"))
    return raw


def _subject_label(subject: str, descriptor: _RatchetDescriptor | None, *, has_entry: bool) -> str:
    if descriptor is None or not descriptor.subject_noun:
        return subject
    label = f"{descriptor.subject_noun} {subject}"
    return label if has_entry else f"new {label}"


def _display_number(value: float, descriptor: _RatchetDescriptor | None) -> str:
    if descriptor is not None:
        return descriptor.display(value)
    return baseline_number(value)


def _subject_direction(descriptor: _RatchetDescriptor | None, direction: str, subject: str) -> str:
    if descriptor is None:
        return direction
    return descriptor.direction_for_subject(subject, direction)


def _within(value: float, bound: float, direction: str) -> bool:
    if direction == "min":
        return value >= bound
    return value <= bound


def tighter_bound(revision: float, candidate: float, direction: str) -> float:
    """Choose the stricter numeric bound using the metric's minimum or maximum direction."""
    if direction == "min":
        return max(revision, candidate)
    return min(revision, candidate)


def _expiry_detail(entry: BaselineEntry | None, *, expired: bool) -> str:
    if expired and entry is not None and entry.expires is not None:
        return f" (baseline entry expired {entry.expires.isoformat()})"
    return ""


def _occurrence_detail(
    finding: Finding,
    entry: BaselineEntry | None,
    *, expired: bool,
    threshold: float,
) -> str:
    times = "time" if finding.value == 1 else "times"
    detail = (
        f"occurs {baseline_number(finding.value)} {times}, exceeding threshold "
        f"{baseline_number(threshold)}"
    )
    if entry is not None and not expired:
        detail += f" and baseline bound {baseline_number(entry.bound)}"
    return detail + _expiry_detail(entry, expired=expired)


def _min_detail(
    finding: Finding,
    entry: BaselineEntry | None,
    *, expired: bool,
    threshold: float,
    descriptor: _RatchetDescriptor | None,
) -> str:
    value = _display_number(finding.value, descriptor)
    if entry is None:
        return f"value {value} has no baseline floor"
    detail = (
        f"value {value} falls below baseline bound "
        f"{_display_number(entry.bound, descriptor)}"
    )
    return detail + _expiry_detail(entry, expired=expired)


def _metric_detail(
    finding: Finding,
    entry: BaselineEntry | None,
    *,
    severity: _MetricSeverity,
) -> str:
    expired = severity.expired
    descriptor = severity.descriptor
    if severity.direction == "min":
        return _min_detail(
            finding, entry, expired=expired, threshold=severity.threshold, descriptor=descriptor
        )
    detail = (
        f"value {_display_number(finding.value, descriptor)} exceeds "
        f"threshold {_display_number(severity.threshold, descriptor)}"
    )
    if entry is not None and not expired:
        detail += (
            " and baseline bound "
            f"{_display_number(entry.bound, descriptor)}"
        )
    return detail + _expiry_detail(entry, expired=expired)


def _format_failure(
    prefix: str,
    finding: Finding,
    entry: BaselineEntry | None,
    *,
    severity: _FailureSeverity,
) -> str:
    descriptor = severity.descriptor
    label = _subject_label(finding.subject, descriptor, has_entry=entry is not None)
    if descriptor is not None and descriptor.failure_wording == "occurrences":
        detail = _occurrence_detail(finding, entry, expired=severity.expired, threshold=severity.threshold)
    else:
        detail = _metric_detail(
            finding,
            entry,
            severity=_MetricSeverity(
                expired=severity.expired,
                threshold=severity.threshold,
                descriptor=descriptor,
                direction=severity.direction,
            ),
        )
    return f"{prefix}: {label}: {detail} at {finding.location}"


def _require_finite(
    value: float, message: str, error: type[GateError] = UnsupportedError
) -> None:
    if not math.isfinite(value):
        raise error(message)


def _finite_inputs(
    findings: list[Finding],
    entries: list[BaselineEntry],
    threshold: float,
    prefix: str,
) -> None:
    _require_finite(threshold, f"{prefix}: non-finite threshold {threshold!r}")
    for entry in entries:
        _require_finite(
            entry.bound,
            f"{prefix}: baseline entry {entry.subject}: non-finite "
            f"bound {entry.bound!r}",
        )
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


def _empty_reason_detail(entry: BaselineEntry) -> str:
    return "".join(
        f" ({name}: {', '.join(value)})"
        for name, value in entry.extras.items()
        if isinstance(value, list) and value
    )


def _scan_entries(
    entries: list[BaselineEntry],
    today: datetime.date,
    enforcement: str,
    prefix: str,
) -> tuple[set[str], set[str], list[str], bool, bool]:
    expired: set[str] = set()
    empty: set[str] = set()
    failures: list[str] = []
    raw_failure = False
    blocking_failure = False
    for entry in entries:
        if not entry.reason.strip():
            empty.add(entry.subject)
            failures.append(
                f"{prefix}: baseline entry {entry.subject}: empty reason "
                f"(expected a non-empty reason){_empty_reason_detail(entry)}"
            )
            raw_failure = True
            if enforcement == "enforced":
                blocking_failure = True
        if entry.expires is not None and entry.expires < today:
            expired.add(entry.subject)
            print(
                f"{prefix}: expired baseline entry {entry.subject} "
                f"(expired {entry.expires.isoformat()})"
            )
    return expired, empty, failures, raw_failure, blocking_failure


def _record_unmeasured(
    entries: list[BaselineEntry],
    enforcement: str,
    threshold: float,
    *,
    scope: _UnmeasuredDomain,
    result: _UnmeasuredResults,
) -> None:
    for entry in entries:
        if entry.subject in scope.measured:
            continue
        if entry.subject in scope.empty:
            result.results.append(
                FindingResult(
                    subject=entry.subject,
                    value=0,
                    bound=entry.bound,
                    threshold=threshold,
                    baseline_reason=entry.reason,
                    blocking=enforcement == "enforced",
                    location="baseline",
                    covered_by_baseline=False,
                    expired=entry.subject in scope.expired,
                    error="empty baseline reason",
                    direction=entry.direction,
                )
            )
        if scope.domain.contains(entry.subject):
            result.resolved.append(entry.subject)
        else:
            result.unmeasured.append(entry.subject)


def _missing_min(
    finding: Finding,
    threshold: float,
    enforcement: str,
    prefix: str,
) -> _Verdict:
    reason = "unmeasured: no baseline entry for a min metric"
    message = (
        f"{prefix}: {finding.subject}: {reason} "
        f"(measured {baseline_number(finding.value)} at {finding.location})"
    )
    result = FindingResult(
        subject=finding.subject,
        value=finding.value,
        bound=None,
        threshold=threshold,
        baseline_reason=None,
        blocking=enforcement == "enforced",
        location=finding.location,
        covered_by_baseline=False,
        expired=False,
        error=reason,
        measurement=finding.measurement,
        locations=finding.locations,
        omitted_locations=finding.omitted_locations,
        direction="min",
        kind=finding.kind,
    )
    return _Verdict(
        result=result,
        failure=message,
        raw_failure=True,
        blocking_failure=enforcement == "enforced",
        unmeasured=True,
    )


def _valid_entry(
    entry: BaselineEntry | None,
    value: float,
    direction: str,
    *, expired: bool,
) -> bool:
    if entry is None or expired:
        return False
    if not entry.reason.strip():
        return False
    return _within(value, entry.bound, direction)


def _finding_result(
    finding: Finding,
    entry: BaselineEntry | None,
    *,
    status: _FindingStatus,
    rule: _FindingRule,
) -> FindingResult:
    result = FindingResult(
        subject=finding.subject,
        value=finding.value,
        bound=entry.bound if entry is not None else None,
        threshold=rule.threshold,
        baseline_reason=entry.reason if entry is not None else None,
        baseline_expires=entry.expires if entry is not None else None,
        blocking=status.blocking,
        location=finding.location,
        covered_by_baseline=status.valid_entry,
        expired=status.expired,
        measurement=finding.measurement,
        locations=finding.locations,
        omitted_locations=finding.omitted_locations,
        direction=rule.direction,
        kind=finding.kind,
    )
    if finding.subject in status.empty_reason_subjects:
        result.blocking = rule.enforcement == "enforced"
        result.error = "empty baseline reason"
    return result


def _verdict_failure(
    finding: Finding,
    entry: BaselineEntry | None,
    *,
    status: _FailureStatus,
    rule: _FailureRule,
) -> str | None:
    if finding.subject in status.empty_reason_subjects:
        return (
            f"{rule.prefix}: baseline entry {finding.subject}: empty reason "
            f"at {finding.location}"
        )
    if status.passes:
        return None
    return _format_failure(
        rule.prefix,
        finding,
        entry,
        severity=_FailureSeverity(
            expired=status.expired,
            threshold=rule.threshold,
            descriptor=rule.descriptor,
            direction=rule.direction,
        ),
    )


def _max_verdict(
    finding: Finding,
    entry: BaselineEntry | None,
    *,
    expired: bool,
    empty_reason_subjects: set[str],
    rule: _VerdictRule,
) -> _Verdict:
    threshold = rule.threshold
    outside = finding.value > threshold
    valid = _valid_entry(entry, finding.value, "max", expired=expired)
    passes = (not outside) or valid
    blocking = (not passes) and rule.enforcement == "enforced"
    result = _finding_result(
        finding,
        entry,
        status=_FindingStatus(
            expired=expired, valid_entry=valid, blocking=blocking, empty_reason_subjects=empty_reason_subjects
        ),
        rule=_FindingRule(threshold=threshold, enforcement=rule.enforcement, direction="max"),
    )
    failure = _verdict_failure(
        finding,
        entry,
        status=_FailureStatus(expired=expired, passes=passes, empty_reason_subjects=empty_reason_subjects),
        rule=_FailureRule(
            threshold=threshold, descriptor=rule.descriptor, direction="max", prefix=rule.prefix
        ),
    )
    return _Verdict(
        result=result,
        failure=failure,
        raw_failure=outside,
        blocking_failure=blocking or result.blocking,
        resolved=entry is not None and not outside,
        exception=outside and valid,
    )


def _min_verdict(
    finding: Finding,
    entry: BaselineEntry | None,
    *,
    expired: bool,
    empty_reason_subjects: set[str],
    rule: _VerdictRule,
) -> _Verdict:
    valid = _valid_entry(entry, finding.value, "min", expired=expired)
    blocking = (not valid) and rule.enforcement == "enforced"
    result = _finding_result(
        finding,
        entry,
        status=_FindingStatus(
            expired=expired, valid_entry=valid, blocking=blocking, empty_reason_subjects=empty_reason_subjects
        ),
        rule=_FindingRule(threshold=rule.threshold, enforcement=rule.enforcement, direction="min"),
    )
    failure = _verdict_failure(
        finding,
        entry,
        status=_FailureStatus(expired=expired, passes=valid, empty_reason_subjects=empty_reason_subjects),
        rule=_FailureRule(
            threshold=rule.threshold, descriptor=rule.descriptor, direction="min", prefix=rule.prefix
        ),
    )
    return _Verdict(
        result=result,
        failure=failure,
        raw_failure=not valid,
        blocking_failure=blocking or result.blocking,
    )


def _evaluate_finding(
    finding: Finding,
    direction: str,
    *,
    baseline: _BaselineIndex,
    rule: _VerdictRule,
) -> _Verdict:
    if finding.threshold is not None:
        rule = replace(rule, threshold=finding.threshold)
    direction = _subject_direction(rule.descriptor, direction, finding.subject)
    entry = baseline.by_subject.get(finding.subject)
    if direction == "min":
        if entry is None:
            return _missing_min(
                finding, rule.threshold, rule.enforcement, rule.prefix
            )
        return _min_verdict(
            finding,
            entry,
            expired=finding.subject in baseline.expired_subjects,
            empty_reason_subjects=baseline.empty_reason_subjects,
            rule=rule,
        )
    return _max_verdict(
        finding,
        entry,
        expired=finding.subject in baseline.expired_subjects,
        empty_reason_subjects=baseline.empty_reason_subjects,
        rule=rule,
    )


def _accumulate_verdict(
    verdict: _Verdict,
    results: list[FindingResult],
    resolved: list[str],
    unmeasured: list[str],
    failures: list[str],
) -> None:
    results.append(verdict.result)
    if verdict.failure is not None:
        failures.append(verdict.failure)
    if verdict.resolved:
        resolved.append(verdict.result.subject)
    if verdict.unmeasured:
        unmeasured.append(verdict.result.subject)


def _report(
    prefix: str,
    by_subject: dict[str, BaselineEntry],
    domain: Domain,
    *,
    results: _RatchetMessages,
) -> None:
    for message in results.failures:
        print(message, file=sys.stderr)
    for subject in results.resolved:
        print(f"{prefix}: resolved {subject}")
    for subject in results.unmeasured:
        if subject in by_subject:
            print(
                f"{prefix}: unmeasured {subject} (outside "
                f"{domain.description}); kept"
            )


def _evaluate_all(
    findings: list[Finding],
    direction: str,
    *,
    baseline: _BaselineIndex,
    rule: _VerdictRule,
    initial: _PriorFailures,
) -> _Evaluation:
    raw_failure = initial.raw_failure
    blocking_failure = initial.blocking_failure
    measured: dict[str, float] = {}
    results: list[FindingResult] = []
    resolved: list[str] = []
    unmeasured: list[str] = []
    exceptions = False
    for finding in findings:
        if finding.subject in measured:
            raise GateError(
                f"{rule.prefix}: duplicate measured subject {finding.subject!r}"
            )
        measured[finding.subject] = finding.value
        verdict = _evaluate_finding(
            finding,
            direction,
            baseline=baseline,
            rule=rule,
        )
        _accumulate_verdict(
            verdict, results, resolved, unmeasured, initial.failures
        )
        raw_failure |= verdict.raw_failure
        blocking_failure |= verdict.blocking_failure
        exceptions |= verdict.exception
    return _Evaluation(
        measured=measured,
        results=results,
        resolved=resolved,
        unmeasured=unmeasured,
        failures=initial.failures,
        raw_failure=raw_failure,
        blocking_failure=blocking_failure,
        exceptions=exceptions,
    )


def evaluate(
    findings: list[Finding],
    entries: list[BaselineEntry],
    *,
    domain: Domain,
    today: datetime.date | None = None,
    criteria: RatchetCriteria,
) -> RatchetResult:
    """Compare measured subjects with their thresholds and accepted bounds within the measured domain."""
    threshold = criteria.threshold
    enforcement = criteria.enforcement
    prefix = criteria.prefix
    direction = criteria.direction
    today = today or RUN_DATE.get() or datetime.date.today()
    _finite_inputs(findings, entries, threshold, prefix)
    entries = [
        replace(
            entry,
            direction=_subject_direction(criteria.descriptor, direction, entry.subject),
        )
        for entry in entries
    ]
    by_subject = {entry.subject: entry for entry in entries}
    (
        expired_subjects,
        empty_reason_subjects,
        failures,
        raw_failure,
        blocking_failure,
    ) = _scan_entries(entries, today, enforcement, prefix)
    evaluation = _evaluate_all(
        findings,
        direction,
        baseline=_BaselineIndex(
            by_subject=by_subject,
            expired_subjects=expired_subjects,
            empty_reason_subjects=empty_reason_subjects,
        ),
        rule=_VerdictRule(
            threshold=threshold, enforcement=enforcement, prefix=prefix, descriptor=criteria.descriptor
        ),
        initial=_PriorFailures(failures=failures, raw_failure=raw_failure, blocking_failure=blocking_failure),
    )
    _record_unmeasured(
        entries,
        enforcement,
        threshold,
        scope=_UnmeasuredDomain(
            measured=evaluation.measured, empty=empty_reason_subjects, expired=expired_subjects, domain=domain
        ),
        result=_UnmeasuredResults(
            results=evaluation.results, resolved=evaluation.resolved, unmeasured=evaluation.unmeasured
        ),
    )
    _report(
        prefix,
        by_subject,
        domain,
        results=_RatchetMessages(
            failures=evaluation.failures, resolved=evaluation.resolved, unmeasured=evaluation.unmeasured
        ),
    )
    return RatchetResult(
        findings=evaluation.results,
        resolved=evaluation.resolved,
        unmeasured=evaluation.unmeasured,
        entries=entries,
        measured=evaluation.measured,
        outcome="fail" if evaluation.raw_failure else "pass",
        satisfied=not evaluation.blocking_failure,
        exceptions=evaluation.exceptions,
        direction=direction,
        adapter=criteria.adapter,
    )


def _prune_entry(
    entry: BaselineEntry, value: float, result: RatchetResult
) -> BaselineEntry:
    direction = entry.direction
    if direction == "min":
        return replace(entry, bound=max(entry.bound, value))
    return replace(entry, bound=min(entry.bound, value))


def pruned_entries(result: RatchetResult) -> list[BaselineEntry]:
    """Tighten or remove accepted bounds only when the measured evidence supports the change."""
    if not result.satisfied:
        raise GateError("cannot prune while the check fails")
    resolved = set(result.resolved)
    unmeasured = set(result.unmeasured)
    pruned: list[BaselineEntry] = []
    for entry in result.entries:
        if entry.subject in resolved:
            continue
        value = result.measured.get(entry.subject)
        if value is None:
            if entry.subject in unmeasured:
                pruned.append(entry)
            continue
        pruned.append(_prune_entry(entry, value, result))
    return pruned


def _needs_recording(finding: FindingResult) -> bool:
    return not finding.covered_by_baseline and (
        finding.error is not None
        or finding.direction == "min"
        or finding.value > finding.threshold
    )


def _recorded_extras(finding: FindingResult, extras: tuple[str, ...]) -> dict[str, list[str]]:
    fields: dict[str, list[str]] = {}
    for name in extras:
        if name == BASELINE_FILES and finding.locations:
            fields[name] = sorted({location.path for location in finding.locations})
        else:
            raise GateError(f"{finding.subject}: missing required field {name}")
    return fields


def _recorded_bound(result: RatchetResult, finding: FindingResult) -> float:
    subject = finding.subject
    if not isinstance(subject, str) or not subject.strip():
        raise GateError("finding missing required field subject")
    if subject not in result.measured or finding.kind == "not-scanned":
        raise GateError(f"{subject}: unmeasured subject")
    return result.measured[subject]


def recorded_entries(
    result: RatchetResult, reason: str, *, extras: tuple[str, ...] = (),
) -> list[BaselineEntry]:
    """Build entries from uncovered measurements while preserving existing subjects."""
    existing = {entry.subject for entry in result.entries}
    additions = []
    for finding in result.findings:
        if not _needs_recording(finding):
            continue
        subject = finding.subject
        bound = _recorded_bound(result, finding)
        if subject in existing:
            raise GateError(
                f"{subject}: existing baseline entry does not cover this finding "
                "(check bound, reason or expiry)"
            )
        additions.append(BaselineEntry(
            subject, bound, reason,
            extras=_recorded_extras(finding, extras), direction=finding.direction,
        ))
    return additions
