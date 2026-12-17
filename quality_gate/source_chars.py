"""Source-character lint: reject invisible control characters in source.

The character table rejects C0 controls except TAB, LF and the
contextual form feed and CR, plus DEL, C1 and bidi controls. Form feed
is allowed at the start of a line and CR is allowed in CRLF. If the data
cannot be decoded, scan for ASCII controls and report columns as byte
offsets.
"""
from __future__ import annotations

import bisect
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TypedDict, TypeVar

from . import policy
from .guidance import AdapterGuidance
from .adapter_core import OCCURRENCE_FAILURE_WORDING, AdapterContext, AdapterDescriptor, ProfileRule
from .adapter_core import CatalogRule
from .files import (
    DiffBase,
    diff_base,
    live_diff_paths,
    read_regular,
    select_files,
    untracked_files,
)
from .gate_result import (
    PATH_FIELD,
    CheckResult,
    RatchetRecord,
    configuration_error,
    finish_ratchet,
    ratchet_error,
)
from .policy import (
    ConfigError,
    GateError,
    ParsedSpec,
    RawTable,
    optional_boolean,
    optional_string,
    string_list,
)
from .ratchet import Finding, Location
from .runner import mark_step

METRIC_VERSION = "source-chars/1"
ALLOW_NAMES = ("tab", "lf", "crlf", "form-feed-at-line-start")
DENY_NAMES = ("nul", "bare-cr", "esc", "del", "c1", "bidi")
_CONTEXT = r"|(?<=[^\n])\x0c|\r(?!\n)"
_REJECTED = re.compile(
    r"[\x00-\x08\x0b\x0e-\x1f\x7f\x80-\x9f\u202a-\u202e\u2066-\u2069]"
    + _CONTEXT
)
_REJECTED_BYTES = re.compile(
    rb"[\x00-\x08\x0b\x0e-\x1f\x7f]" + _CONTEXT.encode()
)


@dataclass(frozen=True)
class _SourceCharsSpec:
    scope: str
    base: str
    include_untracked: bool


def _validated_names(
    raw: RawTable,
    key: str,
    expected: tuple[str, ...],
    path: Path,
    full_key: str,
) -> None:
    """Read a name array and reject missing, duplicate or blank entries."""
    if key not in raw:
        return
    values = string_list(raw, key, path, f"{full_key}.{key}")
    if set(values) != set(expected) or len(values) != len(expected):
        raise ConfigError(
            f"{path}: {full_key}.{key}: expected exactly "
            f"{', '.join(expected)}; got {', '.join(values) or 'nothing'}"
        )


def _parse_spec(
    raw: RawTable, root: Path, path: Path, full_key: str
) -> ParsedSpec:
    """Validate source selection controls and any allowed code points in policy."""
    _validated_names(raw, "allow", ALLOW_NAMES, path, full_key)
    _validated_names(raw, "deny", DENY_NAMES, path, full_key)
    scope = optional_string(raw, "scope", "all", path, full_key)
    if scope not in ("all", "changed"):
        raise ConfigError(f"{path}: {full_key}.scope: expected one of all, changed; got {scope!r}")
    spec = _SourceCharsSpec(
        scope,
        optional_string(raw, "base", "HEAD^", path, full_key),
        optional_boolean(raw, "include_untracked", default=True, path=path, full_key=full_key),
    )
    return ParsedSpec(
        spec,
        METRIC_VERSION,
        ("static",),
        threshold=0,
        diff_reference=spec.base if spec.scope == "changed" else None,
    )


def _label(code: int) -> str:
    return f"U+{code:04X}"


def _subject(relative: str, name: str) -> str:
    return f"{relative}:{name}"


def _line_starts(text: str | bytes) -> list[int]:
    """The offset of each line, preceded by -1 so line 1 starts there."""
    newline = ord("\n") if isinstance(text, bytes) else "\n"
    return [-1] + [index for index, value in enumerate(text) if value == newline]


_EncodedText = TypeVar("_EncodedText", str, bytes)


def _rejected_findings(
    relative: str, text: _EncodedText, pattern: re.Pattern[_EncodedText]
) -> list[Finding]:
    """One finding per rejected code point, counting every occurrence."""
    starts = _line_starts(text)
    grouped: dict[int, list[tuple[int, int]]] = {}
    for match in pattern.finditer(text):
        start = match.start()
        value = text[start]
        code = value if isinstance(value, int) else ord(value)
        line = bisect.bisect_left(starts, start)
        grouped.setdefault(code, []).append((line, start - starts[line - 1]))
    return [
        _finding(relative, code, positions)
        for code, positions in grouped.items()
    ]


class _CharacterMeasurement(TypedDict):
    path: str
    line: int
    column: int
    codepoint: str


class _DecodeMeasurement(TypedDict):
    path: str
    byte_offset: int
    line: int
    column: int


def _line_ranges(
    relative: str, positions: list[tuple[int, int]]
) -> tuple[Location, ...]:
    ranges: list[Location] = []
    start = end = positions[0][0]
    for line, _column in positions[1:]:
        if line <= end + 1:
            end = line
        else:
            ranges.append(Location(relative, start, end))
            start = end = line
    ranges.append(Location(relative, start, end))
    return tuple(ranges)


def _finding(
    relative: str, code: int, positions: list[tuple[int, int]]
) -> Finding:
    label = _label(code)
    first_line, first_column = positions[0]
    return Finding(
        _subject(relative, label),
        len(positions),
        f"{relative}:{first_line}:{first_column}",
        measurement=dict(_CharacterMeasurement(
            path=relative, line=first_line, column=first_column, codepoint=label,
        )),
        locations=_line_ranges(relative, positions),
        rule=f"{ADAPTER.name}/character",
    )


def _decode_finding(
    relative: str, source_bytes: bytes, error: UnicodeDecodeError
) -> Finding:
    line = source_bytes.count(b"\n", 0, error.start) + 1
    column = error.start - source_bytes.rfind(b"\n", 0, error.start)
    return Finding(
        _subject(relative, "decode"),
        1,
        f"{relative}:byte {error.start}",
        measurement=dict(_DecodeMeasurement(
            path=relative, byte_offset=error.start, line=line, column=column,
        )),
        locations=(Location(relative, line, line),),
        kind="decode",
        rule=f"{ADAPTER.name}/decode",
    )


def _not_scanned_finding(relative: str) -> Finding:
    """A path the scan never read: there is no line to point at."""
    return Finding(
        _subject(relative, "not-scanned"),
        1,
        relative,
        measurement={PATH_FIELD: relative},
        locations=None,
        kind="not-scanned",
        rule=f"{ADAPTER.name}/not-scanned",
    )


def _file_findings(relative: str, source_bytes: bytes) -> list[Finding]:
    try:
        text = source_bytes.decode("utf-8")
    except UnicodeDecodeError as error:
        return [
            *_rejected_findings(relative, source_bytes, _REJECTED_BYTES),
            _decode_finding(relative, source_bytes, error),
        ]
    return _rejected_findings(relative, text, _REJECTED)


def _scan_file(root: Path, relative: str) -> list[Finding]:
    source_bytes = read_regular(root, relative)
    if source_bytes is None:
        return [_not_scanned_finding(relative)]
    return _file_findings(relative, source_bytes)


def _measure_source_chars(root: Path, files: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    for relative in files:
        findings.extend(_scan_file(root, relative))
    findings.sort(key=lambda item: item.subject)
    return findings


def _changed_files(root: Path, spec: _SourceCharsSpec, base: DiffBase) -> list[str]:
    names = live_diff_paths(root, base.commit, "source-character change selection", include_deleted=False)
    if spec.include_untracked:
        names.extend(untracked_files(root))
    return list(dict.fromkeys(names))


def _source_chars_measurement(
    context: AdapterContext,
) -> tuple[list[str], list[Finding], DiffBase | None]:
    spec = context.check.spec
    assert isinstance(spec, _SourceCharsSpec)
    mark_step("file selection")
    selected = select_files(
        context.config, context.check, context.files, context.classes, context.language_drivers,
    )[0]
    base = None
    if spec.scope == "changed":
        base = diff_base(
            context.root, spec.base,
            resolved=context.base_override,
        )
        changed = set(_changed_files(context.root, spec, base))
        selected = [relative for relative in selected if relative in changed]
    mark_step("source character scan")
    return selected, _measure_source_chars(context.root, selected), base


def _run_source_chars(context: AdapterContext) -> CheckResult:
    """Report suspicious source characters at exact file and line locations."""
    check = context.check
    start = time.monotonic()
    try:
        _selected, findings, base = _source_chars_measurement(context)
    except ConfigError as error:
        return configuration_error(check, start, context.prefix, error)
    except GateError as error:
        return ratchet_error(check, start, context.prefix, error)
    result = finish_ratchet(
        check,
        context.prefix,
        start,
        f"{len(findings)} character subjects measured",
        record=RatchetRecord(findings=findings),
    )
    result.measurement = (
        None if base is None else {"base": base.measurement()}
    )
    return result


ADAPTER = AdapterDescriptor(
    "source_chars",
    ("scope", "base", "include_untracked", "allow", "deny"),
    _parse_spec,
    _run_source_chars,
    location_coverage="complete",
    subject_noun="character",
    failure_wording=OCCURRENCE_FAILURE_WORDING,
    runs_suite=False,
    judges_tests=True,
    judges_non_code=True,
    file_local=True,
    measures="tree",
    profile_rule=ProfileRule(0, required=True, repository_wide=True, coverage_priority=20),
    can_skip_empty_selection=lambda _context: True,
    layer=policy.DETAIL_LAYER,
    guidance=AdapterGuidance(
        principle=(
            "Keep source text readable and use visible, deliberate representations of special characters."
        ),
        fixes=(
            "Remove unintended invisible, control or deceptive characters.",
            "Use the language's explicit escape when a character is intentional data.",
            "Normalize source encoding or line endings where they violate the declared format.",
        ),
        refused=(
            "Replacing a flagged character with another visually deceptive character.",
            "Disabling source scanning to preserve ambiguous text.",
        ),
    ),
    rules=(
        CatalogRule('character', ()), CatalogRule('decode', ()), CatalogRule('not-scanned', ()),
    ),
)
