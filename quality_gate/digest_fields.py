"""Bind declared public digest fields to whole literal occurrences in records."""
from __future__ import annotations

import re
import tomllib
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import date, datetime, time
from fnmatch import fnmatchcase
from functools import partial
from itertools import pairwise
from typing import NamedTuple, TypeGuard

from .json_input import load_json

SHA256 = "sha256"
HEX_WIDTHS = {SHA256: 64, "sha384": 96, "sha512": 128}
_LOWER_HEX = re.compile(rb"[0-9a-f]+")
_YAML_KEY = re.compile(rb"""([A-Za-z_][\w.-]*|'[\w.-]+'|"[\w.-]+"):(?:[ \t]+(.*))?\Z""")
_YAML_ONE_LINE = re.compile(rb"(?:'[^']*'|\"[^\"\\]*\"|\[\]|\{\})(?:[ \t]+#.*)?\Z")
_YAML_NUMBER = re.compile(rb"(?:[0-9]+(?:e[0-9]+)?|0b[01]+)\Z")
_YAML_KEYWORDS = frozenset({"true", "false", "null", "yes", "no", "on", "off"})
_YAML_UNSUPPORTED = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x85\u2028\u2029\ufeff]|\r(?!\n)")
_YAML_SEQUENCE_ITEM = re.compile(rb"-(?:[ \t]|$)")
_YAML_OPAQUE_UNSUPPORTED = re.compile(rb"""['"[\]{}!&*|>]""")

Span = tuple[int, int]
Pointer = tuple[str, ...]
type RecordValue = (
    str | int | float | bool | date | datetime | time | None
    | dict[str, RecordValue] | list[RecordValue]
)


def is_record_value[Value](decoded: Value) -> TypeGuard[RecordValue]:
    """Validate values in decoded JSON or TOML trees, whose keys are strings."""
    pending = [decoded]
    while pending:
        match pending.pop():
            case dict() as mapping:
                pending.extend(mapping.values())
            case list() as sequence:
                pending.extend(sequence)
            case str() | int() | float() | date() | time() | None:
                continue
            case _:
                return False
    return True


class _ComparedValue(NamedTuple):
    pointer: Pointer
    original: RecordValue
    marked: RecordValue


@dataclass(frozen=True)
class Declaration:
    """Bind a structured field and digest algorithm to the policy owner responsible for its value."""
    paths: tuple[str, ...]
    pointer: Pointer
    algorithm: str
    writer: str
    reason: str

    def matches(self, pointer: Pointer, value: bytes) -> bool:
        """Check whether a scanned field has the declared pointer and valid digest spelling."""
        return _is_digest(value, self.algorithm) and _matches_pointer(self.pointer, pointer)


def _is_digest(value: bytes, algorithm: str) -> bool:
    return len(value) == HEX_WIDTHS[algorithm] and is_lower_hex(value)


def is_lower_hex(value: bytes) -> bool:
    """Accept lowercase ASCII hexadecimal digits without accepting whitespace or a prefix."""
    return _LOWER_HEX.fullmatch(value) is not None


def _matches_pointer(pattern: Pointer, pointer: Pointer) -> bool:
    if pattern[0] == "**":
        pattern = pattern[1:]
        pointer = pointer[-len(pattern):]
    return len(pattern) == len(pointer) and all(
        fnmatchcase(part, key) for key, part in zip(pattern, pointer, strict=True)
    )


def declarations_for(path: str, declarations: tuple[Declaration, ...]) -> tuple[Declaration, ...]:
    """Select the policy declarations whose path patterns match the structured source file."""
    if _record_suffix(path) not in _RECORD_READERS:
        return ()
    return tuple(item for item in declarations if any(fnmatchcase(path, pattern) for pattern in item.paths))


def _record_suffix(path: str) -> str:
    if path.endswith(".json.gz"):
        return "json.gz"
    _, separator, suffix = path.rpartition(".")
    return suffix if separator else ""


def _markers(source_bytes: bytes, spans: set[Span]) -> tuple[bytearray, dict[str, Span]]:
    marked = bytearray(source_bytes)
    markers = {}
    previous_end = 0
    for start, end in sorted(spans):
        if start < previous_end:
            raise ValueError("overlapping digest scalar spans")
        marker = f"qgdigestmarker{start:016x}".ljust(end - start, "z")
        marked[start:end] = marker.encode("ascii")
        markers[marker] = (start, end)
        previous_end = end
    return marked, markers


def _paired_children(value: _ComparedValue) -> Iterable[_ComparedValue]:
    pointer, original, marked = value
    if original == marked:
        return
    match original, marked:
        case dict() as before, dict() as after if before.keys() == after.keys():
            for key in before:
                assert isinstance(key, str)
                yield _ComparedValue((*pointer, key), before[key], after[key])
        case list() as before, list() as after if len(before) == len(after):
            for index, (old, new) in enumerate(zip(before, after, strict=True)):
                yield _ComparedValue((*pointer, str(index)), old, new)


def _bound_markers(
    root: _ComparedValue, source_bytes: bytes, markers: dict[str, Span],
) -> dict[Span, Pointer]:
    bound: dict[Span, Pointer] = {}
    pending = [root]
    while pending:
        value = pending.pop()
        pointer, old, new = value
        span = markers.get(new) if isinstance(new, str) else None
        if span is not None and old == source_bytes[slice(*span)].decode("ascii"):
            bound[span] = pointer
        pending.extend(_paired_children(value))
    return bound


def _marked_fields[Decoded](
    parse: Callable[[str], Decoded], source_bytes: bytes, spans: set[Span],
) -> dict[Span, Pointer]:
    """Require a marked span to be the entire parsed scalar at the same pointer."""
    try:
        marked, markers = _markers(source_bytes, spans)
        original = parse(source_bytes.decode("utf-8"))
        modified = parse(marked.decode("utf-8"))
        if is_record_value(original) and is_record_value(modified):
            return _bound_markers(_ComparedValue((), original, modified), source_bytes, markers)
        return {}
    except (ValueError, RecursionError):
        return {}


@dataclass
class _YamlFrame:
    indent: int
    pointer: Pointer
    fields: set[str] = field(default_factory=set)
    sequence: bool = False

    def add(self, key: bytes) -> Pointer:
        bare = key[:1] not in (b"'", b'"')
        name = key.decode("ascii") if bare else key[1:-1].decode("ascii")
        if name in self.fields or (bare and name.lower() in _YAML_KEYWORDS):
            raise ValueError("ambiguous YAML mapping key")
        self.fields.add(name)
        return (*self.pointer, name)


def _indent(line: bytes) -> int:
    return len(line) - len(line.lstrip(b" "))


def _yaml_lines(source_bytes: bytes) -> list[tuple[int, bytes]]:
    lines = []
    offset = 0
    for raw in source_bytes.splitlines(keepends=True):
        line = raw.rstrip(b"\r\n")
        if line.strip() and not line.lstrip(b" ").startswith(b"#"):
            lines.append((offset, line))
        offset += len(raw)
    return lines


def _yaml_quoted_value(value: bytes, *, continued: bool) -> bytes:
    if not _YAML_ONE_LINE.fullmatch(value) or continued:
        raise ValueError("unsupported multiline or flow YAML value")
    return value[1:].split(value[:1], 1)[0] if value[:1] in (b"'", b'"') else b""


def _yaml_value(value: bytes, *, continued: bool) -> bytes:
    if value[:1] in (b"'", b'"', b"[", b"{"):
        return _yaml_quoted_value(value, continued=continued)
    if value[:1] in (b"!", b"&", b"*", b"|", b">"):
        raise ValueError("unsupported tagged, aliased or block YAML value")
    plain = value.partition(b" #")[0].rstrip(b" \t")
    return plain if not continued and not _YAML_NUMBER.fullmatch(plain) else b""


class _YamlMappings:
    def __init__(self) -> None:
        self.frames = [_YamlFrame(0, ())]
        self.opaque_indent = -1
        self.indentless_sequence = -1

    def _opaque(self, content: bytes, indent: int) -> bool:
        if not 0 <= self.opaque_indent < indent:
            self.opaque_indent = -1
            if not _YAML_SEQUENCE_ITEM.match(content):
                return False
            self._begin_sequence(indent)
            self.opaque_indent = indent
        if _YAML_OPAQUE_UNSUPPORTED.search(content):
            raise ValueError("unsupported syntax in an opaque YAML sequence or continuation")
        return True

    def _entry(self, content: bytes, indent: int) -> re.Match[bytes] | None:
        if self._opaque(content, indent):
            return None
        return self._mapping_entry(content, indent)

    def _frame(self, indent: int) -> _YamlFrame:
        while self.frames[-1].indent > indent:
            self.frames.pop()
        frame = self.frames[-1]
        if frame.indent != indent:
            raise ValueError("unsupported YAML mapping indentation")
        return frame

    def _begin_sequence(self, indent: int) -> None:
        if self.indentless_sequence == indent:
            return
        self.indentless_sequence = -1
        frame = self._frame(indent)
        if frame.fields:
            raise ValueError("cannot mix YAML mapping and sequence entries")
        frame.sequence = True

    def _mapping_entry(self, content: bytes, indent: int) -> re.Match[bytes]:
        self.indentless_sequence = -1
        frame = self._frame(indent)
        match = _YAML_KEY.fullmatch(content)
        if match is None or frame.sequence:
            raise ValueError("unsupported YAML mapping entry")
        return match

    def read(self, offset: int, line: bytes, next_indent: int) -> tuple[Span, Pointer] | None:
        indent = _indent(line)
        match = self._entry(line[indent:], indent)
        if match is None:
            return None
        pointer = self.frames[-1].add(match[1])
        continued = next_indent > indent
        value = match[2] or b""
        if not value or value.startswith(b"#"):
            if continued:
                self.frames.append(_YamlFrame(next_indent, pointer))
            self.indentless_sequence = indent
            return None
        return self._scalar(offset + indent + match.start(2), value, indent, continued=continued), pointer

    def _scalar(self, start: int, value: bytes, indent: int, *, continued: bool) -> Span:
        scalar = _yaml_value(value, continued=continued)
        if continued:
            self.opaque_indent = indent
        start += value[:1] in (b"'", b'"')
        return start, start + len(scalar)


def _yaml_members(lines: list[tuple[int, bytes]]) -> Iterable[tuple[Span, Pointer]]:
    mappings = _YamlMappings()
    for (offset, line), (_, following) in pairwise([*lines, (0, b"")]):
        if (member := mappings.read(offset, line, _indent(following))) is not None:
            yield member


def _yaml_fields(source_bytes: bytes, spans: set[Span]) -> dict[Span, Pointer]:
    """Read unambiguous block-mapping scalars; leave sequences and continuations opaque."""
    try:
        if _YAML_UNSUPPORTED.search(source_bytes.decode("utf-8")):
            return {}
        return {span: pointer for span, pointer in _yaml_members(_yaml_lines(source_bytes)) if span in spans}
    except ValueError:
        return {}


_JSON_FIELDS = partial(_marked_fields, load_json)
_RECORD_READERS: dict[str, Callable[[bytes, set[Span]], dict[Span, Pointer]] | None] = {
    "json": _JSON_FIELDS,
    "json.gz": _JSON_FIELDS,
    "toml": partial(_marked_fields, tomllib.loads),
    "yaml": _yaml_fields,
    "yml": _yaml_fields,
    "py": None,
}


def structured_fields(path: str, source_bytes: bytes, spans: set[Span]) -> dict[Span, Pointer]:
    """Locate structured scalar values at the exact byte spans supplied by the scanner."""
    reader = _RECORD_READERS.get(_record_suffix(path))
    return reader(source_bytes, spans) if reader is not None else {}
