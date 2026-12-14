"""Inspect candidate snapshots using the pinned secret scanner and configured payload proofs."""
from __future__ import annotations

import ast
import hashlib
import io
import keyword
import os
import re
import shutil
import stat
import sys
import time
import tokenize
import warnings
import zlib
from array import array
from bisect import bisect_left
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from functools import cached_property, partial
from itertools import chain
from pathlib import Path
from typing import Final, NamedTuple

from . import digest_fields
from .adapter_core import AdapterContext, AdapterDescriptor, ProfileRule
from .digest_fields import RecordValue, is_record_value
from .files import PYTHON_SUFFIX, GitExecution, enumerate_entries, parent_fd, run_git
from .gate_result import (
    PATH_FIELD,
    CheckResult,
    check_result,
    measurement_payload,
)
from .graph_evidence import SourceReadError
from .json_input import load_json as load_json
from .policy import (
    RATCHET_BUDGET_SECONDS,
    ConfigError,
    DuplicateKey,
    GateError,
    IntegerBounds,
    ParsedSpec,
    RawTable,
    UnsupportedError,
    check_keys,
    config_error,
    integer,
    string,
    string_list,
    unique,
    validate_exact_path,
    validate_module_path,
)
from .python_syntax import read_python
from .runner import (
    COMPLETED,
    EXECUTION_ERROR,
    Diagnostics,
    RunLimits,
    RunResult,
    mark_step,
    remaining_budget,
    run,
    temporary_directory,
)
from .static_findings import SourceMeasurement
from .tools import tool_binary

_FINDINGS_EXIT = 3
_SCANNER_IGNORE_FILES = frozenset({".betterleaksignore", ".gitleaksignore"})
_MAX_RECORD_BYTES = 16 << 20
_MAX_COMPRESSED_BYTES = 16 << 20
MAX_GIT_PAYLOAD_BYTES = 16 << 20
MAX_GZIP_PAYLOAD_BYTES = 32 << 20
GIT_BLOB_FIELD = "blob"
FULL_GIT_OBJECT = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
_PROMISOR_CONFIG = r"^(extensions\.partialclone|remote\..+\.promisor)$"
_DIGEST_WIDTH = 64
_REDACTED_ASSIGNMENT = re.compile(r'([A-Za-z0-9_.-]+"[ \t]*:[ \t]*")REDACTED"')
_PYTHON_REDACTED_ASSIGNMENT = re.compile(r"""([A-Za-z0-9_.-]+["'][ \t]*:[ \t]*(["']))REDACTED\2""")
_SHA256 = re.compile(rb"[0-9a-f]{64}")
_HEX = re.compile(rb"[0-9A-Fa-f]+")
_DIGEST_ALGORITHMS = {width: algorithm for algorithm, width in digest_fields.HEX_WIDTHS.items()}
_DIGEST_WIDTHS = frozenset(_DIGEST_ALGORITHMS)
_MARKER = "verified-provenance-position"
_GIT_FINDING_FIELDS = ("Commit", "Author", "Email", "Date", "Message")
_POSITION_FIELDS = ("StartLine", "EndLine", "StartColumn", "EndColumn")
_RULE_ID = "RuleID"
_MATCH = "Match"
_SECRET = "Secret"
_FILE = "File"
_ATTRIBUTES = "Attributes"
_TAGS = "Tags"
_SYMLINK_FILE = "SymlinkFile"
_FINGERPRINT = "Fingerprint"
_RESOURCE = "resource"
_REDACTED = "REDACTED"
_SYNTAX_WARNING_ACTION: Final = "error"
_MISSING_METADATA = "Betterleaks report is missing finding metadata or coordinates"
_MATCH_FIELDS = {_RULE_ID, _MATCH, _SECRET, *_POSITION_FIELDS}
_RAW_FINDING_FIELDS = {
    *_MATCH_FIELDS, _FILE,
    _ATTRIBUTES, _TAGS, _FINGERPRINT, _SYMLINK_FILE, "Description", "Entropy", *_GIT_FINDING_FIELDS,
}
_GENERIC_API_KEY = "generic-api-key"
_DIGEST_FIELD_RULES = frozenset({_GENERIC_API_KEY, "generic-password", "generic-username"})
_DIGEST_FIELD_REDACTION = re.compile(r"((?:(?!REDACTED)[\t -~])+)REDACTED((?:(?!REDACTED)[\t -~])*)")
_OpenParent = Callable[[Path, str], int]
_DigestSpan = tuple[int, int, str]
type _GitRun = Callable[[tuple[str, ...], dict[str, str], int], RunResult | None]
type _ScanRun = Callable[[list[str]], RunResult]
type _ReportRun = Callable[[Iterable[str], tuple[str, ...]], RunResult]


class _Coordinate(NamedTuple):
    """Identify one finding using its path, rule and physical range."""
    path: str
    rule: str
    start_line: int
    end_line: int
    start_column: int
    end_column: int


@dataclass(frozen=True)
class _Finding:
    coordinate: _Coordinate = field(compare=False)
    template: str | None = field(compare=False)
    raw_file: bool = field(compare=False)
    direct: bool = field(compare=False)
    raw: dict[str, RecordValue] = field(repr=False)


class _ProofRefusalError(GateError):
    """Reject an attempted digest proof while leaving the scanner finding in place."""


@dataclass(frozen=True)
class _GzipDigests:
    """Carry the fingerprint of a compressed payload and the digest of its decoded bytes."""
    compressed: str
    decoded: str


@dataclass(frozen=True)
class _GitPayload:
    """Pin a historical payload's path, commit, blob and expected size for exact retrieval."""
    path: str
    commit: str
    blob: str
    size: int


@dataclass(frozen=True)
class _GzipPayload:
    """Describe how to verify the encoded file and bound the decoded gzip content."""
    path: str
    compressed_sha256: str
    decoded_size: int


Payload = str | _GitPayload | _GzipPayload


@dataclass(frozen=True)
class _Provenance:
    """Tie one structured digest value to the exact payload that justifies its spelling."""
    record: str
    pointer: tuple[str, ...]
    payload: Payload
    payload_sha256: str
    gzip: _GzipDigests | None = None


def _copy_regular(parent: int, name: str, destination: Path, relative: str) -> None:
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    with os.fdopen(fd, "rb") as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise ValueError(f"{relative}: expected a regular file")
        with destination.open("wb") as target:
            shutil.copyfileobj(source, target)


def _copy_input(root: Path, destination: Path, relative: str, open_parent: _OpenParent) -> bool | None:
    """Capture a file without following links. Return whether the source was regular."""
    parent = open_parent(root, relative)
    name = Path(relative).name
    try:
        mode = os.stat(name, dir_fd=parent, follow_symlinks=False).st_mode
        if stat.S_ISDIR(mode):
            return None
        destination.parent.mkdir(parents=True, exist_ok=True)
        if stat.S_ISLNK(mode):
            destination.write_bytes(os.fsencode(os.readlink(name, dir_fd=parent)))
            return False
        if not stat.S_ISREG(mode):
            raise ValueError(f"{relative}: expected a regular file or symlink")
        _copy_regular(parent, name, destination, relative)
        return True
    finally:
        os.close(parent)


def _snapshot(
    root: Path, directory: Path, selected: Iterable[str], open_parent: _OpenParent,
) -> dict[str, bool]:
    paths = {}
    for relative in selected:
        parent = (root / relative).parent
        if parent.resolve() != parent:
            continue
        regular = _copy_input(root, directory / relative, relative, open_parent)
        if regular is not None:
            paths[relative] = regular
    return paths


def _scanner_argv(binary: Path) -> list[str]:
    return [
        str(binary), "dir", "--no-banner", "--no-color", "--redact=100",
        "--validation=false", "--unsafe-auto-load-config=false",
        "--gitleaks-ignore-path=/dev/null", "--ignore-gitleaks-allow",
    ]


@dataclass(frozen=True, kw_only=True)
class _DigestPattern:
    prefix: bytes
    suffix: bytes
    width: int


@dataclass(frozen=True, kw_only=True)
class _PayloadProofs:
    """Carry the declarations and tracked paths that can establish a match as a verified digest."""
    declarations: tuple[_Provenance, ...]
    tracked: set[str]
    field_declarations: tuple[digest_fields.Declaration, ...] = ()


@dataclass(frozen=True, kw_only=True)
class _VerifiedScannerExecution:
    """Supply guarded file, scanner and historical Git access for payload verification."""
    open_parent: _OpenParent
    run: _ScanRun
    git_run: _GitRun


def _stash_ignore_files(directory: Path, paths: Mapping[str, bool]) -> dict[str, bytes]:
    stashed = {}
    for name in sorted(_SCANNER_IGNORE_FILES & paths.keys()):
        target = directory / name
        stashed[name] = target.read_bytes()
        target.unlink()
    return stashed


def _scan_passes(directory: Path, paths: Mapping[str, bool]) -> Iterable[tuple[str, ...]]:
    stashed = _stash_ignore_files(directory, paths)
    yield (".",)
    if stashed:
        for name, content in stashed.items():
            (directory / name).write_bytes(content)
        yield tuple(stashed)


def _pointer_value(value: RecordValue, pointer: tuple[str, ...]) -> RecordValue:
    for part in pointer:
        if isinstance(value, dict):
            value = value.get(part)
        elif isinstance(value, list) and re.fullmatch(r"0|[1-9][0-9]{0,8}", part):
            index = int(part)
            value = value[index] if index < len(value) else None
        else:
            return None
    return value


@dataclass
class _Record:
    content: bytes
    starts: Sequence[int]
    pointers: dict[str, list[tuple[str, ...]]]
    gzip: _GzipDigests | None = None
    python: bool = False
    path: Path | None = None


def _record(
    content: bytes, gzip: _GzipDigests | None = None, *, python: bool = False, path: Path | None = None,
) -> _Record:
    starts = array("I", (0,))
    starts.extend(match.end() for match in re.finditer(b"\n", content))
    return _Record(content, starts, {}, gzip, python, path)


def _single_gzip_member(compressed: bytes, limit: int) -> bytes | None:
    inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        content = inflater.decompress(compressed, limit + 1)
    except zlib.error:
        return None
    if not inflater.eof or inflater.unused_data or len(content) > limit:
        return None
    return content


def _read_gzip_bytes(path: Path) -> bytes | None:
    with path.open("rb") as stream:
        compressed = stream.read(_MAX_COMPRESSED_BYTES + 1)
    return compressed if len(compressed) <= _MAX_COMPRESSED_BYTES else None


def _read_gzip_record(path: Path) -> _Record | None:
    compressed = _read_gzip_bytes(path)
    if compressed is None:
        return None
    content = _single_gzip_member(compressed, _MAX_RECORD_BYTES)
    if content is None:
        return None
    digests = _GzipDigests(hashlib.sha256(compressed).hexdigest(), hashlib.sha256(content).hexdigest())
    return _record(content, digests)


def _read_record(path: Path) -> _Record | None:
    if path.name.endswith(".json.gz"):
        return _read_gzip_record(path)
    with path.open("rb") as stream:
        content = stream.read(_MAX_RECORD_BYTES + 1)
    if len(content) > _MAX_RECORD_BYTES:
        return None
    return _record(content, python=path.name.endswith(PYTHON_SUFFIX), path=path)


def _tracked_record(declaration: _Provenance, tracked: set[str]) -> bool:
    must_be_tracked = declaration.gzip is not None or declaration.record.endswith(PYTHON_SUFFIX)
    return not must_be_tracked or declaration.record in tracked


def _has_payload(payload: Payload, paths: dict[str, bool], tracked: set[str]) -> bool:
    if isinstance(payload, _GitPayload):
        return True
    path = payload.path if isinstance(payload, _GzipPayload) else payload
    return paths.get(path, False) and path in tracked


def _selected_provenance(
    paths: dict[str, bool], tracked: set[str],
    declarations: tuple[_Provenance, ...],
) -> Iterable[_Provenance]:
    for declaration in declarations:
        if not paths.get(declaration.record) or not _tracked_record(declaration, tracked):
            continue
        if _has_payload(declaration.payload, paths, tracked):
            yield declaration


def _exact_tree_entry(entry: bytes, payload: _GitPayload) -> bool:
    header, _, name = entry.partition(b"\t")
    mode, _, identity = header.partition(b" ")
    return (
        name == os.fsencode(payload.path) + b"\0"
        and mode in (b"100644", b"100755")
        and identity.split() == [b"blob", payload.blob.encode("ascii"), str(payload.size).encode("ascii")]
    )


def _checked_blob(content: bytes | None, payload: _GitPayload) -> str:
    if content is None:
        raise _ProofRefusalError("Git blob has no output")
    if len(content) != payload.size:
        raise _ProofRefusalError("Git blob byte count differs from the pinned size")
    algorithm = "sha1" if len(payload.blob) == 40 else digest_fields.SHA256
    object_hash = hashlib.new(algorithm, usedforsecurity=False)
    object_hash.update(f"blob {payload.size}\0".encode("ascii"))
    object_hash.update(content)
    if object_hash.hexdigest() != payload.blob:
        raise _ProofRefusalError("Git blob object ID differs from the pin")
    return hashlib.sha256(content).hexdigest()


class _GitPayloadReader:
    def __init__(self, command: _GitRun) -> None:
        self.command = command
        self.env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
        self.env.update(
            GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
            GIT_GRAFT_FILE=os.devnull, GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="",
        )

    def _read(self, *args: str, limit: int = 8192, status: int = 0) -> bytes | None:
        child = self.command(args, self.env, limit)
        if (child is None or child.execution != COMPLETED or child.returncode != status
                or child.output_truncated or child.stderr):
            return None
        return child.stdout

    @cached_property
    def head(self) -> str | None:
        """Resolve HEAD without allowing older Git to attempt a promisor lookup."""
        if self._read("config", "--get-regexp", _PROMISOR_CONFIG, status=1) != b"":
            return None
        return self._commit("HEAD")

    def _commit(self, revision: str) -> str | None:
        content = self._read("rev-parse", "--verify", "--quiet", "--end-of-options", f"{revision}^{{commit}}")
        if content is None:
            return None
        value = content.decode("ascii", "replace").removesuffix("\n")
        return value if FULL_GIT_OBJECT.fullmatch(value) else None

    def _reachable_commit(self, commit: str) -> bool:
        head = self.head
        return (
            head is not None
            and len(head) == len(commit)
            and self._commit(commit) == commit
            and self._read("merge-base", "--is-ancestor", commit, head) == b""
        )

    def digest(self, payload: _GitPayload) -> str | None:
        if not self._reachable_commit(payload.commit):
            return None
        entry = self._read(
            "--literal-pathspecs", "ls-tree", "-z", "-l", "--full-tree",
            payload.commit, "--", payload.path,
        )
        if entry is None or not _exact_tree_entry(entry, payload):
            return None
        content = self._read("cat-file", GIT_BLOB_FIELD, payload.blob, limit=payload.size)
        try:
            return _checked_blob(content, payload)
        except _ProofRefusalError:
            return None


def _gzip_payload_digest(path: Path, payload: _GzipPayload) -> str | None:
    compressed = _read_gzip_bytes(path)
    if compressed is None or hashlib.sha256(compressed).hexdigest() != payload.compressed_sha256:
        return None
    content = _single_gzip_member(compressed, payload.decoded_size)
    if content is None or len(content) != payload.decoded_size:
        return None
    return hashlib.sha256(content).hexdigest()


def _payload_digest(directory: Path, payload: Payload, git: _GitPayloadReader) -> str | None:
    if isinstance(payload, _GitPayload):
        return git.digest(payload)
    if isinstance(payload, _GzipPayload):
        return _gzip_payload_digest(directory / payload.path, payload)
    with (directory / payload).open("rb") as stream:
        return hashlib.file_digest(stream, digest_fields.SHA256).hexdigest()


def _pinned_payloads(
    directory: Path, selected: Iterable[_Provenance], git: _GitPayloadReader,
) -> Iterable[_Provenance]:
    digests: dict[Payload, str | None] = {}
    for declaration in selected:
        payload = declaration.payload
        if payload not in digests:
            digests[payload] = _payload_digest(directory, payload, git)
        if digests[payload] == declaration.payload_sha256:
            yield declaration


def _verified_records(
    directory: Path, paths: Iterable[str], pinned: dict[str, list[_Provenance]],
) -> dict[str, _Record]:
    records = {}
    for path in paths:
        if path not in pinned:
            continue
        record = _read_record(directory / path)
        if record is None:
            continue
        for declaration in pinned[path]:
            if record.gzip == declaration.gzip:
                record.pointers.setdefault(declaration.payload_sha256, []).append(declaration.pointer)
        records[path] = record
    return records


def _finding_bounds(finding: _Finding, record: _Record) -> tuple[int, int, int] | None:
    """Betterleaks v1.10.1 can start mid-line, making its start column a lower bound."""
    _, _, line, end_line, column, end = finding.coordinate
    start = column - 1
    if not (line == end_line and 1 <= line <= len(record.starts) and 0 <= start < end):
        return None
    line_start = record.starts[line - 1]
    line_end = record.starts[line] - 1 if line < len(record.starts) else len(record.content)
    if line_start + end > line_end:
        return None
    return line_start + start, line_end, end - start


def _match_prefix(finding: _Finding, *, python: bool) -> bytes | None:
    template = finding.template
    if template is None or template.count(_REDACTED) != 1:
        return None
    pattern = _PYTHON_REDACTED_ASSIGNMENT if python else _REDACTED_ASSIGNMENT
    match = pattern.fullmatch(template)
    return match[1].encode("ascii") if match is not None else None


class _LineCandidates:
    """Share each record line's fixed-width values per pattern among the rows that can denote them.

    A row denotes the values from its lower bound to the end of the line: the
    physical line start for Python and the reported start otherwise. It counts
    only when one of them lies at or after the reported start.
    """

    def __init__(self, record: _Record) -> None:
        self.record = record
        self.lines: dict[tuple[int, _DigestPattern], tuple[int, ...]] = {}
        self.rows: dict[int, tuple[tuple[int, _DigestPattern], int]] = {}

    def add(self, index: int, line: int, bounds: tuple[int, int, int], pattern: _DigestPattern) -> None:
        start, line_end, _ = bounds
        key = (line, pattern)
        if key not in self.lines:
            self.lines[key] = _literal_digest_positions(
                self.record.content, self.record.starts[line - 1], line_end, pattern=pattern,
            )
        positions, first = self.lines[key], start + len(pattern.prefix)
        if positions and positions[-1] >= first:
            self.rows[index] = (key, 0 if self.record.python else bisect_left(positions, first))

    def _denoted(self) -> Iterator[tuple[tuple[int, _DigestPattern], int]]:
        """Yield each line position some row denotes once, in ascending order per line."""
        floors: dict[tuple[int, _DigestPattern], int] = {}
        for key, lower in self.rows.values():
            floors[key] = min(lower, floors.get(key, lower))
        for key, floor in floors.items():
            for position in range(floor, len(self.lines[key])):
                yield key, position

    def _span(self, key: tuple[int, _DigestPattern], position: int) -> digest_fields.Span:
        first = self.lines[key][position]
        return first, first + key[1].width

    def spans(self) -> set[digest_fields.Span]:
        """Return each distinct span some row denotes."""
        return {self._span(key, position) for key, position in self._denoted()}

    def counts(self, accepted: Callable[[digest_fields.Span], bool]) -> dict[int, int]:
        """Count each row's spans once every one is accepted, testing each denoted span at most once."""
        rejected: dict[tuple[int, _DigestPattern], int] = {}
        for key, position in self._denoted():
            if not accepted(self._span(key, position)):
                rejected[key] = position
        return {
            index: len(self.lines[key]) - lower for index, (key, lower) in self.rows.items()
            if lower > rejected.get(key, -1)
        }

    def value_counts(self, accepted: Callable[[bytes], bool]) -> dict[int, int]:
        """Count each row's spans once every one holds an accepted value."""
        content = self.record.content
        return self.counts(lambda span: accepted(content[slice(*span)]))

    def keep(self, accepted: Callable[[bytes], bool]) -> _LineCandidates:
        """Drop every row with a span whose value is not accepted."""
        kept = self.value_counts(accepted)
        self.rows = {index: row for index, row in self.rows.items() if index in kept}
        return self


def _read_json_record(content: bytes | bytearray) -> RecordValue:
    decoded = load_json(content.decode("utf-8"))
    assert is_record_value(decoded)
    return decoded


def _proven_spans(record: _Record, spans: Iterable[_DigestSpan]) -> Iterable[_DigestSpan]:
    """Bind each span to the declared scalar using a fixed-width marker.

    A matched digest sits between unescaped quotes, so distinct spans cannot
    overlap in a valid document. The markers keep all other offsets intact.
    """
    marked_bytes = bytearray(record.content)
    markers = {}
    for span in spans:
        start, end, _ = span
        marker = f"{_MARKER}-{start}".ljust(_DIGEST_WIDTH, "-")
        marked_bytes[start:end] = marker.encode("ascii")
        markers[span] = marker
    try:
        original = _read_json_record(record.content)
        marked = _read_json_record(marked_bytes)
    except (ValueError, RecursionError):
        return
    for span, marker in markers.items():
        digest = span[2]
        if any(
            (_pointer_value(original, pointer), _pointer_value(marked, pointer)) == (digest, marker)
            for pointer in record.pointers[digest]
        ):
            yield span


def _python_tree(content: bytes, *, path: str = "<Python proof>") -> ast.Module:
    try:
        encoding, _ = tokenize.detect_encoding(io.BytesIO(content).readline)
        if encoding != "utf-8":
            raise _ProofRefusalError("Python proof requires UTF-8 source")
        if re.search(rb"\r(?!\n)", content):
            raise _ProofRefusalError("Python source contains a bare carriage return")
        with warnings.catch_warnings():
            warnings.simplefilter(_SYNTAX_WARNING_ACTION, SyntaxWarning)
            return read_python(path, content).tree
    except (SyntaxError, SyntaxWarning, SourceReadError):
        raise _ProofRefusalError(
            "Python source could not be parsed without syntax errors or warnings",
        ) from None


def _line_source(record: _Record, node: ast.expr) -> tuple[int, bytes] | None:
    if node.lineno != node.end_lineno:
        raise _ProofRefusalError("Python literal spans multiple physical lines")
    if node.end_col_offset is None:
        return None
    line = record.starts[node.lineno - 1]
    start = line + node.col_offset
    return start, record.content[start:line + node.end_col_offset]


def _plain_quoted_text(raw: bytes, value: str) -> bool:
    quote = raw[:1]
    return (
        quote in (b"'", b'"') and raw[-1:] == quote and b"\\" not in raw
        and raw[1:-1].decode("utf-8") == value
    )


def _literal_string(record: _Record, node: ast.expr | None) -> _DigestSpan | None:
    if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
        return None
    source = _line_source(record, node)
    if source is None:
        return None
    start, raw = source
    if not _plain_quoted_text(raw, node.value):
        return None
    return start + 1, start + len(raw) - 1, node.value


def _literal_dictionary(record: _Record, dictionary: ast.Dict) -> dict[str, _DigestSpan]:
    values = {}
    for key, value in zip(dictionary.keys, dictionary.values, strict=True):
        literal_key = _literal_string(record, key)
        literal_value = _literal_string(record, value)
        if literal_key is None or literal_value is None or literal_key[2] in values:
            return {}
        values[literal_key[2]] = literal_value
    return values


def _written_name(node: ast.AST) -> str | None:
    match node:
        case ast.Name(id=name, ctx=ast.Store() | ast.Del()):
            return name
        case ast.alias(name=name, asname=alias):
            return alias or name.partition(".")[0]
        case (
            ast.FunctionDef(name=name) | ast.AsyncFunctionDef(name=name) | ast.ClassDef(name=name)
            | ast.ExceptHandler(name=name) | ast.MatchAs(name=name) | ast.MatchStar(name=name)
            | ast.MatchMapping(rest=name)
        ):
            return name
    return None


def _exact_identifier(
    record: _Record, target: ast.Name, names: set[str], writes: Counter[str | None],
) -> bool:
    source = _line_source(record, target)
    return (
        target.id in names and writes[target.id] == 1
        and source is not None and source[1] == target.id.encode("ascii")
    )


def _dictionary_assignment(statement: ast.stmt) -> tuple[ast.Name, ast.Dict] | None:
    match statement:
        case ast.Assign(targets=[ast.Name() as target], value=ast.Dict() as dictionary):
            return target, dictionary
    return None


def _literal_assignments(
    record: _Record, tree: ast.Module, names: set[str],
) -> dict[str, dict[str, _DigestSpan]]:
    writes = Counter(_written_name(node) for node in ast.walk(tree))
    dictionaries: dict[str, dict[str, _DigestSpan]] = {}
    if "*" in writes:
        return dictionaries
    for statement in tree.body:
        assignment = _dictionary_assignment(statement)
        if assignment is None:
            continue
        target, dictionary = assignment
        entry = _literal_entry(record, target, dictionary, names, writes)
        if entry is not None:
            dictionaries[entry[0]] = entry[1]
    return dictionaries


def _literal_entry(
    record: _Record, target: ast.Name, dictionary: ast.Dict, names: set[str],
    writes: Counter[str | None],
) -> tuple[str, dict[str, _DigestSpan]] | None:
    """One proven literal assignment, or None when the proof is refused."""
    try:
        if _exact_identifier(record, target, names, writes):
            return target.id, _literal_dictionary(record, dictionary)
    except _ProofRefusalError:
        return None
    return None


def _named_dictionaries(record: _Record, names: set[str]) -> dict[str, dict[str, _DigestSpan]]:
    path = str(record.path) if record.path is not None else "<Python proof>"
    try:
        tree = _python_tree(record.content, path=path)
    except _ProofRefusalError:
        return {}
    return _literal_assignments(record, tree, names)


def _proven_python_spans(record: _Record, spans: Iterable[_DigestSpan]) -> Iterable[_DigestSpan]:
    names = {pointer[0] for pointer in chain.from_iterable(record.pointers.values())}
    dictionaries = _named_dictionaries(record, names)
    for span in spans:
        if any(
            dictionaries.get(name, {}).get(key) == span for name, key in record.pointers[span[2]]
        ):
            yield span


def _raw_attachment_matches(raw: dict[str, RecordValue], path: str) -> bool:
    attributes = raw.get(_ATTRIBUTES)
    if not isinstance(attributes, dict):
        return False
    return all((
        attributes.get(PATH_FIELD) == path,
        attributes.get(_RESOURCE) == "fs.content",
        set(attributes) <= {PATH_FIELD, _RESOURCE, "confidence"},
        not any(raw.get(name) for name in (_TAGS, "ComponentSets", _SYMLINK_FILE)),
    ))


def _direct_generic_match(raw: dict[str, RecordValue], coordinate: _Coordinate) -> bool:
    return (
        raw.keys() == _RAW_FINDING_FIELDS
        and raw[_TAGS] == []
        and raw[_SYMLINK_FILE] == ""
        and all(raw[name] == "" for name in _GIT_FINDING_FIELDS)
        and raw[_FINGERPRINT] == f"{coordinate.path}:{coordinate.rule}:{coordinate.start_line}"
    )


def _raw_provenance_match(finding: _Finding, path: str, *, python: bool) -> bool:
    return (
        finding.coordinate.rule == _GENERIC_API_KEY
        and "\ufffd" not in path
        and finding.raw_file
        and (not python or finding.direct)
    )


def _add_provenance_row(candidates: _LineCandidates, index: int, finding: _Finding) -> None:
    record = candidates.record
    if not _raw_provenance_match(finding, finding.coordinate.path, python=record.python):
        return
    match _finding_bounds(finding, record), _match_prefix(finding, python=record.python):
        case tuple() as bounds, bytes() as prefix if bounds[2] == len(prefix) + _DIGEST_WIDTH + 1:
            pattern = _DigestPattern(prefix=prefix, suffix=prefix[-1:], width=_DIGEST_WIDTH)
            candidates.add(index, finding.coordinate.start_line, bounds, pattern)


def _proven_record_rows(candidates: _LineCandidates) -> dict[int, int]:
    record = candidates.record
    candidates.keep(
        lambda value: _SHA256.fullmatch(value) is not None and value.decode("ascii") in record.pointers,
    )
    spans = {(first, last, record.content[first:last].decode("ascii")) for first, last in candidates.spans()}
    if not spans:
        return {}
    proven_spans = _proven_python_spans if record.python else _proven_spans
    proven = {(first, last) for first, last, _ in proven_spans(record, spans)}
    return candidates.counts(proven.__contains__)


def _verified_finding_rows(findings: Sequence[_Finding], records: dict[str, _Record]) -> dict[int, int]:
    """Count each row's candidate spans once every one of them is a proven declared digest."""
    candidates: dict[str, _LineCandidates] = {}
    for index, finding in enumerate(findings):
        if (record := records.get(finding.coordinate.path)) is not None:
            _add_provenance_row(
                candidates.setdefault(finding.coordinate.path, _LineCandidates(record)), index, finding,
            )
    return {
        index: count for rows in candidates.values() for index, count in _proven_record_rows(rows).items()
    }


def _decode_report(child: RunResult) -> list[_Finding]:
    if child.output_truncated:
        raise ValueError("Betterleaks report was truncated")
    try:
        findings = load_json(child.stdout.decode("utf-8"))
    except (ValueError, RecursionError):
        raise ValueError("Betterleaks did not produce a valid JSON report") from None
    if not isinstance(findings, list) or bool(findings) != (child.returncode == _FINDINGS_EXIT):
        raise ValueError("Betterleaks report and exit status disagree")
    return [_parse_finding(row) for row in findings]


def _metadata[Metadata](raw: dict[str, RecordValue], name: str, expected: type[Metadata]) -> Metadata:
    value = raw[name]
    if not isinstance(value, expected) or type(value) is bool:
        raise ValueError(f"Betterleaks report has invalid {name}")
    return value


def _finding_coordinate(raw: dict[str, RecordValue]) -> _Coordinate:
    if not raw.keys() >= {_FILE, _RULE_ID, *_POSITION_FIELDS}:
        raise ValueError(_MISSING_METADATA)
    path, rule = _metadata(raw, _FILE, str), _metadata(raw, _RULE_ID, str)
    if not all((path, rule)):
        raise ValueError(_MISSING_METADATA)
    start_line, end_line, start_column, end_column = (_metadata(raw, name, int) for name in _POSITION_FIELDS)
    return _Coordinate(path, rule, start_line, end_line, start_column, end_column)


def _parse_finding[Value](value: Value) -> _Finding:
    if not is_record_value(value) or not isinstance(value, dict):
        raise ValueError(_MISSING_METADATA)
    coordinate = _finding_coordinate(value)
    match = value.get(_MATCH)
    template = match if isinstance(match, str) and value.get(_SECRET) == _REDACTED else None
    raw_file = _raw_attachment_matches(value, coordinate.path)
    return _Finding(coordinate, template, raw_file, _direct_generic_match(value, coordinate), value)


def _report(child: RunResult) -> Sequence[_Finding]:
    if child.returncode not in (0, _FINDINGS_EXIT):
        raise ValueError(f"Betterleaks scan failed with exit {child.returncode}")
    return _decode_report(child)


def _by_coordinate(
    findings: Sequence[_Finding],
) -> dict[_Coordinate, list[_Finding]]:
    coordinates: defaultdict[_Coordinate, list[_Finding]] = defaultdict(list)
    for finding in findings:
        coordinates[finding.coordinate].append(finding)
    return coordinates


def _direct_report(
    paths: list[str], run_report: _ReportRun, archive_depth: int
) -> Sequence[_Finding]:
    """Replay the same captured paths without secondary decoding."""
    child = run_report(paths, (f"--max-archive-depth={archive_depth}", "--max-decode-depth=0"))
    if child.execution != COMPLETED:
        return []
    try:
        return _report(child)
    except ValueError:
        return []


def _same_row_count(
    row: _Finding, limit: int, baseline: dict[_Coordinate, list[_Finding]],
    direct: dict[_Coordinate, list[_Finding]],
) -> bool:
    rows = baseline[row.coordinate]
    return rows == direct.get(row.coordinate) == [row] * len(rows) and len(rows) <= limit


def _counted_direct_rows(
    findings: Sequence[_Finding],
    candidates: dict[int, int],
    run_report: _ReportRun,
    *,
    archive_depth: int,
) -> set[int]:
    """Keep rows whose identical-row count replays unchanged and fits within their candidate count."""
    if not candidates:
        return set()
    baseline = _by_coordinate(findings)
    paths = sorted({findings[index].coordinate.path for index in candidates})
    direct = _by_coordinate(_direct_report(paths, run_report, archive_depth))
    return {
        index for index, limit in candidates.items()
        if _same_row_count(findings[index], limit, baseline, direct)
    }


def _replayed_candidates(
    findings: Sequence[_Finding],
    records: dict[str, _Record],
    candidates: dict[int, int],
    run_report: _ReportRun,
) -> set[int]:
    archives = {
        index: count for index, count in candidates.items()
        if records[findings[index].coordinate.path].gzip is not None
    }
    python = {
        index: count for index, count in candidates.items() if records[findings[index].coordinate.path].python
    }
    return (
        (candidates.keys() - archives.keys() - python.keys())
        | _counted_direct_rows(findings, archives, run_report, archive_depth=1)
        | _counted_direct_rows(findings, python, run_report, archive_depth=0)
    )


def _direct_raw_row(row: _Finding, path: str) -> bool:
    return "\ufffd" not in path and row.raw_file and row.direct


def _digest_field_row(row: _Finding, path: str) -> bool:
    return row.coordinate.rule in _DIGEST_FIELD_RULES and _direct_raw_row(row, path)


def _literal_digest_positions(
    content: bytes, start: int, stop: int, *, pattern: _DigestPattern,
) -> tuple[int, ...]:
    """Locate every fixed-width value in the range, including overlapping ones, in order."""
    prefix = pattern.prefix
    found: list[int] = []
    while (position := content.find(prefix, start, stop - pattern.width - len(pattern.suffix))) != -1:
        first = position + len(prefix)
        if content.startswith(pattern.suffix, first + pattern.width, stop):
            found.append(first)
        start = position + 1
    return tuple(found)


def _hex_pattern(row: _Finding, width: int, widths: frozenset[int]) -> _DigestPattern | None:
    matched = _DIGEST_FIELD_REDACTION.fullmatch(row.template or "")
    if matched is None:
        return None
    prefix, suffix = matched[1].encode("ascii"), matched[2].encode("ascii")
    value_width = width - len(prefix) - len(suffix)
    return _DigestPattern(prefix=prefix, suffix=suffix, width=value_width) if value_width in widths else None


def _hex_candidates(
    record: _Record, findings: Sequence[_Finding], indexes: Iterable[int], widths: frozenset[int],
    accepted: Callable[[bytes], bool],
) -> _LineCandidates:
    """Collect the rows whose every denoted span holds an accepted value."""
    candidates = _LineCandidates(record)
    for index in indexes:
        row = findings[index]
        if (bounds := _finding_bounds(row, record)) is not None and (
            pattern := _hex_pattern(row, bounds[2], widths)
        ) is not None:
            candidates.add(index, row.coordinate.start_line, bounds, pattern)
    return candidates.keep(accepted)


def _python_digest_fields(
    record: _Record, declarations: tuple[digest_fields.Declaration, ...],
) -> dict[digest_fields.Span, digest_fields.Pointer]:
    names = {item.pointer[0] for item in declarations}
    return {
        (start, end): (name, key)
        for name, dictionary in _named_dictionaries(record, names).items()
        for key, (start, end, _) in dictionary.items()
    }


def _record_digest_field_rows(
    path: str, record: _Record, findings: Sequence[_Finding], indexes: list[int],
    declarations: tuple[digest_fields.Declaration, ...],
) -> dict[int, int]:
    widths = frozenset(digest_fields.HEX_WIDTHS[item.algorithm] for item in declarations)
    candidates = _hex_candidates(record, findings, indexes, widths, digest_fields.is_lower_hex)
    if not (spans := candidates.spans()):
        return {}
    pointers = (
        _python_digest_fields(record, declarations) if record.python
        else digest_fields.structured_fields(path, record.content, spans)
    )
    return candidates.counts(
        lambda span: span in pointers
        and any(item.matches(pointers[span], record.content[slice(*span)]) for item in declarations),
    )


def _record_rows(
    findings: Sequence[_Finding], rows: Iterable[int], directory: Path, *,
    path_selected: Callable[[str], bool], row_selected: Callable[[_Finding, str], bool],
) -> Iterable[tuple[str, _Record, list[int]]]:
    """Group the selected rows by path and pair each group with its readable snapshot record."""
    by_path = defaultdict(list)
    for index in rows:
        path = findings[index].coordinate.path
        if path_selected(path) and row_selected(findings[index], path):
            by_path[path].append(index)
    for path, indexes in by_path.items():
        if (record := _read_record(directory / path)) is not None:
            yield path, record, indexes


def _digest_field_candidates(
    findings: Sequence[_Finding], directory: Path,
    declarations: dict[str, tuple[digest_fields.Declaration, ...]],
) -> dict[int, int]:
    return {
        index: count
        for path, record, indexes in _record_rows(
            findings, range(len(findings)), directory,
            path_selected=declarations.__contains__, row_selected=_digest_field_row,
        )
        for index, count in _record_digest_field_rows(
            path, record, findings, indexes, declarations[path],
        ).items()
    }


def _verified_digest_field_rows(
    findings: Sequence[_Finding], directory: Path, run_report: _ReportRun,
    declarations: dict[str, tuple[digest_fields.Declaration, ...]],
) -> set[int]:
    if not declarations:
        return set()
    candidates = _digest_field_candidates(findings, directory, declarations)
    return _replayed_raw_rows(findings, candidates, run_report)


def _replayed_raw_rows(
    findings: Sequence[_Finding], candidates: dict[int, int], run_report: _ReportRun,
) -> set[int]:
    archive = {index: findings[index].coordinate.path.endswith(".json.gz") for index in candidates}
    return (
        _counted_direct_rows(
            findings, {index: count for index, count in candidates.items() if not archive[index]},
            run_report, archive_depth=0,
        )
        | _counted_direct_rows(
            findings, {index: count for index, count in candidates.items() if archive[index]},
            run_report, archive_depth=1,
        )
    )


@dataclass(frozen=True, kw_only=True)
class _TrackedFiles:
    """Name the snapshot directory and the captured regular files Git tracks."""
    directory: Path
    paths: Mapping[str, bool]
    tracked: set[str]

    def regular(self, path: str) -> bool:
        return bool(self.paths.get(path))

    def digests(self, algorithms: set[str]) -> set[str]:
        """Hash every tracked regular snapshot file with each given algorithm."""
        found: set[str] = set()
        for path in self.tracked:
            if algorithms and self.regular(path):
                with (self.directory / path).open("rb") as stream:
                    for algorithm in algorithms:
                        stream.seek(0)
                        found.add(hashlib.file_digest(stream, algorithm).hexdigest())
        return found


def _tracked_digest_rows(
    findings: Sequence[_Finding], unverified: Iterable[int], files: _TrackedFiles, run_report: _ReportRun,
) -> set[int]:
    records = [
        _hex_candidates(
            record, findings, indexes, _DIGEST_WIDTHS, lambda value: _HEX.fullmatch(value) is not None,
        )
        for _, record, indexes in _record_rows(
            findings, unverified, files.directory, path_selected=files.regular, row_selected=_direct_raw_row,
        )
    ]
    digests = files.digests(
        {_DIGEST_ALGORITHMS[last - first] for candidates in records for first, last in candidates.spans()},
    )
    verified = {
        index: count for candidates in records
        for index, count in candidates.value_counts(
            lambda value: value.decode("ascii").lower() in digests,
        ).items()
    }
    return _replayed_raw_rows(findings, verified, run_report)


def _digest_field_declarations(
    paths: dict[str, bool], tracked: set[str], declarations: tuple[digest_fields.Declaration, ...],
) -> dict[str, tuple[digest_fields.Declaration, ...]]:
    if not declarations:
        return {}
    return {
        path: matches for path, regular in paths.items()
        if regular and path in tracked
        and (matches := digest_fields.declarations_for(path, declarations))
    }


def _verified_provenance_rows(
    findings: Sequence[_Finding], records: dict[str, _Record], run_report: _ReportRun,
) -> set[int]:
    return _replayed_candidates(findings, records, _verified_finding_rows(findings, records), run_report)


@dataclass(frozen=True)
class _PathNames:
    """Name each reported path after the selected files it matches, built once per run."""
    names: Mapping[str, list[str]]

    @classmethod
    def of(cls, selected: Iterable[str]) -> _PathNames:
        names: defaultdict[str, list[str]] = defaultdict(list)
        for path in sorted(selected):
            names[re.sub("[\udc80-\udcff]+", "\ufffd", path)].append(path)
        return cls(names)

    def label(self, reported: str) -> str:
        matches = self.names.get(re.sub("\ufffd+", "\ufffd", reported), [])
        if len(matches) > 1:
            return "path candidates: " + ", ".join(map(repr, matches))
        if matches:
            return f"path: {matches[0]!r}"
        return f"path: {reported!r}"


def _report_unresolved(
    findings: Sequence[_Finding], resolved: set[int], paths: Mapping[str, bool],
) -> int:
    names = _PathNames.of(paths)
    for index, finding in enumerate(findings):
        if index in resolved:
            continue
        coordinate = finding.coordinate
        print(
            f"{names.label(coordinate.path)}\nLine: {coordinate.start_line}"
            f"\nColumn: {coordinate.start_column}\nRuleID: {coordinate.rule}",
            file=sys.stderr,
        )
    return len(findings) - len(resolved)


@dataclass(frozen=True)
class _VerifiedScan:
    """Report scanner execution and the number of matches with verified or unresolved evidence."""
    child: RunResult
    unresolved: int
    verified: int
    declared_digest_fields: tuple[_Coordinate, ...] = ()
    tracked_file_digests: int = 0


@dataclass(frozen=True, kw_only=True)
class _ScanCheckout:
    """Pair the source checkout with the directory used for its isolated scan snapshot."""
    root: Path
    directory: Path


def _verified_scan_findings(
    directory: Path, paths: Mapping[str, bool], run_report: _ReportRun,
) -> tuple[RunResult, list[_Finding]]:
    findings: list[_Finding] = []
    reports_by_exit = {}
    for targets in _scan_passes(directory, paths):
        child = run_report(targets, ())
        safe_child = replace(child, stdout=b"", stderr=b"", output_tail=b"", output_bytes=0)
        if child.execution != COMPLETED:
            return safe_child, findings
        findings.extend(_report(child))
        reports_by_exit[child.returncode] = safe_child
    return reports_by_exit.get(_FINDINGS_EXIT, safe_child), findings


def _scan_verified(
    binary: Path,
    selected: Iterable[str],
    *,
    proofs: _PayloadProofs,
    execution: _VerifiedScannerExecution,
    checkout: _ScanCheckout,
) -> _VerifiedScan:
    """Resolve scanned matches against declared payloads and retain the remaining unverified evidence."""
    directory = checkout.directory
    paths = _snapshot(checkout.root, directory, selected, execution.open_parent)
    candidates = _selected_provenance(paths, proofs.tracked, proofs.declarations)
    pinned = defaultdict(list)
    git = _GitPayloadReader(execution.git_run)
    for declaration in _pinned_payloads(directory, candidates, git):
        pinned[declaration.record].append(declaration)
    argv = [
        *_scanner_argv(binary), f"--exit-code={_FINDINGS_EXIT}",
        "--report-format=json", "--report-path=-",
    ]

    def run_report(targets: Iterable[str], flags: tuple[str, ...]) -> RunResult:
        return execution.run([*argv, *flags, "--", *targets])

    fields = _digest_field_declarations(paths, proofs.tracked, proofs.field_declarations)
    safe_child, findings = _verified_scan_findings(directory, paths, run_report)
    if safe_child.execution != COMPLETED:
        return _VerifiedScan(safe_child, 0, 0, ())
    records = _verified_records(directory, paths, pinned)
    field_rows = _verified_digest_field_rows(findings, directory, run_report, fields)
    resolved = _verified_provenance_rows(findings, records, run_report)
    verified = len(resolved)
    resolved |= field_rows
    files = _TrackedFiles(directory=directory, paths=paths, tracked=proofs.tracked)
    unverified = [index for index in range(len(findings)) if index not in resolved]
    tracked_rows = _tracked_digest_rows(findings, unverified, files, run_report)
    return _VerifiedScan(
        safe_child, _report_unresolved(findings, resolved | tracked_rows, paths), verified,
        tuple(sorted(findings[index].coordinate for index in field_rows)), len(tracked_rows),
    )


_POINTER_FIELD = "pointer"
_PAYLOAD_FIELD = "payload"
_PAYLOAD_DIGEST_FIELD = "payload_sha256"
_COMPRESSED_DIGEST_FIELD = "compressed_sha256"
_DECODED_SIZE_FIELD = "decoded_size"
_SIZE_FIELD = "size"
_PROVENANCE_RECORD_FIELDS = ("record", _POINTER_FIELD)
_PROVENANCE_FIELDS = (*_PROVENANCE_RECORD_FIELDS, _PAYLOAD_FIELD, _PAYLOAD_DIGEST_FIELD)
_GZIP_DIGEST_FIELDS = (_COMPRESSED_DIGEST_FIELD, "decoded_sha256")
_GIT_PAYLOAD_FIELDS = (PATH_FIELD, "commit", GIT_BLOB_FIELD, _SIZE_FIELD)
_GZIP_PAYLOAD_FIELDS = (PATH_FIELD, _COMPRESSED_DIGEST_FIELD, _DECODED_SIZE_FIELD)
_REMOVED_SECRET_KEYS = ("public_vocabulary", "public_hardware_model_v1", "public_git_revision_v1")


def _valid_python_pointer(parts: tuple[str, ...]) -> bool:
    return (
        len(parts) == 2
        and parts[0].isascii()
        and parts[0].isidentifier()
        and not keyword.iskeyword(parts[0])
        and bool(parts[1])
    )


def _read_pointer(pointer: str, path: Path, where: str, *, python: bool) -> tuple[str, ...]:
    if not pointer.startswith("/") or re.search(r"~(?:[^01]|$)", pointer):
        raise config_error(path, where, "a non-root JSON Pointer", "invalid syntax")
    parts = tuple(part.replace("~1", "/").replace("~0", "~") for part in pointer.split("/")[1:])
    if python and not _valid_python_pointer(parts):
        raise config_error(path, where, "/ASSIGNMENT/literal-key", "invalid Python pointer")
    return parts


def _provenance_digest(row: RawTable, field: str, path: Path, where: str) -> str:
    key = f"{where}.{field}"
    digest = string(row, field, path, key)
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise config_error(path, key, "64 lowercase hex digits", "invalid value")
    return digest


def _gzip_digests(row: RawTable, record: str, path: Path, where: str) -> _GzipDigests | None:
    if record.endswith(".json.gz"):
        compressed, decoded = (_provenance_digest(row, field, path, where) for field in _GZIP_DIGEST_FIELDS)
        return _GzipDigests(compressed, decoded)
    if any(field in row for field in _GZIP_DIGEST_FIELDS):
        raise config_error(path, where, "gzip digest pins only for a .json.gz record", "unexpected pins")
    return None


def _git_payload(raw: RawTable, path: Path, where: str) -> _GitPayload:
    check_keys(raw, _GIT_PAYLOAD_FIELDS, path, where)
    name, commit, blob = (
        string(raw, field, path, f"{where}.{field}") for field in _GIT_PAYLOAD_FIELDS[:3]
    )
    validate_exact_path(path, f"{where}.path", name)
    valid_ids = all(FULL_GIT_OBJECT.fullmatch(value) for value in (commit, blob))
    if not valid_ids or len(commit) != len(blob):
        raise config_error(
            path, where, "full lowercase commit and blob IDs in the same Git object format", "invalid IDs",
        )
    size = integer(
               raw,
               _SIZE_FIELD,
               path,
               f"{where}.size",
               bounds=IntegerBounds(minimum=0, maximum=MAX_GIT_PAYLOAD_BYTES))
    return _GitPayload(name, commit, blob, size)


def _gzip_payload(raw: RawTable, path: Path, where: str) -> _GzipPayload:
    check_keys(raw, _GZIP_PAYLOAD_FIELDS, path, where)
    name = string(raw, PATH_FIELD, path, f"{where}.path")
    validate_exact_path(path, f"{where}.path", name)
    compressed = _provenance_digest(raw, _COMPRESSED_DIGEST_FIELD, path, where)
    size = integer(
        raw,
        _DECODED_SIZE_FIELD,
        path,
        f"{where}.decoded_size",
        bounds=IntegerBounds(minimum=0, maximum=MAX_GZIP_PAYLOAD_BYTES),
    )
    return _GzipPayload(name, compressed, size)


def _provenance_payload(
    row: RawTable, path: Path, where: str, *, python: bool,
) -> Payload:
    value = row.get(_PAYLOAD_FIELD)
    key = f"{where}.payload"
    if isinstance(value, dict):
        if value.keys() & {_COMPRESSED_DIGEST_FIELD, _DECODED_SIZE_FIELD}:
            return _gzip_payload(value, path, key)
        if python:
            raise config_error(path, key, "a tracked raw or gzip payload for a .py record", "Git object")
        return _git_payload(value, path, key)
    name = string(row, _PAYLOAD_FIELD, path, key)
    validate_exact_path(path, key, name)
    return name


def _parse_provenance[Value](row: Value, path: Path, where: str) -> _Provenance:
    if not isinstance(row, dict):
        raise config_error(path, where, "a table", type(row).__name__)
    check_keys(row, (*_PROVENANCE_FIELDS, *_GZIP_DIGEST_FIELDS), path, where)
    record, pointer_text = (
        string(row, field, path, f"{where}.{field}") for field in _PROVENANCE_RECORD_FIELDS
    )
    validate_exact_path(path, f"{where}.record", record)
    python = record.endswith(PYTHON_SUFFIX)
    payload = _provenance_payload(row, path, where, python=python)
    payload_path = payload if isinstance(payload, str) else payload.path
    if not record.endswith((".json", ".json.gz", ".py")) or record == payload_path:
        raise config_error(
            path, where, "a .json, .json.gz or .py record and a separate payload", "invalid paths",
        )
    digest = _provenance_digest(row, _PAYLOAD_DIGEST_FIELD, path, where)
    pointer = _read_pointer(pointer_text, path, f"{where}.pointer", python=python)
    return _Provenance(record, pointer, payload, digest, _gzip_digests(row, record, path, where))


def _secrets_provenance(raw: RawTable, path: Path, key: str) -> tuple[_Provenance, ...]:
    name = f"{key}.sha256_provenance"
    rows = raw.get("sha256_provenance", [])
    if not isinstance(rows, list):
        raise config_error(path, name, "an array of tables", type(rows).__name__)
    declarations = []
    seen: set[tuple[str, tuple[str, ...]]] = set()
    for index, row in enumerate(rows):
        where = f"{name}[{index}]"
        declaration = _parse_provenance(row, path, where)
        unique(
            seen,
            (declaration.record, declaration.pointer),
            config_error,
            problem=DuplicateKey(
                path=path, where=where, expected="a unique record and pointer", actual="duplicate"
            ),
        )
        declarations.append(declaration)
    return tuple(declarations)


_DIGEST_FIELD_KEY = "digest_fields"


def _digest_field_paths(row: RawTable, path: Path, where: str) -> tuple[str, ...]:
    field = f"{where}.paths"
    patterns = string_list(row, "paths", path, field)
    if not patterns:
        raise config_error(path, field, "one or more relative record patterns", "empty list")
    for pattern in patterns:
        validate_module_path(path, field, pattern)
    return patterns


def _digest_field_pointer(row: RawTable, path: Path, where: str) -> tuple[str, ...]:
    field = f"{where}.pointer"
    pointer = string_list(row, _POINTER_FIELD, path, field)
    if not pointer or pointer == ("**",) or "**" in pointer[1:] or pointer[-1] == "*":
        raise config_error(
            path, field, "a named field selector with an optional leading '**'", "invalid selector",
        )
    return pointer


def _digest_field_declaration[Value](row: Value, path: Path, where: str) -> digest_fields.Declaration:
    if not isinstance(row, dict):
        raise config_error(path, where, "a table", type(row).__name__)
    check_keys(row, ("paths", _POINTER_FIELD, "algorithm", "writer", "reason"), path, where)
    algorithm, writer, reason = (
        string(row, field, path, f"{where}.{field}") for field in ("algorithm", "writer", "reason")
    )
    if algorithm not in digest_fields.HEX_WIDTHS:
        raise config_error(path, f"{where}.algorithm", "sha256, sha384 or sha512", repr(algorithm))
    if writer not in reason:
        raise config_error(path, f"{where}.reason", "a reason naming the declared writer", "writer missing")
    return digest_fields.Declaration(
        _digest_field_paths(row, path, where), _digest_field_pointer(row, path, where),
        algorithm, writer, reason,
    )


def _digest_field_specs(
    raw: RawTable, path: Path, key: str,
) -> tuple[digest_fields.Declaration, ...]:
    name = f"{key}.{_DIGEST_FIELD_KEY}"
    rows = raw.get(_DIGEST_FIELD_KEY, [])
    if not isinstance(rows, list):
        raise config_error(path, name, "an array of tables", type(rows).__name__)
    return tuple(
        _digest_field_declaration(row, path, f"{name}[{index}]")
        for index, row in enumerate(rows)
    )


@dataclass(frozen=True)
class _SecretsSpec:
    digests: tuple[_Provenance, ...]
    digest_fields: tuple[digest_fields.Declaration, ...]


def _secrets_spec(raw: RawTable, _root: Path, path: Path, key: str) -> ParsedSpec:
    for removed in _REMOVED_SECRET_KEYS:
        if removed in raw:
            raise ConfigError(f"{path}: {key}.{removed}: removed from the gate")
    spec = _SecretsSpec(_secrets_provenance(raw, path, key), _digest_field_specs(raw, path, key))
    return ParsedSpec(spec, "secrets/1", ("static",))


def _redacted_locations(coordinates: tuple[_Coordinate, ...]) -> list[dict[str, str | int]]:
    fields = ("path", "rule", "start_line", "end_line", "start_column", "end_column")
    return [dict(zip(fields, coordinate, strict=True)) for coordinate in coordinates]


def _scanner_measurement(scan: _VerifiedScan, spec: _SecretsSpec) -> SourceMeasurement:
    measurement: SourceMeasurement = {
        "verified_sha256_provenance": scan.verified,
        "verified_tracked_file_digests": scan.tracked_file_digests,
    }
    if spec.digest_fields:
        measurement["verified_digest_fields"] = len(scan.declared_digest_fields)
        measurement["digest_field_locations"] = _redacted_locations(scan.declared_digest_fields)
    return measurement


def _verified_secrets_result(
    context: AdapterContext, start: float, scan: _VerifiedScan, budget: int, spec: _SecretsSpec,
) -> CheckResult:
    child = scan.child
    reason = child.error
    if child.execution == COMPLETED and scan.unresolved:
        reason = f"Betterleaks reported {scan.unresolved} unresolved finding(s)"
    return check_result(
        context.check, start,
        "pass" if child.execution == COMPLETED and scan.unresolved == 0 else "fail",
        execution=child.execution, reason=reason, diagnostics=child.diagnostics(),
        budget_seconds=budget, measurement=measurement_payload(_scanner_measurement(scan, spec)),
    )


def _secrets_paths(root: Path) -> tuple[list[str], set[str]]:
    entries = enumerate_entries(root)
    selected = [entry.path for entry in entries if not entry.gitlink]
    tracked = {entry.path for entry in entries if entry.mode in ("100644", "100755")}
    return selected, tracked


def _secrets_git_command(
    root: Path, budget: float, args: tuple[str, ...], env: dict[str, str], capture_limit: int,
) -> RunResult | None:
    remaining = remaining_budget(budget)
    if remaining <= 0:
        return None
    probe = args[:2] in (
        ("config", "--get-regexp"), ("rev-parse", "--verify"), ("merge-base", "--is-ancestor"),
    )
    return run_git(
        root, ["-c", "advice.graftFileDeprecated=false", *args], "Git payload inspection",
        expected=(0, 1) if probe else (0,),
        execution=GitExecution(
            env=env, limits=RunLimits(budget_seconds=remaining, capture_limit=capture_limit), execute=run
        ),
    )


def _proof_spec(context: AdapterContext) -> _SecretsSpec:
    spec = context.check.spec
    assert isinstance(spec, _SecretsSpec)
    return spec if context.config.policy_from_trusted_directory else _SecretsSpec(spec.digests, ())


def _run_secrets(context: AdapterContext) -> CheckResult:
    start = time.monotonic()
    try:
        mark_step("verifying Betterleaks")
        binary = tool_binary("betterleaks").resolve(strict=True)
    except (OSError, UnsupportedError) as error:
        print(f"{context.prefix}: {error}", file=sys.stderr)
        return check_result(context.check, start, "unsupported", execution=EXECUTION_ERROR, reason=str(error))

    try:
        with temporary_directory(prefix="qg-secrets-", dir=context.evidence_dir) as directory:
            mark_step("snapshot and scan of Git-selected files")
            scan_dir = Path(directory)
            budget = RATCHET_BUDGET_SECONDS
            root = context.root.resolve()
            selected, tracked = _secrets_paths(root)
            spec = _proof_spec(context)
            launch = partial(
                run, cwd=scan_dir, env={}, limits=RunLimits(budget_seconds=budget, capture_limit=None),
            )
            verified = _scan_verified(
                binary,
                selected,
                proofs=_PayloadProofs(
                    declarations=spec.digests, tracked=tracked, field_declarations=spec.digest_fields
                ),
                execution=_VerifiedScannerExecution(
                    open_parent=parent_fd, run=launch, git_run=partial(_secrets_git_command, root, budget)
                ),
                checkout=_ScanCheckout(root=root, directory=scan_dir),
            )
            return _verified_secrets_result(context, start, verified, budget, spec)
    except (GateError, OSError, ValueError) as error:
        print(f"{context.prefix}: {error}", file=sys.stderr)
        return check_result(
            context.check, start, EXECUTION_ERROR, execution=EXECUTION_ERROR, reason=str(error),
            diagnostics=Diagnostics(error=str(error)),
        )


ADAPTER = AdapterDescriptor(
    "secrets",
    ("sha256_provenance", _DIGEST_FIELD_KEY, *_REMOVED_SECRET_KEYS),
    _secrets_spec,
    _run_secrets,
    runs_suite=False,
    judges_tests=True,
    judges_non_code=True,
    measures="tree",
    profile_rule=ProfileRule(required=True, coverage_priority=18, repository_wide=True),
    layer="no_debt",
)
