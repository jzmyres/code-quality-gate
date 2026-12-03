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
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Mapping, Sequence
from contextlib import suppress
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from dataclasses import dataclass, field, replace
from functools import cached_property, partial
from itertools import chain
from multiprocessing import get_context
from pathlib import Path
from struct import calcsize
from typing import Final, NamedTuple

from . import digest_fields
from .adapter_core import AdapterContext, AdapterDescriptor
from .digest_fields import RecordValue, is_record_value
from .files import PYTHON_SUFFIX, GitExecution, enumerate_entries, parent_fd, run_git
from .gate_result import (
    ERROR,
    PATH_FIELD,
    CheckResult,
    check_result,
    measurement_payload,
)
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
from .runner import (
    COMPLETED,
    default_workers,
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

_MAX_SCANNER_WORKERS = 8
_ARG_RESERVE = 8192
_ARG_POINTER_BYTES = calcsize("P")
_FINDINGS_EXIT = 3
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
type _BatchRun = Callable[[list[list[str]]], list[RunResult]]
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


@dataclass
class _ScanBatch:
    targets: list[str] = field(default_factory=list)
    source_bytes: int = 0
    argument_bytes: int = 0

    def append(self, target: str, size: int, arguments: int) -> None:
        self.targets.append(target)
        self.source_bytes += size
        self.argument_bytes += arguments


def _argv_bytes(arguments: Iterable[str]) -> int:
    return sum(len(os.fsencode(value)) + 1 + _ARG_POINTER_BYTES for value in arguments)


def _arg_budget(prefix: list[str]) -> int:
    return os.sysconf("SC_ARG_MAX") - _argv_bytes(prefix) - _ARG_RESERVE


def _balanced_targets(
    files: Mapping[str, int], *, workers: int, argument_budget: int,
) -> list[list[str]]:
    batches = [_ScanBatch() for _ in range(min(len(files), workers))]
    for path, size in sorted(files.items(), key=lambda item: (-item[1], item[0])):
        arguments = _argv_bytes([path])
        if arguments > argument_budget:
            raise GateError(f"{path!r}: scanner argument would exceed the process argument budget")
        available = [batch for batch in batches if batch.argument_bytes + arguments <= argument_budget]
        batch = min(available, key=lambda item: item.source_bytes, default=None)
        if batch is None:
            batch = _ScanBatch()
            batches.append(batch)
        batch.append(path, size, arguments)
    return [sorted(batch.targets) for batch in batches if batch.targets]


def _batch_workers(count: int) -> int:
    return min(_MAX_SCANNER_WORKERS, default_workers(), max(1, count))


def _scanner_targets(
    directory: Path, paths: list[str], prefix: list[str], *, concurrent: bool,
) -> list[list[str]]:
    targets = paths or ["."]
    sizes = {path: (directory / path).stat().st_size for path in targets}
    workers = _batch_workers(len(targets)) if concurrent else 1
    return _balanced_targets(sizes, workers=workers, argument_budget=_arg_budget(prefix))


@dataclass(frozen=True)
class _ScannerProcess:
    """Launch each bounded scan from a supervisor that owns its descendants."""

    directory: Path
    deadline: float

    def run(self, argv: list[str]) -> RunResult:
        budget = self.deadline - time.monotonic()
        if budget <= 0:
            return RunResult(tuple(argv), "budget", None, timed_out=True)
        return run(
            argv, cwd=self.directory, env={"GOMAXPROCS": "1"},
            limits=RunLimits(budget_seconds=budget, capture_limit=None),
        )

    def batch(self, commands: list[list[str]]) -> list[RunResult]:
        workers = _batch_workers(len(commands))
        if workers == 1:
            return [self.run(command) for command in commands]
        # The process runner reaps adopted descendants. Each worker needs its own process tree.
        try:
            with ProcessPoolExecutor(max_workers=workers, mp_context=get_context("spawn")) as pool:
                return list(pool.map(self.run, commands))
        except BrokenProcessPool as error:
            raise GateError("scanner batch supervisor stopped before returning a verdict") from error


@dataclass(frozen=True, kw_only=True)
class _DigestPattern:
    minimum: int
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
    run_batch: _BatchRun | None = None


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


def _record(content: bytes, gzip: _GzipDigests | None = None, *, python: bool = False) -> _Record:
    starts = array("I", (0,))
    starts.extend(match.end() for match in re.finditer(b"\n", content))
    return _Record(content, starts, {}, gzip, python)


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
    return _record(content, python=path.name.endswith(PYTHON_SUFFIX))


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


def _digest_start(record: _Record, line: int, bounds: tuple[int, int, int], prefix: bytes) -> int | None:
    """Require a unique Python match shape across the physical line."""
    start, line_end, width = bounds
    if width != len(prefix) + _DIGEST_WIDTH + 1:
        return None
    search_start = record.starts[line - 1] if record.python else start
    return _literal_digest_position(
        record.content,
        search_start,
        line_end,
        pattern=_DigestPattern(minimum=start, prefix=prefix, suffix=prefix[-1:], width=_DIGEST_WIDTH),
    )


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


def _python_tree(content: bytes) -> ast.Module:
    try:
        encoding, _ = tokenize.detect_encoding(io.BytesIO(content).readline)
        if encoding != "utf-8":
            raise _ProofRefusalError("Python proof requires UTF-8 source")
        if re.search(rb"\r(?!\n)", content):
            raise _ProofRefusalError("Python source contains a bare carriage return")
        with warnings.catch_warnings():
            warnings.simplefilter(_SYNTAX_WARNING_ACTION, SyntaxWarning)
            return ast.parse(content.decode("utf-8"))
    except (SyntaxError, SyntaxWarning, ValueError, RecursionError):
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
        with suppress(_ProofRefusalError):
            if _exact_identifier(record, target, names, writes):
                dictionaries[target.id] = _literal_dictionary(record, dictionary)
    return dictionaries


def _named_dictionaries(record: _Record, names: set[str]) -> dict[str, dict[str, _DigestSpan]]:
    try:
        tree = _python_tree(record.content)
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


def _candidate_span(finding: _Finding, records: dict[str, _Record]) -> _DigestSpan | None:
    path = finding.coordinate.path
    record = records.get(path)
    if record is None or not _raw_provenance_match(finding, path, python=record.python):
        return None
    match _finding_bounds(finding, record), _match_prefix(finding, python=record.python):
        case tuple() as bounds, bytes() as prefix:
            first = _digest_start(record, finding.coordinate.start_line, bounds, prefix)
            if first is None:
                return None
            last = first + _DIGEST_WIDTH
            digest = record.content[first:last]
            return (first, last, digest.decode("ascii")) if _SHA256.fullmatch(digest) else None
    return None


def _proven_record_rows(record: _Record, rows: dict[_DigestSpan, list[int]]) -> Iterable[int]:
    proven = _proven_python_spans(record, rows) if record.python else _proven_spans(record, rows)
    for span in proven:
        if (not record.python and record.gzip is None) or len(rows[span]) == 1:
            yield from rows[span]


def _verified_finding_rows(findings: Sequence[_Finding], records: dict[str, _Record]) -> set[int]:
    candidates: dict[str, dict[_DigestSpan, list[int]]] = {}
    for index, finding in enumerate(findings):
        span = _candidate_span(finding, records)
        path = finding.coordinate.path
        if span is not None and span[2] in records[path].pointers:
            candidates.setdefault(path, {}).setdefault(span, []).append(index)
    return {index for path, rows in candidates.items() for index in _proven_record_rows(records[path], rows)}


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


def _same_unique_row(
    row: _Finding, baseline: dict[_Coordinate, list[_Finding]],
    direct: dict[_Coordinate, list[_Finding]],
) -> bool:
    key = row.coordinate
    return baseline[key] == direct.get(key) == [row]


def _unique_direct_rows(
    findings: Sequence[_Finding],
    candidates: set[int],
    run_report: _ReportRun,
    *,
    archive_depth: int,
) -> set[int]:
    if not candidates:
        return set()
    baseline = _by_coordinate(findings)
    paths = sorted({findings[index].coordinate.path for index in candidates})
    direct = _by_coordinate(_direct_report(paths, run_report, archive_depth))
    return {index for index in candidates if _same_unique_row(findings[index], baseline, direct)}


def _replayed_candidates(
    findings: Sequence[_Finding],
    records: dict[str, _Record],
    candidates: set[int],
    run_report: _ReportRun,
) -> set[int]:
    archives = {
        index for index in candidates if records[findings[index].coordinate.path].gzip is not None
    }
    python = {index for index in candidates if records[findings[index].coordinate.path].python}
    return (
        (candidates - archives - python)
        | _unique_direct_rows(findings, archives, run_report, archive_depth=1)
        | _unique_direct_rows(findings, python, run_report, archive_depth=0)
    )


def _digest_field_row(row: _Finding, path: str) -> bool:
    return (
        row.coordinate.rule in _DIGEST_FIELD_RULES and "\ufffd" not in path
        and row.raw_file and row.direct
    )


def _literal_digest_position(
    content: bytes, start: int, stop: int, *, pattern: _DigestPattern,
) -> int | None:
    """Locate the sole fixed-width value, including overlapping candidates."""
    prefix = pattern.prefix
    found = -1
    while (position := content.find(prefix, start, stop - pattern.width - len(pattern.suffix))) != -1:
        first = position + len(prefix)
        if content.startswith(pattern.suffix, first + pattern.width, stop):
            if found >= 0:
                return None
            found = first
        start = position + 1
    return found if found >= pattern.minimum + len(prefix) else None


def _digest_field_span(
    row: _Finding, record: _Record, widths: frozenset[int],
) -> digest_fields.Span | None:
    match row.template, _finding_bounds(row, record):
        case str() as template, (minimum, stop, width):
            matched = _DIGEST_FIELD_REDACTION.fullmatch(template)
            if matched is None:
                return None
            prefix, suffix = matched[1].encode("ascii"), matched[2].encode("ascii")
            value_width = width - len(prefix) - len(suffix)
            if value_width not in widths:
                return None
            line_start = record.starts[row.coordinate.start_line - 1]
            start = _literal_digest_position(
                record.content,
                line_start,
                stop,
                pattern=_DigestPattern(minimum=minimum, prefix=prefix, suffix=suffix, width=value_width),
            )
            if start is None:
                return None
            span = start, start + value_width
            return span if digest_fields.is_lower_hex(record.content[slice(*span)]) else None
    return None


def _python_digest_fields(
    record: _Record, declarations: tuple[digest_fields.Declaration, ...],
) -> dict[digest_fields.Span, digest_fields.Pointer]:
    names = {item.pointer[0] for item in declarations}
    return {
        (start, end): (name, key)
        for name, dictionary in _named_dictionaries(record, names).items()
        for key, (start, end, _) in dictionary.items()
    }


def _matched_digest_fields(
    record: _Record, spans: dict[int, digest_fields.Span],
    pointers: dict[digest_fields.Span, digest_fields.Pointer],
    declarations: tuple[digest_fields.Declaration, ...],
) -> set[int]:
    return {
        index for index, span in spans.items() if span in pointers
        and any(item.matches(pointers[span], record.content[slice(*span)]) for item in declarations)
    }


def _record_digest_field_rows(
    path: str, record: _Record, findings: Sequence[_Finding], indexes: list[int],
    declarations: tuple[digest_fields.Declaration, ...],
) -> set[int]:
    widths = frozenset(digest_fields.HEX_WIDTHS[item.algorithm] for item in declarations)
    spans = {
        index: span for index in indexes
        if (span := _digest_field_span(findings[index], record, widths)) is not None
    }
    if not spans:
        return set()
    pointers = (
        _python_digest_fields(record, declarations) if record.python
        else digest_fields.structured_fields(path, record.content, set(spans.values()))
    )
    return _matched_digest_fields(record, spans, pointers, declarations)


def _digest_field_candidates(
    findings: Sequence[_Finding], directory: Path,
    declarations: dict[str, tuple[digest_fields.Declaration, ...]],
) -> set[int]:
    by_path = defaultdict(list)
    for index, row in enumerate(findings):
        path = row.coordinate.path
        if path in declarations and _digest_field_row(row, path):
            by_path[path].append(index)
    candidates = set()
    for path, indexes in by_path.items():
        if (record := _read_record(directory / path)) is not None:
            candidates.update(_record_digest_field_rows(path, record, findings, indexes, declarations[path]))
    return candidates


def _verified_digest_field_rows(
    findings: Sequence[_Finding], directory: Path, run_report: _ReportRun,
    declarations: dict[str, tuple[digest_fields.Declaration, ...]],
) -> set[int]:
    if not declarations:
        return set()
    candidates = _digest_field_candidates(findings, directory, declarations)
    archives = {index for index in candidates if findings[index].coordinate.path.endswith(".json.gz")}
    return (
        _unique_direct_rows(findings, candidates - archives, run_report, archive_depth=0)
        | _unique_direct_rows(findings, archives, run_report, archive_depth=1)
    )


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


def _emit_findings(findings: Iterable[_Finding]) -> None:
    for finding in findings:
        coordinate = finding.coordinate
        print(
            f"path: {coordinate.path!r}\nLine: {coordinate.start_line}"
            f"\nColumn: {coordinate.start_column}\nRuleID: {coordinate.rule}",
            file=sys.stderr,
        )


def _report_findings(
    findings: Sequence[_Finding], records: dict[str, _Record], run_report: _ReportRun, *,
    field_rows: Iterable[int] = (),
    emit: Callable[[Iterable[_Finding]], None] = _emit_findings,
) -> tuple[int, int]:
    candidates = _verified_finding_rows(findings, records)
    verified = _replayed_candidates(findings, records, candidates, run_report)
    resolved = verified.union(field_rows)
    emit(finding for index, finding in enumerate(findings) if index not in resolved)
    return len(findings) - len(resolved), len(verified)


@dataclass(frozen=True)
class _VerifiedScan:
    """Report scanner execution and the number of matches with verified or unresolved evidence."""
    child: RunResult
    unresolved: int
    verified: int
    declared_digest_fields: tuple[_Coordinate, ...] = ()
    scan_batches: int = 0
    scan_seconds: float = 0.0


@dataclass(frozen=True)
class _RawScan:
    child: RunResult
    scan_batches: int
    scan_seconds: float


def _scan_raw(
    binary: Path, directory: Path, *, root: Path, selected: Iterable[str], launch: _ScannerProcess,
) -> _RawScan:
    """Preserve the scanner's lossless raw stream when policy provides no proofs."""
    paths = sorted(_snapshot(root, directory, selected, parent_fd))
    argv = [*_scanner_argv(binary), "--verbose", "--legacy-print", "--"]
    batches = _scanner_targets(directory, paths, argv, concurrent=False)
    started = time.monotonic()
    children = launch.batch([[*argv, *targets] for targets in batches])
    failure = _batch_failure(children, len(batches))
    failed = None
    for child in children:
        sys.stderr.buffer.write(child.stdout)
        sys.stderr.buffer.write(child.stderr)
        if child.returncode:
            failed = child
    sys.stderr.buffer.flush()
    return _RawScan(failure or failed or children[-1], len(children), time.monotonic() - started)


def _batch_failure(children: list[RunResult], expected: int) -> RunResult | None:
    if not children or len(children) != expected:
        raise GateError("scanner did not return one result per batch")
    failed = [child for child in children if child.execution != COMPLETED]
    if not failed:
        return None
    return next((child for child in failed if child.timed_out), failed[0])


@dataclass(frozen=True, kw_only=True)
class _ScanCheckout:
    """Pair the source checkout with the directory used for its isolated scan snapshot."""
    root: Path
    directory: Path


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

    fields = (
        _digest_field_declarations(paths, proofs.tracked, proofs.field_declarations)
        if proofs.field_declarations
        else {}
    )
    prefix = [*argv, "--"]
    targets = _scanner_targets(
        directory, sorted(paths), prefix, concurrent=execution.run_batch is not None,
    )
    commands = [[*prefix, *group] for group in targets]
    scan_start = time.monotonic()
    children = (
        execution.run_batch(commands) if execution.run_batch else [execution.run(cmd) for cmd in commands]
    )
    scan_seconds = time.monotonic() - scan_start
    failure = _batch_failure(children, len(targets))
    if failure is not None:
        return _VerifiedScan(
            _redacted_child(failure), 0, 0, scan_batches=len(commands), scan_seconds=scan_seconds,
        )
    result = _scan_reports(directory, zip(targets, children, strict=True), pinned, run_report, fields)
    return replace(result, scan_batches=len(commands), scan_seconds=scan_seconds)


def _redacted_child(child: RunResult) -> RunResult:
    return replace(child, stdout=b"", stderr=b"", output_tail=b"", output_bytes=0)


def _scan_reports(
    directory: Path, batches: Iterable[tuple[list[str], RunResult]],
    pinned: dict[str, list[_Provenance]], run_report: _ReportRun,
    fields: dict[str, tuple[digest_fields.Declaration, ...]],
) -> _VerifiedScan:
    unresolved = verified = 0
    reports_by_exit = {}
    digest_locations: list[_Coordinate] = []
    unresolved_rows: list[_Finding] = []
    safe_child = RunResult((), "error", None, error="scanner returned no batch results")
    for targets, child in batches:
        safe_child = _redacted_child(child)
        findings = sorted(_report(child), key=lambda finding: finding.coordinate)
        records = _verified_records(directory, targets, pinned)
        field_rows = _verified_digest_field_rows(findings, directory, run_report, fields)
        batch_unresolved, batch_verified = _report_findings(
            findings, records, run_report, field_rows=field_rows, emit=unresolved_rows.extend,
        )
        unresolved += batch_unresolved
        verified += batch_verified
        digest_locations.extend(findings[index].coordinate for index in field_rows)
        reports_by_exit[child.returncode] = safe_child
    _emit_findings(sorted(unresolved_rows, key=lambda finding: finding.coordinate))
    return _VerifiedScan(
        reports_by_exit.get(_FINDINGS_EXIT, safe_child), unresolved, verified,
        tuple(sorted(digest_locations)),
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


def _secrets_result(
    context: AdapterContext, start: float, scan: _RawScan, budget: int,
) -> CheckResult:
    child = scan.child
    passed = child.execution == COMPLETED and child.returncode == 0
    reason = None if passed else child.error or f"Betterleaks exited {child.returncode}"
    return check_result(
        context.check, start, "pass" if passed else "fail", execution=child.execution,
        reason=reason, diagnostics=child.diagnostics(), budget_seconds=budget,
        measurement={"scan_batches": scan.scan_batches, "scan_wall_seconds": round(scan.scan_seconds, 6)},
    )


def _redacted_locations(coordinates: tuple[_Coordinate, ...]) -> list[dict[str, str | int]]:
    fields = ("path", "rule", "start_line", "end_line", "start_column", "end_column")
    return [dict(zip(fields, coordinate, strict=True)) for coordinate in coordinates]


def _scanner_measurement(scan: _VerifiedScan, spec: _SecretsSpec) -> SourceMeasurement:
    measurement: SourceMeasurement = {
        "verified_sha256_provenance": scan.verified,
        "scan_batches": scan.scan_batches,
        "scan_wall_seconds": round(scan.scan_seconds, 6),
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


def _trusted_proof_spec(context: AdapterContext) -> _SecretsSpec | None:
    if not context.config.trusted_policy:
        return None
    spec = context.check.spec
    assert isinstance(spec, _SecretsSpec)
    if not context.config.policy_from_trusted_directory:
        spec = _SecretsSpec(spec.digests, ())
    return spec if spec.digests or spec.digest_fields else None


def _run_secrets(context: AdapterContext) -> CheckResult:
    start = time.monotonic()
    try:
        mark_step("verifying Betterleaks")
        binary = tool_binary("betterleaks").resolve(strict=True)
    except (OSError, UnsupportedError) as error:
        print(f"{context.prefix}: {error}", file=sys.stderr)
        return check_result(context.check, start, "unsupported", execution=ERROR, reason=str(error))

    try:
        with temporary_directory(prefix="qg-secrets-", dir=context.evidence_dir) as directory:
            mark_step("snapshot and scan of Git-selected files")
            scan_dir = Path(directory)
            budget = RATCHET_BUDGET_SECONDS
            root = context.root.resolve()
            selected, tracked = _secrets_paths(root)
            spec = _trusted_proof_spec(context)
            deadline = min(start + budget, time.monotonic() + remaining_budget(budget))
            launch = _ScannerProcess(scan_dir, deadline)
            if spec is not None:
                verified = _scan_verified(
                    binary,
                    selected,
                    proofs=_PayloadProofs(
                        declarations=spec.digests, tracked=tracked, field_declarations=spec.digest_fields
                    ),
                    execution=_VerifiedScannerExecution(
                        open_parent=parent_fd, run=launch.run, run_batch=launch.batch,
                        git_run=partial(_secrets_git_command, root, budget),
                    ),
                    checkout=_ScanCheckout(root=root, directory=scan_dir),
                )
                return _verified_secrets_result(context, start, verified, budget, spec)
            scan = _scan_raw(binary, scan_dir, root=root, selected=selected, launch=launch)
            return _secrets_result(context, start, scan, budget)
    except (GateError, OSError, ValueError) as error:
        print(f"{context.prefix}: {error}", file=sys.stderr)
        return check_result(
            context.check, start, ERROR, execution=ERROR, reason=str(error),
            diagnostics=Diagnostics(error=str(error)),
        )


ADAPTER = AdapterDescriptor(
    "secrets",
    ("sha256_provenance", _DIGEST_FIELD_KEY, *_REMOVED_SECRET_KEYS),
    _secrets_spec,
    _run_secrets,
    runs_suite=False,
    measures="tree",
    layer="no_debt",
)
