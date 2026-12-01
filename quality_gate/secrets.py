"""Inspect candidate snapshots using the pinned secret scanner and configured payload proofs."""
from __future__ import annotations

import ast
import hashlib
import io
import os
import re
import shutil
import stat
import sys
import tokenize
import warnings
import zlib
from array import array
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass, replace
from functools import cached_property
from itertools import batched, chain
from pathlib import Path
from typing import TypeGuard

from . import digest_fields
from .json_input import load_json as load_json
from .policy import GateError
from .runner import RunResult

_MAX_FILES_PER_INVOCATION = 24
_FINDINGS_EXIT = 3
_MAX_RECORD_BYTES = 16 << 20
_MAX_COMPRESSED_BYTES = 16 << 20
MAX_GIT_PAYLOAD_BYTES = 16 << 20
MAX_GZIP_PAYLOAD_BYTES = 32 << 20
FULL_GIT_OBJECT = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
_PROMISOR_CONFIG = r"^(extensions\.partialclone|remote\..+\.promisor)$"
_DIGEST_WIDTH = 64
_REDACTED_ASSIGNMENT = re.compile(r'([A-Za-z0-9_.-]+"[ \t]*:[ \t]*")REDACTED"')
_PYTHON_REDACTED_ASSIGNMENT = re.compile(r"""([A-Za-z0-9_.-]+["'][ \t]*:[ \t]*(["']))REDACTED\2""")
_SHA256 = re.compile(rb"[0-9a-f]{64}")
_MARKER = "verified-provenance-position"
_GIT_FINDING_FIELDS = ("Commit", "Author", "Email", "Date", "Message")
_POSITION_FIELDS = ("StartLine", "EndLine", "StartColumn", "EndColumn")
_MATCH_FIELDS = {"RuleID", "Match", "Secret", *_POSITION_FIELDS}
_RAW_FINDING_FIELDS = {
    *_MATCH_FIELDS, "File",
    "Attributes", "Tags", "Fingerprint", "SymlinkFile", "Description", "Entropy", *_GIT_FINDING_FIELDS,
}
_DIGEST_FIELD_RULES = frozenset({"generic-api-key", "generic-password", "generic-username"})
_DIGEST_FIELD_REDACTION = re.compile(r"((?:(?!REDACTED)[\t -~])+)REDACTED((?:(?!REDACTED)[\t -~])*)")
_OpenParent = Callable[[Path, str], int]
_DigestSpan = tuple[int, int, str]
Coordinate = tuple[str, str, int, int, int, int]
type _GitRun = Callable[[tuple[str, ...], dict[str, str], int], RunResult | None]
type _ScanRun = Callable[[list[str]], RunResult]
type _ReportRun = Callable[[Iterable[str], tuple[str, ...]], RunResult]


class _ProofRefusalError(GateError):
    """Reject an attempted digest proof while leaving the scanner finding in place."""


@dataclass(frozen=True)
class GzipDigests:
    """Carry the fingerprint of a compressed payload and the digest of its decoded bytes."""
    compressed: str
    decoded: str


@dataclass(frozen=True)
class GitPayload:
    """Pin a historical payload's path, commit, blob and expected size for exact retrieval."""
    path: str
    commit: str
    blob: str
    size: int


@dataclass(frozen=True)
class GzipPayload:
    """Describe how to verify the encoded file and bound the decoded gzip content."""
    path: str
    compressed_sha256: str
    decoded_size: int


Payload = str | GitPayload | GzipPayload


@dataclass(frozen=True)
class Provenance:
    """Tie one structured digest value to the exact payload that justifies its spelling."""
    record: str
    pointer: tuple[str, ...]
    payload: Payload
    payload_sha256: str
    gzip: GzipDigests | None = None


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
class ScannerExecution:
    """Supply a guarded directory opener and the callback that spawns the pinned scanner."""
    open_parent: _OpenParent
    run: _ScanRun


@dataclass(frozen=True, kw_only=True)
class _DigestPattern:
    minimum: int
    prefix: bytes
    suffix: bytes
    width: int


@dataclass(frozen=True, kw_only=True)
class PayloadProofs:
    """Carry the declarations and tracked paths that can establish a match as a verified digest."""
    declarations: tuple[Provenance, ...]
    tracked: set[str]
    field_declarations: tuple[digest_fields.Declaration, ...] = ()


@dataclass(frozen=True, kw_only=True)
class VerifiedScannerExecution:
    """Supply guarded file, scanner and historical Git access for payload verification."""
    open_parent: _OpenParent
    run: _ScanRun
    git_run: _GitRun


def scan(
    binary: Path,
    root: Path,
    directory: Path,
    selected: Iterable[str],
    *,
    execution: ScannerExecution,
) -> RunResult:
    """Snapshot selected files and run the pinned scanner on the preserved bytes."""
    paths = sorted(_snapshot(root, directory, selected, execution.open_parent))
    argv = [*_scanner_argv(binary), "--verbose", "--legacy-print", "--"]
    failed = None
    for targets in batched(paths or ["."], _MAX_FILES_PER_INVOCATION):
        child = execution.run([*argv, *targets])
        sys.stderr.buffer.write(child.stdout)
        sys.stderr.buffer.write(child.stderr)
        sys.stderr.buffer.flush()
        if child.execution != "completed":
            return child
        if child.returncode:
            failed = child
    return failed or child


def _pointer_value(value: object, pointer: tuple[str, ...]) -> object:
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
    gzip: GzipDigests | None = None
    python: bool = False


def _record(content: bytes, gzip: GzipDigests | None = None, *, python: bool = False) -> _Record:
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
    digests = GzipDigests(hashlib.sha256(compressed).hexdigest(), hashlib.sha256(content).hexdigest())
    return _record(content, digests)


def _read_record(path: Path) -> _Record | None:
    if path.name.endswith(".json.gz"):
        return _read_gzip_record(path)
    with path.open("rb") as stream:
        content = stream.read(_MAX_RECORD_BYTES + 1)
    if len(content) > _MAX_RECORD_BYTES:
        return None
    return _record(content, python=path.name.endswith(".py"))


def _tracked_record(declaration: Provenance, tracked: set[str]) -> bool:
    must_be_tracked = declaration.gzip is not None or declaration.record.endswith(".py")
    return not must_be_tracked or declaration.record in tracked


def _has_payload(payload: Payload, paths: dict[str, bool], tracked: set[str]) -> bool:
    if isinstance(payload, GitPayload):
        return True
    path = payload.path if isinstance(payload, GzipPayload) else payload
    return paths.get(path, False) and path in tracked


def _selected_provenance(
    paths: dict[str, bool], tracked: set[str],
    declarations: tuple[Provenance, ...],
) -> Iterable[Provenance]:
    for declaration in declarations:
        if not paths.get(declaration.record) or not _tracked_record(declaration, tracked):
            continue
        if _has_payload(declaration.payload, paths, tracked):
            yield declaration


def _exact_tree_entry(entry: bytes, payload: GitPayload) -> bool:
    header, _, name = entry.partition(b"\t")
    mode, _, identity = header.partition(b" ")
    return (
        name == os.fsencode(payload.path) + b"\0"
        and mode in (b"100644", b"100755")
        and identity.split() == [b"blob", payload.blob.encode("ascii"), str(payload.size).encode("ascii")]
    )


def _checked_blob(content: bytes | None, payload: GitPayload) -> str:
    if content is None:
        raise _ProofRefusalError("Git blob has no output")
    if len(content) != payload.size:
        raise _ProofRefusalError("Git blob byte count differs from the pinned size")
    algorithm = "sha1" if len(payload.blob) == 40 else "sha256"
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
        if (child is None or child.execution != "completed" or child.returncode != status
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

    def digest(self, payload: GitPayload) -> str | None:
        if not self._reachable_commit(payload.commit):
            return None
        entry = self._read(
            "--literal-pathspecs", "ls-tree", "-z", "-l", "--full-tree",
            payload.commit, "--", payload.path,
        )
        if entry is None or not _exact_tree_entry(entry, payload):
            return None
        content = self._read("cat-file", "blob", payload.blob, limit=payload.size)
        try:
            return _checked_blob(content, payload)
        except _ProofRefusalError:
            return None


def _gzip_payload_digest(path: Path, payload: GzipPayload) -> str | None:
    compressed = _read_gzip_bytes(path)
    if compressed is None or hashlib.sha256(compressed).hexdigest() != payload.compressed_sha256:
        return None
    content = _single_gzip_member(compressed, payload.decoded_size)
    if content is None or len(content) != payload.decoded_size:
        return None
    return hashlib.sha256(content).hexdigest()


def _payload_digest(directory: Path, payload: Payload, git: _GitPayloadReader) -> str | None:
    if isinstance(payload, GitPayload):
        return git.digest(payload)
    if isinstance(payload, GzipPayload):
        return _gzip_payload_digest(directory / payload.path, payload)
    with (directory / payload).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _pinned_payloads(
    directory: Path, selected: Iterable[Provenance], git: _GitPayloadReader,
) -> Iterable[Provenance]:
    digests: dict[Payload, str | None] = {}
    for declaration in selected:
        payload = declaration.payload
        if payload not in digests:
            digests[payload] = _payload_digest(directory, payload, git)
        if digests[payload] == declaration.payload_sha256:
            yield declaration


def _verified_records(
    directory: Path, paths: Iterable[str], pinned: dict[str, list[Provenance]],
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


def _metadata[Metadata](finding: Mapping[str, object], field: str, expected: type[Metadata]) -> Metadata:
    value = finding[field]
    if not isinstance(value, expected):
        raise ValueError(f"Betterleaks report has invalid {field}")
    return value


def _finding_bounds(finding: Mapping[str, object], record: _Record) -> tuple[int, int, int] | None:
    """Betterleaks v1.10.1 can start mid-line, making its start column a lower bound."""
    line = _metadata(finding, "StartLine", int)
    start, end = _metadata(finding, "StartColumn", int) - 1, _metadata(finding, "EndColumn", int)
    if not (
        line == _metadata(finding, "EndLine", int) and 1 <= line <= len(record.starts) and 0 <= start < end
    ):
        return None
    line_start = record.starts[line - 1]
    line_end = record.starts[line] - 1 if line < len(record.starts) else len(record.content)
    if line_start + end > line_end:
        return None
    return line_start + start, line_end, end - start


def _match_prefix(finding: Mapping[str, object], *, python: bool) -> bytes | None:
    template = finding.get("Match")
    if finding.get("Secret") != "REDACTED" or not isinstance(template, str):
        return None
    if template.count("REDACTED") != 1:
        return None
    pattern = _PYTHON_REDACTED_ASSIGNMENT if python else _REDACTED_ASSIGNMENT
    match = pattern.fullmatch(template)
    return match[1].encode("ascii") if match is not None else None


def _unique_value(
    content: bytes, prefix: bytes, start: int, line_end: int,
) -> int | None:
    """Locate the sole fixed-width raw value, including overlapping candidates."""
    prefix_end = line_end - _DIGEST_WIDTH - 1
    first = None
    while (position := content.find(prefix, start, prefix_end)) != -1:
        value_start = position + len(prefix)
        if content[value_start + _DIGEST_WIDTH] == prefix[-1]:
            if first is not None:
                return None
            first = value_start
        start = position + 1
    return first


def _digest_start(record: _Record, line: int, bounds: tuple[int, int, int], prefix: bytes) -> int | None:
    """Require a unique Python match shape across the physical line."""
    start, line_end, width = bounds
    if width != len(prefix) + _DIGEST_WIDTH + 1:
        return None
    search_start = record.starts[line - 1] if record.python else start
    first = _unique_value(record.content, prefix, search_start, line_end)
    return first if first is not None and first - len(prefix) >= start else None


def _matched_digest(finding: Mapping[str, object], record: _Record) -> _DigestSpan | None:
    bounds = _finding_bounds(finding, record)
    prefix = _match_prefix(finding, python=record.python)
    if bounds is None or prefix is None:
        return None
    first = _digest_start(record, _metadata(finding, "StartLine", int), bounds, prefix)
    if first is None:
        return None
    last = first + _DIGEST_WIDTH
    digest = record.content[first:last]
    if not _SHA256.fullmatch(digest):
        return None
    return first, last, digest.decode("ascii")


def _marked_record(
    content: bytes, spans: Iterable[_DigestSpan],
) -> tuple[bytearray, dict[_DigestSpan, str]]:
    """Give each candidate span its own fixed-width marker.

    A matched digest sits between unescaped quotes, so distinct spans cannot
    overlap in a valid document. The markers keep all other offsets intact.
    """
    marked_bytes = bytearray(content)
    markers = {}
    for span in spans:
        start, end, _ = span
        marker = f"{_MARKER}-{start}".ljust(_DIGEST_WIDTH, "-")
        marked_bytes[start:end] = marker.encode("ascii")
        markers[span] = marker
    return marked_bytes, markers


def _proven_spans(record: _Record, spans: Iterable[_DigestSpan]) -> Iterable[_DigestSpan]:
    """Bind each candidate span to the declared scalar in both record parses."""
    marked_bytes, markers = _marked_record(record.content, spans)
    try:
        original = load_json(record.content.decode("utf-8"))
        marked = load_json(marked_bytes.decode("utf-8"))
    except (ValueError, RecursionError):
        return
    for span, marker in markers.items():
        digest = span[2]
        if any(
            _pointer_value(original, pointer) == digest and _pointer_value(marked, pointer) == marker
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
            warnings.simplefilter("error", SyntaxWarning)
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


def _raw_attachment_matches(finding: Mapping[str, object], path: str) -> bool:
    attributes = finding.get("Attributes")
    return (
        isinstance(attributes, dict)
        and attributes.get("path") == path
        and attributes.get("resource") == "fs.content"
        and set(attributes) <= {"path", "resource", "confidence"}
    )


def _raw_file_match(finding: Mapping[str, object], path: str) -> bool:
    return _raw_attachment_matches(finding, path) and not any(
        finding.get(field) for field in ("Tags", "ComponentSets", "SymlinkFile")
    )


def _direct_generic_match(finding: Mapping[str, object], path: str) -> bool:
    return (
        finding.keys() == _RAW_FINDING_FIELDS
        and finding["Tags"] == []
        and finding["SymlinkFile"] == ""
        and all(finding[field] == "" for field in _GIT_FINDING_FIELDS)
        and finding["Fingerprint"] == f"{path}:{finding['RuleID']}:{finding['StartLine']}"
    )


def _raw_provenance_match(finding: Mapping[str, object], path: str, *, python: bool) -> bool:
    return (
        _metadata(finding, "RuleID", str) == "generic-api-key"
        and "\ufffd" not in path
        and _raw_file_match(finding, path)
        and (not python or _direct_generic_match(finding, path))
    )


def _candidate_span(finding: Mapping[str, object], records: dict[str, _Record]) -> _DigestSpan | None:
    path = _metadata(finding, "File", str)
    record = records.get(path)
    if record is None or not _raw_provenance_match(finding, path, python=record.python):
        return None
    return _matched_digest(finding, record)


def _proven_record_rows(record: _Record, rows: dict[_DigestSpan, list[int]]) -> Iterable[int]:
    proven = _proven_python_spans(record, rows) if record.python else _proven_spans(record, rows)
    for span in proven:
        if (not record.python and record.gzip is None) or len(rows[span]) == 1:
            yield from rows[span]


def _verified_finding_rows(findings: Sequence[Mapping[str, object]], records: dict[str, _Record]) -> set[int]:
    candidates: dict[str, dict[_DigestSpan, list[int]]] = {}
    for index, finding in enumerate(findings):
        span = _candidate_span(finding, records)
        path = _metadata(finding, "File", str)
        if span is not None and span[2] in records[path].pointers:
            candidates.setdefault(path, {}).setdefault(span, []).append(index)
    return {index for path, rows in candidates.items() for index in _proven_record_rows(records[path], rows)}


def _decode_report(child: RunResult) -> list[object]:
    if child.output_truncated:
        raise ValueError("Betterleaks report was truncated")
    try:
        findings = load_json(child.stdout.decode("utf-8"))
    except (ValueError, RecursionError):
        raise ValueError("Betterleaks did not produce a valid JSON report") from None
    if not isinstance(findings, list) or bool(findings) != (child.returncode == _FINDINGS_EXIT):
        raise ValueError("Betterleaks report and exit status disagree")
    return findings


def _has_integer_coordinates(finding: Mapping[str, object]) -> bool:
    return all(type(finding.get(field)) is int for field in _POSITION_FIELDS)


def _finding_metadata(finding: object) -> TypeGuard[dict[str, object]]:
    return isinstance(finding, dict) and all(
        isinstance(finding.get(field), str) and finding[field] for field in ("RuleID", "File")
    ) and _has_integer_coordinates(finding)


def _report(child: RunResult) -> Sequence[Mapping[str, object]]:
    if child.returncode not in (0, _FINDINGS_EXIT):
        raise ValueError(f"Betterleaks scan failed with exit {child.returncode}")
    findings = _decode_report(child)
    rows = []
    for finding in findings:
        if not _finding_metadata(finding):
            raise ValueError("Betterleaks report is missing finding metadata or coordinates")
        rows.append(finding)
    return rows


def _coordinate(finding: Mapping[str, object]) -> Coordinate:
    return (
        _metadata(finding, "File", str),
        _metadata(finding, "RuleID", str),
        _metadata(finding, "StartLine", int),
        _metadata(finding, "EndLine", int),
        _metadata(finding, "StartColumn", int),
        _metadata(finding, "EndColumn", int),
    )


def _by_coordinate(
    findings: Sequence[Mapping[str, object]],
) -> dict[Coordinate, list[Mapping[str, object]]]:
    coordinates: defaultdict[Coordinate, list[Mapping[str, object]]] = defaultdict(list)
    for finding in findings:
        coordinates[_coordinate(finding)].append(finding)
    return coordinates


def _direct_report(
    paths: list[str], run_report: _ReportRun, archive_depth: int
) -> Sequence[Mapping[str, object]]:
    """Replay the same captured paths without secondary decoding."""
    child = run_report(paths, (f"--max-archive-depth={archive_depth}", "--max-decode-depth=0"))
    if child.execution != "completed":
        return []
    try:
        return _report(child)
    except ValueError:
        return []


def _same_unique_row(
    row: Mapping[str, object], baseline: dict[Coordinate, list[Mapping[str, object]]],
    direct: dict[Coordinate, list[Mapping[str, object]]],
) -> bool:
    key = _coordinate(row)
    return baseline[key] == direct.get(key) == [row]


def _unique_direct_rows(
    findings: Sequence[Mapping[str, object]],
    candidates: set[int],
    run_report: _ReportRun,
    *,
    archive_depth: int,
) -> set[int]:
    if not candidates:
        return set()
    baseline = _by_coordinate(findings)
    paths = sorted({_metadata(findings[index], "File", str) for index in candidates})
    direct = _by_coordinate(_direct_report(paths, run_report, archive_depth))
    return {index for index in candidates if _same_unique_row(findings[index], baseline, direct)}


def _replayed_candidates(
    findings: Sequence[Mapping[str, object]],
    records: dict[str, _Record],
    candidates: set[int],
    run_report: _ReportRun,
) -> set[int]:
    archives = {
        index for index in candidates if records[_metadata(findings[index], "File", str)].gzip is not None
    }
    python = {index for index in candidates if records[_metadata(findings[index], "File", str)].python}
    return (
        (candidates - archives - python)
        | _unique_direct_rows(findings, archives, run_report, archive_depth=1)
        | _unique_direct_rows(findings, python, run_report, archive_depth=0)
    )


def _digest_field_row(row: Mapping[str, object], path: str) -> bool:
    return (
        _metadata(row, "RuleID", str) in _DIGEST_FIELD_RULES and "\ufffd" not in path
        and _raw_file_match(row, path) and _direct_generic_match(row, path)
    )


def _digest_field_template(row: Mapping[str, object]) -> tuple[bytes, bytes] | None:
    template = row.get("Match")
    if row.get("Secret") != "REDACTED" or not isinstance(template, str):
        return None
    match = _DIGEST_FIELD_REDACTION.fullmatch(template)
    if match is None:
        return None
    return match[1].encode("ascii"), match[2].encode("ascii")


def _literal_digest_position(
    content: bytes, start: int, stop: int, *, pattern: _DigestPattern,
) -> int | None:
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
    row: Mapping[str, object], record: _Record, widths: frozenset[int],
) -> digest_fields.Span | None:
    template, bounds = _digest_field_template(row), _finding_bounds(row, record)
    if template is None or bounds is None:
        return None
    prefix, suffix = template
    minimum, stop, width = bounds
    value_width = width - len(prefix) - len(suffix)
    if value_width not in widths:
        return None
    line_start = record.starts[_metadata(row, "StartLine", int) - 1]
    start = _literal_digest_position(
                record.content,
                line_start,
                stop,
                pattern=_DigestPattern(minimum=minimum, prefix=prefix, suffix=suffix, width=value_width))
    if start is None:
        return None
    span = start, start + value_width
    return span if digest_fields.is_lower_hex(record.content[slice(*span)]) else None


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
    path: str, record: _Record, findings: Sequence[Mapping[str, object]], indexes: list[int],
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
    findings: Sequence[Mapping[str, object]], directory: Path,
    declarations: dict[str, tuple[digest_fields.Declaration, ...]],
) -> set[int]:
    by_path = defaultdict(list)
    for index, row in enumerate(findings):
        path = _metadata(row, "File", str)
        if path in declarations and _digest_field_row(row, path):
            by_path[path].append(index)
    candidates = set()
    for path, indexes in by_path.items():
        if (record := _read_record(directory / path)) is not None:
            candidates.update(_record_digest_field_rows(path, record, findings, indexes, declarations[path]))
    return candidates


def _verified_digest_field_rows(
    findings: Sequence[Mapping[str, object]], directory: Path, run_report: _ReportRun,
    declarations: dict[str, tuple[digest_fields.Declaration, ...]],
) -> set[int]:
    candidates = _digest_field_candidates(findings, directory, declarations)
    archives = {index for index in candidates if _metadata(findings[index], "File", str).endswith(".json.gz")}
    return (
        _unique_direct_rows(findings, candidates - archives, run_report, archive_depth=0)
        | _unique_direct_rows(findings, archives, run_report, archive_depth=1)
    )


def _digest_field_declarations(
    paths: dict[str, bool], tracked: set[str], declarations: tuple[digest_fields.Declaration, ...],
) -> dict[str, tuple[digest_fields.Declaration, ...]]:
    return {
        path: matches for path, regular in paths.items()
        if regular and path in tracked
        and (matches := digest_fields.declarations_for(path, declarations))
    }


def _report_findings(
    findings: Sequence[Mapping[str, object]], records: dict[str, _Record], run_report: _ReportRun, *,
    field_rows: Iterable[int] = (),
) -> tuple[int, int]:
    candidates = _verified_finding_rows(findings, records)
    verified = _replayed_candidates(findings, records, candidates, run_report)
    resolved = verified.union(field_rows)
    for index, finding in enumerate(findings):
        if index in resolved:
            continue
        print(
            f"path: {finding['File']!r}\nLine: {finding['StartLine']}"
            f"\nColumn: {finding['StartColumn']}\nRuleID: {finding['RuleID']}",
            file=sys.stderr,
        )
    return len(findings) - len(resolved), len(verified)


@dataclass(frozen=True)
class VerifiedScan:
    """Report scanner execution and the number of matches with verified or unresolved evidence."""
    child: RunResult
    unresolved: int
    verified: int
    declared_digest_fields: tuple[Coordinate, ...] = ()


@dataclass(frozen=True, kw_only=True)
class ScanCheckout:
    """Pair the source checkout with the directory used for its isolated scan snapshot."""
    root: Path
    directory: Path


def scan_verified(
    binary: Path,
    selected: Iterable[str],
    *,
    proofs: PayloadProofs,
    execution: VerifiedScannerExecution,
    checkout: ScanCheckout,
) -> VerifiedScan:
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
    return _scan_reports(directory, sorted(paths) or ["."], pinned, run_report, fields)


def _scan_reports(
    directory: Path, paths: list[str], pinned: dict[str, list[Provenance]],
    run_report: _ReportRun, fields: dict[str, tuple[digest_fields.Declaration, ...]],
) -> VerifiedScan:
    unresolved = verified = 0
    reports_by_exit = {}
    digest_locations: list[Coordinate] = []
    for targets in batched(paths, _MAX_FILES_PER_INVOCATION):
        child = run_report(targets, ())
        safe_child = replace(child, stdout=b"", stderr=b"", output_tail=b"", output_bytes=0)
        if child.execution != "completed":
            return VerifiedScan(safe_child, unresolved, verified, tuple(sorted(digest_locations)))
        findings = _report(child)
        records = _verified_records(directory, targets, pinned)
        field_rows = _verified_digest_field_rows(findings, directory, run_report, fields) if fields else set()
        batch_unresolved, batch_verified = _report_findings(
            findings, records, run_report, field_rows=field_rows,
        )
        unresolved += batch_unresolved
        verified += batch_verified
        digest_locations.extend(_coordinate(findings[index]) for index in field_rows)
        reports_by_exit[child.returncode] = safe_child
    return VerifiedScan(
        reports_by_exit.get(_FINDINGS_EXIT, safe_child), unresolved, verified,
        tuple(sorted(digest_locations)),
    )
