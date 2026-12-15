"""Pinned tool locks, installation and binary lookup.

The lock validator derives its supported formats from the extraction dispatch.
"""
from __future__ import annotations

import contextlib
import ctypes
import fnmatch
import hashlib
import http.client
import json
import lzma
import os
import re
import shutil
import stat
import sys
import tarfile
import tomllib
import urllib.error
import urllib.request
import zipfile
import zlib
from collections.abc import Callable, Iterator, Mapping
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import IO, Literal, NamedTuple, TypeVar

from .files import read_input
from .json_input import load_json
from .payload import PAYLOAD_SHA256_FIELD, payload_digest
from .policy import GateError, RawTable, UnsupportedError, UsageError, describe, string
from .runner import (
    make_directories_writable, publication_directory, record_missing_tool, temporary_file,
)

TOOLS_FETCH = "python3 -I qg.py tools fetch"
TOOL_COMPONENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*\Z")
_TOOL_DOWNLOAD_TIMEOUT_SECONDS = 60
_TAR_FORMAT = "tar"
_PAYLOAD_DIRECTORY: Literal["directory"] = "directory"
_PAYLOAD_FILE: Literal["file"] = "file"
_PAYLOAD_SYMLINK: Literal["symlink"] = "symlink"
_VERSION_FIELD = "version"
_URL_FIELD = "url"
_ARCHIVE_DIGEST_FIELD = "sha256"
_BINARY_FIELD = "binary"
_FORMAT_FIELD = "format"
LOCK_KEYS = (
    _VERSION_FIELD,
    _URL_FIELD,
    _ARCHIVE_DIGEST_FIELD,
    PAYLOAD_SHA256_FIELD,
    _BINARY_FIELD,
    _FORMAT_FIELD,
)
_PINS_BY_LANGUAGE = {
    None: ("betterleaks", "jscpd"),
    "bash": ("shfmt",),
    "python": (
        "coverage_cp312", "coverage_cp313", "execnet", "iniconfig", "mypy", "mypy_extensions",
        "packaging", "pathspec", "pluggy", "pygments", "pytest", "pytest_xdist", "ruff", "typing_extensions",
    ),
}
PINNED_TOOL_LANGUAGES = {name: language for language, pins in _PINS_BY_LANGUAGE.items() for name in pins}


@dataclass(frozen=True)
class Tool:
    """Represent a tool pin with exact archive and installed payload identities."""
    name: str
    version: str
    url: str
    sha256: str
    payload_sha256: str
    binary: str
    format: str = _TAR_FORMAT


class ResolvedTool(NamedTuple):
    """Keep the first verified payload and install path for a resolved tool."""

    tool: Tool
    directory: Path
    payload_sha256: str


@dataclass(frozen=True)
class RunTools:
    """Keep the pins a run read from its lock once, their digest, and the tools it resolved from them."""

    lock: Path
    sha256: str
    pins: Mapping[str, Tool]
    resolved: dict[str, ResolvedTool] = field(default_factory=dict)


_CACHE_OVERRIDE: ContextVar[Path | None] = ContextVar("tool_cache_override", default=None)
_RUN_TOOLS: ContextVar[RunTools | UsageError | None] = ContextVar("run_tools", default=None)
_TOOLS_OPTION = "qg-tools-dir"


def default_lock_path() -> Path:
    """Locate the shipped tool lock relative to the current gate installation."""
    return Path(__file__).resolve().parent.parent / "tools.lock.toml"


@contextlib.contextmanager
def tool_cache_override(directory: str | Path | None) -> Iterator[None]:
    """Use an explicit tool cache for the duration of a gate invocation."""
    if directory is None:
        yield
        return
    token = _CACHE_OVERRIDE.set(Path(directory).expanduser().resolve())
    try:
        yield
    finally:
        _CACHE_OVERRIDE.reset(token)


def python_argument_start(argv: tuple[str, ...], index: int) -> int:
    """Find the command after supported Python launcher flags."""
    while index < len(argv) and argv[index] in ("-I", "-B", "-u"):
        index += 1
    return index


def python_tool_args(directory: Path) -> tuple[str, str]:
    """Pass the cache directory to a Python child independently of its home."""
    return "-X", f"{_TOOLS_OPTION}={directory}"


def tool_cache_dir() -> Path:
    """Resolve the effective cache directory for checksum-verified tools."""
    override = _CACHE_OVERRIDE.get()
    if override is not None:
        return override
    configured = sys._xoptions.get(_TOOLS_OPTION)
    if isinstance(configured, str):
        return Path(configured)
    return Path.home() / ".local" / "share" / "code-quality-gate" / "tools"


def _tool_error(lock: Path, key: str, expected: str, actual: str) -> UsageError:
    return UsageError(f"{lock}: {key}: expected {expected}, got {actual}")


def _safe_relative_binary(value: str) -> bool:
    if "\0" in value or "\\" in value:
        return False
    return all(part not in ("", ".", "..") for part in value.split("/"))


def _lock_version(lock: Path, name: str, raw: RawTable) -> str:
    version = string(raw, _VERSION_FIELD, lock, f"{name}.version")
    if TOOL_COMPONENT.fullmatch(version) is None:
        raise _tool_error(
            lock,
            f"{name}.version",
            "a version matching [A-Za-z0-9][A-Za-z0-9._+-]*",
            describe(version),
        )
    return version


def _lock_hex_digest(
    lock: Path, name: str, raw: RawTable, key: str
) -> str:
    digest = string(raw, key, lock, f"{name}.{key}")
    if len(digest) != 64 or any(
        character not in "0123456789abcdefABCDEF" for character in digest
    ):
        raise _tool_error(
            lock,
            f"{name}.{key}",
            "a 64-character hexadecimal SHA-256",
            describe(digest),
        )
    return digest


def _lock_binary(lock: Path, name: str, raw: RawTable) -> str:
    binary = string(raw, _BINARY_FIELD, lock, f"{name}.binary")
    if not _safe_relative_binary(binary):
        raise _tool_error(
            lock,
            f"{name}.binary",
            "a safe relative path",
            describe(binary),
        )
    return binary


def _lock_format(lock: Path, name: str, raw: RawTable) -> str:
    archive_format = raw.get(_FORMAT_FIELD, _TAR_FORMAT)
    if not isinstance(archive_format, str) or archive_format not in ARCHIVE_FORMATS:
        raise _tool_error(
            lock,
            f"{name}.format",
            "one of " + ", ".join(ARCHIVE_FORMATS),
            describe(archive_format),
        )
    return archive_format


def _parse_tool[Value](lock: Path, name: str, raw: Value) -> Tool:
    if not isinstance(raw, dict):
        raise _tool_error(lock, name, "a table", describe(raw))
    for key in raw:
        if key not in LOCK_KEYS:
            raise _tool_error(
                lock,
                f"{name}.{key}",
                f"a known key ({', '.join(LOCK_KEYS)}); "
                "allowed keys: " + ", ".join(LOCK_KEYS),
                "unknown key",
            )
    return Tool(
        name=name,
        version=_lock_version(lock, name, raw),
        url=string(raw, _URL_FIELD, lock, f"{name}.url"),
        sha256=_lock_hex_digest(lock, name, raw, _ARCHIVE_DIGEST_FIELD).lower(),
        payload_sha256=_lock_hex_digest(lock, name, raw, PAYLOAD_SHA256_FIELD).lower(),
        binary=_lock_binary(lock, name, raw),
        format=_lock_format(lock, name, raw),
    )


def load_tools(lock: Path) -> dict[str, Tool]:
    """Read and validate a tool lock before any archive or executable is used."""
    return _parse_lock(lock, read_lock(lock))


def read_lock(lock: Path) -> bytes:
    """Read a tool lock, refusing one that is missing, special or behind a symlinked directory."""
    path = lock.absolute()
    try:
        raw_lock = read_input(Path(path.anchor), str(path.relative_to(path.anchor)))
    except UsageError as error:
        raise UsageError(f"{lock}: expected a readable tool lock file, got {error}") from error
    if raw_lock is None:
        raise UsageError(f"{lock}: expected a tool lock file, got missing")
    return raw_lock


def _parse_lock(lock: Path, raw_lock: bytes) -> dict[str, Tool]:
    try:
        document = tomllib.loads(raw_lock.decode("utf-8"))
    except (ValueError, RecursionError) as error:
        raise UsageError(f"{lock}: expected valid TOML, got {error}") from error

    tools: dict[str, Tool] = {}
    for name, raw in document.items():
        if TOOL_COMPONENT.fullmatch(name) is None:
            raise _tool_error(
                lock,
                name,
                "a tool name matching [A-Za-z0-9][A-Za-z0-9._+-]*",
                describe(name),
            )
        tools[name] = _parse_tool(lock, name, raw)
    return tools


def _snapshot(lock: Path) -> RunTools:
    raw_lock = read_lock(lock)
    return RunTools(lock, hashlib.sha256(raw_lock).hexdigest(), _parse_lock(lock, raw_lock))


@contextlib.contextmanager
def _run_tools[Snapshot: RunTools | UsageError](run: Snapshot) -> Iterator[Snapshot]:
    token = _RUN_TOOLS.set(run)
    try:
        yield run
    finally:
        _RUN_TOOLS.reset(token)


def pinned_tools(lock: Path) -> contextlib.AbstractContextManager[RunTools]:
    """Resolve every tool of the block from the pins LOCK holds on entry."""
    return _run_tools(_snapshot(lock))


def deferred_tools(lock: Path) -> contextlib.AbstractContextManager[RunTools | UsageError]:
    """Resolve tools as pinned_tools does, but refuse an unusable LOCK only when a tool is resolved."""
    try:
        return _run_tools(_snapshot(lock))
    except UsageError as error:
        return _run_tools(error)


def resolved_tools() -> dict[str, ResolvedTool] | None:
    """Return the current run's resolutions, or None without a run's pins."""
    run = _RUN_TOOLS.get()
    return run.resolved if isinstance(run, RunTools) else None


def _current_tools() -> tuple[Path, Mapping[str, Tool]]:
    """Return the current run's lock and pins, or the gate's own outside a run."""
    run = _RUN_TOOLS.get()
    if isinstance(run, UsageError):
        raise run
    if run is not None:
        return run.lock, run.pins
    lock = default_lock_path()
    return lock, load_tools(lock)


def _tool_binary(tool: Tool, tools_root: Path) -> Path:
    return tools_root / f"{tool.name}-{tool.version}" / tool.binary


def _payload_mismatch(
    tool: Tool, directory: Path, actual: str
) -> UnsupportedError:
    return UnsupportedError(
        f"{tool.name} {tool.version}: payload digest mismatch at {directory}: "
        f"expected {tool.payload_sha256}, got {actual}; nothing from this "
        f"install runs; run '{TOOLS_FETCH}'"
    )


def tool_payload_digest(_tool: Tool, directory: Path) -> str:
    """Return the full-tree digest used by the fetcher and by runs."""
    return payload_digest(directory)


def _verify_tool_payload(tool: Tool, directory: Path) -> str:
    binary = directory / tool.binary
    try:
        if not binary.is_file():
            missing = UnsupportedError(
                f"{tool.name} {tool.version} is not installed at {binary}; "
                f"run '{TOOLS_FETCH}'"
            )
            try:
                directory.lstat()
            except FileNotFoundError as absent:
                record_missing_tool(tool.name, PINNED_TOOL_LANGUAGES.get(tool.name))
                raise missing from absent
            raise missing
        actual = tool_payload_digest(tool, directory)
    except OSError as error:
        raise UnsupportedError(
            f"{tool.name} {tool.version}: payload tree at {directory} is "
            f"invalid: {error}; expected {tool.payload_sha256}, got invalid; "
            f"nothing from this install runs; run '{TOOLS_FETCH}'"
        ) from error
    if actual != tool.payload_sha256:
        raise _payload_mismatch(tool, directory, actual)
    return actual


def installed_tool(name: str) -> tuple[Tool, Path]:
    """The pinned tool and its verified install directory."""
    _lock, tool = _pinned_tool(name)
    directory = tool_cache_dir() / f"{tool.name}-{tool.version}"
    digest = _verify_tool_payload(tool, directory)
    if (resolved := resolved_tools()) is not None:
        resolved.setdefault(name, ResolvedTool(tool, directory, digest))
    return tool, directory


def _download(tool: Tool, target: Path) -> None:
    try:
        with urllib.request.urlopen(tool.url, timeout=_TOOL_DOWNLOAD_TIMEOUT_SECONDS) as response:
            with target.open("wb") as stream:
                shutil.copyfileobj(response, stream)
    except (
        OSError,
        ValueError,
        urllib.error.URLError,
        http.client.HTTPException,
    ) as error:
        raise GateError(
            f"tools: {tool.name} {tool.version}: download from {tool.url} "
            f"failed: {error}"
        ) from error


def _verify_sha256(tool: Tool, archive: Path) -> None:
    digest = hashlib.sha256()
    try:
        with archive.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError as error:
        raise GateError(
            f"tools: {tool.name} {tool.version}: cannot read download: {error}"
        ) from error
    actual = digest.hexdigest()
    if actual != tool.sha256:
        raise GateError(
            f"tools: {tool.name} {tool.version}: sha256 mismatch for {tool.url}: "
            f"expected {tool.sha256}, got {actual}; nothing installed"
        )


@dataclass(frozen=True)
class _MemberRule:
    writes: bool = field(kw_only=True)
    message: str = ""


_MEMBER_RULES = {
    "unsafe": _MemberRule(
        "unsafe archive member {name!r}; nothing installed", writes=False
    ),
    "link": _MemberRule(
        "unsafe archive member {name!r} is a link; nothing installed",
        writes=False,
    ),
    "directory": _MemberRule(writes=False),
    "regular": _MemberRule(writes=True),
    "other": _MemberRule(
        "unsafe archive member {name!r} is not a regular file; "
        "nothing installed",
        writes=False,
    ),
}

_ROOT_PATHS = (PurePosixPath("."), PurePosixPath("./"))

_TAR_MEMBER_KINDS: tuple[tuple[Callable[[tarfile.TarInfo], bool], _MemberRule], ...] = (
    (lambda member: member.issym(), _MEMBER_RULES["link"]),
    (lambda member: member.islnk(), _MEMBER_RULES["link"]),
    (lambda member: member.isdir(), _MEMBER_RULES["directory"]),
    (lambda member: member.isreg(), _MEMBER_RULES["regular"]),
)

_WHEEL_MEMBER_KINDS: tuple[tuple[Callable[[zipfile.ZipInfo], bool], _MemberRule], ...] = (
    (
        lambda member: stat.S_ISLNK(member.external_attr >> 16),
        _MEMBER_RULES["link"],
    ),
    (
        lambda member: member.is_dir()
        or stat.S_ISDIR(member.external_attr >> 16),
        _MEMBER_RULES["directory"],
    ),
    (
        lambda member: stat.S_IFMT(member.external_attr >> 16)
        in (0, stat.S_IFREG),
        _MEMBER_RULES["regular"],
    ),
)


def _member_rule(rule: _MemberRule, name: str, tool: Tool) -> _MemberRule:
    if rule.message:
        raise GateError(
            f"tools: {tool.name} {tool.version}: "
            f"{rule.message.format(name=name)}"
        )
    return rule


_ArchiveMember = TypeVar("_ArchiveMember")


def _member_kind(
    member: _ArchiveMember, kinds: tuple[tuple[Callable[[_ArchiveMember], bool], _MemberRule], ...]
) -> _MemberRule:
    return next(
        (rule for matches, rule in kinds if matches(member)),
        _MEMBER_RULES["other"],
    )


def _member_path(
    name: str, tool: Tool, *, root: bool = False
) -> PurePosixPath:
    path = PurePosixPath(name)
    if root and path in _ROOT_PATHS:
        return PurePosixPath()
    if path.is_absolute() or ".." in path.parts or not path.parts:
        _member_rule(_MEMBER_RULES["unsafe"], name, tool)
    return path


def _write_member(
    target: Path, source: IO[bytes] | None, mode: int, missing: str
) -> None:
    if source is None:
        raise GateError(missing)
    with source, target.open("wb") as stream:
        shutil.copyfileobj(source, stream)
    if mode:
        os.chmod(target, mode)


def _extract_tar(archive_path: Path, destination: Path, tool: Tool) -> None:
    try:
        with tarfile.open(archive_path, "r:*") as archive:
            members = archive.getmembers()
            records = []
            for member in members:
                path = _member_path(
                    member.name, tool, root=member.isdir()
                )
                rule = _member_rule(
                    _member_kind(member, _TAR_MEMBER_KINDS),
                    member.name,
                    tool,
                )
                records.append((member, path, rule))
            for member, relative, rule in records:
                if not rule.writes:
                    continue
                target = destination.joinpath(*relative.parts)
                target.parent.mkdir(parents=True, exist_ok=True)
                _write_member(
                    target,
                    archive.extractfile(member),
                    member.mode & 0o777,
                    f"tools: {tool.name} {tool.version}: cannot read archive "
                    f"member {member.name!r}",
                )
    except (tarfile.TarError, OSError) as error:
        raise GateError(
            f"tools: {tool.name} {tool.version}: cannot extract archive: {error}"
        ) from error


def _wheel_member_record(
    member: zipfile.ZipInfo, tool: Tool
) -> tuple[PurePosixPath, _MemberRule]:
    path = _member_path(member.filename, tool)
    rule = _member_rule(
        _member_kind(member, _WHEEL_MEMBER_KINDS),
        member.filename,
        tool,
    )
    return path, rule


def _extract_wheel(archive_path: Path, destination: Path, tool: Tool) -> None:
    try:
        with zipfile.ZipFile(archive_path) as archive:
            records = [
                (member, *_wheel_member_record(member, tool))
                for member in archive.infolist()
            ]
            for member, path, rule in records:
                if not rule.writes:
                    continue
                target = destination.joinpath(*path.parts)
                target.parent.mkdir(parents=True, exist_ok=True)
                _write_member(
                    target,
                    archive.open(member),
                    (member.external_attr >> 16) & 0o777,
                    f"tools: {tool.name} {tool.version}: cannot read archive "
                    f"member {member.filename!r}",
                )
    except (zipfile.BadZipFile, OSError, EOFError) as error:
        raise GateError(
            f"tools: {tool.name} {tool.version}: cannot extract archive: {error}"
        ) from error


class _ZstdBuffer(ctypes.Structure):
    _fields_ = [
        ("data", ctypes.c_void_p),
        ("size", ctypes.c_size_t),
        ("position", ctypes.c_size_t),
    ]


def _zstd_library() -> ctypes.CDLL:
    library = ctypes.CDLL("libzstd.so.1")
    buffer_pointer = ctypes.POINTER(_ZstdBuffer)
    library.ZSTD_createDStream.restype = ctypes.c_void_p
    library.ZSTD_createDStream.argtypes = []
    library.ZSTD_freeDStream.restype = ctypes.c_size_t
    library.ZSTD_freeDStream.argtypes = [ctypes.c_void_p]
    library.ZSTD_decompressStream.restype = ctypes.c_size_t
    library.ZSTD_decompressStream.argtypes = [ctypes.c_void_p, buffer_pointer, buffer_pointer]
    library.ZSTD_isError.restype = ctypes.c_uint
    library.ZSTD_isError.argtypes = [ctypes.c_size_t]
    library.ZSTD_getErrorName.restype = ctypes.c_char_p
    library.ZSTD_getErrorName.argtypes = [ctypes.c_size_t]
    return library


def _zstd_chunk(
    library: ctypes.CDLL, context: int, chunk: bytes, target: IO[bytes],
    buffer: ctypes.Array[ctypes.c_char],
) -> int:
    source = ctypes.create_string_buffer(chunk)
    incoming = _ZstdBuffer(ctypes.addressof(source), len(chunk), 0)
    outgoing = _ZstdBuffer(ctypes.addressof(buffer), len(buffer), 0)
    while True:
        outgoing.position = 0
        remaining: int = library.ZSTD_decompressStream(
            context, ctypes.byref(outgoing), ctypes.byref(incoming),
        )
        if library.ZSTD_isError(remaining):
            raise ValueError(library.ZSTD_getErrorName(remaining).decode("ascii"))
        target.write(buffer.raw[:outgoing.position])
        if incoming.position == incoming.size and (
            remaining == 0 or outgoing.position < outgoing.size
        ):
            return remaining


def _decompress_zstd(source: IO[bytes], target: IO[bytes]) -> None:
    library = _zstd_library()
    context: int | None = library.ZSTD_createDStream()
    if not context:
        raise ValueError("cannot allocate a Zstandard decoder")
    try:
        buffer = ctypes.create_string_buffer(128 * 1024)
        remaining = 1
        for chunk in iter(lambda: source.read(128 * 1024), b""):
            remaining = _zstd_chunk(library, context, chunk, target, buffer)
        if remaining:
            raise ValueError("incomplete Zstandard frame")
    finally:
        library.ZSTD_freeDStream(context)


_CONDA_TARBALL = re.compile(r"(info|pkg)-([A-Za-z0-9_][A-Za-z0-9._+-]*\.tar\.zst)")
_CONDA_LAYOUT = "expected exactly metadata.json and matching info- and pkg-*.tar.zst members"
_DOS_VOLUME_LABEL = 0x08
_DOS_DIRECTORY = 0x10


def _conda_member_name(member: zipfile.ZipInfo) -> str:
    if member.orig_filename != member.filename:
        raise ValueError(f"invalid ZIP member name {member.orig_filename!r}")
    if (
        member.external_attr & (_DOS_VOLUME_LABEL | _DOS_DIRECTORY)
        or _member_kind(member, _WHEEL_MEMBER_KINDS) != _MEMBER_RULES["regular"]
    ):
        raise ValueError(f"ZIP member {member.filename!r} is not a regular file")
    return member.filename


def _conda_tar_members(archive: zipfile.ZipFile) -> tuple[str, str]:
    names = _conda_member_names(archive)
    tarballs = _conda_tarball_stems(names - {"metadata.json"})
    if "metadata.json" not in names or len(tarballs) != 2:
        raise ValueError(f"{_CONDA_LAYOUT}, found {', '.join(sorted(names)) or 'no members'}")
    payload = f"pkg-{tarballs['pkg']}"
    info = f"info-{tarballs['info']}"
    if tarballs["info"] != tarballs["pkg"]:
        raise ValueError(f"{_CONDA_LAYOUT}, unexpected ZIP member {info!r} for {payload!r}")
    return info, payload


def _conda_member_names(archive: zipfile.ZipFile) -> set[str]:
    names: set[str] = set()
    for member in archive.infolist():
        name = _conda_member_name(member)
        if name in names:
            raise ValueError(f"{_CONDA_LAYOUT}, duplicate ZIP member {name!r}")
        names.add(name)
    return names


def _conda_tarball_stems(names: set[str]) -> dict[str, str]:
    tarballs: dict[str, str] = {}
    for name in sorted(names):
        match = _CONDA_TARBALL.fullmatch(name)
        if match is None or match[1] in tarballs:
            raise ValueError(f"{_CONDA_LAYOUT}, unexpected ZIP member {name!r}")
        tarballs[match[1]] = match[2]
    return tarballs


def _validate_conda_metadata(archive: zipfile.ZipFile) -> None:
    metadata = load_json(archive.read("metadata.json").decode("utf-8"))
    version = metadata.get("conda_pkg_format_version") if isinstance(metadata, dict) else None
    if type(version) is not int or version != 2:
        raise ValueError("expected conda_pkg_format_version 2")


_CONDA_HOOKS = (".*-pre-link.*", ".*-post-link.*", ".*-pre-unlink.*")


def _conda_tar_path(member: tarfile.TarInfo, tool: Tool) -> PurePosixPath:
    """Validate the PAX path even when GNU.sparse.name overrides it."""
    pax_path = member.pax_headers.get("path", "")
    if "\0" in pax_path:
        raise ValueError(f"unsafe archive member {pax_path!r}")
    if not member.name or "\0" in member.name:
        raise ValueError(f"unsafe archive member {member.name!r}")
    path = _member_path(member.name, tool, root=member.isdir())
    _member_rule(_member_kind(member, _TAR_MEMBER_KINDS), member.name, tool)
    if member.sparse is not None:
        raise ValueError(f"unsafe archive member {member.name!r} is sparse")
    return path


def _conda_tar_records(
    archive: tarfile.TarFile, tool: Tool
) -> dict[PurePosixPath, tarfile.TarInfo]:
    records: dict[PurePosixPath, tarfile.TarInfo] = {}
    for member in archive:
        path = _conda_tar_path(member, tool)
        if path in records:
            raise ValueError(f"duplicate normalized tar path {path!s} from {member.name!r}")
        records[path] = member
    return records


def _validate_conda_tar_parents(records: dict[PurePosixPath, tarfile.TarInfo]) -> None:
    files = {path for path, member in records.items() if member.isreg()}
    for path in records:
        for parent in path.parents:
            if parent in files:
                raise ValueError(f"tar entry {path!s} has regular file {parent!s} as a parent")


def _conda_hook(path: PurePosixPath) -> bool:
    return (
        len(path.parts) == 2
        and path.parts[0] in ("bin", "Scripts")
        and any(fnmatch.fnmatchcase(path.name, pattern) for pattern in _CONDA_HOOKS)
    )


_CONDA_READ_ERRORS = (
    OSError, ValueError, zipfile.BadZipFile, RuntimeError, EOFError,
    zlib.error, lzma.LZMAError, OverflowError, tarfile.TarError,
)


@contextlib.contextmanager
def _conda_tar(
    archive: zipfile.ZipFile, member: str, staging: Path
) -> Iterator[tarfile.TarFile]:
    try:
        with archive.open(member) as source, temporary_file(dir=staging) as tar:
            _decompress_zstd(source, tar)
            tar.seek(0)
            with tarfile.open(fileobj=tar, mode="r:", errorlevel=2) as parsed:
                yield parsed
    except (GateError, *_CONDA_READ_ERRORS) as error:
        raise ValueError(f"{member}: {error}") from error


def _extract_conda(archive_path: Path, destination: Path, tool: Tool) -> None:
    try:
        with zipfile.ZipFile(archive_path) as archive:
            info, payload = _conda_tar_members(archive)
            try:
                _validate_conda_metadata(archive)
            except _CONDA_READ_ERRORS as error:
                raise ValueError(f"metadata.json: {error}") from error
            with _conda_tar(archive, info, destination.parent) as tar:
                _validate_conda_tar_parents(_conda_tar_records(tar, tool))
            with _conda_tar(archive, payload, destination.parent) as tar:
                records = _conda_tar_records(tar, tool)
                _validate_conda_tar_parents(records)
                tar.extractall(
                    destination,
                    members=[
                        member for path, member in records.items()
                        if not any(_conda_hook(parent) for parent in (path, *path.parents))
                    ],
                    filter="data",
                )
    except _CONDA_READ_ERRORS as error:
        raise GateError(
            f"tools: {tool.name} {tool.version}: cannot extract conda archive: {error}"
        ) from error


_ARCHIVE_EXTRACTORS = {
    _TAR_FORMAT: _extract_tar,
    "wheel": _extract_wheel,
    "conda": _extract_conda,
}
ARCHIVE_FORMATS = tuple(_ARCHIVE_EXTRACTORS)


def _extract_archive(archive_path: Path, destination: Path, tool: Tool) -> None:
    _ARCHIVE_EXTRACTORS[tool.format](archive_path, destination, tool)


def _install_target(tool: Tool, tools_root: Path) -> Path:
    destination = tools_root / f"{tool.name}-{tool.version}"
    try:
        root = tools_root.resolve()
        resolved = destination.resolve()
    except (OSError, RuntimeError) as error:
        raise GateError(
            f"tools: {tool.name} {tool.version}: cannot resolve install "
            f"destination {destination}: {error}; nothing installed"
        ) from error
    if not resolved.is_relative_to(root):
        raise GateError(
            f"tools: {tool.name} {tool.version}: install destination "
            f"{destination} resolves outside the tools directory {root}; "
            "nothing installed"
        )
    return destination


def _make_read_only(tool: Tool, directory: Path) -> None:
    """Remove every write bit from a verified payload tree."""
    try:
        for path in [directory, *directory.rglob("*")]:
            mode = path.lstat().st_mode
            if mode & 0o222 and (stat.S_ISDIR(mode) or stat.S_ISREG(mode)):
                os.chmod(path, stat.S_IMODE(mode) & ~0o222)
    except OSError as error:
        raise GateError(
            f"tools: {tool.name} {tool.version}: cannot make payload at "
            f"{directory} read-only: {error}"
        ) from error


def _remove_install(destination: Path) -> None:
    try:
        if destination.is_symlink() or destination.is_file():
            destination.unlink()
        elif destination.is_dir():
            make_directories_writable(destination)
            shutil.rmtree(destination)
    except OSError as error:
        raise GateError(
            f"tools: cannot remove install at {destination}: {error}"
        ) from error


def _replace_destination(build: Path, destination: Path) -> None:
    """Replace the installed payload and restore its read-only mode.

    Renaming a directory across parents requires its own write bit, so
    the payload root is writable only during the move.
    """
    _remove_install(destination)
    mode = stat.S_IMODE(build.lstat().st_mode)
    os.chmod(build, mode | stat.S_IWUSR)
    os.replace(build, destination)
    os.chmod(destination, mode & ~0o222)


def _existing_payload_matches(tool: Tool, destination: Path) -> bool:
    if not destination.is_dir():
        return False
    try:
        return tool_payload_digest(tool, destination) == tool.payload_sha256
    except OSError:
        return False


def _build_install(tool: Tool, temporary_path: Path) -> Path:
    archive = temporary_path / "archive"
    _download(tool, archive)
    _verify_sha256(tool, archive)
    build = temporary_path / "build"
    build.mkdir()
    _extract_archive(archive, build, tool)
    installed_binary = build / tool.binary
    if not installed_binary.is_file():
        raise GateError(
            f"tools: {tool.name} {tool.version}: archive does not contain "
            f"{tool.binary!r}; nothing installed"
        )
    mode = installed_binary.stat().st_mode & 0o777
    if not mode & 0o111:
        os.chmod(installed_binary, mode | 0o111)
    try:
        actual = tool_payload_digest(tool, build)
    except OSError as error:
        raise UsageError(
            f"tools: {tool.name} {tool.version}: cannot read payload at "
            f"{build}: {error}; nothing installed"
        ) from error
    if actual != tool.payload_sha256:
        raise GateError(
            f"tools: {tool.name} {tool.version}: payload sha256 "
            f"mismatch: expected {tool.payload_sha256}, got {actual}; "
            "nothing installed"
        )
    _make_read_only(tool, build)
    return build


def _fetch_tool(tool: Tool, tools_root: Path) -> None:
    destination = _install_target(tool, tools_root)
    binary = _tool_binary(tool, tools_root)
    try:
        if _existing_payload_matches(tool, destination):
            _make_read_only(tool, destination)
            print(
                f"tools: {tool.name} {tool.version} already installed at "
                f"{binary}; made the payload read-only"
            )
            return
        with publication_directory(
            prefix=f".{tool.name}-{tool.version}-", dir=tools_root
        ) as temporary:
            build = _build_install(tool, Path(temporary))
            _replace_destination(build, destination)
    except OSError as error:
        raise GateError(
            f"tools: {tool.name} {tool.version}: cannot install: {error}"
        ) from error
    print(f"tools: installed {tool.name} {tool.version} at {binary}")


def _create_tools_root(tools_root: Path) -> None:
    try:
        tools_root.mkdir(parents=True, exist_ok=True)
    except OSError as error:
        raise GateError(f"tools: cannot create {tools_root}: {error}") from error


@contextlib.contextmanager
def _check_descriptor(
    path: Path, flags: int, parent: int | None = None
) -> Iterator[int]:
    try:
        fd = os.open(path if parent is None else path.name, flags | os.O_NOFOLLOW, dir_fd=parent)
    except FileNotFoundError:
        raise
    except OSError as error:
        raise OSError(f"cannot open {path} without following symbolic links: {error}") from error
    try:
        yield fd
    finally:
        os.close(fd)


@contextlib.contextmanager
def _check_search_path(root: Path, parts: tuple[str, ...], parent: int) -> Iterator[int]:
    """Open each component without following links or retaining its ancestors."""
    fd = os.dup(parent)
    try:
        for index, part in enumerate(parts):
            try:
                child = os.open(part, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            except FileNotFoundError:
                raise
            except OSError as error:
                prefix = root.joinpath(*parts[:index + 1])
                raise OSError(
                    f"cannot open {prefix} without following symbolic links: {error}"
                ) from error
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def _check_file(path: Path, parent: int) -> tuple[str, str]:
    try:
        with _check_descriptor(path, os.O_RDONLY | os.O_NONBLOCK, parent) as fd:
            mode = os.fstat(fd).st_mode
            if not stat.S_ISREG(mode):
                raise OSError(f"{path} is not a regular file")
            with os.fdopen(fd, "rb", closefd=False) as stream:
                return "1" if mode & 0o111 else "0", hashlib.file_digest(stream, hashlib.sha256).hexdigest()
    except OSError as error:
        raise OSError(f"cannot read {path}: {error}") from error


class _PayloadLink(NamedTuple):
    kind: Literal["symlink"]
    path: str
    target: str


class _PayloadFile(NamedTuple):
    kind: Literal["file"]
    path: str
    executable: str
    sha256: str


class _PayloadDirectory(NamedTuple):
    kind: Literal["directory"]
    path: str


type _PayloadEntry = _PayloadLink | _PayloadFile | _PayloadDirectory


def _check_tree_record(path: Path, relative: str, fd: int, binary: Path) -> _PayloadEntry:
    mode = os.lstat(path.name, dir_fd=fd).st_mode
    if stat.S_ISLNK(mode):
        if binary.is_relative_to(path):
            raise OSError(f"{path} is a symbolic link")
        return _PayloadLink(_PAYLOAD_SYMLINK, relative, os.readlink(path.name, dir_fd=fd))
    if stat.S_ISREG(mode):
        executable, digest = _check_file(path, fd)
        return _PayloadFile(_PAYLOAD_FILE, relative, executable, digest)
    if stat.S_ISDIR(mode):
        return _PayloadDirectory(_PAYLOAD_DIRECTORY, relative)
    raise OSError(f"{path} is not a regular file, directory or symlink")


def _check_directory_records(
    directory: Path, relative_prefix: str, fd: int, binary: Path, records: dict[str, _PayloadEntry]
) -> list[tuple[Path, str]]:
    directories = []
    try:
        with os.scandir(fd) as children:
            for entry in children:
                path = directory / entry.name
                relative = relative_prefix + entry.name
                record = _check_tree_record(path, relative, fd, binary)
                records[relative] = record
                if record.kind == _PAYLOAD_DIRECTORY:
                    directories.append((path, relative + "/"))
    except OSError as error:
        raise OSError(f"cannot read payload entries at {directory}: {error}") from error
    return directories


def _check_tree_records(directory: Path, fd: int, binary: Path) -> dict[str, _PayloadEntry]:
    """Reopen parents from the install root to keep descriptor use independent of depth."""
    records: dict[str, _PayloadEntry] = {}
    root_depth = len(directory.parts)
    pending = _check_directory_records(directory, "", fd, binary, records)
    while pending:
        path, relative_prefix = pending.pop()
        with (
            _check_search_path(directory, path.parts[root_depth:-1], fd) as parent,
            _check_descriptor(path, os.O_DIRECTORY, parent) as child,
        ):
            pending.extend(_check_directory_records(path, relative_prefix, child, binary, records))
    return records


def _check_tree_digest(directory: Path, fd: int, binary: Path) -> str:
    records = _check_tree_records(directory, fd, binary)
    try:
        binary_record = records[binary.relative_to(directory).as_posix()]
    except KeyError:
        raise FileNotFoundError(binary) from None
    if binary_record.kind != _PAYLOAD_FILE:
        raise OSError(f"{binary} is not a regular file")
    digest = hashlib.sha256()
    for relative in sorted(records):
        line = json.dumps(records[relative], separators=(",", ":")) + "\n"
        digest.update(line.encode("utf-8"))
    return digest.hexdigest()


def _check_tool(tool: Tool, tools_root: Path) -> None:
    directory = tools_root / f"{tool.name}-{tool.version}"
    binary = directory / tool.binary
    try:
        cache = tools_root.absolute()
        anchor = Path(cache.anchor)
        with (
            _check_descriptor(anchor, os.O_PATH | os.O_DIRECTORY) as root,
            _check_search_path(anchor, cache.parts[1:], root) as parent,
            _check_descriptor(directory, os.O_DIRECTORY, parent) as fd,
        ):
            actual = _check_tree_digest(directory, fd, binary)
    except FileNotFoundError:
        raise UnsupportedError(
            f"{tool.name} {tool.version} is not installed at {binary}; "
            f"run '{TOOLS_FETCH}'"
        ) from None
    except (OSError, RecursionError) as error:
        raise UnsupportedError(
            f"{tool.name} {tool.version}: payload tree at {directory} is invalid: {error}"
        ) from error
    if actual != tool.payload_sha256:
        raise _payload_mismatch(tool, directory, actual)


def command_tools_fetch(lock: Path, *, check: bool = False) -> int:
    """Verify cached payloads or install the pinned tools and return the command status."""
    try:
        tools = load_tools(lock)
        tools_root = tool_cache_dir()
        if not check:
            _create_tools_root(tools_root)
        for name in sorted(tools):
            if check:
                _check_tool(tools[name], tools_root)
            else:
                _fetch_tool(tools[name], tools_root)
    except GateError as error:
        print(error, file=sys.stderr)
        return error.exit_code
    return 0


def command_tools_path(lock: Path, name: str) -> int:
    """Print the selected tool's binary after verifying its installed payload."""
    try:
        tools = load_tools(lock)
    except UsageError as error:
        print(error, file=sys.stderr)
        return 2
    if name not in tools:
        known = ", ".join(sorted(tools)) or "none"
        print(
            f"tools: unknown tool {name!r}; pinned tools: {known}",
            file=sys.stderr,
        )
        return 2
    print(_tool_binary(tools[name], tool_cache_dir()))
    return 0

def _pinned_tool(name: str) -> tuple[Path, Tool]:
    lock, tools = _current_tools()
    tool = tools.get(name)
    if tool is None:
        known = ", ".join(sorted(tools)) or "none"
        raise UnsupportedError(
            f"{lock}: unknown tool {name!r} (pinned tools: {known}); "
            f"run '{TOOLS_FETCH}'"
        )
    return lock, tool


def tool_binary(name: str) -> Path:
    """Resolve a pinned executable and refuse missing or modified installs."""
    tool, directory = installed_tool(name)
    return directory / tool.binary
