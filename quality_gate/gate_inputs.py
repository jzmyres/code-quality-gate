"""Read the files a run judges the tree by: its policy, tool lock and configuration files.

Such a file must be a regular file reached without a symlinked parent. Anything else is
refused before its content is read, so a FIFO cannot block the gate.
"""
from __future__ import annotations

import errno
import hashlib
import os
import stat
from pathlib import Path, PurePosixPath

from .files import type_name
from .policy import UsageError


def _checked_error(path: Path, detail: str) -> UsageError:
    return UsageError(f"{path}: input: expected a regular file, got {detail}")


def _kind_name(mode: int) -> str:
    if stat.S_ISDIR(mode):
        return "a directory"
    name = type_name(mode)
    return f"a {name}" if name else "a non-regular file"


def _parent_mode(path: Path) -> int | None:
    try:
        return path.lstat().st_mode
    except FileNotFoundError:
        return None
    except OSError as error:
        raise _checked_error(path, str(error)) from error


def _checked_parent(root: Path, relative: str) -> Path | None:
    current = root
    for part in PurePosixPath(relative).parts[:-1]:
        current = current / part
        mode = _parent_mode(current)
        if mode is None:
            return None
        if stat.S_ISLNK(mode):
            raise _checked_error(
                root / relative, f"a symlinked parent {current}"
            )
        if not stat.S_ISDIR(mode):
            return None
    return current


def _open_checked(path: Path) -> int | None:
    try:
        return os.open(
            path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        )
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise _checked_error(path, "a symlink") from error
        raise _checked_error(path, str(error)) from error


def _read_regular(path: Path) -> bytes | None:
    handle = _open_checked(path)
    if handle is None:
        return None
    try:
        mode = os.fstat(handle).st_mode
        if not stat.S_ISREG(mode):
            raise _checked_error(path, _kind_name(mode))
        with os.fdopen(handle, "rb") as stream:
            handle = -1
            return stream.read()
    finally:
        if handle >= 0:
            os.close(handle)


def _safe_join(root: Path, relative: str) -> Path | None:
    path = PurePosixPath(relative)
    if path.is_absolute() or ".." in path.parts or not path.parts:
        return None
    return root.joinpath(*path.parts)


def _checked_path(root: Path, relative: str) -> Path | None:
    path = _safe_join(root, relative)
    if path is None:
        raise _checked_error(
            root / relative, "a path outside the repository"
        )
    if _checked_parent(root, relative) is None:
        return None
    return path


def input_sha256(content: bytes | None) -> str | None:
    """Digest the bytes read_input returned, or return None for an absent input."""
    if content is None:
        return None
    return hashlib.sha256(content).hexdigest()


def read_input(root: Path, relative: str) -> bytes | None:
    """Read a gate input without following symlinks or blocking, returning None when it is absent."""
    path = _checked_path(root, relative)
    if path is None:
        return None
    return _read_regular(path)
