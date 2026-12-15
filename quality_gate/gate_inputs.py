"""Read the files a run judges the tree by: its policy, tool lock and configuration files.

Each must be a regular file. Anything else is refused before its content is read, so a
FIFO cannot block the gate.
"""
from __future__ import annotations

import errno
import hashlib
import os
import stat
from pathlib import Path

from .files import type_name
from .policy import UsageError


def _checked_error(path: Path, detail: str) -> UsageError:
    return UsageError(f"{path}: input: expected a regular file, got {detail}")


def _kind_name(mode: int) -> str:
    if stat.S_ISDIR(mode):
        return "a directory"
    name = type_name(mode)
    return f"a {name}" if name else "a non-regular file"


def _open_checked(path: Path) -> int | None:
    try:
        return os.open(
            path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        )
    except FileNotFoundError:
        return None
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise _checked_error(path, "a symlink") from error
        raise _checked_error(path, str(error)) from error


def read_input(path: Path) -> bytes | None:
    """Read a gate input without following a symlink or blocking, returning None when it is absent."""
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
    except OSError as error:
        raise _checked_error(path, str(error)) from error
    finally:
        if handle >= 0:
            os.close(handle)


def input_sha256(content: bytes | None) -> str | None:
    """Digest the bytes read_input returned, or return None for an absent input."""
    if content is None:
        return None
    return hashlib.sha256(content).hexdigest()
