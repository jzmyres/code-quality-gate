"""Run identity: the inputs, tools and gate files a run judged the tree by.

The identity is captured before any check runs and again afterwards. A checked
input must be a regular file reached without a symlinked parent, and any input,
effective input, tool payload or gate file that changes during the run makes
the decision an error.
"""
from __future__ import annotations

import errno
import hashlib
import json
import os
import stat
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path, PurePosixPath

from . import tools as tools_module
from .files import type_name
from .gate_result import RunDocument
from .policy import LOCK_NAME, Config, UsageError, declared_inputs
from .runner import EXECUTION_ERROR
from .tools import ResolvedTool, Tool, default_lock_path, load_tools

_TOOL_PIN_KEYS = ("name", "version", "url", "sha256", "payload_sha256", "binary", "format")


@dataclass(frozen=True)
class _ToolIdentity:
    version: str
    payload_sha256: str | None


@dataclass(frozen=True)
class _Snapshot:
    inputs: dict[str, str | None] = field(default_factory=dict)
    effective_inputs: dict[str, str | None] = field(default_factory=dict)
    tools: dict[str, _ToolIdentity] = field(default_factory=dict)
    gate_files: dict[str, str] = field(default_factory=dict)


def _checked_error(path: Path, detail: str) -> UsageError:
    return UsageError(
        f"{path}: input: expected a regular file inside the "
        f"candidate, got {detail}"
    )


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
            root / relative, "a path outside the candidate"
        )
    if _checked_parent(root, relative) is None:
        return None
    return path


def _checked_bytes(root: Path, relative: str) -> bytes | None:
    path = _checked_path(root, relative)
    if path is None:
        return None
    return _read_regular(path)


def _sha256(content: bytes | None) -> str | None:
    if content is None:
        return None
    return hashlib.sha256(content).hexdigest()


def _input_identity_sha256(root: Path, relative: str, *, refused: bool) -> str | None:
    try:
        return _sha256(_checked_bytes(root, relative))
    except UsageError:
        if refused:
            return "refused"
        raise


def _gate_files(root: Path) -> list[Path]:
    package = root / "quality_gate"
    return [root / "qg.py", *sorted(
        path for path in package.rglob("*")
        if "__pycache__" not in path.relative_to(package).parent.parts
    )]


def _gate_identity(root: Path) -> dict[str, str]:
    files: dict[str, str] = {}
    for path in _gate_files(root):
        if not path.is_file():
            continue
        try:
            files[path.relative_to(root).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError as error:
            raise UsageError(f"cannot identify gate file {path}: {error}") from error
    return files


def _tool_digest(tool: Tool, directory: Path) -> str | None:
    if not directory.is_dir():
        return None
    try:
        return tools_module.tool_payload_digest(tool, directory)
    except OSError:
        return "invalid"


def _tool_identity(tools: dict[str, ResolvedTool]) -> dict[str, _ToolIdentity]:
    return {
        name: _ToolIdentity(
            version=tool.version, payload_sha256=_tool_digest(tool, directory),
        )
        for name, (tool, directory, _) in tools.items()
    }


def _file_identity_sha256(path: Path) -> str | None:
    try:
        return _sha256(_read_regular(path))
    except UsageError:
        return "refused"


def _tool_pins_sha256(tools: dict[str, Tool]) -> str:
    pins = {
        name: {key: getattr(tool, key) for key in _TOOL_PIN_KEYS}
        for name, tool in tools.items()
    }
    encoded = json.dumps(
        pins,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _effective_identity(config: Config) -> dict[str, str | None]:
    lock_path = default_lock_path()
    return {
        f"policy {config.path.name}": config.policy_sha256,
        f"tool lock {LOCK_NAME}": _file_identity_sha256(lock_path),
        "tool pins": _tool_pins_sha256(load_tools(lock_path)),
    }


def _section_problems[Value](
    old: Mapping[str, Value], new: Mapping[str, Value], what: str,
) -> list[str]:
    return [
        f"{what} {name} changed during the run"
        for name in sorted(set(old) | set(new))
        if old.get(name) != new.get(name)
    ]


def _identity_problems(before: _Snapshot, after: _Snapshot) -> list[str]:
    return [
        *_section_problems(before.inputs, after.inputs, "input"),
        *_section_problems(before.effective_inputs, after.effective_inputs, "effective input"),
        *_section_problems(before.tools, after.tools, "tool payload"),
        *_section_problems(before.gate_files, after.gate_files, "gate file"),
    ]


def _capture(
    root: Path,
    config: Config,
    resolved_tools: dict[str, ResolvedTool],
    *,
    refused: bool,
) -> _Snapshot:
    return _Snapshot(
        inputs={
            path: _input_identity_sha256(root, path, refused=refused)
            for path in declared_inputs(config)
        },
        effective_inputs=_effective_identity(config),
        tools=_tool_identity(resolved_tools),
        gate_files=_gate_identity(Path(__file__).resolve().parent.parent),
    )


@dataclass
class RunIdentity:
    """Keep the before-run identity and compare it with the after-run capture."""

    root: Path
    config: Config
    resolved_tools: dict[str, ResolvedTool] = field(default_factory=dict)
    before: _Snapshot = field(default_factory=_Snapshot)

    @classmethod
    def start(
        cls, root: Path, config: Config, resolved_tools: dict[str, ResolvedTool],
    ) -> RunIdentity:
        """Capture the run identity before any check runs."""
        identity = cls(root=root, config=config, resolved_tools=resolved_tools)
        identity.before = _capture(root, config, {}, refused=False)
        return identity

    def finish(
        self, code: int, document: RunDocument, notices: list[str] | None = None,
    ) -> tuple[int, RunDocument]:
        """Attach an error decision when anything identified changed during the run."""
        before = replace(
            self.before,
            tools={
                name: _ToolIdentity(version=tool.version, payload_sha256=digest)
                for name, (tool, _, digest) in self.resolved_tools.items()
            },
        )
        after = _capture(self.root, self.config, self.resolved_tools, refused=True)
        problems = _identity_problems(before, after)
        if not problems:
            return code, document
        message = "; ".join(problems)
        if notices is not None:
            notices.append(f"check: error: {message}")
        else:
            print(f"check: error: {message}", file=sys.stderr)
        document["decision"] = EXECUTION_ERROR
        document["error"] = message
        return 2, document
