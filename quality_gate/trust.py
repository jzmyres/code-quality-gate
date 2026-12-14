"""The trust root: protected inputs, effective inputs and run identity.

With --policy-from DIR the gate evaluates the candidate working tree against
the policy and tool lock in a trusted directory, refusing to trust
a candidate's copy of an input another program reads or executes.
"""
from __future__ import annotations

import errno
import fnmatch
import hashlib
import json
import os
import posixpath
import stat
import sys
import tempfile
from collections.abc import Mapping
from contextlib import AbstractContextManager
from dataclasses import dataclass, field, replace
from pathlib import Path, PurePosixPath
from typing import Final

from . import policy
from . import tools as tools_module
from .adapters import config_from_document, load_config
from .files import (
    GitInspectionError,
    git,
    split_nul,
    type_name,
)
from .gate_result import (
    GateFileIdentity,
    ProtectedInputReport,
    RunDocument,
    TrustIdentity,
    TrustReport,
    TrustToolIdentity,
)
from .policy import Config, PolicyValidation
from .policy import UsageError as UsageError
from .runner import BLOCKED, EXECUTION_ERROR, temporary_directory
from .tools import ResolvedTool, Tool, default_lock_path, load_tools

POLICY_NAME = "quality-gate.toml"
LOCK_NAME = "tools.lock.toml"
RESULT_SCHEMA = 4
REVISION_GIT_BUDGET_SECONDS = 60.0
_GATE_FILES_FIELD: Final = "files"
_TOOL_PIN_KEYS = ("name", "version", "url", "sha256", "payload_sha256", "binary", "format")


@dataclass(frozen=True)
class _ProtectedInput:
    path: str
    kind: str
    rev_sha256: str | None
    candidate_sha256: str | None
    status: str

    def identity(self) -> dict[str, str | None]:
        return {"rev_sha256": self.rev_sha256, "candidate_sha256": self.candidate_sha256}

    def to_json(self) -> ProtectedInputReport:
        document = ProtectedInputReport(
            path=self.path, rev_sha256=self.rev_sha256,
            candidate_sha256=self.candidate_sha256, status=self.status,
        )
        return document


def _blocked_paths(protected: list[_ProtectedInput]) -> list[str]:
    return [item.path for item in protected if item.status == BLOCKED]


def _file_description(sha256: str | None) -> str:
    return f"file {sha256}" if sha256 is not None else "missing -"


def _blocked_detail(item: _ProtectedInput) -> str:
    return (
        f"check: protected input {item.path}: REV "
        f"{_file_description(item.rev_sha256)}; candidate "
        f"{_file_description(item.candidate_sha256)}; {item.status}"
    )


@dataclass
class Trust:
    """Keep the trusted configuration, authorized input changes and before-and-after run identities together.
    """
    root: Path
    revision: str
    config: Config
    rev_config: Config
    protected: list[_ProtectedInput]
    lock_path: Path
    lock_tools: dict[str, Tool]
    reader: _TrustedTree
    trusted: Path
    temporary: list[tempfile.TemporaryDirectory[str]] = field(
        default_factory=list
    )
    identity_before: TrustIdentity | None = None
    identity_after: TrustIdentity | None = None
    resolved_tools: dict[str, ResolvedTool] = field(default_factory=dict)

    def activate(self) -> AbstractContextManager[None]:
        """Use the authorized tool lock while the associated run measures its candidate."""
        return tools_module.lock_override(self.lock_path, self.lock_tools)

    def close(self) -> None:
        """Release temporary evidence prepared for authorization and report cleanup failures."""
        for directory in reversed(self.temporary):
            directory.cleanup()

    def to_json(self) -> TrustReport:
        """Expose authorization decisions and observed identities for the versioned trust report."""
        return TrustReport(
            path=str(self.trusted), digest=self.reader.digest(),
            protected=[item.to_json() for item in self.protected],
            identity_before=self.identity_before, identity_after=self.identity_after,
        )

    def blocked_notices(self) -> list[str]:
        """List protected changes that need explicit authorization before checks can run."""
        blocked = _blocked_paths(self.protected)
        if not blocked:
            return []
        return [
            *(_blocked_detail(item) for item in self.protected if item.status == BLOCKED),
            f"check: blocked: protected input changed without "
            f"--allow-protected: {', '.join(blocked)}",
        ]

    def report_blocked(self) -> bool:
        """Publish a blocked decision with the protected files that prevented execution."""
        notices = self.blocked_notices()
        self._report(notices, None)
        return bool(notices)

    def finish(
        self, code: int, document: RunDocument, *, notices: list[str] | None = None,
    ) -> tuple[int, RunDocument]:
        """Validate run identity stability and attach the result of trust checks to the report."""
        before = self.identity_before or {}
        before["tools"] = {
            name: TrustToolIdentity(version=tool.version, payload_sha256=digest)
            for name, (tool, _, digest) in self.resolved_tools.items()
        }
        after = _capture_identity(self)
        after["tools"] = _tool_identity(self.resolved_tools)
        problems = _identity_problems(before, after)
        self.identity_after = after
        document["schema"] = RESULT_SCHEMA
        document["trust"] = self.to_json()
        if problems:
            message = "; ".join(problems)
            self._report([f"check: error: {message}"], notices)
            document["decision"] = EXECUTION_ERROR
            document["error"] = message
            return 2, document
        blocked = self.blocked_notices()
        if blocked:
            self._report(blocked, notices)
            document["decision"] = BLOCKED
            return 1, document
        return code, document

    @staticmethod
    def _report(lines: list[str], notices: list[str] | None) -> None:
        if notices is not None:
            notices.extend(lines)
        else:
            for line in lines:
                print(line, file=sys.stderr)


@dataclass(frozen=True)
class _Input:
    path: str
    kind: str
    rev_sha256: str | None
    candidate_sha256: str | None


class _TrustedTree:
    """Plain reads of a caller-supplied extracted tree; symlinks are not followed."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.location = str(root)
        self._reads: dict[str, bytes] = {}

    def _regular(self, path: Path) -> bool:
        try:
            return stat.S_ISREG(path.lstat().st_mode)
        except OSError:
            return False

    def files(self) -> list[str]:
        names: list[str] = []
        for directory, _directories, files in os.walk(self.root):
            for name in files:
                path = Path(directory) / name
                if self._regular(path):
                    names.append(path.relative_to(self.root).as_posix())
        return names

    def _read_file(self, path: Path) -> bytes | None:
        try:
            handle = os.open(
                path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            )
        except OSError:
            return None
        try:
            with os.fdopen(handle, "rb") as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    return None
                return stream.read()
        except OSError as error:
            raise UsageError(
                f"{path}: --policy-from: expected a readable trusted "
                f"file, got {error}"
            ) from error

    def read(self, relative: str) -> bytes | None:
        if relative in self._reads:
            return self._reads[relative]
        path = _safe_join(self.root, relative)
        if path is None or not self._regular(path):
            return None
        content = self._read_file(path)
        if content is not None:
            self._reads[relative] = content
        return content

    def digest(self) -> str:
        encoded = "".join(
            f"{relative}\0{_sha256(content)}\n"
            for relative, content in sorted(self._reads.items())
        )
        return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _candidate_files(root: Path) -> list[str]:
    """Enumerate files in the protected scope.

    The protected scope includes ignored untracked files, so Git must
    include those files in its listing.
    """
    try:
        return split_nul(git(root, ["ls-files", "-z", "-c", "-o"], f"{root}: cannot list the candidate"))
    except GitInspectionError as error:
        raise UsageError(str(error)) from error


def _candidate_error(path: Path, detail: str) -> UsageError:
    return UsageError(
        f"{path}: protected input: expected a regular file inside the "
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
        raise _candidate_error(path, str(error)) from error


def _candidate_parent(root: Path, relative: str) -> Path | None:
    current = root
    for part in PurePosixPath(relative).parts[:-1]:
        current = current / part
        mode = _parent_mode(current)
        if mode is None:
            return None
        if stat.S_ISLNK(mode):
            raise _candidate_error(
                root / relative, f"a symlinked parent {current}"
            )
        if not stat.S_ISDIR(mode):
            return None
    return current


def _open_candidate(path: Path) -> int | None:
    try:
        return os.open(
            path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        )
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise _candidate_error(path, "a symlink") from error
        raise _candidate_error(path, str(error)) from error


def _read_regular(path: Path) -> bytes | None:
    handle = _open_candidate(path)
    if handle is None:
        return None
    try:
        mode = os.fstat(handle).st_mode
        if not stat.S_ISREG(mode):
            raise _candidate_error(path, _kind_name(mode))
        with os.fdopen(handle, "rb") as stream:
            handle = -1
            return stream.read()
    finally:
        if handle >= 0:
            os.close(handle)


def _candidate_path(root: Path, relative: str) -> Path | None:
    path = _safe_join(root, relative)
    if path is None:
        raise _candidate_error(
            root / relative, "a path outside the candidate"
        )
    if _candidate_parent(root, relative) is None:
        return None
    return path


def _candidate_bytes(root: Path, relative: str) -> bytes | None:
    path = _candidate_path(root, relative)
    if path is None:
        return None
    return _read_regular(path)


def _sha256(content: bytes | None) -> str | None:
    if content is None:
        return None
    return hashlib.sha256(content).hexdigest()


def _normalise(path: str) -> str:
    return posixpath.normpath(path)


def _has_magic(pattern: str) -> bool:
    return any(character in pattern for character in "*?[")


def _expand_protect(
    literals: set[str],
    globs: tuple[str, ...],
    root: Path,
    source: _TrustedTree,
) -> set[str]:
    protected = {_normalise(pattern) for pattern in literals}
    if not globs:
        return protected
    names = set(source.files()) | set(_candidate_files(root))
    for pattern in globs:
        protected.update(fnmatch.filter(names, pattern))
    return protected


def _protected_scope(
    root: Path, source: _TrustedTree, rev_config: Config, config: Config,
) -> dict[str, str]:
    patterns = {*rev_config.protect_paths, *config.protect_paths}
    literals = {pattern for pattern in patterns if not _has_magic(pattern)}
    globs = tuple(pattern for pattern in patterns if _has_magic(pattern))
    paths = {POLICY_NAME, LOCK_NAME} | _expand_protect(literals, globs, root, source)
    return {path: _input_kind(path) for path in sorted(paths)}


def _input_kind(path: str) -> str:
    if path == POLICY_NAME:
        return "policy"
    if path == LOCK_NAME:
        return "lock"
    return "other"


def _protected_input(
    root: Path, source: _TrustedTree, path: str, kind: str
) -> _Input:
    return _Input(
        path, kind, _sha256(source.read(path)),
        _sha256(_candidate_bytes(root, path)),
    )


def _protected_inputs(
    root: Path, source: _TrustedTree, scope: dict[str, str], policy_input: _Input,
) -> dict[str, _Input]:
    return {
        path: policy_input if path == POLICY_NAME else _protected_input(root, source, path, kind)
        for path, kind in scope.items()
    }


def _input_changed(item: _Input) -> bool:
    return item.rev_sha256 != item.candidate_sha256


def _declared_status(item: _Input, allowed: set[str]) -> str:
    if not _input_changed(item):
        return "unchanged"
    if item.path in allowed:
        return "authorized"
    return BLOCKED


def _safe_join(root: Path, relative: str) -> Path | None:
    path = PurePosixPath(relative)
    if path.is_absolute() or ".." in path.parts or not path.parts:
        return None
    return root.joinpath(*path.parts)


def _materialize(
    policy_root: Path,
    root: Path,
    source: _TrustedTree,
    raw_policy: bytes,
) -> policy.DecodedPolicy:
    (policy_root / POLICY_NAME).write_bytes(raw_policy)
    decoded_policy = policy.decode_policy(raw_policy, f"{root / POLICY_NAME} at {source.location}")
    return decoded_policy


def _policy_config(
    root: Path,
    rev_config: Config,
    item: _Input,
    *, authorized: bool,
) -> tuple[Config, str]:
    if not _input_changed(item):
        return rev_config, "unchanged"
    if authorized:
        config = load_config(root, validation=PolicyValidation())
        if config.policy_sha256 != item.candidate_sha256:
            raise UsageError(f"{item.path}: protected input changed during preparation")
        return config, "authorized"
    return rev_config, BLOCKED


def _candidate_lock_authorized(
    root: Path, item: _Input, allowed: set[str]
) -> bool:
    return (
        LOCK_NAME in allowed
        and _input_changed(item)
        and (root / LOCK_NAME).is_file()
    )


def _effective_lock(
    root: Path,
    source: _TrustedTree,
    inputs: dict[str, _Input],
    allowed: set[str],
    temporary: Path,
) -> tuple[Path, str]:
    item = inputs[LOCK_NAME]
    if _candidate_lock_authorized(root, item, allowed):
        path = root / LOCK_NAME
        load_tools(path)
        return path, "authorized"
    revision_raw = source.read(LOCK_NAME)
    if revision_raw is None:
        return default_lock_path(), _declared_status(item, allowed)
    path = temporary / "rev-tools.lock.toml"
    path.write_bytes(revision_raw)
    return path, _declared_status(item, allowed)


def _gate_files(root: Path) -> list[Path]:
    package = root / "quality_gate"
    return [root / "qg.py", *sorted(
        path for path in package.rglob("*")
        if "__pycache__" not in path.relative_to(package).parent.parts
    )]


def _gate_identity(root: Path) -> GateFileIdentity:
    files: dict[str, str] = {}
    for path in _gate_files(root):
        if not path.is_file():
            continue
        try:
            files[path.relative_to(root).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError as error:
            raise UsageError(f"cannot identify gate file {path}: {error}") from error
    encoded = "".join(
        f"{name}\0{digest}\n" for name, digest in sorted(files.items())
    )
    return {
        "digest": hashlib.sha256(encoded.encode("utf-8")).hexdigest(),
        _GATE_FILES_FIELD: files,
    }


def _tool_digest(tool: Tool, directory: Path) -> str | None:
    if not directory.is_dir():
        return None
    try:
        return tools_module.tool_payload_digest(tool, directory)
    except OSError:
        return "invalid"


def _tool_identity(tools: dict[str, ResolvedTool]) -> dict[str, TrustToolIdentity]:
    return {
        name: TrustToolIdentity(version=tool.version, payload_sha256=_tool_digest(tool, directory))
        for name, (tool, directory, _) in tools.items()
    }


def _candidate_identity_sha256(
    root: Path, relative: str
) -> str | None:
    try:
        return _sha256(_candidate_bytes(root, relative))
    except UsageError:
        return "refused"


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


def _effective_identity(trust: Trust) -> dict[str, str | None]:
    inputs = {
        f"policy {POLICY_NAME}": _file_identity_sha256(trust.config.path),
        f"tool lock {LOCK_NAME}": _file_identity_sha256(trust.lock_path),
        "tool pins": _tool_pins_sha256(trust.lock_tools),
    }
    return inputs


def _tree_protected_identity(
    trust: Trust, scope: dict[str, str],
) -> dict[str, dict[str, str | None]]:
    assert isinstance(trust.reader, _TrustedTree)
    return {
        path: {
            "rev_sha256": _sha256(trust.reader.read(path)),
            "candidate_sha256": _candidate_identity_sha256(trust.root, path),
        }
        for path in scope
    }


def _capture_identity(trust: Trust) -> TrustIdentity:
    scope = _protected_scope(trust.root, trust.reader, trust.rev_config, trust.config)
    return {
        "revision": trust.revision,
        "protected": _tree_protected_identity(trust, scope),
        "effective_inputs": _effective_identity(trust),
        "tools": {},
        "gate": _gate_identity(Path(__file__).resolve().parent.parent),
    }


def _section_problems[Value](
    old: Mapping[str, Value], new: Mapping[str, Value], what: str,
) -> list[str]:
    return [
        f"{what} {name} changed during the run"
        for name in sorted(set(old) | set(new))
        if old.get(name) != new.get(name)
    ]


def _identity_problems(before: TrustIdentity, after: TrustIdentity) -> list[str]:
    old_gate, new_gate = before.get("gate"), after.get("gate")
    return [
        *_section_problems(before.get("protected", {}), after.get("protected", {}), "protected input"),
        *_section_problems(
            before.get("effective_inputs", {}), after.get("effective_inputs", {}), "effective input"
        ),
        *_section_problems(before.get("tools", {}), after.get("tools", {}), "tool payload"),
        *_section_problems(
            old_gate.get(_GATE_FILES_FIELD, {}) if old_gate else {},
            new_gate.get(_GATE_FILES_FIELD, {}) if new_gate else {},
            "gate file",
        ),
    ]


def _refuse_inside(root: Path) -> None:
    gate_root = Path(__file__).resolve().parent.parent.resolve()
    if gate_root.is_relative_to(root):
        raise UsageError(
            f"--policy-from: the gate program at {gate_root} lies inside "
            f"the candidate root {root}; run a trusted copy of the gate "
            "outside the candidate"
        )


def _rev_policy_bytes(root: Path, source: _TrustedTree) -> bytes:
    policy = source.read(POLICY_NAME)
    if policy is None:
        raise UsageError(
            f"{root}: --policy-from {source.location!r}: expected {POLICY_NAME} "
            "in the trusted source, got missing"
        )
    return policy


def _directory_source(root: Path, value: str) -> _TrustedTree:
    path = Path(value)
    if not path.is_absolute():
        raise UsageError(
            f"{value}: --policy-from: expected an absolute trusted directory"
        )
    resolved = path.resolve()
    if not resolved.is_dir():
        detail = "missing" if not resolved.exists() else "not a directory"
        raise UsageError(
            f"{path}: --policy-from: expected an existing directory, "
            f"got {detail}"
        )
    if resolved.is_relative_to(root):
        raise UsageError(
            f"{path}: --policy-from: the trusted directory lies inside "
            f"the candidate root {root}"
        )
    return _TrustedTree(resolved)


def _prepare_source(
    root: Path,
    source: _TrustedTree,
    temporary: list[tempfile.TemporaryDirectory[str]],
    allowed: list[str],
) -> Trust:
    policy_root = Path(temporary[0].name)
    raw_policy = _rev_policy_bytes(root, source)
    decoded_policy = _materialize(policy_root, root, source, raw_policy)
    allowed_paths = {_normalise(path) for path in allowed}
    policy_input = _protected_input(root, source, POLICY_NAME, "policy")
    authorized = _input_changed(policy_input) and POLICY_NAME in allowed_paths
    rev_config = config_from_document(
        policy_root,
        policy_root / POLICY_NAME,
        decoded_policy,
        validation=PolicyValidation(candidate_root=root, parse_candidate_inputs=not authorized),
    )
    config, policy_status = _policy_config(root, rev_config, policy_input, authorized=authorized)
    scope = _protected_scope(root, source, rev_config, config)
    inputs = _protected_inputs(root, source, scope, policy_input)
    config = replace(config, root=root)
    lock_path, lock_status = _effective_lock(
        root, source, inputs, allowed_paths, Path(temporary[1].name)
    )
    lock_tools = load_tools(lock_path)
    statuses: dict[str, str] = {}
    statuses[POLICY_NAME] = policy_status
    statuses[LOCK_NAME] = lock_status
    protected = [
        _ProtectedInput(
            item.path,
            item.kind,
            item.rev_sha256,
            item.candidate_sha256,
            statuses.get(item.path, _declared_status(item, allowed_paths)),
        )
        for item in inputs.values()
    ]
    trust = Trust(
        root=root,
        revision=source.location,
        config=replace(config, trusted_policy=True, policy_from_trusted_directory=not authorized),
        rev_config=rev_config,
        protected=protected,
        lock_path=lock_path,
        lock_tools=lock_tools,
        reader=source,
        trusted=source.root,
        temporary=temporary,
    )
    prepared = {item.path: item.identity() for item in protected}
    before = _capture_identity(trust)
    if problems := _section_problems(prepared, before.get("protected", {}), "protected input"):
        raise UsageError("; ".join(problems))
    trust.identity_before = before
    return trust


def prepare_trust(root: Path, value: str, allowed: list[str]) -> Trust:
    """Read the trusted snapshot and determine which protected changes are authorized."""
    root = root.resolve()
    _refuse_inside(root)
    source = _directory_source(root, value)
    temporary = [
        temporary_directory(prefix="qg-tree-"),
        temporary_directory(prefix="qg-merge-"),
    ]
    try:
        return _prepare_source(root, source, temporary, allowed)
    except BaseException:
        for directory in reversed(temporary):
            directory.cleanup()
        raise
