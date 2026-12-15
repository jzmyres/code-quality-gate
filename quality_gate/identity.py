"""Run identity: the inputs, tools and gate files a run judged the tree by.

The identity is captured before any check runs and again afterwards. A checked
input must be a regular file reached without a symlinked parent, and any input,
effective input, tool payload or gate file that changes during the run makes
the decision an error.
"""
from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path

from . import tools as tools_module
from .gate_inputs import read_input
from .gate_result import RunDocument
from .policy import POLICY_NAME, Config, UsageError
from .runner import EXECUTION_ERROR
from .tools import ResolvedTool, Tool, default_lock_path, run_inputs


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


def _sha256(content: bytes | None) -> str | None:
    if content is None:
        return None
    return hashlib.sha256(content).hexdigest()


def _input_identity_sha256(root: Path, relative: str, *, refused: bool) -> str | None:
    try:
        return _sha256(read_input(root, relative))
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


def _lock_identity(*, refused: bool) -> dict[str, str | None]:
    lock = default_lock_path()
    return {f"tool lock {lock.name}": _input_identity_sha256(lock.parent, lock.name, refused=refused)}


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
            for path in run_inputs(root, config.input_paths)
        },
        effective_inputs=_lock_identity(refused=refused),
        tools=_tool_identity(resolved_tools),
        gate_files=_gate_identity(Path(__file__).resolve().parent.parent),
    )


@dataclass
class RunIdentity:
    """Keep the before-run identity and compare it with the after-run capture."""

    root: Path
    config: Config
    resolved_tools: dict[str, ResolvedTool]
    before: _Snapshot

    @classmethod
    def start(
        cls, root: Path, config: Config, resolved_tools: dict[str, ResolvedTool],
    ) -> RunIdentity:
        """Capture the identity before any check runs, with the policy bytes the run decoded."""
        before = _capture(root, config, {}, refused=False)
        before.inputs[POLICY_NAME] = config.policy_sha256
        return cls(root=root, config=config, resolved_tools=resolved_tools, before=before)

    def changes(self) -> str:
        """Name everything identified that changed during the run, or return an empty string."""
        before = replace(
            self.before,
            tools={
                name: _ToolIdentity(version=tool.version, payload_sha256=digest)
                for name, (tool, _, digest) in self.resolved_tools.items()
            },
        )
        after = _capture(self.root, self.config, self.resolved_tools, refused=True)
        return "; ".join(_identity_problems(before, after))

    def finish(
        self, code: int, document: RunDocument, notices: list[str],
    ) -> tuple[int, RunDocument]:
        """Attach an error decision when anything identified changed during the run."""
        message = self.changes()
        if not message:
            return code, document
        notices.append(f"check: error: {message}")
        document["decision"] = EXECUTION_ERROR
        document["error"] = message
        return 2, document
