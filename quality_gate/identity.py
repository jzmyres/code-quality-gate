"""Run identity: the inputs, tools and gate files a run judged the tree by.

The identity is captured before any check runs and again afterwards. An input
must be a regular file, and any input, effective input, tool payload or gate
file that changes during the run makes the decision an error.
"""
from __future__ import annotations

import hashlib
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import TypedDict

from . import tools as tools_module
from .files import Repository
from .gate_result import RunDocument
from .policy import Config, UsageError
from .runner import ExecutionOutcome
from .tools import RunTools, Tool, read_lock

_GATE_ROOT = Path(__file__).resolve().parent.parent


class _ToolIdentity(TypedDict):
    version: str
    payload_sha256: str | None


class _Identity(TypedDict):
    inputs: dict[str, str | None]
    effective_inputs: dict[str, str | None]
    tools: dict[str, _ToolIdentity]
    gate: dict[str, str]


def _gate_identity(root: Path) -> dict[str, str]:
    package = root / "quality_gate"
    paths = [root / "qg.py", *sorted(
        path for path in package.rglob("*")
        if "__pycache__" not in path.relative_to(package).parent.parts
    )]
    files: dict[str, str] = {}
    for path in paths:
        if not path.is_file():
            continue
        try:
            files[path.relative_to(root).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError as error:
            raise UsageError(f"cannot identify gate file {path}: {error}") from error
    return files


def _input_sha256(content: bytes | None) -> str | None:
    """Digest the bytes of an input, or return None for an absent one."""
    return None if content is None else hashlib.sha256(content).hexdigest()


def _identity_sha256(read: Callable[[], bytes | None]) -> str | None:
    try:
        return _input_sha256(read())
    except UsageError:
        return "refused"


def _section_problems[Value](
    old: Mapping[str, Value], new: Mapping[str, Value], what: str,
) -> list[str]:
    return [
        f"{what} {name} changed during the run"
        for name in sorted(set(old) | set(new))
        if old.get(name) != new.get(name)
    ]


@dataclass
class RunIdentity:
    """Keep the before-run identity and compare it with the after-run capture."""
    root: Path
    files: list[str]
    tools: RunTools
    identity_before: _Identity

    def lock_name(self) -> str:
        """Name the run's tools lock in a report of changes."""
        return f"tool lock {self.tools.lock.name}"

    @classmethod
    def start(cls, root: Path, config: Config, tools: RunTools, files: list[str]) -> RunIdentity:
        """Capture FILES before any check runs, refusing an unsafe file and a policy other than CONFIG's."""
        repository = Repository(root)
        inputs = {name: _input_sha256(repository.read_input(name)) for name in files}
        if problems := _section_problems({**inputs, config.path.name: config.policy_sha256}, inputs, "input"):
            raise UsageError("; ".join(problems))
        run = cls(root, files, tools, _Identity(
            inputs=inputs, effective_inputs={}, tools={}, gate=_gate_identity(_GATE_ROOT),
        ))
        run.identity_before["effective_inputs"][run.lock_name()] = tools.sha256
        return run

    def changes(self) -> str:
        """Name everything identified that changed during the run, or return an empty string."""
        before = self.identity_before
        before["tools"] = {
            name: _ToolIdentity(version=tool.version, payload_sha256=digest)
            for name, (tool, _, digest) in self.tools.resolved.items()
        }
        captured: _Identity = {
            "inputs": {
                name: _identity_sha256(partial(Repository(self.root).read_input, name))
                for name in self.files
            },
            "effective_inputs": {
                self.lock_name(): _identity_sha256(partial(read_lock, self.tools.lock)),
            },
            "tools": {},
            "gate": {},
        }
        tools: dict[str, _ToolIdentity] = {}
        tool_pin: Tool
        for name, (tool_pin, directory, _) in self.tools.resolved.items():
            if not directory.is_dir():
                payload: str | None = None
            else:
                try:
                    payload = tools_module.tool_payload_digest(tool_pin, directory)
                except OSError:
                    payload = "invalid"
            tools[name] = _ToolIdentity(version=tool_pin.version, payload_sha256=payload)
        captured["tools"] = tools
        captured["gate"] = _gate_identity(_GATE_ROOT)
        return "; ".join([
            *_section_problems(before["inputs"], captured["inputs"], "input"),
            *_section_problems(before["effective_inputs"], captured["effective_inputs"], "effective input"),
            *_section_problems(before["tools"], captured["tools"], "tool payload"),
            *_section_problems(before["gate"], captured["gate"], "gate file"),
        ])

    def finish(
        self, code: int, document: RunDocument, notices: list[str],
    ) -> tuple[int, RunDocument]:
        """Attach an error decision when anything identified changed during the run."""
        message = self.changes()
        if not message:
            return code, document
        notices.append(f"check: error: {message}")
        document["decision"] = ExecutionOutcome.RUN_ERROR
        document["error"] = message
        return 2, document
