"""Authenticate an operator-supplied full-run coverage archive."""
from __future__ import annotations

import contextlib
import datetime
import hashlib
import os
import stat
import zipfile
from collections.abc import Iterator, Mapping
from contextvars import ContextVar
from dataclasses import dataclass, replace
from functools import cached_property
from pathlib import Path, PurePosixPath
from types import MappingProxyType

from . import coverage_export
from .files import MeasurementUnavailableError, live_diff_paths, run_git, split_nul
from .gate_result import ACCEPTING_DECISIONS, consumer_identity
from .json_input import array, load_json, mapping
from .policy import GateError
from .runner import temporary_file


@dataclass(frozen=True)
class _ImpactAuthority:
    """The effective inputs and verified source revision of the targeted check."""

    root: Path
    revision: str
    before: Mapping[str, object]


@dataclass(frozen=True)
class ImpactAnchor:
    """The authenticated archive and the committed source identity it measured."""

    artifact: zipfile.ZipFile
    authority: _ImpactAuthority
    revision: str
    digest: str
    members: dict[str, str]
    changes: Mapping[str, str]

    def read(self, name: str) -> bytes:
        """Verify the bytes of a named member before handing it to a consumer."""
        try:
            content = self.artifact.read(name)
        except (OSError, KeyError, zipfile.BadZipFile) as error:
            raise MeasurementUnavailableError(f"cannot read impact member {name}: {error}") from error
        if hashlib.sha256(content).hexdigest() != self.members.get(name):
            raise MeasurementUnavailableError(f"invalid impact member digest for {name}")
        return content

    @cached_property
    def verdict(self) -> Mapping[str, object]:
        """Read the authenticated verdict once for coverage and scope consumers."""
        return mapping(load_json(self.read("verdict.json").decode("utf-8")), "impact verdict")

    def full_check(self, identifier: str) -> Mapping[str, object] | None:
        """Return that check's usable full measurement under this evaluation date."""
        verdict = self.verdict
        if verdict.get("evaluation_date") != datetime.date.today().isoformat():
            return None
        for value in array(verdict.get("checks"), "impact checks"):
            row = mapping(value, "impact check")
            match row:
                case {"id": name, "execution": "completed", "outcome": outcome, "satisfied": True,
                      "measurement_scope": {"mode": "full"}} if name == identifier:
                    if outcome == "pass":
                        return row
                    if (
                        outcome == "fail" and row.get("enforcement") == "enforced"
                        and _covered_findings(row.get("findings"))
                    ):
                        return row
        return None

    def still_current(self) -> bool:
        """Check that the candidate identity stayed fixed while the selected tests ran."""
        current = consumer_identity(self.authority.root, strict=True)
        return current == {"revision": self.authority.revision, "dirty": False}


@dataclass(frozen=True)
class ImpactState:
    """Carry an authenticated anchor or a full-suite widening reason."""

    anchor: ImpactAnchor | None = None
    reason: str | None = None
    deadline: float | None = None
    diff_base: str | None = None
    previous_failures: Mapping[str, Mapping[str, str]] | None = None
    explicit_nodes: Mapping[str, Mapping[str, str]] | None = None
    fail_fast: bool = False
    test_rates: Mapping[str, Mapping[str, float]] | None = None


CURRENT_IMPACT: ContextVar[ImpactState | None] = ContextVar("impact", default=None)


def measured_diff_paths(
    root: Path, base: str, operation: str, *, include_deleted: bool,
) -> list[str]:
    """Reuse the authenticated path domain when the adapter judges the same revision."""
    state = CURRENT_IMPACT.get()
    anchor = state.anchor if state is not None else None
    if anchor is not None and anchor.authority.root == root and anchor.revision == base:
        if not anchor.still_current():
            raise MeasurementUnavailableError("candidate identity changed after diff selection")
        return sorted(
            path for path, status in anchor.changes.items() if include_deleted or status != "D"
        )
    return live_diff_paths(root, base, operation, include_deleted=include_deleted)


def _covered_findings(value: object) -> bool:
    findings = array(value, "impact findings")
    return all(isinstance(row, dict) and row.get("blocking") is False for row in findings) and any(
        isinstance(row, dict) and row.get("covered_by_baseline") is True for row in findings
    )


def _member_names(artifact: zipfile.ZipFile, declared: Mapping[str, object]) -> dict[str, str]:
    members = {}
    for name, digest in declared.items():
        if not isinstance(digest, str) or not name or "\\" in name:
            raise ValueError("invalid impact archive member")
        members[name] = digest
    actual = artifact.namelist()
    if len(set(actual)) != len(actual) or set(actual) != members.keys() | {"manifest.json"}:
        raise ValueError("impact archive member list differs from the manifest")
    return members


def _check_tree(authority: _ImpactAuthority, revision: str, tree: object) -> None:
    resolved = run_git(authority.root, ["rev-parse", "--verify", f"{revision}^{{tree}}"], "impact tree")
    if resolved.stdout_text.strip() != tree:
        raise ValueError("impact tree differs from the declared revision")
    ancestor = run_git(
        authority.root, ["merge-base", "--is-ancestor", revision, authority.revision],
        "impact ancestor", expected=(0, 1),
    )
    if ancestor.returncode != 0:
        raise ValueError("impact revision is not an ancestor of the candidate")


def _global_input(path: str) -> bool:
    name = PurePosixPath(path).name
    return (
        name in {
            "conftest.py", "pytest.ini", ".pytest.ini", "pyproject.toml", "setup.cfg", "setup.py",
            "tox.ini", "Pipfile", "Pipfile.lock", "uv.lock", "poetry.lock", "tools.lock.toml",
            "quality-gate.toml", ".python-version", ".gitmodules", ".gitignore", ".gitattributes",
            "ruff.toml", ".ruff.toml", ".editorconfig",
        }
        or name.startswith(("requirements", "pytest_", "test_plugin"))
        or path.startswith((".github/", "plugins/"))
    )


def _changes(authority: _ImpactAuthority, revision: str) -> Mapping[str, str]:
    result = run_git(
        authority.root,
        ["diff", "--raw", "--no-renames", "--no-ext-diff", "-z", revision, authority.revision, "--"],
        "impact diff",
    )
    if result.output_truncated:
        raise ValueError("impact diff was truncated")
    fields = split_nul(result.stdout)
    changes: dict[str, str] = {}
    protected = mapping(authority.before.get("protected"), "impact protected inputs")
    for entry, name in zip(fields[::2], fields[1::2], strict=True):
        old_mode, new_mode, _old, _new, status = entry.removeprefix(":").split()
        path = PurePosixPath(name)
        if not path.parts or path.is_absolute() or ".." in path.parts or path.as_posix() != name:
            raise ValueError(f"invalid impact path {name!r}")
        if name in changes or status not in ("A", "D", "M", "T"):
            raise ValueError(f"{name}: unsupported impact change {status!r}")
        if "160000" in (old_mode, new_mode):
            raise ValueError(f"{name}: submodule pin changed")
        if name in protected:
            raise ValueError(f"{name}: protected input changed")
        if _global_input(name):
            raise ValueError(f"{name}: test infrastructure changed")
        changes[name] = status
    return MappingProxyType(changes)


def _gate_digest(identity: Mapping[str, object]) -> object:
    return mapping(identity.get("gate"), "impact gate identity").get("digest")


def _check_verdict(anchor: ImpactAnchor) -> None:
    verdict = anchor.verdict
    if (
        verdict.get("scope") != "full"
        or verdict.get("decision") not in ACCEPTING_DECISIONS
        or verdict.get("dirty") is not False
        or verdict.get("revision") != anchor.revision
    ):
        raise ValueError("impact verdict is not a clean accepting full run")
    trust = mapping(verdict.get("trust"), "impact trust")
    observed = mapping(trust.get("identity_after"), "impact identity")
    if observed != trust.get("identity_before"):
        raise ValueError("impact trust identity changed during measurement")
    current = anchor.authority.before
    if _gate_digest(observed) != _gate_digest(current):
        raise ValueError("impact was measured by a different gate")
    if observed.get("tools") != current.get("tools"):
        raise ValueError("impact was measured with different tools")
    if observed.get("effective_inputs") != current.get("effective_inputs"):
        raise ValueError("impact was measured with different effective policy or tool inputs")


def _read_anchor(artifact: zipfile.ZipFile, authority: _ImpactAuthority, digest: str) -> ImpactAnchor:
    manifest = mapping(load_json(artifact.read("manifest.json").decode("utf-8")), "impact manifest")
    match manifest:
        case {coverage_export.ARCHIVE_SCHEMA_KEY: coverage_export.ARCHIVE_SCHEMA,
              "revision": str(revision), "tree": str(tree), "files": entries}:
            pass
        case _:
            raise ValueError("invalid impact archive manifest")
    if len(revision) not in (40, 64):
        raise ValueError("invalid impact revision")
    if any(character not in "0123456789abcdef" for character in revision):
        raise ValueError("invalid impact revision")
    members = _member_names(artifact, mapping(entries, "impact members"))
    _check_tree(authority, revision, tree)
    changes = _changes(authority, revision)
    anchor = ImpactAnchor(artifact, authority, revision, digest, members, changes)
    _check_verdict(anchor)
    return anchor


@contextlib.contextmanager
def use_impact(
    root: Path, supplied: str | None, trusted: Mapping[str, object] | None, *,
    bounded: ImpactState | None = None,
) -> Iterator[None]:
    """Use only a caller-authorized SHA-256 archive for the duration of one targeted run."""
    with contextlib.ExitStack() as stack:
        state = _prepare(root, supplied, trusted, stack)
        if bounded is not None:
            state = replace(bounded, anchor=state.anchor, reason=state.reason)
        token = CURRENT_IMPACT.set(state)
        try:
            yield
        finally:
            CURRENT_IMPACT.reset(token)


def _prepare(
    root: Path, supplied: str | None, trusted: Mapping[str, object] | None,
    stack: contextlib.ExitStack,
) -> ImpactState:
    if supplied is None:
        return ImpactState(reason="no trusted full impact archive supplied")
    if trusted is None:
        return ImpactState(reason="test impact requires trusted policy")
    digest, separator, filename = supplied.partition(":")
    if not separator or len(digest) != 64 or not filename:
        return ImpactState(reason="test impact requires SHA256:ZIP")
    try:
        identity = consumer_identity(root, strict=True)
        revision = identity["revision"]
        if revision is None or identity["dirty"] is not False:
            raise ValueError("test impact requires a clean committed candidate")
        fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        source = stack.enter_context(os.fdopen(fd, "rb"))
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("impact archive is not a regular file")
        snapshot = stack.enter_context(temporary_file())
        observed = hashlib.sha256()
        while chunk := source.read(1024 * 1024):
            snapshot.write(chunk)
            observed.update(chunk)
        if observed.hexdigest() != digest:
            raise ValueError("impact archive digest differs from the caller-authorized digest")
        snapshot.seek(0)
        archive = stack.enter_context(zipfile.ZipFile(snapshot))
        return ImpactState(_read_anchor(archive, _ImpactAuthority(root, revision, trusted), digest))
    except (OSError, KeyError, ValueError, GateError, zipfile.BadZipFile, RecursionError) as error:
        return ImpactState(reason=str(error))
