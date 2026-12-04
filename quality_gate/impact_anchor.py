"""Authenticate an operator-supplied full-run coverage archive."""
from __future__ import annotations

import contextlib
import hashlib
import os
import stat
import zipfile
from collections.abc import Iterator, Mapping
from contextvars import ContextVar
from dataclasses import dataclass, replace
from pathlib import Path

from . import coverage_export
from .files import MeasurementUnavailableError, run_git
from .gate_result import ACCEPTING_DECISIONS, consumer_identity
from .json_input import load_json, mapping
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

    def read(self, name: str) -> bytes:
        """Verify the bytes of a named member before handing it to a consumer."""
        try:
            content = self.artifact.read(name)
        except (OSError, KeyError, zipfile.BadZipFile) as error:
            raise MeasurementUnavailableError(f"cannot read impact member {name}: {error}") from error
        if hashlib.sha256(content).hexdigest() != self.members.get(name):
            raise MeasurementUnavailableError(f"invalid impact member digest for {name}")
        return content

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


def _gate_digest(identity: Mapping[str, object]) -> object:
    return mapping(identity.get("gate"), "impact gate identity").get("digest")


def _check_verdict(anchor: ImpactAnchor) -> None:
    verdict = mapping(load_json(anchor.read("verdict.json").decode("utf-8")), "impact verdict")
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
    anchor = ImpactAnchor(artifact, authority, revision, digest, members)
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
