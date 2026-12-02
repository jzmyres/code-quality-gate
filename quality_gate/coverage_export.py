"""Stage a trusted full run's coverage and publish one immutable evidence archive."""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from .files import run_git, split_nul
from .gate_result import CheckResult, CoverageEvidence, RunDocument, consumer_identity
from .policy import GateError, UsageError


def _sha256(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def _json_bytes(document: object) -> bytes:
    return (json.dumps(document, sort_keys=True, allow_nan=False) + "\n").encode()


def _tree(root: Path, revision: str) -> str:
    result = run_git(root, ["rev-parse", "--verify", f"{revision}^{{tree}}"], "coverage export tree")
    return result.stdout_text.strip()


def _clean_revision(root: Path) -> str:
    identity = consumer_identity(root, strict=True)
    revision = identity["revision"]
    if revision is None or identity["dirty"] is not False:
        raise UsageError("coverage export requires a clean committed candidate")
    return revision


def _passing_suites(results: list[CheckResult]) -> dict[str, CoverageEvidence]:
    return {
        result.id: evidence for result in results
        if result.outcome == "pass"
        and isinstance(evidence := result.adapter_data, CoverageEvidence)
        and evidence.export is not None
    }


@dataclass
class CoverageExport:
    """Own an unpublished archive and its start-of-run source identity."""

    destination: Path
    root: Path
    revision: str
    archive: Path
    files: dict[str, str] = field(default_factory=dict)
    suites: list[str] = field(default_factory=list)
    error: str | None = None

    def _write(self, bundle: zipfile.ZipFile, name: str, content: bytes) -> None:
        bundle.writestr(name, content)
        self.files[name] = _sha256(content)

    def _write_file(self, bundle: zipfile.ZipFile, name: str, path: Path) -> None:
        digest = hashlib.sha256()
        with path.open("rb") as source, bundle.open(name, "w", force_zip64=True) as target:
            for block in iter(lambda: source.read(1024 * 1024), b""):
                digest.update(block)
                target.write(block)
        self.files[name] = digest.hexdigest()

    def _write_suite(
        self, bundle: zipfile.ZipFile, identifier: str, evidence: CoverageEvidence, tracked: set[str],
    ) -> None:
        assert evidence.export is not None
        for member, content in evidence.export(tracked).items():
            name = f"checks/{identifier}/{member}"
            if isinstance(content, Path):
                self._write_file(bundle, name, content)
            else:
                self._write(bundle, name, content)

    def capture(self, results: list[CheckResult]) -> None:
        """Copy successful suite evidence while the check's temporary files still exist."""
        suites = _passing_suites(results)
        self.suites = list(suites)
        if not suites:
            return
        try:
            listing = run_git(self.root, ["ls-files", "-z"], "coverage export inputs")
            tracked = set(split_nul(listing.stdout))
            with zipfile.ZipFile(self.archive, "w", compression=zipfile.ZIP_DEFLATED) as bundle:
                for identifier, suite in suites.items():
                    self._write_suite(bundle, identifier, suite, tracked)
        except (OSError, ValueError, GateError) as error:
            self.error = str(error)

    def publish(self, document: RunDocument) -> None:
        """Seal the archive with the accepting verdict, then install it without clobbering."""
        if self.error is not None:
            raise GateError(self.error)
        if not self.suites:
            raise UsageError("coverage export requires a passing Python suite with coverage = 'pytest'")
        if _clean_revision(self.root) != self.revision or document["revision"] != self.revision:
            raise GateError("candidate revision changed during coverage export")
        with zipfile.ZipFile(self.archive, "a", compression=zipfile.ZIP_DEFLATED) as bundle:
            self._write(bundle, "verdict.json", _json_bytes(document))
            bundle.writestr("manifest.json", _json_bytes({
                "schema": 1, "revision": self.revision, "tree": _tree(self.root, self.revision),
                "checks": self.suites, "files": self.files,
            }))
        os.link(self.archive, self.destination)


def prepare_export(root: Path, supplied: str, scratch: Path) -> CoverageExport:
    """Check that an export names a fresh path before the suite runs."""
    destination = Path(supplied).absolute()
    if os.path.lexists(destination):
        raise UsageError(f"coverage export already exists: {destination}")
    if not destination.parent.is_dir():
        raise UsageError(f"coverage export parent does not exist: {destination.parent}")
    return CoverageExport(destination, root, _clean_revision(root), scratch / "coverage.zip")


def export_workspace(destination: str | None) -> tempfile.TemporaryDirectory[str]:
    """Keep staging on the destination filesystem for atomic publication."""
    parent = Path(destination).absolute().parent if destination is not None else None
    return tempfile.TemporaryDirectory(prefix=".qg-coverage-", dir=parent)
