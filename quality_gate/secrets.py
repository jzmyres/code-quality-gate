"""Inspect candidate snapshots using the pinned secret scanner."""
from __future__ import annotations

import os
import re
import shutil
import stat
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import NamedTuple

from .guidance import AdapterGuidance
from .adapter_core import AdapterContext, AdapterDescriptor, ProfileRule, CatalogRule
from .files import Repository, select_files
from .gate_result import CheckResult, CheckRun, FindingDocument, ResultField
from .json_input import JsonObject, JsonValue
from .json_input import load_json as load_json
from .policy import (
    GateError,
    ParsedSpec,
    CHECK_BUDGET_SECONDS,
    RULE_FIELD,
    RawTable,
    UnsupportedError,
)
from .runner import ExecutionOutcome, Diagnostics, RunLimits, RunResult, CheckDeadline, run, Scratch
from .static_findings import DIAGNOSTIC_CODE_FIELD
from .tools import tool_binary

_FINDINGS_EXIT = 3
_SCANNER_IGNORE_FILES = frozenset({".betterleaksignore", ".gitleaksignore"})
_MISSING_METADATA = "Betterleaks report is missing finding metadata or coordinates"
_RULE_ID = "RuleID"
_FILE = "File"
_POSITION_FIELDS = ("StartLine", "EndLine", "StartColumn", "EndColumn")


class _Coordinate(NamedTuple):
    """Identify one finding using its path, rule and physical range."""
    path: str
    rule: str
    start_line: int
    end_line: int
    start_column: int
    end_column: int


def _copy_input(destination: Path, relative: str, repository: Repository) -> bool:
    """Capture regular files and link targets without following links."""
    parent = repository.open_parent(relative)
    name = Path(relative).name
    try:
        mode = os.stat(name, dir_fd=parent, follow_symlinks=False).st_mode
        if stat.S_ISDIR(mode):
            return False
        destination.parent.mkdir(parents=True, exist_ok=True)
        if stat.S_ISLNK(mode):
            destination.write_bytes(os.fsencode(os.readlink(name, dir_fd=parent)))
            return True
        if not stat.S_ISREG(mode):
            raise ValueError(f"{relative}: expected a regular file or symlink")
        descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(descriptor, "rb") as source:
            if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                raise ValueError(f"{relative}: expected a regular file")
            with destination.open("wb") as target:
                shutil.copyfileobj(source, target)
        return True
    finally:
        os.close(parent)


def _snapshot(root: Path, directory: Path, selected: Iterable[str]) -> set[str]:
    repository = Repository(root)
    paths = set()
    for relative in selected:
        parent = (root / relative).parent
        if parent.resolve() != parent:
            continue
        if _copy_input(directory / relative, relative, repository):
            paths.add(relative)
    return paths


def _decode_report(child: RunResult) -> list[_Coordinate]:
    if child.output_truncated:
        raise ValueError("Betterleaks report was truncated")
    try:
        findings = load_json(child.stdout.decode("utf-8"))
    except (ValueError, RecursionError):
        raise ValueError("Betterleaks did not produce a valid JSON report") from None
    if not isinstance(findings, list) or bool(findings) != (child.returncode == _FINDINGS_EXIT):
        raise ValueError("Betterleaks report and exit status disagree")
    return [_parse_finding(row) for row in findings]


def _metadata[Metadata](raw: JsonObject, name: str, expected: type[Metadata]) -> Metadata:
    value = raw[name]
    if not isinstance(value, expected) or type(value) is bool:
        raise ValueError(f"Betterleaks report has invalid {name}")
    return value


def _parse_finding(value: JsonValue) -> _Coordinate:
    if not isinstance(value, dict):
        raise ValueError(_MISSING_METADATA)
    if not value.keys() >= {_FILE, _RULE_ID, *_POSITION_FIELDS}:
        raise ValueError(_MISSING_METADATA)
    path, rule = _metadata(value, _FILE, str), _metadata(value, _RULE_ID, str)
    if "" in (path, rule):
        raise ValueError(_MISSING_METADATA)
    start_line, end_line, start_column, end_column = (
        _metadata(value, name, int) for name in _POSITION_FIELDS
    )
    return _Coordinate(path, rule, start_line, end_line, start_column, end_column)


def _report(child: RunResult) -> Sequence[_Coordinate]:
    if child.returncode not in (0, _FINDINGS_EXIT):
        raise ValueError(f"Betterleaks scan failed with exit {child.returncode}")
    return _decode_report(child)


@dataclass(frozen=True)
class _PathNames:
    """Name each reported path after the selected files it matches, built once per run."""
    names: dict[str, list[str]]

    @classmethod
    def of(cls, selected: Iterable[str]) -> _PathNames:
        names: defaultdict[str, list[str]] = defaultdict(list)
        for path in sorted(selected):
            names[re.sub("[\udc80-\udcff]+", "\ufffd", path)].append(path)
        return cls(dict(names))

    def label(self, reported: str) -> str:
        matches = self.names.get(re.sub("\ufffd+", "\ufffd", reported), [])
        if len(matches) > 1:
            return "path candidates: " + ", ".join(map(repr, matches))
        if matches:
            return f"path: {matches[0]!r}"
        return f"path: {reported!r}"


@dataclass(frozen=True)
class _Scan:
    """Report scanner execution and its findings."""
    child: RunResult
    findings: list[FindingDocument]


def _scan_findings(
    directory: Path, paths: set[str], binary: Path,
) -> tuple[RunResult, list[_Coordinate]]:
    argv = [
        str(binary), "dir", "--no-banner", "--no-color", "--redact=100",
        "--validation=false", "--unsafe-auto-load-config=false",
        "--gitleaks-ignore-path=/dev/null", "--ignore-gitleaks-allow",
        f"--exit-code={_FINDINGS_EXIT}", "--report-format=json", "--report-path=-", "--",
    ]
    findings: list[_Coordinate] = []
    reports_by_exit: dict[int, RunResult] = {}
    stashed: dict[str, bytes] = {}
    for name in sorted(_SCANNER_IGNORE_FILES & paths):
        target = directory / name
        stashed[name] = target.read_bytes()
        target.unlink()
    passes: list[tuple[str, ...]] = [(".",)]
    if stashed:
        passes.append(tuple(stashed))
    safe_child: RunResult | None = None
    for targets in passes:
        child = run(
            [*argv, *targets], cwd=directory, env={},
            limits=RunLimits(budget_seconds=CHECK_BUDGET_SECONDS, capture_limit=None),
        )
        safe_child = replace(child, stdout=b"", stderr=b"", output_tail=b"", output_bytes=0)
        if child.execution != ExecutionOutcome.COMPLETED:
            return safe_child, findings
        findings.extend(_report(child))
        assert child.returncode is not None
        reports_by_exit[child.returncode] = safe_child
        for name, content in stashed.items():
            (directory / name).write_bytes(content)
        stashed.clear()
    assert safe_child is not None
    return reports_by_exit.get(_FINDINGS_EXIT, safe_child), findings


def _scan(binary: Path, root: Path, directory: Path, selected: Iterable[str]) -> _Scan:
    paths = _snapshot(root, directory, selected)
    child, findings = _scan_findings(directory, paths, binary)
    if child.execution != ExecutionOutcome.COMPLETED:
        return _Scan(child, [])
    names = _PathNames.of(paths)
    rule = f"{ADAPTER.name}/secret"
    rows: list[FindingDocument] = []
    for coordinate in findings:
        label = names.label(coordinate.path)
        rows.append({
            ResultField.SUBJECT: label, RULE_FIELD: rule, DIAGNOSTIC_CODE_FIELD: coordinate.rule,
            ResultField.LINE: coordinate.start_line, "column": coordinate.start_column,
            ResultField.BLOCKING: True,
        })
    return _Scan(child, rows)


def _secrets_spec(raw: RawTable, _root: Path, _path: Path, _key: str) -> ParsedSpec:
    return ParsedSpec(None, "secrets/1", ("static",))


def _secrets_failure_reason(child: RunResult, findings: Sequence[FindingDocument]) -> str:
    if child.execution == ExecutionOutcome.COMPLETED and findings:
        return f"Betterleaks reported {len(findings)} unresolved finding(s)"
    return child.error or f"Betterleaks did not finish ({child.execution})"


def _run_secrets(context: AdapterContext) -> CheckResult:
    check_run = CheckRun(context.check, context.prefix)
    try:
        CheckDeadline.mark("verifying Betterleaks")
        binary = tool_binary("betterleaks").resolve(strict=True)
    except (OSError, UnsupportedError) as error:
        return check_run.result("unsupported", execution=ExecutionOutcome.RUN_ERROR, reason=str(error))

    try:
        with Scratch.directory(prefix="qg-secrets-", dir=context.evidence_dir) as directory:
            CheckDeadline.mark("snapshot and scan of Git-selected files")
            selected, _ = select_files(
                context.config, context.check, context.files, context.classes,
                context.language_drivers,
            )
            scan = _scan(binary, context.root.resolve(), Path(directory), selected)
            child = scan.child
            diagnostics = child.diagnostics()
            passed = child.execution == ExecutionOutcome.COMPLETED and not scan.findings
            reason = child.error if passed else _secrets_failure_reason(child, scan.findings)
            reason = check_run.annotate_execution(
                reason, child.execution, diagnostics, CHECK_BUDGET_SECONDS,
            )
            result = check_run.result(
                "pass" if passed else "fail",
                execution=child.execution, reason=reason, diagnostics=diagnostics,
                budget_seconds=CHECK_BUDGET_SECONDS, measurement={}, findings=scan.findings,
            )
            result.summary = f"{len(selected)} files scanned"
            return result
    except (GateError, OSError, ValueError) as error:
        return check_run.result(
            ExecutionOutcome.RUN_ERROR, execution=ExecutionOutcome.RUN_ERROR, reason=str(error),
            diagnostics=Diagnostics(error=str(error)),
        )


ADAPTER = AdapterDescriptor(
    "secrets",
    (),
    _secrets_spec,
    _run_secrets,
    file_local=True,
    runs_suite=False,
    judges_tests=True,
    judges_non_code=True,
    measures="tree",
    profile_rule=ProfileRule(required=True, coverage_priority=18, repository_wide=True),
    layer="no_debt",
    guidance=AdapterGuidance(
        principle=(
            "Keep credentials out of tracked content. Verify each pinned download "
            "against its digest in the lock file. Remove every scanner match "
            "from tracked content because "
            "the scanner cannot tell a checksum from a credential."
        ),
        fixes=(
            "Remove the credential from tracked content and revoke or rotate it if exposed.",
            "Supply required credentials through a dedicated secret store or runtime interface.",
            "Delete a reported digest from tracked content.",
        ),
        refused=(
            "Encoding, splitting or renaming a credential to conceal it.",
            "Exempting a value or an entire file from the scanner.",
            "Declaring a reported digest public to excuse a finding.",
        ),
        limits=(
            'The scanner cannot tell a checksum from a credential and reports every match, '
            'including hexadecimal digests in tracked content.',
            'The scanner runs offline with credential validation disabled, so it does not '
            'prove that a match is a live credential.',
            'The check prints paths, so a credential in a filename is visible, but a finding '
            'never holds the value.',
            'Undecodable filename bytes can make a scanner path ambiguous. All matching '
            'paths are reported.',
        ),
    ),
    rules=CatalogRule.catalog((), "secret"),
)
