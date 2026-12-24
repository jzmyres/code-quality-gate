"""Inspect candidate snapshots using the pinned secret scanner."""
from __future__ import annotations

import os
import re
import shutil
import stat
import sys
from collections import defaultdict
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, replace
from functools import partial
from pathlib import Path
from typing import NamedTuple

from .guidance import AdapterGuidance
from .adapter_core import AdapterContext, AdapterDescriptor, ProfileRule, CatalogRule
from .files import Repository
from .gate_result import CheckResult, CheckRun, FindingDocument, ResultField
from .json_input import JsonObject, JsonValue
from .json_input import load_json as load_json
from .policy import (
    GateError,
    ParsedSpec,
    RATCHET_BUDGET_SECONDS,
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
type _OpenParent = Callable[[str], int]
type _ScanRun = Callable[[list[str]], RunResult]
type _ReportRun = Callable[[Iterable[str]], RunResult]


class _Coordinate(NamedTuple):
    """Identify one finding using its path, rule and physical range."""
    path: str
    rule: str
    start_line: int
    end_line: int
    start_column: int
    end_column: int


def _copy_input(destination: Path, relative: str, open_parent: _OpenParent) -> bool | None:
    """Capture a file without following links. Return whether the source was regular."""
    parent = open_parent(relative)
    name = Path(relative).name
    try:
        mode = os.stat(name, dir_fd=parent, follow_symlinks=False).st_mode
        if stat.S_ISDIR(mode):
            return None
        destination.parent.mkdir(parents=True, exist_ok=True)
        if stat.S_ISLNK(mode):
            destination.write_bytes(os.fsencode(os.readlink(name, dir_fd=parent)))
            return False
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


def _snapshot(
    root: Path, directory: Path, selected: Iterable[str], open_parent: _OpenParent,
) -> dict[str, bool]:
    paths = {}
    for relative in selected:
        parent = (root / relative).parent
        if parent.resolve() != parent:
            continue
        regular = _copy_input(directory / relative, relative, open_parent)
        if regular is not None:
            paths[relative] = regular
    return paths


def _scanner_argv(binary: Path) -> list[str]:
    return [
        str(binary), "dir", "--no-banner", "--no-color", "--redact=100",
        "--validation=false", "--unsafe-auto-load-config=false",
        "--gitleaks-ignore-path=/dev/null", "--ignore-gitleaks-allow",
    ]


@dataclass(frozen=True, kw_only=True)
class _ScannerExecution:
    """Supply guarded file access and scanner execution."""
    open_parent: _OpenParent
    run: _ScanRun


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


def _finding_coordinate(raw: JsonObject) -> _Coordinate:
    if not raw.keys() >= {_FILE, _RULE_ID, *_POSITION_FIELDS}:
        raise ValueError(_MISSING_METADATA)
    path, rule = _metadata(raw, _FILE, str), _metadata(raw, _RULE_ID, str)
    if not all((path, rule)):
        raise ValueError(_MISSING_METADATA)
    start_line, end_line, start_column, end_column = (
        _metadata(raw, name, int) for name in _POSITION_FIELDS
    )
    return _Coordinate(path, rule, start_line, end_line, start_column, end_column)


def _parse_finding(value: JsonValue) -> _Coordinate:
    if not isinstance(value, dict):
        raise ValueError(_MISSING_METADATA)
    return _finding_coordinate(value)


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


@dataclass(frozen=True, kw_only=True)
class _ScanCheckout:
    """Pair the source checkout with the directory used for its isolated scan snapshot."""
    root: Path
    directory: Path


def _scan_findings(
    directory: Path, paths: dict[str, bool], run_report: _ReportRun,
) -> tuple[RunResult, list[_Coordinate]]:
    findings: list[_Coordinate] = []
    reports_by_exit: dict[int, RunResult] = {}
    stashed: dict[str, bytes] = {}
    for name in sorted(_SCANNER_IGNORE_FILES & paths.keys()):
        target = directory / name
        stashed[name] = target.read_bytes()
        target.unlink()
    passes: list[tuple[str, ...]] = [(".",)]
    if stashed:
        passes.append(tuple(stashed))
    for targets in passes:
        child = run_report(targets)
        safe_child = replace(child, stdout=b"", stderr=b"", output_tail=b"", output_bytes=0)
        if child.execution != ExecutionOutcome.COMPLETED:
            return safe_child, findings
        findings.extend(_report(child))
        assert child.returncode is not None
        reports_by_exit[child.returncode] = safe_child
        for name, content in stashed.items():
            (directory / name).write_bytes(content)
        stashed.clear()
    return reports_by_exit.get(_FINDINGS_EXIT, safe_child), findings


def _scan(
    binary: Path,
    selected: Iterable[str],
    *,
    execution: _ScannerExecution,
    checkout: _ScanCheckout,
) -> _Scan:
    directory = checkout.directory
    paths = _snapshot(checkout.root, directory, selected, execution.open_parent)
    argv = [
        *_scanner_argv(binary), f"--exit-code={_FINDINGS_EXIT}",
        "--report-format=json", "--report-path=-",
    ]

    def run_report(targets: Iterable[str]) -> RunResult:
        return execution.run([*argv, "--", *targets])

    child, findings = _scan_findings(directory, paths, run_report)
    if child.execution != ExecutionOutcome.COMPLETED:
        return _Scan(child, [])
    names = _PathNames.of(paths)
    rule = f"{ADAPTER.name}/secret"
    rows: list[FindingDocument] = []
    for coordinate in findings:
        label = names.label(coordinate.path)
        print(
            f"Rule: {rule}\n{label}\nLine: {coordinate.start_line}"
            f"\nColumn: {coordinate.start_column}\nRuleID: {coordinate.rule}",
            file=sys.stderr,
        )
        rows.append({
            ResultField.SUBJECT: label, RULE_FIELD: rule, DIAGNOSTIC_CODE_FIELD: coordinate.rule,
            ResultField.LINE: coordinate.start_line, "column": coordinate.start_column,
            ResultField.BLOCKING: True,
        })
    return _Scan(child, rows)


def _secrets_spec(raw: RawTable, _root: Path, _path: Path, _key: str) -> ParsedSpec:
    return ParsedSpec(None, "secrets/1", ("static",))


def _secrets_result(check_run: CheckRun, scan: _Scan, budget: int) -> CheckResult:
    child = scan.child
    reason = child.error
    if child.execution == ExecutionOutcome.COMPLETED and scan.findings:
        reason = f"Betterleaks reported {len(scan.findings)} unresolved finding(s)"
    return check_run.result(
        "pass" if child.execution == ExecutionOutcome.COMPLETED and not scan.findings else "fail",
        execution=child.execution, reason=reason, diagnostics=child.diagnostics(),
        budget_seconds=budget, measurement={}, findings=scan.findings,
    )


def _run_secrets(context: AdapterContext) -> CheckResult:
    check_run = CheckRun(context.check, context.prefix)
    try:
        CheckDeadline.mark("verifying Betterleaks")
        binary = tool_binary("betterleaks").resolve(strict=True)
    except (OSError, UnsupportedError) as error:
        print(f"{context.prefix}: {error}", file=sys.stderr)
        return check_run.result("unsupported", execution=ExecutionOutcome.RUN_ERROR, reason=str(error))

    try:
        with Scratch.directory(prefix="qg-secrets-", dir=context.evidence_dir) as directory:
            CheckDeadline.mark("snapshot and scan of Git-selected files")
            scan_dir = Path(directory)
            budget = RATCHET_BUDGET_SECONDS
            root = context.root.resolve()
            selected = [entry.path for entry in Repository(root).entries() if not entry.gitlink]
            launch = partial(
                run, cwd=scan_dir, env={}, limits=RunLimits(budget_seconds=budget, capture_limit=None),
            )
            scan = _scan(
                binary,
                selected,
                execution=_ScannerExecution(
                    open_parent=Repository(root).open_parent, run=launch,
                ),
                checkout=_ScanCheckout(root=root, directory=scan_dir),
            )
            return _secrets_result(check_run, scan, budget)
    except (GateError, OSError, ValueError) as error:
        print(f"{context.prefix}: {error}", file=sys.stderr)
        return check_run.result(
            ExecutionOutcome.RUN_ERROR, execution=ExecutionOutcome.RUN_ERROR, reason=str(error),
            diagnostics=Diagnostics(error=str(error)),
        )


ADAPTER = AdapterDescriptor(
    "secrets",
    (),
    _secrets_spec,
    _run_secrets,
    runs_suite=False,
    judges_tests=True,
    judges_non_code=True,
    measures="tree",
    profile_rule=ProfileRule(required=True, coverage_priority=18, repository_wide=True),
    layer="no_debt",
    guidance=AdapterGuidance(
        principle=(
            "Keep credentials out of tracked content. A repository does not track checksums, because "
            "the scanner cannot tell a checksum from a credential; without them no checksum raises a "
            "false alarm and the check needs no exemption that could hide a real credential."
        ),
        fixes=(
            "Remove the credential from tracked content and revoke or rotate it if exposed.",
            "Supply required credentials through a dedicated secret store or runtime interface.",
            "Delete a reported digest from tracked content.",
        ),
        refused=(
            "Encoding, splitting or renaming a credential to conceal it.",
            "Exempting a value or an entire file from the scanner.",
            "Tracking checksums or declaring a digest as public to excuse a finding.",
        ),
    ),
    rules=CatalogRule.catalog((), "secret"),
)
