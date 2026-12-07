"""Score shell subjects against the Bash trace from the required test check."""
from __future__ import annotations

import os
import re
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TypedDict

from . import crap, policy, shell_syntax
from .adapter_core import (
    Measurement,
    AdapterContext,
    AdapterDescriptor,
    ProfileRule,
    adapter_selection,
    deferred_measurement,
)
from .files import bounded_shebang
from .gate_result import (
    measurement_payload,
    MAP_CRAP_FIELDS,
    CheckResult,
    CrapRecord,
    RatchetEvidence,
    finish_crap_ratchet,
    ratchet_error,
    ratchet_result,
    tail_diagnostics,
)
from .languages import ShellCrapSpec
from .policy import GateError, ParsedSpec, RawTable, SubjectPathRule
from .runner import mark_step

_METRIC = crap.CrapMetric(spec_type=ShellCrapSpec, version="shell-xtrace/1")
_TRACE_LINE = re.compile(rb"^\++qg\t([^\t]*)\t([^\t]*)\t([^\t]*)\t([^\t]+)\t([1-9][0-9]*)\t")

type CrapDriver = Callable[[str, bytes, set[int]], list[Measurement]]


def _parse_spec(raw: RawTable, root: Path, path: Path, full_key: str) -> ParsedSpec:
    """Validate the prerequisite, score threshold and optional baseline."""
    return crap.crap_spec(raw, root, path, full_key, metric=_METRIC)


def _trace_path(start: bytes, cwd: bytes, command: bytes, source: bytes) -> Path:
    """Resolve the main script against the directory from which Bash was started."""
    directory = start if command == source else cwd
    return (Path(os.fsdecode(directory)) / os.fsdecode(source)).resolve()


def _executed_lines(root: Path, paths: list[str], trace: Path) -> dict[str, set[int]]:
    executed: dict[Path, set[int]] = {}
    selected = {path: executed.setdefault((root / path).resolve(), set()) for path in paths}
    cached: dict[tuple[bytes, bytes, bytes, bytes], set[int] | None] = {}
    with trace.open("rb") as rows:
        for row in rows:
            if match := _TRACE_LINE.match(row):
                start, cwd, command, source, line = match.groups()
                key = (start, cwd, command, source)
                if key not in cached:
                    cached[key] = executed.get(_trace_path(*key))
                if (lines := cached[key]) is not None:
                    lines.add(int(line))
    return selected


@dataclass
class _Measurements:
    records: list[Measurement] = field(default_factory=list)
    unmeasured: dict[str, str] = field(default_factory=dict)


def _unmeasured(content: bytes) -> str:
    first_line = bounded_shebang(content).strip()
    interpreter = first_line if first_line.startswith("#!") else "no shebang"
    return f"no Bash trace ({interpreter})"


def _measure(
    context: AdapterContext, selected: list[str], requires: str, driver: CrapDriver,
) -> _Measurements:
    mark_step("Bash trace attribution")
    trace = context.evidence_dir.parent / requires / shell_syntax.TRACE_LOG
    executed = _executed_lines(context.root, selected, trace)
    result = _Measurements()
    for path, lines in executed.items():
        content = (context.root / path).read_bytes()
        if lines:
            result.records.extend(driver(path, content, lines))
        else:
            result.unmeasured[path] = _unmeasured(content)
    return result


def _unsupported(context: AdapterContext, start: float, reason: str) -> CheckResult:
    print(f"{context.prefix}: {reason}", file=sys.stderr)
    return ratchet_result(context.check, start, "unsupported", evidence=RatchetEvidence(reason=reason))


class _UnmeasuredFile(TypedDict):
    path: str
    reason: str


def _unmeasured_files(context: AdapterContext, unmeasured: dict[str, str]) -> list[_UnmeasuredFile]:
    rows = []
    for path, reason in unmeasured.items():
        print(f"{context.prefix}: {path}: not measured ({reason})", file=sys.stderr)
        rows.append(_UnmeasuredFile(path=path, reason=reason))
    return rows


def _finish(
    context: AdapterContext, start: float, selected: list[str], measured: _Measurements,
) -> CheckResult:
    scores = crap.score(measured.records)
    report = dict(crap.report(scores.findings, None))
    report["unmeasured"] = _unmeasured_files(context, measured.unmeasured)
    if scores.failures:
        for message in scores.failures:
            print(f"{context.prefix}: {message}", file=sys.stderr)
        diagnostics = tail_diagnostics(scores.failures, argv=None, exit_code=1)
        return ratchet_result(context.check, start, "fail", evidence=RatchetEvidence(
            measurement=measurement_payload(report), diagnostics=diagnostics, reason=diagnostics.output_tail,
        ))
    if not measured.records:
        result = _unsupported(context, start, "no shell subjects measured by Bash tracing")
        result.measurement = measurement_payload(report)
        return result
    traced = sorted(set(selected).difference(measured.unmeasured))
    return finish_crap_ratchet(context.check, context.prefix, start, record=CrapRecord(
        findings=scores.findings,
        domain_for=lambda entries: crap.named_subject_domain(context.inventory_files, traced, entries),
        nouns=("shell subjects", "shell subject"), measurement=measurement_payload(report),
    ))


def _run_shell_crap(context: AdapterContext) -> CheckResult:
    """Validate the test evidence and score only selected files with Bash traces."""
    measure: CrapDriver = deferred_measurement(context.language_drivers, "crap", "bash")
    spec, start, selected, _names = adapter_selection(context)
    assert isinstance(spec, ShellCrapSpec)
    if failure := crap.instrumentation_failure(context, start, selected, spec.requires):
        return failure
    required = context.prior.get(spec.requires)
    if required is None or required.outcome != "pass":
        return _unsupported(context, start, f"coverage unreliable: {spec.requires} did not pass")
    try:
        measured = _measure(context, selected, spec.requires, measure)
    except (GateError, OSError, KeyError, ValueError, RecursionError) as error:
        return ratchet_error(context.check, start, context.prefix, error)
    return _finish(context, start, selected, measured)



ADAPTER = AdapterDescriptor(
    "shell_crap",
    ("requires", "threshold", "baseline"),
    _parse_spec,
    _run_shell_crap,
    location_coverage="complete",
    display=crap.display,
    requires_adapter="tests",
    requires_suite_coverage="bash",
    runs_suite=True,
    measures="tree",
    profile_rule=ProfileRule(
        6, "crap", "bash", required=True, coverage_priority=19,
        threshold_reason="owner 2026-11-14: CRAP at most 6, with no baselines",
    ),
    layer=policy.DETAIL_LAYER,
    map_fields=MAP_CRAP_FIELDS,
    subject_path_rule=SubjectPathRule.EXISTING_FILE_PREFIX,
    reports_function_measurements=True,
)
