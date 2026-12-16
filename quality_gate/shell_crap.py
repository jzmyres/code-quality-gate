"""Score shell subjects against the Bash trace from the required test check."""
from __future__ import annotations

import os
import re
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TypedDict

from . import crap, shell_syntax
from .adapter_core import (
    Measurement as Subject,
    AdapterContext,
    adapter_selection,
)
from .files import bounded_shebang
from .gate_result import (
    measurement_payload,
    CheckResult,
    CrapRecord,
    Measurement,
    RatchetEvidence,
    finish_crap_ratchet,
    ratchet_error,
    ratchet_result,
    tail_diagnostics,
)
from .languages import BASH, CrapSpec
from .policy import GateError
from .runner import mark_step

_TRACE_LINE = re.compile(rb"^\++qg\t([^\t]*)\t([^\t]*)\t([^\t]*)\t([^\t]+)\t([1-9][0-9]*)\t([^\t]*)\t")

type ShellMeasurement = Callable[[str, bytes, dict[str, set[int]]], list[Subject]]


def _trace_path(start: bytes, cwd: bytes, command: bytes, source: bytes) -> Path:
    """Resolve the main script against the directory from which Bash was started."""
    directory = start if command == source else cwd
    return (Path(os.fsdecode(directory)) / os.fsdecode(source)).resolve()


def _executed_lines(root: Path, paths: list[str], trace: Path) -> dict[str, dict[str, set[int]]]:
    executed: dict[Path, dict[str, set[int]]] = {}
    selected = {path: executed.setdefault((root / path).resolve(), {}) for path in paths}
    cached: dict[tuple[bytes, bytes, bytes, bytes], dict[str, set[int]] | None] = {}
    with trace.open("rb") as rows:
        for row in rows:
            if match := _TRACE_LINE.match(row):
                start, cwd, command, source, line, function = match.groups()
                key = (start, cwd, command, source)
                if key not in cached:
                    cached[key] = executed.get(_trace_path(*key))
                if (by_function := cached[key]) is not None:
                    by_function.setdefault(os.fsdecode(function), set()).add(int(line))
    return selected


@dataclass
class _Measurements:
    records: list[Subject] = field(default_factory=list)
    unmeasured: dict[str, str] = field(default_factory=dict)


def _unmeasured(content: bytes) -> str:
    first_line = bounded_shebang(content).strip()
    interpreter = first_line if first_line.startswith("#!") else "no shebang"
    return f"no Bash trace ({interpreter})"


def _measure(
    context: AdapterContext, selected: list[str], requires: str, driver: ShellMeasurement,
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
    measurement = measurement_payload(report)
    if measured.records or context.changed_only:
        result = _verdict(context, start, scores, measurement)
    else:
        result = _unsupported(context, start, "no shell subjects measured by Bash tracing")
        result.measurement = measurement
    if measured.unmeasured:
        untraced = (f"{path}: {reason}" for path, reason in measured.unmeasured.items())
        result.partial_evidence = {BASH: "; ".join(untraced)}
    return result


def _verdict(
    context: AdapterContext, start: float, scores: crap.Scores, measurement: Measurement,
) -> CheckResult:
    if scores.failures:
        for message in scores.failures:
            print(f"{context.prefix}: {message}", file=sys.stderr)
        diagnostics = tail_diagnostics(scores.failures, argv=None, exit_code=1)
        return ratchet_result(context.check, start, "fail", evidence=RatchetEvidence(
            measurement=measurement, diagnostics=diagnostics, reason=diagnostics.output_tail,
        ))
    return finish_crap_ratchet(context.check, context.prefix, start, record=CrapRecord(
        findings=scores.findings,
        nouns=("shell subjects", "shell subject"), measurement=measurement,
    ))


def run_shell_crap(context: AdapterContext, *, measure: ShellMeasurement) -> CheckResult:
    """Validate the test evidence and score only selected files with Bash traces."""
    spec, start, selected, _names = adapter_selection(context)
    assert isinstance(spec, CrapSpec)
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
