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
from .files import Source, SourceLanguage
from .gate_result import CheckResult, CheckRun, measurement_payload
from .policy import GateError
from .runner import CheckDeadline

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
    executed: dict[str, dict[str, set[int]]] = field(default_factory=dict)

    def add_trace(self, measured: dict[str, dict[str, set[int]]]) -> None:
        """Union one suite's function line sets into the measured executions."""
        for path, functions in measured.items():
            target = self.executed[path]
            for function, line_set in functions.items():
                target.setdefault(function, set()).update(line_set)


def _unmeasured(content: bytes) -> str:
    first_line = Source.first_line(content).strip()
    interpreter = first_line if first_line.startswith("#!") else "no shebang"
    return f"no Bash trace ({interpreter})"


def _measure(
    context: AdapterContext, selected: list[str], requires: tuple[str, ...], driver: ShellMeasurement,
) -> _Measurements:
    CheckDeadline.mark("Bash trace attribution")
    result = _Measurements(executed={path: {} for path in selected})
    for name in requires:
        trace = context.evidence_dir.parent / name / shell_syntax.TRACE_LOG
        result.add_trace(_executed_lines(context.root, selected, trace))
    for path, functions in result.executed.items():
        content = (context.root / path).read_bytes()
        if functions:
            result.records.extend(driver(path, content, functions))
        else:
            result.unmeasured[path] = _unmeasured(content)
    return result


def _unsupported(run: CheckRun, reason: str) -> CheckResult:
    print(f"{run.prefix}: {reason}", file=sys.stderr)
    return run.measured("unsupported", reason=reason)


class _UnmeasuredFile(TypedDict):
    path: str
    reason: str


def _finish(run: CheckRun, measured: _Measurements, *, changed_only: bool) -> CheckResult:
    scores = crap.score(measured.records)
    report = dict(crap.report(scores.findings, None))
    unmeasured: list[_UnmeasuredFile] = []
    untraced: list[str] = []
    for path, reason in measured.unmeasured.items():
        print(f"{run.prefix}: {path}: not measured ({reason})", file=sys.stderr)
        unmeasured.append(_UnmeasuredFile(path=path, reason=reason))
        untraced.append(f"{path}: {reason}")
    report["unmeasured"] = unmeasured
    measurement = measurement_payload(report)
    if measured.records or changed_only:
        result = crap.judge_scores(run, scores, ("shell subjects", "shell subject"), measurement)
    else:
        result = _unsupported(run, "no shell subjects measured by Bash tracing")
        result.measurement = measurement
    if untraced:
        result.partial_evidence = {SourceLanguage.BASH: "; ".join(untraced)}
    return result


def run_shell_crap(context: AdapterContext, *, measure: ShellMeasurement) -> CheckResult:
    """Validate the test evidence and score only selected files with Bash traces."""
    _, run, selected, _names = adapter_selection(context)
    if failure := crap.instrumentation_failure(context, run, selected):
        return failure
    requires = context.check.required
    for name in requires:
        required = context.prior.get(name)
        if getattr(required, "outcome", None) != "pass":
            return _unsupported(run, f"coverage unreliable: {name} did not pass")
    try:
        measured = _measure(context, selected, requires, measure)
    except (GateError, OSError, KeyError, ValueError, RecursionError) as error:
        return run.failed(error)
    return _finish(run, measured, changed_only=context.changed_only)
