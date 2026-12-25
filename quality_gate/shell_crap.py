"""Read shell functions and the Bash trace evidence of the required test check."""
from __future__ import annotations

import os
import re
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path

from . import shell_syntax
from .adapter_core import AdapterContext, Measurement as Subject
from .crap_evidence import CrapFacts, CrapUnmeasured
from .files import Source
from .runner import CheckDeadline

_TRACE_LINE = re.compile(rb"^\++qg\t([^\t]*)\t([^\t]*)\t([^\t]*)\t([^\t]+)\t([1-9][0-9]*)\t([^\t]*)\t")

type ShellMeasurement = Callable[[str, bytes, dict[str, set[int]]], list[Subject]]


def _trace_path(start: bytes, cwd: bytes, command: bytes, source: bytes) -> Path:
    """Resolve the main script against the directory from which Bash was started."""
    directory = start if command == source else cwd
    return (Path(os.fsdecode(directory)) / os.fsdecode(source)).resolve()


def _trace_rows(traces: Iterable[Path]) -> Iterator[bytes]:
    for trace in traces:
        with trace.open("rb") as rows:
            yield from rows


def _executed_lines(
    root: Path, paths: list[str], traces: Iterable[Path],
) -> dict[str, dict[str, set[int]]]:
    executed: dict[Path, dict[str, set[int]]] = {}
    selected = {path: executed.setdefault((root / path).resolve(), {}) for path in paths}
    cached: dict[tuple[bytes, bytes, bytes, bytes], dict[str, set[int]] | None] = {}
    for row in _trace_rows(traces):
        if match := _TRACE_LINE.match(row):
            start, cwd, command, source, line, function = match.groups()
            key = (start, cwd, command, source)
            if key not in cached:
                cached[key] = executed.get(_trace_path(*key))
            if (by_function := cached[key]) is not None:
                by_function.setdefault(os.fsdecode(function), set()).add(int(line))
    return selected


def _unmeasured(content: bytes) -> str:
    first_line = Source.first_line(content).strip()
    interpreter = first_line if first_line.startswith("#!") else "no shebang"
    return f"no Bash trace ({interpreter})"


def measure_crap(
    context: AdapterContext, selected: list[str], *, measure: ShellMeasurement,
) -> CrapFacts:
    """Report the shell functions and files against the Bash traces from the required suites."""
    CheckDeadline.mark("Bash trace attribution")
    traces = [
        context.evidence_dir.parent / name / shell_syntax.TRACE_LOG for name in context.check.required
    ]
    records: list[Subject] = []
    unmeasured: list[CrapUnmeasured] = []
    for path, lines in _executed_lines(context.root, selected, traces).items():
        content = (context.root / path).read_bytes()
        if lines:
            records.extend(measure(path, content, lines))
        else:
            unmeasured.append(CrapUnmeasured(path, _unmeasured(content)))
    return CrapFacts(records, unmeasured_files=tuple(unmeasured))
