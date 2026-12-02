"""Validate native pytest collection and phase receipts before consuming coverage."""
from __future__ import annotations

import hashlib
import io
import json
import math
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from xml.etree import ElementTree

from .coverage_tool import import_coverage
from .files import read_regular
from .gate_result import CoverageEvidence
from .json_input import array, load_json, mapping
from .test_results import Outcome, TestRecord

REPORT_NAME = "pytest.json"
_SETUP = "setup"
_TEARDOWN = "teardown"
_PHASES = (_SETUP, "call", _TEARDOWN)


def context_node(context: str) -> str:
    """Read the node ID from a coverage context, including IDs containing separators."""
    if not context:
        return ""
    node, separator, phase = context.rpartition("|")
    if not separator or not node or phase not in (_SETUP, "run", _TEARDOWN):
        raise ValueError("unsupported coverage context")
    return node


def _strings(value: object, field: str) -> list[str]:
    result: list[str] = []
    for entry in array(value, field):
        if not isinstance(entry, str) or not entry:
            raise ValueError(f"{field}: expected a nonempty string")
        result.append(entry)
    if len(set(result)) != len(result):
        raise ValueError(f"{field}: duplicate IDs")
    return result


@dataclass(frozen=True)
class _Phase:
    phase: str
    outcome: Outcome
    duration: float
    xfail: bool
    failure: str | None


def _phase(value: object) -> _Phase:
    row = mapping(value, "test phase")
    phase, outcome = row["phase"], Outcome(str(row["outcome"]))
    if phase not in _PHASES or outcome not in (Outcome.PASSED, Outcome.FAILED, Outcome.SKIPPED):
        raise ValueError(f"invalid phase or outcome: {phase!r}, {outcome!r}")
    duration, xfail, failure = row["duration_seconds"], row["xfail"], row["failure"]
    if (
        not isinstance(duration, (int, float)) or isinstance(duration, bool)
        or not math.isfinite(duration) or duration < 0
    ):
        raise ValueError("invalid pytest phase duration")
    if type(xfail) is not bool or (failure is not None and not isinstance(failure, str)):
        raise ValueError("invalid pytest phase status")
    return _Phase(str(phase), outcome, duration, xfail, failure)


def _outcome(phases: list[_Phase]) -> Outcome:
    failures = {phase.phase for phase in phases if phase.outcome == Outcome.FAILED}
    if failures - {"call"}:
        return Outcome.ERRORED
    if failures:
        return Outcome.FAILED
    if any(phase.outcome == Outcome.SKIPPED or phase.xfail for phase in phases):
        return Outcome.SKIPPED
    return Outcome.PASSED


def _record(node: str, position: int, value: object) -> TestRecord:
    phases = [_phase(row) for row in array(value, node)]
    names = _PHASES if phases and phases[0].outcome == Outcome.PASSED else (_SETUP, _TEARDOWN)
    if tuple(row.phase for row in phases) != names:
        raise ValueError(f"{node}: incomplete or duplicate pytest phases")
    outcome = _outcome(phases)
    details = "\n".join(row.failure for row in phases if row.failure)
    return TestRecord(node, outcome, sum(row.duration for row in phases), details, outcome, position)


@dataclass(frozen=True)
class PytestEvidence:
    """The full collection, observed phases and portable outcomes of one pytest session."""

    selected: list[str]
    deselected: list[str]
    records: list[TestRecord]
    paths: dict[str, str]
    reads: dict[str, list[str]]
    subprocesses: list[str]


def _read(path: Path) -> dict[str, object]:
    content = read_regular(path.parent, path.name)
    if content is None:
        raise ValueError(f"{path.name}: expected a regular evidence file")
    return mapping(load_json(content.decode("utf-8")), path.name)


def read_pytest_evidence(path: Path, *, complete: bool) -> PytestEvidence:
    """Reject inconsistent reports and require every selected case on a successful command."""
    document = _read(path)
    if document["schema"] != 1:
        raise ValueError("unknown pytest evidence schema")
    selected = _strings(document["selected"], "selected")
    deselected = _strings(document["deselected"], "deselected")
    if set(selected).intersection(deselected):
        raise ValueError("pytest selected and deselected sets overlap")
    observed = mapping(document["phases"], "phases")
    missing = set(selected) - observed.keys()
    if observed.keys() - set(selected):
        raise ValueError("pytest reported cases outside its selection")
    if complete and missing:
        raise ValueError(f"pytest did not report selected cases: {', '.join(sorted(missing)[:5])}")
    records = [
        _record(node, index, observed[node]) for index, node in enumerate(selected) if node in observed
    ]
    paths = mapping(document["paths"], "test paths")
    if paths.keys() != set(selected).union(deselected) or not all(
        isinstance(path, str) for path in paths.values()
    ):
        raise ValueError("pytest test paths differ from the collection")
    reads, subprocesses = _audit_data(document)
    files = {node: str(path) for node, path in paths.items()}
    return PytestEvidence(selected, deselected, records, files, reads, subprocesses)


def _audit_data(document: dict[str, object]) -> tuple[dict[str, list[str]], list[str]]:
    reads = {key: _strings(value, "read paths") for key, value in mapping(document["reads"], "reads").items()}
    subprocesses: list[str] = []
    for context in array(document["subprocesses"], "subprocesses"):
        if not isinstance(context, str):
            raise ValueError("invalid subprocess context")
        subprocesses.append(context)
    return reads, subprocesses


def merge_child_reads(report: Path, datasets: Iterable[Path]) -> None:
    """Combine read receipts only for the coverage processes registered by the gate."""
    document = _read(report)
    reads, subprocesses = _audit_data(document)
    combined = {context: set(paths) for context, paths in reads.items()}
    for dataset in datasets:
        child = dataset.with_name(dataset.name + ".reads.json")
        if not child.is_file():
            continue
        extra, processes = _audit_data(_read(child))
        for context, paths in extra.items():
            combined.setdefault(context, set()).update(paths)
        subprocesses.extend(processes)
    document["reads"] = {context: sorted(paths) for context, paths in combined.items()}
    document["subprocesses"] = sorted(set(subprocesses))
    report.write_text(json.dumps(document, sort_keys=True), encoding="utf-8")


def _junit(native: PytestEvidence) -> bytes:
    suite = ElementTree.Element("testsuite", name="pytest", tests=str(len(native.records)))
    for record in native.records:
        case = ElementTree.SubElement(suite, "testcase", name=record.name, time=str(record.duration))
        if record.outcome == Outcome.SKIPPED:
            ElementTree.SubElement(case, "skipped")
    stream = io.BytesIO()
    ElementTree.ElementTree(suite).write(stream, encoding="utf-8", xml_declaration=True)
    return stream.getvalue()


def _file_hashes(root: Path, paths: set[str]) -> dict[str, str]:
    hashes = {}
    for name in sorted(paths):
        content = read_regular(root, name)
        if content is not None:
            hashes[name] = hashlib.sha256(content).hexdigest()
    return hashes


def _source_names(root: Path, database: Path) -> set[str]:
    coverage = import_coverage()
    dataset = coverage.CoverageData(str(database))
    dataset.read()
    if not dataset.has_arcs():
        raise ValueError("coverage export requires a branch dataset")
    return {
        path.relative_to(root).as_posix()
        for name in dataset.measured_files()
        if (path := Path(name)).is_relative_to(root)
    }


def export_members(
    evidence: CoverageEvidence, root: Path, report: Path, tracked: set[str],
) -> dict[str, bytes | Path]:
    """Collect the files and hashes that describe a completed native pytest session."""
    native = read_pytest_evidence(report, complete=True)
    reads = {name for paths in native.reads.values() for name in paths}
    files = _source_names(root, evidence.path)
    metadata = {
        "source_root": str(root),
        "source_hashes": _file_hashes(root, files & tracked),
        "read_hashes": _file_hashes(root, reads & tracked),
        "unbound_reads": sorted(name for name in reads - tracked if (root / name).exists()),
    }
    return {
        ".coverage": evidence.path,
        "coverage.ini": evidence.settings.encode("utf-8"),
        REPORT_NAME: report,
        "junit.xml": _junit(native),
        "sources.json": (json.dumps(metadata, sort_keys=True) + "\n").encode("utf-8"),
    }
