"""Build test keys from an ID and its file, and read probe evidence by ID."""
from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, Literal

if TYPE_CHECKING:
    from quality_gate.fails_first import _JudgedTest
    from quality_gate.probe_evidence import ProbeReport
    from quality_gate.run_state import Failure, Occurrence
    from quality_gate.test_results import Outcome, SuiteEvidence

__all__ = ()


def selection(files: Mapping[str, str], *, collector: str | None = None) -> list[Occurrence]:
    """Give each ID the key of a test that COLLECTOR, or else its own file, collects once."""
    from quality_gate.run_state import Occurrence

    return [Occurrence(name, source, collector or source) for name, source in files.items()]


def judged(name: str, file: str, kind: Literal["new", "altered"]) -> _JudgedTest:
    """Judge a test that its own file collects once."""
    from quality_gate.fails_first import _JudgedTest

    test, = selection({name: file})
    return _JudgedTest(test, kind)


def named[Value](rows: Mapping[Occurrence, Value]) -> dict[str, Value]:
    """Read rows by the ID of their test."""
    return {test.name: value for test, value in rows.items()}


def sources(tests: Iterable[Occurrence]) -> dict[str, str]:
    """Map the ID of each test to its defining file."""
    return {test.name: test.source for test in tests}


def report_sources(report: Path) -> dict[str, str]:
    """Map each ID in a written report to its defining file."""
    rows = json.loads(report.read_text(encoding="utf-8"))["tests"]
    return {name: source for (name, source, *_), *_ in rows}


def bare(failures: Iterable[Failure]) -> list[Failure]:
    """Keep the kind, name and owners of each failure."""
    from quality_gate.run_state import Failure

    return [Failure(*failure[:3]) for failure in failures]


def suite_evidence(
    files: Mapping[str, str], outcomes: Mapping[str, Outcome], errors: dict[str, str],
    definitions: Mapping[str, str],
) -> SuiteEvidence:
    """Build suite evidence in which each ID is collected once by its own file."""
    from quality_gate.test_results import SuiteEvidence

    keys = {
        test.name: test
        for test in selection({**dict.fromkeys([*outcomes, *definitions], "absent.py"), **files})
    }
    return SuiteEvidence(
        [keys[name] for name in files], {keys[name]: outcome for name, outcome in outcomes.items()}, errors,
        {keys[name]: definition for name, definition in definitions.items()},
    )


def named_evidence(evidence: SuiteEvidence) -> SimpleNamespace:
    """Read suite evidence by ID, with bare failures."""
    return SimpleNamespace(
        tests=sources(evidence.tests), outcomes=named(evidence.outcomes),
        definitions=named(evidence.definitions), assertions=named(evidence.assertions),
        failures={name: tuple(bare(rows)) for name, rows in named(evidence.failures).items()},
        collection_errors=evidence.collection_errors, input_missing=evidence.input_missing,
        collection_failures={
            name: tuple(bare(rows)) for name, rows in evidence.collection_failures.items()
        },
    )


def named_report(report: ProbeReport) -> dict[str, dict[str, Any]]:
    """Read a probe's report by ID, with bare failures."""
    return {
        "tests": dict(sources(row.test for row in report.tests)),
        "definitions": {row.test.name: row.definition for row in report.tests if row.definition is not None},
        "assertions": {row.test.name: row.assertions for row in report.tests if row.assertions is not None},
        "outcomes": {row.test.name: row.outcome for row in report.receipts},
        "failures": {row.test.name: bare(row.failures) for row in report.receipts if row.failures},
        "collection_errors": dict(report.collection_errors),
        "collection_failures": {name: bare(rows) for name, rows in report.collection_failures.items()},
    }
