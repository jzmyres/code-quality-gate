"""Shard an ERT suite and collect Edebug definition coverage."""
from __future__ import annotations

import json
import os
import re
import sys
import tempfile
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from itertools import zip_longest
from pathlib import Path
from typing import NotRequired, TypedDict, TypeGuard

from quality_gate import lint, resources, test_results
from quality_gate.adapter_core import (
    AdapterContext,
    deferred_suite_translation,
)
from quality_gate.adapter_core import ElispTestsSpec as ElispTestsSpec
from quality_gate.elisp_shards import lisp_string as lisp_string
from quality_gate.elisp_shards import STAGE_FILENAME, selected_worker_count, stage_worker
from quality_gate.files import MeasurementUnavailableError, select_files
from quality_gate.gate_result import (
    CheckResult,
    EdebugDefinition,
    TestEvidence,
    TimedCheck,
    check_result,
    finish_test_result,
    tests_result,
)
from quality_gate.json_input import JsonObject, load_json
from quality_gate.languages import MutationRunner, MutationSuite
from quality_gate.policy import (
    AdapterSpec,
    CheckDef,
    GateError,
    RawTable,
    UsageError,
    string,
)
from quality_gate.run_state import RunState, read_result
from quality_gate.runner import (
    COMPLETED,
    EXECUTION_OUTCOMES,
    Diagnostics,
    RunLimits,
    RunResult,
    default_workers,
    emacs_scratch_command,
    execution_outcome,
    mark_step,
    temporary_directory,
)
from quality_gate.runner import (
    run as run,
)
from quality_gate.test_results import (
    finish_temporary,
    read_cleanup_errors,
    remove_temporary_directory,
    temporary_test_directory,
)

EMACS = "emacs"
BATCH_PREFIX = (EMACS, "-Q", "--batch")
ELISP_MINIMUM_VERSION = "30.1"
_VERSION_TEXT_LIMIT = 128
_ERT_SKIPPED = "ert-test-skipped"
_EXECUTION_ERROR = next(outcome.name for outcome in EXECUTION_OUTCOMES.values() if outcome.error)
_ERT_OUTCOMES = {
    "ert-test-passed": (test_results.Outcome.PASSED, test_results.Outcome.FAILED),
    "ert-test-failed": (test_results.Outcome.PASSED, test_results.Outcome.FAILED),
    _ERT_SKIPPED: (test_results.Outcome.SKIPPED, test_results.Outcome.SKIPPED),
    "ert-test-quit": (test_results.Outcome.NOT_RUN, test_results.Outcome.ERRORED),
    "ert-test-aborted-with-non-local-exit": (test_results.Outcome.NOT_RUN, test_results.Outcome.ERRORED),
}


def _numeric_version(version: str) -> bool:
    """Bound total parsing work and each integer conversion independently of Python's limit."""
    return (len(version) <= _VERSION_TEXT_LIMIT
            and re.fullmatch(r"[0-9]{1,9}(?:\.[0-9]{1,9})+", version) is not None)


def _version_excerpt(version: str) -> str:
    return version[:_VERSION_TEXT_LIMIT] + ("..." if len(version) > _VERSION_TEXT_LIMIT else "")


def _version_probe_reason(child: RunResult) -> str | None:
    if child.execution != COMPLETED or child.returncode != 0:
        shown = _version_excerpt(child.error or child.combined_text)
        return (f"expected Emacs command {child.argv[0]!r} to report its version, got "
                f"exit {child.returncode}, execution {child.execution}: {shown}")
    if child.output_truncated or len(child.combined_text) > _VERSION_TEXT_LIMIT:
        shown = _version_excerpt(child.combined_text)
        return (f"expected complete Emacs version output of at most {_VERSION_TEXT_LIMIT} characters "
                f"from command {child.argv[0]!r}, got {shown!r}")
    return None


def version_reason(child: RunResult, minimum: str) -> str | None:
    """Explain why an Emacs version probe failed or failed to establish the minimum version."""
    failure = _version_probe_reason(child)
    if failure is not None:
        return failure
    version = child.combined_text.strip()
    if not _numeric_version(version):
        shown = _version_excerpt(version)
        return (f"expected a numeric Emacs version from command {child.argv[0]!r}, got {shown!r}; "
                f"minimum required is {minimum}")
    if tuple(map(int, version.split("."))) < tuple(map(int, minimum.split("."))):
        return f"found Emacs {version}; minimum required is Emacs {minimum}"
    return None


def probe_version(context: AdapterContext) -> tuple[str | None, CheckResult | None]:
    """Return the accepted Emacs version or a preflight failure before loading measured code."""
    start = time.monotonic()
    descriptor = context.check.descriptor
    assert descriptor is not None
    budget = descriptor.budget_seconds(context.check.spec)
    mark_step("Emacs version check")
    child = run([*BATCH_PREFIX, "--eval", "(princ emacs-version)"],
                cwd=context.root, limits=RunLimits(budget_seconds=budget))
    reason = version_reason(child, ELISP_MINIMUM_VERSION)
    if reason is None:
        return child.combined_text.strip(), None
    print(f"{context.prefix}: {reason}", file=sys.stderr)
    outcome = "fail" if execution_outcome(child.execution).budget else "unsupported"
    return None, check_result(context.check, start, outcome, execution=child.execution,
                              budget_seconds=budget, reason=reason, diagnostics=child.diagnostics())


def validate_report_version[Value](document: Value, version: str) -> None:
    """Reject a child report whose interpreter version does not match the parent probe."""
    if isinstance(document, dict) and "emacs_version" in document:
        reported = document["emacs_version"]
        if reported != version:
            shown = _version_excerpt(reported if isinstance(reported, str) else repr(reported))
            raise ValueError(f"Emacs version {version} from preflight, got {shown!r}")


def parse_spec(raw: RawTable, root: Path | None, path: Path, key: str) -> ElispTestsSpec:
    """Validate the ERT suite and its load settings against the configured source root."""
    suite = string(raw, "suite", path, f"{key}.suite")
    lint.validate_relative_path(root, suite, path, f"{key}.suite", Path.is_file)
    return ElispTestsSpec(suite, *lint.common_spec(raw, root, path, key))


_ERT_SUMMARY = re.compile(
    r"^Ran ([0-9]+) tests?, [0-9]+ results? as expected, ([0-9]+) unexpected"
    r"(?:, ([0-9]+) skipped)?",
    re.MULTILINE,
)


def _ert_mutation_reason(result: RunResult, _remaining: float) -> str | None:
    """Name why an ERT run is not mutation evidence, or None when it is."""
    summaries = _ERT_SUMMARY.findall(result.combined_text)
    if not summaries:
        return "pattern did not match: no ERT summary in test output"
    total_text, unexpected_text, skipped_text = summaries[-1]
    total, unexpected = int(total_text), int(unexpected_text)
    skipped = int(skipped_text) if skipped_text else 0
    if total - skipped <= 0:
        return f"{skipped} of {total} tests skipped"
    if int(unexpected > 0) != result.returncode:
        return (
            f"exit status {result.returncode} disagrees with unexpected count {unexpected}"
        )
    return None


def _mutation_suite(spec: ElispTestsSpec) -> MutationSuite:
    """Build the batch ERT command a mutation copy runs for one required suite."""
    load_path = tuple(argument for path in spec.load_path for argument in ("-L", path))
    return MutationSuite(
        (*BATCH_PREFIX, *load_path, "-l", spec.suite, "-f", "ert-run-tests-batch-and-exit"),
        (spec.suite,), failure_exit=1, verify=_ert_mutation_reason,
    )


def required_mutation_suite(_context: AdapterContext, check: CheckDef) -> MutationSuite | None:
    """Build the ERT command when a mutation check requires this test adapter."""
    return _mutation_suite(check.spec) if isinstance(check.spec, ElispTestsSpec) else None


MUTATION_RUNNER = MutationRunner(
    required_suite=required_mutation_suite,
    required_message="Emacs Lisp mutation requires a tests check with a lisp runner",
)


def _command(spec: ElispTestsSpec, root: Path, files: list[str], stage: Path, result: Path) -> list[str]:
    directories = [item for directory in spec.load_path for item in ("-L", directory)]
    paths = " ".join(lisp_string(name) for name in files)
    form = (f"(qg-elisp-child--run {lisp_string(str(root) + os.sep)} '({paths}) "
            f"{lisp_string(spec.suite)} {lisp_string(str(result))})")
    return [*BATCH_PREFIX, *directories, "-l", str(stage), "--eval", form]


class _ErtResult(TypedDict):
    """Preserve the occurrence identity, native state and timing reported for one ERT case."""
    position: int
    id: str
    outcome: str
    expected: bool
    duration_seconds: int | float
    cpu_seconds: NotRequired[int | float]
    file: str | None
    worker_pid: int
    started_at: int | float
    ended_at: int | float
    condition: NotRequired[str]
    assertions: int


class _ErtReport(TypedDict):
    emacs_version: str
    selected: int
    passed: int
    failed: int
    skipped: int
    selected_ids: list[str]
    test_results: list[_ErtResult]
    definitions: list[EdebugDefinition]


type ErtTranslator = Callable[[list[_ErtResult]], list[test_results.TestRecord]]


def ert_records(rows: list[_ErtResult]) -> list[test_results.TestRecord]:
    """Translate native ERT outcomes and timing into the common test evidence model."""
    return [_ert_record(row) for row in rows]


@dataclass(frozen=True)
class _Shards:
    spec: ElispTestsSpec
    root: Path
    selected: list[str]
    directory: Path
    temporary: Path
    translate: ErtTranslator = ert_records
    only: str | None = None

    @property
    def ready(self) -> Path:
        return self.directory / "workers.json"

    def workdir(self, index: int) -> Path:
        return self.directory / f"child-{index}"

    def command(self, index: int) -> list[str]:
        workdir = self.workdir(index)
        return _command(
            self.spec, self.root, self.selected, workdir / STAGE_FILENAME, RunState(workdir).result,
        )

def _run_shards(shards: _Shards, limit: int) -> RunResult:
    argv = [sys.executable, "-I", str(Path(__file__).with_name("elisp_shards.py"))]
    commands = [
        emacs_scratch_command(tuple(shards.command(index)), shards.workdir(index))
        for index in range(limit)
    ]
    request = [str(shards.directory), str(shards.temporary), commands, shards.only]
    return run(argv, cwd=shards.root, stdin=json.dumps(request).encode("utf-8"),
               limits=RunLimits(budget_seconds=shards.spec.budget_seconds))


def _count[Value](value: Value) -> TypeGuard[int]:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _definition_shape[Value](item: Value) -> TypeGuard[JsonObject]:
    return isinstance(item, dict) and set(item) == {
        "symbol", "file", "position", "stop_points", "reached", "entered",
    }


def _definition_names(item: JsonObject) -> bool:
    return isinstance(item["symbol"], str) and isinstance(item["file"], str) and bool(item["file"])


def _definition_file(item: JsonObject, selected: list[str]) -> bool:
    file = item["file"]
    assert isinstance(file, str)
    filename = Path(file)
    if filename.is_absolute() or ".." in filename.parts:
        return False
    return file in selected


def _definition_counts(item: JsonObject) -> bool:
    position, stop_points, reached = item["position"], item["stop_points"], item["reached"]
    return (_count(position) and _count(stop_points) and _count(reached)
            and position > 0 and reached <= stop_points and isinstance(item["entered"], bool))


def _definition[Value](item: Value, selected: list[str]) -> bool:
    return (_definition_shape(item) and _definition_names(item)
            and _definition_file(item, selected) and _definition_counts(item))


def _validate_shape[Value](document: Value) -> TypeGuard[JsonObject]:
    if not isinstance(document, dict):
        raise ValueError("a JSON object")
    keys = {
        "emacs_version", "selected", "passed", "failed", "skipped", "selected_ids",
        "test_results", "definitions",
    }
    if set(document) != keys:
        raise ValueError(f"keys {sorted(keys)}, got {sorted(document)}")
    return True


def _validate_counts(document: JsonObject) -> None:
    if not all(_count(document[key]) for key in ("selected", "passed", "failed", "skipped")):
        raise ValueError("non-negative integer test counts")


def _result_keys[Value](row: Value, label: str) -> TypeGuard[JsonObject]:
    keys = {
        "position", "id", "outcome", "expected", "duration_seconds", "file",
        "worker_pid", "started_at", "ended_at",
    }
    if not isinstance(row, dict) or type(row.get("expected")) is not bool:
        raise ValueError(f"{label}: expected a result row with boolean expectedness")
    if not row["expected"]:
        keys.add("condition")
    keys.add("assertions")
    if set(row) - {"cpu_seconds"} != keys:
        raise ValueError(
            f"{label}: expected result keys {sorted(keys)} with optional cpu_seconds, got {sorted(row)}"
        )
    return True


def _result_duration[Value](duration: Value) -> bool:
    return (isinstance(duration, (int, float)) and type(duration) in (int, float)
            and 0 <= duration <= sys.float_info.max)


def _validate_result_times[Value](row: Mapping[str, Value], label: str) -> None:
    if not _result_duration(row["duration_seconds"]):
        raise ValueError(f"{label}: invalid duration {row['duration_seconds']!r}")
    if not _result_duration(row.get("cpu_seconds", 0)):
        raise ValueError(f"{label}: invalid CPU time {row['cpu_seconds']!r}")
    if not _count(row["assertions"]):
        raise ValueError(f"{label}: invalid executed assertion count {row['assertions']!r}")


def _validate_unexpected_result(row: JsonObject, label: str) -> None:
    condition = row["condition"]
    if row["outcome"] == _ERT_SKIPPED or not isinstance(condition, str) or not condition:
        raise ValueError(f"{label}: invalid unexpected result condition")


def _validate_result[Value](row: Value, position: int, name: str) -> TypeGuard[_ErtResult]:
    label = f"ERT selection position {position} ({name!r})"
    if not _result_keys(row, label):
        raise AssertionError("validation returned without a verdict")
    if type(row["position"]) is not int or (row["position"], row["id"]) != (position, name):
        raise ValueError(f"{label}: got position {row['position']!r} and ID {row['id']!r}")
    _validate_result_outcome(row, label)
    return True


def _validate_result_outcome(row: JsonObject, label: str) -> None:
    outcome = row["outcome"]
    if not isinstance(outcome, str) or outcome not in _ERT_OUTCOMES:
        raise ValueError(f"{label}: invalid native outcome {outcome!r}")
    _validate_result_times(row, label)
    _validate_result_file(row, label)
    if not row["expected"]:
        _validate_unexpected_result(row, label)


def _validate_result_file(row: JsonObject, label: str) -> None:
    file = row["file"]
    if file is not None and (not isinstance(file, str) or not file):
        raise ValueError(f"{label}: invalid test file {file!r}")


def _ert_record(row: _ErtResult) -> test_results.TestRecord:
    interval = resources.Boundary(row["worker_pid"], float(row["started_at"]), float(row["ended_at"]))
    native, expected = row["outcome"], row["expected"]
    expected_outcome, unexpected_outcome = _ERT_OUTCOMES[native]
    outcome = expected_outcome if expected else unexpected_outcome
    return test_results.TestRecord(
        row["id"],
        outcome,
        row["duration_seconds"],
        row.get("condition"),
        native,
        row["position"],
        interval,
        expected=expected,
        cpu_seconds=row.get("cpu_seconds"),
        source=None if row["file"] is None else (row["file"], None),
        assertions=row["assertions"],
    )


def _validate_selected_ids[Value](ids: list[Value]) -> TypeGuard[list[str]]:
    seen = set()
    for position, name in enumerate(ids):
        if not isinstance(name, str) or not name or name in seen:
            raise ValueError(f"ERT selection position {position}: invalid or duplicate selected ID {name!r}")
        seen.add(name)
    return True


def _validated_rows[Value](ids: list[str], rows: list[Value], positions: range) -> list[_ErtResult]:
    validated: list[_ErtResult] = []
    for offset, position in enumerate(positions):
        name = ids[position]
        if offset >= len(rows):
            raise ValueError(f"ERT selection position {position} ({name!r}): missing result")
        row = rows[offset]
        if _validate_result(row, position, name):
            validated.append(row)
    if len(rows) > len(positions):
        raise ValueError(f"unexpected ERT result beyond {len(positions)} assigned rows: "
                         f"{rows[len(positions)]!r}")
    return validated


def _compare_selection(expected: list[str], actual: list[str]) -> None:
    for position, (first, current) in enumerate(zip_longest(expected, actual)):
        if first != current:
            raise ValueError(f"ERT selection differs at position {position}: "
                             f"expected {first!r} from child 0, got {current!r}")


def _validate_result_totals(
    document: JsonObject, selected: int, rows: list[_ErtResult], translate: ErtTranslator
) -> None:
    for row in rows:
        try:
            resources.boundary(row["worker_pid"], row["started_at"], row["ended_at"])
        except ValueError as error:
            raise ValueError(f"ERT selection position {row['position']} ({row['id']!r}): {error}") from error
    counts = test_results.ert_native_counts(test_results.translate(translate, rows))
    native_counts = {key: document[key] for key in counts}
    if (selected, counts) != (document["selected"], native_counts):
        raise ValueError("ERT result counts disagree with native totals: "
                         f"expected selected={selected}, {counts}, "
                         f"got selected={document['selected']}, {native_counts}")


def _validate_results(
    document: JsonObject,
    index: int,
    workers: int,
    expected: list[str] | None,
    translate: ErtTranslator,
) -> None:
    match document:
        case {"selected_ids": list(ids), "test_results": list(rows)}:
            pass
        case _:
            raise ValueError("expected selected_ids and test_results arrays")
    if not _validate_selected_ids(ids):
        raise AssertionError("validation returned without a verdict")
    if expected is not None:
        _compare_selection(expected, ids)
    positions = range(index, len(ids), workers)
    _validate_result_totals(document, len(positions), _validated_rows(ids, rows, positions), translate)


def _reached(visits: list[int]) -> int:
    return sum(count > 0 for count in visits)


def _valid_visits[Value](item: JsonObject, visits: Value) -> bool:
    return (isinstance(visits, list) and len(visits) == item["stop_points"]
            and all(map(_count, visits)) and _reached(visits) == item["reached"])


def _definition_report[Value](item: Value, selected: list[str], workers: int) -> bool:
    if workers == 1 or not isinstance(item, dict):
        return _definition(item, selected)
    fields = item.copy()
    visits = fields.pop("visits", None)
    return _definition(fields, selected) and _valid_visits(fields, visits)


def _validate_definitions(document: JsonObject, selected: list[str], workers: int) -> None:
    definitions = document["definitions"]
    if not isinstance(definitions, list):
        raise ValueError("a list of valid instrumented definitions")
    for definition in definitions:
        if not _definition_report(definition, selected, workers):
            name = definition.get("symbol") if isinstance(definition, dict) else definition
            raise ValueError(f"valid instrumented definition and stop-point counts, got invalid {name!r}")


@dataclass(frozen=True, kw_only=True)
class _ShardSelection:
    selected: list[str]
    index: int = 0
    workers: int = 1
    expected: list[str] | None = None


@dataclass(frozen=True, kw_only=True)
class _ErtValidation:
    selected: list[str]
    index: int
    workers: int
    expected: list[str] | None


@dataclass(frozen=True, kw_only=True)
class _ErtShard:
    index: int
    workers: int
    version: str


@dataclass(frozen=True, kw_only=True)
class _ErtCompletion:
    limit: int
    version: str
    temporary_reason: str | None
    sampler: resources.Sampler


def _validate_document[Value](
    document: Value,
    *,
    translate: ErtTranslator = ert_records,
    selection: _ShardSelection,
) -> _ErtReport:
    """Validate a child measurement, raising ValueError on malformed evidence."""
    if not _valid_document(
        document,
        translate,
        selection=_ErtValidation(
            selected=selection.selected,
            index=selection.index,
            workers=selection.workers,
            expected=selection.expected,
        ),
    ):
        raise AssertionError("validation returned without a verdict")
    return document


def _valid_document[Value](
    document: Value,
    translate: ErtTranslator,
    *,
    selection: _ErtValidation,
) -> TypeGuard[_ErtReport]:
    if not _validate_shape(document):
        raise AssertionError("validation returned without a verdict")
    _validate_counts(document)
    _validate_results(document, selection.index, selection.workers, selection.expected, translate)
    _validate_definitions(document, selection.selected, selection.workers)
    return True


class _ErrorReport(TypedDict):
    error: str


def _error_document[Value](document: Value) -> TypeGuard[_ErrorReport]:
    if not isinstance(document, dict) or set(document) != {"error"}:
        return False
    error = document["error"]
    return isinstance(error, str) and bool(error)


def _read_document(path: Path) -> JsonObject | None:
    try:
        document = read_result(path, load_json)
        return document if isinstance(document, dict) else None
    except (OSError, ValueError, RecursionError) as error:
        raise ValueError(f"a JSON result document, got {error}") from error


def _definition_location(item: EdebugDefinition) -> tuple[str, int, str]:
    return item["file"], item["position"], item["symbol"]


def _definition_signature(item: EdebugDefinition | None) -> tuple[str, int, str, int] | None:
    if item is not None:
        return (*_definition_location(item), item["stop_points"])
    return None


def _sum_definitions(first: list[EdebugDefinition], current: list[EdebugDefinition]) -> None:
    expected = sorted(first, key=_definition_location)
    actual = sorted(current, key=_definition_location)
    for previous, definition in zip_longest(expected, actual):
        before, after = _definition_signature(previous), _definition_signature(definition)
        if before != after:
            raise ValueError("instrumented definitions differ: "
                             f"expected {before!r} from child 0, got {after!r}")
        assert previous is not None and definition is not None
        previous["entered"] |= definition["entered"]
        previous["visits"] = [a + b for a, b in zip(previous["visits"], definition["visits"], strict=True)]


def _merge_documents(documents: list[_ErtReport]) -> _ErtReport:
    merged = documents[0]
    for document in documents[1:]:
        merged["selected"] += document["selected"]
        merged["passed"] += document["passed"]
        merged["failed"] += document["failed"]
        merged["skipped"] += document["skipped"]
        merged["test_results"].extend(document["test_results"])
    merged["test_results"].sort(key=lambda row: row["position"])
    for definition in merged["definitions"]:
        if "visits" in definition:
            definition["reached"] = _reached(definition.pop("visits"))
    return merged


def ert_temporary_directory() -> tempfile.TemporaryDirectory[str]:
    """Allocate temporary ERT evidence outside repository paths that can affect the Lisp reader."""
    return temporary_directory(prefix="qg-elisp-")


def _same_file(first: Path, second: Path) -> bool:
    try:
        return os.path.samefile(first, second)
    except OSError:
        return False


def _suite_collision(context: AdapterContext, selected: list[str], start: float) -> CheckResult | None:
    spec = context.check.spec
    assert isinstance(spec, ElispTestsSpec)
    suite = context.root / spec.suite
    for name in selected:
        if _same_file(context.root / name, suite):
            reason = f"check {context.check.id}: suite {spec.suite} is also instrumented as {name}"
            return tests_result(
                       reason,
                       configuration_error=True,
                       evidence=TestEvidence(outcome=_EXECUTION_ERROR),
                       source=TimedCheck(check=context.check, spec=spec, start=start, prefix=context.prefix))
    return None


def _missing_child_status(child: RunResult, path: Path) -> RunResult:
    if not execution_outcome(child.execution).completed:
        return child
    return replace(child, returncode=None, execution=_EXECUTION_ERROR,
                   error=f"missing status {path.name}, supervisor exit {child.returncode}")


def _child_status(shards: _Shards, index: int, group: RunResult) -> RunResult:
    path = shards.workdir(index) / "exit.json"
    child = replace(group, argv=tuple(shards.command(index)))
    try:
        status = load_json(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return _missing_child_status(child, path)
    if isinstance(status, str):
        return replace(child, returncode=None, execution=_EXECUTION_ERROR, error=status)
    if type(status) is not int:
        raise ValueError(f"expected an exit status, got {status!r}")
    return replace(child, returncode=status, execution="signal" if status < 0 else COMPLETED)


class _ChildProcessError(GateError):
    def __init__(self, reason: str, outcome: str = "unsupported") -> None:
        super().__init__(reason)
        self.outcome = outcome


def _require_child_execution(child: RunResult) -> None:
    execution = execution_outcome(child.execution)
    if execution.budget:
        raise _ChildProcessError("Emacs exceeded its budget", "fail")
    if execution.signal:
        assert child.returncode is not None
        raise _ChildProcessError(f"Emacs terminated by signal {-child.returncode}")
    if execution.error:
        raise _ChildProcessError(f"expected Emacs command {child.argv[0]!r}, got {child.error}")


def _read_child_document(path: Path, child: RunResult, version: str) -> JsonObject | None:
    try:
        document = _read_document(path)
    except ValueError as error:
        reason = f"{path.name}: expected {error}; child exit {child.returncode}, execution {child.execution}"
        raise _ChildProcessError(reason, "fail" if child.returncode else "unsupported") from error
    try:
        validate_report_version(document, version)
    except ValueError as error:
        raise _ChildProcessError(f"{path.name}: expected {error}") from error
    return document


def _child_document(
    shards: _Shards, child: RunResult, first: _ErtReport | None, *, identity: _ErtShard,
) -> _ErtReport:
    _require_child_execution(child)
    report = RunState(shards.workdir(identity.index)).result
    document = _read_child_document(report, child, identity.version)
    if _error_document(document):
        raise _ChildProcessError(f"child exit {child.returncode}: {document['error']}", "fail")
    if child.returncode:
        raise _ChildProcessError(f"expected child exit 0 with a result, got exit {child.returncode}", "fail")
    validated = _validate_document(
        document,
        translate=shards.translate,
        selection=_ShardSelection(
            selected=shards.selected,
            index=identity.index,
            workers=identity.workers,
            expected=first["selected_ids"] if first else None,
        ),
    )
    if first is not None:
        _sum_definitions(first["definitions"], validated["definitions"])
    return validated


type _ShardFailure = tuple[int, str, str, RunResult]


def _inspect_child(
    shards: _Shards, group: RunResult, first: _ErtReport | None, *, identity: _ErtShard
) -> tuple[_ErtReport | None, _ShardFailure | None]:
    index = identity.index
    child = group
    try:
        child = _child_status(shards, index, group)
        return _child_document(
                   shards,
                   child,
                   first,
                   identity=identity), None
    except MeasurementUnavailableError as error:
        return None, (index, str(error), "unsupported", child)
    except _ChildProcessError as error:
        return None, (index, str(error), error.outcome, child)
    except ValueError as error:
        name = RunState(shards.workdir(index)).result.name
        return None, (index, f"{name}: expected a valid result, got {error}", "unsupported", child)


def _validate_worker_count(limit: int, reported: int | None, selected: list[str]) -> None:
    if limit == 1:
        return
    expected = max(1, min(limit, len(selected)))
    if reported != expected:
        raise ValueError(f"expected child 0 to report a worker count of {expected}, got {reported!r}")


def _group_failures(group: RunResult) -> list[_ShardFailure]:
    execution = execution_outcome(group.execution)
    if execution.budget:
        return [(0, "Emacs exceeded its budget", "fail", group)]
    if not execution.completed or group.returncode != 0:
        reason = f"Emacs supervisor exit {group.returncode}, execution {group.execution}"
        return [(0, reason, "unsupported", group)]
    return []


def _shard_reports(
    shards: _Shards, limit: int, version: str, group: RunResult
) -> tuple[list[_ErtReport], list[_ShardFailure]]:
    reported_workers = selected_worker_count(shards.ready, limit)
    workers = reported_workers or 1
    documents: dict[int, _ErtReport] = {}
    failures: list[_ShardFailure] = []
    for index in range(workers):
        document, failure = _inspect_child(
                                shards,
                                group,
                                documents.get(0),
                                identity=_ErtShard(index=index, workers=workers, version=version))
        if failure is not None:
            failures.append(failure)
        else:
            assert document is not None
            documents[index] = document
    if not failures:
        _validate_worker_count(limit, reported_workers, documents[0]["selected_ids"])
        failures = _group_failures(group)
    return list(documents.values()), failures


def _finish_shards(
    context: AdapterContext,
    start: float,
    shards: _Shards,
    group: RunResult,
    *,
    completion: _ErtCompletion,
) -> CheckResult:
    mark_step("Emacs result validation")
    try:
        documents, failures = _shard_reports(shards, completion.limit, completion.version, group)
    except (OSError, ValueError, RecursionError) as error:
        failures = [(0, str(error), "unsupported", group)]
    if failures:
        reason = "; ".join(f"child {index}: {detail}" for index, detail, _, _ in failures)
        _, _, outcome, child = max(
            failures, key=lambda item: (execution_outcome(item[3].execution).budget, item[2] == "fail"),
        )
        result = tests_result(
            reason,
            evidence=TestEvidence(
                outcome=outcome, execution=child.execution, diagnostics=child.diagnostics(), report=False
            ),
            source=TimedCheck(check=context.check, spec=shards.spec, start=start, prefix=context.prefix),
        )
        return finish_test_result(result, completion.temporary_reason, context.prefix)
    document = _merge_documents(documents)
    evidence = RunState(shards.directory).write_merged_result(document)
    reported_version = document["emacs_version"]
    assert isinstance(reported_version, str)
    records = test_results.translate(shards.translate, document["test_results"])
    return test_results.finish_ert(
        context,
        start,
        _child_status(shards, 0, group),
        evidence=test_results.ErtEvidence(
            records=records,
            evidence=evidence,
            definitions=document["definitions"],
            version=reported_version,
            temporary_reason=completion.temporary_reason,
            sampler=completion.sampler,
        ),
    )


def _finish_shard_temporary(directory: Path) -> str | None:
    reasons = []
    try:
        for temporary in sorted(directory.iterdir()):
            reason = read_cleanup_errors(finish_temporary(temporary))
            if reason:
                index = temporary.name.removeprefix("qg-t-")
                reasons.append(f"child {index}: {reason}")
    finally:
        error = remove_temporary_directory(directory)
        if error is not None:
            raise UsageError(error)
    return "; ".join(reasons) or None


def run_tests(context: AdapterContext, *, only: str | None = None) -> CheckResult:
    """Run the configured suite and return its check result and evidence."""
    sampler = resources.Sampler()
    result = _run_suite(context, sampler, only=only)
    return test_results.report_resources(
        context, result, sampler, sharded=True,
    )


def run_alone(context: AdapterContext, name: str) -> CheckResult:
    """Measure one ERT case using the configured suite and a single worker."""
    return run_tests(context, only=name)


def _run_suite(
    context: AdapterContext, sampler: resources.Sampler, *, only: str | None = None,
) -> CheckResult:
    start = time.monotonic()
    spec = context.check.spec
    assert isinstance(spec, ElispTestsSpec)
    version, failure = probe_version(context)
    if failure is not None:
        return failure
    assert version is not None
    selected, _classes = select_files(
        context.config, context.check, context.files, context.classes, context.language_drivers,
    )
    collision = _suite_collision(context, selected, start)
    if collision is not None:
        return collision
    try:
        limit = default_workers() if only is None else 1
    except OSError as error:
        reason = str(error)
        return tests_result(
            reason,
            configuration_error=True,
            evidence=TestEvidence(
                outcome=_EXECUTION_ERROR, execution=_EXECUTION_ERROR, diagnostics=Diagnostics(error=reason),
            ),
            source=TimedCheck(check=context.check, spec=spec, start=start, prefix=context.prefix),
        )
    temporary = temporary_test_directory()
    translate: ErtTranslator = deferred_suite_translation(
        context.language_drivers, spec.runner_language,
    )
    shards = _Shards(spec, context.root, selected, context.evidence_dir, temporary, translate, only)
    mark_step("Emacs test command")
    try:
        with sampler:
            group = _run_shards(shards, limit)
    finally:
        temporary_reason = _finish_shard_temporary(temporary)
    return _finish_shards(
        context,
        start,
        shards,
        group,
        completion=_ErtCompletion(
            limit=limit, version=version, temporary_reason=temporary_reason, sampler=sampler
        ),
    )


_SUITE_PROBE = r"""
(defun qg-elisp-probe--collect (selector origins tests)
  (let ((selected (ert-select-tests selector t)))
    (dolist (test selected)
      (let* ((id (qg-elisp-stage--test-id test))
             (file (gethash id origins)))
        (unless file (error "No defining source file for %s" id))
        (puthash id file tests)))
    selected))

(defun qg-elisp-probe--assertions (form)
  (when (consp form)
    (pcase (car form)
      ((or 'should 'should-not 'should-error) (list form))
      ('quote nil)
      (_ (cl-loop for tail on form while (consp tail)
                  nconc (qg-elisp-probe--assertions (car tail)))))))

(defun qg-elisp-probe--failure (condition)
  (pcase condition
    (`(ert-test-failed . ,_) [["assertion" nil nil]])
    (`(,(or 'void-function 'void-variable) ,(and name (pred symbolp)))
     (vector (vector "missing_definition" (symbol-name name) nil)))
    (_ [["other" nil nil]])))

(defun qg-elisp-probe--outcomes (selected outcomes failures)
  (when selected
    (let ((stats (ert-run-tests-batch (cons 'member selected))))
      (cl-loop for test across (ert--stats-tests stats)
               for result across (ert--stats-test-results stats)
               for id = (qg-elisp-stage--test-id test)
               when (ert-test-result-p result)
               do (puthash id
                           (cond ((ert-test-skipped-p result) "skipped")
                                 ((ert-test-result-expected-p test result) "passed")
                                 (t "failed"))
                           outcomes)
               when (ert-test-result-with-condition-p result)
               do (puthash id (qg-elisp-probe--failure
                               (ert-test-result-with-condition-condition result))
                           failures)))))

(defun qg-elisp-probe (root suite report request)
  (let* ((requested (with-temp-buffer
                      (insert-file-contents request)
                      (gethash "tests" (json-parse-buffer))))
         (origins (make-hash-table :test 'equal))
         (errors (make-hash-table :test 'equal))
         (tests (make-hash-table :test 'equal))
         (forms (make-hash-table :test 'equal))
         (definitions (make-hash-table :test 'equal))
         (assertions (make-hash-table :test 'equal))
         (outcomes (make-hash-table :test 'equal))
         (failures (make-hash-table :test 'equal))
         (collection-failures (make-hash-table :test 'equal))
         (expand (cdr (symbol-function 'ert-deftest)))
         (register (symbol-function 'ert-set-test)))
    (cl-letf (((symbol-function 'ert-deftest)
               (cons 'macro
                     (lambda (&rest definition)
                       (puthash (symbol-name (car definition)) definition forms)
                       (apply expand definition))))
              ((symbol-function 'ert-set-test)
               (lambda (name test)
                 (when load-file-name
                   (puthash (symbol-name name) (file-relative-name load-file-name root) origins))
                 (funcall register name test))))
      (condition-case failure
          (qg-elisp-stage--run-tests
           root suite
           (lambda (selector)
             (let ((selected (qg-elisp-probe--collect (or selector t) origins tests)))
               (if (hash-table-p requested)
                   (qg-elisp-probe--outcomes
                    (cl-remove-if-not
                     (lambda (test)
                       (let ((id (qg-elisp-stage--test-id test)))
                         (equal (gethash id requested) (gethash id tests))))
                     selected)
                    outcomes failures)
                 (maphash (lambda (id _file)
                            (when-let* ((form (gethash id forms)))
                              (let ((print-length nil) (print-level nil) (print-circle t))
                                (puthash id (prin1-to-string (cons 'ert-deftest form)) definitions)
                                (puthash id (secure-hash
                                             'sha256 (prin1-to-string
                                                      (qg-elisp-probe--assertions (cddr form))))
                                         assertions))))
                          tests)))))
        (error (puthash "<suite startup>" (error-message-string failure) errors)
               (puthash "<suite startup>" (qg-elisp-probe--failure failure) collection-failures))))
    (qg-elisp-stage--write report
                           `((tests . ,tests) (outcomes . ,outcomes)
                             (collection_errors . ,errors) (definitions . ,definitions)
                             (assertions . ,assertions) (failures . ,failures)
                             (collection_failures . ,collection-failures)))))
"""

def probe_suite(
    root: Path, spec: AdapterSpec, directory: Path, selection: dict[str, str] | None,
    *, historical: bool = False,
) -> test_results.SuiteEvidence:
    """Read discovered ERT IDs or run a selected subset and return comparable outcome evidence."""
    assert isinstance(spec, ElispTestsSpec)
    if historical and any(not (root / path).exists() for path in (spec.suite, *spec.load_path)):
        return test_results.MISSING_SUITE_INPUT
    state = RunState(directory)
    report = state.result
    stage = directory / STAGE_FILENAME
    stage_worker(directory, 0, 1, report)
    with stage.open("a", encoding="utf-8") as stream:
        stream.write(_SUITE_PROBE)
    request = state.write_request(selection, excluded=())
    minimum = lisp_string(ELISP_MINIMUM_VERSION)
    form = (f'(progn (when (version< emacs-version {minimum}) '
            f'(error "Minimum required is Emacs %s" {minimum})) '
            f"(qg-elisp-probe {lisp_string(str(root) + os.sep)} {lisp_string(spec.suite)} "
            f"{lisp_string(str(report))} {lisp_string(str(request))}))")
    command = _command(spec, root, [], stage, report)
    with temporary_directory(prefix="qg-ert-probe-") as temporary:
        child = run([*command[:-1], form], cwd=root, env={**os.environ, "TMPDIR": temporary},
                    limits=RunLimits(budget_seconds=spec.budget_seconds))
    return test_results.read_suite_evidence(report, child)
